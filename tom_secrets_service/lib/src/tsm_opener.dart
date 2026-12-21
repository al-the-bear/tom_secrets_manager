// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** `tsm:` vaults for the service (protocol.md 6.16, 6.17): a vault
/// kept on a tsm server, read and written through its store API with
/// `tom_secrets_core`'s `TomSecretsStoreClient`.
///
/// - **Who it is.** Every session proves the server's identity key against
///   the key the user's devices pinned for it (the vault's entry in the
///   primary, `tsm.server-identity`: pinned by the device that created the
///   vault, carried by pairing); another key stops the client with
///   `service_key_changed` before anything is sent.
/// - **Who the device is.** The device authenticates with the vault's realm
///   key (`tsm.realm-key` under `tsm.realm-device`), an approver key listed
///   in the vault's device list, which every device of the user holds
///   through the primary. A slot key's session is not built on the server
///   yet (tsm_next2f).
/// - **The rules of `github:` vaults.** The head's write record must state
///   the version the file holds (6.8, a mismatch is a forged head); a write
///   is a fast-forward over the head held, and a moved head is fetched and
///   merged three-way, a remote older than the base refused as a rollback;
///   the vaults are held in memory only unless the offline cache is on.
/// - **The refresh** asks `store.head` and fetches a blob only when the head
///   moved (`If-None-Match` with the blob held); a subscription to the
///   realm ([subscribe], protocol.md 6.17) makes the service refresh at
///   once when the server pushes a change.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:tom_core_storage/tom_core_storage.dart'
    show
        TomContainerNotFoundException,
        TomTokenRejectedException,
        TomUnreachableException;
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'vault_set.dart';

/// What opens a `tsm:` vault: the server's pinned [identity] key, and the
/// realm key ([device], [seeds]: Ed25519 then ML-DSA-65, 32 bytes each).
final class TomSecretsTsmAccess {
  /// The access to one realm.
  const TomSecretsTsmAccess({
    required this.identity,
    required this.device,
    required this.seeds,
  });

  /// The access an entry of the primary keeps, or null when it keeps none.
  static TomSecretsTsmAccess? of(TomSecretsVaultKeys keys) =>
      _from(keys.serverIdentity, keys.realmDevice, keys.realmKey);

  /// **[D]** The access an adopted realm's record keeps (protocol.md 6.20),
  /// or null when it does not read.
  static TomSecretsTsmAccess? ofServerRealm(TomSecretsServerRealm realm) =>
      _from(realm.serverIdentity, realm.realmDevice, realm.realmKey);

  static TomSecretsTsmAccess? _from(
    String? identity,
    String? device,
    String? seeds,
  ) {
    if (identity == null || device == null || seeds == null) return null;
    try {
      final key = base64.decode(seeds);
      if (key.length != 64) return null;
      return TomSecretsTsmAccess(
        identity: base64.decode(identity),
        device: device,
        seeds: key,
      );
    } on FormatException {
      return null;
    }
  }

  /// The server's pinned identity key.
  final Uint8List identity;

  /// The device name the realm key is listed under.
  final String device;

  /// The realm key's seeds.
  final Uint8List seeds;

  /// The realm key.
  Future<TomSecretsApproverKey> key() =>
      TomSecretsApproverKey.fromSeeds(seeds.sublist(0, 32), seeds.sublist(32));
}

/// The access the primary keeps for [vault], or null.
typedef TomSecretsTsmAccessFor =
    Future<TomSecretsTsmAccess?> Function(TomSecretsTsmLocator vault);

/// This device's name and approver key: the client admin that creates a
/// realm and a vault on a server and lists the vault's devices.
typedef TomSecretsTsmAdmin =
    Future<({String device, TomSecretsApproverKey key})> Function();

/// A new realm key: its device name and seeds (base64), as a vault's entry
/// keeps them.
({String device, String seeds}) tomSecretsNewRealmKey() {
  final r = Random.secure();
  final seeds = Uint8List.fromList([
    for (var i = 0; i < 64; i++) r.nextInt(256),
  ]);
  final id = [
    for (var i = 0; i < 4; i++)
      r.nextInt(256).toRadixString(16).padLeft(2, '0'),
  ].join();
  return (device: 'tsm-realm-key-$id', seeds: base64.encode(seeds));
}

/// The vault a held copy came from: its head's blob and version, and the
/// bytes.
final class _Held {
  _Held(this.blob, this.version, this.stored);
  final String blob;
  final int version;
  final Uint8List stored;
}

/// Opens, reads and writes `tsm:` vaults.
final class TomSecretsTsmOpener implements TomSecretsVaultOpener {
  /// An opener asking [access] for each vault's pinned server key and realm
  /// key and [admin] for the creating device's, keeping the offline cache
  /// under [cacheDirectory] while [useCache] answers true.
  TomSecretsTsmOpener({
    required this.access,
    required this.admin,
    this.cacheDirectory,
    bool Function()? useCache,
    this.slots,
    DateTime Function()? clock,
    HttpClient? http,
    TomSecretsHeadBook? book,
    this.saveBook,
    this.onSplitView,
    this.onHeadsChanged,
  }) : _useCache = useCache ?? _never,
       _clock = clock ?? DateTime.now,
       _http = http,
       book = book ?? TomSecretsHeadBook();

  /// **[D]** What this device knows of the realms' head logs (protocol.md
  /// 6.21): the tree heads it verified, the heads it saw and handed over,
  /// the split views found.
  final TomSecretsHeadBook book;

  /// Keeps [book] (after every change).
  final Future<void> Function(TomSecretsHeadBook book)? saveBook;

  /// Told of a split view the first time it is found.
  final void Function(TomSecretsSplitView split)? onSplitView;

  /// Told when this device took a new head of a realm (its key
  /// `server/client/realm`): its gossip goes out.
  final void Function(String realmKey)? onHeadsChanged;

  /// A vault of each realm this device reached, to reach the realm again
  /// for gossip.
  final Map<String, TomSecretsTsmLocator> _realmVaults = {};

  static bool _never() => false;

  /// The access source.
  final TomSecretsTsmAccessFor access;

  /// The creating device's approver key.
  final TomSecretsTsmAdmin admin;

  /// The offline cache's directory, or null.
  final String? cacheDirectory;

  /// **[C]** The service's slot directory, for every codec of a `.tsmx`
  /// file (format 2).
  final TomSecretsSlotDirectory? slots;

  final bool Function() _useCache;
  final DateTime Function() _clock;
  final HttpClient? _http;

  final Map<String, _Held> _held = {};
  final Map<String, TomSecretsStoreClientSession> _sessions = {};
  final Map<String, DateTime> _sessionEnds = {};
  final Map<String, TomSecretsTunnelProxy> _proxies = {};

  /// How long a session is used: the server's last 15 minutes.
  static const Duration sessionLifetime = Duration(minutes: 13);

  /// How often a write whose head moved is merged and tried again.
  static const int maxAttempts = 5;

  static TomSecretsTsmLocator _parse(String locator) {
    final parsed = TomSecretsVaultLocator.parse(locator);
    if (parsed is! TomSecretsTsmLocator) {
      throw UnsupportedError('$locator is not a tsm: vault');
    }
    return parsed;
  }

  TomSecretsOfflineCache? get _cache => cacheDirectory != null && _useCache()
      ? TomSecretsOfflineCache(Directory(cacheDirectory!))
      : null;

  static String _sha(List<int> bytes) =>
      crypto.sha256.convert(bytes).toString();

  static int _versionOf(Map<String, Object?> head) =>
      int.tryParse('${head['version']}') ?? -1;

  Future<TomSecretsStoreClient> _client(
    TomSecretsTsmLocator vault,
    Uint8List identity,
  ) async {
    if (!vault.tunnel && !vault.e2e) {
      return TomSecretsStoreClient(vault.address, identity, http: _http);
    }
    // R3 (protocol.md 6.22): through the server's tunnel, end to end to
    // its link key; the relay's naming of the server is checked first.
    // R4: behind a third-party tunnel, end to end through /v1/e2e; the
    // server key read there is checked under the pinned identity first.
    final key = vault.serverAddress;
    var proxy = _proxies[key];
    if (proxy == null) {
      try {
        proxy = vault.e2e
            ? await TomSecretsTunnelProxy.openE2e(
                host: vault.address.toString(),
                server: tomSecretsInvitationFingerprint(identity),
                identity: identity,
              )
            : await TomSecretsTunnelProxy.open(
                relay: vault.address.toString(),
                server: vault.server!,
                identity: identity,
              );
      } on TomSecretsTunnelUnavailable catch (e) {
        if (e.impostor) {
          throw TomSecretsSaveException(
            'denied',
            e.message,
            reason: 'service_key_changed',
          );
        }
        throw TomUnreachableException(vault.text, e.message, cause: e);
      }
      _proxies[key] = proxy;
    }
    return TomSecretsStoreClient(
      proxy.address,
      identity,
      origin: proxy.publicAddress,
      http: _http,
    );
  }

  Future<TomSecretsTsmAccess> _access(TomSecretsTsmLocator vault) async {
    final found = await access(vault);
    if (found == null) {
      throw TomTokenRejectedException(
        vault.text,
        vault.serverAddress,
        'the primary keeps no server key and realm key for ${vault.text}',
      );
    }
    return found;
  }

  /// Runs [body] with a session of [vault]'s realm under [device] / [key];
  /// a session the server ended is opened again once. Store refusals are
  /// told apart as the vault set expects: an unreachable server
  /// ([TomUnreachableException]), a refused key ([TomTokenRejectedException]),
  /// another server key (`denied`, `service_key_changed`).
  Future<T> _with<T>(
    TomSecretsTsmLocator vault,
    Uint8List identity,
    String device,
    Future<TomSecretsApproverKey> Function() key,
    Future<T> Function(
      TomSecretsStoreClient client,
      TomSecretsStoreClientSession session,
    )
    body,
  ) async {
    final client = await _client(vault, identity);
    final id = '${vault.serverAddress}|${vault.client}|${vault.realm}|$device';
    for (var attempt = 0; ; attempt++) {
      try {
        var session = _sessions[id];
        final ends = _sessionEnds[id];
        if (session == null || ends == null || _clock().isAfter(ends)) {
          session = await client.open(
            client: vault.client,
            realm: vault.realm,
            device: device,
            key: await key(),
          );
          _sessions[id] = session;
          _sessionEnds[id] = _clock().add(sessionLifetime);
        }
        return await body(client, session);
      } on TomSecretsStoreClientException catch (e) {
        if (e.kind == 'denied' && e.reason == 'session' && attempt == 0) {
          _sessions.remove(id);
          continue;
        }
        throw _translate(vault, e);
      }
    }
  }

  /// **[D]** Runs [body] as this device, a client admin of the server
  /// [base] names (`tsm:<server>/<client>/<realm>`), on a store client that
  /// first proves the pinned [identity] (protocol.md 6.18, 6.20); store
  /// refusals are translated as for a vault.
  Future<T> asClientAdmin<T>(
    String base,
    Uint8List identity,
    Future<T> Function(
      TomSecretsStoreClient client,
      String device,
      TomSecretsApproverKey key,
    )
    body,
  ) async {
    final vault = _parse('$base/realm');
    final me = await admin();
    final client = await _client(vault, identity);
    try {
      return await body(client, me.device, me.key);
    } on TomSecretsStoreClientException catch (e) {
      throw _translate(vault, e);
    }
  }

  /// **[D]** A subscription to the realm of [locator] (protocol.md 6.17),
  /// with the server's pinned identity key: as this device's client admin
  /// when [asAdmin] (it is pushed the realm's audit and its alerts; refused
  /// with [TomTokenRejectedException] where this device is none), else
  /// under the realm key.
  Future<({TomSecretsStoreSubscription subscription, Uint8List identity})>
  subscribe(String locator, {required bool asAdmin}) async {
    final vault = _parse(locator);
    final a = await _access(vault);
    if (!asAdmin) {
      return (
        subscription: await _with(
          vault,
          a.identity,
          a.device,
          a.key,
          (c, s) => c.subscribe(s),
        ),
        identity: a.identity,
      );
    }
    final me = await admin();
    return (
      subscription: await _with(
        vault,
        a.identity,
        me.device,
        () async => me.key,
        (c, s) => c.subscribe(s),
      ),
      identity: a.identity,
    );
  }

  /// **[D]** The audit of the realm of [locator] after the record [from],
  /// read as this device's client admin: `{records[], auditHead}`.
  Future<Map<String, Object?>> realmAudit(String locator, int from) async {
    final vault = _parse(locator);
    final a = await _access(vault);
    final me = await admin();
    return _with(
      vault,
      a.identity,
      me.device,
      () async => me.key,
      (c, s) => c.audit(s, from: from),
    );
  }

  Object _translate(
    TomSecretsTsmLocator vault,
    TomSecretsStoreClientException e,
  ) {
    if (e.kind == 'unavailable' || e.kind == 'rate_limited') {
      return TomUnreachableException(vault.text, e.message, cause: e);
    }
    if (e.kind == 'service_key_changed' ||
        e.reason == 'service_key_changed' ||
        e.reason == 'service_impostor') {
      return TomSecretsSaveException(
        'denied',
        e.message,
        reason: e.reason == 'service_impostor'
            ? 'service_impostor'
            : 'service_key_changed',
      );
    }
    if (e.kind == 'denied' &&
        (e.reason == 'not_listed' ||
            e.reason == 'bad_signature' ||
            e.reason == 'suspended')) {
      return TomTokenRejectedException(
        vault.text,
        vault.serverAddress,
        'the server refused the realm key: ${e.message}',
        cause: e,
      );
    }
    if (e.kind == 'not_found') {
      return TomContainerNotFoundException(vault.text);
    }
    return TomSecretsSaveException(e.kind, e.message, reason: e.reason);
  }

  Future<T> _realm<T>(
    TomSecretsTsmLocator vault,
    Future<T> Function(
      TomSecretsStoreClient client,
      TomSecretsStoreClientSession session,
    )
    body,
  ) async {
    final a = await _access(vault);
    return _with(vault, a.identity, a.device, a.key, body);
  }

  /// The head of [vault], or null when there is no such vault; the realm's
  /// head log checked against what this device verified before (protocol.md
  /// 6.21).
  Future<Map<String, Object?>?> _head(TomSecretsTsmLocator vault) async {
    final a = await _access(vault);
    return _realm(vault, (c, s) async {
      final head = (await c.heads(s, vaults: [vault.path]))[vault.path];
      _parallel[vault.repositoryIdentity] = c.lastParallel;
      await _checkLog(vault, a.identity, c, s, head);
      return head;
    });
  }

  /// The realm key of [vault]: `<server fingerprint>/<client>/<realm>`.
  static String _realmKeyOf(TomSecretsTsmLocator vault, Uint8List identity) =>
      '${_sha(identity)}/${vault.client}/${vault.realm}';

  /// **[D]** The open split view of the vault at [locator], or null.
  TomSecretsSplitView? splitViewAt(String locator) {
    final TomSecretsTsmLocator vault;
    try {
      vault = TomSecretsTsmLocator.parse(locator);
    } on TomSecretsLocatorException {
      return null;
    }
    for (final key in book.realmKeys.toList()) {
      if (key.endsWith('/${vault.client}/${vault.realm}')) {
        final open = book.openSplitView(key, vault.path);
        if (open != null) return open;
      }
    }
    return null;
  }

  Future<void> _saveBook() async => saveBook?.call(book);

  /// Raises a split view of [vault] (`*`: the realm) once.
  Future<TomSecretsSplitView> _raise(
    String realmKey,
    String vault,
    String reason,
    List<Map<String, Object?>> heads,
  ) async {
    final before = book.openSplitViewOf(realmKey, vault);
    final split = book.raise(realmKey, vault, reason, heads, now: _clock());
    if (before == null) {
      await _saveBook();
      onSplitView?.call(split);
    }
    return split;
  }

  /// Takes [head] of [vault] into the book; a fork it opens is raised
  /// (saved and told the first time) and answered.
  Future<TomSecretsSplitView?> _take(
    String realmKey,
    String vault,
    Map<String, Object?> head,
  ) async {
    final before = book.openSplitViewOf(realmKey, vault);
    final fork = book.takeHead(realmKey, vault, head, now: _clock());
    if (fork != null && before == null) {
      await _saveBook();
      onSplitView?.call(fork);
    }
    return fork;
  }

  /// A head-log object of [head] (a write record the server answered) as
  /// it was signed, or null for a head without a write record.
  static Map<String, Object?>? _recordOf(
    TomSecretsStoreClient c,
    TomSecretsTsmLocator vault,
    Map<String, Object?>? head,
  ) => head == null || head['outside'] == true || head['writer'] == null
      ? null
      : {
          ...head,
          'server': c.server,
          'client': vault.client,
          'realm': vault.realm,
          'vault': vault.path,
        };

  /// The checks of protocol.md 6.21 at every head: the tree head signed by
  /// the pinned key; never smaller than, or at the same size different
  /// from, the one verified before; the consistency proof from it; the
  /// served write record and this device's handed-over heads included; the
  /// served record against every head seen of its vault and version. A
  /// failure raises `split_view`; a tree head that passes is kept.
  Future<void> _checkLog(
    TomSecretsTsmLocator vault,
    Uint8List identity,
    TomSecretsStoreClient c,
    TomSecretsStoreClientSession s,
    Map<String, Object?>? head,
  ) async {
    final key = _realmKeyOf(vault, identity);
    _realmVaults[key] = vault;
    final record = _recordOf(c, vault, head);
    if (record != null) {
      if (await _take(key, vault.path, record) != null) return;
    }
    final sth = c.lastTreeHead;
    final old = book.treeHeadOf(key);
    if (sth == null) {
      // A server that kept a log and keeps none now hides it.
      if (old != null) await _raise(key, '*', 'missing', [old]);
      return;
    }
    if (!await tomSecretsTreeHeadSignedBy(
      sth,
      identity,
      client: vault.client,
      realm: vault.realm,
    )) {
      await _raise(key, '*', 'missing', [sth]);
      return;
    }
    final size = sth['size']! as int;
    final root = '${sth['root']}';
    // A leaf proven included in a tree this device verified stays included
    // in every tree consistent with it: only the others are asked for.
    final leaves = <String>{
      if (record != null) tomSecretsHeadLeaf(record),
      ...book.mineOf(key),
    }.where((l) => !_verified.contains(l)).toList();
    if (old != null) {
      final oldSize = old['size']! as int;
      if (size < oldSize) {
        await _raise(key, '*', 'rolled_back', [old, sth]);
        return;
      }
      if (size == oldSize && old['root'] != root) {
        await _raise(key, '*', 'inconsistent', [old, sth]);
        return;
      }
      if (size == oldSize && leaves.isEmpty) return;
    }
    final proof = await c.logProof(
      s,
      from: old == null ? 0 : old['size']! as int,
      to: size,
      leaves: leaves,
    );
    if (old != null &&
        !tomSecretsVerifyConsistency(
          old['size']! as int,
          size,
          tomSecretsHexBytes('${old['root']}'),
          tomSecretsHexBytes(root),
          _hexes(proof['consistency']),
        )) {
      await _raise(key, '*', 'inconsistent', [old, sth]);
      return;
    }
    final paths = {
      for (final i in (proof['inclusion'] as List? ?? const []))
        if (i is Map) '${i['leaf']}': i,
    };
    for (final leaf in leaves) {
      final i = paths[leaf];
      if (i == null ||
          i['index'] is! int ||
          !tomSecretsVerifyInclusion(
            tomSecretsHexBytes(leaf),
            i['index']! as int,
            size,
            _hexes(i['path']),
            tomSecretsHexBytes(root),
          )) {
        await _raise(
          key,
          leaf == (record == null ? null : tomSecretsHeadLeaf(record))
              ? vault.path
              : '*',
          'missing',
          [?record, sth],
        );
        return;
      }
      _verified.add(leaf);
    }
    book.takeTreeHead(sth);
    await _saveBook();
  }

  /// The leaves already proven included in a verified tree.
  final Set<String> _verified = {};

  static List<Uint8List> _hexes(Object? list) => [
    for (final h in (list as List? ?? const [])) tomSecretsHexBytes('$h'),
  ];

  /// This device signs the head it took of [vault] ([version], [blob]) and
  /// hands it to the server for the head log (protocol.md 6.21); a head of
  /// that vault and version with another blob seen before is a split view.
  Future<void> _takeHead(
    TomSecretsTsmLocator vault,
    String version,
    String blob,
  ) async {
    final a = await _access(vault);
    final key = _realmKeyOf(vault, a.identity);
    await _realm(vault, (c, s) async {
      final signed = await c.signHead(
        s,
        vault: vault.path,
        version: version,
        blob: blob,
      );
      if (await _take(key, vault.path, signed) != null) return;
      if (c.lastTreeHead != null) {
        await c.putHeads(s, [signed]);
        book.takeMine(key, tomSecretsHeadLeaf(signed));
      }
      await _saveBook();
    });
    onHeadsChanged?.call(key);
  }

  /// Refuses a write to [vault] while its split view is open.
  void _refuseSplit(TomSecretsTsmLocator vault) {
    final split = splitViewAt(vault.text);
    if (split != null) {
      throw TomSecretsSaveException(
        'denied',
        'the server showed devices different heads of ${vault.path} '
            '(${split.reason}): nothing is written until you resolve it',
        reason: 'split_view',
      );
    }
  }

  /// **[D]** The gossip of every realm this device knows (protocol.md
  /// 6.21): its latest verified tree head and the heads it saw.
  List<
    ({
      String realmKey,
      Map<String, Object?>? sth,
      List<Map<String, Object?>> heads,
    })
  >
  gossip() => [
    for (final key in book.realmKeys)
      (realmKey: key, sth: book.treeHeadOf(key), heads: book.latestHeads(key)),
  ];

  /// **[D]** Takes a peer's gossip of a realm (`storeHeads`, protocol.md
  /// 6.21): each head against the heads seen (another blob of one version
  /// is a split view), the heads handed to the server for its log, and the
  /// peer's tree head against this device's: one of the same size with
  /// another root, or one the server proves no consistency with, is a split
  /// view of the realm. A realm this device does not reach only has its
  /// heads compared.
  Future<void> takeGossip(
    Map<String, Object?>? sth,
    List<Map<String, Object?>> heads,
  ) async {
    final byRealm = <String, List<Map<String, Object?>>>{};
    for (final h in heads) {
      byRealm.putIfAbsent(TomSecretsHeadBook.realmKeyOf(h), () => []).add(h);
    }
    if (sth != null) {
      byRealm.putIfAbsent(TomSecretsHeadBook.realmKeyOf(sth), () => []);
    }
    for (final MapEntry(:key, value: hs) in byRealm.entries) {
      for (final h in hs) {
        await _take(key, '${h['vault']}', h);
      }
      final vault = _realmVaults[key];
      if (vault == null) continue;
      final a = await _access(vault);
      await _realm(vault, (c, s) async {
        if (hs.isNotEmpty) {
          try {
            await c.putHeads(s, hs);
          } on TomSecretsStoreClientException {
            // A head the server does not take (another realm's, a signer
            // it does not list): compared above, not logged.
          }
        }
        final theirs = sth != null && TomSecretsHeadBook.realmKeyOf(sth) == key
            ? sth
            : null;
        final mine = book.treeHeadOf(key);
        if (theirs == null || mine == null) return;
        if (!await tomSecretsTreeHeadSignedBy(
          theirs,
          a.identity,
          client: vault.client,
          realm: vault.realm,
        )) {
          return;
        }
        final ts = theirs['size']! as int;
        final ms = mine['size']! as int;
        if (ts == ms) {
          if (theirs['root'] != mine['root']) {
            await _raise(key, '*', 'inconsistent', [mine, theirs]);
          }
          return;
        }
        final (small, large) = ts < ms ? (theirs, mine) : (mine, theirs);
        final from = small['size']! as int;
        final to = large['size']! as int;
        final Map<String, Object?> proof;
        try {
          proof = await c.logProof(s, from: from, to: to);
        } on TomSecretsStoreClientException {
          await _raise(key, '*', 'inconsistent', [mine, theirs]);
          return;
        }
        if (!tomSecretsVerifyConsistency(
          from,
          to,
          tomSecretsHexBytes('${small['root']}'),
          tomSecretsHexBytes('${large['root']}'),
          _hexes(proof['consistency']),
        )) {
          await _raise(key, '*', 'inconsistent', [mine, theirs]);
        }
      });
    }
    await _saveBook();
  }

  /// **[D]** Resolves the split view of the vault at [locator]
  /// (`splitView.resolve`): this device's book forgets the conflicting
  /// heads and writes again; the caller writes the kept head as a new
  /// version over every other.
  Future<bool> resolveSplitView(String locator) async {
    final vault = _parse(locator);
    final a = await _access(vault);
    final resolved = book.resolve(_realmKeyOf(vault, a.identity), vault.path);
    _verified.clear();
    await _saveBook();
    return resolved;
  }

  /// **[D]** The blob [blob] of the vault at [locator] from its server
  /// (the head the user keeps when resolving a split view).
  Future<Uint8List> fetchBlob(String locator, String blob) =>
      _realm(_parse(locator), (c, s) => c.fetch(s, blob));

  final Map<String, bool> _parallel = {};

  /// **[D]** Whether the realm of the `tsm:` vault [locator] was last seen
  /// under parallel access (protocol.md 6.20): devices may still write its
  /// repository directly, which the server's access control, fetch audit
  /// and push do not cover. False when it is not known.
  bool parallelAccessAt(String locator) {
    try {
      return _parallel[TomSecretsTsmLocator.parse(
            locator,
          ).repositoryIdentity] ??
          false;
    } on TomSecretsLocatorException {
      return false;
    }
  }

  @override
  Future<TomSecretsOpenedVault> open(
    String locator,
    Credentials credentials, {
    String? outerKey,
  }) async {
    final vault = _parse(locator);
    final cache = _cache;
    final Map<String, Object?> head;
    final Uint8List stored;
    try {
      head =
          await _head(vault) ?? (throw TomContainerNotFoundException(locator));
      // A split view: reads go on from the last version verified.
      final split = splitViewAt(locator);
      final kept = _held[locator];
      if (split != null) {
        if (kept == null) _refuseSplit(vault);
        return TomSecretsOpenedVault(
          locator: locator,
          file: await decode(
            locator,
            kept!.stored,
            credentials,
            outerKey: outerKey,
          ),
          stored: kept.stored,
          revision: kept.blob,
          source: 'tsm',
          fetchedAt: _clock().toUtc(),
        );
      }
      final held = _held[locator];
      final blob = '${head['blob']}';
      stored = await _realm(
        vault,
        (c, s) =>
            c.fetch(s, blob, held: held?.blob == blob ? held!.stored : null),
      );
    } on Object catch (e) {
      if (e is! TomUnreachableException && e is! TomTokenRejectedException) {
        rethrow;
      }
      final cached = await cache?.get(locator);
      if (cached == null) rethrow;
      return TomSecretsOpenedVault(
        locator: locator,
        file: await decode(
          locator,
          cached.bytes,
          credentials,
          outerKey: outerKey,
        ),
        stored: cached.bytes,
        revision: cached.head,
        source: 'cache',
        fetchedAt: cached.fetchedAt,
        offlineReason: e,
      );
    }
    final file = await decode(locator, stored, credentials, outerKey: outerKey);
    final version = tomSecretsVaultVersionOf(file);
    if (head['outside'] != true && version != _versionOf(head)) {
      throw TomSecretsSaveException(
        'denied',
        'the head of $locator states version ${head['version']}, but the '
            'file holds $version: a forged head',
        reason: 'split_view',
      );
    }
    final blob = '${head['blob']}';
    final newHead = _held[locator]?.blob != blob;
    _held[locator] = _Held(blob, version, stored);
    if (newHead) await _takeHead(vault, '$version', blob);
    final now = _clock().toUtc();
    await cache?.put(
      TomSecretsCachedVault(
        locator: locator,
        bytes: stored,
        head: blob,
        fetchedAt: now,
      ),
    );
    return TomSecretsOpenedVault(
      locator: locator,
      file: file,
      stored: stored,
      revision: blob,
      source: 'tsm',
      fetchedAt: now,
    );
  }

  @override
  Future<Uint8List> read(String locator) async {
    final vault = _parse(locator);
    final head =
        await _head(vault) ?? (throw TomContainerNotFoundException(locator));
    final blob = '${head['blob']}';
    final held = _held[locator];
    return _realm(
      vault,
      (c, s) =>
          c.fetch(s, blob, held: held?.blob == blob ? held!.stored : null),
    );
  }

  /// The head's blob: the refresh reopens the vault only when it moved.
  @override
  Future<String> revision(String locator) async {
    final head = await _head(_parse(locator));
    if (head == null) throw TomContainerNotFoundException(locator);
    return '${head['blob']}';
  }

  @override
  Future<KdbxFile> decode(
    String locator,
    Uint8List stored,
    Credentials credentials, {
    String? outerKey,
  }) {
    _parse(locator);
    return tomSecretsDecodeStored(
      locator,
      stored,
      credentials,
      outerKey: outerKey,
      slots: slots,
    );
  }

  @override
  Future<Uint8List> encode(String locator, KdbxFile file, {String? outerKey}) {
    _parse(locator);
    return tomSecretsEncodeStored(
      locator,
      file,
      outerKey: outerKey,
      slots: slots,
    );
  }

  /// Writes [file] as the vault's new head over the head held: a
  /// fast-forward. When the head moved (`stale_base`), the new head is
  /// fetched and merged three-way with [file] ([base] the merge base; a
  /// remote older than the base is a rollback) and the write is tried
  /// again, at most [maxAttempts] times (then `denied`, `branch_moving`).
  @override
  Future<TomSecretsCommitted> commit(
    String locator,
    KdbxFile file, {
    required Uint8List base,
    required Credentials credentials,
    String? outerKey,
    Uint8List? stored,
  }) async {
    final vault = _parse(locator);
    _refuseSplit(vault);
    var previous = _held[locator]?.blob ?? _sha(base);
    var bytes = stored ?? await encode(locator, file, outerKey: outerKey);
    var merged = false;
    var conflicts = 0;
    var baseBytes = base;
    for (var attempt = 1; ; attempt++) {
      try {
        final version = tomSecretsVaultVersionOf(file);
        final blob = await _realm(
          vault,
          (c, s) => c.write(
            s,
            vault: vault.path,
            bytes: bytes,
            version: version,
            previousBlob: previous,
          ),
        );
        _held[locator] = _Held(blob, version, bytes);
        await _takeHead(vault, '$version', blob);
        await _cache?.put(
          TomSecretsCachedVault(
            locator: locator,
            bytes: bytes,
            head: blob,
            fetchedAt: _clock().toUtc(),
          ),
        );
        return TomSecretsCommitted(
          opened: TomSecretsOpenedVault(
            locator: locator,
            file: file,
            stored: bytes,
            revision: blob,
            source: 'tsm',
            fetchedAt: _clock().toUtc(),
          ),
          merged: merged,
          conflicts: conflicts,
        );
      } on TomSecretsSaveException catch (e) {
        if (e.reason == 'rolled_back') {
          // The version is not above the head's (a head written outside):
          // raised past it and written again.
          final head = await _head(vault);
          tomSecretsBumpVaultVersion(
            file,
            atLeast: (head == null ? 0 : _versionOf(head)) + 1,
          );
          bytes = await encode(locator, file, outerKey: outerKey);
          continue;
        }
        if (e.reason != 'stale_base') rethrow;
        if (attempt >= maxAttempts) {
          throw TomSecretsSaveException(
            'denied',
            'the vault moved during every attempt; save again',
            reason: 'branch_moving',
          );
        }
        // Another device wrote meanwhile: its head merged in, then written
        // over it.
        final head =
            await _head(vault) ??
            (throw TomContainerNotFoundException(locator));
        final remoteBlob = '${head['blob']}';
        final remote = await _realm(vault, (c, s) => c.fetch(s, remoteBlob));
        final theirs = await decode(
          locator,
          remote,
          credentials,
          outerKey: outerKey,
        );
        final baseFile = await decode(
          locator,
          baseBytes,
          credentials,
          outerKey: outerKey,
        );
        final known = tomSecretsVaultVersionOf(baseFile);
        final found = tomSecretsVaultVersionOf(theirs);
        if (found < known) {
          throw TomSecretsRolledBackException(
            locator,
            known: known,
            found: found,
          );
        }
        final result = tomSecretsMergeVaults(
          base: baseFile,
          ours: file,
          theirs: theirs,
          location: locator,
        );
        merged = true;
        conflicts += result.conflicts.length;
        baseBytes = remote;
        previous = remoteBlob;
        bytes = await encode(locator, file, outerKey: outerKey);
      }
    }
  }

  /// Writes [stored] as it is over the head held, never merged: a head that
  /// moved since is refused (`denied`, `stale_base`).
  @override
  Future<TomSecretsCommitted> rekey(
    String locator,
    KdbxFile file, {
    required Uint8List base,
    required Uint8List stored,
    String? outerKey,
    Map<String, Uint8List> beside = const {},
  }) async {
    final vault = _parse(locator);
    _refuseSplit(vault);
    final previous = _held[locator]?.blob ?? _sha(base);
    final version = tomSecretsVaultVersionOf(file);
    final blob = await _realm(
      vault,
      (c, s) => c.write(
        s,
        vault: vault.path,
        bytes: stored,
        version: version,
        previousBlob: previous,
      ),
    );
    _held[locator] = _Held(blob, version, stored);
    // A shared vault's recipients file goes with its re-keyed save.
    for (final MapEntry(:key, :value) in beside.entries) {
      final current = await readBeside(locator, key);
      await writeBeside(locator, key, value, baseRevision: current?.revision);
    }
    return TomSecretsCommitted(
      opened: TomSecretsOpenedVault(
        locator: locator,
        file: file,
        stored: stored,
        revision: blob,
        source: 'tsm',
        fetchedAt: _clock().toUtc(),
      ),
    );
  }

  /// **[D]** Where the file [name] beside [vault] is kept in its realm:
  /// `<vault path>.beside/<name>`, read and written under the vault's
  /// device list (protocol.md 6.17). [name] is relative to the vault's
  /// folder, as beside a `file:` or `github:` vault.
  static String besidePath(TomSecretsTsmLocator vault, String name) =>
      '${vault.path}.beside/$name';

  static void _checkName(String name) {
    final segments = name.split('/');
    if (name.isEmpty ||
        segments.any((s) => s.isEmpty || s == '.' || s == '..')) {
      throw TomSecretsSaveException(
        'malformed',
        '$name is not a file beside a vault',
        reason: 'path',
      );
    }
  }

  /// **[D]** The file [name] beside the vault, with its revision (its
  /// blob), or null when there is none.
  @override
  Future<({Uint8List bytes, String revision})?> readBeside(
    String locator,
    String name,
  ) async {
    final vault = _parse(locator);
    _checkName(name);
    final path = besidePath(vault, name);
    return _realm(vault, (c, s) async {
      final head = (await c.heads(s, vaults: [path]))[path];
      if (head == null) return null;
      final blob = '${head['blob']}';
      return (bytes: await c.fetch(s, blob), revision: blob);
    });
  }

  /// **[D]** The file [name] beside a vault the primary does not list
  /// (another member's shared vault, protocol.md 6.17), read as this
  /// device, a client admin of its client, on the server whose identity
  /// key [identity] the user compared; null when there is none.
  Future<({Uint8List bytes, String revision})?> readBesideAsAdmin(
    String locator,
    String name,
    Uint8List identity,
  ) async {
    final vault = _parse(locator);
    _checkName(name);
    final path = besidePath(vault, name);
    final me = await admin();
    return _with(vault, identity, me.device, () async => me.key, (c, s) async {
      final head = (await c.heads(s, vaults: [path]))[path];
      if (head == null) return null;
      final blob = '${head['blob']}';
      return (bytes: await c.fetch(s, blob), revision: blob);
    });
  }

  /// **[D]** The files below [folder] beside the vault (its name relative
  /// to the vault's folder, `inbox/<member>/<file>`), with their revisions.
  @override
  Future<Map<String, String>> listBeside(String locator, String folder) async {
    final vault = _parse(locator);
    final prefix = besidePath(vault, '$folder/');
    final base = besidePath(vault, '');
    return _realm(vault, (c, s) async {
      final heads = await c.heads(s);
      return {
        for (final MapEntry(:key, :value) in heads.entries)
          if (key.startsWith(prefix))
            key.substring(base.length): '${value['blob']}',
      };
    });
  }

  /// Removes [paths]: the vault itself when one names its file, the files
  /// beside it otherwise; a file that is gone already is skipped.
  @override
  Future<void> deleteBeside(String locator, List<String> paths) async {
    final vault = _parse(locator);
    if (paths.isEmpty) return;
    for (final p in paths) {
      if (p == vault.fileName) continue;
      _checkName(p);
      final path = besidePath(vault, p);
      await _realm(vault, (c, s) async {
        final head = (await c.heads(s, vaults: [path]))[path];
        if (head == null) return;
        await c.delete(
          s,
          vault: path,
          previousBlob: '${head['blob']}',
          headVersion: _versionOf(head),
        );
      });
    }
    if (!paths.contains(vault.fileName)) return;
    _refuseSplit(vault);
    final head = await _head(vault);
    if (head == null) return;
    await _realm(
      vault,
      (c, s) => c.delete(
        s,
        vault: vault.path,
        previousBlob: '${head['blob']}',
        headVersion: _versionOf(head),
      ),
    );
    _held.remove(locator);
  }

  /// **[D]** Writes the file [name] beside the vault over [baseRevision]
  /// (the blob as read; null: there is none yet), a signed write as for
  /// the vault; a file that moved since is `denied`, `stale_base`.
  /// Answers its new revision.
  @override
  Future<String> writeBeside(
    String locator,
    String name,
    Uint8List bytes, {
    required String? baseRevision,
  }) async {
    final vault = _parse(locator);
    _checkName(name);
    final path = besidePath(vault, name);
    return _realm(vault, (c, s) async {
      final head = (await c.heads(s, vaults: [path]))[path];
      if ('${head?['blob'] ?? ''}' != (baseRevision ?? '')) {
        throw TomSecretsSaveException(
          'denied',
          '$name moved since it was read',
          reason: 'stale_base',
        );
      }
      return c.write(
        s,
        vault: path,
        bytes: bytes,
        version: (head == null ? 0 : _versionOf(head)) + 1,
        previousBlob: baseRevision ?? '',
      );
    });
  }

  /// Moves the vault within tsm servers: written at [to] first, then [from]
  /// removed.
  @override
  Future<TomSecretsOpenedVault> move(
    String from,
    String to,
    KdbxFile file, {
    required Uint8List base,
    required Uint8List stored,
    required Credentials credentials,
    String? outerKey,
  }) async {
    final source = _parse(from);
    final head = await _head(source);
    if (head != null &&
        '${head['blob']}' != (_held[from]?.blob ?? _sha(base))) {
      throw TomSecretsSaveException(
        'denied',
        'the vault moved past the copy held',
        reason: 'stale_base',
      );
    }
    final created = await create(
      to,
      file,
      stored: stored,
      credentials: credentials,
      outerKey: outerKey,
    );
    await deleteBeside(from, [source.fileName]);
    return created;
  }

  /// Creates the vault at [locator]: as this device, a client admin of the
  /// server, the realm made when it is not there yet, the vault written
  /// (`denied`, `target_exists` when one is there), and its device list set
  /// to the realm key the primary keeps for it and this device, both
  /// approvers with write access.
  @override
  Future<TomSecretsOpenedVault> create(
    String locator,
    KdbxFile file, {
    required Uint8List stored,
    required Credentials credentials,
    String? outerKey,
  }) async {
    final vault = _parse(locator);
    final a = await _access(vault);
    final me = await admin();
    final realmKey = await a.key();
    final client = await _client(vault, a.identity);
    Future<T> asAdmin<T>(
      Future<T> Function(
        TomSecretsStoreClient client,
        TomSecretsStoreClientSession session,
      )
      body,
    ) => _with(vault, a.identity, me.device, () async => me.key, body);
    try {
      await asAdmin((c, s) async => s);
    } on TomContainerNotFoundException {
      // The realm is not there yet: made as the client's admin.
      try {
        await client.createRealm(
          client: vault.client,
          realm: vault.realm,
          device: me.device,
          key: me.key,
        );
      } on TomSecretsStoreClientException catch (e) {
        throw _translate(vault, e);
      }
    }
    final existing = await asAdmin(
      (c, s) async => (await c.heads(s, vaults: [vault.path]))[vault.path],
    );
    if (existing != null) {
      throw TomSecretsSaveException(
        'denied',
        'a vault is at $locator already',
        reason: 'target_exists',
      );
    }
    final version = tomSecretsVaultVersionOf(file);
    final blob = await asAdmin(
      (c, s) => c.write(s, vault: vault.path, bytes: stored, version: version),
    );
    await asAdmin(
      (c, s) => c.setDevices(
        s,
        vault: vault.path,
        devices: [
          {
            'device': a.device,
            'role': 'approver',
            'access': 'write',
            'approverKey': realmKey.publicKey.toJson(),
            'approverKeyId': realmKey.keyId,
          },
          {
            'device': me.device,
            'role': 'approver',
            'access': 'write',
            'approverKey': me.key.publicKey.toJson(),
            'approverKeyId': me.key.keyId,
          },
        ],
      ),
    );
    _held[locator] = _Held(blob, version, stored);
    return TomSecretsOpenedVault(
      locator: locator,
      file: file,
      stored: stored,
      revision: blob,
      source: 'tsm',
      fetchedAt: _clock().toUtc(),
    );
  }

  @override
  String? rewrittenHeadOf(String locator) => null;

  @override
  Future<TomSecretsCommitted> resolveRewritten(
    String locator, {
    required bool takeRemote,
  }) => throw StateError('a tsm: vault has no rewritten branch');

  @override
  void drop() {
    _held.clear();
    _sessions.clear();
    _sessionEnds.clear();
    for (final p in _proxies.values) {
      unawaited(p.close());
    }
    _proxies.clear();
  }
}
