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
///   through the primary. A server-mode host whose key file names a `tsm:`
///   vault without a realm key reads it with its slot key instead: a
///   read-only session the server seals to the slot key (protocol.md 6.17
///   step 2, [TomSecretsTsmAccess.slot]); every write of such a vault is
///   refused (`read_only`) before anything is sent.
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
        TomTokenRequiredException,
        TomUnreachableException;
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'vault_set.dart';

/// What opens a `tsm:` vault: the server's pinned [identity] key, and the
/// realm key ([device], [seeds]: Ed25519 then ML-DSA-65, 32 bytes each), or
/// this device's slot key ([slotKey], under [device]: a read-only session).
final class TomSecretsTsmAccess {
  /// The access to one realm.
  const TomSecretsTsmAccess({
    required this.identity,
    required this.device,
    required this.seeds,
    this.mirror,
  }) : slotKey = null;

  /// **[D]** The read-only access of a device listed with its slot key
  /// only (a server-mode host, protocol.md 6.17 step 2): [device] its name
  /// in the device lists, [slotKey] its slot key pair.
  const TomSecretsTsmAccess.slot({
    required this.identity,
    required this.device,
    required Future<TomSecretsSlotKeyPair> Function() this.slotKey,
  }) : seeds = const <int>[],
       mirror = null;

  /// The access an entry of the primary keeps, or null when it keeps none.
  static TomSecretsTsmAccess? of(TomSecretsVaultKeys keys) {
    final access = _from(keys.serverIdentity, keys.realmDevice, keys.realmKey);
    final mirror = keys.mirror;
    if (access == null || mirror == null) return access;
    return TomSecretsTsmAccess(
      identity: access.identity,
      device: access.device,
      seeds: access.seeds,
      mirror: mirror,
    );
  }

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

  /// The realm key's seeds (none for a slot key's access).
  final List<int> seeds;

  /// **[D]** This device's slot key, for a read-only session; null for a
  /// realm key's access.
  final Future<TomSecretsSlotKeyPair> Function()? slotKey;

  /// Whether this access reads only (a slot key's).
  bool get readsOnly => slotKey != null;

  /// **[D]** The vault's mirror on GitHub (a `github:` locator), or null.
  final String? mirror;

  /// The realm key. Throws [TomSecretsSaveException] (`denied`,
  /// `read_only`) for a slot key's access, which has none.
  Future<TomSecretsApproverKey> key() {
    if (readsOnly) {
      throw TomSecretsSaveException(
        'denied',
        'this device reads the realm with its slot key and holds no realm '
            'key',
        reason: 'read_only',
      );
    }
    return TomSecretsApproverKey.fromSeeds(
      seeds.sublist(0, 32),
      seeds.sublist(32),
    );
  }
}

/// The access the primary keeps for [vault], or null.
typedef TomSecretsTsmAccessFor = Future<TomSecretsTsmAccess?> Function(
  TomSecretsTsmLocator vault,
);

/// This device's name and approver key: the client admin that creates a
/// realm and a vault on a server and lists the vault's devices.
typedef TomSecretsTsmAdmin =
    Future<({String device, TomSecretsApproverKey key})> Function();

/// **[D]** The realm accesses this device holds for the server and client of
/// a vault (protocol.md 6.15, 6.19): a realm joined by invitation enrols its
/// own realm key as the client's admin.
typedef TomSecretsTsmClientAdmins = Future<List<TomSecretsTsmAccess>> Function(
  TomSecretsTsmLocator vault,
);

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

/// **[D]** What this device knows of a vault's mirror.
final class _Mirror {
  _Mirror(this.mirror);

  final String mirror;
  String state = 'current';
  int? version;
  String? reason;
  DateTime? at;

  /// A push that failed, tried again at the next refresh.
  Uint8List? pending;
}

/// Opens, reads and writes `tsm:` vaults.
final class TomSecretsTsmOpener implements TomSecretsVaultOpener {
  /// An opener asking [access] for each vault's pinned server key and realm
  /// key and [admin] for the creating device's, keeping the offline cache
  /// under [cacheDirectory] while [useCache] answers true.
  TomSecretsTsmOpener({
    required this.access,
    required this.admin,
    this.clientAdmins,
    this.cacheDirectory,
    bool Function()? useCache,
    this.slots,
    DateTime Function()? clock,
    this._http,
    TomSecretsHeadBook? book,
    this.saveBook,
    this.onSplitView,
    this.onHeadsChanged,
    this.readMirror,
    this.writeMirror,
    this.knownVersion,
    this.reachFor,
  }) : _useCache = useCache ?? _never,
       _clock = clock ?? DateTime.now,
       book = book ?? TomSecretsHeadBook();

  /// **[D]** The address a server whose public URL is the given origin is
  /// reached at, when this device reaches it elsewhere (a VPN, protocol.md
  /// 6.22 R2; an invitation redeemed with an address); null: at its public
  /// URL.
  final Uri? Function(Uri origin)? reachFor;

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

  /// **[D]** Reads a vault's mirror on GitHub (protocol.md 6.17).
  final Future<Uint8List> Function(String mirror)? readMirror;

  /// **[D]** Writes [bytes] (the vault's version [version]) as its mirror:
  /// one commit without history, force-moved onto the branch.
  final Future<void> Function(String mirror, Uint8List bytes, int version)?
  writeMirror;

  /// **[D]** The highest version this device has seen of a vault
  /// (protocol.md 6.8): a mirror older than it is refused.
  final int Function(String locator)? knownVersion;

  final Map<String, _Mirror> _mirrors = {};

  /// The vaults served read-only from their mirror while their server
  /// cannot be reached.
  final Set<String> _onMirror = {};

  /// A vault's mirror file refused (older than this device has seen, or not
  /// newer than the head it verified), by locator: its hash, so the refresh
  /// does not read it again.
  final Map<String, String> _mirrorPassed = {};

  /// A vault of each realm this device reached, to reach the realm again
  /// for gossip.
  final Map<String, TomSecretsTsmLocator> _realmVaults = {};

  static bool _never() => false;

  /// The access source.
  final TomSecretsTsmAccessFor access;

  /// The creating device's approver key.
  final TomSecretsTsmAdmin admin;

  /// **[D]** The other keys this device may be a client admin with: tried in
  /// turn when the server says [admin]'s key is none.
  final TomSecretsTsmClientAdmins? clientAdmins;

  /// Whether [e] says the key used is not a client admin (or not listed).
  static bool _notAdmin(Object e) =>
      e is TomTokenRejectedException ||
      (e is TomSecretsStoreClientException &&
          e.kind == 'denied' &&
          e.reason == 'not_listed');

  /// **[D]** Runs [run] as a client admin of [vault]'s client: this device's
  /// approver key, else each realm key it holds for that server and client
  /// (a realm joined by invitation), the first the server takes.
  Future<T> _asAnyAdmin<T>(
    TomSecretsTsmLocator vault,
    Future<T> Function(String device, TomSecretsApproverKey key) run,
  ) async {
    final others = clientAdmins;
    ({String device, TomSecretsApproverKey key})? me;
    try {
      me = await admin();
    } on Object {
      // A device without an approver key of its own (a phone): only the
      // realm keys it holds.
      if (others == null) rethrow;
    }
    Object? refused;
    if (me != null) {
      try {
        return await run(me.device, me.key);
      } on Object catch (e) {
        if (!_notAdmin(e) || others == null) rethrow;
        refused = e;
      }
    }
    for (final a in await others!(vault)) {
      try {
        return await run(a.device, await a.key());
      } on Object catch (again) {
        if (!_notAdmin(again)) rethrow;
        refused = again;
      }
    }
    throw refused ??
        TomTokenRejectedException(
          vault.text,
          vault.serverAddress,
          'this device holds no client admin key of ${vault.client}',
        );
  }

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
      // [D] Reached at another address than its public URL (a VPN, R2):
      // the challenge is still checked for the public URL.
      final reach = reachFor?.call(vault.address);
      return TomSecretsStoreClient(
        reach ?? vault.address,
        identity,
        origin: reach == null ? null : vault.address,
        http: _http,
      );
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
  /// a session the server ended, or that a migration of the realm made
  /// stale, is opened again once. Store refusals are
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
    body, {
    Future<TomSecretsSlotKeyPair> Function()? slotKey,
  }) async {
    final client = await _client(vault, identity);
    final id =
        '${vault.serverAddress}|${vault.client}|${vault.realm}|$device'
        '${slotKey == null ? '' : '|slot'}';
    for (var attempt = 0; ; attempt++) {
      try {
        var session = _sessions[id];
        final ends = _sessionEnds[id];
        if (session == null || ends == null || _clock().isAfter(ends)) {
          session = slotKey == null
              ? await client.open(
                  client: vault.client,
                  realm: vault.realm,
                  device: device,
                  key: await key(),
                )
              : await _openWithSlot(client, vault, device, slotKey);
          _sessions[id] = session;
          _sessionEnds[id] = _clock().add(sessionLifetime);
        }
        return await body(client, session);
      } on TomSecretsStoreClientException catch (e) {
        // A session the server ended, or one made for the realm before it
        // moved to another storage (a migration starts a new generation of
        // the realm, protocol.md 6.20, and the old sessions find no realm):
        // signed in again once.
        if (attempt == 0 &&
            ((e.kind == 'denied' && e.reason == 'session') ||
                (e.kind == 'not_found' && e.reason == 'realm'))) {
          _sessions.remove(id);
          continue;
        }
        throw _translate(vault, e);
      }
    }
  }

  /// **[D]** Runs [body] with a session of the realm of the `tsm:` vault
  /// [locator] under the vault's own key (as it is read), and, when that
  /// key is no client admin, as this device ([admin]): a pairing lists the
  /// new device in the realm's device lists, a revocation takes it out
  /// (protocol.md 9.8). Store refusals are translated as for a vault.
  Future<T> withRealmSession<T>(
    String locator,
    Future<T> Function(
      TomSecretsStoreClient client,
      TomSecretsStoreClientSession session,
    )
    body, {
    bool asDevice = false,
  }) async {
    final vault = _parse(locator);
    final a = await _access(vault);
    if (!asDevice) return _with(vault, a.identity, a.device, a.key, body);
    final me = await admin();
    return _with(vault, a.identity, me.device, () async => me.key, body);
  }

  /// **[D]** Changes the device list of the `tsm:` vault [locator] to what
  /// [change] makes of it, signed as a client admin (this device's approver
  /// key, else a realm key it holds that is one, protocol.md 6.17), one
  /// version up. Answers whether it wrote: a vault without a device list,
  /// or one [change] leaves as it is, is not written.
  Future<bool> changeDeviceList(
    String locator,
    List<Map<String, Object?>> Function(List<Map<String, Object?>> devices)
    change,
  ) async {
    final vault = _parse(locator);
    final a = await _access(vault);
    return _asAnyAdmin(
      vault,
      (device, key) =>
          _with(vault, a.identity, device, () async => key, (c, s) async {
            final got = await c.deviceLists(s, vault: vault.path);
            Map<String, Object?>? list;
            for (final l in (got['lists'] as List? ?? const [])) {
              if (l is Map && l['vault'] == vault.path) {
                list = l.cast<String, Object?>();
              }
            }
            if (list == null) return false;
            final devices = [
              for (final d in (list['devices'] as List? ?? const []))
                if (d is Map) d.cast<String, Object?>(),
            ];
            final next = change(devices);
            if (jsonEncode(next) == jsonEncode(devices)) return false;
            await c.setDevices(
              s,
              vault: vault.path,
              devices: next,
              version: (int.tryParse('${list['version']}') ?? 0) + 1,
            );
            return true;
          }),
    );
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
    final client = await _client(vault, identity);
    try {
      return await _asAnyAdmin(
        vault,
        (device, key) => body(client, device, key),
      );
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
          slotKey: a.slotKey,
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
    final result = await _realmWith(vault, a, body);
    // [D] The key a shared vault's re-key replaces (protocol.md 6.17).
    if (!a.readsOnly) _accessUsed[vault.text] = a;
    return result;
  }

  /// Runs [body] with a session of [vault]'s realm under the access [a].
  Future<T> _realmWith<T>(
    TomSecretsTsmLocator vault,
    TomSecretsTsmAccess a,
    Future<T> Function(
      TomSecretsStoreClient client,
      TomSecretsStoreClientSession session,
    )
    body,
  ) => _with(vault, a.identity, a.device, a.key, body, slotKey: a.slotKey);

  /// **[D]** The realm key each vault was last read or written with, by
  /// locator: what a shared vault's re-key writes with before it replaces
  /// it on the server.
  final Map<String, TomSecretsTsmAccess> _accessUsed = {};

  /// **[D]** A read-only session from this device's slot key (protocol.md
  /// 6.17 step 2); the key pair is disposed once the token is opened.
  Future<TomSecretsStoreClientSession> _openWithSlot(
    TomSecretsStoreClient client,
    TomSecretsTsmLocator vault,
    String device,
    Future<TomSecretsSlotKeyPair> Function() slotKey,
  ) async {
    final slot = await slotKey();
    try {
      return await client.openWithSlotKey(
        client: vault.client,
        realm: vault.realm,
        device: device,
        slot: slot,
      );
    } finally {
      slot.dispose();
    }
  }

  /// **[D]** Refuses a write to [vault] when this device reads it with its
  /// slot key (a server-mode host): `denied`, reason `read_only`, before
  /// anything is sent.
  Future<void> _refuseIfReadsOnly(TomSecretsTsmLocator vault) async {
    final a = await _access(vault);
    if (!a.readsOnly) return;
    throw TomSecretsSaveException(
      'denied',
      'this server reads ${vault.text} with its slot key: it writes nothing '
          'there. Edit the vault on a machine that approves for it.',
      reason: 'read_only',
    );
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
      // A slot key's session signs nothing: the head log is still checked
      // at every head it reads (protocol.md 6.21).
      if (s.readOnly) return;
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
      return _parallel[TomSecretsTsmLocator.parse(locator)
              .repositoryIdentity] ??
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
      if (e is TomUnreachableException) {
        final fallback = await _fromMirror(
          vault,
          locator,
          credentials,
          outerKey,
          e,
        );
        if (fallback != null) return fallback;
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
    // The server is back: the mirror's copy is left.
    _onMirror.remove(locator);
    _mirrorPassed.remove(locator);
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
  ///
  /// **[D]** While the server cannot be reached, a mirror whose file is
  /// another than the one held answers `mirror:<hash>`, so the refresh
  /// opens the vault again, from the mirror when it is newer (protocol.md
  /// 6.17); a mirror push that failed is tried again once the server
  /// answers.
  @override
  Future<String> revision(String locator) async {
    final vault = _parse(locator);
    final Map<String, Object?>? head;
    try {
      head = await _head(vault);
    } on TomUnreachableException {
      final moved = await _mirrorMoved(vault, locator);
      if (moved != null) return moved;
      rethrow;
    }
    if (head == null) throw TomContainerNotFoundException(locator);
    await _retryMirror(vault, locator);
    return '${head['blob']}';
  }

  // --- the mirror on GitHub (protocol.md 6.17) ------------------------------

  Future<String?> _mirrorOf(TomSecretsTsmLocator vault) async {
    if (readMirror == null && writeMirror == null) return null;
    try {
      return (await access(vault))?.mirror;
    } on Object {
      return null;
    }
  }

  /// A save of a vault served from its mirror waits for its server.
  void _refuseOnMirror(String locator) {
    if (!_onMirror.contains(locator)) return;
    throw TomSecretsSaveException(
      'unavailable',
      'the server of $locator cannot be reached: the vault is served '
          'read-only from its mirror on GitHub; save again once the server '
          'is back',
      reason: 'mirror_read_only',
    );
  }

  /// Pushes [bytes] (version [version]) to [vault]'s mirror; a failure is
  /// kept for the next refresh and never fails the server write.
  Future<void> _pushMirror(
    TomSecretsTsmLocator vault,
    String locator,
    Uint8List bytes,
    int version,
  ) async {
    final mirror = await _mirrorOf(vault);
    final write = writeMirror;
    if (mirror == null || write == null) {
      _mirrors.remove(locator);
      return;
    }
    final m = _mirrors[locator] = _Mirror(mirror)
      ..version = version
      ..pending = bytes;
    try {
      await write(mirror, bytes, version);
      m
        ..state = 'current'
        ..pending = null
        ..reason = null
        ..at = _clock().toUtc();
    } on Object catch (e) {
      m
        ..state = 'pending'
        ..reason = _reasonOf(e);
    }
  }

  /// **[D]** Pushes [bytes] (version [version]) of [locator] to its mirror
  /// now (a mirror just set).
  Future<void> mirrorNow(String locator, Uint8List bytes, int version) =>
      _pushMirror(_parse(locator), locator, bytes, version);

  Future<void> _retryMirror(TomSecretsTsmLocator vault, String locator) async {
    final m = _mirrors[locator];
    final pending = m?.pending;
    if (m == null || pending == null) return;
    await _pushMirror(vault, locator, pending, m.version ?? 0);
  }

  static String _reasonOf(Object e) => switch (e) {
    TomUnreachableException() => 'offline',
    TomTokenRejectedException() ||
    TomTokenRequiredException() => 'token_expired',
    TomSecretsSaveException(:final reason?) => reason,
    _ => e.runtimeType.toString(),
  };

  /// `mirror:<hash>` when [vault]'s mirror holds another file than the one
  /// served now, and was not refused before.
  Future<String?> _mirrorMoved(
    TomSecretsTsmLocator vault,
    String locator,
  ) async {
    final mirror = await _mirrorOf(vault);
    final read = readMirror;
    if (mirror == null || read == null) return null;
    final Uint8List bytes;
    try {
      bytes = await read(mirror);
    } on Object {
      return null;
    }
    final sha = _sha(bytes);
    if (sha == _held[locator]?.blob || sha == _mirrorPassed[locator]) {
      return null;
    }
    return 'mirror:$sha';
  }

  /// The vault served while its server cannot be reached ([offline]): its
  /// mirror's file, read-only, when it is newer than the head this device
  /// verified last; else the copy held. A mirror older than the version
  /// this device has seen is refused (protocol.md 6.8). Null when neither
  /// is there.
  Future<TomSecretsOpenedVault?> _fromMirror(
    TomSecretsTsmLocator vault,
    String locator,
    Credentials credentials,
    String? outerKey,
    TomUnreachableException offline,
  ) async {
    final mirror = await _mirrorOf(vault);
    final read = readMirror;
    if (mirror == null || read == null) return null;
    final m = _mirrors.putIfAbsent(locator, () => _Mirror(mirror));
    final kept = _held[locator];
    Future<TomSecretsOpenedVault?> held() async => kept == null
        ? null
        : TomSecretsOpenedVault(
            locator: locator,
            file: await decode(
              locator,
              kept.stored,
              credentials,
              outerKey: outerKey,
            ),
            stored: kept.stored,
            revision: kept.blob,
            source: 'tsm',
            fetchedAt: _clock().toUtc(),
            offlineReason: offline,
          );
    final Uint8List bytes;
    final KdbxFile file;
    try {
      bytes = await read(mirror);
      file = await decode(locator, bytes, credentials, outerKey: outerKey);
    } on Object catch (e) {
      m
        ..state = 'unreadable'
        ..reason = _reasonOf(e);
      return held();
    }
    final version = tomSecretsVaultVersionOf(file);
    final known = knownVersion?.call(locator) ?? 0;
    final sha = _sha(bytes);
    if (version < known) {
      // An older file than this device has seen: never served.
      _mirrorPassed[locator] = sha;
      m
        ..state = 'refused'
        ..version = version
        ..reason = 'rolled_back';
      return held();
    }
    if (kept != null && version <= kept.version) {
      _mirrorPassed[locator] = sha;
      return held();
    }
    _onMirror.add(locator);
    m
      ..state = 'serving'
      ..version = version
      ..reason = null;
    return TomSecretsOpenedVault(
      locator: locator,
      file: file,
      stored: bytes,
      revision: 'mirror:$sha',
      source: 'mirror',
      fetchedAt: _clock().toUtc(),
      offlineReason: offline,
    );
  }

  /// **[D]** The mirror of each mirrored vault (`status` `stores[].mirror`):
  /// its locator, `state` (`current`, `pending`: a push waits for the next
  /// refresh, `serving`: the vault is served from it read-only,
  /// `refused`: older than this device has seen, `unreadable`), the
  /// version pushed or served, why it failed.
  Map<String, Map<String, Object?>> mirrorReport() => {
    for (final e in _mirrors.entries)
      e.key: {
        'locator': e.value.mirror,
        'state': e.value.state,
        'version': ?e.value.version,
        'reason': ?e.value.reason,
        'at': ?e.value.at?.toIso8601String(),
      },
  };

  /// **[D]** The newest file of [locator]'s mirror and the vault it
  /// decodes to with [credentials] (protocol.md 6.17), for a restore.
  /// Refused (`not_found`, `mirror`) for a vault without a mirror.
  Future<({String mirror, Uint8List bytes, KdbxFile file})> readFromMirror(
    String locator, {
    required Credentials credentials,
    String? outerKey,
  }) async {
    final mirror = (await _access(_parse(locator))).mirror;
    final read = readMirror;
    if (mirror == null || read == null) {
      throw TomSecretsSaveException(
        'not_found',
        '$locator has no mirror',
        reason: 'mirror',
      );
    }
    final bytes = await read(mirror);
    final file = await decode(locator, bytes, credentials, outerKey: outerKey);
    return (mirror: mirror, bytes: bytes, file: file);
  }

  /// **[D]** Forgets what this device holds of [locator]'s server under
  /// the identity key [identity] (a restore from the mirror, protocol.md
  /// 6.17): the realm's head-log book (its old tree heads would read as a
  /// log that shrank, or belong to a server that is gone), the head held,
  /// the mirror's serving state.
  Future<void> forgetServerOf(String locator, Uint8List identity) async {
    final key = _realmKeyOf(_parse(locator), identity);
    book.restart(key);
    _verified.clear();
    _realmVaults.remove(key);
    await _saveBook();
    _held.remove(locator);
    _onMirror.remove(locator);
    _mirrorPassed.remove(locator);
    _mirrors.remove(locator);
  }

  /// **[D]** Restores [locator]'s server from its mirror (protocol.md
  /// 6.17): the mirror's newest file written to the server as a new
  /// version (on a new or emptied server the realm and the vault made
  /// first, as the client's admin), the realm's head log begun again in
  /// this device's book. Refused when the server holds that version or a
  /// newer one (`denied`, `not_newer`).
  Future<TomSecretsOpenedVault> restoreFromMirror(
    String locator, {
    required Credentials credentials,
    String? outerKey,
  }) async {
    final vault = _parse(locator);
    final a = await _access(vault);
    final (:mirror, :bytes, :file) = await readFromMirror(
      locator,
      credentials: credentials,
      outerKey: outerKey,
    );
    final version = tomSecretsVaultVersionOf(file);
    // The old log's tree heads would read as a log that shrank.
    await forgetServerOf(locator, a.identity);
    Map<String, Object?>? head;
    try {
      head = await _head(vault);
    } on TomContainerNotFoundException {
      head = null;
    }
    if (head == null) {
      final opened = await create(
        locator,
        file,
        stored: bytes,
        credentials: credentials,
        outerKey: outerKey,
      );
      _mirrors[locator] = _Mirror(mirror)
        ..state = 'current'
        ..version = version;
      return opened;
    }
    if (_versionOf(head) >= version) {
      throw TomSecretsSaveException(
        'denied',
        'the server holds version ${head['version']} of $locator, the '
            'mirror $version: nothing to restore',
        reason: 'not_newer',
      );
    }
    final blob = await _realm(
      vault,
      (c, s) => c.write(
        s,
        vault: vault.path,
        bytes: bytes,
        version: version,
        previousBlob: '${head!['blob']}',
      ),
    );
    _held[locator] = _Held(blob, version, bytes);
    await _takeHead(vault, '$version', blob);
    _mirrors[locator] = _Mirror(mirror)
      ..state = 'current'
      ..version = version;
    return TomSecretsOpenedVault(
      locator: locator,
      file: file,
      stored: bytes,
      revision: blob,
      source: 'tsm',
      fetchedAt: _clock().toUtc(),
    );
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
    await _refuseIfReadsOnly(vault);
    _refuseSplit(vault);
    _refuseOnMirror(locator);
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
        await _pushMirror(vault, locator, bytes, version);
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
    await _refuseIfReadsOnly(vault);
    _refuseSplit(vault);
    _refuseOnMirror(locator);
    final previous = _held[locator]?.blob ?? _sha(base);
    final version = tomSecretsVaultVersionOf(file);
    // [D] A shared vault whose primary entry names a new key of its own on
    // the server (a member removed, its keys rotated, protocol.md 6.17):
    // written with the key it was read with, then the device list replaces
    // that key by the new one, so the old key is refused from then on.
    final now = await _access(vault);
    final old = _accessUsed[locator];
    final switching =
        old != null &&
        !old.readsOnly &&
        old.device != now.device &&
        now.device.startsWith(tomSecretsSharedRealmDevicePrefix);
    final writer = switching ? old : now;
    final blob = await _realmWith(
      vault,
      writer,
      (c, s) => c.write(
        s,
        vault: vault.path,
        bytes: stored,
        version: version,
        previousBlob: previous,
      ),
    );
    _held[locator] = _Held(blob, version, stored);
    await _pushMirror(vault, locator, stored, version);
    // A shared vault's recipients file goes with its re-keyed save.
    for (final MapEntry(:key, :value) in beside.entries) {
      await _realmWith(vault, writer, (c, s) async {
        final path = besidePath(vault, key);
        final head = (await c.heads(s, vaults: [path]))[path];
        return c.write(
          s,
          vault: path,
          bytes: value,
          version: (head == null ? 0 : _versionOf(head)) + 1,
          previousBlob: '${head?['blob'] ?? ''}',
        );
      });
    }
    if (switching) await _replaceSharedKey(locator, old, now);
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

  /// **[D]** Replaces the shared vault [locator]'s key [old] by [now] in its
  /// device list, as a client admin (protocol.md 6.17): the old key, which a
  /// removed member holds, is refused for the vault and the files beside it
  /// from its next request.
  Future<void> _replaceSharedKey(
    String locator,
    TomSecretsTsmAccess old,
    TomSecretsTsmAccess now,
  ) async {
    final key = await now.key();
    await changeDeviceList(
      locator,
      (devices) => [
        for (final d in devices)
          if (d['device'] != old.device && d['device'] != now.device) d,
        {
          'device': now.device,
          'role': 'approver',
          'access': 'write',
          'approverKey': key.publicKey.toJson(),
          'approverKeyId': key.keyId,
        },
      ],
    );
    _accessUsed[locator] = now;
    _sessions.removeWhere((id, _) => id.endsWith('|${old.device}'));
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
    await _refuseIfReadsOnly(vault);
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
    await _refuseIfReadsOnly(vault);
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
    try {
      await _listDevices(asAdmin, vault, a, realmKey, me);
    } on TomSecretsSaveException catch (e) {
      // A server emptied of its vaults that kept its tenancy (a restore
      // from the mirror, protocol.md 6.17) still holds the vault's device
      // list: kept as it is.
      if (e.reason != 'rolled_back') rethrow;
    }
    _held[locator] = _Held(blob, version, stored);
    await _pushMirror(vault, locator, stored, version);
    return TomSecretsOpenedVault(
      locator: locator,
      file: file,
      stored: stored,
      revision: blob,
      source: 'tsm',
      fetchedAt: _clock().toUtc(),
    );
  }

  /// The first device list of [vault]: its realm key and this device's
  /// approver key, both approvers that write.
  Future<void> _listDevices(
    Future<void> Function(
      Future<void> Function(
        TomSecretsStoreClient client,
        TomSecretsStoreClientSession session,
      )
      body,
    )
    asAdmin,
    TomSecretsTsmLocator vault,
    TomSecretsTsmAccess a,
    TomSecretsApproverKey realmKey,
    ({String device, TomSecretsApproverKey key}) me,
  ) async {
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

/// **[D]** Makes the new realm [realm] of [client] on the tsm server at
/// [address] (its pinned [identity], base64) through [tsm], as the client's
/// admin (protocol.md 6.15, 6.18): the server realm made within the
/// client's policy (`local`, or `github` in [repository] with [token]), an
/// empty primary under [password] written with a signed write, its first
/// device list a new realm key and the admin (approvers that write). Answers
/// the realm's uid, its primary's locator and the record that opens it, kept
/// with the device realm made of it. Throws what [tsm] translates: a
/// refusal of the policy is a `TomSecretsSaveException` `denied`, reason
/// `policy`.
Future<({String uid, String primary, TomSecretsServerRealm record})>
tomSecretsMakeServerRealm(
  TomSecretsTsmOpener tsm, {
  required String address,
  required String client,
  required String identity,
  required String realm,
  required String password,
  String storage = 'local',
  String? repository,
  String? token,
}) async {
  final primary = TomSecretsTsmLocator.parse(
    'tsm:$address/$client/$realm/$tomSecretsRealmPrimaryVault',
  );
  final realmKey = tomSecretsNewRealmKey();
  final file = tomSecretsNewVault(
    Credentials(ProtectedValue.fromString(password)),
    'primary',
  );
  final uid = tomSecretsGiveRealmUid(file);
  final bytes = await tomSecretsSaveVersioned(file);
  final version = tomSecretsVaultVersionOf(file);
  final key = await TomSecretsTsmAccess(
    identity: base64.decode(identity),
    device: realmKey.device,
    seeds: base64.decode(realmKey.seeds),
  ).key();
  await tsm.asClientAdmin(primary.repositoryIdentity, base64.decode(identity), (
    c,
    device,
    admin,
  ) async {
    await c.createRealm(
      client: client,
      realm: realm,
      device: device,
      key: admin,
      storage: storage,
      repository: repository,
      token: token,
    );
    final session = await c.open(
      client: client,
      realm: realm,
      device: device,
      key: admin,
    );
    await c.write(
      session,
      vault: tomSecretsRealmPrimaryVault,
      bytes: bytes,
      version: version,
    );
    await c.setDevices(
      session,
      vault: tomSecretsRealmPrimaryVault,
      devices: [
        {
          'device': realmKey.device,
          'role': 'approver',
          'access': 'write',
          'approverKey': key.publicKey.toJson(),
          'approverKeyId': key.keyId,
        },
        {
          'device': device,
          'role': 'approver',
          'access': 'write',
          'approverKey': admin.publicKey.toJson(),
          'approverKeyId': admin.keyId,
        },
      ],
    );
  });
  return (
    uid: uid,
    primary: primary.text,
    record: TomSecretsServerRealm(
      repository: '$client/$realm',
      address: address,
      client: client,
      realm: realm,
      serverIdentity: identity,
      realmDevice: realmKey.device,
      realmKey: realmKey.seeds,
    ),
  );
}

/// **[D]** The realms and policy of [client] on the tsm server at [address]
/// (its pinned [identity], base64), asked through [tsm] as the client's
/// admin (`store.realms`, protocol.md 6.18): the server's answer, `realms`
/// and `policy`.
Future<Map<String, Object?>> tomSecretsServerRealmListing(
  TomSecretsTsmOpener tsm, {
  required String address,
  required String client,
  required String identity,
}) => tsm.asClientAdmin(
  TomSecretsTsmLocator.parse('tsm:$address/$client/realms/realm')
      .repositoryIdentity,
  base64.decode(identity),
  (c, device, key) => c.adminRequest(
    client: client,
    device: device,
    key: key,
    body: {'op': 'store.realms', 'client': client},
  ),
);
