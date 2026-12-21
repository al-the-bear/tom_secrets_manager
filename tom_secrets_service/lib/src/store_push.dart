// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** This device's subscriptions to the realms of its `tsm:` vaults
/// (protocol.md 6.17): while unlocked, one per realm, as the client admin
/// where this device is one (it is pushed the realm's audit and its
/// alerts), else under the realm key. A pushed change makes the service
/// refresh at once; a lost subscription is opened again with a growing
/// pause (1 s to 60 s), and the normal refresh goes on meanwhile.
///
/// The realm's audit a client admin receives is checked (no gap, nothing
/// reordered or changed, the head signed by the pinned identity key: a gap
/// is filled with `store.audit`), kept in `store-audit/` in the data
/// directory and acknowledged; a batch that does not check raises the
/// alert `audit_broken` and is not acknowledged.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:tom_core_storage/tom_core_storage.dart'
    show TomTokenRejectedException;
import 'package:tom_secrets_core/tom_secrets_core.dart';

/// Opens a subscription to the realm of a vault (`TomSecretsTsmOpener`).
typedef TomSecretsSubscribe =
    Future<({TomSecretsStoreSubscription subscription, Uint8List identity})>
    Function(String locator, {required bool asAdmin});

/// Reads a realm's audit after a record as its client admin.
typedef TomSecretsReadRealmAudit =
    Future<Map<String, Object?>> Function(String locator, int from);

final class _Realm {
  _Realm(this.key, this.locator, this.address, this.client, this.realm);

  final String key;
  String locator;
  final String address;
  final String client;
  final String realm;
  bool active = true;
  bool notAdmin = false;
  bool admin = false;
  String state = 'connecting';
  DateTime? since;
  String? reason;
  TomSecretsStoreSubscription? subscription;
  Uint8List? identity;
  Completer<void>? pause;
  int pushes = 0;
}

/// The subscriptions of this device.
final class TomSecretsStorePushes {
  /// Subscriptions opened by [subscribe]; [onChange] is told of a pushed
  /// change of a realm (its key `<address>/<client>/<realm>`), [onAlert]
  /// of an alert (its `kind` `outside_write`, `revoked`, `audit_broken`,
  /// where: `address`, `server`, `client`, `serverRealm`); the realms'
  /// audit is kept under [directory] (each realm by that key, its `audit`
  /// id).
  TomSecretsStorePushes({
    required this.subscribe,
    required this.readAudit,
    required this.onChange,
    required this.onAlert,
    required this.directory,
    this.onLog,
    DateTime Function()? clock,
    this.maxPause = const Duration(seconds: 60),
  }) : _clock = clock ?? DateTime.now;

  /// Opens a subscription.
  final TomSecretsSubscribe subscribe;

  /// Reads a realm's audit.
  final TomSecretsReadRealmAudit readAudit;

  /// A pushed change of the realm.
  final void Function(String realmKey) onChange;

  /// An alert.
  final void Function(Map<String, Object?> alert) onAlert;

  /// Where the realms' audit is kept (`store-audit/`).
  final String directory;

  /// What is worth a log line.
  final void Function(String event, Map<String, Object?> fields)? onLog;

  /// The longest pause before a subscription is opened again.
  final Duration maxPause;

  final DateTime Function() _clock;
  final Map<String, _Realm> _realms = {};

  /// The realm key of [locator]: `server/client/realm`.
  static String realmKeyOf(TomSecretsTsmLocator l) =>
      '${l.serverAddress}/${l.client}/${l.realm}';

  /// Subscribes to the realms of [locators] (a vault of each is enough)
  /// and ends the subscriptions of realms none of them names.
  void sync(Iterable<String> locators) {
    final wanted = <String, TomSecretsTsmLocator>{};
    for (final l in locators) {
      final parsed = TomSecretsVaultLocator.parse(l);
      if (parsed is TomSecretsTsmLocator) wanted[realmKeyOf(parsed)] = parsed;
    }
    for (final key in _realms.keys.toList()) {
      if (!wanted.containsKey(key)) _stop(_realms.remove(key)!);
    }
    for (final e in wanted.entries) {
      final held = _realms[e.key];
      if (held != null) {
        held.locator = e.value.text;
        continue;
      }
      final r = _Realm(
        e.key,
        e.value.text,
        e.value.serverAddress,
        e.value.client,
        e.value.realm,
      );
      _realms[e.key] = r;
      unawaited(_run(r));
    }
  }

  /// Ends every subscription (the lock).
  Future<void> stopAll() async {
    for (final r in _realms.values) {
      _stop(r);
    }
    _realms.clear();
  }

  void _stop(_Realm r) {
    r.active = false;
    final p = r.pause;
    if (p != null && !p.isCompleted) p.complete();
    unawaited(r.subscription?.close());
  }

  /// The server realm of [r] as the admin messages name it: the server's
  /// address and fingerprint (once known), the client, the realm.
  static Map<String, Object?> _where(_Realm r) => {
    'address': r.address,
    if (r.identity case final id?)
      'server': crypto.sha256.convert(id).toString(),
    'client': r.client,
    'serverRealm': r.realm,
  };

  /// The subscriptions as `status.push` reports them.
  List<Map<String, Object?>> get report => [
    for (final r in _realms.values)
      {
        ..._where(r),
        'state': r.state,
        if (r.admin) 'admin': true,
        if (r.since != null) 'since': r.since!.toUtc().toIso8601String(),
        if (r.reason != null) 'reason': r.reason,
        'pushes': r.pushes,
      },
  ];

  /// Whether the realm [key] has an open subscription.
  bool connected(String key) => _realms[key]?.state == 'connected';

  Future<void> _run(_Realm r) async {
    var pause = const Duration(seconds: 1);
    while (r.active) {
      var revoked = false;
      try {
        final opened = await subscribe(r.locator, asAdmin: !r.notAdmin);
        if (!r.active) {
          await opened.subscription.close();
          return;
        }
        r
          ..subscription = opened.subscription
          ..identity = opened.identity
          ..state = 'connected'
          ..since = _clock()
          ..reason = null;
        pause = const Duration(seconds: 1);
        onLog?.call('store_push_open', {'realm': r.key, 'admin': !r.notAdmin});
        await for (final e in opened.subscription.events) {
          if (e['kind'] == 'revoked') revoked = true;
          await _take(r, e);
          if (!r.active) break;
        }
        final code = opened.subscription.closeCode;
        r.subscription = null;
        if (!r.active) return;
        r
          ..state = revoked ? 'revoked' : 'reconnecting'
          ..reason = code == null ? 'lost' : 'closed $code';
        onLog?.call('store_push_closed', {'realm': r.key, 'code': code});
        // A session that ended is opened again at once.
        if (code == 4401 && !revoked) continue;
      } on TomTokenRejectedException catch (e) {
        if (!r.notAdmin) {
          // This device is no client admin there: under the realm key.
          r.notAdmin = true;
          continue;
        }
        r
          ..state = 'refused'
          ..reason = e.message;
      } on Object catch (e) {
        r
          ..state = 'reconnecting'
          ..reason = e.runtimeType.toString();
      }
      if (!r.active) return;
      final p = r.pause = Completer<void>();
      final timer = Timer(revoked ? maxPause : pause, () {
        if (!p.isCompleted) p.complete();
      });
      await p.future;
      timer.cancel();
      final doubled = pause * 2;
      pause = doubled > maxPause ? maxPause : doubled;
    }
  }

  Future<void> _take(_Realm r, Map<String, Object?> e) async {
    if (e['op'] == 'store.subscribed') {
      r.admin = e['audit'] is Map;
      return;
    }
    if (e['op'] != 'store.push') return;
    r.pushes++;
    switch (e['kind']) {
      case 'head' || 'deleted' || 'devices' || 'admins':
        onChange(r.key);
      case 'revoked':
        onAlert({'kind': 'revoked', ..._where(r)});
      case 'alert':
        onAlert({
          'kind': e['alert'],
          ..._where(r),
          'vault': ?e['vault'],
          'blob': ?e['blob'],
          'seen': ?e['seen'],
        });
      case 'audit':
        await _intake(r, e);
    }
  }

  // --- the realms' audit ---------------------------------------------------

  String _base(String key) {
    final id = crypto.sha256.convert(utf8.encode(key)).toString();
    return '$directory${Platform.pathSeparator}store-audit'
        '${Platform.pathSeparator}${id.substring(0, 24)}';
  }

  Map<String, Object?> _state(String key) {
    final f = File('${_base(key)}.state.json');
    try {
      if (f.existsSync()) {
        return (jsonDecode(f.readAsStringSync()) as Map)
            .cast<String, Object?>();
      }
    } on Object {
      // A state that does not read starts over (the records stay).
    }
    final r = _realms[key];
    return {
      'audit': key,
      if (r != null) ..._where(r),
      'seq': 0,
      'hash': tomSecretsStoreAuditGenesis,
    };
  }

  void _saveState(String key, Map<String, Object?> state) {
    final f = File('${_base(key)}.state.json');
    f.parent.createSync(recursive: true);
    final temp = File('${f.path}.tmp')
      ..writeAsStringSync(jsonEncode(state), flush: true);
    temp.renameSync(f.path);
  }

  Future<void> _intake(_Realm r, Map<String, Object?> e) async {
    final identity = r.identity;
    final sub = r.subscription;
    if (identity == null) return;
    final state = _state(r.key);
    if (state['problem'] != null) return;
    final held = state['seq']! as int;
    var records = [
      for (final x in (e['records'] as List? ?? const []))
        if (x is Map && (x['seq'] as int? ?? 0) > held)
          x.cast<String, Object?>(),
    ]..sort((a, b) => (a['seq']! as int).compareTo(b['seq']! as int));
    var head = (e['auditHead'] as Map?)?.cast<String, Object?>() ?? const {};
    if (records.isEmpty) return;
    if (records.first['seq'] != held + 1) {
      // A gap (a push lost while away): the records since are read.
      try {
        final batch = await readAudit(r.locator, held);
        records = [
          for (final x in (batch['records'] as List? ?? const []))
            if (x is Map) x.cast<String, Object?>(),
        ];
        head = (batch['auditHead'] as Map?)?.cast<String, Object?>() ?? const {};
      } on Object catch (x) {
        onLog?.call('store_audit_gap', {
          'realm': r.key,
          'error': x.runtimeType.toString(),
        });
        return;
      }
    }
    final check = await tomSecretsCheckStoreAudit(
      records: records,
      head: head,
      identity: identity,
      client: r.client,
      realm: r.realm,
      afterSeq: held,
      afterHash: '${state['hash']}',
    );
    if (!check.isValid) {
      state['problem'] = check.problem;
      state['problemSeq'] = check.seq;
      state['problemAt'] = _clock().toUtc().toIso8601String();
      _saveState(r.key, state);
      onAlert({
        'kind': 'audit_broken',
        ..._where(r),
        'problem': check.problem,
        'seq': ?check.seq,
      });
      return;
    }
    if (records.isEmpty) return;
    final file = File('${_base(r.key)}.jsonl');
    file.parent.createSync(recursive: true);
    file.writeAsStringSync(
      records.map((x) => '${jsonEncode(x)}\n').join(),
      mode: FileMode.append,
      flush: true,
    );
    state['seq'] = records.last['seq'];
    state['hash'] = records.last['hash'];
    state['received'] = _clock().toUtc().toIso8601String();
    _saveState(r.key, state);
    sub?.ack(records.last['seq']! as int);
  }

  /// The realms whose audit this device keeps (`audit.stores`): each with
  /// its last record, how many it holds and a problem found.
  List<Map<String, Object?>> auditRealms() {
    final dir = Directory('$directory${Platform.pathSeparator}store-audit');
    if (!dir.existsSync()) return const [];
    return [
      for (final f in dir.listSync().whereType<File>())
        if (f.path.endsWith('.state.json'))
          () {
            final state = (jsonDecode(f.readAsStringSync()) as Map)
                .cast<String, Object?>();
            final key = '${state['audit']}';
            return {
              'audit': key,
              'address': ?state['address'],
              'server': ?state['server'],
              'client': ?state['client'],
              'serverRealm': ?state['serverRealm'],
              'records': state['seq'],
              'received': ?state['received'],
              'problem': ?state['problem'],
              'connected': connected(key),
              'admin': _realms[key]?.admin ?? false,
            };
          }(),
    ];
  }

  /// The records of the realm [key] after [from] (newest last), at most
  /// [limit] of the newest.
  List<Map<String, Object?>> auditQuery(
    String key, {
    int from = 0,
    int limit = 1000,
  }) {
    final file = File('${_base(key)}.jsonl');
    if (!file.existsSync()) return const [];
    final out = <Map<String, Object?>>[];
    for (final line in file.readAsLinesSync()) {
      if (line.isEmpty) continue;
      final r = (jsonDecode(line) as Map).cast<String, Object?>();
      if ((r['seq'] as int? ?? 0) > from) out.add(r);
    }
    return out.length > limit ? out.sublist(out.length - limit) : out;
  }
}
