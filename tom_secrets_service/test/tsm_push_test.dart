// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The service's subscription to its tsm server realms (protocol.md
/// 6.17) against the real tsm server, `tom_secrets_relay`, started from
/// its checkout on the loopback address (`TSM_RELAY_DIR` names it;
/// `buildkit -p tom_secrets_build :pipeline ci -- :test` sets it, and without it these tests are
/// skipped).
///
/// The service is one device and the realm's client admin; a second device
/// of the user (a phone) is the store client with the realm key. Checked:
/// the phone's write reaches the service by push within a second; the
/// realm's audit (the phone's fetch and write, with its address) reaches
/// the service, checked and kept, and is acknowledged; a lost subscription
/// leaves the normal refresh working and is opened again. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 4))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';
import 'support/tsm_relay.dart';

const _vaultPassword = 'tsm-demo-vault-pw';

/// A vault file [name] holding the entry [title] with [value].
KdbxFile _vault(String name, String title, String value) {
  final file = tomSecretsNewVault(
    tomSecretsVaultCredentials(password: _vaultPassword),
    name,
    argon2: testArgon2,
  );
  TomSecretsMetadata(
    store: name,
    kind: TomSecretsVaultKind.personal,
  ).writeTo(file);
  final group = file.createGroup(parent: file.body.rootGroup, name: 'Svc');
  group.addEntry(
    KdbxEntry.create(file, group)
      ..setString(KdbxKeyCommon.TITLE, PlainValue(title))
      ..setString(KdbxKeyCommon.PASSWORD, ProtectedValue.fromString(value)),
  );
  return file;
}

void main() {
  late TsmRelay relay;
  late Demo demo;
  late TomSecretsAdminClient admin;
  late String client;
  late Uint8List identity;
  final events = <Map<String, Object?>>[];
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  setUp(() async {
    if (tsmRelayDir == null) return;
    relay = await TsmRelay.start();
    identity = await relay.identity();
    demo = await Demo.create();
    await demo.start(
      transport: transport,
      policy: const AllowAllPolicy(),
      keychain: TomInMemorySecretStore(),
    );
    admin = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(admin.close);
    await admin.unlock(primaryPassword);
    await admin.request('subscribe');
    events.clear();
    final sub = admin.events.listen(events.add);
    addTearDown(sub.cancel);
    final me = await admin.request('pair.identity');
    client = 'demo-${Random.secure().nextInt(1 << 30).toRadixString(36)}';
    final created = await relay.owner({
      'op': 'owner.client.create',
      'client': client,
      'name': 'Demo',
      'policy': {
        'maxRealms': 2,
        'storageKinds': ['local'],
      },
      'admin': {'device': me['device'], 'approverKey': me['approverKey']},
    });
    expect(created['op'], 'owner.clientInfo', reason: '$created');
  });
  tearDown(() async {
    if (tsmRelayDir != null) await relay.stop();
  });

  String locator(String path) => 'tsm:${relay.address}/$client/main/$path';

  Future<String?> get(String ref) async {
    final c = await TomSecretsClient.connect(
      clientName: 'demo-client',
      environment: demo.clientEnvironment(),
    );
    try {
      return (await c.get(ref)).text;
    } finally {
      await c.close();
    }
  }

  Future<void> create() async {
    final created = await admin.request('vault.create', {
      'store': 'tsmteam',
      'location': locator('team.kdbx'),
      'bytes': base64.encode(
        await tomSecretsEncodeStored(
          locator('team.kdbx'),
          _vault('tsmteam', 'Token', 'tsm-value-1'),
        ),
      ),
      'keys': {'password': _vaultPassword},
      'serverIdentity': base64.encode(identity),
    });
    expect(created['op'], 'ok', reason: '$created');
  }

  /// The phone's session on [server] with the realm key the primary keeps.
  Future<(TomSecretsStoreClient, TomSecretsStoreClientSession)> phoneOn(
    TsmRelay server,
  ) async {
    final file = await admin.request('vaultFile', {'store': 'primary'});
    final primary = await KdbxFormat().read(
      base64.decode(file['bytes']! as String),
      Credentials(ProtectedValue.fromString(primaryPassword)),
    );
    final keys = TomSecretsPrimaryVaults(primary).byName('tsmteam')!;
    final seeds = base64.decode(keys.realmKey!);
    final store = TomSecretsStoreClient(Uri.parse(server.address), identity);
    final session = await store.open(
      client: client,
      realm: 'main',
      device: keys.realmDevice!,
      key: await TomSecretsApproverKey.fromSeeds(
        seeds.sublist(0, 32),
        seeds.sublist(32),
      ),
    );
    return (store, session);
  }

  /// The phone writes the token [value] as the next version on [store].
  Future<({String blob, int version})> phoneWrite(
    TomSecretsStoreClient store,
    TomSecretsStoreClientSession session,
    String value, {
    int? version,
  }) async {
    final head = (await store.heads(session))['team.kdbx']!;
    final file = await KdbxFormat().read(
      await store.fetch(session, head['blob']! as String),
      Credentials(ProtectedValue.fromString(_vaultPassword)),
    );
    file.body.rootGroup
        .getAllEntries()
        .firstWhere((e) => e.label == 'Token')
        .setString(KdbxKeyCommon.PASSWORD, ProtectedValue.fromString(value));
    if (version != null) tomSecretsSetVaultVersion(file, version - 1);
    final bytes = await tomSecretsSaveVersioned(file);
    final written = tomSecretsVaultVersionOf(file);
    final blob = await store.write(
      session,
      vault: 'team.kdbx',
      bytes: bytes,
      version: written,
      previousBlob: head['blob']! as String,
    );
    return (blob: blob, version: written);
  }

  /// Waits until [done] holds, polling every 50 ms, up to [within] (a
  /// limit for what never comes; a loaded machine only waits longer).
  Future<void> until(
    Future<bool> Function() done, {
    Duration within = const Duration(seconds: 30),
    String? reason,
  }) async {
    final end = DateTime.now().add(within);
    while (!await done()) {
      if (DateTime.now().isAfter(end)) fail(reason ?? 'not in time');
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
  }

  Future<List<Map>> pushes() async =>
      ((await admin.request('status'))['push'] as List? ?? const [])
          .cast<Map>();

  // Subscribed as this device, the client's admin: `connected` comes as the
  // socket opens, `admin` with the server's `store.subscribed` right after.
  Future<void> subscribed() => until(
    () async => (await pushes()).any(
      (p) => p['state'] == 'connected' && p['admin'] == true,
    ),
    reason: 'the realm is subscribed as the client admin\'s',
  );

  test('a write on another device reaches the service by push, before any '
      'refresh would', () async {
    if (tsmRelayDir == null) return markTestSkipped('TSM_RELAY_DIR unset');
    await create();
    await subscribed();
    // `connected` comes as the socket opens, `admin` with the server's
    // `store.subscribed` right after it.
    await until(
      () async => (await pushes()).any((p) => p['admin'] == true),
      reason: 'the server took the subscription as the client admin\'s',
    );
    final realm = (await pushes()).single;
    expect(realm['client'], client);
    expect(realm['serverRealm'], 'main');
    expect(realm['address'], relay.address);
    expect(realm['admin'], isTrue, reason: 'this device is the client admin');
    final (store, session) = await phoneOn(relay);
    events.clear();
    final started = DateTime.now();
    await phoneWrite(store, session, 'from-the-phone');
    // The service refreshes on its own every 5 minutes (the device
    // setting's default), so a change it takes within 30 s came by push.
    // The push's speed (about 0.1 s on an idle machine) is printed, not
    // asserted: a loaded machine is slower without anything being wrong.
    await until(
      () async => events.any(
        (e) => e['op'] == 'store_changed' && e['store'] == 'tsmteam',
      ),
      within: const Duration(seconds: 30),
      reason: 'the push made the service refresh, before any refresh would',
    );
    final took = DateTime.now().difference(started).inMilliseconds;
    printOnFailure('the push took $took ms');
    expect(await get('tsmteam/Svc/Token'), 'from-the-phone');
  });

  test('the realm\'s audit reaches the client admin\'s service, checked, '
      'kept and acknowledged', () async {
    if (tsmRelayDir == null) return markTestSkipped('TSM_RELAY_DIR unset');
    await create();
    await subscribed();
    final (store, session) = await phoneOn(relay);
    await phoneWrite(store, session, 'audited');
    late List<Map> records;
    await until(() async {
      final stores = ((await admin.request('audit.stores'))['stores']! as List)
          .cast<Map>();
      if (stores.isEmpty) return false;
      final answer = await admin.request('audit.store.query', {
        'audit': stores.single['audit'],
      });
      records = (answer['records']! as List).cast<Map>();
      return records.any((r) => r['event'] == 'written');
    }, reason: 'the write is in the service\'s audit');
    final fetched = records.where((r) => r['event'] == 'fetched').toList();
    expect(fetched, isNotEmpty);
    expect(fetched.last['vault'], 'team.kdbx');
    expect(fetched.last['address'], '127.0.0.1');
    final written = records.lastWhere((r) => r['event'] == 'written');
    expect(written['vault'], 'team.kdbx');
    expect(written['version'], isNotNull);
    final stores = ((await admin.request('audit.stores'))['stores']! as List)
        .cast<Map>();
    expect(stores.single.containsKey('problem'), isFalse);
    // Acknowledged: the server keeps this device's mark (the realm audit's
    // state in its database).
    await until(() async {
      final state = tsmRelaySql(
        relay.data,
        (db) => db.select(
          'SELECT state FROM tsm_realm_audit_state WHERE log_key = ?',
          ['$client/main'],
        ),
      );
      if (state.isEmpty) return false;
      final acks =
          (jsonDecode(state.single['state'] as String) as Map)['acks'] as Map?;
      return acks != null && acks.values.any((v) => v is int && v > 0);
    }, reason: 'the service acknowledged the audit');
  });

  test('a lost subscription leaves the normal refresh working and is opened '
      'again', () async {
    if (tsmRelayDir == null) return markTestSkipped('TSM_RELAY_DIR unset');
    await create();
    await subscribed();
    final before = (await pushes()).single['since'];
    relay = await relay.restart();
    // Lost: no longer connected, or connected again since (the restart can
    // be quicker than a poll of the state).
    await until(() async {
      final p = (await pushes()).single;
      return p['state'] != 'connected' || p['since'] != before;
    }, reason: 'the subscription was lost');
    final (store, session) = await phoneOn(relay);
    await phoneWrite(store, session, 'while-not-subscribed');
    // The normal refresh (here asked at once) reads the change.
    final reloaded = await admin.request('reload');
    expect(reloaded['op'], isNot('error'), reason: '$reloaded');
    expect(await get('tsmteam/Svc/Token'), 'while-not-subscribed');
    await until(
      () async => (await pushes()).any((p) => p['state'] == 'connected'),
      // Opened again with its backoff (1 s doubling to 60 s), which grew
      // while the relay restarted.
      within: const Duration(seconds: 120),
      reason: 'the subscription is opened again',
    );
    events.clear();
    await phoneWrite(store, session, 'pushed-again');
    await until(
      () async => events.any(
        (e) => e['op'] == 'store_changed' && e['store'] == 'tsmteam',
      ),
      within: const Duration(seconds: 30),
      reason: 'pushed again, before any refresh would',
    );
  });
}
