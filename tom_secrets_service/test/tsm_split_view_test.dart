// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Split-view protection of `tsm:` vaults (protocol.md 6.21) against
/// the real tsm server, `tom_secrets_relay`, started from its checkout on
/// the loopback address (`TSM_RELAY_DIR` names it; `tom_secrets_build/ci.sh
/// :test` sets it, and without it these tests are skipped).
///
/// The service is one device; a second device of the user (a phone) is the
/// store client with the realm key, whose gossip reaches the service as the
/// approval link hands it over (`storeHeads`). A forked server is a second
/// server started from a copy of the first one's storage: the same
/// identity key, clients and realms, then each device served its own
/// writes. Checked: an honest server raises nothing; a fork is found by the
/// gossiped heads and by the tree heads' consistency proof; a server that
/// rewrote its log is found by the consistency proof at the next fetch;
/// writes stop and reads go on; resolving keeps one head and writes it
/// over every other. Demo data only.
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
  late TomSecretsService service;

  setUp(() async {
    if (tsmRelayDir == null) return;
    relay = await TsmRelay.start();
    identity = await relay.identity();
    demo = await Demo.create();
    service = await demo.start(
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

  /// Saves an edit of the token through the service; answers the reply.
  Future<Map<String, Object?>> save(String value) async {
    final held = await admin.request('vaultFile', {'store': 'tsmteam'});
    final file = await KdbxFormat().read(
      base64.decode(held['bytes']! as String),
      Credentials(ProtectedValue.fromString(_vaultPassword)),
    );
    file.body.rootGroup
        .getAllEntries()
        .firstWhere((e) => e.label == 'Token')
        .setString(KdbxKeyCommon.PASSWORD, ProtectedValue.fromString(value));
    return admin.request('save', {
      'store': 'tsmteam',
      'bytes': base64.encode(await file.save()),
      'baseRevision': held['revision'],
    });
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

  /// The phone's gossip as the approval link hands it to the service.
  Future<void> gossip(
    TomSecretsStoreClient store,
    TomSecretsStoreClientSession session, {
    List<Map<String, Object?>> heads = const [],
  }) async {
    await store.heads(session);
    await service.storeHeadsTake('phone', {
      'op': 'storeHeads',
      'realm': 'default',
      'sth': store.lastTreeHead,
      'heads': heads,
    });
  }

  Future<List<Map>> splitViews() async =>
      ((await admin.request('status'))['splitViews'] as List? ?? const [])
          .cast<Map>();

  Future<void> expectWritesStopped() async {
    try {
      await save('after-the-split');
      fail('a save went through a split view');
    } on TomSecretsAdminException catch (e) {
      expect(e.details['reason'], 'split_view', reason: '$e');
    }
  }

  test('an honest server raises nothing: every head is logged and its '
      'proofs hold', () async {
    if (tsmRelayDir == null) markTestSkipped('TSM_RELAY_DIR is not set');
    if (tsmRelayDir == null) return;
    await create();
    expect((await save('tsm-value-2'))['op'], 'ok');
    final (store, session) = await phoneOn(relay);
    final written = await phoneWrite(store, session, 'tsm-value-3');
    final head = await store.signHead(
      session,
      vault: 'team.kdbx',
      version: '${written.version}',
      blob: written.blob,
    );
    await store.putHeads(session, [head]);
    await gossip(store, session, heads: [head]);
    await admin.request('reload');
    expect(await get('tsmteam/Svc/Token'), 'tsm-value-3');
    expect((await save('tsm-value-4'))['op'], 'ok');
    await admin.request('reload');
    await gossip(store, session);
    expect(await splitViews(), isEmpty);
    expect(events.where((e) => e['op'] == 'split_view'), isEmpty);
    // The service's writes and its signed heads are in the log.
    final sth = store.lastTreeHead!;
    expect(sth['size']! as int, greaterThanOrEqualTo(5));
    expect(
      await tomSecretsTreeHeadSignedBy(sth, identity, client: client),
      isTrue,
    );
    final book = File('${demo.dir}/data/store-heads.json');
    expect(book.existsSync(), isTrue);
  });

  test('a forked server is found by the gossiped heads: writes stop, reads '
      'go on, resolving keeps one head', () async {
    if (tsmRelayDir == null) return;
    await create();
    final fork = await relay.fork();
    addTearDown(fork.stop);
    // The first server takes the service's write, the forked one the
    // phone's at the same version: one version, two blobs.
    final saved = await save('service-on-the-server');
    expect(saved['op'], 'ok', reason: '$saved');
    final ours = '${saved['revision']}';
    final (server, mine) = await phoneOn(relay);
    final version = int.parse(
      '${(await server.heads(mine))['team.kdbx']!['version']}',
    );
    final (forked, phone) = await phoneOn(fork);
    final theirs = await phoneWrite(
      forked,
      phone,
      'phone-on-the-fork',
      version: version,
    );
    expect(theirs.version, version);
    final head = await forked.signHead(
      phone,
      vault: 'team.kdbx',
      version: '${theirs.version}',
      blob: theirs.blob,
    );
    await gossip(forked, phone, heads: [head]);
    // The heads conflict, and the fork's tree head is no extension of the
    // log the service verified: the vault's split view and the realm's.
    final views = await splitViews();
    expect(views.map((v) => v['vault']), unorderedEquals(['team.kdbx', '*']));
    final split = views.firstWhere((v) => v['vault'] == 'team.kdbx');
    expect(split['reason'], 'fork');
    expect(split['store'], 'tsmteam');
    expect(split['held'], ours);
    final blobs = {for (final h in split['heads'] as List) (h as Map)['blob']};
    expect(blobs, containsAll([ours, theirs.blob]));
    expect(
      events.where((e) => e['op'] == 'split_view' && e['vault'] == 'team.kdbx'),
      isNotEmpty,
    );
    await expectWritesStopped();
    // Reads go on from the last version verified.
    expect(await get('tsmteam/Svc/Token'), 'service-on-the-server');
    await admin.request('reload');
    expect(await get('tsmteam/Svc/Token'), 'service-on-the-server');
    await expectWritesStopped();
    // The audit records it.
    final audit = await admin.request('audit.query', {
      'from': DateTime.now()
          .toUtc()
          .subtract(const Duration(hours: 1))
          .toIso8601String(),
      'to': DateTime.now()
          .toUtc()
          .add(const Duration(hours: 1))
          .toIso8601String(),
    });
    expect(
      (audit['records']! as List).cast<Map>().map((r) => r['outcome']),
      contains('split_view'),
    );
    // Keeping the server's head: the split view ends and writes go on.
    final resolved = await admin.request('splitView.resolve', {
      'store': 'tsmteam',
      'keep': ours,
    });
    expect(resolved['op'], 'ok', reason: '$resolved');
    expect(await splitViews(), isEmpty);
    expect((await save('after-the-resolve'))['op'], 'ok');
    expect(await get('tsmteam/Svc/Token'), 'after-the-resolve');
  });

  test(
    'a forked server is found by the tree heads\' consistency proof',
    () async {
      if (tsmRelayDir == null) return;
      await create();
      final fork = await relay.fork();
      addTearDown(fork.stop);
      final (forked, phone) = await phoneOn(fork);
      await phoneWrite(forked, phone, 'phone-on-the-fork');
      expect((await save('service-on-the-server'))['op'], 'ok');
      // Only the fork's tree head, no head: its log is no extension of the
      // one the service verified.
      await gossip(forked, phone);
      final split = (await splitViews()).single;
      expect(split['vault'], '*');
      expect(split['reason'], 'inconsistent');
      expect(split['stores'], ['tsmteam']);
      await expectWritesStopped();
      expect(await get('tsmteam/Svc/Token'), 'service-on-the-server');
      // Keeping this device's copy ends the realm's split view.
      final resolved = await admin.request('splitView.resolve', {
        'store': 'tsmteam',
      });
      expect(resolved['op'], 'ok', reason: '$resolved');
      expect(await splitViews(), isEmpty);
      expect((await save('after-the-resolve'))['op'], 'ok');
      expect(await get('tsmteam/Svc/Token'), 'after-the-resolve');
    },
  );

  test('a server that rewrote its log is found by the consistency proof at '
      'the next fetch', () async {
    if (tsmRelayDir == null) return;
    await create();
    expect((await save('tsm-value-2'))['op'], 'ok');
    // Stopped, the first leaf of the realm's log replaced, started again.
    relay = await relay.restart(
      whileStopped: (data) {
        final log = File('${data.path}/store/logs/$client/main.json');
        final json = jsonDecode(log.readAsStringSync()) as Map;
        final leaves = [...json['leaves'] as List];
        leaves[0] = '00' * 32;
        log.writeAsStringSync(jsonEncode({...json, 'leaves': leaves}));
      },
    );
    // The log grows past the rewrite: the tree the service verified is no
    // prefix of it.
    final (store, session) = await phoneOn(relay);
    await phoneWrite(store, session, 'phone-after-the-rewrite');
    await admin.request('reload');
    final split = (await splitViews()).single;
    expect(split['vault'], '*');
    expect(split['reason'], 'inconsistent');
    await expectWritesStopped();
    expect(await get('tsmteam/Svc/Token'), 'tsm-value-2');
  });
}
