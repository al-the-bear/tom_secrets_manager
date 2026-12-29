// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Shared vaults on a tsm server (protocol.md 6.4, 6.17) against
/// the real server, `tom_secrets_relay`, started from its checkout
/// (`TSM_RELAY_DIR`; without it these tests are skipped). A shared vault is
/// shared within one client of the server: its own key there (never the
/// realm key of the user's other vaults) travels in its recipients file,
/// kept beside it at `<vault>.beside/`, under the vault's device list. The
/// vault is created with its recipients file, the file read by store and
/// (as another member, a client admin) by location, the vault added again
/// from it, shares put into, listed, read and deleted from its inbox, a
/// member removed with a re-keyed save writing both, and the vault moved
/// to `github:` (a fake GitHub) and back with its recipients file and
/// inbox. Demo data only.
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
import 'package:tom_github_api/testing.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';
import 'support/tsm_relay.dart';

const _repo = 'al-the-bear/demo-tsm-shared';

void main() {
  late TsmRelay relay;
  late Demo demo;
  late FakeGitHubServer github;
  late TomSecretsAdminClient admin;
  late String client;
  late Uint8List identity;
  late TomSecretsMemberKey alice, bob;
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  setUpAll(() async {
    if (tsmRelayDir == null) return;
    relay = await TsmRelay.start();
    identity = await relay.identity();
    alice = await TomSecretsMemberKey.generate();
    bob = await TomSecretsMemberKey.generate();
  });
  tearDownAll(() async {
    if (tsmRelayDir != null) await relay.stop();
  });

  String locator(String path) => 'tsm:${relay.address}/$client/main/$path';

  setUp(() async {
    if (tsmRelayDir == null) return;
    github = FakeGitHubServer()..repo(_repo);
    demo = await Demo.create();
    await demo.start(
      transport: transport,
      policy: const AllowAllPolicy(),
      keychain: TomInMemorySecretStore(),
      githubClient: github.client,
    );
    admin = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(admin.close);
    await admin.unlock(primaryPassword);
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

  /// The shared vault `tsmshared` for Alice and Bob on the server, its own key
  /// there in its recipients file; answers its keys.
  Future<TomSecretsSharedVaultKeys> createShared(String at) async {
    final keys = TomSecretsSharedVaultKeys.generate(
      'tsmshared',
      members: [
        (name: 'Alice', recipient: alice.recipient),
        (name: 'Bob', recipient: bob.recipient),
      ],
      server: tomSecretsNewSharedVaultServer(base64.encode(identity)),
    );
    final file = tomSecretsNewSharedVault(
      'tsmshared',
      keys,
      argon2: testArgon2,
    );
    final group = file.createGroup(parent: file.body.rootGroup, name: 'Svc');
    group.addEntry(
      KdbxEntry.create(file, group)
        ..setString(KdbxKeyCommon.TITLE, PlainValue('Token'))
        ..setString(
          KdbxKeyCommon.PASSWORD,
          ProtectedValue.fromString('shared-value-1'),
        ),
    );
    final answer = await admin.request('vault.create', {
      'store': 'tsmshared',
      'location': locator(at),
      'bytes': base64.encode(await tomSecretsEncodeStored(locator(at), file)),
      'keys': {'keyFile': base64.encode(keys.keyFile)},
      'recipients': base64.encode(await tomSecretsWriteRecipientsFile(keys)),
      'serverIdentity': base64.encode(identity),
      'sharedKey': {'device': keys.server!.device, 'seeds': keys.server!.seeds},
    });
    expect(answer['op'], 'ok', reason: '$answer');
    return keys;
  }

  Future<TomSecretsSharedVaultKeys> recipients(
    Map<String, Object?> request,
    TomSecretsMemberKey as,
  ) async {
    final answer = await admin.request('vault.recipients', request);
    return tomSecretsReadRecipientsFile(
      base64.decode(answer['bytes']! as String),
      as,
    );
  }

  /// A store session of the shared vault's own key, as a member holds it.
  Future<(TomSecretsStoreClient, TomSecretsStoreClientSession)> asMember(
    TomSecretsSharedVaultServer server,
  ) async {
    final store = TomSecretsStoreClient(Uri.parse(relay.address), identity);
    final seeds = base64.decode(server.seeds);
    final session = await store.open(
      client: client,
      realm: 'main',
      device: server.device,
      key: await TomSecretsApproverKey.fromSeeds(
        seeds.sublist(0, 32),
        seeds.sublist(32),
      ),
    );
    return (store, session);
  }

  test('a shared vault is created on the server with its recipients file; '
      'another member reads it as a client admin and adds the vault from '
      'it', () async {
    if (tsmRelayDir == null) markTestSkipped('TSM_RELAY_DIR is not set');
    if (tsmRelayDir == null) return;
    final keys = await createShared('shared/team.kdbx');
    expect(await get('tsmshared/Svc/Token'), 'shared-value-1');
    final read = await recipients({'store': 'tsmshared'}, bob);
    expect(read.server, keys.server);
    expect(read.keyFile, keys.keyFile);
    // The recipients file lies beside the vault, under its device list.
    final (store, session) = await asMember(keys.server!);
    final heads = await store.heads(session);
    expect(heads.keys, {
      'shared/team.kdbx',
      'shared/team.kdbx.beside/team.keys.age',
    });
    // The user's realm key is not the vault's own key.
    final primary = await admin.request('vaultFile', {'store': 'primary'});
    final entries = TomSecretsPrimaryVaults(
      await KdbxFormat().read(
        base64.decode(primary['bytes']! as String),
        Credentials(ProtectedValue.fromString(primaryPassword)),
      ),
    );
    expect(entries.byName('tsmshared')!.realmDevice, keys.server!.device);

    // Removed here with its file kept: read by location as a client admin
    // of the server (the key compared), then added from its keys.
    expect(
      (await admin.request('vault.remove', {'store': 'tsmshared'}))['op'],
      'vaultRemoved',
    );
    try {
      await admin.request('vault.recipients', {
        'location': locator('shared/team.kdbx'),
      });
      fail('read without the server key compared');
    } on TomSecretsAdminException catch (e) {
      expect(e.details['reason'], 'serverIdentity');
    }
    final byLocation = await recipients({
      'location': locator('shared/team.kdbx'),
      'serverIdentity': base64.encode(identity),
    }, bob);
    expect(byLocation.server, keys.server);
    final added = await admin.request('vault.add', {
      'store': 'tsmshared',
      'location': locator('shared/team.kdbx'),
      'keys': {'keyFile': base64.encode(byLocation.keyFile)},
      'serverIdentity': byLocation.server!.identity,
      'sharedKey': {
        'device': byLocation.server!.device,
        'seeds': byLocation.server!.seeds,
      },
    });
    expect(added['op'], 'ok', reason: '$added');
    expect(await get('tsmshared/Svc/Token'), 'shared-value-1');
  });

  test('shares go through the inbox beside it; a removed member re-keys the '
      'vault and its recipients file together', () async {
    if (tsmRelayDir == null) return;
    final keys = await createShared('team.kdbx');
    final bobId = bob.recipient.fingerprint;
    final put = await admin.request('inbox.put', {
      'store': 'tsmshared',
      'members': [bobId],
      'bytes': base64.encode(utf8.encode('demo share package')),
    });
    final name = put['name']! as String;
    final list = await admin.request('inbox.list', {'store': 'tsmshared'});
    expect((list['files'] as List).cast<Map>().single['name'], name);
    final one = await admin.request('inbox.read', {
      'store': 'tsmshared',
      'member': bobId,
      'name': name,
    });
    expect(
      utf8.decode(base64.decode(one['bytes']! as String)),
      'demo share package',
    );
    await admin.request('inbox.delete', {
      'store': 'tsmshared',
      'files': [
        {'member': bobId, 'name': name},
      ],
    });
    expect(
      ((await admin.request('inbox.list', {'store': 'tsmshared'}))['files']
              as List)
          .isEmpty,
      isTrue,
    );

    // Bob removed: new keys, the vault saved under them with the
    // recipients file for Alice alone, written with it.
    final next = keys.withoutMember(bob.recipient);
    // As the app does it: the new keys listed in the primary first.
    final primaryHeld = await admin.request('vaultFile', {'store': 'primary'});
    final primary = await KdbxFormat().read(
      base64.decode(primaryHeld['bytes']! as String),
      Credentials(ProtectedValue.fromString(primaryPassword)),
    );
    final vaults = TomSecretsPrimaryVaults(primary);
    final listed = vaults.byName('tsmshared')!;
    vaults.put(
      TomSecretsVaultKeys(
        name: listed.name,
        locator: listed.locator,
        keyFile: Uint8List.fromList(next.keyFile),
        serverIdentity: listed.serverIdentity,
        // Its new key on the server, which replaces the old one as the
        // vault is saved.
        realmDevice: next.server!.device,
        realmKey: next.server!.seeds,
      ),
    );
    final primarySaved = await admin.request('save', {
      'store': 'primary',
      'bytes': base64.encode(await primary.save()),
      'baseRevision': primaryHeld['revision'],
    });
    expect(primarySaved['op'], 'ok', reason: '$primarySaved');
    final held = await admin.request('vaultFile', {'store': 'tsmshared'});
    final file = await KdbxFormat().read(
      base64.decode(held['bytes']! as String),
      keys.credentials,
    );
    file.credentials = next.credentials;
    final saved = await admin.request('save', {
      'store': 'tsmshared',
      'bytes': base64.encode(await tomSecretsSaveVersioned(file)),
      'baseRevision': held['revision'],
      'recipients': base64.encode(await tomSecretsWriteRecipientsFile(next)),
    });
    expect(saved['op'], 'ok', reason: '$saved');
    expect(await get('tsmshared/Svc/Token'), 'shared-value-1');
    final now = await recipients({'store': 'tsmshared'}, alice);
    expect(now.keyFile, next.keyFile);
    expect(now.server, next.server, reason: 'a new key of its own there');
    expect(now.server!.device, isNot(keys.server!.device));
    await expectLater(
      recipients({'store': 'tsmshared'}, bob),
      throwsA(isA<TomSecretsSharedVaultException>()),
    );
    // Bob's old key on the server is refused for the vault and the files
    // beside it; the new key reads both.
    await expectLater(
      asMember(keys.server!),
      throwsA(
        isA<TomSecretsStoreClientException>().having(
          (e) => e.reason,
          'reason',
          'not_listed',
        ),
      ),
    );
    final (store, session) = await asMember(next.server!);
    final heads = await store.heads(session);
    expect(heads.keys, contains('team.kdbx'));
    expect(heads.keys, contains('team.kdbx.beside/team.keys.age'));
    expect(await get('tsmshared/Svc/Token'), 'shared-value-1');

    // Another member's device still lists the old key: the server refuses
    // it, and the recipients file is read as a client admin, so the new
    // key is taken up from it.
    final againHeld = await admin.request('vaultFile', {'store': 'primary'});
    final again = await KdbxFormat().read(
      base64.decode(againHeld['bytes']! as String),
      Credentials(ProtectedValue.fromString(primaryPassword)),
    );
    final againVaults = TomSecretsPrimaryVaults(again);
    final mine = againVaults.byName('tsmshared')!;
    againVaults.put(
      TomSecretsVaultKeys(
        name: mine.name,
        locator: mine.locator,
        keyFile: Uint8List.fromList(next.keyFile),
        serverIdentity: mine.serverIdentity,
        realmDevice: keys.server!.device,
        realmKey: keys.server!.seeds,
      ),
    );
    final againSaved = await admin.request('save', {
      'store': 'primary',
      'bytes': base64.encode(await again.save()),
      'baseRevision': againHeld['revision'],
    });
    expect(againSaved['op'], 'ok', reason: '$againSaved');
    final takenUp = await recipients({'store': 'tsmshared'}, alice);
    expect(takenUp.server, next.server);
  });

  test('a shared vault moves to github: and back with its recipients file '
      'and inbox', () async {
    if (tsmRelayDir == null) return;
    final keys = await createShared('team.kdbx');
    final bobId = bob.recipient.fingerprint;
    await admin.request('inbox.put', {
      'store': 'tsmshared',
      'members': [bobId],
      'bytes': base64.encode(utf8.encode('waiting share')),
    });
    // To GitHub: the recipients file written without the server's key.
    const githubAt = 'github:$_repo/team.kdbx';
    final off = keys.withServer(null);
    final moved = await admin.request('vault.relocate', {
      'store': 'tsmshared',
      'location': githubAt,
      'keepSource': false,
      'githubToken': 'demo-shared-token',
      'recipients': base64.encode(await tomSecretsWriteRecipientsFile(off)),
    });
    expect(moved['op'], 'ok', reason: '$moved');
    expect(await get('tsmshared/Svc/Token'), 'shared-value-1');
    expect(github.bytesAt(_repo, 'team.keys.age'), isNotNull);
    expect(
      (await recipients({'store': 'tsmshared'}, bob)).server,
      isNull,
      reason: 'no server on GitHub',
    );
    final inbox = await admin.request('inbox.list', {'store': 'tsmshared'});
    expect((inbox['files'] as List), hasLength(1), reason: 'inbox moved');
    // Removed on the server: its own key is listed nowhere any more.
    await expectLater(
      asMember(keys.server!),
      throwsA(isA<TomSecretsStoreClientException>()),
    );

    // Back to the server, under a new key of its own.
    final server = tomSecretsNewSharedVaultServer(base64.encode(identity));
    final on = keys.withServer(server);
    final back = await admin.request('vault.relocate', {
      'store': 'tsmshared',
      'location': locator('back/team.kdbx'),
      'keepSource': false,
      'serverIdentity': base64.encode(identity),
      'sharedKey': {'device': server.device, 'seeds': server.seeds},
      'recipients': base64.encode(await tomSecretsWriteRecipientsFile(on)),
    });
    expect(back['op'], 'ok', reason: '$back');
    expect(await get('tsmshared/Svc/Token'), 'shared-value-1');
    expect((await recipients({'store': 'tsmshared'}, alice)).server, server);
    final again = await admin.request('inbox.list', {'store': 'tsmshared'});
    expect((again['files'] as List), hasLength(1));
    expect(github.bytesAt(_repo, 'team.keys.age'), isNull);
    expect(github.bytesAt(_repo, 'team.kdbx'), isNull);
  });
}
