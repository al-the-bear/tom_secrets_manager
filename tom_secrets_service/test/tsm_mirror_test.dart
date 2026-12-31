// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A server vault's mirror on GitHub (protocol.md 6.17) against the
/// real tsm server, `tom_secrets_relay`, started from its checkout on the
/// loopback address (`TSM_RELAY_DIR` names it; `buildkit -p tom_secrets_build
/// :pipeline ci -- :test` sets it, and without it these tests are skipped), and a fake
/// GitHub holding the primary and the mirror.
///
/// Checked: a write reaches the server and the mirror, the same bytes;
/// with the server down the device reads a newer mirror read-only and
/// refuses saves; a mirror older than this device has seen is refused; with
/// the server back the device returns to it; the server is restored from
/// the mirror, emptied, with the head log begun again; the server lost for
/// good with its keys, the vault is restored onto a fresh server under a
/// new key, and every device of the user takes the new entry at its next
/// sync. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 4))
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_core_storage/github.dart';
import 'package:tom_core_storage/settings.dart';
import 'package:tom_core_storage/tom_core_storage.dart';
import 'package:tom_github_api/testing.dart';
import 'package:tom_github_api/tom_github_api.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';
import 'support/tsm_relay.dart';

const _teamPassword = 'mirror-demo-team-pw';

KdbxFile _vault(String name, String password, Map<String, String> entries) {
  final file = tomSecretsNewVault(
    tomSecretsVaultCredentials(password: password),
    name,
    argon2: testArgon2,
  );
  final group = file.createGroup(parent: file.body.rootGroup, name: 'Svc');
  for (final MapEntry(:key, :value) in entries.entries) {
    group.addEntry(
      KdbxEntry.create(file, group)
        ..setString(KdbxKeyCommon.TITLE, PlainValue(key))
        ..setString(KdbxKeyCommon.PASSWORD, ProtectedValue.fromString(value)),
    );
  }
  return file;
}

void main() {
  late TsmRelay relay;
  late FakeGitHubServer github;
  late Uint8List identity;
  late Demo demo;
  late TomSecretsService service;
  late TomSecretsAdminClient admin;
  late TomInMemorySecretStore keychain;
  late String client;
  late String repo;
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  setUpAll(() async {
    if (tsmRelayDir == null) return;
    github = FakeGitHubServer();
  });

  String primaryAt() => 'github:$repo/primary.kdbx';

  /// Another device of the realm writing [file] to [locator] directly.
  var writes = 1000;
  Future<void> direct(String locator, KdbxFile file) async {
    tomSecretsSetVaultVersion(file, ++writes);
    final storage = TomGitHubStorage.withClient(
      GitHubApiClient(
        token: 'demo-other-device',
        httpClient: github.client,
        baseUrl: FakeGitHubServer.baseUrl,
        minMutativeInterval: Duration.zero,
      ),
      committer: tomSecretsDeviceCommitter('laptop'),
    );
    try {
      String? head;
      try {
        head = await storage.headOf(locator);
      } on TomStorageException {
        head = null;
      }
      await storage.commit(
        locator,
        TomChangeset.singleFile(await file.save()),
        expectedHead: head,
        message: 'a direct save',
      );
    } finally {
      storage.close();
    }
  }

  Map<String, Map<String, Object?>> stores() => {
    for (final s in service.statusReport()['stores']! as List)
      (s as Map)['name'] as String: s.cast<String, Object?>(),
  };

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

  Future<Map<String, Object?>> refusal(Future<Object?> request) async {
    try {
      await request;
    } on TomSecretsAdminException catch (e) {
      return {'kind': e.kind, ...e.details};
    }
    fail('not refused');
  }

  String locator() => 'tsm:${relay.address}/$client/main/team.kdbx';
  String mirrorAt() => 'github:$repo/mirror/team.kdbx';
  Uint8List? mirrorBytes() => github.bytesAt(repo, 'mirror/team.kdbx');

  setUp(() async {
    if (tsmRelayDir == null) return;
    relay = await TsmRelay.start();
    identity = await relay.identity();
    repo = 'al-the-bear/mirror-${Random.secure().nextInt(1 << 30)}';
    github.repo(repo);
    final primary = _vault('primary', primaryPassword, {'Main': 'db-pw'});
    await direct(primaryAt(), primary);
    keychain = TomInMemorySecretStore();
    final [owner, name] = repo.split('/');
    await keychain.write(tomSecretsGitHubTokenHandle(owner, name), 'demo-pat');
    demo = await Demo.create();
    demo.bootstrap = TomSecretsBootstrap(
      primary: primaryAt(),
      dataDirectory: '${demo.dir}/data',
      deviceKey: TomSecretsDeviceKeyMode.keyfile,
    );
    service = await demo.start(
      transport: transport,
      policy: const AllowAllPolicy(),
      keychain: keychain,
      githubClient: github.client,
    );
    admin = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(admin.close);
    await admin.unlock(primaryPassword);
    client = 'mirror-${Random.secure().nextInt(1 << 30).toRadixString(36)}';
    final me = await admin.request('pair.identity');
    final created = await relay.owner({
      'op': 'owner.client.create',
      'client': client,
      'name': 'Mirror demo',
      'policy': {
        'maxRealms': 2,
        'storageKinds': ['local'],
      },
      'admin': {'device': me['device'], 'approverKey': me['approverKey']},
    });
    expect(created['op'], 'owner.clientInfo', reason: '$created');
    final vault = await admin.request('vault.create', {
      'store': 'tsmteam',
      'location': locator(),
      'bytes': base64.encode(
        await tomSecretsEncodeStored(
          locator(),
          _vault('tsmteam', _teamPassword, {'Token': 'v1'}),
        ),
      ),
      'keys': {'password': _teamPassword},
      'serverIdentity': base64.encode(identity),
    });
    expect(vault['op'], 'ok', reason: '$vault');
  });
  tearDown(() async {
    if (tsmRelayDir != null) await relay.stop();
  });

  /// The vault as held, changed by [change], saved through the service.
  Future<Map<String, Object?>> save(String value) async {
    final held = await admin.request('vaultFile', {'store': 'tsmteam'});
    final file = await KdbxFormat().read(
      base64.decode(held['bytes']! as String),
      Credentials(ProtectedValue.fromString(_teamPassword)),
    );
    file.body.rootGroup
        .getAllEntries()
        .firstWhere((e) => e.label == 'Token')
        .setString(KdbxKeyCommon.PASSWORD, ProtectedValue.fromString(value));
    return admin.request('save', {
      'store': 'tsmteam',
      'bytes': base64.encode(await tomSecretsSaveVersioned(file)),
      'baseRevision': held['revision'],
    });
  }

  /// Another device's version [version] holding [value], written to the
  /// mirror directly (the server down before this device fetched it).
  Future<void> mirrorWrites(String value, int version) async {
    final file = _vault('tsmteam', _teamPassword, {'Token': value});
    tomSecretsSetVaultVersion(file, version - 1);
    await tomSecretsSaveVersioned(file);
    github.commitBytes(repo, {
      'mirror/team.kdbx': await tomSecretsEncodeStored(locator(), file),
    }, message: 'another device\'s mirror push');
  }

  Future<void> serverDown() => relay.stop(keepStorage: true);
  Future<void> serverUp({void Function(Directory data)? emptied}) async {
    emptied?.call(Directory('${relay.storage.path}/data'));
    relay = await TsmRelay.start(port: relay.port, storage: relay.storage);
  }

  Map<String, Object?> team() => stores()['tsmteam']!;

  test('a write reaches the server and the mirror, the same bytes; a '
      'failed push is shown and tried again', () async {
    if (tsmRelayDir == null) return markTestSkipped('TSM_RELAY_DIR unset');
    final set = await admin.request('vault.mirror', {
      'store': 'tsmteam',
      'mirror': mirrorAt(),
    });
    expect((set['mirror']! as Map)['state'], 'current', reason: '$set');
    final first = await admin.request('vaultFile', {'store': 'tsmteam'});
    expect(mirrorBytes(), base64.decode(first['bytes']! as String));

    final saved = await save('v2');
    expect(saved['op'], isNot('error'), reason: '$saved');
    final held = await admin.request('vaultFile', {'store': 'tsmteam'});
    expect(mirrorBytes(), base64.decode(held['bytes']! as String));
    final mirror = (team()['mirror']! as Map).cast<String, Object?>();
    expect(mirror['state'], 'current');
    expect(mirror['locator'], mirrorAt());
    // One commit, no history: the mirror keeps one version.
    final head = github.repo(repo).refs['heads/main']!;
    expect(github.commits[head]!.parents, isEmpty);

    // A mirror in a repository this device has no token for yet: the
    // push waits (the server write is not held up) and goes at the refresh
    // after the token came.
    final other = '$repo-mirror';
    github.repo(other);
    final moved = await admin.request('vault.mirror', {
      'store': 'tsmteam',
      'mirror': 'github:$other/team.kdbx',
    });
    expect((moved['mirror']! as Map)['state'], 'pending', reason: '$moved');
    final again = await save('v3');
    expect(again['op'], isNot('error'), reason: '$again');
    expect((team()['mirror']! as Map)['state'], 'pending');
    final [owner, name] = other.split('/');
    await keychain.write(tomSecretsGitHubTokenHandle(owner, name), 'demo-pat');
    await service.refresh(force: true);
    expect((team()['mirror']! as Map)['state'], 'current');
    final now = await admin.request('vaultFile', {'store': 'tsmteam'});
    expect(
      github.bytesAt(other, 'team.kdbx'),
      base64.decode(now['bytes']! as String),
    );
  });

  test('with the server down a newer mirror is served read-only and saves '
      'are refused; with the server back the device returns to it', () async {
    if (tsmRelayDir == null) return markTestSkipped('TSM_RELAY_DIR unset');
    await admin.request('vault.mirror', {
      'store': 'tsmteam',
      'mirror': mirrorAt(),
    });
    expect(await get('tsmteam/Svc/Token'), 'v1');
    await mirrorWrites('from-the-mirror', 9);
    await serverDown();
    await service.refresh(force: true);
    expect(team()['source'], 'mirror');
    expect((team()['mirror']! as Map)['state'], 'serving');
    expect(await get('tsmteam/Svc/Token'), 'from-the-mirror');
    final refused = await refusal(save('while-down'));
    expect(refused['reason'], 'mirror_read_only', reason: '$refused');

    await serverUp();
    await service.refresh(force: true);
    expect(team()['source'], 'tsm');
    expect(await get('tsmteam/Svc/Token'), 'v1');
    final saved = await save('back');
    expect(saved['op'], isNot('error'), reason: '$saved');
  });

  test('a mirror older than this device has seen is refused', () async {
    if (tsmRelayDir == null) return markTestSkipped('TSM_RELAY_DIR unset');
    await admin.request('vault.mirror', {
      'store': 'tsmteam',
      'mirror': mirrorAt(),
    });
    for (final v in ['v2', 'v3', 'v4']) {
      expect((await save(v))['op'], isNot('error'));
    }
    // An older file put on the mirror: the version check (6.8) refuses it.
    await mirrorWrites('old', 1);
    await serverDown();
    await service.refresh(force: true);
    expect(team()['source'], isNot('mirror'));
    final mirror = (team()['mirror']! as Map).cast<String, Object?>();
    expect(mirror['state'], 'refused');
    expect(mirror['reason'], 'rolled_back');
    expect(await get('tsmteam/Svc/Token'), 'v4');
  });

  test('an emptied server is restored from the mirror; the head log begins '
      'again', () async {
    if (tsmRelayDir == null) return markTestSkipped('TSM_RELAY_DIR unset');
    await admin.request('vault.mirror', {
      'store': 'tsmteam',
      'mirror': mirrorAt(),
    });
    expect((await save('kept'))['op'], isNot('error'));
    await serverDown();
    // Every file of the client's realm gone: vaults, head log, audit.
    await serverUp(
      emptied: (data) {
        for (final d in data.listSync(recursive: true).whereType<Directory>()) {
          if (RegExp('[/\\\\]$client\$').hasMatch(d.path) && d.existsSync()) {
            d.deleteSync(recursive: true);
          }
        }
      },
    );
    final restored = await admin.request('vault.restoreFromMirror', {
      'store': 'tsmteam',
    });
    expect(restored['op'], 'vaultRestored', reason: '$restored');
    expect(restored['logRestarted'], isTrue);
    expect(team()['source'], 'tsm');
    expect(await get('tsmteam/Svc/Token'), 'kept');
    // Nothing reads as a log that shrank: saves go on.
    final saved = await save('after-restore');
    expect(saved['op'], isNot('error'), reason: '$saved');
    final status = await admin.request('status');
    expect(status.containsKey('splitViews'), isFalse);
    // The save's push to the mirror may still be on its way: once the
    // mirror holds that version, it is no newer than the server.
    final held = base64.decode(
      (await admin.request('vaultFile', {'store': 'tsmteam'}))['bytes']!
          as String,
    );
    await waitUntil(
      () =>
          (team()['mirror'] as Map?)?['state'] == 'current' &&
          _same(mirrorBytes(), held),
      'the mirror holds the version saved after the restore',
    );
    // A restore over a server holding that version is refused.
    final again = await refusal(
      admin.request('vault.restoreFromMirror', {'store': 'tsmteam'}),
    );
    expect(again['reason'], 'not_newer', reason: '$again');
  });

  test('the server and its keys lost for good: the vault is restored onto a '
      'fresh server under a new key, and every device takes the new entry '
      'at its next sync', () async {
    if (tsmRelayDir == null) return markTestSkipped('TSM_RELAY_DIR unset');
    await admin.request('vault.mirror', {
      'store': 'tsmteam',
      'mirror': mirrorAt(),
    });
    expect((await save('v2'))['op'], isNot('error'));
    expect((await save('kept'))['op'], isNot('error'));

    // A second device of the user, on the same primary.
    final laptop = await Demo.create();
    laptop.bootstrap = TomSecretsBootstrap(
      primary: primaryAt(),
      dataDirectory: '${laptop.dir}/data',
      deviceKey: TomSecretsDeviceKeyMode.keyfile,
    );
    final laptopKeychain = TomInMemorySecretStore();
    final [owner, name] = repo.split('/');
    await laptopKeychain.write(
      tomSecretsGitHubTokenHandle(owner, name),
      'demo-pat',
    );
    final laptopService = await laptop.start(
      transport: transport,
      policy: const AllowAllPolicy(),
      keychain: laptopKeychain,
      githubClient: github.client,
    );
    final laptopAdmin = await TomSecretsAdminClient.connect(
      laptop.runtime(transport),
      laptop.adminKey,
    );
    addTearDown(laptopAdmin.close);
    await laptopAdmin.unlock(primaryPassword);
    Future<String?> laptopGet(String ref) async {
      final c = await TomSecretsClient.connect(
        clientName: 'demo-client',
        environment: laptop.clientEnvironment(),
      );
      try {
        return (await c.get(ref)).text;
      } finally {
        await c.close();
      }
    }

    expect(await laptopGet('tsmteam/Svc/Token'), 'kept');

    // The server gone for good: stopped, its storage and keys deleted.
    final oldLocator = locator();
    await relay.stop();
    await service.refresh(force: true);
    // The copy held is served (the mirror holds no newer version).
    expect(team()['state'], 'offline');
    expect(await get('tsmteam/Svc/Token'), 'kept');

    // A fresh server under a new identity key; its owner admits the
    // client with this device as its admin.
    relay = await TsmRelay.start();
    final newIdentity = await relay.identity();
    expect(newIdentity, isNot(identity));
    final me = await admin.request('pair.identity');
    expect(
      (await relay.owner({
        'op': 'owner.client.create',
        'client': client,
        'name': 'Mirror demo',
        'policy': {
          'maxRealms': 2,
          'storageKinds': ['local'],
        },
        'admin': {'device': me['device'], 'approverKey': me['approverKey']},
      }))['op'],
      'owner.clientInfo',
    );
    final newLocator = 'tsm:${relay.address}/$client/main/team.kdbx';
    expect(newLocator, isNot(oldLocator));

    // Without the new server's key: refused, nothing changed.
    final bare = await refusal(
      admin.request('vault.restoreFromMirror', {
        'store': 'tsmteam',
        'location': newLocator,
      }),
    );
    expect(bare['reason'], 'location', reason: '$bare');

    // An older file on the mirror is refused (6.8); the real one put back.
    final kept = mirrorBytes()!;
    await mirrorWrites('old', 1);
    final older = await refusal(
      admin.request('vault.restoreFromMirror', {
        'store': 'tsmteam',
        'location': newLocator,
        'serverIdentity': base64.encode(newIdentity),
      }),
    );
    expect(older['kind'], 'denied', reason: '$older');
    expect(older['reason'], 'rolled_back');
    github.commitBytes(repo, {'mirror/team.kdbx': kept}, message: 'back');

    final restored = await admin.request('vault.restoreFromMirror', {
      'store': 'tsmteam',
      'location': newLocator,
      'serverIdentity': base64.encode(newIdentity),
    });
    expect(restored['op'], 'vaultRestored', reason: '$restored');
    expect(restored['location'], newLocator);
    expect(team()['source'], 'tsm');
    expect(team()['state'], 'current');
    expect(await get('tsmteam/Svc/Token'), 'kept');
    // The entry names the new server, its key and the mirror still.
    final status = await admin.request('status');
    expect(status.containsKey('splitViews'), isFalse);
    final saved = await save('on-the-new-server');
    expect(saved['op'], isNot('error'), reason: '$saved');
    final held = await admin.request('vaultFile', {'store': 'tsmteam'});
    expect(mirrorBytes(), base64.decode(held['bytes']! as String));
    expect((team()['mirror']! as Map)['state'], 'current');

    // The laptop takes the new entry at its next sync and reads the vault
    // from the new server.
    await laptopService.refresh(force: true);
    final laptopTeam = [
      for (final s in laptopService.statusReport()['stores']! as List)
        if ((s as Map)['name'] == 'tsmteam') s,
    ].single;
    expect(laptopTeam['source'], 'tsm', reason: '$laptopTeam');
    expect(await laptopGet('tsmteam/Svc/Token'), 'on-the-new-server');
  });
}

bool _same(List<int>? a, List<int> b) {
  if (a == null || a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}
