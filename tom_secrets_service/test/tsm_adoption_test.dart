// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A direct-access realm adopted by the real tsm server
/// (protocol.md 6.20), `tom_secrets_relay` started from its checkout
/// (`TSM_RELAY_DIR`; skipped without it) with the fake GitHub served on a
/// loopback port as its GitHub API. The service's `github:` primary and a
/// vault in the same repository: the repository adopted without copying,
/// this device switched to the server, a device writing the repository
/// directly beside it (the outside write served, a save merged over it),
/// server-only (the tokens dropped, every device routed, the devices to
/// revoke named), migration to `local` and back with the content kept, a
/// GitHub realm created with a checked token. Demo data only.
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

const _teamPassword = 'adopt-demo-team-pw';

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
  late FakeGitHubBridge bridge;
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
    bridge = await FakeGitHubBridge.start(github);
    relay = await TsmRelay.start(githubApi: bridge.address, watchSeconds: 1);
    identity = await relay.identity();
  });
  tearDownAll(() async {
    if (tsmRelayDir == null) return;
    await relay.stop();
    await bridge.stop();
  });

  String primaryAt() => 'github:$repo/primary.kdbx';
  String teamAt() => 'github:$repo/team.kdbx';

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

  setUp(() async {
    if (tsmRelayDir == null) return;
    repo = 'al-the-bear/adopt-${Random.secure().nextInt(1 << 30)}';
    github.repo(repo);
    final primary = _vault('primary', primaryPassword, {'Main': 'db-pw'});
    TomSecretsPrimaryVaults(primary, primaryLocator: primaryAt()).put(
      TomSecretsVaultKeys(
        name: 'team',
        locator: teamAt(),
        password: _teamPassword,
      ),
    );
    await direct(primaryAt(), primary);
    await direct(teamAt(), _vault('team', _teamPassword, {'Token': 'v1'}));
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
    final me = await admin.request('pair.identity');
    client = 'adopt-${Random.secure().nextInt(1 << 30).toRadixString(36)}';
    final created = await relay.owner({
      'op': 'owner.client.create',
      'client': client,
      'name': 'Adoption demo',
      'policy': {
        'maxRealms': 3,
        'storageKinds': ['local', 'github'],
      },
      'admin': {'device': me['device'], 'approverKey': me['approverKey']},
    });
    expect(created['op'], 'owner.clientInfo', reason: '$created');
  });

  Map<String, Object?> server([Map<String, Object?> more = const {}]) => {
    'server': relay.address,
    'client': client,
    'serverIdentity': base64.encode(identity),
    ...more,
  };

  test('adopted without copying, used through the server beside a direct '
      'writer, made server-only, migrated to local and back', () async {
    Future<Map> adoptedRealm() async {
      final answer = await admin.request('serverRealm.adopted');
      return (answer['adopted']! as List).cast<Map>().single;
    }

    Map selfOf(Map realm) => (realm['devices']! as List).cast<Map>().firstWhere(
      (d) => d['self'] == true,
    );

    // Before: nothing adopted, the primary's repository a candidate.
    final before = await admin.request('serverRealm.adopted');
    expect(before['adopted'], isEmpty);
    expect(before['candidates'], [repo]);

    // Adopted: the heads read, nothing copied by the server.
    final adopted = await admin.request(
      'serverRealm.adopt',
      server({'realm': 'home', 'token': 'github_pat_demo'}),
    );
    expect(adopted['repository'], repo);
    expect(
      {for (final h in (adopted['heads']! as List).cast<Map>()) h['vault']},
      {'primary.kdbx', 'team.kdbx'},
    );
    expect(github.fileAt(repo, 'tsm/team.kdbx'), isNull);
    expect(github.fileAt(repo, '.tsm/store/team.kdbx.json'), isNull);
    expect(stores()['team']!.containsKey('via'), isFalse);
    // Adopted, this device still direct: parallel access.
    var home = await adoptedRealm();
    expect(home['repository'], repo);
    expect(home['primary'], isTrue);
    expect(home['viaServer'], isFalse);
    expect(home['parallelAccess'], isTrue);
    expect(selfOf(home)['state'], 'direct');
    expect((await admin.request('serverRealm.adopted'))['candidates'], isEmpty);

    // This device uses the server: the stores come through it, its record
    // says so.
    await admin.request('serverRealm.useServer', {'on': true});
    home = await adoptedRealm();
    expect(home['viaServer'], isTrue);
    expect(selfOf(home)['state'], 'server');
    final records = (await admin.request('pair.list'))['devices']! as List;
    expect(
      records.cast<Map>().firstWhere(
        (d) => d['device'] == 'demo-host',
      )['viaServer'],
      [repo],
    );
    expect(stores()['team']!['via'], 'server');
    expect(stores()['team']!['parallelAccess'], isTrue);
    expect(stores()['primary']!['via'], 'server');
    expect(await get('team/Svc/Token'), 'v1');

    // A device still writing GitHub directly: served as it is.
    await direct(teamAt(), _vault('team', _teamPassword, {'Token': 'v2'}));
    // From here to the save below the server's push does not refresh this
    // device: the other device's write must stay unseen until the save, or
    // the held copy moves first and the save is refused stale_base. The
    // refresh after taking the hold also ends one a push started before.
    final release = service.holdPushedRefreshes();
    addTearDown(release);
    await service.refresh(force: true);
    expect(await get('team/Svc/Token'), 'v2');

    // A save through the server over a head another device moved since:
    // merged, both changes kept, the version check obeyed.
    final held = await admin.request('vaultFile', {'store': 'team'});
    final mine = await KdbxFormat().read(
      base64.decode(held['bytes']! as String),
      tomSecretsVaultCredentials(password: _teamPassword),
    );
    final group = mine.body.rootGroup.groups.single;
    group.addEntry(
      KdbxEntry.create(mine, group)
        ..setString(KdbxKeyCommon.TITLE, PlainValue('Mine'))
        ..setString(KdbxKeyCommon.PASSWORD, ProtectedValue.fromString('m')),
    );
    // The other device edits the same file meanwhile.
    final theirs = await KdbxFormat().read(
      base64.decode(held['bytes']! as String),
      tomSecretsVaultCredentials(password: _teamPassword),
    );
    final their = theirs.body.rootGroup.groups.single;
    their.addEntry(
      KdbxEntry.create(theirs, their)
        ..setString(KdbxKeyCommon.TITLE, PlainValue('Theirs'))
        ..setString(KdbxKeyCommon.PASSWORD, ProtectedValue.fromString('t')),
    );
    await direct(teamAt(), theirs);
    final saved = await admin.request('save', {
      'store': 'team',
      'bytes': base64.encode(await tomSecretsSaveVersioned(mine)),
      'baseRevision': held['revision'],
    });
    expect(saved['merged'], isTrue, reason: '$saved');
    release();
    await service.refresh(force: true);
    expect(await get('team/Svc/Mine'), 'm');
    expect(github.fileAt(repo, '.tsm/store/team.kdbx.json'), isNotNull);

    // A save of the primary through the server keeps it named so.
    final heldPrimary = await admin.request('vaultFile', {'store': 'primary'});
    await admin.request('save', {
      'store': 'primary',
      'bytes': heldPrimary['bytes'],
      'baseRevision': heldPrimary['revision'],
    });
    expect(stores()['primary']!['via'], 'server');

    // Server only: recorded, the tokens dropped, nobody refused.
    final only = await admin.request('serverRealm.serverOnly', {'on': true});
    expect(only['serverOnly'], isTrue);
    expect([
      for (final d in (only['revoke']! as List).cast<Map>()) d['device'],
    ], contains('demo-host'));
    final [owner, name] = repo.split('/');
    expect(
      await keychain.read(tomSecretsGitHubTokenHandle(owner, name)),
      isNull,
    );
    final refused = await refusal(
      admin.request('serverRealm.useServer', {'on': false}),
    );
    expect(refused['reason'], 'server_only');
    home = await adoptedRealm();
    expect(home['serverOnly'], isTrue);
    expect(home['parallelAccess'], isFalse);
    await service.refresh(force: true);
    expect(stores()['team']!.containsKey('parallelAccess'), isFalse);
    expect(await get('team/Svc/Mine'), 'm');
    final realms = await admin.request('serverRealm.list', server());
    final listedHome = (realms['realms']! as List).cast<Map>().single;
    expect(listedHome['mode'], 'serverOnly');
    expect(listedHome['adopted'], isA<String>());
    // The client's policy comes with the list (its limits shown first).
    expect((realms['policy']! as Map)['maxRealms'], isA<int>());

    // Migration to local and back: the loss stated first, the newest
    // content kept, the devices go on through the same server path.
    final dry = await admin.request(
      'serverRealm.migrate',
      server({'realm': 'home', 'storage': 'local', 'dryRun': true}),
    );
    final loss = (dry['migration']! as Map)['loss'] as Map;
    expect(loss['storage'], 'github');
    expect(loss['commits'], greaterThan(3));
    await admin.request(
      'serverRealm.migrate',
      server({'realm': 'home', 'storage': 'local'}),
    );
    expect(await get('team/Svc/Mine'), 'm');
    final other = '$repo-moved';
    github.commitFiles(other, {'README.md': 'empty'});
    await admin.request(
      'serverRealm.migrate',
      server({
        'realm': 'home',
        'storage': 'github',
        'repository': other,
        'token': 'github_pat_demo',
      }),
    );
    expect(github.bytesAt(other, 'tsm/team.kdbx'), isNotNull);
    await service.refresh(force: true);
    expect(await get('team/Svc/Theirs'), 't');
  }, skip: tsmRelayDir == null ? 'TSM_RELAY_DIR is not set' : false);

  test('a GitHub realm is created with a checked token; a token that does not '
      'reach the repository is refused', () async {
    final other = '$repo-new';
    github.commitFiles(other, {'README.md': 'empty'});
    final created = await admin.request(
      'serverRealm.create',
      server({
        'realm': 'web',
        'storage': 'github',
        'repository': other,
        'token': 'github_pat_demo',
      }),
    );
    final web = (created['realms']! as List).cast<Map>().single;
    expect(web['storage'], 'github');
    expect(web['parallel'], isTrue);
    final wrong = await refusal(
      admin.request(
        'serverRealm.create',
        server({
          'realm': 'nope',
          'storage': 'github',
          'repository': 'al-the-bear/no-such-repository',
          'token': 'github_pat_demo',
        }),
      ),
    );
    expect(wrong['kind'], 'malformed');
    expect(wrong['reason'], 'token');
  }, skip: tsmRelayDir == null ? 'TSM_RELAY_DIR is not set' : false);

  test('a direct commit to the adopted repository reaches this device by '
      'push; in server-only mode it raises store_alert outside_write on '
      'the client admin\'s device and in its status', () async {
    if (tsmRelayDir == null) return markTestSkipped('TSM_RELAY_DIR unset');
    await admin.request(
      'serverRealm.adopt',
      server({'realm': 'home', 'token': 'github_pat_demo'}),
    );
    await admin.request('serverRealm.useServer', {'on': true});
    final events = <Map<String, Object?>>[];
    await admin.request('subscribe');
    final sub = admin.events.listen(events.add);
    addTearDown(sub.cancel);
    // A limit for what never comes: the server's head watch (every second)
    // and its push run slower on a loaded machine without being wrong.
    Future<void> until(
      bool Function() done, {
      Duration within = const Duration(seconds: 60),
      String? reason,
    }) async {
      final end = DateTime.now().add(within);
      while (!done()) {
        if (DateTime.now().isAfter(end)) fail(reason ?? 'not in time');
        await Future<void>.delayed(const Duration(milliseconds: 100));
      }
    }

    await until(
      () => ((service.statusReport()['push'] as List?) ?? const []).any(
        // The outside-write alert goes to the client admin's subscription.
        (p) => (p as Map)['state'] == 'connected' && p['admin'] == true,
      ),
      reason: 'subscribed as the client admin\'s',
    );
    // Parallel access: a device writing GitHub directly; the server's head
    // watch finds it and pushes it.
    await direct(teamAt(), _vault('team', _teamPassword, {'Token': 'v9'}));
    await until(
      () =>
          events.any((e) => e['op'] == 'store_changed' && e['store'] == 'team'),
      reason: 'the direct commit was pushed',
    );
    expect(await get('team/Svc/Token'), 'v9');
    expect(events.where((e) => e['op'] == 'store_alert'), isEmpty);

    await admin.request('serverRealm.serverOnly', {'on': true});
    events.clear();
    await direct(teamAt(), _vault('team', _teamPassword, {'Token': 'v10'}));
    await until(
      () => events.any((e) => e['op'] == 'store_alert'),
      reason: 'the outside write raised store_alert',
    );
    final alert = events.firstWhere((e) => e['op'] == 'store_alert');
    expect(alert['kind'], 'outside_write');
    expect(alert['vault'], 'team.kdbx');
    expect(alert['store'], 'team');
    expect(alert['client'], client);
    expect(alert['serverRealm'], 'home');
    expect(alert['realm'], 'default');
    final status = await admin.request('status');
    expect(
      (status['storeAlerts']! as List).cast<Map>().map((a) => a['kind']),
      contains('outside_write'),
    );
  });
}
