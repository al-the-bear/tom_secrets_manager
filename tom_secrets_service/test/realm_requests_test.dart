// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The realm requests (protocol.md 6.15) against a running service whose
/// bootstrap is a file with comments:
///
/// - `realm.add`: a primary added as a further realm is served at once; a
///   wrong password, a taken or bad name leave nothing behind; the bootstrap
///   keeps its comments and lists the realm, which a restart serves.
/// - `realm.create`: a new primary with a new realm uid, made a realm.
/// - `realm.remove`: gone, with its folder and keychain items; the primary
///   stays; the default realm and a wrong password are refused.
/// - `realm.rename`: the old name `not_found`, the new one served with its
///   keys.
/// - `realm.default`: the default moved to a further realm and back, each
///   realm keeping its state and keys, with a backup.
/// - `invite.server`, `invite.redeem`: the server's words read first, then
///   an invitation of a tsm server on loopback redeemed
///   into a new realm (with TSM_RELAY_DIR, as the other tsm server tests).
///
/// Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 5))
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:test/test.dart';
import 'package:tom_github_api/testing.dart';
import 'package:tom_core_storage/settings.dart' show TomSecretStore;
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';
import 'support/tsm_relay.dart';

const _workPassword = 'work-demo-pw';

/// A keychain whose items the test reads.
final class _Keychain implements TomSecretStore {
  final Map<String, String> items = {};

  @override
  Future<String?> read(String handle) async => items[handle];

  @override
  Future<void> write(String handle, String secret) async =>
      items[handle] = secret;

  @override
  Future<void> delete(String handle) async => items.remove(handle);
}

/// A primary with a realm uid at `<dir>/<folder>/primary.kdbx` holding
/// `Db/Main` = [value]; its path and uid.
Future<({String path, String uid})> _primary(
  Demo demo,
  String folder, {
  String value = 'work-db-pw',
  String password = _workPassword,
}) async {
  final dir = Directory('${demo.dir}/$folder')..createSync();
  final primary = tomSecretsNewVault(
    Credentials(ProtectedValue.fromString(password)),
    'primary',
    argon2: testArgon2,
  );
  addDemoEntry(primary, ['Db'], 'Main', value);
  final uid = tomSecretsGiveRealmUid(primary);
  final path = '${dir.path}/primary.kdbx';
  await File(path).writeAsBytes(await primary.save());
  return (path: path, uid: uid);
}

Matcher _refused(String kind, String reason) => throwsA(
  isA<TomSecretsAdminException>()
      .having((e) => e.kind, 'kind', kind)
      .having((e) => e.details['reason'], 'reason', reason),
);

Matcher _fails(TomSecretsErrorKind kind, [String? reason]) => throwsA(
  isA<TomSecretsClientException>()
      .having((e) => e.kind, 'kind', kind)
      .having((e) => e.reason, 'reason', reason ?? anything),
);

void main() {
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  late Demo demo;
  late _Keychain keychain;
  late TomSecretsService service;
  late String bootstrapFile;

  Future<void> start() async {
    demo.bootstrap = await TomSecretsBootstrap.read(bootstrapFile);
    service = await demo.start(transport: transport, keychain: keychain);
  }

  setUp(() async {
    demo = await Demo.create(deviceKey: TomSecretsDeviceKeyMode.keychain);
    keychain = _Keychain();
    final data = Directory(demo.bootstrap.dataDirectory)
      ..createSync(recursive: true);
    bootstrapFile = '${data.path}/bootstrap.yaml';
    File(bootstrapFile).writeAsStringSync(
      '# The demo device.\n'
      'primary: file:${demo.primaryPath}   # its own primary\n'
      'device_key: keychain\n',
    );
    await start();
  });

  Future<TomSecretsAdminClient> admin() async {
    final a = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(a.close);
    return a;
  }

  Future<TomSecretsClient> client() async {
    final c = await TomSecretsClient.connect(
      clientName: 'demo-realm-requests',
      environment: demo.clientEnvironment(),
    );
    addTearDown(c.close);
    return c;
  }

  Future<void> add(
    TomSecretsAdminClient a,
    String name,
    String path, {
    String password = _workPassword,
  }) => a.realmAdd(name, 'file:$path', password: password);

  Future<List<String>> names(TomSecretsAdminClient a) async => [
    for (final r in await a.realms()) r['name']! as String,
  ];

  String realmFolder(String name) =>
      '${demo.bootstrap.dataDirectory}/realms/$name';

  test('realm.add: served at once; a wrong password, a taken or bad name '
      'leave nothing; the bootstrap keeps its comments; a restart serves '
      'it', () async {
    final work = await _primary(demo, 'work');
    final a = await admin();
    await a.unlock(primaryPassword);
    final before = File(bootstrapFile).readAsStringSync();
    await expectLater(
      add(a, 'work', work.path, password: 'wrong'),
      _refused('denied', 'bad_password'),
    );
    expect(Directory(realmFolder('work')).existsSync(), isFalse);
    expect(File(bootstrapFile).readAsStringSync(), before);
    expect(keychain.items.keys.where((k) => k.startsWith('tsm.realm.')), []);
    await expectLater(
      add(a, 'default', work.path),
      _refused('denied', 'exists'),
    );
    await expectLater(add(a, 'Work', work.path), _refused('malformed', 'name'));
    await expectLater(
      add(a, 'again', demo.primaryPath, password: primaryPassword),
      _refused('denied', 'primary_taken'),
    );
    // A connection that claimed nothing sends its secrets sealed only.
    await expectLater(
      a.request('realm.add', {
        'name': 'work',
        'primary': 'file:${work.path}',
        'password': _workPassword,
      }),
      _refused('malformed', 'password'),
    );
    await add(a, 'work', work.path);
    final c = await client();
    final value = await c.get('work:primary/Db/Main');
    expect(value.text, 'work-db-pw');
    expect(value.entry.realm, 'work');
    final realms = await a.realms();
    expect([for (final r in realms) r['name']], ['default', 'work']);
    expect(realms.last['locked'], isFalse);
    expect(realms.last['uid'], work.uid);
    expect(realms.first.containsKey('uid'), isFalse, reason: 'a legacy realm');
    expect(service.realmEngines['work']!.realmUid, work.uid);
    final text = File(bootstrapFile).readAsStringSync();
    expect(text, startsWith('# The demo device.\n'));
    expect(text, contains('# its own primary'));
    expect(text, contains('  - name: work\n    primary: "file:${work.path}"'));
    // The container key of the new realm is under its uid.
    expect(
      keychain.items.keys,
      contains('tsm.realm.${work.uid}.tsm.device-settings.demo-host'),
    );

    await service.stop();
    await start();
    final b = await admin();
    expect(await names(b), ['default', 'work']);
    await b.unlock(_workPassword, realm: 'work');
    expect(
      (await (await client()).get('work:primary/Db/Main')).text,
      'work-db-pw',
    );
  });

  test('realm.create: a new primary with a new realm uid, made a realm; '
      'a place taken is refused', () async {
    final a = await admin();
    await a.unlock(primaryPassword);
    final path = '${demo.dir}/created/primary.kdbx';
    final uid = await a.realmCreate(
      'created',
      'file:$path',
      password: 'created-demo-pw',
    );
    expect(uid, matches(tomSecretsRealmUidPattern));
    expect(File(path).existsSync(), isTrue);
    final file = await KdbxFormat().read(
      File(path).readAsBytesSync(),
      Credentials(ProtectedValue.fromString('created-demo-pw')),
    );
    expect(tomSecretsRealmUidOf(file), uid);
    expect(service.realmEngines['created']!.isLocked, isFalse);
    expect(service.realmEngines['created']!.realmUid, uid);
    await expectLater(
      a.realmCreate('other', 'file:$path', password: 'x'),
      _refused('denied', 'exists'),
    );
    await expectLater(
      a.requestSealed(
        'realm.create',
        fields: {'name': 'other', 'primary': 'file:$path.x', 'kind': 'tsmx'},
        sealed: {'password': utf8.encode('x')},
      ),
      _refused('unsupported', 'kind'),
    );
  });

  test('realm.remove: gone with its folder and keychain items, the primary '
      'kept; the default realm and a wrong password are refused', () async {
    final work = await _primary(demo, 'work');
    final a = await admin();
    await a.unlock(primaryPassword);
    await add(a, 'work', work.path);
    expect(
      keychain.items.keys.where((k) => k.startsWith('tsm.realm.')),
      isNotEmpty,
    );
    Future<void> remove(String realm, String password) =>
        a.realmRemove(realm, password: password);
    await expectLater(
      remove('work', 'wrong'),
      _refused('denied', 'bad_password'),
    );
    await expectLater(
      remove('default', primaryPassword),
      _refused('denied', 'default_realm'),
    );
    await expectLater(
      remove('nowhere', _workPassword),
      _refused('not_found', 'realm'),
    );
    await remove('work', _workPassword);
    expect(await names(a), ['default']);
    expect(Directory(realmFolder('work')).existsSync(), isFalse);
    expect(keychain.items.keys.where((k) => k.startsWith('tsm.realm.')), []);
    expect(File(bootstrapFile).readAsStringSync(), isNot(contains('work')));
    expect(File(work.path).existsSync(), isTrue);
    final c = await client();
    await expectLater(
      c.get('work:primary/Db/Main'),
      _fails(TomSecretsErrorKind.notFound, 'realm'),
    );
    expect((await c.get('primary/Db/Main')).text, 'demo-db-pw');
  });

  test('realm.rename: the old name is not_found, the new one is served '
      'with its keys; a restart keeps it', () async {
    final work = await _primary(demo, 'work');
    final a = await admin();
    await a.unlock(primaryPassword);
    await add(a, 'work', work.path);
    await expectLater(
      a.request('realm.rename', {'realm': 'work', 'to': 'default'}),
      _refused('denied', 'exists'),
    );
    await expectLater(
      a.request('realm.rename', {'realm': 'default', 'to': 'home'}),
      _refused('denied', 'default_realm'),
    );
    await a.realmRename('work', 'job');
    expect(await names(a), ['default', 'job']);
    expect(Directory(realmFolder('work')).existsSync(), isFalse);
    expect(Directory(realmFolder('job')).existsSync(), isTrue);
    expect(File(bootstrapFile).readAsStringSync(), contains('- name: job'));
    final c = await client();
    await expectLater(
      c.get('work:primary/Db/Main', wait: false),
      _fails(TomSecretsErrorKind.notFound, 'realm'),
    );
    // Started again, locked: its own password and keys open it.
    await a.unlock(_workPassword, realm: 'job');
    expect((await c.get('job:primary/Db/Main')).text, 'work-db-pw');
    expect(service.realmEngines['job']!.realmUid, work.uid);

    await service.stop();
    await start();
    final b = await admin();
    expect(await names(b), ['default', 'job']);
    await b.unlock(_workPassword, realm: 'job');
    expect(
      (await (await client()).get('job:primary/Db/Main')).text,
      'work-db-pw',
    );
  });

  test('realm.default: the default moves to a further realm and back, each '
      'realm keeping its state and keys, with a backup', () async {
    final work = await _primary(demo, 'work');
    var a = await admin();
    await a.unlock(primaryPassword);
    await add(a, 'work', work.path);
    final ownApprover = (await a.request('pair.identity'))['approverKey'];
    final workApprover = (await a.request('pair.identity', {
      'realm': 'work',
    }))['approverKey'];
    expect(await a.realmDefault('default'), isFalse);
    final stopped = service.done;
    expect(await a.realmDefault('work'), isTrue);
    await stopped;
    final backups = Directory(
      '${demo.bootstrap.dataDirectory}/realm-default-backup',
    ).listSync();
    expect(backups, hasLength(1));
    expect(Directory('${backups.single.path}/work').existsSync(), isTrue);
    expect(Directory('${backups.single.path}/root').existsSync(), isTrue);
    final moved = File(bootstrapFile).readAsStringSync();
    expect(moved, startsWith('# The demo device.\n'));
    expect(moved, isNot(contains(RegExp(r'^primary:', multiLine: true))));

    await start();
    a = await admin();
    final status = await a.request('status');
    expect(status['realm'], 'work');
    expect(await names(a), ['work', 'default']);
    await a.unlock(_workPassword);
    await a.unlock(primaryPassword, realm: 'default');
    final c = await client();
    expect((await c.get('primary/Db/Main')).text, 'work-db-pw');
    expect((await c.get('default:primary/Db/Main')).text, 'demo-db-pw');
    // Each realm's keys went with it.
    expect((await a.request('pair.identity'))['approverKey'], workApprover);
    expect(
      (await a.request('pair.identity', {'realm': 'default'}))['approverKey'],
      ownApprover,
    );
    expect(service.realmUid, work.uid);

    final again = service.done;
    expect(await a.realmDefault('default'), isTrue);
    await again;
    await start();
    a = await admin();
    expect((await a.request('status'))['realm'], 'default');
    expect(await names(a), ['default', 'work']);
    await a.unlock(primaryPassword);
    await a.unlock(_workPassword, realm: 'work');
    final d = await client();
    expect((await d.get('primary/Db/Main')).text, 'demo-db-pw');
    expect((await d.get('work:primary/Db/Main')).text, 'work-db-pw');
    expect((await a.request('pair.identity'))['approverKey'], ownApprover);
  });

  test('invite.redeem: an invitation of a tsm server redeemed into a new '
      'realm; a wrong code is refused with the tries left', () async {
    if (tsmRelayDir == null) return markTestSkipped('TSM_RELAY_DIR unset');
    final relay = await TsmRelay.start(publicUrl: 'https://tsm.example.org');
    addTearDown(relay.stop);
    final a = await admin();
    await a.unlock(primaryPassword);
    final client = 'demo-${Random.secure().nextInt(1 << 30).toRadixString(36)}';
    final created = await relay.owner({
      'op': 'owner.client.create',
      'client': client,
      'name': 'Demo',
      'policy': {
        'maxRealms': 1,
        'storageKinds': ['local'],
      },
    });
    expect(created['op'], 'owner.clientInfo', reason: '$created');
    final invitation = await relay.owner({
      'op': 'owner.invite.create',
      'client': client,
    });
    expect(invitation['op'], 'owner.invitation', reason: '$invitation');
    Future<Map<String, Object?>> redeem(String code) => a.inviteRedeem(
      invitation['link']! as String,
      code: code,
      name: 'acme',
      password: 'acme-demo-pw',
      create: {'storage': 'local'},
      // Its public URL is not where this test reaches it (R2).
      address: relay.address,
    );
    // The server's words first, checked against the link, nothing redeemed.
    final checked = await a.inviteServer(
      invitation['link']! as String,
      address: relay.address,
    );
    expect(checked['words'], invitation['words']);
    expect(checked['server'], 'https://tsm.example.org');
    expect(await names(a), ['default']);
    final right = invitation['code']! as String;
    final wrong = right.replaceAllMapped(
      RegExp(r'\d'),
      (m) => '${(int.parse(m[0]!) + 1) % 10}',
    );
    await expectLater(
      redeem(wrong),
      throwsA(
        isA<TomSecretsAdminException>()
            .having((e) => e.details['reason'], 'reason', 'code')
            .having((e) => e.details['left'], 'left', isA<int>()),
      ),
    );
    expect(await names(a), ['default']);
    final answer = await redeem(right);
    expect(answer['realm'], 'acme');
    expect(answer['client'], client);
    expect(answer['words'], isA<String>());
    final realms = await a.realms();
    final acme = realms.singleWhere((r) => r['name'] == 'acme');
    expect(acme['kind'], 'tsm');
    expect(acme['locked'], isFalse);
    expect(
      File(
        '${demo.bootstrap.dataDirectory}/$tomSecretsInvitedRealmsFile',
      ).readAsStringSync(),
      contains(client),
    );

    // Started again, its access is kept: its password opens it.
    await service.stop();
    await start();
    final b = await admin();
    await b.unlock(primaryPassword);
    await b.unlock('acme-demo-pw', realm: 'acme');
    expect(service.realmEngines['acme']!.isLocked, isFalse);
  });
  test('realm.create on a server: as the client\'s admin (the realm key of '
      'the realm joined by invitation), a local and a GitHub realm within '
      'the policy, a third refused naming the policy', () async {
    if (tsmRelayDir == null) return markTestSkipped('TSM_RELAY_DIR unset');
    final github = FakeGitHubServer();
    final bridge = await FakeGitHubBridge.start(github);
    addTearDown(bridge.stop);
    final relay = await TsmRelay.start(
      publicUrl: 'https://tsm.example.org',
      githubApi: bridge.address,
    );
    addTearDown(relay.stop);
    final a = await admin();
    await a.unlock(primaryPassword);
    final client = 'demo-${Random.secure().nextInt(1 << 30).toRadixString(36)}';
    await relay.owner({
      'op': 'owner.client.create',
      'client': client,
      'name': 'Demo',
      'policy': {
        'maxRealms': 3,
        'storageKinds': ['local', 'github'],
      },
    });
    final invitation = await relay.owner({
      'op': 'owner.invite.create',
      'client': client,
    });
    await a.inviteRedeem(
      invitation['link']! as String,
      code: invitation['code']! as String,
      name: 'acme',
      password: 'acme-demo-pw',
      create: {'storage': 'local', 'realm': 'main'},
      address: relay.address,
    );
    const address = 'https://tsm.example.org';
    Future<Map<String, Object?>> create(
      String name,
      String realm, {
      String storage = 'local',
      String? repository,
      String? token,
    }) => a.requestSealed(
      'realm.create',
      fields: {
        'name': name,
        'server': {'address': address, 'client': client},
        'realm': realm,
        'storage': storage,
        'repository': ?repository,
      },
      sealed: {
        'password': utf8.encode('$name-demo-pw'),
        if (token != null) 'token': utf8.encode(token),
      },
    );

    // The policy and the realms, the server's key from the realm held.
    var listed = await a.request('serverRealm.list', {
      'server': address,
      'client': client,
    });
    expect((listed['policy']! as Map)['maxRealms'], 3);
    expect(listed['realms'], hasLength(1));

    // A local realm: a further realm of this device, unlocked, on the server.
    final local = await create('team', 'team');
    expect(local['realm'], 'team');
    expect(local['uid'], isA<String>());
    final team = (await a.realms()).singleWhere((r) => r['name'] == 'team');
    expect(team['kind'], 'tsm');
    expect(team['locked'], isFalse);
    expect(service.realmEngines['team']!.isLocked, isFalse);

    // A GitHub realm in a repository with its token (the fake GitHub).
    github.commitFiles('acme-demo/vaults', {'README.md': 'empty'});
    final inGitHub = await create(
      'web',
      'web',
      storage: 'github',
      repository: 'acme-demo/vaults',
      token: 'github_pat_demo',
    );
    expect(inGitHub['realm'], 'web');
    listed = await a.request('serverRealm.list', {
      'server': address,
      'client': client,
    });
    final realms = (listed['realms']! as List).cast<Map>();
    expect(realms.map((r) => r['realm']), containsAll(['main', 'team', 'web']));
    expect(
      realms.singleWhere((r) => r['realm'] == 'web')['storage'],
      'github',
    );

    // A fourth: beyond the policy, refused naming it; nothing added.
    await expectLater(
      create('more', 'more'),
      throwsA(
        isA<TomSecretsAdminException>()
            .having((e) => e.kind, 'kind', 'denied')
            .having((e) => e.details['reason'], 'reason', 'policy'),
      ),
    );
    expect(await names(a), isNot(contains('more')));

    // Started again, the realm made on the server opens with its password.
    await service.stop();
    await start();
    final b = await admin();
    await b.unlock(primaryPassword);
    await b.unlock('team-demo-pw', realm: 'team');
    expect(service.realmEngines['team']!.isLocked, isFalse);
  });

  test('invite.admission and invite.import: the request file written, the '
      'answer imported with the code again into a new realm', () async {
    if (tsmRelayDir == null) return markTestSkipped('TSM_RELAY_DIR unset');
    final relay = await TsmRelay.start(publicUrl: 'https://tsm.example.org');
    addTearDown(relay.stop);
    final a = await admin();
    await a.unlock(primaryPassword);
    final client = 'demo-${Random.secure().nextInt(1 << 30).toRadixString(36)}';
    await relay.owner({
      'op': 'owner.client.create',
      'client': client,
      'name': 'Demo',
      'policy': {
        'maxRealms': 1,
        'storageKinds': ['local'],
      },
    });
    final created = await relay.owner({
      'op': 'owner.invite.create',
      'client': client,
    });
    final invitationFile = jsonEncode({
      'format': 'tsm-invite',
      'version': 1,
      'link': created['link'],
      'serverKey': created['serverKey'],
      'identity': created['identity'],
    });
    final code = created['code']! as String;
    final request = await a.inviteAdmission(
      invitationFile,
      code: code,
      name: 'office',
      create: {'storage': 'local'},
    );
    expect(request['op'], 'admissionFile');
    expect(request['invitation'], created['invitation']);
    expect(request['name'], endsWith('.tsm-admission'));
    final pending = Directory('${demo.bootstrap.dataDirectory}/invitations');
    expect(pending.listSync(), isNotEmpty);
    final answer = await relay.owner({
      'op': 'owner.admission.import',
      'file': request['file'],
    });
    expect(answer['op'], 'owner.admission', reason: '$answer');
    final imported = await a.inviteImport(
      answer['file']! as String,
      code: code,
      password: 'office-demo-pw',
      address: relay.address,
    );
    expect(imported['realm'], 'office');
    expect(imported['client'], client);
    final office = (await a.realms()).singleWhere((r) => r['name'] == 'office');
    expect(office['kind'], 'tsm');
    expect(office['locked'], isFalse);
    // The pending admission and its realm name are gone.
    expect(pending.listSync(), isEmpty);
  });
}
