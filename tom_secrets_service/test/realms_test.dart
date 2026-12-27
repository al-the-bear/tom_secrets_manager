// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Realms on a device (protocol.md 6.15): the demo's primary is the realm
/// `default`; a second primary, `work`, has the same store and key names
/// (`primary/Db/Main`, `team/Api/Token`) with other values and its own
/// master password, and runs as an engine of its own.
///
/// - The same names resolve in each realm on their own; an unknown realm
///   is `not_found` (reason `realm`); a `getMany` across realms is answered
///   as one, each realm deciding its part; a value names its realm.
/// - Each realm is unlocked on its own; a locked realm is not served while
///   the other is; a lock locks every realm.
/// - A grant of one realm does not serve in the other; a grant copied from
///   one realm's primary into the other's does not count there.
/// - The security profile, the audit and the device settings are per
///   realm; admin requests name the realm, events carry it.
/// - A one-primary bootstrap is unchanged.
///
/// Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 3))
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomSecretStore;
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

const _workPassword = 'work-demo-pw';
const _workTeamPassword = 'work-team-demo-pw';

/// The realm uid of the `work` primary ([_addWorkRealm]): the default
/// realm's demo primary is a legacy one.
late String _workUid;

/// Adds the realm `work` to [demo]: its primary and its `team` vault in
/// `<dir>/work/`, the same names as the default realm's, other values; the
/// primary carries a realm uid (protocol.md 6.15).
Future<String> _addWorkRealm(
  Demo demo, {
  TomSecretsDeviceKeyMode? deviceKey,
}) async {
  final dir = Directory('${demo.dir}/work')..createSync();
  final team = tomSecretsNewVault(
    Credentials(ProtectedValue.fromString(_workTeamPassword)),
    'team',
    argon2: testArgon2,
  );
  addDemoEntry(team, ['Api'], 'Token', 'work-api-token');
  await File('${dir.path}/team.kdbx').writeAsBytes(await team.save());
  final primary = tomSecretsNewVault(
    Credentials(ProtectedValue.fromString(_workPassword)),
    'primary',
    argon2: testArgon2,
  );
  addDemoEntry(primary, ['Db'], 'Main', 'work-db-pw');
  _workUid = tomSecretsGiveRealmUid(primary);
  TomSecretsPrimaryVaults(primary).put(
    TomSecretsVaultKeys(
      name: 'team',
      locator: 'file:${dir.path}/team.kdbx',
      password: _workTeamPassword,
    ),
  );
  final path = '${dir.path}/primary.kdbx';
  await File(path).writeAsBytes(await primary.save());
  demo.bootstrap = TomSecretsBootstrap(
    primary: demo.bootstrap.primary,
    dataDirectory: demo.bootstrap.dataDirectory,
    deviceKey: deviceKey ?? demo.bootstrap.deviceKey,
    realms: [TomSecretsRealmEntry(name: 'work', primary: 'file:$path')],
  );
  return path;
}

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
  late String workPrimary;
  late TomSecretsService service;

  setUp(() async {
    demo = await Demo.create();
    workPrimary = await _addWorkRealm(demo);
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
      clientName: 'demo-realms',
      environment: demo.clientEnvironment(),
    );
    addTearDown(c.close);
    return c;
  }

  group('with every secret allowed', () {
    late TomSecretsAdminClient a;

    setUp(() async {
      service = await demo.start(transport: transport);
      a = await admin();
    });

    test('the realms: status and realm.list name both, the engine is its '
        'own data directory; the client feature realms is offered', () async {
      final realms = ((await a.request('realm.list'))['realms']! as List)
          .cast<Map>();
      expect([for (final r in realms) r['name']], ['default', 'work']);
      expect(realms.first['default'], isTrue);
      expect(realms.last['default'], isFalse);
      expect(realms.last['locator'], 'file:$workPrimary');
      expect(realms.last['kind'], 'file');
      expect([for (final r in realms) r['locked']], [true, true]);
      final status = await a.request('status');
      expect(status['realm'], 'default');
      expect((status['realms']! as List).length, 2);
      final work = service.realmEngines['work']!;
      expect(work.realmName, 'work');
      expect(
        work.config.bootstrap.dataDirectory,
        '${demo.bootstrap.dataDirectory}${Platform.pathSeparator}realms'
        '${Platform.pathSeparator}work',
      );
      final c = await client();
      expect(c.welcome!.features, contains('realms'));
    });

    test('the same store and key names resolve in each realm on their own; '
        'a value names its realm; an unknown realm is not_found', () async {
      await a.unlock(primaryPassword);
      await a.request('unlock', {'realm': 'work', 'password': _workPassword});
      final c = await client();
      final own = await c.get('primary/Db/Main');
      expect(own.text, 'demo-db-pw');
      expect(own.entry.realm, 'default');
      final work = await c.get('work:primary/Db/Main');
      expect(work.text, 'work-db-pw');
      expect(work.entry.realm, 'work');
      expect((await c.get('work:team/Api/Token')).text, 'work-api-token');
      expect(
        (await c.get('[realm:work]team/Api/Token')).text,
        'work-api-token',
      );
      expect((await c.get('team/Api/Token')).text, 'demo-api-token');
      expect((await c.get('default:team/Api/Token')).text, 'demo-api-token');
      await expectLater(
        c.get('nowhere:team/Api/Token'),
        _fails(TomSecretsErrorKind.notFound, 'realm'),
      );
      // One request across realms, each part decided by its realm.
      final many = await c.getMany(const [
        TomSecretRequest('work:team/Api/Token'),
        TomSecretRequest('team/Api/Token'),
        TomSecretRequest('work:primary/Db/Main'),
      ]);
      expect(
        [for (final v in many) v.value!.text],
        ['work-api-token', 'demo-api-token', 'work-db-pw'],
      );
      expect(
        [for (final v in many) v.value!.entry.realm],
        ['work', 'default', 'work'],
      );
    });

    test('each realm is unlocked on its own: a locked realm is not served '
        'while the other is; a lock locks every realm', () async {
      await a.unlock(primaryPassword);
      final c = await client();
      expect((await c.get('team/Api/Token')).text, 'demo-api-token');
      await expectLater(
        c.get('work:team/Api/Token', wait: false),
        _fails(TomSecretsErrorKind.locked),
      );
      // The wrong password of the other realm opens nothing.
      await expectLater(
        a.request('unlock', {'realm': 'work', 'password': primaryPassword}),
        throwsA(isA<TomSecretsAdminException>()),
      );
      await a.request('unlock', {'realm': 'work', 'password': _workPassword});
      expect((await c.get('work:team/Api/Token')).text, 'work-api-token');
      expect(
        [
          for (final r in (await a.request('realm.list'))['realms']! as List)
            (r as Map)['locked'],
        ],
        [false, false],
      );
      // The lock names a realm in vain: it locks every realm.
      await a.request('lock', {'realm': 'work'});
      expect(service.isLocked, isTrue);
      expect(service.realmEngines['work']!.isLocked, isTrue);
      await expectLater(
        c.get('team/Api/Token', wait: false),
        _fails(TomSecretsErrorKind.locked),
      );
      // Unlocking the other realm alone serves it alone.
      await a.request('unlock', {'realm': 'work', 'password': _workPassword});
      expect((await c.get('work:team/Api/Token')).text, 'work-api-token');
      await expectLater(
        c.get('team/Api/Token', wait: false),
        _fails(TomSecretsErrorKind.locked),
      );
    });

    test('a request for a locked realm tells the subscribers which realm '
        'waits; the unlock of that realm answers it', () async {
      await a.unlock(primaryPassword);
      await a.request('subscribe');
      final needed = a.events.firstWhere((e) => e['op'] == 'unlock_needed');
      final c = await client();
      final answer = c.get('work:team/Api/Token');
      expect((await needed)['realm'], 'work');
      await a.request('unlock', {'realm': 'work', 'password': _workPassword});
      expect((await answer).text, 'work-api-token');
    });

    test('a server realm request names the device realm it acts in as '
        'deviceRealm (its realm is the server\'s): an unknown one refused, '
        'a further realm\'s primary the one adopted', () async {
      await a.unlock(primaryPassword);
      await a.request('unlock', {'realm': 'work', 'password': _workPassword});
      Matcher refused(String kind, String reason) =>
          isA<TomSecretsAdminException>()
              .having((e) => e.kind, 'kind', kind)
              .having((e) => e.details['reason'], 'reason', reason);
      final adopt = {
        'server': 'https://tsm.example.org',
        'client': 'acme',
        'serverIdentity': base64.encode(List<int>.filled(64, 7)),
        'realm': 'home',
        'token': 'github_pat_demo',
      };
      await expectLater(
        a.request('serverRealm.adopt', {...adopt, 'deviceRealm': 'nowhere'}),
        throwsA(refused('not_found', 'realm')),
      );
      // The realm work's primary is a file: nothing to adopt there.
      await expectLater(
        a.request('serverRealm.adopt', {...adopt, 'deviceRealm': 'work'}),
        throwsA(refused('malformed', 'primary')),
      );
      final adopted = await a.request('serverRealm.adopted', {'realm': 'work'});
      expect(adopted['adopted'], isEmpty);
      expect(adopted['candidates'], isEmpty);
    });

    test('admin requests name the realm: status, the security profile and '
        'the audit are per realm', () async {
      await a.unlock(primaryPassword);
      await a.request('unlock', {'realm': 'work', 'password': _workPassword});
      final workStatus = await a.request('status', {'realm': 'work'});
      expect(workStatus['realm'], 'work');
      expect(workStatus.containsKey('realms'), isFalse);
      await expectLater(
        a.request('status', {'realm': 'nowhere'}),
        throwsA(
          isA<TomSecretsAdminException>()
              .having((e) => e.kind, 'kind', 'not_found')
              .having((e) => e.details['reason'], 'reason', 'realm'),
        ),
      );
      // The profile of the realm work, set by its approver (this device).
      final work = service.realmEngines['work']!;
      await a.requestSealed(
        'device.profile',
        fields: {
          'realm': 'work',
          'device': work.trust.device,
          'profile': 'dev-workstation',
        },
        sealed: {'password': utf8.encode(_workPassword)},
      );
      expect(work.securityProfile, TomSecretsSecurityProfile.devWorkstation);
      expect(service.securityProfile, TomSecretsSecurityProfile.production);
      expect(
        ((await a.request('status'))['securityProfile']! as Map)['profile'],
        'production',
      );
      expect(
        ((await a.request('status', {'realm': 'work'}))['securityProfile']!
            as Map)['profile'],
        'dev-workstation',
      );
      // Each realm's audit its own: the profile change is work's alone,
      // each realm records its own unlock.
      List<Object?> outcomes(Map<String, Object?> answer) => [
        for (final r in answer['records']! as List) (r as Map)['outcome'],
      ];
      final window = {
        'from': DateTime.now()
            .subtract(const Duration(hours: 1))
            .toUtc()
            .toIso8601String(),
        'to': DateTime.now()
            .add(const Duration(hours: 1))
            .toUtc()
            .toIso8601String(),
      };
      final workAudit = outcomes(
        await a.request('audit.query', {...window, 'realm': 'work'}),
      );
      final ownAudit = outcomes(await a.request('audit.query', window));
      expect(workAudit, containsAll(['unlock', 'security_profile']));
      expect(ownAudit, contains('unlock'));
      expect(ownAudit, isNot(contains('security_profile')));
    });
  });

  group('with the approvals', () {
    late TomSecretsAdminClient a;

    setUp(() async {
      service = await demo.start(transport: transport, policy: null);
      a = await admin();
      await a.unlock(primaryPassword);
      await a.request('unlock', {'realm': 'work', 'password': _workPassword});
      await a.request('subscribe');
    });

    Future<Map<String, Object?>> approve(
      Future<Map<String, Object?>> needed, {
      String? realm,
    }) async {
      final event = await needed;
      await a.request('approve', {
        'approvalId': event['approvalId'],
        'decision': 'always',
        'secret': 'ref',
        'realm': ?realm,
      });
      return event;
    }

    test('a grant of one realm does not serve in the other; each realm '
        'prompts for its own', () async {
      final c = await client();
      var needed = a.events.firstWhere((e) => e['op'] == 'approval_needed');
      final first = c.get('team/Api/Token');
      final event = await approve(needed);
      expect(event.containsKey('realm'), isFalse);
      expect((await first).text, 'demo-api-token');
      // Granted in the default realm: served again without a prompt.
      expect((await c.get('team/Api/Token')).text, 'demo-api-token');
      // The same reference in the realm work asks its own approvers.
      needed = a.events.firstWhere((e) => e['op'] == 'approval_needed');
      final other = c.get('work:team/Api/Token');
      final workEvent = await approve(needed, realm: 'work');
      expect(workEvent['realm'], 'work');
      expect((await other).text, 'work-api-token');
      // Each realm's grants are kept in its own primary.
      Future<List<Map<String, Object?>>> grants(String? realm) async => [
        for (final g
            in (await a.request('grants.list', {'realm': ?realm}))['grants']!
                as List)
          (g as Map).cast<String, Object?>(),
      ];
      expect((await grants(null)).length, 1);
      expect((await grants('work')).length, 1);
      expect(
        (await grants(null)).single['id'],
        isNot((await grants('work')).single['id']),
      );
    });

    test('a signed grant copied from one realm\'s primary into the other\'s '
        'does not count there', () async {
      final c = await client();
      final needed = a.events.firstWhere((e) => e['op'] == 'approval_needed');
      final first = c.get('primary/Db/Main');
      await approve(needed);
      expect((await first).text, 'demo-db-pw');
      await a.request('lock');
      // The default realm's grants, as signed, into the work primary.
      final from = await KdbxFormat().read(
        await File(demo.primaryPath).readAsBytes(),
        Credentials(ProtectedValue.fromString(primaryPassword)),
      );
      final to = await KdbxFormat().read(
        await File(workPrimary).readAsBytes(),
        Credentials(ProtectedValue.fromString(_workPassword)),
      );
      final source = TomSecretsGrantsGroup(from);
      final target = TomSecretsGrantsGroup(to);
      var copied = 0;
      for (final host in source.hosts) {
        for (final g in source.read(host, TomSecretsSignedKind.grant)) {
          target.write(host, TomSecretsSignedKind.grant, g);
          copied++;
        }
      }
      expect(copied, 1);
      await File(workPrimary).writeAsBytes(await to.save());
      await a.unlock(primaryPassword);
      await a.request('unlock', {'realm': 'work', 'password': _workPassword});
      // Granted in the default realm: served there.
      expect((await c.get('primary/Db/Main')).text, 'demo-db-pw');
      // The copy in the realm work: its approvers never signed it.
      final prompted = a.events.firstWhere((e) => e['op'] == 'approval_needed');
      final copiedAnswer = c.get('work:primary/Db/Main');
      final event = await prompted;
      expect(event['realm'], 'work');
      await a.request('approve', {
        'approvalId': event['approvalId'],
        'decision': 'never',
        'secret': 'ref',
        'realm': 'work',
      });
      await expectLater(copiedAnswer, _fails(TomSecretsErrorKind.denied));
    });
  });

  group('realm uids (protocol.md 6.15)', () {
    test('the uid is recorded from the primary at the unlock; the default '
        'legacy realm has none; a grant is signed in its realm', () async {
      service = await demo.start(transport: transport, policy: null);
      final a = await admin();
      await a.unlock(primaryPassword);
      await a.request('unlock', {'realm': 'work', 'password': _workPassword});
      await a.request('subscribe');
      final work = service.realmEngines['work']!;
      expect(service.realmUid, isNull);
      expect(work.realmUid, _workUid);
      expect(work.trust.realm, _workUid);
      expect(
        File(
          '${work.config.bootstrap.dataDirectory}${Platform.pathSeparator}'
          'realm-uid',
        ).readAsStringSync(),
        _workUid,
      );
      // A lasting answer in the realm work: its grant is signed in it.
      final c = await client();
      final needed = a.events.firstWhere((e) => e['op'] == 'approval_needed');
      final answer = c.get('work:team/Api/Token');
      final event = await needed;
      await a.request('approve', {
        'approvalId': event['approvalId'],
        'decision': 'always',
        'secret': 'ref',
        'realm': 'work',
      });
      expect((await answer).text, 'work-api-token');
      final key = [(await work.trust.approverKey()).publicKey];
      await a.request('lock');
      final file = await KdbxFormat().read(
        await File(workPrimary).readAsBytes(),
        Credentials(ProtectedValue.fromString(_workPassword)),
      );
      final grants = TomSecretsGrantsGroup(file);
      final grant = grants
          .read(grants.hosts.single, TomSecretsSignedKind.grant)
          .single;
      expect(
        await tomSecretsAcceptedBy(
          TomSecretsSignedLabels.grant,
          grant,
          key,
          realm: _workUid,
        ),
        isNotNull,
      );
      expect(
        await tomSecretsAcceptedBy(TomSecretsSignedLabels.grant, grant, key),
        isNull,
        reason: 'not as a legacy object',
      );
      expect(
        await tomSecretsAcceptedBy(
          TomSecretsSignedLabels.grant,
          grant,
          key,
          realm: tomSecretsNewRealmUid(),
        ),
        isNull,
        reason: 'not in another realm',
      );
    });

    test('a further realm\'s keychain items move from its name to its uid '
        'as soon as the uid is known', () async {
      final keychain = _Keychain();
      demo = await Demo.create(deviceKey: TomSecretsDeviceKeyMode.keychain);
      workPrimary = await _addWorkRealm(
        demo,
        deviceKey: TomSecretsDeviceKeyMode.keychain,
      );
      service = await demo.start(transport: transport, keychain: keychain);
      var a = await admin();
      await a.unlock(primaryPassword);
      await a.request('unlock', {'realm': 'work', 'password': _workPassword});
      const container = 'tsm.device-settings.demo-host';
      // The container key was written before the unlock knew the uid, and
      // moved to the uid's name once it did.
      expect(keychain.items, contains('tsm.realm.$_workUid.$container'));
      expect(
        keychain.items.keys.where((k) => k.startsWith('tsm.realm.work.')),
        isEmpty,
      );
      // The default realm keeps today's names.
      expect(keychain.items, contains(container));
      await service.stop();
      service = await demo.start(transport: transport, keychain: keychain);
      a = await admin();
      await a.request('unlock', {'realm': 'work', 'password': _workPassword});
      expect(service.realmEngines['work']!.isLocked, isFalse);
      expect(keychain.items, contains('tsm.realm.$_workUid.$container'));
      expect(
        keychain.items.keys.where((k) => k.startsWith('tsm.realm.work.')),
        isEmpty,
      );
    });

    test('the realm keychain reads the uid\'s name, moves an item kept under '
        'the local name, deletes both', () async {
      final inner = _Keychain()..items['tsm.realm.work.a'] = 'secret-a';
      final k = TomSecretsRealmKeychain(inner, 'work');
      expect(await k.read('a'), 'secret-a');
      k.uid = _workUid;
      expect(await k.read('a'), 'secret-a');
      Map<String, String> items() => {
        for (final MapEntry(:key, :value) in inner.items.entries)
          if (!key.endsWith(TomSecretsRealmKeychain.indexHandle)) key: value,
      };
      expect(items(), {'tsm.realm.$_workUid.a': 'secret-a'});
      await k.write('b', 'secret-b');
      expect(inner.items['tsm.realm.$_workUid.b'], 'secret-b');
      inner.items['tsm.realm.work.b'] = 'stale';
      await k.delete('b');
      expect(items().keys, ['tsm.realm.$_workUid.a']);
      expect(await k.handles(), {'a'});
      await k.deleteAll();
      expect(inner.items, isEmpty);
    });

    test('the realm keychain keeps an index of its handles: a write and a '
        'read add, a delete takes off; moveFallback moves every item kept '
        'under the name; a named prefix stays', () async {
      final inner = _Keychain();
      final byName = TomSecretsRealmKeychain(inner, 'work');
      await byName.write('a', '1');
      await byName.write('b', '2');
      expect(
        inner.items['tsm.realm.work.${TomSecretsRealmKeychain.indexHandle}'],
        '["a","b"]',
      );
      byName.uid = _workUid;
      await byName.moveFallback();
      expect(
        inner.items.keys.where((k) => k.startsWith('tsm.realm.work.')),
        isEmpty,
      );
      expect(await byName.handles(), {'a', 'b'});
      expect(await byName.read('b'), '2');
      // The default realm's view: today's names, indexed.
      final bare = TomSecretsRealmKeychain.named(inner, 'default', '');
      inner.items['tsm.old'] = 'kept before the index';
      expect(await bare.read('tsm.old'), 'kept before the index');
      await bare.write('tsm.new', 'x');
      expect(await bare.handles(), {'tsm.old', 'tsm.new'});
      await bare.delete('tsm.old');
      expect(inner.items.containsKey('tsm.old'), isFalse);
      expect(await bare.handles(), {'tsm.new'});
      // A named prefix does not follow a uid.
      final named = TomSecretsRealmKeychain.named(
        inner,
        'job',
        'tsm.realm.work.',
      )..uid = _workUid;
      expect(named.prefix, 'tsm.realm.work.');
    });
  });

  group('the bootstrap', () {
    test('a one-primary bootstrap is the realm default alone', () {
      final b = TomSecretsBootstrap.parse(
        'primary: file:/v/primary.kdbx\n',
        dataDirectory: '/d',
      );
      expect(b.realm, 'default');
      expect(b.realms, isEmpty);
      expect(b.primary, 'file:/v/primary.kdbx');
    });

    test('realms: and primaries: add realms; the realm of primary: is the '
        'default', () {
      final b = TomSecretsBootstrap.parse(
        'primary: file:/v/primary.kdbx\n'
        'realms:\n'
        '  - name: work\n'
        '    primary: github:acme/vault/primary.kdbx\n'
        'primaries:\n'
        '  - name: family\n'
        '    locator: file:/v/family.kdbx\n',
        dataDirectory: '/d',
      );
      expect(b.realm, 'default');
      expect([for (final r in b.realms) r.name], ['work', 'family']);
      expect(b.realms.first.primary, 'github:acme/vault/primary.kdbx');
      final work = b.forRealm(b.realms.first);
      expect(work.realm, 'work');
      expect(work.primary, 'github:acme/vault/primary.kdbx');
      final sep = Platform.pathSeparator;
      expect(work.dataDirectory, '/d${sep}realms${sep}work');
      expect(work.realms, isEmpty);
    });

    test('without primary: the realm marked default (or default_realm) is '
        'the default; server key files as a list', () {
      final b = TomSecretsBootstrap.parse(
        'realms:\n'
        '  - name: home\n'
        '    primary: file:/v/home.kdbx\n'
        '  - name: work\n'
        '    primary: file:/v/work.kdbx\n'
        '    default: true\n',
        dataDirectory: '/d',
      );
      expect(b.realm, 'work');
      expect(b.primary, 'file:/v/work.kdbx');
      expect([for (final r in b.realms) r.name], ['home']);
      final s = TomSecretsBootstrap.parse(
        'host_keys:\n'
        '  - name: ops\n'
        '    locator: github:acme/control/hosts/a.tsmx\n'
        '  - name: lab\n'
        '    locator: github:lab/control/hosts/a.tsmx\n'
        'default_realm: lab\n',
        dataDirectory: '/d',
      );
      expect(s.realm, 'lab');
      expect(s.serverMode, isTrue);
      expect(s.hostKeys, 'github:lab/control/hosts/a.tsmx');
      expect(s.realms.single.hostKeys, 'github:acme/control/hosts/a.tsmx');
    });

    test('the editors keep every other line: a realm added, renamed, made '
        'the default and back, removed', () {
      const original =
          '# The device.\n'
          'primary: file:/v/primary.kdbx   # its own\n'
          'device_key: keychain\n'
          'realms:\n'
          '  # The office.\n'
          '  - name: work\n'
          '    primary: file:/v/work.kdbx\n'
          '\n'
          '# The end.\n';
      TomSecretsBootstrap read(String yaml) =>
          TomSecretsBootstrap.parse(yaml, dataDirectory: '/d');
      final added = tomSecretsBootstrapWithRealm(
        original,
        const TomSecretsRealmEntry(name: 'home', primary: 'file:/v/home.kdbx'),
      );
      expect(added, contains('# The office.\n  - name: work\n'));
      expect(
        added,
        contains(
          '    primary: file:/v/work.kdbx\n  - name: home\n'
          '    primary: "file:/v/home.kdbx"\n\n# The end.\n',
        ),
      );
      expect([for (final r in read(added).realms) r.name], ['work', 'home']);
      final renamed = tomSecretsBootstrapRenamingRealm(added, 'home', 'house');
      expect([for (final r in read(renamed).realms) r.name], ['work', 'house']);
      expect(renamed, startsWith('# The device.\n'));
      final moved = tomSecretsBootstrapWithDefaultRealm(
        renamed,
        'house',
        formerName: 'default',
      );
      final m = read(moved);
      expect(m.realm, 'house');
      expect(m.primary, 'file:/v/home.kdbx');
      expect([for (final r in m.realms) r.name], ['work', 'default']);
      expect(moved, contains('# The end.\n'));
      expect(moved, contains('device_key: keychain\n'));
      final back = tomSecretsBootstrapWithDefaultRealm(
        moved,
        'default',
        formerName: 'house',
      );
      expect(read(back).realm, 'default');
      expect(read(back).primary, 'file:/v/primary.kdbx');
      final removed = tomSecretsBootstrapWithoutRealm(back, 'house');
      expect([for (final r in read(removed).realms) r.name], ['work']);
      // Without realms: the list is made at the end, and goes again.
      const plain = 'primary: file:/a\n';
      final one = tomSecretsBootstrapWithRealm(
        plain,
        const TomSecretsRealmEntry(name: 'w', primary: 'file:/b'),
      );
      expect(
        one,
        'primary: file:/a\nrealms:\n  - name: w\n    primary: "file:/b"\n',
      );
      expect(tomSecretsBootstrapWithoutRealm(one, 'w'), plain);
      expect(
        () => tomSecretsBootstrapWithoutRealm(plain, 'w'),
        throwsFormatException,
      );
      expect(
        () => tomSecretsBootstrapWithRealm(
          'primary: file:/a\nrealms: []\n',
          const TomSecretsRealmEntry(name: 'w', primary: 'file:/b'),
        ),
        throwsFormatException,
      );
    });

    test('refused: a name twice, a bad name, an unknown default, a default '
        'other than the realm of primary:', () {
      for (final yaml in [
        'primary: file:/a\nrealms:\n  - name: default\n    primary: file:/b\n',
        'primary: file:/a\nrealms:\n  - name: "a/b"\n    primary: file:/b\n',
        'primary: file:/a\ndefault_realm: nowhere\n',
        'primary: file:/a\nrealms:\n  - name: w\n    primary: file:/b\n'
            'default_realm: w\n',
        'realms:\n  - name: w\n',
      ]) {
        expect(
          () => TomSecretsBootstrap.parse(yaml, dataDirectory: '/d'),
          throwsFormatException,
          reason: yaml,
        );
      }
    });
  });
}
