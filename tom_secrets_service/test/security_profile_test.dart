// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Device security profiles (protocol.md 6.12) on a desktop and on a server
/// in server mode. The demo's `team` vault is a development vault, `ops` a
/// system vault, the primary a personal one.
///
/// - A device without a profile is `production`: a development secret gets
///   no relaxation (a program carrying an injection variable is refused),
///   and a local setting that would relax it is ignored and named.
/// - `dev-workstation` serves development (relaxed), personal and shared
///   vaults, no system vault, at once after the change; a setting turns a
///   relaxation off.
/// - `dev-server` serves development vaults only; a served-stores list
///   naming another kind is refused.
/// - A development profile needs the master password typed again; back to
///   `production` needs none; every change is audited, told to the
///   subscribers, and named in status and in the approval prompt.
/// - A server made `dev-server` by its approver: the statement in its key
///   file, the system vault taken off; giving it the system vault again is
///   refused; a key file that names one anyway is refused when the server
///   opens it.
///
/// Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 3))
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

/// This process measured as is, with [injection] when set.
final class _As implements TomSecretsPeerMeasurer {
  List<String>? injection;
  final TomSecretsPeerMeasurer inner = TomSecretsSystemPeerMeasurer();

  @override
  Future<TomSecretsPeerMeasurement> measure(Socket socket) async {
    final m = await inner.measure(socket);
    if (m is! TomSecretsPeerMeasured) return m;
    return TomSecretsPeerMeasured(
      TomSecretsIdentity.fromJson({
        ...m.identity.toJson(),
        'injection': ?injection,
      }),
      binding: m.binding,
    );
  }
}

const _opsPassword = 'ops-demo-pw';

/// Makes `team` a development vault and adds `ops`, a system vault, to the
/// primary's list of [demo].
Future<void> _prepare(Demo demo) async {
  final team = await KdbxFormat().read(
    await File(demo.teamPath).readAsBytes(),
    Credentials(ProtectedValue.fromString(teamPassword)),
  );
  TomSecretsMetadata(
    store: 'team',
    kind: TomSecretsVaultKind.development,
  ).writeTo(team);
  await File(demo.teamPath).writeAsBytes(await team.save());
  final ops = tomSecretsNewVault(
    Credentials(ProtectedValue.fromString(_opsPassword)),
    'ops',
    argon2: testArgon2,
  );
  TomSecretsMetadata(
    store: 'ops',
    kind: TomSecretsVaultKind.system,
  ).writeTo(ops);
  addDemoEntry(ops, ['Db'], 'Root', 'demo-ops-root');
  await File('${demo.dir}/ops.kdbx').writeAsBytes(await ops.save());
  final primary = await KdbxFormat().read(
    await File(demo.primaryPath).readAsBytes(),
    Credentials(ProtectedValue.fromString(primaryPassword)),
  );
  TomSecretsPrimaryVaults(primary).put(
    TomSecretsVaultKeys(
      name: 'ops',
      locator: 'file:${demo.dir}/ops.kdbx',
      password: _opsPassword,
    ),
  );
  await File(demo.primaryPath).writeAsBytes(await primary.save());
}

Matcher _error(String kind, [String? reason]) => throwsA(
  isA<TomSecretsAdminException>()
      .having((e) => e.kind, 'kind', kind)
      .having((e) => e.details['reason'], 'reason', reason ?? anything),
);

Matcher _refused(String reason) => throwsA(
  isA<TomSecretsClientException>().having((e) => e.reason, 'reason', reason),
);

void main() {
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  group('on a desktop', () {
    late Demo demo;
    late _As peer;
    late TomSecretsService service;
    late TomSecretsAdminClient admin;

    setUp(() async {
      demo = await Demo.create();
      await _prepare(demo);
      peer = _As();
      service = await demo.start(transport: transport, peerMeasurer: peer);
      admin = await TomSecretsAdminClient.connect(
        demo.runtime(transport),
        demo.adminKey,
      );
      addTearDown(admin.close);
      await admin.unlock(primaryPassword);
    });

    Future<TomSecretsClient> client() async {
      final c = await TomSecretsClient.connect(
        clientName: 'demo-profile',
        environment: demo.clientEnvironment(),
      );
      addTearDown(c.close);
      return c;
    }

    Future<Map<String, Object?>> profileOf() async =>
        ((await admin.request('status'))['securityProfile']! as Map)
            .cast<String, Object?>();

    Future<void> setProfile(String profile, {String? password}) =>
        password == null
        ? admin.request('device.profile', {
            'device': service.trust.device,
            'profile': profile,
          })
        : admin.requestSealed(
            'device.profile',
            fields: {'device': service.trust.device, 'profile': profile},
            sealed: {'password': utf8.encode(password)},
          );

    Future<void> settings(Map<String, Object?> security) async {
      final device = (await admin.request('settings.get'))['device']! as Map;
      await admin.request('settings.set', {
        'device': {...device, 'security': security},
      });
    }

    test(
      'a device without a profile is production: no relaxation for a '
      'development secret, a looser local setting ignored and named',
      () async {
        expect(await profileOf(), {'profile': 'production'});
        expect(service.securityProfile, TomSecretsSecurityProfile.production);
        peer.injection = ['NODE_OPTIONS'];
        final c = await client();
        await expectLater(c.get('team/Api/Token'), _refused('injected'));
        await settings({'injectionVariables': true});
        expect(await profileOf(), {
          'profile': 'production',
          'ignored': ['security.injectionVariables'],
        });
        await expectLater(c.get('team/Api/Token'), _refused('injected'));
      },
    );

    test('dev-workstation: development relaxed, personal served, no system '
        'vault, at once; a setting turns a relaxation off', () async {
      final c = await client();
      expect((await c.get('ops/Db/Root')).text, 'demo-ops-root');
      await setProfile('dev-workstation', password: primaryPassword);
      final p = await profileOf();
      expect(p['profile'], 'dev-workstation');
      expect(p['approver'], service.trust.device);
      await expectLater(
        c.get('ops/Db/Root'),
        throwsA(
          isA<TomSecretsClientException>().having(
            (e) => e.kind,
            'kind',
            TomSecretsErrorKind.notFound,
          ),
        ),
        reason: 'a system vault is not served',
      );
      expect((await c.get('primary/Db/Main')).text, 'demo-db-pw');
      // A program carrying an injection variable (measured as it connects).
      peer.injection = ['NODE_OPTIONS'];
      final injected = await client();
      expect((await injected.get('team/Api/Token')).text, 'demo-api-token');
      // The full checks for a personal secret on every profile.
      await expectLater(injected.get('primary/Db/Main'), _refused('injected'));
      // A request mixing both is decided strictly.
      await expectLater(
        injected.getMany(const [
          TomSecretRequest('team/Api/Token'),
          TomSecretRequest('primary/Db/Main'),
        ]),
        _refused('injected'),
      );
      // Tightened locally.
      await settings({'injectionVariables': false});
      await expectLater(injected.get('team/Api/Token'), _refused('injected'));
    });

    test('allowedInjectionVariables on a development profile: the named '
        'variables let through for development secrets only, also with the '
        'broad relaxation off; never for a personal secret (decision 83)', () async {
      await setProfile('dev-workstation', password: primaryPassword);
      final device = (await admin.request('settings.get'))['device']! as Map;
      await admin.request('settings.set', {
        'device': {
          ...device,
          'security': {'injectionVariables': false},
          'allowedInjectionVariables': ['NODE_OPTIONS'],
        },
      });
      expect(
        (await profileOf())['ignored'],
        isNull,
        reason: 'it applies on this profile',
      );
      peer.injection = ['NODE_OPTIONS'];
      final named = await client();
      expect((await named.get('team/Api/Token')).text, 'demo-api-token');
      await expectLater(named.get('primary/Db/Main'), _refused('injected'));
      await expectLater(
        named.getMany(const [
          TomSecretRequest('team/Api/Token'),
          TomSecretRequest('primary/Db/Main'),
        ]),
        _refused('injected'),
      );
      // One the list does not name is refused, naming it alone.
      peer.injection = ['NODE_OPTIONS', 'LD_PRELOAD'];
      final other = await client();
      await expectLater(
        other.get('team/Api/Token'),
        throwsA(
          isA<TomSecretsClientException>().having(
            (e) => e.details['variables'],
            'variables',
            ['LD_PRELOAD'],
          ),
        ),
      );
      // Back on production the list applies to nothing and is named.
      await setProfile('production');
      // (`security.injectionVariables: false` only tightens: not ignored.)
      expect((await profileOf())['ignored'], ['allowedInjectionVariables']);
      peer.injection = ['NODE_OPTIONS'];
      final back = await client();
      await expectLater(back.get('team/Api/Token'), _refused('injected'));
    });

    test('dev-server: development vaults only; a served-stores list naming '
        'another kind is refused', () async {
      await setProfile('dev-server', password: primaryPassword);
      final c = await client();
      expect((await c.get('team/Api/Token')).text, 'demo-api-token');
      for (final ref in ['primary/Db/Main', 'ops/Db/Root']) {
        await expectLater(
          c.get(ref),
          throwsA(
            isA<TomSecretsClientException>().having(
              (e) => e.kind,
              'kind',
              TomSecretsErrorKind.notFound,
            ),
          ),
          reason: ref,
        );
      }
      await expectLater(
        admin.request('settings.set', {
          'device': {
            ...(await admin.request('settings.get'))['device']! as Map,
            'servedStores': ['team', 'ops'],
          },
        }),
        _error('denied', 'profile'),
      );
    });

    test('a development profile needs the master password typed again; '
        'production none; each change audited and told, the prompt names '
        'it', () async {
      await expectLater(
        setProfile('dev-workstation'),
        _error('denied', 'password_needed'),
      );
      await expectLater(
        setProfile('dev-workstation', password: 'wrong-password'),
        _error('denied', 'bad_password'),
      );
      await admin.request('subscribe');
      final told = admin.events.firstWhere(
        (e) => e['op'] == 'security_profile',
      );
      await setProfile('dev-workstation', password: primaryPassword);
      expect((await told)['profile'], 'dev-workstation');
      await setProfile('production');
      expect((await profileOf())['profile'], 'production');
      final from = DateTime.now().toUtc().subtract(const Duration(hours: 1));
      final records =
          (await admin.request('audit.query', {
                'from': from.toIso8601String(),
                'to': DateTime.now()
                    .toUtc()
                    .add(const Duration(hours: 1))
                    .toIso8601String(),
              }))['records']!
              as List;
      expect(
        [
          for (final r in records.cast<Map>())
            if (r['outcome'] == 'security_profile') (r['refs'] as List).single,
        ],
        [
          'profile:${service.trust.device}=dev-workstation',
          'profile:${service.trust.device}=production',
        ],
      );
      // An unknown profile is refused, not taken as production.
      await expectLater(
        setProfile('open-door', password: primaryPassword),
        _error('malformed', 'profile'),
      );
    });

    test('the approval prompt names the profile', () async {
      // A second service with its approvals on.
      final other = await Demo.create();
      final s = await other.start(transport: transport, policy: null);
      final a = await TomSecretsAdminClient.connect(
        other.runtime(transport),
        other.adminKey,
      );
      addTearDown(a.close);
      await a.unlock(primaryPassword);
      await a.requestSealed(
        'device.profile',
        fields: {'device': s.trust.device, 'profile': 'dev-workstation'},
        sealed: {'password': utf8.encode(primaryPassword)},
      );
      await a.request('subscribe');
      final prompt = a.events.firstWhere((e) => e['op'] == 'approval_needed');
      final c = await TomSecretsClient.connect(
        clientName: 'demo-profile',
        environment: other.clientEnvironment(),
      );
      addTearDown(c.close);
      // Its refusal handled from the start: it may arrive before the
      // approve request's own answer.
      final pending = c
          .get('primary/Db/Main')
          .then<void>((_) {}, onError: (Object _) {});
      final event = await prompt;
      expect(event['profile'], 'dev-workstation');
      await a.request('approve', {
        'approvalId': event['approvalId'],
        'decision': 'never',
        'secret': 'ref',
      });
      await pending;
    });
  });

  group('on a server in server mode', () {
    late Demo demoA;
    late Demo demoB;
    late TomSecretsService mbp;
    late TomSecretsService srv;
    late TomSecretsAdminClient adminA;
    late TomSecretsAdminClient adminB;

    String keyFilePath() => '${demoA.dir}/${tomSecretsHostKeysPath('srv')}';

    setUp(() async {
      demoA = await Demo.create();
      await _prepare(demoA);
      demoB = await Demo.create();
      demoB.bootstrap = TomSecretsBootstrap(
        hostKeys: 'file:${keyFilePath()}',
        dataDirectory: '${demoB.dir}/data',
      );
      mbp = await demoA.start(transport: transport, host: 'mbp');
      srv = await demoB.start(transport: transport, host: 'srv');
      adminA = await TomSecretsAdminClient.connect(
        demoA.runtime(transport),
        demoA.adminKey,
      );
      addTearDown(adminA.close);
      adminB = await TomSecretsAdminClient.connect(
        demoB.runtime(transport),
        demoB.adminKey,
      );
      addTearDown(adminB.close);
      await adminA.unlock(primaryPassword);
      await adminB.request('unlock');
      final tokenKey = Uint8List(32)..[0] = 5;
      srv.trust.approvers.add(
        TomSecretsRecordedApprover(
          device: 'mbp',
          approverKey: (await mbp.trust.approverKey()).publicKey,
          linkKey: (await mbp.trust.linkKey()).publicKey,
          tokenKey: tokenKey,
        ),
      );
      await srv.writeTrust();
      mbp.trust.hosts.add(
        TomSecretsRecordedHost(
          host: 'srv',
          linkKey: (await srv.trust.linkKey()).publicKey,
          tokenKey: tokenKey,
        ),
      );
      await mbp.writeTrust();
      await adminA.request('lock');
      final primary = await KdbxFormat().read(
        File(demoA.primaryPath).readAsBytesSync(),
        Credentials(ProtectedValue.fromString(primaryPassword)),
      );
      TomSecretsDeviceRecords(primary).put(
        TomSecretsDeviceRecord(
          device: 'srv',
          paired: DateTime.utc(2026, 12),
          approverKey: (await srv.trust.approverKey()).publicKey.toJson(),
          outerKey: (await srv.trust.slotKey()).publicKey.toBase64(),
          serverMode: true,
        ),
      );
      File(demoA.primaryPath).writeAsBytesSync(await primary.save());
      await adminA.unlock(primaryPassword);
      await adminA.request('host.keys.set', {
        'host': 'srv',
        'vaults': ['team', 'ops'],
      });
      await adminB.request('reload');
      expect(srv.vaults.resolver!.stores.map((s) => s.name).toSet(), {
        'team',
        'ops',
      });
    });

    Future<Map<String, Object?>> statusB() async =>
        (await adminB.request('status')).cast<String, Object?>();

    test('made dev-server by its approver: the statement in its key file, '
        'the system vault taken off; giving it again refused', () async {
      await adminA.requestSealed(
        'device.profile',
        fields: {'device': 'srv', 'profile': 'dev-server'},
        sealed: {'password': utf8.encode(primaryPassword)},
      );
      await adminB.request('reload');
      final status = await statusB();
      expect((status['securityProfile']! as Map)['profile'], 'dev-server');
      expect((status['securityProfile']! as Map)['approver'], 'mbp');
      expect(srv.vaults.resolver!.stores.map((s) => s.name).toList(), ['team']);
      await expectLater(
        adminA.request('host.keys.set', {
          'host': 'srv',
          'vaults': ['team', 'ops'],
        }),
        _error('denied', 'profile'),
      );
    });

    test('a dev-server lacking core dumps off and attaching denied starts '
        'with warnings (tsm_vuln28); production would refuse', () async {
      await adminA.requestSealed(
        'device.profile',
        fields: {'device': 'srv', 'profile': 'dev-server'},
        sealed: {'password': utf8.encode(primaryPassword)},
      );
      await adminB.close();
      await srv.stop();
      srv = await demoB.start(
        transport: transport,
        host: 'srv',
        harden: () => const {'noCoreDumps': false},
        serverHardening: () =>
            const TomSecretsServerHardening(memoryLocked: true),
      );
      adminB = await TomSecretsAdminClient.connect(
        demoB.runtime(transport),
        demoB.adminKey,
      );
      addTearDown(adminB.close);
      await adminB.request('unlock');
      final status = await statusB();
      expect(status['locked'], isFalse);
      expect((status['securityProfile']! as Map)['profile'], 'dev-server');
      expect(
        [
          for (final w in status['hardeningWarnings']! as List)
            (w as Map)['kind'],
        ],
        ['core_dumps', 'attach'],
      );
      expect(srv.vaults.resolver!.stores.map((s) => s.name).toList(), ['team']);
    });

    test('a key file naming a system vault for a dev-server is refused when '
        'the server opens it: nothing is served', () async {
      await adminA.requestSealed(
        'device.profile',
        fields: {'device': 'srv', 'profile': 'dev-server'},
        sealed: {'password': utf8.encode(primaryPassword)},
      );
      // Another writer (an older approver) puts the system vault back.
      final slot = await mbp.trust.slotKey();
      final approver = await mbp.trust.approverKey();
      final keys = await tomSecretsOpenHostKeys(
        File(keyFilePath()).readAsBytesSync(),
        host: 'srv',
        secret: slot,
        trusted: [approver.publicKey],
      );
      final ops = TomSecretsPrimaryVaults(mbp.primary!).byName('ops')!;
      final sealed = await tomSecretsSealHostKeys(
        keys.withVault(ops).withApprovers(keys.approvers),
        writer: 'mbp',
        signer: approver,
        serverSlot: (await srv.trust.slotKey()).publicKey,
        written: DateTime.now().toUtc(),
      );
      File(keyFilePath()).writeAsBytesSync(sealed.file);
      await adminB.request('reload');
      final status = await statusB();
      expect(status['hostKeys'], containsPair('reason', 'profile'));
      expect((status['securityProfile']! as Map)['refused'], 'ops');
      expect(srv.vaults.resolver!.stores, isEmpty);
    });
  });
}
