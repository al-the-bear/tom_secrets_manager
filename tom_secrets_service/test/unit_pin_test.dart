// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Grants pinned to the systemd unit (protocol.md 7.1, 7.3; tsm_vuln28):
/// the unit read from a process's cgroup (a system unit's `.service`, never
/// a user manager's or a delegated sub-cgroup's name), the approval that
/// pins its grant to it, the same program refused outside it (`denied`,
/// reason `unit`) and served inside, and a pre-approval naming a unit.
/// The cgroup is a fake the measurer reads; demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

/// This process measured with the unit its fake [cgroup] names.
final class _InCgroup implements TomSecretsPeerMeasurer {
  _InCgroup(this.cgroup);

  String cgroup;
  final TomSecretsPeerMeasurer inner = TomSecretsSystemPeerMeasurer();

  @override
  Future<TomSecretsPeerMeasurement> measure(Socket socket) async {
    final m = await inner.measure(socket);
    if (m is! TomSecretsPeerMeasured) return m;
    return TomSecretsPeerMeasured(
      TomSecretsIdentity.fromJson({
        ...m.identity.toJson(),
        'unit': ?tomSecretsSystemdUnitOf(cgroup),
      }),
      binding: m.binding,
    );
  }
}

const _deploy = '0::/system.slice/deploy.service\n';
const _other = '0::/system.slice/other.service\n';
const _session = '0::/user.slice/user-1000.slice/session-3.scope\n';

void main() {
  group('the unit from the cgroup', () {
    test('a system unit, cgroup v2 and v1', () {
      expect(tomSecretsSystemdUnitOf(_deploy), 'deploy.service');
      expect(
        tomSecretsSystemdUnitOf('0::/apps.slice/web.service\n'),
        'web.service',
      );
      expect(
        tomSecretsSystemdUnitOf(
          '12:pids:/system.slice/deploy.service\n'
          '1:name=systemd:/system.slice/deploy.service\n',
        ),
        'deploy.service',
      );
    });

    test('a delegated sub-cgroup cannot name another unit', () {
      expect(
        tomSecretsSystemdUnitOf(
          '0::/system.slice/deploy.service/payload/other.service\n',
        ),
        'deploy.service',
      );
    });

    test('a user manager\'s units, a session and no service are none', () {
      expect(
        tomSecretsSystemdUnitOf(
          '0::/user.slice/user-1000.slice/user@1000.service/app.slice/'
          'deploy.service\n',
        ),
        isNull,
      );
      expect(tomSecretsSystemdUnitOf(_session), isNull);
      expect(tomSecretsSystemdUnitOf('0::/\n'), isNull);
      expect(tomSecretsSystemdUnitOf(''), isNull);
    });

    test('this process\'s own on Linux reads without error', () {
      final info = tomSecretsProcessInfo(pid);
      expect(info, isNotNull);
      if (!Platform.isLinux) expect(info!.unit, isNull);
    });
  });

  group('the service', () {
    late Demo demo;
    late _InCgroup peer;
    late TomSecretsAdminClient admin;

    setUp(() async {
      demo = await Demo.create();
      peer = _InCgroup(_deploy);
      await demo.start(policy: null, peerMeasurer: peer);
      admin = await TomSecretsAdminClient.connect(
        demo.runtime(),
        demo.adminKey,
      );
      addTearDown(admin.close);
      await admin.unlock(primaryPassword);
      await admin.request('subscribe');
    });

    Future<TomSecretsClient> client() async {
      final c = await TomSecretsClient.connect(
        clientName: 'demo-unit',
        environment: demo.clientEnvironment(),
      );
      addTearDown(c.close);
      return c;
    }

    /// Asks for the token, answers the prompt always ([unit]: pinned to
    /// the unit), and answers the grant written.
    Future<Map> approveAlways({required bool unit}) async {
      final needed = admin.events.firstWhere(
        (e) => e['op'] == 'approval_needed',
      );
      final value = (await client()).get('team/Api/Token');
      final event = await needed;
      expect((event['identity'] as Map)['unit'], 'deploy.service');
      await admin.request('approve', {
        'approvalId': event['approvalId'],
        'decision': 'always',
        'secret': 'ref',
        if (unit) 'unit': true,
      });
      expect((await value).text, 'demo-api-token');
      final grants = (await admin.request('grants.list'))['grants']! as List;
      return grants.cast<Map>().single;
    }

    Matcher deniedFor(String reason) => throwsA(
      isA<TomSecretsClientException>()
          .having((e) => e.kind, 'kind', TomSecretsErrorKind.denied)
          .having((e) => e.reason, 'reason', reason),
    );

    test('pinned at the approval: served inside its unit, refused outside '
        'it and in another unit without a prompt; audited', () async {
      final grant = await approveAlways(unit: true);
      expect(grant['unit'], 'deploy.service');
      expect(
        (await (await client()).get('team/Api/Token')).text,
        'demo-api-token',
      );
      var prompted = false;
      admin.events
          .where((e) => e['op'] == 'approval_needed')
          .listen((_) => prompted = true);
      peer.cgroup = _session;
      await expectLater(
        (await client()).get('team/Api/Token'),
        deniedFor('unit'),
      );
      peer.cgroup = _other;
      await expectLater(
        (await client()).get('team/Api/Token'),
        deniedFor('unit'),
      );
      expect(prompted, isFalse);
      peer.cgroup = _deploy;
      expect(
        (await (await client()).get('team/Api/Token')).text,
        'demo-api-token',
      );
      final records =
          (await admin.request('audit.query', {
                'from': DateTime.utc(2000).toIso8601String(),
                'to': DateTime.utc(2100).toIso8601String(),
              }))['records']!
              as List;
      expect(
        records.cast<Map>().where((r) => r['outcome'] == 'denied:unit'),
        hasLength(2),
      );
    });

    test('unticked: the grant names no unit and holds outside it', () async {
      final grant = await approveAlways(unit: false);
      expect(grant.containsKey('unit'), isFalse);
      peer.cgroup = _session;
      expect(
        (await (await client()).get('team/Api/Token')).text,
        'demo-api-token',
      );
    });

    test(
      'a pre-approval names the unit; a malformed unit is refused',
      () async {
        final self = tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!);
        Future<void> add(Object? unit) => admin.request('grants.add', {
          'grant': {
            'host': 'demo-host',
            'subject': self.kind == 'script'
                ? 'script ${self.interpreter} ${self.script}'
                : 'exe ${self.exe}',
            'secret': 'all',
            'decision': 'allow',
            'unit': unit,
          },
        });
        for (final bad in ['deploy', '../x.service', 'a b.service', 42]) {
          await expectLater(
            add(bad),
            throwsA(isA<TomSecretsAdminException>()),
            reason: '$bad',
          );
        }
        await add('deploy.service');
        expect(
          (await (await client()).get('team/Api/Token')).text,
          'demo-api-token',
        );
        peer.cgroup = _other;
        await expectLater(
          (await client()).get('team/Api/Token'),
          deniedFor('unit'),
        );
      },
    );
  });
}
