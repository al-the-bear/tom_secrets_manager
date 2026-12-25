// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A rolling update of a server group (protocol.md 6.31, 6.32):
/// `mbp` approves the group `web-api` and is its policy's enrollment agent;
/// three members run version n-1 (reading the group file in format 1).
/// They are updated one at a time to version n (reading format 2): each
/// restarted member reports its versions through its audit (shipped into
/// the group's control location, which mbp collects), mbp writes them
/// into its entry, and while any active member still reports format 1 the
/// writers keep writing format 1; once all report 2 they write 2. Every
/// member serves the group's secret before and after each step. A machine
/// two protocol versions apart is not admitted; one a version behind is.
/// Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 5))
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'approvals_test.dart' show FixedMeasurer;
import 'server_read_only_test.dart' show MemoryMailbox;
import 'support/setup.dart';
import 'support/workload_fakes.dart';

const _relay = 'tsm:https://relay.example';
const _group = 'web-api';

/// The versions of n-1 and n: n reads the group file in format 2.
Map<String, Object?> _versions(
  String service,
  int groupKeys, {
  int protocol = 1,
}) => {
  'service': service,
  'protocol': protocol,
  'features': const ['binary'],
  'state': {'container': 1, 'hostKeys': 1, 'groupKeys': groupKeys},
};

final _older = _versions('0.99.1', 1);
final _newer = _versions('0.100.0', 2);

void main() {
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  Future<void> until(
    FutureOr<bool> Function() done,
    String what, {
    Duration within = const Duration(seconds: 20),
  }) async {
    final end = DateTime.now().add(within);
    while (DateTime.now().isBefore(end)) {
      if (await done()) return;
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
    fail('not within $within: $what');
  }

  test('a group updates member by member: the writers write the format '
      'every member reads until all report the newer one; every member '
      'serves throughout; protocol n and n-1 side by side', () async {
    final mailbox = MemoryMailbox();
    final signer = DemoTokenSigner();
    final providers = DemoIdentityProviders(signer);

    // ── mbp ─────────────────────────────────────────────────────────────
    final demoA = await Demo.create();
    final mbp = await demoA.start(
      transport: transport,
      host: 'mbp',
      keychain: TomInMemorySecretStore(),
      linkRelayFor: mailbox.client,
      waitingRefresh: const Duration(milliseconds: 300),
      workloadClient: providers.client,
    );
    final adminA = await TomSecretsAdminClient.connect(
      demoA.runtime(transport),
      demoA.adminKey,
    );
    addTearDown(adminA.close);
    await adminA.unlock(primaryPassword);
    await adminA.request('relay.token.set', {
      'relay': _relay,
      'token': mailbox.token,
    });
    // A writable group with a control location of its own: the members
    // ship their audit (their version reports) there, and mbp collects it.
    final control = Directory('${demoA.dir}/control')..createSync();
    await adminA.request('group.create', {
      'group': _group,
      'vaults': ['team'],
      'relays': [_relay],
      'readOnly': false,
      'control': 'file:${control.path}',
    });
    final groupFile = '${control.path}/${tomSecretsGroupKeysPath(_group)}';
    await adminA.request('group.policy.set', {
      'group': _group,
      'policy': {
        'rules': [
          {
            'platform': 'kubernetes',
            'match': {
              'issuer': demoClusterIssuer,
              'namespace': 'web',
              'serviceAccount': 'web-api',
            },
            'jwks': signer.keySet,
          },
        ],
        'maxMembers': 8,
        'staleAfter': 7 * 24 * 3600,
      },
    });
    final bundle = TomSecretsEnrollmentBundle.fromJson(
      ((await adminA.request('group.bundle', {'group': _group}))['bundle']!
              as Map)
          .cast<String, Object?>(),
    );
    final program = File('${demoA.dir}/opt/web-api/bin/server')
      ..createSync(recursive: true)
      ..writeAsStringSync('build 1');
    await adminA.request('grants.add', {
      'grant': {
        'host': tomSecretsGroupHost(_group),
        'subject': 'exe ${program.path}',
        'secret': 'team/Api/Token',
        'decision': 'allow',
        'pin': 'off',
      },
    });

    Future<List<Map>> members() async => [
      for (final m
          in (await adminA.request('group.members', {
                'group': _group,
              }))['members']!
              as List)
        m as Map,
    ];

    /// The format the writers write, as mbp reads the group file now.
    Future<int> writeFormat() async {
      final slot = await mbp.trust.slotKey();
      try {
        final keys = await tomSecretsOpenGroupKeys(
          File(groupFile).readAsBytesSync(),
          group: _group,
          secret: slot,
          trusted: [(await mbp.trust.approverKey()).publicKey],
        );
        return keys.writeStateVersionReading(2);
      } finally {
        slot.dispose();
      }
    }

    TomSecretsBootstrap bootstrapOf(Demo demo) => TomSecretsBootstrap(
      hostKeys: 'file:$groupFile',
      dataDirectory: '${demo.dir}/data',
    );

    Future<TomSecretsService> startMember(
      Demo demo,
      String device,
      Map<String, Object?> versions,
    ) => demo.start(
      transport: transport,
      host: device,
      policy: null,
      linkRelayFor: mailbox.client,
      waitingRefresh: const Duration(milliseconds: 300),
      waitingPublishDelay: const Duration(milliseconds: 100),
      versions: versions,
      peerMeasurer: FixedMeasurer(
        TomSecretsIdentity(
          kind: 'exe',
          exe: program.path,
          args: const [],
          cwd: '/',
          uid: tomSecretsOwnUid()!,
        ),
      ),
    );

    /// Enrolls [device] with [versions] (its request's); answers whether
    /// the policy admitted it.
    Future<
      ({
        TomSecretsService service,
        TomSecretsAdminClient admin,
        Demo demo,
        bool admitted,
      })
    >
    enroll(String device, Map<String, Object?> versions) async {
      final demo = await Demo.create();
      demo.bootstrap = bootstrapOf(demo);
      final service = await startMember(demo, device, versions);
      final admin = await TomSecretsAdminClient.connect(
        demo.runtime(transport),
        demo.adminKey,
      );
      await admin.request('unlock');
      service.trust.approvers.add(
        TomSecretsRecordedApprover(
          device: 'mbp',
          approverKey: (await mbp.trust.approverKey()).publicKey,
          linkKey: (await mbp.trust.linkKey()).publicKey,
          tokenKey: Uint8List(32),
        ),
      );
      await service.writeTrust();
      final slot = await service.trust.slotKey();
      final request = await TomSecretsEnrollRequest.make(
        group: _group,
        device: device,
        identity: service.identityKey,
        approver: await service.trust.approverKey(),
        slotKey: slot.publicKey,
        platform: 'linux',
        versions: versions,
        created: DateTime.now().toUtc(),
        platformProof: (_) async => {
          'kind': 'kubernetes',
          'jwt': signer.kubernetesToken(now: DateTime.now(), pod: device),
        },
      );
      slot.dispose();
      await tomSecretsSendEnrollment(
        request,
        bundle,
        relayFor: (relay, t) => mailbox.client(relay, t),
        now: DateTime.now().toUtc(),
      );
      var admitted = false;
      final end = DateTime.now().add(const Duration(seconds: 8));
      while (DateTime.now().isBefore(end)) {
        await adminA.request('group.enrollments', {'group': _group});
        if ((await members()).any((m) => m['device'] == device)) {
          admitted = true;
          break;
        }
        await Future<void>.delayed(const Duration(milliseconds: 100));
      }
      if (admitted) await admin.request('reload');
      return (service: service, admin: admin, demo: demo, admitted: admitted);
    }

    Future<String> get(Demo demo) async {
      final c = await TomSecretsClient.connect(
        clientName: 'web-api',
        environment: demo.clientEnvironment(),
      );
      try {
        return (await c.get('team/Api/Token', timeout: Duration.zero)).text;
      } on TomSecretsClientException catch (e) {
        return 'refused:${e.details['reason'] ?? e.kind.name}';
      } finally {
        await c.close();
      }
    }

    // ── three members of version n-1 ────────────────────────────────────
    final running =
        <
          String,
          ({TomSecretsService service, TomSecretsAdminClient admin, Demo demo})
        >{};
    for (var i = 0; i < 3; i++) {
      final m = await enroll('web-api-$i', _older);
      expect(m.admitted, isTrue, reason: 'web-api-$i');
      running['web-api-$i'] = (
        service: m.service,
        admin: m.admin,
        demo: m.demo,
      );
    }
    addTearDown(() async {
      for (final m in running.values) {
        await m.admin.close();
        await m.service.stop();
      }
    });
    for (final m in running.values) {
      expect(await get(m.demo), 'demo-api-token');
    }
    expect(await writeFormat(), 1);

    // ── updated one at a time ───────────────────────────────────────────
    for (var i = 0; i < 3; i++) {
      final device = 'web-api-$i';
      final old = running[device]!;
      await old.admin.close();
      await old.service.stop();
      final service = await startMember(old.demo, device, _newer);
      final admin = await TomSecretsAdminClient.connect(
        old.demo.runtime(transport),
        old.demo.adminKey,
      );
      await admin.request('unlock');
      await admin.request('reload');
      running[device] = (service: service, admin: admin, demo: old.demo);
      // Its versions reach mbp through its audit, shipped into the group's
      // control location and collected there.
      await service.auditNow();
      await until(() async {
        await mbp.auditNow();
        final entry = (await members()).firstWhere(
          (m) => m['device'] == device,
        );
        return (entry['versions'] as Map?)?['service'] == '0.100.0';
      }, '$device\'s versions in the group file');
      // Format 1 until every active member reads 2.
      expect(await writeFormat(), i < 2 ? 1 : 2, reason: 'after $device');
      // Every member serves throughout, the updated ones and the others.
      for (final MapEntry(:key, :value) in running.entries) {
        await value.admin.request('reload');
        expect(await get(value.demo), 'demo-api-token', reason: key);
      }
    }

    // ── protocol versions: n-1 admitted, two apart not ──────────────────
    final behind = await enroll(
      'web-api-old',
      _versions('0.98.0', 1, protocol: 0),
    );
    expect(behind.admitted, isTrue);
    running['web-api-old'] = (
      service: behind.service,
      admin: behind.admin,
      demo: behind.demo,
    );
    final far = await enroll('web-api-far', _versions('9.0.0', 1, protocol: 3));
    expect(far.admitted, isFalse);
    await far.admin.close();
    await far.service.stop();
  });
}
