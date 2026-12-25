// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Members as cattle (protocol.md 6.28, 6.31): `mbp` approves and
/// is the enrollment agent of the group's Kubernetes policy; the members
/// `web-api-a` and later `web-api-b` are real services admitted by that
/// policy, no person. A member trusts no program at its first use: on the
/// `production` profile a group grant without the approvers' pin asks, and
/// mbp's answer "for every member" writes the program's pin into the group
/// key file. `web-api-b` replaces `web-api-a`: it serves the group's grant
/// at once, by the group's pin, and takes the vault versions seen from the
/// group file; mbp's audit view says `web-api-a` was replaced by
/// `web-api-b`, not that its audit stopped. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 4))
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

  test('a replaced member serves the group\'s grant by the approvers\' pin, '
      'never by first use; versions from the group file; the approver sees '
      'it replaced, not silent', () async {
    final mailbox = MemoryMailbox();
    final signer = DemoTokenSigner();
    final providers = DemoIdentityProviders(signer);
    var offset = Duration.zero;
    DateTime clock() => DateTime.now().toUtc().add(offset);

    // ── mbp, the approver and the policy's enrollment agent ──────────────
    final demoA = await Demo.create();
    final mbp = await demoA.start(
      transport: transport,
      host: 'mbp',
      keychain: TomInMemorySecretStore(),
      linkRelayFor: mailbox.client,
      waitingRefresh: const Duration(milliseconds: 300),
      workloadClient: providers.client,
      clock: clock,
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
    await adminA.request('group.create', {
      'group': _group,
      'vaults': ['team'],
      'relays': [_relay],
    });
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
        'maxMembers': 4,
        // A week: neither member is cleaned up while this test reads the
        // replacement (the cleanup itself: platform_enrollment_test).
        'staleAfter': 7 * 24 * 3600,
      },
    });
    final bundle = TomSecretsEnrollmentBundle.fromJson(
      ((await adminA.request('group.bundle', {'group': _group}))['bundle']!
              as Map)
          .cast<String, Object?>(),
    );

    // ── the program, the same image on every member ──────────────────────
    final programDir = Directory('${demoA.dir}/opt/web-api/bin')
      ..createSync(recursive: true);
    final program = File('${programDir.path}/server')
      ..writeAsStringSync('build 1');
    final build1 = tomSecretsPinnedState(
      program.path,
      TomSecretsFileHashes(),
      canWrite: (_) => true,
    )!;

    /// A member [device], started in server mode on the group's key file,
    /// enrolled by the policy as the pod [pod].
    Future<
      ({TomSecretsService service, TomSecretsAdminClient admin, Demo demo})
    >
    member(String device, String pod) async {
      final demo = await Demo.create();
      demo.bootstrap = TomSecretsBootstrap(
        hostKeys: 'file:${demoA.dir}/${tomSecretsGroupKeysPath(_group)}',
        dataDirectory: '${demo.dir}/data',
      );
      final service = await demo.start(
        transport: transport,
        host: device,
        policy: null,
        linkRelayFor: mailbox.client,
        waitingRefresh: const Duration(milliseconds: 300),
        waitingPublishDelay: const Duration(milliseconds: 100),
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
      final admin = await TomSecretsAdminClient.connect(
        demo.runtime(transport),
        demo.adminKey,
      );
      addTearDown(admin.close);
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
        versions: const {'service': 'test', 'protocol': 1, 'state': 1},
        created: clock(),
        platformProof: (_) async => {
          'kind': 'kubernetes',
          'jwt': signer.kubernetesToken(now: clock(), pod: pod),
        },
      );
      slot.dispose();
      await tomSecretsSendEnrollment(
        request,
        bundle,
        relayFor: (relay, t) => mailbox.client(relay, t),
        now: clock(),
      );
      await until(() async {
        await adminA.request('group.enrollments', {'group': _group});
        final members =
            (await adminA.request('group.members', {
                  'group': _group,
                }))['members']!
                as List;
        return members.any((m) => (m as Map)['device'] == device);
      }, '$device admitted by the policy');
      await admin.request('reload');
      return (service: service, admin: admin, demo: demo);
    }

    Future<String> get(Demo demo, {bool wait = false}) async {
      final c = await TomSecretsClient.connect(
        clientName: 'web-api',
        environment: demo.clientEnvironment(),
      );
      try {
        return (await c.get(
          'team/Api/Token',
          timeout: wait ? null : Duration.zero,
        )).text;
      } on TomSecretsClientException catch (e) {
        return 'refused:${e.details['reason'] ?? e.kind.name}';
      } finally {
        await c.close();
      }
    }

    Future<List<Map>> pins() async {
      final groups = (await adminA.request('groups.list'))['groups']! as List;
      return [for (final p in (groups.single as Map)['pins'] ?? []) p as Map];
    }

    // ── web-api-a: asks once; mbp answers for every member ───────────────
    final a = await member('web-api-a', 'web-api-a-pod');
    expect(a.service.memberGroup, _group);
    final first = get(a.demo, wait: true);
    late Map<String, Object?> waiting;
    await until(() async {
      final list =
          (await adminA.request('approvals.watch', {
                'host': 'web-api-a',
              }))['requests']!
              as List;
      if (list.isEmpty) return false;
      waiting = (list.first as Map).cast<String, Object?>();
      return true;
    }, 'the request reached mbp');
    // The member's measured state of the program travels with the request.
    expect((waiting['pinned'] as Map)[program.path], build1);
    await adminA.request('approvals.watch.answer', {
      'host': 'web-api-a',
      'approvalId': waiting['approvalId'],
      'decision': 'always',
      'forGroup': true,
    });
    await a.admin.request('reload');
    expect(await first, 'demo-api-token');
    // The pin is the group's, written by mbp; the member recorded none.
    final pin = (await pins()).single;
    expect(pin['state'], build1);
    expect(pin['by'], 'mbp');
    final grantId = pin['grantId']! as String;
    expect(a.service.groupPin(grantId), build1);
    expect(a.service.trust.pins.containsKey(grantId), isFalse);
    expect(await get(a.demo), 'demo-api-token');

    // No first use: the group's pin removed, the member asks (it records
    // nothing on its own on production); written by hand, it serves.
    await adminA.request('group.pin.set', {
      'group': _group,
      'grantId': grantId,
      'remove': true,
    });
    await a.admin.request('reload');
    expect(a.service.groupPin(grantId), isNull);
    expect(await get(a.demo), 'refused:approval_needed');
    expect(a.service.trust.pins.containsKey(grantId), isFalse);
    // A state that is no pinned state, and a grant the file does not hold.
    for (final bad in [
      {'grantId': grantId, 'state': 'not-a-hash'},
      {'grantId': 'g-unknown', 'state': build1},
    ]) {
      await expectLater(
        adminA.request('group.pin.set', {'group': _group, ...bad}),
        throwsA(
          isA<TomSecretsAdminException>().having(
            (e) => e.details['reason'],
            'reason',
            'pin',
          ),
        ),
      );
    }
    await adminA.request('group.pin.set', {
      'group': _group,
      'grantId': grantId,
      'state': build1,
    });
    await a.admin.request('reload');
    expect(await get(a.demo), 'demo-api-token');

    // web-api-a's audit reaches mbp (its mailbox).
    await a.service.auditNow();
    await mbp.readMailboxes();
    expect(
      (await mbp.auditHosts()).map((h) => h['host']),
      contains('web-api-a'),
    );

    // ── web-api-b replaces web-api-a ─────────────────────────────────────
    await a.admin.close();
    await a.service.stop();
    final b = await member('web-api-b', 'web-api-b-pod');
    // Served at once by the group's pin: no prompt, no first-use pin.
    expect(await get(b.demo), 'demo-api-token');
    expect(b.service.trust.pins.containsKey(grantId), isFalse);
    await b.service.auditNow();
    await mbp.readMailboxes();

    // A day later web-api-a is silent: replaced, not a gap.
    offset = const Duration(hours: 25);
    final hosts = {for (final h in await mbp.auditHosts()) '${h['host']}': h};
    expect(hosts['web-api-a']!['replacedBy'], 'web-api-b');
    expect(hosts['web-api-a']!['alert'], isNull);
    expect(hosts['web-api-b']!['replaces'], 'web-api-a');
    // Both still members (staleAfter a week): replaced is not removed yet.
    final members =
        (await adminA.request('group.members', {'group': _group}))['members']!
            as List;
    expect(
      [for (final m in members) (m as Map)['device']],
      ['web-api-a', 'web-api-b'],
    );
    // A week later: web-api-b still reports, web-api-a is cleaned up by
    // the policy's agent (removed and revoked) and still shows replaced.
    offset = const Duration(days: 8);
    await b.service.auditNow();
    await mbp.readMailboxes();
    final after =
        (await adminA.request('group.members', {'group': _group}))['members']!
            as List;
    expect(
      {for (final m in after) (m as Map)['device']: m['state']},
      {'web-api-a': 'removed', 'web-api-b': 'active'},
    );
    final cleaned = {for (final h in await mbp.auditHosts()) '${h['host']}': h};
    expect(cleaned['web-api-a']!['replacedBy'], 'web-api-b');
    expect(cleaned['web-api-a']!['alert'], isNull);
    // web-api-b, unaffected, serves on.
    expect(await get(b.demo), 'demo-api-token');

    // ── versions from the group file ─────────────────────────────────────
    // The group file says a newer version of `team` was seen than its file
    // holds: a fresh member refuses the older file (6.8) at its first
    // unlock, never trusting what it finds first.
    await mbp.updateGroupKeys(
      _group,
      (k) async => k.withVersionsSeen({
        for (final v in k.served)
          if (v.name == 'team') v.locator: 1 << 30,
      }),
    );
    final c = await member('web-api-c', 'web-api-c-pod');
    final status = await c.admin.request('status');
    final team = [
      for (final s in status['stores']! as List)
        if ((s as Map)['name'] == 'team') s,
    ].single;
    expect(team['state'], 'rolled_back');
  });
}
