// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Enrollment by platform identity (E4, protocol.md 6.27): `mbp`
/// approves and is the enrollment agent of the group's policy; machines
/// prove their identity with tokens of a demo cluster and with signed STS
/// requests against fake providers (no cloud account). A Kubernetes pod is
/// admitted without a person, audited on both sides and alerted; a wrong
/// namespace, a replayed token, a full group and an ended policy are
/// refused; an AWS rule waits for a person (`confirm`); a member unseen for
/// the policy's `staleAfter` is removed. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 4))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'server_read_only_test.dart' show MemoryMailbox;
import 'support/setup.dart';
import 'support/workload_fakes.dart';

const _relay = 'tsm:https://relay.example';
const _group = 'web-api';

void main() {
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;
  late Demo demoA;
  late TomSecretsService mbp;
  late TomSecretsAdminClient adminA;
  late MemoryMailbox mailbox;
  late TomSecretsEnrollmentBundle bundle;
  final signer = DemoTokenSigner();
  final providers = DemoIdentityProviders(signer);
  final events = <Map<String, Object?>>[];
  var offset = Duration.zero;
  DateTime clock() => DateTime.now().toUtc().add(offset);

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

  Future<void> start() async {
    mailbox = MemoryMailbox();
    offset = Duration.zero;
    events.clear();
    demoA = await Demo.create();
    mbp = await demoA.start(
      transport: transport,
      host: 'mbp',
      keychain: TomInMemorySecretStore(),
      linkRelayFor: mailbox.client,
      waitingRefresh: const Duration(milliseconds: 300),
      workloadClient: providers.client,
      clock: clock,
    );
    adminA = await TomSecretsAdminClient.connect(
      demoA.runtime(transport),
      demoA.adminKey,
    );
    addTearDown(adminA.close);
    await adminA.unlock(primaryPassword);
    final sub = adminA.events.listen(events.add);
    addTearDown(sub.cancel);
    await adminA.request('subscribe');
    await adminA.request('relay.token.set', {
      'relay': _relay,
      'token': mailbox.token,
    });
    await adminA.request('group.create', {
      'group': _group,
      'vaults': ['team'],
      'relays': [_relay],
    });
    bundle = TomSecretsEnrollmentBundle.fromJson(
      ((await adminA.request('group.bundle', {'group': _group}))['bundle']!
              as Map)
          .cast<String, Object?>(),
    );
  }

  Map<String, Object?> k8sRule() => {
    'platform': 'kubernetes',
    'match': {
      'issuer': demoClusterIssuer,
      'namespace': 'web',
      'serviceAccount': 'web-api',
    },
    'jwks': signer.keySet,
  };

  Future<Map<String, Object?>> setPolicy(Map<String, Object?> policy) =>
      adminA.request('group.policy.set', {'group': _group, 'policy': policy});

  /// A machine's request named [device], with the proof [proof] makes.
  Future<TomSecretsEnrollRequest> request(
    String device,
    Future<Map<String, Object?>> Function(String binding) proof,
  ) async {
    final trust = TomSecretsTrust.create(device);
    final slot = await trust.slotKey();
    try {
      return await TomSecretsEnrollRequest.make(
        group: _group,
        device: device,
        identity: Uint8List.fromList(List.generate(64, (i) => i ^ 7)),
        approver: await trust.approverKey(),
        slotKey: slot.publicKey,
        platform: 'linux',
        versions: const {'service': 'test', 'protocol': 1, 'state': 1},
        created: clock(),
        platformProof: proof,
      );
    } finally {
      slot.dispose();
    }
  }

  Future<Map<String, Object?>> Function(String) pod({
    String namespace = 'web',
    String name = 'web-api-7f3k',
  }) =>
      (_) async => {
        'kind': 'kubernetes',
        'jwt': signer.kubernetesToken(
          now: clock(),
          namespace: namespace,
          pod: name,
        ),
      };

  Future<void> send(TomSecretsEnrollRequest r) => tomSecretsSendEnrollment(
    r,
    bundle,
    relayFor: (relay, t) => mailbox.client(relay, t),
    now: clock(),
  );

  Future<List<Map>> members() async => [
    for (final m
        in (await adminA.request('group.members', {
              'group': _group,
            }))['members']!
            as List)
      m as Map,
  ];

  /// mbp reads its mailboxes (at most every 5 s on asking).
  Future<void> waitFor(bool Function() done, String what) => until(() async {
    await adminA.request('group.enrollments', {'group': _group});
    return done();
  }, what);

  bool refusedEvent(String device) => events.any(
    (e) =>
        e['op'] == 'enrollment_refused' &&
        e['device'] == device &&
        e['reason'] == 'enroll_policy',
  );

  test('a pod of the policy\'s namespace and service account joins without '
      'a person, audited and alerted; a wrong namespace, a replayed token, a '
      'full group and an ended policy are refused', () async {
    await start();
    final set = await setPolicy({
      'rules': [k8sRule()],
      'maxMembers': 2,
    });
    expect(set['policy'], startsWith('pol-$_group-'));
    // The policy in the group key file, signed by mbp, Kubernetes: no
    // person.
    final groups = (await adminA.request('groups.list'))['groups']! as List;
    expect((groups.single as Map)['policy'], set['policy']);

    final first = await request('web-api-pod-1', pod());
    await send(first);
    await waitFor(
      () => events.any(
        (e) =>
            e['op'] == 'enrollment_admitted' && e['device'] == 'web-api-pod-1',
      ),
      'the pod admitted by the policy',
    );
    final admitted = events.firstWhere((e) => e['op'] == 'enrollment_admitted');
    expect(admitted['proof'], 'kubernetes');
    expect(admitted['identity'], {
      'issuer': demoClusterIssuer,
      'namespace': 'web',
      'serviceAccount': 'web-api',
      'pod': 'web-api-7f3k',
      'podUid': 'uid-web-api-7f3k',
    });
    final m = (await members()).single;
    expect(m['device'], 'web-api-pod-1');
    expect(m['state'], 'active');
    // Never waiting for a person.
    expect(
      (await adminA.request('group.enrollments', {
        'group': _group,
      }))['requests'],
      isEmpty,
    );
    expect(events.where((e) => e['op'] == 'enrollment_needed'), isEmpty);
    // Audited on the agent.
    final audited = await mbp.audit!.query(
      from: clock().subtract(const Duration(hours: 1)),
      to: clock().add(const Duration(hours: 1)),
    );
    expect(audited.where((r) => r.outcome == 'enrolled:policy'), hasLength(1));

    // A pod of another namespace.
    await send(await request('other-pod', pod(namespace: 'other')));
    await waitFor(() => refusedEvent('other-pod'), 'another namespace');

    // A token taken once: put into another machine's request.
    final stolen = await request(
      'thief-pod',
      (_) async => first.json['proof']! as Map<String, Object?>,
    );
    await send(stolen);
    await waitFor(() => refusedEvent('thief-pod'), 'a replayed token');

    // The second member fills the group; the third is refused.
    await send(await request('web-api-pod-2', pod(name: 'p2')));
    await waitFor(
      () => events.any(
        (e) =>
            e['op'] == 'enrollment_admitted' && e['device'] == 'web-api-pod-2',
      ),
      'the second pod',
    );
    await send(await request('web-api-pod-3', pod(name: 'p3')));
    await waitFor(() => refusedEvent('web-api-pod-3'), 'the group is full');
    expect(
      [for (final m in await members()) m['device']],
      ['web-api-pod-1', 'web-api-pod-2'],
    );

    // An ended policy.
    await setPolicy({
      'rules': [k8sRule()],
      'maxMembers': 8,
      'expires': clock().add(const Duration(minutes: 1)).toIso8601String(),
    });
    offset += const Duration(minutes: 2);
    await send(await request('web-api-pod-4', pod(name: 'p4')));
    await waitFor(() => refusedEvent('web-api-pod-4'), 'an ended policy');
  });

  test('an AWS role\'s request waits for a person (confirm); approved, the '
      'member records its policy; a member unseen for staleAfter is '
      'removed', () async {
    await start();
    await setPolicy({
      'rules': [
        {
          'platform': 'aws',
          'match': {
            'account': '123456789012',
            'role': 'arn:aws:iam::123456789012:role/webapi',
          },
          'proofs': ['aws-sts'],
        },
      ],
      'maxMembers': 4,
      'staleAfter': 3600,
    });
    Future<Map<String, Object?>> Function(String) sts(String role) =>
        (binding) => tomSecretsMakePlatformProof(
          'aws-sts',
          binding,
          environment: {
            'AWS_ACCESS_KEY_ID': 'AKIADEMO$role',
            'AWS_SECRET_ACCESS_KEY': 'demo-secret',
          },
          clock: clock,
        );
    // Another role: no rule takes it.
    await send(await request('web-api-i-9', sts('OTHER')));
    await waitFor(() => refusedEvent('web-api-i-9'), 'another role');

    providers.stsCalls.clear();
    final r = await request('web-api-i-1', sts('WEBAPI'));
    await send(r);
    List waiting = const [];
    await until(() async {
      waiting =
          (await adminA.request('group.enrollments', {
                'group': _group,
              }))['requests']!
              as List;
      return waiting.isNotEmpty;
    }, 'the request waits for a person');
    final w = waiting.single as Map;
    expect(w['covered'], isTrue);
    expect(w['proof'], 'aws-sts');
    expect(
      w['identity'],
      containsPair('role', 'arn:aws:iam::123456789012:role/webapi'),
    );
    expect(providers.stsCalls, hasLength(1));
    expect(providers.stsCalls.single.headers['x-tom-server-id'], r.binding);
    expect(
      events.where((e) => e['op'] == 'enrollment_needed').single['covered'],
      isTrue,
    );
    // Sent again while it waits: not checked again (its proof was spent).
    await send(r);
    await adminA.request('group.enrollments', {'group': _group});
    expect(providers.stsCalls, hasLength(1));

    await adminA.request('group.enroll.answer', {
      'group': _group,
      'request': w['id'],
      'decision': 'approve',
    });
    final keys = await tomSecretsOpenGroupKeys(
      File('${demoA.dir}/${tomSecretsGroupKeysPath(_group)}').readAsBytesSync(),
      group: _group,
      secret: await mbp.trust.slotKey(),
      trusted: [(await mbp.trust.approverKey()).publicKey],
    );
    final member = keys.member('web-api-i-1')!;
    expect(member.byPolicy?.proof, 'aws-sts');
    expect(
      member.byPolicy?.principal,
      'arn:aws:sts::123456789012:assumed-role/webapi/i-0abc',
    );
    expect(member.byPolicy?.policy, keys.policy!['id']);

    // An hour and more without its audit: removed.
    await mbp.cleanStaleMembers();
    expect((await members()).single['state'], 'active');
    offset += const Duration(hours: 2);
    await mbp.cleanStaleMembers();
    expect((await members()).single['state'], 'removed');
    expect(
      events.any(
        (e) => e['op'] == 'group_member_stale' && e['device'] == 'web-api-i-1',
      ),
      isTrue,
    );
  });

  test('the enrollment mode makes the pod\'s proof from its projected token; '
      'a member a policy admitted records it in its own audit', () async {
    await start();
    await setPolicy({
      'rules': [k8sRule()],
      'maxMembers': 4,
    });
    final dir = Directory.systemTemp.createTempSync('tsm_enroll_e4');
    addTearDown(() {
      tomSecretsDeleteDataDirectoryKeychainItems('${dir.path}/data');
      dir.deleteSync(recursive: true);
    });
    File('${dir.path}/token').writeAsStringSync(
      signer.kubernetesToken(now: clock(), pod: 'web-api-e4'),
    );
    final answers = <Map<String, Object?>>[];
    final code = await tomSecretsRunEnrollMode(
      TomSecretsEnrollHandover(
        dataDirectory: '${dir.path}/data',
        bundle: bundle.toJson(),
        device: 'web-api-e4',
        platform: 'linux',
        send: true,
      ),
      lines: StreamIterator(Stream.value(jsonEncode({'proof': 'kubernetes'}))),
      answer: answers.add,
      serverIdentityFile: true,
      relayFor: (relay, t) => mailbox.client(relay, t),
      environment: {'TSM_ENROLL_TOKEN_PATH': '${dir.path}/token'},
    );
    expect(code, 0, reason: '$answers');
    expect(answers.single['sent'], 1);
    final kept =
        jsonDecode(File('${dir.path}/data/enrollment.json').readAsStringSync())
            as Map;
    expect(kept['proof'], 'kubernetes', reason: 'a fresh proof each sending');
    await waitFor(
      () => events.any(
        (e) => e['op'] == 'enrollment_admitted' && e['device'] == 'web-api-e4',
      ),
      'the enrolled pod admitted',
    );

    // A member service whose enrollment waited: it records the policy.
    final demo = await Demo.create();
    demo.bootstrap = TomSecretsBootstrap(
      hostKeys: 'file:${demoA.dir}/${tomSecretsGroupKeysPath(_group)}',
      dataDirectory: '${demo.dir}/data',
    );
    final member = await demo.start(
      transport: transport,
      host: 'web-api-pod-9',
      policy: const AllowAllPolicy(),
      linkRelayFor: mailbox.client,
    );
    final admin = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(admin.close);
    await admin.request('unlock');
    member.trust.approvers.add(
      TomSecretsRecordedApprover(
        device: 'mbp',
        approverKey: (await mbp.trust.approverKey()).publicKey,
        linkKey: (await mbp.trust.linkKey()).publicKey,
        tokenKey: Uint8List(32),
      ),
    );
    await member.writeTrust();
    File('${demo.dir}/data/enrollment.json').writeAsStringSync('{}');
    final slot = await member.trust.slotKey();
    final r = await TomSecretsEnrollRequest.make(
      group: _group,
      device: 'web-api-pod-9',
      identity: member.identityKey,
      approver: await member.trust.approverKey(),
      slotKey: slot.publicKey,
      platform: 'linux',
      versions: const {'service': 'test', 'protocol': 1, 'state': 1},
      created: clock(),
      platformProof: pod(name: 'web-api-pod-9'),
    );
    slot.dispose();
    await send(r);
    await waitFor(
      () => events.any(
        (e) =>
            e['op'] == 'enrollment_admitted' && e['device'] == 'web-api-pod-9',
      ),
      'the member admitted',
    );
    // No reload: a member still enrolling fetches its key file again soon
    // (enrollmentRetry) and serves once admitted.
    final waited = DateTime.now().add(const Duration(seconds: 20));
    while (((await admin.request('status'))['hostKeys']! as Map)['state'] !=
        'current') {
      if (DateTime.now().isAfter(waited)) fail('the key file not taken');
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
    final own = await member.audit!.query(
      from: DateTime.now().subtract(const Duration(hours: 1)),
      to: DateTime.now().add(const Duration(hours: 1)),
    );
    final record = own.singleWhere((x) => x.outcome == 'enrolled:policy');
    expect(record.refs, contains('group:$_group'));
    expect(record.refs, contains('kubernetes'));
    expect(File('${demo.dir}/data/enrollment.json').existsSync(), isFalse);
  });
}
