// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Server groups and enrollment (protocol.md 6.27, 6.28): `mbp`
/// approves; `web-api-0`..`web-api-2` are services in server mode whose
/// bootstrap names the group's key file. The group is created with the team
/// vault; members are added by E2 (a request file answered, the key file
/// copied back to a member that reads it from its own folder) and E3 (an
/// enrollment token, the request through the relay mailbox, an approver's
/// answer); a used, expired or unknown token is refused and alerted. Every
/// member serves the same vaults; a member removed is refused while the
/// others serve; a grant answered "for every member" holds on each; a
/// member declared compromised is cut out with the group's vaults named in
/// the report. The enrollment mode sets a machine up without its token in
/// anything it writes. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 4))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'server_read_only_test.dart' show MemoryMailbox;
import 'support/setup.dart';

const _relay = 'tsm:https://relay.example';
const _group = 'web-api';

final class _Member {
  _Member(this.name, this.demo, this.service, this.admin);
  final String name;
  final Demo demo;
  final TomSecretsService service;
  final TomSecretsAdminClient admin;

  Future<Map<String, Object?>> status() => admin.request('status');

  /// The member's E2 request, made with its own keys.
  Future<TomSecretsEnrollRequest> request({
    TomSecretsEnrollToken? token,
  }) async {
    final slot = await service.trust.slotKey();
    try {
      return await TomSecretsEnrollRequest.make(
        group: _group,
        device: name,
        identity: service.identityKey,
        approver: await service.trust.approverKey(),
        slotKey: slot.publicKey,
        platform: 'linux',
        versions: const {'service': 'test', 'protocol': 1, 'state': 1},
        created: DateTime.now().toUtc(),
        token: token,
      );
    } finally {
      slot.dispose();
    }
  }

  Future<String?> get(String reference) async {
    final c = await TomSecretsClient.connect(
      clientName: 'demo-client',
      environment: demo.clientEnvironment(),
    );
    try {
      return (await c.get(reference)).text;
    } finally {
      await c.close();
    }
  }
}

void main() {
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;
  late Demo demoA;
  late TomSecretsService mbp;
  late TomSecretsAdminClient adminA;
  late MemoryMailbox mailbox;
  var offset = Duration.zero;

  Future<void> until(
    FutureOr<bool> Function() done,
    String what, {
    Duration within = const Duration(seconds: 60),
  }) async {
    final end = DateTime.now().add(within);
    while (DateTime.now().isBefore(end)) {
      if (await done()) return;
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    fail('not within $within: $what');
  }

  String groupFile() => '${demoA.dir}/${tomSecretsGroupKeysPath(_group)}';

  Future<void> startApprover() async {
    mailbox = MemoryMailbox();
    offset = Duration.zero;
    demoA = await Demo.create();
    mbp = await demoA.start(
      transport: transport,
      host: 'mbp',
      keychain: TomInMemorySecretStore(),
      linkRelayFor: mailbox.client,
      waitingRefresh: const Duration(milliseconds: 300),
      clock: () => DateTime.now().toUtc().add(offset),
    );
    adminA = await TomSecretsAdminClient.connect(
      demoA.runtime(transport),
      demoA.adminKey,
    );
    addTearDown(adminA.close);
    await adminA.unlock(primaryPassword);
    await adminA.request('relay.token.set', {
      'relay': _relay,
      'token': mailbox.token,
    });
    final created = await adminA.request('group.create', {
      'group': _group,
      'vaults': ['team'],
      'relays': [_relay],
    });
    expect(created['version'], greaterThan(0));
  }

  /// A member service in server mode reading [keyFile] (default the group's
  /// file in mbp's folder), trusting mbp.
  Future<_Member> member(
    String name, {
    String? keyFile,
    TomSecretsAccessPolicy? policy = const AllowAllPolicy(),
  }) async {
    final demo = await Demo.create();
    demo.bootstrap = TomSecretsBootstrap(
      hostKeys: 'file:${keyFile ?? groupFile()}',
      dataDirectory: '${demo.dir}/data',
    );
    final service = await demo.start(
      transport: transport,
      host: name,
      policy: policy,
      linkRelayFor: mailbox.client,
      waitingRefresh: const Duration(milliseconds: 300),
      waitingPublishDelay: const Duration(milliseconds: 100),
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
    return _Member(name, demo, service, admin);
  }

  Future<void> admitByFile(_Member m) async {
    final request = await m.request();
    final answer = await adminA.request('group.enroll.answer', {
      'group': _group,
      'request': request.toText(),
      'decision': 'approve',
    });
    expect(answer['version'], greaterThan(0));
  }

  Future<Map<String, Object?>> hostKeysOf(_Member m) async =>
      ((await m.status())['hostKeys']! as Map).cast<String, Object?>();

  test('three members by E2 serve the same vaults; one removed is refused '
      'while the two others serve; the key file is sealed to the members '
      'and signed over everything', () async {
    await startApprover();
    final members = [for (var i = 0; i < 3; i++) await member('web-api-$i')];
    // Before it is added, a member has no slot: it serves nothing.
    await members[0].admin.request('reload');
    expect((await hostKeysOf(members[0]))['state'], 'refused');
    expect((await hostKeysOf(members[0]))['reason'], 'no_slot');

    for (final m in members) {
      await admitByFile(m);
    }
    final listed =
        (await adminA.request('group.members', {'group': _group}))['members']!
            as List;
    expect(
      [for (final x in listed) (x as Map)['device']],
      ['web-api-0', 'web-api-1', 'web-api-2'],
    );
    final groups = (await adminA.request('groups.list'))['groups']! as List;
    expect(groups.single, containsPair('members', 3));
    expect(groups.single, containsPair('vaults', ['team']));
    for (final m in members) {
      await m.admin.request('reload');
      expect((await hostKeysOf(m))['state'], 'current', reason: m.name);
      expect(await m.get('team/Api/Token'), 'demo-api-token', reason: m.name);
      expect(m.service.memberGroup, _group);
    }

    // web-api-1 removed (a revocation; mbp has no other approver: done).
    final removed = await adminA.request('group.member.remove', {
      'group': _group,
      'device': 'web-api-1',
    });
    expect(removed['state'], 'done');
    for (final m in members) {
      await m.admin.request('reload');
    }
    expect((await hostKeysOf(members[1]))['reason'], 'no_slot');
    for (final i in [0, 2]) {
      expect(await members[i].get('team/Api/Token'), 'demo-api-token');
    }
    final state = {
      for (final x
          in (await adminA.request('group.members', {
                'group': _group,
              }))['members']!
              as List)
        (x as Map)['device']: x['state'],
    };
    expect(state['web-api-1'], 'removed');
    // A removed name is not taken again by a request.
    await expectLater(
      admitByFile(members[1]),
      throwsA(isA<TomSecretsAdminException>()),
    );
  });

  test('the group\'s security profile: every member takes it, the vaults '
      'it may not serve leave the key file and giving them again is '
      'refused; back to production (protocol.md 6.12, 6.28)', () async {
    await startApprover();
    final members = [for (var i = 0; i < 2; i++) await member('web-api-$i')];
    for (final m in members) {
      await admitByFile(m);
      await m.admin.request('reload');
      expect(await m.get('team/Api/Token'), 'demo-api-token', reason: m.name);
    }
    Future<String?> profileOf(_Member m) async =>
        ((await m.status())['securityProfile'] as Map?)?['profile'] as String?;
    Future<Object?> listed() async =>
        (((await adminA.request('groups.list'))['groups']! as List).single
            as Map)['profile'];
    expect(await listed(), 'production');

    // A development profile needs the master password typed again.
    await expectLater(
      adminA.request('group.profile', {
        'group': _group,
        'profile': 'dev-server',
      }),
      throwsA(isA<TomSecretsAdminException>()),
    );
    final set = await adminA.requestSealed(
      'group.profile',
      fields: {'group': _group, 'profile': 'dev-server'},
      sealed: {'password': utf8.encode(primaryPassword)},
    );
    expect(set['profile'], 'dev-server');
    // team is no development vault: a dev-server may not serve it.
    expect(set['removed'], ['team']);
    expect(await listed(), 'dev-server');
    for (final m in members) {
      await m.admin.request('reload');
      expect(await profileOf(m), 'dev-server', reason: m.name);
      expect(m.service.securityProfile.id, 'dev-server');
      await expectLater(
        m.get('team/Api/Token'),
        throwsA(isA<TomSecretsClientException>()),
        reason: m.name,
      );
    }
    await expectLater(
      adminA.request('group.vaults.set', {
        'group': _group,
        'vaults': ['team'],
      }),
      throwsA(
        isA<TomSecretsAdminException>()
            .having((e) => e.kind, 'kind', 'denied')
            .having((e) => e.details['reason'], 'reason', 'profile'),
      ),
    );

    // Production again (no password asked), the vault given back.
    await adminA.request('group.profile', {
      'group': _group,
      'profile': 'production',
    });
    await adminA.request('group.vaults.set', {
      'group': _group,
      'vaults': ['team'],
    });
    expect(await listed(), 'production');
    for (final m in members) {
      await m.admin.request('reload');
      expect(await profileOf(m), 'production', reason: m.name);
      expect(await m.get('team/Api/Token'), 'demo-api-token', reason: m.name);
    }
  });

  test('E1: a server paired into the group is added as a member and '
      'serves', () async {
    await startApprover();
    final m = await member('web-api-4');
    final slot = await m.service.trust.slotKey();
    await adminA.request('pair.record', {
      'device': 'web-api-4',
      'tokenKey': base64.encode(Uint8List(32)),
      'host': {'linkKey': (await m.service.trust.linkKey()).publicKey.toJson()},
      'approver': {
        'approverKey': (await m.service.trust.approverKey()).publicKey.toJson(),
        'linkKey': (await m.service.trust.linkKey()).publicKey.toJson(),
      },
      'record': {
        'keyIds': <String>[],
        'serverMode': true,
        'group': _group,
        'platform': 'linux',
        'serviceKey': base64.encode(m.service.identityKey),
        'slotKey': slot.publicKey.toBase64(),
      },
    });
    slot.dispose();
    final members =
        (await adminA.request('group.members', {'group': _group}))['members']!
            as List;
    expect(members.single, containsPair('device', 'web-api-4'));
    await m.admin.request('reload');
    expect(await m.get('team/Api/Token'), 'demo-api-token');
    // A group the primary does not keep: refused.
    await expectLater(
      adminA.request('pair.record', {
        'device': 'web-api-x',
        'tokenKey': base64.encode(Uint8List(32)),
        'host': {
          'linkKey': (await m.service.trust.linkKey()).publicKey.toJson(),
        },
        'record': {'serverMode': true, 'group': 'no-such-group'},
      }),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.kind,
          'kind',
          'malformed',
        ),
      ),
    );
  });

  test('E2 round trip: the key file copied back to a member that reads it '
      'from its own folder', () async {
    await startApprover();
    final away = Directory.systemTemp.createTempSync('tsm_e2');
    addTearDown(() => away.deleteSync(recursive: true));
    final copy = '${away.path}/${tomSecretsGroupKeysPath(_group)}';
    final m = await member('web-api-9', keyFile: copy);
    await m.admin.request('reload');
    expect((await hostKeysOf(m))['state'], 'unavailable');
    await admitByFile(m);
    // `tsm enroll --import`: the file carried back by a person.
    File(copy)
      ..parent.createSync(recursive: true)
      ..writeAsBytesSync(File(groupFile()).readAsBytesSync());
    await m.admin.request('reload');
    expect((await hostKeysOf(m))['state'], 'current');
    expect(await m.get('team/Api/Token'), 'demo-api-token');
  });

  test(
    'E3: a token\'s request through the mailbox waits for an approver; '
    'a used, an expired and an unknown token are refused and alerted',
    () async {
      await startApprover();
      final made = await adminA.request('group.token.create', {
        'group': _group,
        'ttlMinutes': 30,
      });
      final token = TomSecretsEnrollToken.parse(made['token']! as String);
      final bundle = TomSecretsEnrollmentBundle.fromJson(
        ((await adminA.request('group.bundle', {'group': _group}))['bundle']!
                as Map)
            .cast<String, Object?>(),
      );
      expect(bundle.relays.single.relay, _relay);
      final m = await member('web-api-5');
      final request = await m.request(token: token);
      final sent = await tomSecretsSendEnrollment(
        request,
        bundle,
        relayFor: (relay, t) => mailbox.client(relay, t),
        now: DateTime.now().toUtc(),
      );
      expect(sent.sent, 1);
      expect(sent.via, 'mailbox');
      final events = <Map<String, Object?>>[];
      final sub = adminA.events.listen(events.add);
      addTearDown(sub.cancel);
      await adminA.request('subscribe');
      final waiting =
          (await adminA.request('group.enrollments', {
                'group': _group,
              }))['requests']!
              as List;
      expect(waiting.single, containsPair('device', 'web-api-5'));
      expect(waiting.single, containsPair('proof', 'token'));
      await adminA.request('group.enroll.answer', {
        'group': _group,
        'request': (waiting.single as Map)['id'],
        'decision': 'approve',
      });
      await m.admin.request('reload');
      expect(await m.get('team/Api/Token'), 'demo-api-token');

      // The same token again: used.
      final again = await member('web-api-6');
      await tomSecretsSendEnrollment(
        await again.request(token: token),
        bundle,
        relayFor: (relay, t) => mailbox.client(relay, t),
        now: DateTime.now().toUtc(),
      );
      expect(
        (await adminA.request('group.enrollments', {
          'group': _group,
        }))['requests'],
        isEmpty,
      );
      await until(() async {
        // The approver reads its mailboxes at most every 5 seconds on asking.
        await adminA.request('group.enrollments', {'group': _group});
        return events.any(
          (e) => e['op'] == 'enrollment_refused' && e['device'] == 'web-api-6',
        );
      }, 'the used token was alerted');

      // An expired token.
      final late = TomSecretsEnrollToken.parse(
        (await adminA.request('group.token.create', {
              'group': _group,
              'ttlMinutes': 1,
            }))['token']!
            as String,
      );
      offset += const Duration(minutes: 2);
      final expired = await member('web-api-7');
      await tomSecretsSendEnrollment(
        await expired.request(token: late),
        bundle,
        relayFor: (relay, t) => mailbox.client(relay, t),
        now: DateTime.now().toUtc(),
      );
      // An unknown token.
      final unknown = await member('web-api-8');
      await tomSecretsSendEnrollment(
        await unknown.request(token: TomSecretsEnrollToken.generate(_group)),
        bundle,
        relayFor: (relay, t) => mailbox.client(relay, t),
        now: DateTime.now().toUtc(),
      );
      expect(
        (await adminA.request('group.enrollments', {
          'group': _group,
        }))['requests'],
        isEmpty,
      );
      await until(() async {
        await adminA.request('group.enrollments', {'group': _group});
        return events
            .where((e) => e['op'] == 'enrollment_refused')
            .map((e) => e['device'])
            .toSet()
            .containsAll({'web-api-7', 'web-api-8'});
      }, 'the expired and the unknown token were alerted');
      final outcomes = [
        for (final r in await mbp.audit!.query(
          from: DateTime.now().subtract(const Duration(hours: 1)),
          to: DateTime.now().add(const Duration(hours: 1)),
        ))
          r.outcome,
      ];
      expect(
        outcomes.where((o) => o.startsWith('enrollment_refused')),
        hasLength(3),
      );
    },
  );

  test('a grant "for every member" holds on each; a member declared '
      'compromised is cut out, the group\'s vaults in its report', () async {
    await startApprover();
    final a = await member('web-api-0', policy: null);
    final b = await member('web-api-1', policy: null);
    await admitByFile(a);
    await admitByFile(b);
    for (final m in [a, b]) {
      await m.admin.request('reload');
    }
    // web-api-0 asks; its request reaches mbp's watch through the mailbox.
    final c = await TomSecretsClient.connect(
      clientName: 'demo-client',
      environment: a.demo.clientEnvironment(),
    );
    addTearDown(c.close);
    final value = c.get('team/Api/Token');
    late Map<String, Object?> waiting;
    await until(() async {
      final list =
          (await adminA.request('approvals.watch', {
                'host': 'web-api-0',
              }))['requests']!
              as List;
      if (list.isEmpty) return false;
      waiting = (list.first as Map).cast<String, Object?>();
      return true;
    }, 'the request reached mbp');
    await adminA.request('approvals.watch.answer', {
      'host': 'web-api-0',
      'approvalId': waiting['approvalId'],
      'decision': 'always',
      'forGroup': true,
    });
    await a.admin.request('reload');
    expect((await value).text, 'demo-api-token');
    // web-api-1, the same program: served at once by the group's grant.
    await b.admin.request('reload');
    expect(await b.get('team/Api/Token'), 'demo-api-token');

    final report = await adminA.requestSealed(
      'device.compromised',
      fields: {'device': 'web-api-1', 'rotate': false, 'mark': false},
      sealed: {'password': utf8.encode(primaryPassword)},
    );
    // The vaults it held keys for, its group's: the rotation to offer.
    expect('${(report['report']! as Map)['reachable']}', contains('team'));
    for (final m in [a, b]) {
      await m.admin.request('reload');
    }
    expect((await hostKeysOf(b))['reason'], 'no_slot');
    expect(await a.get('team/Api/Token'), 'demo-api-token');
    final state = {
      for (final x
          in (await adminA.request('group.members', {
                'group': _group,
              }))['members']!
              as List)
        (x as Map)['device']: x['state'],
    };
    expect(state['web-api-1'], 'compromised');
  });

  test(
    'the enrollment mode sets a machine up: its own keys, the group\'s '
    'key file in its bootstrap, the request kept; no token written',
    () async {
      await startApprover();
      final bundle = await adminA.request('group.bundle', {'group': _group});
      final made = await adminA.request('group.token.create', {
        'group': _group,
      });
      final dir = Directory.systemTemp.createTempSync('tsm_enroll');
      addTearDown(() {
        tomSecretsDeleteDataDirectoryKeychainItems('${dir.path}/data');
        dir.deleteSync(recursive: true);
      });
      final answers = <Map<String, Object?>>[];
      final lines = StreamIterator(
        Stream.value(jsonEncode({'token': made['token']})),
      );
      final code = await tomSecretsRunEnrollMode(
        TomSecretsEnrollHandover(
          dataDirectory: '${dir.path}/data',
          bundle: (bundle['bundle']! as Map).cast<String, Object?>(),
          device: 'web-api-20',
          platform: 'linux',
          send: true,
        ),
        lines: lines,
        answer: answers.add,
        serverIdentityFile: true,
        relayFor: (relay, t) => mailbox.client(relay, t),
      );
      expect(code, 0, reason: '$answers');
      expect(answers.single['status'], 'enrolled');
      expect(answers.single['sent'], 1);
      final request = TomSecretsEnrollRequest.fromJson(
        (answers.single['request']! as Map).cast<String, Object?>(),
      );
      expect(await request.selfSigned(), isTrue);
      final bootstrap = File(
        '${dir.path}/data/bootstrap.yaml',
      ).readAsStringSync();
      expect(bootstrap, contains(tomSecretsGroupKeysPath(_group)));
      final token = made['token']! as String;
      for (final f in Directory(dir.path).listSync(recursive: true)) {
        if (f is File) {
          expect(
            latin1.decode(f.readAsBytesSync()),
            isNot(contains(token.split('.').last)),
            reason: f.path,
          );
        }
      }
      expect(File('${dir.path}/data/enrollment.json').existsSync(), isTrue);
      // The request reached mbp through the mailbox.
      final waiting =
          (await adminA.request('group.enrollments', {
                'group': _group,
              }))['requests']!
              as List;
      expect(waiting.single, containsPair('device', 'web-api-20'));
    },
  );
}
