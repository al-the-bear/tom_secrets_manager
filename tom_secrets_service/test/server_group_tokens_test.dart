// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A server group's members with their own tokens, and a group's
/// control location moved (protocol.md 6.28): `mbp` approves;
/// `web-api-0` and `web-api-1` are members in server mode. Each member's
/// token is checked as a server's is, sealed to that member alone in the
/// group key file, and used for its reads; the vaults' primary tokens leave
/// the file once every member has its own. The key file moves to another
/// control location: the members follow the pointer at their next fetch
/// without enrolling again, report the new place in their audit, and the
/// pointer is deleted once both did. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 4))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'server_read_only_test.dart' show MemoryMailbox;
import 'support/fine_grained_github.dart';
import 'support/setup.dart';

const _relay = 'tsm:https://relay.example';
const _group = 'web-api';
const _repo = 'demo/grp-vaults';

final class _Member {
  _Member(this.name, this.demo, this.service, this.admin, this.reads);
  final String name;
  final Demo demo;
  final TomSecretsService service;
  final TomSecretsAdminClient admin;

  /// The tokens its GitHub requests carried.
  final List<String> reads;

  Future<Map<String, Object?>> status() => admin.request('status');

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
  late FineGrainedGitHub github;

  Future<void> until(
    FutureOr<bool> Function() done,
    String what, {
    Duration within = const Duration(seconds: 20),
  }) async {
    final end = DateTime.now().add(within);
    while (DateTime.now().isBefore(end)) {
      if (await done()) return;
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    fail('not within $within: $what');
  }

  /// mbp with the group: its key file beside the primary, or in the
  /// control location [control].
  Future<void> startApprover({String? control, List<String>? vaults}) async {
    mailbox = MemoryMailbox();
    github = FineGrainedGitHub({
      'demo-approver-token': (
        repositories: {_repo},
        writes: true,
        expires: null,
      ),
      'read-0': (
        repositories: {_repo},
        writes: false,
        expires: DateTime.utc(2027, 6, 1),
      ),
      'read-1': (repositories: {_repo}, writes: false, expires: null),
      'write-1': (repositories: {_repo}, writes: true, expires: null),
      'elsewhere': (repositories: {'demo/web'}, writes: false, expires: null),
    });
    demoA = await Demo.create();
    mbp = await demoA.start(
      transport: transport,
      host: 'mbp',
      keychain: TomInMemorySecretStore(),
      linkRelayFor: mailbox.client,
      waitingRefresh: const Duration(milliseconds: 300),
      githubClient: github.client,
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
    // A vault of the group's in a GitHub repository, with the primary's
    // token (the approver's, which also reaches the primary's).
    TomSecretsPrimaryVaults(mbp.primary!).put(
      TomSecretsVaultKeys(
        name: 'web',
        locator: 'github:$_repo/web.kdbx',
        password: 'demo-web-pw',
        githubToken: 'demo-approver-token',
      ),
    );
    await mbp.savePrimary();
    await adminA.request('group.create', {
      'group': _group,
      'vaults': vaults ?? ['team'],
      'relays': [_relay],
      'control': ?control,
      if (control != null) 'layout': 'per_type',
    });
  }

  String keyFileAt(String? control) => control == null
      ? '${demoA.dir}/${tomSecretsGroupKeysPath(_group)}'
      : tomSecretsControlKeyFileLocator(
          control,
          tomSecretsGroupHost(_group),
        ).substring('file:'.length);

  /// A member reading [keyFile], admitted by its E2 request.
  Future<_Member> member(String name, String keyFile) async {
    final demo = await Demo.create();
    demo.bootstrap = TomSecretsBootstrap(
      hostKeys: 'file:$keyFile',
      dataDirectory: '${demo.dir}/data',
    );
    final reads = <String>[];
    final service = await demo.start(
      transport: transport,
      host: name,
      policy: const AllowAllPolicy(),
      linkRelayFor: mailbox.client,
      waitingRefresh: const Duration(milliseconds: 300),
      waitingPublishDelay: const Duration(milliseconds: 100),
      githubClient: MockClient((r) async {
        reads.add(
          (r.headers['Authorization'] ?? '').replaceFirst('Bearer ', ''),
        );
        final forwarded = http.Request(r.method, r.url)
          ..headers.addAll(r.headers)
          ..bodyBytes = r.bodyBytes;
        return http.Response.fromStream(await github.client.send(forwarded));
      }),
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
      device: name,
      identity: service.identityKey,
      approver: await service.trust.approverKey(),
      slotKey: slot.publicKey,
      platform: 'linux',
      versions: const {'service': 'test', 'protocol': 1, 'state': 1},
      created: DateTime.now().toUtc(),
    );
    slot.dispose();
    await adminA.request('group.enroll.answer', {
      'group': _group,
      'request': request.toText(),
      'decision': 'approve',
    });
    await admin.request('reload');
    return _Member(name, demo, service, admin, reads);
  }

  Future<TomSecretsHostKeys> openAsApprover(String keyFile) async =>
      tomSecretsOpenGroupKeys(
        File(keyFile).readAsBytesSync(),
        group: _group,
        secret: await mbp.trust.slotKey(),
        trusted: [(await mbp.trust.approverKey()).publicKey],
      );

  test('a pre-approval for every member (`group:<group>`) is written into '
      'the group key file, a pod\'s service account included', () async {
    await startApprover();
    await adminA.request('grants.add', {
      'grant': {
        'host': tomSecretsGroupHost(_group),
        'subject': 'k8s demo/web/web-api',
        'secret': 'all',
        'decision': 'allow',
      },
    });
    final keys = await openAsApprover(keyFileAt(null));
    final grants = TomSecretsHostKeysGrants(
      keys,
    ).read(tomSecretsGroupHost(_group), TomSecretsSignedKind.grant);
    expect(grants.map((g) => g['subject']), contains('k8s demo/web/web-api'));
  });

  test('each member reads with its own checked token, sealed to it alone; '
      'the primary\'s token leaves the file once every member has one; '
      'reminders and the compromise report name the member\'s token', () async {
    final ctl = Directory.systemTemp.createTempSync('tsm_grp_ctl');
    addTearDown(() => ctl.deleteSync(recursive: true));
    final control = 'file:${ctl.path}';
    await startApprover(control: control, vaults: ['team', 'web']);
    final keyFile = keyFileAt(control);
    final m0 = await member('web-api-0', keyFile);
    final m1 = await member('web-api-1', keyFile);

    Future<Map<String, Object?>> setToken(
      String device,
      String token, {
      bool allowWrite = false,
      bool check = false,
    }) => adminA.requestSealed(
      'group.member.token.set',
      fields: {
        'group': _group,
        'device': device,
        if (allowWrite) 'allowWrite': true,
        if (check) 'check': true,
      },
      sealed: {'token': utf8.encode(token)},
    );
    Matcher refused(String problem) => throwsA(
      isA<TomSecretsAdminException>()
          .having((e) => e.kind, 'kind', 'malformed')
          .having((e) => e.details['problem'], 'problem', problem),
    );

    // Checked as a server's: the group's repository reached, read-only.
    await expectLater(
      setToken('web-api-0', 'elsewhere'),
      refused('token_missing_repository'),
    );
    await expectLater(
      setToken('web-api-1', 'write-1'),
      refused('token_writes'),
    );
    await expectLater(
      setToken('web-api-9', 'read-0'),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.details['reason'],
          'reason',
          'device',
        ),
      ),
    );
    final checked = await setToken('web-api-0', 'read-0', check: true);
    expect(checked['repositories'], [_repo]);
    expect(checked['version'], isNull, reason: 'a check writes nothing');

    var answer = await setToken('web-api-0', 'read-0');
    expect(answer['readOnly'], isTrue);
    expect(answer['expires'], '2027-06-01T00:00:00.000Z');
    // One member without its own token: the vault keeps the primary's.
    var file = await openAsApprover(keyFile);
    expect(file.vault('web')!.keys!.githubToken, 'demo-approver-token');
    answer = await setToken('web-api-1', 'read-1');
    file = await openAsApprover(keyFile);
    expect(file.vault('web')!.keys!.githubToken, isNull);
    expect(
      utf8.decode(File(keyFile).readAsBytesSync(), allowMalformed: true),
      isNot(contains('read-0')),
    );
    // Sealed to its member alone: the approver reads the reach only.
    await expectLater(
      file.member('web-api-0')!.token!.open(await mbp.trust.slotKey()),
      throwsA(isA<TomSecretsHostKeysException>()),
    );

    // The members list shows the reach, never the token.
    final listed =
        (await adminA.request('group.members', {'group': _group}))['members']!
            as List;
    expect(
      (listed.first as Map)['token'],
      containsPair('repositories', [_repo]),
    );
    expect(jsonEncode(listed), isNot(contains('"read-0"')));

    // Each member reads with its own: its status says so, and the GitHub
    // requests it makes for the group's vault carry it.
    for (final (m, token) in [(m0, 'read-0'), (m1, 'read-1')]) {
      m.reads.clear();
      await m.admin.request('reload');
      final c = (await m.status())['control']! as Map;
      expect(c['token'], containsPair('repositories', [_repo]));
      expect(jsonEncode(await m.status()), isNot(contains('"$token"')));
      expect(await m.get('team/Api/Token'), 'demo-api-token');
      await until(() => m.reads.isNotEmpty, '${m.name} read GitHub');
      expect(m.reads.toSet(), {token}, reason: m.name);
    }

    // The reminder names the member; the compromise report its token.
    final reminders = (await adminA.request('keys'))['keys']! as List;
    expect(
      reminders.cast<Map>().where((k) => k['kind'] == 'server_token'),
      contains(containsPair('key', 'server-token:web-api-0')),
    );
    final report = await mbp.declareCompromised(
      'web-api-0',
      passwordProven: true,
      rotate: false,
      mark: false,
    );
    expect(
      report.toMarkdown(),
      contains('named `tsm-web-api-0` (until 2027-06-01)'),
    );

    // Removed again: the primary's token comes back for that vault.
    await adminA.request('group.member.token.set', {
      'group': _group,
      'device': 'web-api-1',
      'clear': true,
    });
    file = await openAsApprover(keyFile);
    expect(file.member('web-api-1')!.token, isNull);
    expect(file.vault('web')!.keys!.githubToken, 'demo-approver-token');
  });

  test('the key file moves to another control location: the members follow '
      'the pointer without enrolling again, report it in their audit, and '
      'the pointer is deleted once every member did', () async {
    await startApprover();
    final oldFile = keyFileAt(null);
    final m0 = await member('web-api-0', oldFile);
    final m1 = await member('web-api-1', oldFile);
    final before = await openAsApprover(oldFile);

    final ctl = Directory('${demoA.dir}/web-api-control')..createSync();
    final control = 'file:${ctl.path}';
    final moved = await adminA.request('group.control.move', {
      'group': _group,
      'control': control,
      'layout': 'per_type',
    });
    final newFile = keyFileAt(control);
    expect(moved['version'], before.version + 2);
    // The new place holds the file; the old one a pointer to it, sealed to
    // the members, with no vault.
    final pointer = await openAsApprover(oldFile);
    expect(pointer.moved, 'file:$newFile');
    expect(pointer.vaults, isEmpty);
    expect(pointer.activeMembers, hasLength(2));
    final at = await openAsApprover(newFile);
    expect(at.served.map((k) => k.name), ['team']);
    expect(at.server?.control, control);
    var listed =
        ((await adminA.request('groups.list'))['groups']! as List).single
            as Map;
    expect(listed['control'], control);
    expect(listed['move'], {'from': 'file:$oldFile', 'followed': []});

    // Each member follows at its next fetch, still serving its vaults.
    for (final m in [m0, m1]) {
      await m.admin.request('reload');
      final hostKeys = (await m.status())['hostKeys']! as Map;
      expect(hostKeys['state'], 'current', reason: m.name);
      expect(
        ((await m.status())['control']! as Map)['location'],
        tomSecretsControlOfKeyFile('file:$newFile'),
      );
      expect(await m.get('team/Api/Token'), 'demo-api-token');
      expect(
        File('${m.demo.dir}/data/bootstrap.yaml').existsSync()
            ? File('${m.demo.dir}/data/bootstrap.yaml').readAsStringSync()
            : 'file:$newFile',
        contains(newFile),
      );
    }

    // web-api-0's audit reaches mbp: noted, the pointer stays.
    await m0.service.auditNow();
    await until(() async {
      await mbp.readMailboxes();
      final g =
          ((await adminA.request('groups.list'))['groups']! as List).single
              as Map;
      return (g['move'] as Map?)?['followed'] is List &&
          ((g['move']! as Map)['followed']! as List).contains('web-api-0');
    }, 'web-api-0 reported the new place');
    expect(File(oldFile).existsSync(), isTrue);
    // web-api-1's too: the pointer is deleted, the move finished.
    await m1.service.auditNow();
    await until(() async {
      await mbp.readMailboxes();
      return !File(oldFile).existsSync();
    }, 'the pointer was deleted');
    listed =
        ((await adminA.request('groups.list'))['groups']! as List).single
            as Map;
    expect(listed['move'], isNull);

    // The approver writes at the new place from now on: a later change
    // reaches the members there.
    await adminA.request('group.vaults.set', {
      'group': _group,
      'vaults': <String>[],
    });
    for (final m in [m0, m1]) {
      await m.admin.request('reload');
      expect(
        ((await m.status())['hostKeys']! as Map)['state'],
        'current',
        reason: m.name,
      );
      await expectLater(m.get('team/Api/Token'), throwsA(anything));
    }
  });

  test('a move is refused while a member\'s own token does not reach the '
      'new control repository', () async {
    final ctl = Directory.systemTemp.createTempSync('tsm_grp_ctl');
    addTearDown(() => ctl.deleteSync(recursive: true));
    final control = 'file:${ctl.path}';
    await startApprover(control: control, vaults: ['web']);
    await member('web-api-0', keyFileAt(control));
    await adminA.requestSealed(
      'group.member.token.set',
      fields: {'group': _group, 'device': 'web-api-0'},
      sealed: {'token': utf8.encode('read-0')},
    );
    try {
      await adminA.request('group.control.move', {
        'group': _group,
        'control': 'github:demo/grp-control',
        'layout': 'per_type',
      });
      fail('moved');
    } on TomSecretsAdminException catch (e) {
      expect(e.details['problem'], 'token_missing_repository');
      expect(e.details['repositories'], ['demo/grp-control']);
      expect(e.details['members'], ['web-api-0']);
    }
    // Nothing moved.
    final g =
        ((await adminA.request('groups.list'))['groups']! as List).single
            as Map;
    expect(g['control'], control);
    expect(g['move'], isNull);
  });
}
