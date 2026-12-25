// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Release statements (protocol.md 6.31): `mbp` approves; the
/// member `web-api-0` serves a program pinned by its group's grant. A new
/// build of the program asks again; a release statement of the group's
/// release key carries the grant to it, served without a prompt and
/// audited (`release`). A statement outside the key's scope, of an expired
/// key or naming other files is not carried; removing the key stops its
/// statements at once. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 3))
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

import 'approvals_test.dart' show FixedMeasurer;
import 'server_read_only_test.dart' show MemoryMailbox;
import 'support/setup.dart';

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
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    fail('not within $within: $what');
  }

  test('a new build asks again; a release statement of the group\'s key '
      'carries the grant to it, audited; outside the scope, expired, '
      'other files or a removed key: not carried', () async {
    // ── mbp, the approver, with the group ────────────────────────────────
    final mailbox = MemoryMailbox();
    final demoA = await Demo.create();
    final mbp = await demoA.start(
      transport: transport,
      host: 'mbp',
      keychain: TomInMemorySecretStore(),
      linkRelayFor: mailbox.client,
      waitingRefresh: const Duration(milliseconds: 300),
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

    // ── the program, a file this test rebuilds ───────────────────────────
    final programDir = Directory('${demoA.dir}/opt/web-api/bin')
      ..createSync(recursive: true);
    final program = File('${programDir.path}/server')
      ..writeAsStringSync('build 1');
    String state() => tomSecretsPinnedState(
      program.path,
      TomSecretsFileHashes(),
      canWrite: (_) => true,
    )!;
    final build1 = state();
    expect(build1, contains(' folder:'), reason: 'a folder the user writes');

    // ── web-api-0, a member in server mode ───────────────────────────────
    final demo = await Demo.create();
    demo.bootstrap = TomSecretsBootstrap(
      hostKeys: 'file:${demoA.dir}/${tomSecretsGroupKeysPath(_group)}',
      dataDirectory: '${demo.dir}/data',
    );
    final member = await demo.start(
      transport: transport,
      host: 'web-api-0',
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
    member.trust.approvers.add(
      TomSecretsRecordedApprover(
        device: 'mbp',
        approverKey: (await mbp.trust.approverKey()).publicKey,
        linkKey: (await mbp.trust.linkKey()).publicKey,
        tokenKey: Uint8List(32),
      ),
    );
    await member.writeTrust();
    final slot = await member.trust.slotKey();
    final request = await TomSecretsEnrollRequest.make(
      group: _group,
      device: 'web-api-0',
      identity: member.identityKey,
      approver: await member.trust.approverKey(),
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

    Future<String> get({bool wait = false}) async {
      final c = await TomSecretsClient.connect(
        clientName: 'web-api',
        environment: demo.clientEnvironment(),
      );
      try {
        return (await c.get(
          'team/Api/Token',
          // Without waiting: refused at once where no grant holds.
          timeout: wait ? null : Duration.zero,
        )).text;
      } on TomSecretsClientException catch (e) {
        return 'refused:${e.details['reason'] ?? e.kind.name}';
      } finally {
        await c.close();
      }
    }

    // Build 1 asks; mbp answers "always" for the group (pinned).
    final first = get(wait: true);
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
    await admin.request('reload');
    expect(await first, 'demo-api-token');
    expect(await get(), 'demo-api-token');

    // Build 2: the pin no longer holds, nothing is served without asking.
    program.writeAsStringSync('build 2');
    final build2 = state();
    expect(await get(), 'refused:approval_needed');

    // ── the release key, kept by the program's pipeline ──────────────────
    final pipeline = await TomSecretsApproverKey.fromSeeds(
      List.filled(32, 21),
      List.filled(32, 22),
    );
    await adminA.request('group.releaseKey.set', {
      'group': _group,
      'keyId': pipeline.keyId,
      'key': pipeline.publicKey.toJson(),
      'scope': {
        'programs': ['${demoA.dir}/opt/web-api/**'],
      },
    });
    Future<Map<String, Object?>> statement(
      String id, {
      String? programPath,
      required String previous,
      required String hash,
      TomSecretsApproverKey? by,
    }) => TomSecretsRelease.sign(
      by ?? pipeline,
      id: id,
      program: programPath ?? program.path,
      platform: tomSecretsReleasePlatform(),
      version: id,
      previousHash: previous,
      hash: hash,
      scope: 'group:$_group',
      released: DateTime.now().toUtc().subtract(const Duration(minutes: 1)),
    );
    Future<String> refusal(Map<String, Object?> s) async {
      try {
        await adminA.request('group.release.publish', {
          'group': _group,
          'release': s,
        });
        return 'published';
      } on TomSecretsAdminException catch (e) {
        return '${e.details['reason']}';
      }
    }

    // Outside the key's scope: never published.
    expect(
      await refusal(
        await statement(
          'other',
          programPath: '/usr/sbin/sshd',
          previous: build1,
          hash: build2,
        ),
      ),
      'release_scope',
    );
    // Another key's: never published.
    final stranger = await TomSecretsApproverKey.fromSeeds(
      List.filled(32, 23),
      List.filled(32, 24),
    );
    expect(
      await refusal(
        await statement('2.0.0', by: stranger, previous: build1, hash: build2),
      ),
      'release_unknown_key',
    );
    // The file alone, where the folder is pinned too: published, but it
    // does not carry the grant.
    final fileOnly = build2.split(' folder:').first;
    expect(
      await refusal(
        await statement('2.0.0-file', previous: build1, hash: fileOnly),
      ),
      'published',
    );
    await admin.request('reload');
    expect(await get(), 'refused:approval_needed');

    // The statement naming build 2 as it is: carried, served, audited.
    expect(
      await refusal(await statement('2.0.0', previous: build1, hash: build2)),
      'published',
    );
    await admin.request('reload');
    expect(member.releases.map((r) => r.id), contains('2.0.0'));
    expect(await get(), 'demo-api-token');
    final records = await admin.request('audit.query', {
      'from': DateTime.now()
          .subtract(const Duration(hours: 1))
          .toIso8601String(),
      'to': DateTime.now().add(const Duration(hours: 1)).toIso8601String(),
    });
    final release = [
      for (final r in records['records']! as List)
        if ((r as Map)['outcome'] == 'release') r,
    ];
    expect(release, hasLength(1));
    expect('${release.single['refs']}', contains('release: 2.0.0'));

    // Build 3 with a statement in the folder, then the key removed: the
    // statement stops counting at once, build 3 asks.
    program.writeAsStringSync('build 3');
    final build3 = state();
    expect(
      await refusal(await statement('3.0.0', previous: build2, hash: build3)),
      'published',
    );
    await adminA.request('group.releaseKey.set', {
      'group': _group,
      'keyId': pipeline.keyId,
      'remove': true,
    });
    await admin.request('reload');
    expect(member.releases, isEmpty);
    expect(await get(), 'refused:approval_needed');

    // An expired key: its statements are refused when published.
    await adminA.request('group.releaseKey.set', {
      'group': _group,
      'keyId': pipeline.keyId,
      'key': pipeline.publicKey.toJson(),
      'scope': {
        'programs': ['${demoA.dir}/opt/web-api/**'],
        'expires': DateTime.now()
            .toUtc()
            .subtract(const Duration(days: 1))
            .toIso8601String(),
      },
    });
    expect(
      await refusal(await statement('3.0.1', previous: build2, hash: build3)),
      'release_expired',
    );
    // The statement of 3.0.0 is still in the folder: refused on the member
    // as well (the key expired), so build 3 still asks.
    await admin.request('reload');
    expect(member.releases, isEmpty);
    expect(await get(), 'refused:approval_needed');
    expect(jsonEncode(member.trust.pins), contains(build2));
  });
}
