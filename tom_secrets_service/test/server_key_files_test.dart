// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The approver's side of a server's key file (protocol.md 6.10, 6.11):
/// `mbp` (a desktop on the primary) approves for `srv`, a service in server
/// mode whose device record says so. Every grant path writes `srv`'s
/// grants into `hosts/srv.tsmx` instead of the primary's `tsm.grants/srv`:
/// `grants.add`, `grants.update`, `grants.revokeMany`, an `always` over the
/// approval link, `approvals.watch.answer` and `approval.issue` with a
/// lasting decision; `grants.list` reads them back from the file; the
/// server's own answers (`held`) and the grants it used that end soon
/// (`renew`) reach the file through its approvers; `host.keys.get` and
/// `host.keys.set` read and change its vaults. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 3))
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

void main() {
  late Demo demoA;
  late Demo demoB;
  late TomSecretsService mbp;
  late TomSecretsService srv;
  late TomSecretsAdminClient adminA;
  late TomSecretsAdminClient adminB;
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  Future<void> until(
    FutureOr<bool> Function() done,
    String what, {
    Duration within = const Duration(seconds: 15),
  }) async {
    final end = DateTime.now().add(within);
    while (DateTime.now().isBefore(end)) {
      if (await done()) return;
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    fail('not within $within: $what');
  }

  String keyFilePath() => '${demoA.dir}/${tomSecretsHostKeysPath('srv')}';

  /// mbp and srv paired: mbp approves for srv (with an approval link when
  /// [link]), the primary's device records name both, srv's in server mode.
  Future<void> pair({bool link = true}) async {
    demoA = await Demo.create();
    demoB = await Demo.create();
    demoB.bootstrap = TomSecretsBootstrap(
      hostKeys: 'file:${keyFilePath()}',
      dataDirectory: '${demoB.dir}/data',
    );
    mbp = await demoA.start(transport: transport, host: 'mbp');
    srv = await demoB.start(
      transport: transport,
      host: 'srv',
      policy: null,
      waitingRefresh: const Duration(milliseconds: 300),
      waitingPublishDelay: const Duration(milliseconds: 100),
    );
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
    var linkPort = 0;
    if (link) {
      final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      linkPort = probe.port;
      await probe.close();
      await srv.deviceContainer!.write(
        TomSecretsDeviceSettings(approvalLink: '127.0.0.1:$linkPort'),
      );
      await adminB.request('lock');
      await adminB.request('unlock');
    }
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
        address: link ? '127.0.0.1:$linkPort' : null,
      ),
    );
    await mbp.writeTrust();
    // The device records as pairing writes them: srv runs in server mode.
    final mbpApprover = (await mbp.trust.approverKey()).publicKey.toJson();
    final mbpSlot = (await mbp.trust.slotKey()).publicKey.toBase64();
    await adminA.request('lock');
    final primary = await KdbxFormat().read(
      File(demoA.primaryPath).readAsBytesSync(),
      Credentials(ProtectedValue.fromString(primaryPassword)),
    );
    final records = TomSecretsDeviceRecords(primary);
    records.put(
      TomSecretsDeviceRecord(
        device: 'mbp',
        paired: DateTime.utc(2026, 12),
        approverKey: mbpApprover,
        outerKey: mbpSlot,
      ),
    );
    records.put(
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
    if (link) {
      mbp.approverLinks!.refresh();
      await until(
        () => mbp.approverLinks!.connected.contains('srv'),
        'mbp opened the link to srv',
      );
    }
  }

  Future<TomSecretsClient> clientOnB() async {
    final c = await TomSecretsClient.connect(
      clientName: 'demo-client',
      environment: demoB.clientEnvironment(),
    );
    addTearDown(c.close);
    return c;
  }

  String thisProcess() {
    final self = tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!);
    return self.kind == 'script'
        ? 'script ${self.interpreter} ${self.script}'
        : 'exe ${self.exe}';
  }

  /// srv's key file as mbp reads it.
  Future<List<Map<String, Object?>>> fileGrants([
    TomSecretsSignedKind kind = TomSecretsSignedKind.grant,
  ]) async => (await mbp.readServerGrants('srv'))!.read('srv', kind);

  /// The primary's `tsm.grants/srv`, which stays empty.
  List<Map<String, Object?>> primaryGrants() => TomSecretsGrantsGroup(
    mbp.primary!,
  ).read('srv', TomSecretsSignedKind.grant);

  Future<void> serveTeam() async {
    // A writable server (protocol.md 6.14): it publishes its waiting
    // requests in its control location, beside the primary here.
    await adminA.request('host.keys.set', {
      'host': 'srv',
      'vaults': ['team'],
      'readOnly': false,
    });
    await adminB.request('reload');
  }

  test('host.keys.set gives the server its vaults, host.keys.get reports '
      'them; a vault added and removed; refusals', () async {
    await pair(link: false);
    var report = await adminA.request('host.keys.get', {'host': 'srv'});
    expect(report['exists'], isFalse);
    expect(
      [for (final v in report['available']! as List) (v as Map)['name']],
      ['team'],
    );
    await serveTeam();
    expect(srv.vaults.openFiles.keys, ['team']);
    report = await adminA.request('host.keys.get', {'host': 'srv'});
    expect(report['exists'], isTrue);
    expect(report['version'], 1);
    expect(report['writer'], 'mbp');
    expect(report['approvers'], ['mbp']);
    expect(
      [for (final v in report['vaults']! as List) (v as Map)['name']],
      ['team'],
    );
    // The same list again writes nothing new.
    final again = await adminA.request('host.keys.set', {
      'host': 'srv',
      'vaults': ['team'],
    });
    expect(again['version'], 1);
    final c = await clientOnB();
    await adminA.request('host.keys.set', {
      'host': 'srv',
      'vaults': <String>[],
    });
    await adminB.request('reload');
    expect(srv.vaults.openFiles, isEmpty);
    expect(c, isNotNull);
    Matcher refused(String kind, String reason) => throwsA(
      isA<TomSecretsAdminException>()
          .having((e) => e.kind, 'kind', kind)
          .having((e) => e.details['reason'], 'reason', reason),
    );
    await expectLater(
      adminA.request('host.keys.set', {
        'host': 'srv',
        'vaults': ['nothing'],
      }),
      refused('not_found', 'vault'),
    );
    await expectLater(
      adminA.request('host.keys.set', {
        'host': 'mbp',
        'vaults': ['team'],
      }),
      refused('not_found', 'not_server'),
    );
  });

  test(
    'grants.add, grants.update and grants.revokeMany write the server\'s '
    'key file, not the primary; grants.list reads it; srv takes each',
    () async {
      await pair(link: false);
      await serveTeam();
      await adminA.request('grants.add', {
        'grant': {
          'host': 'srv',
          'subject': thisProcess(),
          'secret': 'all',
          'decision': 'allow',
          'pin': 'off',
        },
      });
      expect(primaryGrants(), isEmpty);
      final written = await fileGrants();
      expect(written, hasLength(1));
      final id = written.single['id']! as String;
      await adminB.request('reload');
      expect(srv.approvals!.grants.map((g) => g.id), [id]);
      final c = await clientOnB();
      expect((await c.get('team/Api/Token')).text, 'demo-api-token');

      final listed =
          (await adminA.request('grants.list', {'host': 'srv'}))['grants']!
              as List;
      expect(listed.single, containsPair('id', id));
      expect(listed.single, containsPair('accepted', true));

      await adminA.request('grants.update', {
        'grants': [
          {'host': 'srv', 'grantId': id},
        ],
        'decision': 'confirm',
      });
      expect((await fileGrants()).single['decision'], 'confirm');
      await adminB.request('reload');
      expect(srv.approvals!.grants.single.decision, 'confirm');

      final revoked = await adminA.request('grants.revokeMany', {
        'grants': [
          {'host': 'srv', 'grantId': id},
        ],
      });
      expect((revoked['revoked']! as List).single, containsPair('host', 'srv'));
      expect(await fileGrants(), isEmpty);
      expect(
        (await fileGrants(TomSecretsSignedKind.revocation)).single['grantId'],
        id,
      );
      await adminB.request('reload');
      expect(srv.approvals!.grants, isEmpty);
    },
  );

  test('a prompt of srv answered always over the link: the grant in its '
      'key file', () async {
    await pair();
    await serveTeam();
    await adminA.request('subscribe');
    final needed = adminA.events.firstWhere(
      (e) => e['op'] == 'approval_needed',
    );
    final c = await clientOnB();
    final value = c.get('team/Api/Token');
    final event = await needed;
    await adminA.request('approve', {
      'approvalId': event['approvalId'],
      'decision': 'always',
      'secret': 'ref',
    });
    expect((await value).text, 'demo-api-token');
    expect(primaryGrants(), isEmpty);
    final grant = (await fileGrants()).single;
    expect(grant['subject'], thisProcess());
    expect(grant['approver'], 'mbp');
    await adminB.request('reload');
    expect(srv.approvals!.grants.map((g) => g.id), [grant['id']]);
  });

  test('an always over the link reaches srv before its key file is '
      'written: srv answers its request even when the write fails '
      'afterwards (tsm_ux9)', () async {
    await pair();
    await serveTeam();
    await adminA.request('subscribe');
    final needed = adminA.events.firstWhere(
      (e) => e['op'] == 'approval_needed',
    );
    final c = await clientOnB();
    final value = c.get('team/Api/Token');
    final event = await needed;
    // The key file cannot be written now: only the order lets srv answer.
    final file = File(keyFilePath());
    final folder = file.parent;
    await Process.run('chmod', ['444', file.path]);
    await Process.run('chmod', ['555', folder.path]);
    addTearDown(() async {
      await Process.run('chmod', ['755', folder.path]);
      await Process.run('chmod', ['644', file.path]);
    });
    final answer = adminA.request('approve', {
      'approvalId': event['approvalId'],
      'decision': 'always',
      'secret': 'ref',
    });
    expect(
      (await value.timeout(const Duration(seconds: 20))).text,
      'demo-api-token',
    );
    await expectLater(answer, throwsA(isA<TomSecretsAdminException>()));
    expect(await fileGrants(), isEmpty, reason: 'the write failed');
  }, testOn: '!windows');

  test('srv sends its key file and vault states over the link (hostState); '
      'mbp keeps them per host, says so (host_state) and answers hosts.state; '
      'a change on srv reaches mbp (tsm_ux13)', () async {
    await pair();
    await serveTeam();
    Future<Map<String, Object?>?> srvState() async {
      final answer = await adminA.request('hosts.state');
      final hosts = (answer['hosts']! as List).cast<Map<String, Object?>>();
      return hosts.where((h) => h['host'] == 'srv').firstOrNull;
    }

    await until(() async {
      final s = await srvState();
      final stores = (s?['stores'] as List?) ?? const [];
      return stores.any((t) => (t as Map)['name'] == 'team');
    }, 'mbp holds srv\'s state with its vault team');
    final state = (await srvState())!;
    expect(state['connected'], isTrue);
    expect(DateTime.parse(state['received']! as String), isNotNull);
    expect((state['hostKeys']! as Map)['state'], 'current');
    final team = (state['stores']! as List).cast<Map>().singleWhere(
      (t) => t['name'] == 'team',
    );
    expect(team['state'], 'current');

    // The key file gone on srv: its state changes, and mbp hears of it.
    await adminA.request('subscribe');
    final told = adminA.events.firstWhere(
      (e) => e['op'] == 'host_state' && e['host'] == 'srv',
    );
    final file = File(keyFilePath());
    final aside = File('${file.path}.aside');
    await file.rename(aside.path);
    addTearDown(() async {
      if (await aside.exists()) await aside.rename(file.path);
    });
    try {
      await adminB.request('reload');
    } on TomSecretsAdminException {
      // The reload may say the key file is unavailable; the state follows.
    }
    await told.timeout(const Duration(seconds: 15));
    await until(
      () async =>
          ((await srvState())?['hostKeys'] as Map?)?['state'] != 'current',
      'mbp holds srv\'s new key file state',
    );
    final keys = (await srvState())!['hostKeys']! as Map;
    expect(keys['state'], 'unavailable');
    expect(keys['reason'], 'missing');
    expect(keys.containsKey('locator'), isFalse, reason: 'never sent');
  });

  test('approvals.watch.answer and approval.issue with a lasting decision '
      'write the server\'s key file', () async {
    await pair(link: false);
    await serveTeam();
    final waitingFile = File('${demoA.dir}/${tomSecretsWaitingPath('srv')}');
    final c = await clientOnB();
    final first = c.get('team/Api/Token');
    await until(() => waitingFile.existsSync(), 'srv published');
    var requests =
        (await adminA.request('approvals.watch', {'host': 'srv'}))['requests']!
            as List;
    final request = requests.single as Map;
    await adminA.request('approvals.watch.answer', {
      'host': 'srv',
      'approvalId': request['approvalId'],
      'decision': 'always',
      'secret': 'ref',
    });
    expect(
      (await first.timeout(const Duration(seconds: 15))).text,
      'demo-api-token',
    );
    expect(primaryGrants(), isEmpty);
    expect(await fileGrants(), hasLength(1));
    expect(await fileGrants(TomSecretsSignedKind.approval), hasLength(1));

    // Revoked, the next request waits again; its code answered with
    // approval.issue always: a grant in the file beside the token.
    final id = (await fileGrants()).single['id'];
    await adminA.request('grants.revoke', {'host': 'srv', 'grantId': id});
    await adminB.request('reload');
    await until(() => !waitingFile.existsSync(), 'withdrawn');
    final second = c.get('team/Api/Token');
    await until(() => waitingFile.existsSync(), 'srv published again');
    requests =
        (await adminA.request('approvals.watch', {'host': 'srv'}))['requests']!
            as List;
    final code = (requests.single as Map)['approvalCode']! as String;
    final issued = await adminA.request('approval.issue', {
      'host': 'srv',
      'code': code,
      'decision': 'always',
      'secret': 'ref',
    });
    expect(issued['written'], isTrue);
    await adminB.request('approval.redeem', {'token': issued['token']});
    expect(
      (await second.timeout(const Duration(seconds: 15))).text,
      'demo-api-token',
    );
    expect(await fileGrants(), hasLength(1));
  });

  test('srv\'s own answer is held and written by mbp (held); a grant srv used '
      'that ends soon is signed again by mbp (renew)', () async {
    await pair();
    await serveTeam();
    // An app attached to srv itself answers always: held there, sent to mbp.
    await adminB.request('subscribe');
    final needed = adminB.events.firstWhere(
      (e) => e['op'] == 'approval_needed',
    );
    final c = await clientOnB();
    final value = c.get('team/Api/Token');
    final event = await needed;
    await adminB.request('approve', {
      'approvalId': event['approvalId'],
      'decision': 'always',
      'secret': 'ref',
    });
    expect((await value).text, 'demo-api-token');
    await until(
      () async => (await fileGrants()).length == 1,
      'mbp wrote the held grant',
    );
    final held = (await fileGrants()).single;
    expect(held['approver'], 'srv');
    await adminB.request('reload');
    expect(srv.approvals!.grants.map((g) => g.id), [held['id']]);

    // It ends in ten days; srv uses it and asks for a renewal.
    final soon = DateTime.now().toUtc().add(const Duration(days: 10));
    await adminA.request('grants.update', {
      'grants': [
        {'host': 'srv', 'grantId': held['id']},
      ],
      'expires': soon.toIso8601String(),
    });
    await adminB.request('reload');
    expect((await c.get('team/Api/Token')).text, 'demo-api-token');
    expect(await srv.approvals!.flushLastUsed(), isTrue);
    await until(() async {
      final g = (await fileGrants()).single;
      final ends = DateTime.parse(g['expires']! as String);
      return ends.isAfter(DateTime.now().add(const Duration(days: 300)));
    }, 'mbp renewed it');
    expect((await fileGrants()).single['approver'], 'mbp');
  });

  test(
    'a key file sealed without mbp\'s slot cannot be changed by mbp',
    () async {
      await pair(link: false);
      await serveTeam();
      // Another writer (not an approver mbp knows) put a file there.
      final stranger = await TomSecretsSlotKeyPair.generate();
      final rogue = await TomSecretsApproverKey.fromSeeds(
        List.filled(32, 7),
        List.filled(32, 8),
      );
      final sealed = await tomSecretsSealHostKeys(
        TomSecretsHostKeys(host: 'srv'),
        writer: 'rogue',
        signer: rogue,
        serverSlot: stranger.publicKey,
        written: DateTime.now().toUtc(),
      );
      File(keyFilePath()).writeAsBytesSync(sealed.file);
      await expectLater(
        adminA.request('grants.add', {
          'grant': {
            'host': 'srv',
            'subject': thisProcess(),
            'secret': 'all',
            'decision': 'allow',
          },
        }),
        throwsA(
          isA<TomSecretsAdminException>().having(
            (e) => e.details['reason'],
            'reason',
            'host_keys',
          ),
        ),
      );
    },
  );
}
