// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The audit a compromised device cannot erase (protocol.md 7.7), with two
/// services on one primary vault: `bigbeast` the host, `mbp` its approver.
///
/// - Over the approval link: bigbeast's entries and signed heads reach
///   mbp, which verifies and holds them and acknowledges them
///   (`auditHave`); `audit.hosts`, `audit.host.query` and `audit.verify`
///   answer from what mbp holds.
/// - Through the repository, with no link: bigbeast writes
///   `hosts/bigbeast.audit/<from>-<to>.tsmx` sealed to mbp's slot key; mbp
///   collects, verifies and deletes it; bigbeast counts the deleted batch
///   as acknowledged.
/// - A batch whose head another key signed is flagged ("the audit of
///   bigbeast was changed or cut").
/// - Nothing signed for 24 hours (a fake clock): the lag alert.
/// - The log keeps a day file past its retention until an approver
///   acknowledged every entry in it.
/// - A `dev-workstation` keeping development records local leaves a
///   development secret's record out of the chain, every other in.
/// - A failed unlock (while locked), the lock and the unlock are recorded.
///
/// Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 3))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

void main() {
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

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

  TomSecretsAuditRecord record(String ref, {DateTime? at}) =>
      TomSecretsAuditRecord(
        time: at ?? DateTime.now().toUtc(),
        host: 'bigbeast',
        identity: const {'kind': 'exe', 'exe': '/usr/bin/demo'},
        refs: [ref],
        outcome: 'allowed',
      );

  group('two devices', () {
    late Demo demoA;
    late Demo demoB;
    late TomSecretsService mbp;
    late TomSecretsService bigbeast;
    late TomSecretsAdminClient adminA;
    late TomSecretsAdminClient adminB;
    var offset = Duration.zero;

    Future<TomSecretsAdminClient> admin(Demo demo) async {
      final client = await TomSecretsAdminClient.connect(
        demo.runtime(transport),
        demo.adminKey,
      );
      addTearDown(client.close);
      await client.unlock(primaryPassword);
      return client;
    }

    String repoPath(String path) =>
        '${File(demoA.primaryPath).parent.path}/$path';

    /// Paired: mbp approves for bigbeast; their device records name their
    /// approver and slot keys; with [link], bigbeast listens on the
    /// approval link and mbp opens it.
    Future<void> pair({required bool link}) async {
      offset = Duration.zero;
      demoA = await Demo.create();
      demoB = await Demo.create();
      demoB.bootstrap = TomSecretsBootstrap(
        primary: 'file:${demoA.primaryPath}',
        dataDirectory: '${demoB.dir}/data',
        deviceKey: TomSecretsDeviceKeyMode.keyfile,
      );
      mbp = await demoA.start(
        transport: transport,
        host: 'mbp',
        clock: () => DateTime.now().add(offset),
      );
      bigbeast = await demoB.start(transport: transport, host: 'bigbeast');
      adminA = await admin(demoA);
      adminB = await admin(demoB);
      int? port;
      if (link) {
        final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        port = probe.port;
        await probe.close();
        await bigbeast.deviceContainer!.write(
          TomSecretsDeviceSettings(approvalLink: '127.0.0.1:$port'),
        );
      }
      final tokenKey = Uint8List(32)..[0] = 5;
      bigbeast.trust.approvers.add(
        TomSecretsRecordedApprover(
          device: 'mbp',
          approverKey: (await mbp.trust.approverKey()).publicKey,
          linkKey: (await mbp.trust.linkKey()).publicKey,
          tokenKey: tokenKey,
        ),
      );
      await bigbeast.writeTrust();
      mbp.trust.hosts.add(
        TomSecretsRecordedHost(
          host: 'bigbeast',
          linkKey: (await bigbeast.trust.linkKey()).publicKey,
          tokenKey: tokenKey,
          address: port == null ? null : '127.0.0.1:$port',
        ),
      );
      await mbp.writeTrust();
      final keys = [
        for (final (device, trust) in [
          ('mbp', mbp.trust),
          ('bigbeast', bigbeast.trust),
        ])
          (
            device,
            (await trust.approverKey()).publicKey.toJson(),
            (await trust.slotKey()).publicKey.toBase64(),
          ),
      ];
      await adminA.request('lock');
      await adminB.request('lock');
      final primary = await KdbxFormat().read(
        File(demoA.primaryPath).readAsBytesSync(),
        Credentials(ProtectedValue.fromString(primaryPassword)),
      );
      final records = TomSecretsDeviceRecords(primary);
      for (final (device, approverKey, slotKey) in keys) {
        records.put(
          TomSecretsDeviceRecord(
            device: device,
            paired: DateTime.utc(2026, 12),
            approverKey: approverKey,
            outerKey: slotKey,
          ),
        );
      }
      File(demoA.primaryPath).writeAsBytesSync(await primary.save());
      await adminB.unlock(primaryPassword);
      await adminA.unlock(primaryPassword);
      await adminA.request('subscribe');
      if (link) {
        await until(
          () => mbp.approverLinks!.connected.contains('bigbeast'),
          'mbp opened the link to bigbeast',
        );
      }
    }

    Future<Map<String, Object?>> hostState() async {
      final hosts = (await adminA.request('audit.hosts'))['hosts']! as List;
      return (hosts.single as Map).cast();
    }

    test('over the approval link: shipped, verified, held and acknowledged; '
        'queried and verified on the approver', () async {
      await pair(link: true);
      final audit = bigbeast.audit!;
      bigbeast
        ..auditAdd(record('primary/Db/Main'))
        ..auditAdd(record('team/Api/Token'));
      await bigbeast.auditNow();
      await until(
        () async => (await hostState())['seq'] == audit.seq,
        'mbp holds bigbeast\'s chain',
      );
      await until(() => audit.acked == audit.seq, 'bigbeast was acknowledged');
      final state = await hostState();
      expect(state['host'], 'bigbeast');
      expect(state['signedSeq'], audit.seq);
      expect(state['alert'], isNull);
      expect(state['brokenSeq'], isNull);

      final from = DateTime.now().subtract(const Duration(hours: 1));
      final to = DateTime.now().add(const Duration(hours: 1));
      final records =
          (await adminA.request('audit.host.query', {
                'host': 'bigbeast',
                'from': from.toIso8601String(),
                'to': to.toIso8601String(),
                'ref': 'team/Api/Token',
              }))['records']!
              as List;
      expect(records, hasLength(1));
      expect((records.single as Map)['seq'], isA<int>());
      final outcomes =
          ((await adminA.request('audit.host.query', {
                    'host': 'bigbeast',
                    'from': from.toIso8601String(),
                    'to': to.toIso8601String(),
                  }))['records']!
                  as List)
              .map((r) => (r as Map)['outcome'])
              .toList();
      expect(outcomes, containsAll(['unlock', 'allowed']));
      final verified = await adminA.request('audit.verify', {
        'host': 'bigbeast',
      });
      expect(verified['ok'], isTrue);
      expect(verified['seq'], audit.seq);

      // More comes later: on its way within seconds, without a tick.
      bigbeast.auditAdd(record('primary/Db/Main'));
      await until(
        () async => (await hostState())['seq'] == audit.seq,
        'the next entry held within seconds',
        within: const Duration(seconds: 10),
      );
      final status = await adminB.request('status');
      expect((status['audit']! as Map)['acked'], isA<int>());
    });

    test('a host\'s audit names its identity protection and the admin-breach '
        'warning its operator acknowledged: written into its device record '
        '(protocol.md 6.11)', () async {
      await pair(link: true);
      final audit = bigbeast.audit!;
      final ack = {
        'acknowledged': true,
        'by': 'operator',
        'at': '2026-12-28T10:00:00.000Z',
        'level': 'system',
        'vaults': ['team'],
      };
      bigbeast
        ..auditAdd(
          TomSecretsAuditRecord(
            time: DateTime.now().toUtc(),
            host: 'bigbeast',
            identity: const {'kind': 'service'},
            refs: const ['system'],
            outcome: 'identity',
          ),
        )
        ..auditAdd(
          TomSecretsAuditRecord(
            time: DateTime.now().toUtc(),
            host: 'bigbeast',
            identity: const {'kind': 'service'},
            refs: [jsonEncode(ack)],
            outcome: 'admin_risk',
          ),
        );
      await bigbeast.auditNow();
      await until(
        () async => (await hostState())['seq'] == audit.seq,
        'mbp holds bigbeast\'s chain',
      );
      Future<Map<Object?, Object?>> record() async {
        final devices =
            (await adminA.request('pair.list'))['devices']! as List;
        return devices.cast<Map<Object?, Object?>>().firstWhere(
          (d) => d['device'] == 'bigbeast',
        );
      }

      await until(
        () async => (await record())['adminRisk'] != null,
        'mbp wrote bigbeast\'s acknowledgement',
      );
      final r = await record();
      expect(r['adminRisk'], ack);
      expect(r['identityProtection'], 'system');
    });

    test('through the repository: a sealed batch, collected and deleted by '
        'the approver, the deletion counted as acknowledged', () async {
      await pair(link: false);
      final audit = bigbeast.audit!;
      bigbeast.auditAdd(record('primary/Db/Main'));
      await bigbeast.auditNow();
      final folder = Directory(repoPath(tomSecretsAuditFolder('bigbeast')));
      expect(folder.existsSync(), isTrue);
      final batches = folder.listSync().whereType<File>().toList();
      expect(batches, hasLength(1));
      expect(tomSecretsAuditBatchRange(batches.single.path)?.to, audit.seq);
      expect(
        batches.single.readAsStringSync(encoding: latin1),
        isNot(contains('primary/Db/Main')),
        reason: 'sealed',
      );
      expect(audit.acked, 0);

      await mbp.auditNow();
      expect(batches.single.existsSync(), isFalse, reason: 'collected');
      final state = await hostState();
      expect(state['seq'], audit.seq);
      expect(state['signedSeq'], audit.seq);

      await bigbeast.auditNow();
      expect(audit.acked, audit.seq, reason: 'the deletion acknowledged');
    });

    test('batches sealed before this device was an approver: skipped '
        'without reading them again, one line naming how many', () async {
      await pair(link: false);
      bigbeast.auditAdd(record('primary/Db/Main'));
      // Written for the approvers bigbeast had before mbp: no slot for mbp.
      final earlier = await TomSecretsSlotKeyPair.generate();
      final batch = await tomSecretsSealAuditBatch(
        host: 'bigbeast',
        entries: await bigbeast.audit!.entriesAfter(0),
        heads: const [],
        readers: [earlier.publicKey],
      );
      final file = File(repoPath(batch.path))
        ..parent.createSync(recursive: true)
        ..writeAsBytesSync(batch.bytes);
      final log = File('${demoA.bootstrap.dataDirectory}/service.log');
      int count(String event) =>
          log.readAsLinesSync().where((l) => l.contains(event)).length;
      await mbp.auditNow();
      await mbp.auditNow();
      await mbp.auditNow();
      expect(count('audit_batches_not_for_this_device'), 1);
      expect(
        log.readAsLinesSync().firstWhere(
          (l) => l.contains('audit_batches_not_for_this_device'),
        ),
        allOf(contains('host=bigbeast'), contains('batches=1')),
      );
      expect(count('audit_batch_refused'), 0);
      expect(file.existsSync(), isTrue, reason: 'left to its own approvers');
      earlier.dispose();
    });

    test('a batch whose head another key signed is flagged: the audit of '
        'bigbeast was changed or cut', () async {
      await pair(link: false);
      final rogue = TomSecretsTrust.create('bigbeast');
      final entry = TomSecretsAuditEntry(
        seq: 1,
        prev: tomSecretsAuditGenesis,
        record: record('primary/Db/Main').toJson(),
      );
      final batch = await tomSecretsSealAuditBatch(
        host: 'bigbeast',
        entries: [entry],
        heads: [
          await tomSecretsSignAuditHead(
            host: 'bigbeast',
            seq: 1,
            hash: entry.hash,
            time: DateTime.now(),
            key: await rogue.approverKey(),
          ),
        ],
        readers: [(await mbp.trust.slotKey()).publicKey],
      );
      File(repoPath(batch.path))
        ..createSync(recursive: true)
        ..writeAsBytesSync(batch.bytes);
      final alerted = adminA.events.firstWhere(
        (e) => e['op'] == 'audit_alert' && e['kind'] != null,
      );
      await mbp.auditNow();
      final alert = await alerted.timeout(const Duration(seconds: 10));
      expect(alert['host'], 'bigbeast');
      expect(alert['kind'], 'broken');
      expect(alert['message'], startsWith('the audit of bigbeast was changed'));
      final state = await hostState();
      expect(state['brokenReason'], 'bad_head');
      expect((state['alert']! as Map)['kind'], 'broken');
    });

    test('nothing signed for 24 hours: the lag alert, told once', () async {
      await pair(link: false);
      bigbeast.auditAdd(record('primary/Db/Main'));
      await bigbeast.auditNow();
      await mbp.auditNow();
      expect((await hostState())['alert'], isNull);
      offset = const Duration(hours: 23);
      await mbp.auditNow();
      expect((await hostState())['alert'], isNull);
      final alerted = adminA.events.firstWhere(
        (e) => e['op'] == 'audit_alert' && e['kind'] != null,
      );
      offset = const Duration(hours: 25);
      await mbp.auditNow();
      final alert = await alerted.timeout(const Duration(seconds: 10));
      expect(alert['kind'], 'lag');
      expect(alert['message'], startsWith('the audit of bigbeast is 2'));
      expect(((await hostState())['alert']! as Map)['kind'], 'lag');
    });
  });

  test('the log keeps a day file past its retention until an approver '
      'acknowledged every entry in it', () async {
    final dir = Directory.systemTemp.createTempSync('tsmaudit');
    addTearDown(() => dir.deleteSync(recursive: true));
    // A fixed midday: two hours on stay in the same day file (from the
    // real time they crossed midnight UTC between 22:00 and 24:00).
    var now = DateTime.utc(2026, 7, 1, 12);
    final log = TomSecretsAuditLog(
      dir.path,
      List.generate(32, (i) => i),
      retention: const Duration(days: 2),
      requireAck: () => true,
      now: () => now,
    );
    await log.open();
    log
      ..add(record('db.old', at: now.subtract(const Duration(days: 10))))
      ..add(record('db.new', at: now));
    await log.flush();
    List<String> days() => [
      for (final f in dir.listSync())
        if (RegExp(
          r'^\d{4}-\d{2}-\d{2}\.log$',
        ).hasMatch(f.uri.pathSegments.last))
          f.uri.pathSegments.last,
    ];
    expect(days(), hasLength(2), reason: 'not acknowledged: kept');
    await log.acknowledge(1);
    now = now.add(const Duration(hours: 2));
    log.add(record('db.later', at: now));
    await log.flush();
    expect(days(), hasLength(1), reason: 'acknowledged: deleted');

    // The chain survives a restart: the next entry links on.
    final again = TomSecretsAuditLog(
      dir.path,
      List.generate(32, (i) => i),
      now: () => now,
    );
    await again.open();
    expect(again.seq, 3);
    expect(again.hash, log.hash);
    expect(again.acked, 1);
    expect((await again.entriesAfter(1)).map((e) => e.seq), [2, 3]);
    expect((await again.entriesAfter(0)).first.seq, 2, reason: '1 deleted');
  });

  group('one device', () {
    late Demo demo;
    late TomSecretsService service;
    late TomSecretsAdminClient admin;

    setUp(() async {
      demo = await Demo.create();
      // team is a development vault.
      final team = await KdbxFormat().read(
        await File(demo.teamPath).readAsBytes(),
        Credentials(ProtectedValue.fromString(teamPassword)),
      );
      TomSecretsMetadata(
        store: 'team',
        kind: TomSecretsVaultKind.development,
      ).writeTo(team);
      await File(demo.teamPath).writeAsBytes(await team.save());
      service = await demo.start(transport: transport);
      admin = await TomSecretsAdminClient.connect(
        demo.runtime(transport),
        demo.adminKey,
      );
      addTearDown(admin.close);
      await admin.unlock(primaryPassword);
    });

    test(
      'a dev-workstation keeping development records local leaves a '
      'development secret\'s record out of the chain, every other in',
      () async {
        final audit = service.audit!;
        var seq = audit.seq;
        service.auditAdd(record('team/Api/Token'));
        expect(audit.seq, seq + 1, reason: 'production: shipped');
        await admin.requestSealed(
          'device.profile',
          fields: {
            'device': service.trust.device,
            'profile': 'dev-workstation',
          },
          sealed: {'password': utf8.encode(primaryPassword)},
        );
        // Shipped unless the setting asks to keep them local.
        seq = service.audit!.seq;
        service.auditAdd(record('team/Api/Token'));
        expect(service.audit!.seq, seq + 1);
        final device = (await admin.request('settings.get'))['device']! as Map;
        await admin.request('settings.set', {
          'device': {
            ...device,
            'security': {'auditShipDevelopment': false},
          },
        });
        seq = service.audit!.seq;
        service.auditAdd(record('team/Api/Token'));
        expect(service.audit!.seq, seq, reason: 'kept local');
        service.auditAdd(record('primary/Db/Main'));
        expect(service.audit!.seq, seq + 1, reason: 'a personal secret ships');
        service.auditAdd(
          TomSecretsAuditRecord(
            time: DateTime.now().toUtc(),
            host: 'demo-host',
            identity: const {'kind': 'exe', 'exe': '/x'},
            refs: const ['team/Api/Token', 'primary/Db/Main'],
            outcome: 'allowed',
          ),
        );
        expect(service.audit!.seq, seq + 2, reason: 'mixed: ships');
        // The local record is still in the device's own audit.
        final records =
            (await admin.request('audit.query', {
                  'from': DateTime.now()
                      .subtract(const Duration(hours: 1))
                      .toIso8601String(),
                  'to': DateTime.now()
                      .add(const Duration(hours: 1))
                      .toIso8601String(),
                  'ref': 'team/Api/Token',
                }))['records']!
                as List;
        expect(records, hasLength(4));
      },
    );

    test('a failed unlock, the lock and the unlock are recorded; a '
        'mutating admin request too, a reading one not', () async {
      await admin.request('lock');
      await expectLater(
        admin.unlock('not-the-password'),
        throwsA(isA<TomSecretsAdminException>()),
      );
      await admin.unlock(primaryPassword);
      final device = (await admin.request('settings.get'))['device']! as Map;
      await admin.request('settings.set', {'device': device});
      final records =
          ((await admin.request('audit.query', {
                    'from': DateTime.now()
                        .subtract(const Duration(hours: 1))
                        .toIso8601String(),
                    'to': DateTime.now()
                        .add(const Duration(hours: 1))
                        .toIso8601String(),
                  }))['records']!
                  as List)
              .map((r) => (r as Map)['outcome'])
              .toList();
      expect(
        records,
        containsAllInOrder([
          'unlock',
          'lock',
          'unlock_failed:bad_password',
          'unlock',
          'admin:settings.set',
        ]),
      );
      expect(records, isNot(contains('admin:settings.get')));
    });
  });
}
