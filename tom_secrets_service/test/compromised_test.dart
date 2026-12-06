// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// "This device was compromised" (protocol.md 6.13) with two services on one
/// primary vault: `bigbeast` the host, `mbp` its approver over the approval
/// link, a format-2 vault `fleet` with a slot for each, and a `laptop`
/// paired to bigbeast.
///
/// - On mbp, bigbeast declared compromised with the master password (no
///   other device approves for it): in one step its record revoked and
///   marked compromised, its grants revoked in the same write of the
///   primary, its approval link and waiting requests gone, the fleet vault
///   written again without its slot; the report lists what its shipped
///   audit shows it served (certain) and every vault it held keys for
///   (worst case); guided rotations started for exactly those vaults; the
///   served entry tagged `rotate`, expiring today; audited.
/// - Refused without the master password, and with a wrong one: nothing
///   changes.
/// - On bigbeast, the laptop declared compromised: its revocation waits for
///   mbp's approval (the report pending), then the rest follows as the
///   `device_compromised` event; bigbeast holds no audit of the laptop, so
///   the served list is flagged as possibly incomplete.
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
import 'package:tom_core_storage/tom_core_storage.dart'
    show TomKeyRequiredException;
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

const _fleetPassword = 'fleet-demo-pw';

Matcher _error(String kind, [String? reason]) => throwsA(
  isA<TomSecretsAdminException>()
      .having((e) => e.kind, 'kind', kind)
      .having((e) => e.details['reason'], 'reason', reason ?? anything),
);

void main() {
  late Demo demoA;
  late Demo demoB;
  late TomSecretsService mbp;
  late TomSecretsService bigbeast;
  late TomSecretsAdminClient adminA;
  late TomSecretsAdminClient adminB;
  late TomSecretsTrust laptop;
  late String deployUuid;
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  Future<TomSecretsAdminClient> admin(Demo demo) async {
    final client = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(client.close);
    return client;
  }

  Future<void> until(FutureOr<bool> Function() done, String what) async {
    for (var i = 0; i < 400; i++) {
      if (await done()) return;
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    fail('not within 20 s: $what');
  }

  String fleetPath() => '${demoA.dir}/fleet.kdbx.tsmx';
  String fleetLocator() => 'file:${fleetPath()}';
  String besidePrimary(String path) =>
      '${File(demoA.primaryPath).parent.path}/$path';

  Future<KdbxFile> openFleet(TomSecretsSlotKeyPair device) async =>
      KdbxFormat().read(
        await tomSecretsOuterDecrypt(
          File(fleetPath()).readAsBytesSync(),
          path: TomSecretsVaultLocator.parse(fleetLocator()).fileName,
          keys: const [],
          slotSecrets: [device],
        ),
        Credentials(ProtectedValue.fromString(_fleetPassword)),
      );

  Future<KdbxFile> readPrimary() async => KdbxFormat().read(
    File(demoA.primaryPath).readAsBytesSync(),
    Credentials(ProtectedValue.fromString(primaryPassword)),
  );

  Future<Map<String, Object?>> compromised(
    TomSecretsAdminClient client,
    String device, {
    String password = primaryPassword,
  }) => client.requestSealed(
    'device.compromised',
    fields: {'device': device},
    sealed: {'password': utf8.encode(password)},
  );

  setUp(() async {
    demoA = await Demo.create();
    demoB = await Demo.create();
    demoB.bootstrap = TomSecretsBootstrap(
      primary: 'file:${demoA.primaryPath}',
      dataDirectory: '${demoB.dir}/data',
      deviceKey: TomSecretsDeviceKeyMode.keyfile,
    );
    mbp = await demoA.start(transport: transport, host: 'mbp');
    bigbeast = await demoB.start(
      transport: transport,
      host: 'bigbeast',
      policy: null,
    );
    adminA = await admin(demoA);
    adminB = await admin(demoB);
    await adminA.unlock(primaryPassword);
    await adminB.unlock(primaryPassword);

    // The fleet vault in format 2: a slot for mbp and bigbeast.
    final recovery = await TomSecretsSlotKeyPair.generate();
    final fleet = tomSecretsNewVault(
      Credentials(ProtectedValue.fromString(_fleetPassword)),
      'fleet',
      argon2: testArgon2,
    );
    deployUuid = tomSecretsUuidHex(
      addDemoEntry(fleet, ['Ci'], 'Deploy', 'demo-deploy-token').uuid,
    );
    final text = [
      TomSecretsOuterKeyText.recoveryItem(recovery.publicKey.toBase64()),
      for (final s in [mbp, bigbeast])
        TomSecretsOuterKeyText.deviceItem(
          (await s.trust.slotKey()).publicKey.toBase64(),
        ),
    ].join(',');
    File(fleetPath()).writeAsBytesSync(
      await tomSecretsEncodeStored(fleetLocator(), fleet, outerKey: text),
    );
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
    final primary = await readPrimary();
    TomSecretsPrimaryVaults(primary).put(
      TomSecretsVaultKeys(
        name: 'fleet',
        locator: fleetLocator(),
        password: _fleetPassword,
        outerKey: TomSecretsOuterKeyText.recoveryItem(
          recovery.publicKey.toBase64(),
        ),
      ),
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
    await adminA.unlock(primaryPassword);
    await adminB.unlock(primaryPassword);

    // Paired: mbp approves for bigbeast over the approval link.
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
    final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final linkPort = probe.port;
    await probe.close();
    await bigbeast.deviceContainer!.write(
      TomSecretsDeviceSettings(approvalLink: '127.0.0.1:$linkPort'),
    );
    mbp.trust.hosts.add(
      TomSecretsRecordedHost(
        host: 'bigbeast',
        linkKey: (await bigbeast.trust.linkKey()).publicKey,
        tokenKey: tokenKey,
        address: '127.0.0.1:$linkPort',
      ),
    );
    await mbp.writeTrust();
    await adminB.request('lock');
    await adminB.unlock(primaryPassword);
    mbp.approverLinks!.refresh();
    await until(
      () => mbp.approverLinks!.connected.contains('bigbeast'),
      'mbp opened the link to bigbeast',
    );
    await adminA.request('subscribe');
    await adminB.request('subscribe');

    // The laptop paired to bigbeast: its slot key in its record.
    laptop = TomSecretsTrust.create('laptop');
    await adminB.request('pair.record', {
      'device': 'laptop',
      'tokenKey': base64.encode(List.filled(32, 7)),
      'approver': {
        'approverKey': (await laptop.approverKey()).publicKey.toJson(),
        'linkKey': (await laptop.linkKey()).publicKey.toJson(),
      },
      'record': {
        'platform': 'linux',
        'keyIds': <String>[],
        'slotKey': (await laptop.slotKey()).publicKey.toBase64(),
      },
    });
  });

  test('bigbeast declared compromised on mbp: revoked in one step with its '
      'grants, link, waiting requests and slots; the report lists served and '
      'reachable; rotations started for exactly the reachable vaults; the '
      'served entry tagged; audited', () async {
    // What bigbeast served, in its audit shipped to mbp.
    final audit = bigbeast.audit!;
    bigbeast
      ..auditAdd(
        TomSecretsAuditRecord(
          time: DateTime.now().toUtc(),
          host: 'bigbeast',
          identity: const {'kind': 'exe', 'exe': '/usr/bin/deploy'},
          refs: const ['fleet/Ci/Deploy'],
          outcome: 'allowed',
          entries: [deployUuid],
        ),
      )
      ..auditAdd(
        TomSecretsAuditRecord(
          time: DateTime.now().toUtc(),
          host: 'bigbeast',
          identity: const {'kind': 'exe', 'exe': '/usr/bin/curl'},
          refs: const ['team/Api/Token'],
          outcome: 'denied:never',
        ),
      );
    await bigbeast.auditNow();
    await until(() async {
      final hosts = (await adminA.request('audit.hosts'))['hosts']! as List;
      return hosts.any((h) => (h as Map)['seq'] == audit.seq);
    }, 'mbp holds bigbeast\'s audit');
    // A grant mbp wrote for bigbeast, and a request bigbeast published.
    await adminA.request('grants.add', {
      'grant': {
        'host': 'bigbeast',
        'subject': 'exe /usr/bin/deploy',
        'secret': 'fleet/Ci/Deploy',
        'decision': 'allow',
      },
    });
    expect(
      ((await adminA.request('grants.list', {'host': 'bigbeast'}))['grants']!
              as List)
          .length,
      1,
    );
    final waiting = File(besidePrimary(tomSecretsWaitingPath('bigbeast')))
      ..createSync(recursive: true)
      ..writeAsBytesSync([1, 2, 3]);

    final answer = await compromised(adminA, 'bigbeast');
    final report = TomSecretsCompromiseReport.fromJson(
      (answer['report']! as Map).cast(),
    );
    expect(report.state, 'done');
    expect(report.device, 'bigbeast');

    // Step 1: revoked at once, marked compromised; grants, link, slots.
    final primary = await readPrimary();
    final record = TomSecretsDeviceRecords(primary).byDevice('bigbeast')!;
    expect(record.isRevoked, isTrue);
    expect(record.compromised, isNotNull);
    expect(report.grantsRevoked, 1);
    expect(
      (await adminA.request('grants.list', {'host': 'bigbeast'}))['grants'],
      isEmpty,
    );
    expect(mbp.trust.host('bigbeast'), isNull);
    expect(mbp.approverLinks!.connected, isNot(contains('bigbeast')));
    expect(waiting.existsSync(), isFalse);
    await expectLater(
      openFleet(await bigbeast.trust.slotKey()),
      throwsA(isA<TomKeyRequiredException>()),
    );

    // Step 2: served (certain) and reachable (worst case).
    expect(report.served.map((s) => s.ref), ['fleet/Ci/Deploy']);
    expect(report.served.single.programs, ['/usr/bin/deploy']);
    expect(report.auditHeld, isTrue);
    expect(report.incomplete, isNull);
    expect(report.reachable.toSet(), {'primary', 'team', 'fleet'});

    // Step 3: a guided rotation for exactly those vaults, in the primary.
    expect(report.rotations.toSet(), {'primary', 'team', 'fleet'});
    final rotations = TomSecretsRotations(primary);
    for (final v in ['primary', 'team', 'fleet']) {
      expect(
        rotations.of(TomSecretsRotationKind.vaultKeys, v),
        isNotNull,
        reason: v,
      );
    }
    final vaults = TomSecretsPrimaryVaults(primary);
    expect(vaults.byName('fleet')!.nextKeyFile, isNotNull);
    expect(
      vaults.byName('fleet')!.nextOuterKey,
      isNull,
      reason: 'a per-device vault lost the slot with the revocation',
    );
    expect(TomSecretsPrimaryNextKeys.of(primary), isNotNull);

    // The served entry tagged, expiring today.
    final fleet = await openFleet(await mbp.trust.slotKey());
    final deploy = fleet.body.rootGroup.getAllEntries().singleWhere(
      (e) => tomSecretsUuidHex(e.uuid) == deployUuid,
    );
    expect(tomSecretsTagsOf(deploy), contains(tomSecretsRotateTag));
    expect(deploy.times.expires.get(), isTrue);
    expect(report.marked, ['fleet/Deploy']);

    // The report as Markdown, and in the audit.
    final md = report.toMarkdown();
    expect(md, contains('## Served (certain)'));
    expect(md, contains('`fleet/Ci/Deploy`'));
    expect(md, contains('## Reachable (worst case)'));
    final own = mbp.audit!;
    await until(
      () async => (await own.query(
        from: DateTime.now().subtract(const Duration(hours: 1)),
        to: DateTime.now().add(const Duration(hours: 1)),
      )).any((r) => r.outcome == 'device_compromised'),
      'audited',
    );
  });

  test('refused without the master password and with a wrong one; nothing '
      'changes', () async {
    await expectLater(
      adminA.request('device.compromised', {'device': 'bigbeast'}),
      _error('denied', 'password_needed'),
    );
    await expectLater(
      compromised(adminA, 'bigbeast', password: 'wrong-password'),
      _error('denied', 'bad_password'),
    );
    await expectLater(compromised(adminA, 'nobody'), _error('not_found'));
    expect(mbp.trust.host('bigbeast'), isNotNull);
    final record = TomSecretsDeviceRecords(
      await readPrimary(),
    ).byDevice('bigbeast')!;
    expect(record.isRevoked, isFalse);
    expect(record.compromised, isNull);
  });

  test('the laptop declared compromised on bigbeast: the revocation waits '
      'for mbp, then the rest follows as the event; no audit of the laptop '
      'is held, so the served list may be incomplete', () async {
    final needed = adminA.events.firstWhere(
      (e) => e['op'] == 'devicechange_needed',
    );
    final finished = adminB.events.firstWhere(
      (e) => e['op'] == 'device_compromised',
    );
    final answer = await compromised(adminB, 'laptop');
    final pending = TomSecretsCompromiseReport.fromJson(
      (answer['report']! as Map).cast(),
    );
    expect(pending.state, 'pending');
    expect(pending.approvers, ['mbp']);
    expect(pending.incomplete, 'this device holds no audit of laptop');
    expect(
      bigbeast.trust.approver('laptop'),
      isNull,
      reason: 'its link keys go at once',
    );
    final event = await needed;
    await adminA.request('devicechange.approve', {
      'approvalId': event['approvalId'],
      'decision': 'approve',
    });
    final done = TomSecretsCompromiseReport.fromJson(
      ((await finished.timeout(const Duration(seconds: 20)))['report']! as Map)
          .cast(),
    );
    expect(done.state, 'done');
    expect(done.served, isEmpty);
    expect(done.reachable.toSet(), {'primary', 'team', 'fleet'});
    expect(done.toMarkdown(), contains('may be incomplete'));
    await expectLater(
      openFleet(await laptop.slotKey()),
      throwsA(isA<TomKeyRequiredException>()),
    );
    final record = TomSecretsDeviceRecords(
      await readPrimary(),
    ).byDevice('laptop')!;
    expect(record.compromised, isNotNull);
  });
}
