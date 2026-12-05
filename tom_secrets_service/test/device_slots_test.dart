// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Per-device slots (tsm_d15, protocol.md 6.3, 9.4, 9.7) with two services
/// on one primary vault: `bigbeast` the host, `mbp` the approver, and a
/// `laptop` paired to bigbeast. A format-2 vault gets the laptop's slot at
/// the pairing; a revocation of the laptop waits for mbp's approval over
/// the approval link and is not carried out when mbp refuses; approved, the
/// vault is written again without the laptop's slot, so the laptop no
/// longer opens it while mbp and bigbeast open it with the keys they had.
/// A device key set by hand for a device without one is approved the same
/// way and audited with the key's id. Demo data only.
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

void main() {
  late Demo demoA;
  late Demo demoB;
  late TomSecretsService mbp;
  late TomSecretsService bigbeast;
  late TomSecretsAdminClient adminA;
  late TomSecretsAdminClient adminB;
  late TomSecretsTrust laptop;
  late TomSecretsSlotKeyPair recovery;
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

  Future<void> until(bool Function() done, String what) async {
    for (var i = 0; i < 200 && !done(); i++) {
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    expect(done(), isTrue, reason: what);
  }

  String fleetPath() => '${demoA.dir}/fleet.kdbx.tsmx';
  String fleetLocator() => 'file:${fleetPath()}';

  Future<Uint8List> openFleet(TomSecretsSlotKeyPair device) =>
      tomSecretsOuterDecrypt(
        File(fleetPath()).readAsBytesSync(),
        path: TomSecretsVaultLocator.parse(fleetLocator()).fileName,
        keys: const [],
        slotSecrets: [device],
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

    // The fleet vault in format 2: a slot for mbp and bigbeast (their slot
    // keys made at their first unlock) and for its recovery key.
    recovery = await TomSecretsSlotKeyPair.generate();
    final fleet = tomSecretsNewVault(
      Credentials(ProtectedValue.fromString(_fleetPassword)),
      'fleet',
      argon2: testArgon2,
    );
    addDemoEntry(fleet, ['Ci'], 'Deploy', 'demo-deploy-token');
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
    // Listed in the primary with its recovery key (no repository key).
    await adminA.request('lock');
    await adminB.request('lock');
    final primary = await KdbxFormat().read(
      File(demoA.primaryPath).readAsBytesSync(),
      Credentials(ProtectedValue.fromString(primaryPassword)),
    );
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
    File(demoA.primaryPath).writeAsBytesSync(await primary.save());
    await adminA.unlock(primaryPassword);
    await adminB.unlock(primaryPassword);
    final fleetState = (await adminB.request('status'))['stores'] as List;
    expect(
      fleetState.cast<Map>().singleWhere((s) => s['name'] == 'fleet')['state'],
      'current',
      reason: 'bigbeast opens fleet with its own slot',
    );

    // Paired as the pairing records it: mbp approves for bigbeast.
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
    await adminB.request('lock');
    await adminB.unlock(primaryPassword);
    mbp.trust.hosts.add(
      TomSecretsRecordedHost(
        host: 'bigbeast',
        linkKey: (await bigbeast.trust.linkKey()).publicKey,
        tokenKey: tokenKey,
        address: '127.0.0.1:$linkPort',
      ),
    );
    await mbp.writeTrust();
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

  test('status names this device\'s key (its slot public key and its id), '
      'what another device sets for it by hand; kept across a lock', () async {
    final own = (await bigbeast.trust.slotKey()).publicKey;
    var status = await adminB.request('status');
    expect(status['slotKey'], own.toBase64());
    expect(status['slotKeyId'], own.keyIdHex);
    await adminB.request('lock');
    status = await adminB.request('status');
    expect(status['slotKey'], own.toBase64());
  });

  test('the pairing adds the new device\'s slot to every format-2 vault the '
      'giving machine holds', () async {
    final content = await openFleet(await laptop.slotKey());
    expect(content, isNotEmpty);
    final records = (await adminB.request('pair.list'))['devices'] as List;
    final laptopRecord = records.cast<Map>().singleWhere(
      (d) => d['device'] == 'laptop',
    );
    expect(
      laptopRecord['outerKey'],
      (await laptop.slotKey()).publicKey.toBase64(),
    );
    expect(
      tomSecretsOuterRecoveryOf(File(fleetPath()).readAsBytesSync()),
      recovery.publicKey,
      reason: 'the recovery slot stays',
    );
  });

  test('a revocation waits for the other device\'s approval: refused, '
      'nothing changes; approved, the laptop no longer opens the vault, mbp '
      'and bigbeast still do', () async {
    // Refused on mbp.
    var needed = adminA.events.firstWhere(
      (e) => e['op'] == 'devicechange_needed',
    );
    var outcome = adminB.events.firstWhere(
      (e) => e['op'] == 'device_change' && e['state'] != 'pending',
    );
    final pending = await adminB.request('device.change', {
      'action': 'revoke',
      'device': 'laptop',
    });
    expect(pending['state'], 'pending');
    expect(pending['approvers'], ['mbp']);
    expect(
      ((await adminB.request('device.changes'))['changes'] as List).single,
      containsPair('device', 'laptop'),
    );
    var event = await needed;
    expect(event['host'], 'bigbeast');
    expect((event['change'] as Map)['action'], 'revoke');
    expect((event['change'] as Map)['device'], 'laptop');
    expect(event['approvalId'], startsWith('bigbeast/'));
    await adminA.request('devicechange.approve', {
      'approvalId': event['approvalId'],
      'decision': 'never',
    });
    expect((await outcome)['state'], 'refused');
    expect(await openFleet(await laptop.slotKey()), isNotEmpty);
    expect(bigbeast.trust.approver('laptop'), isNotNull);

    // Approved on mbp.
    needed = adminA.events.firstWhere((e) => e['op'] == 'devicechange_needed');
    outcome = adminB.events.firstWhere(
      (e) => e['op'] == 'device_change' && e['state'] != 'pending',
    );
    await adminB.request('device.change', {
      'action': 'revoke',
      'device': 'laptop',
    });
    event = await needed;
    await adminA.request('devicechange.approve', {
      'approvalId': event['approvalId'],
      'decision': 'approve',
    });
    final done = await outcome;
    expect(done['state'], 'done', reason: '$done');
    expect(done['approver'], 'mbp');
    expect(done['rewritten'], contains('fleet'));

    await expectLater(
      openFleet(await laptop.slotKey()),
      throwsA(isA<TomKeyRequiredException>()),
    );
    expect(await openFleet(await mbp.trust.slotKey()), isNotEmpty);
    expect(await openFleet(await bigbeast.trust.slotKey()), isNotEmpty);
    expect(bigbeast.trust.approver('laptop'), isNull);
    final record = (await adminB.request('pair.list'))['devices'] as List;
    final revoked = record.cast<Map>().singleWhere(
      (d) => d['device'] == 'laptop',
    );
    expect(revoked['revoked'], isNotNull);
    expect((revoked['revocation'] as Map)['approver'], 'mbp');

    // mbp writes the vault next: it accepts the revocation and does not
    // give the laptop its slot back.
    await adminA.request('reload');
    await adminA.request('lock');
    await adminA.unlock(primaryPassword);
    final fleet = await mbp.vaults.edit('fleet', (_) {});
    expect(fleet.revision, isNotEmpty);
    await expectLater(
      openFleet(await laptop.slotKey()),
      throwsA(isA<TomKeyRequiredException>()),
    );
    expect(await openFleet(await bigbeast.trust.slotKey()), isNotEmpty);
  });

  test(
    'refused outright: this device itself, an unknown device, a device '
    'not revoked forgotten; with an approver, no master password path',
    () async {
      Future<String?> reason(Map<String, Object?> args) => adminB
          .request('device.change', args)
          .then<String?>(
            (_) => null,
            onError: (Object e) =>
                '${(e as TomSecretsAdminException).kind}:${e.details['reason']}',
          );
      expect(
        await reason({'action': 'revoke', 'device': 'bigbeast'}),
        'malformed:device_change',
      );
      expect(
        await reason({'action': 'revoke', 'device': 'nobody'}),
        'not_found:null',
      );
      expect(
        await reason({'action': 'forget', 'device': 'laptop'}),
        'malformed:device_change',
      );
      // The master password does not stand in for an approver who exists.
      final started = await adminB.requestSealed(
        'device.change',
        fields: {'action': 'revoke', 'device': 'laptop'},
        sealed: {'password': utf8.encode(primaryPassword)},
      );
      expect(started['state'], 'pending');
      expect(
        await adminB.request('device.change.cancel', {
          'changeId': started['changeId'],
        }),
        containsPair('op', 'ok'),
      );
      expect(await openFleet(await laptop.slotKey()), isNotEmpty);
    },
  );

  test('a device key set by hand: approved on mbp, the record takes it and '
      'the audit names its id', () async {
    final tablet = TomSecretsTrust.create('tablet');
    await adminB.request('pair.record', {
      'device': 'tablet',
      'tokenKey': base64.encode(List.filled(32, 9)),
      'approver': {
        'approverKey': (await tablet.approverKey()).publicKey.toJson(),
        'linkKey': (await tablet.linkKey()).publicKey.toJson(),
      },
      // No device key in its record yet.
      'record': {'platform': 'android', 'keyIds': <String>[]},
    });
    final key = (await tablet.slotKey()).publicKey;
    final needed = adminA.events.firstWhere(
      (e) => e['op'] == 'devicechange_needed',
    );
    final outcome = adminB.events.firstWhere(
      (e) => e['op'] == 'device_change' && e['state'] != 'pending',
    );
    await adminB.request('device.change', {
      'action': 'slot',
      'device': 'tablet',
      'outerKey': key.toBase64(),
    });
    final event = await needed;
    expect((event['change'] as Map)['outerKey'], key.toBase64());
    await adminA.request('devicechange.approve', {
      'approvalId': event['approvalId'],
      'decision': 'approve',
    });
    expect((await outcome)['state'], 'done');
    final records = (await adminB.request('pair.list'))['devices'] as List;
    expect(
      records.cast<Map>().singleWhere(
        (d) => d['device'] == 'tablet',
      )['outerKey'],
      key.toBase64(),
    );
    final audit = await adminB.request('audit.query', {
      'from': DateTime.now()
          .subtract(const Duration(hours: 1))
          .toIso8601String(),
      'to': DateTime.now().add(const Duration(hours: 1)).toIso8601String(),
    });
    final refs = [
      for (final r in audit['records']! as List)
        ...((r as Map)['refs'] as List),
    ];
    expect(refs, contains('slot: tablet (device key ${key.keyIdHex})'));
  });
}
