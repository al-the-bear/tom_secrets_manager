// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A device record's network addresses (written by the device itself) and
/// labels (given by the user), which the grant filters select devices by.
/// Demo data only.
library;

import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'support/vaults.dart';

void main() {
  final now = DateTime.utc(2026, 12, 5, 10);

  test('addresses: sorted, unchanged ones not written again, kept through '
      'a save; labels trimmed, sorted, de-duplicated', () async {
    final v = DemoVault();
    final records = TomSecretsDeviceRecords(v.file);
    expect(
      records.setAddresses('bigbeast', ['10.8.0.6', '192.168.1.20'], now: now),
      isTrue,
    );
    expect(
      records.setAddresses('bigbeast', ['192.168.1.20', '10.8.0.6'], now: now),
      isFalse,
      reason: 'the same addresses',
    );
    expect(records.setLabels('bigbeast', [' prod', 'vpn', 'prod', '']), isTrue);
    expect(records.setLabels('nobody', ['x']), isFalse);
    final back = TomSecretsDeviceRecords(
      await KdbxFormat().read(await v.file.save(), demoCredentials),
    ).byDevice('bigbeast')!;
    expect(back.addresses, ['10.8.0.6', '192.168.1.20']);
    expect(back.addressesSeen, now);
    expect(back.labels, ['prod', 'vpn']);
    final json = back.toJson();
    expect(json['addresses'], ['10.8.0.6', '192.168.1.20']);
    expect(json['labels'], ['prod', 'vpn']);
    final again = TomSecretsDeviceRecord.fromJson(json);
    expect(again.addresses, back.addresses);
    expect(again.labels, back.labels);
    expect(again.addressesSeen, now);
  });

  test('a record without them reads as none', () {
    final v = DemoVault();
    TomSecretsDeviceRecords(
      v.file,
    ).put(TomSecretsDeviceRecord(device: 'mbp', paired: now));
    final r = TomSecretsDeviceRecords(v.file).byDevice('mbp')!;
    expect(r.addresses, isEmpty);
    expect(r.labels, isEmpty);
    expect(r.toJson().containsKey('addresses'), isFalse);
  });

  test('viaServer: the adopted repositories the device reaches through the '
      'server, unchanged ones not written again, an empty list kept apart '
      'from never said, through a save and the wire', () async {
    final v = DemoVault();
    final records = TomSecretsDeviceRecords(v.file);
    records.put(TomSecretsDeviceRecord(device: 'mbp', paired: now));
    expect(records.byDevice('mbp')!.viaServer, isNull);
    expect(
      records.setViaServer('mbp', ['acme/vaults', 'acme/vaults'], now: now),
      isTrue,
    );
    expect(records.setViaServer('mbp', ['acme/vaults'], now: now), isFalse);
    expect(records.setViaServer('bomber', const [], now: now), isTrue);
    final back = TomSecretsDeviceRecords(
      await KdbxFormat().read(await v.file.save(), demoCredentials),
    );
    expect(back.byDevice('mbp')!.viaServer, ['acme/vaults']);
    expect(back.byDevice('bomber')!.viaServer, isEmpty);
    final json = back.byDevice('mbp')!.toJson();
    expect(json['viaServer'], ['acme/vaults']);
    expect(TomSecretsDeviceRecord.fromJson(json).viaServer, ['acme/vaults']);
    expect(
      TomSecretsDeviceRecord.fromJson(
        back.byDevice('bomber')!.toJson(),
      ).viaServer,
      isEmpty,
    );
  });

  test('the link address: written by the device, unchanged not written '
      'again, switched off kept apart from never said, through a save and '
      'the wire; the trust follows it, its keys kept', () async {
    final v = DemoVault();
    final records = TomSecretsDeviceRecords(v.file);
    records.put(TomSecretsDeviceRecord(device: 'legiondary01', paired: now));
    expect(records.byDevice('legiondary01')!.linkAddressSeen, isNull);
    expect(
      records.setLinkAddress('legiondary01', '10.8.0.6:47731', now: now),
      isTrue,
    );
    expect(
      records.setLinkAddress('legiondary01', '10.8.0.6:47731', now: now),
      isFalse,
    );
    final back = TomSecretsDeviceRecords(
      await KdbxFormat().read(await v.file.save(), demoCredentials),
    ).byDevice('legiondary01')!;
    expect(back.linkAddress, '10.8.0.6:47731');
    expect(back.linkAddressSeen, now);
    final again = TomSecretsDeviceRecord.fromJson(back.toJson());
    expect(again.linkAddress, '10.8.0.6:47731');
    expect(again.linkAddressSeen, now);
    // Switched off: no address, but said.
    expect(records.setLinkAddress('legiondary01', null, now: now), isTrue);
    final off = records.byDevice('legiondary01')!;
    expect(off.linkAddress, isNull);
    expect(off.linkAddressSeen, now);

    final trust = TomSecretsTrust.create('mbp');
    final linkKey = (await TomSecretsTrust.create(
      'legiondary01',
    ).linkKey()).publicKey;
    trust.recordPeer(
      device: 'legiondary01',
      tokenKey: Uint8List(32),
      at: now,
      hostLinkKey: linkKey,
    );
    expect(trust.host('legiondary01')!.address, isNull);
    expect(trust.setHostAddress('legiondary01', '10.8.0.6:47731'), isTrue);
    expect(trust.setHostAddress('legiondary01', '10.8.0.6:47731'), isFalse);
    expect(trust.host('legiondary01')!.linkKey.toJson(), linkKey.toJson());
    expect(trust.setHostAddress('nobody', '10.8.0.9:1'), isFalse);
  });

  test('adminRisk and identityProtection: written once, through a save and '
      'the wire, two entries joined', () async {
    final v = DemoVault();
    final records = TomSecretsDeviceRecords(v.file);
    final ack = {
      'acknowledged': true,
      'by': 'mbp',
      'at': '2026-12-05T10:00:00.000Z',
      'level': 'system',
      'vaults': ['ci'],
    };
    expect(records.setAdminRisk('build1', ack, now: now), isTrue);
    expect(records.setAdminRisk('build1', {...ack}, now: now), isFalse);
    expect(records.setIdentityProtection('build1', 'system', now: now), isTrue);
    expect(
      records.setIdentityProtection('build1', 'system', now: now),
      isFalse,
    );
    final back = TomSecretsDeviceRecords(
      await KdbxFormat().read(await v.file.save(), demoCredentials),
    ).byDevice('build1')!;
    expect(back.adminRisk, ack);
    expect(back.identityProtection, 'system');
    final again = TomSecretsDeviceRecord.fromJson(back.toJson());
    expect(again.adminRisk, ack);
    expect(again.identityProtection, 'system');
    expect(TomSecretsDeviceRecords(v.file).byDevice('mbp'), isNull);
    final later = {
      ...ack,
      'vaults': ['ci', 'deploy'],
    };
    expect(records.setAdminRisk('build1', later, now: now), isTrue);
    expect(records.byDevice('build1')!.adminRisk, later);
  });
}
