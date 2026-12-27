// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A device record's network addresses (written by the device itself) and
/// labels (given by the user), which the grant filters select devices by.
/// Demo data only.
library;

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
}
