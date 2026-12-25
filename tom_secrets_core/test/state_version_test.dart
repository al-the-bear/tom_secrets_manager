// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** State versions in the files that carry them (protocol.md 6.31):
/// the device settings container stamps its `state` fragment at its first
/// save and refuses one a newer service wrote; the store heads write their
/// `stateVersion` and refuse a newer one; the reported versions read both
/// shapes; protocol versions n and n-1 work side by side. Demo data only.
@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_core_storage/io.dart';
import 'package:tom_kdbx_store/tom_kdbx_store.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

void main() {
  late Directory dir;
  setUp(() => dir = Directory.systemTemp.createTempSync('tsm-state-'));
  tearDown(() => dir.deleteSync(recursive: true));

  Matcher refused(String component, int found) => throwsA(
    isA<TomSecretsStateVersionException>()
        .having((e) => e.component, 'component', component)
        .having((e) => e.found, 'found', found)
        .having((e) => e.message, 'message', contains('tsm state rollback')),
  );

  test('the container stamps its state versions at its first save and '
      'refuses a newer container', () async {
    final path = '${dir.path}/device-settings.kdbx';
    final a = await TomSecretsDeviceContainer.open(path, 'demo-key');
    await a.write(const TomSecretsDeviceSettings());
    // Read back raw: the `state` fragment names this version's formats.
    Future<TomKdbxSettingsContainer> raw() async {
      final keys = TomKdbxKeyProvider()
        ..setKeyFor(path, Credentials(ProtectedValue.fromString('demo-key')));
      final c = TomKdbxSettingsContainer(
        locator: path,
        storage: TomLocalFileSystemStorage(),
        keys: keys,
        namespace: tomSecretsDeviceNamespace,
      );
      await c.load();
      return c;
    }

    final c = await raw();
    expect(jsonDecode(c.store!.readFragment(tomSecretsStateGroup)!), {
      'stateVersion': {
        'container': tomSecretsContainerStateVersion,
        'trust': tomSecretsTrustStateVersion,
      },
    });
    // A newer service's container: not read.
    c.store!.writeFragment(
      tomSecretsStateGroup,
      jsonEncode({
        'stateVersion': {'container': tomSecretsContainerStateVersion + 1},
      }),
    );
    await c.save(message: 'a newer service');
    await expectLater(
      TomSecretsDeviceContainer.open(path, 'demo-key'),
      refused('container', tomSecretsContainerStateVersion + 1),
    );
  });

  test('the store heads write their state version and refuse a newer one', () {
    final json = TomSecretsHeadBook().toJson();
    expect(json['stateVersion'], tomSecretsStoreHeadsStateVersion);
    // Unstamped (from before state versions): read.
    expect(() => TomSecretsHeadBook.fromJson({'version': 1}), returnsNormally);
    expect(
      () => TomSecretsHeadBook.fromJson({
        ...json,
        'stateVersion': tomSecretsStoreHeadsStateVersion + 1,
      }),
      refused('storeHeads', tomSecretsStoreHeadsStateVersion + 1),
    );
  });

  test('reported versions: a map of components or one integer; the same '
      'versions compare equal; protocol n and n-1 work side by side', () {
    expect(
      tomSecretsReportedStateVersion({
        'state': {'groupKeys': 2},
      }, 'groupKeys'),
      2,
    );
    expect(tomSecretsReportedStateVersion({'state': 3}, 'container'), 3);
    expect(tomSecretsReportedStateVersion(const {}, 'hostKeys'), 1);
    final a = {
      'service': '0.100.0',
      'protocol': 1,
      'features': ['b', 'a'],
      'state': {'container': 1, 'hostKeys': 1, 'groupKeys': 1},
    };
    expect(
      tomSecretsSameVersions(a, {
        ...a,
        'features': ['a', 'b'],
      }),
      isTrue,
    );
    expect(tomSecretsSameVersions(a, {...a, 'service': '0.99.1'}), isFalse);
    // `state: 1` (an enrollment from before) is every component at 1.
    expect(tomSecretsSameVersions(a, {...a, 'state': 1}), isTrue);
    expect(tomSecretsSameVersions(a, {...a, 'state': 2}), isFalse);
    expect(tomSecretsProtocolCompatible(2, 1), isTrue);
    expect(tomSecretsProtocolCompatible(1, 2), isTrue);
    expect(tomSecretsProtocolCompatible(3, 1), isFalse);
  });
}
