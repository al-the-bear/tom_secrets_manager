// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The service's device key in this machine's own keychain (`device_key:
/// keychain`): the macOS login keychain, libsecret, the Windows Credential
/// Manager. Runs on every system; skipped where no keychain answers (an SSH
/// session on Windows or without a D-Bus session on Linux). Demo data only;
/// the item is removed again.
@TestOn('vm')
library;

import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_core_storage/io.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

void main() {
  test('on Windows and Linux the keychain of another data directory than '
      'the user\'s own is a name of its own (tsm_do16b)', () async {
    final dir = Directory.systemTemp.createTempSync('tsm_keychain_scope');
    addTearDown(() => dir.deleteSync(recursive: true));
    final store = await tomSecretsServiceKeychain(dir.path, macOS: false);
    expect(store, isA<TomDesktopSecretStore>());
    final service = (store as TomDesktopSecretStore).service;
    expect(service, isNot(tomSecretsKeychainService));
    expect(service, tomSecretsOsKeychainService(dataDirectory: dir.path));
  });

  test('the OS keychain of this machine keeps the device key', () async {
    final store = TomDesktopSecretStore(
      // Its own per test run: two runs of the suite at once share the login
      // keychain, and one's teardown deleted the other's item.
      service: 'tom-secrets-manager-test-$pid',
      // The `security` items, as this test always kept: no program item of
      // a test's service is left in the login keychain.
      macSecurityCommand: true,
    );
    if (!await store.isAvailable()) {
      markTestSkipped('no keychain answers in this session');
      return;
    }
    final demo = await Demo.create(deviceKey: TomSecretsDeviceKeyMode.keychain);
    addTearDown(() => store.delete('tsm.device-settings.demo-host'));
    final service = await demo.start(keychain: store);
    final admin = await TomSecretsAdminClient.connect(
      demo.runtime(),
      demo.adminKey,
    );
    addTearDown(admin.close);
    await admin.unlock(primaryPassword);
    expect(await store.read('tsm.device-settings.demo-host'), isNotNull);
    await admin.request('lock');
    await admin.unlock(primaryPassword);
    expect(service.deviceContainer, isNotNull, reason: 'the same key opens');
  });
}
