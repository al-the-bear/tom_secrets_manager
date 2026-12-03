// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The keychain stores (tsm_vuln3): the program's one macOS item as a
/// `TomSecretStore` (in a scratch keychain), the legacy items moved into
/// it; the First run's staged secrets, held in memory for the service.
/// Demo values only.
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

void main() {
  test('the staged store holds the First run\'s secrets in memory', () async {
    final staged = TomSecretsStagedSecretStore(available: () async => true);
    expect(await staged.isAvailable(), isTrue);
    expect(staged.isEmpty, isTrue);
    await staged.write('tsm.key-file.0123', 'demo-key-file');
    await staged.write('tsm.slot-key.demo', 'demo-slot');
    await staged.delete('tsm.slot-key.demo');
    expect(await staged.read('tsm.key-file.0123'), 'demo-key-file');
    expect(staged.entries, {'tsm.key-file.0123': 'demo-key-file'});
    staged.clear();
    expect(staged.isEmpty, isTrue);
  });

  group('macOS', () {
    late Directory dir;
    late String keychain;
    setUp(() {
      dir = Directory.systemTemp.createTempSync('tsmkcs');
      keychain = '${dir.path}/scratch.keychain-db';
      for (final args in [
        ['create-keychain', '-p', 'demo-keychain-pw', keychain],
        ['unlock-keychain', '-p', 'demo-keychain-pw', keychain],
        ['set-keychain-settings', keychain],
      ]) {
        expect(Process.runSync('security', args).exitCode, 0);
      }
    });
    tearDown(() {
      Process.runSync('security', ['delete-keychain', keychain]);
      dir.deleteSync(recursive: true);
    });

    test('the item as a secret store; the legacy items moved', () async {
      expect(
        Process.runSync('security', [
          'add-generic-password',
          '-a',
          'tsm.repository-key.0123',
          '-s',
          tomSecretsKeychainService,
          '-w',
          base64.encode(utf8.encode('demo-repository-key')),
          keychain,
        ]).exitCode,
        0,
      );
      final store = TomSecretsKeychainBundleStore(
        TomSecretsKeychainBundle(
          account: tomSecretsServiceKeychainAccount(dir.path),
          label: 'demo',
          keychainPath: keychain,
        ),
      );
      expect(await store.isAvailable(), isTrue);
      await store.write('tsm.key-file.0123', 'demo-key-file');
      expect(await store.read('tsm.key-file.0123'), 'demo-key-file');
      expect(
        await store.migrate(
          (h) => !tomSecretsIsAdminProgramHandle(h),
          legacy: TomSecretsLegacyKeychain(keychainPath: keychain),
        ),
        ['tsm.repository-key.0123'],
      );
      expect(
        await store.read('tsm.repository-key.0123'),
        'demo-repository-key',
      );
      await store.delete('tsm.key-file.0123');
      expect(await store.read('tsm.key-file.0123'), isNull);
    });
  }, testOn: 'mac-os');
}
