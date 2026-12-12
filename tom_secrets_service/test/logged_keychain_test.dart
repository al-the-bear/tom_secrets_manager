// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Every keychain write and delete of the service is in its operational log
/// with the item's kind and a short reference, never a value or the handle
/// itself, so an item that disappears can be traced to the service that
/// deleted it (tsm_do16b).
library;

import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

void main() {
  test('the kind and reference of a handle', () {
    expect(
      tomSecretsKeychainHandleKind('tsm.key-file.0123abcd'),
      'tsm.key-file',
    );
    expect(
      tomSecretsKeychainHandleKind('tsm.repository-key.0123abcd.next'),
      'tsm.repository-key.next',
    );
    expect(
      tomSecretsKeychainHandleKind('device-settings.legiondary01'),
      'device-settings',
    );
    expect(tomSecretsKeychainHandleKind('tsm.slot-key.srv'), 'tsm.slot-key');
    expect(tomSecretsKeychainHandleRef('tsm.slot-key.srv'), hasLength(12));
    expect(
      tomSecretsKeychainHandleRef('tsm.slot-key.srv'),
      isNot(tomSecretsKeychainHandleRef('tsm.slot-key.mbp')),
    );
  });

  test(
    'writes and deletes are logged without the value or the handle',
    () async {
      final dir = Directory.systemTemp.createTempSync('tsm_logged_keychain');
      addTearDown(() => dir.deleteSync(recursive: true));
      final log = TomSecretsLog('${dir.path}/service.log');
      final inner = TomInMemorySecretStore();
      final keychain = TomSecretsLoggedKeychain(
        inner,
        log,
        name: 'tom-secrets-manager',
      );
      await keychain.write('tsm.github-token.al-the-bear/vault', 'the-token');
      expect(
        await keychain.read('tsm.github-token.al-the-bear/vault'),
        'the-token',
      );
      await keychain.delete('tsm.github-token.al-the-bear/vault');
      expect(await inner.read('tsm.github-token.al-the-bear/vault'), isNull);
      expect(await keychain.isAvailable(), isTrue);

      final text = File('${dir.path}/service.log').readAsStringSync();
      final ref = tomSecretsKeychainHandleRef(
        'tsm.github-token.al-the-bear/vault',
      );
      expect(
        text,
        contains(
          'keychain_write kind=tsm.github-token ref=$ref '
          'keychain=tom-secrets-manager',
        ),
      );
      expect(text, contains('keychain_delete kind=tsm.github-token ref=$ref'));
      expect(text, isNot(contains('the-token')));
      expect(text, isNot(contains('al-the-bear')));
      // Reads are not logged.
      expect(RegExp('keychain_').allMatches(text), hasLength(2));
    },
  );
}
