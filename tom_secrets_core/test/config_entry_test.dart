// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Configuration entries (protocol.md 5.13): the type `config`,
/// the plain fields a configuration answers (not the title, the product's
/// own fields or an empty one), and the field that would hold a secret (a
/// protected value with text, an attachment). Demo data only.
library;

import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'support/vaults.dart';

void main() {
  KdbxEntry publisher(DemoVault vault) {
    final file = vault.file;
    final e = KdbxEntry.create(file, file.body.rootGroup)
      ..setString(KdbxKeyCommon.TITLE, PlainValue('Publisher'))
      ..setString(TomSecretsEntryFields.type, PlainValue('config'))
      ..setString(const KdbxKey('name'), PlainValue('Demo Publisher'))
      ..setString(const KdbxKey('reverseDns'), PlainValue('org.example'))
      ..setString(KdbxKeyCommon.URL, PlainValue('https://example.org'))
      ..setString(const KdbxKey('empty'), PlainValue(''));
    file.body.rootGroup.addEntry(e);
    return e;
  }

  test('a config entry answers its plain fields, not its title, the '
      'product\'s own fields or an empty one', () {
    final e = publisher(DemoVault(store: 'demo'));
    expect(tomSecretsIsConfigEntry(e), isTrue);
    expect(TomSecretsEntryType.of('config'), TomSecretsEntryType.config);
    expect(tomSecretsConfigFieldsOf(e), {
      'name': 'Demo Publisher',
      'reverseDns': 'org.example',
      'URL': 'https://example.org',
    });
    expect(tomSecretsConfigSecretField(e), isNull);
  });

  test('a protected value with text or an attachment would hold a secret; '
      'an empty Password does not', () {
    final vault = DemoVault(store: 'demo');
    var e = publisher(vault)
      ..setString(KdbxKeyCommon.PASSWORD, ProtectedValue.fromString(''));
    expect(tomSecretsConfigSecretField(e), isNull);
    e.setString(const KdbxKey('token'), ProtectedValue.fromString('x'));
    expect(tomSecretsConfigSecretField(e), 'token');
    e = publisher(vault)
      ..createBinary(
        isProtected: false,
        name: 'logo.png',
        bytes: Uint8List.fromList([1]),
      );
    expect(tomSecretsConfigSecretField(e), 'attachment:logo.png');
  });

  test('a login is no config entry', () {
    final vault = DemoVault(store: 'demo');
    final e = publisher(vault)..setString(TomSecretsEntryFields.type, null);
    expect(tomSecretsIsConfigEntry(e), isFalse);
  });
}
