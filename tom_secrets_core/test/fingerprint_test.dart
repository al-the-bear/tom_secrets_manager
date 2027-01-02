// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Fingerprints of values (protocol.md 5.12): the vault's key made
/// once and kept protected in its metadata entry, never exported; the
/// fingerprint of a value per context, equal for equal values, different
/// across contexts and vaults, and the vector below fixed. Demo data only.
library;

import 'dart:convert';
import 'dart:math';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'support/vaults.dart';

void main() {
  test('the key is made once, protected in the metadata entry, and kept '
      'out of an export', () {
    final vault = DemoVault(store: 'demo');
    expect(tomSecretsFingerprintKeyOf(vault.file), isNull);
    final made = tomSecretsEnsureFingerprintKey(vault.file);
    expect(made.made, isTrue);
    expect(made.key, hasLength(32));
    final again = tomSecretsEnsureFingerprintKey(vault.file);
    expect(again.made, isFalse);
    expect(again.key, made.key);
    final stored = tomSecretsMetadataEntry(
      vault.file,
    )!.getString(tomSecretsFingerprintKeyField)!;
    expect(stored, isA<ProtectedValue>());
    expect(
      tomSecretsExportEntries(vault.file).map((e) => e.$1),
      isNot(contains(tomSecretsMetadataEntry(vault.file))),
    );
  });

  test('equal values are equal within a context, different across contexts '
      'and vaults; the format is fixed', () {
    final a = List<int>.filled(32, 7);
    final b = List<int>.filled(32, 8);
    final v = utf8.encode('demo-db-pw');
    final f = tomSecretsFingerprint(a, 'deploy:shop/prod', v);
    expect(f, startsWith(tomSecretsFingerprintPrefix));
    expect(f, matches(RegExp(r'^tsmfp1:[0-9a-f]{64}$')));
    expect(tomSecretsFingerprint(a, 'deploy:shop/prod', v), f);
    expect(tomSecretsFingerprint(a, 'deploy:shop/dev', v), isNot(f));
    expect(tomSecretsFingerprint(b, 'deploy:shop/prod', v), isNot(f));
    expect(
      tomSecretsFingerprint(a, 'deploy:shop/prod', utf8.encode('other')),
      isNot(f),
    );
    expect(tomSecretsFingerprintsEqual(f, f), isTrue);
    expect(tomSecretsFingerprintsEqual(f, '${f.substring(0, 70)}0'), isFalse);
    // The vector of protocol.md 5.12 (computed with Python's hmac too).
    expect(
      f,
      'tsmfp1:63c63c0ae49a960198003483950184111e8950c69c5e8859f4b34b0cf19452bc',
    );
  });

  test('a context is one line of 1 to 256 bytes', () {
    expect(tomSecretsIsFingerprintContext('deploy:shop/prod'), isTrue);
    for (final bad in ['', '  ', 'a\nb', 'a\tb', 'x' * 257, 7]) {
      expect(tomSecretsIsFingerprintContext(bad), isFalse, reason: '$bad');
    }
  });

  test('a random key from the given source', () {
    final v1 = DemoVault(store: 'one');
    final v2 = DemoVault(store: 'two');
    expect(
      tomSecretsEnsureFingerprintKey(v1.file, random: Random(1)).key,
      isNot(tomSecretsEnsureFingerprintKey(v2.file, random: Random(2)).key),
    );
  });
}
