// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

// The key derivation a vault may have (tsm_vuln6): read from the header
// before the key is derived, a floor every vault open checks, a ceiling
// every KDBX read checks. Demo keys only.

import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_kdbx_store/tom_kdbx_store.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'support/vaults.dart';

Future<Uint8List> _file(KdbxArgon2 argon2) =>
    KdbxFormat().create(demoCredentials, 'demo', argon2: argon2).save();

/// [file] with the header's Argon2 memory set to [memory] bytes (the header's
/// HMAC no longer fits, which the check never reaches).
Uint8List _withMemory(Uint8List file, int memory) {
  final out = Uint8List.fromList(file);
  const key = [0x05, 1, 0, 0, 0, 0x4D, 8, 0, 0, 0];
  for (var i = 0; i < out.length - key.length; i++) {
    var hit = true;
    for (var k = 0; k < key.length && hit; k++) {
      hit = out[i + k] == key[k];
    }
    if (!hit) continue;
    final at = i + key.length;
    for (var b = 0; b < 8; b++) {
      out[at + b] = (memory >> (8 * b)) & 0xff;
    }
    return out;
  }
  throw StateError('no Argon2 memory in the header');
}

Matcher _refused(String why) => throwsA(
  isA<KdbxFormatException>().having((e) => e.message, 'message', contains(why)),
);

void main() {
  test('the header names the key derivation', () async {
    final kdf = tomSecretsKdfOf(await _file(testArgon2));
    expect(kdf.kind, 'argon2id');
    expect(kdf.memory, testArgon2.memory);
    expect(kdf.iterations, testArgon2.iterations);
    expect(kdf.parallelism, 1);
    final d = tomSecretsKdfOf(
      await _file(
        const KdbxArgon2(
          type: KdbxArgon2Type.argon2d,
          memory: 1 << 20,
          iterations: 1,
        ),
      ),
    );
    expect(d.kind, 'argon2d');
    expect(d.memory, 1 << 20);
    expect(
      () => tomSecretsKdfOf(Uint8List.fromList([1, 2, 3, 4, 5, 6, 7, 8])),
      throwsA(isA<KdbxFormatException>()),
    );
  });

  test('a KDBX 3 file is AES-KDF, with its rounds', () {
    // The signature, version 3.1, field 6 (rounds, 6000), the end field.
    final header = Uint8List.fromList([
      0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, //
      0x01, 0x00, 0x03, 0x00,
      6, 8, 0, 0x70, 0x17, 0, 0, 0, 0, 0, 0,
      0, 4, 0, 13, 10, 13, 10,
    ]);
    final kdf = tomSecretsKdfOf(header);
    expect(kdf.kind, 'aes');
    expect(kdf.rounds, 6000);
    expect(tomSecretsKdfRefusal(kdf), contains('weaker than a vault may have'));
  });

  test('the floor: a vault below Argon2id, 19 MiB, 2 passes is refused '
      'before its key is derived', () async {
    expect(tomSecretsKdfFloor.memory, 19 << 20);
    expect(tomSecretsKdfFloor.iterations, 2);
    for (final weak in const [
      KdbxArgon2(type: KdbxArgon2Type.argon2d, memory: 64 << 20, iterations: 4),
      KdbxArgon2(type: KdbxArgon2Type.argon2id, memory: 1 << 20, iterations: 4),
      KdbxArgon2(
        type: KdbxArgon2Type.argon2id,
        memory: 64 << 20,
        iterations: 1,
      ),
    ]) {
      final bytes = await _file(weak);
      await expectLater(
        tomSecretsReadVault(bytes, demoCredentials),
        _refused('weaker than a vault may have'),
        reason: '$weak',
      );
      // Refused before the key is derived: wrong credentials are never
      // tried.
      await expectLater(
        tomSecretsReadVault(bytes, tomSecretsVaultCredentials(password: 'x')),
        _refused('weaker than a vault may have'),
      );
      // Imported (not served as a vault), it is read.
      expect(
        (await tomSecretsReadForeignKdbx(bytes, demoCredentials)).argon2,
        weak,
      );
    }
    // At the floor it opens.
    final file = await tomSecretsReadVault(
      await _file(testArgon2),
      demoCredentials,
    );
    expect(file.argon2, testArgon2);
  });

  test('the ceiling: a header asking for more than 1 GiB is refused, as a '
      'vault and as an import', () async {
    final big = _withMemory(await _file(testArgon2), 4 << 30);
    expect(tomSecretsKdfOf(big).memory, 4 << 30);
    await expectLater(
      tomSecretsReadVault(big, demoCredentials),
      _refused('asks for more than a device gives'),
    );
    await expectLater(
      tomSecretsReadForeignKdbx(big, demoCredentials),
      _refused('asks for more than a device gives'),
    );
    expect(
      tomSecretsKdfRefusal(
        const TomSecretsKdf(
          kind: 'argon2id',
          memory: 64 << 20,
          iterations: 33,
          parallelism: 1,
        ),
      ),
      contains('32 passes'),
    );
  });

  test('a new vault is held to the same floor', () {
    expect(
      () => tomSecretsNewVault(
        demoCredentials,
        'weak',
        argon2: const KdbxArgon2(
          type: KdbxArgon2Type.argon2id,
          memory: 1 << 20,
          iterations: 1,
        ),
      ),
      throwsArgumentError,
    );
    expect(
      tomSecretsNewVault(demoCredentials, 'ok').argon2,
      tomSecretsDefaultArgon2,
    );
  });
}
