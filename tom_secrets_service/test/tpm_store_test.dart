// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The identity key of a Windows system install sealed to the TPM
/// (TomSecretsTpmIdentityStore): `service-identity.json` holds no plain
/// secret key, the key opens again on the same machine, not with another
/// machine's TPM, and without a TPM it stays in the file (`kept` `system`).
/// The sealing runs everywhere against a stand-in TPM; the Platform Crypto
/// Provider itself on Windows. Demo data only.
@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

/// A stand-in TPM: each key name a random pad only this instance holds
/// (another instance is another machine).
final class _FakeTpm implements TomSecretsTpmKeys {
  _FakeTpm({this.present = true});

  final bool present;
  final Map<String, Uint8List> _pads = {};
  final List<String> made = [];

  @override
  Future<({Uint8List wrapped, String hash})> wrap(
    String name,
    Uint8List secret,
  ) async {
    if (!present) {
      throw const TomSecretsIdentityKeyUnavailable('no TPM 2.0 is ready');
    }
    final pad = _pads.putIfAbsent(name, () {
      made.add(name);
      final random = Random.secure();
      return Uint8List.fromList(List.generate(32, (_) => random.nextInt(256)));
    });
    return (
      wrapped: Uint8List.fromList([
        for (var i = 0; i < secret.length; i++) secret[i] ^ pad[i],
      ]),
      hash: 'SHA256',
    );
  }

  @override
  Future<Uint8List> unwrap(String name, Uint8List wrapped, String hash) async {
    final pad = _pads[name];
    if (pad == null || hash != 'SHA256') {
      throw const TomSecretsIdentityKeyUnavailable('no such TPM key');
    }
    return Uint8List.fromList([
      for (var i = 0; i < wrapped.length; i++) wrapped[i] ^ pad[i],
    ]);
  }
}

void main() {
  late Directory dir;
  late File file;

  setUp(() {
    dir = Directory.systemTemp.createTempSync('tsm_tpm_');
    addTearDown(() => dir.deleteSync(recursive: true));
    file = File('${dir.path}${Platform.pathSeparator}service-identity.json');
  });

  Map<String, Object?> stored() =>
      (jsonDecode(file.readAsStringSync()) as Map).cast();

  test('sealed to the TPM: the file holds no plain secret key, the key opens '
      'again on this machine, kept says tpm', () async {
    final tpm = _FakeTpm();
    final made = await TomSecretsServiceIdentityKey.loadOrCreateFile(
      file,
      secretStore: TomSecretsTpmIdentityStore(keys: tpm),
      kept: 'system',
    );
    expect(made.keptIn, 'tpm');
    final json = stored();
    expect(json.containsKey('secretKey'), isFalse);
    final sealed = (json['secret']! as Map).cast<String, Object?>();
    expect(sealed['store'], 'tpm');
    expect(sealed['key'], tomSecretsServiceIdentityKeychainAccount(file));
    expect(sealed.keys, containsAll(['wrapped', 'nonce', 'sealed', 'mac']));
    expect(tpm.made, [tomSecretsServiceIdentityKeychainAccount(file)]);

    final again = await TomSecretsServiceIdentityKey.loadOrCreateFile(
      file,
      secretStore: TomSecretsTpmIdentityStore(keys: tpm),
      kept: 'system',
    );
    expect(again.publicKey, made.publicKey);
    expect(again.keptIn, 'tpm');
    expect(tpm.made, hasLength(1), reason: 'one TPM key, made once');
  });

  test('copied to another machine (another TPM) it does not open; the start '
      'stops rather than make a new key', () async {
    await TomSecretsServiceIdentityKey.loadOrCreateFile(
      file,
      secretStore: TomSecretsTpmIdentityStore(keys: _FakeTpm()),
      kept: 'system',
    );
    final before = file.readAsStringSync();
    await expectLater(
      TomSecretsServiceIdentityKey.loadOrCreateFile(
        file,
        secretStore: TomSecretsTpmIdentityStore(keys: _FakeTpm()),
        kept: 'system',
      ),
      throwsA(isA<TomSecretsIdentityKeyUnavailable>()),
    );
    expect(file.readAsStringSync(), before, reason: 'nothing replaced');
  });

  test('a sealed secret that was tampered with is refused', () async {
    final tpm = _FakeTpm();
    await TomSecretsServiceIdentityKey.loadOrCreateFile(
      file,
      secretStore: TomSecretsTpmIdentityStore(keys: tpm),
      kept: 'system',
    );
    final json = stored();
    final sealed = (json['secret']! as Map).cast<String, Object?>();
    final bytes = base64.decode(sealed['sealed']! as String);
    bytes[0] ^= 1;
    sealed['sealed'] = base64.encode(bytes);
    file.writeAsStringSync(jsonEncode({...json, 'secret': sealed}));
    await expectLater(
      TomSecretsServiceIdentityKey.loadOrCreateFile(
        file,
        secretStore: TomSecretsTpmIdentityStore(keys: tpm),
        kept: 'system',
      ),
      throwsA(isA<TomSecretsIdentityKeyUnavailable>()),
    );
  });

  test('without a TPM the secret stays in the file: kept says system; a '
      'later start with a TPM seals it', () async {
    final none = await TomSecretsServiceIdentityKey.loadOrCreateFile(
      file,
      secretStore: TomSecretsTpmIdentityStore(keys: _FakeTpm(present: false)),
      kept: 'system',
    );
    expect(none.keptIn, 'system');
    expect(stored()['secretKey'], isA<String>());

    // The pairing (run as an administrator) leaves it in the file too: the
    // service's next start, under its account with a TPM, seals it.
    final tpm = _FakeTpm();
    final sealed = await TomSecretsServiceIdentityKey.loadOrCreateFile(
      file,
      secretStore: TomSecretsTpmIdentityStore(keys: tpm),
      kept: 'system',
    );
    expect(sealed.publicKey, none.publicKey);
    expect(sealed.keptIn, 'tpm');
    expect(stored().containsKey('secretKey'), isFalse);
  });

  test('the Platform Crypto Provider: a non-exportable key wraps and unwraps; '
      'another key name does not open it (Windows, with a TPM 2.0)', () async {
    const keys = TomSecretsPlatformTpmKeys();
    final name = 'tsm.tpm-test.${DateTime.now().microsecondsSinceEpoch}';
    final other = '$name.other';
    addTearDown(() {
      TomSecretsPlatformTpmKeys.delete(name);
      TomSecretsPlatformTpmKeys.delete(other);
    });
    final secret = Uint8List.fromList(List.generate(32, (i) => i * 7));
    final ({Uint8List wrapped, String hash}) sealed;
    try {
      sealed = await keys.wrap(name, secret);
    } on TomSecretsIdentityKeyUnavailable catch (e) {
      markTestSkipped('no TPM here: ${e.message}');
      return;
    }
    expect(sealed.wrapped.length, 256, reason: 'RSA-2048');
    expect(await keys.unwrap(name, sealed.wrapped, sealed.hash), secret);
    await keys.wrap(other, Uint8List(32));
    await expectLater(
      keys.unwrap(other, sealed.wrapped, sealed.hash),
      throwsA(isA<TomSecretsIdentityKeyUnavailable>()),
    );
    await expectLater(
      keys.unwrap('$name.missing', sealed.wrapped, sealed.hash),
      throwsA(isA<TomSecretsIdentityKeyUnavailable>()),
    );
  }, testOn: 'windows');
}
