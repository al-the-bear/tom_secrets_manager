// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The pieces a pairing (protocol.md 9.8) and an invitation (6.19) share
/// once SPAKE2 stands: the keys derived from it, the session key that mixes
/// in the ML-KEM-768 secret, and the sealed frames, XChaCha20-Poly1305
/// boxes with the sender's role (`A` / `B`) and a counter per role as
/// associated data.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:cryptography/cryptography.dart';

import 'hkdf.dart';

/// HMAC-SHA-256 of [data] under [key].
Uint8List tomSecretsHmacSha256(List<int> key, List<int> data) =>
    Uint8List.fromList(crypto.Hmac(crypto.sha256, key).convert(data).bytes);

/// Whether [a] and [b] are equal, in time independent of where they differ.
bool tomSecretsConstantTimeEqual(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

/// A 32-byte key derived from [key] with HKDF-SHA-256 under the info
/// [label] and no salt (the channel key under SPAKE2's Ke).
Uint8List tomSecretsHandshakeKey(List<int> key, String label) =>
    tomSecretsHkdf(key, salt: const [], info: utf8.encode(label), length: 32);

/// SHA-256 of SPAKE2's transcript [tt], the ML-KEM-768 encapsulation key
/// [ek] and the [ciphertext]: the hash of the whole exchange.
Uint8List tomSecretsHandshakeTranscriptHash(
  List<int> tt,
  List<int> ek,
  List<int> ciphertext,
) => Uint8List.fromList(
  crypto.sha256.convert([...tt, ...ek, ...ciphertext]).bytes,
);

/// The session key: HKDF-SHA-256 over [ke] || the ML-KEM [secret], the salt
/// the transcript hash [th], the info [label]. It holds if either SPAKE2 or
/// ML-KEM holds (DP-177). [secret] is overwritten.
Uint8List tomSecretsHandshakeSessionKey(
  List<int> ke,
  Uint8List secret,
  List<int> th,
  String label,
) {
  final key = tomSecretsHkdf(
    [...ke, ...secret],
    salt: th,
    info: utf8.encode(label),
    length: 32,
  );
  secret.fillRange(0, secret.length, 0);
  return key;
}

/// The sealed frames of one handshake: JSON objects in XChaCha20-Poly1305
/// boxes (24-byte random nonce, ciphertext, 16-byte tag), each with its
/// sender's role and that role's counter as associated data (`A0`, `B0`,
/// `A1`, ...), so a frame replayed, reordered or reflected does not open.
final class TomSecretsHandshakeBox {
  final Cipher _cipher = Xchacha20.poly1305Aead();
  final Map<String, int> _counter = {'A': 0, 'B': 0};

  String _next(String role) {
    final counter = _counter[role];
    if (counter == null) throw ArgumentError.value(role, 'role', 'A or B');
    _counter[role] = counter + 1;
    return '$role$counter';
  }

  /// [message] sealed under [key] as the next frame of [role].
  Future<Uint8List> seal(
    List<int> key,
    String role,
    Map<String, Object?> message,
  ) async {
    final box = await _cipher.encrypt(
      utf8.encode(jsonEncode(message)),
      secretKey: SecretKey(List<int>.of(key)),
      aad: utf8.encode(_next(role)),
    );
    return box.concatenation();
  }

  /// The object in [frame], the next frame of [role] under [key]. Throws
  /// [FormatException] when it does not open or is no JSON object.
  Future<Map<String, Object?>> open(
    List<int> key,
    String role,
    List<int> frame,
  ) async {
    final aad = utf8.encode(_next(role));
    try {
      final box = SecretBox.fromConcatenation(
        frame,
        nonceLength: 24,
        macLength: 16,
      );
      final clear = await _cipher.decrypt(
        box,
        secretKey: SecretKey(List<int>.of(key)),
        aad: aad,
      );
      return (jsonDecode(utf8.decode(clear)) as Map).cast<String, Object?>();
    } on Object {
      throw const FormatException('a frame did not open under the key');
    }
  }
}
