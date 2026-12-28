// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The key-encryption key an enclave unwraps through AWS KMS's
/// attested release (security.md, Measured key release; protocol.md
/// 6.11): `Decrypt` with a `Recipient`, the enclave's attestation document
/// carrying an RSA-2048 public key made for this one call. KMS checks the
/// document against the key policy's `kms:RecipientAttestation:PCR<n>`
/// conditions and answers `CiphertextForRecipient`, the data key wrapped
/// to that key, never the plaintext; only the enclave holds the private
/// key, so neither the parent instance nor anyone on the way reads it.
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';
import 'package:tom_core_secrets/tom_core_secrets.dart'
    show TomKeyEncryptionKey;
import 'package:tom_core_secrets_providers/aws.dart'
    show TomAwsKmsKeyEncryptionKey;
import 'package:tom_secrets_core/tom_secrets_core.dart'
    show TomSecretsNitroException, tomSecretsOpenNitroRecipientCiphertext;

import 'nitro_nsm.dart';

/// KMS's key-encryption algorithm for a recipient's RSA key.
const String tomSecretsNitroRecipientAlgorithm = 'RSAES_OAEP_SHA_256';

/// A KMS key whose `Decrypt` only an attested enclave gets an answer to:
/// [wrap] is a plain `Encrypt` (no secret is released by it); [unwrap]
/// makes an RSA-2048 key pair, has [nsm] attest its public key with a fresh
/// nonce, asks [kms] to `Decrypt` for that recipient and opens the answer.
/// An answer carrying the plaintext is refused: a key released in the
/// clear passed the parent.
final class TomSecretsNitroRecipientKek implements TomKeyEncryptionKey {
  /// The key [kms] through [nsm].
  TomSecretsNitroRecipientKek({
    required this.kms,
    required this.nsm,
    Random? random,
  }) : _random = random ?? Random.secure();

  /// The KMS key, reached through the parent instance.
  final TomAwsKmsKeyEncryptionKey kms;

  /// The enclave's Nitro Secure Module.
  final TomSecretsNitroSecureModule nsm;

  final Random _random;

  /// The attestation document of the last [unwrap], or null: what the
  /// enclave said it is (its PCRs), to name when KMS refuses it.
  Uint8List? lastDocument;

  @override
  String get id => kms.id;

  @override
  Future<List<int>> wrap(List<int> dataKey, {required String keyId}) =>
      kms.wrap(dataKey, keyId: keyId);

  @override
  Future<List<int>> unwrap(List<int> wrapped, {required String keyId}) async {
    final pair = _rsaKeyPair();
    final public = pair.publicKey as RSAPublicKey;
    final document = lastDocument = await nsm.attest(
      publicKey: tomSecretsRsaSubjectPublicKeyInfo(public),
      nonce: _bytes(32),
    );
    final body = await kms.call('Decrypt', {
      'KeyId': kms.kmsKeyId,
      'CiphertextBlob': base64.encode(wrapped),
      'EncryptionContext': {TomAwsKmsKeyEncryptionKey.contextKey: keyId},
      'Recipient': {
        'KeyEncryptionAlgorithm': tomSecretsNitroRecipientAlgorithm,
        'AttestationDocument': base64.encode(document),
      },
    });
    if (body['Plaintext'] != null) {
      throw const TomSecretsNitroException(
        'recipient',
        'KMS answered the key in the clear: it passed the parent instance',
      );
    }
    final answer = body['CiphertextForRecipient'];
    if (answer is! String) {
      throw const TomSecretsNitroException(
        'recipient',
        'KMS answered no CiphertextForRecipient',
      );
    }
    return tomSecretsOpenNitroRecipientCiphertext(
      base64.decode(answer),
      pair.privateKey as RSAPrivateKey,
    );
  }

  Uint8List _bytes(int n) =>
      Uint8List.fromList([for (var i = 0; i < n; i++) _random.nextInt(256)]);

  AsymmetricKeyPair<PublicKey, PrivateKey> _rsaKeyPair() {
    final seeded = FortunaRandom()..seed(KeyParameter(_bytes(32)));
    return (RSAKeyGenerator()..init(
          ParametersWithRandom(
            RSAKeyGeneratorParameters(BigInt.from(65537), 2048, 64),
            seeded,
          ),
        ))
        .generateKeyPair();
  }
}

/// The DER SubjectPublicKeyInfo of an RSA public [key] (rsaEncryption), as
/// an attestation document carries it.
Uint8List tomSecretsRsaSubjectPublicKeyInfo(RSAPublicKey key) => _seq([
  _seq([
    _tlv(0x06, [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]),
    _tlv(0x05, const []),
  ]),
  _tlv(0x03, [
    0,
    ..._seq([_int(key.modulus!), _int(key.exponent!)]),
  ]),
]);

Uint8List _tlv(int tag, List<int> content) {
  final n = content.length;
  final len = n < 0x80
      ? [n]
      : n < 0x100
      ? [0x81, n]
      : [0x82, n >> 8, n & 0xff];
  return Uint8List.fromList([tag, ...len, ...content]);
}

Uint8List _seq(List<List<int>> items) =>
    _tlv(0x30, [for (final i in items) ...i]);

Uint8List _int(BigInt v) {
  var hex = v.toRadixString(16);
  if (hex.length.isOdd) hex = '0$hex';
  final bytes = [
    for (var i = 0; i < hex.length; i += 2)
      int.parse(hex.substring(i, i + 2), radix: 16),
  ];
  if (bytes.isEmpty || bytes[0] & 0x80 != 0) bytes.insert(0, 0);
  return _tlv(0x02, bytes);
}
