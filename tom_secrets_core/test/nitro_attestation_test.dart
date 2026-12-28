// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Nitro attestation documents and the key release to an attested enclave
/// (security.md, Measured key release): recorded documents a Nitro Secure
/// Module signed (test/fixtures/nitro), checked up to the real AWS Nitro
/// root, tampered ones refused; and a fake KMS that releases a key only to
/// an enclave with the PCRs its key policy names, wrapped as CMS
/// EnvelopedData to the enclave's RSA key. Demo data only.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:pointycastle/export.dart';
import 'package:test/test.dart';
import 'package:tom_secrets_attestation/x509.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

Uint8List _fixture(String name) =>
    File('test/fixtures/nitro/$name.cbor').readAsBytesSync();

Matcher _refused(String reason) => throwsA(
  isA<TomSecretsNitroException>().having((e) => e.reason, 'reason', reason),
);

void main() {
  test(
    'the pinned root is the one AWS publishes (its SHA-256 fingerprint)',
    () {
      expect(
        tomSecretsCertificateFingerprint(tomSecretsNitroRootPem),
        tomSecretsNitroRootFingerprint,
      );
    },
  );

  group('recorded documents', () {
    final beta = _fixture('attestation_beta');
    final betaAt = tomSecretsNitroAttestationTimestamp(beta)!;

    test('a production enclave\'s document verifies up to the AWS root at '
        'the time it was signed', () {
      final a = tomSecretsVerifyNitroAttestation(beta, at: betaAt);
      expect(a.moduleId, startsWith('i-'));
      expect(a.debugMode, isFalse);
      expect(a.pcrs[0], hasLength(48));
      expect(a.timestamp, betaAt);
      // Its own PCR0 is what a policy releases to.
      expect(
        tomSecretsVerifyNitroAttestation(
          beta,
          at: betaAt,
          expectedPcrs: {0: a.pcrs[0]!},
        ).pcrHex(0),
        a.pcrHex(0),
      );
      // What it says it is, read without a check (an enclave names it when
      // a release is refused).
      final state = tomSecretsNitroAttestationPcrState(beta)!;
      expect(state, startsWith('pcr0:${a.pcrHex(0)} pcr1:'));
      expect(tomSecretsNitroPcrsOfState(state)[0], a.pcrs[0]);
      expect(tomSecretsNitroAttestationPcrState(Uint8List(3)), isNull);
    });

    test('debug-mode enclaves (PCR0 to PCR2 zero) are refused unless '
        'allowed', () {
      for (final name in ['attestation', 'attestation_debug']) {
        final doc = _fixture(name);
        final at = tomSecretsNitroAttestationTimestamp(doc)!;
        expect(
          () => tomSecretsVerifyNitroAttestation(doc, at: at),
          _refused('debug'),
          reason: name,
        );
        expect(
          tomSecretsVerifyNitroAttestation(
            doc,
            at: at,
            allowDebug: true,
          ).debugMode,
          isTrue,
        );
      }
    });

    test('another PCR, another nonce, an old or expired document are '
        'refused', () {
      expect(
        () => tomSecretsVerifyNitroAttestation(
          beta,
          at: betaAt,
          expectedPcrs: {0: Uint8List(48)..[0] = 1},
        ),
        _refused('pcr'),
      );
      expect(
        () => tomSecretsVerifyNitroAttestation(
          beta,
          at: betaAt,
          nonce: Uint8List.fromList([1, 2, 3]),
        ),
        _refused('nonce'),
      );
      expect(
        () => tomSecretsVerifyNitroAttestation(
          beta,
          at: betaAt.add(const Duration(minutes: 10)),
          maxAge: const Duration(minutes: 5),
        ),
        _refused('stale'),
      );
      expect(
        () => tomSecretsVerifyNitroAttestation(
          beta,
          at: betaAt.add(const Duration(days: 2)),
        ),
        _refused('expired'),
      );
    });

    test('tampered documents are refused: the signature, the payload, the '
        'algorithm, another root, not CBOR', () {
      final sig = Uint8List.fromList(beta)..[beta.length - 1] ^= 1;
      expect(
        () => tomSecretsVerifyNitroAttestation(sig, at: betaAt),
        _refused('signature'),
      );
      // A byte inside the payload (the module id's text).
      final payload = Uint8List.fromList(beta)..[30] ^= 1;
      expect(
        () => tomSecretsVerifyNitroAttestation(payload, at: betaAt),
        _refused('signature'),
      );
      // The protected header `{1: -35}` (a1 01 38 22) made `{1: -36}`.
      expect(beta.sublist(2, 6), [0xa1, 0x01, 0x38, 0x22]);
      final alg = Uint8List.fromList(beta)..[5] = 0x23;
      expect(
        () => tomSecretsVerifyNitroAttestation(alg, at: betaAt),
        _refused('algorithm'),
      );
      expect(
        () => tomSecretsVerifyNitroAttestation(
          beta,
          at: betaAt,
          root: _TestCa.create('another root').pem,
        ),
        _refused('root'),
      );
      expect(
        () => tomSecretsVerifyNitroAttestation(
          Uint8List.fromList(utf8.encode('{}')),
          at: betaAt,
        ),
        _refused('format'),
      );
    });
  });

  group('the key release to an attested enclave (a fake KMS)', () {
    final root = _TestCa.create('test nitro root');
    final now = DateTime.now().toUtc();
    final enclaveKeys = _rsaKeyPair();
    final image1 = Uint8List.fromList(List.filled(48, 1));
    final image2 = Uint8List.fromList(List.filled(48, 2));
    final secret = Uint8List.fromList(utf8.encode('the slot key of srv'));

    Uint8List document(Uint8List pcr0) => root.attest(
      pcrs: {
        0: pcr0,
        1: Uint8List.fromList(List.filled(48, 7)),
        2: Uint8List.fromList(List.filled(48, 8)),
      },
      publicKey: _rsaSpki(enclaveKeys.publicKey as RSAPublicKey),
      at: now,
    );

    test('a document of the test chain verifies; a changed image (PCR0) '
        'gets no key, the expected image does and opens it', () {
      final kms = _FakeKms(root: root.pem, expectedPcrs: {0: image1});
      final released = kms.decrypt(secret, document(image1), now);
      expect(
        tomSecretsOpenNitroRecipientCiphertext(
          released,
          enclaveKeys.privateKey as RSAPrivateKey,
        ),
        secret,
      );
      expect(() => kms.decrypt(secret, document(image2), now), _refused('pcr'));
      // Another enclave key cannot open what was released to this one.
      expect(
        () => tomSecretsOpenNitroRecipientCiphertext(
          released,
          _rsaKeyPair().privateKey as RSAPrivateKey,
        ),
        _refused('recipient'),
      );
    });

    test('an update: the approvers write the new image\'s PCR0 into the key '
        'policy, and the new image gets the key', () {
      final kms = _FakeKms(root: root.pem, expectedPcrs: {0: image1});
      expect(() => kms.decrypt(secret, document(image2), now), _refused('pcr'));
      kms.expectedPcrs = {0: image2};
      expect(
        tomSecretsOpenNitroRecipientCiphertext(
          kms.decrypt(secret, document(image2), now),
          enclaveKeys.privateKey as RSAPrivateKey,
        ),
        secret,
      );
    });

    test('the key policy condition names the PCRs and ImageSha384', () {
      final condition = tomSecretsNitroKeyPolicyCondition({
        0: image1,
        8: image2,
      });
      final equal =
          (condition['StringEqualsIgnoreCase']! as Map<String, Object?>);
      expect(equal.keys, [
        'kms:RecipientAttestation:PCR0',
        'kms:RecipientAttestation:PCR8',
        'kms:RecipientAttestation:ImageSha384',
      ]);
      expect(equal['kms:RecipientAttestation:PCR0'], '01' * 48);
      expect(equal['kms:RecipientAttestation:ImageSha384'], '01' * 48);
    });
  });
}

// --------------------------------------------------------------- the KMS

/// KMS's `Decrypt` with a `Recipient`: the attestation document checked
/// against [root] and the key policy's [expectedPcrs], the plaintext
/// answered as CMS EnvelopedData to the document's RSA key.
final class _FakeKms {
  _FakeKms({required this.root, required this.expectedPcrs});

  final String root;
  Map<int, Uint8List> expectedPcrs;

  Uint8List decrypt(Uint8List plaintext, Uint8List document, DateTime at) {
    final a = tomSecretsVerifyNitroAttestation(
      document,
      at: at,
      root: root,
      maxAge: const Duration(minutes: 5),
      expectedPcrs: expectedPcrs,
    );
    return _envelope(plaintext, _rsaFromSpki(a.publicKey!));
  }
}

// ------------------------------------------------------------- DER (test)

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

Uint8List _oid(String dotted) {
  final parts = dotted.split('.').map(int.parse).toList();
  final out = <int>[parts[0] * 40 + parts[1]];
  for (final p in parts.skip(2)) {
    final groups = <int>[];
    var v = p;
    groups.add(v & 0x7f);
    v >>= 7;
    while (v > 0) {
      groups.add((v & 0x7f) | 0x80);
      v >>= 7;
    }
    out.addAll(groups.reversed);
  }
  return _tlv(0x06, out);
}

Uint8List _int(BigInt v) {
  var bytes = _bytes(v);
  if (bytes.isEmpty) bytes = Uint8List(1);
  if (bytes[0] & 0x80 != 0) bytes = Uint8List.fromList([0, ...bytes]);
  return _tlv(0x02, bytes);
}

Uint8List _bytes(BigInt v, [int? size]) {
  final hex = v.toRadixString(16);
  final even = hex.length.isOdd ? '0$hex' : hex;
  final raw = [
    for (var i = 0; i < even.length; i += 2)
      int.parse(even.substring(i, i + 2), radix: 16),
  ];
  if (size == null) return Uint8List.fromList(v == BigInt.zero ? [] : raw);
  return Uint8List.fromList([...List.filled(size - raw.length, 0), ...raw]);
}

BigInt _big(Uint8List b) =>
    b.fold(BigInt.zero, (a, x) => (a << 8) | BigInt.from(x));

Uint8List _name(String cn) => _seq([
  _tlv(0x31, _seq([_oid('2.5.4.3'), _tlv(0x0c, utf8.encode(cn))])),
]);

Uint8List _utc(DateTime t) {
  String two(int v) => v.toString().padLeft(2, '0');
  return _tlv(
    0x17,
    ascii.encode(
      '${two(t.year % 100)}${two(t.month)}${two(t.day)}'
      '${two(t.hour)}${two(t.minute)}${two(t.second)}Z',
    ),
  );
}

SecureRandom _random() {
  final r = Random.secure();
  return FortunaRandom()..seed(
    KeyParameter(Uint8List.fromList(List.generate(32, (_) => r.nextInt(256)))),
  );
}

/// A P-384 CA of its own (one certificate signing itself and the leaf), and
/// the documents it signs as a Nitro Secure Module would.
final class _TestCa {
  _TestCa._(this._key, this.der);

  final ECPrivateKey _key;
  final Uint8List der;

  static final _params = ECDomainParameters('secp384r1');

  static _TestCa create(String cn) {
    final pair = _ecPair();
    final cert = _certificate(
      cn,
      cn,
      pair.publicKey as ECPublicKey,
      pair.privateKey as ECPrivateKey,
    );
    return _TestCa._(pair.privateKey as ECPrivateKey, cert);
  }

  String get pem =>
      '-----BEGIN CERTIFICATE-----\n${base64.encode(der)}\n'
      '-----END CERTIFICATE-----\n';

  static AsymmetricKeyPair<PublicKey, PrivateKey> _ecPair() =>
      (ECKeyGenerator()..init(
            ParametersWithRandom(ECKeyGeneratorParameters(_params), _random()),
          ))
          .generateKeyPair();

  static Uint8List _spki(ECPublicKey key) => _seq([
    _seq([_oid('1.2.840.10045.2.1'), _oid('1.3.132.0.34')]),
    _tlv(0x03, [0, ...key.Q!.getEncoded(false)]),
  ]);

  static Uint8List _certificate(
    String subject,
    String issuer,
    ECPublicKey key,
    ECPrivateKey signer,
  ) {
    final now = DateTime.now().toUtc();
    final tbs = _seq([
      _tlv(0xa0, _int(BigInt.two)),
      _int(BigInt.from(Random.secure().nextInt(1 << 30))),
      _seq([_oid('1.2.840.10045.4.3.3')]),
      _name(issuer),
      _seq([
        _utc(now.subtract(const Duration(hours: 1))),
        _utc(now.add(const Duration(hours: 3))),
      ]),
      _name(subject),
      _spki(key),
    ]);
    final sig = _sign(signer, tbs);
    return _seq([
      tbs,
      _seq([_oid('1.2.840.10045.4.3.3')]),
      _tlv(0x03, [
        0,
        ..._seq([_int(sig.r), _int(sig.s)]),
      ]),
    ]);
  }

  static ECSignature _sign(ECPrivateKey key, Uint8List message) =>
      (ECDSASigner(SHA384Digest(), HMac(SHA384Digest(), 128))
                ..init(true, PrivateKeyParameter<ECPrivateKey>(key)))
              .generateSignature(message)
          as ECSignature;

  /// A document: a leaf of this CA signs the COSE_Sign1 over the payload.
  Uint8List attest({
    required Map<int, Uint8List> pcrs,
    required Uint8List publicKey,
    required DateTime at,
  }) {
    final leaf = _ecPair();
    final leafDer = _certificate(
      'test enclave',
      'test nitro root',
      leaf.publicKey as ECPublicKey,
      _key,
    );
    final payload = _cbor({
      'module_id': 'i-0test-enc0test',
      'digest': 'SHA384',
      'timestamp': at.millisecondsSinceEpoch,
      'pcrs': pcrs,
      'certificate': leafDer,
      'cabundle': [der],
      'public_key': publicKey,
      'user_data': null,
      'nonce': null,
    });
    final protected = Uint8List.fromList([0xa1, 0x01, 0x38, 0x22]);
    final toSign = _cbor(['Signature1', protected, Uint8List(0), payload]);
    final sig = _sign(leaf.privateKey as ECPrivateKey, toSign);
    return _cbor([
      protected,
      <Object?, Object?>{},
      payload,
      Uint8List.fromList([..._bytes(sig.r, 48), ..._bytes(sig.s, 48)]),
    ]);
  }
}

Uint8List _cbor(Object? v) {
  final out = BytesBuilder();
  void head(int major, int n) {
    if (n < 24) {
      out.addByte((major << 5) | n);
    } else if (n < 0x100) {
      out.add([(major << 5) | 24, n]);
    } else if (n < 0x10000) {
      out.add([(major << 5) | 25, n >> 8, n & 0xff]);
    } else if (n < 0x100000000) {
      out.add([
        (major << 5) | 26,
        for (var s = 24; s >= 0; s -= 8) n >> s & 0xff,
      ]);
    } else {
      out.add([
        (major << 5) | 27,
        for (var s = 56; s >= 0; s -= 8) n >> s & 0xff,
      ]);
    }
  }

  void write(Object? v) {
    switch (v) {
      case null:
        out.addByte(0xf6);
      case int() when v >= 0:
        head(0, v);
      case int():
        head(1, -1 - v);
      case Uint8List():
        head(2, v.length);
        out.add(v);
      case String():
        final b = utf8.encode(v);
        head(3, b.length);
        out.add(b);
      case List():
        head(4, v.length);
        v.forEach(write);
      case Map():
        head(5, v.length);
        for (final MapEntry(:key, :value) in v.entries) {
          write(key);
          write(value);
        }
    }
  }

  write(v);
  return out.toBytes();
}

// --------------------------------------------------------- RSA and CMS

AsymmetricKeyPair<PublicKey, PrivateKey> _rsaKeyPair() =>
    (RSAKeyGenerator()..init(
          ParametersWithRandom(
            RSAKeyGeneratorParameters(BigInt.from(65537), 2048, 64),
            _random(),
          ),
        ))
        .generateKeyPair();

Uint8List _rsaSpki(RSAPublicKey key) => _seq([
  _seq([_oid('1.2.840.113549.1.1.1'), _tlv(0x05, [])]),
  _tlv(0x03, [
    0,
    ..._seq([_int(key.modulus!), _int(key.exponent!)]),
  ]),
]);

RSAPublicKey _rsaFromSpki(Uint8List spki) {
  final parts = TomSecretsDer.at(spki, 0).children;
  final bits = parts[1].value;
  final rsa = TomSecretsDer.at(Uint8List.sublistView(bits, 1), 0).children;
  return RSAPublicKey(_big(rsa[0].value), _big(rsa[1].value));
}

/// CMS EnvelopedData of [plaintext] to [key]: RSAES-OAEP-SHA-256 for the
/// content key, AES-256-CBC for the content, as KMS writes
/// `CiphertextForRecipient`.
Uint8List _envelope(Uint8List plaintext, RSAPublicKey key) {
  final random = _random();
  final contentKey = random.nextBytes(32);
  final iv = random.nextBytes(16);
  final wrapped =
      (OAEPEncoding.withSHA256(RSAEngine())..init(
            true,
            ParametersWithRandom(PublicKeyParameter<RSAPublicKey>(key), random),
          ))
          .process(contentKey);
  final encrypted =
      (PaddedBlockCipherImpl(PKCS7Padding(), CBCBlockCipher(AESEngine()))..init(
            true,
            PaddedBlockCipherParameters<CipherParameters, CipherParameters>(
              ParametersWithIV<KeyParameter>(KeyParameter(contentKey), iv),
              null,
            ),
          ))
          .process(plaintext);
  final sha256 = _seq([_oid('2.16.840.1.101.3.4.2.1')]);
  final oaep = _seq([
    _oid('1.2.840.113549.1.1.7'),
    _seq([
      _tlv(0xa0, sha256),
      _tlv(0xa1, _seq([_oid('1.2.840.113549.1.1.8'), sha256])),
    ]),
  ]);
  final keyId = crypto.sha256.convert(_rsaSpki(key)).bytes.sublist(0, 20);
  final enveloped = _seq([
    _int(BigInt.two),
    _tlv(
      0x31,
      _seq([_int(BigInt.two), _tlv(0x80, keyId), oaep, _tlv(0x04, wrapped)]),
    ),
    _seq([
      _oid('1.2.840.113549.1.7.1'),
      _seq([_oid('2.16.840.1.101.3.4.1.42'), _tlv(0x04, iv)]),
      _tlv(0x80, encrypted),
    ]),
  ]);
  return _seq([_oid('1.2.840.113549.1.7.3'), _tlv(0xa0, enveloped)]);
}
