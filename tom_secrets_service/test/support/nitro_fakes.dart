// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Fakes of a Nitro enclave's surroundings: a test CA in place of the AWS
/// Nitro root, a Nitro Secure Module signing attestation documents with it,
/// and an AWS KMS that releases a key (`Decrypt` with a `Recipient`) only
/// to a document of that CA carrying the key policy's PCRs, as CMS
/// EnvelopedData to the document's RSA key. Demo keys only.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:pointycastle/export.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart'
    show TomSecretsNitroException, tomSecretsVerifyNitroAttestation;
import 'package:tom_secrets_service/tom_secrets_service.dart';

/// The PCRs of the test enclave image: PCR0 to PCR2 of a production
/// enclave (not zero) and PCR8, each 48 bytes.
Map<int, Uint8List> demoPcrs({int image = 1}) => {
  0: Uint8List.fromList(List.filled(48, 0x10 + image)),
  1: Uint8List.fromList(List.filled(48, 0x21)),
  2: Uint8List.fromList(List.filled(48, 0x32)),
  8: Uint8List.fromList(List.filled(48, 0x48)),
};

/// A Nitro Secure Module of the test CA, for an enclave image with [pcrs].
final class FakeNsm implements TomSecretsNitroSecureModule {
  /// The module of [ca] for [pcrs].
  FakeNsm(this.ca, this.pcrs);

  final TestNitroCa ca;
  Map<int, Uint8List> pcrs;

  /// The public keys it attested.
  final List<Uint8List> attested = [];

  @override
  Future<Uint8List> attest({
    required Uint8List publicKey,
    required Uint8List nonce,
  }) async {
    attested.add(publicKey);
    return ca.attest(
      pcrs: pcrs,
      publicKey: publicKey,
      nonce: nonce,
      at: DateTime.now().toUtc(),
    );
  }
}

/// AWS KMS on a loopback port: `Encrypt`, and `Decrypt` that answers only
/// with a `Recipient` whose attestation document [root] signed with
/// [expectedPcrs] (the key policy's `kms:RecipientAttestation:PCR<n>`).
final class FakeNitroKms {
  FakeNitroKms._(this.server, this.root, this.expectedPcrs);

  /// Starts it.
  static Future<FakeNitroKms> start({
    required String root,
    required Map<int, Uint8List> expectedPcrs,
  }) async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final kms = FakeNitroKms._(server, root, expectedPcrs);
    server.listen(kms._handle);
    return kms;
  }

  final HttpServer server;
  final String root;

  /// The key policy's PCRs.
  Map<int, Uint8List> expectedPcrs;

  /// Answers the plaintext beside `CiphertextForRecipient` (a KMS that does
  /// not keep the key from the parent).
  bool plaintextToo = false;

  /// The key policy, once one is written (`PutKeyPolicy`): from then on a
  /// release is decided by its statements, as KMS does, not by
  /// [expectedPcrs].
  Map<String, Object?>? policy;

  /// The actions asked, in order (`Decrypt:recipient`, `Decrypt:refused`).
  final List<String> calls = [];

  /// Its endpoint.
  Uri get endpoint => Uri.parse('http://127.0.0.1:${server.port}/');

  /// The key's ARN.
  static const String keyArn =
      'arn:aws:kms:eu-central-1:111122223333:key/demo-enclave';

  Future<void> close() => server.close(force: true);

  Future<void> _handle(HttpRequest request) async {
    try {
      await _answer(request);
    } on Object catch (e) {
      request.response
        ..statusCode = 500
        ..write(jsonEncode({'__type': 'InternalFailure', 'message': '$e'}));
      await request.response.close();
    }
  }

  Future<void> _answer(HttpRequest request) async {
    final r = request.response..headers.contentType = ContentType.json;
    final body = (jsonDecode(await utf8.decoder.bind(request).join()) as Map)
        .cast<String, Object?>();
    final action = (request.headers.value('x-amz-target') ?? '')
        .split('.')
        .last;
    void deny(String message) {
      r.statusCode = 400;
      r.write(
        jsonEncode({'__type': 'AccessDeniedException', 'message': message}),
      );
    }

    switch (action) {
      case 'Encrypt':
        calls.add('Encrypt');
        r.write(
          jsonEncode({
            'KeyId': keyArn,
            'CiphertextBlob': base64.encode(
              utf8.encode(
                jsonEncode({
                  'p': body['Plaintext'],
                  'c': body['EncryptionContext'],
                }),
              ),
            ),
          }),
        );
      case 'Decrypt':
        final blob = jsonDecode(
          utf8.decode(base64.decode(body['CiphertextBlob']! as String)),
        ) as Map;
        if (jsonEncode(blob['c']) != jsonEncode(body['EncryptionContext'])) {
          calls.add('Decrypt:context');
          deny('the encryption context differs');
          break;
        }
        final plaintext = base64.decode(blob['p'] as String);
        final recipient = body['Recipient'];
        if (recipient is! Map) {
          // The key policy allows Decrypt only with an attestation.
          calls.add('Decrypt:refused');
          deny('kms:RecipientAttestation is required by the key policy');
          break;
        }
        try {
          if (recipient['KeyEncryptionAlgorithm'] != 'RSAES_OAEP_SHA_256') {
            throw const TomSecretsNitroException('recipient', 'algorithm');
          }
          final document = base64.decode(
            recipient['AttestationDocument']! as String,
          );
          final attestation = tomSecretsVerifyNitroAttestation(
            document,
            at: DateTime.now().toUtc(),
            root: root,
            maxAge: const Duration(minutes: 5),
            expectedPcrs: policy == null ? expectedPcrs : const {},
          );
          if (policy case final written?) {
            if (!_policyReleases(written, attestation.pcrs)) {
              throw const TomSecretsNitroException(
                'pcr',
                'no statement of the key policy names these PCRs',
              );
            }
          }
          calls.add('Decrypt:recipient');
          r.write(
            jsonEncode({
              'KeyId': keyArn,
              'CiphertextForRecipient': base64.encode(
                nitroEnvelope(plaintext, rsaFromSpki(attestation.publicKey!)),
              ),
              if (plaintextToo) 'Plaintext': base64.encode(plaintext),
            }),
          );
        } on TomSecretsNitroException catch (e) {
          calls.add('Decrypt:${e.reason}');
          deny('the attestation does not satisfy the key policy: $e');
        }
      case 'GetKeyPolicy':
        calls.add('GetKeyPolicy');
        r.write(
          jsonEncode({
            'Policy': jsonEncode(
              policy ??
                  {
                    'Version': '2012-10-17',
                    'Statement': [
                      {
                        'Sid': 'Enable IAM User Permissions',
                        'Effect': 'Allow',
                        'Principal': {'AWS': 'arn:aws:iam::111122223333:root'},
                        'Action': 'kms:*',
                        'Resource': '*',
                      },
                    ],
                  },
            ),
            'PolicyName': 'default',
          }),
        );
      case 'PutKeyPolicy':
        calls.add('PutKeyPolicy');
        policy = (jsonDecode(body['Policy']! as String) as Map)
            .cast<String, Object?>();
        r.write('{}');
      default:
        r.statusCode = 400;
        r.write(jsonEncode({'__type': 'UnknownOperationException'}));
    }
    await r.close();
  }
}

// ------------------------------------------------------------------ DER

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
    final groups = <int>[p & 0x7f];
    var v = p >> 7;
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

/// A P-384 CA in place of the AWS Nitro root: its certificate signs
/// itself and each document's leaf, as the Nitro hypervisor's chain does.
final class TestNitroCa {
  TestNitroCa._(this._key, this.der);

  final ECPrivateKey _key;

  /// The root's DER.
  final Uint8List der;

  static final _params = ECDomainParameters('secp384r1');

  /// A CA named [cn].
  static TestNitroCa create([String cn = 'test nitro root']) {
    final pair = _ecPair();
    final cert = _certificate(
      cn,
      cn,
      pair.publicKey as ECPublicKey,
      pair.privateKey as ECPrivateKey,
    );
    return TestNitroCa._(pair.privateKey as ECPrivateKey, cert);
  }

  /// The root as PEM.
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

  /// An attestation document: a leaf of this CA signs the COSE_Sign1 over
  /// the payload.
  Uint8List attest({
    required Map<int, Uint8List> pcrs,
    required Uint8List publicKey,
    Uint8List? nonce,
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
      'nonce': nonce,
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

/// The RSA public key of a SubjectPublicKeyInfo.
RSAPublicKey rsaFromSpki(Uint8List spki) {
  final parts = _children(spki);
  final bits = _content(parts[1]);
  final rsa = _children(Uint8List.sublistView(bits, 1));
  return RSAPublicKey(_big(_content(rsa[0])), _big(_content(rsa[1])));
}

/// The elements inside the DER element [der] starts with.
List<Uint8List> _children(Uint8List der) {
  final out = <Uint8List>[];
  final inner = _content(der);
  var at = 0;
  while (at < inner.length) {
    final (start, end) = _bounds(inner, at);
    out.add(Uint8List.sublistView(inner, at, end));
    at = end;
    assert(start <= end);
  }
  return out;
}

Uint8List _content(Uint8List der) {
  final (start, end) = _bounds(der, 0);
  return Uint8List.sublistView(der, start, end);
}

(int, int) _bounds(Uint8List b, int at) {
  var len = b[at + 1];
  var start = at + 2;
  if (len & 0x80 != 0) {
    final n = len & 0x7f;
    len = 0;
    for (var k = 0; k < n; k++) {
      len = (len << 8) | b[start + k];
    }
    start += n;
  }
  return (start, start + len);
}

/// CMS EnvelopedData of [plaintext] to [key] (RSAES-OAEP-SHA-256,
/// AES-256-CBC), as KMS writes `CiphertextForRecipient`.
Uint8List nitroEnvelope(Uint8List plaintext, RSAPublicKey key) {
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
  final keyId = crypto.sha256
      .convert(tomSecretsRsaSubjectPublicKeyInfo(key))
      .bytes
      .sublist(0, 20);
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

/// Whether one `Allow` statement of [policy] for `kms:Decrypt` holds for an
/// enclave with [pcrs]: each `kms:RecipientAttestation:PCR<n>` (and
/// `ImageSha384`, PCR0) of its `StringEqualsIgnoreCase` block equal. A
/// statement without such a condition (the account's root) releases
/// nothing to a recipient here, as the enclave's role has no IAM policy.
bool _policyReleases(Map<String, Object?> policy, Map<int, Uint8List> pcrs) {
  String hex(Uint8List b) =>
      b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();
  for (final s in (policy['Statement'] as List? ?? const []).cast<Map>()) {
    if (s['Effect'] != 'Allow' || s['Action'] != 'kms:Decrypt') continue;
    final block = (s['Condition'] as Map?)?['StringEqualsIgnoreCase'];
    if (block is! Map || block.isEmpty) continue;
    var holds = true;
    for (final MapEntry(:key, :value) in block.entries) {
      final k = '$key';
      final index = k == 'kms:RecipientAttestation:ImageSha384'
          ? 0
          : int.tryParse(k.replaceFirst('kms:RecipientAttestation:PCR', ''));
      final have = index == null ? null : pcrs[index];
      if (have == null || hex(have) != '$value'.toLowerCase()) holds = false;
    }
    if (holds) return true;
  }
  return false;
}
