// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Fake confidential VMs for tests (`package:tom_secrets_core/
/// confidential_testing.dart`): a SEV-SNP report signed by a demo VCEK
/// under a demo ASK and ARK (RSASSA-PSS, as AMD's), and a TDX quote signed
/// by a fresh attestation key that a demo PCK key certified under a demo
/// root. [TomSecretsFakeConfidential.trustedArks] and
/// [TomSecretsFakeConfidential.trustedTdxRoots] are what the checks take in
/// their place. The keys and certificates are made in the process the first
/// time they are needed (RSA-2048 for the ARK and ASK, P-384 for the VCEK,
/// P-256 for the TDX root and PCK key) and kept for it; they protect
/// nothing and are written nowhere.
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:pointycastle/export.dart';

import 'confidential_attestation.dart';

/// The fake platforms' material.
abstract final class TomSecretsFakeConfidential {
  /// The demo chip id (64 bytes of `0xab`) the demo VCEK names.
  static final Uint8List chip = Uint8List.fromList(List.filled(64, 0xab));

  /// The TCB the demo VCEK was issued for (Milan's layout: boot loader 3,
  /// TEE 0, SNP 8, microcode 72).
  static const int tcb = 0x4808000000000003;

  /// The ARK to trust instead of AMD's: the demo ARK as `Milan`.
  static Map<String, String> get trustedArks => {
    'Milan': _hex(crypto.sha256.convert(_snp.ark).bytes),
  };

  /// The roots to trust instead of Intel's: the demo root.
  static Set<String> get trustedTdxRoots => {
    _hex(crypto.sha256.convert(_tdx.root).bytes),
  };

  /// The demo SEV-SNP chain (DER): VCEK, ASK, ARK.
  static List<Uint8List> get snpCertificates => [_snp.vcek, _snp.ask, _snp.ark];

  /// A SEV-SNP report (version 2) of [measurement] (48 bytes) binding
  /// [reportData], signed by the demo VCEK; [debug] sets the policy's debug
  /// bit, [hostData] the launcher's 32 bytes, [tcb] and [chip] what it
  /// reports; [tamper] changes a measured byte after signing.
  static Uint8List snpReport({
    required List<int> measurement,
    required List<int> reportData,
    bool debug = false,
    List<int>? hostData,
    int? tcb,
    List<int>? chip,
    bool tamper = false,
  }) {
    final r = Uint8List(tomSecretsSevSnpReportLength);
    final b = ByteData.sublistView(r);
    b.setUint32(0, 2, Endian.little);
    b.setUint64(0x08, 0x30000 | (debug ? 1 << 19 : 0), Endian.little);
    b.setUint32(0x34, 1, Endian.little);
    r.setRange(0x50, 0x90, reportData);
    r.setRange(0x90, 0xc0, measurement);
    if (hostData != null) r.setRange(0xc0, 0xe0, hostData);
    b.setUint64(0x180, tcb ?? TomSecretsFakeConfidential.tcb, Endian.little);
    r.setRange(0x1a0, 0x1e0, chip ?? TomSecretsFakeConfidential.chip);
    final sig = _sign(
      _snp.vcekKey,
      Uint8List.sublistView(r, 0, 0x2a0),
      SHA384Digest(),
    );
    void le(int at, BigInt v) {
      for (var i = 0; i < 72; i++) {
        r[at + i] = ((v >> (8 * i)) & BigInt.from(0xff)).toInt();
      }
    }

    le(0x2a0, sig.r);
    le(0x2e8, sig.s);
    if (tamper) r[0x90] ^= 1;
    return r;
  }

  /// A TDX quote (version 4) of [mrtd] and [rtmrs] (48 bytes each) binding
  /// [reportData]; [debug] sets the TD's debug attribute, [mrConfigId] the
  /// launcher's 48 bytes; [tamper] changes a measured byte after signing.
  static Uint8List tdxQuote({
    required List<int> mrtd,
    List<List<int>> rtmrs = const [],
    required List<int> reportData,
    bool debug = false,
    List<int>? mrConfigId,
    bool tamper = false,
  }) {
    final header = Uint8List(48);
    ByteData.sublistView(header)
      ..setUint16(0, 4, Endian.little)
      ..setUint16(2, 2, Endian.little)
      ..setUint32(4, 0x81, Endian.little);
    final body = Uint8List(584);
    if (debug) body[120] = 1;
    body.setRange(136, 184, mrtd);
    if (mrConfigId != null) body.setRange(184, 232, mrConfigId);
    for (var i = 0; i < rtmrs.length && i < 4; i++) {
      body.setRange(328 + 48 * i, 376 + 48 * i, rtmrs[i]);
    }
    body.setRange(520, 584, reportData);
    // A fresh attestation key, certified by the demo PCK key through the
    // QE report.
    final params = ECDomainParameters('secp256r1');
    final gen = ECKeyGenerator()
      ..init(ParametersWithRandom(ECKeyGeneratorParameters(params), _random()));
    final pair = gen.generateKeyPair();
    final attPriv = pair.privateKey;
    final point = pair.publicKey.Q!.getEncoded(false);
    final attKey = Uint8List.sublistView(point, 1);
    final signed = Uint8List.fromList([...header, ...body]);
    final quoteSig = _sign(attPriv, signed, SHA256Digest());
    final auth = Uint8List.fromList(List.generate(32, (i) => i));
    final qeReport = Uint8List(384);
    qeReport.setRange(
      320,
      352,
      crypto.sha256.convert([...attKey, ...auth]).bytes,
    );
    final qeSig = _sign(_tdx.pckKey, qeReport, SHA256Digest());
    final pem = utf8.encode('${_pem(_tdx.pck)}${_pem(_tdx.root)}');
    final cert = BytesBuilder()
      ..add(qeReport)
      ..add(_raw(qeSig, 32))
      ..add(_u16(auth.length))
      ..add(auth)
      ..add(_u16(5))
      ..add(_u32(pem.length))
      ..add(pem);
    final certBytes = cert.toBytes();
    final sigData = BytesBuilder()
      ..add(_raw(quoteSig, 32))
      ..add(attKey)
      ..add(_u16(6))
      ..add(_u32(certBytes.length))
      ..add(certBytes);
    final sigBytes = sigData.toBytes();
    final out = Uint8List.fromList([
      ...signed,
      ..._u32(sigBytes.length),
      ...sigBytes,
    ]);
    if (tamper) out[48 + 136] ^= 1;
    return out;
  }
}

ECSignature _sign(ECPrivateKey key, Uint8List message, Digest digest) {
  final signer = ECDSASigner(
    digest,
    HMac(digest, digest.byteLength == 48 ? 128 : 64),
  )..init(true, PrivateKeyParameter<ECPrivateKey>(key));
  return signer.generateSignature(message) as ECSignature;
}

Uint8List _raw(ECSignature s, int n) {
  Uint8List be(BigInt v) => Uint8List.fromList([
    for (var i = n - 1; i >= 0; i--)
      ((v >> (8 * i)) & BigInt.from(0xff)).toInt(),
  ]);
  return Uint8List.fromList([...be(s.r), ...be(s.s)]);
}

Uint8List _u16(int v) =>
    Uint8List(2)..buffer.asByteData().setUint16(0, v, Endian.little);
Uint8List _u32(int v) =>
    Uint8List(4)..buffer.asByteData().setUint32(0, v, Endian.little);

String _hex(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

SecureRandom _random() {
  final r = Random.secure();
  return FortunaRandom()..seed(
    KeyParameter(Uint8List.fromList(List.generate(32, (_) => r.nextInt(256)))),
  );
}

String _pem(Uint8List der) {
  final b = base64.encode(der);
  final lines = [
    for (var i = 0; i < b.length; i += 64)
      b.substring(i, i + 64 > b.length ? b.length : i + 64),
  ];
  return '-----BEGIN CERTIFICATE-----\n${lines.join('\n')}\n-----END CERTIFICATE-----\n';
}

// ── The demo chains, made once per process ─────────────────────────────

final ({Uint8List ark, Uint8List ask, Uint8List vcek, ECPrivateKey vcekKey})
_snp = () {
  final random = _random();
  final ark = _rsaPair(random);
  final ask = _rsaPair(random);
  final vcek = _ecPair('secp384r1', random);
  final arkDer = _certificate(
    subject: 'ARK-Milan',
    issuer: 'ARK-Milan',
    serial: 1,
    key: _rsaSpki(ark.publicKey),
    extensions: [_basicConstraintsCa],
    signRsa: ark.privateKey,
    random: random,
  );
  final askDer = _certificate(
    subject: 'SEV-Milan',
    issuer: 'ARK-Milan',
    serial: 2,
    key: _rsaSpki(ask.publicKey),
    extensions: [_basicConstraintsCa],
    signRsa: ark.privateKey,
    random: random,
  );
  final tcb = TomSecretsFakeConfidential.tcb;
  int byte(int i) => (tcb >> (8 * i)) & 0xff;
  final vcekDer = _certificate(
    subject: 'SEV-VCEK',
    issuer: 'SEV-Milan',
    serial: 3,
    key: _ecSpki(vcek.publicKey, '1.3.132.0.34'),
    extensions: [
      _extension('1.3.6.1.4.1.3704.1.2', _tlv(0x16, ascii.encode('Milan-B0'))),
      _extension('1.3.6.1.4.1.3704.1.3.1', _integer(BigInt.from(byte(0)))),
      _extension('1.3.6.1.4.1.3704.1.3.2', _integer(BigInt.from(byte(1)))),
      _extension('1.3.6.1.4.1.3704.1.3.3', _integer(BigInt.from(byte(6)))),
      _extension('1.3.6.1.4.1.3704.1.3.8', _integer(BigInt.from(byte(7)))),
      _extension(
        '1.3.6.1.4.1.3704.1.4',
        _tlv(0x04, TomSecretsFakeConfidential.chip),
      ),
    ],
    signRsa: ask.privateKey,
    random: random,
  );
  return (ark: arkDer, ask: askDer, vcek: vcekDer, vcekKey: vcek.privateKey);
}();

final ({Uint8List root, Uint8List pck, ECPrivateKey pckKey}) _tdx = () {
  final random = _random();
  final root = _ecPair('secp256r1', random);
  final pck = _ecPair('secp256r1', random);
  const p256 = '1.2.840.10045.3.1.7';
  final rootDer = _certificate(
    subject: 'Demo SGX Root CA',
    issuer: 'Demo SGX Root CA',
    serial: 4,
    key: _ecSpki(root.publicKey, p256),
    extensions: [_basicConstraintsCa],
    signEc: root.privateKey,
    random: random,
  );
  final pckDer = _certificate(
    subject: 'Demo SGX PCK Certificate',
    issuer: 'Demo SGX Root CA',
    serial: 5,
    key: _ecSpki(pck.publicKey, p256),
    extensions: const [],
    signEc: root.privateKey,
    random: random,
  );
  return (root: rootDer, pck: pckDer, pckKey: pck.privateKey);
}();

AsymmetricKeyPair<RSAPublicKey, RSAPrivateKey> _rsaPair(SecureRandom random) =>
    (RSAKeyGenerator()..init(
          ParametersWithRandom(
            RSAKeyGeneratorParameters(BigInt.from(65537), 2048, 64),
            random,
          ),
        ))
        .generateKeyPair();

AsymmetricKeyPair<ECPublicKey, ECPrivateKey> _ecPair(
  String curve,
  SecureRandom random,
) =>
    (ECKeyGenerator()..init(
          ParametersWithRandom(
            ECKeyGeneratorParameters(ECDomainParameters(curve)),
            random,
          ),
        ))
        .generateKeyPair();

/// A certificate of [subject] by [issuer] (common names), valid 2020 to
/// 2049, with [key] (a SubjectPublicKeyInfo) and [extensions], signed with
/// RSASSA-PSS (SHA-384, salt 48) by [signRsa] or ECDSA by [signEc] (SHA-384
/// on P-384, else SHA-256).
Uint8List _certificate({
  required String subject,
  required String issuer,
  required int serial,
  required Uint8List key,
  required List<Uint8List> extensions,
  RSAPrivateKey? signRsa,
  ECPrivateKey? signEc,
  required SecureRandom random,
}) {
  final Uint8List algorithm;
  if (signRsa != null) {
    final sha384 = _seq([_oid('2.16.840.1.101.3.4.2.2'), _tlv(0x05, const [])]);
    algorithm = _seq([
      _oid('1.2.840.113549.1.1.10'),
      _seq([
        _tlv(0xa0, sha384),
        _tlv(0xa1, _seq([_oid('1.2.840.113549.1.1.8'), sha384])),
        _tlv(0xa2, _integer(BigInt.from(48))),
      ]),
    ]);
  } else {
    final p384 = signEc!.parameters!.curve.fieldSize > 256;
    algorithm = _seq([
      _oid(p384 ? '1.2.840.10045.4.3.3' : '1.2.840.10045.4.3.2'),
    ]);
  }
  Uint8List name(String cn) => _seq([
    _tlv(0x31, _seq([_oid('2.5.4.3'), _tlv(0x0c, utf8.encode(cn))])),
  ]);
  final tbs = _seq([
    _tlv(0xa0, _integer(BigInt.two)),
    _integer(BigInt.from(serial)),
    algorithm,
    name(issuer),
    _seq([
      _tlv(0x17, ascii.encode('200101000000Z')),
      _tlv(0x17, ascii.encode('491231235959Z')),
    ]),
    name(subject),
    key,
    if (extensions.isNotEmpty) _tlv(0xa3, _seq(extensions)),
  ]);
  final Uint8List signature;
  if (signRsa != null) {
    final signer = PSSSigner(RSAEngine(), SHA384Digest(), SHA384Digest())
      ..init(
        true,
        ParametersWithSaltConfiguration(
          PrivateKeyParameter<RSAPrivateKey>(signRsa),
          random,
          48,
        ),
      );
    signature = signer.generateSignature(tbs).bytes;
  } else {
    final p384 = signEc!.parameters!.curve.fieldSize > 256;
    final s = _sign(signEc, tbs, p384 ? SHA384Digest() : SHA256Digest());
    signature = _seq([_integer(s.r), _integer(s.s)]);
  }
  return _seq([
    tbs,
    algorithm,
    _tlv(0x03, [0, ...signature]),
  ]);
}

Uint8List _rsaSpki(RSAPublicKey key) => _seq([
  _seq([_oid('1.2.840.113549.1.1.1'), _tlv(0x05, const [])]),
  _tlv(0x03, [
    0,
    ..._seq([_integer(key.modulus!), _integer(key.exponent!)]),
  ]),
]);

Uint8List _ecSpki(ECPublicKey key, String curveOid) => _seq([
  _seq([_oid('1.2.840.10045.2.1'), _oid(curveOid)]),
  _tlv(0x03, [0, ...key.Q!.getEncoded(false)]),
]);

final Uint8List _basicConstraintsCa = _extension(
  '2.5.29.19',
  _seq([
    _tlv(0x01, const [0xff]),
  ]),
);

Uint8List _extension(String oid, Uint8List value) =>
    _seq([_oid(oid), _tlv(0x04, value)]);

Uint8List _seq(List<List<int>> parts) =>
    _tlv(0x30, [for (final p in parts) ...p]);

Uint8List _tlv(int tag, List<int> content) {
  final n = content.length;
  final length = n < 0x80
      ? [n]
      : n < 0x100
      ? [0x81, n]
      : n < 0x10000
      ? [0x82, n >> 8, n & 0xff]
      : [0x83, n >> 16, (n >> 8) & 0xff, n & 0xff];
  return Uint8List.fromList([tag, ...length, ...content]);
}

Uint8List _integer(BigInt v) {
  var bytes = <int>[];
  var x = v;
  while (x > BigInt.zero) {
    bytes.insert(0, (x & BigInt.from(0xff)).toInt());
    x >>= 8;
  }
  if (bytes.isEmpty || bytes.first & 0x80 != 0) bytes = [0, ...bytes];
  return _tlv(0x02, bytes);
}

Uint8List _oid(String dotted) {
  final parts = [for (final p in dotted.split('.')) int.parse(p)];
  final out = <int>[parts[0] * 40 + parts[1]];
  for (final p in parts.skip(2)) {
    final groups = <int>[p & 0x7f];
    var x = p >> 7;
    while (x > 0) {
      groups.insert(0, (x & 0x7f) | 0x80);
      x >>= 7;
    }
    out.addAll(groups);
  }
  return _tlv(0x06, out);
}
