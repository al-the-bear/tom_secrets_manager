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
/// P-256 for the TDX root, PCK key and TCB signing key) and kept for it;
/// they protect nothing and are written nowhere.
///
/// The collateral comes with them: AMD's revocation list signed by the demo
/// ARK ([TomSecretsFakeConfidential.snpCrl]) and Intel's TCB info, QE
/// identity and revocation lists signed under the demo root
/// ([TomSecretsFakeConfidential.tdxCollateral]), for the demo PCK
/// certificate's TCB ([TomSecretsFakeConfidential.fmspc], SGX components
/// 2, PCESVN 11) and the demo quote's Quoting Enclave.
///
/// A guest under Azure's paravisor ([TomSecretsFakeConfidential.azureEvidence]):
/// an HCL report around a demo SEV-SNP report or TD report, its runtime data
/// naming a demo vTPM attestation key (RSA-2048), and a vTPM quote under it.
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:pointycastle/export.dart';

import 'confidential_attestation.dart';
import 'confidential_collateral.dart';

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

  /// The FMSPC the demo PCK certificate names.
  static const String fmspc = '00a06f000000';

  /// The demo TDX module's TEE_TCB_SVN: SVN 3, major version 1, the rest 2
  /// at index 2 and 0 after.
  static final Uint8List teeTcbSvn = Uint8List.fromList([
    3,
    1,
    2,
    ...List.filled(13, 0),
  ]);

  /// The demo Quoting Enclave's signer (32 bytes of `0x11`).
  static final Uint8List qeMrSigner = Uint8List.fromList(List.filled(32, 0x11));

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
    List<int>? teeTcbSvn,
    List<int>? mrSignerSeam,
    int qeIsvSvn = 4,
    List<int>? qeMrSigner,
    bool tamper = false,
  }) {
    final header = Uint8List(48);
    ByteData.sublistView(header)
      ..setUint16(0, 4, Endian.little)
      ..setUint16(2, 2, Endian.little)
      ..setUint32(4, 0x81, Endian.little);
    final body = Uint8List(584);
    body.setRange(0, 16, teeTcbSvn ?? TomSecretsFakeConfidential.teeTcbSvn);
    if (mrSignerSeam != null) body.setRange(64, 112, mrSignerSeam);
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
    qeReport[48] = 0x11; // attributes: INIT, MODE64BIT
    qeReport.setRange(
      128,
      160,
      qeMrSigner ?? TomSecretsFakeConfidential.qeMrSigner,
    );
    ByteData.sublistView(qeReport)
      ..setUint16(256, 2, Endian.little) // isvprodid: the TD QE
      ..setUint16(258, qeIsvSvn, Endian.little);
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

  /// The PCRs a demo Azure guest's vTPM reports by default: 0, 4 and 7.
  static Map<int, List<int>> get azurePcrs => {
    0: List.filled(32, 0x10),
    4: List.filled(32, 0x14),
    7: List.filled(32, 0x17),
  };

  /// What a demo guest of [platform] (`azure-snp`, `azure-tdx`) under
  /// Azure's paravisor hands over for the binding [reportData] (64 bytes):
  /// its HCL report (the hardware report of [measurement], SEV-SNP's or
  /// TDX's MRTD, vouching for its runtime data), on TDX the quote of its TD
  /// report, and a vTPM quote of [pcrs] signed by the attestation key the
  /// runtime data names. [debug] a debug guest; [otherKey] the quote signed
  /// by another key; [tamperRuntime] the runtime data changed after the
  /// hardware report; [tamperPcrs] a PCR value changed after the quote.
  static ({
    Uint8List hcl,
    Uint8List? tdxQuote,
    Uint8List tpmQuote,
    Uint8List tpmSignature,
    Uint8List pcrs,
  })
  azureEvidence({
    required TomSecretsConfidentialPlatform platform,
    required List<int> reportData,
    Map<int, List<int>>? pcrs,
    List<int>? measurement,
    bool debug = false,
    bool otherKey = false,
    bool tamperRuntime = false,
    bool tamperPcrs = false,
  }) {
    final ak = _azureAk.publicKey;
    String b64(BigInt v) => base64Url.encode(_unsigned(v)).replaceAll('=', '');
    String runtime(String vm) => jsonEncode({
      'keys': [
        {
          'kid': 'HCLAkPub',
          'key_ops': ['sign'],
          'kty': 'RSA',
          'e': b64(ak.exponent!),
          'n': b64(ak.modulus!),
        },
      ],
      'vm-configuration': {
        'secure-boot': true,
        'tpm-enabled': true,
        'vmUniqueId': vm,
      },
    });
    final signedRuntime = utf8.encode(runtime('demo'));
    final hwData = [
      ...crypto.sha256.convert(signedRuntime).bytes,
      ...List.filled(32, 0),
    ];
    final runtimeData = tamperRuntime
        ? utf8.encode(runtime('swap'))
        : signedRuntime;
    final m = measurement ?? List.filled(48, 0x44);
    final snp = platform.hardware == TomSecretsConfidentialPlatform.sevSnp;
    final hw = Uint8List(tomSecretsSevSnpReportLength);
    Uint8List? tdxQuote;
    if (snp) {
      hw.setAll(0, snpReport(measurement: m, reportData: hwData, debug: debug));
    } else {
      hw.setRange(128, 192, hwData); // the TD report's report data
      tdxQuote = TomSecretsFakeConfidential.tdxQuote(
        mrtd: m,
        reportData: hwData,
        debug: debug,
      );
    }
    final header = Uint8List(32);
    ByteData.sublistView(header)
      ..setUint32(0, 0x414c4348, Endian.little) // HCLA
      ..setUint32(4, 2, Endian.little)
      ..setUint32(12, 2, Endian.little);
    final data = Uint8List(20);
    ByteData.sublistView(data)
      ..setUint32(0, 20 + runtimeData.length, Endian.little)
      ..setUint32(4, 1, Endian.little)
      ..setUint32(8, snp ? 2 : 4, Endian.little)
      ..setUint32(12, 1, Endian.little) // SHA-256
      ..setUint32(16, runtimeData.length, Endian.little);
    final hcl = Uint8List.fromList([...header, ...hw, ...data, ...runtimeData]);
    ByteData.sublistView(hcl).setUint32(8, hcl.length, Endian.little);
    // The vTPM quote: the binding's SHA-256 as its qualifying data.
    final values = pcrs ?? azurePcrs;
    final indexes = values.keys.toList()..sort();
    final concatenated = [for (final i in indexes) ...values[i]!];
    final bitmap = List.filled(3, 0);
    for (final i in indexes) {
      bitmap[i ~/ 8] |= 1 << (i % 8);
    }
    final extra = crypto.sha256.convert(reportData).bytes;
    final message = Uint8List.fromList([
      0xff, 0x54, 0x43, 0x47, 0x80, 0x18, //
      ..._be16(34), 0x00, 0x0b, ...List.filled(32, 0x5a),
      ..._be16(extra.length), ...extra,
      ...List.filled(17 + 8, 0),
      0, 0, 0, 1, 0x00, 0x0b, 3, ...bitmap,
      ..._be16(32), ...crypto.sha256.convert(concatenated).bytes,
    ]);
    final signer = RSASigner(SHA256Digest(), '0609608648016503040201')
      ..init(
        true,
        PrivateKeyParameter<RSAPrivateKey>(
          otherKey ? _azureOtherKey.privateKey : _azureAk.privateKey,
        ),
      );
    final out = Uint8List.fromList(concatenated);
    if (tamperPcrs) out[0] ^= 1;
    return (
      hcl: hcl,
      tdxQuote: tdxQuote,
      tpmQuote: message,
      tpmSignature: signer.generateSignature(message).bytes,
      pcrs: out,
    );
  }

  /// AMD's revocation list of the demo product, signed by the demo ARK:
  /// revoking the demo ASK with [revokeAsk], the demo VCEK with
  /// [revokeVcek]; [nextUpdate] when the next is due (default 2049).
  static Uint8List snpCrl({
    bool revokeAsk = false,
    bool revokeVcek = false,
    DateTime? nextUpdate,
  }) => _crl(
    issuer: 'ARK-Milan',
    revoked: [if (revokeAsk) 2, if (revokeVcek) 3],
    nextUpdate: nextUpdate,
    signRsa: _snp.arkKey,
  );

  /// A TCB level of the demo TCB info: SGX components [sgx], PCESVN
  /// [pceSvn], TDX components [tdx] at index 2 (and 0 elsewhere), of
  /// [status].
  static Map<String, Object?> tdxTcbLevel({
    int sgx = 2,
    int pceSvn = 11,
    int tdx = 2,
    required String status,
    List<String> advisories = const [],
  }) => {
    'tcb': {
      'sgxtcbcomponents': [
        for (var i = 0; i < 16; i++) {'svn': sgx},
      ],
      'pcesvn': pceSvn,
      'tdxtcbcomponents': [
        for (var i = 0; i < 16; i++) {'svn': i == 2 ? tdx : 0},
      ],
    },
    'tcbDate': '2026-01-01T00:00:00Z',
    'tcbStatus': status,
    if (advisories.isNotEmpty) 'advisoryIDs': advisories,
  };

  /// Intel's collateral for the demo platform, signed under the demo root:
  /// the TCB info with [tcbLevels] (default: one `UpToDate` level the demo
  /// platform reaches) for [fmspc], the TDX module 1's levels
  /// [moduleLevels] (`isvsvn`, status), the QE identity with
  /// [qeLevels], and the revocation lists (revoking the demo PCK
  /// certificate with [revokePck], the TCB signing key with
  /// [revokeSigner]); [nextUpdate] when the next is due (default 2049);
  /// [tamper] changes the TCB info after signing.
  static TomSecretsTdxCollateral tdxCollateral({
    List<Map<String, Object?>>? tcbLevels,
    String? fmspc,
    List<(int, String)> moduleLevels = const [(3, 'UpToDate')],
    List<(int, String)> qeLevels = const [(4, 'UpToDate')],
    bool revokePck = false,
    bool revokeSigner = false,
    DateTime? nextUpdate,
    bool tamper = false,
  }) {
    final next = (nextUpdate ?? DateTime.utc(2049, 12, 31)).toIso8601String();
    const issued = '2020-01-01T00:00:00Z';
    final zeros = '00' * 48;
    final tcbInfo = jsonEncode({
      'id': 'TDX',
      'version': 3,
      'issueDate': issued,
      'nextUpdate': next,
      'fmspc': fmspc ?? TomSecretsFakeConfidential.fmspc,
      'pceId': '0000',
      'tcbType': 0,
      'tcbEvaluationDataNumber': 1,
      'tdxModule': {
        'mrsigner': zeros,
        'attributes': '0000000000000000',
        'attributesMask': 'FFFFFFFFFFFFFFFF',
      },
      'tdxModuleIdentities': [
        {
          'id': 'TDX_01',
          'mrsigner': zeros,
          'attributes': '0000000000000000',
          'attributesMask': 'FFFFFFFFFFFFFFFF',
          'tcbLevels': [
            for (final (svn, status) in moduleLevels)
              {
                'tcb': {'isvsvn': svn},
                'tcbDate': '2026-01-01T00:00:00Z',
                'tcbStatus': status,
              },
          ],
        },
      ],
      'tcbLevels': tcbLevels ?? [tdxTcbLevel(status: 'UpToDate')],
    });
    final qeIdentity = jsonEncode({
      'id': 'TD_QE',
      'version': 2,
      'issueDate': issued,
      'nextUpdate': next,
      'tcbEvaluationDataNumber': 1,
      'miscselect': '00000000',
      'miscselectMask': 'FFFFFFFF',
      'attributes': '11${'00' * 15}',
      'attributesMask': 'FBFFFFFFFFFFFFFF0000000000000000',
      'mrsigner': _hex(TomSecretsFakeConfidential.qeMrSigner).toUpperCase(),
      'isvprodid': 2,
      'tcbLevels': [
        for (final (svn, status) in qeLevels)
          {
            'tcb': {'isvsvn': svn},
            'tcbDate': '2026-01-01T00:00:00Z',
            'tcbStatus': status,
          },
      ],
    });
    String body(String key, String raw) {
      final sig = _raw(
        _sign(_tdx.signerKey, utf8.encode(raw), SHA256Digest()),
        32,
      );
      final text = tamper && key == 'tcbInfo'
          ? raw.replaceFirst('"tcbType":0', '"tcbType":1')
          : raw;
      return '{"$key":$text,"signature":"${_hex(sig)}"}';
    }

    final chain = [_tdx.signer, _tdx.root];
    return TomSecretsTdxCollateral(
      tcbInfo: body('tcbInfo', tcbInfo),
      tcbInfoChain: chain,
      qeIdentity: body('enclaveIdentity', qeIdentity),
      qeIdentityChain: chain,
      pckCrl: _crl(
        issuer: 'Demo SGX Root CA',
        revoked: [if (revokePck) 5],
        nextUpdate: nextUpdate,
        signEc: _tdx.rootKey,
      ),
      rootCrl: _crl(
        issuer: 'Demo SGX Root CA',
        revoked: [if (revokeSigner) 6],
        nextUpdate: nextUpdate,
        signEc: _tdx.rootKey,
      ),
    );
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

Uint8List _be16(int v) => Uint8List.fromList([v >> 8, v & 0xff]);

Uint8List _unsigned(BigInt v) {
  final out = <int>[];
  var x = v;
  while (x > BigInt.zero) {
    out.insert(0, (x & BigInt.from(0xff)).toInt());
    x >>= 8;
  }
  return Uint8List.fromList(out);
}

/// The demo vTPM attestation key, and another key that is none.
final AsymmetricKeyPair<RSAPublicKey, RSAPrivateKey> _azureAk = _rsaPair(
  _random(),
);
final AsymmetricKeyPair<RSAPublicKey, RSAPrivateKey> _azureOtherKey = _rsaPair(
  _random(),
);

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

final ({
  Uint8List ark,
  RSAPrivateKey arkKey,
  Uint8List ask,
  Uint8List vcek,
  ECPrivateKey vcekKey,
})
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
  return (
    ark: arkDer,
    arkKey: ark.privateKey,
    ask: askDer,
    vcek: vcekDer,
    vcekKey: vcek.privateKey,
  );
}();

final ({
  Uint8List root,
  ECPrivateKey rootKey,
  Uint8List pck,
  ECPrivateKey pckKey,
  Uint8List signer,
  ECPrivateKey signerKey,
})
_tdx = () {
  final random = _random();
  final root = _ecPair('secp256r1', random);
  final pck = _ecPair('secp256r1', random);
  final signer = _ecPair('secp256r1', random);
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
    extensions: [_sgxExtension],
    signEc: root.privateKey,
    random: random,
  );
  final signerDer = _certificate(
    subject: 'Demo SGX TCB Signing',
    issuer: 'Demo SGX Root CA',
    serial: 6,
    key: _ecSpki(signer.publicKey, p256),
    extensions: const [],
    signEc: root.privateKey,
    random: random,
  );
  return (
    root: rootDer,
    rootKey: root.privateKey,
    pck: pckDer,
    pckKey: pck.privateKey,
    signer: signerDer,
    signerKey: signer.privateKey,
  );
}();

/// The demo PCK certificate's SGX extension: components 2, PCESVN 11, the
/// demo FMSPC, PCE-ID 0.
final Uint8List _sgxExtension = () {
  const sgx = '1.2.840.113741.1.13.1';
  return _extension(
    sgx,
    _seq([
      _seq([
        _oid('$sgx.2'),
        _seq([
          for (var i = 1; i <= 16; i++)
            _seq([_oid('$sgx.2.$i'), _integer(BigInt.two)]),
          _seq([_oid('$sgx.2.17'), _integer(BigInt.from(11))]),
          _seq([_oid('$sgx.2.18'), _tlv(0x04, List.filled(16, 2))]),
        ]),
      ]),
      _seq([
        _oid('$sgx.3'),
        _tlv(0x04, const [0, 0]),
      ]),
      _seq([
        _oid('$sgx.4'),
        _tlv(0x04, [
          for (var i = 0; i < 12; i += 2)
            int.parse(
              TomSecretsFakeConfidential.fmspc.substring(i, i + 2),
              radix: 16,
            ),
        ]),
      ]),
    ]),
  );
}();

/// A revocation list of [issuer] revoking [revoked] (serials), issued in
/// 2020 and next due at [nextUpdate] (default 2049), signed like
/// [_certificate].
Uint8List _crl({
  required String issuer,
  required List<int> revoked,
  DateTime? nextUpdate,
  RSAPrivateKey? signRsa,
  ECPrivateKey? signEc,
}) {
  String utc(DateTime t) {
    String two(int v) => v.toString().padLeft(2, '0');
    final u = t.toUtc();
    return '${two(u.year % 100)}${two(u.month)}${two(u.day)}'
        '${two(u.hour)}${two(u.minute)}${two(u.second)}Z';
  }

  final tbs = _seq([
    _integer(BigInt.one),
    _algorithm(signRsa: signRsa, signEc: signEc),
    _name(issuer),
    _tlv(0x17, ascii.encode('200101000000Z')),
    _tlv(
      0x17,
      ascii.encode(utc(nextUpdate ?? DateTime.utc(2049, 12, 31, 23, 59, 59))),
    ),
    if (revoked.isNotEmpty)
      _seq([
        for (final serial in revoked)
          _seq([
            _integer(BigInt.from(serial)),
            _tlv(0x17, ascii.encode('250101000000Z')),
          ]),
      ]),
  ]);
  return _signed(tbs, signRsa: signRsa, signEc: signEc, random: _random());
}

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
  final tbs = _seq([
    _tlv(0xa0, _integer(BigInt.two)),
    _integer(BigInt.from(serial)),
    _algorithm(signRsa: signRsa, signEc: signEc),
    _name(issuer),
    _seq([
      _tlv(0x17, ascii.encode('200101000000Z')),
      _tlv(0x17, ascii.encode('491231235959Z')),
    ]),
    _name(subject),
    key,
    if (extensions.isNotEmpty) _tlv(0xa3, _seq(extensions)),
  ]);
  return _signed(tbs, signRsa: signRsa, signEc: signEc, random: random);
}

/// A name of one common name.
Uint8List _name(String cn) => _seq([
  _tlv(0x31, _seq([_oid('2.5.4.3'), _tlv(0x0c, utf8.encode(cn))])),
]);

/// The signature algorithm of [signRsa] (RSASSA-PSS, SHA-384, salt 48) or
/// [signEc] (ECDSA, SHA-384 on P-384, else SHA-256).
Uint8List _algorithm({RSAPrivateKey? signRsa, ECPrivateKey? signEc}) {
  if (signRsa != null) {
    final sha384 = _seq([_oid('2.16.840.1.101.3.4.2.2'), _tlv(0x05, const [])]);
    return _seq([
      _oid('1.2.840.113549.1.1.10'),
      _seq([
        _tlv(0xa0, sha384),
        _tlv(0xa1, _seq([_oid('1.2.840.113549.1.1.8'), sha384])),
        _tlv(0xa2, _integer(BigInt.from(48))),
      ]),
    ]);
  }
  final p384 = signEc!.parameters!.curve.fieldSize > 256;
  return _seq([_oid(p384 ? '1.2.840.10045.4.3.3' : '1.2.840.10045.4.3.2')]);
}

/// [tbs] with its signature algorithm and signature.
Uint8List _signed(
  Uint8List tbs, {
  RSAPrivateKey? signRsa,
  ECPrivateKey? signEc,
  required SecureRandom random,
}) {
  final algorithm = _algorithm(signRsa: signRsa, signEc: signEc);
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
