// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A test Sigstore (for tests and the kind check only, never for a
/// real signature): a Fulcio root (P-384) and a Rekor key (P-256) made from
/// a label, and keyless-style cosign signatures of image digests by an
/// identity and issuer, with the certificate's validity and the entry's
/// time chosen. Keys are derived from their labels, so a test is
/// repeatable; signatures are deterministic (RFC 6979).
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:pointycastle/export.dart';

import 'src/sigstore.dart';

/// A test Sigstore: its trust root and its signatures.
final class TomSecretsSigstoreFixture {
  TomSecretsSigstoreFixture._(this._label);

  /// A fixture whose keys derive from [label].
  factory TomSecretsSigstoreFixture.create([String label = 'tsm-test']) =>
      TomSecretsSigstoreFixture._(label);

  final String _label;

  late final _root = _Key.derive('secp384r1', '$_label/fulcio');
  late final _rekor = _Key.derive('secp256r1', '$_label/rekor');
  late final Uint8List _rootCert = _certificate(
    subject: 'TSM Test Fulcio Root',
    issuer: 'TSM Test Fulcio Root',
    key: _root,
    signer: _root,
    notBefore: DateTime.utc(2020),
    notAfter: DateTime.utc(2100),
    ca: true,
  );

  /// The Fulcio root certificate (PEM).
  String get fulcioPem => _pem('CERTIFICATE', _rootCert);

  /// The Rekor public key (PEM).
  String get rekorPem => _pem('PUBLIC KEY', _spki(_rekor));

  /// The trust root `{fulcio, rekor}` as a node service reads it.
  Map<String, Object?> get trustRootJson => {
    'fulcio': [fulcioPem],
    'rekor': [rekorPem],
  };

  /// The trust root in Sigstore's `trusted_root.json` form: the Fulcio
  /// root as a certificate authority valid from [fulcioFrom] (to
  /// [fulcioUntil]), the Rekor key as an ECDSA P-256 log key valid from
  /// [rekorFrom] (to [rekorUntil]), and an Ed25519 log key beside it, which
  /// a reader leaves out.
  Map<String, Object?> trustedRootJson({
    DateTime? fulcioFrom,
    DateTime? fulcioUntil,
    DateTime? rekorFrom,
    DateTime? rekorUntil,
  }) {
    Map<String, String> window(DateTime? from, DateTime? until) => {
      'start': (from ?? DateTime.utc(2020)).toUtc().toIso8601String(),
      if (until != null) 'end': until.toUtc().toIso8601String(),
    };
    return {
      'mediaType': 'application/vnd.dev.sigstore.trustedroot+json;version=0.1',
      'tlogs': [
        {
          'baseUrl': 'https://rekor.example',
          'hashAlgorithm': 'SHA2_256',
          'publicKey': {
            'rawBytes': base64.encode(_spki(_rekor)),
            'keyDetails': 'PKIX_ECDSA_P256_SHA_256',
            'validFor': window(rekorFrom, rekorUntil),
          },
          'logId': {
            'keyId': base64.encode(crypto.sha256.convert(_spki(_rekor)).bytes),
          },
        },
        {
          'baseUrl': 'https://log2.example',
          'hashAlgorithm': 'SHA2_256',
          'publicKey': {
            'rawBytes': base64.encode(List.filled(44, 7)),
            'keyDetails': 'PKIX_ED25519',
            'validFor': window(null, null),
          },
        },
      ],
      'certificateAuthorities': [
        {
          'subject': {'organization': 'tsm', 'commonName': 'tsm test fulcio'},
          'uri': 'https://fulcio.example',
          'certChain': {
            'certificates': [
              {'rawBytes': base64.encode(_rootCert)},
            ],
          },
          'validFor': window(fulcioFrom, fulcioUntil),
        },
      ],
      'ctlogs': <Object?>[],
      'timestampAuthorities': <Object?>[],
    };
  }

  /// The trust root.
  TomSecretsSigstoreTrustRoot get trustRoot =>
      TomSecretsSigstoreTrustRoot.fromJson(trustRootJson);

  /// A signature of [digest] (`sha256:<hex>`, of the image [reference]) by
  /// [identity] with [issuer]: the certificate valid from [notBefore] for
  /// [validity] (ten minutes, as Fulcio's), the Rekor entry at
  /// [integrated] (default a minute after [notBefore]). [tamper] flips a
  /// byte of the signature after the entry was made.
  TomSecretsCosignSignature sign({
    required String digest,
    required String identity,
    required String issuer,
    String reference = 'registry.example/web-api',
    DateTime? notBefore,
    Duration validity = const Duration(minutes: 10),
    DateTime? integrated,
    bool tamper = false,
  }) {
    final from = (notBefore ?? DateTime.now().toUtc()).toUtc();
    final at = (integrated ?? from.add(const Duration(minutes: 1))).toUtc();
    final leafKey = _Key.derive('secp256r1', '$_label/leaf/$identity/$issuer');
    final leaf = _certificate(
      subject: '',
      issuer: 'TSM Test Fulcio Root',
      key: leafKey,
      signer: _root,
      notBefore: from,
      notAfter: from.add(validity),
      identity: identity,
      oidcIssuer: issuer,
    );
    final payload = Uint8List.fromList(
      utf8.encode(
        jsonEncode({
          'critical': {
            'identity': {'docker-reference': reference},
            'image': {'docker-manifest-digest': digest},
            'type': 'cosign container image signature',
          },
          'optional': null,
        }),
      ),
    );
    final sig = leafKey.sign(payload, 256);
    final leafPem = _pem('CERTIFICATE', leaf);
    final body = base64.encode(
      utf8.encode(
        jsonEncode({
          'apiVersion': '0.0.1',
          'kind': 'hashedrekord',
          'spec': {
            'data': {
              'hash': {
                'algorithm': 'sha256',
                'value': crypto.sha256.convert(payload).toString(),
              },
            },
            'signature': {
              'content': base64.encode(sig),
              'publicKey': {'content': base64.encode(utf8.encode(leafPem))},
            },
          },
        }),
      ),
    );
    final entry = {
      'body': body,
      'integratedTime': at.millisecondsSinceEpoch ~/ 1000,
      'logID': crypto.sha256.convert(_spki(_rekor)).toString(),
      'logIndex': 1,
    };
    final set = _rekor.sign(
      Uint8List.fromList(utf8.encode(jsonEncode(entry))),
      256,
    );
    final shown = Uint8List.fromList(sig);
    if (tamper) shown[shown.length - 1] ^= 0x01;
    return TomSecretsCosignSignature(
      payload: payload,
      signature: base64.encode(shown),
      certificate: leafPem,
      chain: fulcioPem,
      bundle: {'SignedEntryTimestamp': base64.encode(set), 'Payload': entry},
    );
  }

  Uint8List _certificate({
    required String subject,
    required String issuer,
    required _Key key,
    required _Key signer,
    required DateTime notBefore,
    required DateTime notAfter,
    bool ca = false,
    String? identity,
    String? oidcIssuer,
  }) {
    final extensions = <List<int>>[
      if (ca)
        _seq([
          _oid('2.5.29.19'),
          _tlv(0x01, [0xff]),
          _tlv(
            0x04,
            _seq([
              _tlv(0x01, [0xff]),
            ]),
          ),
        ]),
      if (identity != null)
        _seq([
          _oid('2.5.29.17'),
          _tlv(0x04, _seq([_tlv(0x86, utf8.encode(identity))])),
        ]),
      if (oidcIssuer != null)
        _seq([
          _oid('1.3.6.1.4.1.57264.1.8'),
          _tlv(0x04, _tlv(0x0c, utf8.encode(oidcIssuer))),
        ]),
    ];
    final algorithm = _seq([_oid('1.2.840.10045.4.3.3')]);
    final tbs = _seq([
      _tlv(0xa0, _tlv(0x02, [0x02])),
      _tlv(0x02, _int(BigInt.from(notBefore.millisecondsSinceEpoch))),
      algorithm,
      _name(issuer),
      _seq([_time(notBefore), _time(notAfter)]),
      _name(subject),
      _spki(key),
      _tlv(0xa3, _seq(extensions)),
    ]);
    final signature = signer.sign(Uint8List.fromList(tbs), 384);
    return Uint8List.fromList(
      _seq([
        tbs,
        algorithm,
        _tlv(0x03, [0, ...signature]),
      ]),
    );
  }
}

/// An EC key pair derived from a label.
final class _Key {
  _Key(this.params, this.d);

  static _Key derive(String curve, String label) {
    final params = ECDomainParameters(curve);
    final seed = crypto.sha512.convert(utf8.encode(label)).bytes;
    final d =
        seed.fold(BigInt.zero, (a, b) => (a << 8) | BigInt.from(b)) %
            (params.n - BigInt.one) +
        BigInt.one;
    return _Key(params, d);
  }

  final ECDomainParameters params;
  final BigInt d;

  Uint8List get point => (params.G * d)!.getEncoded(false);

  /// A DER `Ecdsa-Sig-Value` over [message] hashed with SHA-[sha].
  Uint8List sign(Uint8List message, int sha) {
    final digest = sha == 384 ? SHA384Digest() : SHA256Digest();
    final signer = ECDSASigner(
      digest,
      HMac(sha == 384 ? SHA384Digest() : SHA256Digest(), 128),
    )..init(true, PrivateKeyParameter(ECPrivateKey(d, params)));
    final s = signer.generateSignature(message) as ECSignature;
    return Uint8List.fromList(
      _seq([_tlv(0x02, _int(s.r)), _tlv(0x02, _int(s.s))]),
    );
  }
}

// ── DER ──────────────────────────────────────────────────────────────────

List<int> _tlv(int tag, List<int> value) {
  final n = value.length;
  final len = n < 0x80
      ? [n]
      : n < 0x100
      ? [0x81, n]
      : n < 0x10000
      ? [0x82, n >> 8, n & 0xff]
      : [0x83, n >> 16, (n >> 8) & 0xff, n & 0xff];
  return [tag, ...len, ...value];
}

List<int> _seq(List<List<int>> parts) =>
    _tlv(0x30, [for (final p in parts) ...p]);

List<int> _int(BigInt v) {
  var hex = v.toRadixString(16);
  if (hex.length.isOdd) hex = '0$hex';
  final bytes = [
    for (var i = 0; i < hex.length; i += 2)
      int.parse(hex.substring(i, i + 2), radix: 16),
  ];
  return bytes.first & 0x80 != 0 ? [0, ...bytes] : bytes;
}

List<int> _oid(String oid) {
  final parts = oid.split('.').map(int.parse).toList();
  final out = <int>[parts[0] * 40 + parts[1]];
  for (final p in parts.skip(2)) {
    final chunk = <int>[p & 0x7f];
    var v = p >> 7;
    while (v > 0) {
      chunk.insert(0, (v & 0x7f) | 0x80);
      v >>= 7;
    }
    out.addAll(chunk);
  }
  return _tlv(0x06, out);
}

List<int> _time(DateTime t) {
  String two(int n) => n.toString().padLeft(2, '0');
  final u = t.toUtc();
  if (u.year >= 2050) {
    return _tlv(
      0x18,
      ascii.encode(
        '${u.year}${two(u.month)}${two(u.day)}${two(u.hour)}${two(u.minute)}${two(u.second)}Z',
      ),
    );
  }
  return _tlv(
    0x17,
    ascii.encode(
      '${two(u.year % 100)}${two(u.month)}${two(u.day)}${two(u.hour)}${two(u.minute)}${two(u.second)}Z',
    ),
  );
}

List<int> _name(String cn) => _seq([
  if (cn.isNotEmpty)
    _tlv(0x31, _seq([_oid('2.5.4.3'), _tlv(0x0c, utf8.encode(cn))])),
]);

Uint8List _spki(_Key key) => Uint8List.fromList(
  _seq([
    _seq([
      _oid('1.2.840.10045.2.1'),
      _oid(
        key.params.domainName == 'secp384r1'
            ? '1.3.132.0.34'
            : '1.2.840.10045.3.1.7',
      ),
    ]),
    _tlv(0x03, [0, ...key.point]),
  ]),
);

String _pem(String label, List<int> der) {
  final b64 = base64.encode(der);
  final lines = [
    for (var i = 0; i < b64.length; i += 64)
      b64.substring(i, i + 64 > b64.length ? b64.length : i + 64),
  ];
  return '-----BEGIN $label-----\n${lines.join('\n')}\n-----END $label-----\n';
}
