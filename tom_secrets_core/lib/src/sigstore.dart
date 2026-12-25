// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Sigstore image signatures, verified offline (protocol.md 6.29,
/// 6.31, 7.3): a cosign signature of an image (its simple-signing payload,
/// the signature, the Fulcio certificate chain and the Rekor bundle, as the
/// `sha256-<hex>.sig` artifact's layer annotations hold them) checked
/// against a trust root (Fulcio's root certificates, Rekor's public keys):
///
/// - the certificate chain up to a root of the trust root;
/// - the signature over the payload with the leaf certificate's key, and
///   the payload naming the image's digest;
/// - the Rekor entry's signed entry timestamp with a Rekor key, the entry
///   (a `hashedrekord`) binding this signature, payload and certificate,
///   and the certificate valid at the entry's integrated time.
///
/// Answers the signer: the certificate's identity (its first URI or e-mail
/// subject alternative name) and its OIDC issuer (Fulcio's extension
/// `1.3.6.1.4.1.57264.1.8`, else `.1.1`). ECDSA over P-256 and P-384
/// (pointycastle); the certificates read by a small DER reader.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:pointycastle/export.dart';

/// Why a Sigstore signature does not hold.
final class TomSecretsSigstoreException implements Exception {
  /// Refused for [reason] (`format`, `chain`, `signature`, `digest`,
  /// `rekor`, `entry`, `validity`, `trust_root`).
  const TomSecretsSigstoreException(this.reason, this.message);

  /// The reason.
  final String reason;

  /// In words.
  final String message;

  @override
  String toString() => 'sigstore refused ($reason): $message';
}

/// **[D]** The trust root: Fulcio's certificates and Rekor's public keys,
/// each usable within its validity window, as a node service is configured
/// with them (`TSM_SIGSTORE_TRUST_ROOT`): either `{fulcio: [PEM], rekor:
/// [PEM]}`, or Sigstore's own `trusted_root.json` (media type
/// `application/vnd.dev.sigstore.trustedroot+json`), whose certificate
/// authorities and transparency logs are read with their `validFor`
/// windows; keys of another kind than ECDSA (a log's Ed25519 key) are left
/// out.
final class TomSecretsSigstoreTrustRoot {
  /// The roots [fulcio] (certificates) and [rekor] (public keys), PEM,
  /// valid at any time.
  TomSecretsSigstoreTrustRoot({
    required List<String> fulcio,
    required List<String> rekor,
  }) : this._(
         [
           for (final p in fulcio)
             for (final d in _pemBlocks(p)) (der: d, from: null, until: null),
         ],
         [
           for (final p in rekor)
             for (final d in _pemBlocks(p)) (der: d, from: null, until: null),
         ],
       );

  TomSecretsSigstoreTrustRoot._(this._fulcio, this._rekor) {
    if (_fulcio.isEmpty || _rekor.isEmpty) {
      throw const TomSecretsSigstoreException(
        'trust_root',
        'a trust root names Fulcio certificates and Rekor keys',
      );
    }
  }

  /// From its JSON: `{fulcio: [PEM], rekor: [PEM]}` or Sigstore's
  /// `trusted_root.json`.
  factory TomSecretsSigstoreTrustRoot.fromJson(Map<String, Object?> json) {
    if (json.containsKey('certificateAuthorities') ||
        json.containsKey('tlogs')) {
      return TomSecretsSigstoreTrustRoot._sigstore(json);
    }
    return TomSecretsSigstoreTrustRoot(
      fulcio: [for (final p in json['fulcio'] as List? ?? const []) '$p'],
      rekor: [for (final p in json['rekor'] as List? ?? const []) '$p'],
    );
  }

  factory TomSecretsSigstoreTrustRoot._sigstore(Map<String, Object?> json) {
    DateTime? time(Object? v) => v is String ? DateTime.parse(v).toUtc() : null;
    Uint8List raw(Object? v) {
      if (v is! String) {
        throw const TomSecretsSigstoreException(
          'trust_root',
          'a trusted root entry has no rawBytes',
        );
      }
      return base64.decode(v);
    }

    final fulcio = <_Anchor>[];
    for (final ca
        in (json['certificateAuthorities'] as List? ?? const []).cast<Map>()) {
      final window = ca['validFor'] as Map? ?? const {};
      for (final c
          in ((ca['certChain'] as Map?)?['certificates'] as List? ?? const [])
              .cast<Map>()) {
        fulcio.add((
          der: raw(c['rawBytes']),
          from: time(window['start']),
          until: time(window['end']),
        ));
      }
    }
    final rekor = <_Anchor>[];
    for (final log in (json['tlogs'] as List? ?? const []).cast<Map>()) {
      final key = log['publicKey'] as Map? ?? const {};
      final details = '${key['keyDetails'] ?? ''}';
      if (!details.contains('ECDSA')) continue;
      final window = key['validFor'] as Map? ?? const {};
      rekor.add((
        der: raw(key['rawBytes']),
        from: time(window['start']),
        until: time(window['end']),
      ));
    }
    return TomSecretsSigstoreTrustRoot._(fulcio, rekor);
  }

  final List<_Anchor> _fulcio;
  final List<_Anchor> _rekor;

  List<_Anchor> _fulcioAt(DateTime t) => [
    for (final a in _fulcio)
      if (_validAt(a, t)) a,
  ];

  List<_Anchor> _rekorAt(DateTime t) => [
    for (final a in _rekor)
      if (_validAt(a, t)) a,
  ];
}

/// A certificate or key of the trust root and its validity window.
typedef _Anchor = ({Uint8List der, DateTime? from, DateTime? until});

bool _validAt(_Anchor a, DateTime t) =>
    (a.from == null || !t.isBefore(a.from!)) &&
    (a.until == null || !t.isAfter(a.until!));

/// **[D]** A cosign signature of an image, as its `.sig` artifact holds it.
final class TomSecretsCosignSignature {
  /// The signature of [payload] ([signature], DER, base64 in the artifact),
  /// [certificate] and [chain] (PEM) and the Rekor [bundle] (JSON).
  const TomSecretsCosignSignature({
    required this.payload,
    required this.signature,
    required this.certificate,
    this.chain = '',
    required this.bundle,
  });

  /// The simple-signing payload (JSON bytes).
  final Uint8List payload;

  /// The signature (base64, as the annotation holds it).
  final String signature;

  /// The leaf certificate (PEM).
  final String certificate;

  /// Its chain up to the root (PEM), or empty.
  final String chain;

  /// The Rekor bundle: `{SignedEntryTimestamp, Payload {body,
  /// integratedTime, logIndex, logID}}`.
  final Map<String, Object?> bundle;
}

/// **[D]** What a verified signature says.
typedef TomSecretsSigstoreSigner = ({
  String identity,
  String issuer,
  String digest,
  DateTime integratedTime,
});

/// **[D]** Verifies [signature] of the image [digest] (`sha256:<hex>`)
/// against [root]; answers its signer. Throws
/// [TomSecretsSigstoreException].
TomSecretsSigstoreSigner tomSecretsVerifyCosign(
  TomSecretsCosignSignature signature, {
  required String digest,
  required TomSecretsSigstoreTrustRoot root,
}) {
  final leafDer = _single(signature.certificate);
  final leaf = _Cert.parse(leafDer);
  final chain = [
    leaf,
    for (final d in _pemBlocks(signature.chain)) _Cert.parse(d),
  ];
  // The entry first: its time is when the certificate must have been
  // valid (Fulcio's certificates live ten minutes).
  final rekor = signature.bundle['Payload'];
  final set = signature.bundle['SignedEntryTimestamp'];
  if (rekor is! Map || set is! String) {
    throw const TomSecretsSigstoreException('rekor', 'no Rekor bundle');
  }
  final body = rekor['body'];
  final integrated = rekor['integratedTime'];
  final logIndex = rekor['logIndex'];
  final logId = rekor['logID'];
  if (body is! String ||
      integrated is! int ||
      logIndex is! int ||
      logId is! String) {
    throw const TomSecretsSigstoreException('rekor', 'a malformed bundle');
  }
  // The canonical JSON Rekor signs: keys sorted, no spaces.
  final signed = utf8.encode(
    jsonEncode({
      'body': body,
      'integratedTime': integrated,
      'logID': logId,
      'logIndex': logIndex,
    }),
  );
  final setBytes = _b64(set, 'the signed entry timestamp');
  final at = DateTime.fromMillisecondsSinceEpoch(
    integrated * 1000,
    isUtc: true,
  );
  // A key counts within its window (a rotated log key signs nothing after
  // its end).
  if (!root
      ._rekorAt(at)
      .any((k) => _verifyEcdsa(_SpkiKey.parse(k.der), signed, setBytes))) {
    throw const TomSecretsSigstoreException(
      'rekor',
      'no Rekor key of the trust root signed the entry',
    );
  }
  // The entry binds this signature, payload and certificate.
  final sigBytes = _b64(signature.signature, 'the signature');
  final Map entry;
  try {
    entry = jsonDecode(utf8.decode(base64.decode(body))) as Map;
  } on Object {
    throw const TomSecretsSigstoreException('entry', 'the entry is no JSON');
  }
  final spec = entry['spec'];
  if (entry['kind'] != 'hashedrekord' || spec is! Map) {
    throw const TomSecretsSigstoreException('entry', 'no hashedrekord entry');
  }
  final hash = (spec['data'] as Map?)?['hash'] as Map?;
  final sig = spec['signature'] as Map?;
  final entryCert = (sig?['publicKey'] as Map?)?['content'];
  final payloadHash = crypto.sha256.convert(signature.payload).toString();
  if (hash?['algorithm'] != 'sha256' ||
      hash?['value'] != payloadHash ||
      sig?['content'] is! String ||
      !_same(_b64(sig!['content']! as String, 'the entry'), sigBytes) ||
      entryCert is! String ||
      !_same(_single(utf8.decode(_b64(entryCert, 'the entry'))), leafDer)) {
    throw const TomSecretsSigstoreException(
      'entry',
      'the Rekor entry is not this signature',
    );
  }
  // The chain, valid at the entry's time, up to a root of the trust root.
  for (final c in chain) {
    if (at.isBefore(c.notBefore) || at.isAfter(c.notAfter)) {
      throw const TomSecretsSigstoreException(
        'validity',
        'a certificate was not valid at the entry\'s time',
      );
    }
  }
  final anchors = root._fulcioAt(at);
  for (var i = 0; i < chain.length; i++) {
    final c = chain[i];
    final parents = i + 1 < chain.length
        ? [chain[i + 1]]
        : [for (final r in anchors) _Cert.parse(r.der)];
    final anchored =
        i + 1 >= chain.length && anchors.any((r) => _same(r.der, c.der));
    if (anchored) break;
    if (!parents.any(
      (p) => _verifyEcdsa(p.key, c.tbs, c.signature, sha: c.sha),
    )) {
      throw const TomSecretsSigstoreException(
        'chain',
        'the certificate chain does not reach the trust root',
      );
    }
  }
  // The signature over the payload, which names the image.
  if (!_verifyEcdsa(leaf.key, signature.payload, sigBytes)) {
    throw const TomSecretsSigstoreException(
      'signature',
      'the signature does not hold over the payload',
    );
  }
  final Object? named;
  try {
    named =
        (((jsonDecode(utf8.decode(signature.payload)) as Map)['critical']
                as Map?)?['image']
            as Map?)?['docker-manifest-digest'];
  } on Object {
    throw const TomSecretsSigstoreException('format', 'the payload is no JSON');
  }
  if (named != digest) {
    throw TomSecretsSigstoreException(
      'digest',
      'the signature is for ${named ?? 'no image'}, not $digest',
    );
  }
  final identity = leaf.identity;
  final issuer = leaf.issuer;
  if (identity == null || issuer == null) {
    throw const TomSecretsSigstoreException(
      'format',
      'the certificate names no identity or issuer',
    );
  }
  return (
    identity: identity,
    issuer: issuer,
    digest: digest,
    integratedTime: at,
  );
}

// ── DER, certificates and keys ───────────────────────────────────────────

Uint8List _b64(String text, String what) {
  try {
    return base64.decode(text.trim());
  } on FormatException {
    throw TomSecretsSigstoreException('format', '$what is no base64');
  }
}

bool _same(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

List<Uint8List> _pemBlocks(String pem) => [
  for (final m in RegExp(
    r'-----BEGIN [A-Z ]+-----([\s\S]*?)-----END [A-Z ]+-----',
  ).allMatches(pem))
    base64.decode(m.group(1)!.replaceAll(RegExp(r'\s'), '')),
];

Uint8List _single(String pem) {
  final blocks = _pemBlocks(pem);
  if (blocks.isEmpty) {
    throw const TomSecretsSigstoreException('format', 'no PEM certificate');
  }
  return blocks.first;
}

/// A DER element: its [tag], where it starts, where its content starts
/// and where it ends.
final class _Der {
  _Der(this.bytes, this.tag, this.start, this.content, this.end);

  final Uint8List bytes;
  final int tag;
  final int start;
  final int content;
  final int end;

  static _Der at(Uint8List b, int i) {
    if (i + 2 > b.length) {
      throw const TomSecretsSigstoreException('format', 'truncated DER');
    }
    final tag = b[i];
    var len = b[i + 1];
    var at = i + 2;
    if (len & 0x80 != 0) {
      final n = len & 0x7f;
      if (n == 0 || n > 4 || at + n > b.length) {
        throw const TomSecretsSigstoreException('format', 'a DER length');
      }
      len = 0;
      for (var k = 0; k < n; k++) {
        len = (len << 8) | b[at + k];
      }
      at += n;
    }
    if (at + len > b.length) {
      throw const TomSecretsSigstoreException('format', 'truncated DER');
    }
    return _Der(b, tag, i, at, at + len);
  }

  List<_Der> get children {
    final out = <_Der>[];
    var i = content;
    while (i < end) {
      final c = _Der.at(bytes, i);
      out.add(c);
      i = c.end;
    }
    return out;
  }

  Uint8List get value => Uint8List.sublistView(bytes, content, end);
  Uint8List get whole => Uint8List.sublistView(bytes, start, end);

  String get oid {
    final v = value;
    final parts = <int>[v[0] ~/ 40, v[0] % 40];
    var n = 0;
    for (var i = 1; i < v.length; i++) {
      n = (n << 7) | (v[i] & 0x7f);
      if (v[i] & 0x80 == 0) {
        parts.add(n);
        n = 0;
      }
    }
    return parts.join('.');
  }

  DateTime get time {
    final s = ascii.decode(value);
    final full = tag == 0x18
        ? s
        : '${int.parse(s.substring(0, 2)) < 50 ? '20' : '19'}$s';
    return DateTime.utc(
      int.parse(full.substring(0, 4)),
      int.parse(full.substring(4, 6)),
      int.parse(full.substring(6, 8)),
      int.parse(full.substring(8, 10)),
      int.parse(full.substring(10, 12)),
      int.parse(full.substring(12, 14)),
    );
  }
}

/// An EC public key of a SubjectPublicKeyInfo.
final class _SpkiKey {
  _SpkiKey(this.point, this.curve);

  final Uint8List point;
  final String curve;

  static _SpkiKey parse(Uint8List der) => fromElement(_Der.at(der, 0));

  static _SpkiKey fromElement(_Der spki) {
    final parts = spki.children;
    final alg = parts[0].children;
    if (alg.length < 2 || alg[0].oid != '1.2.840.10045.2.1') {
      throw const TomSecretsSigstoreException('format', 'no EC public key');
    }
    final curve = switch (alg[1].oid) {
      '1.2.840.10045.3.1.7' => 'secp256r1',
      '1.3.132.0.34' => 'secp384r1',
      final other => throw TomSecretsSigstoreException(
        'format',
        'curve $other',
      ),
    };
    return _SpkiKey(Uint8List.sublistView(parts[1].value, 1), curve);
  }
}

/// A certificate, read as far as the checks need it.
final class _Cert {
  _Cert(
    this.der,
    this.tbs,
    this.signature,
    this.sha,
    this.key,
    this.notBefore,
    this.notAfter,
    this.identity,
    this.issuer,
  );

  final Uint8List der;
  final Uint8List tbs;
  final Uint8List signature;
  final int sha;
  final _SpkiKey key;
  final DateTime notBefore;
  final DateTime notAfter;
  final String? identity;
  final String? issuer;

  static _Cert parse(Uint8List der) {
    try {
      final cert = _Der.at(der, 0);
      final top = cert.children;
      final tbs = top[0];
      final sha = switch (top[1].children.first.oid) {
        '1.2.840.10045.4.3.2' => 256,
        '1.2.840.10045.4.3.3' => 384,
        final other => throw TomSecretsSigstoreException(
          'format',
          'signature algorithm $other',
        ),
      };
      final fields = tbs.children;
      var i = fields.first.tag == 0xa0 ? 1 : 0;
      i += 2; // serial, signature algorithm
      i += 1; // issuer
      final validity = fields[i++].children;
      i += 1; // subject
      final key = _SpkiKey.fromElement(fields[i++]);
      String? identity;
      String? issuerV1;
      String? issuerV2;
      for (final f in fields.skip(i)) {
        if (f.tag != 0xa3) continue;
        for (final ext in f.children.first.children) {
          final parts = ext.children;
          final value = parts.last.value;
          switch (parts.first.oid) {
            case '2.5.29.17':
              for (final name in _Der.at(value, 0).children) {
                if ((name.tag == 0x86 || name.tag == 0x81) &&
                    identity == null) {
                  identity = utf8.decode(name.value);
                }
              }
            case '1.3.6.1.4.1.57264.1.8':
              issuerV2 = utf8.decode(_Der.at(value, 0).value);
            case '1.3.6.1.4.1.57264.1.1':
              issuerV1 = utf8.decode(value);
          }
        }
      }
      return _Cert(
        Uint8List.fromList(der),
        Uint8List.fromList(tbs.whole),
        Uint8List.fromList(Uint8List.sublistView(top[2].value, 1)),
        sha,
        key,
        validity[0].time,
        validity[1].time,
        identity,
        issuerV2 ?? issuerV1,
      );
    } on TomSecretsSigstoreException {
      rethrow;
    } on Object {
      throw const TomSecretsSigstoreException(
        'format',
        'a malformed certificate',
      );
    }
  }
}

/// Whether [signature] (DER `Ecdsa-Sig-Value`) holds over [message] with
/// [key], hashed with SHA-[sha].
bool _verifyEcdsa(
  _SpkiKey key,
  Uint8List message,
  Uint8List signature, {
  int sha = 256,
}) {
  try {
    final params = ECDomainParameters(key.curve);
    final q = params.curve.decodePoint(key.point);
    final rs = _Der.at(signature, 0).children;
    BigInt big(Uint8List v) =>
        v.fold(BigInt.zero, (a, b) => (a << 8) | BigInt.from(b));
    final signer = ECDSASigner(sha == 384 ? SHA384Digest() : SHA256Digest())
      ..init(false, PublicKeyParameter(ECPublicKey(q, params)));
    return signer.verifySignature(
      message,
      ECSignature(big(rs[0].value), big(rs[1].value)),
    );
  } on Object {
    return false;
  }
}
