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
/// `1.3.6.1.4.1.57264.1.8`, else `.1.1`). The certificates, the chain
/// (`TomX509Chain`) and ECDSA over P-256 and P-384 (`TomEcdsa`) are
/// tom_crypto's; this keeps what is Sigstore's: the trust root's windows,
/// Fulcio's extensions and the Rekor entry.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:tom_crypto/tom_crypto.dart';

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
             for (final d in tomPemBlocks(p)) (der: d, from: null, until: null),
         ],
         [
           for (final p in rekor)
             for (final d in tomPemBlocks(p, label: 'PUBLIC KEY'))
               (der: d, from: null, until: null),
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
  final leaf = _certificate(leafDer);
  final intermediates = [
    for (final d in tomPemBlocks(signature.chain)) _certificate(d),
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
      .any((k) => _rekorKeyVerifies(k.der, signed, setBytes))) {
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
  // The chain, every certificate valid at the entry's time, up to a Fulcio
  // certificate of the trust root within its window.
  try {
    TomX509Chain.verify(
      leaf: leaf,
      intermediates: intermediates,
      trusted: [for (final r in root._fulcioAt(at)) _certificate(r.der)],
      at: at,
    );
  } on TomX509Exception catch (e) {
    throw TomSecretsSigstoreException(
      e.key == TomX509Exception.notValidAt ? 'validity' : 'chain',
      e.key == TomX509Exception.notValidAt
          ? 'a certificate was not valid at the entry\'s time'
          : 'the certificate chain does not reach the trust root',
    );
  }
  // The signature over the payload, which names the image.
  final leafKey = leaf.publicKey.ecPublicKey;
  if (leafKey == null ||
      !TomEcdsa.verifyDer(leafKey, signature.payload, sigBytes)) {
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
  final identity = _identityOf(leaf);
  final issuer = _oidcIssuerOf(leaf);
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

// ── Certificates and keys (tom_crypto) ───────────────────────────────────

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

Uint8List _single(String pem) {
  final blocks = tomPemBlocks(pem);
  if (blocks.isEmpty) {
    throw const TomSecretsSigstoreException('format', 'no PEM certificate');
  }
  return blocks.first;
}

TomX509Certificate _certificate(Uint8List der) {
  try {
    return TomX509Certificate.fromDer(der);
  } on TomX509Exception catch (e) {
    throw TomSecretsSigstoreException('format', e.defaultUserMessage);
  }
}

/// [c]'s identity: its first URI or e-mail subject alternative name.
String? _identityOf(TomX509Certificate c) {
  try {
    for (final name in c.subjectAltNames) {
      if (name.kind == TomX509NameKind.uri ||
          name.kind == TomX509NameKind.email) {
        return name.value;
      }
    }
    return null;
  } on Object {
    throw const TomSecretsSigstoreException(
      'format',
      'a malformed subject alternative name',
    );
  }
}

/// Fulcio's OIDC issuer extension of [c]: `1.3.6.1.4.1.57264.1.8` (a DER
/// UTF8String), else the older `.1.1` (the raw text).
String? _oidcIssuerOf(TomX509Certificate c) {
  try {
    if (c.extension('1.3.6.1.4.1.57264.1.8') case final v2?) {
      return TomDerElement.readAll(v2.value).string;
    }
    final v1 = c.extension('1.3.6.1.4.1.57264.1.1');
    return v1 == null ? null : utf8.decode(v1.value);
  } on Object {
    throw const TomSecretsSigstoreException(
      'format',
      'a malformed Fulcio issuer extension',
    );
  }
}

/// Whether a Rekor key ([der], a SubjectPublicKeyInfo) signed [message].
bool _rekorKeyVerifies(Uint8List der, Uint8List message, Uint8List sig) {
  try {
    final key = TomSubjectPublicKeyInfo.fromDer(der).ecPublicKey;
    return key != null && TomEcdsa.verifyDer(key, message, sig);
  } on Object {
    return false;
  }
}
