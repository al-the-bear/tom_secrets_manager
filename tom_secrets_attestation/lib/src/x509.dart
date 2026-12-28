// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A small DER reader, X.509 certificates read as far as a chain check needs
/// them, ECDSA over P-256 and P-384 and RSASSA-PSS (pointycastle): shared by
/// the Sigstore signatures (`sigstore.dart`), the Nitro attestation documents
/// (`nitro_attestation.dart`) and the confidential VMs' evidence
/// (`confidential_attestation.dart`: AMD's chain is RSA-PSS). Internal to the package; a malformed input
/// throws [FormatException], which each caller turns into its own error.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

/// One DER element of [bytes]: its [tag], where it starts, where its
/// content starts and where it ends.
final class TomSecretsDer {
  TomSecretsDer._(this.bytes, this.tag, this.start, this.content, this.end);

  /// The whole input.
  final Uint8List bytes;

  /// The tag byte.
  final int tag;

  /// The element's first byte.
  final int start;

  /// Its content's first byte.
  final int content;

  /// The byte after it.
  final int end;

  /// The element at [i] of [b]. Throws [FormatException] when it is cut
  /// short or its length is not one DER allows here.
  static TomSecretsDer at(Uint8List b, int i) {
    if (i + 2 > b.length) throw const FormatException('truncated DER');
    final tag = b[i];
    var len = b[i + 1];
    var at = i + 2;
    if (len & 0x80 != 0) {
      final n = len & 0x7f;
      if (n == 0 || n > 4 || at + n > b.length) {
        throw const FormatException('a DER length');
      }
      len = 0;
      for (var k = 0; k < n; k++) {
        len = (len << 8) | b[at + k];
      }
      at += n;
    }
    if (at + len > b.length) throw const FormatException('truncated DER');
    return TomSecretsDer._(b, tag, i, at, at + len);
  }

  /// The elements inside a constructed one.
  List<TomSecretsDer> get children {
    final out = <TomSecretsDer>[];
    var i = content;
    while (i < end) {
      final c = TomSecretsDer.at(bytes, i);
      out.add(c);
      i = c.end;
    }
    return out;
  }

  /// Its content.
  Uint8List get value => Uint8List.sublistView(bytes, content, end);

  /// The element with its tag and length.
  Uint8List get whole => Uint8List.sublistView(bytes, start, end);

  /// An OBJECT IDENTIFIER's dotted form.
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

  /// A UTCTime or GeneralizedTime.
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

/// An EC public key of a SubjectPublicKeyInfo: its uncompressed [point]
/// and its [curve] (`secp256r1`, `secp384r1`).
final class TomSecretsEcPublicKey {
  /// The key.
  TomSecretsEcPublicKey(this.point, this.curve);

  /// The point.
  final Uint8List point;

  /// The curve's name.
  final String curve;

  /// The key of a SubjectPublicKeyInfo's DER.
  static TomSecretsEcPublicKey parse(Uint8List der) =>
      fromElement(TomSecretsDer.at(der, 0));

  /// The key of a SubjectPublicKeyInfo element.
  static TomSecretsEcPublicKey fromElement(TomSecretsDer spki) {
    final parts = spki.children;
    final alg = parts[0].children;
    if (alg.length < 2 || alg[0].oid != '1.2.840.10045.2.1') {
      throw const FormatException('no EC public key');
    }
    final curve = switch (alg[1].oid) {
      '1.2.840.10045.3.1.7' => 'secp256r1',
      '1.3.132.0.34' => 'secp384r1',
      final other => throw FormatException('curve $other'),
    };
    return TomSecretsEcPublicKey(
      Uint8List.sublistView(parts[1].value, 1),
      curve,
    );
  }
}

/// An RSA public key: its [modulus] and [exponent].
typedef TomSecretsRsaPublicKey = ({BigInt modulus, BigInt exponent});

/// A certificate, read as far as a chain check needs it: its [serial], the
/// signed part ([tbs]), its [signature] (DER `Ecdsa-Sig-Value`, or RSASSA-PSS's octets
/// when [pssSalt] is set) with SHA-[sha], the subject's key ([ecKey] or
/// [rsaKey]), the validity, and the extensions by OID (their `extnValue`
/// content).
final class TomSecretsCertificate {
  TomSecretsCertificate._(
    this.der,
    this.serial,
    this.tbs,
    this.signature,
    this.sha,
    this.ecKey,
    this.rsaKey,
    this.pssSalt,
    this.notBefore,
    this.notAfter,
    this.extensions,
  );

  /// The certificate's DER.
  final Uint8List der;

  /// Its serial number, as a revocation list names it.
  final BigInt serial;

  /// Its TBSCertificate.
  final Uint8List tbs;

  /// The issuer's signature over [tbs].
  final Uint8List signature;

  /// The signature's hash: 256 or 384.
  final int sha;

  /// The subject's EC public key, or null for an RSA one.
  final TomSecretsEcPublicKey? ecKey;

  /// The subject's RSA public key, or null for an EC one.
  final TomSecretsRsaPublicKey? rsaKey;

  /// The salt length of an RSASSA-PSS signature, or null for ECDSA.
  final int? pssSalt;

  /// The subject's EC public key. Throws [StateError] for an RSA key.
  TomSecretsEcPublicKey get key =>
      ecKey ?? (throw StateError('an RSA key, not an EC key'));

  /// Valid from.
  final DateTime notBefore;

  /// Valid until.
  final DateTime notAfter;

  /// The extensions: OID → the content of `extnValue`.
  final Map<String, Uint8List> extensions;

  /// Whether it is valid at [t].
  bool validAt(DateTime t) => !t.isBefore(notBefore) && !t.isAfter(notAfter);

  /// Whether [issuer]'s key signed it.
  bool signedBy(TomSecretsCertificate issuer) =>
      _signedWith(issuer, tbs, signature, sha: sha, pssSalt: pssSalt);

  /// The certificate of [der]. Throws [FormatException] for one that is not
  /// signed with ECDSA or RSASSA-PSS, or whose key is neither EC nor RSA.
  static TomSecretsCertificate parse(Uint8List der) {
    try {
      final cert = TomSecretsDer.at(der, 0);
      final top = cert.children;
      final tbs = top[0];
      final (:sha, :pssSalt) = _signatureAlgorithm(top[1]);
      final fields = tbs.children;
      var i = fields.first.tag == 0xa0 ? 1 : 0;
      final serial = _big(fields[i].value);
      i += 2; // serial, signature algorithm
      i += 1; // issuer
      final validity = fields[i++].children;
      i += 1; // subject
      final spki = fields[i++];
      final keyAlg = spki.children[0].children[0].oid;
      final ecKey = keyAlg == '1.2.840.113549.1.1.1'
          ? null
          : TomSecretsEcPublicKey.fromElement(spki);
      final rsaKey = ecKey == null ? _rsaKey(spki) : null;
      final extensions = <String, Uint8List>{};
      for (final f in fields.skip(i)) {
        if (f.tag != 0xa3) continue;
        for (final ext in f.children.first.children) {
          final parts = ext.children;
          extensions[parts.first.oid] = Uint8List.fromList(parts.last.value);
        }
      }
      return TomSecretsCertificate._(
        Uint8List.fromList(der),
        serial,
        Uint8List.fromList(tbs.whole),
        Uint8List.fromList(Uint8List.sublistView(top[2].value, 1)),
        sha,
        ecKey,
        rsaKey,
        pssSalt,
        validity[0].time,
        validity[1].time,
        extensions,
      );
    } on FormatException {
      rethrow;
    } on Object {
      throw const FormatException('a malformed certificate');
    }
  }
}

/// A certificate revocation list (RFC 5280 § 5), read as far as a
/// revocation check needs it: the signed part, the issuer's signature, when
/// it was issued and when the next one is due, and the serial numbers it
/// revokes.
final class TomSecretsCrl {
  TomSecretsCrl._(
    this.der,
    this.tbs,
    this.signature,
    this.sha,
    this.pssSalt,
    this.thisUpdate,
    this.nextUpdate,
    this.revoked,
  );

  /// The list's DER.
  final Uint8List der;

  /// Its TBSCertList.
  final Uint8List tbs;

  /// The issuer's signature over [tbs].
  final Uint8List signature;

  /// The signature's hash.
  final int sha;

  /// The salt of an RSASSA-PSS signature, or null for ECDSA.
  final int? pssSalt;

  /// When it was issued.
  final DateTime thisUpdate;

  /// When the next one is due, or null when it names no date.
  final DateTime? nextUpdate;

  /// The serial numbers it revokes.
  final Set<BigInt> revoked;

  /// Whether [issuer]'s key signed it.
  bool signedBy(TomSecretsCertificate issuer) =>
      _signedWith(issuer, tbs, signature, sha: sha, pssSalt: pssSalt);

  /// Whether it is current at [t]: issued, and its next one not due yet.
  bool currentAt(DateTime t) =>
      !t.isBefore(thisUpdate) &&
      (nextUpdate == null || !t.isAfter(nextUpdate!));

  /// Whether it revokes [certificate].
  bool revokes(TomSecretsCertificate certificate) =>
      revoked.contains(certificate.serial);

  /// The list of [der]. Throws [FormatException] for one that is not signed
  /// with ECDSA or RSASSA-PSS.
  static TomSecretsCrl parse(Uint8List der) {
    try {
      final top = TomSecretsDer.at(der, 0).children;
      final tbs = top[0];
      final (:sha, :pssSalt) = _signatureAlgorithm(top[1]);
      final fields = tbs.children;
      var i = fields.first.tag == 0x02 ? 1 : 0; // version
      i += 2; // signature algorithm, issuer
      final thisUpdate = fields[i++].time;
      DateTime? nextUpdate;
      if (i < fields.length &&
          (fields[i].tag == 0x17 || fields[i].tag == 0x18)) {
        nextUpdate = fields[i++].time;
      }
      final revoked = <BigInt>{};
      if (i < fields.length && fields[i].tag == 0x30) {
        for (final entry in fields[i].children) {
          revoked.add(_big(entry.children.first.value));
        }
      }
      return TomSecretsCrl._(
        Uint8List.fromList(der),
        Uint8List.fromList(tbs.whole),
        Uint8List.fromList(Uint8List.sublistView(top[2].value, 1)),
        sha,
        pssSalt,
        thisUpdate,
        nextUpdate,
        revoked,
      );
    } on FormatException {
      rethrow;
    } on Object {
      throw const FormatException('a malformed revocation list');
    }
  }
}

/// The hash (and, for RSASSA-PSS, the salt) of a signature algorithm
/// element: ECDSA with SHA-256 or SHA-384, or RSASSA-PSS.
({int sha, int? pssSalt}) _signatureAlgorithm(TomSecretsDer algorithm) {
  final alg = algorithm.children;
  return switch (alg.first.oid) {
    '1.2.840.10045.4.3.2' => (sha: 256, pssSalt: null),
    '1.2.840.10045.4.3.3' => (sha: 384, pssSalt: null),
    '1.2.840.113549.1.1.10' => () {
      final pss = _pssParameters(alg[1]);
      return (sha: pss.sha, pssSalt: pss.salt);
    }(),
    final other => throw FormatException('signature algorithm $other'),
  };
}

/// Whether [issuer]'s key made [signature] over [signed].
bool _signedWith(
  TomSecretsCertificate issuer,
  Uint8List signed,
  Uint8List signature, {
  required int sha,
  int? pssSalt,
}) {
  if (pssSalt == null) {
    final ec = issuer.ecKey;
    return ec != null && tomSecretsVerifyEcdsa(ec, signed, signature, sha: sha);
  }
  final rsa = issuer.rsaKey;
  return rsa != null &&
      tomSecretsVerifyRsaPss(rsa, signed, signature, sha: sha, salt: pssSalt);
}

/// The hash and salt of RSASSA-PSS-params (RFC 4055): SHA-1 and 20 by
/// default, SHA-256, SHA-384 or SHA-512 when named.
({int sha, int salt}) _pssParameters(TomSecretsDer params) {
  var sha = 1;
  var salt = 20;
  for (final p in params.children) {
    switch (p.tag) {
      case 0xa0:
        sha = switch (p.children.first.children.first.oid) {
          '2.16.840.1.101.3.4.2.1' => 256,
          '2.16.840.1.101.3.4.2.2' => 384,
          '2.16.840.1.101.3.4.2.3' => 512,
          final other => throw FormatException('PSS hash $other'),
        };
      case 0xa2:
        salt = _big(p.children.first.value).toInt();
    }
  }
  if (sha == 1) throw const FormatException('PSS with SHA-1');
  return (sha: sha, salt: salt);
}

/// The RSA key of a SubjectPublicKeyInfo element.
TomSecretsRsaPublicKey _rsaKey(TomSecretsDer spki) {
  final bits = spki.children[1].value;
  final seq = TomSecretsDer.at(Uint8List.sublistView(bits, 1), 0).children;
  return (modulus: _big(seq[0].value), exponent: _big(seq[1].value));
}

/// Whether the RSASSA-PSS [signature] holds over [message] with [key],
/// SHA-[sha] as the hash and MGF1's, with a salt of [salt] bytes.
bool tomSecretsVerifyRsaPss(
  TomSecretsRsaPublicKey key,
  Uint8List message,
  Uint8List signature, {
  int sha = 384,
  int salt = 48,
}) {
  try {
    Digest digest() => switch (sha) {
      256 => SHA256Digest(),
      384 => SHA384Digest(),
      _ => SHA512Digest(),
    };
    final signer = PSSSigner(RSAEngine(), digest(), digest())
      ..init(
        false,
        ParametersWithSaltConfiguration(
          PublicKeyParameter<RSAPublicKey>(
            RSAPublicKey(key.modulus, key.exponent),
          ),
          FortunaRandom(),
          salt,
        ),
      );
    return signer.verifySignature(message, PSSSignature(signature));
  } on Object {
    return false;
  }
}

/// Whether the RSASSA-PKCS1-v1_5 [signature] with SHA-256 holds over
/// [message] with [key] (a TPM's RSA signing key, as a vTPM quote is
/// signed).
bool tomSecretsVerifyRsaPkcs1Sha256(
  TomSecretsRsaPublicKey key,
  Uint8List message,
  Uint8List signature,
) {
  try {
    final signer = RSASigner(SHA256Digest(), '0609608648016503040201')
      ..init(
        false,
        PublicKeyParameter<RSAPublicKey>(
          RSAPublicKey(key.modulus, key.exponent),
        ),
      );
    return signer.verifySignature(message, RSASignature(signature));
  } on Object {
    return false;
  }
}

/// Whether [signature] (DER `Ecdsa-Sig-Value`) holds over [message] with
/// [key], hashed with SHA-[sha].
bool tomSecretsVerifyEcdsa(
  TomSecretsEcPublicKey key,
  Uint8List message,
  Uint8List signature, {
  int sha = 256,
}) {
  try {
    final rs = TomSecretsDer.at(signature, 0).children;
    return tomSecretsVerifyEcdsaRs(
      key,
      message,
      _big(rs[0].value),
      _big(rs[1].value),
      sha: sha,
    );
  } on Object {
    return false;
  }
}

/// Whether the raw signature [rs] (`r || s`, each the curve's size, as COSE
/// writes it) holds over [message] with [key], hashed with SHA-[sha].
bool tomSecretsVerifyEcdsaRaw(
  TomSecretsEcPublicKey key,
  Uint8List message,
  Uint8List rs, {
  int sha = 384,
}) {
  if (rs.isEmpty || rs.length.isOdd) return false;
  final half = rs.length ~/ 2;
  return tomSecretsVerifyEcdsaRs(
    key,
    message,
    _big(Uint8List.sublistView(rs, 0, half)),
    _big(Uint8List.sublistView(rs, half)),
    sha: sha,
  );
}

/// Whether the signature ([r], [s]) holds over [message] with [key].
bool tomSecretsVerifyEcdsaRs(
  TomSecretsEcPublicKey key,
  Uint8List message,
  BigInt r,
  BigInt s, {
  int sha = 256,
}) {
  try {
    final params = ECDomainParameters(key.curve);
    final q = params.curve.decodePoint(key.point);
    final signer = ECDSASigner(sha == 384 ? SHA384Digest() : SHA256Digest())
      ..init(false, PublicKeyParameter(ECPublicKey(q, params)));
    return signer.verifySignature(message, ECSignature(r, s));
  } on Object {
    return false;
  }
}

BigInt _big(Uint8List v) =>
    v.fold(BigInt.zero, (a, b) => (a << 8) | BigInt.from(b));
