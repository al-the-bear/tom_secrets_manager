// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A small DER reader, X.509 certificates read as far as a chain check needs
/// them, and ECDSA over P-256 and P-384 (pointycastle): shared by the
/// Sigstore signatures (`sigstore.dart`) and the Nitro attestation documents
/// (`nitro_attestation.dart`). Internal to the package; a malformed input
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

/// A certificate, read as far as a chain check needs it: the signed part
/// ([tbs]), its [signature] (DER `Ecdsa-Sig-Value`) with SHA-[sha], the
/// subject's [key], the validity, and the extensions by OID (their
/// `extnValue` content).
final class TomSecretsCertificate {
  TomSecretsCertificate._(
    this.der,
    this.tbs,
    this.signature,
    this.sha,
    this.key,
    this.notBefore,
    this.notAfter,
    this.extensions,
  );

  /// The certificate's DER.
  final Uint8List der;

  /// Its TBSCertificate.
  final Uint8List tbs;

  /// The issuer's signature over [tbs].
  final Uint8List signature;

  /// The signature's hash: 256 or 384.
  final int sha;

  /// The subject's public key.
  final TomSecretsEcPublicKey key;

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
      tomSecretsVerifyEcdsa(issuer.key, tbs, signature, sha: sha);

  /// The certificate of [der]. Throws [FormatException] for one that is not
  /// an ECDSA-signed certificate with an EC key.
  static TomSecretsCertificate parse(Uint8List der) {
    try {
      final cert = TomSecretsDer.at(der, 0);
      final top = cert.children;
      final tbs = top[0];
      final sha = switch (top[1].children.first.oid) {
        '1.2.840.10045.4.3.2' => 256,
        '1.2.840.10045.4.3.3' => 384,
        final other => throw FormatException('signature algorithm $other'),
      };
      final fields = tbs.children;
      var i = fields.first.tag == 0xa0 ? 1 : 0;
      i += 2; // serial, signature algorithm
      i += 1; // issuer
      final validity = fields[i++].children;
      i += 1; // subject
      final key = TomSecretsEcPublicKey.fromElement(fields[i++]);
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
        Uint8List.fromList(tbs.whole),
        Uint8List.fromList(Uint8List.sublistView(top[2].value, 1)),
        sha,
        key,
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
