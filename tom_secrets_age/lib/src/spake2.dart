// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// SPAKE2 (RFC 9382, P256-SHA256-HKDF-HMAC, the RFC's M and N points and
/// key confirmation): the password-authenticated key exchange of a pairing
/// (protocol.md 9.8) and of an invitation (6.19), each with its own
/// associated data.
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:pointycastle/ecc/api.dart';
import 'package:pointycastle/ecc/curves/secp256r1.dart';

import 'hkdf.dart';

final ECDomainParameters _p256 = ECCurve_secp256r1();

/// The order of P-256's group: SPAKE2's password scalar is reduced mod it.
final BigInt tomSecretsSpake2Order = _p256.n;

/// [bytes] as an unsigned big-endian integer.
BigInt tomSecretsBigEndian(List<int> bytes) => _bigInt(bytes);

final ECPoint _m = _p256.curve.decodePoint(
  _hex('02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f'),
)!;
final ECPoint _n = _p256.curve.decodePoint(
  _hex('03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49'),
)!;

/// What SPAKE2 derives (RFC 9382 §4): the shared secret [ke], the
/// transcript [tt], and both confirmation MACs.
final class TomSecretsSpake2Keys {
  TomSecretsSpake2Keys._(this.ke, this.tt, this.confirmA, this.confirmB);

  /// Ke, the shared secret (16 bytes).
  final Uint8List ke;

  /// TT, the transcript.
  final Uint8List tt;

  /// cA = MAC(KcA, TT).
  final Uint8List confirmA;

  /// cB = MAC(KcB, TT).
  final Uint8List confirmB;
}

/// One side of SPAKE2-P256-SHA256-HKDF-HMAC: A (the receiving side, uses M)
/// or B (the giving side, uses N).
final class TomSecretsSpake2 {
  TomSecretsSpake2._(
    this._isA,
    this._w,
    this._scalar,
    this._a,
    this._b,
    this._aad,
  );

  /// Side A with password scalar [w], identities [a] and [b], and the
  /// associated data [aad] (the protocol and its version, RFC 9382 §3.2:
  /// `tsm-pair-v1` for a pairing, `tsm-invite-v1` for an invitation; the
  /// RFC's own vectors use none); [x] is its secret scalar (random when not
  /// given; given only by tests).
  factory TomSecretsSpake2.a(
    BigInt w, {
    required List<int> a,
    required List<int> b,
    required String aad,
    BigInt? x,
  }) => TomSecretsSpake2._(true, w, x ?? _randomScalar(), a, b, aad);

  /// Side B; see [TomSecretsSpake2.a].
  factory TomSecretsSpake2.b(
    BigInt w, {
    required List<int> a,
    required List<int> b,
    required String aad,
    BigInt? y,
  }) => TomSecretsSpake2._(false, w, y ?? _randomScalar(), a, b, aad);

  final bool _isA;
  final BigInt _w;
  final BigInt _scalar;
  final List<int> _a;
  final List<int> _b;
  final String _aad;

  /// This side's message: pA = w*M + x*P, or pB = w*N + y*P (uncompressed).
  Uint8List get message =>
      (((_isA ? _m : _n) * _w)! + (_p256.G * _scalar))!.getEncoded(false);

  /// The keys from the peer's message [peer] (pB on A, pA on B). Throws
  /// [FormatException] for a message that is no point of the curve or is
  /// the identity.
  TomSecretsSpake2Keys finish(List<int> peer) {
    // Only an uncompressed point on the curve is taken: a point off it
    // would let a peer confine the result to a weak group (an
    // invalid-curve attack); the decoder does not check that.
    if (!_onCurve(peer)) {
      throw const FormatException('the SPAKE2 message is no point of P-256');
    }
    final point = _p256.curve.decodePoint(peer)!;
    if (point.isInfinity) {
      throw const FormatException('the SPAKE2 message is the identity');
    }
    // K = h*x*(pB - w*N) on A, h*y*(pA - w*M) on B; h is 1 on P-256.
    final k = (point - ((_isA ? _n : _m) * _w)!)! * _scalar;
    if (k == null || k.isInfinity) {
      throw const FormatException('SPAKE2 gave the identity');
    }
    final mine = message;
    final pA = _isA ? mine : Uint8List.fromList(peer);
    final pB = _isA ? Uint8List.fromList(peer) : mine;
    final tt = BytesBuilder()
      ..add(_len(_a))
      ..add(_a)
      ..add(_len(_b))
      ..add(_b)
      ..add(_len(pA))
      ..add(pA)
      ..add(_len(pB))
      ..add(pB);
    final kBytes = k.getEncoded(false);
    final wBytes = _fixed(_w, 32);
    tt
      ..add(_len(kBytes))
      ..add(kBytes)
      ..add(_len(wBytes))
      ..add(wBytes);
    final transcript = tt.toBytes();
    final hash = crypto.sha256.convert(transcript).bytes;
    final ke = Uint8List.fromList(hash.sublist(0, 16));
    final ka = hash.sublist(16, 32);
    final kc = tomSecretsHkdf(
      ka,
      salt: const [],
      info: [...utf8.encode('ConfirmationKeys'), ...utf8.encode(_aad)],
      length: 32,
    );
    return TomSecretsSpake2Keys._(
      ke,
      transcript,
      _hmac(kc.sublist(0, 16), transcript),
      _hmac(kc.sublist(16, 32), transcript),
    );
  }
}

// ── Helpers ─────────────────────────────────────────────────────────────
// The field prime and the coefficient b of P-256 (SEC 2; a = p - 3).
final BigInt _fieldP = BigInt.parse(
  'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff',
  radix: 16,
);
final BigInt _curveB = BigInt.parse(
  '5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b',
  radix: 16,
);

/// Whether [encoded] is an uncompressed point of P-256: `04 || x || y` with
/// x, y below the field prime and y^2 = x^3 - 3x + b.
bool _onCurve(List<int> encoded) {
  if (encoded.length != 65 || encoded[0] != 4) return false;
  final x = _bigInt(encoded.sublist(1, 33));
  final y = _bigInt(encoded.sublist(33));
  if (x >= _fieldP || y >= _fieldP) return false;
  final left = (y * y) % _fieldP;
  final right = (x * x * x - BigInt.from(3) * x + _curveB) % _fieldP;
  return left == right;
}

Uint8List _hmac(List<int> key, List<int> data) =>
    Uint8List.fromList(crypto.Hmac(crypto.sha256, key).convert(data).bytes);

Uint8List _len(List<int> bytes) {
  final out = ByteData(8)..setUint64(0, bytes.length, Endian.little);
  return out.buffer.asUint8List();
}

Uint8List _fixed(BigInt value, int length) {
  final out = Uint8List(length);
  var v = value;
  for (var i = length - 1; i >= 0; i--) {
    out[i] = (v & BigInt.from(0xff)).toInt();
    v >>= 8;
  }
  return out;
}

BigInt _bigInt(List<int> bytes) {
  var v = BigInt.zero;
  for (final b in bytes) {
    v = (v << 8) | BigInt.from(b);
  }
  return v;
}

BigInt _randomScalar() {
  final r = Random.secure();
  // 64 bits more than the order, reduced: no visible bias.
  return _bigInt(List.generate(40, (_) => r.nextInt(256))) % _p256.n;
}

Uint8List _hex(String text) => Uint8List.fromList([
  for (var i = 0; i < text.length; i += 2)
    int.parse(text.substring(i, i + 2), radix: 16),
]);
