// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Pairing between the user's own machines (part-sharing, DP-60–DP-64,
/// DP-177): a short one-time code turned into a strong key by SPAKE2 (RFC
/// 9382, P256-SHA256-HKDF-HMAC, the RFC's M and N points and key
/// confirmation), an ML-KEM-768 exchange inside the authenticated channel,
/// and the session key mixing both secrets with the whole transcript; then
/// the giving side's bundle in one AEAD message and the receiving side's
/// public keys back. Framed over a channel (DP-64): the approval link's
/// length-prefixed frames, TCP in phase A, a relay in phase C.
///
/// The receiving side connects and is SPAKE2's A (it uses M); the giving
/// side, which shows the code (DP-61), is B (it uses N). Both identities are
/// the device names each side sends first.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:cryptography/cryptography.dart' as aead;
import 'package:pointycastle/ecc/api.dart';
import 'package:pointycastle/ecc/curves/secp256r1.dart';
import 'package:tom_pqc/tom_pqc.dart';
import 'package:tom_secrets_client/admin.dart' show tomSecretsIdentityKeyLength;
import 'package:tom_secrets_age/tom_secrets_age.dart' show tomSecretsHkdf;

import 'admin_link.dart' show tomSecretsRemotePairFrame, tomSecretsRemoteSocket;
import 'approval_link.dart';
import 'outer.dart' show TomSecretsSlotPublicKey;
import 'pairing_words.dart';
import 'relay.dart';
import 'signed_objects.dart';
import 'vault_version.dart';

/// The pairing protocol's version (each side's first message carries it).
const int tomSecretsPairingVersion = 1;

/// The letters of a relay server's join ticket: the alphabet without i, l
/// and o, which read like 1 and 0.
const String tomSecretsPairingTicketLetters = 'abcdefghjkmnpqrstuvwxyz';

/// SPAKE2's associated data: the protocol and its version, so both sides
/// agree on them (RFC 9382 §3.2, against a downgrade).
const String tomSecretsPairingAad = 'tsm-pair-v1';

/// How long the giving side's pairing window stays open (part-sharing).
const Duration tomSecretsPairingWindow = Duration(minutes: 5);

// ── The code ────────────────────────────────────────────────────────────

/// A pairing code: `<number>-<word>-<word>` (e.g. `7-guitar-orbit`), the
/// number 1..999 (it finds the giving side, e.g. in its mDNS record), the
/// words from [tomSecretsPairingWords].
///
/// A window that also waits on a relay shows three words (24 bits, so a
/// stranger who reaches the relay first has a 1 in 16.7 million guess),
/// and on a relay server the number carries the relay's join ticket, four
/// letters the relay checks before it lets a device onto the nameplate
/// ([ticket], e.g. `7kqfm-guitar-orbit-maple`): without the code no one
/// joins, guesses or takes the window ([TomSecretsPairingCode.relayed]).
final class TomSecretsPairingCode {
  /// The code of [number], [words] (two, or three for a relay) and the
  /// relay server's join [ticket] (four letters of
  /// [tomSecretsPairingTicketLetters]), if any.
  TomSecretsPairingCode(this.number, this.words, {this.ticket})
    : assert(number >= 1 && number <= 999),
      assert(words.length == 2 || words.length == 3),
      assert(ticket == null || _ticketPattern.hasMatch(ticket));

  /// A fresh random code for a window on the LAN alone (two words).
  factory TomSecretsPairingCode.generate({Random? random}) {
    final r = random ?? Random.secure();
    return TomSecretsPairingCode(1 + r.nextInt(999), [
      tomSecretsPairingWords[r.nextInt(256)],
      tomSecretsPairingWords[r.nextInt(256)],
    ]);
  }

  /// A fresh random code for a window that also waits on a relay under
  /// [nameplate] (as `TomSecretsRelay.host` answered it: the number, and on
  /// a relay server the join ticket after it): three words. Throws
  /// [FormatException] for a nameplate that is neither.
  factory TomSecretsPairingCode.relayed(String nameplate, {Random? random}) {
    final m = _nameplatePattern.firstMatch(nameplate);
    final number = m == null ? null : int.parse(m[1]!);
    if (number == null || number < 1 || number > 999) {
      throw FormatException('not a pairing nameplate: $nameplate');
    }
    final r = random ?? Random.secure();
    return TomSecretsPairingCode(number, [
      for (var i = 0; i < 3; i++) tomSecretsPairingWords[r.nextInt(256)],
    ], ticket: m![2]);
  }

  /// The code typed as [text]: spaces and case do not matter; throws
  /// [FormatException] for anything else.
  factory TomSecretsPairingCode.parse(String text) {
    final parts = text
        .trim()
        .toLowerCase()
        .split(RegExp(r'[\s-]+'))
        .where((p) => p.isNotEmpty)
        .toList();
    final m = parts.isEmpty ? null : _nameplatePattern.firstMatch(parts.first);
    final number = m == null ? null : int.parse(m[1]!);
    final words = parts.skip(1).toList();
    if (number == null ||
        number < 1 ||
        number > 999 ||
        words.length < 2 ||
        words.length > 3 ||
        !words.every(tomSecretsPairingWords.contains)) {
      throw FormatException('not a pairing code: $text');
    }
    return TomSecretsPairingCode(number, words, ticket: m![2]);
  }

  static final _nameplatePattern = RegExp(
    '^([0-9]{1,3})([$tomSecretsPairingTicketLetters]{4})?\$',
  );
  static final _ticketPattern = RegExp(
    '^[$tomSecretsPairingTicketLetters]{4}\$',
  );

  /// The number.
  final int number;

  /// The words: two, or three for a window that also waits on a relay.
  final List<String> words;

  /// The relay server's join ticket, or null.
  final String? ticket;

  /// The nameplate the relay knows the pairing by: the number, and the
  /// join ticket after it.
  String get relayNameplate => '$number${ticket ?? ''}';

  /// `<number>[<ticket>]-<word>-<word>[-<word>]`.
  String get text => '$relayNameplate-${words.join('-')}';

  /// SPAKE2's w: HKDF-SHA-256 over [text] (salt `tsm-pair-code-v1`), 40
  /// bytes (64 bits more than the group order's), reduced mod the order
  /// (RFC 9382 §3.2). The code is one-time and an attacker gets one guess
  /// at it, so no memory-hard function is needed.
  BigInt get w =>
      _bigInt(
        tomSecretsHkdf(
          utf8.encode(text),
          salt: utf8.encode('tsm-pair-code-v1'),
          info: const [],
          length: 40,
        ),
      ) %
      _p256.n;

  @override
  String toString() => text;
}

// ── SPAKE2 (RFC 9382) ───────────────────────────────────────────────────

final ECDomainParameters _p256 = ECCurve_secp256r1();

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
  TomSecretsSpake2._(this._isA, this._w, this._scalar, this._a, this._b);

  /// Side A with password scalar [w], identities [a] and [b]; [x] is its
  /// secret scalar (random when not given; given only by tests).
  factory TomSecretsSpake2.a(
    BigInt w, {
    required List<int> a,
    required List<int> b,
    BigInt? x,
  }) => TomSecretsSpake2._(true, w, x ?? _randomScalar(), a, b);

  /// Side B; see [TomSecretsSpake2.a].
  factory TomSecretsSpake2.b(
    BigInt w, {
    required List<int> a,
    required List<int> b,
    BigInt? y,
  }) => TomSecretsSpake2._(false, w, y ?? _randomScalar(), a, b);

  final bool _isA;
  final BigInt _w;
  final BigInt _scalar;
  final List<int> _a;
  final List<int> _b;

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

  /// The associated data; [aad] in tests (the RFC's vectors use none).
  static String _aad = tomSecretsPairingAad;

  /// Runs [body] with SPAKE2's AAD set to [aad] (the RFC's test vectors use
  /// none); for tests only.
  static T withAad<T>(String aad, T Function() body) {
    final before = _aad;
    _aad = aad;
    try {
      return body();
    } finally {
      _aad = before;
    }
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

bool _equal(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

// ── The bundle ──────────────────────────────────────────────────────────

/// One vault the bundle hands over: its locator and the keys a device needs
/// beyond the master password (part-sharing).
final class TomSecretsPairingVault {
  /// The vault [name] at [locator].
  const TomSecretsPairingVault({
    required this.name,
    required this.locator,
    this.primary = false,
    this.keyFile,
    this.repositoryKey,
  });

  /// From [toJson].
  factory TomSecretsPairingVault.fromJson(Map<String, Object?> json) =>
      TomSecretsPairingVault(
        name: json['name']! as String,
        locator: json['locator']! as String,
        primary: json['primary'] == true,
        keyFile: json['keyFile'] == null
            ? null
            : base64.decode(json['keyFile']! as String),
        repositoryKey: json['repositoryKey'] as String?,
      );

  /// Its store name.
  final String name;

  /// Its locator.
  final String locator;

  /// Whether it is the primary.
  final bool primary;

  /// Its key file's bytes, or null.
  final Uint8List? keyFile;

  /// Its repository key (base64), or null.
  final String? repositoryKey;

  /// The JSON the bundle carries.
  Map<String, Object?> toJson() => {
    'name': name,
    'locator': locator,
    if (primary) 'primary': true,
    if (keyFile != null) 'keyFile': base64.encode(keyFile!),
    'repositoryKey': ?repositoryKey,
  };
}

/// A GitHub token the user pasted on the giving side for the receiving
/// device (DP-59, DP-83): never the giving side's own.
final class TomSecretsPairingToken {
  /// The [token] for [repository] (`owner/name`), expiring at [expires].
  const TomSecretsPairingToken({
    required this.repository,
    required this.token,
    this.expires,
  });

  /// From [toJson].
  factory TomSecretsPairingToken.fromJson(Map<String, Object?> json) =>
      TomSecretsPairingToken(
        repository: json['repository']! as String,
        token: json['token']! as String,
        expires: json['expires'] == null
            ? null
            : DateTime.parse(json['expires']! as String).toUtc(),
      );

  /// The repository.
  final String repository;

  /// The token.
  final String token;

  /// Its expiry, or null.
  final DateTime? expires;

  /// The JSON the bundle carries.
  Map<String, Object?> toJson() => {
    'repository': repository,
    'token': token,
    if (expires != null) 'expires': expires!.toUtc().toIso8601String(),
  };
}

/// A device's public keys for the approvals (DP-19): its approver key pair
/// (null when it is no approver) and its approval-link key, with the
/// address its link listens on (null when it does not listen).
final class TomSecretsPairingPeerKeys {
  /// The keys.
  const TomSecretsPairingPeerKeys({
    required this.linkKey,
    this.approverKey,
    this.linkAddress,
    this.linkRelay,
    this.linkId,
    this.serviceKey,
    this.slotKey,
  });

  /// From [toJson].
  factory TomSecretsPairingPeerKeys.fromJson(Map<String, Object?> json) =>
      TomSecretsPairingPeerKeys(
        linkKey: TomSecretsLinkPublicKey.fromJson(
          (json['linkKey']! as Map).cast(),
        ),
        approverKey: json['approverKey'] == null
            ? null
            : TomSecretsApproverPublicKey.fromJson(
                (json['approverKey']! as Map).cast(),
              ),
        linkAddress: json['linkAddress'] as String?,
        linkRelay: _linkRelay(json['linkRelay'], json['linkId']),
        linkId: _linkRelay(json['linkRelay'], json['linkId']) == null
            ? null
            : json['linkId'] as String,
        serviceKey: _serviceKey(json['serviceKey']),
        slotKey: _slotKey(json['slotKey']),
      );

  /// **[C]** A peer's slot public key when it is one that can be read
  /// (base64 of 1,216 bytes); anything else is none (an older peer).
  static String? _slotKey(Object? key) {
    if (key is! String) return null;
    try {
      TomSecretsSlotPublicKey.fromBase64(key);
      return key;
    } on Object {
      return null;
    }
  }

  /// A peer's service key when it is one that can be read (base64 of the
  /// right length); anything else is none (an older peer, or a phone).
  static String? _serviceKey(Object? key) {
    if (key is! String) return null;
    try {
      return base64.decode(key).length == tomSecretsIdentityKeyLength
          ? key
          : null;
    } on FormatException {
      return null;
    }
  }

  /// The relay of a peer's link when it names a relay server and a link id
  /// that can be used; anything else is no relay link (an older peer).
  static String? _linkRelay(Object? relay, Object? id) {
    if (relay is! String || id is! String) return null;
    if (!RegExp(r'^[A-Za-z0-9_-]{8,128}$').hasMatch(id)) return null;
    try {
      final parsed = TomSecretsRelayId.parse(relay);
      return parsed.services.contains(TomSecretsRelayService.link)
          ? parsed.text
          : null;
    } on FormatException {
      return null;
    }
  }

  /// The approval-link public key.
  final TomSecretsLinkPublicKey linkKey;

  /// The approver public key, or null for a device that approves nothing.
  final TomSecretsApproverPublicKey? approverKey;

  /// Where its approval link listens (`address:port`), or null.
  final String? linkAddress;

  /// **[C]** The relay server its approval link may also go through
  /// (`tsm:<url>`), or null (part-relay).
  final String? linkRelay;

  /// **[C]** The random link id (128 bits, base64url) of that relay link,
  /// with [linkRelay].
  final String? linkId;

  /// The public identity key of the device's secrets service (base64,
  /// protocol.md 6.1), or null for a device that runs none (a phone) or
  /// names none: each side records the other's with the device, so every
  /// paired device knows every other service's key.
  final String? serviceKey;

  /// **[C]** The device's slot public key (base64): format-2 vault
  /// files get a slot for it. The giving side records it with the device.
  final String? slotKey;

  /// The JSON.
  Map<String, Object?> toJson() => {
    'linkKey': linkKey.toJson(),
    'serviceKey': ?serviceKey,
    'slotKey': ?slotKey,
    if (approverKey != null) 'approverKey': approverKey!.toJson(),
    'linkAddress': ?linkAddress,
    'linkRelay': ?linkRelay,
    'linkId': ?linkId,
  };
}

/// What the giving side hands over (part-sharing, the pairing bundle): the
/// vaults chosen with their keys, the shared configuration, a token pasted
/// for this device, and the giving device's public keys. Never a private
/// approver or link key, a master password, the allow list or the audit log.
final class TomSecretsPairingBundle {
  /// A bundle.
  const TomSecretsPairingBundle({
    required this.vaults,
    required this.giverKeys,
    this.configYaml,
    this.tokens = const [],
    this.vaultVersions = const {},
    this.hostKeys,
  });

  /// From [toJson].
  factory TomSecretsPairingBundle.fromJson(Map<String, Object?> json) =>
      TomSecretsPairingBundle(
        hostKeys: json['hostKeys'] as String?,
        vaults: [
          for (final v in (json['vaults']! as List).cast<Map>())
            TomSecretsPairingVault.fromJson(v.cast()),
        ],
        giverKeys: TomSecretsPairingPeerKeys.fromJson(
          (json['giverKeys']! as Map).cast(),
        ),
        configYaml: json['configYaml'] as String?,
        tokens: [
          for (final t in (json['tokens'] as List? ?? const []).cast<Map>())
            TomSecretsPairingToken.fromJson(t.cast()),
        ],
        vaultVersions: TomSecretsKnownVersions.fromJson(
          json['vaultVersions'],
        ).all,
      );

  /// The vaults, the primary among them when it was chosen.
  final List<TomSecretsPairingVault> vaults;

  /// The giving device's public keys.
  final TomSecretsPairingPeerKeys giverKeys;

  /// The dimension configuration (`tsm.config`, BP-43), or null.
  final String? configYaml;

  /// Tokens pasted for the receiving device.
  final List<TomSecretsPairingToken> tokens;

  /// The highest version the giving device has seen of each vault, by
  /// locator (protocol.md 6.8): the receiving device takes no older file of
  /// them from its first fetch on.
  final Map<String, int> vaultVersions;

  /// A server's bundle (protocol.md 9.8, 6.11): the locator of the key file
  /// `hosts/<device>.tsmx` the giving device writes for it, in place of any
  /// vault ([vaults] is empty: a server never receives the primary's keys,
  /// nor any vault's); null for a device's bundle.
  final String? hostKeys;

  /// Whether this is a server's bundle ([hostKeys]).
  bool get forServer => hostKeys != null;

  /// The JSON sent.
  Map<String, Object?> toJson() => {
    'hostKeys': ?hostKeys,
    'vaults': [for (final v in vaults) v.toJson()],
    'giverKeys': giverKeys.toJson(),
    'configYaml': ?configYaml,
    if (tokens.isNotEmpty) 'tokens': [for (final t in tokens) t.toJson()],
    if (vaultVersions.isNotEmpty) 'vaultVersions': vaultVersions,
  };
}

// ── The protocol ────────────────────────────────────────────────────────

/// Why a pairing ended without a result.
enum TomSecretsPairingFailure {
  /// The code did not match (the key confirmation failed); the code is
  /// burnt.
  wrongCode,

  /// The giving side's user declined the device.
  declined,

  /// The peer speaks another protocol version.
  version,

  /// The peer sent something the protocol does not expect, or a frame did
  /// not open.
  protocol,

  /// The channel ended or a step timed out.
  closed,

  /// The receiving device refused the bundle (it cannot be set up from it,
  /// [TomSecretsPairingRefusal]); nothing was stored there.
  refused,
}

/// Thrown by a receiving side's `keysFor` that cannot take the bundle (a
/// new machine needs the primary, a `github:` primary its token): the
/// giving side is told [reason] and the pairing ends with
/// [TomSecretsPairingFailure.refused] on both sides.
final class TomSecretsPairingRefusal implements Exception {
  /// A refusal for [reason].
  const TomSecretsPairingRefusal(this.reason);

  /// Why, for the user on both sides.
  final String reason;

  @override
  String toString() => 'TomSecretsPairingRefusal: $reason';
}

/// A pairing that ended without a result.
final class TomSecretsPairingException implements Exception {
  /// A failure of [failure] with [message].
  const TomSecretsPairingException(this.failure, this.message);

  /// Why.
  final TomSecretsPairingFailure failure;

  /// For the user and the log.
  final String message;

  @override
  String toString() => 'TomSecretsPairingException(${failure.name}): $message';
}

/// What a pairing gave the receiving side.
final class TomSecretsPairingReceived {
  TomSecretsPairingReceived._(this.giver, this.bundle, this.tokenKey);

  /// The giving device's name.
  final String giver;

  /// The bundle.
  final TomSecretsPairingBundle bundle;

  /// The approval-token key both sides derived (32 bytes, TD-3).
  final Uint8List tokenKey;
}

/// What a pairing gave the giving side.
final class TomSecretsPairingGiven {
  TomSecretsPairingGiven._(
    this.receiver,
    this.receiverKeys,
    this.tokenKey, {
    this.receiverPlatform,
    this.receiverServer = false,
  });

  /// Whether the receiving device is a server pairing in server mode
  /// (protocol.md 9.8): it got a server's bundle.
  final bool receiverServer;

  /// The receiving device's name.
  final String receiver;

  /// The receiving device's platform (`macos`, `linux`, `windows`, `ios`,
  /// `android`), as its `done` answer names it; null when it named none
  /// (an older device) or none that reads as a platform.
  final String? receiverPlatform;

  /// The receiving device's public keys.
  final TomSecretsPairingPeerKeys receiverKeys;

  /// The approval-token key both sides derived (32 bytes, TD-3).
  final Uint8List tokenKey;
}

/// What a platform name in a pairing's `done` answer may be (Dart's
/// `Platform.operatingSystem`: `macos`, `linux`, `windows`, `ios`,
/// `android`, ...).
final _platformName = RegExp(r'^[a-z][a-z0-9_]{0,31}$');

/// The giving side of a pairing over [channel] (part-sharing): it showed
/// [code]; [device] is its name. After the receiver proved the code and the
/// session key stands, [bundleFor] is asked with the receiver's name (the
/// user confirms the device and chooses what it gets); null declines. A
/// receiver pairing as a server (protocol.md 9.8; its role is bound into
/// the exchange, so it cannot be changed on the way) is asked through
/// [serverBundleFor] instead, which must answer a server's bundle; without
/// it a server is declined. The bundle goes over, the receiver answers with
/// its public keys. Throws [TomSecretsPairingException]; a wrong code fails
/// at the key confirmation.
Future<TomSecretsPairingGiven> tomSecretsGivePairing(
  TomSecretsApprovalChannel channel, {
  required TomSecretsPairingCode code,
  required String device,
  required Future<TomSecretsPairingBundle?> Function(String receiver) bundleFor,
  Future<TomSecretsPairingBundle?> Function(String receiver)? serverBundleFor,
  Duration timeout = const Duration(seconds: 30),
  BigInt? y,
}) async {
  final frames = TomSecretsLinkFrameReader(channel);
  final io = _Io(channel, frames, timeout);
  try {
    final (:peer, :session, :server) = await _giverHandshake(
      io,
      code: code,
      device: device,
      y: y,
    );
    final receiver = peer;

    final bundle = server
        ? await serverBundleFor?.call(receiver)
        : await bundleFor(receiver);
    if (bundle != null && bundle.forServer != server) {
      await io.seal(session, 'B', {'op': 'declined'});
      throw TomSecretsPairingException(
        TomSecretsPairingFailure.protocol,
        server
            ? 'a server gets a server\'s bundle'
            : 'a server\'s bundle goes to a server only',
      );
    }
    if (bundle == null) {
      await io.seal(session, 'B', {'op': 'declined'});
      throw const TomSecretsPairingException(
        TomSecretsPairingFailure.declined,
        'the device was declined',
      );
    }
    await io.seal(session, 'B', {'op': 'bundle', 'bundle': bundle.toJson()});
    final done = await io.sealedAny(session, 'A');
    if (done['op'] == 'refused') {
      throw TomSecretsPairingException(
        TomSecretsPairingFailure.refused,
        'the other device refused the bundle: ${done['reason']}',
      );
    }
    if (done['op'] != 'done') {
      throw TomSecretsPairingException(
        TomSecretsPairingFailure.protocol,
        'expected done, got ${done['op']}',
      );
    }
    final receiverKeys = TomSecretsPairingPeerKeys.fromJson(
      (done['keys']! as Map).cast(),
    );
    final platform = done['platform'];
    return TomSecretsPairingGiven._(
      receiver,
      receiverKeys,
      _derive(session, 'tsm-pair-token-key-v1'),
      receiverPlatform: platform is String && _platformName.hasMatch(platform)
          ? platform
          : null,
      receiverServer: server,
    );
  } on TomSecretsPairingException {
    rethrow;
  } on FormatException catch (e) {
    throw TomSecretsPairingException(
      TomSecretsPairingFailure.protocol,
      e.message,
    );
  } finally {
    await frames.cancel();
    await channel.close();
  }
}

/// The receiving side of a pairing over [channel]: the user typed [code];
/// [device] is its name. After the giving side proved the code and the
/// session key stands, the giving side's bundle arrives; [keysFor] answers
/// with this device's public keys (made by then, e.g. a fresh trust
/// material's). Nothing of the bundle is to be stored before this returns.
/// Its `done` answer names this device's [platform] (default: the one it
/// runs on), which the giving side records in its device record.
/// Throws [TomSecretsPairingException].
Future<TomSecretsPairingReceived> tomSecretsReceivePairing(
  TomSecretsApprovalChannel channel, {
  required TomSecretsPairingCode code,
  required String device,
  String? platform,
  required Future<TomSecretsPairingPeerKeys> Function(
    String giver,
    TomSecretsPairingBundle bundle,
  )
  keysFor,
  Duration timeout = const Duration(minutes: 5),
  BigInt? x,
  bool server = false,
}) async {
  final frames = TomSecretsLinkFrameReader(channel);
  final io = _Io(channel, frames, timeout);
  try {
    final (:peer, :session) = await _receiverHandshake(
      io,
      code: code,
      device: device,
      x: x,
      server: server,
    );
    final giver = peer;

    final m = await io.sealedAny(session, 'B');
    if (m['op'] == 'declined') {
      throw const TomSecretsPairingException(
        TomSecretsPairingFailure.declined,
        'the other device declined the pairing',
      );
    }
    if (m['op'] != 'bundle') {
      throw TomSecretsPairingException(
        TomSecretsPairingFailure.protocol,
        'expected the bundle, got ${m['op']}',
      );
    }
    final bundle = TomSecretsPairingBundle.fromJson(
      (m['bundle']! as Map).cast(),
    );
    if (bundle.forServer != server) {
      final reason = server
          ? 'a server takes a server\'s bundle only'
          : 'a server\'s bundle is for a server';
      await io.seal(session, 'A', {'op': 'refused', 'reason': reason});
      throw TomSecretsPairingException(
        TomSecretsPairingFailure.refused,
        reason,
      );
    }
    final TomSecretsPairingPeerKeys mine;
    try {
      mine = await keysFor(giver, bundle);
    } on TomSecretsPairingRefusal catch (e) {
      await io.seal(session, 'A', {'op': 'refused', 'reason': e.reason});
      throw TomSecretsPairingException(
        TomSecretsPairingFailure.refused,
        e.reason,
      );
    }
    await io.seal(session, 'A', {
      'op': 'done',
      'keys': mine.toJson(),
      'platform': platform ?? Platform.operatingSystem,
    });
    return TomSecretsPairingReceived._(
      giver,
      bundle,
      _derive(session, 'tsm-pair-token-key-v1'),
    );
  } on TomSecretsPairingException {
    rethrow;
  } on FormatException catch (e) {
    throw TomSecretsPairingException(
      TomSecretsPairingFailure.protocol,
      e.message,
    );
  } finally {
    await frames.cancel();
    await channel.close();
  }
}

/// The giving side's SPAKE2 and ML-KEM-768 exchange, up to the confirmed
/// session key: the receiver's name and the key. [purpose] names what the
/// pairing is for (null: a device pairing; `remote-admin`); a receiver that
/// pairs for another is refused.
Future<({String peer, Uint8List session, bool server})> _giverHandshake(
  _Io io, {
  required TomSecretsPairingCode code,
  required String device,
  BigInt? y,
  String? purpose,
}) async {
  final hello = await io.plain('hello');
  if (hello['version'] != tomSecretsPairingVersion) {
    io.sendPlain({'op': 'error', 'reason': 'version'});
    throw const TomSecretsPairingException(
      TomSecretsPairingFailure.version,
      'the other device speaks another pairing version',
    );
  }
  if (hello['purpose'] != purpose) {
    io.sendPlain({'op': 'error', 'reason': 'purpose'});
    throw const TomSecretsPairingException(
      TomSecretsPairingFailure.protocol,
      'the other side pairs for another purpose',
    );
  }
  final receiver = hello['device'];
  if (receiver is! String || receiver.isEmpty) {
    throw const TomSecretsPairingException(
      TomSecretsPairingFailure.protocol,
      'no device name',
    );
  }
  final role = hello['role'];
  if (role != null && role != tomSecretsPairingServerRole) {
    io.sendPlain({'op': 'error', 'reason': 'role'});
    throw const TomSecretsPairingException(
      TomSecretsPairingFailure.protocol,
      'the other side pairs in a role this device does not know',
    );
  }
  final server = role == tomSecretsPairingServerRole;
  final spake = TomSecretsSpake2.b(
    code.w,
    a: _identityOf(receiver, server: server),
    b: utf8.encode(device),
    y: y,
  );
  io.sendPlain({
    'op': 'hello',
    'version': tomSecretsPairingVersion,
    'device': device,
    'purpose': ?purpose,
    'message': base64.encode(spake.message),
  });
  final keys = _finish(spake, await io.plain('message'));
  final confirm = await io.plain('confirm');
  if (!_equal(_bytes(confirm['mac']), keys.confirmA)) {
    io.sendPlain({'op': 'error', 'reason': 'wrong_code'});
    throw const TomSecretsPairingException(
      TomSecretsPairingFailure.wrongCode,
      'wrong code: a new one is needed',
    );
  }
  io.sendPlain({'op': 'confirm', 'mac': base64.encode(keys.confirmB)});

  // Under the SPAKE2 key: the ML-KEM-768 exchange.
  final channelKey = _derive(keys.ke, 'tsm-pair-channel-v1');
  final kem = await io.sealed(channelKey, 'kem', 'A');
  final ek = _bytes(kem['encapsulationKey']);
  if (ek.length != MlKem768.publicKeyLength || !MlKem768.isValidPublicKey(ek)) {
    throw const TomSecretsPairingException(
      TomSecretsPairingFailure.protocol,
      'not an ML-KEM-768 encapsulation key',
    );
  }
  final encapsulation = MlKem768.encapsulate(ek);
  await io.seal(channelKey, 'B', {
    'op': 'kem',
    'ciphertext': base64.encode(encapsulation.ciphertext),
  });
  final secret = encapsulation.sharedSecret.extractBytes();
  encapsulation.sharedSecret.dispose();
  final session = _sessionKey(keys, ek, encapsulation.ciphertext, secret);
  await _confirmSession(
    io,
    session,
    keys,
    ek,
    encapsulation.ciphertext,
    giver: true,
  );
  return (peer: receiver, session: session, server: server);
}

/// The receiving side's role in a pairing as a server (protocol.md 9.8).
const String tomSecretsPairingServerRole = 'server';

/// The receiving side's SPAKE2 identity: its name, and for a server its
/// role too, so a role changed on the way fails the key confirmation.
List<int> _identityOf(String device, {required bool server}) =>
    utf8.encode(server ? '$device\n$tomSecretsPairingServerRole' : device);

/// The receiving side's exchange ([_giverHandshake]).
Future<({String peer, Uint8List session})> _receiverHandshake(
  _Io io, {
  required TomSecretsPairingCode code,
  required String device,
  BigInt? x,
  String? purpose,
  bool server = false,
}) async {
  // The giving side's name is known only from its answer: A's message
  // depends on both identities, so A sends its name first and its SPAKE2
  // message once it knows B's.
  io.sendPlain({
    'op': 'hello',
    'version': tomSecretsPairingVersion,
    'device': device,
    'purpose': ?purpose,
    if (server) 'role': tomSecretsPairingServerRole,
  });
  final hello = await io.plain('hello');
  if (hello['version'] != tomSecretsPairingVersion) {
    throw const TomSecretsPairingException(
      TomSecretsPairingFailure.version,
      'the other device speaks another pairing version',
    );
  }
  if (hello['purpose'] != purpose) {
    throw const TomSecretsPairingException(
      TomSecretsPairingFailure.protocol,
      'the other side pairs for another purpose',
    );
  }
  final giver = hello['device'];
  if (giver is! String || giver.isEmpty) {
    throw const TomSecretsPairingException(
      TomSecretsPairingFailure.protocol,
      'no device name',
    );
  }
  final spake = TomSecretsSpake2.a(
    code.w,
    a: _identityOf(device, server: server),
    b: utf8.encode(giver),
    x: x,
  );
  io.sendPlain({'op': 'message', 'message': base64.encode(spake.message)});
  final keys = _finish(spake, hello);
  io.sendPlain({'op': 'confirm', 'mac': base64.encode(keys.confirmA)});
  final confirm = await io.plain('confirm');
  if (!_equal(_bytes(confirm['mac']), keys.confirmB)) {
    throw const TomSecretsPairingException(
      TomSecretsPairingFailure.wrongCode,
      'the other device did not prove the code',
    );
  }

  final channelKey = _derive(keys.ke, 'tsm-pair-channel-v1');
  final pair = MlKem768.generateKeyPair();
  try {
    await io.seal(channelKey, 'A', {
      'op': 'kem',
      'encapsulationKey': base64.encode(pair.publicKey),
    });
    final kem = await io.sealed(channelKey, 'kem', 'B');
    final ciphertext = _bytes(kem['ciphertext']);
    final shared = MlKem768.decapsulate(ciphertext, pair.secretKey);
    final secret = shared.extractBytes();
    shared.dispose();
    final session = _sessionKey(keys, pair.publicKey, ciphertext, secret);
    await _confirmSession(
      io,
      session,
      keys,
      pair.publicKey,
      ciphertext,
      giver: false,
    );
    return (peer: giver, session: session);
  } finally {
    pair.secretKey.dispose();
  }
}

TomSecretsSpake2Keys _finish(TomSecretsSpake2 spake, Map<String, Object?> m) =>
    spake.finish(_bytes(m['message']));

Uint8List _derive(List<int> key, String label) =>
    tomSecretsHkdf(key, salt: const [], info: utf8.encode(label), length: 32);

/// The session key (DP-177): HKDF-SHA-256 over Ke || the ML-KEM shared
/// secret, the salt the hash of the whole transcript (TT, the encapsulation
/// key, the ciphertext); it holds if either SPAKE2 or ML-KEM holds.
Uint8List _sessionKey(
  TomSecretsSpake2Keys keys,
  List<int> ek,
  List<int> ciphertext,
  Uint8List secret,
) {
  final key = tomSecretsHkdf(
    [...keys.ke, ...secret],
    salt: _transcriptHash(keys, ek, ciphertext),
    info: utf8.encode('tsm-pair-session-v1'),
    length: 32,
  );
  secret.fillRange(0, secret.length, 0);
  return key;
}

Uint8List _transcriptHash(
  TomSecretsSpake2Keys keys,
  List<int> ek,
  List<int> ciphertext,
) => Uint8List.fromList(
  crypto.sha256.convert([...keys.tt, ...ek, ...ciphertext]).bytes,
);

/// Both confirm the session key with a MAC before anything else is sent:
/// the receiver (A) first.
Future<void> _confirmSession(
  _Io io,
  Uint8List session,
  TomSecretsSpake2Keys keys,
  List<int> ek,
  List<int> ciphertext, {
  required bool giver,
}) async {
  final th = _transcriptHash(keys, ek, ciphertext);
  final macA = _hmac(session, [...utf8.encode('tsm-pair-confirm-A'), ...th]);
  final macB = _hmac(session, [...utf8.encode('tsm-pair-confirm-B'), ...th]);
  if (giver) {
    final got = await io.sealed(session, 'confirm', 'A');
    if (!_equal(_bytes(got['mac']), macA)) {
      throw const TomSecretsPairingException(
        TomSecretsPairingFailure.protocol,
        'the session key does not match',
      );
    }
    await io.seal(session, 'B', {'op': 'confirm', 'mac': base64.encode(macB)});
  } else {
    await io.seal(session, 'A', {'op': 'confirm', 'mac': base64.encode(macA)});
    final got = await io.sealed(session, 'confirm', 'B');
    if (!_equal(_bytes(got['mac']), macB)) {
      throw const TomSecretsPairingException(
        TomSecretsPairingFailure.protocol,
        'the session key does not match',
      );
    }
  }
}

Uint8List _bytes(Object? value) {
  if (value is! String) throw const FormatException('a byte field is missing');
  return base64.decode(value);
}

/// The frames of one pairing: plain JSON before the keys stand, then
/// XChaCha20-Poly1305 (the outer encryption's AEAD, DP-8) with a random
/// nonce, the sender's role (`A` / `B`) and a counter as associated data.
final class _Io {
  _Io(this._channel, this._frames, this._timeout);

  final TomSecretsApprovalChannel _channel;
  final TomSecretsLinkFrameReader _frames;
  final Duration _timeout;
  final aead.Cipher _cipher = aead.Xchacha20.poly1305Aead();
  final Map<String, int> _counter = {'A': 0, 'B': 0};

  void sendPlain(Map<String, Object?> m) =>
      _channel.send(tomSecretsLinkFrame(utf8.encode(jsonEncode(m))));

  Future<Uint8List> _next() async {
    final frame = await _frames.next(_timeout);
    // A relay that failed is told as such: the app names it (part-relay).
    if (frame == null && _frames.error is TomSecretsRelayException) {
      throw _frames.error!;
    }
    if (frame == null) {
      throw const TomSecretsPairingException(
        TomSecretsPairingFailure.closed,
        'the other device closed the pairing or did not answer in time',
      );
    }
    return frame;
  }

  Future<Map<String, Object?>> plain(String op) async {
    final Object? m;
    try {
      m = jsonDecode(utf8.decode(await _next()));
    } on FormatException {
      throw const TomSecretsPairingException(
        TomSecretsPairingFailure.protocol,
        'a frame is no JSON',
      );
    }
    if (m is! Map) {
      throw const TomSecretsPairingException(
        TomSecretsPairingFailure.protocol,
        'a frame is no object',
      );
    }
    final map = m.cast<String, Object?>();
    if (map['op'] == 'error') {
      throw TomSecretsPairingException(
        switch (map['reason']) {
          'wrong_code' => TomSecretsPairingFailure.wrongCode,
          'version' => TomSecretsPairingFailure.version,
          _ => TomSecretsPairingFailure.protocol,
        },
        map['reason'] == 'wrong_code'
            ? 'wrong code: a new one is needed'
            : 'the other device refused: ${map['reason']}',
      );
    }
    if (map['op'] != op) {
      throw TomSecretsPairingException(
        TomSecretsPairingFailure.protocol,
        'expected $op, got ${map['op']}',
      );
    }
    return map;
  }

  Future<void> seal(List<int> key, String role, Map<String, Object?> m) async {
    final counter = _counter[role]!;
    _counter[role] = counter + 1;
    final box = await _cipher.encrypt(
      utf8.encode(jsonEncode(m)),
      secretKey: aead.SecretKey(key),
      aad: utf8.encode('$role$counter'),
    );
    _channel.send(tomSecretsLinkFrame(box.concatenation()));
  }

  Future<Map<String, Object?>> sealedAny(List<int> key, String role) async {
    final frame = await _next();
    final counter = _counter[role]!;
    _counter[role] = counter + 1;
    try {
      final box = aead.SecretBox.fromConcatenation(
        frame,
        nonceLength: 24,
        macLength: 16,
      );
      final clear = await _cipher.decrypt(
        box,
        secretKey: aead.SecretKey(key),
        aad: utf8.encode('$role$counter'),
      );
      return (jsonDecode(utf8.decode(clear)) as Map).cast<String, Object?>();
    } on Object {
      throw const TomSecretsPairingException(
        TomSecretsPairingFailure.protocol,
        'a frame did not open under the pairing key',
      );
    }
  }

  Future<Map<String, Object?>> sealed(
    List<int> key,
    String op,
    String role,
  ) async {
    final m = await sealedAny(key, role);
    if (m['op'] != op) {
      throw TomSecretsPairingException(
        TomSecretsPairingFailure.protocol,
        'expected $op, got ${m['op']}',
      );
    }
    return m;
  }
}

// ── Pairing with a service for remote admin (protocol.md 6.9) ────────────

/// The purpose a remote-admin pairing names in its `hello`.
const String tomSecretsRemoteAdminPurpose = 'remote-admin';

/// What the service learns from a remote-admin pairing: the app device's
/// name and its admin link key.
final class TomSecretsRemoteAdminDevicePaired {
  const TomSecretsRemoteAdminDevicePaired._(this.device, this.linkKey);

  /// The app device's name.
  final String device;

  /// Its public admin link key.
  final TomSecretsLinkPublicKey linkKey;
}

/// What the app learns from a remote-admin pairing: the service's name,
/// identity key (to pin, protocol.md 6.1) and admin link key.
final class TomSecretsRemoteAdminServicePaired {
  const TomSecretsRemoteAdminServicePaired._(
    this.service,
    this.identityKey,
    this.linkKey,
  );

  /// The service's name (its host).
  final String service;

  /// The service's public identity key.
  final Uint8List identityKey;

  /// The service's public admin link key.
  final TomSecretsLinkPublicKey linkKey;
}

/// The service's side of a remote-admin pairing over [channel], whose first
/// frame ([tomSecretsRemotePairFrame]) [frames] has read: the user of `tsm
/// remote pair` holds [code]; [service] is the service's name. After the
/// code and the session key stand, the app device sends its admin link key
/// and gets [identityKey] and [linkKey]. Throws [TomSecretsPairingException];
/// a wrong code fails at the key confirmation.
Future<TomSecretsRemoteAdminDevicePaired> tomSecretsGiveRemoteAdminPairing(
  TomSecretsApprovalChannel channel,
  TomSecretsLinkFrameReader frames, {
  required TomSecretsPairingCode code,
  required String service,
  required Uint8List identityKey,
  required TomSecretsLinkPublicKey linkKey,
  Duration timeout = const Duration(seconds: 30),
}) async {
  final io = _Io(channel, frames, timeout);
  try {
    final (:peer, :session, server: _) = await _giverHandshake(
      io,
      code: code,
      device: service,
      purpose: tomSecretsRemoteAdminPurpose,
    );
    final m = await io.sealed(session, 'device', 'A');
    final deviceKey = TomSecretsLinkPublicKey.fromJson(
      (m['linkKey']! as Map).cast(),
    );
    await io.seal(session, 'B', {
      'op': 'service',
      'identityKey': base64.encode(identityKey),
      'linkKey': linkKey.toJson(),
    });
    return TomSecretsRemoteAdminDevicePaired._(peer, deviceKey);
  } on TomSecretsPairingException {
    rethrow;
  } on Object catch (e) {
    throw TomSecretsPairingException(
      TomSecretsPairingFailure.protocol,
      e is FormatException ? e.message : 'the device sent no link key',
    );
  } finally {
    await frames.cancel();
    await channel.close();
  }
}

/// The app's side of a remote-admin pairing over [channel] (nothing sent
/// yet): the user typed [code]; [device] is this app device's name and
/// [linkKey] its admin link key. Throws [TomSecretsPairingException].
Future<TomSecretsRemoteAdminServicePaired> tomSecretsReceiveRemoteAdminPairing(
  TomSecretsApprovalChannel channel, {
  required TomSecretsPairingCode code,
  required String device,
  required TomSecretsLinkPublicKey linkKey,
  Duration timeout = const Duration(seconds: 30),
}) async {
  final frames = TomSecretsLinkFrameReader(channel);
  final io = _Io(channel, frames, timeout);
  try {
    channel.send(tomSecretsLinkFrame(utf8.encode(tomSecretsRemotePairFrame)));
    final (:peer, :session) = await _receiverHandshake(
      io,
      code: code,
      device: device,
      purpose: tomSecretsRemoteAdminPurpose,
    );
    await io.seal(session, 'A', {'op': 'device', 'linkKey': linkKey.toJson()});
    final m = await io.sealed(session, 'service', 'B');
    final identityKey = _bytes(m['identityKey']);
    if (identityKey.length != tomSecretsIdentityKeyLength) {
      throw const FormatException('not an identity key');
    }
    return TomSecretsRemoteAdminServicePaired._(
      peer,
      identityKey,
      TomSecretsLinkPublicKey.fromJson((m['linkKey']! as Map).cast()),
    );
  } on TomSecretsPairingException {
    rethrow;
  } on Object catch (e) {
    throw TomSecretsPairingException(
      TomSecretsPairingFailure.protocol,
      e is FormatException ? e.message : 'the service sent no keys',
    );
  } finally {
    await frames.cancel();
    await channel.close();
  }
}

/// [tomSecretsReceiveRemoteAdminPairing] over a new TCP connection to
/// [host]:[port] (the address `tsm remote pair` printed). A connection that
/// cannot be made throws [TomSecretsPairingException] (`closed`).
Future<TomSecretsRemoteAdminServicePaired>
tomSecretsReceiveRemoteAdminPairingAt(
  String host,
  int port, {
  required TomSecretsPairingCode code,
  required String device,
  required TomSecretsLinkPublicKey linkKey,
  Duration timeout = const Duration(seconds: 30),
}) async {
  final Socket socket;
  try {
    socket = await tomSecretsRemoteSocket(host, port, timeout);
  } on TomSecretsLinkException catch (e) {
    throw TomSecretsPairingException(
      TomSecretsPairingFailure.closed,
      e.message,
    );
  }
  return tomSecretsReceiveRemoteAdminPairing(
    TomSecretsSocketChannel(socket),
    code: code,
    device: device,
    linkKey: linkKey,
    timeout: timeout,
  );
}

// ── The pairing window ──────────────────────────────────────────────────

/// Whether [address] is a LAN or VPN address a pairing window may listen
/// on: a private IPv4 address (10/8, which the fleet's VPN uses, 172.16/12,
/// 192.168/16) or an IPv6 unique local address (fc00::/7); never a public,
/// loopback or wildcard address (part-sharing).
bool tomSecretsIsPairingAddress(InternetAddress address) {
  final b = address.rawAddress;
  if (address.type == InternetAddressType.IPv4) {
    return b[0] == 10 ||
        (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
        (b[0] == 192 && b[1] == 168);
  }
  if (address.type == InternetAddressType.IPv6) return (b[0] & 0xfe) == 0xfc;
  return false;
}

/// This machine's LAN and VPN addresses ([tomSecretsIsPairingAddress]).
Future<List<InternetAddress>> tomSecretsPairingAddresses() async => [
  for (final i in await NetworkInterface.list(includeLinkLocal: false))
    for (final a in i.addresses)
      if (tomSecretsIsPairingAddress(a)) a,
];

/// The giving side's pairing window (part-sharing, part-relay): it listens
/// on the addresses given (the LAN and VPN ones,
/// [tomSecretsPairingAddresses]) and, when given, waits on a relay channel
/// hosted under the code's number; it takes the first device that comes —
/// a connection, or the relay's other side — and runs
/// [tomSecretsGivePairing] with it. Anything after is refused (the other
/// way is closed), and the window closes after that one attempt (the code
/// is burnt, right or wrong) or when [window] ends.
final class TomSecretsPairingWindow {
  TomSecretsPairingWindow._(
    this._servers,
    this.port,
    this.addresses,
    this.relayChannel,
  );

  final List<ServerSocket> _servers;

  /// The relay channel the window also waits on, or null.
  final TomSecretsPairingChannel? relayChannel;

  /// The error the relay failed with before anyone came (the window stays
  /// open on the LAN), or null.
  Object? relayError;
  final Completer<TomSecretsPairingGiven> _result = Completer();
  Timer? _timer;
  bool _taken = false;

  /// The port it listens on (the same on every address).
  final int port;

  /// The addresses it listens on.
  final List<InternetAddress> addresses;

  /// Opens a window on [addresses] (at [port], 0: one the system picks) for
  /// [code], this machine being [device]; [bundleFor] as for
  /// [tomSecretsGivePairing]. With [relayChannel] (hosted on a relay under
  /// the code's number, `TomSecretsRelay.host`) it also waits there, and
  /// [addresses] may be empty (a relay only); a pairing over the relay gets
  /// [relayStepTimeout] per step. Throws [ArgumentError] for an address that
  /// is no LAN or VPN address, or for no address and no relay,
  /// [SocketException] when none can be bound.
  static Future<TomSecretsPairingWindow> open({
    required List<InternetAddress> addresses,
    required TomSecretsPairingCode code,
    required String device,
    required Future<TomSecretsPairingBundle?> Function(String receiver)
    bundleFor,
    Future<TomSecretsPairingBundle?> Function(String receiver)?
    serverBundleFor,
    int port = 0,
    Duration window = tomSecretsPairingWindow,
    Duration stepTimeout = const Duration(seconds: 30),
    bool allowLoopback = false,
    TomSecretsPairingChannel? relayChannel,
    Duration relayStepTimeout = const Duration(minutes: 2),
  }) async {
    if (addresses.isEmpty && relayChannel == null) {
      throw ArgumentError.value(addresses, 'addresses', 'none to listen on');
    }
    if (relayChannel != null && relayChannel.nameplate != code.relayNameplate) {
      throw ArgumentError.value(
        relayChannel.nameplate,
        'relayChannel',
        'not hosted under the code\'s nameplate ${code.relayNameplate}',
      );
    }
    for (final a in addresses) {
      if (!tomSecretsIsPairingAddress(a) && !(allowLoopback && a.isLoopback)) {
        throw ArgumentError.value(a, 'addresses', 'no LAN or VPN address');
      }
    }
    final servers = <ServerSocket>[];
    var chosen = port;
    for (final a in addresses) {
      try {
        final server = await ServerSocket.bind(a, chosen);
        chosen = server.port;
        servers.add(server);
      } on SocketException {
        if (servers.isEmpty && a == addresses.last) rethrow;
      }
    }
    final w = TomSecretsPairingWindow._(servers, chosen, [
      for (final s in servers) s.address,
    ], relayChannel);
    void give(TomSecretsApprovalChannel channel, Duration timeout) {
      unawaited(
        tomSecretsGivePairing(
              channel,
              code: code,
              device: device,
              bundleFor: bundleFor,
              serverBundleFor: serverBundleFor,
              timeout: timeout,
            )
            .then(
              (given) {
                if (!w._result.isCompleted) w._result.complete(given);
              },
              onError: (Object e, StackTrace s) {
                if (!w._result.isCompleted) w._result.completeError(e, s);
              },
            )
            .whenComplete(() => w._timer?.cancel()),
      );
    }

    if (relayChannel != null) {
      unawaited(
        relayChannel.joined.then(
          (_) {
            if (w._taken) {
              unawaited(relayChannel.close());
              return;
            }
            w._taken = true;
            unawaited(w._closeServers());
            give(relayChannel, relayStepTimeout);
          },
          onError: (Object e, StackTrace s) {
            if (w._taken || w._result.isCompleted) return;
            // The relay failed before anyone came: a window on the LAN
            // stays open there (the app shows [relayError]); a window on
            // the relay alone ends with it.
            w.relayError = e;
            if (w._servers.isEmpty) w._result.completeError(e, s);
          },
        ),
      );
    }
    w._timer = Timer(window, () {
      if (!w._result.isCompleted) {
        w._result.completeError(
          const TomSecretsPairingException(
            TomSecretsPairingFailure.closed,
            'the pairing window closed',
          ),
        );
      }
      unawaited(w.close());
    });
    for (final server in servers) {
      server.listen((socket) {
        if (w._taken) {
          // A second connection while one runs, or after: refused.
          socket.destroy();
          return;
        }
        w._taken = true;
        // The code is burnt: nothing else connects, the relay is left.
        unawaited(w._closeServers());
        unawaited(w.relayChannel?.close());
        give(TomSecretsSocketChannel(socket), stepTimeout);
      });
    }
    return w;
  }

  /// What the pairing gave, or the [TomSecretsPairingException] it ended
  /// with (`closed` when the window ended without a connection).
  Future<TomSecretsPairingGiven> get result => _result.future;

  Future<void> _closeServers() async {
    for (final s in _servers) {
      await s.close();
    }
  }

  /// Closes the window (a pairing already running goes on).
  Future<void> close() async {
    _timer?.cancel();
    await _closeServers();
    if (!_taken) await relayChannel?.close();
    if (!_result.isCompleted && !_taken) {
      _result.completeError(
        const TomSecretsPairingException(
          TomSecretsPairingFailure.closed,
          'the pairing window closed',
        ),
      );
    }
  }
}

/// The receiving side connecting to a pairing window at [address]:[port]
/// ([tomSecretsReceivePairing] over TCP). Throws
/// [TomSecretsPairingException] (`closed` when nothing answers there).
Future<TomSecretsPairingReceived> tomSecretsReceivePairingAt(
  String address,
  int port, {
  required TomSecretsPairingCode code,
  required String device,
  required Future<TomSecretsPairingPeerKeys> Function(
    String giver,
    TomSecretsPairingBundle bundle,
  )
  keysFor,
  Duration connectTimeout = const Duration(seconds: 10),
  bool server = false,
}) async {
  final Socket socket;
  try {
    socket = await Socket.connect(address, port, timeout: connectTimeout);
  } on SocketException catch (e) {
    throw TomSecretsPairingException(
      TomSecretsPairingFailure.closed,
      'cannot reach $address:$port: ${e.message} (same network or the VPN?)',
    );
  }
  return tomSecretsReceivePairing(
    TomSecretsSocketChannel(socket),
    code: code,
    device: device,
    keysFor: keysFor,
    server: server,
  );
}

/// The receiving side through [relay] (part-relay): joins the pairing hosted
/// under [code]'s number and runs [tomSecretsReceivePairing] over the
/// channel. Throws [TomSecretsRelayException] when the relay fails (it names
/// the relay), [TomSecretsPairingException] otherwise.
Future<TomSecretsPairingReceived> tomSecretsReceivePairingVia(
  TomSecretsRelay relay, {
  required TomSecretsPairingCode code,
  required String device,
  required Future<TomSecretsPairingPeerKeys> Function(
    String giver,
    TomSecretsPairingBundle bundle,
  )
  keysFor,
  Duration timeout = const Duration(minutes: 5),
  bool server = false,
}) async {
  final channel = await relay.join(code.relayNameplate);
  return tomSecretsReceivePairing(
    channel,
    code: code,
    device: device,
    keysFor: keysFor,
    timeout: timeout,
    server: server,
  );
}
