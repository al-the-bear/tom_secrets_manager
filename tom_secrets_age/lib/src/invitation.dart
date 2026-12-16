// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Invitations (protocol.md 6.19): the link and the verification
/// code, and the redemption's handshake on both sides — SPAKE2 over the
/// link secret and the code (associated data `tsm-invite-v1`), the
/// ML-KEM-768 exchange inside it, the session key mixing both, the server
/// proving its identity key under the link's fingerprint, then the
/// device's enrolment. Shared by the server (`tom_secrets_relay`) and the
/// device (`tom_secrets_core`); the transport (a WebSocket) is theirs.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:tom_pqc/tom_pqc.dart';

import 'handshake.dart';
import 'hkdf.dart';
import 'spake2.dart';

/// The version of the redemption's `hello`.
const int tomSecretsInvitationVersion = 1;

/// SPAKE2's associated data of a redemption.
const String tomSecretsInvitationAad = 'tsm-invite-v1';

/// SPAKE2's identity A: the device.
const String tomSecretsInvitationDeviceIdentity = 'tsm-invite-device';

/// SPAKE2's identity B: the server holding [invitation].
List<int> tomSecretsInvitationServerIdentity(String invitation) =>
    utf8.encode('tsm-invite-server\n$invitation');

/// The context of the server's signature over the transcript hash.
const String tomSecretsInvitationServerContext = 'tsm-invite-server-v1';

/// How many wrong codes an invitation takes; the last burns it.
const int tomSecretsInvitationTries = 5;

/// The longest validity of an invitation, in days (the default is 7).
const int tomSecretsInvitationMaxDays = 30;

/// How the device reaches the server (protocol.md 6.22): directly, through
/// an outbound tunnel at a relay, or a third-party tunnel end to end.
enum TomSecretsInvitationVia {
  /// `tsm-invite:https://` (R1, R2).
  direct('', 'direct'),

  /// `tsm-invite:tunnel+https://<relay>` (R3).
  tunnel('tunnel+', 'tunnel'),

  /// `tsm-invite:e2e+https://<host>` (R4).
  e2e('e2e+', 'e2e');

  const TomSecretsInvitationVia(this.prefix, this.wireName);

  /// What precedes `https://` in the link.
  final String prefix;

  /// As `owner.invite.create`'s `via` names it.
  final String wireName;
}

/// A link or code that is no invitation's: `malformed`, reason
/// `invitation`; [part] names what is wrong.
final class TomSecretsInvitationFormatException implements Exception {
  /// [part] of the link or code is wrong.
  const TomSecretsInvitationFormatException(this.part);

  /// `scheme`, `parts`, `host`, `port`, `invitation`, `fingerprint`,
  /// `secret` or `code`.
  final String part;

  @override
  String toString() => 'not an invitation ($part)';
}

final RegExp _inviteId = RegExp(r'^[a-z2-7]{16}$');
final RegExp _fingerprint = RegExp(r'^[0-9a-f]{64}$');
final RegExp _secret = RegExp(r'^[A-Za-z0-9_-]{22}$');
final RegExp _host = RegExp(
  r'^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*'
  r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$',
);

/// An invitation link,
/// `tsm-invite:[tunnel+|e2e+]https://<host>[:<port>]/<invitation>?k=<fingerprint>#<secret>`.
final class TomSecretsInvitationLink {
  /// The link's parts.
  TomSecretsInvitationLink({
    required this.via,
    required this.address,
    required this.invitation,
    required this.fingerprint,
    required this.secret,
  });

  /// Parses [text]; throws [TomSecretsInvitationFormatException].
  factory TomSecretsInvitationLink.parse(String text) {
    TomSecretsInvitationVia? via;
    var rest = '';
    for (final v in TomSecretsInvitationVia.values) {
      final scheme = 'tsm-invite:${v.prefix}https://';
      if (text.startsWith(scheme)) {
        via = v;
        rest = text.substring(scheme.length);
        break;
      }
    }
    if (via == null) throw const TomSecretsInvitationFormatException('scheme');
    final hash = rest.indexOf('#');
    if (hash < 0) throw const TomSecretsInvitationFormatException('parts');
    final secret = rest.substring(hash + 1);
    rest = rest.substring(0, hash);
    final question = rest.indexOf('?');
    if (question < 0) throw const TomSecretsInvitationFormatException('parts');
    final query = rest.substring(question + 1);
    rest = rest.substring(0, question);
    final slash = rest.indexOf('/');
    if (slash < 0) throw const TomSecretsInvitationFormatException('parts');
    final hostPort = rest.substring(0, slash);
    final invitation = rest.substring(slash + 1);
    final colon = hostPort.indexOf(':');
    final host = colon < 0 ? hostPort : hostPort.substring(0, colon);
    if (!_host.hasMatch(host)) {
      throw const TomSecretsInvitationFormatException('host');
    }
    if (colon >= 0) {
      final port = hostPort.substring(colon + 1);
      final n = int.tryParse(port);
      if (!RegExp(r'^[1-9][0-9]{0,4}$').hasMatch(port) ||
          n! > 65535 ||
          port == '443') {
        throw const TomSecretsInvitationFormatException('port');
      }
    }
    if (!_inviteId.hasMatch(invitation)) {
      throw const TomSecretsInvitationFormatException('invitation');
    }
    if (!query.startsWith('k=') || !_fingerprint.hasMatch(query.substring(2))) {
      throw const TomSecretsInvitationFormatException('fingerprint');
    }
    if (!_secret.hasMatch(secret) || !_canonicalSecret(secret)) {
      throw const TomSecretsInvitationFormatException('secret');
    }
    return TomSecretsInvitationLink(
      via: via,
      address: 'https://$hostPort',
      invitation: invitation,
      fingerprint: query.substring(2),
      secret: secret,
    );
  }

  /// How the device reaches the server.
  final TomSecretsInvitationVia via;

  /// `https://<host>[:<port>]`: the server's, or the relay's for a tunnel.
  final String address;

  /// The invitation id: 16 characters of lower-case base32.
  final String invitation;

  /// The server identity key's fingerprint, 64 lower-case hex digits.
  final String fingerprint;

  /// The link secret, base64url without padding.
  final String secret;

  /// The link secret's 16 bytes.
  Uint8List get secretBytes => base64Url.decode('$secret==');

  /// The link as text.
  String get text =>
      'tsm-invite:${via.prefix}$address/$invitation?k=$fingerprint#$secret';

  /// The redemption's WebSocket at [address] (default the link's):
  /// `wss://<host>[:<port>]/v1/invite/<invitation>`.
  Uri socketUri([String? address]) {
    final base = Uri.parse(address ?? this.address);
    return base.replace(
      scheme: base.scheme == 'http' ? 'ws' : 'wss',
      path: '/v1/invite/$invitation',
    );
  }

  @override
  String toString() =>
      'tsm-invite:${via.prefix}$address/$invitation?k=$fingerprint#…';
}

/// Whether [secret] is the canonical base64url of 16 bytes (its last
/// character's unused bits zero).
bool _canonicalSecret(String secret) {
  try {
    return _base64UrlNoPad(base64Url.decode('$secret==')) == secret;
  } on FormatException {
    return false;
  }
}

String _base64UrlNoPad(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

/// The code [input] in its normal form — the 8 digits without the hyphen,
/// or the 4 words of [words] joined by `-` in lower case — read with
/// spaces, hyphens and case ignored; null when it is no code.
String? tomSecretsInvitationCode(String input, Set<String> words) {
  final parts = [
    for (final p in input.trim().toLowerCase().split(RegExp(r'[\s-]+')))
      if (p.isNotEmpty) p,
  ];
  final joined = parts.join();
  if (RegExp(r'^[0-9]{8}$').hasMatch(joined)) return joined;
  if (parts.length == 4 && parts.every(words.contains)) return parts.join('-');
  return null;
}

/// A new verification code: 8 random digits `1234-5678`, or with [words]
/// 4 random words of that list `word-word-word-word`.
String tomSecretsInvitationNewCode({List<String>? words, Random? random}) {
  final r = random ?? Random.secure();
  if (words != null) {
    return [
      for (var i = 0; i < 4; i++) words[r.nextInt(words.length)],
    ].join('-');
  }
  final digits = [for (var i = 0; i < 8; i++) r.nextInt(10)].join();
  return '${digits.substring(0, 4)}-${digits.substring(4)}';
}

/// A new invitation id: 10 random bytes in lower-case base32 (16
/// characters).
String tomSecretsInvitationNewId({Random? random}) {
  final r = random ?? Random.secure();
  return _base32([for (var i = 0; i < 10; i++) r.nextInt(256)]);
}

/// A new link secret: 16 random bytes, base64url without padding.
String tomSecretsInvitationNewSecret({Random? random}) {
  final r = random ?? Random.secure();
  return _base64UrlNoPad([for (var i = 0; i < 16; i++) r.nextInt(256)]);
}

String _base32(List<int> bytes) {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567';
  final out = StringBuffer();
  var buffer = 0;
  var bits = 0;
  for (final b in bytes) {
    buffer = (buffer << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out.write(alphabet[(buffer >> (bits - 5)) & 31]);
      bits -= 5;
    }
  }
  if (bits > 0) out.write(alphabet[(buffer << (5 - bits)) & 31]);
  return out.toString();
}

/// SPAKE2's password scalar: HKDF-SHA-256(link secret || code, salt
/// `tsm-invite-code-v1`, info empty, 40 bytes) mod the group order, the
/// code in its normal form ([tomSecretsInvitationCode]).
BigInt tomSecretsInvitationW(List<int> linkSecret, String normalCode) =>
    tomSecretsBigEndian(
      tomSecretsHkdf(
        [...linkSecret, ...utf8.encode(normalCode)],
        salt: utf8.encode('tsm-invite-code-v1'),
        info: const [],
        length: 40,
      ),
    ) %
    tomSecretsSpake2Order;

/// The SHA-256 fingerprint of a public key, 64 lower-case hex digits.
String tomSecretsInvitationFingerprint(List<int> publicKey) =>
    crypto.sha256.convert(publicKey).toString();

/// One side's end of a redemption's channel: whole frames (each a plain
/// JSON object or a sealed box), however the transport carries them.
abstract interface class TomSecretsHandshakeChannel {
  /// Sends [frame].
  void send(Uint8List frame);

  /// The next frame, or null when the channel ended or [timeout] passed.
  Future<Uint8List?> next(Duration timeout);
}

/// Why a redemption failed.
enum TomSecretsInvitationFailure {
  /// The code (or the link secret) is wrong; [TomSecretsInvitationException
  /// .left] tries remain.
  wrongCode,

  /// The invitation is burnt, used, revoked, expired or unknown.
  closed,

  /// The server did not prove the link's identity key (`service_impostor`).
  impostor,

  /// The server refused the enrolment (`policy`, `storage`, `token`,
  /// `exists`); the invitation stays open.
  refused,

  /// A frame that does not fit, or the channel ended.
  protocol,
}

/// A redemption that failed.
final class TomSecretsInvitationException implements Exception {
  /// [failure], with the server's [reason] and [left] tries.
  const TomSecretsInvitationException(
    this.failure,
    this.message, {
    this.reason,
    this.left,
  });

  /// What failed.
  final TomSecretsInvitationFailure failure;

  /// For people.
  final String message;

  /// The server's reason (`wrong_code`, `burnt`, `used`, `policy`, ...).
  final String? reason;

  /// With [TomSecretsInvitationFailure.wrongCode]: the tries left.
  final int? left;

  @override
  String toString() => message;
}

/// The keys of a redemption after SPAKE2 and ML-KEM.
final class TomSecretsInvitationKeys {
  /// From SPAKE2's [spake] keys, the encapsulation key [ek], the
  /// [ciphertext] and the ML-KEM [secret] (overwritten).
  factory TomSecretsInvitationKeys(
    TomSecretsSpake2Keys spake,
    List<int> ek,
    List<int> ciphertext,
    Uint8List secret,
  ) {
    final th = tomSecretsHandshakeTranscriptHash(spake.tt, ek, ciphertext);
    final session = tomSecretsHandshakeSessionKey(
      spake.ke,
      secret,
      th,
      'tsm-invite-session-v1',
    );
    return TomSecretsInvitationKeys._(th, session);
  }

  TomSecretsInvitationKeys._(this.transcriptHash, this.session);

  /// SHA-256(TT || encapsulation key || ciphertext).
  final Uint8List transcriptHash;

  /// The session key.
  final Uint8List session;

  /// The device's session confirmation.
  Uint8List get confirmA => tomSecretsHmacSha256(session, [
    ...utf8.encode('tsm-invite-confirm-A'),
    ...transcriptHash,
  ]);

  /// The server's session confirmation.
  Uint8List get confirmB => tomSecretsHmacSha256(session, [
    ...utf8.encode('tsm-invite-confirm-B'),
    ...transcriptHash,
  ]);
}

/// The channel key under SPAKE2's [ke] (the ML-KEM exchange is sealed
/// with it).
Uint8List tomSecretsInvitationChannelKey(List<int> ke) =>
    tomSecretsHandshakeKey(ke, 'tsm-invite-channel-v1');

/// The frames of one redemption, on either side.
final class _Io {
  _Io(this._channel, this._timeout);

  final TomSecretsHandshakeChannel _channel;
  final Duration _timeout;
  final TomSecretsHandshakeBox _box = TomSecretsHandshakeBox();

  void plainOut(Map<String, Object?> m) =>
      _channel.send(Uint8List.fromList(utf8.encode(jsonEncode(m))));

  Future<Uint8List> _next() async {
    final frame = await _channel.next(_timeout);
    if (frame == null) {
      throw const TomSecretsInvitationException(
        TomSecretsInvitationFailure.protocol,
        'the other side closed the redemption or did not answer in time',
      );
    }
    return frame;
  }

  Future<Map<String, Object?>> plain(String op) async {
    final Object? m;
    try {
      m = jsonDecode(utf8.decode(await _next()));
    } on FormatException {
      throw const TomSecretsInvitationException(
        TomSecretsInvitationFailure.protocol,
        'a frame is no JSON',
      );
    }
    if (m is! Map) {
      throw const TomSecretsInvitationException(
        TomSecretsInvitationFailure.protocol,
        'a frame is no object',
      );
    }
    final map = m.cast<String, Object?>();
    if (map['op'] == 'error') throw _refusal(map);
    if (map['op'] != op) {
      throw TomSecretsInvitationException(
        TomSecretsInvitationFailure.protocol,
        'expected $op, got ${map['op']}',
      );
    }
    return map;
  }

  Future<void> sealOut(
    List<int> key,
    String role,
    Map<String, Object?> m,
  ) async => _channel.send(await _box.seal(key, role, m));

  Future<Map<String, Object?>> sealed(
    List<int> key,
    String role,
    String? op,
  ) async {
    final frame = await _next();
    final Map<String, Object?> m;
    try {
      m = await _box.open(key, role, frame);
    } on FormatException {
      throw const TomSecretsInvitationException(
        TomSecretsInvitationFailure.protocol,
        'a frame did not open under the redemption key',
      );
    }
    if (op != null && m['op'] != op) {
      throw TomSecretsInvitationException(
        TomSecretsInvitationFailure.protocol,
        'expected $op, got ${m['op']}',
      );
    }
    return m;
  }
}

TomSecretsInvitationException _refusal(Map<String, Object?> m) {
  final reason = '${m['reason']}';
  final left = m['left'] is int ? m['left']! as int : null;
  return switch (reason) {
    'wrong_code' => TomSecretsInvitationException(
      TomSecretsInvitationFailure.wrongCode,
      left == 0
          ? 'the link or the code is wrong; the invitation is burnt now: '
                'ask the server\'s owner for a new one'
          : 'the link or the code is wrong; $left tries are left',
      reason: reason,
      left: left,
    ),
    'burnt' ||
    'used' ||
    'revoked' ||
    'expired' ||
    'unknown' => TomSecretsInvitationException(
      TomSecretsInvitationFailure.closed,
      switch (reason) {
        'burnt' => 'the invitation is burnt (too many wrong codes)',
        'used' => 'the invitation was used already',
        'revoked' => 'the server\'s owner revoked the invitation',
        'expired' => 'the invitation expired',
        _ => 'the server does not know the invitation',
      },
      reason: reason,
    ),
    _ => TomSecretsInvitationException(
      TomSecretsInvitationFailure.protocol,
      'the server refused: $reason',
      reason: reason,
    ),
  };
}

Uint8List _bytes(Object? value) {
  if (value is! String) {
    throw const TomSecretsInvitationException(
      TomSecretsInvitationFailure.protocol,
      'a byte field is missing',
    );
  }
  try {
    return base64.decode(value);
  } on FormatException {
    throw const TomSecretsInvitationException(
      TomSecretsInvitationFailure.protocol,
      'a byte field is no base64',
    );
  }
}

/// What the device got from a redemption.
final class TomSecretsInvitationRedeemed {
  TomSecretsInvitationRedeemed._(this.serverIdentity, this.enrolled);

  /// The server's public identity key, proven under the link's fingerprint.
  final Uint8List serverIdentity;

  /// The server's `enrolled` answer: `client`, `clientName`, `realm`,
  /// `storage`, `admins`.
  final Map<String, Object?> enrolled;
}

/// The device's side (SPAKE2's A): redeems [link] with the code in its
/// normal form [normalCode] over [channel], and once the server proved the
/// link's identity key sends [enrol] (`device`, `platform`, `approverKey`,
/// `slotKey`, `linkKey`?, `create`?). Throws [TomSecretsInvitationException].
/// [x] and [kemSeed] fix the random values (tests only).
Future<TomSecretsInvitationRedeemed> tomSecretsInvitationRedeem(
  TomSecretsHandshakeChannel channel, {
  required TomSecretsInvitationLink link,
  required String normalCode,
  required Map<String, Object?> enrol,
  Duration timeout = const Duration(seconds: 30),
  BigInt? x,
  Uint8List? kemSeed,
}) async {
  final io = _Io(channel, timeout);
  io.plainOut({'op': 'hello', 'version': tomSecretsInvitationVersion});
  final hello = await io.plain('hello');
  if (hello['version'] != tomSecretsInvitationVersion) {
    throw const TomSecretsInvitationException(
      TomSecretsInvitationFailure.protocol,
      'the server speaks another invitation version',
    );
  }
  final spake = TomSecretsSpake2.a(
    tomSecretsInvitationW(link.secretBytes, normalCode),
    a: utf8.encode(tomSecretsInvitationDeviceIdentity),
    b: tomSecretsInvitationServerIdentity(link.invitation),
    aad: tomSecretsInvitationAad,
    x: x,
  );
  final TomSecretsSpake2Keys keys;
  try {
    keys = spake.finish(_bytes(hello['message']));
  } on FormatException catch (e) {
    throw TomSecretsInvitationException(
      TomSecretsInvitationFailure.protocol,
      e.message,
    );
  }
  io
    ..plainOut({'op': 'message', 'message': base64.encode(spake.message)})
    ..plainOut({'op': 'confirm', 'mac': base64.encode(keys.confirmA)});
  final confirm = await io.plain('confirm');
  if (!tomSecretsConstantTimeEqual(_bytes(confirm['mac']), keys.confirmB)) {
    // Only the holder of w answers cB: a server that does not hold the
    // invitation (or one that holds another) is caught here.
    throw const TomSecretsInvitationException(
      TomSecretsInvitationFailure.impostor,
      'the server did not prove the invitation',
      reason: 'service_impostor',
    );
  }
  final channelKey = tomSecretsInvitationChannelKey(keys.ke);
  final pair = kemSeed == null
      ? MlKem768.generateKeyPair()
      : MlKem768.keyPairFromSeed(SecretBytes.fromBytes(kemSeed));
  final TomSecretsInvitationKeys session;
  try {
    await io.sealOut(channelKey, 'A', {
      'op': 'kem',
      'encapsulationKey': base64.encode(pair.publicKey),
    });
    final kem = await io.sealed(channelKey, 'B', 'kem');
    final ciphertext = _bytes(kem['ciphertext']);
    final shared = MlKem768.decapsulate(ciphertext, pair.secretKey);
    session = TomSecretsInvitationKeys(
      keys,
      pair.publicKey,
      ciphertext,
      shared.extractBytes(),
    );
    shared.dispose();
  } finally {
    pair.dispose();
  }
  await io.sealOut(session.session, 'A', {
    'op': 'confirm',
    'mac': base64.encode(session.confirmA),
  });
  final got = await io.sealed(session.session, 'B', 'confirm');
  if (!tomSecretsConstantTimeEqual(_bytes(got['mac']), session.confirmB)) {
    throw const TomSecretsInvitationException(
      TomSecretsInvitationFailure.protocol,
      'the session key does not match',
    );
  }
  final server = await io.sealed(session.session, 'B', 'server');
  final identity = _bytes(server['identity']);
  final signature = _bytes(server['signature']);
  if (tomSecretsInvitationFingerprint(identity) != link.fingerprint ||
      identity.length != MlDsa65Ed25519.publicKeyLength ||
      !await MlDsa65Ed25519.verify(
        session.transcriptHash,
        signature,
        identity,
        context: Uint8List.fromList(
          utf8.encode(tomSecretsInvitationServerContext),
        ),
      )) {
    throw const TomSecretsInvitationException(
      TomSecretsInvitationFailure.impostor,
      'the server did not prove the identity key the link names',
      reason: 'service_impostor',
    );
  }
  await io.sealOut(session.session, 'A', {...enrol, 'op': 'enrol'});
  final answer = await io.sealed(session.session, 'B', null);
  if (answer['op'] == 'refused') {
    throw TomSecretsInvitationException(
      TomSecretsInvitationFailure.refused,
      'the server refused the enrolment: ${answer['reason']}'
      '${answer['message'] == null ? '' : ' (${answer['message']})'}',
      reason: '${answer['reason']}',
    );
  }
  if (answer['op'] != 'enrolled') {
    throw TomSecretsInvitationException(
      TomSecretsInvitationFailure.protocol,
      'expected enrolled, got ${answer['op']}',
    );
  }
  return TomSecretsInvitationRedeemed._(identity, answer);
}

/// What the server decided on an enrolment: [enrolled] (the `enrolled`
/// answer's members) or a refusal [reason] with a [message].
final class TomSecretsInvitationDecision {
  /// The device was admitted.
  const TomSecretsInvitationDecision.enrolled(
    Map<String, Object?> this.enrolled,
  ) : reason = null,
      message = null;

  /// The device was not admitted (`policy`, `storage`, `token`, `exists`);
  /// the invitation stays open.
  const TomSecretsInvitationDecision.refused(String this.reason, [this.message])
    : enrolled = null;

  /// The answer, without `op`.
  final Map<String, Object?>? enrolled;

  /// The refusal's reason.
  final String? reason;

  /// For people.
  final String? message;
}

/// What the server side needs from the invitation's holder.
abstract interface class TomSecretsInvitationHolder {
  /// Why the invitation cannot be redeemed now (`burnt`, `used`,
  /// `revoked`, `expired`, `unknown`), or null when it is open.
  Future<String?> closedReason();

  /// The password scalar `w` the server keeps.
  Future<BigInt> w();

  /// Counts a wrong confirmation; answers the tries left (0: burnt now).
  Future<int> wrongCode();

  /// The server's public identity key.
  Uint8List get identity;

  /// The composite signature of [transcriptHash] under the context
  /// [tomSecretsInvitationServerContext].
  Future<Uint8List> sign(Uint8List transcriptHash);

  /// Decides the device's [enrol] message.
  Future<TomSecretsInvitationDecision> enrol(Map<String, Object?> enrol);
}

/// The server's side (SPAKE2's B) of one redemption over [channel], for
/// [invitation] held by [holder]. Answers the decision when the device
/// reached the enrolment; throws [TomSecretsInvitationException] when it
/// did not. [y] fixes the random scalar (tests only).
Future<TomSecretsInvitationDecision> tomSecretsInvitationServe(
  TomSecretsHandshakeChannel channel, {
  required String invitation,
  required TomSecretsInvitationHolder holder,
  Duration timeout = const Duration(seconds: 30),
  BigInt? y,
}) async {
  final io = _Io(channel, timeout);
  final hello = await io.plain('hello');
  if (hello['version'] != tomSecretsInvitationVersion) {
    io.plainOut({'op': 'error', 'reason': 'version'});
    throw const TomSecretsInvitationException(
      TomSecretsInvitationFailure.protocol,
      'the device speaks another invitation version',
    );
  }
  final closed = await holder.closedReason();
  if (closed != null) {
    io.plainOut({'op': 'error', 'reason': closed});
    throw TomSecretsInvitationException(
      TomSecretsInvitationFailure.closed,
      'the invitation is not open ($closed)',
      reason: closed,
    );
  }
  final spake = TomSecretsSpake2.b(
    await holder.w(),
    a: utf8.encode(tomSecretsInvitationDeviceIdentity),
    b: tomSecretsInvitationServerIdentity(invitation),
    aad: tomSecretsInvitationAad,
    y: y,
  );
  io.plainOut({
    'op': 'hello',
    'version': tomSecretsInvitationVersion,
    'message': base64.encode(spake.message),
  });
  final message = await io.plain('message');
  final TomSecretsSpake2Keys keys;
  try {
    keys = spake.finish(_bytes(message['message']));
  } on FormatException catch (e) {
    throw TomSecretsInvitationException(
      TomSecretsInvitationFailure.protocol,
      e.message,
    );
  }
  final confirm = await io.plain('confirm');
  if (!tomSecretsConstantTimeEqual(_bytes(confirm['mac']), keys.confirmA)) {
    final left = await holder.wrongCode();
    io.plainOut({'op': 'error', 'reason': 'wrong_code', 'left': left});
    throw TomSecretsInvitationException(
      TomSecretsInvitationFailure.wrongCode,
      'the device did not prove the code',
      reason: 'wrong_code',
      left: left,
    );
  }
  io.plainOut({'op': 'confirm', 'mac': base64.encode(keys.confirmB)});

  final channelKey = tomSecretsInvitationChannelKey(keys.ke);
  final kem = await io.sealed(channelKey, 'A', 'kem');
  final ek = _bytes(kem['encapsulationKey']);
  if (ek.length != MlKem768.publicKeyLength || !MlKem768.isValidPublicKey(ek)) {
    throw const TomSecretsInvitationException(
      TomSecretsInvitationFailure.protocol,
      'not an ML-KEM-768 encapsulation key',
    );
  }
  final encapsulation = MlKem768.encapsulate(ek);
  await io.sealOut(channelKey, 'B', {
    'op': 'kem',
    'ciphertext': base64.encode(encapsulation.ciphertext),
  });
  final session = TomSecretsInvitationKeys(
    keys,
    ek,
    encapsulation.ciphertext,
    encapsulation.sharedSecret.extractBytes(),
  );
  encapsulation.sharedSecret.dispose();
  final got = await io.sealed(session.session, 'A', 'confirm');
  if (!tomSecretsConstantTimeEqual(_bytes(got['mac']), session.confirmA)) {
    throw const TomSecretsInvitationException(
      TomSecretsInvitationFailure.protocol,
      'the session key does not match',
    );
  }
  await io.sealOut(session.session, 'B', {
    'op': 'confirm',
    'mac': base64.encode(session.confirmB),
  });
  await io.sealOut(session.session, 'B', {
    'op': 'server',
    'identity': base64.encode(holder.identity),
    'signature': base64.encode(await holder.sign(session.transcriptHash)),
  });
  final enrol = await io.sealed(session.session, 'A', 'enrol');
  final decision = await holder.enrol(enrol);
  final enrolled = decision.enrolled;
  await io.sealOut(
    session.session,
    'B',
    enrolled != null
        ? {...enrolled, 'op': 'enrolled'}
        : {
            'op': 'refused',
            'reason': decision.reason,
            'message': ?decision.message,
          },
  );
  return decision;
}
