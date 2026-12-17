// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Invitations (protocol.md 6.19): tsm's link (`tsm-invite:`), its
/// labels and its errors over `tom_secure_link`'s invitation core, which
/// runs the redemption on both sides — SPAKE2 over the link secret and the
/// code (associated data `tsm-invite-v1`), the ML-KEM-768 exchange inside
/// it, the session key mixing both, the server proving its identity key
/// under the link's fingerprint, then the device's enrolment. Shared by the
/// server (`tom_secrets_relay`) and the device (`tom_secrets_core`); the
/// transport (a WebSocket) is theirs.
library;

import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:tom_secure_link/tom_secure_link.dart';

/// tsm's invitation protocol: the labels of `tsm-invite` (SPAKE2's
/// associated data `tsm-invite-v1`, its identities `tsm-invite-device` and
/// `tsm-invite-server` with the invitation id, the code salt, the channel,
/// session and confirmation labels, the server's signature context
/// `tsm-invite-server-v1`) and links of the scheme `tsm-invite`.
final TomInvitationProtocol tomSecretsInvitationProtocol =
    TomInvitationProtocol.fromPrefix('tsm-invite');

/// The context of the server's signature over the transcript hash.
const String tomSecretsInvitationServerContext = 'tsm-invite-server-v1';

/// How many wrong codes an invitation takes; the last burns it.
const int tomSecretsInvitationTries = 5;

/// The longest validity of an invitation, in days (the default is 7).
const int tomSecretsInvitationMaxDays = 30;

/// How the device reaches the server (protocol.md 6.22): directly, through
/// an outbound tunnel at a relay, or a third-party tunnel end to end.
enum TomSecretsInvitationVia {
  /// Directly (`tsm-invite:https://…`).
  direct(TomInvitationVia.direct, 'direct'),

  /// Through the server's outbound tunnel at a relay
  /// (`tsm-invite:tunnel+https://<relay>/…`).
  tunnel(TomInvitationVia.tunnel, 'tunnel'),

  /// Through a third-party tunnel, end to end (`tsm-invite:e2e+https://…`).
  e2e(TomInvitationVia.e2e, 'e2e');

  const TomSecretsInvitationVia(this.via, this.wireName);

  /// The way as `tom_secure_link` names it.
  final TomInvitationVia via;

  /// The scheme's prefix after `tsm-invite:`.
  String get prefix => via.prefix;

  /// The name in files and status (`direct`, `tunnel`, `e2e`).
  final String wireName;

  static TomSecretsInvitationVia _of(TomInvitationVia via) =>
      values.firstWhere((v) => v.via == via);
}

/// A text that is not an invitation link: which [TomInvitationFormatException
/// .part] is wrong.
typedef TomSecretsInvitationFormatException = TomInvitationFormatException;

/// An invitation link (protocol.md 6.19):
/// `tsm-invite:[tunnel+|e2e+]https://<host>[:<port>]/<invitation>?k=<fingerprint>#<secret>`.
final class TomSecretsInvitationLink {
  /// The link's parts.
  TomSecretsInvitationLink({
    required TomSecretsInvitationVia via,
    required String address,
    required String invitation,
    required String fingerprint,
    required String secret,
  }) : link = TomInvitationLink(
         scheme: tomSecretsInvitationProtocol.scheme,
         via: via.via,
         address: address,
         invitation: invitation,
         fingerprint: fingerprint,
         secret: secret,
       );

  TomSecretsInvitationLink._(this.link);

  /// Parses [text]; throws [TomSecretsInvitationFormatException].
  factory TomSecretsInvitationLink.parse(String text) =>
      TomSecretsInvitationLink._(
        TomInvitationLink.parse(
          text,
          scheme: tomSecretsInvitationProtocol.scheme,
        ),
      );

  /// The link as `tom_secure_link` reads it.
  final TomInvitationLink link;

  /// How the device reaches the server.
  TomSecretsInvitationVia get via => TomSecretsInvitationVia._of(link.via);

  /// `https://<host>[:<port>]`: the server's, or the relay's for a tunnel.
  String get address => link.address;

  /// The invitation id: 16 characters of lower-case base32.
  String get invitation => link.invitation;

  /// The server identity key's fingerprint, 64 lower-case hex digits.
  String get fingerprint => link.fingerprint;

  /// The link secret, base64url without padding.
  String get secret => link.secret;

  /// The link secret's 16 bytes.
  Uint8List get secretBytes => link.secretBytes;

  /// The link as text.
  String get text => link.text;

  /// The redemption's WebSocket at [address] (default the link's):
  /// `wss://<host>[:<port>]/v1/invite/<invitation>`.
  Uri socketUri([String? address]) => link.socketUri(address: address);

  @override
  String toString() => link.toString();
}

/// The code [input] in its normal form — the 8 digits without the hyphen,
/// or the 4 words of [words] joined by `-` in lower case — read with
/// spaces, hyphens and case ignored; null when it is no code.
String? tomSecretsInvitationCode(String input, Set<String> words) =>
    tomInvitationCode(input, words);

/// A new verification code: 8 digits as `1234-5678`, or 4 of [words].
String tomSecretsInvitationNewCode({List<String>? words, Random? random}) =>
    tomInvitationNewCode(words: words, random: random);

/// A new invitation id: 16 characters of lower-case base32.
String tomSecretsInvitationNewId({Random? random}) =>
    tomInvitationNewId(random: random);

/// A new link secret: 16 random bytes as base64url without padding.
String tomSecretsInvitationNewSecret({Random? random}) =>
    tomInvitationNewSecret(random: random);

/// SPAKE2's password scalar: HKDF-SHA-256(link secret || code, salt
/// `tsm-invite-code-v1`, info empty, 40 bytes) mod the group order, the
/// code in its normal form ([tomSecretsInvitationCode]).
BigInt tomSecretsInvitationW(List<int> linkSecret, String normalCode) =>
    tomSecretsInvitationProtocol.w(linkSecret, normalCode);

/// The SHA-256 fingerprint of a public key, 64 lower-case hex digits.
String tomSecretsInvitationFingerprint(List<int> publicKey) =>
    crypto.sha256.convert(publicKey).toString();

/// One side's end of a handshake's channel: whole frames (each a plain JSON
/// object or a sealed box), however the transport carries them.
typedef TomSecretsHandshakeChannel = TomHandshakeFrames;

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

  /// A frame that does not fit, another version, or the channel ended.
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

  /// `tom_secure_link`'s failure [e] in tsm's words.
  factory TomSecretsInvitationException.of(TomSecureLinkException e) {
    final failure = switch (e.failure) {
      TomSecureLinkFailure.wrongCode => TomSecretsInvitationFailure.wrongCode,
      TomSecureLinkFailure.closed => TomSecretsInvitationFailure.closed,
      TomSecureLinkFailure.impostor => TomSecretsInvitationFailure.impostor,
      TomSecureLinkFailure.refused => TomSecretsInvitationFailure.refused,
      TomSecureLinkFailure.version ||
      TomSecureLinkFailure.protocol => TomSecretsInvitationFailure.protocol,
    };
    final message = switch (e.reason) {
      'wrong_code' when e.left == 0 =>
        'the link or the code is wrong; the invitation is burnt now: '
            'ask the server\'s owner for a new one',
      'revoked' => 'the server\'s owner revoked the invitation',
      _ => e.message,
    };
    return TomSecretsInvitationException(
      failure,
      message,
      reason: e.reason,
      left: e.left,
    );
  }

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
  try {
    final redeemed = await tomInvitationRedeem(
      channel,
      protocol: tomSecretsInvitationProtocol,
      link: link.link,
      normalCode: normalCode,
      enrol: enrol,
      timeout: timeout,
      x: x,
      kemSeed: kemSeed,
    );
    return TomSecretsInvitationRedeemed._(
      redeemed.serverIdentity,
      redeemed.enrolled,
    );
  } on TomSecureLinkException catch (e) {
    throw TomSecretsInvitationException.of(e);
  }
}

/// What the server decided on an enrolment: the `enrolled` answer's members,
/// or a refusal's reason (`policy`, `storage`, `token`, `exists`) with a
/// message; the invitation stays open after a refusal.
typedef TomSecretsInvitationDecision = TomInvitationDecision;

/// What the server side needs from the invitation's holder: whether it is
/// open, the password scalar `w`, counting a wrong code, the identity key
/// and its signature under [tomSecretsInvitationServerContext], and the
/// enrolment's decision.
typedef TomSecretsInvitationHolder = TomInvitationHolder;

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
  try {
    return await tomInvitationServe(
      channel,
      protocol: tomSecretsInvitationProtocol,
      invitation: invitation,
      holder: holder,
      timeout: timeout,
      y: y,
    );
  } on TomSecureLinkException catch (e) {
    throw TomSecretsInvitationException.of(e);
  }
}
