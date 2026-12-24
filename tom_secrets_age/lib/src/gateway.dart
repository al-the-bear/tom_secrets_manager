// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** L-B, the network gateway's session (protocol.md 6.30): the
/// binding a function's platform proof carries, the bytes the gateway
/// member signs with its identity key, and the function's check of a
/// session against the group's approver keys.
///
/// A function sends `gateway.auth {proof, nonce}`; the proof's binding is
/// the SHA-256 (lower-case hex) of `lps("tsm-gateway-v1") || lps(group) ||
/// nonce`. The member answers `gateway.session {token, expires, subject,
/// identity, group, tls, signature}`: `signature` its identity key's
/// composite signature, context `tsm-gateway-v1`, over `nonce ||
/// lps(subject) || lps(token) || lps(tls)`, `tls` the SHA-256 (hex) of the
/// TLS certificate it serves, so a function talks on only over a
/// connection to that member; `group` the approvers' `tsm-groupmembers-v1`
/// statement listing the member's identity fingerprint as active.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

import 'signed_objects.dart' show TomSecretsApproverPublicKey;
import 'workload_documents.dart'
    show TomSecretsWorkloadLabels, tomSecretsWorkloadSignedBy;

/// The context of a gateway session's signature and of its binding.
const String tomSecretsGatewayContext = 'tsm-gateway-v1';

/// How long a gateway session lasts.
const Duration tomSecretsGatewaySessionLifetime = Duration(minutes: 15);

Uint8List _lp(List<int> data) {
  final out = BytesBuilder(copy: false)
    ..add([
      data.length >> 24 & 0xff,
      data.length >> 16 & 0xff,
      data.length >> 8 & 0xff,
      data.length & 0xff,
    ])
    ..add(data);
  return out.takeBytes();
}

Uint8List _lps(String text) => _lp(utf8.encode(text));

/// The binding a platform proof for a session with [group] carries:
/// SHA-256 (hex) of `lps("tsm-gateway-v1") || lps(group) || nonce`.
String tomSecretsGatewayBinding(String group, List<int> nonce) => crypto.sha256
    .convert([..._lps(tomSecretsGatewayContext), ..._lps(group), ...nonce])
    .toString();

/// The bytes a gateway member signs for a session: `nonce || lps(subject) ||
/// lps(token) || lps(tls)`.
Uint8List tomSecretsGatewaySessionBytes({
  required List<int> nonce,
  required String subject,
  required String token,
  required String tls,
}) => Uint8List.fromList([
  ...nonce,
  ..._lps(subject),
  ..._lps(token),
  ..._lps(tls),
]);

/// A gateway session a function refused: [reason] `format`, `group` (no
/// configured approver signed the member statement, or another group's),
/// `member` (the statement lists the signer not as an active member),
/// `signature` (the session's signature does not verify), `tls` (the
/// connection's certificate is not the one signed), `expired`.
final class TomSecretsGatewaySessionException implements Exception {
  /// A refusal of [reason], told by [message].
  const TomSecretsGatewaySessionException(this.reason, this.message);

  /// Why.
  final String reason;

  /// What is wrong.
  final String message;

  @override
  String toString() => 'gateway session refused ($reason): $message';
}

/// A gateway session a function checked.
final class TomSecretsGatewaySession {
  const TomSecretsGatewaySession._({
    required this.token,
    required this.expires,
    required this.subject,
    required this.member,
  });

  /// The session token (`Authorization: Tsm <token>`).
  final String token;

  /// When it ends.
  final DateTime expires;

  /// The subject the gateway mapped the function's identity to.
  final String subject;

  /// The member that answered (its device name in the statement).
  final String member;
}

/// Checks the gateway's answer [session] (`gateway.session`) to the
/// function's `gateway.auth` with [nonce] for [group]: the member statement
/// signed by one of [approvers] for [group], naming the identity key's
/// fingerprint ([fingerprint]) as an active member; the session's signature
/// by that key ([verifyIdentity], the composite ML-DSA-65 and Ed25519
/// check); the signed TLS certificate hash equal to [tls] (the connection's
/// certificate, SHA-256 hex); not expired at [now]. Throws
/// [TomSecretsGatewaySessionException].
Future<TomSecretsGatewaySession> tomSecretsCheckGatewaySession(
  Map<String, Object?> session, {
  required List<int> nonce,
  required String group,
  required Iterable<TomSecretsApproverPublicKey> approvers,
  required String tls,
  required String Function(List<int> publicKey) fingerprint,
  required Future<bool> Function(
    Uint8List publicKey,
    Uint8List message,
    Uint8List signature,
    Uint8List context,
  )
  verifyIdentity,
  DateTime? now,
}) async {
  Never refuse(String reason, String message) =>
      throw TomSecretsGatewaySessionException(reason, message);
  final token = session['token'];
  final subject = session['subject'];
  final expiresText = session['expires'];
  final identityText = session['identity'];
  final signedTls = session['tls'];
  final statement = session['group'];
  final signatureText = session['signature'];
  if (session['op'] != 'gateway.session' ||
      token is! String ||
      subject is! String ||
      expiresText is! String ||
      identityText is! String ||
      signedTls is! String ||
      statement is! Map ||
      signatureText is! String) {
    refuse('format', 'not a gateway.session');
  }
  final expires = DateTime.tryParse(expiresText)?.toUtc();
  if (expires == null) refuse('format', 'no expiry');
  if (!expires.isAfter((now ?? DateTime.now()).toUtc())) {
    refuse('expired', 'the session expired at $expiresText');
  }
  final Uint8List identity;
  final Uint8List signature;
  try {
    identity = base64.decode(identityText);
    signature = base64.decode(signatureText);
  } on FormatException {
    refuse('format', 'the identity or signature is no base64');
  }
  final members = statement.cast<String, Object?>();
  if (members['group'] != group ||
      await tomSecretsWorkloadSignedBy(
            TomSecretsWorkloadLabels.groupMembers,
            members,
            approvers,
          ) ==
          null) {
    refuse(
      'group',
      'the member statement is not signed by an approver of $group this '
          'function trusts',
    );
  }
  final id = fingerprint(identity);
  final member = [
    for (final m in members['members'] as List? ?? const [])
      if (m is Map && m['identity'] == id && m['state'] == 'active') m,
  ].firstOrNull;
  if (member == null) {
    refuse('member', 'the gateway is not an active member of $group');
  }
  if (!await verifyIdentity(
    identity,
    tomSecretsGatewaySessionBytes(
      nonce: nonce,
      subject: subject,
      token: token,
      tls: signedTls,
    ),
    signature,
    Uint8List.fromList(utf8.encode(tomSecretsGatewayContext)),
  )) {
    refuse('signature', 'the session is not signed by the member');
  }
  if (signedTls != tls) {
    refuse(
      'tls',
      'the connection\'s certificate is not the one the member signed',
    );
  }
  return TomSecretsGatewaySession._(
    token: token,
    expires: expires,
    subject: subject,
    member: '${member['device']}',
  );
}
