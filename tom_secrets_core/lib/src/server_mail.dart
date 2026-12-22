// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// What a read-only server sends its approvers through their relay
/// mailboxes (protocol.md 6.14, `serverMail`): its waiting requests, their
/// withdrawal, and its audit. Each package is an `age` file to one
/// approver device's slot key as a recipient (the slot key is an X-Wing key
/// pair, the hybrid type of a member key), so the relay reads none of
/// them; the mailbox is named by that recipient's fingerprint, and the
/// approver proves it with its slot secret as a member proves its member
/// key.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:tom_secrets_age/tom_secrets_age.dart';

import 'audit_chain.dart' show TomSecretsAuditEntry;
import 'outer.dart';

/// What a [TomSecretsServerMail] carries.
enum TomSecretsServerMailKind {
  /// The waiting requests (the signed object `tsm-waiting-v1`).
  waiting,

  /// Requests answered or expired since.
  withdrawn,

  /// A batch of the audit chain with its signed heads.
  audit,

  /// **[D]** An enrollment request of a machine joining a group (protocol.md
  /// 6.27): [TomSecretsServerMail.request]. Its `host` is the machine's
  /// name; what counts is the request's own signatures and proof.
  enroll;

  /// The kind written as [text], or null.
  static TomSecretsServerMailKind? of(String? text) =>
      values.where((k) => k.name == text).firstOrNull;
}

/// Why a server mail package was not taken.
final class TomSecretsServerMailException implements Exception {
  /// A refusal: [reason] `no_slot` (not for this slot key) or `malformed`.
  const TomSecretsServerMailException(this.reason, this.message);

  /// `no_slot` or `malformed`.
  final String reason;

  /// What is wrong.
  final String message;

  @override
  String toString() => 'TomSecretsServerMailException($reason): $message';
}

/// One package a read-only server sends (`serverMail`, version 1).
final class TomSecretsServerMail {
  /// A package of [kind] from [host], [sent] then.
  const TomSecretsServerMail({
    required this.host,
    required this.kind,
    required this.sent,
    this.waiting,
    this.approvalIds = const [],
    this.entries = const [],
    this.heads = const [],
    this.request,
  });

  /// **[D]** A machine's enrollment request [request] (its JSON).
  factory TomSecretsServerMail.enroll(
    String device,
    Map<String, Object?> request, {
    required DateTime sent,
  }) => TomSecretsServerMail(
    host: device,
    kind: TomSecretsServerMailKind.enroll,
    sent: sent,
    request: request,
  );

  /// The waiting requests: [waiting] is the signed object.
  factory TomSecretsServerMail.waiting(
    String host,
    Map<String, Object?> waiting, {
    required DateTime sent,
  }) => TomSecretsServerMail(
    host: host,
    kind: TomSecretsServerMailKind.waiting,
    sent: sent,
    waiting: waiting,
  );

  /// The requests [approvalIds] answered or expired.
  factory TomSecretsServerMail.withdrawn(
    String host,
    List<String> approvalIds, {
    required DateTime sent,
  }) => TomSecretsServerMail(
    host: host,
    kind: TomSecretsServerMailKind.withdrawn,
    sent: sent,
    approvalIds: approvalIds,
  );

  /// An audit batch: [entries] and the signed [heads] covering them.
  factory TomSecretsServerMail.audit(
    String host,
    List<TomSecretsAuditEntry> entries,
    List<Map<String, Object?>> heads, {
    required DateTime sent,
  }) => TomSecretsServerMail(
    host: host,
    kind: TomSecretsServerMailKind.audit,
    sent: sent,
    entries: entries,
    heads: heads,
  );

  /// The server it comes from (a check only: what counts is the signature
  /// of what it carries, under that server's approver key).
  final String host;

  /// What it carries.
  final TomSecretsServerMailKind kind;

  /// When it was sent.
  final DateTime sent;

  /// [TomSecretsServerMailKind.waiting]: the signed `tsm-waiting-v1`.
  final Map<String, Object?>? waiting;

  /// [TomSecretsServerMailKind.withdrawn]: the requests that ended.
  final List<String> approvalIds;

  /// [TomSecretsServerMailKind.audit]: the entries.
  final List<TomSecretsAuditEntry> entries;

  /// [TomSecretsServerMailKind.audit]: the signed heads.
  final List<Map<String, Object?>> heads;

  /// **[D]** [TomSecretsServerMailKind.enroll]: the enrollment request.
  final Map<String, Object?>? request;

  /// The plaintext of the package (`serverMail`, common.json).
  Map<String, Object?> toJson() => {
    'version': 1,
    'host': host,
    'kind': kind.name,
    'sent': sent.toUtc().toIso8601String(),
    if (waiting != null)
      'waiting': base64.encode(utf8.encode(jsonEncode(waiting))),
    if (kind == TomSecretsServerMailKind.withdrawn) 'approvalIds': approvalIds,
    if (kind == TomSecretsServerMailKind.audit) ...{
      'entries': [for (final e in entries) e.toJson()],
      'heads': heads,
    },
    'request': ?request,
  };

  /// The package of [json]. Throws [TomSecretsServerMailException].
  static TomSecretsServerMail fromJson(Map<String, Object?> json) {
    Never bad(String why) =>
        throw TomSecretsServerMailException('malformed', why);
    if (json['version'] != 1) bad('not version 1');
    final host = json['host'];
    final kind = TomSecretsServerMailKind.of(json['kind'] as String?);
    final sent = DateTime.tryParse('${json['sent']}');
    if (host is! String || kind == null || sent == null) {
      bad('no host, kind or time');
    }
    try {
      return TomSecretsServerMail(
        host: host,
        kind: kind,
        sent: sent.toUtc(),
        waiting: kind == TomSecretsServerMailKind.waiting
            ? (jsonDecode(utf8.decode(base64.decode('${json['waiting']}')))
                      as Map)
                  .cast<String, Object?>()
            : null,
        approvalIds: [
          for (final id in (json['approvalIds'] as List? ?? const [])) '$id',
        ],
        entries: [
          for (final e in (json['entries'] as List? ?? const []))
            TomSecretsAuditEntry.fromJson((e as Map).cast<String, Object?>()),
        ],
        heads: [
          for (final h in (json['heads'] as List? ?? const []))
            (h as Map).cast<String, Object?>(),
        ],
        request: kind == TomSecretsServerMailKind.enroll
            ? (json['request']! as Map).cast<String, Object?>()
            : null,
      );
    } on TomSecretsServerMailException {
      rethrow;
    } on Object catch (e) {
      bad('the content: $e');
    }
  }
}

/// [slot] as an `age` recipient: the hybrid X-Wing type of a member key.
TomSecretsAgeRecipient tomSecretsSlotRecipient(TomSecretsSlotPublicKey slot) =>
    TomSecretsAgeRecipient.hybrid(slot.bytes);

/// The relay mailbox of the device whose slot key is [slot]: the
/// fingerprint of [tomSecretsSlotRecipient], as a member's mailbox is named
/// by its member key's.
String tomSecretsSlotMailbox(TomSecretsSlotPublicKey slot) =>
    tomSecretsSlotRecipient(slot).fingerprint;

/// The member key of the slot key pair [pair]: what reads and proves its
/// relay mailbox. The caller disposes it.
Future<TomSecretsMemberKey> tomSecretsSlotMemberKey(
  TomSecretsSlotKeyPair pair,
) => TomSecretsMemberKey.fromSeed(pair.secret);

/// [mail] as an `age` package to the device whose slot key is [to].
Future<Uint8List> tomSecretsSealServerMail(
  TomSecretsServerMail mail, {
  required TomSecretsSlotPublicKey to,
}) => tomSecretsAgeEncrypt(utf8.encode(jsonEncode(mail.toJson())), [
  tomSecretsSlotRecipient(to),
]);

/// The package [bytes] opened with [me] (a slot's member key, from
/// [tomSecretsSlotMemberKey]). Throws [TomSecretsServerMailException].
Future<TomSecretsServerMail> tomSecretsOpenServerMail(
  Uint8List bytes, {
  required TomSecretsMemberKey me,
}) async {
  final Uint8List plain;
  try {
    plain = await tomSecretsAgeDecrypt(bytes, [
      TomSecretsAgeHybridIdentity(me),
    ]);
  } on Object {
    throw const TomSecretsServerMailException(
      'no_slot',
      'the package is not for this device',
    );
  }
  final Object? json;
  try {
    json = jsonDecode(utf8.decode(plain));
  } on Object {
    throw const TomSecretsServerMailException('malformed', 'no JSON');
  }
  if (json is! Map) {
    throw const TomSecretsServerMailException('malformed', 'no JSON object');
  }
  return TomSecretsServerMail.fromJson(json.cast<String, Object?>());
}
