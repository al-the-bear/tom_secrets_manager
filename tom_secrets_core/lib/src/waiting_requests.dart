// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The waiting requests a host publishes for its approvers (protocol.md
/// 7.5, the approval watch): while requests wait on it with an approval
/// code (no approver connected), the host writes them beside the primary
/// vault, so a trusted device that cannot reach it lists and answers them
/// through the vault repository.
///
/// The file `waiting/<host>.tsmx` holds the list as a signed object
/// (`tsm-waiting-v1`, signed by the host's own approver key), encrypted as a
/// format-2 outer file to the slot keys of the host's approvers and its own:
/// only they read it, and a watcher takes it only when the host's approver
/// key signed it. It never carries a value: per request the approval id
/// and code, when it waits since and until, the measured program and the
/// references with the entries they resolve to.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:tom_secrets_age/tom_secrets_age.dart';
import 'outer.dart';

/// The folder beside the primary vault the waiting requests go to.
const String tomSecretsWaitingFolder = 'waiting';

/// At most this many requests are published per host (the oldest are left
/// out).
const int tomSecretsWaitingMaxRequests = 32;

/// At most this many bytes of JSON are published per host.
const int tomSecretsWaitingMaxBytes = 64 * 1024;

/// The file of [host]'s waiting requests beside the primary vault. Throws
/// [ArgumentError] for a host name that is no single path segment.
String tomSecretsWaitingPath(String host) {
  if (!RegExp(r'^[A-Za-z0-9._-]{1,128}$').hasMatch(host) ||
      host == '.' ||
      host == '..') {
    throw ArgumentError.value(host, 'host', 'no host name');
  }
  return '$tomSecretsWaitingFolder/$host$tomSecretsOuterSuffix';
}

/// A host's waiting requests as a watcher read them.
final class TomSecretsWaitingList {
  /// [requests] of [host], published at [published].
  const TomSecretsWaitingList(this.host, this.published, this.requests);

  /// The host that published them.
  final String host;

  /// When it published them.
  final DateTime published;

  /// The requests, oldest first: each `approvalId`, `approvalCode`,
  /// `since`, `expires`, `identity`, `refs`, `resolved` (and the hints an
  /// `approval_needed` event carries).
  final List<Map<String, Object?>> requests;

  /// The requests still waiting at [now] (their `expires` not passed).
  List<Map<String, Object?>> current(DateTime now) => [
    for (final r in requests)
      if (DateTime.tryParse('${r['expires']}')?.isAfter(now) ?? false) r,
  ];
}

/// Why a waiting-requests file was not taken.
final class TomSecretsWaitingException implements Exception {
  /// A refusal [reason] (`no_slot`, `unsigned`, `malformed`) and [message].
  const TomSecretsWaitingException(this.reason, this.message);

  /// `no_slot` (this device has no slot in it), `unsigned` (not signed by
  /// the host's approver key) or `malformed`.
  final String reason;

  /// What is wrong.
  final String message;

  @override
  String toString() => 'TomSecretsWaitingException($reason): $message';
}

/// [requests] trimmed to the limits: the newest [tomSecretsWaitingMaxRequests]
/// whose JSON stays within [tomSecretsWaitingMaxBytes].
List<Map<String, Object?>> _withinLimits(List<Map<String, Object?>> requests) {
  var kept = requests.length > tomSecretsWaitingMaxRequests
      ? requests.sublist(requests.length - tomSecretsWaitingMaxRequests)
      : requests;
  while (kept.isNotEmpty &&
      utf8.encode(jsonEncode(kept)).length > tomSecretsWaitingMaxBytes) {
    kept = kept.sublist(1);
  }
  return kept;
}

/// The signed object `tsm-waiting-v1` of [host]'s waiting [requests] at
/// [published], signed with the host's own approver key [signer], the
/// requests kept within the limits: what the waiting file seals and what a
/// read-only server puts into its approvers' relay mailboxes (protocol.md
/// 6.14).
Future<Map<String, Object?>> tomSecretsSignWaiting({
  required String host,
  required List<Map<String, Object?>> requests,
  required DateTime published,
  required TomSecretsApproverKey signer,
  String? realm,
}) => signer.signObject(TomSecretsSignedLabels.waiting, {
  'host': host,
  'published': published.toUtc().toIso8601String(),
  'requests': jsonEncode(_withinLimits(requests)),
}, realm: realm);

/// The file of [host]'s waiting [requests] at [published]: signed with the
/// host's own approver key [signer] and encrypted to [readers] (the slot
/// keys of the host's approvers and its own; at least one). The requests
/// are kept within the limits, oldest left out first.
Future<Uint8List> tomSecretsSealWaiting({
  required String host,
  required List<Map<String, Object?>> requests,
  required DateTime published,
  required TomSecretsApproverKey signer,
  required List<TomSecretsSlotPublicKey> readers,
  String? realm,
}) async {
  if (readers.isEmpty) {
    throw ArgumentError.value(readers, 'readers', 'no reader');
  }
  final signed = await tomSecretsSignWaiting(
    host: host,
    requests: requests,
    published: published,
    signer: signer,
    realm: realm,
  );
  return tomSecretsOuterEncryptDevices(
    Uint8List.fromList(utf8.encode(jsonEncode(signed))),
    path: tomSecretsWaitingPath(host),
    recovery: readers.first,
    devices: readers.sublist(1),
  );
}

/// [host]'s waiting requests from its [file], opened with this device's
/// slot [secret] and taken only when [hostKey] (the host's approver key, its
/// device record) signed them. Throws [TomSecretsWaitingException].
Future<TomSecretsWaitingList> tomSecretsOpenWaiting(
  Uint8List file, {
  required String host,
  required TomSecretsSlotKeyPair secret,
  required TomSecretsApproverPublicKey hostKey,
  String? realm,
}) async {
  final Uint8List content;
  try {
    content = await tomSecretsOuterDecrypt(
      file,
      path: tomSecretsWaitingPath(host),
      keys: const [],
      slotSecrets: [secret],
    );
  } on FormatException catch (e) {
    throw TomSecretsWaitingException('malformed', e.message);
  } on Object {
    throw const TomSecretsWaitingException(
      'no_slot',
      'this device has no slot in the waiting requests',
    );
  }
  final Map<String, Object?> object;
  try {
    object = (jsonDecode(utf8.decode(content)) as Map).cast<String, Object?>();
  } on Object {
    throw const TomSecretsWaitingException('malformed', 'no JSON object');
  }
  return tomSecretsVerifyWaiting(
    object,
    host: host,
    hostKey: hostKey,
    realm: realm,
  );
}

/// [host]'s waiting requests from the signed object [object]
/// (`tsm-waiting-v1`), taken only when [hostKey] (the host's approver key,
/// its device record) signed it. Throws [TomSecretsWaitingException]
/// (`unsigned`, `malformed`).
Future<TomSecretsWaitingList> tomSecretsVerifyWaiting(
  Map<String, Object?> object, {
  required String host,
  required TomSecretsApproverPublicKey hostKey,
  String? realm,
}) async {
  if (object['host'] != host ||
      await tomSecretsAcceptedBy(TomSecretsSignedLabels.waiting, object, [
            hostKey,
          ], realm: realm) ==
          null) {
    throw TomSecretsWaitingException(
      'unsigned',
      'the waiting requests are not signed by $host',
    );
  }
  final published = DateTime.tryParse('${object['published']}');
  final List<Map<String, Object?>> requests;
  try {
    requests = [
      for (final r in jsonDecode('${object['requests']}') as List)
        (r as Map).cast<String, Object?>(),
    ];
  } on Object {
    throw const TomSecretsWaitingException('malformed', 'no request list');
  }
  if (published == null) {
    throw const TomSecretsWaitingException('malformed', 'no time');
  }
  return TomSecretsWaitingList(host, published.toUtc(), requests);
}
