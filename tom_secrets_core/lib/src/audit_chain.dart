// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The audit chain a device ships to its approvers (protocol.md 7.7): an
/// audit log a compromised device cannot erase or rewrite unnoticed.
///
/// - **The chain.** Every shipped record is an entry with a sequence number
///   (`seq`, from 1) and the hash of the entry before it (`prev`, SHA-256 of
///   its canonical encoding, [TomSecretsAuditEntry.hash]; 64 zeros before
///   the first). A gap, a reordering or a changed record breaks it there.
/// - **The signed head.** The device signs its chain head (`tsm-audithead-v1`:
///   host, seq, hash, time) with its own approver key, every 100 entries or
///   every minute, and at least every hour (a heartbeat), so an approver
///   sees how far it is behind.
/// - **The repository batch.** When no approver is connected, the entries
///   go beside the primary vault as `hosts/<host>.audit/<from>-<to>.tsmx`,
///   a format-2 outer file sealed to the approvers' slot keys
///   ([tomSecretsSealAuditBatch]).
/// - **The approver's view.** [TomSecretsAuditHostState] keeps how far a
///   host's chain is verified, and [TomSecretsAuditHostState.alert] says
///   when it is behind (24 hours, 7 days on a development profile), broken,
///   or carries entries no signed head covers.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

import 'outer.dart';
import 'signed_objects.dart';

/// The `prev` of the first entry: 64 zeros.
final String tomSecretsAuditGenesis = '0' * 64;

/// The suffix of a host's audit folder beside the primary vault.
const String tomSecretsAuditFolderSuffix = '.audit';

/// At most this many entries go into one link message or repository batch.
const int tomSecretsAuditBatchMax = 1000;

/// How long entries may wait for a signed head before an approver flags
/// them as unsigned.
const Duration tomSecretsAuditUnsignedAfter = Duration(minutes: 10);

/// How far behind a host may be before its approvers alert: on
/// `production`.
const Duration tomSecretsAuditLagProduction = Duration(hours: 24);

/// How far behind a host may be before its approvers alert: on a
/// development profile.
const Duration tomSecretsAuditLagDevelopment = Duration(days: 7);

String _checkedHost(String host) {
  if (!RegExp(r'^[A-Za-z0-9._-]{1,128}$').hasMatch(host) ||
      host == '.' ||
      host == '..') {
    throw ArgumentError.value(host, 'host', 'no host name');
  }
  return host;
}

/// [host]'s audit folder beside the primary vault: `hosts/<host>.audit`.
/// Throws [ArgumentError] for a host name that is no single path segment.
String tomSecretsAuditFolder(String host) =>
    'hosts/${_checkedHost(host)}$tomSecretsAuditFolderSuffix';

/// The file of [host]'s entries [from] to [to] beside the primary vault:
/// `hosts/<host>.audit/<from>-<to>.tsmx`, the numbers 12 digits wide.
String tomSecretsAuditBatchPath(String host, int from, int to) {
  String n(int v) => v.toString().padLeft(12, '0');
  return '${tomSecretsAuditFolder(host)}/${n(from)}-${n(to)}'
      '$tomSecretsOuterSuffix';
}

/// The range of a batch file named by [tomSecretsAuditBatchPath] (its path
/// or its name), or null for another file.
({int from, int to})? tomSecretsAuditBatchRange(String path) {
  final m = RegExp(
    '(\\d{12})-(\\d{12})${RegExp.escape(tomSecretsOuterSuffix)}\$',
  ).firstMatch(path);
  if (m == null) return null;
  final from = int.parse(m[1]!);
  final to = int.parse(m[2]!);
  return from <= to ? (from: from, to: to) : null;
}

/// [value] as canonical JSON: object members sorted by name at every
/// depth, no white space. Strings, numbers, booleans, null, lists and
/// string-keyed maps only.
String tomSecretsCanonicalJson(Object? value) => jsonEncode(_sorted(value));

Object? _sorted(Object? v) => switch (v) {
  final Map<dynamic, dynamic> m => {
    for (final k in (m.keys.map((k) => '$k').toList()..sort()))
      k: _sorted(m[k]),
  },
  final List<dynamic> l => [for (final e in l) _sorted(e)],
  _ => v,
};

/// One shipped audit record: its [seq], the hash of the entry before it
/// ([prev]) and the [record] (`TomSecretsAuditRecord.toJson`, never a
/// value).
final class TomSecretsAuditEntry {
  /// Entry [seq] after [prev] holding [record].
  const TomSecretsAuditEntry({
    required this.seq,
    required this.prev,
    required this.record,
  });

  /// The entry after the one of [seq] - 1 whose hash is [prev].
  factory TomSecretsAuditEntry.after(
    int seq,
    String prev,
    Map<String, Object?> record,
  ) => TomSecretsAuditEntry(seq: seq + 1, prev: prev, record: record);

  /// From [toJson]; throws [FormatException].
  factory TomSecretsAuditEntry.fromJson(Map<String, Object?> json) {
    final seq = json['seq'];
    final prev = json['prev'];
    final record = json['record'];
    if (seq is! int ||
        seq < 1 ||
        prev is! String ||
        !RegExp(r'^[0-9a-f]{64}$').hasMatch(prev) ||
        record is! Map) {
      throw const FormatException('no audit entry');
    }
    return TomSecretsAuditEntry(
      seq: seq,
      prev: prev,
      record: record.cast<String, Object?>(),
    );
  }

  /// Its sequence number, from 1.
  final int seq;

  /// The hash of the entry before it ([tomSecretsAuditGenesis] before the
  /// first).
  final String prev;

  /// The record.
  final Map<String, Object?> record;

  /// SHA-256 (hex) of its canonical encoding ([tomSecretsCanonicalJson] of
  /// [toJson]).
  String get hash => crypto.sha256
      .convert(utf8.encode(tomSecretsCanonicalJson(toJson())))
      .toString();

  /// `{seq, prev, record}`.
  Map<String, Object?> toJson() => {'seq': seq, 'prev': prev, 'record': record};
}

/// A signed chain head.
final class TomSecretsAuditHead {
  const TomSecretsAuditHead._(
    this.host,
    this.seq,
    this.hash,
    this.time,
    this.object,
  );

  /// The head of [object] as written, or null when its members do not read
  /// (its signature is not checked: [tomSecretsVerifyAuditHead]).
  static TomSecretsAuditHead? parse(Map<String, Object?> object) {
    final host = object['host'];
    final seq = int.tryParse('${object['seq']}');
    final hash = object['hash'];
    final time = DateTime.tryParse('${object['time']}');
    if (host is! String ||
        seq == null ||
        seq < 0 ||
        hash is! String ||
        time == null) {
      return null;
    }
    return TomSecretsAuditHead._(host, seq, hash, time.toUtc(), object);
  }

  /// The device whose chain it is.
  final String host;

  /// The sequence number of the head entry (0: no entry yet).
  final int seq;

  /// That entry's hash ([tomSecretsAuditGenesis] when [seq] is 0).
  final String hash;

  /// When the device signed it.
  final DateTime time;

  /// The signed object, as shipped.
  final Map<String, Object?> object;
}

/// The chain head of [host] at [seq] with [hash], signed at [time] with
/// the device's approver [key] (`tsm-audithead-v1`).
Future<Map<String, Object?>> tomSecretsSignAuditHead({
  required String host,
  required int seq,
  required String hash,
  required DateTime time,
  required TomSecretsApproverKey key,
}) => key.signObject(TomSecretsSignedLabels.auditHead, {
  'host': host,
  'seq': '$seq',
  'hash': hash,
  'time': time.toUtc().toIso8601String(),
});

/// [object] as a head of [host]'s chain when [key] (the host's approver
/// key) signed it with both algorithms; null otherwise.
Future<TomSecretsAuditHead?> tomSecretsVerifyAuditHead(
  Map<String, Object?> object, {
  required String host,
  required TomSecretsApproverPublicKey key,
}) async {
  final head = TomSecretsAuditHead.parse(object);
  if (head == null || head.host != host) return null;
  final accepted = await tomSecretsAcceptedBy(
    TomSecretsSignedLabels.auditHead,
    object,
    [key],
  );
  return accepted == null ? null : head;
}

/// Where a chain breaks.
enum TomSecretsAuditBreak {
  /// An entry is missing (the next one has a higher number).
  gap('gap'),

  /// An entry comes after one with a higher number.
  reordered('reordered'),

  /// An entry, or the one before it, was changed: its `prev` is not the
  /// hash of the entry before, or a signed head names another hash.
  changed('changed'),

  /// A head that does not verify under the host's approver key.
  badHead('bad_head');

  const TomSecretsAuditBreak(this.wireName);

  /// The name in states and answers.
  final String wireName;

  /// The break of [name], or null.
  static TomSecretsAuditBreak? of(String? name) =>
      values.where((b) => b.wireName == name).firstOrNull;
}

/// What [tomSecretsVerifyAuditChain] found.
final class TomSecretsAuditVerification {
  const TomSecretsAuditVerification._({
    required this.seq,
    required this.hash,
    required this.accepted,
    required this.signedSeq,
    required this.signedTime,
    required this.broken,
  });

  /// The entries taken, in order (none past a break).
  final List<TomSecretsAuditEntry> accepted;

  /// How far the chain is verified: the last entry taken.
  final int seq;

  /// That entry's hash.
  final String hash;

  /// The highest sequence number a verified head covers.
  final int signedSeq;

  /// When that head was signed, or null when none was given.
  final DateTime? signedTime;

  /// Where and why it broke, or null.
  final ({int seq, TomSecretsAuditBreak reason})? broken;
}

/// Walks [entries] (in the order they came) from the entry [afterSeq] whose
/// hash is [afterHash]; an entry already held (its seq at most [afterSeq])
/// is skipped. Each next entry must carry the next number and the hash of
/// the one before; a head in [heads] must verify under [hostKey] and name
/// the hash computed for its seq (a head beyond the entries is kept for
/// later: it is ignored). [signedSeq] and [signedTime] are what earlier
/// heads verified. Without [hostKey] no head is taken.
Future<TomSecretsAuditVerification> tomSecretsVerifyAuditChain(
  List<TomSecretsAuditEntry> entries, {
  required String host,
  required int afterSeq,
  required String afterHash,
  required List<Map<String, Object?>> heads,
  required TomSecretsApproverPublicKey? hostKey,
  int signedSeq = 0,
  DateTime? signedTime,
}) async {
  final accepted = <TomSecretsAuditEntry>[];
  final hashes = <int, String>{afterSeq: afterHash};
  var seq = afterSeq;
  var hash = afterHash;
  ({int seq, TomSecretsAuditBreak reason})? broken;
  final numbers = [for (final e in entries) e.seq];
  for (var i = 0; i < entries.length; i++) {
    final e = entries[i];
    if (e.seq <= afterSeq) continue;
    if (e.seq != seq + 1) {
      final reason = e.seq < seq + 1 || numbers.skip(i + 1).contains(seq + 1)
          ? TomSecretsAuditBreak.reordered
          : TomSecretsAuditBreak.gap;
      broken = (seq: seq + 1, reason: reason);
      break;
    }
    if (e.prev != hash) {
      broken = (seq: e.seq, reason: TomSecretsAuditBreak.changed);
      break;
    }
    accepted.add(e);
    seq = e.seq;
    hash = e.hash;
    hashes[seq] = hash;
  }
  var signed = signedSeq;
  var signedAt = signedTime;
  if (hostKey != null) {
    for (final object in heads) {
      final head = await tomSecretsVerifyAuditHead(
        object,
        host: host,
        key: hostKey,
      );
      if (head == null) {
        final at = TomSecretsAuditHead.parse(object)?.seq ?? seq;
        if (broken == null || at < broken.seq) {
          broken = (seq: at, reason: TomSecretsAuditBreak.badHead);
        }
        continue;
      }
      final known = hashes[head.seq];
      if (known == null) continue;
      if (known != head.hash) {
        if (broken == null || head.seq < broken.seq) {
          broken = (seq: head.seq, reason: TomSecretsAuditBreak.changed);
        }
        continue;
      }
      if (head.seq >= signed) {
        signed = head.seq;
        if (signedAt == null || head.time.isAfter(signedAt)) {
          signedAt = head.time;
        }
      }
    }
  }
  // Entries past a break found by a head are not taken.
  final cut = broken;
  final taken = cut == null
      ? accepted
      : [
          for (final e in accepted)
            if (e.seq < cut.seq) e,
        ];
  final last = taken.isEmpty ? null : taken.last;
  return TomSecretsAuditVerification._(
    accepted: taken,
    seq: last?.seq ?? afterSeq,
    hash: last?.hash ?? afterHash,
    signedSeq: signed > (last?.seq ?? afterSeq)
        ? (last?.seq ?? afterSeq)
        : signed,
    signedTime: signedAt,
    broken: cut,
  );
}

// ── The repository batch ─────────────────────────────────────────────────

/// Why a batch file was not taken.
final class TomSecretsAuditException implements Exception {
  /// A refusal [reason] (`no_slot`, `malformed`) and [message].
  const TomSecretsAuditException(this.reason, this.message);

  /// `no_slot` (this device has no slot in it) or `malformed`.
  final String reason;

  /// What is wrong.
  final String message;

  @override
  String toString() => 'TomSecretsAuditException($reason): $message';
}

/// [host]'s [entries] (one contiguous run) and the signed [heads] that go
/// with them, as the batch file beside the primary vault, sealed to
/// [readers] (the slot keys of its approvers and its own; at least one) and
/// bound to its path. Answers the path and the bytes.
Future<({String path, Uint8List bytes})> tomSecretsSealAuditBatch({
  required String host,
  required List<TomSecretsAuditEntry> entries,
  required List<Map<String, Object?>> heads,
  required List<TomSecretsSlotPublicKey> readers,
}) async {
  if (readers.isEmpty) {
    throw ArgumentError.value(readers, 'readers', 'no reader');
  }
  if (entries.isEmpty && heads.isEmpty) {
    throw ArgumentError.value(entries, 'entries', 'nothing to ship');
  }
  final from = entries.isEmpty
      ? TomSecretsAuditHead.parse(heads.last)?.seq ?? 0
      : entries.first.seq;
  final to = entries.isEmpty ? from : entries.last.seq;
  final path = tomSecretsAuditBatchPath(host, from, to);
  final content = utf8.encode(
    jsonEncode({
      'host': host,
      'entries': [for (final e in entries) e.toJson()],
      'heads': heads,
    }),
  );
  final bytes = await tomSecretsOuterEncryptDevices(
    Uint8List.fromList(content),
    path: path,
    recovery: readers.first,
    devices: readers.sublist(1),
  );
  return (path: path, bytes: bytes);
}

/// The entries and heads of [host]'s batch [file] at [path], opened with
/// this device's slot [secret]. Throws [TomSecretsAuditException]; the
/// chain and the heads are checked by [tomSecretsVerifyAuditChain].
Future<({List<TomSecretsAuditEntry> entries, List<Map<String, Object?>> heads})>
tomSecretsOpenAuditBatch(
  Uint8List file, {
  required String host,
  required String path,
  required TomSecretsSlotKeyPair secret,
}) async {
  final Uint8List content;
  try {
    content = await tomSecretsOuterDecrypt(
      file,
      path: path,
      keys: const [],
      slotSecrets: [secret],
    );
  } on FormatException catch (e) {
    throw TomSecretsAuditException('malformed', e.message);
  } on Object {
    throw const TomSecretsAuditException(
      'no_slot',
      'this device has no slot in the audit batch',
    );
  }
  try {
    final object = (jsonDecode(utf8.decode(content)) as Map)
        .cast<String, Object?>();
    if (object['host'] != host) {
      throw const FormatException('another host');
    }
    return (
      entries: [
        for (final e in object['entries']! as List)
          TomSecretsAuditEntry.fromJson((e as Map).cast()),
      ],
      heads: [
        for (final h in object['heads']! as List)
          (h as Map).cast<String, Object?>(),
      ],
    );
  } on Object {
    throw const TomSecretsAuditException(
      'malformed',
      'the audit batch does not read',
    );
  }
}

// ── The approver's view of a host ────────────────────────────────────────

/// What an approver alerts about a host's audit.
enum TomSecretsAuditAlertKind {
  /// Nothing signed has come for longer than the profile allows.
  lag('lag'),

  /// The chain broke (a gap, a reordering, a change, a head that does not
  /// verify).
  broken('broken'),

  /// Entries came that no signed head covers, for longer than
  /// [tomSecretsAuditUnsignedAfter].
  unsigned('unsigned');

  const TomSecretsAuditAlertKind(this.wireName);

  /// The name on the wire.
  final String wireName;
}

/// An alert about [host]'s audit.
typedef TomSecretsAuditAlert = ({
  String host,
  TomSecretsAuditAlertKind kind,
  String message,
});

/// How far an approver holds and has verified a host's audit chain.
final class TomSecretsAuditHostState {
  /// A host first seen (paired, or first heard from) at [since].
  TomSecretsAuditHostState(this.host, {required this.since});

  /// From [toJson]; throws [FormatException].
  factory TomSecretsAuditHostState.fromJson(Map<String, Object?> json) {
    final host = json['host'];
    final since = DateTime.tryParse('${json['since']}');
    if (host is! String || since == null) {
      throw const FormatException('no audit host state');
    }
    DateTime? t(String k) => DateTime.tryParse('${json[k]}')?.toUtc();
    final brokenSeq = json['brokenSeq'];
    return TomSecretsAuditHostState(host, since: since.toUtc())
      ..baseSeq = (json['baseSeq'] as int?) ?? 0
      ..seq = (json['seq'] as int?) ?? 0
      ..hash = (json['hash'] as String?) ?? tomSecretsAuditGenesis
      ..signedSeq = (json['signedSeq'] as int?) ?? 0
      ..signedTime = t('signedTime')
      ..received = t('received')
      ..unsignedSince = t('unsignedSince')
      ..broken = brokenSeq is int
          ? (
              seq: brokenSeq,
              reason:
                  TomSecretsAuditBreak.of(json['brokenReason'] as String?) ??
                  TomSecretsAuditBreak.changed,
            )
          : null;
  }

  /// The host.
  final String host;

  /// When this device began to watch it.
  final DateTime since;

  /// The entry the held chain starts after (0: from the first; earlier
  /// entries were deleted before this device took them).
  int baseSeq = 0;

  /// The last entry held and verified.
  int seq = 0;

  /// Its hash.
  String hash = tomSecretsAuditGenesis;

  /// The highest entry a verified head covers.
  int signedSeq = 0;

  /// When the newest verified head was signed.
  DateTime? signedTime;

  /// When entries or heads last came.
  DateTime? received;

  /// Since when entries are held that no head covers.
  DateTime? unsignedSince;

  /// Where and why the chain broke, or null.
  ({int seq, TomSecretsAuditBreak reason})? broken;

  /// Takes [v], what [tomSecretsVerifyAuditChain] found for entries that
  /// came at [now]; a host's first batch may start later than 1 (entries
  /// already acknowledged to another approver), then [v] was walked from
  /// that batch's own start, which becomes [baseSeq].
  void take(TomSecretsAuditVerification v, DateTime now, {int? base}) {
    if (base != null && seq == 0 && baseSeq == 0) baseSeq = base;
    seq = v.seq;
    hash = v.hash;
    if (v.signedSeq >= signedSeq) signedSeq = v.signedSeq;
    if (v.signedTime != null &&
        (signedTime == null || v.signedTime!.isAfter(signedTime!))) {
      signedTime = v.signedTime;
    }
    received = now.toUtc();
    broken ??= v.broken;
    if (seq > signedSeq) {
      unsignedSince ??= now.toUtc();
    } else {
      unsignedSince = null;
    }
  }

  /// The alert at [now], or null: broken first, then entries unsigned for
  /// [tomSecretsAuditUnsignedAfter], then nothing signed for [lagAfter]
  /// (24 hours, 7 days on a development profile) counted from the newest
  /// signed head, else from [since].
  TomSecretsAuditAlert? alert(DateTime now, {required Duration lagAfter}) {
    final b = broken;
    if (b != null) {
      return (
        host: host,
        kind: TomSecretsAuditAlertKind.broken,
        message:
            'the audit of $host was changed or cut (${b.reason.wireName} at '
            'record ${b.seq})',
      );
    }
    final u = unsignedSince;
    if (u != null && now.difference(u) > tomSecretsAuditUnsignedAfter) {
      return (
        host: host,
        kind: TomSecretsAuditAlertKind.unsigned,
        message:
            'the audit of $host was changed or cut (records after $signedSeq '
            'carry no signature)',
      );
    }
    final last = signedTime ?? since;
    final behind = now.difference(last);
    if (behind > lagAfter) {
      return (
        host: host,
        kind: TomSecretsAuditAlertKind.lag,
        message:
            'the audit of $host is ${behind.inHours} hours behind '
            '(nothing signed since ${last.toIso8601String()})',
      );
    }
    return null;
  }

  /// The state as kept.
  Map<String, Object?> toJson() => {
    'host': host,
    'since': since.toIso8601String(),
    'baseSeq': baseSeq,
    'seq': seq,
    'hash': hash,
    'signedSeq': signedSeq,
    'signedTime': ?signedTime?.toIso8601String(),
    'received': ?received?.toIso8601String(),
    'unsignedSince': ?unsignedSince?.toIso8601String(),
    if (broken case final b?) ...{
      'brokenSeq': b.seq,
      'brokenReason': b.reason.wireName,
    },
  };
}
