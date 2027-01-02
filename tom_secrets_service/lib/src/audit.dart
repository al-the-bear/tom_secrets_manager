// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The audit log (part-service): who asked for what and what they got, never
/// a value. Not in the device settings container (a commit per `get` would
/// rewrite the whole KDBX file): an append-only file per day in the data
/// directory (`audit/<yyyy-mm-dd>.log`), one line per record, each
/// XChaCha20-Poly1305-encrypted under the audit-log key the container holds;
/// flushed in batches.
///
/// The records are a hash chain the device ships to its approvers
/// (protocol.md 7.7): each is an entry with a sequence number and the hash
/// of the one before (`TomSecretsAuditEntry`), and the device signs the
/// chain head with its approver key every 100 entries, every minute and at
/// least every hour. A record the device may keep to itself (a development
/// secret's on a `dev-workstation` that keeps them local) is written
/// outside the chain. The chain's state (`audit/chain.state`, encrypted)
/// and its signed heads (`audit/heads.log`) sit beside the day files. A day
/// file past the retention (default 90 days) is deleted only once an
/// approver acknowledged every entry in it, when the device has approvers.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:cryptography/cryptography.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

/// **[D]** The audit chain's format (`chain.state`'s `stateVersion`,
/// protocol.md 6.31).
const int tomSecretsAuditStateVersion = 1;

/// One audit record (protocol.md 6.3 `audit.query`).
final class TomSecretsAuditRecord {
  /// A record of [refs] asked by [identity] on [host] at [time], ending in
  /// [outcome] (`allowed`, `denied:<reason>`, `timeout`, an error kind), by
  /// the grant [grantId] or the approver [approver], for the entries
  /// [entries] (their UUIDs).
  const TomSecretsAuditRecord({
    required this.time,
    required this.host,
    required this.identity,
    required this.refs,
    required this.outcome,
    this.grantId,
    this.approver,
    this.entries = const [],
    this.ssh,
    this.derived,
    this.purpose,
    this.fingerprint,
  });

  /// When.
  final DateTime time;

  /// The host.
  final String host;

  /// The client's identity (protocol.md 7.1).
  final Map<String, Object?> identity;

  /// The references.
  final List<String> refs;

  /// The outcome.
  final String outcome;

  /// The grant that answered, when one did.
  final String? grantId;

  /// The approver that answered a prompt, when one did.
  final String? approver;

  /// The resolved entries' UUIDs.
  final List<String> entries;

  /// An ssh-agent signature's key, destination and purpose
  /// (`TomSecretsSshUse.toJson`), or null.
  final Map<String, Object?>? ssh;

  /// A derived credential's kind, expiry and whether it came from the
  /// cache (protocol.md 5.2), never its value; or null.
  final Map<String, Object?>? derived;

  /// **[D]** The purpose the request named (protocol.md 5.2), or null.
  final String? purpose;

  /// **[D]** A fingerprint request's `{context, compare?}` (protocol.md
  /// 5.12): no value was read out; or null.
  final Map<String, Object?>? fingerprint;

  /// The record as `audit.query` answers it.
  Map<String, Object?> toJson() => {
    'time': time.toUtc().toIso8601String(),
    'host': host,
    'identity': identity,
    'refs': refs,
    'outcome': outcome,
    'grantId': ?grantId,
    'approver': ?approver,
    if (entries.isNotEmpty) 'entries': entries,
    'ssh': ?ssh,
    'derived': ?derived,
    'purpose': ?purpose,
    'fingerprint': ?fingerprint,
  };

  /// From [toJson].
  factory TomSecretsAuditRecord.fromJson(Map<String, Object?> json) =>
      TomSecretsAuditRecord(
        time: DateTime.parse(json['time']! as String),
        host: json['host']! as String,
        identity: (json['identity']! as Map).cast(),
        refs: (json['refs']! as List).cast(),
        outcome: json['outcome']! as String,
        grantId: json['grantId'] as String?,
        approver: json['approver'] as String?,
        entries: ((json['entries'] as List?) ?? const []).cast(),
        ssh: (json['ssh'] as Map?)?.cast(),
        derived: (json['derived'] as Map?)?.cast(),
        purpose: json['purpose'] as String?,
        fingerprint: (json['fingerprint'] as Map?)?.cast(),
      );
}

/// The audit log in [directory] under [key] (32 bytes).
final class TomSecretsAuditLog {
  /// A log; records are written every [flushInterval], day files older
  /// than [retention] deleted (once acknowledged when [requireAck] says so).
  /// [localOnly] says which records stay outside the shipped chain;
  /// [onEntries] is told when entries or a head can be shipped.
  TomSecretsAuditLog(
    this.directory,
    List<int> key, {
    this.flushInterval = const Duration(seconds: 2),
    this.retention = const Duration(days: 90),
    this.signEvery = 100,
    this.signInterval = const Duration(minutes: 1),
    this.heartbeat = const Duration(hours: 1),
    this.localOnly,
    this.requireAck,
    this.onEntries,
    DateTime Function()? now,
    this.realm,
  }) : _key = SecretKey(List<int>.from(key)),
       _now = now ?? DateTime.now;

  /// **[D]** The uid of the realm the chain's heads are signed in
  /// (protocol.md 6.15, read at each head), or null: a legacy realm.
  final String? Function()? realm;

  /// The directory (`<data>/audit`).
  final String directory;

  /// How often buffered records are written.
  final Duration flushInterval;

  /// How long a day's file is kept.
  final Duration retention;

  /// A head is signed after this many entries.
  final int signEvery;

  /// A head is signed this long after the last one when entries came.
  final Duration signInterval;

  /// A head is signed at least this often, entries or not.
  final Duration heartbeat;

  /// Whether a record stays outside the shipped chain (null: none does).
  final bool Function(TomSecretsAuditRecord record)? localOnly;

  /// Whether a day file may be deleted only once acknowledged (the device
  /// has approvers); null: never required.
  final bool Function()? requireAck;

  /// Told after entries were added or a head signed.
  final void Function()? onEntries;

  final DateTime Function() _now;
  final SecretKey _key;
  final Xchacha20 _cipher = Xchacha20.poly1305Aead();
  final List<Map<String, Object?>> _buffer = [];
  Timer? _timer;
  Future<void> _writing = Future<void>.value();
  bool _opened = false;

  int _seq = 0;
  String _hash = tomSecretsAuditGenesis;
  int _acked = 0;
  int _signedSeq = 0;
  DateTime? _signedAt;
  Map<String, Object?> _extra = {};
  final List<TomSecretsAuditEntry> _unacked = [];
  final List<Map<String, Object?>> _heads = [];
  DateTime? _rotated;

  /// The last entry's sequence number (0: none yet).
  int get seq => _seq;

  /// The last entry's hash.
  String get hash => _hash;

  /// The highest entry an approver acknowledged.
  int get acked => _acked;

  /// The highest entry a signed head covers.
  int get signedSeq => _signedSeq;

  /// When the last head was signed.
  DateTime? get signedAt => _signedAt;

  /// What the shipping keeps beside the chain (the repository batches), as
  /// it last set it.
  Map<String, Object?> get extra => _extra;

  set extra(Map<String, Object?> value) {
    _extra = value;
    unawaited(_writeState());
  }

  String get _statePath => '$directory${Platform.pathSeparator}chain.state';

  String get _headsPath => '$directory${Platform.pathSeparator}heads.log';

  String _fileOf(DateTime day) {
    final d = day.toUtc();
    String two(int v) => v.toString().padLeft(2, '0');
    return '$directory${Platform.pathSeparator}${d.year}-${two(d.month)}-${two(d.day)}.log';
  }

  /// Reads the chain's state and the entries not yet acknowledged; once,
  /// before the first record is added.
  Future<void> open() async {
    if (_opened) return;
    _opened = true;
    final state = File(_statePath);
    if (await state.exists()) {
      final json = await _decryptJson(await state.readAsString());
      // A chain a newer service wrote is not continued (protocol.md 6.31).
      if (json?['stateVersion'] case final int v
          when v > tomSecretsAuditStateVersion) {
        throw TomSecretsStateVersionException(
          'audit',
          v,
          tomSecretsAuditStateVersion,
        );
      }
      if (json != null) {
        _seq = (json['seq'] as int?) ?? 0;
        _hash = (json['hash'] as String?) ?? tomSecretsAuditGenesis;
        _acked = (json['acked'] as int?) ?? 0;
        _signedSeq = (json['signedSeq'] as int?) ?? 0;
        _signedAt = DateTime.tryParse('${json['signedAt']}')?.toUtc();
        _extra = ((json['extra'] as Map?) ?? const {}).cast();
      }
    }
    final heads = File(_headsPath);
    if (await heads.exists()) {
      for (final line in await heads.readAsLines()) {
        final h = await _decryptJson(line);
        if (h != null) _heads.add(h);
      }
      _trimHeads();
    }
    // The entries after the acknowledged one, and (a state lost or older
    // than the files) the real head of the chain.
    for (final e in await _diskEntries(after: _acked)) {
      _unacked.add(e);
      if (e.seq > _seq) {
        _seq = e.seq;
        _hash = e.hash;
      }
    }
  }

  /// Adds [record]: an entry of the chain, or a record kept outside it when
  /// [localOnly] says so. Written with the next batch.
  void add(TomSecretsAuditRecord record) {
    if (localOnly?.call(record) ?? false) {
      _buffer.add({'local': record.toJson(), 'time': _iso(record.time)});
    } else {
      final entry = TomSecretsAuditEntry(
        seq: _seq + 1,
        prev: _hash,
        record: record.toJson(),
      );
      _seq = entry.seq;
      _hash = entry.hash;
      _unacked.add(entry);
      _buffer.add({...entry.toJson(), 'time': _iso(record.time)});
      onEntries?.call();
    }
    _timer ??= Timer(flushInterval, () => unawaited(flush()));
  }

  static String _iso(DateTime t) => t.toUtc().toIso8601String();

  /// Signs the head now when [signEvery] entries wait, [signInterval]
  /// passed since the last head with entries waiting, or [heartbeat] passed
  /// at all; answers the head signed, or null. [key] is the device's own
  /// approver key, [host] its name.
  Future<Map<String, Object?>?> maybeSign(
    String host,
    Future<TomSecretsApproverKey> Function() key, {
    bool force = false,
  }) async {
    final now = _now().toUtc();
    final since = _signedAt == null ? null : now.difference(_signedAt!);
    final waiting = _seq - _signedSeq;
    final due =
        force ||
        waiting >= signEvery ||
        (waiting > 0 && (since == null || since >= signInterval)) ||
        since == null ||
        since >= heartbeat;
    if (!due) return null;
    await flush();
    final head = await tomSecretsSignAuditHead(
      host: host,
      seq: _seq,
      hash: _hash,
      time: now,
      key: await key(),
      realm: realm?.call(),
    );
    _signedSeq = _seq;
    _signedAt = now;
    _heads.add(head);
    _trimHeads();
    await Directory(directory).create(recursive: true);
    await File(
      _headsPath,
    ).writeAsString('${await _encryptJson(head)}\n', mode: FileMode.append);
    await _writeState();
    onEntries?.call();
    return head;
  }

  void _trimHeads() {
    // The heads after the acknowledged entries, and the last one always.
    while (_heads.length > 1 &&
        (TomSecretsAuditHead.parse(_heads.first)?.seq ?? 0) < _acked) {
      _heads.removeAt(0);
    }
    if (_heads.length > 500) _heads.removeRange(0, _heads.length - 500);
  }

  /// The entries after [seq], at most [max], oldest first; from the disk
  /// when they were acknowledged already (another approver behind).
  Future<List<TomSecretsAuditEntry>> entriesAfter(
    int seq, {
    int max = tomSecretsAuditBatchMax,
  }) async {
    await flush();
    final source = seq >= _acked ? _unacked : await _diskEntries(after: seq);
    return [
      for (final e in source)
        if (e.seq > seq) e,
    ].take(max).toList();
  }

  /// The signed heads that cover entries after [seq], and the newest one.
  List<Map<String, Object?>> headsAfter(int seq) => [
    for (var i = 0; i < _heads.length; i++)
      if (i == _heads.length - 1 ||
          (TomSecretsAuditHead.parse(_heads[i])?.seq ?? 0) > seq)
        _heads[i],
  ];

  /// An approver acknowledged every entry up to [seq].
  Future<void> acknowledge(int seq) async {
    if (seq <= _acked) return;
    _acked = seq > _seq ? _seq : seq;
    _unacked.removeWhere((e) => e.seq <= _acked);
    _trimHeads();
    await _writeState();
  }

  /// Writes the buffered records now.
  Future<void> flush() => _writing = _writing.then((_) async {
    _timer?.cancel();
    _timer = null;
    if (_buffer.isEmpty) return;
    final batch = [..._buffer];
    _buffer.clear();
    await Directory(directory).create(recursive: true);
    final byFile = <String, StringBuffer>{};
    for (final line in batch) {
      final time = DateTime.parse(line.remove('time')! as String);
      (byFile[_fileOf(time)] ??= StringBuffer()).writeln(
        await _encryptJson(line),
      );
    }
    for (final MapEntry(key: path, value: text) in byFile.entries) {
      await File(
        path,
      ).writeAsString(text.toString(), mode: FileMode.append, flush: true);
    }
    await _writeState();
    // The retention, at most once an hour.
    final now = _now();
    if (_rotated == null ||
        now.difference(_rotated!) > const Duration(hours: 1)) {
      _rotated = now;
      await _rotate();
    }
  });

  Future<void> _writeState() async {
    await Directory(directory).create(recursive: true);
    await File(_statePath).writeAsString(
      await _encryptJson({
        'stateVersion': tomSecretsAuditStateVersion,
        'seq': _seq,
        'hash': _hash,
        'acked': _acked,
        'signedSeq': _signedSeq,
        'signedAt': ?_signedAt?.toIso8601String(),
        'extra': _extra,
      }),
    );
  }

  static List<int> _nonce() {
    final r = Random.secure();
    return List.generate(24, (_) => r.nextInt(256));
  }

  Future<String> _encryptJson(Map<String, Object?> json) async {
    final nonce = _nonce();
    final box = await _cipher.encrypt(
      utf8.encode(jsonEncode(json)),
      secretKey: _key,
      nonce: nonce,
    );
    return base64.encode([...nonce, ...box.cipherText, ...box.mac.bytes]);
  }

  Future<Map<String, Object?>?> _decryptJson(String line) async {
    try {
      final bytes = base64.decode(line.trim());
      final clear = await _cipher.decrypt(
        SecretBox(
          bytes.sublist(24, bytes.length - 16),
          nonce: bytes.sublist(0, 24),
          mac: Mac(bytes.sublist(bytes.length - 16)),
        ),
        secretKey: _key,
      );
      return (jsonDecode(utf8.decode(clear)) as Map).cast();
    } on Object {
      return null;
    }
  }

  /// The day files, oldest first.
  Future<List<File>> _dayFiles() async {
    final dir = Directory(directory);
    if (!await dir.exists()) return const [];
    final out = <File>[];
    await for (final f in dir.list()) {
      if (f is File &&
          RegExp(
            r'^\d{4}-\d{2}-\d{2}\.log$',
          ).hasMatch(f.uri.pathSegments.last)) {
        out.add(f);
      }
    }
    out.sort((a, b) => a.path.compareTo(b.path));
    return out;
  }

  Future<List<TomSecretsAuditEntry>> _diskEntries({required int after}) async {
    final out = <TomSecretsAuditEntry>[];
    for (final f in await _dayFiles()) {
      for (final line in await f.readAsLines()) {
        final json = await _decryptJson(line);
        final entry = _entryOf(json);
        if (entry != null && entry.seq > after) out.add(entry);
      }
    }
    out.sort((a, b) => a.seq.compareTo(b.seq));
    return out;
  }

  static TomSecretsAuditEntry? _entryOf(Map<String, Object?>? json) {
    if (json == null || !json.containsKey('seq')) return null;
    try {
      return TomSecretsAuditEntry.fromJson(json);
    } on FormatException {
      return null;
    }
  }

  /// The record of a stored line: an entry's, a local one's, or a record
  /// written before the chain.
  static TomSecretsAuditRecord? _recordOf(Map<String, Object?>? json) {
    if (json == null) return null;
    try {
      if (_entryOf(json) case final e?) {
        return TomSecretsAuditRecord.fromJson(e.record);
      }
      if (json['local'] case final Map<dynamic, dynamic> local) {
        return TomSecretsAuditRecord.fromJson(local.cast());
      }
      return TomSecretsAuditRecord.fromJson(json);
    } on Object {
      return null;
    }
  }

  Future<void> _rotate() async {
    final cutoff = _now().toUtc().subtract(retention);
    final mustAck = requireAck?.call() ?? false;
    for (final f in await _dayFiles()) {
      final m = RegExp(
        r'^(\d{4})-(\d{2})-(\d{2})\.log$',
      ).firstMatch(f.uri.pathSegments.last)!;
      final day = DateTime.utc(
        int.parse(m[1]!),
        int.parse(m[2]!),
        int.parse(m[3]!),
      );
      if (!day.add(const Duration(days: 1)).isBefore(cutoff)) continue;
      if (mustAck) {
        // Kept until an approver acknowledged every entry in it.
        var highest = 0;
        for (final line in await f.readAsLines()) {
          final e = _entryOf(await _decryptJson(line));
          if (e != null && e.seq > highest) highest = e.seq;
        }
        if (highest > _acked) continue;
      }
      await f.delete();
    }
  }

  /// The records from [from] to [to], of a client whose identity names
  /// [subject] (its exe, script or interpreter) and of reference [ref], when
  /// given; records that do not decrypt are left out.
  Future<List<TomSecretsAuditRecord>> query({
    required DateTime from,
    required DateTime to,
    String? subject,
    String? ref,
  }) async {
    await flush();
    final out = <TomSecretsAuditRecord>[];
    var day = DateTime.utc(from.year, from.month, from.day);
    final last = to.toUtc();
    while (!day.isAfter(last)) {
      final file = File(_fileOf(day));
      if (await file.exists()) {
        for (final line in await file.readAsLines()) {
          final record = _recordOf(await _decryptJson(line));
          if (record == null ||
              record.time.isBefore(from) ||
              record.time.isAfter(to)) {
            continue;
          }
          if (!tomSecretsAuditMatches(record, subject: subject, ref: ref)) {
            continue;
          }
          out.add(record);
        }
      }
      day = day.add(const Duration(days: 1));
    }
    return out;
  }

  /// Writes what is buffered and stops the timer.
  Future<void> close() => flush();
}

/// Whether [record] is of a client whose identity names [subject] (its exe,
/// script or interpreter), of the reference [ref] and with an outcome that
/// starts with [outcome], each when given.
bool tomSecretsAuditMatches(
  TomSecretsAuditRecord record, {
  String? subject,
  String? ref,
  String? outcome,
}) {
  if (subject != null &&
      ![
        'exe',
        'script',
        'interpreter',
      ].any((k) => record.identity[k] == subject)) {
    return false;
  }
  if (ref != null && !record.refs.contains(ref)) return false;
  if (outcome != null && !record.outcome.startsWith(outcome)) return false;
  return true;
}
