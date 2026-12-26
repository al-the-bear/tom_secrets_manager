// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The audit chains an approver holds for the hosts it approves for
/// (protocol.md 7.7): what each host shipped, over the approval link or
/// through the repository, verified as it came and kept in this device's
/// data directory (`audit-hosts/<host>/`), encrypted under this device's
/// audit-log key: `entries.log` (one entry a line), `heads.log` (the signed
/// heads taken) and `state` (how far the chain is verified,
/// `TomSecretsAuditHostState`).
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:cryptography/cryptography.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'audit.dart';

/// What came of a batch [TomSecretsAuditInbox.take] took.
typedef TomSecretsAuditTaken = ({
  TomSecretsAuditHostState state,
  int added,
  bool brokeNow,
});

/// The hosts' audit chains this device holds, in [directory] under [key].
final class TomSecretsAuditInbox {
  /// An inbox in [directory] (`<data>/audit-hosts`) under [key] (32 bytes).
  TomSecretsAuditInbox(this.directory, List<int> key, {this.realm})
    : _key = SecretKey(List<int>.from(key));

  /// **[D]** The uid of the realm the hosts' heads are checked in
  /// (protocol.md 6.15), or null: a legacy realm.
  final String? Function()? realm;

  /// The directory.
  final String directory;

  final SecretKey _key;
  final Xchacha20 _cipher = Xchacha20.poly1305Aead();
  final Map<String, TomSecretsAuditHostState> _states = {};
  Future<void> _writing = Future<void>.value();

  String _dir(String host) {
    tomSecretsAuditFolder(host); // A host name that is one path segment.
    return '$directory${Platform.pathSeparator}$host';
  }

  String _file(String host, String name) =>
      '${_dir(host)}${Platform.pathSeparator}$name';

  /// The hosts this device holds a chain of.
  Future<List<String>> hosts() async {
    final dir = Directory(directory);
    if (!await dir.exists()) return const [];
    return [
      await for (final d in dir.list())
        if (d is Directory) d.uri.pathSegments.where((s) => s.isNotEmpty).last,
    ]..sort();
  }

  /// [host]'s state; a host not seen yet starts at [since].
  Future<TomSecretsAuditHostState> state(
    String host, {
    required DateTime since,
  }) async {
    final held = _states[host];
    if (held != null) return held;
    final file = File(_file(host, 'state'));
    TomSecretsAuditHostState? read;
    if (await file.exists()) {
      final json = await _decrypt(await file.readAsString());
      if (json != null) {
        try {
          read = TomSecretsAuditHostState.fromJson(json);
        } on FormatException {
          read = null;
        }
      }
    }
    return _states[host] = read ?? TomSecretsAuditHostState(host, since: since);
  }

  /// Takes the [entries] and [heads] [host] shipped at [now]: verified
  /// against what is held (and [hostKey], the host's approver key), the
  /// entries taken written, the state kept. A host's first entries may
  /// start later than 1 (earlier ones acknowledged to another approver):
  /// the chain is held from there.
  Future<TomSecretsAuditTaken> take(
    String host,
    List<TomSecretsAuditEntry> entries,
    List<Map<String, Object?>> heads, {
    required TomSecretsApproverPublicKey? hostKey,
    required DateTime now,
  }) {
    final done = Completer<TomSecretsAuditTaken>();
    _writing = _writing.then((_) async {
      try {
        done.complete(await _take(host, entries, heads, hostKey, now));
      } on Object catch (e, s) {
        done.completeError(e, s);
      }
    });
    return done.future;
  }

  Future<TomSecretsAuditTaken> _take(
    String host,
    List<TomSecretsAuditEntry> entries,
    List<Map<String, Object?>> heads,
    TomSecretsApproverPublicKey? hostKey,
    DateTime now,
  ) async {
    final state = await this.state(host, since: now);
    final wasBroken = state.broken != null;
    var afterSeq = state.seq;
    var afterHash = state.hash;
    int? base;
    if (state.seq == 0 && state.baseSeq == 0 && entries.isNotEmpty) {
      final sorted = [...entries]..sort((a, b) => a.seq.compareTo(b.seq));
      if (sorted.first.seq > 1) {
        afterSeq = sorted.first.seq - 1;
        afterHash = sorted.first.prev;
        base = afterSeq;
      }
    }
    if (wasBroken) {
      // A broken chain is not walked on: what came is not taken.
      state.received = now.toUtc();
      await _writeState(state);
      return (state: state, added: 0, brokeNow: false);
    }
    final v = await tomSecretsVerifyAuditChain(
      entries,
      host: host,
      afterSeq: afterSeq,
      afterHash: afterHash,
      heads: heads,
      hostKey: hostKey,
      signedSeq: state.signedSeq,
      signedTime: state.signedTime,
      realm: realm?.call(),
    );
    await Directory(_dir(host)).create(recursive: true);
    if (v.accepted.isNotEmpty) {
      final text = StringBuffer();
      for (final e in v.accepted) {
        text.writeln(await _encrypt(e.toJson()));
      }
      await File(
        _file(host, 'entries.log'),
      ).writeAsString(text.toString(), mode: FileMode.append, flush: true);
    }
    // The heads that verified for the entries held.
    final taken = <Map<String, Object?>>[];
    if (hostKey != null) {
      for (final h in heads) {
        final head = await tomSecretsVerifyAuditHead(
          h,
          host: host,
          key: hostKey,
          realm: realm?.call(),
        );
        if (head != null && head.seq <= v.seq && head.seq > afterSeq - 1) {
          taken.add(h);
        }
      }
    }
    if (taken.isNotEmpty) {
      final text = StringBuffer();
      for (final h in taken) {
        text.writeln(await _encrypt(h));
      }
      await File(
        _file(host, 'heads.log'),
      ).writeAsString(text.toString(), mode: FileMode.append, flush: true);
    }
    state.take(v, now, base: base);
    await _writeState(state);
    return (
      state: state,
      added: v.accepted.length,
      brokeNow: state.broken != null,
    );
  }

  Future<void> _writeState(TomSecretsAuditHostState state) async {
    await Directory(_dir(state.host)).create(recursive: true);
    await File(
      _file(state.host, 'state'),
    ).writeAsString(await _encrypt(state.toJson()));
  }

  /// [host]'s entries held, oldest first.
  Future<List<TomSecretsAuditEntry>> entries(String host) async {
    final file = File(_file(host, 'entries.log'));
    if (!await file.exists()) return const [];
    final out = <TomSecretsAuditEntry>[];
    for (final line in await file.readAsLines()) {
      final json = await _decrypt(line);
      if (json == null) {
        // A line that does not open (changed on this device): kept as a
        // break in the walk.
        out.add(TomSecretsAuditEntry(seq: -1, prev: '', record: const {}));
        continue;
      }
      try {
        out.add(TomSecretsAuditEntry.fromJson(json));
      } on FormatException {
        out.add(TomSecretsAuditEntry(seq: -1, prev: '', record: const {}));
      }
    }
    return out;
  }

  /// [host]'s records held from [from] to [to], filtered as
  /// [tomSecretsAuditMatches] does, with each one's `seq`.
  Future<List<({int seq, TomSecretsAuditRecord record})>> query(
    String host, {
    required DateTime from,
    required DateTime to,
    String? subject,
    String? ref,
    String? outcome,
  }) async {
    final out = <({int seq, TomSecretsAuditRecord record})>[];
    for (final e in await entries(host)) {
      if (e.seq < 1) continue;
      final TomSecretsAuditRecord record;
      try {
        record = TomSecretsAuditRecord.fromJson(e.record);
      } on Object {
        continue;
      }
      if (record.time.isBefore(from) || record.time.isAfter(to)) continue;
      if (!tomSecretsAuditMatches(
        record,
        subject: subject,
        ref: ref,
        outcome: outcome,
      )) {
        continue;
      }
      out.add((seq: e.seq, record: record));
    }
    return out;
  }

  /// Walks [host]'s held chain again from where it starts, with the heads
  /// held, under [hostKey] ("Verify the audit of `<host>`").
  Future<TomSecretsAuditVerification> verify(
    String host, {
    required TomSecretsApproverPublicKey? hostKey,
    required DateTime now,
  }) async {
    final state = await this.state(host, since: now);
    final held = await entries(host);
    final heads = <Map<String, Object?>>[];
    final file = File(_file(host, 'heads.log'));
    if (await file.exists()) {
      for (final line in await file.readAsLines()) {
        final h = await _decrypt(line);
        if (h != null) heads.add(h);
      }
    }
    final first = held.where((e) => e.seq > 0).firstOrNull;
    return tomSecretsVerifyAuditChain(
      held,
      host: host,
      afterSeq: state.baseSeq,
      afterHash: state.baseSeq == 0 || first == null
          ? tomSecretsAuditGenesis
          : first.prev,
      heads: heads,
      hostKey: hostKey,
      realm: realm?.call(),
    );
  }

  static List<int> _nonce() {
    final r = Random.secure();
    return List.generate(24, (_) => r.nextInt(256));
  }

  Future<String> _encrypt(Map<String, Object?> json) async {
    final nonce = _nonce();
    final box = await _cipher.encrypt(
      utf8.encode(jsonEncode(json)),
      secretKey: _key,
      nonce: nonce,
    );
    return base64.encode([...nonce, ...box.cipherText, ...box.mac.bytes]);
  }

  Future<Map<String, Object?>?> _decrypt(String line) async {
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
}
