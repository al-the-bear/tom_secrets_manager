// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A realm's store audit (protocol.md 6.17, "The realm's audit"):
/// what a tsm server records of a realm — every head read, blob fetched,
/// write, removal, device-list change and refusal, with the device (its key
/// id), the vault, the version, the time and the source address, never a
/// blob — as a hash chain (`seq`, `prev`, `hash`) whose head the server
/// signs with its identity key (`tsm-store-audithead-v1`). The server
/// writes it; the client admins' devices receive it over their
/// subscriptions and check it here: no gap, nothing reordered or changed,
/// the head signed by the pinned identity key.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:tom_pqc/tom_pqc.dart' show MlDsa65Ed25519;
import 'package:tom_secure_link/tom_secure_link.dart' show tomLps;

/// The context the server's identity key signs a realm audit's head under.
const String tomSecretsStoreAuditHeadContext = 'tsm-store-audithead-v1';

/// The hash before a realm audit's first record.
const String tomSecretsStoreAuditGenesis =
    '0000000000000000000000000000000000000000000000000000000000000000';

/// The events of a realm's audit (a record's `event`).
abstract final class TomSecretsStoreAuditEvents {
  /// A device asked for heads: `vaults` `[{vault, version}]`.
  static const String head = 'head';

  /// A device fetched a blob: `vault`, `version`, `size`.
  static const String fetched = 'fetched';

  /// A device wrote a version: `vault`, `version`.
  static const String written = 'written';

  /// An approver removed a vault: `vault`.
  static const String deleted = 'deleted';

  /// A vault's device list changed: `vault`, `added`, `removed` (devices).
  static const String devicesSet = 'devices_set';

  /// The client's admin list changed: `added`, `removed`.
  static const String adminsSet = 'admins_set';

  /// A request was refused: `op`, `reason`, `vault` when it named one.
  static const String refused = 'refused';
}

Object? _canonical(Object? value) => switch (value) {
  final Map<Object?, Object?> m => {
    for (final k in (m.keys.map((k) => '$k').toList()..sort()))
      k: _canonical(m[k]),
  },
  final List<Object?> l => [for (final v in l) _canonical(v)],
  _ => value,
};

/// The hash of [record] (every member but `hash`), lower-case hex: the
/// SHA-256 of its canonical JSON (members sorted, no spaces).
String tomSecretsStoreAuditHash(Map<String, Object?> record) => crypto.sha256
    .convert(
      utf8.encode(
        jsonEncode(
          _canonical({
            for (final e in record.entries)
              if (e.key != 'hash') e.key: e.value,
          }),
        ),
      ),
    )
    .toString();

/// The signed bytes of a realm audit's head: `lps` of the server's
/// fingerprint, the client, the realm, the last record's `seq` and `hash`,
/// and the time.
Uint8List tomSecretsStoreAuditHeadBytes({
  required String server,
  required String client,
  required String realm,
  required int seq,
  required String hash,
  required String time,
}) {
  final out = BytesBuilder()
    ..add(tomLps(server))
    ..add(tomLps(client))
    ..add(tomLps(realm))
    ..add(tomLps('$seq'))
    ..add(tomLps(hash))
    ..add(tomLps(time));
  return out.toBytes();
}

/// Whether [head] is a realm audit head of [client]/[realm] signed by the
/// server whose identity key is [identity] (its fingerprint the head's
/// `server`).
Future<bool> tomSecretsStoreAuditHeadSignedBy(
  Map<String, Object?> head,
  List<int> identity, {
  String? client,
  String? realm,
}) async {
  final server = head['server'];
  final seq = head['seq'];
  final hash = head['hash'];
  final time = head['time'];
  final signature = head['signature'];
  if (server is! String ||
      seq is! int ||
      hash is! String ||
      time is! String ||
      signature is! String ||
      head['client'] is! String ||
      head['realm'] is! String) {
    return false;
  }
  if (client != null && head['client'] != client) return false;
  if (realm != null && head['realm'] != realm) return false;
  if (crypto.sha256.convert(identity).toString() != server) return false;
  try {
    return await MlDsa65Ed25519.verify(
      tomSecretsStoreAuditHeadBytes(
        server: server,
        client: head['client']! as String,
        realm: head['realm']! as String,
        seq: seq,
        hash: hash,
        time: time,
      ),
      base64.decode(signature),
      Uint8List.fromList(identity),
      context: Uint8List.fromList(utf8.encode(tomSecretsStoreAuditHeadContext)),
    );
  } on Object {
    return false;
  }
}

/// What checking a batch of a realm's audit found.
final class TomSecretsStoreAuditCheck {
  /// The finding.
  const TomSecretsStoreAuditCheck(this.problem, {this.seq});

  /// The batch holds and continues the chain.
  static const TomSecretsStoreAuditCheck valid = TomSecretsStoreAuditCheck(
    null,
  );

  /// Null when valid; else `gap` (a record missing before `seq`),
  /// `reordered` (a `seq` not one above the one before), `changed` (a
  /// record whose hash or `prev` does not hold), `bad_head` (the head is not
  /// signed by the pinned key, names another realm or does not match the
  /// last record).
  final String? problem;

  /// The record the problem was found at.
  final int? seq;

  /// Whether the batch is valid.
  bool get isValid => problem == null;

  @override
  String toString() => problem == null ? 'valid' : '$problem at $seq';
}

/// Checks [records] (in `seq` order) of [client]/[realm] against what the
/// device held before — the last `seq` [afterSeq] and its hash [afterHash]
/// (0 and the genesis hash at the start) — and the signed [head] against
/// the server's pinned [identity]. A batch may start after [afterSeq] only
/// at the next record; one starting further on is a gap (the records the
/// server pruned are acknowledged ones, which the device already holds).
Future<TomSecretsStoreAuditCheck> tomSecretsCheckStoreAudit({
  required List<Map<String, Object?>> records,
  required Map<String, Object?> head,
  required List<int> identity,
  required String client,
  required String realm,
  int afterSeq = 0,
  String afterHash = tomSecretsStoreAuditGenesis,
}) async {
  var seq = afterSeq;
  var hash = afterHash;
  for (final r in records) {
    final s = r['seq'];
    if (s is! int) return const TomSecretsStoreAuditCheck('changed');
    if (s <= seq) {
      return TomSecretsStoreAuditCheck('reordered', seq: s);
    }
    if (s != seq + 1) return TomSecretsStoreAuditCheck('gap', seq: seq + 1);
    if (r['prev'] != hash || tomSecretsStoreAuditHash(r) != r['hash']) {
      return TomSecretsStoreAuditCheck('changed', seq: s);
    }
    seq = s;
    hash = r['hash']! as String;
  }
  if (!await tomSecretsStoreAuditHeadSignedBy(
    head,
    identity,
    client: client,
    realm: realm,
  )) {
    return TomSecretsStoreAuditCheck('bad_head', seq: seq);
  }
  final headSeq = head['seq']! as int;
  if (headSeq < seq || (headSeq == seq && head['hash'] != hash)) {
    return TomSecretsStoreAuditCheck('bad_head', seq: seq);
  }
  return TomSecretsStoreAuditCheck.valid;
}
