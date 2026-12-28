// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** What the approvers of a server group expect its Nitro enclave to
/// be (security.md, Measured key release; protocol.md 6.11): the KMS key
/// the enclave's state is sealed under, the parent instance's role, and the
/// measurements of the current image and, during an update, of the next
/// one. Kept in the group's key file as one entry of its `pins` (marked
/// `enclave`, beside the program pins), so every approver and every member
/// reads the same; the newest entry (`at`) wins after a merge.
library;

import 'dart:typed_data';

import 'package:tom_secrets_client/admin.dart'
    show tomSecretsNitroPcrState, tomSecretsNitroPcrsOfState;

import 'host_keys.dart';

/// A group's expected enclave.
final class TomSecretsEnclaveExpectation {
  /// An expectation.
  TomSecretsEnclaveExpectation({
    required this.kmsKey,
    required this.region,
    required this.principal,
    required this.current,
    this.next,
    this.currentVersion,
    this.nextVersion,
    this.by,
    this.at,
  });

  /// The KMS key (ARN) the members' sealed state is under.
  final String kmsKey;

  /// Its region.
  final String region;

  /// The parent instance's role (ARN) the key policy releases to.
  final String principal;

  /// The current image's measurements (index → 48 bytes); empty before one
  /// is set.
  final Map<int, Uint8List> current;

  /// The next image's, during an update; null otherwise.
  final Map<int, Uint8List>? next;

  /// The release versions the measurements came with, when they came from
  /// a release statement.
  final String? currentVersion;

  /// See [currentVersion].
  final String? nextVersion;

  /// The approver that wrote it, and when.
  final String? by;

  /// See [by].
  final DateTime? at;

  /// This expectation with [next] (from a release statement of [version])
  /// set; when there is no current image yet, it becomes the current one.
  TomSecretsEnclaveExpectation withNext(
    Map<int, Uint8List> next, {
    String? version,
  }) => current.isEmpty
      ? _copy(current: next, currentVersion: version, clearNext: true)
      : _copy(next: next, nextVersion: version);

  /// This expectation with the update finished: the next image the current
  /// one, the old one dropped. Unchanged without a next image.
  TomSecretsEnclaveExpectation finished() => next == null
      ? this
      : _copy(current: next, currentVersion: nextVersion, clearNext: true);

  /// This expectation without its next image (an update called off).
  TomSecretsEnclaveExpectation withoutNext() => _copy(clearNext: true);

  /// This expectation written by [by] at [at].
  TomSecretsEnclaveExpectation writtenBy(String by, DateTime at) =>
      TomSecretsEnclaveExpectation(
        kmsKey: kmsKey,
        region: region,
        principal: principal,
        current: current,
        next: next,
        currentVersion: currentVersion,
        nextVersion: nextVersion,
        by: by,
        at: at.toUtc(),
      );

  TomSecretsEnclaveExpectation _copy({
    Map<int, Uint8List>? current,
    Map<int, Uint8List>? next,
    String? currentVersion,
    String? nextVersion,
    bool clearNext = false,
  }) => TomSecretsEnclaveExpectation(
    kmsKey: kmsKey,
    region: region,
    principal: principal,
    current: current ?? this.current,
    next: clearNext ? null : (next ?? this.next),
    currentVersion: current != null ? currentVersion : this.currentVersion,
    nextVersion: clearNext ? null : (nextVersion ?? this.nextVersion),
    by: by,
    at: at,
  );

  /// The pin entry it is kept as.
  Map<String, Object?> toJson() => {
    'enclave': {
      'kmsKey': kmsKey,
      'region': region,
      'principal': principal,
      'current': current.isEmpty ? '' : tomSecretsNitroPcrState(current),
      'currentVersion': ?currentVersion,
      if (next case final n?) 'next': tomSecretsNitroPcrState(n),
      'nextVersion': ?nextVersion,
    },
    'by': ?by,
    'at': ?at?.toUtc().toIso8601String(),
  };

  /// The expectation a pin [entry] holds, or null for an entry that is
  /// none (another pin, or malformed).
  static TomSecretsEnclaveExpectation? fromPin(Map<String, Object?> entry) {
    final e = entry['enclave'];
    if (e is! Map) return null;
    try {
      final current = '${e['current'] ?? ''}';
      final next = e['next'];
      return TomSecretsEnclaveExpectation(
        kmsKey: e['kmsKey']! as String,
        region: e['region']! as String,
        principal: e['principal']! as String,
        current: current.isEmpty ? {} : tomSecretsNitroPcrsOfState(current),
        next: next is String ? tomSecretsNitroPcrsOfState(next) : null,
        currentVersion: e['currentVersion'] as String?,
        nextVersion: e['nextVersion'] as String?,
        by: entry['by'] as String?,
        at: DateTime.tryParse('${entry['at']}'),
      );
    } on Object {
      return null;
    }
  }

  /// The newest expectation of [pins], or null.
  static TomSecretsEnclaveExpectation? ofPins(List<Map<String, Object?>> pins) {
    TomSecretsEnclaveExpectation? newest;
    for (final p in pins) {
      final e = fromPin(p);
      if (e == null) continue;
      final at = e.at;
      final had = newest?.at;
      if (newest == null || (at != null && (had == null || at.isAfter(had)))) {
        newest = e;
      }
    }
    return newest;
  }

  /// [pins] with every expectation replaced by [expectation] (null:
  /// removed).
  static List<Map<String, Object?>> inPins(
    List<Map<String, Object?>> pins,
    TomSecretsEnclaveExpectation? expectation,
  ) => [
    for (final p in pins)
      if (p['enclave'] == null) p,
    ?expectation?.toJson(),
  ];
}

/// **[D]** A key file's expected enclave (protocol.md 6.11).
extension TomSecretsHostKeysEnclave on TomSecretsHostKeys {
  /// Its expected enclave, or null.
  TomSecretsEnclaveExpectation? get enclave =>
      TomSecretsEnclaveExpectation.ofPins(pins);

  /// This content with [expectation] as its expected enclave (null:
  /// removed).
  TomSecretsHostKeys withEnclave(TomSecretsEnclaveExpectation? expectation) =>
      withPins(TomSecretsEnclaveExpectation.inPins(pins, expectation));
}
