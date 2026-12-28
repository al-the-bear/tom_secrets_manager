// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** What the approvers of a server on a confidential VM expect it to
/// be (security.md, Measured key release, M2; protocol.md 6.11): its
/// platform, the launch measurement of the current image and, during an
/// update, of the next one, each with the service version it runs, the
/// host data its launcher sets (optional), what its approvers accept of
/// its platform's TCB ([TomSecretsConfidentialTcbPolicy]), and the server's
/// slot secret,
/// which the server keeps nowhere at rest: an approver sends it, sealed to
/// the guest's one-time key, only to a report that matches. Kept in the
/// server's key file (its `server` section, member `confidential`), which
/// only the server's and its approvers' slots open.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'confidential_attestation.dart';
import 'confidential_collateral.dart';

/// A server's expected confidential VM.
final class TomSecretsConfidentialExpectation {
  /// An expectation.
  TomSecretsConfidentialExpectation({
    required this.platform,
    this.current,
    this.currentVersion,
    this.next,
    this.nextVersion,
    this.hostData,
    TomSecretsConfidentialTcbPolicy? tcb,
    this.releaseServer,
    this.slotSecret,
    this.by,
    this.at,
  }) : tcb = tcb ?? TomSecretsConfidentialTcbPolicy();

  /// The platform.
  final TomSecretsConfidentialPlatform platform;

  /// The current image's launch measurement state, or null before one is
  /// set (then nothing is released).
  final String? current;

  /// The service version it came with.
  final String? currentVersion;

  /// The next image's, during an update.
  final String? next;

  /// See [currentVersion].
  final String? nextVersion;

  /// The host data (hex) its launcher sets: SEV-SNP `host_data`, TDX
  /// `mrconfigid`; null: not checked.
  final String? hostData;

  /// What its approvers accept of its platform's TCB and collateral.
  final TomSecretsConfidentialTcbPolicy tcb;

  /// The tsm server that releases the slot key too, when no approver device
  /// answers: `address`, `client`, `realm` and its `identity` key (base64),
  /// the escrow kept there as well (protocol.md 6.11); null: only approver
  /// devices release it.
  final Map<String, String>? releaseServer;

  /// The server's slot secret (32 bytes), escrowed here once the server
  /// handed it over; null before.
  final Uint8List? slotSecret;

  /// The approver that wrote it, and when.
  final String? by;

  /// See [by].
  final DateTime? at;

  /// The states a release takes: the current and, during an update, the
  /// next one, each with its version.
  List<({String state, String? version})> get expected => [
    if (current case final c?) (state: c, version: currentVersion),
    if (next case final n?) (state: n, version: nextVersion),
  ];

  /// With [state] (of [version]) as the next image; the current one when
  /// there is none.
  TomSecretsConfidentialExpectation withNext(String state, {String? version}) {
    if (!tomSecretsConfidentialStateFits(state, platform)) {
      throw ArgumentError.value(state, 'state', 'another platform\'s state');
    }
    return current == null
        ? _copy(current: state, currentVersion: version, clearNext: true)
        : _copy(next: state, nextVersion: version);
  }

  /// The update finished: the next image the current one.
  TomSecretsConfidentialExpectation finished() => next == null
      ? this
      : _copy(current: next, currentVersion: nextVersion, clearNext: true);

  /// Without its next image (an update called off).
  TomSecretsConfidentialExpectation withoutNext() => _copy(clearNext: true);

  /// With [hostData] (hex; empty: not checked).
  TomSecretsConfidentialExpectation withHostData(String hostData) =>
      _copy(hostData: hostData, clearHostData: hostData.isEmpty);

  /// With [tcb] as what its approvers accept of its platform.
  TomSecretsConfidentialExpectation withTcb(
    TomSecretsConfidentialTcbPolicy tcb,
  ) => TomSecretsConfidentialExpectation(
    platform: platform,
    current: current,
    currentVersion: currentVersion,
    next: next,
    nextVersion: nextVersion,
    hostData: hostData,
    tcb: tcb,
    releaseServer: releaseServer,
    slotSecret: slotSecret,
    by: by,
    at: at,
  );

  /// With [server] as the tsm server that releases the slot key too; null:
  /// only approver devices.
  TomSecretsConfidentialExpectation withReleaseServer(
    Map<String, String>? server,
  ) => TomSecretsConfidentialExpectation(
    platform: platform,
    current: current,
    currentVersion: currentVersion,
    next: next,
    nextVersion: nextVersion,
    hostData: hostData,
    tcb: tcb,
    releaseServer: server,
    slotSecret: slotSecret,
    by: by,
    at: at,
  );

  /// With the server's slot secret escrowed.
  TomSecretsConfidentialExpectation withSlotSecret(Uint8List secret) =>
      _copy(slotSecret: secret);

  /// Written by [by] at [at].
  TomSecretsConfidentialExpectation writtenBy(String by, DateTime at) =>
      TomSecretsConfidentialExpectation(
        platform: platform,
        current: current,
        currentVersion: currentVersion,
        next: next,
        nextVersion: nextVersion,
        hostData: hostData,
        tcb: tcb,
        releaseServer: releaseServer,
        slotSecret: slotSecret,
        by: by,
        at: at.toUtc(),
      );

  TomSecretsConfidentialExpectation _copy({
    String? current,
    String? currentVersion,
    String? next,
    String? nextVersion,
    String? hostData,
    Uint8List? slotSecret,
    bool clearNext = false,
    bool clearHostData = false,
  }) => TomSecretsConfidentialExpectation(
    platform: platform,
    current: current ?? this.current,
    currentVersion: current != null ? currentVersion : this.currentVersion,
    next: clearNext ? null : (next ?? this.next),
    nextVersion: clearNext ? null : (nextVersion ?? this.nextVersion),
    hostData: clearHostData ? null : (hostData ?? this.hostData),
    tcb: tcb,
    releaseServer: releaseServer,
    slotSecret: slotSecret ?? this.slotSecret,
    by: by,
    at: at,
  );

  /// As the key file holds it.
  Map<String, Object?> toJson() => {
    'platform': platform.id,
    'current': ?current,
    'currentVersion': ?currentVersion,
    'next': ?next,
    'nextVersion': ?nextVersion,
    'hostData': ?hostData,
    if (!tcb.isDefault) 'tcb': tcb.toJson(),
    'releaseServer': ?releaseServer,
    if (slotSecret case final s?) 'slotSecret': base64.encode(s),
    'by': ?by,
    'at': ?at?.toUtc().toIso8601String(),
  };

  /// What the approvers expect, as an answer may show it: never the slot
  /// secret, only whether it is escrowed.
  Map<String, Object?> toPublicJson() => {
    ...toJson()..remove('slotSecret'),
    'escrowed': slotSecret != null,
  };

  /// From [toJson], or null for an entry that is none.
  static TomSecretsConfidentialExpectation? fromJson(Object? json) {
    if (json is! Map) return null;
    final platform = TomSecretsConfidentialPlatform.of(
      json['platform'] as String?,
    );
    if (platform == null) return null;
    try {
      String? state(Object? s) {
        if (s is! String) return null;
        tomSecretsConfidentialMeasurementsOf(s);
        return s;
      }

      final secret = json['slotSecret'];
      return TomSecretsConfidentialExpectation(
        platform: platform,
        current: state(json['current']),
        currentVersion: json['currentVersion'] as String?,
        next: state(json['next']),
        nextVersion: json['nextVersion'] as String?,
        hostData: json['hostData'] as String?,
        tcb: TomSecretsConfidentialTcbPolicy.fromJson(json['tcb']),
        releaseServer: switch (json['releaseServer']) {
          final Map m => {
            for (final MapEntry(:key, :value) in m.entries) '$key': '$value',
          },
          _ => null,
        },
        slotSecret: secret is String ? base64.decode(secret) : null,
        by: json['by'] as String?,
        at: DateTime.tryParse('${json['at']}'),
      );
    } on Object {
      return null;
    }
  }
}
