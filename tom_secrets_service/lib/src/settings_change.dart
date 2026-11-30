// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A `settings.set`'s outcome (protocol.md 6.3, 9.7): refused or taken,
/// from the admin endpoint or over the approval link.
library;

/// A `settings.set` the service did not take: [kind] and [reason] as the
/// error carries them (protocol.md 6.3).
final class TomSecretsSettingsRefused implements Exception {
  /// A refusal.
  const TomSecretsSettingsRefused(this.kind, this.reason, this.message);

  /// The error kind (`malformed`, `not_found`).
  final String kind;

  /// The reason (`settings`, `store`).
  final String reason;

  /// What is wrong.
  final String message;

  @override
  String toString() => 'TomSecretsSettingsRefused($kind, $reason): $message';
}

/// A `settings.set` the service took: the settings [changed] (their keys)
/// and those that apply at the next unlock ([nextUnlock]).
final class TomSecretsSettingsChange {
  /// A change.
  const TomSecretsSettingsChange({
    required this.changed,
    required this.nextUnlock,
  });

  /// The keys of the settings whose value changed.
  final List<String> changed;

  /// The settings that apply at the next unlock.
  final List<String> nextUnlock;
}
