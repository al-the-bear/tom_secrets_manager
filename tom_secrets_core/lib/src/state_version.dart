// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** State versions (protocol.md 6.31): the format version each state
/// file of a device carries, and the refusal of a state newer than this
/// code reads. A newer service migrates an older state forward at its start
/// (`tom_secrets_service`'s `state_versions.dart`); an older one refuses a
/// newer state, and `tsm state rollback` puts back the state from before
/// the update.
library;

/// The device settings container's format (its `state` fragment).
const int tomSecretsContainerStateVersion = 1;

/// The trust material's format (the container's `trust` fragment).
const int tomSecretsTrustStateVersion = 1;

/// The server key file's format (`tsm-hostkeys-v1`, its `stateVersion`).
const int tomSecretsHostKeysStateVersion = 1;

/// The server group key file's format (`tsm-groupkeys-v1`, its
/// `stateVersion`).
const int tomSecretsGroupKeysStateVersion = 1;

/// The store heads' format (`store-heads.json`, its `stateVersion`).
const int tomSecretsStoreHeadsStateVersion = 1;

/// A state file written by a newer version than this code reads.
final class TomSecretsStateVersionException implements Exception {
  /// [component]'s state is at [found], this code reads up to [known];
  /// [service], when known, the service version that wrote it.
  const TomSecretsStateVersionException(
    this.component,
    this.found,
    this.known, {
    this.service,
  });

  /// The state component (`container`, `trust`, `hostKeys`, `groupKeys`,
  /// `audit`, `storeHeads`).
  final String component;

  /// Its state version.
  final int found;

  /// The highest this code reads.
  final int known;

  /// The service version that wrote it, when known.
  final String? service;

  /// What to do, in words.
  String get message =>
      'the state ($component) was written by a newer service '
      '(state version $found${service == null || service!.isEmpty ? '' : ', by $service'}; '
      'this one reads up to $known): run `tsm state rollback` to put back '
      'the state from before that update, or install that version again';

  @override
  String toString() => 'unsupported (state_version): $message';
}

/// The state version [versions] (a member's or a service's reported
/// `versions`, protocol.md 6.32) names for [component]: `state` as a map
/// of components, or (an enrollment from before) one integer for all;
/// [fallback] when it names none.
int tomSecretsReportedStateVersion(
  Map<String, Object?> versions,
  String component, {
  int fallback = 1,
}) => switch (versions['state']) {
  final Map<Object?, Object?> state when state[component] is int =>
    state[component]! as int,
  final int all => all,
  _ => fallback,
};

/// Whether a member speaking protocol [theirs] works beside one speaking
/// [ours]: a group tolerates versions n and n-1 (protocol.md 6.31).
bool tomSecretsProtocolCompatible(int ours, int theirs) =>
    (ours - theirs).abs() <= 1;

/// Whether two reported `versions` (protocol.md 6.32) name the same
/// service, protocol, features and state versions.
bool tomSecretsSameVersions(Map<String, Object?> a, Map<String, Object?> b) {
  String key(Map<String, Object?> v) => [
    '${v['service']}',
    '${v['protocol']}',
    ([
      for (final f in v['features'] as List? ?? const []) '$f',
    ]..sort()).join(','),
    for (final c in const ['container', 'hostKeys', 'groupKeys'])
      '${tomSecretsReportedStateVersion(v, c, fallback: 0)}',
  ].join('|');
  return key(a) == key(b);
}
