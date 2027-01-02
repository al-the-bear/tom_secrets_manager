// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** What `vaults.list` says of a vault (protocol.md 5.14; tom_deploy's
/// `dptsm6`): the environments it holds, as dimension values, so a setup
/// can map each of its environments to a vault (and to values such as
/// `env:prod`). Only names and values of dimensions: no entry, no value.
library;

import 'env_profile.dart';
import 'store.dart';

/// The dimension values [store] uses, by dimension, each sorted: its own
/// binding (the metadata's), its overlay groups' (`@env:prod`), and the
/// values its environment profiles allow (their `dimensions`, a default
/// included).
Map<String, List<String>> tomSecretsVaultDimensions(TomSecretsStore store) {
  final found = <String, Set<String>>{};
  void add(String name, String value) {
    if (name.isEmpty || value.isEmpty) return;
    (found[name] ??= <String>{}).add(value);
  }

  for (final MapEntry(:key, :value) in store.metadata.binding.entries) {
    add(key, value);
  }
  for (final e in store.entries) {
    for (final MapEntry(:key, :value) in e.bindings.entries) {
      add(key, value);
    }
    final profile = TomSecretsEnvProfile.ofEntry(e.entry);
    if (profile == null) continue;
    for (final d in profile.dimensions) {
      for (final v in d.values) {
        add(d.name, v);
      }
      if (d.defaultValue case final v?) add(d.name, v);
    }
  }
  return {
    for (final name in (found.keys.toList()..sort()))
      name: (found[name]!.toList()..sort()),
  };
}
