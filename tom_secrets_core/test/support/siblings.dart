// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Fixtures of the product's other repositories, found where they are:
/// beside this repository under the folder names of the maintainers'
/// workspace (`secrets_clients` beside `secrets_manager`) or as clones side
/// by side under their GitHub names (`tom_secrets_clients` beside
/// `tom_secrets_manager`), as the CI finds them.
library;

import 'dart:io';

/// The first of [names] that is a folder beside this repository (the
/// package's `../..`), or null.
String? siblingRepository(List<String> names) {
  for (final name in names) {
    final dir = Directory('../../$name');
    if (dir.existsSync()) return dir.path;
  }
  return null;
}

/// The client protocol's vectors (`protocol/vectors` of the clients
/// repository); throws naming where it looked when that repository is not
/// there.
String clientVectors() {
  const names = ['secrets_clients', 'tom_secrets_clients'];
  final repo = siblingRepository(names);
  if (repo == null) {
    throw StateError(
      'the clients repository is not beside this one '
      '(looked for ${names.map((n) => '../../$n').join(', ')})',
    );
  }
  return '$repo/protocol/vectors';
}

/// The KDBX corpus of `tom_kdbx_store` (`test/corpus`), in the maintainers'
/// workspace only; null elsewhere.
String? kdbxCorpus() {
  const corpus = '../../core_extension/tom_kdbx_store/test/corpus';
  return Directory(corpus).existsSync() ? corpus : null;
}
