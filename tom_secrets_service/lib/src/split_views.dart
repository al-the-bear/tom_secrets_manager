// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Ending a split view of a `tsm:` vault (protocol.md 6.21,
/// `splitView.resolve`), shared by the service and the phone's in-app
/// engine: the head kept is fetched (or this device's copy taken), the
/// split view resolved in the device's book, the store read again from its
/// current head, and the kept file written over it as a new version.
library;

import 'dart:typed_data';

import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'tsm_opener.dart';
import 'vault_set.dart';

/// What [tomSecretsResolveSplitView] did: the split view it ended, the blob
/// kept (the revision of this device's copy when [ownCopy]) and the save.
typedef TomSecretsSplitViewResolution = ({
  TomSecretsSplitView split,
  String kept,
  bool ownCopy,
  TomSecretsSaveResult result,
});

/// Ends the split view of [store] of [vaults], whose vault [tsm] reads at
/// [tsmLocator] (null: the store is on no tsm server): keeps the head with
/// the blob [keep] (one of the split view's heads; absent, or the copy's
/// revision: this device's copy), resolves it in the book, reads the store
/// again with [refresh], and writes the kept file with [save] over the
/// current head. A split view of the whole realm ends with any of its
/// stores. Throws [TomSecretsSaveException]: `not_found` (no such store, no
/// split view), `malformed` (a blob that is none of them).
Future<TomSecretsSplitViewResolution> tomSecretsResolveSplitView({
  required TomSecretsTsmOpener tsm,
  required TomSecretsVaultSet vaults,
  required String store,
  required String? tsmLocator,
  required String? keep,
  required Future<void> Function() refresh,
  required Future<TomSecretsSaveResult> Function(
    Uint8List kept,
    String? baseRevision,
  )
  save,
}) async {
  if (tsmLocator == null) {
    throw TomSecretsSaveException(
      'not_found',
      'no vault on a tsm server named $store',
      reason: 'store',
    );
  }
  final split = tsm.splitViewAt(tsmLocator);
  if (split == null) {
    throw TomSecretsSaveException(
      'not_found',
      '$store has no split view',
      reason: 'split_view',
    );
  }
  final held = await vaults.vaultFile(store);
  final ownCopy = keep == null || keep == held.revision;
  if (!ownCopy && !split.heads.any((h) => h['blob'] == keep)) {
    throw TomSecretsSaveException(
      'malformed',
      'the head to keep is neither one of the split view\'s nor this '
          'device\'s copy',
      reason: 'keep',
    );
  }
  final kept = ownCopy ? held.stored : await tsm.fetchBlob(tsmLocator, keep);
  await tsm.resolveSplitView(tsmLocator);
  await refresh();
  final current = vaults.status
      .where((s) => s.name == store)
      .firstOrNull
      ?.revision;
  final result = await save(kept, current);
  return (
    split: split,
    kept: ownCopy ? held.revision : keep,
    ownCopy: ownCopy,
    result: result,
  );
}
