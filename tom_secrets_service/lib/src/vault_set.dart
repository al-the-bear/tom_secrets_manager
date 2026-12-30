// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The vaults the service serves while unlocked (part-service, Unlock and
/// lock): the primary file, the further vaults whose keys it holds (BP-8),
/// the index the resolver reads, and each store's state. Locking drops all
/// of it.
library;

import 'dart:collection';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:tom_core_storage/tom_core_storage.dart'
    show
        TomKeyRequiredException,
        TomRateLimitException,
        TomStorageException,
        TomTokenRejectedException,
        TomTokenRequiredException;
import 'package:tom_crypto/protected_value.dart';
import 'package:tom_secrets_client/admin.dart' show TomSecretsUnlockBundle;
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'secret_frame.dart';
import 'tsm_opener.dart';

/// A store's state (protocol.md 6.3).
enum TomSecretsStoreState {
  /// Opened and current.
  current('current'),

  /// Served from the offline cache: the remote could not be reached.
  offline('offline'),

  /// Served from the offline cache: the token was refused or has expired.
  tokenExpired('token_expired'),

  /// Its key changed or is not held: `unlockStore` opens it.
  needsUnlock('needs_unlock'),

  /// Could not be opened and has no copy to serve.
  unavailable('unavailable'),

  /// The file found is older than the version this device has seen
  /// (protocol.md 6.8): a writer of the repository committed an earlier file
  /// again. The copy held is served read-only (else the older file,
  /// flagged), a save is refused, and `history.resolve` decides.
  rolledBack('rolled_back');

  const TomSecretsStoreState(this.wireName);

  /// The protocol's name.
  final String wireName;

  /// The state of a store served from its offline copy because of [reason]:
  /// `token_expired` when GitHub refused the token or none is there, else
  /// `offline`.
  static TomSecretsStoreState offlineFor(Object reason) =>
      reason is TomSecretsRolledBackException
      ? rolledBack
      : reason is TomSecretsKeyChangedException
      ? needsUnlock
      : reason is TomTokenRejectedException ||
            reason is TomTokenRequiredException
      ? tokenExpired
      : offline;
}

/// **[C]** Why a store is served from a copy under its old key (part-key-
/// rotation, the migration period): the current file no longer opens with
/// the keys this device holds — another device re-keyed it. The copy is
/// served read-only (`needs_unlock`, `source` `cache`, `keyChanged`) until
/// the new key is listed in the primary; a save is refused meanwhile.
final class TomSecretsKeyChangedException implements Exception {
  /// The key of [locator] changed.
  const TomSecretsKeyChangedException(this.locator);

  /// The store's locator.
  final String locator;

  @override
  String toString() =>
      'TomSecretsKeyChangedException: the key of $locator changed';
}

/// Whether [error] is a failure to reach the remote, or a refusal of the
/// token, that a held or cached copy stands in for (and the refresh backs
/// off from).
bool tomSecretsIsFetchFailure(Object error) =>
    TomSecretsVaultUnit.isOfflineFailure(error) ||
    error is TomRateLimitException;

/// The failure behind [error] a held or cached copy stands in for, or null:
/// [error] itself, or the cause a storage failure wraps.
Object? tomSecretsFetchFailureOf(Object error) {
  if (tomSecretsIsFetchFailure(error)) return error;
  final cause = error is TomStorageException ? error.cause : null;
  return cause != null && tomSecretsIsFetchFailure(cause) ? cause : null;
}

/// **[D]** The backend of a vault [locator]: `file`, `github` or `tsm`.
String tomSecretsBackendOf(String locator) => locator.startsWith('file:')
    ? 'file'
    : locator.startsWith('tsm:')
    ? 'tsm'
    : 'github';

/// A vault file as opened.
final class TomSecretsOpenedVault {
  /// [file] read from [locator] at [revision], from [source] (`file`,
  /// `github`, `cache`) fetched at [fetchedAt]; [offlineReason] is why it
  /// came from the offline cache.
  TomSecretsOpenedVault({
    required this.locator,
    required this.file,
    required this.stored,
    this.revision,
    this.source = 'file',
    this.fetchedAt,
    this.offlineReason,
  });

  /// Where it is.
  final String locator;

  /// The open file.
  final KdbxFile file;

  /// The file as stored (to check a password against without the remote).
  final Uint8List stored;

  /// The revision it was read at, when known.
  final String? revision;

  /// Where it came from.
  final String source;

  /// When it was fetched.
  final DateTime? fetchedAt;

  /// Why it was opened from the offline cache (the remote's failure), or
  /// null when it came from the remote or the disk.
  final Object? offlineReason;

  /// This file served for [reason] (a rollback found).
  TomSecretsOpenedVault withReason(Object reason) => TomSecretsOpenedVault(
    locator: locator,
    file: file,
    stored: stored,
    revision: revision,
    source: source,
    fetchedAt: fetchedAt,
    offlineReason: reason,
  );

  /// The state of a store holding this file.
  TomSecretsStoreState get state => offlineReason == null
      ? TomSecretsStoreState.current
      : TomSecretsStoreState.offlineFor(offlineReason!);
}

/// Reads, decodes, encodes and writes vault files by locator.
abstract interface class TomSecretsVaultOpener {
  /// Opens [locator] with [credentials]; [outerKey] (base64) opens a `.tsmx`
  /// file. Throws [KdbxInvalidKeyException] for wrong credentials.
  Future<TomSecretsOpenedVault> open(
    String locator,
    Credentials credentials, {
    String? outerKey,
  });

  /// The file at [locator] as stored now.
  Future<Uint8List> read(String locator);

  /// The revision of the file at [locator] now, without opening it: the
  /// remote's head, or the git blob id of a file on the disk. The refresh
  /// reopens a file only when it moved.
  Future<String> revision(String locator);

  /// [stored] (as [locator] keeps it: a `.tsmx` file outer-encrypted under
  /// [outerKey]) opened with [credentials].
  Future<KdbxFile> decode(
    String locator,
    Uint8List stored,
    Credentials credentials, {
    String? outerKey,
  });

  /// [file] as [locator] keeps it.
  Future<Uint8List> encode(String locator, KdbxFile file, {String? outerKey});

  /// Writes [file] to [locator] over [base] (the file as the service holds
  /// it, as stored): when the file there has moved since, [file] is merged
  /// three-way with it first, [base] the merge base (part-stores). Answers
  /// the store as written; [file] is its open file from then on. Throws the
  /// storage's failure when the remote cannot be reached or refuses the
  /// token, and [TomSecretsSaveException] when the write is refused. With
  /// [stored] ([file] as the store keeps it, as it was saved) a write that
  /// needs no merge writes those bytes as they are.
  Future<TomSecretsCommitted> commit(
    String locator,
    KdbxFile file, {
    required Uint8List base,
    required Credentials credentials,
    String? outerKey,
    Uint8List? stored,
  });

  /// Writes [stored], [file] re-keyed (part-key-rotation: as the store
  /// keeps it under new keys, [outerKey] the new repository key of a `.tsmx`
  /// file), to [locator] as it is, over [base] (the file as the service
  /// holds it). A re-keyed file is never merged: when the file there has
  /// moved since [base], the write is refused (`denied`, `stale_base`) and
  /// nothing changes. From then on the opener reads and writes [locator]
  /// with the new keys. Throws the storage's failure when the remote cannot
  /// be reached or refuses the token.
  ///
  /// **[C]** [beside] (file name → bytes) are written beside the vault in
  /// the same commit: a shared vault's recipients file, re-written with the
  /// new keys when a member is removed (part-sharing).
  Future<TomSecretsCommitted> rekey(
    String locator,
    KdbxFile file, {
    required Uint8List base,
    required Uint8List stored,
    String? outerKey,
    Map<String, Uint8List> beside = const {},
  });

  /// **[C]** The file [name] beside the vault at [locator] (in its folder,
  /// a shared vault's recipients file, part-sharing; or a path below that
  /// folder, `inbox/<member-id>/<package>`) and its revision (its git blob
  /// id), or null when there is none. Throws the storage's failure when the
  /// remote cannot be reached or refuses the token.
  Future<({Uint8List bytes, String revision})?> readBeside(
    String locator,
    String name,
  );

  /// **[C]** The files below the folder [folder] beside the vault at
  /// [locator] (e.g. `inbox`, part-sharing's inbox folders), at any depth:
  /// each one's path relative to the vault's folder (`/` between segments)
  /// with its revision. Empty when there is no such folder.
  Future<Map<String, String>> listBeside(String locator, String folder);

  /// **[C]** Deletes the files [paths] (relative to the vault's folder, as
  /// [listBeside] answers them); a `github:` vault in one commit. A path
  /// that is not there is skipped. Refused (`denied`, `branch_moving`) when
  /// the branch moved during the write.
  Future<void> deleteBeside(String locator, List<String> paths);

  /// **[C]** Writes [bytes] as the file [name] beside the vault at
  /// [locator]; a `github:` vault in one commit on the branch. Refused
  /// (`denied`, `stale_base`) when the file there is not [baseRevision]
  /// (null: no file may be there yet), and (`denied`, `branch_moving`) when
  /// the branch moved during the write. Answers the file's new revision.
  Future<String> writeBeside(
    String locator,
    String name,
    Uint8List bytes, {
    required String? baseRevision,
  });

  /// Moves the store at [from] to [to] (part-stores: adding or removing the
  /// outer encryption renames `.kdbx` <-> `.kdbx.tsmx`): [stored], [file] as
  /// [to] keeps it (opened with [credentials] and [outerKey]), is written at
  /// [to] and [from] is removed; a `github:` store in one commit. Refused
  /// (`denied`, `stale_base`) when [from] has moved since [base] (the file
  /// as the service holds it), and (`denied`, `target_exists`) when [to]
  /// exists; nothing is changed then. Answers the store opened at [to].
  /// Throws the storage's failure when the remote cannot be reached.
  Future<TomSecretsOpenedVault> move(
    String from,
    String to,
    KdbxFile file, {
    required Uint8List base,
    required Uint8List stored,
    required Credentials credentials,
    String? outerKey,
  });

  /// Creates the store [file] at [locator], where nothing may be yet
  /// (`denied`, `target_exists` otherwise): [stored], [file] as [locator]
  /// keeps it (opened with [credentials] and [outerKey]), is written there;
  /// a `github:` store in one commit on the branch. Answers the store opened
  /// at [locator]. Throws the storage's failure when the remote cannot be
  /// reached or refuses the token.
  Future<TomSecretsOpenedVault> create(
    String locator,
    KdbxFile file, {
    required Uint8List stored,
    required Credentials credentials,
    String? outerKey,
  });

  /// The head of a rewritten branch (a force push without a compaction) a
  /// refused [commit] of [locator] met, awaiting the user's answer; null when
  /// there is none (and always for a `file:` vault).
  String? rewrittenHeadOf(String locator);

  /// Answers a rewritten branch of [locator] ([rewrittenHeadOf]): with
  /// [takeRemote] the remote file is taken as it is and the refused edit is
  /// dropped; otherwise the held copy is merged over the remote (nothing
  /// taken as deleted) and committed on top of it. Answers the store as it
  /// is then; throws [StateError] when no answer is awaited, the storage's
  /// failure when the remote cannot be reached, and
  /// [TomSecretsSaveException] when the branch moved again.
  Future<TomSecretsCommitted> resolveRewritten(
    String locator, {
    required bool takeRemote,
  });

  /// Drops whatever the opener keeps of the vaults it opened (on lock).
  void drop();
}

/// What [TomSecretsVaultOpener.commit] wrote.
final class TomSecretsCommitted {
  /// [opened] as written; [merged] when the file had moved and was merged,
  /// with [conflicts] recorded in the vault.
  const TomSecretsCommitted({
    required this.opened,
    this.merged = false,
    this.conflicts = 0,
  });

  /// The store as written.
  final TomSecretsOpenedVault opened;

  /// Whether a three-way merge ran.
  final bool merged;

  /// The conflicts the merge recorded.
  final int conflicts;
}

/// One vault of a [TomSecretsBatchCommitter.commitBatch], as
/// [TomSecretsVaultOpener.commit] takes it: [file] written to [locator]
/// over [base] (the file as the service holds it), [stored] ([file] as the
/// store keeps it) written as it is unless a merge was needed.
typedef TomSecretsBatchWrite = ({
  String locator,
  KdbxFile file,
  Uint8List base,
  Credentials credentials,
  String? outerKey,
  Uint8List? stored,
});

/// An opener that writes several vaults in one commit: those of one
/// repository and branch (a `github:` opener). A batch of writes another
/// device could otherwise interleave lands as one change or not at all.
abstract interface class TomSecretsBatchCommitter {
  /// What the commits of [locator] share with those that can be written in
  /// one commit with it (its repository and branch), or null when it is
  /// written alone.
  String? batchKey(String locator);

  /// Writes [writes] (all of one [batchKey]) in one commit, as [commit]
  /// writes each: a file that moved since its base is merged three-way with
  /// it first, and the commit tried again on top of the new head; a branch
  /// rewritten without a compaction refuses the batch (`denied`,
  /// `history_rewritten`), and so does a branch that kept moving (`denied`,
  /// `branch_moving`). Nothing is written then. Answers each locator's
  /// store as written.
  Future<Map<String, TomSecretsCommitted>> commitBatch(
    List<TomSecretsBatchWrite> writes,
  );
}

/// **[C]** An opener whose stores can carry a relay's files (part-relay:
/// GitHub as the relay): the root of a store's repository, or null when
/// the store cannot (a `file:` store).
abstract interface class TomSecretsRelayFolders {
  /// The relay folder of the vault at [locator]'s repository, or null.
  TomSecretsRelayFolder? relayFolder(String locator);
}

/// Each locator to the opener of its kind: `file:` vaults to [file],
/// `github:` vaults to [github], **[D]** `tsm:` vaults to [tsm].
final class TomSecretsLocatorOpener
    implements
        TomSecretsVaultOpener,
        TomSecretsRelayFolders,
        TomSecretsBatchCommitter {
  /// An opener of `file:` vaults through [file] and `github:` vaults through
  /// [github] (null: `github:` vaults are not opened).
  const TomSecretsLocatorOpener({
    this.file = const TomSecretsFileOpener(),
    this.github,
    this.tsm,
    this.route,
  });

  /// **[D]** The `tsm:` locator a `github:` vault is served under on this
  /// device (a repository adopted by a tsm server and used through it,
  /// protocol.md 6.20), or null when it is reached directly.
  final String? Function(String locator)? route;

  /// The opener and the locator it is reached under: a routed `github:`
  /// vault through the `tsm:` opener under its `tsm:` locator.
  (TomSecretsVaultOpener, String) _target(String locator) {
    final routed = tsm == null ? null : route?.call(locator);
    return routed == null ? (_for(locator), locator) : (tsm!, routed);
  }

  /// **[D]** Whether [locator] is served through a tsm server on this
  /// device although it names a GitHub repository.
  bool isRouted(String locator) => tsm != null && route?.call(locator) != null;

  /// **[D]** The `tsm:` opener, or null: `tsm:` vaults are not opened.
  final TomSecretsVaultOpener? tsm;

  /// The `file:` opener.
  final TomSecretsVaultOpener file;

  /// The `github:` opener, or null.
  final TomSecretsVaultOpener? github;

  TomSecretsVaultOpener _for(String locator) =>
      switch (TomSecretsVaultLocator.parse(locator)) {
        TomSecretsFileLocator() => file,
        TomSecretsGitHubLocator() when github != null => github!,
        TomSecretsTsmLocator() when tsm != null => tsm!,
        _ => throw UnsupportedError('no opener for $locator'),
      };

  /// **[D]** The opener of [locator]'s kind (a move between backends
  /// writes with one and removes with another).
  TomSecretsVaultOpener openerFor(String locator) => _for(locator);

  /// Calls [body] with the opener and locator [locator] is reached by.
  T _routed<T>(String locator, T Function(TomSecretsVaultOpener, String) body) {
    final (opener, target) = _target(locator);
    return body(opener, target);
  }

  @override
  Future<TomSecretsOpenedVault> open(
    String locator,
    Credentials credentials, {
    String? outerKey,
  }) => _routed(locator, (o, l) => o.open(l, credentials, outerKey: outerKey));

  @override
  Future<Uint8List> read(String locator) =>
      _routed(locator, (o, l) => o.read(l));

  @override
  TomSecretsRelayFolder? relayFolder(String locator) {
    if (isRouted(locator)) return null;
    final opener = switch (TomSecretsVaultLocator.parse(locator)) {
      TomSecretsGitHubLocator() => github,
      _ => null,
    };
    return opener is TomSecretsRelayFolders
        ? (opener as TomSecretsRelayFolders).relayFolder(locator)
        : null;
  }

  @override
  Future<String> revision(String locator) =>
      _routed(locator, (o, l) => o.revision(l));

  @override
  String? batchKey(String locator) => isRouted(locator)
      ? null
      : switch ((TomSecretsVaultLocator.parse(locator), github)) {
          (TomSecretsGitHubLocator(), final TomSecretsBatchCommitter g) =>
            g.batchKey(locator),
          _ => null,
        };

  @override
  Future<Map<String, TomSecretsCommitted>> commitBatch(
    List<TomSecretsBatchWrite> writes,
  ) => (github! as TomSecretsBatchCommitter).commitBatch(writes);

  @override
  Future<KdbxFile> decode(
    String locator,
    Uint8List stored,
    Credentials credentials, {
    String? outerKey,
  }) => _routed(
    locator,
    (o, l) => o.decode(l, stored, credentials, outerKey: outerKey),
  );

  @override
  Future<Uint8List> encode(String locator, KdbxFile file, {String? outerKey}) =>
      _routed(locator, (o, l) => o.encode(l, file, outerKey: outerKey));

  @override
  Future<TomSecretsCommitted> commit(
    String locator,
    KdbxFile file, {
    required Uint8List base,
    required Credentials credentials,
    String? outerKey,
    Uint8List? stored,
  }) => _routed(
    locator,
    (o, l) => o.commit(
      l,
      file,
      base: base,
      credentials: credentials,
      outerKey: outerKey,
      stored: stored,
    ),
  );

  @override
  Future<TomSecretsCommitted> rekey(
    String locator,
    KdbxFile file, {
    required Uint8List base,
    required Uint8List stored,
    String? outerKey,
    Map<String, Uint8List> beside = const {},
  }) => _routed(
    locator,
    (o, l) => o.rekey(
      l,
      file,
      base: base,
      stored: stored,
      outerKey: outerKey,
      beside: beside,
    ),
  );

  @override
  Future<({Uint8List bytes, String revision})?> readBeside(
    String locator,
    String name,
  ) => _routed(locator, (o, l) => o.readBeside(l, name));

  @override
  Future<String> writeBeside(
    String locator,
    String name,
    Uint8List bytes, {
    required String? baseRevision,
  }) => _routed(
    locator,
    (o, l) => o.writeBeside(l, name, bytes, baseRevision: baseRevision),
  );

  @override
  Future<Map<String, String>> listBeside(String locator, String folder) =>
      _routed(locator, (o, l) => o.listBeside(l, folder));

  @override
  Future<void> deleteBeside(String locator, List<String> paths) =>
      _routed(locator, (o, l) => o.deleteBeside(l, paths));

  @override
  Future<TomSecretsOpenedVault> move(
    String from,
    String to,
    KdbxFile file, {
    required Uint8List base,
    required Uint8List stored,
    required Credentials credentials,
    String? outerKey,
  }) {
    final (opener, source) = _target(from);
    final target = identical(opener, tsm) ? (route?.call(to) ?? to) : to;
    return opener.move(
      source,
      target,
      file,
      base: base,
      stored: stored,
      credentials: credentials,
      outerKey: outerKey,
    );
  }

  @override
  Future<TomSecretsOpenedVault> create(
    String locator,
    KdbxFile file, {
    required Uint8List stored,
    required Credentials credentials,
    String? outerKey,
  }) => _routed(
    locator,
    (o, l) => o.create(
      l,
      file,
      stored: stored,
      credentials: credentials,
      outerKey: outerKey,
    ),
  );

  @override
  String? rewrittenHeadOf(String locator) =>
      _routed(locator, (o, l) => o.rewrittenHeadOf(l));

  @override
  Future<TomSecretsCommitted> resolveRewritten(
    String locator, {
    required bool takeRemote,
  }) =>
      _routed(locator, (o, l) => o.resolveRewritten(l, takeRemote: takeRemote));

  @override
  void drop() {
    file.drop();
    github?.drop();
    tsm?.drop();
  }
}

/// `file:` vaults: read and written on the local disk (a `.tsmx` file
/// through the outer layer).
final class TomSecretsFileOpener implements TomSecretsVaultOpener {
  /// The opener.
  const TomSecretsFileOpener({this.slots});

  /// **[C]** The service's slot directory, for every codec of a
  /// `.tsmx` file.
  final TomSecretsSlotDirectory? slots;

  static String _path(String locator) {
    final parsed = TomSecretsVaultLocator.parse(locator);
    if (parsed is! TomSecretsFileLocator) {
      throw UnsupportedError('$locator is not a file: vault');
    }
    return parsed.path;
  }

  @override
  Future<TomSecretsOpenedVault> open(
    String locator,
    Credentials credentials, {
    String? outerKey,
  }) async {
    final stored = await read(locator);
    return TomSecretsOpenedVault(
      locator: locator,
      file: await decode(locator, stored, credentials, outerKey: outerKey),
      stored: stored,
      fetchedAt: (await File(_path(locator)).lastModified()).toUtc(),
    );
  }

  @override
  Future<Uint8List> read(String locator) => File(_path(locator)).readAsBytes();

  @override
  Future<String> revision(String locator) async =>
      tomSecretsBlobId(await read(locator));

  @override
  Future<KdbxFile> decode(
    String locator,
    Uint8List stored,
    Credentials credentials, {
    String? outerKey,
  }) {
    _path(locator);
    return tomSecretsDecodeStored(
      locator,
      stored,
      credentials,
      outerKey: outerKey,
      slots: slots,
    );
  }

  @override
  Future<Uint8List> encode(String locator, KdbxFile file, {String? outerKey}) {
    _path(locator);
    return tomSecretsEncodeStored(
      locator,
      file,
      outerKey: outerKey,
      slots: slots,
    );
  }

  /// Whether [a] and [b] are the same file: compared as they are, which
  /// costs a fraction of hashing both.
  static bool _sameBytes(Uint8List a, Uint8List b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }

  /// Replaces the file at [locator] with [stored] at once.
  Future<void> _write(String locator, Uint8List stored) =>
      _writeFile(_path(locator), stored);

  /// Replaces the file at [path] with [bytes] at once.
  static Future<void> _writeFile(String path, Uint8List bytes) async {
    final temp = File('$path.tmp');
    await temp.writeAsBytes(bytes, flush: true);
    await temp.rename(path);
  }

  /// The path of [name] (a file name, or a relative path below the vault's
  /// folder) in the folder of the vault at [locator].
  static String _besidePath(String locator, String name) =>
      '${File(_path(locator)).parent.path}${Platform.pathSeparator}'
      '${tomSecretsBesidePath(name).replaceAll('/', Platform.pathSeparator)}';

  @override
  Future<Map<String, String>> listBeside(String locator, String folder) async {
    final dir = Directory(_besidePath(locator, folder));
    if (!dir.existsSync()) return const {};
    final base = File(_path(locator)).parent.path;
    final out = <String, String>{};
    await for (final f in dir.list(recursive: true, followLinks: false)) {
      if (f is! File || f.path.endsWith('.tmp')) continue;
      final relative = f.path
          .substring(base.length + 1)
          .replaceAll(Platform.pathSeparator, '/');
      out[relative] = tomSecretsBlobId(await f.readAsBytes());
    }
    return out;
  }

  @override
  Future<void> deleteBeside(String locator, List<String> paths) async {
    for (final p in paths) {
      final f = File(_besidePath(locator, p));
      if (f.existsSync()) await f.delete();
    }
  }

  @override
  Future<({Uint8List bytes, String revision})?> readBeside(
    String locator,
    String name,
  ) async {
    final file = File(_besidePath(locator, name));
    if (!file.existsSync()) return null;
    final bytes = await file.readAsBytes();
    return (bytes: bytes, revision: tomSecretsBlobId(bytes));
  }

  @override
  Future<String> writeBeside(
    String locator,
    String name,
    Uint8List bytes, {
    required String? baseRevision,
  }) async {
    final path = _besidePath(locator, name);
    final file = File(path);
    final now = file.existsSync()
        ? tomSecretsBlobId(await file.readAsBytes())
        : null;
    if (now != baseRevision) {
      throw TomSecretsSaveException(
        'denied',
        'the file $name has moved since it was read',
        reason: 'stale_base',
      );
    }
    await file.parent.create(recursive: true);
    await _writeFile(path, bytes);
    return tomSecretsBlobId(bytes);
  }

  @override
  Future<TomSecretsCommitted> commit(
    String locator,
    KdbxFile file, {
    required Uint8List base,
    required Credentials credentials,
    String? outerKey,
    Uint8List? stored,
  }) async {
    final current = await read(locator);
    var merged = false;
    var conflicts = 0;
    if (!_sameBytes(current, base)) {
      final result = tomSecretsMergeVaults(
        base: await decode(locator, base, credentials, outerKey: outerKey),
        ours: file,
        theirs: await decode(locator, current, credentials, outerKey: outerKey),
        location: locator,
      );
      merged = true;
      conflicts = result.conflicts.length;
    }
    final written = merged || stored == null
        ? await tomSecretsEncodeStored(
            locator,
            file,
            outerKey: outerKey,
            like: current,
            slots: slots,
          )
        : stored;
    await _write(locator, written);
    return TomSecretsCommitted(
      opened: TomSecretsOpenedVault(
        locator: locator,
        file: file,
        stored: written,
        fetchedAt: (await File(_path(locator)).lastModified()).toUtc(),
      ),
      merged: merged,
      conflicts: conflicts,
    );
  }

  @override
  Future<TomSecretsCommitted> rekey(
    String locator,
    KdbxFile file, {
    required Uint8List base,
    required Uint8List stored,
    String? outerKey,
    Map<String, Uint8List> beside = const {},
  }) async {
    final current = await read(locator);
    if (!_sameBytes(current, base)) {
      throw TomSecretsSaveException(
        'denied',
        'the file has moved since the copy that was re-keyed',
        reason: 'stale_base',
      );
    }
    await _write(locator, stored);
    for (final MapEntry(:key, :value) in beside.entries) {
      await _writeFile(_besidePath(locator, key), value);
    }
    return TomSecretsCommitted(
      opened: TomSecretsOpenedVault(
        locator: locator,
        file: file,
        stored: stored,
        fetchedAt: (await File(_path(locator)).lastModified()).toUtc(),
      ),
    );
  }

  @override
  Future<TomSecretsOpenedVault> move(
    String from,
    String to,
    KdbxFile file, {
    required Uint8List base,
    required Uint8List stored,
    required Credentials credentials,
    String? outerKey,
  }) async {
    final current = await read(from);
    if (tomSecretsBlobId(current) != tomSecretsBlobId(base)) {
      throw TomSecretsSaveException(
        'denied',
        'the file has moved since the copy that is moved',
        reason: 'stale_base',
      );
    }
    final target = File(_path(to));
    if (target.existsSync()) {
      throw TomSecretsSaveException(
        'denied',
        'a file is at ${target.path} already',
        reason: 'target_exists',
      );
    }
    await _write(to, stored);
    // The new file is in place: only now is the old one removed.
    await File(_path(from)).delete();
    return TomSecretsOpenedVault(
      locator: to,
      file: file,
      stored: stored,
      fetchedAt: (await target.lastModified()).toUtc(),
    );
  }

  @override
  Future<TomSecretsOpenedVault> create(
    String locator,
    KdbxFile file, {
    required Uint8List stored,
    required Credentials credentials,
    String? outerKey,
  }) async {
    final target = File(_path(locator));
    if (target.existsSync()) {
      throw TomSecretsSaveException(
        'denied',
        'a file is at ${target.path} already',
        reason: 'target_exists',
      );
    }
    await target.parent.create(recursive: true);
    await _write(locator, stored);
    return TomSecretsOpenedVault(
      locator: locator,
      file: file,
      stored: stored,
      fetchedAt: (await target.lastModified()).toUtc(),
    );
  }

  @override
  String? rewrittenHeadOf(String locator) => null;

  @override
  Future<TomSecretsCommitted> resolveRewritten(
    String locator, {
    required bool takeRemote,
  }) => throw StateError('a file: vault has no branch to answer for');

  @override
  void drop() {}
}

/// The key material the service holds for one store while unlocked, masked
/// (part-service, Memory hygiene): what opens it, and what `vaultKeySet`
/// hands the app (protocol.md 6.4). [dispose] zeroes it.
final class TomSecretsHeldKeys {
  /// Keys of a [password], a [keyFile] (its bytes) and an [outerKey] (the
  /// repository key, base64).
  TomSecretsHeldKeys({
    this.password,
    this.keyFile,
    this.outerKey,
    this.compositeKey,
  });

  /// The keys of an OS unlock's bundle (protocol.md 6.4): the composite key
  /// in place of the password and the key file, and the repository key.
  factory TomSecretsHeldKeys.ofBundle(TomSecretsUnlockBundle bundle) =>
      TomSecretsHeldKeys(
        compositeKey: TomProtectedValue.fromBytes(
          Uint8List.fromList(bundle.compositeKey),
        ),
        outerKey: bundle.outerKey == null
            ? null
            : TomProtectedValue.of(bundle.outerKey!),
      );

  /// The keys a request carries: `password` and `keyFile` (base64).
  factory TomSecretsHeldKeys.of({String? password, Uint8List? keyFile}) =>
      TomSecretsHeldKeys(
        password: password == null ? null : TomProtectedValue.of(password),
        keyFile: keyFile == null ? null : TomProtectedValue.fromBytes(keyFile),
      );

  /// The keys the primary's vault list names for a further vault.
  factory TomSecretsHeldKeys.fromVaultKeys(TomSecretsVaultKeys keys) =>
      TomSecretsHeldKeys(
        password: keys.password == null
            ? null
            : TomProtectedValue.of(keys.password!),
        keyFile: keys.keyFile == null
            ? null
            : TomProtectedValue.fromBytes(Uint8List.fromList(keys.keyFile!)),
        outerKey: keys.writtenOuterKeys == null
            ? null
            : TomProtectedValue.of(keys.writtenOuterKeys!),
      );

  /// The master password, or null.
  final TomProtectedValue? password;

  /// The key file's bytes, or null.
  final TomProtectedValue? keyFile;

  /// The repository's outer key (base64), or null.
  final TomProtectedValue? outerKey;

  /// The composite key an OS unlock opened the vault with, in place of
  /// [password] and [keyFile] (32 bytes), or null.
  final TomProtectedValue? compositeKey;

  /// The same keys with [outerKey].
  TomSecretsHeldKeys withOuterKey(TomProtectedValue? outerKey) =>
      TomSecretsHeldKeys(
        password: password,
        keyFile: keyFile,
        outerKey: outerKey,
        compositeKey: compositeKey,
      );

  /// The credentials that open the vault (`Credentials.composite` takes the
  /// key file's bytes and derives the key itself; a composite key is taken
  /// as it is).
  Credentials get credentials {
    final composite = compositeKey;
    if (composite != null) {
      return composite.withRevealed(
        (b) => Credentials.fromCompositeKey(Uint8List.fromList(b)),
      );
    }
    return Credentials.composite(
      password?.withRevealed(
        (b) => ProtectedValue.fromBinary(Uint8List.fromList(b)),
      ),
      keyFile?.withRevealed(Uint8List.fromList),
    );
  }

  /// The outer key as the codec takes it: the repository key, and during a
  /// guided rotation's migration period also the old one, `,`-separated,
  /// the newest first (`tomSecretsOuterCodecFor`).
  String? get outerKeyText => outerKey?.reveal();

  /// **[C]** The newest repository key alone (base64), or null: what the
  /// keychain keeps and the app is given as `outerKey`.
  String? get newestOuterKey =>
      tomSecretsOuterKeyList(outerKeyText).firstOrNull;

  /// **[C]** The older repository keys the file keeps slots for during a
  /// migration period, `,`-separated, or null.
  String? get previousOuterKeys {
    final rest = tomSecretsOuterKeyList(outerKeyText).skip(1).toList();
    return rest.isEmpty ? null : rest.join(',');
  }

  /// **[C]** The ids of the repository keys held (`keyIdHex`).
  List<String> get outerKeyIds => [
    for (final k in tomSecretsOuterKeyList(outerKeyText))
      TomSecretsRepositoryKey.fromBase64(k).keyIdHex,
  ];

  /// The `keys` object of `vaultKeySet`: `password`, `keyFile` (base64),
  /// `outerKey` (base64) and an OS unlock's `compositeKey` (base64), written
  /// into the frame from their bytes.
  Map<String, Object?> toWire() => {
    'password': ?(password == null
        ? null
        : TomSecretsSecretSlot.ofText(password!)),
    'keyFile': ?(keyFile == null
        ? null
        : TomSecretsSecretSlot.ofBytes(keyFile!)),
    'outerKey': ?(outerKey == null
        ? null
        : TomSecretsSecretSlot.ofText(
            previousOuterKeys == null
                ? outerKey!
                : TomProtectedValue.of(newestOuterKey!),
          )),
    'previousOuterKey': ?(previousOuterKeys == null
        ? null
        : TomSecretsSecretSlot.ofText(
            TomProtectedValue.of(previousOuterKeys!),
          )),
    'compositeKey': ?(compositeKey == null
        ? null
        : TomSecretsSecretSlot.ofBytes(compositeKey!)),
  };

  /// The keys as bytes, for the quick unlock to seal in memory (never
  /// written anywhere): JSON with each key base64; the caller wipes them.
  Uint8List encode() {
    String? b64(TomProtectedValue? v) =>
        v?.withRevealed((b) => base64.encode(b));
    return Uint8List.fromList(
      utf8.encode(
        jsonEncode({
          'v': 1,
          'password': ?b64(password),
          'keyFile': ?b64(keyFile),
          'outerKey': ?b64(outerKey),
          'compositeKey': ?b64(compositeKey),
        }),
      ),
    );
  }

  /// The keys of [encode]'s bytes.
  factory TomSecretsHeldKeys.decode(List<int> bytes) {
    final json = (jsonDecode(utf8.decode(bytes)) as Map)
        .cast<String, Object?>();
    TomProtectedValue? value(String key) => json[key] is String
        ? TomProtectedValue.fromBytes(base64.decode(json[key]! as String))
        : null;
    return TomSecretsHeldKeys(
      password: value('password'),
      keyFile: value('keyFile'),
      outerKey: value('outerKey'),
      compositeKey: value('compositeKey'),
    );
  }

  /// Zeroes every key.
  void dispose() {
    password?.dispose();
    keyFile?.dispose();
    outerKey?.dispose();
    compositeKey?.dispose();
  }

  @override
  String toString() => 'TomSecretsHeldKeys(***)';
}

/// A `save` the service does not take (protocol.md 6.4, 10).
final class TomSecretsSaveException implements Exception {
  /// A refusal of [kind] (a protocol error kind) for [reason].
  TomSecretsSaveException(this.kind, this.message, {this.reason});

  /// The protocol's error kind.
  final String kind;

  /// `details.reason`, when the kind has one.
  final String? reason;

  /// What went wrong, never a value.
  final String message;

  @override
  String toString() => 'TomSecretsSaveException($kind, $reason)';
}

/// What a `save` did.
final class TomSecretsSaveResult {
  /// A save that wrote [revision]; [merged] when the file had moved and the
  /// app's copy was merged into it, with [conflicts] recorded in the vault.
  const TomSecretsSaveResult({
    required this.revision,
    this.merged = false,
    this.conflicts = 0,
    this.rekeyed = false,
    this.pending = false,
  });

  /// Whether the remote could not take the file and it waits in memory as a
  /// change not written ([TomSecretsVaultSet.keepUnwrittenSaves]); then
  /// [revision] is the revision the edit was made on.
  final bool pending;

  /// Whether the file was written re-keyed (part-key-rotation): the store's
  /// keys are the new ones from then on.
  final bool rekeyed;

  /// The revision of the file written.
  final String revision;

  /// Whether a three-way merge ran.
  final bool merged;

  /// The conflicts the merge recorded.
  final int conflicts;
}

/// A store's status, as `status` reports it.
final class TomSecretsStoreStatus {
  /// [name] in [state], from [source], fetched at [fetchedAt].
  const TomSecretsStoreStatus({
    required this.name,
    required this.state,
    this.locator,
    this.source,
    this.fetchedAt,
    this.revision,
    this.notPushed = 0,
    this.rewrittenHead,
    this.keyChanged = false,
    this.reason,
    this.rollback,
  });

  /// The store's name.
  final String name;

  /// Why a store is `unavailable` while no copy is held, so that it waits
  /// for the remote: `offline` (the remote cannot be reached) or
  /// `token_expired` (its token was refused); null otherwise.
  final String? reason;

  /// This status with [notPushed] changes not written.
  TomSecretsStoreStatus withNotPushed(int notPushed) => TomSecretsStoreStatus(
    name: name,
    state: state,
    locator: locator,
    source: source,
    fetchedAt: fetchedAt,
    revision: revision,
    notPushed: notPushed,
    rewrittenHead: rewrittenHead,
    keyChanged: keyChanged,
    reason: reason,
    rollback: rollback,
  );

  /// In `rolled_back`: the version this device has seen and the older one
  /// found (protocol.md 6.8).
  final TomSecretsRolledBackException? rollback;

  /// **[C]** Whether it is served from a copy under its old key, read-only,
  /// because another device re-keyed it ([TomSecretsKeyChangedException]).
  final bool keyChanged;

  /// The head of its rewritten branch awaiting the user's answer
  /// (`history.resolve`), or null.
  final String? rewrittenHead;

  /// Its state.
  final TomSecretsStoreState state;

  /// Its locator.
  final String? locator;

  /// `file`, `github` or `cache`.
  final String? source;

  /// When it was last fetched.
  final DateTime? fetchedAt;

  /// The revision of the file as read (the remote's, else the git blob id of
  /// the stored bytes).
  final String? revision;

  /// Its changes not yet pushed.
  final int notPushed;

  /// The protocol's `source` (5.2): `file`, `github`, **[D]** `tsm` or
  /// `cache`, **[D]** `mirror` (a `tsm:` vault served read-only from its
  /// mirror on GitHub) as read; a store not read yet answers by its
  /// locator's kind.
  String get wireSource => switch (source) {
    'file' || 'github' || 'tsm' || 'cache' || 'mirror' => source!,
    _ => backend,
  };

  /// **[D]** Where the store is kept, by its locator's kind: `file`,
  /// `github` or `tsm` (protocol.md 6.3, `statusReport.stores[].backend`).
  String get backend => tomSecretsBackendOf(locator ?? '');

  /// As `statusReport.stores[]` writes it.
  Map<String, Object?> toJson() => {
    'name': name,
    'state': state.wireName,
    'source': wireSource,
    'backend': backend,
    'fetchedAt': ?fetchedAt?.toUtc().toIso8601String(),
    'notPushed': notPushed,
    if (rewrittenHead != null) 'rewritten': {'head': rewrittenHead},
    if (keyChanged) 'keyChanged': true,
    'reason': ?reason,
    if (rollback case final r?)
      'rollback': {'known': r.known, 'found': r.found},
  };
}

/// What a refresh changed.
final class TomSecretsRefreshReport {
  /// A report of the stores whose state or source changed ([states], their
  /// new status) and of those reopened with new content ([reopened]).
  const TomSecretsRefreshReport({
    this.states = const [],
    this.reopened = const [],
  });

  /// The new status of every store whose state or source changed (a store
  /// new in the primary's list included).
  final List<TomSecretsStoreStatus> states;

  /// The stores reopened with new content.
  final List<String> reopened;
}

enum _Outcome { unchanged, reopened, dropped }

/// A save's file opened ([TomSecretsVaultSet._opening]): with the keys held
/// ([newKeys] null), or re-keyed with [newKeys] ([listed]: the primary's
/// entry they come from, for a further vault).
typedef _Opening = ({
  KdbxFile file,
  TomSecretsHeldKeys? newKeys,
  TomSecretsVaultKeys? listed,
});

/// When a store is fetched next, and how often a fetch failed in a row.
final class _Next {
  const _Next(this.at, {this.failures = 0, this.auth = false});

  /// Not before then.
  final DateTime at;

  /// Fetches failed in a row for a network reason.
  final int failures;

  /// The token was refused: only an unlock or a `reload` fetches again.
  final bool auth;
}

/// A store name (protocol.md 3).
final RegExp _storeNamePattern = RegExp(r'^[a-z0-9][a-z0-9_-]*$');

/// The unlocked vaults.
final class TomSecretsVaultSet {
  /// A set opening vaults through [opener]; [clock] is the refresh's time.
  TomSecretsVaultSet({
    required this.opener,
    DateTime Function()? clock,
    TomSecretsSlotDirectory? slots,
  }) : _clock = clock ?? DateTime.now,
       slots = slots ?? TomSecretsSlotDirectory();

  /// The opener.
  final TomSecretsVaultOpener opener;

  /// **[C]** The slot directory: this device's slot secret and the
  /// devices a format-2 write carries; the openers the service builds share
  /// it.
  final TomSecretsSlotDirectory slots;

  /// How long after a fetch a store is fetched again (the device settings'
  /// `refreshMinutes`).
  Duration refreshInterval = const Duration(minutes: 5);

  /// The longest wait after network failures (1, 2, 4 … minutes).
  static const maxBackoff = Duration(minutes: 30);

  final DateTime Function() _clock;
  final Map<String, _Next> _next = {};
  List<String>? _served;

  /// Whether the primary's own entries are served (the device setting
  /// `servePrimary`): it is opened all the same, for the keys, grants and
  /// records it holds.
  bool _servePrimary = true;

  /// Whether development vaults are served without being named in
  /// `servedStores`: not on a server (protocol.md 6.3).
  bool _serveDevelopment = true;

  /// The kinds of vault the device's security profile lets it serve
  /// (protocol.md 6.12); a vault of another kind stays open for the app's
  /// editing path but no client reaches it.
  Set<TomSecretsVaultKind> _servedKinds = TomSecretsVaultKind.values.toSet();

  /// The kinds of vault served ([servedKinds] set: the stores are made
  /// again at once, so a vault of a kind the profile no longer allows is
  /// closed to clients now).
  Set<TomSecretsVaultKind> get servedKinds => _servedKinds;
  set servedKinds(Set<TomSecretsVaultKind> kinds) {
    if (kinds.length == _servedKinds.length &&
        _servedKinds.containsAll(kinds)) {
      return;
    }
    _servedKinds = Set.unmodifiable(kinds);
    final machine = _machine;
    if (machine != null && (_serverMode || _primary != null)) {
      _rebuildOpened(machine);
    }
  }

  /// The kind of the open vault [name] (its metadata), or null when it is
  /// not open.
  TomSecretsVaultKind? kindOf(String name) {
    final opened = _opened[name] ?? _editOnly[name];
    return opened == null ? null : TomSecretsMetadata.read(opened.file).kind;
  }

  int _epoch = 0;

  TomSecretsOpenedVault? _primaryHeld;
  String? _primaryName;

  TomSecretsOpenedVault? get _primary => _primaryHeld;
  set _primary(TomSecretsOpenedVault? opened) {
    _primaryHeld = opened;
    if (opened != null) _seen(opened);
  }

  /// The highest version this device has seen of each vault (protocol.md
  /// 6.8): every store taken as current raises it; a file found below it
  /// is a rollback. The service fills it from the device settings
  /// container and writes what rises ([onVersionsSeen]).
  final TomSecretsKnownVersions knownVersions = TomSecretsKnownVersions();

  /// Told the versions that rose (locator → version), to keep them.
  void Function(Map<String, int> raised)? onVersionsSeen;

  /// Told a version the user took although it is lower (`history.resolve`
  /// of a rolled-back store), to keep it.
  Future<void> Function(String locator, int version)? onVersionAccepted;

  final Map<String, TomSecretsRolledBackException> _rollbacks = {};

  /// The rollback found at [locator], or null.
  TomSecretsRolledBackException? rollbackOf(String locator) =>
      _rollbacks[locator];

  /// Records the version of [opened] when it is taken as current.
  void _seen(TomSecretsOpenedVault opened) {
    if (opened.offlineReason != null) return;
    final version = tomSecretsVaultVersionOf(opened.file);
    if (knownVersions.see(opened.locator, version)) {
      onVersionsSeen?.call({opened.locator: version});
    }
  }

  /// [opened] checked against the version this device has seen of its
  /// vault (protocol.md 6.8): an older file comes back with a
  /// [TomSecretsRolledBackException] as its reason, never taken as current.
  /// A copy served from the cache was this device's own and is not checked.
  TomSecretsOpenedVault _versioned(TomSecretsOpenedVault opened) {
    if (opened.offlineReason != null) return opened;
    final found = tomSecretsVaultVersionOf(opened.file);
    final known = knownVersions.of(opened.locator);
    if (found < known) {
      final rollback = TomSecretsRolledBackException(
        opened.locator,
        known: known,
        found: found,
      );
      _rollbacks[opened.locator] = rollback;
      return opened.withReason(rollback);
    }
    _rollbacks.remove(opened.locator);
    return opened;
  }

  /// Checks every store held against the versions known now (after the
  /// device's known versions were read at the unlock): a held file older
  /// than one of them is served as `rolled_back`. Answers the stores that
  /// are.
  List<String> checkVersions() {
    final rolled = <String>[];
    for (final MapEntry(key: name, value: opened) in {
      ..._opened,
      ?_primaryName: ?_primary,
    }.entries) {
      final checked = _versioned(opened);
      if (checked.offlineReason is! TomSecretsRolledBackException) continue;
      rolled.add(name);
      // The copy held is the older file itself: marked, so nothing takes it
      // for this device's newer copy.
      if (_opened.containsKey(name)) _opened[name] = checked;
      if (name == _primaryName) _primary = checked;
      _setStatus(
        name,
        opened.locator,
        TomSecretsStoreState.rolledBack,
        from: opened,
      );
    }
    return rolled;
  }

  TomSecretsHeldKeys? _primaryKeys;
  late final Map<String, TomSecretsOpenedVault> _opened = _SeenMap(_seen);
  final Map<String, TomSecretsStoreStatus> _status = {};
  final Map<String, TomSecretsVaultKeys> _keys = {};
  final Map<String, TomSecretsHeldKeys> _held = {};
  TomSecretsMachine? _machine;
  TomSecretsResolver? _resolver;

  // The vaults the primary lists that this machine does not serve, opened
  // for the app's editing only (protocol.md 6.4): never resolved, served or
  // refreshed; dropped on the lock.
  final Map<String, TomSecretsOpenedVault> _editOnly = {};
  final Map<String, TomSecretsVaultKeys> _editListed = {};

  // The stores whose branch was rewritten without a compaction, by the
  // rewritten head, until the user answers (`history.resolve`); not
  // refreshed meanwhile, so the question stays.
  final Map<String, String> _rewritten = {};
  final Map<String, TomSecretsHeldKeys> _editHeld = {};

  /// Whether the set is unlocked: the primary is open, or the vaults of a
  /// server's key file are (server mode).
  bool get isUnlocked => _primary != null || _serverMode;

  // Server mode (protocol.md 6.11): no primary; the vaults, their keys and
  // the shared configuration come from the server's key file.
  bool _serverMode = false;
  String? _serverRoot;
  Map<String, TomSecretsVaultKeys> _serverListed = const {};
  TomSecretsConfig? _serverConfig;

  /// Whether the set serves the vaults of a server's key file (server mode,
  /// protocol.md 6.11) instead of a primary's.
  bool get serverMode => _serverMode;

  /// Opens the vaults [vaults] of a server's key file at [keyFileLocator]
  /// (server mode, protocol.md 6.11): no primary is opened or held; the
  /// stores are exactly [vaults], resolved under [configYaml] (the key
  /// file's shared configuration; the built-in one when null or not
  /// readable). The files beside the primary (the waiting requests) go to
  /// the folder above the key file's `hosts/` folder.
  Future<void> openServerStores({
    required String keyFileLocator,
    required List<TomSecretsVaultKeys> vaults,
    String? configYaml,
    required TomSecretsMachine machine,
  }) async {
    _serverMode = true;
    _serverRoot = tomSecretsServerRootLocator(keyFileLocator);
    _served = null;
    _servePrimary = false;
    // The key file names exactly what the server serves.
    _serveDevelopment = true;
    setServerVaults(vaults, configYaml: configYaml);
    _next.clear();
    _status.clear();
    _opened.clear();
    _keys.clear();
    _disposeHeld();
    final stores = <TomSecretsStore>[];
    for (final keys in _serverListed.values) {
      _keys[keys.name] = keys;
      final held = TomSecretsHeldKeys.fromVaultKeys(keys);
      final store = await _open(
        keys.name,
        keys.locator,
        held.credentials,
        outerKey: keys.writtenOuterKeys,
      );
      if (store != null) {
        _held[keys.name] = held;
        stores.add(store);
      } else {
        held.dispose();
      }
    }
    _rebuild(stores, machine);
  }

  /// The vaults and configuration of a newer server key file (server
  /// mode): the next [refresh] opens the vaults added or re-keyed and drops
  /// the ones it no longer lists.
  void setServerVaults(List<TomSecretsVaultKeys> vaults, {String? configYaml}) {
    _serverListed = {for (final keys in vaults) keys.name: keys};
    TomSecretsConfig? config;
    if (configYaml != null) {
      try {
        config = TomSecretsConfig.parse(configYaml);
      } on Object {
        config = null;
      }
    }
    _serverConfig = config;
  }

  /// **[C]** The primary's own next keys of a guided rotation
  /// (part-key-rotation), as the service took them from the primary: the
  /// refresh tries them when the primary no longer opens with the keys held
  /// (another device switched it), and [adoptPrimaryNext] takes them up.
  TomSecretsPrimaryNextKeys? primaryNextKeys;

  /// **[C]** Called with the primary's keys when the set took up its next
  /// keys (the service keeps them in the keychain).
  Future<void> Function(TomSecretsHeldKeys keys)? onPrimaryKeysChanged;

  /// Whether [password] is the primary's master password (with the key file
  /// held, if any): its composite key compared with the one held, in
  /// constant time. False while locked. Answers without reading the vault
  /// (the guard of `settings.set` from `tsm`, protocol.md 6.3).
  bool primaryPasswordMatches(String password) {
    final held = _primaryKeys;
    if (held == null) return false;
    final heldKey = held.credentials.getHash();
    final typed = tomSecretsCompositeKey(
      password: password,
      keyFile: held.keyFile?.withRevealed(Uint8List.fromList),
    );
    try {
      if (heldKey.length != typed.length) return false;
      var diff = 0;
      for (var i = 0; i < typed.length; i++) {
        diff |= heldKey[i] ^ typed[i];
      }
      return diff == 0;
    } finally {
      heldKey.fillRange(0, heldKey.length, 0);
      typed.fillRange(0, typed.length, 0);
    }
  }

  /// The primary's keys as the quick unlock seals them (the caller wipes
  /// them), or null while locked.
  Uint8List? encodedPrimaryKeys() => _primaryKeys?.encode();

  /// The primary's key file and repository key as held (a guided rotation
  /// names their ids as its old keys); nulls when locked or absent.
  ({Uint8List? keyFile, String? outerKey}) primaryHeldKeys() => (
    keyFile: _primaryKeys?.keyFile?.withRevealed(Uint8List.fromList),
    outerKey: _primaryKeys?.outerKey?.reveal(),
  );

  /// **[C]** The primary's keys held now with [next] taken up: its key file
  /// (else the one held) and its repository keys (the next one, and the
  /// previous one while the file keeps its slot); the password or the OS
  /// unlock's composite key as held.
  TomSecretsHeldKeys? primaryKeysWith(TomSecretsPrimaryNextKeys next) {
    final held = _primaryKeys;
    if (held == null) return null;
    final keyFile = next.keyFile;
    // A composite key binds the old key file: with a new one it does not
    // open the vault, which then needs the master password.
    if (keyFile != null && held.compositeKey != null) return null;
    return TomSecretsHeldKeys(
      password: held.password == null
          ? null
          : TomProtectedValue.of(held.password!.reveal()),
      keyFile: keyFile != null
          ? TomProtectedValue.fromBytes(Uint8List.fromList(keyFile))
          : (held.keyFile == null
                ? null
                : TomProtectedValue.fromBytes(
                    held.keyFile!.withRevealed(Uint8List.fromList),
                  )),
      outerKey: switch (tomSecretsJoinOuterKeys([
        next.outerKey ?? held.newestOuterKey,
        next.previousOuterKey,
      ])) {
        null => null,
        final k => TomProtectedValue.of(k),
      },
      compositeKey: held.compositeKey == null
          ? null
          : TomProtectedValue.fromBytes(
              held.compositeKey!.withRevealed(Uint8List.fromList),
            ),
    );
  }

  /// **[C]** Takes up the primary's next repository key once its file keeps
  /// a slot for it (another device switched a rotation of the repository
  /// key alone: the file still opens with the old key, part-key-rotation),
  /// and drops a previous repository key once no rotation of the primary
  /// runs any more (the finish). Answers whether the keys held changed.
  Future<bool> adoptPrimaryNext() async {
    final primary = _primary;
    final held = _primaryKeys;
    if (primary == null || held == null) return false;
    final next = primaryNextKeys;
    TomSecretsHeldKeys? keys;
    if (next == null) {
      if (held.previousOuterKeys != null) {
        keys = held.withOuterKey(TomProtectedValue.of(held.newestOuterKey!));
      }
    } else if (next.outerKey != null &&
        next.keyFile == null &&
        primary.locator.endsWith(tomSecretsOuterSuffix) &&
        !tomSecretsOuterKeyList(held.outerKeyText).contains(next.outerKey)) {
      final nextId = TomSecretsRepositoryKey.fromBase64(
        next.outerKey!,
      ).keyIdHex;
      List<String> slots;
      try {
        slots = tomSecretsOuterKeyIds(primary.stored);
      } on Object {
        slots = const [];
      }
      if (slots.contains(nextId)) keys = primaryKeysWith(next);
    }
    if (keys == null) return false;
    _primaryKeys = keys;
    if (_primaryName != null) _restatusSlots(_primaryName!);
    await onPrimaryKeysChanged?.call(keys);
    return true;
  }

  /// The open primary vault, or null.
  TomSecretsOpenedVault? get primary => _primary;

  /// The primary's store name, while unlocked.
  String? get primaryName => _primaryName;

  /// **[C]** The files of the stores served now, by store, the primary
  /// first (the key reminders read their typed keys' expiry from them).
  Map<String, KdbxFile> get openFiles => {
    if (_primaryName != null && _primary != null) _primaryName!: _primary!.file,
    for (final MapEntry(:key, :value) in _opened.entries)
      if (key != _primaryName) key: value.file,
  };

  /// The resolver over the opened stores, or null while locked.
  TomSecretsResolver? get resolver => _resolver;

  /// Every store's status, the primary first.
  List<TomSecretsStoreStatus> get status => [
    for (final s in _status.values) _withUnwritten(s),
  ];

  /// The status of store [name], or null.
  TomSecretsStoreStatus? statusOf(String name) => switch (_status[name]) {
    final s? => _withUnwritten(s),
    null => null,
  };

  /// [status] with a change not written counted ([keepUnwrittenSaves]).
  TomSecretsStoreStatus _withUnwritten(TomSecretsStoreStatus status) =>
      _unwritten.containsKey(status.name)
      ? status.withNotPushed(status.notPushed + 1)
      : status;

  /// Whether a save the remote cannot take (no network, a refused token) is
  /// kept in memory as a change not written, instead of being refused: it is
  /// what [vaultFile] answers for the store from then on (an editor edits on
  /// it), counted in its status's `notPushed`, and written at the next
  /// [refresh] that reaches the remote, merged three-way first when another
  /// device moved the file meanwhile (the copy it was made on as the base).
  /// It lives only in memory: the lock and a stop lose it. A later save of
  /// the same store replaces it and keeps the first one's base. The phone's
  /// engine keeps them always; the desktop service when the offline cache is
  /// off.
  bool keepUnwrittenSaves = false;

  /// The saves waiting to be written, by store.
  final Map<String, _Unwritten> _unwritten = {};

  /// The copy of store [name] the set serves (never a change not written):
  /// its file as stored and the remote's revision it was read at; null when
  /// the store is not open or has no remote revision (a `file:` store).
  Future<({Uint8List stored, String revision})?> heldCopy(String name) async {
    final opened = _opened[name];
    final revision = opened?.revision;
    if (opened == null || revision == null) return null;
    return (stored: opened.stored, revision: revision);
  }

  /// **[C]** The file of store [name] as held (the store's bytes), or null.
  Uint8List? heldStored(String name) => _opened[name]?.stored;

  /// Whether store [name] has a change not written.
  bool hasUnwritten(String name) => _unwritten.containsKey(name);

  /// Drops store [name]'s change not written (one that cannot wait: a
  /// primary edit that has to reach the remote at once).
  void dropUnwritten(String name) => _unwritten.remove(name);

  /// Opens the primary at [locator] with [keys] (phase one of the unlock:
  /// the device settings container's key may live in it). The set holds
  /// [keys] from then on (and disposes them on [lock]).
  Future<TomSecretsOpenedVault> openPrimary(
    String locator,
    TomSecretsHeldKeys keys,
  ) async {
    final opened = _versioned(
      await opener.open(locator, keys.credentials, outerKey: keys.outerKeyText),
    );
    _primary = opened;
    _primaryKeys = keys;
    return opened;
  }

  /// The further vaults the primary lists, as last read.
  List<TomSecretsVaultKeys> get listed => _keys.values.toList();

  /// The further vaults the primary lists that this machine does not serve
  /// (its device settings name others): editable through [vaultKeys],
  /// [vaultFile] and [save], never served (protocol.md 6.4).
  List<TomSecretsVaultKeys> get unserved {
    final primary = _primary;
    if (primary == null || _primaryName == null) return const [];
    return [
      for (final keys in TomSecretsPrimaryVaults(primary.file).list())
        if (keys.name != _primaryName && !_keys.containsKey(keys.name)) keys,
    ];
  }

  /// The keys of the vault not served [name], held until the lock; throws
  /// [StateError] naming a vault the primary does not list as not served.
  TomSecretsHeldKeys _editKeys(String name) {
    final listed = unserved.where((k) => k.name == name).firstOrNull;
    if (listed == null) throw StateError(name);
    // A copy held keeps its keys while the location stays: a rotation in
    // progress (the primary lists the new keys first), or another device's,
    // whose file the app then cannot save over (refresh drops the copy only
    // when the location changes).
    final old = _editListed[name];
    if (old != null && old.locator != listed.locator) _dropEditOnly(name);
    if (!_editHeld.containsKey(name)) _editListed[name] = listed;
    return _editHeld[name] ??= TomSecretsHeldKeys.fromVaultKeys(listed);
  }

  void _dropEditOnly(String name) {
    _editOnly.remove(name);
    _editListed.remove(name);
    _editHeld.remove(name)?.dispose();
  }

  /// Records a fetch of [name] that failed with [failure] (null: it
  /// succeeded): the next one is due a refresh interval later, after a
  /// network failure after the backoff (1, 2, 4 … up to 30 minutes), and
  /// after a refused token only on an unlock or a `reload`.
  void _fetched(String name, Object? failure) {
    final now = _clock();
    // A rollback is an answer, not a failure to back off from.
    if (failure is TomSecretsRolledBackException) failure = null;
    if (failure == null) {
      _next[name] = _Next(now.add(refreshInterval));
      return;
    }
    if (TomSecretsStoreState.offlineFor(failure) ==
        TomSecretsStoreState.tokenExpired) {
      _next[name] = _Next(now, auth: true);
      return;
    }
    final failures = (_next[name]?.failures ?? 0) + 1;
    final minutes = 1 << (failures - 1).clamp(0, 5);
    final wait = Duration(minutes: minutes) > maxBackoff
        ? maxBackoff
        : Duration(minutes: minutes);
    _next[name] = _Next(now.add(wait), failures: failures);
  }

  bool _due(String name, bool force) {
    if (force) return true;
    final next = _next[name];
    if (next == null) return true;
    if (next.auth) return false;
    return !_clock().isBefore(next.at);
  }

  /// Writes the open primary through the opener's [TomSecretsVaultOpener.
  /// commit] (the service's own edits: grants, their last use, the device
  /// key): a `github:` primary as a commit on the branch, merged with a
  /// remote that moved. The held copy then is what was written; the copy it
  /// replaces stays a merge base for an app that edited it. Returns the
  /// revision written.
  ///
  /// When the remote cannot be reached or refuses the token, the edits stay
  /// in the held copy ([primaryWritePending]), the primary goes to
  /// `offline` / `token_expired`, and the next refresh writes them before it
  /// fetches; the failure is rethrown. Nothing is kept across a lock.
  Future<String> writePrimary() async {
    _refuseIfReadOnly();
    final primary = _primary!;
    final name = _primaryName;
    if (name != null &&
        _status[name]?.state == TomSecretsStoreState.rolledBack) {
      // The service's own edits wait for the user's answer
      // (`history.resolve`): a write now would settle it for them.
      _primaryPending = true;
      throw TomSecretsSaveException(
        'denied',
        'the primary is older than the version this device has seen; '
            'answer history.resolve first',
        reason: 'rolled_back',
      );
    }
    final TomSecretsCommitted committed;
    try {
      committed = await opener.commit(
        primary.locator,
        primary.file,
        base: primary.stored,
        credentials: _primaryKeys!.credentials,
        outerKey: _primaryKeys!.outerKeyText,
      );
    } on Object catch (e) {
      _primaryPending = true;
      final failure = tomSecretsFetchFailureOf(e);
      if (failure != null && name != null) {
        _fetched(name, failure);
        _setStatus(
          name,
          primary.locator,
          TomSecretsStoreState.offlineFor(failure),
          from: primary,
          source: primary.source == 'file' ? null : 'cache',
        );
      }
      rethrow;
    }
    _primaryPending = false;
    // The copy this write replaces stays a merge base: an app that edited
    // it is merged, not refused (stale_base).
    _ownWrites[_revisionOf(primary)] = primary.stored;
    while (_ownWrites.length > 8) {
      _ownWrites.remove(_ownWrites.keys.first);
    }
    final written = _primary = committed.opened;
    if (name != null) {
      _opened[name] = written;
      _fetched(name, null);
      _setStatus(
        name,
        written.locator,
        TomSecretsStoreState.current,
        from: written,
      );
      // A merge brought the remote's changes in.
      final machine = _machine;
      if (committed.merged && machine != null) _rebuildOpened(machine);
    }
    return _revisionOf(written);
  }

  bool _primaryPending = false;

  /// Whether the service's own edits of the primary wait to be written (the
  /// last [writePrimary] could not reach the remote).
  bool get primaryWritePending => _primaryPending;

  /// The primary as stored before the service's own writes (revision →
  /// bytes), the merge bases of an app's save of an older revision.
  final Map<String, Uint8List> _ownWrites = {};

  /// Opens the further vaults the primary names (phase two), only those in
  /// [served] when given, and builds the index for [machine]; the primary's
  /// own entries are served only when [servePrimary] (the device setting);
  /// a development vault only when [serveDevelopment] or [served] names it.
  /// A vault that does not open is marked `needs_unlock` (its key) or
  /// `unavailable` (any other failure); the others are still served.
  Future<void> openStores({
    required TomSecretsMachine machine,
    List<String>? served,
    bool servePrimary = true,
    bool serveDevelopment = true,
  }) async {
    final primary = _primary!;
    _served = served;
    _servePrimary = servePrimary;
    _serveDevelopment = serveDevelopment;
    final primaryStore = TomSecretsStore.fromFile(
      primary.file,
      fileName: TomSecretsVaultLocator.parse(primary.locator).fileName,
    );
    final stores = <TomSecretsStore>[primaryStore];
    _primaryName = primaryStore.name;
    _next.clear();
    _fetched(primaryStore.name, primary.offlineReason);
    _status
      ..clear()
      ..[primaryStore.name] = TomSecretsStoreStatus(
        name: primaryStore.name,
        state: primary.state,
        locator: primary.locator,
        source: primary.source,
        fetchedAt: primary.fetchedAt,
        revision: _revisionOf(primary),
        rollback: primary.state == TomSecretsStoreState.rolledBack
            ? _rollbacks[primary.locator]
            : null,
      );
    _opened
      ..clear()
      ..[primaryStore.name] = primary;
    _keys.clear();
    _disposeHeld();
    for (final keys in TomSecretsPrimaryVaults(primary.file).list()) {
      if (served != null && !served.contains(keys.name)) continue;
      _keys[keys.name] = keys;
      final held = TomSecretsHeldKeys.fromVaultKeys(keys);
      final store = await _open(
        keys.name,
        keys.locator,
        held.credentials,
        outerKey: keys.writtenOuterKeys,
      );
      if (store != null) {
        _held[keys.name] = held;
        stores.add(store);
      } else {
        held.dispose();
      }
    }
    _rebuild(stores, machine);
  }

  Future<TomSecretsStore?> _open(
    String name,
    String locator,
    Credentials credentials, {
    String? outerKey,
  }) async {
    try {
      final opened = _versioned(
        await opener.open(locator, credentials, outerKey: outerKey),
      );
      final store = TomSecretsStore.fromFile(opened.file, name: name);
      final keyChanged = opened.offlineReason is TomSecretsKeyChangedException;
      _fetched(name, keyChanged ? null : opened.offlineReason);
      _opened[name] = opened;
      _status[name] = TomSecretsStoreStatus(
        name: name,
        state: opened.state,
        locator: locator,
        source: opened.source,
        fetchedAt: opened.fetchedAt,
        revision: _revisionOf(opened),
        keyChanged:
            keyChanged ||
            _slotsMissing(
              opened,
              TomSecretsHeldKeys(
                outerKey: outerKey == null
                    ? null
                    : TomProtectedValue.of(outerKey),
              ),
            ),
      );
      return store;
    } on KdbxInvalidKeyException {
      _status[name] = TomSecretsStoreStatus(
        name: name,
        state: TomSecretsStoreState.needsUnlock,
        locator: locator,
      );
    } on TomKeyRequiredException {
      _status[name] = TomSecretsStoreStatus(
        name: name,
        state: TomSecretsStoreState.needsUnlock,
        locator: locator,
      );
    } on Object catch (e) {
      // A file the service cannot fetch and has no copy of: it waits for
      // the remote, which the refresh tries again with its backoff.
      final fetchFailed = tomSecretsIsFetchFailure(e);
      _fetched(name, fetchFailed ? e : null);
      _status[name] = TomSecretsStoreStatus(
        name: name,
        state: TomSecretsStoreState.unavailable,
        locator: locator,
        reason: fetchFailed ? _waitingReason(e) : null,
      );
    }
    return null;
  }

  /// Opens store [name] (in `needs_unlock`) with [keys] of its own (the
  /// outer key stays the primary list's); the set holds them from then on.
  /// Throws [KdbxInvalidKeyException] for wrong credentials and
  /// [StateError] for a store the primary does not name.
  Future<void> unlockStore(
    String name,
    TomSecretsHeldKeys keys, {
    required TomSecretsMachine machine,
  }) async {
    final listed = _keys[name];
    if (listed == null) throw StateError('no store $name');
    final opened = _versioned(
      await opener.open(
        listed.locator,
        keys.credentials,
        outerKey: listed.writtenOuterKeys,
      ),
    );
    _held.remove(name)?.dispose();
    _held[name] = keys.withOuterKey(
      listed.writtenOuterKeys == null
          ? null
          : TomProtectedValue.of(listed.writtenOuterKeys!),
    );
    _opened[name] = opened;
    _fetched(name, opened.offlineReason);
    _status[name] = TomSecretsStoreStatus(
      name: name,
      state: opened.state,
      locator: listed.locator,
      source: opened.source,
      fetchedAt: opened.fetchedAt,
      revision: _revisionOf(opened),
    );
    _rebuildOpened(machine);
  }

  void _rebuildOpened(TomSecretsMachine machine) => _rebuild([
    for (final e in _opened.entries)
      TomSecretsStore.fromFile(
        e.value.file,
        name: e.value == _primary ? null : e.key,
        fileName: TomSecretsVaultLocator.parse(e.value.locator).fileName,
      ),
  ], machine);

  /// The copy of the open store [name] the service holds
  /// (`vaultFileData`, protocol.md 6.4): its locator, its revision (the
  /// `baseRevision` a `save` of an edit of it names) and the file as the
  /// store keeps it. Throws [StateError] naming a store that is not open.
  ///
  /// A vault the primary lists that this machine does not serve is read
  /// from its location with its listed keys (and the repository's token)
  /// on the first call and held for editing until the lock (`served`
  /// false). Throws what opening it throws: [KdbxInvalidKeyException] or
  /// `TomKeyRequiredException` when its keys do not open it, a fetch
  /// failure when its location cannot be read.
  Future<({String location, String revision, Uint8List stored, bool served})>
  vaultFile(String name) async {
    final served = _opened[name];
    if (served != null) {
      // A save that waits is what an editor edits on.
      final waiting = _unwritten[name];
      return (
        location: served.locator,
        revision: waiting?.base ?? _revisionOf(served),
        stored: waiting?.stored ?? served.stored,
        served: true,
      );
    }
    final keys = _editKeys(name);
    var opened = _editOnly[name];
    if (opened == null) {
      final listed = _editListed[name]!;
      final epoch = _epoch;
      opened = _versioned(
        await opener.open(
          listed.locator,
          keys.credentials,
          outerKey: keys.outerKeyText,
        ),
      );
      // Locked meanwhile: the keys are gone, nothing is held.
      if (epoch != _epoch) throw StateError(name);
      _editOnly[name] = opened;
    }
    return (
      location: opened.locator,
      revision: _revisionOf(opened),
      stored: opened.stored,
      served: false,
    );
  }

  /// The keys of the open stores (`vaultKeySet.stores`, protocol.md 6.4),
  /// the primary first; only [stores] when given. Each `keys` object carries
  /// its secrets as [TomSecretsSecretSlot]s. Throws [StateError] naming a
  /// store that is not open.
  List<Map<String, Object?>> vaultKeys({List<String>? stores}) {
    final open = [
      ?_primaryName,
      for (final name in _opened.keys)
        if (name != _primaryName) name,
    ];
    final notServed = {for (final k in unserved) k.name};
    for (final name in stores ?? const <String>[]) {
      if (!open.contains(name) && !notServed.contains(name)) {
        throw StateError(name);
      }
    }
    return [
      for (final name in open)
        if (stores == null || stores.contains(name))
          {
            'store': name,
            'location': _opened[name]!.locator,
            'keys':
                (name == _primaryName ? _primaryKeys : _held[name])?.toWire() ??
                const <String, Object?>{},
          },
      // A vault not served only when named: the app opens it for editing.
      for (final name in stores ?? const <String>[])
        if (notServed.contains(name))
          {
            'store': name,
            'location': _editListedOrNew(name).locator,
            'served': false,
            'keys': _editKeys(name).toWire(),
          },
    ];
  }

  TomSecretsVaultKeys _editListedOrNew(String name) {
    _editKeys(name);
    return _editListed[name]!;
  }

  /// **[C]** The service's own edit of the served store [name] (a passkey
  /// the browser host created, protocol.md 5.8): [change] on a copy of the
  /// held file, opened with the store's keys, then written as [save] writes
  /// an edit of the app (merged with a remote that moved). It fails as
  /// [save] fails; the served copy changes only once it is written.
  Future<TomSecretsSaveResult> edit(
    String name,
    void Function(KdbxFile file) change,
  ) async {
    final opened = _opened[name];
    final keys = name == _primaryName ? _primaryKeys : _held[name];
    if (opened == null || keys == null) {
      throw TomSecretsSaveException('not_found', 'no open store $name');
    }
    final copy = await opener.decode(
      opened.locator,
      opened.stored,
      keys.credentials,
      outerKey: keys.outerKeyText,
    );
    change(copy);
    // The held file's outer cipher is kept.
    final stored = await tomSecretsEncodeStored(
      opened.locator,
      copy,
      outerKey: keys.outerKeyText,
      like: opened.stored,
      slots: slots,
    );
    return save(name, stored, baseRevision: _revisionOf(opened));
  }

  /// **[C]** Writes the stores [names] again as they are held, each as
  /// [edit] writes it with no change (a format-2 file gets the slots of the
  /// devices of the moment and a new file key): the stores the opener can
  /// write together ([TomSecretsBatchCommitter.batchKey]: a `github:`
  /// repository and branch) in one commit each, merged per file with a
  /// branch that moved; every other store alone, in the order of [names].
  /// A store, or a group, that cannot be written is told to [failed] and
  /// left to its next write. Answers the stores written.
  Future<List<String>> rewrite(
    List<String> names, {
    void Function(String name, Object error)? failed,
  }) async {
    final batcher = opener is TomSecretsBatchCommitter
        ? opener as TomSecretsBatchCommitter
        : null;
    final groups = <String, List<String>>{};
    final keyOf = <String, String?>{};
    for (final name in names) {
      final opened = _opened[name];
      final key = opened == null || !_batchable(name, opened)
          ? null
          : batcher?.batchKey(opened.locator);
      keyOf[name] = key;
      if (key != null) groups.putIfAbsent(key, () => []).add(name);
    }
    final written = <String>[];
    final done = <String>{};
    for (final name in names) {
      if (!done.add(name)) continue;
      final key = keyOf[name];
      final group = key == null ? null : groups[key]!;
      if (group == null || group.length == 1) {
        try {
          await edit(name, (_) {});
          written.add(name);
        } on Object catch (e) {
          failed?.call(name, e);
        }
        continue;
      }
      done.addAll(group);
      try {
        await _commitGroup(batcher!, group);
        written.addAll(group);
      } on Object catch (e) {
        for (final n in group) {
          failed?.call(n, e);
        }
      }
    }
    return written;
  }

  /// Whether [name] may go into a commit with others: served, current, no
  /// save of it waiting, and nothing that refuses its write alone ([edit]
  /// says why when it is written alone).
  bool _batchable(String name, TomSecretsOpenedVault opened) =>
      _status[name]?.state == TomSecretsStoreState.current &&
      !(_status[name]?.keyChanged ?? false) &&
      !_unwritten.containsKey(name) &&
      !_slotsMissingFor(name, opened);

  /// The stores [names] written as they are held in one commit through
  /// [batcher]; the held copies are the written ones from then on.
  Future<void> _commitGroup(
    TomSecretsBatchCommitter batcher,
    List<String> names,
  ) async {
    final machine = _machine;
    if (machine == null) {
      throw TomSecretsSaveException('not_found', 'the set is locked');
    }
    final writes = <TomSecretsBatchWrite>[];
    for (final name in names) {
      final opened = _opened[name]!;
      final keys = (name == _primaryName ? _primaryKeys : _held[name])!;
      final copy = await opener.decode(
        opened.locator,
        opened.stored,
        keys.credentials,
        outerKey: keys.outerKeyText,
      );
      writes.add((
        locator: opened.locator,
        file: copy,
        base: opened.stored,
        credentials: keys.credentials,
        outerKey: keys.outerKeyText,
        // The held file's outer cipher is kept.
        stored: await tomSecretsEncodeStored(
          opened.locator,
          copy,
          outerKey: keys.outerKeyText,
          like: opened.stored,
          slots: slots,
        ),
      ));
    }
    final Map<String, TomSecretsCommitted> committed;
    try {
      committed = await batcher.commitBatch(writes);
    } on TomSecretsSaveException catch (e) {
      if (e.reason == 'history_rewritten') {
        for (final name in names) {
          final opened = _opened[name]!;
          final head = opener.rewrittenHeadOf(opened.locator);
          if (head == null) continue;
          _rewritten[name] = head;
          _setStatus(
            name,
            opened.locator,
            _status[name]?.state ?? TomSecretsStoreState.current,
            from: opened,
          );
        }
      }
      rethrow;
    } on Object catch (e) {
      final failure = tomSecretsFetchFailureOf(e);
      if (failure == null) rethrow;
      final now = TomSecretsStoreState.offlineFor(failure);
      for (final name in names) {
        final opened = _opened[name]!;
        _fetched(name, failure);
        _setStatus(name, opened.locator, now, from: opened, source: 'cache');
      }
      throw TomSecretsSaveException(
        now.wireName,
        now == TomSecretsStoreState.offline
            ? 'the store cannot be reached'
            : 'the store\'s token was refused',
      );
    }
    for (final name in names) {
      final locator = _opened[name]!.locator;
      final written = committed[locator]!.opened;
      _opened[name] = written;
      if (name == _primaryName) _primary = written;
      _fetched(name, null);
      _setStatus(name, locator, TomSecretsStoreState.current, from: written);
    }
    _rebuildOpened(machine);
  }

  /// Takes the app's edited file of store [name] (protocol.md 6.4): [stored]
  /// is the whole file as the store keeps it, [baseRevision] the revision
  /// the app edited. It must open with the store's keys. The edit is
  /// written through the opener's [TomSecretsVaultOpener.commit] over the
  /// copy the service holds: when the file has moved since (on the disk, or
  /// a `github:` branch another device pushed to), the app's copy is merged
  /// three-way into it, the held copy as the base. [baseRevision] must be
  /// the held copy, a copy the service wrote over itself (the primary's
  /// grants; merged onto the held copy first), or the file as it is now;
  /// any other is refused (`denied`, `stale_base`). A store on its offline
  /// copy, or whose remote fails during the save, refuses with `offline` /
  /// `token_expired`. The written file is the store's from then on.
  ///
  /// **A re-keyed file** (part-key-rotation): a further vault's [stored]
  /// that does not open with the keys held but opens with the keys the
  /// primary lists for it now (the app wrote the new keys into the primary
  /// first) is taken as re-keyed; the primary's own re-keyed file carries its
  /// new keys in [newKeys] (the set holds them from then on; a further
  /// vault's save naming [newKeys] is refused `malformed`, reason `keys`).
  /// A re-keyed file is written as it is, never merged: [baseRevision] must
  /// be the held copy (or none) and the file must not have moved since,
  /// otherwise `denied`, `stale_base`. The store's keys are the new ones
  /// from then on.
  ///
  /// With [keepUnwrittenSaves], a save the remote cannot take (the store
  /// `offline` or `token_expired`, or its remote failing during the save)
  /// waits in memory instead of being refused, once the file is shown to
  /// open with the store's keys; it answers `pending` with the revision the
  /// edit was made on. A re-keyed save, one with a recipients file and one
  /// of a vault open for editing only are never kept.
  Future<TomSecretsSaveResult> save(
    String name,
    Uint8List stored, {
    String? baseRevision,
    TomSecretsHeldKeys? newKeys,
    Uint8List? recipients,
  }) async {
    // [D] A `tsm:` vault served from its mirror while its server is down
    // is read-only: nothing is written, nor kept to write (protocol.md
    // 6.17).
    if (_opened[name]?.source == 'mirror') {
      throw TomSecretsSaveException(
        'unavailable',
        'the server of $name cannot be reached: the vault is served '
            'read-only from its mirror on GitHub; save again once the server '
            'is back',
        reason: 'mirror_read_only',
      );
    }
    try {
      final result = await _saveNow(
        name,
        stored,
        baseRevision: baseRevision,
        newKeys: newKeys,
        recipients: recipients,
      );
      _unwritten.remove(name);
      return result;
    } on TomSecretsSaveException catch (e) {
      final held = _opened[name];
      final keys = name == _primaryName ? _primaryKeys : _held[name];
      if (!keepUnwrittenSaves ||
          newKeys != null ||
          recipients != null ||
          held == null ||
          keys == null ||
          !_unreachable(e.kind)) {
        rethrow;
      }
      final opens = await _opening(name, held, stored, keys, editOnly: false);
      if (opens.newKeys != null) rethrow;
      final waiting = _unwritten[name];
      final kept = _unwritten[name] = waiting != null
          ? _Unwritten(stored, waiting.base, waiting.baseStored)
          : _Unwritten(stored, baseRevision, held.stored);
      return TomSecretsSaveResult(
        revision: kept.base ?? _revisionOf(held),
        pending: true,
      );
    }
  }

  static bool _unreachable(String kind) =>
      kind == TomSecretsStoreState.offline.wireName ||
      kind == TomSecretsStoreState.tokenExpired.wireName;

  /// Writes every save that waits ([keepUnwrittenSaves]) whose store reaches
  /// its remote again; a file another device moved meanwhile is merged
  /// three-way first, the copy the save was made on as the base. A save
  /// refused for another reason (the vault re-keyed elsewhere, ...) cannot
  /// be written and is dropped. Answers the stores written.
  Future<List<String>> _writeUnwritten() async {
    final written = <String>[];
    for (final MapEntry(key: name, value: waiting)
        in _unwritten.entries.toList()) {
      final status = _status[name];
      final held = _opened[name];
      if (status == null || held == null) {
        _unwritten.remove(name);
        continue;
      }
      if (_unreachable(status.state.wireName)) continue;
      var pending = waiting;
      try {
        if (_revisionOf(held) != pending.base) {
          pending = await _mergedOnto(name, held, pending);
          _unwritten[name] = pending;
        }
        await _saveNow(name, pending.stored, baseRevision: pending.base);
        _unwritten.remove(name);
        written.add(name);
      } on TomSecretsSaveException catch (e) {
        if (!_unreachable(e.kind)) _unwritten.remove(name);
      }
    }
    return written;
  }

  /// [pending] merged onto [held], the copy of [name] held now; the held
  /// file's outer cipher is kept.
  Future<_Unwritten> _mergedOnto(
    String name,
    TomSecretsOpenedVault held,
    _Unwritten pending,
  ) async {
    final keys = (name == _primaryName ? _primaryKeys : _held[name])!;
    Future<KdbxFile> open(Uint8List stored) => opener.decode(
      held.locator,
      stored,
      keys.credentials,
      outerKey: keys.outerKeyText,
    );
    final ours = await open(pending.stored);
    tomSecretsMergeVaults(
      base: await open(pending.baseStored),
      ours: ours,
      theirs: held.file,
      location: held.locator,
    );
    return _Unwritten(
      await tomSecretsEncodeStored(
        held.locator,
        ours,
        outerKey: keys.outerKeyText,
        like: held.stored,
        slots: slots,
      ),
      _revisionOf(held),
      held.stored,
    );
  }

  Future<TomSecretsSaveResult> _saveNow(
    String name,
    Uint8List stored, {
    String? baseRevision,
    TomSecretsHeldKeys? newKeys,
    Uint8List? recipients,
  }) async {
    _refuseIfReadOnly();
    if (newKeys != null && name != _primaryName) {
      newKeys.dispose();
      throw TomSecretsSaveException(
        'malformed',
        'only the primary\'s save carries its new keys',
        reason: 'keys',
      );
    }
    // A vault not served, opened for editing by vaultFile.
    final editOnly =
        !_opened.containsKey(name) &&
        _editOnly.containsKey(name) &&
        unserved.any((k) => k.name == name);
    final opened = _opened[name] ?? (editOnly ? _editOnly[name] : null);
    final keys = name == _primaryName
        ? _primaryKeys
        : (_held[name] ?? (editOnly ? _editHeld[name] : null));
    final machine = _machine;
    if (opened == null || keys == null || machine == null) {
      newKeys?.dispose();
      final state = _status[name]?.state;
      if (state == TomSecretsStoreState.needsUnlock) {
        throw TomSecretsSaveException(
          'needs_unlock',
          'the store needs its own unlock',
        );
      }
      if (state == TomSecretsStoreState.unavailable) {
        throw TomSecretsSaveException(
          'unavailable',
          'the store could not be opened',
          reason: 'no_cache',
        );
      }
      throw TomSecretsSaveException('not_found', 'no open store $name');
    }
    final state = _status[name]?.state;
    if (state == TomSecretsStoreState.needsUnlock &&
        (_status[name]?.keyChanged ?? false)) {
      newKeys?.dispose();
      throw TomSecretsSaveException(
        'needs_unlock',
        'the key of $name changed on another device; its copy is read-only '
            'until the new key is here',
        reason: 'key_changed',
      );
    }
    if (newKeys == null && _slotsMissing(opened, keys)) {
      // A guided rotation's migration period (part-key-rotation, DP-84): the
      // file keeps a slot for a repository key this device does not hold.
      // It reads the file with the old key, but a write would drop the new
      // key's slot, so it writes nothing until the new key is here.
      throw TomSecretsSaveException(
        'needs_unlock',
        'the repository key of $name changed on another device; it is '
            'read-only here until the new key is here',
        reason: 'key_changed',
      );
    }
    if (state == TomSecretsStoreState.rolledBack) {
      newKeys?.dispose();
      throw TomSecretsSaveException(
        'denied',
        'the file of $name on its remote is older than the version this '
            'device has seen; answer history.resolve first',
        reason: 'rolled_back',
      );
    }
    if (state == TomSecretsStoreState.offline ||
        state == TomSecretsStoreState.tokenExpired) {
      newKeys?.dispose();
      throw TomSecretsSaveException(
        state!.wireName,
        state == TomSecretsStoreState.offline
            ? 'the store cannot be reached'
            : 'the store\'s token was refused',
      );
    }
    final locator = opened.locator;
    final outerKey = keys.outerKeyText;
    final held = _revisionOf(opened);
    final opens = await _opening(
      name,
      opened,
      stored,
      keys,
      newKeys: newKeys,
      editOnly: editOnly,
    );
    if (opens.newKeys != null) {
      return _saveRekeyed(
        name,
        opened,
        stored,
        opens,
        baseRevision: baseRevision,
        editOnly: editOnly,
        machine: machine,
        recipients: recipients,
      );
    }
    if (recipients != null) {
      throw TomSecretsSaveException(
        'malformed',
        'a recipients file goes with a re-keyed save only (a member '
            'removed); write it alone with vault.recipients.set',
        reason: 'recipients',
      );
    }
    final edited = opens.file;
    var base = opened.stored;
    var merged = false;
    var conflicts = 0;
    final TomSecretsCommitted committed;
    try {
      if (baseRevision != null && baseRevision != held) {
        final own = name == _primaryName ? _ownWrites[baseRevision] : null;
        if (own != null) {
          // The app edited a copy the service has since written over itself
          // (grants, their last use): merged onto the held copy, that copy
          // the base.
          final result = tomSecretsMergeVaults(
            base: await opener.decode(
              locator,
              own,
              keys.credentials,
              outerKey: outerKey,
            ),
            ours: edited,
            theirs: opened.file,
            location: '$name (save)',
          );
          merged = true;
          conflicts = result.conflicts.length;
        } else {
          // The app edited the file as it is now, newer than the held copy:
          // that is the base it is written over.
          final current = await opener.read(locator);
          if (tomSecretsBlobId(current) != baseRevision) {
            throw TomSecretsSaveException(
              'denied',
              'the file has moved past the revision the app edited',
              reason: 'stale_base',
            );
          }
          base = current;
        }
      }
      committed = await opener.commit(
        locator,
        edited,
        base: base,
        credentials: keys.credentials,
        outerKey: outerKey,
        // Unmerged, the app's file is written as it saved it.
        stored: merged ? null : stored,
      );
    } on TomSecretsSaveException catch (e) {
      final head = e.reason == 'history_rewritten' && !editOnly
          ? opener.rewrittenHeadOf(locator)
          : null;
      if (head != null) {
        _rewritten[name] = head;
        _setStatus(
          name,
          locator,
          _status[name]?.state ?? TomSecretsStoreState.current,
          from: opened,
        );
      }
      rethrow;
    } on Object catch (e) {
      final failure = tomSecretsFetchFailureOf(e);
      if (failure == null) rethrow;
      final now = TomSecretsStoreState.offlineFor(failure);
      if (!editOnly) {
        _fetched(name, failure);
        _setStatus(
          name,
          locator,
          now,
          from: opened,
          source: opened.source == 'file' ? null : 'cache',
        );
      }
      throw TomSecretsSaveException(
        now.wireName,
        now == TomSecretsStoreState.offline
            ? 'the store cannot be reached'
            : 'the store\'s token was refused',
      );
    }
    final written = committed.opened;
    if (editOnly) {
      _editOnly[name] = written;
      return TomSecretsSaveResult(
        revision: _revisionOf(written),
        merged: merged || committed.merged,
        conflicts: conflicts + committed.conflicts,
      );
    }
    _opened[name] = written;
    if (name == _primaryName) _primary = written;
    _fetched(name, null);
    _setStatus(name, locator, TomSecretsStoreState.current, from: written);
    _rebuildOpened(machine);
    return TomSecretsSaveResult(
      revision: _revisionOf(written),
      merged: merged || committed.merged,
      conflicts: conflicts + committed.conflicts,
    );
  }

  /// [stored] of a save of [name] opened, with the keys it opens with: the
  /// keys [held] (`newKeys` null), else for a re-keyed file (part-key-
  /// rotation) the primary's [newKeys] when given, or for a further vault the
  /// keys the primary lists for it now ([listed]). Throws `malformed`
  /// (`bytes`) when [stored] opens with none of them.
  Future<_Opening> _opening(
    String name,
    TomSecretsOpenedVault opened,
    Uint8List stored,
    TomSecretsHeldKeys held, {
    TomSecretsHeldKeys? newKeys,
    required bool editOnly,
  }) async {
    Future<KdbxFile?> open(TomSecretsHeldKeys keys) async {
      try {
        return await opener.decode(
          opened.locator,
          stored,
          keys.credentials,
          outerKey: keys.outerKeyText,
        );
      } on Object {
        return null;
      }
    }

    Never unreadable() => throw TomSecretsSaveException(
      'malformed',
      'the file does not open with the store\'s keys',
      reason: 'bytes',
    );

    if (newKeys != null) {
      final file = await open(newKeys);
      if (file == null) {
        newKeys.dispose();
        unreadable();
      }
      return (file: file, newKeys: newKeys, listed: null);
    }
    final file = await open(held);
    if (file != null) return (file: file, newKeys: null, listed: null);
    if (name == _primaryName) unreadable();
    final listed = editOnly
        ? unserved.where((k) => k.name == name).firstOrNull
        : TomSecretsPrimaryVaults(_primary!.file).byName(name);
    if (listed == null || listed.locator != opened.locator) unreadable();
    final keys = TomSecretsHeldKeys.fromVaultKeys(listed);
    final rekeyed = await open(keys);
    if (rekeyed == null) {
      keys.dispose();
      unreadable();
    }
    return (file: rekeyed, newKeys: keys, listed: listed);
  }

  /// Writes the re-keyed file of [name] (as [_opening] opened it) as it is
  /// and makes its new keys the store's.
  Future<TomSecretsSaveResult> _saveRekeyed(
    String name,
    TomSecretsOpenedVault opened,
    Uint8List stored,
    _Opening rekey, {
    required String? baseRevision,
    required bool editOnly,
    required TomSecretsMachine machine,
    Uint8List? recipients,
  }) async {
    _refuseIfReadOnly();
    final locator = opened.locator;
    final TomSecretsCommitted committed;
    try {
      if (baseRevision != null && baseRevision != _revisionOf(opened)) {
        throw TomSecretsSaveException(
          'denied',
          'a re-keyed file is written over the copy the service holds only',
          reason: 'stale_base',
        );
      }
      committed = await opener.rekey(
        locator,
        rekey.file,
        base: opened.stored,
        stored: stored,
        outerKey: rekey.newKeys!.outerKeyText,
        beside: {_recipientsName(locator): ?recipients},
      );
    } on TomSecretsSaveException {
      rekey.newKeys!.dispose();
      rethrow;
    } on Object catch (e) {
      rekey.newKeys!.dispose();
      final failure = tomSecretsFetchFailureOf(e);
      if (failure == null) rethrow;
      final now = TomSecretsStoreState.offlineFor(failure);
      throw TomSecretsSaveException(
        now.wireName,
        now == TomSecretsStoreState.offline
            ? 'the store cannot be reached'
            : 'the store\'s token was refused',
      );
    }
    final written = committed.opened;
    final revision = _revisionOf(written);
    if (editOnly) {
      _editOnly[name] = written;
      _editHeld.remove(name)?.dispose();
      _editHeld[name] = rekey.newKeys!;
      _editListed[name] = rekey.listed!;
      return TomSecretsSaveResult(revision: revision, rekeyed: true);
    }
    if (name == _primaryName) {
      _primaryKeys?.dispose();
      _primaryKeys = rekey.newKeys!;
      _primary = written;
      // Copies under the old keys are no merge base any more.
      _ownWrites.clear();
    } else {
      _held.remove(name)?.dispose();
      _held[name] = rekey.newKeys!;
      _keys[name] = rekey.listed!;
    }
    _opened[name] = written;
    _fetched(name, null);
    _setStatus(name, locator, TomSecretsStoreState.current, from: written);
    _rebuildOpened(machine);
    return TomSecretsSaveResult(revision: revision, rekeyed: true);
  }

  /// The name of a shared vault's recipients file beside the vault at
  /// [locator] (part-sharing): `<vault>.keys.age`.
  static String _recipientsName(String locator) => tomSecretsRecipientsFileName(
    TomSecretsVaultLocator.parse(locator).fileName,
  );

  /// The locator of the store [name]: the primary's, an open or edit-only
  /// store's, else the primary's vault list's; null when none names it.
  String? locatorOf(String name) {
    if (name == _primaryName) return _primary?.locator;
    final opened = _opened[name] ?? _editOnly[name];
    if (opened != null) return opened.locator;
    final primary = _primary;
    if (primary == null) return null;
    return TomSecretsPrimaryVaults(primary.file).byName(name)?.locator;
  }

  /// **[C]** The recipients file of the shared vault at [location]
  /// (`vault.recipients`, part-sharing) and its revision, or null when the
  /// vault has none. Throws the storage's failure when the remote cannot be
  /// reached or refuses the token.
  Future<({Uint8List bytes, String revision})?> recipientsAt(
    String location, {
    Uint8List? serverIdentity,
  }) {
    final parsed = TomSecretsVaultLocator.parse(location);
    if (parsed is! TomSecretsFileLocator &&
        parsed is! TomSecretsGitHubLocator &&
        parsed is! TomSecretsTsmLocator) {
      throw TomSecretsSaveException(
        'malformed',
        'a shared vault is a file:, github: or tsm: vault',
        reason: 'location',
      );
    }
    // **[D]** A tsm: vault the primary does not list (another member's,
    // protocol.md 6.17): read as this device, a client admin of the
    // server, which proves the identity key the user compared.
    if (parsed is TomSecretsTsmLocator &&
        !TomSecretsPrimaryVaults(
          _primary!.file,
        ).list().any((k) => k.locator == location)) {
      if (serverIdentity == null || tsmAdminReader == null) {
        throw TomSecretsSaveException(
          'malformed',
          'a vault on a tsm server is read with the server\'s identity key '
              'the user compared',
          reason: 'serverIdentity',
        );
      }
      return tsmAdminReader!(
        location,
        _recipientsName(location),
        serverIdentity,
      );
    }
    if (parsed is! TomSecretsTsmLocator) {
      return opener.readBeside(location, _recipientsName(location));
    }
    return _recipientsOnServer(location, parsed);
  }

  /// **[D]** The recipients file of a listed `tsm:` vault: read with the
  /// vault's key the primary keeps, else, when the server refuses that key
  /// (another member replaced it removing someone, protocol.md 6.17), as
  /// this device, a client admin of the server, so the new key is taken up.
  Future<({Uint8List bytes, String revision})?> _recipientsOnServer(
    String location,
    TomSecretsTsmLocator parsed,
  ) async {
    try {
      return await opener.readBeside(location, _recipientsName(location));
    } on TomTokenRejectedException {
      final identity = TomSecretsPrimaryVaults(_primary!.file)
          .list()
          .where((k) => k.locator == location)
          .firstOrNull
          ?.serverIdentity;
      if (identity == null || tsmAdminReader == null) rethrow;
      return tsmAdminReader!(
        location,
        _recipientsName(location),
        base64.decode(identity),
      );
    }
  }

  /// **[D]** Reads a file beside a `tsm:` vault the primary does not list,
  /// as this device (a client admin of the server) on the server whose
  /// identity key is given: the service's tsm opener.
  Future<({Uint8List bytes, String revision})?> Function(
    String locator,
    String name,
    Uint8List identity,
  )?
  tsmAdminReader;

  /// **[C]** Writes the recipients file of the store [name]
  /// (`vault.recipients.set`, part-sharing: a member added), over
  /// [baseRevision] (the file as read; null when there is none yet).
  /// Answers its new revision. Refused (`not_found`) for a store nobody
  /// names, (`denied`, `stale_base`) when the file moved since it was read.
  Future<String> setRecipients(
    String name,
    Uint8List bytes, {
    required String? baseRevision,
  }) async {
    _refuseIfReadOnly();
    final location = _besideLocation(name);
    return _beside(
      () => opener.writeBeside(
        location,
        _recipientsName(location),
        bytes,
        baseRevision: baseRevision,
      ),
    );
  }

  /// The locator of the store [name] for a file beside it: refused while
  /// locked (`locked`) and for a store nobody names (`not_found`).
  String _besideLocation(String name) {
    if (_primary == null) {
      throw TomSecretsSaveException('locked', 'unlock the service first');
    }
    final location = locatorOf(name);
    if (location == null) {
      throw TomSecretsSaveException('not_found', 'no store $name');
    }
    return location;
  }

  /// Runs [io] on files beside a store; a remote that cannot be reached or
  /// refuses the token becomes the store state's refusal (`offline`,
  /// `token_expired`).
  Future<T> _beside<T>(Future<T> Function() io) async {
    try {
      return await io();
    } on TomSecretsSaveException {
      rethrow;
    } on Object catch (e) {
      final failure = tomSecretsFetchFailureOf(e);
      if (failure == null) rethrow;
      final now = TomSecretsStoreState.offlineFor(failure);
      throw TomSecretsSaveException(
        now.wireName,
        now == TomSecretsStoreState.offline
            ? 'the store cannot be reached'
            : 'the store\'s token was refused',
      );
    }
  }

  /// The file [path] beside the primary vault (the waiting requests,
  /// protocol.md 7.5) with its revision, or null when it is not there.
  ///
  /// [root] reads it in another folder instead: a locator in that folder
  /// (a server's control location, protocol.md 6.14,
  /// [tomSecretsServerRootLocator]).
  Future<({Uint8List bytes, String revision})?> readBesidePrimary(
    String path, {
    String? root,
  }) {
    final location = _rootFor(root);
    return _beside(() => opener.readBeside(location, path));
  }

  /// Writes [bytes] as the file [path] beside the primary vault, refused
  /// (`denied`, `stale_base`) when the file there is no longer
  /// [baseRevision] (null: none may be there yet): a writer that read it
  /// before reads it again. A `github:` primary in one commit.
  Future<void> writeBesidePrimaryOver(
    String path,
    Uint8List bytes, {
    required String? baseRevision,
    String? root,
  }) async {
    _refuseIfReadOnly();
    final location = _rootFor(root);
    await _beside(
      () =>
          opener.writeBeside(location, path, bytes, baseRevision: baseRevision),
    );
  }

  /// The files below [folder] beside the primary vault (a host's audit
  /// batches, protocol.md 7.7), each path relative to the primary's folder
  /// with its revision; empty when there is none.
  Future<Map<String, String>> listBesidePrimary(String folder, {String? root}) {
    final location = _rootFor(root);
    return _beside(() => opener.listBeside(location, folder));
  }

  /// Deletes the files [paths] beside the primary vault (as
  /// [listBesidePrimary] names them); a `github:` primary in one commit.
  Future<void> deleteBesidePrimary(List<String> paths, {String? root}) async {
    _refuseIfReadOnly();
    if (paths.isEmpty) return;
    final location = _rootFor(root);
    await _beside(() => opener.deleteBeside(location, paths));
  }

  /// Writes [bytes] as the file [path] beside the primary vault over the
  /// revision there ([readBesidePrimary]); null [bytes] deletes it. A
  /// `github:` primary in one commit.
  Future<void> writeBesidePrimary(
    String path,
    Uint8List? bytes, {
    String? root,
  }) async {
    _refuseIfReadOnly();
    final location = _rootFor(root);
    final current = await _beside(() => opener.readBeside(location, path));
    if (bytes == null) {
      if (current != null) {
        await _beside(() => opener.deleteBeside(location, [path]));
      }
      return;
    }
    await _beside(
      () => opener.writeBeside(
        location,
        path,
        bytes,
        baseRevision: current?.revision,
      ),
    );
  }

  /// Whether this set writes nothing to any repository or file: a server in
  /// server mode whose key file says it is read-only (protocol.md 6.14).
  /// Every write refuses then ([_refuseIfReadOnly]); reads go on.
  bool readOnlyServer = false;

  /// Refuses a write while [readOnlyServer]: `denied`, reason `read_only`.
  void _refuseIfReadOnly() {
    if (!readOnlyServer) return;
    throw TomSecretsSaveException(
      'denied',
      'this server is read-only: it writes to no repository. Edit the vault '
          'on a machine that approves for it.',
      reason: 'read_only',
    );
  }

  /// The locator the files beside the primary are resolved against: [root]
  /// when given (another folder), else the server's control location in
  /// server mode, else the primary's own locator.
  String _rootFor(String? root) {
    if (root != null) {
      if (_primary == null && !_serverMode) {
        throw TomSecretsSaveException('locked', 'unlock the service first');
      }
      return root;
    }
    return _serverRoot ?? _besideLocation(_primaryName ?? '');
  }

  /// The locator of the server's own key file in server mode (the folder
  /// it reads its control files from), or null.
  String? get serverRoot => _serverRoot;

  /// Points server mode at the key file [keyFileLocator] (a move of its
  /// control location, protocol.md 6.14): its control files are read and
  /// written there from now on.
  void moveServerRoot(String keyFileLocator) {
    if (!_serverMode) throw StateError('not in server mode');
    _serverRoot = tomSecretsServerRootLocator(keyFileLocator);
  }

  /// **[C]** The relay folder of the store [name]'s repository (its root,
  /// part-relay: GitHub as the relay); refused (`denied`, `not_github`) for a store that is
  /// not in a GitHub repository.
  TomSecretsRelayFolder relayFolder(String name) {
    final location = _besideLocation(name);
    final o = opener;
    final folder = o is TomSecretsRelayFolders
        ? (o as TomSecretsRelayFolders).relayFolder(location)
        : null;
    if (folder == null) {
      throw TomSecretsSaveException(
        'denied',
        'the store $name is not in a GitHub repository: it carries no relay',
        reason: 'not_github',
      );
    }
    return folder;
  }

  /// Runs [io] on a store's relay folder, failures mapped as for the files
  /// beside it.
  Future<T> relayIo<T>(Future<T> Function() io) => _beside(io);

  /// **[C]** The packages in the inbox folders beside the store [name]
  /// (`inbox.list`, part-sharing): every file `inbox/<member-id>/<file>`,
  /// by member id and file name, with its revision; other files below
  /// `inbox/` are left out.
  Future<List<({String member, String name, String revision})>> inbox(
    String name,
  ) async {
    final location = _besideLocation(name);
    final files = await _beside(
      () => opener.listBeside(location, tomSecretsInboxFolder),
    );
    return [
      for (final MapEntry(:key, :value) in files.entries)
        if (key.split('/') case [
          _,
          final member,
          final file,
        ] when tomSecretsIsInboxMember(member))
          (member: member, name: file, revision: value),
    ]..sort(
      (a, b) => '${a.member}/${a.name}'.compareTo('${b.member}/${b.name}'),
    );
  }

  /// **[C]** The package [file] in the inbox of [member] beside the store
  /// [name] (`inbox.read`), or null when it is not there.
  Future<({Uint8List bytes, String revision})?> inboxFile(
    String name,
    String member,
    String file,
  ) {
    final location = _besideLocation(name);
    final path = _inboxPath(member, file);
    return _beside(() => opener.readBeside(location, path));
  }

  /// **[C]** Puts [bytes] (an `age` package) into the inbox of each of
  /// [members] beside the store [name] (`inbox.put`) under one new name
  /// `<date>-<random>.age` (UTC at [now]); a `github:` vault one commit per
  /// member. Answers the name.
  Future<String> inboxPut(
    String name,
    List<String> members,
    Uint8List bytes, {
    DateTime? now,
  }) async {
    _refuseIfReadOnly();
    final location = _besideLocation(name);
    final file = tomSecretsNewInboxName(now: now);
    for (final member in members) {
      final path = _inboxPath(member, file);
      await _beside(
        () => opener.writeBeside(location, path, bytes, baseRevision: null),
      );
    }
    return file;
  }

  /// **[C]** Deletes [files] (member id and file name) from the inbox
  /// folders beside the store [name] (`inbox.delete`: a package imported or
  /// declined, or past its 30 days); a `github:` vault in one commit. A file
  /// that is gone already is skipped.
  Future<void> inboxDelete(
    String name,
    List<({String member, String name})> files,
  ) async {
    _refuseIfReadOnly();
    final location = _besideLocation(name);
    final paths = [for (final f in files) _inboxPath(f.member, f.name)];
    if (paths.isEmpty) return;
    await _beside(() => opener.deleteBeside(location, paths));
  }

  static String _inboxPath(String member, String file) {
    try {
      return tomSecretsInboxPath(member, file);
    } on ArgumentError catch (e) {
      throw TomSecretsSaveException(
        'malformed',
        '${e.message}: ${e.invalidValue}',
        reason: 'inbox',
      );
    }
  }

  /// Moves the open store [name] to [location] (`vault.move`, protocol.md
  /// 6.4): its outer encryption added (`.kdbx` -> `.kdbx.tsmx`) or removed,
  /// so [location] is its locator with the suffix added or taken off and
  /// nothing else changed (`malformed`, `location` otherwise). [stored] is
  /// the file as [location] keeps it and must open with [newKeys] (its
  /// `outerKey` for a `.tsmx` location); [baseRevision], when given, must be
  /// the held copy (`denied`, `stale_base`). The file is written there and
  /// the old one removed through the opener's [TomSecretsVaultOpener.move];
  /// a refused or failed move leaves the old file in place. Then a further
  /// vault's entry in the primary gets the new locator and keys (the primary
  /// written), or the primary's own keys are [newKeys]; the store is served
  /// from the new place. Answers the new revision. The set holds [newKeys]
  /// from then on (disposed on a refusal).
  Future<String> move(
    String name,
    String location,
    Uint8List stored, {
    String? baseRevision,
    required TomSecretsHeldKeys newKeys,
  }) async {
    _refuseIfReadOnly();
    final opened = _opened[name];
    final machine = _machine;
    Never refuse(String kind, String message, [String? reason]) {
      newKeys.dispose();
      throw TomSecretsSaveException(kind, message, reason: reason);
    }

    if (opened == null || machine == null) {
      refuse('not_found', 'no open store $name');
    }
    final state = _status[name]?.state;
    if (state == TomSecretsStoreState.offline ||
        state == TomSecretsStoreState.tokenExpired) {
      refuse(
        state!.wireName,
        state == TomSecretsStoreState.offline
            ? 'the store cannot be reached'
            : 'the store\'s token was refused',
      );
    }
    final from = opened.locator;
    final expected = from.endsWith(tomSecretsOuterSuffix)
        ? from.substring(0, from.length - tomSecretsOuterSuffix.length)
        : '$from$tomSecretsOuterSuffix';
    if (location != expected) {
      refuse(
        'malformed',
        'a store moves only to its locator with $tomSecretsOuterSuffix added '
            'or removed: $expected',
        'location',
      );
    }
    final outer = location.endsWith(tomSecretsOuterSuffix);
    if (outer != (newKeys.outerKeyText != null)) {
      refuse(
        'malformed',
        outer
            ? 'an outer-encrypted file needs its repository key'
            : 'a file without outer encryption takes no repository key',
        'keys',
      );
    }
    if (baseRevision != null && baseRevision != _revisionOf(opened)) {
      refuse(
        'denied',
        'the store has moved past the revision the app read',
        'stale_base',
      );
    }
    final KdbxFile file;
    try {
      file = await opener.decode(
        location,
        stored,
        newKeys.credentials,
        outerKey: newKeys.outerKeyText,
      );
    } on Object {
      refuse(
        'malformed',
        'the file does not open with the keys at the new location',
        'bytes',
      );
    }
    final TomSecretsOpenedVault moved;
    try {
      moved = await opener.move(
        from,
        location,
        file,
        base: opened.stored,
        stored: stored,
        credentials: newKeys.credentials,
        outerKey: newKeys.outerKeyText,
      );
    } on TomSecretsSaveException {
      newKeys.dispose();
      rethrow;
    } on Object catch (e) {
      newKeys.dispose();
      final failure = tomSecretsFetchFailureOf(e);
      if (failure == null) rethrow;
      final now = TomSecretsStoreState.offlineFor(failure);
      throw TomSecretsSaveException(
        now.wireName,
        now == TomSecretsStoreState.offline
            ? 'the store cannot be reached'
            : 'the store\'s token was refused',
      );
    }
    _opened[name] = moved;
    if (name == _primaryName) {
      _primaryKeys?.dispose();
      _primaryKeys = newKeys;
      _primary = moved;
      _ownWrites.clear();
    } else {
      final list = TomSecretsPrimaryVaults(_primary!.file);
      final old = list.byName(name);
      list.put(
        TomSecretsVaultKeys(
          name: name,
          locator: location,
          password: newKeys.password?.reveal(),
          keyFile: newKeys.keyFile?.withRevealed(Uint8List.fromList),
          outerKey: newKeys.outerKeyText,
          githubToken: old?.githubToken,
          githubTokenExpires: old?.githubTokenExpires,
          expires: old?.expires,
          serverIdentity: old?.serverIdentity,
          realmDevice: old?.realmDevice,
          realmKey: old?.realmKey,
        ),
      );
      _held.remove(name)?.dispose();
      _held[name] = newKeys;
      _keys[name] = list.byName(name)!;
      try {
        await writePrimary();
      } on Object catch (e) {
        // Not delivered: the entry waits in the held copy and the next
        // refresh writes it (primaryWritePending).
        if (tomSecretsFetchFailureOf(e) == null) rethrow;
      }
    }
    _fetched(name, null);
    _setStatus(name, location, TomSecretsStoreState.current, from: moved);
    _rebuildOpened(machine);
    return _revisionOf(moved);
  }

  /// Creates the further vault [name] at [location] (`vault.create`,
  /// protocol.md 6.4): [stored] is the new file as [location] keeps it and
  /// must open with [keys] (its `outerKey` exactly for a `.tsmx` location)
  /// and carry readable metadata. [name] must be a store name the primary
  /// does not use yet (`malformed`, `store`), [location] a vault locator
  /// that is neither the primary's nor a listed vault's (`malformed`,
  /// `location`), and [githubToken] is only for a `github:` vault outside
  /// the primary's repository (`malformed`, `githubToken`). The file is
  /// written first, through the opener's [TomSecretsVaultOpener.create]
  /// (`denied`, `target_exists` when a file is there); only then is the
  /// vault listed in the primary with [keys], [githubToken] and [keysDue]
  /// (its Expires) and the primary written. The vault is served from then
  /// on, unless this machine's device settings name the stores it serves
  /// and not this one. Answers the new vault's revision. The set holds
  /// [keys] from then on (disposed on a refusal or when it is not served).
  Future<String> create(
    String name,
    String location,
    Uint8List stored, {
    required TomSecretsHeldKeys keys,
    String? githubToken,
    DateTime? keysDue,
    Uint8List? recipients,
    String? serverIdentity,
    TomSecretsSharedVaultServer? sharedServer,
  }) async {
    _refuseIfReadOnly();
    final primary = _primary;
    final machine = _machine;
    Never refuse(String kind, String message, [String? reason]) {
      keys.dispose();
      throw TomSecretsSaveException(kind, message, reason: reason);
    }

    if (primary == null || machine == null || _primaryName == null) {
      refuse('locked', 'unlock the service first');
    }
    final list = TomSecretsPrimaryVaults(primary.file);
    if (!_storeNamePattern.hasMatch(name) || name.length > 64) {
      refuse('malformed', '$name is not a store name', 'store');
    }
    if (name == _primaryName || list.byName(name) != null) {
      refuse('malformed', 'the primary names a store $name already', 'store');
    }
    final TomSecretsVaultLocator parsed;
    try {
      parsed = TomSecretsVaultLocator.parse(location);
    } on Object {
      refuse('malformed', '$location is not a vault locator', 'location');
    }
    if (parsed is! TomSecretsFileLocator &&
        parsed is! TomSecretsGitHubLocator &&
        parsed is! TomSecretsTsmLocator) {
      refuse(
        'malformed',
        'a new vault is a file:, github: or tsm: vault',
        'location',
      );
    }
    final tsm = recipients != null && parsed is TomSecretsTsmLocator
        ? _sharedTsmFields(serverIdentity, sharedServer, refuse)
        : _tsmFieldsFor(parsed, serverIdentity, refuse);
    if (location == primary.locator ||
        list.list().any((k) => k.locator == location)) {
      refuse('malformed', 'another vault is at $location already', 'location');
    }
    final outer = location.endsWith(tomSecretsOuterSuffix);
    if (outer != (keys.outerKeyText != null)) {
      refuse(
        'malformed',
        outer
            ? 'an outer-encrypted file needs its repository key'
            : 'a file without outer encryption takes no repository key',
        'keys',
      );
    }
    if (githubToken != null) {
      final own = TomSecretsVaultLocator.parse(primary.locator);
      final inPrimaryRepository =
          parsed is TomSecretsGitHubLocator &&
          own is TomSecretsGitHubLocator &&
          own.repositorySlug == parsed.repositorySlug;
      if (parsed is! TomSecretsGitHubLocator || inPrimaryRepository) {
        refuse(
          'malformed',
          'a GitHub token is kept only for a github: vault outside the '
              'primary\'s repository',
          'githubToken',
        );
      }
    }
    final KdbxFile file;
    try {
      file = await opener.decode(
        location,
        stored,
        keys.credentials,
        outerKey: keys.outerKeyText,
      );
      TomSecretsMetadata.read(file);
    } on Object {
      refuse('malformed', 'the file does not open with the keys', 'bytes');
    }
    final entry = TomSecretsVaultKeys(
      name: name,
      locator: location,
      password: keys.password?.reveal(),
      keyFile: keys.keyFile?.withRevealed(Uint8List.fromList),
      outerKey: keys.outerKeyText,
      githubToken: githubToken,
      expires: keysDue?.toUtc(),
      serverIdentity: tsm?.identity,
      realmDevice: tsm?.device,
      realmKey: tsm?.seeds,
    );
    // Listed before the file is written, so the token source finds a token
    // the request brings for another repository; taken out again when the
    // write fails.
    list.put(entry);
    final TomSecretsOpenedVault created;
    try {
      created = await opener.create(
        location,
        file,
        stored: stored,
        credentials: keys.credentials,
        outerKey: keys.outerKeyText,
      );
    } on TomSecretsSaveException {
      list.remove(name);
      keys.dispose();
      rethrow;
    } on Object catch (e) {
      list.remove(name);
      keys.dispose();
      final failure = tomSecretsFetchFailureOf(e);
      if (failure == null) rethrow;
      final now = TomSecretsStoreState.offlineFor(failure);
      throw TomSecretsSaveException(
        now.wireName,
        now == TomSecretsStoreState.offline
            ? 'the store cannot be reached'
            : 'the store\'s token was refused',
      );
    }
    try {
      await writePrimary();
    } on Object catch (e) {
      // Not delivered: the entry waits in the held copy and the next
      // refresh writes it (primaryWritePending).
      if (tomSecretsFetchFailureOf(e) == null) rethrow;
    }
    if (recipients != null) {
      // A shared vault's recipients file beside it (part-sharing): a second
      // commit, after the vault is listed; a failure leaves the vault
      // listed and served, and the app writes the file again with
      // vault.recipients.set (the failure is thrown once it is served).
      try {
        await opener.writeBeside(
          location,
          _recipientsName(location),
          recipients,
          baseRevision: null,
        );
      } on Object catch (e, trace) {
        _serveCreated(name, location, created, keys, machine);
        final failure = tomSecretsFetchFailureOf(e);
        if (failure == null) Error.throwWithStackTrace(e, trace);
        throw TomSecretsSaveException(
          TomSecretsStoreState.offlineFor(failure).wireName,
          'the vault is created; its recipients file could not be written',
          reason: 'recipients',
        );
      }
    }
    _serveCreated(name, location, created, keys, machine);
    return _revisionOf(created);
  }

  /// **[D]** The server key and a new realm key a `tsm:` vault's entry
  /// keeps ([serverIdentity] the server's identity key the user compared,
  /// base64), or null for another kind of vault; refused (`malformed`,
  /// `serverIdentity`) when a `tsm:` vault comes without one, or another
  /// vault with one.
  ({String identity, String device, String seeds})? _tsmFieldsFor(
    TomSecretsVaultLocator at,
    String? serverIdentity,
    Never Function(String kind, String message, [String? reason]) refuse,
  ) {
    if (at is! TomSecretsTsmLocator) {
      if (serverIdentity != null) {
        refuse(
          'malformed',
          'a server identity key is kept only for a tsm: vault',
          'serverIdentity',
        );
      }
      return null;
    }
    final Uint8List key;
    try {
      key = base64.decode(serverIdentity ?? '');
    } on FormatException {
      refuse(
        'malformed',
        'the server identity key is no base64',
        'serverIdentity',
      );
    }
    if (key.isEmpty) {
      refuse(
        'malformed',
        'a tsm: vault needs the server\'s identity key the user compared',
        'serverIdentity',
      );
    }
    // The same realm key for every vault of one realm the primary lists:
    // a second vault there is listed for the key the first one uses.
    for (final k in TomSecretsPrimaryVaults(_primary!.file).list()) {
      final other = TomSecretsVaultLocator.parse(k.locator);
      if (other is TomSecretsTsmLocator &&
          other.repositoryIdentity == at.repositoryIdentity &&
          k.realmDevice != null &&
          k.realmKey != null &&
          // A shared vault's own key is never another vault's.
          !k.realmDevice!.startsWith(tomSecretsSharedRealmDevicePrefix)) {
        if (k.serverIdentity != serverIdentity) {
          refuse(
            'denied',
            'the server at ${at.serverAddress} presents another identity key '
                'than the one pinned for it',
            'service_key_changed',
          );
        }
        return (
          identity: serverIdentity!,
          device: k.realmDevice!,
          seeds: k.realmKey!,
        );
      }
    }
    final fresh = tomSecretsNewRealmKey();
    return (
      identity: serverIdentity!,
      device: fresh.device,
      seeds: fresh.seeds,
    );
  }

  /// **[D]** The access of a shared vault on a tsm server: its own key
  /// ([shared], made by the app and written into its recipients file), on
  /// the server whose identity key the user compared ([serverIdentity]).
  /// Refused (`malformed`, `realmKey`) without one, or with a key that is
  /// not a shared vault's own.
  ({String identity, String device, String seeds}) _sharedTsmFields(
    String? serverIdentity,
    TomSecretsSharedVaultServer? shared,
    Never Function(String kind, String message, [String? reason]) refuse,
  ) {
    if (shared == null ||
        !shared.device.startsWith(tomSecretsSharedRealmDevicePrefix) ||
        (serverIdentity != null && serverIdentity != shared.identity)) {
      refuse(
        'malformed',
        'a shared vault on a tsm server needs a key of its own '
            '(realmDevice tsm-shared-…, realmKey) on the server compared',
        'realmKey',
      );
    }
    try {
      if (base64.decode(shared.seeds).length != 64 ||
          base64.decode(shared.identity).isEmpty) {
        throw const FormatException('length');
      }
    } on FormatException {
      refuse('malformed', 'the shared vault\'s key cannot be read', 'realmKey');
    }
    return (
      identity: shared.identity,
      device: shared.device,
      seeds: shared.seeds,
    );
  }

  /// **[D]** The files a [relocate] of a shared vault took along from each
  /// copy left in place (its recipients file and inbox packages), removed
  /// with it by [dropCopy].
  final Map<String, List<String>> _movedBeside = {};

  /// **[D]** The keys of the copies a [relocate] left in place, by their
  /// locator, until [dropCopy] removes them: their access (a token, a realm
  /// key) is found here once the primary lists the new place.
  final Map<String, TomSecretsVaultKeys> _movedCopies = {};

  /// **[D]** The keys of a copy a move left at [locator], or null.
  TomSecretsVaultKeys? movedCopyAt(String locator) => _movedCopies[locator];

  /// **[D]** Moves the further vault [name] to another backend
  /// (`vault.relocate`, protocol.md 6.4): from `file:`, `github:` or `tsm:`
  /// to another place of any of them, as the outer-encryption move does.
  /// The file as held is written at [location] first (`denied`,
  /// `target_exists` when one is there; the same file, so its keys and its
  /// outer encryption stay: [location] ends in `.tsmx` exactly when the
  /// store's locator does), then the primary's entry names the new place
  /// ([githubToken] kept for a `github:` vault outside the primary's
  /// repository, a new realm key and [serverIdentity] for a `tsm:` vault),
  /// then, unless [keepSource], the old copy is removed. A kept copy is
  /// removed by [dropCopy] once the user confirmed. Answers the new
  /// revision.
  Future<String> relocate(
    String name,
    String location, {
    bool keepSource = true,
    String? githubToken,
    String? serverIdentity,
    Uint8List? recipients,
    TomSecretsSharedVaultServer? sharedServer,
  }) async {
    _refuseIfReadOnly();
    final opened = _opened[name];
    final machine = _machine;
    final held = _held[name];
    Never refuse(String kind, String message, [String? reason]) =>
        throw TomSecretsSaveException(kind, message, reason: reason);
    if (name == _primaryName) {
      refuse(
        'malformed',
        'the primary is not moved to another backend here',
        'store',
      );
    }
    if (opened == null || machine == null || held == null) {
      refuse('not_found', 'no open store $name');
    }
    final state = _status[name]?.state;
    if (state != TomSecretsStoreState.current) {
      refuse(
        state == TomSecretsStoreState.tokenExpired
            ? 'token_expired'
            : 'offline',
        'the store must be current to be moved',
      );
    }
    final from = opened.locator;
    final TomSecretsVaultLocator to;
    try {
      to = TomSecretsVaultLocator.parse(location);
    } on Object {
      refuse('malformed', '$location is not a vault locator', 'location');
    }
    if (to is TomSecretsGitLocator) {
      refuse('malformed', 'a git: vault is not offered', 'location');
    }
    final list = TomSecretsPrimaryVaults(_primary!.file);
    if (location == from ||
        location == _primary!.locator ||
        list.list().any((k) => k.locator == location)) {
      refuse('malformed', 'another vault is at $location already', 'location');
    }
    if (location.endsWith(tomSecretsOuterSuffix) !=
        from.endsWith(tomSecretsOuterSuffix)) {
      refuse(
        'malformed',
        'a move to another backend keeps the file as it is: add or remove '
            'the outer encryption with vault.move',
        'location',
      );
    }
    if (githubToken != null && to is! TomSecretsGitHubLocator) {
      refuse(
        'malformed',
        'a GitHub token is kept only for a github: vault',
        'githubToken',
      );
    }
    final old = list.byName(name)!;
    final shared =
        TomSecretsMetadata.read(opened.file).kind == TomSecretsVaultKind.shared;
    if (!shared && (recipients != null || sharedServer != null)) {
      refuse(
        'malformed',
        'only a shared vault moves with a recipients file',
        'recipients',
      );
    }
    final tsm = shared && to is TomSecretsTsmLocator
        ? _sharedTsmFields(serverIdentity, sharedServer, refuse)
        : _tsmFieldsFor(to, serverIdentity, refuse);
    // A shared vault takes its recipients file (as the app wrote it for
    // the new place, else as it is) and its inbox packages along.
    final beside = <String, Uint8List>{};
    if (shared) {
      final fromName = _recipientsName(from);
      final current = await _beside(() => opener.readBeside(from, fromName));
      final file = recipients ?? current?.bytes;
      if (file == null) {
        refuse(
          'not_found',
          'the vault has no recipients file',
          'no_recipients',
        );
      }
      beside[_recipientsName(location)] = file;
      final inbox = await _beside(
        () => opener.listBeside(from, tomSecretsInboxFolder),
      );
      for (final path in inbox.keys) {
        final package = await _beside(() => opener.readBeside(from, path));
        if (package != null) beside[path] = package.bytes;
      }
      _movedBeside[from] = [if (current != null) fromName, ...inbox.keys];
    }
    final moved = TomSecretsVaultKeys(
      name: name,
      locator: location,
      password: old.password,
      keyFile: old.keyFile,
      outerKey: old.outerKey,
      githubToken: to is TomSecretsGitHubLocator
          ? (githubToken ??
                (from.startsWith('github:') ? old.githubToken : null))
          : null,
      githubTokenExpires: to is TomSecretsGitHubLocator && githubToken == null
          ? old.githubTokenExpires
          : null,
      expires: old.expires,
      serverIdentity: tsm?.identity,
      realmDevice: tsm?.device,
      realmKey: tsm?.seeds,
    );
    // The copy left behind keeps its access while it is there.
    _movedCopies[from] = old;
    final created = await _createAt(
      list,
      old,
      moved,
      opened.file,
      opened.stored,
      credentials: held.credentials,
      outerKey: held.outerKeyText,
      undo: () {
        _movedCopies.remove(from);
        _movedBeside.remove(from);
      },
    );
    for (final MapEntry(:key, :value) in beside.entries) {
      await _beside(
        () => opener.writeBeside(location, key, value, baseRevision: null),
      );
    }
    final revision = await _settleAt(name, list, created, machine);
    if (!keepSource) await dropCopy(from);
    return revision;
  }

  /// **[D]** Restores the further vault [name] onto [location], a realm of
  /// another tsm server under [serverIdentity] (the new server's identity
  /// key the user compared, base64), from [stored], its mirror's newest
  /// file, decoded as [file] (`vault.restoreFromMirror` with a location,
  /// protocol.md 6.17). Its old server and keys are gone: nothing is read
  /// there and no copy is kept. The entry's locator, server key and realm
  /// key are replaced, its mirror kept, in the same save of the primary;
  /// the realm and the vault are created on the new server as the
  /// client's admin, as [create] does. Refused: the primary, a shared
  /// vault (its members' key travels in its recipients file, which the
  /// mirror does not hold), a vault not on a tsm server, a location that
  /// is no tsm: realm or holds a vault, a file older than this device has
  /// seen (6.8: `denied`, `rolled_back`). Answers the new revision.
  Future<String> restoreOnto(
    String name,
    String location, {
    required String serverIdentity,
    required KdbxFile file,
    required Uint8List stored,
  }) async {
    _refuseIfReadOnly();
    final machine = _machine;
    Never refuse(String kind, String message, [String? reason]) =>
        throw TomSecretsSaveException(kind, message, reason: reason);
    final primary = _primary;
    if (primary == null || machine == null) {
      refuse('locked', 'unlock the service first');
    }
    if (name == _primaryName) {
      refuse('malformed', 'the primary has no mirror', 'store');
    }
    final list = TomSecretsPrimaryVaults(primary.file);
    final old = list.byName(name);
    if (old == null || !old.locator.startsWith('tsm:')) {
      refuse('not_found', 'the primary lists no vault $name on a tsm server');
    }
    if (TomSecretsMetadata.read(file).kind == TomSecretsVaultKind.shared) {
      refuse(
        'malformed',
        'a shared vault is not restored onto a new server: its members\' '
            'key travels in its recipients file, which the mirror does not '
            'hold',
        'shared',
      );
    }
    final TomSecretsVaultLocator to;
    try {
      to = TomSecretsVaultLocator.parse(location);
    } on Object {
      refuse('malformed', '$location is not a vault locator', 'location');
    }
    if (to is! TomSecretsTsmLocator) {
      refuse('malformed', 'a mirror is restored onto a tsm: realm', 'location');
    }
    if (location == old.locator ||
        list.list().any((k) => k.locator == location)) {
      refuse('malformed', 'another vault is at $location already', 'location');
    }
    if (location.endsWith(tomSecretsOuterSuffix) !=
        old.locator.endsWith(tomSecretsOuterSuffix)) {
      refuse(
        'malformed',
        'the restored file keeps its outer encryption: the new location '
            'ends as the old one does',
        'location',
      );
    }
    final version = tomSecretsVaultVersionOf(file);
    final known = knownVersions.of(old.locator);
    if (version < known) {
      refuse(
        'denied',
        'the mirror holds version $version, this device has seen $known',
        'rolled_back',
      );
    }
    final tsm = _tsmFieldsFor(to, serverIdentity, refuse)!;
    final restored = old.copyWith(
      locator: location,
      serverIdentity: tsm.identity,
      realmDevice: tsm.device,
      realmKey: tsm.seeds,
    );
    final created = await _createAt(
      list,
      old,
      restored,
      file,
      stored,
      credentials: old.credentials,
      outerKey: old.outerKey,
    );
    knownVersions.see(location, version);
    return _settleAt(name, list, created, machine);
  }

  /// Puts [moved] in place of [old] in [list] and writes [file] ([stored])
  /// at [moved]'s locator; on a failure [old] is back, [undo] runs, and a
  /// place that cannot be reached is `offline` / `token_expired`.
  Future<TomSecretsOpenedVault> _createAt(
    TomSecretsPrimaryVaults list,
    TomSecretsVaultKeys old,
    TomSecretsVaultKeys moved,
    KdbxFile file,
    Uint8List stored, {
    required Credentials credentials,
    required String? outerKey,
    void Function()? undo,
  }) async {
    list.put(moved);
    try {
      return await opener.create(
        moved.locator,
        file,
        stored: stored,
        credentials: credentials,
        outerKey: outerKey,
      );
    } on Object catch (e) {
      list.put(old);
      undo?.call();
      if (e is TomSecretsSaveException) rethrow;
      final failure = tomSecretsFetchFailureOf(e);
      if (failure == null) rethrow;
      final now = TomSecretsStoreState.offlineFor(failure);
      throw TomSecretsSaveException(
        now.wireName,
        now == TomSecretsStoreState.offline
            ? 'the new place cannot be reached'
            : 'the new place refused the token',
      );
    }
  }

  /// Takes [created] as the store [name] (its entry in [list]), writes the
  /// primary (or leaves the entry waiting for the next refresh when it
  /// cannot be reached) and answers the store's revision.
  Future<String> _settleAt(
    String name,
    TomSecretsPrimaryVaults list,
    TomSecretsOpenedVault created,
    TomSecretsMachine machine,
  ) async {
    _opened[name] = created;
    _keys[name] = list.byName(name)!;
    try {
      await writePrimary();
    } on Object catch (e) {
      // Not delivered: the entry waits in the held copy and the next
      // refresh writes it (primaryWritePending).
      if (tomSecretsFetchFailureOf(e) == null) rethrow;
    }
    _fetched(name, null);
    _setStatus(
      name,
      created.locator,
      TomSecretsStoreState.current,
      from: created,
    );
    _rebuildOpened(machine);
    return _revisionOf(created);
  }

  /// **[D]** Removes the copy a [relocate] left at [location]
  /// (`vault.dropCopy`, protocol.md 6.4): refused (`denied`, `not_moved`)
  /// for any other place, so nothing but a moved store's old copy is
  /// deleted this way.
  Future<void> dropCopy(String location) async {
    if (!_movedCopies.containsKey(location)) {
      throw TomSecretsSaveException(
        'denied',
        '$location is no copy a move left behind',
        reason: 'not_moved',
      );
    }
    final at = TomSecretsVaultLocator.parse(location);
    try {
      await opener.deleteBeside(location, [
        at.fileName,
        ...?_movedBeside[location],
      ]);
    } on Object catch (e) {
      if (e is TomSecretsSaveException) rethrow;
      final failure = tomSecretsFetchFailureOf(e);
      if (failure == null) rethrow;
      throw TomSecretsSaveException(
        TomSecretsStoreState.offlineFor(failure).wireName,
        'the old copy cannot be reached: it stays until it is dropped again',
      );
    }
    _movedCopies.remove(location);
    _movedBeside.remove(location);
  }

  /// The locator of the further vault [name] the primary lists. Throws
  /// [TomSecretsSaveException] (`not_found`, or `malformed` for the
  /// primary).
  String listedLocatorOf(String name) {
    final primary = _primary;
    if (primary == null || _primaryName == null) {
      throw TomSecretsSaveException('locked', 'unlock the service first');
    }
    if (name == _primaryName) {
      throw TomSecretsSaveException(
        'malformed',
        'the primary vault is not removed from its own list',
        reason: 'store',
      );
    }
    final listed = TomSecretsPrimaryVaults(primary.file).byName(name);
    if (listed == null) {
      throw TomSecretsSaveException('not_found', 'the primary lists no $name');
    }
    return listed.locator;
  }

  /// Deletes the file of the further vault [name] (and a shared vault's
  /// recipients file beside it), a `github:` vault in one commit; the vault
  /// stays listed until [retire]. Answers its locator. Throws
  /// [TomSecretsSaveException] as [listedLocatorOf] does, and `offline` /
  /// `token_expired` when the file cannot be deleted.
  Future<String> deleteVaultFile(String name) async {
    _refuseIfReadOnly();
    final location = listedLocatorOf(name);
    try {
      await opener.deleteBeside(location, [
        TomSecretsVaultLocator.parse(location).fileName,
        _recipientsName(location),
      ]);
    } on TomSecretsSaveException {
      rethrow;
    } on Object catch (e) {
      final failure = tomSecretsFetchFailureOf(e);
      if (failure == null) rethrow;
      final now = TomSecretsStoreState.offlineFor(failure);
      throw TomSecretsSaveException(
        now.wireName,
        now == TomSecretsStoreState.offline
            ? 'the store cannot be reached'
            : 'the store\'s token was refused',
      );
    }
    return location;
  }

  /// Takes the further vault [name] off the primary's list (`vault.remove`,
  /// protocol.md 6.4): with [deleteFile] its file (and a shared vault's
  /// recipients file beside it) is deleted first, a `github:` vault in one
  /// commit; with [keepKeys] its keys stay in the primary's
  /// `.tom-secrets/removed-vaults` for adding it again ([addExisting]),
  /// otherwise they are deleted for good. The vault is no longer served and
  /// the primary is written. Answers the vault's locator. Throws
  /// [TomSecretsSaveException] (`not_found` for no such vault, `malformed`
  /// for the primary, `offline` / `token_expired` when the file cannot be
  /// deleted: nothing is changed then).
  Future<String> retire(
    String name, {
    required bool keepKeys,
    required bool deleteFile,
  }) async {
    _refuseIfReadOnly();
    final primary = _primary;
    final machine = _machine;
    if (primary == null || machine == null || _primaryName == null) {
      throw TomSecretsSaveException('locked', 'unlock the service first');
    }
    if (name == _primaryName) {
      throw TomSecretsSaveException(
        'malformed',
        'the primary vault is not removed from its own list',
        reason: 'store',
      );
    }
    final list = TomSecretsPrimaryVaults(primary.file);
    final listed = list.byName(name);
    if (listed == null) {
      throw TomSecretsSaveException('not_found', 'the primary lists no $name');
    }
    final location = listed.locator;
    if (deleteFile) {
      try {
        await opener.deleteBeside(location, [
          TomSecretsVaultLocator.parse(location).fileName,
          _recipientsName(location),
        ]);
      } on TomSecretsSaveException {
        rethrow;
      } on Object catch (e) {
        final failure = tomSecretsFetchFailureOf(e);
        if (failure == null) rethrow;
        final now = TomSecretsStoreState.offlineFor(failure);
        throw TomSecretsSaveException(
          now.wireName,
          now == TomSecretsStoreState.offline
              ? 'the store cannot be reached'
              : 'the store\'s token was refused',
        );
      }
    }
    list.retire(name, keepKeys: keepKeys);
    _status.remove(name);
    _next.remove(name);
    _keys.remove(name);
    _held.remove(name)?.dispose();
    _dropEditOnly(name);
    if (_opened.remove(name) != null) _rebuildOpened(machine);
    try {
      await writePrimary();
    } on Object catch (e) {
      // Not delivered: the change waits in the held copy and the next
      // refresh writes it (primaryWritePending).
      if (tomSecretsFetchFailureOf(e) == null) rethrow;
    }
    return location;
  }

  /// Lists the existing vault file at [location] as the further vault
  /// [name] (`vault.add`, protocol.md 6.4): opened with [keys], or with the
  /// keys the primary kept when the vault was removed from there
  /// ([TomSecretsPrimaryVaults.removedAt]) when [keys] is null. The rules
  /// of [create] for [name], [location] and [githubToken] hold; the file
  /// must be there (`not_found`) and open with the keys (`denied`,
  /// `bad_password`; `malformed`, `keys` without keys given or kept). Then
  /// it is listed, the kept keys are dropped, the primary is written and
  /// the vault is served. Answers its revision.
  Future<String> addExisting(
    String name,
    String location, {
    TomSecretsHeldKeys? keys,
    String? githubToken,
    TomSecretsSharedVaultServer? sharedServer,
  }) async {
    final primary = _primary;
    final machine = _machine;
    Never refuse(String kind, String message, [String? reason]) {
      keys?.dispose();
      throw TomSecretsSaveException(kind, message, reason: reason);
    }

    if (primary == null || machine == null || _primaryName == null) {
      refuse('locked', 'unlock the service first');
    }
    final list = TomSecretsPrimaryVaults(primary.file);
    if (!_storeNamePattern.hasMatch(name) || name.length > 64) {
      refuse('malformed', '$name is not a store name', 'store');
    }
    if (name == _primaryName || list.byName(name) != null) {
      refuse('malformed', 'the primary names a store $name already', 'store');
    }
    final TomSecretsVaultLocator parsed;
    try {
      parsed = TomSecretsVaultLocator.parse(location);
    } on Object {
      refuse('malformed', '$location is not a vault locator', 'location');
    }
    if (parsed is! TomSecretsFileLocator &&
        parsed is! TomSecretsGitHubLocator &&
        parsed is! TomSecretsTsmLocator) {
      refuse(
        'malformed',
        'a vault is a file:, github: or tsm: vault',
        'location',
      );
    }
    if (location == primary.locator ||
        list.list().any((k) => k.locator == location)) {
      refuse('malformed', 'a listed vault is at $location already', 'location');
    }
    // **[D]** A shared vault on a tsm server is added with its own key there
    // (from its recipients file); a vault removed with its keys kept takes
    // them back.
    final tsmShared = parsed is TomSecretsTsmLocator && sharedServer != null
        ? _sharedTsmFields(null, sharedServer, refuse)
        : null;
    final kept = list.removedAt(location);
    final held =
        keys ??
        (kept == null
            ? refuse(
                'malformed',
                'no keys given, and none were kept for $location',
                'keys',
              )
            : TomSecretsHeldKeys.fromVaultKeys(kept));
    if (githubToken != null) {
      final own = TomSecretsVaultLocator.parse(primary.locator);
      final inPrimaryRepository =
          parsed is TomSecretsGitHubLocator &&
          own is TomSecretsGitHubLocator &&
          own.repositorySlug == parsed.repositorySlug;
      if (parsed is! TomSecretsGitHubLocator || inPrimaryRepository) {
        held.dispose();
        refuse(
          'malformed',
          'a GitHub token is kept only for a github: vault outside the '
              'primary\'s repository',
          'githubToken',
        );
      }
    }
    // Listed before the file is read, so the token source finds a token for
    // another repository (the one given, or the one kept); taken out again
    // when the file does not open.
    list.put(
      TomSecretsVaultKeys(
        name: name,
        locator: location,
        password: held.password?.reveal(),
        keyFile: held.keyFile?.withRevealed(Uint8List.fromList),
        outerKey: held.outerKeyText,
        githubToken: githubToken ?? kept?.githubToken,
        githubTokenExpires: githubToken == null
            ? kept?.githubTokenExpires
            : null,
        expires: kept?.expires,
        serverIdentity: tsmShared?.identity ?? kept?.serverIdentity,
        realmDevice: tsmShared?.device ?? kept?.realmDevice,
        realmKey: tsmShared?.seeds ?? kept?.realmKey,
      ),
    );
    final TomSecretsOpenedVault opened;
    try {
      opened = _versioned(
        await opener.open(
          location,
          held.credentials,
          outerKey: held.outerKeyText,
        ),
      );
      TomSecretsMetadata.read(opened.file);
    } on Object catch (e) {
      list.retire(name, keepKeys: false);
      held.dispose();
      if (e is KdbxInvalidKeyException || e is TomKeyRequiredException) {
        throw TomSecretsSaveException(
          'denied',
          'the keys do not open the file',
          reason: 'bad_password',
        );
      }
      final failure = tomSecretsFetchFailureOf(e);
      if (failure != null) {
        final now = TomSecretsStoreState.offlineFor(failure);
        throw TomSecretsSaveException(
          now.wireName,
          now == TomSecretsStoreState.offline
              ? 'the store cannot be reached'
              : 'the store\'s token was refused',
        );
      }
      throw TomSecretsSaveException(
        'not_found',
        'no vault file opens at $location',
        reason: 'file',
      );
    }
    list.forgetRemoved(location);
    try {
      await writePrimary();
    } on Object catch (e) {
      if (tomSecretsFetchFailureOf(e) == null) rethrow;
    }
    _serveCreated(name, location, opened, held, machine);
    return _revisionOf(opened);
  }

  /// The vaults kept after they were removed (their keys in the primary),
  /// as `{name, location}`.
  List<({String name, String location})> get removedVaults => [
    for (final k in TomSecretsPrimaryVaults(_primary!.file).removed())
      (name: k.name, location: k.locator),
  ];

  /// The locators of every vault the primary lists, its own included.
  Set<String> get listedLocators => {
    ?_primary?.locator,
    if (_primary != null)
      for (final k in TomSecretsPrimaryVaults(_primary!.file).list()) k.locator,
  };

  /// Serves the vault [name] just created at [location] with [keys], unless
  /// this machine does not serve it (then [keys] are dropped: it stays
  /// editable through vaultKeys / vaultFile as a vault not served).
  void _serveCreated(
    String name,
    String location,
    TomSecretsOpenedVault created,
    TomSecretsHeldKeys keys,
    TomSecretsMachine machine,
  ) {
    final served = _served;
    if (served != null && !served.contains(name)) {
      keys.dispose();
      return;
    }
    _keys[name] = TomSecretsPrimaryVaults(_primary!.file).byName(name)!;
    _held.remove(name)?.dispose();
    _held[name] = keys;
    _opened[name] = created;
    _fetched(name, null);
    _setStatus(name, location, TomSecretsStoreState.current, from: created);
    _rebuildOpened(machine);
  }

  /// The stores whose branch was rewritten and that wait for the user's
  /// answer, by the rewritten head.
  Map<String, String> get rewritten => Map.unmodifiable(_rewritten);

  /// Answers the rewritten branch of store [name] (`history.resolve`,
  /// protocol.md 6.3): [takeRemote] takes the remote file as it is (the
  /// refused edit is dropped), otherwise the held copy is merged over the
  /// remote and committed on top of it. The store is served from what the
  /// answer leaves. Throws [TomSecretsSaveException] (`not_found` when no
  /// answer is awaited, `offline` / `token_expired` when the remote cannot
  /// be reached, `denied` when the branch was rewritten again).
  Future<TomSecretsSaveResult> resolveRewritten(
    String name, {
    required bool takeRemote,
  }) async {
    _refuseIfReadOnly();
    final opened = _opened[name];
    final machine = _machine;
    if (!_rewritten.containsKey(name) || opened == null || machine == null) {
      throw TomSecretsSaveException(
        'not_found',
        'no rewritten branch waits for an answer on $name',
      );
    }
    final locator = opened.locator;
    final TomSecretsCommitted committed;
    try {
      committed = await opener.resolveRewritten(
        locator,
        takeRemote: takeRemote,
      );
    } on TomSecretsSaveException {
      _rewritten[name] = opener.rewrittenHeadOf(locator) ?? _rewritten[name]!;
      rethrow;
    } on Object catch (e) {
      final failure = tomSecretsFetchFailureOf(e);
      if (failure == null) rethrow;
      final now = TomSecretsStoreState.offlineFor(failure);
      throw TomSecretsSaveException(
        now.wireName,
        now == TomSecretsStoreState.offline
            ? 'the store cannot be reached'
            : 'the store\'s token was refused',
      );
    }
    _rewritten.remove(name);
    final written = committed.opened;
    _opened[name] = written;
    if (name == _primaryName) _primary = written;
    _fetched(name, null);
    _setStatus(name, locator, TomSecretsStoreState.current, from: written);
    _rebuildOpened(machine);
    return TomSecretsSaveResult(
      revision: _revisionOf(written),
      merged: committed.merged,
      conflicts: committed.conflicts,
    );
  }

  /// Answers a rolled-back store (protocol.md 6.8, `history.resolve`):
  /// [keepLocal] writes the copy this device held over the older file (a
  /// commit on top, its version above the one known); else the older file
  /// is taken as it is and its version becomes the one known.
  Future<TomSecretsSaveResult> resolveRollback(
    String name, {
    required bool keepLocal,
  }) async {
    _refuseIfReadOnly();
    final held = _opened[name];
    final keys = name == _primaryName ? _primaryKeys : _held[name];
    final machine = _machine;
    final rollback = held == null ? null : _rollbacks[held.locator];
    if (_status[name]?.state != TomSecretsStoreState.rolledBack ||
        held == null ||
        keys == null ||
        machine == null ||
        rollback == null) {
      throw TomSecretsSaveException(
        'not_found',
        'no rolled-back store $name waits for an answer',
      );
    }
    final locator = held.locator;
    if (!keepLocal) {
      // Edits of the service waiting for the answer were made on the copy
      // given up.
      if (name == _primaryName) _primaryPending = false;
      knownVersions.accept(locator, rollback.found);
      await onVersionAccepted?.call(locator, rollback.found);
      _rollbacks.remove(locator);
      final opened = _versioned(
        await opener.open(
          locator,
          keys.credentials,
          outerKey: keys.outerKeyText,
        ),
      );
      _opened[name] = opened;
      if (name == _primaryName) _primary = opened;
      _fetched(name, null);
      _setStatus(name, locator, opened.state, from: opened);
      _rebuildOpened(machine);
      return TomSecretsSaveResult(revision: _revisionOf(opened));
    }
    if (held.offlineReason is TomSecretsRolledBackException) {
      throw TomSecretsSaveException(
        'denied',
        'this device holds no newer copy of $name to write back',
        reason: 'rolled_back',
      );
    }
    final TomSecretsCommitted committed;
    try {
      // On top of the older file as it is: nothing of it is merged.
      committed = await opener.commit(
        locator,
        held.file,
        base: await opener.read(locator),
        credentials: keys.credentials,
        outerKey: keys.outerKeyText,
      );
    } on Object catch (e) {
      final failure = tomSecretsFetchFailureOf(e);
      if (failure == null) rethrow;
      final now = TomSecretsStoreState.offlineFor(failure);
      throw TomSecretsSaveException(
        now.wireName,
        now == TomSecretsStoreState.offline
            ? 'the store cannot be reached'
            : 'the store\'s token was refused',
      );
    }
    _rollbacks.remove(locator);
    final written = committed.opened;
    _opened[name] = written;
    if (name == _primaryName) _primary = written;
    _fetched(name, null);
    _setStatus(name, locator, TomSecretsStoreState.current, from: written);
    _rebuildOpened(machine);
    return TomSecretsSaveResult(revision: _revisionOf(written));
  }

  static String _revisionOf(TomSecretsOpenedVault v) =>
      v.revision ?? (_blobIds[v.stored] ??= tomSecretsBlobId(v.stored));

  // The blob id of a held file, computed once: hashing a vault with large
  // attachments costs most of a second, and a save and its read-back asked
  // for it several times. Held files are never changed in place.
  static final Expando<String> _blobIds = Expando<String>('blobId');

  /// Fetches the stores that are due ([force]: every store, the `reload`)
  /// and reopens those whose file moved, with the keys held (part-service,
  /// Refresh): a file that did not move costs one request and is not
  /// reopened; a fetch that fails for a network reason or a refused token
  /// keeps the copy held (`offline`, `token_expired`, served from the
  /// cache); a file whose key changed goes to `needs_unlock`; a further
  /// vault the primary lists anew, or with new keys, is opened with them,
  /// and one it no longer lists is dropped. The index is rebuilt when
  /// anything was reopened or dropped. Edits of the primary the service
  /// could not write before ([primaryWritePending]) are written first, and
  /// the primary is not fetched while they wait. Nothing is done while
  /// locked, and a lock during the refresh ends it.
  ///
  /// The saves that wait ([keepUnwrittenSaves]) make it fetch every store
  /// and are written at its end; a refresh that must not write (the phone's
  /// in the background) passes [writeUnwritten] false.
  Future<TomSecretsRefreshReport> refresh({
    bool force = false,
    bool writeUnwritten = true,
    bool primaryNow = false,
  }) async {
    if (writeUnwritten && _unwritten.isNotEmpty) force = true;
    final primaryName = _primaryName;
    final primaryKeys = _primaryKeys;
    final machine = _machine;
    if (machine == null ||
        (!_serverMode && (primaryName == null || primaryKeys == null))) {
      return const TomSecretsRefreshReport();
    }
    final epoch = _epoch;
    final before = Map.of(_status);
    final reopened = <String>[];
    var rebuild = false;
    if (!_serverMode && _primaryPending) {
      // The service's own edits the last write could not deliver go first:
      // a fetch now would drop them.
      try {
        await writePrimary();
        reopened.add(primaryName!);
      } on Object {
        // Still not delivered: the held copy stays served.
      }
      if (epoch != _epoch) return const TomSecretsRefreshReport();
    }
    // [primaryNow]: the primary fetched whatever its schedule (requests
    // wait for an approval record, protocol.md 7.5).
    if (!_serverMode &&
        !_primaryPending &&
        _due(primaryName!, force || primaryNow)) {
      final outcome = await _refreshStore(
        primaryName,
        _primary!.locator,
        primaryKeys!.credentials,
        primaryKeys.outerKeyText,
        isPrimary: true,
      );
      if (epoch != _epoch) return const TomSecretsRefreshReport();
      if (outcome == _Outcome.reopened) {
        reopened.add(primaryName);
        rebuild = true;
      }
    }
    final served = _served;
    final listed = _serverMode
        ? {..._serverListed}
        : {
            for (final keys in TomSecretsPrimaryVaults(_primary!.file).list())
              if (served == null || served.contains(keys.name)) keys.name: keys,
          };
    // A vault opened for editing whose listing went or changed is dropped;
    // the app reads it again.
    // Keys that changed while the file did not move keep the copy and the
    // keys held: a rotation in progress, whose re-keyed save takes the new
    // keys. A file that moved is read again by the app.
    for (final name in [..._editOnly.keys]) {
      final now = unserved.where((k) => k.name == name).firstOrNull;
      final old = _editListed[name];
      final copy = _editOnly[name]!;
      var drop = now == null || old == null || old.locator != now.locator;
      if (!drop && !_sameKeys(old, now)) {
        try {
          drop = await opener.revision(now.locator) != _revisionOf(copy);
        } on Object {
          drop = true;
        }
        if (epoch != _epoch) return const TomSecretsRefreshReport();
      }
      if (drop) _dropEditOnly(name);
    }
    for (final name in [..._status.keys]) {
      if (name == primaryName || listed.containsKey(name)) continue;
      _status.remove(name);
      _next.remove(name);
      _keys.remove(name);
      _held.remove(name)?.dispose();
      if (_opened.remove(name) != null) rebuild = true;
    }
    for (final keys in listed.values) {
      final name = keys.name;
      final old = _keys[name];
      final changed = old == null || !_sameKeys(old, keys);
      if (!changed &&
          (_status[name]?.state == TomSecretsStoreState.needsUnlock ||
              !_due(name, force))) {
        continue;
      }
      _keys[name] = keys;
      final heldBefore = _held[name];
      final wasOpen = _opened.containsKey(name);
      var use = changed ? null : heldBefore;
      TomSecretsHeldKeys? fresh;
      use ??= fresh = TomSecretsHeldKeys.fromVaultKeys(keys);
      var outcome = await _refreshStore(
        name,
        keys.locator,
        use.credentials,
        use.outerKeyText,
        reopen: changed,
      );
      if (epoch != _epoch) {
        fresh?.dispose();
        return const TomSecretsRefreshReport();
      }
      if (fresh != null &&
          wasOpen &&
          heldBefore != null &&
          old?.locator == keys.locator &&
          _status[name]?.state == TomSecretsStoreState.needsUnlock) {
        // A rotation in progress (part-key-rotation): the primary lists the
        // new keys, the re-keyed file is still to be saved. While the keys
        // held still open the file it stays served with them; the re-keyed
        // save makes the listed keys the store's.
        final kept = await _refreshStore(
          name,
          keys.locator,
          heldBefore.credentials,
          heldBefore.outerKeyText,
          reopen: true,
        );
        if (epoch != _epoch) {
          fresh.dispose();
          return const TomSecretsRefreshReport();
        }
        if (_opened.containsKey(name)) {
          fresh.dispose();
          fresh = null;
          outcome = kept;
        }
      }
      if (fresh != null) {
        if (_opened.containsKey(name)) {
          // The listed keys are the vault's now, also for a copy held
          // while offline.
          _held.remove(name)?.dispose();
          _held[name] = fresh;
          _restatusSlots(name);
        } else {
          fresh.dispose();
        }
      }
      if (outcome != _Outcome.unchanged) rebuild = true;
      if (outcome == _Outcome.reopened) reopened.add(name);
    }
    if (rebuild) _rebuildOpened(machine);
    final waiting = _unwritten.keys.toSet();
    final written = writeUnwritten && waiting.isNotEmpty
        ? await _writeUnwritten()
        : const <String>[];
    if (epoch != _epoch) return const TomSecretsRefreshReport();
    return TomSecretsRefreshReport(
      states: [
        for (final status in _status.values)
          if (before[status.name]?.state != status.state ||
              before[status.name]?.wireSource != status.wireSource ||
              waiting.contains(status.name))
            _withUnwritten(status),
      ],
      reopened: [
        ...reopened,
        for (final name in written)
          if (!reopened.contains(name)) name,
      ],
    );
  }

  /// **[C]** Whether the `.tsmx` file of [opened] is written under a newer
  /// repository key than [keys] hold: its first slot (writers put the
  /// newest key first) is for a key this device does not hold, because
  /// another device switched a guided rotation of its repository key and
  /// this one has only the old key. The old key's slot left after the
  /// finish is no such case: the device holding the new key writes the file
  /// again without it.
  static bool _slotsMissing(
    TomSecretsOpenedVault opened,
    TomSecretsHeldKeys keys,
  ) {
    if (!opened.locator.endsWith(tomSecretsOuterSuffix)) return false;
    final List<String> slots;
    try {
      // A format-2 file is opened by this device's slot: no
      // repository key of its slots is held.
      if (tomSecretsOuterFormatOf(opened.stored) != tomSecretsOuterVersion) {
        return false;
      }
      slots = tomSecretsOuterKeyIds(opened.stored);
    } on Object {
      return false;
    }
    return slots.isNotEmpty && !keys.outerKeyIds.contains(slots.first);
  }

  /// The status of [name] again, its `keyChanged` from the keys held now
  /// (the refresh took up new keys after it reopened the file).
  void _restatusSlots(String name) {
    final status = _status[name];
    final opened = _opened[name];
    if (status == null || opened == null) return;
    final keyChanged =
        opened.offlineReason is TomSecretsKeyChangedException ||
        _slotsMissingFor(name, opened);
    if (keyChanged == status.keyChanged) return;
    _status[name] = TomSecretsStoreStatus(
      name: status.name,
      state: status.state,
      locator: status.locator,
      source: status.source,
      fetchedAt: status.fetchedAt,
      revision: status.revision,
      notPushed: status.notPushed,
      rewrittenHead: status.rewrittenHead,
      keyChanged: keyChanged,
    );
  }

  bool _slotsMissingFor(String name, TomSecretsOpenedVault opened) {
    final keys = name == _primaryName ? _primaryKeys : _held[name];
    return keys != null && _slotsMissing(opened, keys);
  }

  static bool _sameKeys(TomSecretsVaultKeys a, TomSecretsVaultKeys b) =>
      a.locator == b.locator &&
      a.password == b.password &&
      a.outerKey == b.outerKey &&
      a.previousOuterKey == b.previousOuterKey &&
      _sameBytes(a.keyFile, b.keyFile);

  static bool _sameBytes(Uint8List? a, Uint8List? b) {
    if (a == null || b == null) return a == b;
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }

  void _setStatus(
    String name,
    String locator,
    TomSecretsStoreState state, {
    TomSecretsOpenedVault? from,
    String? source,
    bool keyChanged = false,
    String? reason,
  }) => _status[name] = TomSecretsStoreStatus(
    name: name,
    state: state,
    locator: locator,
    source: source ?? from?.source,
    fetchedAt: from?.fetchedAt,
    revision: from == null ? null : _revisionOf(from),
    rewrittenHead: _rewritten[name],
    keyChanged:
        keyChanged || from?.offlineReason is TomSecretsKeyChangedException,
    reason: reason,
    rollback: state == TomSecretsStoreState.rolledBack
        ? _rollbacks[locator]
        : null,
  );

  /// The `reason` of a store that waits for its remote after [failure]: the
  /// wire name of the state it would be served in (`offline`,
  /// `token_expired`).
  static String _waitingReason(Object failure) =>
      TomSecretsStoreState.offlineFor(failure).wireName;

  /// Fetches store [name] at [locator] and reopens it when its file moved
  /// ([reopen]: always, its keys changed).
  Future<_Outcome> _refreshStore(
    String name,
    String locator,
    Credentials credentials,
    String? outerKey, {
    bool reopen = false,
    bool isPrimary = false,
  }) async {
    final held = _opened[name];
    // A rewritten branch waits for the user's answer: a reopen would take
    // the remote without asking.
    if (_rewritten.containsKey(name)) return _Outcome.unchanged;
    try {
      if (!reopen &&
          held != null &&
          _status[name]?.state == TomSecretsStoreState.current &&
          await opener.revision(locator) == _revisionOf(held)) {
        _fetched(name, null);
        return _Outcome.unchanged;
      }
      final opened = _versioned(
        await opener.open(locator, credentials, outerKey: outerKey),
      );
      final keyChanged = opened.offlineReason is TomSecretsKeyChangedException;
      if (keyChanged && isPrimary) {
        final taken = await _openPrimaryWithNext(name, locator);
        if (taken != null) return taken;
      }
      _fetched(name, keyChanged ? null : opened.offlineReason);
      if (opened.offlineReason != null &&
          held != null &&
          opened.source != 'mirror') {
        // The copy held is at least as new as the cached one. (A `tsm:`
        // vault's mirror is served only when newer than the head this
        // device verified, protocol.md 6.17.)
        _setStatus(
          name,
          locator,
          opened.state,
          from: held,
          source: 'cache',
          keyChanged: keyChanged,
        );
        return _Outcome.unchanged;
      }
      if (!reopen && held != null && _revisionOf(held) == _revisionOf(opened)) {
        _setStatus(
          name,
          locator,
          opened.state,
          from: opened,
          keyChanged: _slotsMissingFor(name, opened),
        );
        return _Outcome.unchanged;
      }
      _opened[name] = opened;
      if (isPrimary) _primary = opened;
      _setStatus(
        name,
        locator,
        opened.state,
        from: opened,
        keyChanged: _slotsMissingFor(name, opened),
      );
      return _Outcome.reopened;
    } on Object catch (e) {
      final keyChanged =
          e is KdbxInvalidKeyException || e is TomKeyRequiredException;
      if (keyChanged && isPrimary) {
        final taken = await _openPrimaryWithNext(name, locator);
        if (taken != null) return taken;
      }
      if (keyChanged) {
        _fetched(name, null);
      } else {
        _fetched(name, e);
      }
      final fetchFailed = !keyChanged && tomSecretsIsFetchFailure(e);
      if (held != null && keyChanged && !isPrimary) {
        // Another device re-keyed it (part-key-rotation): the copy held,
        // under the old key, is served read-only until the new key is
        // listed in the primary.
        _setStatus(
          name,
          locator,
          TomSecretsStoreState.needsUnlock,
          from: held,
          source: 'cache',
          keyChanged: true,
        );
        return _Outcome.unchanged;
      }
      if (held != null && (fetchFailed || isPrimary)) {
        // The primary is never dropped while unlocked: its held copy is
        // served until the next unlock.
        _setStatus(
          name,
          locator,
          keyChanged
              ? TomSecretsStoreState.needsUnlock
              : fetchFailed
              ? TomSecretsStoreState.offlineFor(e)
              : TomSecretsStoreState.unavailable,
          from: held,
          source: fetchFailed && held.source != 'file' ? 'cache' : null,
        );
        return _Outcome.unchanged;
      }
      _setStatus(
        name,
        locator,
        keyChanged
            ? TomSecretsStoreState.needsUnlock
            : TomSecretsStoreState.unavailable,
        reason: fetchFailed ? _waitingReason(e) : null,
      );
      return _opened.remove(name) == null
          ? _Outcome.unchanged
          : _Outcome.dropped;
    }
  }

  /// **[C]** Opens the primary [name] at [locator] with its next keys
  /// ([primaryNextKeys]) after it no longer opened with the keys held:
  /// another device switched a guided rotation of them. On success the set
  /// holds the next keys ([onPrimaryKeysChanged]) and answers `reopened`;
  /// null when there are none, or they do not open it either.
  Future<_Outcome?> _openPrimaryWithNext(String name, String locator) async {
    final next = primaryNextKeys;
    if (next == null) return null;
    final keys = primaryKeysWith(next);
    if (keys == null) return null;
    try {
      final opened = _versioned(
        await opener.open(
          locator,
          keys.credentials,
          outerKey: keys.outerKeyText,
        ),
      );
      if (opened.offlineReason != null) {
        keys.dispose();
        return null;
      }
      _primaryKeys?.dispose();
      _primaryKeys = keys;
      _opened[name] = opened;
      _primary = opened;
      _fetched(name, null);
      _setStatus(name, locator, opened.state, from: opened);
      await onPrimaryKeysChanged?.call(keys);
      return _Outcome.reopened;
    } on Object {
      keys.dispose();
      return null;
    }
  }

  void _rebuild(List<TomSecretsStore> stores, TomSecretsMachine machine) {
    _machine = machine;
    final config = _serverMode
        ? _serverConfig ?? TomSecretsConfig.builtIn()
        : TomSecretsMetadata.read(_primary!.file).config ??
              TomSecretsConfig.builtIn();
    _resolver = TomSecretsResolver(
      // What clients reach: the primary only when it is served.
      stores: [
        for (final store in stores)
          if ((_servePrimary || store.name != _primaryName) &&
              _servedKinds.contains(store.metadata.kind) &&
              (_serveDevelopment ||
                  store.metadata.kind != TomSecretsVaultKind.development ||
                  (_served?.contains(store.name) ?? false)))
            store,
      ],
      config: config,
      machine: machine,
    );
  }

  /// Whether [credentials] open the primary: the copy held while unlocked,
  /// else the primary at [locator] read again.
  Future<bool> checkPrimary(
    String locator,
    Credentials credentials, {
    String? outerKey,
  }) async {
    try {
      final primary = _primary;
      if (primary != null) {
        final codec = primary.locator.endsWith(tomSecretsOuterSuffix);
        if (!codec) {
          await tomSecretsReadVault(primary.stored, credentials);
          return true;
        }
      }
      await opener.open(locator, credentials, outerKey: outerKey);
      return true;
    } on KdbxInvalidKeyException {
      return false;
    }
  }

  void _disposeHeld() {
    _ownWrites.clear();
    for (final name in [..._editOnly.keys, ..._editHeld.keys]) {
      _dropEditOnly(name);
    }
    for (final keys in _held.values) {
      keys.dispose();
    }
    _held.clear();
  }

  /// Drops every opened file, the index and the keys (zeroing the held
  /// ones).
  void lock() {
    _epoch++;
    opener.drop();
    _primaryPending = false;
    _unwritten.clear();
    _next.clear();
    _served = null;
    _servePrimary = true;
    _serveDevelopment = true;
    _primary = null;
    _primaryName = null;
    _primaryKeys?.dispose();
    _primaryKeys = null;
    _serverMode = false;
    _serverRoot = null;
    _serverListed = const {};
    _serverConfig = null;
    _opened.clear();
    _status.clear();
    _keys.clear();
    _rewritten.clear();
    _disposeHeld();
    _machine = null;
    _resolver = null;
  }
}

/// A locator in the folder of the primary vault, from the locator of a
/// server's key file in it (`<folder>/hosts/<host>.tsmx`, protocol.md 6.11):
/// what the files beside the primary (the waiting requests) are written
/// beside. Throws [ArgumentError] for a locator not in a `hosts/` folder.
String tomSecretsServerRootLocator(String keyFileLocator) {
  final marker = '/$tomSecretsHostKeysFolder/';
  final at = keyFileLocator.lastIndexOf(marker);
  if (at < 0) {
    throw ArgumentError.value(
      keyFileLocator,
      'keyFileLocator',
      'not in a $tomSecretsHostKeysFolder/ folder',
    );
  }
  // A file name in that folder: only its folder is used.
  return '${keyFileLocator.substring(0, at)}/primary';
}

/// **[C]** [name] checked as a path beside a vault: a file name, or
/// segments below the vault's folder joined by `/` (`inbox/<id>/<file>`);
/// an empty segment, `.`, `..` or a backslash is refused.
String tomSecretsBesidePath(String name) {
  final segments = name.split('/');
  if (name.contains(r'\') ||
      segments.any((s) => s.isEmpty || s == '.' || s == '..')) {
    throw ArgumentError.value(name, 'name', 'not a path beside the vault');
  }
  return name;
}

/// A save the remote has not taken yet: the file, the revision it was made
/// on and that revision's file (the merge base when the store moved
/// meanwhile).
final class _Unwritten {
  _Unwritten(this.stored, this.base, this.baseStored);

  final Uint8List stored;
  final String? base;
  final Uint8List baseStored;
}

/// The stores held: every store put in it as current records its version
/// ([TomSecretsVaultSet.knownVersions]).
final class _SeenMap extends MapBase<String, TomSecretsOpenedVault> {
  _SeenMap(this._seen);

  final void Function(TomSecretsOpenedVault) _seen;
  final Map<String, TomSecretsOpenedVault> _map = {};

  @override
  TomSecretsOpenedVault? operator [](Object? key) => _map[key];

  @override
  void operator []=(String key, TomSecretsOpenedVault value) {
    _map[key] = value;
    _seen(value);
  }

  @override
  void clear() => _map.clear();

  @override
  Iterable<String> get keys => _map.keys;

  @override
  TomSecretsOpenedVault? remove(Object? key) => _map.remove(key);
}
