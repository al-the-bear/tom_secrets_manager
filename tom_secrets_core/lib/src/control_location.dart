// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A server's control location (protocol.md 6.14): the folder that holds
/// its key file, waiting requests and audit batches, laid out as its owner
/// chose, and the approvers' GitHub tokens for a control repository that
/// holds no vault, kept in the primary.
library;

import 'package:tom_kdbx_store/tom_kdbx_store.dart';

import 'host_keys.dart' show tomSecretsHostKeysFolder, tomSecretsHostKeysPath;
import 'locator.dart';
import 'primary.dart' show tomSecretsProductGroup;

/// How a server's vaults and control files are laid out (protocol.md
/// 6.14), the safest first; [besidePrimary] is no longer offered for a new
/// server.
enum TomSecretsServerLayout {
  /// L1: one repository per server, its control files in it.
  perServer('per_server', 'L1'),

  /// L2: one repository per server type, every instance's control files in
  /// it.
  perType('per_type', 'L2'),

  /// L3: vault repositories per server or type, one control repository
  /// shared by all servers or one per type.
  separateControl('separate_control', 'L3'),

  /// L4: one repository for every server's vaults and control files, never
  /// the primary's.
  allServers('all_servers', 'L4'),

  /// L0: the control files beside the primary vault.
  besidePrimary('beside_primary', 'L0');

  const TomSecretsServerLayout(this.wireName, this.label);

  /// The name on the wire and in the device record.
  final String wireName;

  /// The short name the guides use (`L1` …).
  final String label;

  /// The layout written as [text], or null.
  static TomSecretsServerLayout? of(String? text) =>
      values.where((v) => v.wireName == text).firstOrNull;

  /// The layouts offered for a server, in the order they are offered.
  static const offered = [perServer, perType, separateControl, allServers];
}

/// [control] checked as a control location:
/// `github:<owner>/<repository>[@<branch>][/<path>]` or
/// `file:<absolute folder>`, without a trailing `/`. Answers it as written. Throws [TomSecretsLocatorException].
String tomSecretsCheckControlLocation(String control) {
  final trimmed = control.trim();
  if (trimmed.endsWith('/') || trimmed != control) {
    throw TomSecretsLocatorException(
      'a control location is a folder without a trailing /: $control',
    );
  }
  if (!trimmed.startsWith('github:') && !trimmed.startsWith('file:')) {
    throw TomSecretsLocatorException(
      'a control location is github:<owner>/<repository>[/<path>] or '
      'file:<folder>',
    );
  }
  if (trimmed.startsWith('github:') &&
      !RegExp(
        r'^github:[A-Za-z0-9-]+/[A-Za-z0-9._-]+(?:@[^/]+)?(?:/.+)?$',
      ).hasMatch(trimmed)) {
    throw TomSecretsLocatorException(
      'a control location on GitHub is '
      'github:<owner>/<repository>[@<branch>][/<path>]',
    );
  }
  // A key file in it must be a locator a server reads.
  TomSecretsVaultLocator.parse('$trimmed/$tomSecretsHostKeysFolder/x.tsmx');
  return trimmed;
}

/// The locator of [host]'s key file in the control location [control]:
/// `<control>/hosts/<host>.tsmx`.
String tomSecretsControlKeyFileLocator(String control, String host) =>
    '${tomSecretsCheckControlLocation(control)}/'
    '${tomSecretsHostKeysPath(host)}';

/// The control location a key file at [keyFileLocator] is in (the folder
/// above its `hosts/` folder). Throws [ArgumentError] for a locator not in
/// a `hosts/` folder.
String tomSecretsControlOfKeyFile(String keyFileLocator) {
  final marker = '/$tomSecretsHostKeysFolder/';
  final at = keyFileLocator.lastIndexOf(marker);
  if (at < 0) {
    throw ArgumentError.value(
      keyFileLocator,
      'keyFileLocator',
      'not in a $tomSecretsHostKeysFolder/ folder',
    );
  }
  return keyFileLocator.substring(0, at);
}

/// The folder a vault at [locator] is in, as a control location: what L0's
/// control location is for a primary at [locator].
String tomSecretsFolderOf(String locator) {
  final at = locator.lastIndexOf('/');
  if (at <= 0) throw ArgumentError.value(locator, 'locator', 'no folder');
  return locator.substring(0, at);
}

/// The repository of [control] (`owner/repository`) when it is on GitHub,
/// else null.
String? tomSecretsControlRepository(String control) {
  final at = TomSecretsVaultLocator.parse(
    tomSecretsControlKeyFileLocator(control, 'x'),
  );
  return at is TomSecretsGitHubLocator ? at.repositorySlug : null;
}

/// The group below the product group the approvers' tokens for control
/// repositories go to.
const String tomSecretsControlRepositoriesGroup = 'control-repositories';

const _expires = KdbxKey('tsm.expires');

/// An approver's GitHub token for a control repository (protocol.md 6.14):
/// [repository] (`owner/repository`), [token], [expires].
typedef TomSecretsControlToken = ({
  String repository,
  String token,
  DateTime? expires,
});

/// The approvers' GitHub tokens for control repositories that hold no
/// vault, kept in the primary vault [file] as the vault list keeps a vault
/// repository's: one entry per repository in `.tom-secrets/
/// control-repositories`, the token its password.
final class TomSecretsControlRepositories {
  /// The tokens of [file].
  TomSecretsControlRepositories(this.file);

  /// The primary vault.
  final KdbxFile file;

  KdbxGroup? _group({bool create = false}) {
    final root = file.body.rootGroup;
    var product = root.groups
        .where((g) => g.name.get() == tomSecretsProductGroup)
        .firstOrNull;
    if (product == null) {
      if (!create) return null;
      product = file.createGroup(parent: root, name: tomSecretsProductGroup);
    }
    final group = product.groups
        .where((g) => g.name.get() == tomSecretsControlRepositoriesGroup)
        .firstOrNull;
    if (group != null || !create) return group;
    return file.createGroup(
      parent: product,
      name: tomSecretsControlRepositoriesGroup,
    );
  }

  /// Every token, by repository.
  List<TomSecretsControlToken> list() => [
    for (final e in _group()?.entries ?? const <KdbxEntry>[])
      if (e.label case final repository? when repository.isNotEmpty)
        if (e.getString(KdbxKeyCommon.PASSWORD)?.getText() case final token?
            when token.isNotEmpty)
          (
            repository: repository,
            token: token,
            expires: DateTime.tryParse(
              e.getString(_expires)?.getText() ?? '',
            )?.toUtc(),
          ),
  ];

  /// The token for [repository] (`owner/repository`), or null.
  TomSecretsControlToken? of(String repository) =>
      list().where((t) => t.repository == repository).firstOrNull;

  /// Keeps [token] (expiring at [expires]) for [repository]; an empty
  /// [token] removes it. Whether anything changed.
  bool put(String repository, String token, {DateTime? expires}) {
    final had = of(repository);
    if (token.isEmpty) return remove(repository);
    if (had != null &&
        had.token == token &&
        had.expires?.toUtc() == expires?.toUtc()) {
      return false;
    }
    final group = _group(create: true)!;
    var entry = group.entries.where((e) => e.label == repository).firstOrNull;
    if (entry == null) {
      entry = KdbxEntry.create(file, group);
      group.addEntry(entry);
      entry.label = repository;
    }
    final target = entry;
    target.modify(() {
      target.setString(
        KdbxKeyCommon.PASSWORD,
        ProtectedValue.fromString(token),
      );
      target.setString(
        _expires,
        expires == null ? null : PlainValue(expires.toUtc().toIso8601String()),
      );
    });
    return true;
  }

  /// Removes the token for [repository]; whether there was one.
  bool remove(String repository) {
    final group = _group();
    if (group == null) return false;
    final same = [
      for (final e in group.entries)
        if (e.label == repository) e,
    ];
    for (final e in same) {
      file.deletePermanently(e);
    }
    return same.isNotEmpty;
  }
}
