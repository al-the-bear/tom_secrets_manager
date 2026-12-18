// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Vault locators (part-stores): `file:<absolute path>`,
/// `github:<owner>/<repo>[@<branch>]/<path>`, **[D]**
/// `tsm:https://<host>[:<port>]/<client>/<realm>/<vault-path>` (a vault on
/// a tsm server, protocol.md 6.16; through a server's tunnel
/// `tsm:tunnel+https://<relay>/<server>/<client>/<realm>/<vault-path>`),
/// and `git:<https url>[@<branch>]/<path>` (recognised, not advertised in
/// phase A).
library;

import 'dart:convert';

import 'package:crypto/crypto.dart' as crypto;

/// A locator that cannot be read.
final class TomSecretsLocatorException implements Exception {
  /// A locator problem described by [message].
  TomSecretsLocatorException(this.message);

  /// What is wrong.
  final String message;

  @override
  String toString() => 'TomSecretsLocatorException: $message';
}

/// Where a vault is.
sealed class TomSecretsVaultLocator {
  const TomSecretsVaultLocator();

  /// Reads [text].
  factory TomSecretsVaultLocator.parse(String text) {
    if (text.startsWith('file:')) {
      final path = text.substring(5);
      final absolute =
          path.startsWith('/') || RegExp(r'^[A-Za-z]:[\\/]').hasMatch(path);
      if (!absolute) {
        throw TomSecretsLocatorException(
          'a file: locator needs an absolute path',
        );
      }
      return TomSecretsFileLocator(path);
    }
    if (text.startsWith('github:')) {
      final match = RegExp(
        r'^github:([A-Za-z0-9-]+)/([A-Za-z0-9._-]+)(?:@([^/]+))?/(.+)$',
      ).firstMatch(text);
      if (match == null) {
        throw TomSecretsLocatorException(
          'a github: locator is github:<owner>/<repo>[@<branch>]/<path>',
        );
      }
      final path = match[4]!;
      if (path.split('/').any((s) => s.isEmpty || s == '.' || s == '..')) {
        throw TomSecretsLocatorException(
          'the path of $text is not a file path',
        );
      }
      return TomSecretsGitHubLocator(
        owner: match[1]!,
        repository: match[2]!,
        branch: match[3],
        path: path,
      );
    }
    if (text.startsWith('tsm:')) return TomSecretsTsmLocator.parse(text);
    if (text.startsWith('git:https://')) return TomSecretsGitLocator(text);
    throw TomSecretsLocatorException('not a vault locator: $text');
  }

  /// The locator as written.
  String get text;

  /// The vault file's name (`fleet.kdbx`).
  String get fileName;

  /// The vault's identity: the locator without a branch, so a key kept for
  /// the vault holds whichever branch is read.
  String get vaultIdentity => text;

  /// The identity of the repository the vault is in: its GitHub
  /// repository, or for a `file:` vault its folder. The outer layer's
  /// repository key belongs to it (part-stores, BP-18).
  String get repositoryIdentity;

  /// The device keychain's handle of the vault's key file (part-stores: on a
  /// device the key file is kept in the keychain).
  String get keyFileHandle => tomSecretsKeyFileHandle(this);

  /// The device keychain's handle of the repository key of the vault's
  /// repository.
  String get repositoryKeyHandle => tomSecretsRepositoryKeyHandle(this);

  @override
  String toString() => text;
}

/// A KDBX file on this device.
final class TomSecretsFileLocator extends TomSecretsVaultLocator {
  /// The file at [path].
  const TomSecretsFileLocator(this.path);

  /// The absolute path.
  final String path;

  @override
  String get text => 'file:$path';

  @override
  String get fileName => path.split(RegExp(r'[/\\]')).last;

  @override
  String get repositoryIdentity =>
      'file:${path.substring(0, path.length - fileName.length)}';
}

/// A KDBX file in a private GitHub repository, read and written through the
/// REST API (DP-81).
final class TomSecretsGitHubLocator extends TomSecretsVaultLocator {
  /// The file [path] in [owner]/[repository] on [branch] (null: the default
  /// branch).
  const TomSecretsGitHubLocator({
    required this.owner,
    required this.repository,
    required this.path,
    this.branch,
  });

  /// The repository's owner.
  final String owner;

  /// The repository's name.
  final String repository;

  /// The branch, or null for the default branch.
  final String? branch;

  /// The file's path in the repository.
  final String path;

  @override
  String get text =>
      'github:$owner/$repository${branch == null ? '' : '@$branch'}/$path';

  @override
  String get fileName => path.split('/').last;

  @override
  String get vaultIdentity => 'github:$owner/$repository/$path';

  @override
  String get repositoryIdentity => 'github:$owner/$repository';

  /// `owner/repository`.
  String get repositorySlug => '$owner/$repository';

  /// The handle of the repository's GitHub token in the device keychain
  /// (`TomSecretStore`): one token per repository (part-stores).
  String get tokenHandle => tomSecretsGitHubTokenHandle(owner, repository);

  /// The keychain handle of the expiry recorded with that token.
  String get tokenExpiryHandle =>
      tomSecretsGitHubTokenExpiryHandle(owner, repository);
}

/// **[D]** A vault on a tsm server (protocol.md 6.16, 6.17): its blobs and
/// write records kept by the server, read and written through the store
/// API by a device listed for it.
final class TomSecretsTsmLocator extends TomSecretsVaultLocator {
  /// The vault [path] of [client]'s realm [realm] on the server at
  /// [address] (its origin); through a tunnel ([tunnel]) [address] is the
  /// relay and [server] the server's id; behind a third-party tunnel
  /// ([e2e]) [address] is the server's public address, reached end to end
  /// through `/v1/e2e` there.
  const TomSecretsTsmLocator({
    required this.address,
    required this.client,
    required this.realm,
    required this.path,
    this.tunnel = false,
    this.e2e = false,
    this.server,
  });

  /// Reads `tsm:https://<host>[:<port>]/<client>/<realm>/<vault-path>`,
  /// `tsm:tunnel+https://<relay>/<server>/<client>/<realm>/<vault-path>` or
  /// `tsm:e2e+https://<host>[:<port>]/<client>/<realm>/<vault-path>`.
  /// A `tsm:` id without a path names a relay server (9.8), not a vault;
  /// any other path is refused.
  factory TomSecretsTsmLocator.parse(String text) {
    final tunnel = text.startsWith('tsm:tunnel+https://');
    final e2e =
        text.startsWith('tsm:e2e+https://') ||
        text.startsWith('tsm:e2e+http://');
    if (!text.startsWith('tsm:https://') &&
        !text.startsWith('tsm:http://') &&
        !tunnel &&
        !e2e) {
      throw TomSecretsLocatorException(
        'a tsm: locator is tsm:https://<host>[:<port>]/<client>/<realm>/'
        '<vault-path>, not $text',
      );
    }
    final rest = text.substring(
      tunnel
          ? 'tsm:tunnel+'.length
          : e2e
          ? 'tsm:e2e+'.length
          : 4,
    );
    final uri = Uri.tryParse(rest);
    if (uri == null || uri.host.isEmpty || uri.hasQuery || uri.hasFragment) {
      throw TomSecretsLocatorException('$text names no server address');
    }
    if (uri.scheme == 'http' &&
        !const {'127.0.0.1', 'localhost', '::1', '[::1]'}.contains(uri.host)) {
      throw TomSecretsLocatorException(
        '$text: a tsm server is reached over https (http only on the '
        'loopback address)',
      );
    }
    final segments = uri.path.split('/').where((s) => s.isNotEmpty).toList();
    final prefix = tunnel ? 1 : 0;
    if (segments.length <= prefix) {
      throw TomSecretsLocatorException(
        '$text names a relay server, not a vault: a vault is '
        'tsm:https://<host>/<client>/<realm>/<vault-path>',
      );
    }
    if (segments.length < prefix + 3) {
      throw TomSecretsLocatorException(
        '$text: a tsm: vault is <server>/<client>/<realm>/<vault-path>',
      );
    }
    final id = RegExp(r'^[a-z0-9][a-z0-9-]{2,31}$');
    final client = segments[prefix];
    final realm = segments[prefix + 1];
    if (!id.hasMatch(client) || !id.hasMatch(realm)) {
      throw TomSecretsLocatorException(
        '$text: the client and realm are ids of 3 to 32 lower-case letters, '
        'digits and hyphens',
      );
    }
    final path = segments.sublist(prefix + 2).join('/');
    if (!tomSecretsIsTsmVaultPath(path)) {
      throw TomSecretsLocatorException('$text: $path is no vault path');
    }
    if (tunnel && !RegExp(r'^[0-9a-f]{64}$').hasMatch(segments[0])) {
      throw TomSecretsLocatorException(
        '$text: through a tunnel the first segment is the server\'s id',
      );
    }
    return TomSecretsTsmLocator(
      address: Uri(
        scheme: uri.scheme,
        host: uri.host.toLowerCase(),
        port:
            uri.hasPort &&
                !(uri.scheme == 'https' && uri.port == 443) &&
                !(uri.scheme == 'http' && uri.port == 80)
            ? uri.port
            : null,
      ),
      client: client,
      realm: realm,
      path: path,
      tunnel: tunnel,
      e2e: e2e,
      server: tunnel ? segments[0] : null,
    );
  }

  /// The server's origin (`https://<host>[:<port>]`), or through a tunnel
  /// the relay's.
  final Uri address;

  /// Whether the server is reached through its tunnel at [address].
  final bool tunnel;

  /// Whether the server is behind a third-party tunnel at [address] and
  /// reached end to end through `/v1/e2e` there (R4).
  final bool e2e;

  /// Through a tunnel, the server's id (its identity key's fingerprint).
  final String? server;

  /// The client's id.
  final String client;

  /// The realm's id.
  final String realm;

  /// The vault's path in the realm (`primary.kdbx`, `team/web.kdbx.tsmx`).
  final String path;

  /// The server's address as the store and the pins name it: the origin,
  /// `tunnel+https://<relay>/<server>`, or `e2e+https://<host>`.
  String get serverAddress {
    final origin = address.toString().replaceFirst(RegExp(r'/$'), '');
    return tunnel
        ? 'tunnel+$origin/$server'
        : e2e
        ? 'e2e+$origin'
        : origin;
  }

  @override
  String get text => 'tsm:$serverAddress/$client/$realm/$path';

  @override
  String get fileName => path.split('/').last;

  @override
  String get repositoryIdentity => 'tsm:$serverAddress/$client/$realm';

  /// The same vault at another [path] of the realm.
  TomSecretsTsmLocator withPath(String path) => TomSecretsTsmLocator(
    address: address,
    client: client,
    realm: realm,
    path: path,
    tunnel: tunnel,
    e2e: e2e,
    server: server,
  );
}

/// **[D]** Whether [path] is a vault path of a tsm server's realm
/// (protocol.md 6.16): segments of `[A-Za-z0-9._-]`, none `.` or `..`, at
/// most 255 bytes in all.
bool tomSecretsIsTsmVaultPath(String path) =>
    path.isNotEmpty &&
    utf8.encode(path).length <= 255 &&
    path
        .split('/')
        .every(
          (s) =>
              s.isNotEmpty &&
              s != '.' &&
              s != '..' &&
              RegExp(r'^[A-Za-z0-9._-]+$').hasMatch(s),
        );

/// The device keychain's handle of the GitHub token for [owner]/[repository].
String tomSecretsGitHubTokenHandle(String owner, String repository) =>
    'tsm.github-token.$owner:$repository';

/// **[C]** The device keychain's handle of [device]'s slot secret
/// (base64): it opens the format-2 primary before the device settings
/// container (which may need the primary) is read.
String tomSecretsSlotKeyHandle(String device) => 'tsm.slot-key.$device';

/// The device keychain's handle of the expiry (ISO 8601) recorded with the
/// GitHub token for [owner]/[repository] when it was entered.
String tomSecretsGitHubTokenExpiryHandle(String owner, String repository) =>
    'tsm.github-token-expiry.$owner:$repository';

/// The device keychain's handle of the key file of the vault at [locator]:
/// `tsm.key-file.<id>`, the id the first 16 hex digits of SHA-256 over the
/// vault's identity (an OS keychain refuses `/` in an item's name).
String tomSecretsKeyFileHandle(TomSecretsVaultLocator locator) =>
    'tsm.key-file.${_handleId(locator.vaultIdentity)}';

/// The device keychain's handle of the repository key (base64) of the
/// repository the vault at [locator] is in: `tsm.repository-key.<id>`, the
/// id as for [tomSecretsKeyFileHandle] over the repository's identity.
String tomSecretsRepositoryKeyHandle(TomSecretsVaultLocator locator) =>
    'tsm.repository-key.${_handleId(locator.repositoryIdentity)}';

String _handleId(String identity) =>
    crypto.sha256.convert(utf8.encode(identity)).toString().substring(0, 16);

/// A KDBX file on another git server over smart HTTP; recognised, not
/// advertised in phase A.
final class TomSecretsGitLocator extends TomSecretsVaultLocator {
  /// The locator [text].
  const TomSecretsGitLocator(this.text);

  @override
  final String text;

  @override
  String get fileName => text.split('/').last;

  @override
  String get repositoryIdentity =>
      text.substring(0, text.length - fileName.length - 1);
}
