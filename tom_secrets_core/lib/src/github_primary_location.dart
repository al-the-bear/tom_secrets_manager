// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A primary's place in a GitHub repository before anything is set up there
/// (part-mobile, Setting up by hand; part-app, First run): what the place
/// holds as a token sees it, and a new primary written into it when it is
/// free. The desktop's First run and a phone set up without a desktop share
/// it, and with it the problems they report (`TomSecretsFirstRunProblem`).
library;

import 'dart:io' show SocketException;
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:tom_core_storage/github.dart';
import 'package:tom_core_storage/tom_core_storage.dart';
import 'package:tom_github_api/tom_github_api.dart';
import 'package:tom_kdbx_store/tom_kdbx_store.dart';

import 'realm_uid.dart';
import 'device_records.dart';
import 'first_run.dart';
import 'locator.dart';
import 'new_vault.dart';
import 'outer.dart';
import 'vault_sync.dart';

/// What a primary's place in a repository holds.
enum TomSecretsGitHubLocationState {
  /// The repository is reachable with the token and no file is there: a new
  /// primary can be created.
  free,

  /// A vault is there (a KDBX file, or an outer-encrypted `.tsmx` one).
  vault,

  /// A file is there that is not a vault.
  notAVault,
}

/// The [error] a GitHub write or read of [slug] (`owner/name`) failed with,
/// as the [TomSecretsFirstRunException] the user is told; any other error is
/// thrown again with [stack].
Never tomSecretsThrowGitHubFirstRunProblem(
  Object error,
  StackTrace stack,
  String slug,
) {
  if (error is TomSecretsFirstRunException) throw error;
  if (error is TomTokenRejectedException ||
      error is TomTokenRequiredException ||
      error is GitHubAuthException) {
    throw TomSecretsFirstRunException(
      TomSecretsFirstRunProblem.tokenRefused,
      'GitHub refused the token for $slug: it may be mistyped, expired or '
      'revoked, or not granted this repository.',
    );
  }
  if (error is GitHubException && error.statusCode == 409) {
    throw TomSecretsFirstRunException(
      TomSecretsFirstRunProblem.repositoryEmpty,
      '$slug has no commit yet: create it with a README, then try again.',
    );
  }
  if (error is GitHubNotFoundException) {
    throw TomSecretsFirstRunException(
      TomSecretsFirstRunProblem.repositoryNotFound,
      'GitHub knows no repository $slug (or branch) the token can see: check '
      'the name, and that the token is granted this repository.',
    );
  }
  if (error is GitHubException) {
    throw TomSecretsFirstRunException(
      TomSecretsFirstRunProblem.unreachable,
      'GitHub answered ${error.statusCode}: ${error.message}',
    );
  }
  if (error is TomUnreachableException ||
      error is SocketException ||
      error is http.ClientException) {
    throw TomSecretsFirstRunException(
      TomSecretsFirstRunProblem.unreachable,
      'GitHub could not be reached: check the network.',
    );
  }
  Error.throwWithStackTrace(error, stack);
}

/// Whether [bytes], the file [fileName], is a vault this product reads: a
/// KDBX file by its signature, or a `.tsmx` file by its outer header.
bool tomSecretsLooksLikeVault(String fileName, Uint8List bytes) {
  if (fileName.endsWith(tomSecretsOuterSuffix)) {
    try {
      tomSecretsOuterKeyIds(bytes);
      return true;
    } on TomSecretsOuterException {
      return false;
    }
  }
  if (bytes.length < 8) return false;
  final view = ByteData.sublistView(bytes);
  return view.getUint32(0, Endian.little) == 0x9AA2D903 &&
      view.getUint32(4, Endian.little) == 0xB54BFB67;
}

/// The place [locator] names in a GitHub repository, seen with [token];
/// GitHub at [baseUrl] through [httpClient] (tests). Commits are made in
/// [device]'s name. [close] it when done.
final class TomSecretsGitHubPrimaryLocation {
  /// The place of [locator], seen with [token].
  TomSecretsGitHubPrimaryLocation(
    this.locator, {
    required String token,
    required this.device,
    http.Client? httpClient,
    String baseUrl = 'https://api.github.com',
  }) : _client = GitHubApiClient(
         token: token,
         httpClient: httpClient,
         baseUrl: baseUrl,
         minMutativeInterval: Duration.zero,
       ) {
    _storage = TomGitHubStorage.withClient(
      _client,
      committer: tomSecretsDeviceCommitter(device),
    );
  }

  /// Where the primary is to be.
  final TomSecretsGitHubLocator locator;

  /// The device the commits are made for.
  final String device;

  final GitHubApiClient _client;
  late final TomGitHubStorage _storage;

  String get _slug => locator.repositorySlug;

  /// What the place holds. Throws [TomSecretsFirstRunException]
  /// (`tokenRefused`, `repositoryNotFound`, `repositoryEmpty`,
  /// `unreachable`).
  Future<TomSecretsGitHubLocationState> inspect() async {
    try {
      // The repository first: a storage read of a repository the token
      // cannot see, or of one without a commit, reads like a free place.
      final repository = await _client.getRepository(
        owner: locator.owner,
        repo: locator.repository,
      );
      Future<TomSecretsGitHubLocationState> free() async {
        try {
          // A repository without a commit answers 409 (repositoryEmpty):
          // nothing can be committed into it through the API.
          await _client.git.getRef(
            owner: locator.owner,
            repo: locator.repository,
            ref: 'heads/${locator.branch ?? repository.defaultBranch}',
          );
        } on GitHubNotFoundException {
          // A branch that does not exist yet: the first commit makes it.
        }
        return TomSecretsGitHubLocationState.free;
      }

      final String? head;
      try {
        head = await _storage.headOf(locator.text);
      } on TomContainerNotFoundException {
        return await free();
      }
      if (head == null) return await free();
      final Uint8List bytes;
      try {
        bytes = await _storage.readBytes(locator.text);
      } on TomContainerNotFoundException {
        return await free();
      }
      return tomSecretsLooksLikeVault(locator.fileName, bytes)
          ? TomSecretsGitHubLocationState.vault
          : TomSecretsGitHubLocationState.notAVault;
    } on Object catch (e, s) {
      tomSecretsThrowGitHubFirstRunProblem(e, s, _slug);
    }
  }

  /// Creates a new, empty primary there, opened with [masterPassword] alone
  /// (no key file, no outer encryption), keyed by [argon2]: one commit by
  /// [device], holding [deviceRecord] (the record of the device making it,
  /// with its slot public key) when given. Throws
  /// [TomSecretsFirstRunException]: `primaryExists` when the place is not
  /// free, `inconsistent` for a `.tsmx` name, and the problems of
  /// [inspect].
  Future<void> createPrimary(
    String masterPassword, {
    KdbxArgon2 argon2 = tomSecretsDefaultArgon2,
    TomSecretsDeviceRecord? deviceRecord,
  }) async {
    if (locator.fileName.endsWith(tomSecretsOuterSuffix)) {
      throw TomSecretsFirstRunException(
        TomSecretsFirstRunProblem.inconsistent,
        'A ${locator.fileName} file is outer encrypted and needs a repository '
        'key: name it without $tomSecretsOuterSuffix.',
      );
    }
    final state = await inspect();
    if (state != TomSecretsGitHubLocationState.free) {
      throw TomSecretsFirstRunException(
        TomSecretsFirstRunProblem.primaryExists,
        '${locator.path} is in $_slug already: open it instead, or choose '
        'another name.',
      );
    }
    final file = tomSecretsNewVault(
      Credentials(ProtectedValue.fromString(masterPassword)),
      'primary',
      argon2: argon2,
    );
    // A realm made from now on has a uid (protocol.md 6.15).
    tomSecretsGiveRealmUid(file);
    if (deviceRecord != null) TomSecretsDeviceRecords(file).put(deviceRecord);
    try {
      final unit = await TomSecretsVaultUnit.create(
        locator: locator.text,
        storage: _storage,
        file: file,
        device: device,
      );
      await unit.dispose();
    } on Object catch (e, s) {
      tomSecretsThrowGitHubFirstRunProblem(e, s, _slug);
    }
  }

  /// Ends the connections.
  void close() => _storage.close();
}
