// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The check of a new GitHub token before it replaces the old one
/// (part-key-rotation §3, `token.set`): it reaches the vault repository and
/// can write there — a short-lived branch `tsm-token-check-<random>` is
/// created at the default branch's head and deleted again (the vault
/// repositories' only workflow runs on a schedule or by hand, so the branch
/// starts nothing) — and the expiry GitHub reports for it
/// (`GitHub-Authentication-Token-Expiration`).
library;

import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:tom_github_api/tom_github_api.dart';

/// Why a token was refused: the token is not granted the repository
/// ([GitHubTokenProblem.noAccess]), may not write there
/// ([GitHubTokenProblem.readOnly]), is refused by GitHub
/// ([GitHubTokenProblem.refused]), or GitHub could not be reached
/// ([GitHubTokenProblem.unreachable]).
typedef TomSecretsTokenProblem = GitHubTokenProblem;

/// The prefix of the short-lived branch a write check creates and deletes:
/// the vault repositories' only workflow runs on a schedule or by hand, so
/// the branch starts nothing.
const String tomSecretsTokenCheckBranchPrefix = 'tsm-token-check-';

/// A token [check] refused.
final class TomSecretsTokenCheckException implements Exception {
  /// A refusal for [problem].
  const TomSecretsTokenCheckException(this.problem, this.message);

  /// Why.
  final TomSecretsTokenProblem problem;

  /// For the user.
  final String message;

  /// The `denied` reason of `token.set` (protocol.md 6.3).
  String get reason => switch (problem) {
    TomSecretsTokenProblem.refused => 'token_refused',
    TomSecretsTokenProblem.noAccess => 'token_no_access',
    TomSecretsTokenProblem.readOnly => 'token_read_only',
    TomSecretsTokenProblem.unreachable => 'unreachable',
  };

  @override
  String toString() => 'TomSecretsTokenCheckException: $message';
}

/// Checks [token] against the repository [owner]/[repository] on the GitHub
/// API at [baseUrl]: it sees the repository and can create and delete a
/// branch there ([GitHubTokenCheck.requireWrite]). Answers the expiry GitHub
/// reported (null: none, a token that does not expire). Throws
/// [TomSecretsTokenCheckException].
Future<DateTime?> tomSecretsCheckGitHubToken({
  required String owner,
  required String repository,
  required String token,
  String baseUrl = 'https://api.github.com',
  http.Client? client,
}) async {
  final transport = client ?? http.Client();
  final recorder = _Recorder(transport);
  final check = _check(token, baseUrl, recorder);
  try {
    return (await check.requireWrite(owner, repository)).expiresAt;
  } on GitHubTokenCheckException catch (e) {
    throw recorder.refusal(e, '$owner/$repository');
  } finally {
    if (client == null) transport.close();
  }
}

GitHubTokenCheck _check(String token, String baseUrl, http.Client client) =>
    GitHubTokenCheck(
      token: token,
      baseUrl: baseUrl,
      branchPrefix: tomSecretsTokenCheckBranchPrefix,
      httpClient: client,
    );

/// The client a [GitHubTokenCheck] sends through, remembering the last
/// request and the error that kept it from GitHub: tsm's refusals name the
/// cause as tsm always has (a socket's own message, the step without the
/// repository), and a failure that is not the network's goes on as it is.
final class _Recorder extends http.BaseClient {
  _Recorder(this._inner);

  final http.Client _inner;

  /// The last request sent.
  http.BaseRequest? last;

  /// The error sending [last] threw, with its stack.
  (Object, StackTrace)? failed;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    last = request;
    failed = null;
    try {
      return await _inner.send(request);
    } on Object catch (e, stack) {
      failed = (e, stack);
      rethrow;
    }
  }

  /// [e] in tsm's words; [slug] is the repository checked.
  TomSecretsTokenCheckException refusal(
    GitHubTokenCheckException e,
    String slug,
  ) {
    if (failed case (final error, final stack)) {
      return switch (error) {
        SocketException() => TomSecretsTokenCheckException(
          TomSecretsTokenProblem.unreachable,
          'GitHub could not be reached: ${error.message}',
        ),
        http.ClientException() => TomSecretsTokenCheckException(
          TomSecretsTokenProblem.unreachable,
          'GitHub could not be reached: $error',
        ),
        _ => Error.throwWithStackTrace(error, stack),
      };
    }
    return TomSecretsTokenCheckException(e.problem, switch (e.problem) {
      TomSecretsTokenProblem.refused =>
        'GitHub refused the token: it may be mistyped, expired or revoked.',
      TomSecretsTokenProblem.noAccess =>
        'The token does not see $slug: grant it this repository.',
      TomSecretsTokenProblem.readOnly =>
        'The token may read $slug but not write to it: give it the '
            'permission Contents: Read and write.',
      // `GitHub answered 500 while reading the branch main of o/r.`
      TomSecretsTokenProblem.unreachable => e.message.replaceFirst(
        RegExp(' (?:of|in) ${RegExp.escape(slug)}\\.\$'),
        '.',
      ),
    });
  }

  /// Whether GitHub answered [e] (a status), rather than not being reached.
  bool answered(GitHubTokenCheckException e) =>
      failed == null && e.problem == TomSecretsTokenProblem.unreachable;
}

/// What [tomSecretsCheckServerToken] found about a server's own token
/// (protocol.md 6.14).
final class TomSecretsServerTokenReach {
  /// The reach found.
  const TomSecretsServerTokenReach({
    required this.reached,
    required this.missing,
    required this.reachesPrimary,
    required this.writes,
    required this.beyond,
    this.expires,
  });

  /// The repositories asked for that it reaches.
  final List<String> reached;

  /// The repositories asked for that it does not reach.
  final List<String> missing;

  /// Whether it reaches the primary vault's repository.
  final bool reachesPrimary;

  /// Whether it could create a branch (it can write).
  final bool writes;

  /// The repositories GitHub lists for it beyond those asked for (and the
  /// primary's): a warning, never a refusal.
  final List<String> beyond;

  /// The expiry GitHub reported, or null.
  final DateTime? expires;
}

/// Checks a server's own fine-grained [token] (protocol.md 6.14,
/// `host.token.set`): which of [repositories] (`owner/name`: its vault
/// repositories and its control repository) it reaches, whether it reaches
/// [primary] (the primary vault's repository), whether it can write (a
/// short-lived branch created and deleted again in the first repository it
/// reaches; never in the primary's), and which other repositories GitHub
/// lists for it. Throws [TomSecretsTokenCheckException] for a token GitHub
/// refuses or a GitHub that cannot be reached; everything else is in the
/// answer, for the caller to decide.
///
/// Each part is a [GitHubTokenCheck.reach] of its own, so that a status
/// GitHub answers the primary's read or the write proof with is an answer
/// (not reached, cannot write), as it is for tsm, not a failed check.
Future<TomSecretsServerTokenReach> tomSecretsCheckServerToken({
  required String token,
  required List<String> repositories,
  String? primary,
  String baseUrl = 'https://api.github.com',
  http.Client? client,
}) async {
  final transport = client ?? http.Client();
  final recorder = _Recorder(transport);
  final check = _check(token, baseUrl, recorder);
  try {
    final asked = await check.reach(
      repositories,
      checkWrite: false,
      listOthers: false,
    );
    var reachesPrimary = false;
    if (primary != null && !repositories.contains(primary)) {
      try {
        reachesPrimary = (await check.reach(
          [primary],
          checkWrite: false,
          listOthers: false,
        )).reached.isNotEmpty;
      } on GitHubTokenCheckException catch (e) {
        if (!recorder.answered(e)) rethrow;
      }
    }
    var writes = false;
    if (asked.reached.isNotEmpty) {
      try {
        writes = (await check.reach([
          asked.reached.first,
        ], listOthers: false)).canWrite;
      } on GitHubTokenCheckException catch (e) {
        if (!recorder.answered(e)) rethrow;
        // The branch was made when only its deletion was answered badly.
        writes = recorder.last?.method == 'DELETE';
      }
    }
    final listed = await check.reach(const [], checkWrite: false);
    return TomSecretsServerTokenReach(
      reached: asked.reached,
      missing: asked.missing,
      reachesPrimary: reachesPrimary,
      writes: writes,
      beyond: [
        for (final name in listed.beyond)
          if (!repositories.contains(name) && name != primary) name,
      ],
      expires: check.metadata.expiresAt,
    );
  } on GitHubTokenCheckException catch (e) {
    throw recorder.refusal(e, repositories.join(', '));
  } finally {
    if (client == null) transport.close();
  }
}

/// A server's own token the checks refused (protocol.md 6.14,
/// `host.token.set`): `malformed`, reason `token`, `details.problem`.
final class TomSecretsServerTokenException implements Exception {
  /// A refusal for [problem]: `token_missing_repository` (the
  /// [repositories] it does not reach), `token_reaches_primary`,
  /// `token_writes` (a read-only server's token can write; taken with
  /// `allowWrite`) or `token_cannot_write` (a writable server's cannot).
  const TomSecretsServerTokenException(
    this.problem,
    this.message, {
    this.repositories = const [],
    this.members = const [],
  });

  /// The problem, `details.problem`.
  final String problem;

  /// For the user.
  final String message;

  /// The repositories it is about, `details.repositories`.
  final List<String> repositories;

  /// **[D]** The group members whose own tokens it is about,
  /// `details.members` (protocol.md 6.28).
  final List<String> members;

  @override
  String toString() => 'TomSecretsServerTokenException($problem): $message';
}
