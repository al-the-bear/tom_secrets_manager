// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// GitHub as fine-grained personal access tokens see it, for the checks of a
/// server's own token (protocol.md 6.14): each token reaches only the
/// repositories granted it ("Only select repositories"), may write there or
/// not (Contents), lists exactly those in `/user/repos`, and reports its
/// expiry. Demo tokens and repositories only.
library;

import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

/// A fine-grained token: the repositories granted, whether it writes, when
/// it expires.
typedef FineGrainedToken = ({
  Set<String> repositories,
  bool writes,
  DateTime? expires,
});

/// GitHub's API for the [tokens] (by their text); every write attempt is
/// recorded in [writes] (`<method> <path>`), the refused ones too.
final class FineGrainedGitHub {
  FineGrainedGitHub(this.tokens);

  /// The tokens GitHub knows.
  final Map<String, FineGrainedToken> tokens;

  /// Every write request, as `<method> <path> <status>`.
  final List<String> writes = [];

  /// The client the service is given.
  http.Client get client => MockClient(_handle);

  Future<http.Response> _handle(http.Request r) async {
    final auth = r.headers['Authorization'] ?? '';
    final token = tokens[auth.replaceFirst('Bearer ', '')];
    if (token == null) {
      return http.Response('{"message":"Bad credentials"}', 401);
    }
    final headers = {
      'content-type': 'application/json',
      if (token.expires case final at?)
        'github-authentication-token-expiration':
            '${at.toUtc().toIso8601String().substring(0, 19).replaceFirst('T', ' ')} UTC',
    };
    http.Response answer(Object? body, int status) =>
        http.Response(jsonEncode(body), status, headers: headers);
    final path = r.url.path;
    if (path == '/user/repos') {
      return answer([
        for (final slug in token.repositories) {'full_name': slug},
      ], 200);
    }
    final m = RegExp(r'^/repos/([^/]+/[^/]+)(/.*)?$').firstMatch(path);
    if (m == null) return answer({'message': 'Not Found'}, 404);
    final slug = m[1]!;
    final rest = m[2] ?? '';
    if (!token.repositories.contains(slug)) {
      if (r.method != 'GET') writes.add('${r.method} $path 404');
      return answer({'message': 'Not Found'}, 404);
    }
    if (rest.isEmpty) {
      return answer({'full_name': slug, 'default_branch': 'main'}, 200);
    }
    if (rest == '/git/ref/heads/main') {
      return answer({
        'object': {'sha': 'a' * 40},
      }, 200);
    }
    final ok = token.writes;
    writes.add('${r.method} $path ${ok ? 201 : 403}');
    if (!ok) {
      return answer({
        'message':
            'Resource not accessible by personal access '
            'token',
      }, 403);
    }
    return r.method == 'DELETE' ? answer(null, 204) : answer({}, 201);
  }
}
