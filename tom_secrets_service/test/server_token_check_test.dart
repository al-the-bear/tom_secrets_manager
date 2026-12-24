// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The check of a server's own fine-grained token (protocol.md 6.14)
/// against GitHub as fine-grained tokens see it: the repositories it
/// reaches and misses, whether it reaches the primary's, whether it can
/// write (a short-lived branch, deleted again), the repositories it has
/// beyond those asked for, and its expiry; a status GitHub answers the
/// primary's read or the write proof with is an answer, never a failed
/// check; the vault token check's refusals in tsm's words. Demo tokens
/// only.
library;

import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/fine_grained_github.dart';

void main() {
  final github = FineGrainedGitHub({
    'read': (
      repositories: {'demo/srv-vaults', 'demo/srv-control'},
      writes: false,
      expires: DateTime.utc(2027, 6, 1),
    ),
    'write': (
      repositories: {'demo/srv-vaults', 'demo/srv-control'},
      writes: true,
      expires: null,
    ),
    'wide': (
      repositories: {
        'demo/srv-vaults',
        'demo/srv-control',
        'demo/vaults',
        'demo/other',
      },
      writes: false,
      expires: null,
    ),
  });

  Future<TomSecretsServerTokenReach> check(String token) =>
      tomSecretsCheckServerToken(
        token: token,
        repositories: ['demo/srv-control', 'demo/srv-vaults', 'demo/web'],
        primary: 'demo/vaults',
        client: github.client,
      );

  test('a read-only token: reached, missed, no write, its expiry', () async {
    final reach = await check('read');
    expect(reach.reached, ['demo/srv-control', 'demo/srv-vaults']);
    expect(reach.missing, ['demo/web']);
    expect(reach.reachesPrimary, isFalse);
    expect(reach.writes, isFalse);
    expect(reach.beyond, isEmpty);
    expect(reach.expires, DateTime.utc(2027, 6, 1));
  });

  test('a token that writes: the check branch made and deleted', () async {
    github.writes.clear();
    final reach = await check('write');
    expect(reach.writes, isTrue);
    expect(github.writes, hasLength(2));
    expect(github.writes.last, startsWith('DELETE'));
  });

  test('a token that reaches the primary, and more', () async {
    final reach = await check('wide');
    expect(reach.reachesPrimary, isTrue);
    expect(reach.beyond, ['demo/other']);
  });

  test('a token GitHub does not know', () async {
    await expectLater(
      check('nonsense'),
      throwsA(
        isA<TomSecretsTokenCheckException>().having(
          (e) => e.reason,
          'reason',
          'token_refused',
        ),
      ),
    );
  });

  group('against a GitHub answering a step otherwise', () {
    /// GitHub as `demo/a` and `demo/b` see it for a token that writes, but
    /// answering [status] for the step `METHOD path-end` (a pattern); the
    /// steps it saw in [seen].
    http.Client github(Map<String, int> status, List<String> seen) =>
        MockClient((r) async {
          final step = '${r.method} ${r.url.path}';
          seen.add(step);
          for (final MapEntry(:key, :value) in status.entries) {
            final [method, path] = key.split(' ');
            if (r.method == method && RegExp('$path\$').hasMatch(r.url.path)) {
              return http.Response('{"message":"demo"}', value);
            }
          }
          return switch (r.method) {
            'GET' when r.url.path.endsWith('/heads/main') => http.Response(
              jsonEncode({
                'object': {'sha': 'a' * 40},
              }),
              200,
            ),
            'GET' when r.url.path == '/user/repos' => http.Response(
              jsonEncode([
                {'full_name': 'demo/a'},
                {'full_name': 'demo/primary'},
                {'full_name': 'demo/z'},
              ]),
              200,
            ),
            'GET' => http.Response(jsonEncode({'default_branch': 'main'}), 200),
            'POST' => http.Response('{}', 201),
            _ => http.Response('', 204),
          };
        });

    Future<TomSecretsServerTokenReach> reach(
      Map<String, int> status, [
      List<String>? seen,
    ]) => tomSecretsCheckServerToken(
      token: 'demo-token',
      repositories: ['demo/a', 'demo/b'],
      primary: 'demo/primary',
      baseUrl: 'https://github.test',
      client: github(status, seen ?? []),
    );

    test('the server token: the primary is read, never written', () async {
      final seen = <String>[];
      final r = await reach({}, seen);
      expect(r.reached, ['demo/a', 'demo/b']);
      expect(r.reachesPrimary, isTrue);
      expect(r.writes, isTrue);
      expect(r.beyond, ['demo/z']);
      expect(
        seen.where((s) => !s.startsWith('GET')),
        everyElement(contains('/repos/demo/a/')),
      );
    });

    test('the server token: statuses are answers', () async {
      expect(
        (await reach({'GET /repos/demo/primary': 500})).reachesPrimary,
        isFalse,
      );
      expect((await reach({'GET /heads/main': 500})).writes, isFalse);
      expect((await reach({'POST /git/refs': 500})).writes, isFalse);
      expect((await reach({'POST /git/refs': 403})).writes, isFalse);
      expect(
        (await reach({
          'DELETE /heads/tsm-token-check-[0-9a-f]{12}': 500,
        })).writes,
        isTrue,
      );
      final missing = await reach({'GET /repos/demo/b': 404});
      expect(missing.missing, ['demo/b']);
      expect(missing.beyond, ['demo/z']);
      await expectLater(
        reach({'GET /repos/demo/a': 500}),
        throwsA(
          isA<TomSecretsTokenCheckException>().having(
            (e) => e.message,
            'message',
            'GitHub answered 500 while reading demo/a.',
          ),
        ),
      );
      // Why: each 500 is retried with the HTTP client's backoff before it
      // counts as an answer, about 35 s for the six of them.
    }, timeout: const Timeout(Duration(minutes: 2)));

    Future<Object?> vault(Map<String, int> status) async {
      try {
        return await tomSecretsCheckGitHubToken(
          owner: 'demo',
          repository: 'a',
          token: 'demo-token',
          baseUrl: 'https://github.test',
          client: github(status, []),
        );
      } on TomSecretsTokenCheckException catch (e) {
        return (e.reason, e.message);
      }
    }

    test('the vault token: tsm\'s refusals', () async {
      expect(await vault({}), isNull);
      expect(await vault({'GET /repos/demo/a': 401}), (
        'token_refused',
        'GitHub refused the token: it may be mistyped, expired or revoked.',
      ));
      expect(await vault({'GET /repos/demo/a': 404}), (
        'token_no_access',
        'The token does not see demo/a: grant it this repository.',
      ));
      expect(await vault({'POST /git/refs': 403}), (
        'token_read_only',
        'The token may read demo/a but not write to it: give it the '
            'permission Contents: Read and write.',
      ));
      expect(await vault({'GET /heads/main': 500}), (
        'unreachable',
        'GitHub answered 500 while reading the branch main.',
      ));
      expect(await vault({'POST /git/refs': 500}), (
        'unreachable',
        'GitHub answered 500 while creating the check branch.',
      ));
      final deleting = await vault({
        'DELETE /heads/tsm-token-check-[0-9a-f]{12}': 500,
      });
      expect(
        deleting,
        isA<(String, String)>()
            .having((r) => r.$1, 'reason', 'unreachable')
            .having(
              (r) => r.$2,
              'message',
              matches(
                r'^GitHub answered 500 while deleting the check branch '
                r'tsm-token-check-[0-9a-f]{12}\.$',
              ),
            ),
      );
    });

    test('the vault token: a socket that fails names its message', () async {
      await expectLater(
        tomSecretsCheckGitHubToken(
          owner: 'demo',
          repository: 'a',
          token: 'demo-token',
          client: MockClient(
            (_) async => throw const SocketException('demo refused'),
          ),
        ),
        throwsA(
          isA<TomSecretsTokenCheckException>()
              .having((e) => e.reason, 'reason', 'unreachable')
              .having(
                (e) => e.message,
                'message',
                'GitHub could not be reached: demo refused',
              ),
        ),
      );
    });
  });
}
