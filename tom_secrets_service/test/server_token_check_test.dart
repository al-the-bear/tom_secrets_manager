// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The check of a server's own fine-grained token (protocol.md 6.14)
/// against GitHub as fine-grained tokens see it: the repositories it
/// reaches and misses, whether it reaches the primary's, whether it can
/// write (a short-lived branch, deleted again), the repositories it has
/// beyond those asked for, and its expiry. Demo tokens only.
library;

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
}
