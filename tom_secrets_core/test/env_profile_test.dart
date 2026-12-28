// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Environment profiles (protocol.md 5.9): the definition parsed and
/// checked; a profile resolved into its plan with its dimension rules, the
/// overlays of the profile entry and of each reference, its includes (a
/// cycle refused), every variable once, every reference resolving; the
/// plan's digest. Demo data only.
library;

import 'dart:convert';

import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart'
    show TomSecretsErrorKind;
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'support/vaults.dart';

Matcher fails(TomSecretsErrorKind kind, {String? reason}) => throwsA(
  isA<TomSecretsResolveException>()
      .having((e) => e.kind, 'kind', kind)
      .having((e) => e.reason, 'reason', reason ?? anything),
);

final _config = TomSecretsConfig(
  dimensions: [TomSecretsDimension('env'), TomSecretsDimension('region')],
);

Map<String, String> profile(Map<String, Object?> definition) => {
  'tsm.type': 'env-profile',
  'tsm.profile': jsonEncode(definition),
};

void main() {
  group('the definition', () {
    test('reads variables, dimensions, includes and the description', () {
      final p = TomSecretsEnvProfile.parse(
        jsonEncode({
          'description': 'the web shop',
          'dimensions': {
            'env': {
              'required': true,
              'values': ['dev', 'prod'],
            },
            'region': {'default': 'eu'},
          },
          'includes': ['fleet/Profiles/Base'],
          'variables': [
            {'name': 'DB_URL', 'reference': 'fleet/Db#URL'},
            {
              'name': 'DB_PASSWORD',
              'reference': 'fleet/Db',
              'delivery': 'pipe',
            },
          ],
        }),
      );
      expect(p.description, 'the web shop');
      expect(p.variables.map((v) => v.name), ['DB_URL', 'DB_PASSWORD']);
      expect(p.variables.last.delivery, TomSecretsProfileDelivery.pipe);
      expect(p.variables.first.delivery, isNull);
      expect(p.dimensions.first.required, isTrue);
      expect(p.dimensions.first.values, ['dev', 'prod']);
      expect(p.dimensions.last.defaultValue, 'eu');
      expect(p.includes, ['fleet/Profiles/Base']);
      // The text it writes reads back the same.
      expect(TomSecretsEnvProfile.parse(p.toText()).toJson(), p.toJson());
    });

    test('refuses no JSON, a bad name, a variable twice, an unknown '
        'delivery, a default outside its values', () {
      expect(
        () => TomSecretsEnvProfile.parse('not json'),
        fails(TomSecretsErrorKind.malformed, reason: 'profile'),
      );
      for (final (definition, reason) in [
        (
          {
            'variables': [
              {'name': '1BAD', 'reference': 'a'},
            ],
          },
          'profile',
        ),
        (
          {
            'variables': [
              {'name': 'A', 'reference': 'a'},
              {'name': 'A', 'reference': 'b'},
            ],
          },
          'duplicate_variable',
        ),
        (
          {
            'variables': [
              {'name': 'A', 'reference': 'a', 'delivery': 'disk'},
            ],
          },
          'profile',
        ),
        (
          {
            'dimensions': {
              'env': {
                'values': ['dev'],
                'default': 'prod',
              },
            },
          },
          'profile',
        ),
      ]) {
        expect(
          () => TomSecretsEnvProfile.parse(jsonEncode(definition)),
          fails(TomSecretsErrorKind.malformed, reason: reason),
          reason: '$definition',
        );
      }
    });
  });

  group('the plan', () {
    late TomSecretsStore fleet;

    setUp(() {
      fleet =
          (DemoVault()
                ..add(
                  'Db',
                  password: 'dev-password',
                  fields: {'URL': 'dev-url'},
                )
                ..add(
                  '@env:prod/Db',
                  password: 'prod-password',
                  fields: {'URL': 'prod-url'},
                )
                ..add('Mail', password: 'mail')
                ..add('Cache', password: 'cache')
                ..add(
                  'Profiles/Base',
                  fields: profile({
                    'variables': [
                      {'name': 'MAIL', 'reference': 'fleet/Mail'},
                    ],
                  }),
                )
                ..add(
                  'Profiles/Web',
                  fields: profile({
                    'description': 'the web shop',
                    'dimensions': {
                      'env': {
                        'required': true,
                        'values': ['dev', 'prod'],
                      },
                    },
                    'includes': ['fleet/Profiles/Base'],
                    'variables': [
                      {'name': 'DB_URL', 'reference': 'fleet/Db#URL'},
                      {
                        'name': 'DB_PASSWORD',
                        'reference': 'fleet/Db',
                        'delivery': 'pipe',
                      },
                    ],
                  }),
                )
                // In prod the profile also hands out the cache.
                ..add(
                  'Profiles/@env:prod/Web',
                  fields: profile({
                    'dimensions': {
                      'env': {
                        'required': true,
                        'values': ['dev', 'prod'],
                      },
                    },
                    'includes': ['fleet/Profiles/Base'],
                    'variables': [
                      {'name': 'DB_URL', 'reference': 'fleet/Db#URL'},
                      {
                        'name': 'DB_PASSWORD',
                        'reference': 'fleet/Db',
                        'delivery': 'pipe',
                      },
                      {'name': 'CACHE', 'reference': 'fleet/Cache'},
                    ],
                  }),
                ))
              .store('fleet');
    });

    TomSecretsResolver r() => resolver([fleet], host: 'mbp', config: _config);

    test('the includes first, then the profile; each reference resolves '
        'under the dimensions (the overlay recorded), never read', () {
      final plan = tomSecretsResolveProfile(
        r(),
        'fleet/Profiles/Web',
        dimensions: {'env': 'dev'},
      );
      expect(plan.variables.map((v) => v.name), [
        'MAIL',
        'DB_URL',
        'DB_PASSWORD',
      ]);
      expect(plan.variables.first.profile, 'fleet/Profiles/Base');
      expect(plan.variables[1].entry['path'], 'Db');
      expect(plan.variables[1].bound, isEmpty);
      expect(plan.variables[2].delivery, TomSecretsProfileDelivery.pipe);
      expect(plan.variables.first.delivery, TomSecretsProfileDelivery.env);
      expect(plan.description, 'the web shop');
      final json = jsonEncode(plan.toJson());
      for (final secret in ['dev-password', 'dev-url', 'mail']) {
        expect(json, isNot(contains(secret)));
      }
    });

    test('the overlay of the profile entry wins under its dimension, and '
        'the references resolve to their overlays', () {
      final plan = tomSecretsResolveProfile(
        r(),
        'fleet/Profiles/Web',
        dimensions: {'env': 'prod'},
      );
      expect(plan.variables.map((v) => v.name), contains('CACHE'));
      expect(plan.entry['bound'], {'env': 'prod'});
      final db = plan.variables.firstWhere((v) => v.name == 'DB_URL');
      expect(db.bound, {'env': 'prod'});
      // The overlay's logical path is the entry's; its binding says it won.
      expect(db.entry['path'], 'Db');
    });

    test('a required dimension missing, or a value not allowed, refuses', () {
      expect(
        () => tomSecretsResolveProfile(r(), 'fleet/Profiles/Web'),
        fails(TomSecretsErrorKind.malformed, reason: 'dimension_required'),
      );
      expect(
        () => tomSecretsResolveProfile(
          r(),
          'fleet/Profiles/Web',
          dimensions: {'env': 'staging'},
        ),
        fails(TomSecretsErrorKind.malformed, reason: 'dimension_value'),
      );
    });

    test(
      'a default fills a dimension, and the overlay it chooses is taken',
      () {
        final v = DemoVault()
          ..add('Db', password: 'a')
          ..add('@env:prod/Db', password: 'b')
          ..add(
            'P',
            fields: profile({
              'dimensions': {
                'env': {'default': 'prod'},
              },
              'variables': [
                {'name': 'DB', 'reference': 'fleet/Db'},
              ],
            }),
          )
          ..add(
            '@env:prod/P',
            fields: profile({
              'dimensions': {
                'env': {'default': 'prod'},
              },
              'variables': [
                {'name': 'DB', 'reference': 'fleet/Db'},
                {'name': 'PROD_ONLY', 'reference': 'fleet/Db'},
              ],
            }),
          );
        final plan = tomSecretsResolveProfile(
          resolver([v.store('fleet')], host: 'mbp', config: _config),
          'fleet/P',
        );
        expect(plan.dimensions, {'env': 'prod'});
        expect(plan.variables.map((x) => x.name), ['DB', 'PROD_ONLY']);
      },
    );

    test('a cycle of includes, a variable twice across includes, a '
        'reference that does not resolve, no profile, no profile entry', () {
      final v = DemoVault()
        ..add('Db', password: 'x')
        ..add(
          'A',
          fields: profile({
            'includes': ['fleet/B'],
            'variables': [
              {'name': 'X', 'reference': 'fleet/Db'},
            ],
          }),
        )
        ..add(
          'B',
          fields: profile({
            'includes': ['fleet/A'],
          }),
        )
        ..add(
          'C',
          fields: profile({
            'includes': ['fleet/D'],
            'variables': [
              {'name': 'X', 'reference': 'fleet/Db'},
            ],
          }),
        )
        ..add(
          'D',
          fields: profile({
            'variables': [
              {'name': 'X', 'reference': 'fleet/Db'},
            ],
          }),
        )
        ..add(
          'E',
          fields: profile({
            'variables': [
              {'name': 'GONE', 'reference': 'fleet/Nothing'},
            ],
          }),
        );
      final res = resolver([v.store('fleet')], host: 'mbp', config: _config);
      expect(
        () => tomSecretsResolveProfile(res, 'fleet/A'),
        fails(TomSecretsErrorKind.malformed, reason: 'include_cycle'),
      );
      expect(
        () => tomSecretsResolveProfile(res, 'fleet/C'),
        fails(TomSecretsErrorKind.malformed, reason: 'duplicate_variable'),
      );
      expect(
        () => tomSecretsResolveProfile(res, 'fleet/E'),
        fails(TomSecretsErrorKind.notFound, reason: 'variable'),
      );
      expect(
        () => tomSecretsResolveProfile(res, 'fleet/Z'),
        fails(TomSecretsErrorKind.notFound, reason: 'profile'),
      );
      expect(
        () => tomSecretsResolveProfile(res, 'fleet/Db'),
        fails(TomSecretsErrorKind.malformed, reason: 'not_a_profile'),
      );
    });

    test('a variable without a delivery takes the one the caller decides '
        '(pipe for a system vault on production)', () {
      final plan = tomSecretsResolveProfile(
        r(),
        'fleet/Profiles/Web',
        dimensions: {'env': 'dev'},
        deliveryOf: (_) => TomSecretsProfileDelivery.pipe,
      );
      expect(plan.variables.first.delivery, TomSecretsProfileDelivery.pipe);
      expect(plan.variables[1].delivery, TomSecretsProfileDelivery.pipe);
    });

    test('the digest changes with a variable, a reference, a delivery or '
        'the dimensions, and only then', () {
      String digest({
        Map<String, String> dims = const {'env': 'prod'},
        String delivery = 'env',
        String reference = 'fleet/Db',
        bool extra = false,
      }) => tomSecretsProfileDigest(
        profile: 'fleet/Profiles/Web',
        dimensions: dims,
        variables: [
          (name: 'DB', reference: reference, delivery: delivery),
          if (extra) (name: 'MORE', reference: 'fleet/Mail', delivery: 'env'),
        ],
      );
      final base = digest();
      expect(digest(), base);
      expect(digest(delivery: 'pipe'), isNot(base));
      expect(digest(reference: 'fleet/Mail'), isNot(base));
      expect(digest(extra: true), isNot(base));
      expect(digest(dims: {'env': 'dev'}), isNot(base));
      expect(base, matches(RegExp(r'^[0-9a-f]{64}$')));
      final plan = tomSecretsResolveProfile(
        r(),
        'fleet/Profiles/Web',
        dimensions: {'env': 'dev'},
      );
      expect(plan.toJson()['digest'], plan.digest);
    });
  });
}
