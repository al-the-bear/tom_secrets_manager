// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** K-D, sync into Kubernetes Secrets (protocol.md 6.29), the
/// service's side: `sync.plan` answers the Secrets the served entries ask
/// for; a production secret is refused (`production`) until the approvers'
/// sync exception (a grant `k8s-sync <cluster>/<namespace>` naming it, with
/// an expiry) covers it; a Secret the cluster holds at its version comes
/// without values; `synced` and the refusal are audited once; `grants.add`
/// takes an exception only for one secret, allowed. L-D (6.30): the same
/// for a cloud's secret store (`cloud-sync <store>/<name>`), its one value.
/// Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:convert';

import 'package:test/test.dart';
import 'package:tom_kdbx_store/tom_kdbx_store.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

void main() {
  late Demo demo;
  late TomSecretsAdminClient admin;

  setUp(() async {
    demo = await Demo.create();
    await demo.start(policy: null);
    admin = await TomSecretsAdminClient.connect(demo.runtime(), demo.adminKey);
    addTearDown(admin.close);
    await admin.unlock(primaryPassword);
    // The team vault's token asks to be synced into apps/api-token.
    final held = await admin.request('vaultFile', {'store': 'team'});
    final team = await KdbxFormat().read(
      base64.decode(held['bytes']! as String),
      Credentials(ProtectedValue.fromString(teamPassword)),
    );
    team.body.rootGroup.groups
        .firstWhere((g) => g.name.get() == 'Api')
        .entries
        .single
      ..setString(
        const KdbxKey('tsm.sync.kubernetes'),
        PlainValue('apps/api-token'),
      )
      ..setString(
        const KdbxKey('tsm.sync.kubernetes.keys'),
        PlainValue('token=Password,title=Title'),
      )
      ..setString(
        const KdbxKey('tsm.sync.aws-secrets-manager'),
        PlainValue('prod/web-api/token'),
      );
    await admin.request('save', {
      'store': 'team',
      'bytes': base64.encode(await team.save()),
      'baseRevision': held['revision'],
    });
  });

  Future<Map<String, Object?>> plan([Map<String, String> have = const {}]) =>
      admin.request('sync.plan', {
        'to': 'kubernetes',
        'cluster': 'kind',
        'namespaces': ['apps'],
        'have': have,
      });

  Future<List<Map>> audit() async => [
    for (final r
        in (await admin.request('audit.query', {
              'from': DateTime.utc(2000).toIso8601String(),
              'to': DateTime.utc(2100).toIso8601String(),
            }))['records']!
            as List)
      if (((r as Map)['identity'] as Map)['kind'] == 'sync') r,
  ];

  Future<void> exception({String secret = 'team/Api/Token'}) =>
      admin.request('grants.add', {
        'grant': {
          'host': 'demo-host',
          'subject': 'k8s-sync kind/apps',
          'secret': secret,
          'decision': 'allow',
          'expires': DateTime.now()
              .toUtc()
              .add(const Duration(days: 7))
              .toIso8601String(),
        },
      });

  test(
    'a production secret is refused until the approvers\' exception; '
    'then planned with its values, unchanged without them; audited once',
    () async {
      var p = await plan();
      expect(p['secrets'], isEmpty);
      expect((p['refused']! as List).single, {
        'reference': 'team/Api/Token',
        'reason': 'production',
        'target': 'apps/api-token',
      });
      await plan();
      expect(
        (await audit()).where((r) => r['outcome'] == 'denied:production'),
        hasLength(1),
        reason: 'audited once while it stays refused',
      );

      await exception();
      p = await plan();
      expect(p['refused'], isEmpty);
      final secret = (p['secrets']! as List).single as Map;
      expect(secret['namespace'], 'apps');
      expect(secret['name'], 'api-token');
      expect(secret['reference'], 'team/Api/Token');
      final data = secret['data']! as Map;
      expect((data['token']! as Map)['value'], 'demo-api-token');
      expect((data['title']! as Map)['value'], 'Token');
      expect((data['token']! as Map)['encoding'], 'utf8');
      final version = secret['version']! as String;
      expect(DateTime.tryParse(version), isNotNull);

      // The cluster holds that version: no values.
      p = await plan({'apps/api-token': version});
      final same = (p['secrets']! as List).single as Map;
      expect(same['unchanged'], isTrue);
      expect(same.containsKey('data'), isFalse);
      final records = await audit();
      expect(
        records.where((r) => r['outcome'] == 'synced'),
        hasLength(1),
        reason: 'synced when written, not when unchanged',
      );
      expect(records.singleWhere((r) => r['outcome'] == 'synced')['refs'], [
        'team/Api/Token',
        'k8s-sync kind/apps/api-token',
      ]);
      expect(jsonEncode(records), isNot(contains('demo-api-token')));

      // Another namespace is not covered by the exception, nor synced.
      final other = await admin.request('sync.plan', {
        'to': 'kubernetes',
        'cluster': 'other',
        'namespaces': ['apps'],
      });
      expect((other['refused']! as List).single['reason'], 'production');
    },
  );

  test('an exception names one secret, allowed; a malformed request is '
      'refused', () async {
    for (final grant in [
      {'secret': 'all', 'decision': 'allow'},
      {'secret': 'store team', 'decision': 'allow'},
      {'secret': 'team/Api/Token', 'decision': 'never'},
      {
        'secret': 'team/Api/Token',
        'decision': 'allow',
        'expires': DateTime.utc(2000).toIso8601String(),
      },
    ]) {
      await expectLater(
        admin.request('grants.add', {
          'grant': {
            'host': 'demo-host',
            'subject': 'k8s-sync kind/apps',
            ...grant,
          },
        }),
        throwsA(isA<TomSecretsAdminException>()),
        reason: '$grant',
      );
    }
    await expectLater(
      admin.request('sync.plan', {
        'to': 'kubernetes',
        'cluster': 'Kind',
        'namespaces': ['apps'],
      }),
      throwsA(isA<TomSecretsAdminException>()),
    );
    await expectLater(
      admin.request('sync.plan', {
        'to': 'vault',
        'cluster': 'kind',
        'namespaces': ['apps'],
      }),
      throwsA(isA<TomSecretsAdminException>()),
    );
  });

  test('a cloud store (L-D): refused until the cloud-sync exception, then '
      'the one value; audited', () async {
    Future<Map<String, Object?>> cloud([Map<String, String> have = const {}]) =>
        admin.request('sync.plan', {
          'to': 'aws-secrets-manager',
          'name': 'prod',
          'have': have,
        });
    var p = await cloud();
    expect(p['name'], 'prod');
    expect((p['refused']! as List).single, {
      'reference': 'team/Api/Token',
      'reason': 'production',
      'target': 'prod/web-api/token',
    });
    // The Kubernetes exception does not cover the cloud store.
    await exception();
    expect(
      ((await cloud())['refused']! as List).single['reason'],
      'production',
    );
    await admin.request('grants.add', {
      'grant': {
        'host': 'demo-host',
        'subject': 'cloud-sync aws-secrets-manager/prod',
        'secret': 'team/Api/Token',
        'decision': 'allow',
        'expires': DateTime.now()
            .toUtc()
            .add(const Duration(days: 7))
            .toIso8601String(),
      },
    });
    p = await cloud();
    final secret = (p['secrets']! as List).single as Map;
    expect(secret.containsKey('namespace'), isFalse);
    expect(secret['name'], 'prod/web-api/token');
    expect(secret['single'], isTrue);
    expect(
      ((secret['data']! as Map)['value']! as Map)['value'],
      'demo-api-token',
    );
    p = await cloud({'prod/web-api/token': secret['version']! as String});
    expect(((p['secrets']! as List).single as Map)['unchanged'], isTrue);
    final records = await audit();
    expect(
      records.where(
        (r) =>
            r['outcome'] == 'synced' &&
            (r['refs'] as List).last ==
                'cloud-sync aws-secrets-manager/prod/prod/web-api/token',
      ),
      hasLength(1),
    );
    expect(jsonEncode(records), isNot(contains('demo-api-token')));
    // A cloud store takes no namespaces; an unknown store is refused.
    for (final bad in [
      {
        'to': 'aws-secrets-manager',
        'name': 'prod',
        'namespaces': ['apps'],
      },
      {'to': 'aws-secrets-manager', 'name': 'Prod'},
      {'to': 'vault', 'name': 'prod'},
    ]) {
      await expectLater(
        admin.request('sync.plan', bad),
        throwsA(isA<TomSecretsAdminException>()),
        reason: '$bad',
      );
    }
  });
}
