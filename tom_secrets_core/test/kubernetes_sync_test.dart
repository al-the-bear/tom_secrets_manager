// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** K-D, sync into Kubernetes Secrets (protocol.md 6.29): the plan
/// (only entries that ask, only the namespaces synced, a Secret named
/// twice refused), the target's fields, and the guard (a production secret
/// only under an exception, a development secret without one; the
/// exception's subject, secret, decision and expiry); L-D's cloud stores
/// (6.30): their names, the one value or an object, the plan and the
/// `cloud-sync` exception. Demo data only.
library;

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'support/vaults.dart';

TomSecretsStore _store(String name, TomSecretsVaultKind kind) {
  final v = DemoVault();
  TomSecretsMetadata(store: name, kind: kind).writeTo(v.file);
  v.add(
    'Api/Token',
    password: 'demo-token',
    fields: {'tsm.sync.kubernetes': 'apps/api-token'},
  );
  v.add(
    'Db/Main',
    password: 'demo-db',
    fields: {
      'tsm.sync.kubernetes': 'apps/db',
      'tsm.sync.kubernetes.keys': 'username=UserName,password=Password',
    },
  );
  v.add(
    'Other/Ns',
    password: 'demo-other',
    fields: {'tsm.sync.kubernetes': 'batch/other'},
  );
  v.add('Not/Synced', password: 'demo-not');
  v.add(
    'Bad/Target',
    password: 'demo-bad',
    fields: {'tsm.sync.kubernetes': 'Apps/Upper'},
  );
  return TomSecretsStore.fromFile(v.file, name: name);
}

void main() {
  group('the target', () {
    test('namespace, name and keys; Password by default', () {
      final t = TomSecretsSyncTarget.parse('apps/db');
      expect(t.path, 'apps/db');
      expect(t.keys, {'value': 'Password'});
      expect(
        TomSecretsSyncTarget.parse(
          'apps/db',
          keys: 'username=UserName, password=Password',
        ).keys,
        {'username': 'UserName', 'password': 'Password'},
      );
      for (final bad in ['apps', 'Apps/db', 'apps/Db', 'a/b/c', '/db']) {
        expect(
          () => TomSecretsSyncTarget.parse(bad),
          throwsFormatException,
          reason: bad,
        );
      }
      for (final keys in ['=Password', 'value', 'a=X,a=Y', 'bad key=X']) {
        expect(
          () => TomSecretsSyncTarget.parse('apps/db', keys: keys),
          throwsFormatException,
          reason: keys,
        );
      }
    });
  });

  group('the plan', () {
    test('a development vault\'s entries that ask, in the namespaces '
        'synced; a bad target refused', () {
      final plan = tomSecretsKubernetesSyncPlan(
        stores: [_store('dev', TomSecretsVaultKind.development)],
        namespaces: {'apps'},
        exception: (_, _, _) => false,
      );
      expect(
        {for (final i in plan.items) i.reference: i.target.path},
        {'dev/Api/Token': 'apps/api-token', 'dev/Db/Main': 'apps/db'},
      );
      expect(plan.items.every((i) => i.development), isTrue);
      expect(
        plan.items.singleWhere((i) => i.target.name == 'db').target.keys.keys,
        ['username', 'password'],
      );
      expect(plan.refused.single.reason, 'invalid');
      expect(plan.refused.single.reference, 'dev/Bad/Target');
    });

    test('a production secret only under an exception for it and its '
        'namespace', () {
      final asked = <String>[];
      final plan = tomSecretsKubernetesSyncPlan(
        stores: [_store('team', TomSecretsVaultKind.system)],
        namespaces: {'apps', 'batch'},
        exception: (ns, ref, uuid) {
          asked.add('$ns $ref');
          expect(uuid, startsWith('team/~'));
          return ref == 'team/Api/Token' && ns == 'apps';
        },
      );
      expect(plan.items.single.reference, 'team/Api/Token');
      expect(plan.items.single.development, isFalse);
      expect(
        {for (final r in plan.refused) r.reference: r.reason},
        {
          'team/Db/Main': 'production',
          'team/Other/Ns': 'production',
          'team/Bad/Target': 'invalid',
        },
      );
      expect(
        plan.refused
            .singleWhere((r) => r.reference == 'team/Db/Main')
            .toJson()['target'],
        'apps/db',
      );
      expect(asked, contains('apps team/Api/Token'));
    });

    test('two entries naming the same Secret are both refused', () {
      final plan = tomSecretsKubernetesSyncPlan(
        stores: [
          _store('a', TomSecretsVaultKind.development),
          _store('b', TomSecretsVaultKind.development),
        ],
        namespaces: {'apps'},
        exception: (_, _, _) => false,
      );
      expect(plan.items, isEmpty);
      expect(
        plan.refused.where((r) => r.reason == 'duplicate').map((r) => r.target),
        containsAll(['apps/api-token', 'apps/db']),
      );
    });
  });

  group('the exception', () {
    final now = DateTime.utc(2026, 12, 24, 12);
    bool exception({
      String subject = 'k8s-sync kind/apps',
      String secret = 'team/Api/Token',
      String decision = 'allow',
      DateTime? expires,
      bool noExpiry = false,
    }) => tomSecretsIsSyncException(
      subject: subject,
      secret: secret,
      decision: decision,
      expires: noExpiry ? null : expires ?? now.add(const Duration(days: 7)),
      cluster: 'kind',
      namespace: 'apps',
      reference: 'team/Api/Token',
      uuidReference: 'team/~0123',
      now: now,
    );

    test('its subject, the one secret, allow, not expired', () {
      expect(exception(), isTrue);
      expect(exception(secret: 'team/~0123'), isTrue);
      expect(exception(subject: 'k8s-sync kind/batch'), isFalse);
      expect(exception(subject: 'k8s-sync other/apps'), isFalse);
      expect(exception(subject: 'k8s kind/apps/web'), isFalse);
      expect(exception(secret: 'all'), isFalse);
      expect(exception(secret: 'store team'), isFalse);
      expect(exception(decision: 'never'), isFalse);
      expect(exception(decision: 'confirm'), isFalse);
      expect(exception(expires: now), isFalse);
      expect(exception(noExpiry: true), isFalse);
      expect(tomSecretsIsSyncExceptionSubject('k8s-sync kind/apps'), isTrue);
      expect(tomSecretsIsSyncExceptionSubject('k8s-sync kind'), isFalse);
      expect(tomSecretsIsSyncExceptionSubject('k8s-sync Kind/apps'), isFalse);
    });
  });

  group('a cloud store (L-D)', () {
    test('names each store takes; Password as the one value, .keys an '
        'object', () {
      final d = TomSecretsSyncDestination.byId('aws-secrets-manager')!;
      final t = TomSecretsSyncTarget.parseFor(d, 'prod/web-api/token');
      expect(t.path, 'prod/web-api/token');
      expect(t.single, isTrue);
      expect(t.keys, {'value': 'Password'});
      final o = TomSecretsSyncTarget.parseFor(
        d,
        'prod/db',
        keys: 'username=UserName,password=Password',
      );
      expect(o.single, isFalse);
      expect(o.keys.keys, ['username', 'password']);
      for (final (id, good, bad) in [
        ('aws-ssm', '/prod/db/password', 'prod db'),
        ('gcp-secret-manager', 'prod-db_password', 'prod/db'),
        ('azure-key-vault', 'prod-db-password', 'prod_db'),
      ]) {
        final dest = TomSecretsSyncDestination.byId(id)!;
        expect(TomSecretsSyncTarget.parseFor(dest, good).path, good);
        expect(
          () => TomSecretsSyncTarget.parseFor(dest, bad),
          throwsFormatException,
          reason: '$id $bad',
        );
      }
      expect(
        TomSecretsSyncTarget.parseFor(
          TomSecretsSyncDestination.awsSsm,
          'prod/db',
        ).path,
        '/prod/db',
        reason: 'a parameter is named from the root',
      );
      expect(TomSecretsSyncDestination.byId('vault'), isNull);
    });

    test('the plan reads tsm.sync.<store>; a production secret only under '
        'a cloud-sync exception', () {
      final v = DemoVault();
      TomSecretsMetadata(
        store: 'team',
        kind: TomSecretsVaultKind.shared,
      ).writeTo(v.file);
      v.add(
        'Api/Token',
        password: 'demo-token',
        fields: {
          'tsm.sync.gcp-secret-manager': 'web-api-token',
          'tsm.sync.kubernetes': 'apps/api-token',
        },
      );
      v.add(
        'Db/Main',
        password: 'demo-db',
        fields: {'tsm.sync.aws-secrets-manager': 'prod/db'},
      );
      final store = TomSecretsStore.fromFile(v.file, name: 'team');
      final gcp = TomSecretsSyncDestination.gcpSecretManager;
      final asked = <String>[];
      final plan = tomSecretsSyncPlan(
        stores: [store],
        destination: gcp,
        exception: (namespace, reference, uuid) {
          asked.add('$namespace|$reference');
          return true;
        },
      );
      expect(asked, ['|team/Api/Token']);
      expect(plan.items.single.target.path, 'web-api-token');
      expect(plan.items.single.target.destination, gcp);
      final refused = tomSecretsSyncPlan(
        stores: [store],
        destination: gcp,
        exception: (_, _, _) => false,
      );
      expect(refused.refused.single.reason, 'production');
      expect(refused.refused.single.target, 'web-api-token');

      final subject = tomSecretsSyncExceptionSubject(gcp, 'prod');
      expect(subject, 'cloud-sync gcp-secret-manager/prod');
      expect(tomSecretsIsSyncExceptionSubject(subject), isTrue);
      expect(
        tomSecretsIsSyncExceptionSubject('cloud-sync kubernetes/prod'),
        isFalse,
      );
      expect(
        tomSecretsIsSyncExceptionSubject('cloud-sync gcp-secret-manager/P'),
        isFalse,
      );
      final now = DateTime.utc(2026, 12, 24);
      bool holds(String s, {DateTime? expires}) => tomSecretsIsSyncExceptionFor(
        subject: s,
        secret: 'team/Api/Token',
        decision: 'allow',
        expires: expires ?? now.add(const Duration(days: 1)),
        expectedSubject: subject,
        reference: 'team/Api/Token',
        uuidReference: 'team/~x',
        now: now,
      );
      expect(holds(subject), isTrue);
      expect(holds('cloud-sync gcp-secret-manager/other'), isFalse);
      expect(holds(subject, expires: now), isFalse);
    });
  });
}
