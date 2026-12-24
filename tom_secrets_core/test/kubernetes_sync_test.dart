// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** K-D, sync into Kubernetes Secrets (protocol.md 6.29): the plan
/// (only entries that ask, only the namespaces synced, a Secret named
/// twice refused), the target's fields, and the guard (a production secret
/// only under an exception, a development secret without one; the
/// exception's subject, secret, decision and expiry). Demo data only.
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
}
