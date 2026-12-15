// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// "This device was compromised" in core (protocol.md 6.13): the device
/// record keeps when it was declared compromised; the guided rotation's
/// prepare (shared by the app and the service) gives several vaults of one
/// repository one new repository key; the served secrets and the derived
/// credentials still live come from audit records; the report says what is
/// certain and what is the worst case, and when the served list may be
/// incomplete; an entry marked for rotation gets the tag and expires today.
/// Demo data only.
library;

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'support/vaults.dart';

void main() {
  final now = DateTime.utc(2026, 12, 6, 12);

  test('the device record keeps when it was declared compromised', () {
    final file = newTestVault(demoCredentials, 'primary');
    final records = TomSecretsDeviceRecords(file)
      ..put(TomSecretsDeviceRecord(device: 'srv', paired: now));
    records.revoke('srv', now, compromised: true);
    final r = records.byDevice('srv')!;
    expect(r.isRevoked, isTrue);
    expect(r.compromised, now);
    expect(TomSecretsDeviceRecord.fromJson(r.toJson()).compromised, now);
    // A plain revocation leaves it unset.
    records
      ..put(TomSecretsDeviceRecord(device: 'old', paired: now))
      ..revoke('old', now);
    expect(records.byDevice('old')!.compromised, isNull);
  });

  test('prepare: a key file and the repository key; a second vault of the '
      'same repository takes the same repository key; a second rotation of '
      'one target is refused', () {
    final file = newTestVault(demoCredentials, 'primary');
    final oldOuter = TomSecretsRepositoryKey.generate().toBase64();
    final list = TomSecretsPrimaryVaults(file);
    for (final name in ['fleet', 'ops']) {
      list.put(
        TomSecretsVaultKeys(
          name: name,
          locator: 'github:demo/vaults/$name.kdbx.tsmx',
          password: '$name-demo-pw',
          keyFile: TomSecretsKeyFile.generate().toBytes(),
          outerKey: oldOuter,
        ),
      );
    }
    TomSecretsDeviceRecords(file)
      ..put(TomSecretsDeviceRecord(device: 'mbp', paired: now))
      ..put(TomSecretsDeviceRecord(device: 'srv', paired: now))
      ..revoke('srv', now, compromised: true);
    final shared = TomSecretsRepositoryKey.generate().toBase64();
    TomSecretsRotation prepare(String store) => tomSecretsPrepareGuidedRotation(
      file,
      primaryStore: 'primary',
      primaryLocation: 'github:demo/primary/primary.kdbx',
      primaryOuterKey: null,
      store: store,
      newKeyFile: true,
      newRepositoryKey: true,
      oldKeyFile: list.byName(store)!.keyFile,
      oldOuterKey: oldOuter,
      by: 'mbp',
      now: now,
      outerKey: shared,
    );
    final fleet = prepare('fleet');
    final ops = prepare('ops');
    expect(fleet.kind, TomSecretsRotationKind.vaultKeys);
    expect(fleet.target, 'fleet');
    expect(fleet.pending, [
      'mbp',
    ], reason: 'the revoked device is not waited for');
    expect(fleet.endsAt, now.add(tomSecretsRotationPeriod));
    expect(ops.target, 'ops');
    expect(list.byName('fleet')!.nextOuterKey, shared);
    expect(list.byName('ops')!.nextOuterKey, shared);
    expect(list.byName('fleet')!.nextKeyFile, isNotNull);
    expect(list.byName('ops')!.nextKeyFile, isNotNull);
    expect(() => prepare('fleet'), throwsA(isA<TomSecretsRotationException>()));
    expect(TomSecretsPrimaryNextKeys.of(file), isNull);
    expect(
      tomSecretsRepositoryOf('github:demo/vaults/fleet.kdbx.tsmx'),
      'github:demo/vaults',
    );
  });

  test('served and derived from audit records: allowed values counted by '
      'entry, the last time and the programs; lookups, refusals and ssh '
      'signatures hand out nothing; only live derived credentials', () {
    Map<String, Object?> rec(
      String outcome,
      String ref,
      DateTime at, {
      String exe = '/usr/bin/deploy',
      String entry = 'e1',
      Map<String, Object?>? derived,
      Map<String, Object?>? ssh,
    }) => {
      'time': at.toIso8601String(),
      'host': 'srv',
      'identity': {'kind': 'exe', 'exe': exe},
      'refs': [ref],
      'outcome': outcome,
      'entries': [entry],
      'derived': ?derived,
      'ssh': ?ssh,
    };
    final r = tomSecretsServedFromAudit([
      rec('allowed', 'fleet/Db/main', now.subtract(const Duration(hours: 3))),
      rec(
        'allowed',
        'fleet/Db/main',
        now.subtract(const Duration(hours: 1)),
        exe: '/usr/bin/backup',
      ),
      rec('denied:never', 'fleet/Api/token', now, entry: 'e2'),
      rec('matched', 'match example.com', now, entry: 'e3'),
      rec('allowed', 'fleet/Ssh/key', now, entry: 'e4', ssh: {'key': 'x'}),
      rec('allowed:source', 'team/Cloud/Aws', now, entry: 'e5'),
      rec(
        'derived',
        'team/Cloud/Aws',
        now,
        entry: 'e5',
        derived: {
          'kind': 'aws',
          'expires': now.add(const Duration(minutes: 30)).toIso8601String(),
          'cached': false,
        },
      ),
      rec(
        'derived',
        'team/Cloud/App',
        now.subtract(const Duration(hours: 2)),
        entry: 'e6',
        derived: {
          'kind': 'github',
          'expires': now.subtract(const Duration(hours: 1)).toIso8601String(),
          'cached': false,
        },
      ),
    ], now: now);
    expect(r.served.map((s) => s.ref), ['team/Cloud/Aws', 'fleet/Db/main']);
    final db = r.served.last;
    expect(db.count, 2);
    expect(db.entry, 'e1');
    expect(db.last, now.subtract(const Duration(hours: 1)));
    expect(db.programs, ['/usr/bin/deploy', '/usr/bin/backup']);
    expect(r.derived.single.ref, 'team/Cloud/Aws');
    expect(r.derived.single.kind, 'aws');
  });

  test('the report: certain and worst case, the incomplete note, what was '
      'done, GitHub; it survives its JSON', () {
    final report = TomSecretsCompromiseReport(
      device: 'srv',
      at: now,
      served: [
        TomSecretsServedSecret(
          ref: 'fleet/Db/main',
          last: now,
          count: 2,
          entry: 'e1',
        ),
      ],
      derived: [
        TomSecretsLiveDerived(
          ref: 'team/Cloud/Aws',
          kind: 'aws',
          expires: now.add(const Duration(minutes: 30)),
        ),
      ],
      reachable: ['fleet', 'ops'],
      auditHeld: true,
      incomplete: 'its audit is 30 hours behind',
      grantsRevoked: 3,
      rotations: ['fleet'],
      rotationsSkipped: {'ops': 'a guided rotation of ops runs already'},
      marked: ['fleet/Db/main'],
      sources: ['team/Cloud/Aws (aws)'],
      githubAuth: 'token',
      githubTokenExpires: DateTime.utc(2027, 3),
      githubTokenName: 'tsm-srv',
      repositories: ['demo/vaults'],
    );
    final md = report.toMarkdown();
    expect(md, contains('# srv was declared compromised'));
    expect(md, contains('## Served (certain)'));
    expect(md, contains('## Reachable (worst case)'));
    expect(
      md,
      contains(
        '> **The served list may be incomplete:** its audit is 30 hours behind.',
      ),
    );
    expect(md, contains('- `fleet/Db/main`: 2 times'));
    expect(md, contains('`team/Cloud/Aws` (aws): until'));
    expect(md, contains('- fleet: guided rotation started'));
    expect(md, contains('Finish now'));
    expect(
      md,
      contains('- ops: not started (a guided rotation of ops runs already)'),
    );
    expect(md, contains('tag `rotate`, expires 2026-12-06'));
    expect(md, contains('Personal access tokens › Fine-grained tokens'));
    expect(md, contains('named `tsm-srv` (until 2027-03-01)'));
    expect(md, contains('its grants (3)'));
    final again = TomSecretsCompromiseReport.fromJson(report.toJson());
    expect(again.toMarkdown(), md);
    expect(
      TomSecretsCompromiseReport(
        device: 'x',
        at: now,
        state: 'pending',
        approvers: ['bigbeast'],
      ).toMarkdown(),
      contains('waits for the approval of bigbeast'),
    );
  });

  test('an entry marked for rotation gets the tag once and expires today', () {
    final v = DemoVault();
    final e = v.add('Db/main', password: 'demo-pw');
    tomSecretsMarkForRotation(e, now);
    tomSecretsMarkForRotation(e, now);
    expect(tomSecretsTagsOf(e), [tomSecretsRotateTag]);
    expect(e.times.expires.get(), isTrue);
    expect(e.times.expiryTime.get(), now);
  });
}
