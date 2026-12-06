// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Age reminders for the secrets programs use (tsm_vuln28): the maximum age
/// of a system vault's entries (vault, entry, device setting), measured from
/// the secret material's last change, the profile rule (development vaults
/// only on request, personal and shared never), the health report, and the
/// grant pinned to a systemd unit (its signed label). Demo data only, a
/// fixed clock.
library;

import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'support/vaults.dart';

final _now = DateTime.utc(2026, 11, 19, 12);

DemoVault _vault(TomSecretsVaultKind kind, {int? maxAgeDays}) {
  final v = DemoVault();
  TomSecretsMetadata(store: 'fleet', kind: kind).writeTo(v.file);
  if (maxAgeDays != null) {
    tomSecretsMetadataEntry(
      v.file,
    )!.setString(tomSecretsMaxAgeField, PlainValue('$maxAgeDays'));
  }
  return v;
}

KdbxEntry _secret(DemoVault v, String title, DateTime changed, {int? days}) {
  final e = v.add(
    title,
    password: 'demo-$title',
    fields: {if (days != null) 'tsm.maxAgeDays': '$days'},
  );
  e.times.lastModificationTime.set(changed);
  return e;
}

void main() {
  group('the maximum age', () {
    test('a system vault\'s entry: 365 days from its last change by '
        'default, reminded from 30 days before', () {
      final v = _vault(TomSecretsVaultKind.system);
      _secret(v, 'Db', DateTime.utc(2025, 12, 1));
      final ages = tomSecretsSecretAges(v.file, store: 'fleet');
      expect(ages.single.title, 'Db');
      expect(ages.single.key, 'secret-age:fleet/Db');
      expect(ages.single.maxAgeDays, tomSecretsDefaultMaxAgeDays);
      expect(ages.single.due, DateTime.utc(2026, 12, 1));
      expect(ages.single.remindedAt(_now), isTrue);
      expect(ages.single.remindedAt(DateTime.utc(2026, 10, 31)), isFalse);
      expect(ages.single.remindedAt(DateTime.utc(2026, 11, 1)), isTrue);
    });

    test('the vault\'s tsm.maxAgeDays, an entry\'s own over it, a device '
        'setting shortening both and lengthening none', () {
      final v = _vault(TomSecretsVaultKind.system, maxAgeDays: 90);
      _secret(v, 'Vault', DateTime.utc(2026, 10, 1));
      _secret(v, 'Longer', DateTime.utc(2026, 10, 1), days: 730);
      _secret(v, 'Shorter', DateTime.utc(2026, 10, 1), days: 7);
      Map<String, int> days({int? device}) => {
        for (final a in tomSecretsSecretAges(
          v.file,
          store: 'fleet',
          deviceMaxAgeDays: device,
        ))
          a.title: a.maxAgeDays,
      };
      expect(days(), {'Vault': 90, 'Longer': 730, 'Shorter': 7});
      expect(days(device: 30), {'Vault': 30, 'Longer': 30, 'Shorter': 7});
      expect(days(device: 1000), {'Vault': 90, 'Longer': 730, 'Shorter': 7});
      expect(days(device: 0), {'Vault': 90, 'Longer': 730, 'Shorter': 7});
    });

    test('an unreadable maximum age is the next level\'s', () {
      expect(tomSecretsMaxAgeDaysOf('90'), 90);
      expect(tomSecretsMaxAgeDaysOf(' 30 '), 30);
      for (final bad in [null, '', '0', '-5', 'ninety', '1.5']) {
        expect(tomSecretsMaxAgeDaysOf(bad), isNull, reason: bad);
      }
      final v = _vault(TomSecretsVaultKind.system, maxAgeDays: 90);
      _secret(
        v,
        'Db',
        DateTime.utc(2026, 10, 1),
      ).setString(tomSecretsMaxAgeField, PlainValue('soon'));
      expect(tomSecretsSecretAges(v.file, store: 'f').single.maxAgeDays, 90);
    });

    test('profiles: a development vault only on request, personal and '
        'shared never', () {
      for (final kind in TomSecretsVaultKind.values) {
        final v = _vault(kind);
        _secret(v, 'Db', DateTime.utc(2025, 1, 1));
        final plain = tomSecretsSecretAges(v.file, store: 'v');
        final asked = tomSecretsSecretAges(
          v.file,
          store: 'v',
          development: true,
        );
        expect(plain, hasLength(kind == TomSecretsVaultKind.system ? 1 : 0));
        expect(
          asked,
          hasLength(
            kind == TomSecretsVaultKind.system ||
                    kind == TomSecretsVaultKind.development
                ? 1
                : 0,
          ),
          reason: kind.name,
        );
      }
    });

    test('the product\'s own groups, the metadata entry and an entry '
        'without a secret are left out', () {
      final v = _vault(TomSecretsVaultKind.system);
      _secret(v, 'Db', DateTime.utc(2026, 1, 1));
      v.add('.tom-secrets/rotations', password: 'x');
      v.add('tsm.grants/host/g1', password: 'x');
      v.add('Empty');
      expect(tomSecretsSecretAges(v.file, store: 'v').map((a) => a.title), [
        'Db',
      ]);
    });

    test('measured from the Password\'s last change: another change keeps '
        'it', () async {
      final v = _vault(TomSecretsVaultKind.system);
      final kept = _secret(v, 'Kept', DateTime.utc(2025, 3, 1));
      final changed = _secret(v, 'Changed', DateTime.utc(2025, 3, 1));
      await v.file.save();
      kept.modify(() => kept.label = 'Kept, renamed');
      kept.times.lastModificationTime.set(DateTime.utc(2026, 11, 1));
      changed.modify(
        () => changed.setString(
          KdbxKeyCommon.PASSWORD,
          ProtectedValue.fromString('demo-new'),
        ),
      );
      changed.times.lastModificationTime.set(DateTime.utc(2026, 10, 1));
      expect(tomSecretsSecretChanged(kept), DateTime.utc(2025, 3, 1));
      expect(tomSecretsSecretChanged(changed), DateTime.utc(2026, 10, 1));
    });

    test(
      'a typed key and a password-less source by their attachments',
      () async {
        final v = _vault(TomSecretsVaultKind.system);
        final key = v.add('Deploy key', fields: {'tsm.type': 'ssh-key'})
          ..setString(
            KdbxKeyCommon.PASSWORD,
            ProtectedValue.fromString('passphrase-1'),
          );
        key.createBinary(
          isProtected: true,
          name: 'id_ed25519',
          bytes: Uint8List.fromList([1, 2, 3]),
        );
        key.times.lastModificationTime.set(DateTime.utc(2025, 1, 1));
        final app = v.add('GitHub App', fields: {'tsm.derive': 'github'});
        app.createBinary(
          isProtected: true,
          name: 'github-app.pem',
          bytes: Uint8List.fromList([4, 5, 6]),
        );
        app.times.lastModificationTime.set(DateTime.utc(2025, 1, 1));
        await v.file.save();
        // The passphrase changed: the key itself did not.
        key.modify(
          () => key.setString(
            KdbxKeyCommon.PASSWORD,
            ProtectedValue.fromString('passphrase-2'),
          ),
        );
        key.times.lastModificationTime.set(DateTime.utc(2026, 6, 1));
        // A new attachment is a new key.
        app.modify(
          () => app.createBinary(
            isProtected: true,
            name: 'github-app-2.pem',
            bytes: Uint8List.fromList([7, 8, 9]),
          ),
        );
        app.times.lastModificationTime.set(DateTime.utc(2026, 6, 1));
        expect(tomSecretsSecretChanged(key), DateTime.utc(2025, 1, 1));
        expect(tomSecretsSecretChanged(app), DateTime.utc(2026, 6, 1));
        final ages = {
          for (final a in tomSecretsSecretAges(v.file, store: 'v'))
            a.title: a.due,
        };
        expect(ages, {
          'Deploy key': DateTime.utc(2026, 1, 1),
          'GitHub App': DateTime.utc(2027, 6, 1),
        });
      },
    );
  });

  group('the health report', () {
    test('lists the system secrets near and past their age', () {
      final v = _vault(TomSecretsVaultKind.system);
      _secret(v, 'Near', DateTime.utc(2025, 12, 1));
      _secret(v, 'Past', DateTime.utc(2025, 6, 1));
      _secret(v, 'Fresh', DateTime.utc(2026, 11, 1));
      final report = tomSecretsHealthReport(
        const [],
        now: _now,
        ages: tomSecretsSecretAges(v.file, store: 'fleet'),
      );
      final aged = report.of(TomSecretsHealthIssue.maxAge);
      expect(aged.map((f) => f.entry.label), unorderedEquals(['Near', 'Past']));
      expect(
        aged.firstWhere((f) => f.entry.label == 'Near').detail,
        'Changed on 2025-12-01: reaches its maximum age of 365 days on '
        '2026-12-01',
      );
      expect(
        aged.firstWhere((f) => f.entry.label == 'Past').detail,
        'Changed on 2025-06-01: past its maximum age of 365 days since '
        '2026-06-01',
      );
      expect(aged.first.store, 'fleet');
    });
  });

  test('the device setting secretMaxAgeDays round-trips; zero is none', () {
    final s = TomSecretsDeviceSettings.fromJson({'secretMaxAgeDays': 90});
    expect(s.secretMaxAgeDays, 90);
    expect(s.toJson()['secretMaxAgeDays'], 90);
    expect(
      TomSecretsDeviceSettings.fromJson({
        'secretMaxAgeDays': 0,
      }).secretMaxAgeDays,
      isNull,
    );
    expect(
      TomSecretsDeviceSettings.fromJson({}).toJson(),
      isNot(contains('secretMaxAgeDays')),
    );
  });

  group('a grant pinned to a systemd unit', () {
    const grant = TomSecretsSignedLabels.grant;
    test('is signed as tsm-grant-v3, its unit among the signed members', () {
      expect(
        tomSecretsSignedLabelOf(grant, {'unit': 'deploy.service'}),
        TomSecretsSignedLabels.grantUnit,
      );
      expect(TomSecretsSignedLabels.grantUnit, 'tsm-grant-v3');
      expect(
        tomSecretsSignedFields[TomSecretsSignedLabels.grantUnit],
        contains('unit'),
      );
      expect(
        tomSecretsSignedLabelOf(grant, {'expires': '2027-01-01T00:00:00Z'}),
        TomSecretsSignedLabels.grantExpiring,
      );
      expect(tomSecretsSignedLabelOf(grant, {}), grant);
      expect(tomSecretsGrantUnit({'unit': 'deploy.service'}), 'deploy.service');
      expect(tomSecretsGrantUnit({'unit': ''}), isNull);
      expect(tomSecretsGrantUnit({}), isNull);
    });

    test('a signature over the unit does not verify without it', () async {
      final key = await TomSecretsApproverKey.fromSeeds(
        List.filled(32, 7),
        List.filled(32, 9),
      );
      final object = <String, Object?>{
        'id': 'g1',
        'host': 'bigbeast',
        'subject': 'exe:/usr/bin/python3',
        'secret': 'ref:fleet/Db',
        'decision': 'allow',
        'created': '2026-11-19T12:00:00.000Z',
        'pin': 'off',
        'approver': 'mbp',
        'expires': '2027-11-19T12:00:00.000Z',
        'unit': 'deploy.service',
      };
      final signed = await key.signObject(grant, object);
      final recorded = [key.publicKey];
      expect(await tomSecretsAcceptedBy(grant, signed, recorded), isNotNull);
      final stripped = {...signed}..remove('unit');
      expect(await tomSecretsAcceptedBy(grant, stripped, recorded), isNull);
      final moved = {...signed, 'unit': 'other.service'};
      expect(await tomSecretsAcceptedBy(grant, moved, recorded), isNull);
    });
  });
}
