// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Device security profiles (protocol.md 6.12): the table (vault kinds,
/// allowed relaxations, defaults), a missing or unknown profile is
/// `production`, local settings only tighten, the signed statement in the
/// device record and in a server's key file (only one that verifies under
/// a recorded approver counts; the newest wins, also across a merge).
/// Demo keys only.
library;

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'support/vaults.dart';

void main() {
  final now = DateTime.utc(2026, 12, 5, 12);
  late TomSecretsTrust mbp;
  late TomSecretsTrust srv;
  late TomSecretsTrust rogue;

  setUpAll(() {
    mbp = TomSecretsTrust.create('mbp', now: now);
    srv = TomSecretsTrust.create('srv', now: now);
    rogue = TomSecretsTrust.create('rogue', now: now);
  });

  group('the table', () {
    test('a missing or unknown profile is production', () {
      expect(
        TomSecretsSecurityProfile.parse(null),
        TomSecretsSecurityProfile.production,
      );
      expect(
        TomSecretsSecurityProfile.parse('open-door'),
        TomSecretsSecurityProfile.production,
      );
      expect(TomSecretsSecurityProfile.of('open-door'), isNull);
      expect(
        TomSecretsSecurityProfile.parse('dev-server'),
        TomSecretsSecurityProfile.devServer,
      );
    });

    test('production: every kind, no relaxation', () {
      const p = TomSecretsSecurityProfile.production;
      for (final kind in TomSecretsVaultKind.values) {
        expect(p.serves(kind), isTrue, reason: '$kind');
      }
      expect(p.allowed, isEmpty);
      expect(p.isDevelopment, isFalse);
    });

    test('dev-server: only development vaults; every relaxation but keeping '
        'the development audit local', () {
      const p = TomSecretsSecurityProfile.devServer;
      expect(p.servedKinds, {TomSecretsVaultKind.development});
      expect(
        p.allowed,
        TomSecretsProfileRelaxation.values.toSet()
          ..remove(TomSecretsProfileRelaxation.keepDevelopmentAuditLocal),
      );
    });

    test('dev-workstation: development, personal and shared vaults, no '
        'system vault; every relaxation', () {
      const p = TomSecretsSecurityProfile.devWorkstation;
      expect(p.servedKinds, {
        TomSecretsVaultKind.development,
        TomSecretsVaultKind.personal,
        TomSecretsVaultKind.shared,
      });
      expect(p.serves(TomSecretsVaultKind.system), isFalse);
      expect(p.allowed, TomSecretsProfileRelaxation.values.toSet());
    });
  });

  group('settings only tighten', () {
    test('production ignores a looser setting and names it', () {
      final ignored = <String>[];
      final r =
          tomSecretsEffectiveRelaxations(TomSecretsSecurityProfile.production, {
            'security.injectionVariables': true,
            'security.auditShipDevelopment': false,
            'security.folderPin': false,
          }, ignored: ignored);
      expect(r, isEmpty);
      expect(ignored, [
        'security.injectionVariables',
        'security.auditShipDevelopment',
      ]);
    });

    test('a development profile: the defaults, a setting turns one off, '
        'the local audit only on request and only on a workstation', () {
      var r = tomSecretsEffectiveRelaxations(
        TomSecretsSecurityProfile.devWorkstation,
        const {},
      );
      expect(
        r,
        isNot(contains(TomSecretsProfileRelaxation.keepDevelopmentAuditLocal)),
      );
      expect(
        r,
        containsAll(<TomSecretsProfileRelaxation>[
          TomSecretsProfileRelaxation.injectionVariables,
          TomSecretsProfileRelaxation.noAgeReminders,
        ]),
      );
      r = tomSecretsEffectiveRelaxations(
        TomSecretsSecurityProfile.devWorkstation,
        {
          'security.injectionVariables': false,
          'security.auditShipDevelopment': false,
        },
      );
      expect(
        r,
        isNot(contains(TomSecretsProfileRelaxation.injectionVariables)),
      );
      expect(
        r,
        contains(TomSecretsProfileRelaxation.keepDevelopmentAuditLocal),
      );
      final ignored = <String>[];
      r = tomSecretsEffectiveRelaxations(TomSecretsSecurityProfile.devServer, {
        'security.auditShipDevelopment': false,
      }, ignored: ignored);
      expect(
        r,
        isNot(contains(TomSecretsProfileRelaxation.keepDevelopmentAuditLocal)),
      );
      expect(ignored, ['security.auditShipDevelopment']);
    });

    test('the tsm_devmode1 relaxations: the vault\'s and the profile\'s in '
        'common', () {
      final effective = tomSecretsEffectiveRelaxations(
        TomSecretsSecurityProfile.devServer,
        {'security.folderPin': false},
      );
      expect(
        tomSecretsProfileDevelopmentRelaxations(
          TomSecretsDevelopmentRelaxation.defaults,
          effective,
        ),
        {TomSecretsDevelopmentRelaxation.injectionVariables},
      );
      expect(
        tomSecretsProfileDevelopmentRelaxations(
          TomSecretsDevelopmentRelaxation.defaults,
          const {},
        ),
        isEmpty,
        reason: 'production',
      );
    });

    test('allowedInjectionVariables: honoured only for development secrets '
        'relaxing the injection check on a development profile (decision '
        '83)', () {
      const named = ['PYTHONPATH'];
      Set<String> allowed(
        TomSecretsSecurityProfile profile,
        Set<TomSecretsDevelopmentRelaxation> vault,
      ) => tomSecretsAllowedInjectionVariables(
        named,
        profile: profile,
        vault: vault,
      );

      for (final profile in [
        TomSecretsSecurityProfile.devServer,
        TomSecretsSecurityProfile.devWorkstation,
      ]) {
        expect(
          allowed(profile, TomSecretsDevelopmentRelaxation.defaults),
          {'PYTHONPATH'},
          reason: profile.id,
        );
        expect(
          allowed(profile, {TomSecretsDevelopmentRelaxation.folderPin}),
          isEmpty,
          reason: '${profile.id}: a vault that keeps the injection check',
        );
        expect(
          allowed(profile, const {}),
          isEmpty,
          reason: '${profile.id}: a personal, shared or system secret',
        );
      }
      expect(
        allowed(
          TomSecretsSecurityProfile.production,
          TomSecretsDevelopmentRelaxation.defaults,
        ),
        isEmpty,
        reason: 'production: never',
      );
      expect(
        tomSecretsAllowedInjectionVariablesSetting,
        'allowedInjectionVariables',
      );
    });

    test('the device settings keep the switches', () {
      final settings = TomSecretsDeviceSettings.fromJson({
        'security': {'injectionVariables': false, 'other': 'x'},
      });
      expect(settings.security, {'security.injectionVariables': false});
      expect(
        TomSecretsDeviceSettings.fromJson(settings.toJson()).security,
        settings.security,
      );
    });
  });

  group('the signed statement', () {
    Future<List<TomSecretsDeviceRecord>> records({
      Map<String, Object?>? statement,
      bool approverRevoked = false,
    }) async => [
      TomSecretsDeviceRecord(
        device: 'mbp',
        paired: now,
        approverKey: (await mbp.approverKey()).publicKey.toJson(),
        revoked: approverRevoked ? now : null,
      ),
      TomSecretsDeviceRecord(
        device: 'srv',
        paired: now,
        approverKey: (await srv.approverKey()).publicKey.toJson(),
        securityProfile: statement,
      ),
    ];

    test('in the record: verified under the approver\'s recorded key, else '
        'production', () async {
      final statement = await tomSecretsSignSecurityProfile(
        device: 'srv',
        profile: TomSecretsSecurityProfile.devServer,
        approver: 'mbp',
        key: await mbp.approverKey(),
        set: now,
      );
      var verified = await tomSecretsRecordedSecurityProfile(
        'srv',
        await records(statement: statement),
      );
      expect(verified!.profile, TomSecretsSecurityProfile.devServer);
      expect(verified.approver, 'mbp');
      expect(verified.set, now);

      // Changed after signing, signed by an unknown device, for another
      // device, or by a revoked approver: nothing.
      for (final bad in [
        {...statement, 'profile': 'dev-workstation'},
        await tomSecretsSignSecurityProfile(
          device: 'srv',
          profile: TomSecretsSecurityProfile.devServer,
          approver: 'rogue',
          key: await rogue.approverKey(),
          set: now,
        ),
        {...statement, 'device': 'other'},
      ]) {
        verified = await tomSecretsRecordedSecurityProfile(
          'srv',
          await records(statement: bad),
        );
        expect(verified, isNull, reason: '$bad');
      }
      expect(
        await tomSecretsRecordedSecurityProfile(
          'srv',
          await records(statement: statement, approverRevoked: true),
        ),
        isNull,
      );

      // The record keeps it across the primary and its JSON.
      final file = newTestVault(demoCredentials, 'primary');
      final store = TomSecretsDeviceRecords(file);
      for (final r in await records(statement: statement)) {
        store.put(r);
      }
      expect(store.byDevice('srv')!.securityProfile, statement);
      expect(
        TomSecretsDeviceRecord.fromJson(
          store.byDevice('srv')!.toJson(),
        ).securityProfile,
        statement,
      );
    });

    test('in a key file: one statement, the newest across a merge, under '
        'the file\'s signature', () async {
      final approver = await mbp.approverKey();
      TomSecretsApproverPublicKey? keyOf(String d) =>
          d == 'mbp' ? approver.publicKey : null;
      final older = await tomSecretsSignSecurityProfile(
        device: 'srv',
        profile: TomSecretsSecurityProfile.devServer,
        approver: 'mbp',
        key: approver,
        set: now,
      );
      final newer = await tomSecretsSignSecurityProfile(
        device: 'srv',
        profile: TomSecretsSecurityProfile.production,
        approver: 'mbp',
        key: approver,
        set: now.add(const Duration(hours: 1)),
      );
      final a = TomSecretsHostKeys(host: 'srv').withSecurityProfile(older);
      final b = a.withSecurityProfile(newer);
      expect(b.securityProfiles, [newer]);
      expect(
        (await tomSecretsVerifySecurityProfile(
          'srv',
          b.securityProfiles,
          keyOf,
        ))!.profile,
        TomSecretsSecurityProfile.production,
      );
      // Two approvers' writes merged: the later statement stays alone.
      final merged = tomSecretsMergeHostKeys(
        TomSecretsHostKeys(host: 'srv', version: 3).withSecurityProfile(newer),
        TomSecretsHostKeys(host: 'srv', version: 4).withSecurityProfile(older),
      );
      expect(merged.securityProfiles, [newer]);
      // The grants view leaves it alone.
      final grants = TomSecretsHostKeysGrants(b);
      for (final kind in TomSecretsSignedKind.values) {
        expect(grants.read('srv', kind), isEmpty);
      }
      expect(grants.keys.securityProfiles, [newer]);
      // Sealed and opened: the statement travels in the file.
      final slot = await srv.slotKey();
      final sealed = await tomSecretsSealHostKeys(
        b,
        writer: 'mbp',
        signer: approver,
        serverSlot: slot.publicKey,
        written: now,
      );
      final opened = await tomSecretsOpenHostKeys(
        sealed.file,
        host: 'srv',
        secret: slot,
        trusted: [approver.publicKey],
      );
      expect(opened.securityProfiles, [newer]);
    });
  });
}
