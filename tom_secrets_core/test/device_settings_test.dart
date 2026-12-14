// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The device settings' JSON: the defaults (DP-85's rotation ages and
/// reminder starts among them), a round trip, and settings written before a
/// field existed reading with its default.
library;

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

void main() {
  test('the defaults: DP-85 ages and reminder starts', () {
    const d = TomSecretsDeviceSettings();
    expect(d.otherKeyWarningDays, 30);
    expect(d.keyPairAgeMonths, 24);
    expect(d.primaryKeyAgeMonths, 24);
    expect(d.vaultKeyAgeMonths, 12);
    expect(d.keyExpiryWarningDays, 14);
  });

  test('the approval timeout is 3 minutes by default: time to answer on '
      'another machine (tsm_ux9)', () {
    expect(
      const TomSecretsDeviceSettings().approvalTimeout,
      const Duration(minutes: 3),
    );
    expect(
      TomSecretsDeviceSettings.fromJson(
        const {},
      ).toJson()['approvalTimeoutSeconds'],
      180,
    );
  });

  test('a round trip keeps every value; a missing field takes its default', () {
    final s = TomSecretsDeviceSettings.fromJson({
      ...const TomSecretsDeviceSettings().toJson(),
      'otherKeyWarningDays': 45,
      'keyPairAgeMonths': 18,
      'primaryKeyAgeMonths': 36,
      'vaultKeyAgeMonths': 6,
      'servedStores': ['team'],
    });
    final back = TomSecretsDeviceSettings.fromJson(s.toJson());
    expect(back.otherKeyWarningDays, 45);
    expect(back.keyPairAgeMonths, 18);
    expect(back.primaryKeyAgeMonths, 36);
    expect(back.vaultKeyAgeMonths, 6);
    expect(back.servedStores, ['team']);

    final old = TomSecretsDeviceSettings.fromJson({'refreshMinutes': 10});
    expect(old.refreshMinutes, 10);
    expect(old.keyPairAgeMonths, 24);
    expect(old.vaultKeyAgeMonths, 12);
  });

  test('the security.alerts settings are kept beside the security switches '
      '(protocol.md 7.8)', () {
    final s = TomSecretsDeviceSettings.fromJson({
      'security': {
        'quieterAlerts': false,
        'alerts': {
          'firstUse': true,
          'volumeLimit': 12,
          'refusals': 3,
          'unknown': 'text',
        },
      },
    });
    expect(s.security, {'security.quieterAlerts': false});
    expect(s.alerts, {
      'security.alerts.firstUse': true,
      'security.alerts.volumeLimit': 12,
      'security.alerts.refusals': 3,
    });
    final json = s.toJson();
    expect(json['security'], {
      'quieterAlerts': false,
      'alerts': {'firstUse': true, 'volumeLimit': 12, 'refusals': 3},
    });
    expect(TomSecretsDeviceSettings.fromJson(json).alerts, s.alerts);
    final alone = const TomSecretsDeviceSettings(
      alerts: {'security.alerts.volumeFloor': 4},
    ).toJson();
    expect(alone['security'], {
      'alerts': {'volumeFloor': 4},
    });
    expect(
      const TomSecretsDeviceSettings().toJson().containsKey('security'),
      isFalse,
    );
  });

  test('the primary is served unless servePrimary is off; settings '
      'written before it serve it', () {
    expect(const TomSecretsDeviceSettings().servePrimary, isTrue);
    expect(
      const TomSecretsDeviceSettings().toJson().containsKey('servePrimary'),
      isFalse,
    );
    final off = TomSecretsDeviceSettings.fromJson(
      const TomSecretsDeviceSettings(servePrimary: false).toJson(),
    );
    expect(off.servePrimary, isFalse);
    expect(
      TomSecretsDeviceSettings.fromJson({
        'servedStores': ['team'],
      }).servePrimary,
      isTrue,
    );
  });

  test('lock mode (c) relocks on idle like (b), keeps its name across a '
      'round trip, and headless never locks', () {
    const c = TomSecretsLockPolicy(
      mode: TomSecretsLockMode.osUnlock,
      idle: Duration(minutes: 5),
    );
    final back = TomSecretsLockPolicy.fromJson(c.toJson());
    expect(back.mode, TomSecretsLockMode.osUnlock);
    expect(c.toJson()['mode'], 'osUnlock');
    const unlocked = Duration(minutes: 1);
    expect(
      c.shouldLock(idle: const Duration(minutes: 6), unlockedFor: unlocked),
      isTrue,
    );
    expect(
      c.shouldLock(idle: const Duration(minutes: 4), unlockedFor: unlocked),
      isFalse,
    );
    expect(c.shouldLock(idle: null, unlockedFor: unlocked), isFalse);
    const never = TomSecretsLockPolicy(mode: TomSecretsLockMode.never);
    expect(
      never.shouldLock(idle: const Duration(days: 1), unlockedFor: unlocked),
      isFalse,
    );
  });

  test('headless: the idle time is ignored, the longest unlocked time is '
      'not (tsm_vuln11)', () {
    const server = TomSecretsLockPolicy(maxUnlocked: Duration(hours: 24));
    expect(
      server.shouldLock(idle: null, unlockedFor: const Duration(hours: 23)),
      isFalse,
    );
    expect(
      server.shouldLock(idle: null, unlockedFor: const Duration(hours: 24)),
      isTrue,
    );
    // Without one, a server stays unlocked (the default).
    expect(
      const TomSecretsLockPolicy().shouldLock(
        idle: null,
        unlockedFor: const Duration(days: 365),
      ),
      isFalse,
    );
  });

  test('settings written with the retired startAtLogin key still read; '
      'the key is not written again', () {
    final old = TomSecretsDeviceSettings.fromJson({
      ...const TomSecretsDeviceSettings().toJson(),
      'startAtLogin': true,
      'refreshMinutes': 7,
    });
    expect(old.refreshMinutes, 7);
    expect(old.toJson().containsKey('startAtLogin'), isFalse);
  });

  test('quick unlock with a PIN: only the switch is kept, off by default '
      'and left out of the JSON while off', () {
    const d = TomSecretsDeviceSettings();
    expect(d.quickUnlockPin, isFalse);
    expect(d.toJson().containsKey('quickUnlockPin'), isFalse);
    final on = d.withQuickUnlockPin(true);
    expect(on.toJson()['quickUnlockPin'], isTrue);
    expect(
      TomSecretsDeviceSettings.fromJson(on.toJson()).quickUnlockPin,
      isTrue,
    );
    expect(on.withQuickUnlockPin(false).quickUnlockPin, isFalse);
    expect(on.refreshMinutes, d.refreshMinutes);
  });

  test('the allowed injection variables: none by default and left out of '
      'the JSON while none, kept when named (tsm_vuln8)', () {
    const d = TomSecretsDeviceSettings();
    expect(d.allowedInjectionVariables, isEmpty);
    expect(d.toJson().containsKey('allowedInjectionVariables'), isFalse);
    final named = TomSecretsDeviceSettings.fromJson({
      ...d.toJson(),
      'allowedInjectionVariables': ['PYTHONPATH', 'NODE_OPTIONS', 3],
    });
    expect(named.allowedInjectionVariables, ['PYTHONPATH', 'NODE_OPTIONS']);
    expect(named.toJson()['allowedInjectionVariables'], [
      'PYTHONPATH',
      'NODE_OPTIONS',
    ]);
    expect(
      named.withQuickUnlockPin(true).allowedInjectionVariables,
      named.allowedInjectionVariables,
    );
  });

  test('the browser development extension: off by default and left out of '
      'the JSON while off, kept when on', () {
    const d = TomSecretsDeviceSettings();
    expect(d.browserDevelopmentExtension, isFalse);
    expect(d.toJson().containsKey('browserDevelopmentExtension'), isFalse);
    final on = TomSecretsDeviceSettings.fromJson({
      ...d.toJson(),
      'browserDevelopmentExtension': true,
    });
    expect(on.browserDevelopmentExtension, isTrue);
    expect(on.toJson()['browserDevelopmentExtension'], isTrue);
    expect(
      TomSecretsDeviceSettings.fromJson({
        'browserDevelopmentExtension': 'yes',
      }).browserDevelopmentExtension,
      isFalse,
    );
  });
}
