// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Device security profiles (protocol.md 6.12): `production` (the default,
/// also for a missing or unknown value), `dev-server` and
/// `dev-workstation`. A profile decides which kinds of vault a device may
/// serve and which checks may be relaxed for the secrets of `development`
/// vaults; a secret of any other kind gets the full checks on every
/// profile. The rules are one table in code ([TomSecretsSecurityProfile],
/// [TomSecretsProfileRelaxation]).
///
/// The profile is no local setting: it is a statement signed by the
/// approver device that set it (`tsm-profile-v1`), kept in the device's
/// record in the primary and, for a server in server mode, in its key
/// file. Local device settings (`security.<feature>`) can only turn a
/// relaxation off ([tomSecretsEffectiveRelaxations]).
library;

import 'package:tom_secrets_age/tom_secrets_age.dart';
import 'device_records.dart';
import 'metadata.dart';

/// A device's security profile.
enum TomSecretsSecurityProfile {
  /// Servers and desktops with real secrets: every kind of vault, no
  /// relaxation (the default).
  production('production'),

  /// Development and test servers: only `development` vaults, with the
  /// development relaxations.
  devServer('dev-server'),

  /// A developer's desktop or laptop: `development` vaults with the
  /// relaxations, `personal` and `shared` vaults with full checks, no
  /// `system` vault.
  devWorkstation('dev-workstation');

  const TomSecretsSecurityProfile(this.id);

  /// The id written in the statement and on the wire.
  final String id;

  /// The profile of [id]; `production` for null or an id this library does
  /// not know (a missing or unknown value is never looser).
  static TomSecretsSecurityProfile parse(String? id) =>
      values.where((p) => p.id == id).firstOrNull ?? production;

  /// The profile of exactly [id], or null for an unknown one (input
  /// checking).
  static TomSecretsSecurityProfile? of(String? id) =>
      values.where((p) => p.id == id).firstOrNull;

  /// Whether it is one of the development profiles.
  bool get isDevelopment => this != production;

  /// The kinds of vault a device of this profile may serve.
  Set<TomSecretsVaultKind> get servedKinds => switch (this) {
    production => TomSecretsVaultKind.values.toSet(),
    devServer => const {TomSecretsVaultKind.development},
    devWorkstation => const {
      TomSecretsVaultKind.development,
      TomSecretsVaultKind.personal,
      TomSecretsVaultKind.shared,
    },
  };

  /// Whether a device of this profile may serve a vault of [kind].
  bool serves(TomSecretsVaultKind kind) => servedKinds.contains(kind);

  /// The relaxations this profile allows (for development secrets only).
  Set<TomSecretsProfileRelaxation> get allowed => switch (this) {
    production => const {},
    devServer => {
      for (final r in TomSecretsProfileRelaxation.values)
        if (!r.workstationOnly) r,
    },
    devWorkstation => TomSecretsProfileRelaxation.values.toSet(),
  };
}

/// A check a development profile may relax, for the secrets of
/// `development` vaults only. Each has a device setting
/// (`security.<feature>`, [setting]) that can turn it off; a value that
/// would turn on what the profile does not allow is ignored.
enum TomSecretsProfileRelaxation {
  /// tsm_devmode1: a program started with an injection variable is served.
  injectionVariables(
    'security.injectionVariables',
    development: TomSecretsDevelopmentRelaxation.injectionVariables,
  ),

  /// tsm_devmode1: a pinned grant pins the program file only.
  folderPin(
    'security.folderPin',
    development: TomSecretsDevelopmentRelaxation.folderPin,
  ),

  /// tsm_devmode1: lasting grants are written without a pin.
  pins('security.pins', development: TomSecretsDevelopmentRelaxation.pins),

  /// tsm_devmode1: a `tsm run` grant does not pin its command.
  tsmRunCommand(
    'security.tsmRunCommand',
    development: TomSecretsDevelopmentRelaxation.tsmRunCommand,
  ),

  /// tsm_devmode1: prompts wait longer and are not rate limited.
  prompts(
    'security.prompts',
    development: TomSecretsDevelopmentRelaxation.prompts,
  ),

  /// tsm_devmode1: the prompt preselects "Always for this folder".
  folderDecision(
    'security.folderDecision',
    development: TomSecretsDevelopmentRelaxation.folderDecision,
  ),

  /// Derived credentials: a source entry may be served directly when the
  /// entry allows it.
  serveDerivationSource('security.serveDerivationSource'),

  /// The unusual-use alerts: higher thresholds, no new-program alert.
  quieterAlerts('security.quieterAlerts'),

  /// The age reminders of system secrets are off.
  noAgeReminders('security.ageReminders', relaxedValue: false),

  /// The audit of development secrets stays on the device (off-host
  /// shipping off); `dev-workstation` only, and only when the setting
  /// asks for it.
  keepDevelopmentAuditLocal(
    'security.auditShipDevelopment',
    relaxedValue: false,
    defaultRelaxed: false,
    workstationOnly: true,
  );

  const TomSecretsProfileRelaxation(
    this.setting, {
    this.development,
    this.relaxedValue = true,
    this.defaultRelaxed = true,
    this.workstationOnly = false,
  });

  /// The device setting that switches it (`security.<feature>`).
  final String setting;

  /// The tsm_devmode1 relaxation it is, or null for another feature.
  final TomSecretsDevelopmentRelaxation? development;

  /// The setting's value that relaxes (true for most; false for the
  /// settings named after the check they keep on).
  final bool relaxedValue;

  /// Whether it is relaxed on a profile that allows it when its setting is
  /// not set.
  final bool defaultRelaxed;

  /// Whether only `dev-workstation` allows it.
  final bool workstationOnly;

  /// The relaxation switched by [setting], or null.
  static TomSecretsProfileRelaxation? ofSetting(String setting) =>
      values.where((r) => r.setting == setting).firstOrNull;
}

/// The relaxations in effect on a device of [profile] with the device
/// settings [security] (`security.<feature>` → bool): each one the profile
/// allows, relaxed by default ([TomSecretsProfileRelaxation.defaultRelaxed])
/// unless its setting says otherwise. A setting that would relax what the
/// profile does not allow is ignored and named in [ignored]: local
/// configuration can make a device stricter, never looser.
Set<TomSecretsProfileRelaxation> tomSecretsEffectiveRelaxations(
  TomSecretsSecurityProfile profile,
  Map<String, bool> security, {
  List<String>? ignored,
}) {
  final out = <TomSecretsProfileRelaxation>{};
  final allowed = profile.allowed;
  for (final r in TomSecretsProfileRelaxation.values) {
    final value = security[r.setting];
    if (!allowed.contains(r)) {
      if (value == r.relaxedValue) ignored?.add(r.setting);
      continue;
    }
    final relaxed = value == null ? r.defaultRelaxed : value == r.relaxedValue;
    if (relaxed) out.add(r);
  }
  return out;
}

/// The tsm_devmode1 relaxations of a request in effect on the device: those
/// its vaults relax ([vault], all of them `development` vaults, decided by
/// the caller) and the device's profile allows ([effective]).
Set<TomSecretsDevelopmentRelaxation> tomSecretsProfileDevelopmentRelaxations(
  Set<TomSecretsDevelopmentRelaxation> vault,
  Set<TomSecretsProfileRelaxation> effective,
) => {
  for (final r in effective)
    if (r.development case final d? when vault.contains(d)) d,
};

/// The injection variables the device setting `allowedInjectionVariables`
/// ([allowed]) lets a value request carry (protocol.md 7.1, decision 83):
/// its names only for a request whose every secret is in a `development`
/// vault relaxing the injection check ([vault], the relaxations its vaults
/// have in common, [tomSecretsProfileDevelopmentRelaxations]' input) on a
/// device whose [profile] allows that relaxation; none for any other
/// request, on any profile. Within those bounds the setting narrows the
/// development relaxation (a device that turned it off with
/// `security.injectionVariables: false` still lets the named ones through);
/// it never loosens the check for a personal, shared or system secret, nor
/// on `production`.
Set<String> tomSecretsAllowedInjectionVariables(
  Iterable<String> allowed, {
  required TomSecretsSecurityProfile profile,
  required Set<TomSecretsDevelopmentRelaxation> vault,
}) =>
    profile.allowed.contains(TomSecretsProfileRelaxation.injectionVariables) &&
        vault.contains(TomSecretsDevelopmentRelaxation.injectionVariables)
    ? allowed.toSet()
    : const {};

/// The device setting `allowedInjectionVariables`, named in status'
/// `securityProfile.ignored` on a profile that allows no injection
/// relaxation (`production`), where it never applies (decision 83).
const tomSecretsAllowedInjectionVariablesSetting = 'allowedInjectionVariables';

/// A security-profile statement (`tsm-profile-v1`): [device]'s profile
/// [profile], set by [approver] (a device name) at [set], signed with its
/// approver [key].
Future<Map<String, Object?>> tomSecretsSignSecurityProfile({
  required String device,
  required TomSecretsSecurityProfile profile,
  required String approver,
  required TomSecretsApproverKey key,
  required DateTime set,
  String? realm,
}) => key.signObject(TomSecretsSignedLabels.securityProfile, {
  'device': device,
  'profile': profile.id,
  'approver': approver,
  'set': set.toUtc().toIso8601String(),
}, realm: realm);

/// Whether [object] is a security-profile statement (by its members).
bool tomSecretsIsSecurityProfileStatement(Map<String, Object?> object) =>
    object['profile'] is String &&
    object['device'] is String &&
    object['set'] is String;

/// A verified profile statement: the profile, who set it and when.
typedef TomSecretsVerifiedProfile = ({
  TomSecretsSecurityProfile profile,
  String approver,
  DateTime set,
});

/// The profile of [device] that the newest of [statements] verified by
/// [keyOf] (the approver key the reader holds for a device name) says, or
/// null: a statement for another device, without a verifying signature of
/// a known approver or with an unknown profile counts for nothing (the
/// device is then `production`).
Future<TomSecretsVerifiedProfile?> tomSecretsVerifySecurityProfile(
  String device,
  Iterable<Map<String, Object?>> statements,
  TomSecretsApproverPublicKey? Function(String approver) keyOf, {
  String? realm,
}) async {
  TomSecretsVerifiedProfile? best;
  for (final s in statements) {
    if (!tomSecretsIsSecurityProfileStatement(s) || s['device'] != device) {
      continue;
    }
    final profile = TomSecretsSecurityProfile.of(s['profile'] as String?);
    final approver = s['approver'];
    final set = DateTime.tryParse('${s['set']}')?.toUtc();
    if (profile == null || approver is! String || set == null) continue;
    final key = keyOf(approver);
    if (key == null) continue;
    final accepted = await tomSecretsAcceptedBy(
      TomSecretsSignedLabels.securityProfile,
      s,
      [key],
      realm: realm,
    );
    if (accepted == null) continue;
    if (best == null || set.isAfter(best.set)) {
      best = (profile: profile, approver: approver, set: set);
    }
  }
  return best;
}

/// The verified profile of a server in server mode from its key file's
/// [statements] (protocol.md 6.12, 6.28): its own statement; for a member
/// of a group ([groupHost] `group:<group>`, its key file the group's)
/// without one that verifies, the group's statement, which gives every
/// member the group's profile. Null when neither verifies (`production`).
Future<TomSecretsVerifiedProfile?> tomSecretsServerSecurityProfile(
  String device,
  Iterable<Map<String, Object?>> statements,
  TomSecretsApproverPublicKey? Function(String approver) keyOf, {
  String? groupHost,
  String? realm,
}) async =>
    await tomSecretsVerifySecurityProfile(
      device,
      statements,
      keyOf,
      realm: realm,
    ) ??
    (groupHost == null
        ? null
        : await tomSecretsVerifySecurityProfile(
            groupHost,
            statements,
            keyOf,
            realm: realm,
          ));

/// The verified profile of [device] from the primary's device [records]:
/// its record's statement, checked against the approver key of the
/// approver's own record (not revoked); null when there is none that
/// verifies.
Future<TomSecretsVerifiedProfile?> tomSecretsRecordedSecurityProfile(
  String device,
  List<TomSecretsDeviceRecord> records, {
  String? realm,
}) {
  final byDevice = {for (final r in records) r.device: r};
  final statement = byDevice[device]?.securityProfile;
  return tomSecretsVerifySecurityProfile(device, [?statement], (approver) {
    final r = byDevice[approver];
    final key = r?.approverKey;
    if (r == null || r.isRevoked || key == null) return null;
    try {
      return TomSecretsApproverPublicKey.fromJson(key);
    } on Object {
      return null;
    }
  }, realm: realm);
}
