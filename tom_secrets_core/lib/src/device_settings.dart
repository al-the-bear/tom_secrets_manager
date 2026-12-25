// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The device settings container (part-service, BP-43): `tom_kdbx_store`'s
/// [TomKdbxSettingsContainer], namespace `tsm`, local and not synced, opened
/// after the unlock. Its key is kept where `bootstrap.yaml` says (DP-15):
/// the OS keychain, the primary vault (the overlay entry
/// `@host:<host>/.tom-secrets/device`), or a key file beside the container;
/// `auto` takes the keychain where one is available, else the vault.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:tom_core_storage/io.dart';
import 'package:tom_core_storage/settings.dart';
import 'package:tom_kdbx_store/tom_kdbx_store.dart';
import 'first_run.dart' show tomSecretsPrimaryKeyMonths;
import 'primary.dart';
import 'state_version.dart';
import 'trust.dart';
import 'vault_version.dart';

/// The settings namespace of the product.
const String tomSecretsDeviceNamespace = 'tsm';

/// The settings group the device settings are kept in, as one fragment.
const String tomSecretsDeviceGroup = 'device';

/// The container's group of the device's trust material (keys, recorded
/// approvers and hosts).
const String tomSecretsTrustGroup = 'trust';

/// The container's group of the highest version this device has seen of
/// each vault (protocol.md 6.8).
const String tomSecretsVersionsGroup = 'vault-versions';

/// The group of a server's GitHub tokens (server mode, protocol.md 6.11):
/// by repository (`owner/name`), each `{token, expires?}`. A server keeps
/// them in its device settings container, which its identity key's derived
/// key opens, since a headless server may have no keychain.
const String tomSecretsServerTokensGroup = 'server-tokens';

/// The container's group of the grant revocations this device has seen
/// (protocol.md 7.3): kept, so a rolled-back vault cannot bring a revoked
/// grant back.
const String tomSecretsRevocationsGroup = 'revocations';

/// **[D]** The container's group holding its state versions (protocol.md
/// 6.31): `{"stateVersion": {"container": n, "trust": n}}`, written with
/// every save, read before anything else.
const String tomSecretsStateGroup = 'state';

/// Where the device settings container's key is kept (DP-15).
enum TomSecretsDeviceKeyMode {
  /// The keychain where one is available, else [vault] (the default).
  auto,

  /// The OS keychain; the service refuses to start without an unlocked one.
  keychain,

  /// The primary vault, overlay entry `@host:<host>/.tom-secrets/device`.
  vault,

  /// A key file (mode 0600; on Windows an ACL of the user) beside the
  /// container.
  keyfile;

  /// The mode named [name].
  static TomSecretsDeviceKeyMode parse(String name) => values.firstWhere(
    (m) => m.name == name,
    orElse: () => throw FormatException(
      'device_key "$name" is not one of '
      '${values.map((m) => m.name).join(', ')}',
    ),
  );
}

/// How a lock policy relocks.
enum TomSecretsLockMode {
  /// (a) Automatic locking is off.
  never,

  /// (b) Relock after an idle period; unlock again with the master password.
  idle,

  /// (c) Relock after an idle period or at the screen lock; unlock again
  /// with the OS unlock (Touch ID, Windows Hello) through the attached app,
  /// which senses the screen lock (part-os-unlock). Without an app, and on
  /// Linux, where there is no OS unlock, it behaves like [idle].
  osUnlock,
}

/// A lock policy.
final class TomSecretsLockPolicy {
  /// A policy of [mode] relocking after [idle] input idle time; [maxUnlocked]
  /// caps the unlocked time whatever the input (null: off); [lockOnSleep]
  /// asks the app to lock the service on system sleep.
  const TomSecretsLockPolicy({
    this.mode = TomSecretsLockMode.idle,
    this.idle = const Duration(minutes: 30),
    this.maxUnlocked,
    this.lockOnSleep = false,
  });

  /// From the stored JSON.
  factory TomSecretsLockPolicy.fromJson(Map<String, Object?> json) {
    const d = TomSecretsLockPolicy();
    return TomSecretsLockPolicy(
      mode:
          TomSecretsLockMode.values
              .where((m) => m.name == json['mode'])
              .firstOrNull ??
          d.mode,
      idle: json['idleSeconds'] is int
          ? Duration(seconds: json['idleSeconds']! as int)
          : d.idle,
      maxUnlocked: json['maxUnlockedSeconds'] is int
          ? Duration(seconds: json['maxUnlockedSeconds']! as int)
          : null,
      lockOnSleep: json['lockOnSleep'] == true,
    );
  }

  /// The mode.
  final TomSecretsLockMode mode;

  /// The idle period of modes (b) and (c).
  final Duration idle;

  /// The longest unlocked time, or null.
  final Duration? maxUnlocked;

  /// Whether the app locks the service on system sleep.
  final bool lockOnSleep;

  /// The JSON kept in the device settings.
  Map<String, Object?> toJson() => {
    'mode': mode.name,
    'idleSeconds': idle.inSeconds,
    'maxUnlockedSeconds': ?maxUnlocked?.inSeconds,
    'lockOnSleep': lockOnSleep,
  };

  /// Whether to lock now, the input having been idle [idle] (null: cannot be
  /// measured, headless) and the service unlocked for [unlockedFor]. The
  /// longest unlocked time holds everywhere; a headless service, whose idle
  /// time cannot be measured, never locks on idle.
  bool shouldLock({required Duration? idle, required Duration unlockedFor}) {
    final max = maxUnlocked;
    if (max != null && unlockedFor >= max) return true;
    if (idle == null) return false;
    return mode != TomSecretsLockMode.never && idle >= this.idle;
  }
}

/// The device settings container's key could not be had.
final class TomSecretsDeviceKeyException implements Exception {
  /// A problem described by [message].
  TomSecretsDeviceKeyException(this.message);

  /// What is wrong.
  final String message;

  @override
  String toString() => 'TomSecretsDeviceKeyException: $message';
}

/// What the device settings hold (part-service's configuration table). The
/// keys of later parts (approver and approval-link keys, the audit-log key)
/// are added by their parts.
final class TomSecretsDeviceSettings {
  /// Settings with the defaults for every value not given.
  const TomSecretsDeviceSettings({
    this.serviceLock = const TomSecretsLockPolicy(),
    this.appLock = const TomSecretsLockPolicy(idle: Duration(minutes: 10)),
    this.defaultEnvironment,
    this.servedStores,
    this.servePrimary = true,
    this.refreshMinutes = 5,
    this.offlineCache = false,
    this.memoryOnlyApplied = true,
    this.keyExpiryWarningDays = 14,
    this.approvalTimeout = const Duration(minutes: 3),
    this.codeTimeout = const Duration(minutes: 5),
    this.approvalLink,
    this.remoteAdmin,
    this.otherKeyWarningDays = 30,
    this.keyPairAgeMonths = 24,
    this.primaryKeyAgeMonths = tomSecretsPrimaryKeyMonths,
    this.vaultKeyAgeMonths = 12,
    this.memberKeyAgeMonths = 24,
    this.quickUnlockPin = false,
    this.browserDevelopmentExtension = false,
    this.allowedInjectionVariables = const [],
    this.security = const {},
    this.alerts = const {},
    this.secretMaxAgeDays,
  });

  /// From the stored JSON; a value missing takes its default, and a key
  /// this version does not know (such as the retired `startAtLogin`) is
  /// ignored.
  factory TomSecretsDeviceSettings.fromJson(Map<String, Object?> json) {
    const d = TomSecretsDeviceSettings();
    int intOf(String key, int fallback) =>
        json[key] is int ? json[key]! as int : fallback;
    return TomSecretsDeviceSettings(
      serviceLock: json['serviceLock'] is Map
          ? TomSecretsLockPolicy.fromJson(
              (json['serviceLock']! as Map).cast<String, Object?>(),
            )
          : d.serviceLock,
      appLock: json['appLock'] is Map
          ? TomSecretsLockPolicy.fromJson(
              (json['appLock']! as Map).cast<String, Object?>(),
            )
          : d.appLock,
      defaultEnvironment: json['defaultEnvironment'] as String?,
      servedStores: (json['servedStores'] as List?)?.cast<String>(),
      servePrimary: json['servePrimary'] != false,
      refreshMinutes: intOf('refreshMinutes', d.refreshMinutes),
      offlineCache: json['offlineCache'] is bool
          ? json['offlineCache']! as bool
          : d.offlineCache,
      // Settings written before vaults were kept in memory by default carry
      // no marker: the service applies the new default to them once.
      memoryOnlyApplied: json['memoryOnlyApplied'] == true,
      keyExpiryWarningDays: intOf(
        'keyExpiryWarningDays',
        d.keyExpiryWarningDays,
      ),
      approvalTimeout: Duration(
        seconds: intOf('approvalTimeoutSeconds', d.approvalTimeout.inSeconds),
      ),
      codeTimeout: Duration(
        seconds: intOf('codeTimeoutSeconds', d.codeTimeout.inSeconds),
      ),
      approvalLink: json['approvalLink'] as String?,
      remoteAdmin: json['remoteAdmin'] as String?,
      otherKeyWarningDays: intOf('otherKeyWarningDays', d.otherKeyWarningDays),
      keyPairAgeMonths: intOf('keyPairAgeMonths', d.keyPairAgeMonths),
      primaryKeyAgeMonths: intOf('primaryKeyAgeMonths', d.primaryKeyAgeMonths),
      vaultKeyAgeMonths: intOf('vaultKeyAgeMonths', d.vaultKeyAgeMonths),
      memberKeyAgeMonths: intOf('memberKeyAgeMonths', d.memberKeyAgeMonths),
      quickUnlockPin: json['quickUnlockPin'] == true,
      browserDevelopmentExtension: json['browserDevelopmentExtension'] == true,
      allowedInjectionVariables: [
        for (final v
            in (json['allowedInjectionVariables'] as List?) ?? const [])
          if (v is String) v,
      ],
      security: {
        if (json['security'] case final Map<Object?, Object?> m)
          for (final MapEntry(:key, :value) in m.entries)
            if (value is bool) 'security.$key': value,
      },
      alerts: {
        if (json['security'] case {'alerts': final Map<Object?, Object?> m})
          for (final MapEntry(:key, :value) in m.entries)
            if (value is bool || value is int) 'security.alerts.$key': value!,
      },
      secretMaxAgeDays: switch (json['secretMaxAgeDays']) {
        final int days when days > 0 => days,
        _ => null,
      },
    );
  }

  /// The longest a system secret may go unchanged on this device, in days
  /// (tsm_vuln28): shortens every vault's and entry's `tsm.maxAgeDays`,
  /// never lengthens one; null: the vaults' own ages hold.
  final int? secretMaxAgeDays;

  /// Whether quick unlock with a PIN is on (part-app, Unlocking): the only
  /// thing kept about the PIN. The PIN itself, a verifier and the keys it
  /// seals live in the running service's memory only; after a restart the
  /// app asks for the master password once and then for the PIN again.
  final bool quickUnlockPin;

  /// Whether the browser extension's development build, whose key is
  /// public, is admitted (protocol.md 5.5): only by a development build of
  /// the service and the browser host (`-Dtsm.development=true`); a release
  /// build ignores it. Off by default.
  final bool browserDevelopmentExtension;

  /// The injection variables (`LD_PRELOAD`, `PYTHONPATH`, `NODE_OPTIONS`,
  /// ...) a requesting process may carry on this device (protocol.md 7.1):
  /// by default none, so a request from a process started with one is
  /// refused (`denied`, reason `injected`); a name listed here is allowed,
  /// whatever its value.
  final List<String> allowedInjectionVariables;

  /// The `security.<feature>` switches (protocol.md 6.12), by their full
  /// setting name: each turns a development relaxation of the device's
  /// security profile off (or on, where the profile allows it; a value
  /// looser than the profile is ignored, [tomSecretsEffectiveRelaxations]).
  final Map<String, bool> security;

  /// The `security.alerts.*` settings (protocol.md 7.8), by their full
  /// setting name: what makes the unusual-use alerts an approver computes
  /// from its hosts' shipped audit stricter than the hosts' profiles
  /// (`tom_secrets_client`'s `TomSecretsAlertRules`); a switch (`bool`) or
  /// a threshold (`int`). The service keeps them; the approvers read them.
  final Map<String, Object> alerts;

  /// The service's lock mode (DP-14).
  final TomSecretsLockPolicy serviceLock;

  /// The app's lock mode (DP-14), kept here for the app.
  final TomSecretsLockPolicy appLock;

  /// The machine's default environment (`env`), or null.
  final String? defaultEnvironment;

  /// The vaults beside the primary this machine serves, or null for every
  /// one; the primary itself follows [servePrimary].
  final List<String>? servedStores;

  /// Whether this machine serves the primary vault's own entries to its
  /// clients (on by default). A server turns it off: it still unlocks the
  /// primary for its grants and vault keys, but serves only the vaults
  /// [servedStores] names (applied at the next unlock).
  final bool servePrimary;

  /// The refresh interval in minutes; 0 switches it off.
  final int refreshMinutes;

  /// Whether the offline cache is kept: the last fetched file of each
  /// `github:` vault on the disk (`<data>/cache`). Off by default: the
  /// vaults are kept in memory only, and a restarted service fetches them
  /// again.
  final bool offlineCache;

  /// Whether these settings have taken the in-memory default: true for every
  /// settings value made now; false only for settings stored before it
  /// (no `memoryOnlyApplied` key), which the service turns the cache off for
  /// once, deleting the cache ([withMemoryOnlyApplied]).
  final bool memoryOnlyApplied;

  /// These settings with the in-memory default applied: the offline cache
  /// off and [memoryOnlyApplied] set; every other value kept.
  TomSecretsDeviceSettings withMemoryOnlyApplied() =>
      TomSecretsDeviceSettings.fromJson({
        ...toJson(),
        'offlineCache': false,
        'memoryOnlyApplied': true,
      });

  /// These settings with [quickUnlockPin] set to [on]; every other value
  /// kept.
  TomSecretsDeviceSettings withQuickUnlockPin(bool on) =>
      TomSecretsDeviceSettings.fromJson({...toJson(), 'quickUnlockPin': on});

  /// How many days before a key expires the reminders start.
  final int keyExpiryWarningDays;

  /// How long a request waits for an unlock or an approval: 3 minutes by
  /// default, time enough to switch to another machine's app, read the
  /// prompt and decide.
  final Duration approvalTimeout;

  /// How long an approval code is valid.
  final Duration codeTimeout;

  /// Where this host's approval link listens (`address:port`, its VPN or
  /// LAN address, never all interfaces); null: no link (protocol.md 9.7).
  final String? approvalLink;

  /// Where a standalone service listens for the manager apps paired with it
  /// for remote admin (`address:port`); null: it does not (protocol.md
  /// 6.9). An in-app service never listens.
  final String? remoteAdmin;

  /// How many days before its due date the reminders of a key other than
  /// the GitHub token start (part-key-rotation, Reminders; DP-85: 30).
  final int otherKeyWarningDays;

  /// The rotation age of the approver and approval-link key pairs, in
  /// months (DP-85: 24).
  final int keyPairAgeMonths;

  /// The rotation age a new key file or repository key of the primary vault
  /// gets, in months (DP-85: 24; rotating them means pairing again).
  final int primaryKeyAgeMonths;

  /// The rotation age a new key file or repository key of every other vault
  /// gets, in months (DP-85: 12).
  final int vaultKeyAgeMonths;

  /// **[C]** The rotation age of the user's member key, in months (DP-85:
  /// 24), counted from its `member-key` entry's creation.
  final int memberKeyAgeMonths;

  /// The JSON kept in the container.
  Map<String, Object?> toJson() => {
    'serviceLock': serviceLock.toJson(),
    'appLock': appLock.toJson(),
    'defaultEnvironment': ?defaultEnvironment,
    'servedStores': ?servedStores,
    'servePrimary': ?(servePrimary ? null : false),
    'refreshMinutes': refreshMinutes,
    'offlineCache': offlineCache,
    'memoryOnlyApplied': memoryOnlyApplied,
    'keyExpiryWarningDays': keyExpiryWarningDays,
    'approvalTimeoutSeconds': approvalTimeout.inSeconds,
    'codeTimeoutSeconds': codeTimeout.inSeconds,
    'approvalLink': ?approvalLink,
    'remoteAdmin': ?remoteAdmin,
    'otherKeyWarningDays': otherKeyWarningDays,
    'keyPairAgeMonths': keyPairAgeMonths,
    'primaryKeyAgeMonths': primaryKeyAgeMonths,
    'quickUnlockPin': ?(quickUnlockPin ? true : null),
    'vaultKeyAgeMonths': vaultKeyAgeMonths,
    'memberKeyAgeMonths': memberKeyAgeMonths,
    'browserDevelopmentExtension': ?(browserDevelopmentExtension ? true : null),
    if (allowedInjectionVariables.isNotEmpty)
      'allowedInjectionVariables': allowedInjectionVariables,
    'secretMaxAgeDays': ?secretMaxAgeDays,
    if (security.isNotEmpty || alerts.isNotEmpty)
      'security': {
        for (final MapEntry(:key, :value) in security.entries)
          key.substring('security.'.length): value,
        if (alerts.isNotEmpty)
          'alerts': {
            for (final MapEntry(:key, :value) in alerts.entries)
              key.substring('security.alerts.'.length): value,
          },
      },
  };
}

/// The container's key, by the mode `bootstrap.yaml` names (DP-15).
final class TomSecretsDeviceKeys {
  /// Keys for the container at [containerPath] of [host]; [keychain] the OS
  /// keychain, null where none is available.
  TomSecretsDeviceKeys({
    required this.mode,
    required this.host,
    required this.containerPath,
    this.keychain,
  });

  /// The configured mode.
  final TomSecretsDeviceKeyMode mode;

  /// This machine's host name.
  final String host;

  /// The container's file.
  final String containerPath;

  /// The OS keychain, or null.
  final TomSecretStore? keychain;

  /// The keychain handle of this machine's container key.
  String get keychainHandle => 'tsm.device-settings.$host';

  /// The key file beside the container.
  String get keyFilePath => '$containerPath.key';

  /// The overlay path of the vault entry holding the key.
  List<String> get vaultPath => [
    '@host:$host',
    tomSecretsProductGroup,
    'device',
  ];

  /// Whether a keychain answers (a read that fails means none is
  /// available, or it is locked).
  ///
  /// A store that can say so ([TomSecretStoreAvailability], e.g.
  /// `TomDesktopSecretStore`) is asked; another is probed with a read.
  Future<bool> keychainAvailable() async {
    final store = keychain;
    if (store == null) return false;
    if (store is TomSecretStoreAvailability) {
      return (store as TomSecretStoreAvailability).isAvailable();
    }
    try {
      await store.read(keychainHandle);
      return true;
    } on Object {
      return false;
    }
  }

  /// The mode in effect: [mode], with `auto` decided (keychain where one is
  /// available, else vault). Throws [TomSecretsDeviceKeyException] for
  /// `keychain` without an available keychain: the service refuses to start.
  Future<TomSecretsDeviceKeyMode> effectiveMode() async {
    switch (mode) {
      case TomSecretsDeviceKeyMode.auto:
        return await keychainAvailable()
            ? TomSecretsDeviceKeyMode.keychain
            : TomSecretsDeviceKeyMode.vault;
      case TomSecretsDeviceKeyMode.keychain:
        if (!await keychainAvailable()) {
          throw TomSecretsDeviceKeyException(
            'device_key is keychain, and no unlocked keychain is available',
          );
        }
        return mode;
      case TomSecretsDeviceKeyMode.vault || TomSecretsDeviceKeyMode.keyfile:
        return mode;
    }
  }

  /// The container's key, minted on first use. [primary] is the unlocked
  /// primary vault; with the `vault` mode a new key is written into it and
  /// [savePrimary] saves it.
  Future<String> keyFor({
    required KdbxFile primary,
    required Future<void> Function() savePrimary,
  }) async {
    final effective = await effectiveMode();
    switch (effective) {
      case TomSecretsDeviceKeyMode.keychain:
        final store = keychain!;
        final existing = await store.read(keychainHandle);
        if (existing != null && existing.isNotEmpty) return existing;
        final minted = _mint();
        await store.write(keychainHandle, minted);
        return minted;
      case TomSecretsDeviceKeyMode.vault:
        final entry = _vaultEntry(primary, create: false);
        final existing = entry?.getString(KdbxKeyCommon.PASSWORD)?.getText();
        if (existing != null && existing.isNotEmpty) return existing;
        final minted = _mint();
        _vaultEntry(
          primary,
          create: true,
        )!.setString(KdbxKeyCommon.PASSWORD, ProtectedValue.fromString(minted));
        await savePrimary();
        return minted;
      case TomSecretsDeviceKeyMode.keyfile:
        final file = File(keyFilePath);
        if (await file.exists()) {
          final text = (await file.readAsString()).trim();
          if (text.isNotEmpty) return text;
        }
        final minted = _mint();
        await file.parent.create(recursive: true);
        await file.writeAsString('$minted\n', flush: true);
        await _restrict(file.path);
        return minted;
      case TomSecretsDeviceKeyMode.auto:
        throw StateError('auto is decided by effectiveMode');
    }
  }

  KdbxEntry? _vaultEntry(KdbxFile primary, {required bool create}) {
    var group = primary.body.rootGroup;
    for (final name in vaultPath.take(2)) {
      final next = group.groups.where((g) => g.name.get() == name).firstOrNull;
      if (next == null) {
        if (!create) return null;
        group = primary.createGroup(parent: group, name: name);
      } else {
        group = next;
      }
    }
    final existing = group.entries
        .where((e) => e.label == vaultPath.last)
        .firstOrNull;
    if (existing != null || !create) return existing;
    final entry = KdbxEntry.create(primary, group)
      ..setString(KdbxKeyCommon.TITLE, PlainValue(vaultPath.last));
    group.addEntry(entry);
    return entry;
  }

  static String _mint() {
    final random = Random.secure();
    return base64Url.encode(List.generate(32, (_) => random.nextInt(256)));
  }

  static Future<void> _restrict(String path) async {
    final result = Platform.isWindows
        ? await Process.run('icacls', [
            path,
            '/inheritance:r',
            '/grant:r',
            '${Platform.environment['USERNAME']}:F',
          ])
        : await Process.run('chmod', ['600', path]);
    if (result.exitCode != 0) {
      throw TomSecretsDeviceKeyException(
        'the key file could not be restricted: ${result.stderr}',
      );
    }
  }
}

/// The device settings container, opened with its key.
///
/// Two services of one user may hold it at once (the manager app's own
/// service beside a standalone one, protocol.md 6.7): every write takes the
/// file lock `<container>.lock`, reads the file again and changes only its
/// own part, so neither writes over the other's; [refresh] takes up what
/// the other wrote.
final class TomSecretsDeviceContainer {
  TomSecretsDeviceContainer._(this._container, this.path, this._keys);

  /// Opens (or creates in memory) the container at [path] with [key].
  static Future<TomSecretsDeviceContainer> open(String path, String key) async {
    final keys = TomKdbxKeyProvider()
      ..setKeyFor(path, Credentials(ProtectedValue.fromString(key)));
    final container = TomKdbxSettingsContainer(
      locator: path,
      storage: TomLocalFileSystemStorage(),
      keys: keys,
      namespace: tomSecretsDeviceNamespace,
    );
    final device = TomSecretsDeviceContainer._(container, path, keys);
    await device._exclusive(device._load);
    return device;
  }

  /// The container's file.
  final String path;

  final TomKdbxSettingsContainer _container;

  final TomKdbxKeyProvider _keys;

  /// The settings as read (defaults for what is not stored).
  TomSecretsDeviceSettings settings = const TomSecretsDeviceSettings();

  TomSecretsTrust? _trust;

  // The trust fragment as this process last read or wrote it.
  String? _trustSeen;

  // Whether the file carries this version's state versions; else the next
  // save writes them.
  bool _stamped = false;

  /// Its state versions, in the `state` fragment, before a save.
  void _stamp() {
    if (_stamped) return;
    _container.store!.writeFragment(
      tomSecretsStateGroup,
      jsonEncode({
        'stateVersion': {
          'container': tomSecretsContainerStateVersion,
          'trust': tomSecretsTrustStateVersion,
        },
      }),
    );
    _stamped = true;
  }

  // The file as last read or written (its time and size): [refresh] reads
  // it again only when it changed.
  ({DateTime modified, int size})? _seen;

  // Reads the file. The trust read is taken into the object held (so the
  // service's references see it), unless [keepTrust]: a write of the
  // trust held.
  Future<void> _load({bool keepTrust = false}) async {
    final store = await _container.load();
    // A container a newer service wrote is not read (protocol.md 6.31).
    final state = store.readFragment(tomSecretsStateGroup);
    final versions = state == null
        ? const <String, Object?>{}
        : ((jsonDecode(state) as Map)['stateVersion'] as Map? ?? const {})
              .cast<String, Object?>();
    for (final (component, known) in [
      ('container', tomSecretsContainerStateVersion),
      ('trust', tomSecretsTrustStateVersion),
    ]) {
      final found = versions[component];
      if (found is int && found > known) {
        throw TomSecretsStateVersionException(component, found, known);
      }
    }
    _stamped =
        versions['container'] == tomSecretsContainerStateVersion &&
        versions['trust'] == tomSecretsTrustStateVersion;
    final fragment = store.readFragment(tomSecretsDeviceGroup);
    settings = fragment == null
        ? const TomSecretsDeviceSettings()
        : TomSecretsDeviceSettings.fromJson(
            (jsonDecode(fragment) as Map).cast<String, Object?>(),
          );
    _seen = await _stat();
    // Both only grow: what the file holds is added to what is held.
    knownVersions.merge(
      TomSecretsKnownVersions.parse(
        store.readFragment(tomSecretsVersionsGroup),
      ),
    );
    final tokens = store.readFragment(tomSecretsServerTokensGroup);
    if (tokens != null) {
      final json = jsonDecode(tokens);
      serverTokens = {
        if (json is Map)
          for (final MapEntry(:key, :value) in json.entries)
            if (value is Map && value['token'] is String)
              '$key': (
                token: value['token'] as String,
                expires: DateTime.tryParse('${value['expires']}')?.toUtc(),
              ),
      };
    }
    final revoked = store.readFragment(tomSecretsRevocationsGroup);
    if (revoked != null) {
      final ids = jsonDecode(revoked);
      if (ids is List) revokedGrants.addAll(ids.whereType<String>());
    }
    if (keepTrust) return;
    final json = store.readFragment(tomSecretsTrustGroup);
    // Unchanged since this process read or wrote it: the object held stays
    // as it is, with a change not written yet.
    if (json == null || json == _trustSeen) return;
    _trustSeen = json;
    final read = TomSecretsTrust.fromJson(
      (jsonDecode(json) as Map).cast<String, Object?>(),
    );
    final held = _trust;
    if (held == null || held.device != read.device) {
      _trust = read;
    } else {
      held.takeUp(read);
    }
  }

  Future<({DateTime modified, int size})?> _stat() async {
    final stat = await File(path).stat();
    if (stat.type == FileSystemEntityType.notFound) return null;
    return (modified: stat.modified, size: stat.size);
  }

  // POSIX record locks belong to the process, so the writers of this
  // process are put in a row as well.
  Future<void> _queue = Future<void>.value();

  /// Runs [action] holding the container's file lock.
  Future<T> _exclusive<T>(Future<T> Function() action) {
    final run = _queue.then((_) async {
      final lockFile = File('$path.lock');
      await lockFile.parent.create(recursive: true);
      final lock = await lockFile.open(mode: FileMode.append);
      try {
        await lock.lock(FileLock.blockingExclusive);
        return await action();
      } finally {
        try {
          await lock.unlock();
        } on FileSystemException {
          // Released with the close below.
        }
        await lock.close();
      }
    });
    _queue = run.then((_) {}, onError: (Object _) {});
    return run;
  }

  /// The highest version this device has seen of each vault (protocol.md
  /// 6.8); written with [seeVersions] and [acceptVersion].
  final TomSecretsKnownVersions knownVersions = TomSecretsKnownVersions();

  /// The ids of the grants this device has seen revoked (protocol.md 7.3);
  /// written with [rememberRevoked].
  final Set<String> revokedGrants = {};

  /// A server's GitHub tokens by repository (`owner/name`, server mode,
  /// protocol.md 6.11); written with [writeServerTokens].
  Map<String, ({String token, DateTime? expires})> serverTokens = const {};

  /// Replaces the server's GitHub tokens with [tokens] and commits the
  /// container.
  Future<void> writeServerTokens(
    Map<String, ({String token, DateTime? expires})> tokens,
  ) => _exclusive(() async {
    await _load();
    await _commit(tomSecretsServerTokensGroup, {
      for (final MapEntry(:key, :value) in tokens.entries)
        key: {
          'token': value.token,
          'expires': ?value.expires?.toUtc().toIso8601String(),
        },
    }, 'tsm: server tokens');
    serverTokens = Map.unmodifiable(tokens);
  });

  /// Records [versions] (locator → version seen): each one higher than the
  /// version known is kept and written; whether anything was.
  Future<bool> seeVersions(Map<String, int> versions) => _exclusive(() async {
    await _load();
    var changed = false;
    for (final MapEntry(:key, :value) in versions.entries) {
      changed = knownVersions.see(key, value) || changed;
    }
    if (changed) await _commitVersions();
    return changed;
  });

  /// Takes [version] of [locator] as known even when it is lower: the user
  /// chose the older file (`history.resolve`).
  Future<void> acceptVersion(String locator, int version) =>
      _exclusive(() async {
        await _load();
        knownVersions.accept(locator, version);
        await _commitVersions();
      });

  Future<void> _commitVersions() => _commit(
    tomSecretsVersionsGroup,
    knownVersions.toJson(),
    'tsm: vault versions',
  );

  /// Remembers the revoked grant [ids]; whether any was new.
  Future<bool> rememberRevoked(Iterable<String> ids) => _exclusive(() async {
    await _load();
    final before = revokedGrants.length;
    revokedGrants.addAll(ids);
    if (revokedGrants.length == before) return false;
    _container.store!.writeFragment(
      tomSecretsRevocationsGroup,
      jsonEncode(revokedGrants.toList()..sort()),
    );
    _stamp();
    await _container.save(message: 'tsm: revocations');
    _seen = await _stat();
    return true;
  });

  /// Takes up what another service of this user wrote since this one last
  /// read or wrote the file; answers whether anything changed.
  Future<bool> refresh() => _exclusive(() async {
    final now = await _stat();
    if (now == _seen) return false;
    final before = (
      jsonEncode(settings.toJson()),
      jsonEncode(_trust?.toJson()),
    );
    await _load();
    return before !=
        (jsonEncode(settings.toJson()), jsonEncode(_trust?.toJson()));
  });

  /// The device's trust material (its keys, the approvers and hosts it
  /// recorded), created for [device] (its key pairs dated [now]) and
  /// committed when the container holds none yet.
  Future<TomSecretsTrust> trust(String device, {DateTime? now}) async {
    final existing = _trust;
    if (existing != null) return existing;
    return _exclusive(() async {
      await _load();
      if (_trust case final written?) return written;
      final created = TomSecretsTrust.create(device, now: now);
      await _commit(tomSecretsTrustGroup, created.toJson(), 'tsm: trust');
      _trust = created;
      return created;
    });
  }

  /// Replaces the trust material and commits the container.
  Future<void> writeTrust(TomSecretsTrust value) => _exclusive(() async {
    await _load(keepTrust: true);
    await _commit(tomSecretsTrustGroup, value.toJson(), 'tsm: trust');
    _trust = value;
  });

  /// Replaces the settings and commits the container.
  Future<void> write(TomSecretsDeviceSettings value) => _exclusive(() async {
    await _load();
    await _commit(
      tomSecretsDeviceGroup,
      value.toJson(),
      'tsm: device settings',
    );
    settings = value;
  });

  /// Puts the container under [key] (a server moved into server mode,
  /// protocol.md 6.11): everything it holds is written again, encrypted to
  /// [key], into a new file beside it that then replaces it, so the file
  /// under the old key is never left half written. Its mode is kept.
  Future<void> rekey(String key) => _exclusive(() async {
    await _load();
    _stamp();
    final store = _container.store!;
    final credentials = Credentials(ProtectedValue.fromString(key));
    store.file.credentials = credentials;
    final bytes = await store.file.save();
    final old = File(path);
    final mode = (await old.stat()).mode;
    final next = File('$path.rekey');
    await next.writeAsBytes(bytes, flush: true);
    if (!Platform.isWindows) {
      await Process.run('chmod', [(mode & 0x1ff).toRadixString(8), next.path]);
    }
    await next.rename(path);
    _keys.setKeyFor(path, credentials);
    await _load();
  });

  Future<void> _commit(
    String group,
    Map<String, Object?> value,
    String message,
  ) async {
    final json = jsonEncode(value);
    _container.store!.writeFragment(group, json);
    if (group == tomSecretsTrustGroup) _trustSeen = json;
    _stamp();
    await _container.save(message: message);
    _seen = await _stat();
  }
}
