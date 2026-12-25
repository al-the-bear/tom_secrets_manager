// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** State versions (protocol.md 6.31). The data directory's
/// `state.json` records the format version of each state component (the
/// device settings container and its trust material, the key file reader,
/// the group file, the audit chain, the store heads), which service wrote
/// it, and the backups (`<file>.v<n>.bak`) a migration forward kept. Each
/// file carries its own version too where its format lets it (the
/// container's `state` fragment, the key files' and the store heads'
/// `stateVersion`, the audit chain's `chain.state`).
///
/// At its start a service reads it before anything else
/// ([tomSecretsMigrateState]): a component newer than it reads stops the
/// start (`state_version`, [TomSecretsStateVersionException]); an older one
/// is migrated forward, every file a migration rewrites first copied to
/// `<file>.v<n>.bak`. The backups stay until a later start of this version
/// unlocked ([tomSecretsConfirmGoodStart]); until then `tsm state rollback`
/// ([tomSecretsStateRollback], the service executable's `stateRollback`
/// mode) puts them back and returns the manifest to the versions before,
/// which the service version that wrote them reads.
library;

import 'dart:convert';
import 'dart:io';

import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'audit.dart' show tomSecretsAuditStateVersion;

/// The manifest's file name in the data directory.
const String tomSecretsStateFile = 'state.json';

/// The state versions this service reads and writes, by component.
const Map<String, int> tomSecretsKnownStateVersions = {
  'container': tomSecretsContainerStateVersion,
  'trust': tomSecretsTrustStateVersion,
  'hostKeys': tomSecretsHostKeysStateVersion,
  'groupKeys': tomSecretsGroupKeysStateVersion,
  'audit': tomSecretsAuditStateVersion,
  'storeHeads': tomSecretsStoreHeadsStateVersion,
};

/// The files of a data directory that hold state (one of them present: the
/// directory is not new, and a missing manifest means a state from before
/// state versions, version 0).
const List<String> tomSecretsStateBearingFiles = [
  'device-settings.kdbx',
  'store-heads.json',
  'audit/chain.state',
  'audit-app/chain.state',
];

/// One backup a migration forward kept: the data directory's [file]
/// (relative, `/`-separated) as it was at state version [from] of
/// [component], kept as [backup] (`<file>.v<from>.bak`).
typedef TomSecretsStateBackup = ({
  String component,
  String file,
  String backup,
  int from,
});

/// **[D]** The data directory's state manifest.
final class TomSecretsStateManifest {
  /// A manifest of [stateVersion] written by [service].
  const TomSecretsStateManifest({
    required this.stateVersion,
    required this.service,
    this.previous,
    this.backups = const [],
    this.backupsStart,
    this.migrated,
  });

  /// The format version of each component (missing: 0, a state from before
  /// state versions).
  final Map<String, int> stateVersion;

  /// The service version that wrote it last.
  final String service;

  /// The versions before the last migration forward, the state `tsm state
  /// rollback` returns to; null when there is nothing to return to.
  final ({String service, Map<String, int> stateVersion})? previous;

  /// The backups the last migration kept.
  final List<TomSecretsStateBackup> backups;

  /// The start (its time) that made [backups]; a later good start deletes
  /// them.
  final String? backupsStart;

  /// When the last migration ran.
  final DateTime? migrated;

  /// The version of [component] (0 when not recorded).
  int of(String component) => stateVersion[component] ?? 0;

  /// Its JSON.
  Map<String, Object?> toJson() => {
    'format': 'tsm-state',
    'version': 1,
    'service': service,
    'stateVersion': stateVersion,
    if (previous case final p?)
      'previous': {'service': p.service, 'stateVersion': p.stateVersion},
    if (backups.isNotEmpty)
      'backups': [
        for (final b in backups)
          {
            'component': b.component,
            'file': b.file,
            'backup': b.backup,
            'from': b.from,
          },
      ],
    'backupsStart': ?backupsStart,
    'migrated': ?migrated?.toUtc().toIso8601String(),
  };

  /// Reads [json]; throws [FormatException] for another format.
  factory TomSecretsStateManifest.fromJson(Map<String, Object?> json) {
    if (json['format'] != 'tsm-state') {
      throw const FormatException('not a tsm state manifest');
    }
    Map<String, int> versions(Object? v) => {
      if (v is Map)
        for (final MapEntry(:key, :value) in v.entries)
          if (value is int) '$key': value,
    };
    final previous = json['previous'];
    return TomSecretsStateManifest(
      stateVersion: versions(json['stateVersion']),
      service: '${json['service'] ?? ''}',
      previous: previous is Map
          ? (
              service: '${previous['service'] ?? ''}',
              stateVersion: versions(previous['stateVersion']),
            )
          : null,
      backups: [
        for (final b in json['backups'] as List? ?? const [])
          if (b is Map &&
              b['file'] is String &&
              b['backup'] is String &&
              b['from'] is int)
            (
              component: '${b['component'] ?? ''}',
              file: b['file'] as String,
              backup: b['backup'] as String,
              from: b['from'] as int,
            ),
      ],
      backupsStart: json['backupsStart'] as String?,
      migrated: DateTime.tryParse('${json['migrated']}')?.toUtc(),
    );
  }

  /// The manifest of [dataDirectory]; null when it has none.
  static Future<TomSecretsStateManifest?> read(String dataDirectory) async {
    final file = File(tomSecretsStatePath(dataDirectory, tomSecretsStateFile));
    if (!await file.exists()) return null;
    return TomSecretsStateManifest.fromJson(
      (jsonDecode(await file.readAsString()) as Map).cast<String, Object?>(),
    );
  }

  /// Writes it into [dataDirectory] (a new file renamed over the old one).
  Future<void> write(String dataDirectory) async {
    final file = File(tomSecretsStatePath(dataDirectory, tomSecretsStateFile));
    final next = File('${file.path}.next');
    await next.writeAsString(
      '${const JsonEncoder.withIndent('  ').convert(toJson())}\n',
      flush: true,
    );
    await next.rename(file.path);
  }
}

/// **[D]** A migration of [component] from state version [from] to the next:
/// [files] (relative to the data directory) are copied to
/// `<file>.v<from>.bak` before [migrate] runs, when they exist.
typedef TomSecretsStateMigration = ({
  String component,
  int from,
  List<String> files,
  Future<void> Function(String dataDirectory) migrate,
});

/// The migrations of this version. From 0 (a state from before state
/// versions) to 1 every component gains its version: the store heads at
/// once (rewritten, backed up); the container, the trust material and the
/// audit chain at their next write, which needs their keys (the stamp is
/// one more field an older service skips); the key files when an approver
/// writes them next.
final List<TomSecretsStateMigration> tomSecretsStateMigrations = [
  for (final component in const ['container', 'trust', 'audit'])
    (
      component: component,
      from: 0,
      files: const <String>[],
      migrate: (_) async {},
    ),
  for (final component in const ['hostKeys', 'groupKeys'])
    (
      component: component,
      from: 0,
      files: const <String>[],
      migrate: (_) async {},
    ),
  (
    component: 'storeHeads',
    from: 0,
    files: const ['store-heads.json'],
    migrate: (dataDirectory) async {
      final file = File(tomSecretsStatePath(dataDirectory, 'store-heads.json'));
      if (!await file.exists()) return;
      final json = jsonDecode(await file.readAsString());
      if (json is! Map) return;
      await file.writeAsString(
        jsonEncode({...json, 'stateVersion': 1}),
        flush: true,
      );
    },
  ),
];

/// What [tomSecretsMigrateState] did: the components migrated
/// (`component from→to`), and the manifest written.
typedef TomSecretsStateMigrated = ({
  List<String> migrated,
  TomSecretsStateManifest manifest,
});

/// **[D]** Checks and migrates the state of [dataDirectory] for this
/// service ([service], its start [start]): a component newer than [known]
/// throws [TomSecretsStateVersionException] (nothing changed); an older one
/// is migrated with [migrations], each file rewritten copied first. A new
/// data directory (none of [tomSecretsStateBearingFiles]) is at [known] at once.
Future<TomSecretsStateMigrated> tomSecretsMigrateState(
  String dataDirectory, {
  required String service,
  required String start,
  Map<String, int> known = tomSecretsKnownStateVersions,
  List<TomSecretsStateMigration>? migrations,
  DateTime? now,
}) async {
  final all = migrations ?? tomSecretsStateMigrations;
  var manifest = await TomSecretsStateManifest.read(dataDirectory);
  if (manifest == null) {
    var hasState = false;
    for (final f in tomSecretsStateBearingFiles) {
      if (await File(tomSecretsStatePath(dataDirectory, f)).exists()) {
        hasState = true;
        break;
      }
    }
    if (!hasState) {
      final fresh = TomSecretsStateManifest(
        stateVersion: Map.of(known),
        service: service,
      );
      await fresh.write(dataDirectory);
      return (migrated: const <String>[], manifest: fresh);
    }
    manifest = const TomSecretsStateManifest(stateVersion: {}, service: '');
  }
  for (final MapEntry(key: component, value: version) in known.entries) {
    final found = manifest.of(component);
    if (found > version) {
      throw TomSecretsStateVersionException(
        component,
        found,
        version,
        service: manifest.service,
      );
    }
  }
  final migrated = <String>[];
  final backups = <TomSecretsStateBackup>[...manifest.backups];
  final backedUp = {for (final b in backups) b.file};
  final versions = Map.of(manifest.stateVersion);
  for (final MapEntry(key: component, value: target) in known.entries) {
    var at = versions[component] ?? 0;
    if (at >= target) continue;
    final from = at;
    while (at < target) {
      final step = all.where((m) => m.component == component && m.from == at);
      if (step.isEmpty) {
        throw StateError('no migration of $component from state version $at');
      }
      final migration = step.first;
      for (final f in migration.files) {
        final file = File(tomSecretsStatePath(dataDirectory, f));
        // The oldest state is the one to return to: a file already backed
        // up by an earlier step (or an earlier start) is not copied again.
        if (backedUp.contains(f) || !await file.exists()) continue;
        final backup = '$f.v$at.bak';
        await file.copy(tomSecretsStatePath(dataDirectory, backup));
        backups.add((component: component, file: f, backup: backup, from: at));
        backedUp.add(f);
      }
      await migration.migrate(dataDirectory);
      at++;
      versions[component] = at;
    }
    migrated.add('$component $from→$target');
  }
  final next = migrated.isEmpty
      ? TomSecretsStateManifest(
          stateVersion: versions,
          service: service,
          previous: manifest.previous,
          backups: manifest.backups,
          backupsStart: manifest.backupsStart,
          migrated: manifest.migrated,
        )
      : TomSecretsStateManifest(
          stateVersion: versions,
          service: service,
          // Two migrations before a good start return to the first one's
          // state, whose backups are kept.
          previous:
              manifest.previous ??
              (
                service: manifest.service,
                stateVersion: Map.of(manifest.stateVersion),
              ),
          backups: backups,
          backupsStart: start,
          migrated: (now ?? DateTime.now()).toUtc(),
        );
  if (migrated.isNotEmpty || manifest.service != service) {
    await next.write(dataDirectory);
  }
  return (migrated: migrated, manifest: next);
}

/// **[D]** A start of this service unlocked: the backups an earlier start's
/// migration kept are deleted, and the state can no longer be rolled back.
/// Backups made by this same start ([start]) are kept for its next start.
/// Answers whether any were deleted.
Future<bool> tomSecretsConfirmGoodStart(
  String dataDirectory,
  String start,
) async {
  final manifest = await TomSecretsStateManifest.read(dataDirectory);
  if (manifest == null || manifest.previous == null) return false;
  if (manifest.backupsStart == start) return false;
  for (final b in manifest.backups) {
    final file = File(tomSecretsStatePath(dataDirectory, b.backup));
    if (await file.exists()) await file.delete();
  }
  await TomSecretsStateManifest(
    stateVersion: manifest.stateVersion,
    service: manifest.service,
    migrated: manifest.migrated,
  ).write(dataDirectory);
  return true;
}

/// What [tomSecretsStateRollback] did: the files put back, the service
/// version that reads the state again, its versions.
typedef TomSecretsStateRollback = ({
  List<String> restored,
  String? service,
  Map<String, int> stateVersion,
});

/// **[D]** `tsm state rollback` (protocol.md 6.31): every backup the last
/// migration forward kept is put back over its file and the manifest
/// returns to the versions before it, so the service version that wrote
/// them (`previous.service`) reads the data directory again. The caller
/// makes sure no service of it runs. Throws [StateError] when there is
/// nothing to roll back to (no manifest, no migration since the last good
/// start) or a backup is missing (then nothing is changed).
Future<TomSecretsStateRollback> tomSecretsStateRollback(
  String dataDirectory,
) async {
  final manifest = await TomSecretsStateManifest.read(dataDirectory);
  final previous = manifest?.previous;
  if (manifest == null || previous == null) {
    throw StateError(
      'nothing to roll back to: the state of $dataDirectory was not migrated '
      'since the last good start',
    );
  }
  for (final b in manifest.backups) {
    if (!await File(tomSecretsStatePath(dataDirectory, b.backup)).exists()) {
      throw StateError('the backup ${b.backup} is missing');
    }
  }
  final restored = <String>[];
  for (final b in manifest.backups) {
    await File(
      tomSecretsStatePath(dataDirectory, b.backup),
    ).rename(tomSecretsStatePath(dataDirectory, b.file));
    restored.add(b.file);
  }
  await TomSecretsStateManifest(
    stateVersion: previous.stateVersion,
    service: previous.service,
  ).write(dataDirectory);
  return (
    restored: restored,
    service: previous.service.isEmpty ? null : previous.service,
    stateVersion: previous.stateVersion,
  );
}

/// The state as `status` reports it (protocol.md 6.31, 6.32): the
/// components' versions, and after a migration not yet confirmed by a good
/// start where it came from and that `tsm state rollback` returns to it.
Map<String, Object?> tomSecretsStateStatus(TomSecretsStateManifest manifest) =>
    {
      'versions': manifest.stateVersion,
      if (manifest.previous case final p?)
        'migratedFrom': {
          'service': p.service,
          'stateVersion': p.stateVersion,
          'at': ?manifest.migrated?.toIso8601String(),
          'backups': manifest.backups.length,
          // Whether the services before state versions read the state as it is
      // now (every component at a format they read); else only the
      // backups are a state they read.
      'olderReads': tomSecretsOlderServicesRead(manifest.stateVersion),
      'rollback': 'tsm state rollback',
        },
    };

/// The highest format of each component the services before state
/// versions read: version 1 of every component only adds its version, a
/// field they skip.
const Map<String, int> tomSecretsReadByOlderServices = {
  'container': 1,
  'trust': 1,
  'hostKeys': 1,
  'groupKeys': 1,
  'audit': 1,
  'storeHeads': 1,
};

/// Whether a state of [versions] is one the services before state versions
/// still read ([tomSecretsReadByOlderServices]).
bool tomSecretsOlderServicesRead(Map<String, int> versions) => versions.entries
    .every((e) => e.value <= (tomSecretsReadByOlderServices[e.key] ?? 0));

/// The path of [relative] (`/`-separated) in [dataDirectory].
String tomSecretsStatePath(String dataDirectory, String relative) =>
    '$dataDirectory${Platform.pathSeparator}'
    '${relative.replaceAll('/', Platform.pathSeparator)}';
