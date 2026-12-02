// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A vault's version (protocol.md 6.8, decision 61): a counter in the KDBX
/// meta custom data (`tsm.version`), raised on every write. It lies inside
/// the encrypted file, so only a holder of the vault's keys can raise it: a
/// writer of the repository without them can commit an older file, never a
/// higher version. Each device keeps the highest version it has seen per
/// vault ([TomSecretsKnownVersions], in its device settings container) and
/// takes no file below it as current.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:tom_kdbx_store/tom_kdbx_store.dart';

/// The meta custom-data key of the version.
const String tomSecretsVersionKey = 'tsm.version';

/// The version of [file]: 0 for a file written before versions were kept.
int tomSecretsVaultVersionOf(KdbxFile file) =>
    int.tryParse(file.body.meta.customData[tomSecretsVersionKey] ?? '') ?? 0;

/// Sets [file]'s version to [version] (a merge's, the higher of its sides).
void tomSecretsSetVaultVersion(KdbxFile file, int version) =>
    file.body.meta.customData[tomSecretsVersionKey] = '$version';

/// Raises [file]'s version by one, to above [atLeast] when that is higher:
/// what every write does before [KdbxFile.save].
int tomSecretsBumpVaultVersion(KdbxFile file, {int atLeast = 0}) {
  final current = tomSecretsVaultVersionOf(file);
  final next = (current > atLeast ? current : atLeast) + 1;
  tomSecretsSetVaultVersion(file, next);
  return next;
}

/// [file]'s bytes as written: its version raised ([tomSecretsBumpVaultVersion])
/// first.
Future<Uint8List> tomSecretsSaveVersioned(KdbxFile file) {
  tomSecretsBumpVaultVersion(file);
  return file.save();
}

/// A file older than the newest this device has seen of its vault: a
/// writer of the repository committed an earlier file again (a rollback).
final class TomSecretsRolledBackException implements Exception {
  /// The vault at [locator] at [found], where this device knew [known].
  const TomSecretsRolledBackException(
    this.locator, {
    required this.known,
    required this.found,
  });

  /// The vault's locator.
  final String locator;

  /// The highest version this device has seen.
  final int known;

  /// The version of the file found.
  final int found;

  @override
  String toString() =>
      'TomSecretsRolledBackException: $locator is at version $found, '
      'older than the version $known this device has seen';
}

/// The highest version this device has seen of each vault, by locator
/// (kept in the device settings container, handed to a paired device).
final class TomSecretsKnownVersions {
  /// [versions] by locator.
  TomSecretsKnownVersions([Map<String, int>? versions])
    : _versions = {...?versions};

  /// From its JSON (`{locator: version}`); entries that are not a version
  /// are left out.
  factory TomSecretsKnownVersions.fromJson(Object? json) =>
      TomSecretsKnownVersions({
        if (json is Map)
          for (final MapEntry(:key, :value) in json.entries)
            if (key is String && value is int && value > 0) key: value,
      });

  /// From its JSON text, or empty for null.
  factory TomSecretsKnownVersions.parse(String? text) =>
      TomSecretsKnownVersions.fromJson(text == null ? null : jsonDecode(text));

  final Map<String, int> _versions;

  /// The highest version seen of [locator], 0 when none.
  int of(String locator) => _versions[locator] ?? 0;

  /// Every vault's version.
  Map<String, int> get all => Map.unmodifiable(_versions);

  /// Records [version] of [locator]; whether it was higher than the one
  /// known (and so changed this record).
  bool see(String locator, int version) {
    if (version <= of(locator)) return false;
    _versions[locator] = version;
    return true;
  }

  /// Sets [locator] to [version] even when it is lower: the user took an
  /// older file on purpose (`history.resolve`).
  void accept(String locator, int version) => _versions[locator] = version;

  /// Takes the higher version of each vault of [other]; whether anything
  /// changed.
  bool merge(TomSecretsKnownVersions other) {
    var changed = false;
    for (final MapEntry(:key, :value) in other._versions.entries) {
      changed = see(key, value) || changed;
    }
    return changed;
  }

  /// Its JSON.
  Map<String, int> toJson() => Map.of(_versions);
}
