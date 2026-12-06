// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Age reminders for the secrets programs use (tsm_vuln28,
/// configuration.md, The maximum age of system secrets).
///
/// Every entry of a `system` vault has a maximum age: the vault's
/// `tsm.maxAgeDays` (its metadata entry; default
/// [tomSecretsDefaultMaxAgeDays], 365), which an entry's own
/// `tsm.maxAgeDays` overrides. The age is counted from the last change of
/// the entry's secret material ([tomSecretsSecretChanged]): its Password, or
/// for a typed key (SSH key, certificate, PGP key), and for an entry whose
/// only secret is an attachment (a GitHub App derivation source's
/// `github-app.pem`), its attachments. A derivation source (tsm_vuln24)
/// counts like any entry; the credentials derived from it are never
/// entries and are not counted.
///
/// A `development` vault's entries get no reminders, on every profile,
/// unless the device opts in (`security.ageReminders: true`); personal and
/// shared vaults get none. A device setting (`secretMaxAgeDays`) shortens
/// every age, never lengthens one.
library;

import 'package:tom_kdbx_store/tom_kdbx_store.dart';

import 'export.dart';
import 'mapping.dart';
import 'metadata.dart';

/// The field holding a maximum age in days, on a vault's metadata entry
/// (every entry of the vault) and on an entry (that entry alone).
const KdbxKey tomSecretsMaxAgeField = KdbxKey('tsm.maxAgeDays');

/// The maximum age of a system secret when neither its vault nor the entry
/// names one (days).
const int tomSecretsDefaultMaxAgeDays = 365;

/// How many days before its maximum age a secret is reminded of.
const int tomSecretsSecretAgeWarningDays = 30;

/// A maximum age in days read from [text]: a positive whole number, else
/// null (absent or unreadable: the next level's age holds).
int? tomSecretsMaxAgeDaysOf(String? text) {
  final days = int.tryParse(text?.trim() ?? '');
  return days != null && days > 0 ? days : null;
}

/// Whether the entries of a vault of [kind] get age reminders: a `system`
/// vault's always, a `development` vault's only where the device opts in
/// ([development], the setting `security.ageReminders: true`), the others'
/// never.
bool tomSecretsAgeRemindersApply(
  TomSecretsVaultKind kind, {
  bool development = false,
}) =>
    kind == TomSecretsVaultKind.system ||
    (kind == TomSecretsVaultKind.development && development);

/// Whether [entry]'s secret material is its attachments rather than its
/// Password: a typed key, or an entry without a Password that holds
/// attachments.
bool _attachmentMaterial(KdbxEntry entry) {
  final type = TomSecretsEntryType.of(
    entry.getString(TomSecretsEntryFields.type)?.getText(),
  );
  if (type == TomSecretsEntryType.sshKey ||
      type == TomSecretsEntryType.certificate ||
      type == TomSecretsEntryType.pgpKey) {
    return true;
  }
  final password = entry.getString(KdbxKeyCommon.PASSWORD)?.getText() ?? '';
  return password.isEmpty && entry.binaryEntries.isNotEmpty;
}

/// Whether [entry] holds any secret material ([attachments] or its
/// Password).
bool _hasMaterial(KdbxEntry entry, {required bool attachments}) => attachments
    ? entry.binaryEntries.isNotEmpty
    : (entry.getString(KdbxKeyCommon.PASSWORD)?.getText() ?? '').isNotEmpty;

/// Whether [a] and [b] hold the same secret material ([attachments] or the
/// Password); attachments compared by name and bytes (a shared buffer at
/// once).
bool _sameMaterial(KdbxEntry a, KdbxEntry b, {required bool attachments}) {
  if (!attachments) {
    return (a.getString(KdbxKeyCommon.PASSWORD)?.getText() ?? '') ==
        (b.getString(KdbxKeyCommon.PASSWORD)?.getText() ?? '');
  }
  final left = {for (final e in a.binaryEntries) e.key.key: e.value.value};
  final right = {for (final e in b.binaryEntries) e.key.key: e.value.value};
  if (left.length != right.length) return false;
  for (final MapEntry(:key, value: bytes) in left.entries) {
    final other = right[key];
    if (other == null) return false;
    if (identical(bytes, other)) continue;
    if (bytes.length != other.length) return false;
    for (var i = 0; i < bytes.length; i++) {
      if (bytes[i] != other[i]) return false;
    }
  }
  return true;
}

/// When [entry]'s secret material was last changed: the save time of the
/// oldest version, back from the current one, that still holds it (its
/// history as far as it is kept). Null when the entry carries no times.
DateTime? tomSecretsSecretChanged(KdbxEntry entry) {
  final attachments = _attachmentMaterial(entry);
  var changed = entry.times.lastModificationTime.get();
  for (final version in entry.history.reversed) {
    if (!_sameMaterial(entry, version, attachments: attachments)) break;
    changed = version.times.lastModificationTime.get() ?? changed;
  }
  return changed?.toUtc();
}

/// One entry's age against its maximum.
final class TomSecretsSecretAge {
  /// [entry] of [store], its material changed at [changed], allowed
  /// [maxAgeDays].
  const TomSecretsSecretAge({
    required this.store,
    required this.entry,
    required this.changed,
    required this.maxAgeDays,
    this.path = const [],
  });

  /// The store.
  final String store;

  /// The groups above the entry, below the root.
  final List<String> path;

  /// The entry.
  final KdbxEntry entry;

  /// When its secret material was last changed (UTC).
  final DateTime changed;

  /// Its maximum age in days, the device setting applied.
  final int maxAgeDays;

  /// When it reaches its maximum age (UTC).
  DateTime get due => changed.add(Duration(days: maxAgeDays));

  /// The entry's title.
  String get title => entry.label ?? '';

  /// Its reference: `<store>/<group path>/<title>`.
  String get reference => [store, ...path, title].join('/');

  /// The key the reminders name it by: `secret-age:<reference>`.
  String get key => 'secret-age:$reference';

  /// Whether it is reminded of at [now]: from
  /// [tomSecretsSecretAgeWarningDays] before [due] on.
  bool remindedAt(DateTime now) => !now.toUtc().isBefore(
    due.subtract(const Duration(days: tomSecretsSecretAgeWarningDays)),
  );
}

/// The ages of [file]'s entries (the vault [store]), each with its maximum:
/// the entry's `tsm.maxAgeDays`, else the vault's, else
/// [tomSecretsDefaultMaxAgeDays]; [deviceMaxAgeDays] shortens every one of
/// them, never lengthens one. Empty when the vault's kind gets no
/// reminders ([tomSecretsAgeRemindersApply]; [development] the device's
/// opt-in). The recycle bin, the product's own groups and the metadata
/// entry are left out, and so is an entry without secret material or
/// without times.
List<TomSecretsSecretAge> tomSecretsSecretAges(
  KdbxFile file, {
  required String store,
  int? deviceMaxAgeDays,
  bool development = false,
}) {
  final TomSecretsVaultKind kind;
  try {
    kind = TomSecretsMetadata.read(file).kind;
  } on TomSecretsMetadataException {
    return const [];
  }
  if (!tomSecretsAgeRemindersApply(kind, development: development)) {
    return const [];
  }
  final vaultDays = tomSecretsMaxAgeDaysOf(
    tomSecretsMetadataEntry(file)?.getString(tomSecretsMaxAgeField)?.getText(),
  );
  final device = deviceMaxAgeDays != null && deviceMaxAgeDays > 0
      ? deviceMaxAgeDays
      : null;
  final out = <TomSecretsSecretAge>[];
  for (final (entry, path) in tomSecretsExportEntries(file)) {
    if (!_hasMaterial(entry, attachments: _attachmentMaterial(entry))) {
      continue;
    }
    final changed = tomSecretsSecretChanged(entry);
    if (changed == null) continue;
    var days =
        tomSecretsMaxAgeDaysOf(
          entry.getString(tomSecretsMaxAgeField)?.getText(),
        ) ??
        vaultDays ??
        tomSecretsDefaultMaxAgeDays;
    if (device != null && device < days) days = device;
    out.add(
      TomSecretsSecretAge(
        store: store,
        entry: entry,
        changed: changed,
        maxAgeDays: days,
        path: path,
      ),
    );
  }
  return out;
}
