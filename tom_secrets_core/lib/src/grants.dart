// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The grants group of the primary vault (part-structure, DP-19):
/// `tsm.grants/<host>`, one entry per signed object (a grant, a revocation,
/// an approval record, a key-change statement), its members as string
/// fields and its signature list as JSON, so the desktop app shows and
/// revokes the grants of every host. References never resolve into it.
library;

import 'dart:convert';

import 'package:tom_kdbx_store/tom_kdbx_store.dart';
import 'package:tom_secrets_age/tom_secrets_age.dart';

import 'mapping.dart';

/// The kind of a signed object in the grants group.
enum TomSecretsSignedKind {
  /// A grant (7.3).
  grant('grant', TomSecretsSignedLabels.grant),

  /// A revocation.
  revocation('revocation', TomSecretsSignedLabels.revoke),

  /// An approval record (an answer to a waiting code).
  approval('approval', TomSecretsSignedLabels.approval),

  /// A key-change statement.
  keyChange('keychange', TomSecretsSignedLabels.keyChange);

  const TomSecretsSignedKind(this.wireName, this.label);

  /// The `tsm.kind` field's value.
  final String wireName;

  /// The signed object's domain label.
  final String label;

  /// The members besides the signed ones of its label that the entry keeps
  /// (`expires` is signed under [TomSecretsSignedLabels.grantExpiring],
  /// `unit` under [TomSecretsSignedLabels.grantUnit]).
  static const extraFields = ['lastUsed', 'expires', 'unit'];
}

/// How long a grant holds from when it is signed (protocol.md 7.3): it
/// names its end as `expires`.
const Duration tomSecretsGrantLifetime = Duration(days: 365);

/// A grant still used this close to its end is signed again for another
/// [tomSecretsGrantLifetime] by the host it applies to.
const Duration tomSecretsGrantRenewWithin = Duration(days: 30);

/// The field naming an entry's kind.
const String _kindField = 'tsm.kind';

const String _signaturesField = 'signatures';

/// Where the signed objects of a host's allow list are kept (grants,
/// revocations, approval records, key-change statements): the primary's
/// `tsm.grants/<host>` ([TomSecretsGrantsGroup]), or a server's key file
/// (`TomSecretsHostKeysGrants`, protocol.md 6.10).
abstract interface class TomSecretsGrantStore {
  /// The objects of [kind] of [host], as stored (signatures not checked).
  List<Map<String, Object?>> read(String host, TomSecretsSignedKind kind);

  /// Writes [object] (of [kind], signed) for [host], replacing the same
  /// object (a grant by its id, a revocation by its grant, an approval
  /// record by its code, a key change by its new key).
  void write(
    String host,
    TomSecretsSignedKind kind,
    Map<String, Object?> object,
  );

  /// Removes [kind]'s object [o] of [host] (matched as [write] matches);
  /// whether one was there.
  bool remove(String host, TomSecretsSignedKind kind, Map<String, Object?> o);
}

/// The key under which a [TomSecretsGrantStore] keeps [o] of [kind]: one
/// object per key.
String tomSecretsSignedObjectKey(
  TomSecretsSignedKind kind,
  Map<String, Object?> o,
) => switch (kind) {
  TomSecretsSignedKind.grant => '${o['id']}',
  TomSecretsSignedKind.revocation => 'revoke ${o['grantId']}',
  TomSecretsSignedKind.approval => 'approval ${o['code']}',
  TomSecretsSignedKind.keyChange => 'keychange ${o['newKeyId']}',
};

/// The kind of the signed object [o], by its members (an approval record
/// names a `code`, a revocation a `grantId`, a key-change statement an
/// `oldKeyId`, a grant a `subject`), or null.
TomSecretsSignedKind? tomSecretsSignedKindOf(Map<String, Object?> o) =>
    switch (o) {
      {'code': _} => TomSecretsSignedKind.approval,
      {'grantId': _} => TomSecretsSignedKind.revocation,
      {'oldKeyId': _} => TomSecretsSignedKind.keyChange,
      {'subject': _} => TomSecretsSignedKind.grant,
      _ => null,
    };

/// The grants group of a primary vault [file].
final class TomSecretsGrantsGroup implements TomSecretsGrantStore {
  /// The group of [file].
  TomSecretsGrantsGroup(this.file);

  /// The primary vault.
  final KdbxFile file;

  KdbxGroup? _group(String host, {bool create = false}) {
    final root = file.body.rootGroup;
    var grants = root.groups
        .where((g) => g.name.get() == tomSecretsGrantsGroup)
        .firstOrNull;
    if (grants == null) {
      if (!create) return null;
      grants = file.createGroup(parent: root, name: tomSecretsGrantsGroup);
    }
    var hostGroup = grants.groups
        .where((g) => g.name.get() == host)
        .firstOrNull;
    if (hostGroup == null && create) {
      hostGroup = file.createGroup(parent: grants, name: host);
    }
    return hostGroup;
  }

  /// The hosts that have a subgroup.
  List<String> get hosts {
    final grants = file.body.rootGroup.groups
        .where((g) => g.name.get() == tomSecretsGrantsGroup)
        .firstOrNull;
    return [
      for (final g in grants?.groups ?? const <KdbxGroup>[]) g.name.get() ?? '',
    ];
  }

  static String _titleOf(TomSecretsSignedKind kind, Map<String, Object?> o) =>
      tomSecretsSignedObjectKey(kind, o);

  /// The objects of [kind] in [host]'s subgroup, as stored (signatures not
  /// yet checked: the reader accepts them against its recorded keys).
  @override
  List<Map<String, Object?>> read(String host, TomSecretsSignedKind kind) {
    final group = _group(host);
    if (group == null) return const [];
    final out = <Map<String, Object?>>[];
    for (final entry in group.entries) {
      if (entry.getString(const KdbxKey(_kindField))?.getText() !=
          kind.wireName) {
        continue;
      }
      String? text(String name) => entry.getString(KdbxKey(name))?.getText();
      final object = <String, Object?>{};
      for (final name in [
        ...tomSecretsSignedFields[kind.label]!,
        ...TomSecretsSignedKind.extraFields,
      ]) {
        final value = text(name);
        if (value == null) continue;
        object[name] = name == 'pin' && value.startsWith('{')
            ? jsonDecode(value)
            : value;
      }
      try {
        object[_signaturesField] = jsonDecode(text(_signaturesField) ?? '[]');
      } on FormatException {
        object[_signaturesField] = const [];
      }
      out.add(object);
    }
    return out;
  }

  /// Writes [object] (of [kind], signed) into [host]'s subgroup, replacing
  /// an entry for the same object.
  @override
  void write(
    String host,
    TomSecretsSignedKind kind,
    Map<String, Object?> object,
  ) {
    final group = _group(host, create: true)!;
    final title = _titleOf(kind, object);
    var entry = group.entries
        .where(
          (e) =>
              e.label == title &&
              e.getString(const KdbxKey(_kindField))?.getText() ==
                  kind.wireName,
        )
        .firstOrNull;
    if (entry == null) {
      entry = KdbxEntry.create(file, group);
      group.addEntry(entry);
    }
    entry
      ..setString(KdbxKeyCommon.TITLE, PlainValue(title))
      ..setString(const KdbxKey(_kindField), PlainValue(kind.wireName));
    for (final name in [
      ...tomSecretsSignedFields[kind.label]!,
      ...TomSecretsSignedKind.extraFields,
    ]) {
      final value = object[name];
      if (value == null) continue;
      entry.setString(
        KdbxKey(name),
        PlainValue(value is String ? value : jsonEncode(value)),
      );
    }
    entry.setString(
      const KdbxKey(_signaturesField),
      PlainValue(jsonEncode(object[_signaturesField] ?? const [])),
    );
  }

  /// **[D]** Removes the grants and approval records [device] signed, of
  /// every host: after [device] was paired again with a new approver key
  /// they carry its old key's signatures, which no reader takes any more.
  /// Revocations and key-change statements stay (a revocation dropped
  /// could only ever make a grant count again). How many were removed.
  int forgetSignedBy(String device) {
    final grants = file.body.rootGroup.groups
        .where((g) => g.name.get() == tomSecretsGrantsGroup)
        .firstOrNull;
    var removed = 0;
    for (final host in grants?.groups ?? const <KdbxGroup>[]) {
      for (final entry in [...host.entries]) {
        final kind = entry.getString(const KdbxKey(_kindField))?.getText();
        if (kind != TomSecretsSignedKind.grant.wireName &&
            kind != TomSecretsSignedKind.approval.wireName) {
          continue;
        }
        if (entry.getString(const KdbxKey('approver'))?.getText() != device) {
          continue;
        }
        file.deletePermanently(entry);
        removed++;
      }
    }
    return removed;
  }

  /// Sets the unsigned `lastUsed` of the grant [grantId] in [host]'s
  /// subgroup (protocol.md 7.3); whether the grant was there.
  bool setLastUsed(String host, String grantId, DateTime time) {
    final entry = _group(host)?.entries
        .where(
          (e) =>
              e.label == grantId &&
              e.getString(const KdbxKey(_kindField))?.getText() ==
                  TomSecretsSignedKind.grant.wireName,
        )
        .firstOrNull;
    if (entry == null) return false;
    entry.setString(
      const KdbxKey('lastUsed'),
      PlainValue(time.toUtc().toIso8601String()),
    );
    return true;
  }

  /// Removes [kind]'s entry of [title] (as [read] names it) from [host]'s
  /// subgroup; whether one was there.
  @override
  bool remove(String host, TomSecretsSignedKind kind, Map<String, Object?> o) {
    final group = _group(host);
    if (group == null) return false;
    final title = _titleOf(kind, o);
    final entry = group.entries
        .where(
          (e) =>
              e.label == title &&
              e.getString(const KdbxKey(_kindField))?.getText() ==
                  kind.wireName,
        )
        .firstOrNull;
    if (entry == null) return false;
    // Deleted for good and recorded as deleted, so a merge does not bring
    // the entry back.
    file.deletePermanently(entry);
    return true;
  }
}
