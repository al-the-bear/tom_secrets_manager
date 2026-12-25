// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The server groups an approver writes (protocol.md 6.28), as the
/// primary vault keeps them for every approver device of the user:
///
/// - `.tom-secrets/server-groups`: one entry per group, its control
///   location (where `hosts/groups/<group>.tsmx` lives), the layout and
///   whether its members are read-only servers;
/// - `.tom-secrets/enroll-tokens`: one entry per enrollment token (6.27),
///   its proof key as the password, the group and expiry beside it. The
///   proof key never goes into the group key file, so the members cannot
///   check, or forge, a token.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:tom_kdbx_store/tom_kdbx_store.dart';

import 'control_location.dart' show TomSecretsServerLayout;
import 'enrollment.dart' show TomSecretsEnrollStore, tomSecretsGroupIdPattern;
import 'primary.dart' show tomSecretsProductGroup;

/// The group below the product group the server groups go to.
const String tomSecretsServerGroupsGroup = 'server-groups';

/// The group below the product group the tokens' proof keys go to.
const String tomSecretsEnrollTokensGroup = 'enroll-tokens';

const _record = KdbxKey('tsm.group');
const _tokenGroup = KdbxKey('tsm.enroll.group');
const _tokenExpires = KdbxKey('tsm.enroll.expires');

/// The group [name] below the primary vault [file]'s `.tom-secrets`, or
/// null; with [create] made when missing.
KdbxGroup? tomSecretsProductChild(
  KdbxFile file,
  String name, {
  bool create = false,
}) {
  final root = file.body.rootGroup;
  var product = root.groups
      .where((g) => g.name.get() == tomSecretsProductGroup)
      .firstOrNull;
  if (product == null) {
    if (!create) return null;
    product = file.createGroup(parent: root, name: tomSecretsProductGroup);
  }
  final group = product.groups.where((g) => g.name.get() == name).firstOrNull;
  if (group != null || !create) return group;
  return file.createGroup(parent: product, name: name);
}

// The default of copyWith's members that may be set to null.
const Object _keep = Object();

/// **[D]** A server group as the approvers record it: its [control]
/// location (a folder locator; null beside the primary), [layout],
/// whether its members are [readOnly] servers, when and by whom it was
/// created, and a move of its control location in progress.
final class TomSecretsServerGroup {
  /// The group [group].
  const TomSecretsServerGroup({
    required this.group,
    required this.created,
    required this.createdBy,
    this.control,
    this.layout,
    this.readOnly = true,
    this.store,
    this.movedFrom,
    this.followed = const [],
  });

  /// Its id.
  final String group;

  /// The control location, or null (beside the primary).
  final String? control;

  /// The layout of the control location.
  final TomSecretsServerLayout? layout;

  /// Whether its members write to no repository.
  final bool readOnly;

  /// **[D]** The tsm server whose client admins take its machines'
  /// enrollment requests (`POST /v1/enroll`, protocol.md 6.27), or null.
  final TomSecretsEnrollStore? store;

  /// **[D]** While its control location moves (protocol.md 6.28): the
  /// group key file's old locator, where a pointer to the new one waits
  /// until every active member reported the new place; else null.
  final String? movedFrom;

  /// **[D]** The members that reported the new place of a move in
  /// progress.
  final List<String> followed;

  /// This record with [control], [layout], [movedFrom] and [followed].
  TomSecretsServerGroup copyWith({
    String? control,
    TomSecretsServerLayout? layout,
    Object? movedFrom = _keep,
    List<String>? followed,
  }) => TomSecretsServerGroup(
    group: group,
    created: created,
    createdBy: createdBy,
    control: control ?? this.control,
    layout: layout ?? this.layout,
    readOnly: readOnly,
    store: store,
    movedFrom: identical(movedFrom, _keep)
        ? this.movedFrom
        : movedFrom as String?,
    followed: followed ?? this.followed,
  );

  /// When it was created.
  final DateTime created;

  /// The device that created it.
  final String createdBy;

  Map<String, Object?> _toJson() => {
    'control': ?control,
    'layout': ?layout?.wireName,
    'readOnly': readOnly,
    if (store case final s?)
      'store': {
        'server': '${s.server}',
        'identity': base64.encode(s.identity),
        'client': s.client,
        'realm': s.realm,
      },
    'created': created.toUtc().toIso8601String(),
    'createdBy': createdBy,
    'movedFrom': ?movedFrom,
    if (followed.isNotEmpty) 'followed': followed,
  };

  static TomSecretsServerGroup? _fromJson(String group, String? text) {
    if (text == null) return null;
    try {
      final j = (jsonDecode(text) as Map).cast<String, Object?>();
      return TomSecretsServerGroup(
        group: group,
        control: j['control'] as String?,
        layout: TomSecretsServerLayout.of(j['layout'] as String?),
        readOnly: j['readOnly'] != false,
        store: switch (j['store']) {
          {
            'server': final String server,
            'identity': final String identity,
            'client': final String client,
            'realm': final String realm,
          } =>
            (
              server: Uri.parse(server),
              identity: base64.decode(identity),
              client: client,
              realm: realm,
            ),
          _ => null,
        },
        created: DateTime.parse(j['created']! as String).toUtc(),
        createdBy: j['createdBy']! as String,
        movedFrom: j['movedFrom'] as String?,
        followed: [for (final f in (j['followed'] as List? ?? const [])) '$f'],
      );
    } on Object {
      return null;
    }
  }

  @override
  String toString() => 'TomSecretsServerGroup($group, $control)';
}

/// **[D]** The server groups of the primary vault [file].
final class TomSecretsServerGroups {
  /// The groups of [file].
  TomSecretsServerGroups(this.file);

  /// The primary vault.
  final KdbxFile file;

  /// Every group, by id.
  List<TomSecretsServerGroup> list() => [
    for (final e
        in tomSecretsProductChild(file, tomSecretsServerGroupsGroup)?.entries ??
            const <KdbxEntry>[])
      if (e.label case final group?
          when tomSecretsGroupIdPattern.hasMatch(group))
        ?TomSecretsServerGroup._fromJson(
          group,
          e.getString(_record)?.getText(),
        ),
  ];

  /// The group [group], or null.
  TomSecretsServerGroup? of(String group) =>
      list().where((g) => g.group == group).firstOrNull;

  /// Keeps [record] (replacing the group's).
  void put(TomSecretsServerGroup record) {
    final group = tomSecretsProductChild(
      file,
      tomSecretsServerGroupsGroup,
      create: true,
    )!;
    var entry = group.entries.where((e) => e.label == record.group).firstOrNull;
    if (entry == null) {
      entry = KdbxEntry.create(file, group);
      group.addEntry(entry);
      entry.label = record.group;
    }
    final target = entry;
    target.modify(
      () => target.setString(_record, PlainValue(jsonEncode(record._toJson()))),
    );
  }

  /// Removes the group [group]; whether there was one.
  bool remove(String group) {
    final g = tomSecretsProductChild(file, tomSecretsServerGroupsGroup);
    if (g == null) return false;
    final same = [
      for (final e in g.entries)
        if (e.label == group) e,
    ];
    for (final e in same) {
      file.deletePermanently(e);
    }
    return same.isNotEmpty;
  }
}

/// **[D]** An enrollment token's proof key as the approvers keep it.
typedef TomSecretsEnrollTokenKey = ({
  String id,
  String group,
  Uint8List proofKey,
  DateTime expires,
});

/// **[D]** The proof keys of the enrollment tokens in the primary vault
/// [file] (`.tom-secrets/enroll-tokens`).
final class TomSecretsEnrollTokenKeys {
  /// The proof keys of [file].
  TomSecretsEnrollTokenKeys(this.file);

  /// The primary vault.
  final KdbxFile file;

  /// Every proof key.
  List<TomSecretsEnrollTokenKey> list() => [
    for (final e
        in tomSecretsProductChild(file, tomSecretsEnrollTokensGroup)?.entries ??
            const <KdbxEntry>[])
      if ((
            e.label,
            e.getString(KdbxKeyCommon.PASSWORD)?.getText(),
            e.getString(_tokenGroup)?.getText(),
            DateTime.tryParse(e.getString(_tokenExpires)?.getText() ?? ''),
          )
          case (
            final String id,
            final String key,
            final String group,
            final DateTime expires,
          ))
        (
          id: id,
          group: group,
          proofKey: base64.decode(key),
          expires: expires.toUtc(),
        ),
  ];

  /// The proof key of token [id], or null.
  TomSecretsEnrollTokenKey? of(String id) =>
      list().where((k) => k.id == id).firstOrNull;

  /// Keeps the proof key of token [id] of [group], expiring [expires].
  void put(
    String id, {
    required String group,
    required List<int> proofKey,
    required DateTime expires,
  }) {
    final g = tomSecretsProductChild(
      file,
      tomSecretsEnrollTokensGroup,
      create: true,
    )!;
    final entry = KdbxEntry.create(file, g);
    g.addEntry(entry);
    entry.label = id;
    entry.modify(() {
      entry.setString(
        KdbxKeyCommon.PASSWORD,
        ProtectedValue.fromString(base64.encode(proofKey)),
      );
      entry.setString(_tokenGroup, PlainValue(group));
      entry.setString(
        _tokenExpires,
        PlainValue(expires.toUtc().toIso8601String()),
      );
    });
  }

  /// Removes the proof key of token [id] (used, or expired); whether there
  /// was one.
  bool remove(String id) {
    final g = tomSecretsProductChild(file, tomSecretsEnrollTokensGroup);
    if (g == null) return false;
    final same = [
      for (final e in g.entries)
        if (e.label == id) e,
    ];
    for (final e in same) {
      file.deletePermanently(e);
    }
    return same.isNotEmpty;
  }

  /// Removes the proof keys expired at [now]; how many.
  int prune(DateTime now) {
    var removed = 0;
    for (final k in list()) {
      if (!now.toUtc().isBefore(k.expires) && remove(k.id)) removed++;
    }
    return removed;
  }
}
