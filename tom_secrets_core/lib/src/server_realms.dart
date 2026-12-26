// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A direct-access realm adopted by a tsm server (protocol.md 6.20):
/// its repository registered as a `github` realm there, nothing copied.
/// Every device of the realm reads the record from the primary
/// (`.tom-secrets/server-realms`, one entry per repository) and, once it
/// uses the server, reaches the repository's vaults through it: a
/// `github:<owner>/<repo>/<path>` locator is served as
/// `tsm:<server>/<client>/<realm>/<path>` with the realm key the record
/// keeps. A device that uses the server keeps a copy of the record in its
/// keychain, so the primary itself is fetched through the server before it
/// is open.
library;

import 'dart:convert';

import 'package:tom_kdbx_store/tom_kdbx_store.dart';

import 'locator.dart';
import 'primary.dart' show tomSecretsProductGroup;

/// The group below the product group the adopted realms' records go to.
const String tomSecretsServerRealmsGroup = 'server-realms';

/// **[D]** The keychain handle of the list of the repositories (or server
/// realms) a device keeps a record of ([tomSecretsServerRealmHandle]), a
/// JSON list.
const String tomSecretsServerRealmsIndexHandle = 'tsm.server-realms';

/// **[D]** The file in a data directory naming the addresses its tsm servers
/// are reached at when not at their public addresses (protocol.md 6.22 R2):
/// `{<public address>: <address>}`. No secret.
const String tomSecretsServerReachFile = 'server-reach.json';

/// The keychain handle of the record a device that uses the server keeps
/// for [repository] (`owner/name`).
String tomSecretsServerRealmHandle(String repository) =>
    'tsm.server-realm.$repository';

/// **[D]** A repository adopted as a server's `github` realm.
final class TomSecretsServerRealm {
  /// [repository] (`owner/name`) served as [realm] of [client] by the tsm
  /// server at [address] (`https://<host>[:<port>]`, or
  /// `tunnel+https://<relay>/<server>`), whose identity key (base64) is
  /// [serverIdentity]; every device of the user opens it with the realm key
  /// [realmDevice] / [realmKey] (base64 seeds). [serverOnly] once parallel
  /// access ended; [adopted] when it was adopted.
  const TomSecretsServerRealm({
    required this.repository,
    required this.address,
    required this.client,
    required this.realm,
    required this.serverIdentity,
    required this.realmDevice,
    required this.realmKey,
    this.serverOnly = false,
    this.adopted,
  });

  /// From its JSON; throws [FormatException] for a record without its
  /// fields.
  factory TomSecretsServerRealm.fromJson(Map<String, Object?> json) {
    String field(String k) {
      final v = json[k];
      if (v is! String || v.isEmpty) {
        throw FormatException('a server realm record without $k');
      }
      return v;
    }

    return TomSecretsServerRealm(
      repository: field('repository'),
      address: field('address'),
      client: field('client'),
      realm: field('realm'),
      serverIdentity: field('serverIdentity'),
      realmDevice: field('realmDevice'),
      realmKey: field('realmKey'),
      serverOnly: json['serverOnly'] == true,
      adopted: DateTime.tryParse('${json['adopted'] ?? ''}'),
    );
  }

  /// `owner/name`.
  final String repository;

  /// The server's address.
  final String address;

  /// The client on the server.
  final String client;

  /// The realm of [client].
  final String realm;

  /// The server's identity key (base64), pinned.
  final String serverIdentity;

  /// The realm key's device name.
  final String realmDevice;

  /// The realm key's seeds (base64).
  final String realmKey;

  /// Whether only the server reaches the repository now.
  final bool serverOnly;

  /// When it was adopted.
  final DateTime? adopted;

  /// `tsm:<address>/<client>/<realm>`: the realm's locator without a path.
  String get realmLocator => 'tsm:$address/$client/$realm';

  /// The `tsm:` locator the vault at [locator] is served under, or null
  /// when [locator] is no vault of this repository (another repository,
  /// another branch than the default, not a `github:` locator).
  String? tsmLocatorFor(String locator) {
    final TomSecretsVaultLocator at;
    try {
      at = TomSecretsVaultLocator.parse(locator);
    } on TomSecretsLocatorException {
      return null;
    }
    if (at is! TomSecretsGitHubLocator ||
        at.repositorySlug != repository ||
        at.branch != null) {
      return null;
    }
    try {
      return TomSecretsTsmLocator.parse('$realmLocator/${at.path}').text;
    } on TomSecretsLocatorException {
      return null;
    }
  }

  /// This record with [serverOnly] set.
  TomSecretsServerRealm withServerOnly(bool serverOnly) =>
      TomSecretsServerRealm(
        repository: repository,
        address: address,
        client: client,
        realm: realm,
        serverIdentity: serverIdentity,
        realmDevice: realmDevice,
        realmKey: realmKey,
        serverOnly: serverOnly,
        adopted: adopted,
      );

  /// Its JSON (holding the realm key: kept protected).
  Map<String, Object?> toJson() => {
    'repository': repository,
    'address': address,
    'client': client,
    'realm': realm,
    'serverIdentity': serverIdentity,
    'realmDevice': realmDevice,
    'realmKey': realmKey,
    if (serverOnly) 'serverOnly': true,
    'adopted': ?adopted?.toUtc().toIso8601String(),
  };
}

/// **[D]** The adopted realms' records in the primary vault [file]: one
/// entry per repository in `.tom-secrets/server-realms`, the record's JSON
/// its password.
final class TomSecretsServerRealms {
  /// The records of [file].
  TomSecretsServerRealms(this.file);

  /// The primary vault.
  final KdbxFile file;

  KdbxGroup? _group({bool create = false}) {
    final root = file.body.rootGroup;
    var product = root.groups
        .where((g) => g.name.get() == tomSecretsProductGroup)
        .firstOrNull;
    if (product == null) {
      if (!create) return null;
      product = file.createGroup(parent: root, name: tomSecretsProductGroup);
    }
    final group = product.groups
        .where((g) => g.name.get() == tomSecretsServerRealmsGroup)
        .firstOrNull;
    if (group != null || !create) return group;
    return file.createGroup(parent: product, name: tomSecretsServerRealmsGroup);
  }

  /// Every record; an entry that does not read is left out.
  List<TomSecretsServerRealm> list() => [
    for (final e in _group()?.entries ?? const <KdbxEntry>[]) ?_read(e),
  ];

  static TomSecretsServerRealm? _read(KdbxEntry e) {
    final text = e.getString(KdbxKeyCommon.PASSWORD)?.getText();
    if (text == null || text.isEmpty) return null;
    try {
      return TomSecretsServerRealm.fromJson(
        (jsonDecode(text) as Map).cast<String, Object?>(),
      );
    } on Object {
      return null;
    }
  }

  /// The record of [repository] (`owner/name`), or null.
  TomSecretsServerRealm? of(String repository) =>
      list().where((r) => r.repository == repository).firstOrNull;

  /// Keeps [record] (replacing the one of its repository); whether
  /// anything changed.
  bool put(TomSecretsServerRealm record) {
    final text = jsonEncode(record.toJson());
    final group = _group(create: true)!;
    var entry = group.entries
        .where((e) => e.label == record.repository)
        .firstOrNull;
    if (entry?.getString(KdbxKeyCommon.PASSWORD)?.getText() == text) {
      return false;
    }
    if (entry == null) {
      entry = KdbxEntry.create(file, group);
      group.addEntry(entry);
      entry.label = record.repository;
    }
    final target = entry;
    target.modify(
      () => target.setString(
        KdbxKeyCommon.PASSWORD,
        ProtectedValue.fromString(text),
      ),
    );
    return true;
  }

  /// Removes the record of [repository]; whether there was one.
  bool remove(String repository) {
    final group = _group();
    if (group == null) return false;
    final same = [
      for (final e in group.entries)
        if (e.label == repository) e,
    ];
    for (final e in same) {
      file.deletePermanently(e);
    }
    return same.isNotEmpty;
  }
}
