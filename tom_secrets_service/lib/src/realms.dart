// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Realms on a device (protocol.md 6.15): the default realm is the
/// service itself; every further realm of `bootstrap.yaml` runs as an
/// engine of its own (`TomSecretsServiceConfig.realmEngine`), with its own
/// data directory, device settings, trust material, keys, grants,
/// approvals, audit chain, security profile and key file, reached through
/// the default realm's endpoints. This file holds what routing needs apart
/// from the service.
library;

import 'dart:convert';
import 'dart:io';

import 'package:tom_core_storage/settings.dart'
    show TomSecretStore, TomSecretStoreAvailability;
import 'package:tom_secrets_client/tom_secrets_client.dart'
    show TomSecretReference;

/// The client feature of realms in references (protocol.md 4.8, 8).
const String tomSecretsRealmsFeature = 'realms';

/// The keychain handle prefix of a further realm (protocol.md 6.15): its
/// handles are `tsm.realm.<uid>.<handle>` once its [uid] is known, before
/// that `tsm.realm.<name>.<handle>` by its local [name]. The default realm
/// keeps today's names, with or without a uid.
String tomSecretsRealmKeychainPrefix(String name, {String? uid}) =>
    'tsm.realm.${uid ?? name}.';

/// The file in a realm's data directory naming its keychain prefix, when
/// it is not the one its place gives (protocol.md 6.15): written when the
/// default realm moves (`realm.default`, its keys keep their names) and
/// before a realm without a uid is renamed. Its text is the prefix, empty
/// for today's names. No secret.
const String tomSecretsRealmKeychainNamesFile = 'keychain-names';

/// The prefix [tomSecretsRealmKeychainNamesFile] in [dataDirectory] names,
/// or null when there is none.
String? tomSecretsReadRealmKeychainNames(String dataDirectory) {
  final file = File(
    '$dataDirectory${Platform.pathSeparator}$tomSecretsRealmKeychainNamesFile',
  );
  if (!file.existsSync()) return null;
  final text = file.readAsStringSync().trim();
  return text.isEmpty || RegExp(r'^tsm\.realm\.[a-z0-9_-]+\.$').hasMatch(text)
      ? text
      : null;
}

/// Writes [prefix] as [dataDirectory]'s keychain names.
Future<void> tomSecretsWriteRealmKeychainNames(
  String dataDirectory,
  String prefix,
) async {
  await Directory(dataDirectory).create(recursive: true);
  await File(
    '$dataDirectory${Platform.pathSeparator}$tomSecretsRealmKeychainNamesFile',
  ).writeAsString(prefix);
}

/// A realm's view of the device's keychain: every handle under its prefix,
/// so two realms never read or overwrite each other's keys, and an index of
/// the handles it holds ([indexHandle]), so the realm's items can be listed
/// and removed with it (`realm.remove`). A further realm's prefix is
/// [tomSecretsRealmKeychainPrefix]; once its [uid] is known, an item still
/// under the local name is moved to the uid's name the first time it is
/// read, so a rename of the realm keeps its keys. The default realm's
/// prefix is empty ([TomSecretsRealmKeychain.named]).
final class TomSecretsRealmKeychain
    implements TomSecretStore, TomSecretStoreAvailability {
  /// [inner] under the names of the further realm [realm] (its local
  /// name), or of its [uid] when known.
  TomSecretsRealmKeychain(this.inner, this.realm, {String? uid})
    : _prefix = tomSecretsRealmKeychainPrefix(realm, uid: uid),
      _derived = true,
      _uid = uid;

  /// [inner] under [prefix] as the realm's data directory names it
  /// ([tomSecretsRealmKeychainNamesFile]; empty for today's names); the
  /// prefix stays whatever uid is recorded.
  TomSecretsRealmKeychain.named(this.inner, this.realm, String prefix)
    : _prefix = prefix,
      _derived = false;

  /// The handle of the index of the handles the realm holds (a JSON list),
  /// under its prefix.
  static const String indexHandle = 'tsm.realm-index';

  /// The device's keychain.
  final TomSecretStore inner;

  /// The realm's local name.
  final String realm;

  // Whether the prefix comes from the realm's name or uid (it follows a uid
  // recorded later) rather than from its data directory's names file.
  final bool _derived;
  String _prefix;
  String? _uid;
  String? _fallback;

  /// The prefix of the realm's handles now.
  String get prefix => _prefix;

  /// The realm's uid, once its first unlock recorded it; null before.
  String? get uid => _uid;

  /// Records the realm's uid: a prefix by the realm's name becomes the
  /// uid's, and items still under the name move when they are read.
  set uid(String? value) {
    _uid = value;
    if (!_derived || value == null) return;
    final next = tomSecretsRealmKeychainPrefix(realm, uid: value);
    if (next == _prefix) return;
    _fallback = _prefix;
    _prefix = next;
    _index = null;
  }

  Set<String>? _index;
  Future<void> _indexing = Future<void>.value();

  Future<Set<String>> _readIndex(String prefix) async {
    final text = await inner.read('$prefix$indexHandle');
    if (text == null || text.isEmpty) return {};
    try {
      return {...(jsonDecode(text) as List).cast<String>()};
    } on Object {
      return {};
    }
  }

  // Changes the index one at a time: a lost update would hide an item. A
  // store that says it is not available is not read for it.
  Future<void> _change(void Function(Set<String> index) change) {
    final done = _indexing.then((_) async {
      if (!await isAvailable()) return;
      final index = _index ??= await _readIndex(_prefix);
      final before = index.length;
      final copy = {...index};
      change(index);
      if (index.length == before && index.containsAll(copy)) return;
      if (index.isEmpty) {
        await inner.delete('$_prefix$indexHandle');
      } else {
        await inner.write(
          '$_prefix$indexHandle',
          jsonEncode(index.toList()..sort()),
        );
      }
    });
    _indexing = done.catchError((Object _) {});
    return done;
  }

  @override
  Future<String?> read(String handle) async {
    final value = await inner.read('$_prefix$handle');
    if (value != null) {
      await _change((i) => i.add(handle));
      return value;
    }
    final fallback = _fallback;
    if (fallback == null) return null;
    // Kept under the local name before the uid was known: moved now.
    final old = await inner.read('$fallback$handle');
    if (old != null) {
      await inner.write('$_prefix$handle', old);
      await _change((i) => i.add(handle));
      await inner.delete('$fallback$handle');
      final left = await _readIndex(fallback)
        ..remove(handle);
      if (left.isEmpty) {
        await inner.delete('$fallback$indexHandle');
      } else {
        await inner.write(
          '$fallback$indexHandle',
          jsonEncode(left.toList()..sort()),
        );
      }
    }
    return old;
  }

  @override
  Future<void> write(String handle, String secret) async {
    await inner.write('$_prefix$handle', secret);
    await _change((i) => i.add(handle));
  }

  @override
  Future<void> delete(String handle) async {
    await inner.delete('$_prefix$handle');
    await _change((i) => i.remove(handle));
    if (_fallback case final fallback?) await inner.delete('$fallback$handle');
  }

  /// Moves every item still under the realm's former prefix (its name's,
  /// before its uid was known) to its prefix now, so none is left behind
  /// when the realm is renamed or moves (protocol.md 6.15).
  Future<void> moveFallback() async {
    final fallback = _fallback;
    if (fallback == null) return;
    for (final handle in await _readIndex(fallback)) {
      final value = await inner.read('$fallback$handle');
      if (value != null) {
        await inner.write('$_prefix$handle', value);
        await _change((i) => i.add(handle));
      }
      await inner.delete('$fallback$handle');
    }
    await inner.delete('$fallback$indexHandle');
  }

  /// The handles the realm holds, as its index records them (under its
  /// prefix and, before they moved, under its name).
  Future<Set<String>> handles() async {
    await _indexing;
    return {
      ...await _readIndex(_prefix),
      if (_fallback case final fallback?) ...await _readIndex(fallback),
    };
  }

  /// Deletes every item the realm holds and its index (`realm.remove`).
  Future<void> deleteAll() async {
    await _indexing;
    for (final prefix in {_prefix, ?_fallback}) {
      for (final handle in await _readIndex(prefix)) {
        await inner.delete('$prefix$handle');
      }
      await inner.delete('$prefix$indexHandle');
    }
    _index = {};
  }

  @override
  Future<bool> isAvailable() async {
    final store = inner;
    return store is TomSecretStoreAvailability
        ? (store as TomSecretStoreAvailability).isAvailable()
        : true;
  }
}

/// Which realm [reference] names and the reference to send that realm's
/// engine (its realm left out), for a client that named the feature
/// `realms` ([realms]); a reference that does not parse, or a client
/// without the feature, is the default realm's ([defaultRealm]) as
/// written.
({String realm, String reference}) tomSecretsRealmOf(
  String reference, {
  required bool realms,
  required String defaultRealm,
}) {
  if (!realms) return (realm: defaultRealm, reference: reference);
  final TomSecretReference parsed;
  try {
    parsed = TomSecretReference.parse(reference);
  } on Object {
    return (realm: defaultRealm, reference: reference);
  }
  final realm = parsed.realm;
  if (realm == null) return (realm: defaultRealm, reference: reference);
  return (
    realm: realm,
    reference: TomSecretReference(
      qualifiers: parsed.qualifiers,
      target: parsed.target,
      field: parsed.field,
      fieldGiven: parsed.fieldGiven,
    ).canonical,
  );
}

/// **[D]** The realm a lookup's [entryId] names (`<realm>:<store>/~<uuid>`,
/// protocol.md 5.5, 5.8, 6.15) and the entry id to send that realm's
/// engine; null for an entry id of the default realm ([defaultRealm], or
/// none named) or one that is no entry id.
({String realm, String entryId})? tomSecretsEntryRealm(
  Object? entryId, {
  required String defaultRealm,
}) {
  if (entryId is! String) return null;
  final colon = entryId.indexOf(':');
  final slash = entryId.indexOf('/');
  if (colon <= 0 || (slash >= 0 && slash < colon)) return null;
  final realm = entryId.substring(0, colon);
  if (realm == defaultRealm) return null;
  return (realm: realm, entryId: entryId.substring(colon + 1));
}
