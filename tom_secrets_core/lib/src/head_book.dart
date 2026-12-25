// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** What a device knows of the head logs of the tsm server realms
/// it reaches (protocol.md 6.21): per realm (`server/client/realm`) the
/// last tree head it verified, the leaves of the heads it signed and
/// handed over, every signed head it saw per vault and version (its own,
/// the server's write records, the ones gossiped to it), and the split
/// views found: two heads of one vault and version with different blobs, or
/// tree heads that are not consistent. Kept as JSON beside the device's
/// data; nothing in it is secret (heads name vaults, versions and blobs).
library;

import 'dart:convert';

import 'package:tom_secrets_age/tom_secrets_age.dart';

import 'state_version.dart';

/// A split view of one vault: the conflicting [heads] (signed heads or
/// write records, each naming its device or writer), why it was raised,
/// and whether the user resolved it.
final class TomSecretsSplitView {
  /// The split view of [vault] in [realmKey].
  TomSecretsSplitView({
    required this.realmKey,
    required this.vault,
    required this.reason,
    required this.heads,
    required this.raised,
    this.resolved = false,
  });

  /// From its JSON.
  factory TomSecretsSplitView.fromJson(Map<String, Object?> j) =>
      TomSecretsSplitView(
        realmKey: j['realmKey']! as String,
        vault: j['vault']! as String,
        reason: j['reason']! as String,
        heads: [
          for (final h in (j['heads'] as List? ?? const []))
            (h as Map).cast<String, Object?>(),
        ],
        raised: DateTime.parse(j['raised']! as String),
        resolved: j['resolved'] == true,
      );

  /// `<server>/<client>/<realm>`.
  final String realmKey;

  /// The vault path, or `*` for the whole realm (its tree heads).
  final String vault;

  /// `fork` (two heads of one version), `inconsistent` (a consistency
  /// proof failed, or two tree heads of one size), `missing` (a head or the
  /// tree head not in the log), `rolled_back` (a smaller tree than seen).
  final String reason;

  /// The heads that conflict.
  final List<Map<String, Object?>> heads;

  /// When it was raised.
  final DateTime raised;

  /// Whether the user resolved it.
  bool resolved;

  /// The server's identity fingerprint.
  String get server => realmKey.split('/')[0];

  /// The client on the server.
  String get client => realmKey.split('/')[1];

  /// The realm on the server.
  String get serverRealm => realmKey.split('/')[2];

  /// It as the `split_view` event and `status.splitViews` name it
  /// (protocol.md 6.21), in the device realm [realm]: [stores] are the
  /// device's stores of its server realm by vault path, [held] answers the
  /// revision of a store's copy (the version it verified last).
  Map<String, Object?> toWire({
    required Map<String, String> stores,
    String? Function(String store)? held,
    String realm = 'default',
  }) {
    final store = stores[vault];
    return {
      'realm': realm,
      'server': server,
      'client': client,
      'serverRealm': serverRealm,
      'vault': vault,
      'store': ?store,
      if (store != null) 'held': ?held?.call(store),
      if (vault == '*') 'stores': stores.values.toList()..sort(),
      'reason': reason,
      'heads': heads,
      'raised': raised.toUtc().toIso8601String(),
      'resolved': resolved,
    };
  }

  /// Its JSON.
  Map<String, Object?> toJson() => {
    'realmKey': realmKey,
    'vault': vault,
    'reason': reason,
    'heads': heads,
    'raised': raised.toUtc().toIso8601String(),
    if (resolved) 'resolved': true,
  };
}

/// One realm's state in the book.
final class _Realm {
  Map<String, Object?>? sth;

  /// vault -> version -> blob -> the heads naming it.
  final Map<String, Map<String, Map<String, List<Map<String, Object?>>>>> seen =
      {};

  /// The leaves of the heads this device signed and handed over.
  final Set<String> mine = {};

  Map<String, Object?> toJson() => {
    'sth': ?sth,
    'seen': seen,
    'mine': mine.toList()..sort(),
  };

  static _Realm fromJson(Map<String, Object?> j) {
    final r = _Realm()..sth = (j['sth'] as Map?)?.cast<String, Object?>();
    for (final v in ((j['seen'] as Map?) ?? const {}).entries) {
      final versions = r.seen['${v.key}'] = {};
      for (final ver in (v.value as Map).entries) {
        final blobs = versions['${ver.key}'] = {};
        for (final b in (ver.value as Map).entries) {
          blobs['${b.key}'] = [
            for (final h in b.value as List) (h as Map).cast<String, Object?>(),
          ];
        }
      }
    }
    r.mine.addAll([for (final m in (j['mine'] as List? ?? const [])) '$m']);
    return r;
  }
}

/// The book of a device.
final class TomSecretsHeadBook {
  /// An empty book.
  TomSecretsHeadBook();

  /// The book [json] keeps (an unreadable one starts empty).
  factory TomSecretsHeadBook.fromJson(Object? json) {
    final book = TomSecretsHeadBook();
    if (json is! Map) return book;
    // Written by a newer service: not read (protocol.md 6.31).
    final stateVersion = json['stateVersion'];
    if (stateVersion is int &&
        stateVersion > tomSecretsStoreHeadsStateVersion) {
      throw TomSecretsStateVersionException(
        'storeHeads',
        stateVersion,
        tomSecretsStoreHeadsStateVersion,
      );
    }
    for (final e in ((json['realms'] as Map?) ?? const {}).entries) {
      book._realms['${e.key}'] = _Realm.fromJson(
        (e.value as Map).cast<String, Object?>(),
      );
    }
    for (final s in (json['splitViews'] as List? ?? const [])) {
      book.splitViews.add(
        TomSecretsSplitView.fromJson((s as Map).cast<String, Object?>()),
      );
    }
    return book;
  }

  final Map<String, _Realm> _realms = {};

  /// Every split view found, resolved or not.
  final List<TomSecretsSplitView> splitViews = [];

  /// Its JSON.
  Map<String, Object?> toJson() => {
    'version': 1,
    'stateVersion': tomSecretsStoreHeadsStateVersion,
    'realms': {for (final e in _realms.entries) e.key: e.value.toJson()},
    'splitViews': [for (final s in splitViews) s.toJson()],
  };

  _Realm _realm(String key) => _realms.putIfAbsent(key, _Realm.new);

  /// The key of the realm a signed head or tree head names.
  static String realmKeyOf(Map<String, Object?> object) =>
      '${object['server']}/${object['client']}/${object['realm']}';

  /// The last tree head verified for [realmKey], or null.
  Map<String, Object?>? treeHeadOf(String realmKey) => _realms[realmKey]?.sth;

  /// The leaves of the heads this device handed over in [realmKey].
  Set<String> mineOf(String realmKey) => {...?_realms[realmKey]?.mine};

  /// The open split view of [vault] in [realmKey] (or of the whole realm),
  /// or null.
  TomSecretsSplitView? openSplitView(String realmKey, String vault) =>
      splitViews
          .where(
            (s) =>
                !s.resolved &&
                s.realmKey == realmKey &&
                (s.vault == vault || s.vault == '*'),
          )
          .firstOrNull;

  /// Records [sth] as the last tree head verified for its realm.
  void takeTreeHead(Map<String, Object?> sth) =>
      _realm(realmKeyOf(sth)).sth = sth;

  /// Records the leaf [leaf] of a head this device handed over.
  void takeMine(String realmKey, String leaf) =>
      _realm(realmKey).mine.add(leaf);

  /// **[D]** Starts the book of [realmKey] again: its tree head, the heads
  /// seen and handed over, and its split views forgotten. A server restored
  /// from a vault's mirror (protocol.md 6.17) begins a new head log; the
  /// old log's tree heads would read as a log that shrank.
  void restart(String realmKey) {
    _realms.remove(realmKey);
    splitViews.removeWhere((s) => s.realmKey == realmKey);
  }

  /// The open split view raised for exactly [vault] (`*`: the realm's) in
  /// [realmKey], or null.
  TomSecretsSplitView? openSplitViewOf(String realmKey, String vault) =>
      splitViews
          .where(
            (s) => !s.resolved && s.realmKey == realmKey && s.vault == vault,
          )
          .firstOrNull;

  /// Raises a split view of [vault] in [realmKey] for [reason] with
  /// [heads]; an open one of the same vault answers instead.
  TomSecretsSplitView raise(
    String realmKey,
    String vault,
    String reason,
    List<Map<String, Object?>> heads, {
    DateTime? now,
  }) {
    final open = openSplitViewOf(realmKey, vault);
    if (open != null) return open;
    final split = TomSecretsSplitView(
      realmKey: realmKey,
      vault: vault,
      reason: reason,
      heads: heads,
      raised: (now ?? DateTime.now()).toUtc(),
    );
    splitViews.add(split);
    return split;
  }

  /// Records [head] (a signed head or a write record of [vault]; a write
  /// record names its writer) and answers the split view it opens: another
  /// head of the same vault and version with another blob. A head already
  /// seen changes nothing.
  TomSecretsSplitView? takeHead(
    String realmKey,
    String vault,
    Map<String, Object?> head, {
    DateTime? now,
  }) {
    final version = '${head['version']}';
    final blob = '${head['blob']}';
    final blobs = _realm(
      realmKey,
    ).seen.putIfAbsent(vault, () => {}).putIfAbsent(version, () => {});
    final leaf = _leafOf(head);
    final same = blobs.putIfAbsent(blob, () => []);
    if (!same.any((h) => _leafOf(h) == leaf)) same.add(head);
    if (blobs.length < 2) return null;
    return raise(realmKey, vault, 'fork', [
      for (final heads in blobs.values) ...heads,
    ], now: now);
  }

  static String _leafOf(Map<String, Object?> head) {
    try {
      return tomSecretsHeadLeaf(head);
    } on Object {
      return jsonEncode(head);
    }
  }

  /// The latest head this device saw of each vault of [realmKey] with its
  /// heads, newest version first: what it gossips.
  List<Map<String, Object?>> latestHeads(String realmKey) {
    final realm = _realms[realmKey];
    if (realm == null) return const [];
    final out = <Map<String, Object?>>[];
    for (final versions in realm.seen.values) {
      if (versions.isEmpty) continue;
      final newest = versions.keys.reduce(
        (a, b) => (int.tryParse(a) ?? -1) >= (int.tryParse(b) ?? -1) ? a : b,
      );
      for (final heads in versions[newest]!.values) {
        out.addAll(heads.where((h) => h.containsKey('device')));
      }
    }
    return out;
  }

  /// The realms in the book.
  Iterable<String> get realmKeys => _realms.keys;

  /// Marks the open split view of [vault] in [realmKey] (and one of the
  /// whole realm) resolved; whether there was one. The heads of that vault seen so far are forgotten, so
  /// the version written over them starts anew.
  bool resolve(String realmKey, String vault) {
    var any = false;
    var whole = false;
    for (final s in splitViews) {
      if (!s.resolved &&
          s.realmKey == realmKey &&
          (s.vault == vault || s.vault == '*')) {
        s.resolved = true;
        any = true;
        whole = whole || s.vault == '*';
      }
    }
    _realms[realmKey]?.seen.remove(vault);
    // A realm-wide split view (its tree heads) starts again from the next
    // tree head the device takes.
    if (whole) _realms[realmKey]?.sth = null;
    return any;
  }
}
