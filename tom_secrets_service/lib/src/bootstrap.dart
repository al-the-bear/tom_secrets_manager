// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The bootstrap file `bootstrap.yaml` (part-service, BP-43): plain text, no
/// secret, the only configuration readable before the unlock.
///
/// ```yaml
/// primary: file:/Users/me/vaults/primary.kdbx   # or github:owner/repo/path
/// # host_keys: github:owner/repo/hosts/bigbeast.tsmx  # server mode, in
/// #                                              # place of primary
/// cache_dir: /Users/me/.tsm/cache               # default <data>/cache
/// runtime_dir: /run/user/1000/tsm                # default protocol.md 3.1
/// device_key: auto                               # auto|keychain|vault|keyfile
/// device_container: /Users/me/.tsm/device.kdbx  # default <data>/device-settings.kdbx
/// host: bigbeast                                 # default the host name
/// log_level: info                               # info|debug, default info
/// identity_key: store                           # store|file, default store
/// admin_executables:                            # who may administer, besides
///   - /Applications/Tom Secrets Manager.app/Contents/MacOS/tom_secrets_app
///                                                # tsm and the app beside the service
/// realms:                                        # further realms (protocol.md 6.15)
///   - name: work
///     primary: github:acme/vault/primary.kdbx
/// ```
///
/// The realm of `primary:` (or `host_keys:`) is `default`. Further realms
/// are listed under `realms:` (`{name, primary | host_keys, default?}`) or
/// `primaries:` (`{name, locator}`; in server mode `host_keys:` as such a
/// list); `default_realm:` names the default realm. The default realm's
/// state is the data directory's own; every other realm's is in
/// `<data>/realms/<name>/`.
library;

import 'dart:convert';
import 'dart:io';

import 'package:tom_secrets_core/tom_secrets_core.dart'
    show TomSecretsDeviceKeyMode;
import 'package:yaml/yaml.dart';

import 'log.dart';

/// A realm's local name (protocol.md 4.1, 4.8, 6.15): a lower-case letter,
/// then lower-case letters, digits, `_` and `-`, at most 64 bytes.
final RegExp tomSecretsRealmNamePattern = RegExp(r'^[a-z][a-z0-9_-]{0,63}$');

/// The local name of the realm a one-primary device has (protocol.md 6.15).
const String tomSecretsDefaultRealmName = 'default';

/// A realm of the bootstrap besides the default one: its local [name] and
/// its primary's locator, or in server mode its key file's ([hostKeys]).
final class TomSecretsRealmEntry {
  /// A realm [name] of [primary], or of the server key file [hostKeys].
  const TomSecretsRealmEntry({required this.name, this.primary, this.hostKeys})
    : assert((primary == null) != (hostKeys == null));

  /// The realm's local name.
  final String name;

  /// Its primary's locator, or null in server mode.
  final String? primary;

  /// Its server key file's locator (server mode), or null.
  final String? hostKeys;
}

/// [yaml] (a `bootstrap.yaml`) with its `primary:` set to [primary]; every
/// other line, comments included, stays as it is. Throws [FormatException]
/// when [yaml] names no primary.
String tomSecretsBootstrapWithPrimary(String yaml, String primary) {
  final line = RegExp(r'^primary:[^\n]*$', multiLine: true);
  if (!line.hasMatch(yaml)) {
    throw const FormatException('bootstrap.yaml names no primary file');
  }
  final comment = RegExp(
    r'^primary:\s*\S+(\s+#.*)$',
    multiLine: true,
  ).firstMatch(yaml)?.group(1);
  return yaml.replaceFirst(line, 'primary: $primary${comment ?? ''}');
}

/// [yaml] (a bootstrap file's text) moved into server mode (protocol.md
/// 6.11): its `primary:` line becomes `host_keys:` naming [hostKeys], and
/// its `device_key:` line goes (server mode derives the container's key
/// from the identity key). Comments and the other lines stay. Throws
/// [FormatException] when it names no primary.
String tomSecretsBootstrapInServerMode(String yaml, String hostKeys) {
  final line = RegExp(r'^primary:[^\n]*$', multiLine: true);
  if (!line.hasMatch(yaml)) {
    throw const FormatException('bootstrap.yaml names no primary file');
  }
  final quoted = jsonEncode(hostKeys);
  return yaml
      .replaceFirst(line, 'host_keys: $quoted')
      .replaceAll(RegExp(r'^device_key:[^\n]*\n?', multiLine: true), '');
}

/// The text of a server's `bootstrap.yaml` [yaml] with its `host_keys:`
/// naming [hostKeys] (its key file moved to another control location,
/// protocol.md 6.14); every other line as it was. Throws [FormatException]
/// for a file that names no key file.
String tomSecretsBootstrapWithHostKeys(String yaml, String hostKeys) {
  final line = RegExp(r'^host_keys:[^\n]*$', multiLine: true);
  if (!line.hasMatch(yaml)) {
    throw const FormatException('bootstrap.yaml names no host_keys');
  }
  return yaml.replaceFirst(line, 'host_keys: ${jsonEncode(hostKeys)}');
}

/// The bootstrap file.
final class TomSecretsBootstrap {
  /// A bootstrap of [primary], or of the server key file [hostKeys] (server
  /// mode, protocol.md 6.11), with the given places; [dataDirectory] is where
  /// the defaults go. Exactly one of [primary] and [hostKeys] is given.
  TomSecretsBootstrap({
    this.primary,
    this.hostKeys,
    required this.dataDirectory,
    String? cacheDirectory,
    String? deviceContainer,
    this.runtimeDirectory,
    this.deviceKey = TomSecretsDeviceKeyMode.auto,
    this.host,
    this.logLevel = TomSecretsLogLevel.info,
    this.adminExecutables = const [],
    this.identityKeyInFile = false,
    this.realm = tomSecretsDefaultRealmName,
    this.realms = const [],
  }) : assert(
         (primary == null) != (hostKeys == null),
         'a bootstrap names a primary or a server key file',
       ),
       cacheDirectory =
           cacheDirectory ?? '$dataDirectory${Platform.pathSeparator}cache',
       deviceContainer =
           deviceContainer ??
           '$dataDirectory${Platform.pathSeparator}device-settings.kdbx';

  /// The bootstrap file at [path]; its folder is the data directory.
  static Future<TomSecretsBootstrap> read(String path) async =>
      TomSecretsBootstrap.parse(
        await File(path).readAsString(),
        dataDirectory: File(path).parent.path,
      );

  /// The bootstrap of [yaml] with [dataDirectory] for the defaults.
  factory TomSecretsBootstrap.parse(
    String yaml, {
    required String dataDirectory,
  }) {
    final doc = loadYaml(yaml);
    if (doc is! YamlMap) {
      throw const FormatException('bootstrap.yaml is not a mapping');
    }
    String? text(String key) {
      final value = doc[key];
      if (value == null) return null;
      if (value is! String || value.trim().isEmpty) {
        throw FormatException('$key must be a non-empty string');
      }
      return value.trim();
    }

    final (:realm, :primary, :hostKeys, :realms) = _realmsOf(doc, text);
    return TomSecretsBootstrap(
      primary: primary,
      hostKeys: hostKeys,
      dataDirectory: dataDirectory,
      cacheDirectory: text('cache_dir'),
      runtimeDirectory: text('runtime_dir'),
      deviceKey: TomSecretsDeviceKeyMode.parse(text('device_key') ?? 'auto'),
      deviceContainer: text('device_container'),
      host: text('host'),
      logLevel: TomSecretsLogLevel.parse(text('log_level') ?? 'info'),
      identityKeyInFile: switch (text('identity_key') ?? 'store') {
        'store' => false,
        'file' => true,
        final other => throw FormatException(
          'identity_key is store or file, not $other',
        ),
      },
      adminExecutables: switch (doc['admin_executables']) {
        null => const [],
        final YamlList list when list.every((e) => e is String) => [
          for (final e in list) (e as String).trim(),
        ],
        _ => throw const FormatException(
          'admin_executables is a list of paths',
        ),
      },
      realm: realm,
      realms: realms,
    );
  }

  /// The realms of [doc] (protocol.md 6.15): the default realm's name and
  /// locator, and the others.
  static ({
    String realm,
    String? primary,
    String? hostKeys,
    List<TomSecretsRealmEntry> realms,
  })
  _realmsOf(YamlMap doc, String? Function(String key) text) {
    final entries = <TomSecretsRealmEntry>[];
    String? flagged;
    void add(String? name, {String? primary, String? hostKeys}) {
      if (name == null || !tomSecretsRealmNamePattern.hasMatch(name)) {
        throw FormatException(
          'a realm name is a-z, then a-z, 0-9, _ and -: $name',
        );
      }
      if (entries.any((e) => e.name == name)) {
        throw FormatException('the realm $name is named twice');
      }
      if ((primary == null) == (hostKeys == null)) {
        throw FormatException(
          'the realm $name names a primary or a server key file (host_keys)',
        );
      }
      entries.add(
        TomSecretsRealmEntry(name: name, primary: primary, hostKeys: hostKeys),
      );
    }

    String? string(Object? value, String what) {
      if (value == null) return null;
      if (value is! String || value.trim().isEmpty) {
        throw FormatException('$what must be a non-empty string');
      }
      return value.trim();
    }

    List<YamlMap> list(String key) => switch (doc[key]) {
      null => const [],
      final YamlList l when l.every((e) => e is YamlMap) => [
        for (final e in l) e as YamlMap,
      ],
      _ => throw FormatException('$key is a list of realms'),
    };

    final primary = text('primary');
    final hostKeysValue = doc['host_keys'];
    final hostKeys = hostKeysValue is YamlList ? null : text('host_keys');
    if (primary != null && hostKeys != null) {
      throw const FormatException(
        'bootstrap.yaml names a primary or a server key file (host_keys), '
        'not both',
      );
    }
    if (primary != null || hostKeys != null) {
      add(tomSecretsDefaultRealmName, primary: primary, hostKeys: hostKeys);
    }
    for (final r in list('realms')) {
      final name = string(r['name'], 'a realm\'s name');
      add(
        name,
        primary: string(r['primary'], 'a realm\'s primary'),
        hostKeys: string(r['host_keys'], 'a realm\'s host_keys'),
      );
      if (r['default'] == true) {
        if (flagged != null) {
          throw const FormatException('two realms are marked default');
        }
        flagged = name;
      }
    }
    for (final r in list('primaries')) {
      add(
        string(r['name'], 'a realm\'s name'),
        primary: string(r['locator'], 'a realm\'s locator'),
      );
    }
    if (hostKeysValue is YamlList) {
      for (final r in list('host_keys')) {
        add(
          string(r['name'], 'a realm\'s name'),
          hostKeys: string(r['locator'], 'a realm\'s locator'),
        );
      }
    }
    if (entries.isEmpty) {
      throw const FormatException('bootstrap.yaml names no primary file');
    }
    final named = text('default_realm');
    if (named != null && flagged != null && named != flagged) {
      throw const FormatException(
        'default_realm and a realm marked default disagree',
      );
    }
    final defaultName =
        named ??
        flagged ??
        (primary != null || hostKeys != null
            ? tomSecretsDefaultRealmName
            : entries.first.name);
    final chosen = entries.where((e) => e.name == defaultName).firstOrNull;
    if (chosen == null) {
      throw FormatException('default_realm names no realm: $defaultName');
    }
    // The default realm's state is the data directory's own: the realm of
    // `primary:` stays the default while it is named (its files are there).
    if ((primary != null || hostKeys != null) &&
        defaultName != tomSecretsDefaultRealmName) {
      throw const FormatException(
        'the realm of primary: (default) is the default realm: its state is '
        'the data directory\'s',
      );
    }
    return (
      realm: chosen.name,
      primary: chosen.primary,
      hostKeys: chosen.hostKeys,
      realms: [
        for (final e in entries)
          if (e.name != chosen.name) e,
      ],
    );
  }

  /// The bootstrap of the further realm [entry]: its own data directory
  /// `<data>/realms/<name>/` (and cache directory below the cache), the
  /// device's other places and settings as this one's.
  TomSecretsBootstrap forRealm(TomSecretsRealmEntry entry) {
    final sep = Platform.pathSeparator;
    return TomSecretsBootstrap(
      primary: entry.primary,
      hostKeys: entry.hostKeys,
      dataDirectory: '$dataDirectory${sep}realms$sep${entry.name}',
      cacheDirectory: '$cacheDirectory${sep}realms$sep${entry.name}',
      runtimeDirectory: runtimeDirectory,
      deviceKey: deviceKey,
      host: host,
      logLevel: logLevel,
      adminExecutables: adminExecutables,
      identityKeyInFile: identityKeyInFile,
      realm: entry.name,
    );
  }

  /// The default realm's local name (protocol.md 6.15): `default` for the
  /// realm of `primary:`.
  final String realm;

  /// The further realms, each served by an engine of its own; empty on a
  /// device with one primary.
  final List<TomSecretsRealmEntry> realms;

  /// The primary file's locator, or null in server mode.
  final String? primary;

  /// Server mode (protocol.md 6.11): the locator of this server's key file
  /// `hosts/<host>.tsmx` beside the primary, which it opens in place of the
  /// primary; null otherwise.
  final String? hostKeys;

  /// Whether the service runs in server mode ([hostKeys] named).
  bool get serverMode => hostKeys != null;

  /// The app's data directory.
  final String dataDirectory;

  /// The offline cache's directory.
  final String cacheDirectory;

  /// The runtime directory override, or null.
  final String? runtimeDirectory;

  /// Where the device settings container's key is kept.
  final TomSecretsDeviceKeyMode deviceKey;

  /// The device settings container's file.
  final String deviceContainer;

  /// The host name override, or null.
  final String? host;

  /// How much the operational log says.
  final TomSecretsLogLevel logLevel;

  /// Further executables that may administer the service (the manager app
  /// where it is not installed beside the service, a development build),
  /// besides `tsm` and the app beside the service's own executable.
  final List<String> adminExecutables;

  /// Whether the identity key's secret stays in its file in the data
  /// directory (`identity_key: file`) instead of this platform's store
  /// (the macOS keychain, DPAPI on Windows; Linux has none): for a service
  /// that runs where the store cannot be reached (and tests).
  final bool identityKeyInFile;

  /// The operational log's file, `<data>/service.log`.
  String get logFile => '$dataDirectory${Platform.pathSeparator}service.log';
}
