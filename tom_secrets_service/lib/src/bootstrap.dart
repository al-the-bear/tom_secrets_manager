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
/// ```
library;

import 'dart:convert';
import 'dart:io';

import 'package:tom_secrets_core/tom_secrets_core.dart'
    show TomSecretsDeviceKeyMode;
import 'package:yaml/yaml.dart';

import 'log.dart';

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

    final primary = text('primary');
    final hostKeys = text('host_keys');
    if (primary == null && hostKeys == null) {
      throw const FormatException('bootstrap.yaml names no primary file');
    }
    if (primary != null && hostKeys != null) {
      throw const FormatException(
        'bootstrap.yaml names a primary or a server key file (host_keys), '
        'not both',
      );
    }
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
    );
  }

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
