// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The key store of a Windows system-installed service (`tsm install
/// --system`): its own keys (the primary's key file and repository key, the
/// GitHub tokens and App session, the relay tokens, the device key, a
/// rotation's next keys) in one file in its data directory, in place of the
/// user's Credential Manager, which the service's account cannot read. The
/// folder's access list (the service's account and SYSTEM alone, inherited
/// by the file) is what protects it, as the macOS keychain's or DPAPI's
/// boundary does elsewhere.
library;

import 'dart:convert';
import 'dart:io';

import 'package:tom_core_storage/settings.dart'
    show TomSecretStore, TomSecretStoreAvailability;

/// A [TomSecretStore] in one JSON file (`{handle: secret}`), written
/// through a temporary file beside it and a rename, so a crash leaves the
/// old file or the new one.
final class TomSecretsFileSecretStore
    implements TomSecretStore, TomSecretStoreAvailability {
  /// The store in [path].
  TomSecretsFileSecretStore(this.path);

  /// The file.
  final String path;

  Map<String, String> _read() {
    final file = File(path);
    if (!file.existsSync()) return {};
    final json = jsonDecode(file.readAsStringSync());
    if (json is! Map) {
      throw FormatException('$path is not a key store');
    }
    return {
      for (final e in json.entries)
        if (e.value is String) '${e.key}': e.value as String,
    };
  }

  void _write(Map<String, String> secrets) {
    final file = File(path);
    file.parent.createSync(recursive: true);
    final temp = File('$path.new');
    temp.writeAsStringSync(jsonEncode(secrets), flush: true);
    temp.renameSync(path);
  }

  @override
  Future<bool> isAvailable() async {
    try {
      _read();
      return true;
    } on Object {
      return false;
    }
  }

  @override
  Future<String?> read(String handle) async => _read()[handle];

  @override
  Future<void> write(String handle, String secret) async {
    final secrets = _read()..[handle] = secret;
    _write(secrets);
  }

  @override
  Future<void> delete(String handle) async {
    final secrets = _read();
    if (secrets.remove(handle) != null) _write(secrets);
  }
}
