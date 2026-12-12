// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The service's keychain with every change in the operational log
/// (tsm_do16b): each write and delete names the item's kind and a short
/// reference, never a value and never the handle itself (a handle may name
/// a repository). A keychain item that disappears again can be traced to
/// the service that deleted it, from its log.
library;

import 'dart:convert';

import 'package:crypto/crypto.dart' as crypto;
import 'package:tom_core_storage/settings.dart'
    show TomSecretStore, TomSecretStoreAvailability;

import 'log.dart';

/// The kind of keychain item [handle] is: its leading segments without the
/// id, host or repository at its end (`tsm.key-file.1a2b…` → `tsm.key-file`,
/// `device-settings.legiondary01` → `device-settings`).
String tomSecretsKeychainHandleKind(String handle) {
  final parts = handle.split('.');
  if (parts.length <= 1) return handle;
  final kind = parts.length == 2 ? parts.first : '${parts[0]}.${parts[1]}';
  return handle.endsWith('.next') ? '$kind.next' : kind;
}

/// A short reference of [handle] (the first 12 hex digits of its SHA-256),
/// to match log lines with an item listing without naming the item.
String tomSecretsKeychainHandleRef(String handle) =>
    crypto.sha256.convert(utf8.encode(handle)).toString().substring(0, 12);

/// [inner] with each write and delete logged to [log] as
/// `keychain_write` / `keychain_delete` (`kind`, `ref`, `keychain`).
final class TomSecretsLoggedKeychain
    implements TomSecretStore, TomSecretStoreAvailability {
  /// [inner], logged to [log]; [name] names the keychain (the OS store's
  /// service name).
  TomSecretsLoggedKeychain(this.inner, this.log, {this.name});

  /// The keychain written to.
  final TomSecretStore inner;

  /// The operational log.
  final TomSecretsLog log;

  /// The keychain's name in the log lines, when it has one.
  final String? name;

  Map<String, Object?> _fields(String handle) => {
    'kind': tomSecretsKeychainHandleKind(handle),
    'ref': tomSecretsKeychainHandleRef(handle),
    'keychain': ?name,
  };

  @override
  Future<String?> read(String handle) => inner.read(handle);

  @override
  Future<void> write(String handle, String secret) async {
    await inner.write(handle, secret);
    log.info('keychain_write', _fields(handle));
  }

  @override
  Future<void> delete(String handle) async {
    await inner.delete(handle);
    log.info('keychain_delete', _fields(handle));
  }

  @override
  Future<bool> isAvailable() async {
    final store = inner;
    return store is TomSecretStoreAvailability
        ? (store as TomSecretStoreAvailability).isAvailable()
        : true;
  }
}
