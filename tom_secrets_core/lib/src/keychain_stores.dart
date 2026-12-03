// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The keychain stores of the service and the manager app (configuration.md,
/// The keychain):
///
/// - [TomSecretsKeychainBundleStore]: on macOS, one program's secrets in the
///   one keychain item that program makes itself, whose access list trusts
///   it alone (`tom_secrets_client`'s `TomSecretsKeychainBundle`);
/// - [TomSecretsStagedSecretStore]: the secrets the First run makes in the
///   app, held in memory and handed to the service over the admin
///   connection (`keychain.take`, protocol.md 6.3), which keeps them in its
///   own item: no program but the service keeps the service's secrets.
library;

import 'package:tom_core_storage/settings.dart';
import 'package:tom_secrets_client/admin.dart'
    show TomSecretsKeychainBundle, TomSecretsLegacyKeychain;

/// [TomSecretStore] over a program's one keychain item (macOS).
final class TomSecretsKeychainBundleStore
    implements TomSecretStore, TomSecretStoreAvailability {
  /// The store over [bundle].
  TomSecretsKeychainBundleStore(this.bundle);

  /// The program's item.
  final TomSecretsKeychainBundle bundle;

  T _guard<T>(TomSecretStoreStep step, T Function() call) {
    try {
      return call();
    } on Object catch (e) {
      throw TomSecretStoreException(step, e);
    }
  }

  @override
  Future<String?> read(String handle) async =>
      _guard(TomSecretStoreStep.read, () => bundle.read(handle));

  @override
  Future<void> write(String handle, String secret) async =>
      _guard(TomSecretStoreStep.write, () => bundle.write(handle, secret));

  @override
  Future<void> delete(String handle) async =>
      _guard(TomSecretStoreStep.write, () => bundle.delete(handle));

  @override
  Future<bool> isAvailable() async {
    try {
      return bundle.isAvailable();
    } on Object {
      return false;
    }
  }

  /// Moves the legacy items [owns] picks (made with the `security` command
  /// line by an older version) into the item and deletes them; answers the
  /// handles moved. A keychain that cannot be read now moves nothing: the
  /// next start tries again.
  Future<List<String>> migrate(
    bool Function(String handle) owns, {
    TomSecretsLegacyKeychain legacy = const TomSecretsLegacyKeychain(),
  }) async {
    try {
      return await bundle.migrate(legacy, owns);
    } on Object {
      return const [];
    }
  }
}

/// The secrets a First run makes, held in memory until they are handed to
/// the service ([entries], `keychain.take`), never written into a keychain
/// item of the app. [isAvailable] answers what [available] says about the
/// keychain the service will keep them in.
final class TomSecretsStagedSecretStore
    implements TomSecretStore, TomSecretStoreAvailability {
  /// A store whose keychain is available as [available] answers.
  TomSecretsStagedSecretStore({required Future<bool> Function() available})
    : _available = available;

  final Future<bool> Function() _available;
  final Map<String, String> _entries = {};

  /// The secrets made, by handle (a copy).
  Map<String, String> get entries => Map.of(_entries);

  /// Whether any secret waits to be handed over.
  bool get isEmpty => _entries.isEmpty;

  /// Forgets every secret (once the service took them).
  void clear() => _entries.clear();

  @override
  Future<String?> read(String handle) async => _entries[handle];

  @override
  Future<void> write(String handle, String secret) async =>
      _entries[handle] = secret;

  @override
  Future<void> delete(String handle) async => _entries.remove(handle);

  @override
  Future<bool> isAvailable() => _available();
}
