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

import 'package:tom_core_storage/settings.dart'
    show TomSecretStore, TomSecretStoreAvailability;
import 'package:tom_secrets_client/tom_secrets_client.dart'
    show TomSecretReference;

/// The client feature of realms in references (protocol.md 4.8, 8).
const String tomSecretsRealmsFeature = 'realms';

/// The keychain handle prefix of the further realm [realm]: its handles
/// are `tsm.realm.<realm>.<handle>`, apart from the default realm's (which
/// keeps today's names, protocol.md 6.15).
String tomSecretsRealmKeychainPrefix(String realm) => 'tsm.realm.$realm.';

/// A further realm's view of the device's keychain: every handle under
/// [tomSecretsRealmKeychainPrefix], so two realms never read or overwrite
/// each other's keys.
final class TomSecretsRealmKeychain
    implements TomSecretStore, TomSecretStoreAvailability {
  /// [inner] under the names of [realm].
  TomSecretsRealmKeychain(this.inner, this.realm)
    : _prefix = tomSecretsRealmKeychainPrefix(realm);

  /// The device's keychain.
  final TomSecretStore inner;

  /// The realm's local name.
  final String realm;

  final String _prefix;

  @override
  Future<String?> read(String handle) => inner.read('$_prefix$handle');

  @override
  Future<void> write(String handle, String secret) =>
      inner.write('$_prefix$handle', secret);

  @override
  Future<void> delete(String handle) => inner.delete('$_prefix$handle');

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
