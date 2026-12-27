// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** What the service and the phone's engine share when they redeem
/// an invitation of a tsm server (protocol.md 6.19): the record the new
/// realm's primary is opened with, and the refusal an invitation failure is
/// answered as.
library;

import 'dart:convert';

import 'package:tom_secrets_core/tom_secrets_core.dart';

/// The server realm record of the realm [realm] written for [admission]:
/// the server's public address, client, realm, its identity key and the
/// device's realm key (the admission's approver seeds), which the realm's
/// engine opens its `tsm:` primary with.
TomSecretsServerRealm tomSecretsInvitedRealmRecord(
  TomSecretsInvitationAdmission admission,
  TomSecretsInvitedRealm realm,
) {
  final identity = TomSecretsTsmLocator.parse(realm.locator).repositoryIdentity;
  final origin = identity.substring(
    'tsm:'.length,
    identity.length - '/${admission.client}/${admission.realm}'.length,
  );
  final seeds = admission.keys.toSecretJson();
  return TomSecretsServerRealm(
    repository: '${admission.client}/${admission.realm}',
    address: origin,
    client: admission.client,
    realm: admission.realm,
    serverIdentity: base64.encode(admission.server.identity),
    realmDevice: admission.device,
    realmKey: base64.encode([
      ...base64.decode(seeds['ed25519Seed']! as String),
      ...base64.decode(seeds['mlDsaSeed']! as String),
    ]),
  );
}

/// The refusal [e] is answered as: a wrong code `denied` reason `code`
/// with the tries `left`; an impostor `service_untrusted`; an invitation
/// that ended `denied` with its reason (`expired`, `used`, `revoked`,
/// `burnt`); the rest `unavailable`.
({String kind, String reason, int? left}) tomSecretsInvitationRefusal(
  TomSecretsInvitationException e,
) {
  final (kind, reason) = switch (e.failure) {
    TomSecretsInvitationFailure.wrongCode => ('denied', 'code'),
    TomSecretsInvitationFailure.protocol when e.reason == 'code' => (
      'denied',
      'code',
    ),
    TomSecretsInvitationFailure.impostor => ('service_untrusted', 'impostor'),
    TomSecretsInvitationFailure.closed => ('denied', 'closed'),
    TomSecretsInvitationFailure.refused => ('denied', e.reason ?? 'refused'),
    _ => ('unavailable', e.reason ?? 'unreachable'),
  };
  return (kind: kind, reason: reason, left: e.left);
}
