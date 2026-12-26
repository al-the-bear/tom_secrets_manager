// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Pairing into a realm (protocol.md 6.15, 9.8): the giver's keys name the
/// realm's local name and, for a realm on a tsm server, the server realm;
/// the receiver answers with keys of its own for the store; a bundle whose
/// primary is on a tsm server sets a machine up only with its server realm
/// named. Demo keys only.
library;

import 'dart:convert';

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart' show tomSecretsIdentityKeyLength;
import 'package:tom_secrets_core/tom_secrets_core.dart';

void main() {
  test('the realm name, the server realm and the store keys travel with '
      'the peer keys; what cannot be read is dropped', () async {
    final trust = TomSecretsTrust.create('mbp');
    final store = await TomSecretsRealmDeviceKeys.generate();
    final identity = base64.encode(List.filled(tomSecretsIdentityKeyLength, 7));
    final keys = TomSecretsPairingPeerKeys(
      linkKey: (await trust.linkKey()).publicKey,
      realmName: 'work',
      serverRealm: TomSecretsPairingServerRealm(
        address: 'https://tsm.example.org',
        identity: identity,
        client: 'acme',
        realm: 'main',
        reach: 'http://127.0.0.1:8443',
      ),
      storeKeys: TomSecretsPairingStoreKeys(
        approverKey: store.approver.publicKey,
        slotKey: store.slot.publicKey.toBase64(),
      ),
    );
    final back = TomSecretsPairingPeerKeys.fromJson(
      jsonDecode(jsonEncode(keys.toJson())) as Map<String, Object?>,
    );
    expect(back.realmName, 'work');
    expect(
      back.serverRealm!.realmLocator,
      'tsm:https://tsm.example.org/acme/main',
    );
    expect(back.serverRealm!.reach, 'http://127.0.0.1:8443');
    expect(back.serverRealm!.identity, identity);
    expect(back.storeKeys!.approverKey.keyId, store.approver.keyId);
    expect(store.approverSeeds, hasLength(64));
    final odd = TomSecretsPairingPeerKeys.fromJson({
      ...keys.toJson(),
      'realmName': 'Not A Name',
      'serverRealm': {'address': 'x', 'identity': 'short'},
      'storeKeys': {'approverKey': 'none'},
    });
    expect(odd.realmName, isNull);
    expect(odd.serverRealm, isNull);
    expect(odd.storeKeys, isNull);
  });

  test('a bundle with a primary on a tsm server sets a machine up only with '
      'its server realm named', () async {
    final trust = TomSecretsTrust.create('mbp');
    const locator = 'tsm:https://tsm.example.org/acme/main/primary.kdbx';
    Future<TomSecretsPairingBundle> bundle(
      TomSecretsPairingServerRealm? realm,
    ) async => TomSecretsPairingBundle(
      vaults: [
        TomSecretsPairingVault(
          name: 'primary',
          locator: locator,
          primary: true,
        ),
      ],
      giverKeys: TomSecretsPairingPeerKeys(
        linkKey: (await trust.linkKey()).publicKey,
        serverRealm: realm,
      ),
    );
    final identity = base64.encode(List.filled(tomSecretsIdentityKeyLength, 7));
    expect(
      tomSecretsPairingSetupProblem(await bundle(null)),
      contains('names no server realm'),
    );
    expect(
      tomSecretsPairingSetupProblem(
        await bundle(
          TomSecretsPairingServerRealm(
            address: 'https://tsm.example.org',
            identity: identity,
            client: 'other',
            realm: 'main',
          ),
        ),
      ),
      contains('names no server realm'),
    );
    expect(
      tomSecretsPairingSetupProblem(
        await bundle(
          TomSecretsPairingServerRealm(
            address: 'https://tsm.example.org',
            identity: identity,
            client: 'acme',
            realm: 'main',
          ),
        ),
      ),
      isNull,
    );
  });
}
