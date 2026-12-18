// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The device's side of an invitation (protocol.md 6.19) without a server:
/// the code's forms, the addresses a link may be redeemed at, a server
/// whose identity key is not the link's refused before the handshake, and
/// the device's realm keys kept in the realm's primary. The redemption
/// against the real server is tested in `tom_secrets_relay`.
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_pqc/tom_pqc.dart';
import 'package:tom_secrets_client/admin.dart' show tomSecretsIdentityWordList;
import 'package:tom_secrets_core/tom_secrets_core.dart';

void main() {
  TomSecretsInvitationLink link(String fingerprint) => TomSecretsInvitationLink(
    via: TomSecretsInvitationVia.direct,
    address: 'https://tsm.example.org',
    invitation: tomSecretsInvitationNewId(),
    fingerprint: fingerprint,
    secret: tomSecretsInvitationNewSecret(),
  );

  test('the code is 8 digits or 4 identity words', () {
    expect(tomSecretsInvitationNormalCode('4711 0815'), '47110815');
    final words = tomSecretsInvitationNewCode(
      words: tomSecretsIdentityWordList,
    );
    expect(tomSecretsInvitationNormalCode(words.toUpperCase()), words);
    expect(tomSecretsInvitationNormalCode('4711-081'), isNull);
  });

  test('a link is redeemed over https, http only on a loopback address', () {
    final l = link('0' * 64);
    expect(
      tomSecretsInvitationAddress(l).toString(),
      'https://tsm.example.org',
    );
    expect(
      tomSecretsInvitationAddress(l, 'http://127.0.0.1:9000').toString(),
      'http://127.0.0.1:9000',
    );
    expect(
      () => tomSecretsInvitationAddress(l, 'http://tsm.example.org'),
      throwsA(isA<TomSecretsInvitationException>()),
    );
    // Behind a third-party tunnel (R4) the link names the server's public
    // address, reached there end to end.
    final e2e = TomSecretsInvitationLink.parse(
      l.text.replaceFirst('tsm-invite:', 'tsm-invite:e2e+'),
    );
    expect(e2e.via, TomSecretsInvitationVia.e2e);
    expect(
      tomSecretsInvitationAddress(e2e).toString(),
      'https://tsm.example.org',
    );
  });

  test('a server whose identity key is not the link\'s is refused before '
      'the handshake', () async {
    final linked = await MlDsa65Ed25519.generateKeyPair();
    final other = await MlDsa65Ed25519.generateKeyPair();
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    var invites = 0;
    server.listen((request) async {
      if (request.uri.path.startsWith('/v1/invite/')) invites++;
      request.response
        ..headers.contentType = ContentType.json
        ..write(jsonEncode({'identity': base64.encode(other.publicKey)}));
      await request.response.close();
    });
    try {
      await expectLater(
        tomSecretsAdmitByInvitation(
          link: link(tomSecretsInvitationFingerprint(linked.publicKey)),
          code: '4711-0815',
          device: 'mbp',
          platform: 'macos',
          address: 'http://127.0.0.1:${server.port}',
        ),
        throwsA(
          isA<TomSecretsInvitationException>().having(
            (e) => e.reason,
            'reason',
            'service_impostor',
          ),
        ),
      );
      expect(invites, 0);
    } finally {
      await server.close(force: true);
      linked.dispose();
      other.dispose();
    }
  });

  test('the device\'s realm keys come back from their secret JSON', () async {
    final keys = await TomSecretsRealmDeviceKeys.generate();
    final again = await TomSecretsRealmDeviceKeys.fromSecretJson(
      keys.toSecretJson(),
    );
    expect(again.approver.keyId, keys.approver.keyId);
    expect(again.slot.publicKey.bytes, keys.slot.publicKey.bytes);
    expect(keys.enrolKeys().keys, containsAll(['approverKey', 'slotKey']));
    expect(jsonEncode(keys.enrolKeys()), isNot(contains('Seed')));
  });
}
