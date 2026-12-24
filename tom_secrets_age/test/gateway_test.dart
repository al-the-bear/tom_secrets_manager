// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The network gateway's session (protocol.md 6.30): the binding
/// and the signed bytes against the protocol's vectors, and a function's
/// check of a session: a statement signed by a trusted approver naming the
/// member, its signature, the certificate, the expiry; each wrong one
/// refused with its reason. Demo keys only.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:test/test.dart';
import 'package:tom_secrets_age/tom_secrets_age.dart';

List<int> _hex(String h) => [
  for (var i = 0; i < h.length; i += 2)
    int.parse(h.substring(i, i + 2), radix: 16),
];

void main() {
  final vectors =
      (jsonDecode(File('test/fixtures/workloads.json').readAsStringSync())
              as Map)['gateway']
          as Map;

  test('the binding and the signed bytes are the protocol\'s', () {
    final nonce = base64.decode(vectors['nonce'] as String);
    expect(
      tomSecretsGatewayBinding(vectors['group'] as String, nonce),
      vectors['binding'],
    );
    expect(
      tomSecretsGatewaySessionBytes(
        nonce: nonce,
        subject: vectors['subject'] as String,
        token: vectors['token'] as String,
        tls: vectors['tls'] as String,
      ),
      _hex(vectors['sessionBytesHex'] as String),
    );
  });

  group('a function checks the session', () {
    late TomSecretsApproverKey approver;
    late TomSecretsApproverKey other;
    final nonce = List<int>.generate(32, (i) => i);
    final identity = Uint8List.fromList(List<int>.generate(48, (i) => 7 * i));
    final tls = crypto.sha256.convert(utf8.encode('cert')).toString();
    String fingerprint(List<int> key) => crypto.sha256.convert(key).toString();
    // A stand-in for the composite identity check: the "signature" is the
    // SHA-256 of key, context and message.
    List<int> sign(List<int> message) => crypto.sha256.convert([
      ...identity,
      ...utf8.encode('tsm-gateway-v1'),
      ...message,
    ]).bytes;
    Future<bool> verify(
      Uint8List key,
      Uint8List message,
      Uint8List signature,
      Uint8List context,
    ) async =>
        base64.encode(signature) ==
        base64.encode(
          crypto.sha256.convert([...key, ...context, ...message]).bytes,
        );

    setUpAll(() async {
      approver = await TomSecretsApproverKey.fromSeeds(
        List.filled(32, 1),
        List.filled(32, 2),
      );
      other = await TomSecretsApproverKey.fromSeeds(
        List.filled(32, 3),
        List.filled(32, 4),
      );
    });

    Future<Map<String, Object?>> session({
      TomSecretsApproverKey? by,
      String group = 'web-api',
      String state = 'active',
      String signedTls = '',
      String? expires,
      bool badSignature = false,
    }) async {
      final statement = await tomSecretsSignWorkload(
        by ?? approver,
        TomSecretsWorkloadLabels.groupMembers,
        {
          'group': group,
          'version': 3,
          'members': [
            {
              'device': 'gw-1',
              'identity': fingerprint(identity),
              'state': state,
            },
          ],
          'approvers': [approver.publicKey.keyId],
          'written': '2026-12-24T10:00:00Z',
          'writer': 'mbp',
        },
      );
      final t = signedTls.isEmpty ? tls : signedTls;
      final bytes = tomSecretsGatewaySessionBytes(
        nonce: nonce,
        subject: 'aws:111122223333:web-api',
        token: 'tok',
        tls: t,
      );
      return {
        'op': 'gateway.session',
        'token': 'tok',
        'expires':
            expires ??
            DateTime.now()
                .toUtc()
                .add(const Duration(minutes: 15))
                .toIso8601String(),
        'subject': 'aws:111122223333:web-api',
        'identity': base64.encode(identity),
        'group': statement,
        'tls': t,
        'signature': base64.encode(
          badSignature ? sign(utf8.encode('other')) : sign(bytes),
        ),
      };
    }

    Future<TomSecretsGatewaySession> check(Map<String, Object?> s) =>
        tomSecretsCheckGatewaySession(
          s,
          nonce: nonce,
          group: 'web-api',
          approvers: [approver.publicKey],
          tls: tls,
          fingerprint: fingerprint,
          verifyIdentity: verify,
        );

    test('a good session is taken', () async {
      final s = await check(await session());
      expect(s.subject, 'aws:111122223333:web-api');
      expect(s.member, 'gw-1');
      expect(s.token, 'tok');
    });

    for (final (why, reason, make)
        in <(String, String, Future<Map<String, Object?>> Function())>[
          ('an approver it does not trust', 'group', () => session(by: other)),
          ('another group\'s statement', 'group', () => session(group: 'db')),
          ('a removed member', 'member', () => session(state: 'removed')),
          ('a bad signature', 'signature', () => session(badSignature: true)),
          (
            'another certificate signed',
            'tls',
            () => session(signedTls: crypto.sha256.convert([1]).toString()),
          ),
          (
            'an expired session',
            'expired',
            () => session(expires: '2020-01-01T00:00:00Z'),
          ),
        ]) {
      test('refused: $why', () async {
        await expectLater(
          check(await make()),
          throwsA(
            isA<TomSecretsGatewaySessionException>().having(
              (e) => e.reason,
              'reason',
              reason,
            ),
          ),
        );
      });
    }
  });
}
