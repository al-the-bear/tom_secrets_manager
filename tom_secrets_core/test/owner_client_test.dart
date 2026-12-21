// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The owner's client (protocol.md 6.18, 6.26) without a server:
/// the owner key file round trip and its refusals, an owner request's
/// envelope and a cosignature verifying over the bytes the server checks,
/// and the proposals and owner sets read from the server's answers. The
/// requests against a real tsm server are tom_secrets_relay's
/// `owner_client_test.dart`. Demo keys only.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_pqc/tom_pqc.dart' show MlDsa65Ed25519;
import 'package:tom_secrets_core/tom_secrets_core.dart';

Future<bool> _verifies(
  TomSecretsOwnerSigningKey key,
  String server,
  String body,
  String nonce,
  String time,
  String signature,
) => MlDsa65Ed25519.verify(
  tomSecretsOwnerRequestBytes(server, body, nonce, time),
  base64.decode(signature),
  key.publicKey,
  context: Uint8List.fromList(utf8.encode(tomSecretsOwnerRequestContext)),
);

void main() {
  test('an owner key file reads back as the same key', () async {
    final key = await TomSecretsOwnerSigningKey.generate();
    addTearDown(key.dispose);
    final file = key.toKeyFile();
    final json = jsonDecode(file) as Map;
    expect(json['version'], 1);
    expect(json['publicKey'], base64.encode(key.publicKey));
    final again = await TomSecretsOwnerSigningKey.fromKeyFile(file);
    addTearDown(again.dispose);
    expect(again.fingerprint, key.fingerprint);
    expect(again.words.split('-'), hasLength(8));
    expect(key.fingerprint, hasLength(64));
  });

  test('a file that is no owner key in the clear is refused', () async {
    final key = await TomSecretsOwnerSigningKey.generate();
    addTearDown(key.dispose);
    final other = await TomSecretsOwnerSigningKey.generate();
    addTearDown(other.dispose);
    final mixed = (jsonDecode(key.toKeyFile()) as Map)
      ..['publicKey'] = base64.encode(other.publicKey);
    for (final (text, says) in [
      ('not json', 'no JSON'),
      ('{"publicKey": "x"}', 'no owner key'),
      ('{"kms": "aws:alias/tsm", "wrapped": "x"}', 'wrapped by aws'),
      (jsonEncode(mixed), 'does not match'),
    ]) {
      await expectLater(
        TomSecretsOwnerSigningKey.fromKeyFile(text),
        throwsA(
          isA<FormatException>().having(
            (e) => e.message,
            'message',
            contains(says),
          ),
        ),
        reason: text,
      );
    }
  });

  test(
    'an owner request is signed over the server, body, nonce and time',
    () async {
      final key = await TomSecretsOwnerSigningKey.generate();
      addTearDown(key.dispose);
      const server = 'a1b2';
      final now = DateTime.utc(2026, 12, 21, 9, 30, 12, 345);
      final env = await TomSecretsOwnerClient.signRequest(key, server, {
        'op': 'owner.clients',
      }, now: now);
      expect(env['op'], 'owner.request');
      expect(env['time'], '2026-12-21T09:30:12Z');
      expect(jsonDecode(env['body']! as String), {'op': 'owner.clients'});
      expect(base64.decode(env['nonce']! as String), hasLength(16));
      expect(
        await _verifies(
          key,
          server,
          env['body']! as String,
          env['nonce']! as String,
          env['time']! as String,
          env['signature']! as String,
        ),
        isTrue,
      );
      expect(
        await _verifies(
          key,
          'another',
          env['body']! as String,
          env['nonce']! as String,
          env['time']! as String,
          env['signature']! as String,
        ),
        isFalse,
        reason: 'the signature names the server',
      );
    },
  );

  test('a cosignature signs the proposal\'s own bytes under its key', () async {
    final key = await TomSecretsOwnerSigningKey.generate();
    addTearDown(key.dispose);
    final proposal = TomSecretsWaitingOwnerRequest.fromJson({
      'id': 'abcdefghijklmnop',
      'body': '{"op":"owner.client.suspend","client":"acme","suspended":true}',
      'nonce': 'bm9uY2Vub25jZW5vbmNlMQ==',
      'time': '2026-12-21T09:00:00Z',
      'signers': ['f1'],
      'signerLabels': ['operator'],
      'needed': 1,
      'threshold': 2,
      'proposedBy': 'f1',
      'created': '2026-12-21T09:00:00Z',
      'expires': '2026-12-28T09:00:00Z',
    })!;
    expect(proposal.op, 'owner.client.suspend');
    expect(proposal.request['client'], 'acme');
    expect(proposal.signedBy('f1'), isTrue);
    expect(proposal.signerLabels, ['operator']);
    expect(proposal.needed, 1);
    expect(proposal.expires, DateTime.utc(2026, 12, 28, 9));
    final cosign = await TomSecretsOwnerClient.cosignRequest(
      key,
      'srv',
      proposal,
    );
    expect(cosign['op'], 'owner.cosign');
    expect(cosign['id'], proposal.id);
    final signature = cosign['signature']! as Map;
    expect(signature['key'], key.fingerprint);
    expect(
      await _verifies(
        key,
        'srv',
        proposal.wire['body']! as String,
        proposal.wire['nonce']! as String,
        proposal.wire['time']! as String,
        signature['signature']! as String,
      ),
      isTrue,
    );
  });

  test('answers read: a proposal, an applied request, the owner set', () {
    expect(TomSecretsWaitingOwnerRequest.fromJson({'id': 'x'}), isNull);
    final applied = TomSecretsOwnerResult.of({'op': 'owner.clientInfo'});
    expect(applied.applied, isTrue);
    final waiting = TomSecretsOwnerResult.of({
      'op': 'owner.proposal',
      'id': 'p',
      'body': '{"op":"owner.client.remove","client":"acme"}',
      'nonce': 'n',
      'time': 't',
    });
    expect(waiting.applied, isFalse);
    expect(waiting.proposal!.op, 'owner.client.remove');
    final owners = TomSecretsServerOwners.fromJson({
      'keys': [
        {'label': 'operator', 'fingerprint': 'f1'},
        {'label': 'client', 'fingerprint': 'f2'},
      ],
      'threshold': 2,
    });
    expect(owners.threshold, 2);
    expect(owners.labelOf('f2'), 'client');
    expect(owners.labelOf('f3'), isNull);
  });
}
