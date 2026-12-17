// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Offline admission by files, the device's side (protocol.md 6.23),
/// against a server played by the test: the invitation file checked, the
/// request written and opened with the link key, an answer made as the
/// server makes it, imported with the right code; a wrong code, another
/// server's signature, a changed answer and another device's answer
/// refused. The round trip with the real server is in `tom_secrets_relay`.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_pqc/tom_pqc.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secure_link/tom_secure_link.dart' show tomHmacSha256;

void main() {
  late Directory data;
  late MlDsa65Ed25519KeyPair identity;
  late TomSecretsServerLinkKey link;
  late String server;
  late TomSecretsInvitationLink invite;
  late String inviteFile;
  const code = '4711-0815';

  Future<Uint8List> sign(
    Uint8List bytes,
    String context, [
    MlDsa65Ed25519KeyPair? key,
  ]) => MlDsa65Ed25519.sign(
    bytes,
    (key ?? identity).secretKey,
    context: Uint8List.fromList(utf8.encode(context)),
  );

  setUp(() async {
    data = await Directory.systemTemp.createTemp('tsm_offline');
    identity = await MlDsa65Ed25519.generateKeyPair();
    link = await TomSecretsServerLinkKey.generate();
    server = tomSecretsInvitationFingerprint(identity.publicKey);
    invite = TomSecretsInvitationLink(
      via: TomSecretsInvitationVia.direct,
      address: 'https://tsm.example.org',
      invitation: tomSecretsInvitationNewId(),
      fingerprint: server,
      secret: tomSecretsInvitationNewSecret(),
    );
    inviteFile = jsonEncode({
      'format': 'tsm-invite',
      'version': 1,
      'link': invite.text,
      'serverKey': await tomSecretsServerKeyStatement(
        server: server,
        key: link.publicKey,
        created: '2026-12-16T07:00:00Z',
        sign: (b) => sign(b, tomSecretsServerKeyContext),
      ),
      'identity': base64.encode(identity.publicKey),
    });
  });
  tearDown(() async {
    identity.dispose();
    link.dispose();
    await data.delete(recursive: true);
  });

  /// The server's side: the request opened and the answer made.
  Future<String> answerFor(
    String requestText, {
    MlDsa65Ed25519KeyPair? signer,
    String typed = code,
    Map<String, Object?> change = const {},
  }) async {
    final member = await TomSecretsMemberKey.fromSeed(link.seed);
    final request =
        (jsonDecode(
                  utf8.decode(
                    await tomSecretsAgeDecrypt(
                      Uint8List.fromList(utf8.encode(requestText)),
                      [TomSecretsAgeHybridIdentity(member)],
                    ),
                  ),
                )
                as Map)
            .cast<String, Object?>();
    member.dispose();
    final k = tomSecretsAdmissionKey(
      invite.secretBytes,
      tomSecretsInvitationNormalCode(typed)!,
    );
    expect(
      tomSecretsAdmissionMacValid(k, tomSecretsAdmissionRequestLabel, request),
      typed == code,
    );
    expect(await tomSecretsAdmissionRequestSigned(request), isTrue);
    final answer = <String, Object?>{
      'format': 'tsm-admission-answer',
      'version': 1,
      'invitation': invite.invitation,
      'server': server,
      'device': request['device'],
      'client': 'acme',
      'clientName': 'Acme',
      'realm': 'main',
      'locator': 'tsm:https://tsm.example.org/acme/main/primary.kdbx',
      'reach': {'via': 'direct', 'address': 'https://tsm.example.org'},
      'admins': {'version': '1'},
      'created': '2026-12-16T10:00:00Z',
      'identity': base64.encode(identity.publicKey),
    };
    final bytes = tomSecretsAdmissionSignedBytes(
      tomSecretsAdmissionAnswerLabel,
      answer,
    );
    answer['mac'] = base64.encode(tomHmacSha256(k, bytes));
    answer['signature'] = base64.encode(
      await sign(bytes, tomSecretsAdmissionAnswerLabel, signer),
    );
    answer.addAll(change);
    return tomSecretsAgeArmor(
      await tomSecretsAgeEncrypt(utf8.encode(jsonEncode(answer)), [
        TomSecretsAgeRecipient.hybrid(
          base64.decode(request['slotKey']! as String),
        ),
      ]),
    );
  }

  Future<String> request() async {
    final file = await TomSecretsInvitationFile.parse(inviteFile);
    final written = await tomSecretsWriteAdmissionRequest(
      invitation: file,
      code: code,
      device: 'mbp',
      platform: 'macos',
      create: const TomSecretsInvitationCreate(),
      dataDirectory: data.path,
    );
    expect(written.name, '${invite.invitation}.tsm-admission');
    expect(written.text, startsWith('-----BEGIN AGE ENCRYPTED FILE-----'));
    expect(File(written.pending).readAsStringSync(), isNot(contains('Seed')));
    return written.text;
  }

  test('the round trip with the right code', () async {
    final answer = await answerFor(await request());
    expect(tomSecretsPendingInvitations(data.path), [invite.invitation]);
    final imported = await tomSecretsImportAdmissionAnswer(
      text: answer,
      invitation: invite.invitation,
      code: code,
      dataDirectory: data.path,
    );
    expect(imported.admission.client, 'acme');
    expect(imported.admission.realm, 'main');
    expect(imported.locator, contains('/acme/main/'));
    expect(imported.admission.server.identity, identity.publicKey);
    await imported.admission.server.close();
    tomSecretsForgetPendingAdmission(data.path, invite.invitation);
    expect(tomSecretsPendingInvitations(data.path), isEmpty);
  });

  test('a wrong code opens nothing at the import', () async {
    final answer = await answerFor(await request());
    await expectLater(
      tomSecretsImportAdmissionAnswer(
        text: answer,
        invitation: invite.invitation,
        code: '4711-0816',
        dataDirectory: data.path,
      ),
      throwsA(
        isA<TomSecretsInvitationException>().having(
          (e) => e.failure,
          'failure',
          TomSecretsInvitationFailure.wrongCode,
        ),
      ),
    );
  });

  test(
    'an answer not signed by the pinned key, or changed, is refused',
    () async {
      final text = await request();
      final other = await MlDsa65Ed25519.generateKeyPair();
      for (final answer in [
        await answerFor(text, signer: other),
        await answerFor(text, change: {'realm': 'other'}),
        await answerFor(text, change: {'device': 'thief'}),
      ]) {
        await expectLater(
          tomSecretsImportAdmissionAnswer(
            text: answer,
            invitation: invite.invitation,
            code: code,
            dataDirectory: data.path,
          ),
          throwsA(
            isA<TomSecretsInvitationException>().having(
              (e) => e.reason,
              'reason',
              'service_impostor',
            ),
          ),
        );
      }
      other.dispose();
    },
  );

  test(
    'an invitation file whose keys are not the link\'s is refused',
    () async {
      final other = await MlDsa65Ed25519.generateKeyPair();
      final json = (jsonDecode(inviteFile) as Map).cast<String, Object?>()
        ..['identity'] = base64.encode(other.publicKey);
      await expectLater(
        TomSecretsInvitationFile.parse(jsonEncode(json)),
        throwsA(isA<TomSecretsInvitationException>()),
      );
      other.dispose();
    },
  );
}
