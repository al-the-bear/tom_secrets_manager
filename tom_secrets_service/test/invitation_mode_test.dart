// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The invitation mode (`tsm invite`, protocol.md 6.19) up to the
/// handshake: a device with a primary is refused before anything is sent,
/// a handover that is no invitation link is refused, and a server whose
/// identity key is not the link's is refused before the code is asked. The
/// redemption against the real server is tested in `tom_secrets_relay`.
/// Demo data only.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_pqc/tom_pqc.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

const _fingerprint =
    '620e19d76c9463fa3d369d6574f6ff483fd202eb6ee5f73fe5796c1cfedf038c';

String _link({String fingerprint = _fingerprint}) =>
    'tsm-invite:https://tsm.example.org/dwmqhhq3itna7ck4?k=$fingerprint'
    '#lTtj7kzkiAT6HYA4pY-_fg';

Future<(int, List<Map<String, Object?>>)> _run(
  TomSecretsInvitationHandover handover, {
  List<String> input = const [],
}) async {
  final answers = <Map<String, Object?>>[];
  final code = await tomSecretsRunInvitationMode(
    handover,
    lines: StreamIterator(Stream.fromIterable(input)),
    answer: answers.add,
  );
  return (code, answers);
}

void main() {
  late Directory data;

  setUp(() async {
    data = await Directory.systemTemp.createTemp('tsm_invite_mode');
  });
  tearDown(() => data.delete(recursive: true));

  test('a device with a primary is refused: the app adds the realm', () async {
    File('${data.path}/bootstrap.yaml').writeAsStringSync('primary: demo\n');
    final (code, answers) = await _run(
      TomSecretsInvitationHandover(
        dataDirectory: data.path,
        link: _link(),
        device: 'mbp',
        platform: 'macos',
      ),
    );
    expect(code, 7);
    expect(answers.single['code'], 'has_primary');
    expect('${answers.single['message']}', contains('invite.redeem'));
  });

  test('a handover that is no invitation link is refused', () async {
    final (code, answers) = await _run(
      TomSecretsInvitationHandover(
        dataDirectory: data.path,
        link: _link().replaceFirst('https', 'http'),
        device: 'mbp',
        platform: 'macos',
      ),
    );
    expect(code, 2);
    expect(answers.single['code'], 'handover');
  });

  test('a server whose identity key is not the link\'s is refused before '
      'the code is asked', () async {
    final other = await MlDsa65Ed25519.generateKeyPair();
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((request) async {
      request.response
        ..headers.contentType = ContentType.json
        ..write(jsonEncode({'identity': base64.encode(other.publicKey)}));
      await request.response.close();
    });
    try {
      final (code, answers) = await _run(
        TomSecretsInvitationHandover(
          dataDirectory: data.path,
          link: _link(),
          device: 'mbp',
          platform: 'macos',
          address: 'http://127.0.0.1:${server.port}',
        ),
        input: [
          jsonEncode({'code': '4711-0815'}),
        ],
      );
      expect(code, 6);
      expect(answers.single['code'], 'service_impostor');
      expect(
        File('${data.path}/$tomSecretsInvitedRealmsFile').existsSync(),
        isFalse,
      );
    } finally {
      await server.close(force: true);
      other.dispose();
    }
  });

  test('offline admission: the invitation file checked, the request written '
      'with the code', () async {
    final identity = await MlDsa65Ed25519.generateKeyPair();
    final link = await TomSecretsServerLinkKey.generate();
    final server = tomSecretsInvitationFingerprint(identity.publicKey);
    final invite = TomSecretsInvitationLink(
      via: TomSecretsInvitationVia.direct,
      address: 'https://tsm.example.org',
      invitation: tomSecretsInvitationNewId(),
      fingerprint: server,
      secret: tomSecretsInvitationNewSecret(),
    );
    final file = File('${data.path}/${invite.invitation}.tsm-invite')
      ..writeAsStringSync(
        jsonEncode({
          'format': 'tsm-invite',
          'version': 1,
          'link': invite.text,
          'serverKey': await tomSecretsServerKeyStatement(
            server: server,
            key: link.publicKey,
            created: '2026-12-16T07:00:00Z',
            sign: (b) => MlDsa65Ed25519.sign(
              b,
              identity.secretKey,
              context: Uint8List.fromList(
                utf8.encode(tomSecretsServerKeyContext),
              ),
            ),
          ),
          'identity': base64.encode(identity.publicKey),
        }),
      );
    final (code, answers) = await _run(
      TomSecretsInvitationHandover(
        dataDirectory: data.path,
        link: '',
        device: 'office-pc',
        platform: 'windows',
        offline: file.path,
        outDirectory: data.path,
      ),
      input: [
        jsonEncode({'code': '4711-081'}),
        jsonEncode({'code': '4711-0815'}),
      ],
    );
    expect(code, 0, reason: '$answers');
    expect(answers.map((a) => a['status']), ['server', 'error', 'requested']);
    expect(answers.first['fingerprint'], server);
    final request = File(answers.last['file']! as String);
    expect(request.path, endsWith('${invite.invitation}.tsm-admission'));
    expect(request.readAsStringSync(), startsWith('-----BEGIN AGE'));
    expect(
      Directory('${data.path}/invitations').listSync().single.path,
      endsWith('${invite.invitation}.tsm-pending'),
    );
    identity.dispose();
    link.dispose();
  });
}
