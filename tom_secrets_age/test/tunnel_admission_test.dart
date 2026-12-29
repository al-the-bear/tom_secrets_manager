// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The server link key, the end-to-end stream of a tunnel (protocol.md
/// 6.22) and offline admission's proofs (6.23) against the protocol's
/// vectors (`vectors/admission.json`, copied into `test/fixtures`).
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_pqc/tom_pqc.dart';
import 'package:tom_secrets_age/tom_secrets_age.dart';

String _hex(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

/// Two ends of a byte pipe; [tamper] may change what flows from a to b.
(
  ({Stream<List<int>> incoming, void Function(Uint8List) send}),
  ({Stream<List<int>> incoming, void Function(Uint8List) send}),
)
_pipe({Uint8List Function(Uint8List)? tamper}) {
  final aToB = StreamController<List<int>>();
  final bToA = StreamController<List<int>>();
  return (
    (
      incoming: bToA.stream,
      send: (Uint8List b) => aToB.add(tamper == null ? b : tamper(b)),
    ),
    (incoming: aToB.stream, send: (Uint8List b) => bToA.add(b)),
  );
}

void main() {
  group('offline admission (vectors)', () {
    final v =
        (jsonDecode(File('test/fixtures/admission.json').readAsStringSync())
                as Map)
            .cast<String, Object?>();
    final secret = base64.decode(v['linkSecret']! as String);
    final key = tomSecretsAdmissionKey(secret, '47110815');

    test('the proof key, the signed bytes and the proofs', () {
      expect(_hex(key), v['proofKey']);
      final request = (v['request']! as Map).cast<String, Object?>();
      expect(
        _hex(
          tomSecretsAdmissionSignedBytes(
            tomSecretsAdmissionRequestLabel,
            request,
          ),
        ),
        v['requestSignedBytesHex'],
      );
      expect(
        _hex(
          tomSecretsAdmissionMac(key, tomSecretsAdmissionRequestLabel, request),
        ),
        v['requestMac'],
      );
      expect(
        tomSecretsAdmissionMacValid(
          key,
          tomSecretsAdmissionRequestLabel,
          request,
        ),
        isTrue,
      );
      final answer = (v['answer']! as Map).cast<String, Object?>();
      expect(
        _hex(
          tomSecretsAdmissionSignedBytes(
            tomSecretsAdmissionAnswerLabel,
            answer,
          ),
        ),
        v['answerSignedBytesHex'],
      );
      expect(
        _hex(
          tomSecretsAdmissionMac(key, tomSecretsAdmissionAnswerLabel, answer),
        ),
        v['answerMac'],
      );
      final wrong = (v['wrongCode']! as Map).cast<String, Object?>();
      final wrongKey = tomSecretsAdmissionKey(secret, '47110816');
      expect(
        _hex(
          tomSecretsAdmissionMac(
            wrongKey,
            tomSecretsAdmissionRequestLabel,
            request,
          ),
        ),
        wrong['requestMac'],
      );
      expect(
        tomSecretsAdmissionMacValid(
          wrongKey,
          tomSecretsAdmissionRequestLabel,
          request,
        ),
        isFalse,
      );
    });

    test('a request is signed by its approver key and proven', () async {
      final approver = await TomSecretsApproverKey.fromSeeds(
        List.filled(32, 1),
        List.filled(32, 2),
      );
      final request = await tomSecretsAdmissionRequest(
        invitation: 'dwmqhhq3itna7ck4',
        server: 'f' * 64,
        device: 'mbp',
        platform: 'macos',
        approver: approver,
        slotKey: base64.encode(List.filled(1216, 3)),
        create: {'storage': 'local'},
        created: '2026-12-16T09:30:00Z',
        nonce: base64.encode(List.filled(16, 4)),
        key: key,
      );
      expect(await tomSecretsAdmissionRequestSigned(request), isTrue);
      expect(
        tomSecretsAdmissionMacValid(
          key,
          tomSecretsAdmissionRequestLabel,
          request,
        ),
        isTrue,
      );
      final changed = {...request, 'device': 'thief'};
      expect(await tomSecretsAdmissionRequestSigned(changed), isFalse);
      expect(
        tomSecretsAdmissionMacValid(
          key,
          tomSecretsAdmissionRequestLabel,
          changed,
        ),
        isFalse,
      );
    });
  });

  group('the server link key and the tunnel', () {
    late MlDsa65Ed25519KeyPair identity;
    late TomSecretsServerLinkKey link;
    late String server;

    setUp(() async {
      identity = await MlDsa65Ed25519.generateKeyPair();
      link = await TomSecretsServerLinkKey.generate();
      server = tomSecretsInvitationFingerprint(identity.publicKey);
    });
    tearDown(() {
      identity.dispose();
      link.dispose();
    });

    Future<Uint8List> sign(Uint8List bytes, String context) =>
        MlDsa65Ed25519.sign(
          bytes,
          identity.secretKey,
          context: Uint8List.fromList(utf8.encode(context)),
        );

    test('the link key is the X-Wing key of its seed, and its statement '
        'verifies only under the identity key', () async {
      final pair = await MlKem768X25519.keyPairFromSeed(
        SecretBytes.fromBytes(link.seed),
      );
      expect(link.publicKey, pair.publicKey);
      pair.dispose();
      final statement = await tomSecretsServerKeyStatement(
        server: server,
        key: link.publicKey,
        created: '2026-12-16T07:00:00Z',
        sign: (b) => sign(b, tomSecretsServerKeyContext),
      );
      expect(
        await tomSecretsVerifyServerKey(statement, identity.publicKey),
        link.publicKey,
      );
      final other = await MlDsa65Ed25519.generateKeyPair();
      expect(
        await tomSecretsVerifyServerKey(statement, other.publicKey),
        isNull,
      );
      other.dispose();
      final forged = {
        ...statement,
        'key': base64.encode(
          (await TomSecretsServerLinkKey.generate()).publicKey,
        ),
      };
      expect(
        await tomSecretsVerifyServerKey(forged, identity.publicKey),
        isNull,
      );
      // Its recipient form opens what age seals to it.
      final member = await TomSecretsMemberKey.fromSeed(link.seed);
      final file = await tomSecretsAgeEncrypt(utf8.encode('hello'), [
        TomSecretsAgeRecipient.hybrid(link.publicKey),
      ]);
      expect(
        utf8.decode(
          await tomSecretsAgeDecrypt(file, [
            TomSecretsAgeHybridIdentity(member),
          ]),
        ),
        'hello',
      );
    });

    test('a registration is the server\'s own, for this relay, now', () async {
      final now = DateTime.utc(2026, 12, 16, 9);
      const time = '2026-12-16T09:00:00Z';
      final register = <String, Object?>{
        'op': 'tunnel.register',
        'server': server,
        'identity': base64.encode(identity.publicKey),
        'serverKey': await tomSecretsServerKeyStatement(
          server: server,
          key: link.publicKey,
          created: time,
          sign: (b) => sign(b, tomSecretsServerKeyContext),
        ),
        'time': time,
        'signature': base64.encode(
          await sign(
            tomSecretsTunnelRegisterBytes(
              server,
              'https://relay.example',
              time,
            ),
            tomSecretsTunnelRegisterContext,
          ),
        ),
      };
      expect(
        await tomSecretsTunnelRegistrationValid(
          register,
          'https://relay.example',
          now,
        ),
        server,
      );
      expect(
        await tomSecretsTunnelRegistrationValid(
          register,
          'https://other.example',
          now,
        ),
        isNull,
      );
      expect(
        await tomSecretsTunnelRegistrationValid(
          register,
          'https://relay.example',
          now.add(const Duration(minutes: 6)),
        ),
        isNull,
      );
    });

    test('the end-to-end stream carries plaintext both ways', () async {
      final (device, srv) = _pipe();
      final sessions = await Future.wait([
        TomSecretsTunnelSession.connect(
          incoming: device.incoming,
          send: device.send,
          close: () {},
          serverKey: link.publicKey,
          server: server,
        ),
        TomSecretsTunnelSession.accept(
          incoming: srv.incoming,
          send: srv.send,
          close: () {},
          key: link,
          server: server,
        ),
      ]);
      final big = Uint8List.fromList(List.generate(200000, (i) => i & 0xff));
      final got = BytesBuilder();
      final done = Completer<void>();
      sessions[1].plaintext.listen((b) {
        got.add(b);
        if (got.length == big.length) done.complete();
      });
      await sessions[0].write(big);
      await done.future.timeout(const Duration(seconds: 10));
      expect(got.toBytes(), big);
      final back = sessions[0].plaintext.first;
      await sessions[1].write(utf8.encode('answer'));
      expect(utf8.decode(await back), 'answer');
    });

    test('close returns although nobody listens to the plaintext, or the '
        'listener is paused', () async {
      final (device, srv) = _pipe();
      var deviceClosed = false;
      final sessions = await Future.wait([
        TomSecretsTunnelSession.connect(
          incoming: device.incoming,
          send: device.send,
          close: () => deviceClosed = true,
          serverKey: link.publicKey,
          server: server,
        ),
        TomSecretsTunnelSession.accept(
          incoming: srv.incoming,
          send: srv.send,
          close: () {},
          key: link,
          server: server,
        ),
      ]);
      // The device's listener has taken its last message and stops there:
      // a StreamIterator pauses its subscription after each moveNext.
      final reader = StreamIterator(sessions[0].plaintext);
      final next = reader.moveNext();
      await sessions[1].write(utf8.encode('last'));
      expect(await next.timeout(const Duration(seconds: 5)), isTrue);
      expect(utf8.decode(reader.current), 'last');
      await sessions[0].close().timeout(const Duration(seconds: 5));
      expect(deviceClosed, isTrue);
      // The server's plaintext is never listened to: a refused or abandoned
      // stream the tunnel closes.
      await sessions[1].close().timeout(const Duration(seconds: 5));
      await reader.cancel();
    });

    test('a stream to another key, or one a relay changed, fails', () async {
      final other = await TomSecretsServerLinkKey.generate();
      final (device, srv) = _pipe();
      final results = await Future.wait([
        TomSecretsTunnelSession.connect(
          incoming: device.incoming,
          send: device.send,
          close: () {},
          serverKey: link.publicKey,
          server: server,
          timeout: const Duration(seconds: 2),
        ).then<Object?>((s) => s, onError: (Object e) => e),
        TomSecretsTunnelSession.accept(
          incoming: srv.incoming,
          send: srv.send,
          close: () {},
          key: other,
          server: server,
          timeout: const Duration(seconds: 2),
        ).then<Object?>((s) => s, onError: (Object e) => e),
      ]);
      expect(results[1], isA<TomSecretsTunnelException>());
      expect(results[0], isA<TomSecretsTunnelException>());
      other.dispose();

      // A relay flipping one byte of the device's first message.
      var first = true;
      final (d2, s2) = _pipe(
        tamper: (b) {
          if (!first) return b;
          first = false;
          final c = Uint8List.fromList(b);
          c[c.length - 1] ^= 1;
          return c;
        },
      );
      final tampered = await Future.wait([
        TomSecretsTunnelSession.connect(
          incoming: d2.incoming,
          send: d2.send,
          close: () {},
          serverKey: link.publicKey,
          server: server,
          timeout: const Duration(seconds: 2),
        ).then<Object?>((s) => s, onError: (Object e) => e),
        TomSecretsTunnelSession.accept(
          incoming: s2.incoming,
          send: s2.send,
          close: () {},
          key: link,
          server: server,
          timeout: const Duration(seconds: 2),
        ).then<Object?>((s) => s, onError: (Object e) => e),
      ]);
      expect(tampered[1], isA<TomSecretsTunnelException>());
    });

    test('the tunnel\'s multiplexed messages', () {
      final m = tomSecretsTunnelMux(tomSecretsTunnelData, 7, [1, 2, 3]);
      final back = tomSecretsTunnelDemux(m)!;
      expect(back.type, tomSecretsTunnelData);
      expect(back.stream, 7);
      expect(back.bytes, [1, 2, 3]);
      expect(tomSecretsTunnelDemux([1, 2]), isNull);
    });
  });
}
