// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The remote admin link (protocol.md 6.9): the code pairing that gives
/// the app device the service's identity and admin link keys and the
/// service the device's; the Noise KK hybrid handshake under the admin
/// link's own name (an unpaired device, a wrong service key and an
/// approval-link handshake refused); the byte channel the admin protocol
/// runs over, with the same per-session admin key on both sides. Demo keys
/// only.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_client/admin.dart' show tomSecretsRandomBytes;
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secure_link/tom_secure_link.dart'
    show TomLinkChannel, TomLinkFrameReader, TomLinkKey, TomLinkPublicKey;

/// Two ends of an in-memory channel.
final class _Pipe implements TomLinkChannel {
  _Pipe(this._in, this._out);

  final StreamController<List<int>> _in;
  final StreamController<List<int>> _out;

  static (_Pipe, _Pipe) pair() {
    final a = StreamController<List<int>>();
    final b = StreamController<List<int>>();
    return (_Pipe(a, b), _Pipe(b, a));
  }

  @override
  Stream<List<int>> get incoming => _in.stream;

  @override
  void send(List<int> bytes) {
    if (!_out.isClosed) _out.add(bytes);
  }

  @override
  Future<void> close() async {
    if (!_out.isClosed) await _out.close();
  }
}

Future<TomLinkKey> _key() =>
    TomLinkKey.fromSeeds(tomSecretsRandomBytes(32), tomSecretsRandomBytes(64));

/// The service's side: reads the first frame, as the listener does.
Future<(TomLinkFrameReader, String)> _first(_Pipe end) async {
  final frames = TomLinkFrameReader(end);
  final first = await frames.next(const Duration(seconds: 5));
  return (frames, utf8.decode(first!));
}

void main() {
  group('pairing with a service', () {
    test('gives the device the service\'s keys and the service the '
        'device\'s', () async {
      final (app, svc) = _Pipe.pair();
      final code = TomSecretsPairingCode.generate();
      final appKey = await _key();
      final serviceKey = await _key();
      final identity = Uint8List.fromList(List.filled(1984, 7));
      final giving = () async {
        final (frames, first) = await _first(svc);
        expect(first, tomSecretsRemotePairFrame);
        return tomSecretsGiveRemoteAdminPairing(
          svc,
          frames,
          code: code,
          service: 'bigbeast',
          identityKey: identity,
          linkKey: serviceKey.publicKey,
        );
      }();
      final received = await tomSecretsReceiveRemoteAdminPairing(
        app,
        code: TomSecretsPairingCode.parse(code.text),
        device: 'mbp',
        linkKey: appKey.publicKey,
      );
      final given = await giving;
      expect(received.service, 'bigbeast');
      expect(received.identityKey, identity);
      expect(received.linkKey.sameAs(serviceKey.publicKey), isTrue);
      expect(given.device, 'mbp');
      expect(given.linkKey.sameAs(appKey.publicKey), isTrue);
    });

    test('a wrong code fails on both sides', () async {
      final (app, svc) = _Pipe.pair();
      final giving = () async {
        final (frames, _) = await _first(svc);
        return tomSecretsGiveRemoteAdminPairing(
          svc,
          frames,
          code: TomSecretsPairingCode.parse('7-guitar-orbit'),
          service: 'bigbeast',
          identityKey: Uint8List(1984),
          linkKey: (await _key()).publicKey,
        );
      }();
      final givingFailure = expectLater(
        giving,
        throwsA(
          isA<TomSecretsPairingException>().having(
            (e) => e.failure,
            'failure',
            TomSecretsPairingFailure.wrongCode,
          ),
        ),
      );
      await expectLater(
        tomSecretsReceiveRemoteAdminPairing(
          app,
          code: TomSecretsPairingCode.parse('8-guitar-orbit'),
          device: 'mbp',
          linkKey: (await _key()).publicKey,
        ),
        throwsA(isA<TomSecretsPairingException>()),
      );
      await givingFailure;
    });

    test('a device pairing is refused by the remote-admin window', () async {
      final (app, svc) = _Pipe.pair();
      final code = TomSecretsPairingCode.generate();
      final giving = tomSecretsGiveRemoteAdminPairing(
        svc,
        TomLinkFrameReader(svc),
        code: code,
        service: 'bigbeast',
        identityKey: Uint8List(1984),
        linkKey: (await _key()).publicKey,
      );
      final givingFailure = expectLater(
        giving,
        throwsA(isA<TomSecretsPairingException>()),
      );
      await expectLater(
        tomSecretsReceivePairing(
          app,
          code: code,
          device: 'mbp',
          keysFor: (_, _) async => throw StateError('never reached'),
        ),
        throwsA(isA<TomSecretsPairingException>()),
      );
      await givingFailure;
    });
  });

  group('the admin link', () {
    late TomLinkKey appKey;
    late TomLinkKey serviceKey;

    setUp(() async {
      appKey = await _key();
      serviceKey = await _key();
    });

    Future<TomSecretsAdminLink> accept(
      _Pipe svc,
      List<({String device, TomLinkPublicKey key})> devices,
    ) async {
      final (frames, first) = await _first(svc);
      expect(first, tomSecretsRemoteAdminFrame);
      return TomSecretsAdminLink.accept(
        svc,
        frames,
        me: serviceKey,
        devices: devices,
        service: 'bigbeast',
      );
    }

    test('a paired device opens it; both sides hold the same admin key and '
        'the bytes cross both ways, large ones and after a rekey', () async {
      final (app, svc) = _Pipe.pair();
      final accepting = accept(svc, [
        (device: 'phone', key: (await _key()).publicKey),
        (device: 'mbp', key: appKey.publicKey),
      ]);
      final client = await TomSecretsAdminLink.connect(
        app,
        me: appKey,
        serviceKey: serviceKey.publicKey,
        device: 'mbp',
      );
      final server = await accepting;
      expect(server.peer, 'mbp');
      expect(client.peer, 'bigbeast');
      expect(client.adminKey, server.adminKey);
      expect(client.adminKey, hasLength(32));

      final atServer = BytesBuilder();
      final atClient = BytesBuilder();
      server.input.listen(atServer.add);
      client.input.listen(atClient.add);
      final big = Uint8List.fromList(List.generate(200 * 1024, (i) => i % 251));
      client.add(big);
      server.add(utf8.encode('challenge'));
      await client.flush();
      await server.flush();
      final saved = TomSecretsAdminLink.rekeyFrames;
      TomSecretsAdminLink.rekeyFrames = 2;
      try {
        client.add(utf8.encode('after the rekey'));
        await client.flush();
      } finally {
        TomSecretsAdminLink.rekeyFrames = saved;
      }
      await Future<void>.delayed(const Duration(milliseconds: 100));
      expect(atServer.toBytes(), [...big, ...utf8.encode('after the rekey')]);
      expect(utf8.decode(atClient.toBytes()), 'challenge');
      client.destroy();
      server.destroy();
    });

    test('sessions have different admin keys', () async {
      Future<Uint8List> once() async {
        final (app, svc) = _Pipe.pair();
        final accepting = accept(svc, [(device: 'mbp', key: appKey.publicKey)]);
        final client = await TomSecretsAdminLink.connect(
          app,
          me: appKey,
          serviceKey: serviceKey.publicKey,
          device: 'mbp',
        );
        final server = await accepting;
        client.destroy();
        server.destroy();
        return client.adminKey;
      }

      expect(await once(), isNot(await once()));
    });

    test('an unpaired device is refused', () async {
      final (app, svc) = _Pipe.pair();
      final accepting = accept(svc, [
        (device: 'mbp', key: (await _key()).publicKey),
      ]);
      final refused = expectLater(
        accepting,
        throwsA(isA<TomSecretsLinkException>()),
      );
      await expectLater(
        TomSecretsAdminLink.connect(
          app,
          me: appKey,
          serviceKey: serviceKey.publicKey,
          device: 'mbp',
        ),
        throwsA(isA<TomSecretsLinkException>()),
      );
      await refused;
    });

    test('a device naming another paired device is refused', () async {
      final (app, svc) = _Pipe.pair();
      final accepting = accept(svc, [(device: 'mbp', key: appKey.publicKey)]);
      final refused = expectLater(
        accepting,
        throwsA(isA<TomSecretsLinkException>()),
      );
      await expectLater(
        TomSecretsAdminLink.connect(
          app,
          me: appKey,
          serviceKey: serviceKey.publicKey,
          device: 'phone',
        ),
        throwsA(isA<TomSecretsLinkException>()),
      );
      await refused;
    });

    test('a service with another key is refused', () async {
      final (app, svc) = _Pipe.pair();
      final accepting = accept(svc, [(device: 'mbp', key: appKey.publicKey)]);
      final refused = expectLater(
        accepting,
        throwsA(isA<TomSecretsLinkException>()),
      );
      await expectLater(
        TomSecretsAdminLink.connect(
          app,
          me: appKey,
          serviceKey: (await _key()).publicKey,
          device: 'mbp',
        ),
        throwsA(isA<TomSecretsLinkException>()),
      );
      await refused;
    });

    test('an approval-link handshake does not complete as the admin '
        'link', () async {
      final (app, svc) = _Pipe.pair();
      final accepting = () async {
        final frames = TomLinkFrameReader(svc);
        return TomSecretsAdminLink.accept(
          svc,
          frames,
          me: serviceKey,
          devices: [(device: 'mbp', key: appKey.publicKey)],
          service: 'bigbeast',
        );
      }();
      final refused = expectLater(
        accepting,
        throwsA(isA<TomSecretsLinkException>()),
      );
      await expectLater(
        TomSecretsLinkSession.initiate(
          app,
          me: appKey,
          hostKey: serviceKey.publicKey,
          device: 'mbp',
          timeout: const Duration(seconds: 2),
        ),
        throwsA(isA<TomSecretsLinkException>()),
      );
      await refused;
    });
  });
}
