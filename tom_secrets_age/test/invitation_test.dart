// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Invitations (protocol.md 6.19) against the protocol's vectors
/// (`vectors/invitations.json`, copied into `test/fixtures` with the
/// identity words; the copies are checked against the protocol's when the
/// repository is beside this one), and a redemption between both sides in
/// memory: admitted, a wrong code, the fifth wrong code burning it, a
/// server that is not the link's.
library;

import 'dart:async';
import 'dart:collection';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_pqc/tom_pqc.dart';
import 'package:tom_secrets_age/tom_secrets_age.dart';
import 'package:tom_secure_link/tom_secure_link.dart'
    show TomHybridSession, TomSpake2, tomHybridDeriveKey;

Uint8List _hex(String text) => Uint8List.fromList([
  for (var i = 0; i < text.length; i += 2)
    int.parse(text.substring(i, i + 2), radix: 16),
]);

String _toHex(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

Map<String, Object?> _json(String file) =>
    (jsonDecode(File('test/fixtures/$file').readAsStringSync()) as Map)
        .cast<String, Object?>();

/// One end of an in-memory channel.
final class _End implements TomSecretsHandshakeChannel {
  _End();
  late _End peer;
  final Queue<Uint8List> _frames = Queue();
  Completer<void>? _waiting;
  bool closed = false;

  @override
  void send(Uint8List frame) {
    if (peer.closed) return;
    peer._frames.add(frame);
    final w = peer._waiting;
    peer._waiting = null;
    if (w != null && !w.isCompleted) w.complete();
  }

  @override
  Future<Uint8List?> next(Duration timeout) async {
    while (_frames.isEmpty) {
      if (closed) return null;
      final w = _waiting = Completer<void>();
      try {
        await w.future.timeout(timeout);
      } on TimeoutException {
        return null;
      }
    }
    return _frames.removeFirst();
  }

  void close() {
    for (final end in [this, peer]) {
      end.closed = true;
      final w = end._waiting;
      end._waiting = null;
      if (w != null && !w.isCompleted) w.complete();
    }
  }

  static (_End, _End) pair() {
    final a = _End();
    final b = _End()..peer = a;
    a.peer = b;
    return (a, b);
  }
}

/// The server's side of one invitation, in memory.
final class _Holder implements TomSecretsInvitationHolder {
  _Holder(this.keys, this._w);

  final MlDsa65Ed25519KeyPair keys;
  final BigInt _w;
  int failures = 0;
  bool used = false;
  Map<String, Object?>? enrolled;

  @override
  Future<String?> closedReason() async {
    if (failures >= tomSecretsInvitationTries) return 'burnt';
    if (used) return 'used';
    return null;
  }

  @override
  Future<BigInt> w() async => _w;

  @override
  Future<int> wrongCode() async {
    failures++;
    return tomSecretsInvitationTries - failures;
  }

  @override
  Uint8List get identity => keys.publicKey;

  @override
  Future<Uint8List> sign(Uint8List transcriptHash) => MlDsa65Ed25519.sign(
    transcriptHash,
    keys.secretKey,
    context: Uint8List.fromList(utf8.encode(tomSecretsInvitationServerContext)),
  );

  @override
  Future<TomSecretsInvitationDecision> enrol(Map<String, Object?> enrol) async {
    used = true;
    enrolled = enrol;
    return const TomSecretsInvitationDecision.enrolled({
      'client': 'acme',
      'clientName': 'Acme',
      'realm': 'main',
      'storage': 'local',
      'admins': ['mbp'],
    });
  }
}

void main() {
  final vectors = _json('invitations.json');
  final words = {
    for (final w in (_json('identity_words.json')['words']! as List)) '$w',
  };

  test('the fixtures are the protocol\'s', () {
    final protocol = Directory(
      '../../secrets_clients/protocol/vectors',
    ).absolute;
    if (!protocol.existsSync()) {
      markTestSkipped('the protocol repository is not beside this one');
      return;
    }
    for (final f in const [
      'invitations.json',
      'identity_words.json',
      'admission.json',
    ]) {
      expect(
        File('test/fixtures/$f').readAsStringSync(),
        File('${protocol.path}/$f').readAsStringSync(),
        reason: '$f: copy it from the protocol again',
      );
    }
  });

  group('links', () {
    test('valid links parse into their parts and write back', () {
      for (final v in (vectors['links']! as List).cast<Map>()) {
        final link = TomSecretsInvitationLink.parse(v['link'] as String);
        final parsed = (v['parsed'] as Map).cast<String, Object?>();
        expect(link.via.wireName, parsed['via']);
        expect(link.address, parsed['address']);
        expect(link.invitation, parsed['invitation']);
        expect(link.fingerprint, parsed['fingerprint']);
        expect(link.secret, parsed['secret']);
        expect(_toHex(link.secretBytes), v['secretHex']);
        expect(link.text, v['link']);
        expect(link.toString(), isNot(contains(link.secret)));
      }
    });

    test('invalid links are refused', () {
      for (final v in (vectors['invalidLinks']! as List).cast<Map>()) {
        expect(
          () => TomSecretsInvitationLink.parse(v['link'] as String),
          throwsA(isA<TomSecretsInvitationFormatException>()),
          reason: '${v['why']}',
        );
      }
    });

    test('the WebSocket of a link', () {
      final link = TomSecretsInvitationLink.parse(
        ((vectors['links']! as List)[1] as Map)['link'] as String,
      );
      expect(
        link.socketUri().toString(),
        'wss://tsm.example.org:8443/v1/invite/${link.invitation}',
      );
      expect(
        link.socketUri('http://127.0.0.1:9000').toString(),
        'ws://127.0.0.1:9000/v1/invite/${link.invitation}',
      );
    });

    test('new ids, secrets and codes have their forms', () {
      for (var i = 0; i < 20; i++) {
        final id = tomSecretsInvitationNewId();
        final secret = tomSecretsInvitationNewSecret();
        final link = TomSecretsInvitationLink.parse(
          'tsm-invite:https://tsm.example.org/$id?k=${'0' * 64}#$secret',
        );
        expect(link.secretBytes, hasLength(16));
        expect(
          tomSecretsInvitationCode(tomSecretsInvitationNewCode(), words),
          matches(RegExp(r'^[0-9]{8}$')),
        );
        final code = tomSecretsInvitationNewCode(words: words.toList());
        expect(tomSecretsInvitationCode(code, words), code);
      }
    });
  });

  group('codes', () {
    test('normal forms', () {
      for (final v in (vectors['codes']! as List).cast<Map>()) {
        expect(
          tomSecretsInvitationCode(v['input'] as String, words),
          v['normal'],
        );
      }
    });

    test('what is no code', () {
      for (final v in (vectors['invalidCodes']! as List).cast<String>()) {
        expect(tomSecretsInvitationCode(v, words), isNull, reason: v);
      }
    });
  });

  group('the redemption\'s keys (vectors)', () {
    final protocol = tomSecretsInvitationProtocol;
    final r = (vectors['redemption']! as Map).cast<String, Object?>();
    final secret = base64.decode(r['linkSecret']! as String);
    BigInt big(Object? hex) => BigInt.parse(hex! as String, radix: 16);

    test('w, SPAKE2, the channel and session keys', () {
      final normal = tomSecretsInvitationCode(r['code']! as String, words)!;
      final w = tomSecretsInvitationW(secret, normal);
      expect(w, big(r['w']));
      final a = TomSpake2.a(
        w,
        a: utf8.encode(r['identityA']! as String),
        b: protocol.serverIdentity(r['invitation']! as String),
        aad: protocol.labels.aad,
        x: big(r['x']),
      );
      final b = TomSpake2.b(
        w,
        a: utf8.encode(protocol.deviceIdentity),
        b: utf8.encode(r['identityB']! as String),
        aad: r['aad']! as String,
        y: big(r['y']),
      );
      expect(_toHex(a.message), r['pA']);
      expect(_toHex(b.message), r['pB']);
      final keysA = a.finish(b.message);
      final keysB = b.finish(a.message);
      expect(_toHex(keysA.tt), r['transcriptHex']);
      expect(_toHex(keysB.tt), r['transcriptHex']);
      expect(_toHex(keysA.ke), r['ke']);
      expect(_toHex(keysA.confirmA), r['confirmA']);
      expect(_toHex(keysB.confirmB), r['confirmB']);
      expect(
        _toHex(tomHybridDeriveKey(keysA.ke, protocol.labels.channel)),
        r['channelKey'],
      );
      final kem = (r['mlKem']! as Map).cast<String, Object?>();
      final keys = TomHybridSession(
        protocol.labels,
        keysA,
        base64.decode(kem['encapsulationKey']! as String),
        base64.decode(kem['ciphertext']! as String),
        base64.decode(kem['sharedSecret']! as String),
      );
      expect(_toHex(keys.transcriptHash), r['transcriptHash']);
      expect(_toHex(keys.key), r['sessionKey']);
      expect(_toHex(keys.confirmA), r['sessionConfirmA']);
      expect(_toHex(keys.confirmB), r['sessionConfirmB']);
      // The plain frames carry exactly these values.
      final frames = (r['frames']! as List).cast<Map>();
      expect(frames[1]['message'], base64.encode(b.message));
      expect(frames[2]['message'], base64.encode(a.message));
      expect(frames[3]['mac'], base64.encode(keysA.confirmA));
      expect(frames[4]['mac'], base64.encode(keysB.confirmB));
      expect(frames[7]['mac'], base64.encode(keys.confirmA));
      expect(frames[8]['mac'], base64.encode(keys.confirmB));
    });

    test('a wrong code gives another w and another confirmation', () {
      final wrong = (r['wrongCode']! as Map).cast<String, Object?>();
      final w = tomSecretsInvitationW(
        secret,
        tomSecretsInvitationCode(wrong['code']! as String, words)!,
      );
      expect(w, big(wrong['w']));
      final a = TomSpake2.a(
        w,
        a: utf8.encode(protocol.deviceIdentity),
        b: protocol.serverIdentity(r['invitation']! as String),
        aad: protocol.labels.aad,
        x: big(r['x']),
      );
      expect(_toHex(a.message), wrong['pA']);
      expect(
        _toHex(a.finish(_hex((r['pB']! as String))).confirmA),
        wrong['confirmA'],
      );
    });
  });

  group('a redemption in memory', () {
    late MlDsa65Ed25519KeyPair serverKeys;
    late TomSecretsInvitationLink link;
    const code = '4711-0815';

    setUp(() async {
      serverKeys = await MlDsa65Ed25519.generateKeyPair();
      link = TomSecretsInvitationLink(
        via: TomSecretsInvitationVia.direct,
        address: 'https://tsm.example.org',
        invitation: tomSecretsInvitationNewId(),
        fingerprint: tomSecretsInvitationFingerprint(serverKeys.publicKey),
        secret: tomSecretsInvitationNewSecret(),
      );
    });
    tearDown(() => serverKeys.dispose());

    _Holder holderFor(String normalCode) => _Holder(
      serverKeys,
      tomSecretsInvitationW(link.secretBytes, normalCode),
    );

    Future<(Object?, Object?)> run(
      _Holder holder,
      String typed, {
      TomSecretsInvitationLink? as,
    }) async {
      final (device, server) = _End.pair();
      Object? deviceResult;
      Object? serverResult;
      Future<void> deviceSide() async {
        try {
          deviceResult = await tomSecretsInvitationRedeem(
            device,
            link: as ?? link,
            normalCode: tomSecretsInvitationCode(typed, words)!,
            enrol: {'device': 'mbp', 'platform': 'macos'},
            timeout: const Duration(seconds: 5),
          );
        } on Object catch (e) {
          deviceResult = e;
          device.close();
        }
      }

      Future<void> serverSide() async {
        try {
          serverResult = await tomSecretsInvitationServe(
            server,
            invitation: link.invitation,
            holder: holder,
            timeout: const Duration(seconds: 5),
          );
        } on Object catch (e) {
          serverResult = e;
          server.close();
        }
      }

      await Future.wait([deviceSide(), serverSide()]);
      return (deviceResult, serverResult);
    }

    test('the right link and code admit the device', () async {
      final holder = holderFor('47110815');
      final (device, server) = await run(holder, code);
      final redeemed = device! as TomSecretsInvitationRedeemed;
      expect(redeemed.enrolled['client'], 'acme');
      expect(redeemed.serverIdentity, serverKeys.publicKey);
      expect(holder.enrolled, {
        'device': 'mbp',
        'platform': 'macos',
        'op': 'enrol',
      });
      expect((server! as TomSecretsInvitationDecision).enrolled, isNotNull);
      final (again, _) = await run(holder, code);
      expect((again! as TomSecretsInvitationException).reason, 'used');
    });

    test('a wrong code fails on both sides without naming the part; the '
        'fifth burns the invitation', () async {
      final holder = holderFor('47110815');
      for (var i = 1; i <= tomSecretsInvitationTries; i++) {
        final (device, server) = await run(holder, '4711-0816');
        final e = device! as TomSecretsInvitationException;
        expect(e.failure, TomSecretsInvitationFailure.wrongCode);
        expect(e.left, tomSecretsInvitationTries - i);
        expect(e.message, contains('the link or the code'));
        expect(
          (server! as TomSecretsInvitationException).failure,
          TomSecretsInvitationFailure.wrongCode,
        );
      }
      expect(holder.enrolled, isNull);
      final (device, _) = await run(holder, code);
      expect((device! as TomSecretsInvitationException).reason, 'burnt');
    });

    test('a wrong link secret fails like a wrong code', () async {
      final holder = holderFor('47110815');
      final other = TomSecretsInvitationLink(
        via: link.via,
        address: link.address,
        invitation: link.invitation,
        fingerprint: link.fingerprint,
        secret: tomSecretsInvitationNewSecret(),
      );
      final (device, _) = await run(holder, code, as: other);
      expect(
        (device! as TomSecretsInvitationException).failure,
        TomSecretsInvitationFailure.wrongCode,
      );
      expect(holder.failures, 1);
    });

    test('a server whose identity key is not the link\'s is refused before '
        'the enrolment', () async {
      final other = await MlDsa65Ed25519.generateKeyPair();
      final holder = _Holder(
        other,
        tomSecretsInvitationW(link.secretBytes, '47110815'),
      );
      final (device, _) = await run(holder, code);
      final e = device! as TomSecretsInvitationException;
      expect(e.failure, TomSecretsInvitationFailure.impostor);
      expect(e.reason, 'service_impostor');
      expect(holder.enrolled, isNull);
      other.dispose();
    });
  });
}
