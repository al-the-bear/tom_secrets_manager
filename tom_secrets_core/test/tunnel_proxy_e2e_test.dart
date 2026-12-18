// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** R4 (protocol.md 6.22) on the device's side: the proxy reads the
/// server key through a third-party tunnel, checks it under the identity
/// key, and carries every connection end to end through `/v1/e2e`. A fake
/// server here (its identity and link keys made for the test, an HTTP
/// answer behind the stream) and a stand-in in front of it that records
/// every byte it carries, as a provider terminating TLS sees them. The tsm
/// server's own side is tested in `tom_secrets_relay`. Demo data only.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_core_kernel/tom_core_kernel.dart'
    show TomServerIdentitySigningKey;
import 'package:tom_core_pqc/tom_core_pqc.dart';
import 'package:tom_core_relay_client/tom_core_relay_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

/// A tsm server's two keys and its `/v1/server-key`, `/v1/e2e` and, behind
/// the stream, an answer naming the path it was asked for.
final class _FakeServer {
  _FakeServer._(this.http, this.identity, this.fingerprint, this.statement);

  static Future<_FakeServer> start({bool forge = false}) async {
    final identity = await const TomPqcServerIdentity().generate();
    final fingerprint = tomSecretsInvitationFingerprint(identity.publicKey);
    final link = await TomSecretsServerLinkKey.fromSeed(List.filled(32, 7));
    final statement = await tomSecretsServerKeyStatement(
      server: fingerprint,
      key: link.publicKey,
      created: '2026-12-18T00:00:00Z',
      sign: (bytes) => identity.sign(
        bytes,
        Uint8List.fromList(utf8.encode(tomSecretsServerKeyContext)),
      ),
    );
    if (forge) {
      // Another link key under the same signature: it does not verify.
      final other = await TomSecretsServerLinkKey.fromSeed(List.filled(32, 8));
      statement['key'] = base64.encode(other.publicKey);
    }
    // What the stream carries: a plain HTTP server only the stream reaches.
    final inner = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    inner.listen((request) async {
      final body = await utf8.decodeStream(request);
      request.response
        ..headers.contentType = ContentType.json
        ..write(jsonEncode({'path': request.uri.path, 'body': body}));
      await request.response.close();
    });
    final http = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final server = _FakeServer._(http, identity, fingerprint, statement);
    http.listen((request) async {
      if (request.uri.path == '/v1/server-key') {
        request.response
          ..headers.contentType = ContentType.json
          ..write(
            jsonEncode({
              'op': 'store.serverKey',
              'identity': base64.encode(identity.publicKey),
              'serverKey': statement,
            }),
          );
        await request.response.close();
        return;
      }
      if (request.uri.path == '/v1/e2e') {
        final socket = await WebSocketTransformer.upgrade(request);
        final session = await TomRelayTunnelSession.accept(
          incoming: socket.where((m) => m is List<int>).cast<List<int>>(),
          send: socket.add,
          close: () => unawaited(socket.close()),
          key: link.key,
          server: fingerprint,
          protocolName: tomSecretsTunnelProtocolName,
        );
        await TomRelayTunnelHost.forwardTo(inner.port)(session);
        return;
      }
      request.response.statusCode = 404;
      await request.response.close();
    });
    return server;
  }

  final HttpServer http;
  final TomServerIdentitySigningKey identity;
  final String fingerprint;
  final Map<String, Object?> statement;

  Uint8List get identityKey => identity.publicKey;
}

/// A provider in front of [port]: every connection carried byte for byte,
/// both ways recorded.
final class _StandIn {
  _StandIn._(this.server);

  static Future<_StandIn> start(int port) async {
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final standIn = _StandIn._(server);
    server.listen((outside) async {
      final inside = await Socket.connect(InternetAddress.loopbackIPv4, port);
      outside.listen((b) {
        standIn.seen.add(b);
        inside.add(b);
      }, onDone: inside.destroy);
      inside.listen((b) {
        standIn.seen.add(b);
        outside.add(b);
      }, onDone: outside.destroy);
    });
    return standIn;
  }

  final ServerSocket server;
  final BytesBuilder seen = BytesBuilder();

  String get address => 'http://127.0.0.1:${server.port}';

  /// What passed, read as Latin-1 (every byte one character).
  String get text => latin1.decode(seen.toBytes());
}

void main() {
  test('every connection runs end to end through /v1/e2e; the stand-in '
      'sees the upgrade and the server key, never the requests', () async {
    final server = await _FakeServer.start();
    final standIn = await _StandIn.start(server.http.port);
    addTearDown(() async {
      await standIn.server.close();
      await server.http.close(force: true);
    });
    final proxy = await TomSecretsTunnelProxy.openE2e(
      host: standIn.address,
      server: server.fingerprint,
      identity: server.identityKey,
      knownAs: 'https://tsm.example.org',
    );
    addTearDown(proxy.close);
    expect(proxy.e2e, isTrue);
    expect(proxy.publicAddress.toString(), 'e2e+https://tsm.example.org');
    final client = HttpClient();
    addTearDown(() => client.close(force: true));
    for (final path in ['/v1/store/challenge', '/v1/store/session']) {
      final request = await client.postUrl(proxy.address.replace(path: path));
      request.write('demo-secret-request-body');
      final response = await request.close();
      final answer = jsonDecode(await utf8.decodeStream(response)) as Map;
      expect(answer, {'path': path, 'body': 'demo-secret-request-body'});
    }
    final seen = standIn.text;
    expect(seen, contains('GET /v1/server-key'));
    expect(seen, contains('GET /v1/e2e'));
    for (final secret in [
      '/v1/store/challenge',
      '/v1/store/session',
      'demo-secret-request-body',
    ]) {
      expect(seen, isNot(contains(secret)), reason: secret);
    }
  });

  test('a forged server-key statement is refused before anything is '
      'sent', () async {
    final server = await _FakeServer.start(forge: true);
    addTearDown(() => server.http.close(force: true));
    await expectLater(
      TomSecretsTunnelProxy.openE2e(
        host: 'http://127.0.0.1:${server.http.port}',
        server: server.fingerprint,
      ),
      throwsA(
        isA<TomSecretsTunnelUnavailable>().having(
          (e) => e.impostor,
          'impostor',
          isTrue,
        ),
      ),
    );
  });

  test('another identity than the one pinned is refused', () async {
    final server = await _FakeServer.start();
    final other = await _FakeServer.start();
    addTearDown(() async {
      await server.http.close(force: true);
      await other.http.close(force: true);
    });
    await expectLater(
      TomSecretsTunnelProxy.openE2e(
        host: 'http://127.0.0.1:${server.http.port}',
        server: server.fingerprint,
        identity: other.identityKey,
      ),
      throwsA(
        isA<TomSecretsTunnelUnavailable>().having(
          (e) => e.impostor,
          'impostor',
          isTrue,
        ),
      ),
    );
  });

  test('an e2e locator reads back and names the server by e2e+', () {
    final l = TomSecretsTsmLocator.parse(
      'tsm:e2e+https://tsm.example.org/acme/main/primary.kdbx',
    );
    expect(l.e2e, isTrue);
    expect(l.tunnel, isFalse);
    expect(l.serverAddress, 'e2e+https://tsm.example.org');
    expect(l.text, 'tsm:e2e+https://tsm.example.org/acme/main/primary.kdbx');
    expect(l.withPath('team.kdbx').e2e, isTrue);
  });
}
