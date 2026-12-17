// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A device's way into a server's outbound tunnel (protocol.md
/// 6.22, R3): a proxy on the loopback address whose every connection is one
/// stream through the relay (`wss://<relay>/v1/tunnel/<server>`), the
/// relay's `tunnel.server` checked against the expected server before
/// anything is sent, then the end-to-end handshake to the server link key.
/// The store API (HTTP/1.1, WebSockets) runs unchanged over it, so the
/// store client and the invitation's WebSocket only see another address.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:tom_crypto/tom_crypto.dart' show tomConstantTimeBytesEquals;
import 'package:tom_secrets_age/tom_secrets_age.dart';

/// The tunnel could not be used: the relay refused or the server is not
/// connected to it (`unavailable`, reason `tunnel`), or the relay named
/// another server (`service_impostor`).
final class TomSecretsTunnelUnavailable implements Exception {
  /// A failure: [message]; [impostor] when the relay named another server.
  const TomSecretsTunnelUnavailable(this.message, {this.impostor = false});

  /// What failed.
  final String message;

  /// Whether the relay named another server or key.
  final bool impostor;

  @override
  String toString() => message;
}

/// A proxy into the tunnel of the server [server] at [relay].
final class TomSecretsTunnelProxy {
  TomSecretsTunnelProxy._(
    this.relay,
    this.server,
    this.identity,
    this._serverKey,
    this._listener,
  );

  /// Opens the proxy: one connection to the relay first, whose
  /// `tunnel.server` must name [server] (and, when given, the pinned
  /// [identity]) with a link key statement that verifies under it; then a
  /// listener on the loopback address. Throws [TomSecretsTunnelUnavailable].
  static Future<TomSecretsTunnelProxy> open({
    required String relay,
    required String server,
    Uint8List? identity,
    Duration timeout = const Duration(seconds: 30),
  }) async {
    final probe = await _connect(relay, server, identity, timeout);
    await probe.socket.close();
    final listener = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final proxy = TomSecretsTunnelProxy._(
      relay,
      server,
      probe.identity,
      probe.serverKey,
      listener,
    );
    listener.listen((local) => unawaited(proxy._carry(local, timeout)));
    return proxy;
  }

  /// The relay, `https://<relay>`.
  final String relay;

  /// The server id (its identity key's fingerprint).
  final String server;

  /// The server's identity key, as the relay named it and checked.
  final Uint8List identity;

  final Uint8List _serverKey;
  final ServerSocket _listener;
  final Set<Socket> _open = {};

  /// The address to send the store API to: `http://127.0.0.1:<port>`.
  Uri get address => Uri.parse('http://127.0.0.1:${_listener.port}');

  /// The address the server is known by through this tunnel,
  /// `tunnel+https://<relay>/<server>`: what it signs its challenges for.
  Uri get publicAddress =>
      Uri.parse('tunnel+${relay.replaceFirst(RegExp(r'/$'), '')}/$server');

  static Future<
    ({
      WebSocket socket,
      Uint8List identity,
      Uint8List serverKey,
      Stream<List<int>> data,
    })
  >
  _connect(
    String relay,
    String server,
    Uint8List? pinned,
    Duration timeout,
  ) async {
    final base = Uri.parse(relay);
    final url = base.replace(
      scheme: base.scheme == 'http' ? 'ws' : 'wss',
      path: '/v1/tunnel/$server',
    );
    final WebSocket socket;
    try {
      socket = await WebSocket.connect(url.toString()).timeout(timeout);
    } on Object catch (e) {
      throw TomSecretsTunnelUnavailable('the relay cannot be reached: $e');
    }
    final data = StreamController<List<int>>();
    final announced = Completer<String?>();
    socket.listen(
      (m) {
        if (m is String) {
          if (!announced.isCompleted) announced.complete(m);
        } else if (m is List<int>) {
          data.add(m);
        }
      },
      onDone: () {
        if (!announced.isCompleted) announced.complete(null);
        unawaited(data.close());
      },
      onError: (Object _) {
        if (!announced.isCompleted) announced.complete(null);
        unawaited(data.close());
      },
      cancelOnError: true,
    );
    final text = await announced.future.timeout(timeout, onTimeout: () => null);
    if (text == null) {
      await socket.close();
      throw TomSecretsTunnelUnavailable(
        socket.closeCode == 4404
            ? 'the server is not connected to its relay'
            : 'the relay closed the tunnel (${socket.closeReason ?? ''})',
      );
    }
    final Map<String, Object?> m;
    try {
      m = (jsonDecode(text) as Map).cast<String, Object?>();
    } on Object {
      await socket.close();
      throw const TomSecretsTunnelUnavailable('the relay answered no tunnel');
    }
    final Uint8List identity;
    try {
      identity = base64.decode('${m['identity']}');
    } on FormatException {
      await socket.close();
      throw const TomSecretsTunnelUnavailable('the relay named no identity');
    }
    final key = await tomSecretsVerifyServerKey(m['serverKey'], identity);
    final samePin =
        pinned == null ||
        (pinned.length == identity.length &&
            tomConstantTimeBytesEquals(pinned, identity));
    if (m['op'] != 'tunnel.server' ||
        m['server'] != server ||
        tomSecretsInvitationFingerprint(identity) != server ||
        !samePin ||
        key == null) {
      await socket.close();
      throw const TomSecretsTunnelUnavailable(
        'the relay named another server or a key that does not verify',
        impostor: true,
      );
    }
    return (
      socket: socket,
      identity: identity,
      serverKey: key,
      data: data.stream,
    );
  }

  Future<void> _carry(Socket local, Duration timeout) async {
    _open.add(local);
    WebSocket? socket;
    try {
      final c = await _connect(relay, server, identity, timeout);
      socket = c.socket;
      if (!tomConstantTimeBytesEquals(c.serverKey, _serverKey)) {
        throw const TomSecretsTunnelUnavailable('the link key changed');
      }
      final ws = socket;
      final session = await TomSecretsTunnelSession.connect(
        incoming: c.data,
        send: ws.add,
        close: () => unawaited(ws.close()),
        serverKey: c.serverKey,
        server: server,
        timeout: timeout,
      );
      final done = Completer<void>();
      session.plaintext.listen(
        local.add,
        onError: (Object _) {
          if (!done.isCompleted) done.complete();
        },
        onDone: () {
          if (!done.isCompleted) done.complete();
        },
      );
      local.listen(
        (bytes) => unawaited(session.write(bytes)),
        onError: (Object _) {
          if (!done.isCompleted) done.complete();
        },
        onDone: () {
          if (!done.isCompleted) done.complete();
        },
      );
      await done.future;
      await session.close();
    } on Object {
      // The local connection ends; the store client reports it.
    } finally {
      await socket?.close();
      local.destroy();
      _open.remove(local);
    }
  }

  /// Closes the proxy and its connections.
  Future<void> close() async {
    await _listener.close();
    for (final s in _open.toList()) {
      s.destroy();
    }
  }
}
