// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A device's way to a server through something that is not the
/// server (protocol.md 6.22): a proxy on the loopback address whose every
/// connection is one end-to-end stream to the server link key
/// (`tom_core_relay_client`'s tunnel session under tsm's protocol name).
///
/// - **R3**, the server's outbound tunnel ([TomSecretsTunnelProxy.open]):
///   each stream through the relay (`wss://<relay>/v1/tunnel/<server>`),
///   the relay's `tunnel.server` checked against the expected server before
///   anything is sent.
/// - **R4**, a third-party tunnel in front of the server
///   ([TomSecretsTunnelProxy.openE2e]): each stream a WebSocket
///   `wss://<host>/v1/e2e` through the provider, the link key taken from
///   `GET /v1/server-key` and verified under the identity key first.
///
/// The store API (HTTP/1.1, WebSockets) runs unchanged over it, so the
/// store client and the invitation's WebSocket only see another address.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:tom_crypto/tom_crypto.dart' show tomConstantTimeBytesEquals;
import 'package:tom_core_relay_client/tom_core_relay_client.dart';
import 'package:tom_secrets_age/tom_secrets_age.dart';
import 'package:tom_secure_link/tom_secure_link.dart' show TomLinkPublicKey;

import 'store_client.dart' show TomSecretsStoreClient;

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

/// A proxy into the tunnel of the server [server] at [relay] (R3), or
/// through the third-party tunnel at [relay] (R4, [e2e]).
final class TomSecretsTunnelProxy {
  TomSecretsTunnelProxy._(
    this.relay,
    this.server,
    this.identity,
    this._serverKey,
    this._listener,
    this._timeout, {
    this.e2e = false,
    String? knownAs,
  }) : _knownAs = knownAs;

  final String? _knownAs;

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
    // The probe checks the announcement and stops before the handshake.
    late final ({Uint8List identity, Uint8List serverKey}) probe;
    try {
      await _connect(
        relay,
        server,
        identity,
        timeout,
        accept: (identity, serverKey) {
          probe = (identity: identity, serverKey: serverKey);
          throw const _Probed();
        },
      );
    } on _Probed {
      // Checked.
    }
    return _listen(
      relay,
      server,
      probe.identity,
      probe.serverKey,
      timeout,
      e2e: false,
    );
  }

  /// **[D]** Opens a proxy to the server [server] behind a third-party
  /// tunnel at [host] (`https://<host>`, R4): its identity key and link key
  /// statement read from `GET /v1/server-key` there and checked (the
  /// identity's fingerprint is [server], and [identity] when given; the
  /// statement verifies under it) before anything is sent; then a listener
  /// on the loopback address whose every connection is one WebSocket
  /// `/v1/e2e` at [host] carrying the end-to-end stream. A forged statement
  /// is refused (`impostor`). [knownAs] is the server's public address
  /// when [host] is another way to it (an address on a VPN): the server
  /// signs its challenges for `e2e+<knownAs>`. Throws
  /// [TomSecretsTunnelUnavailable].
  static Future<TomSecretsTunnelProxy> openE2e({
    required String host,
    required String server,
    Uint8List? identity,
    String? knownAs,
    Duration timeout = const Duration(seconds: 30),
  }) async {
    final origin = Uri.parse(host).replace(path: '', query: null);
    final Map<String, Object?> statement;
    try {
      statement = await TomSecretsStoreClient.getJson(
        origin.replace(path: '/v1/server-key'),
      );
    } on Object catch (e) {
      throw TomSecretsTunnelUnavailable('the server cannot be reached: $e');
    }
    final checked = await _check(
      {
        'server': server,
        'identity': statement['identity'],
        'serverKey': statement['serverKey'],
      },
      server,
      identity,
      who: 'the server key',
    );
    return _listen(
      origin.toString().replaceFirst(RegExp(r'/$'), ''),
      server,
      checked.identity,
      checked.serverKey,
      timeout,
      e2e: true,
      knownAs: knownAs,
    );
  }

  static Future<TomSecretsTunnelProxy> _listen(
    String relay,
    String server,
    Uint8List identity,
    Uint8List serverKey,
    Duration timeout, {
    required bool e2e,
    String? knownAs,
  }) async {
    final listener = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final proxy = TomSecretsTunnelProxy._(
      relay,
      server,
      identity,
      serverKey,
      listener,
      timeout,
      e2e: e2e,
      knownAs: knownAs,
    );
    listener.listen((local) => unawaited(proxy._carry(local)));
    return proxy;
  }

  /// The relay, `https://<relay>`; behind a third-party tunnel ([e2e]) the
  /// server's public address, `https://<host>`.
  final String relay;

  /// Whether the server is reached through `/v1/e2e` behind a third-party
  /// tunnel (R4) rather than its outbound tunnel (R3).
  final bool e2e;

  final Duration _timeout;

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
  /// `tunnel+https://<relay>/<server>`, or behind a third-party tunnel
  /// `e2e+https://<host>`: what it signs its challenges for.
  Uri get publicAddress {
    final base = relay.replaceFirst(RegExp(r'/$'), '');
    if (!e2e) return Uri.parse('tunnel+$base/$server');
    final known = Uri.parse(_knownAs ?? base).replace(path: '', query: null);
    return Uri.parse('e2e+${known.toString().replaceFirst(RegExp(r'/$'), '')}');
  }

  /// The relay's announcement of [server] checked: it names [server], an
  /// identity key whose fingerprint is [server] (and [pinned], when given)
  /// and a link key statement that verifies under it. Answers the identity
  /// and the link key; throws [TomSecretsTunnelUnavailable] (`impostor`).
  static Future<({Uint8List identity, Uint8List serverKey})> _check(
    Map<String, Object?> m,
    String server,
    Uint8List? pinned, {
    String who = 'the relay',
  }) async {
    final Uint8List identity;
    try {
      identity = base64.decode('${m['identity']}');
    } on FormatException {
      throw TomSecretsTunnelUnavailable('$who named no identity');
    }
    final key = await tomSecretsVerifyServerKey(m['serverKey'], identity);
    final samePin =
        pinned == null ||
        (pinned.length == identity.length &&
            tomConstantTimeBytesEquals(pinned, identity));
    if (m['server'] != server ||
        tomSecretsInvitationFingerprint(identity) != server ||
        !samePin ||
        key == null) {
      throw TomSecretsTunnelUnavailable(
        '$who named another server or a key that does not verify',
        impostor: true,
      );
    }
    return (identity: identity, serverKey: key);
  }

  /// One connection to [server] through [relay] (`tom_core_relay_client`'s
  /// [TomRelayTunnelDevice] under [tomSecretsTunnelProtocolName]), the
  /// announcement checked by [_check] and by [accept] before the handshake.
  static Future<TomRelayTunnelDevice> _connect(
    String relay,
    String server,
    Uint8List? pinned,
    Duration timeout, {
    required void Function(Uint8List identity, Uint8List serverKey) accept,
  }) async {
    try {
      return await TomRelayTunnelDevice.connect(
        relay: Uri.parse(relay),
        server: server,
        protocolName: tomSecretsTunnelProtocolName,
        timeout: timeout,
        keyOf: (announcement) async {
          final c = await _check(announcement, server, pinned);
          accept(c.identity, c.serverKey);
          return TomLinkPublicKey.fromXWing(c.serverKey);
        },
      );
    } on TomSecretsTunnelUnavailable {
      rethrow;
    } on _Probed {
      rethrow;
    } on TomRelayTunnelUnavailable catch (e) {
      throw TomSecretsTunnelUnavailable(
        e.code == tomRelayTunnelNotRegistered
            ? 'the server is not connected to its relay'
            : e.message,
      );
    } on TomRelayTunnelException catch (e) {
      throw TomSecretsTunnelUnavailable(e.message);
    } on Object catch (e) {
      throw TomSecretsTunnelUnavailable('the relay cannot be reached: $e');
    }
  }

  /// One stream: through the relay (R3), or a WebSocket `/v1/e2e` (R4).
  Future<({TomRelayTunnelSession session, Future<void> Function() close})>
  _stream() async {
    if (!e2e) {
      final device = await _connect(
        relay,
        server,
        identity,
        _timeout,
        accept: (_, key) {
          if (!tomConstantTimeBytesEquals(key, _serverKey)) {
            throw const TomSecretsTunnelUnavailable('the link key changed');
          }
        },
      );
      return (session: device.session, close: device.close);
    }
    final http = Uri.parse(relay);
    final socket = await WebSocket.connect(
      http
          .replace(
            scheme: http.scheme == 'https' ? 'wss' : 'ws',
            path: '/v1/e2e',
          )
          .toString(),
    ).timeout(_timeout);
    try {
      final session = await TomRelayTunnelSession.connect(
        incoming: socket.where((m) => m is List<int>).cast<List<int>>(),
        send: socket.add,
        close: () => unawaited(socket.close()),
        serverKey: TomLinkPublicKey.fromXWing(_serverKey),
        server: server,
        protocolName: tomSecretsTunnelProtocolName,
        timeout: _timeout,
      );
      return (session: session, close: session.close);
    } on Object {
      await socket.close();
      rethrow;
    }
  }

  Future<void> _carry(Socket local) async {
    _open.add(local);
    Future<void> Function()? close;
    try {
      final stream = await _stream();
      close = stream.close;
      final session = stream.session;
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
    } on Object {
      // The local connection ends; the store client reports it.
    } finally {
      await close?.call();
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

/// The probe's stop before the handshake.
final class _Probed implements Exception {
  const _Probed();
}
