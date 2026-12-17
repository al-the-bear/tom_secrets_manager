// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A device's way into a server's outbound tunnel (protocol.md
/// 6.22, R3): a proxy on the loopback address whose every connection is one
/// stream through the relay (`wss://<relay>/v1/tunnel/<server>`), the
/// relay's `tunnel.server` checked against the expected server before
/// anything is sent, then the end-to-end handshake to the server link key
/// (`tom_core_relay_client`'s tunnel device under tsm's protocol name).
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

  /// The relay's announcement of [server] checked: it names [server], an
  /// identity key whose fingerprint is [server] (and [pinned], when given)
  /// and a link key statement that verifies under it. Answers the identity
  /// and the link key; throws [TomSecretsTunnelUnavailable] (`impostor`).
  static Future<({Uint8List identity, Uint8List serverKey})> _check(
    Map<String, Object?> m,
    String server,
    Uint8List? pinned,
  ) async {
    final Uint8List identity;
    try {
      identity = base64.decode('${m['identity']}');
    } on FormatException {
      throw const TomSecretsTunnelUnavailable('the relay named no identity');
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
      throw const TomSecretsTunnelUnavailable(
        'the relay named another server or a key that does not verify',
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

  Future<void> _carry(Socket local, Duration timeout) async {
    _open.add(local);
    TomRelayTunnelDevice? device;
    try {
      device = await _connect(
        relay,
        server,
        identity,
        timeout,
        accept: (_, key) {
          if (!tomConstantTimeBytesEquals(key, _serverKey)) {
            throw const TomSecretsTunnelUnavailable('the link key changed');
          }
        },
      );
      final session = device.session;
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
      await device?.close();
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
