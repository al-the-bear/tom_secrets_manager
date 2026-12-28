// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The host's end of the approval link (protocol.md 9.7, DP-100): a TCP
/// listener on the host's VPN or LAN address only (never all interfaces),
/// open while the service is unlocked. Each connection is a handshake as
/// the responder against the approvers recorded at pairing (their current
/// link key and, during its migration period, the one it replaced); an
/// accepted session goes to the approvals (or, before a confidential
/// server's unlock, to its key release).
library;

import 'dart:async';
import 'dart:io';

import 'package:tom_secrets_client/admin.dart'
    show tomSecretsApprovalLinkProblem;
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secure_link/io.dart' show TomSocketChannel;

import 'package:tom_secure_link/tom_secure_link.dart' show TomLinkPublicKey;

import 'log.dart';

/// The approval link's listener.
final class TomSecretsLinkServer {
  TomSecretsLinkServer._(this._server, this.address);

  final ServerSocket _server;

  /// The address it listens on (`address:port`).
  final String address;

  /// The port it listens on (0 in the settings picks one).
  int get port => _server.port;

  /// Listens on [address] (`host:port`) and hands every accepted session of
  /// a recorded approver to [onSession] with this device's link key. Throws
  /// [FormatException] for an
  /// address that is not `host:port` or names every interface.
  static Future<TomSecretsLinkServer> start({
    required String address,
    required TomSecretsTrust trust,
    required String host,
    required void Function(TomSecretsLinkSession, TomLinkPublicKey) onSession,
    required TomSecretsLog log,
  }) async {
    final problem = tomSecretsApprovalLinkProblem(address, anyPort: true);
    if (problem != null) throw FormatException(problem);
    final colon = address.lastIndexOf(':');
    var name = address.substring(0, colon);
    if (name.startsWith('[')) name = name.substring(1, name.length - 1);
    final port = int.parse(address.substring(colon + 1));
    final server = await ServerSocket.bind(name, port);
    server.listen((socket) async {
      // Read at once: a peer that went away has no address to read later.
      String? peer;
      try {
        peer = socket.remoteAddress.address;
      } on SocketException {
        peer = null;
      }
      // A write to a peer that went away fails through `done`; the session
      // ends as below, and the service goes on.
      unawaited(socket.done.then<void>((_) {}, onError: (Object _) {}));
      // Read at each connection: a rotation of this device's link key takes
      // effect at once, its previous key answered during the migration.
      final me = await trust.linkKey();
      final previousMe = await trust.previousLinkKey();
      final approvers = [
        for (final a in trust.approvers) ...[
          if (a.linkKey != null) (device: a.device, key: a.linkKey!),
          if (a.previousLinkKey != null)
            (device: a.device, key: a.previousLinkKey!),
        ],
      ];
      try {
        final session = await TomSecretsLinkSession.respond(
          TomSocketChannel(socket),
          me: me,
          previousMe: previousMe,
          approvers: approvers,
          host: host,
          realm: trust.realm,
        );
        onSession(session, me.publicKey);
      } on Object catch (e) {
        log.info('link_refused', {
          'error': e.runtimeType.toString(),
          'detail': e is TomSecretsLinkException ? e.message : null,
          'peer': ?peer,
        });
        socket.destroy();
      }
    });
    return TomSecretsLinkServer._(server, '$name:${server.port}');
  }

  /// Stops listening.
  Future<void> close() => _server.close();
}
