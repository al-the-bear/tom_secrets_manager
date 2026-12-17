// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The remote admin link (protocol.md 6.9): the manager app on another
/// machine administers a standalone service over the network. A connection
/// to the service's `remoteAdmin` listener starts with one frame naming
/// what follows ([tomSecretsRemotePairFrame], the code pairing, or
/// [tomSecretsRemoteAdminFrame], the admin link). The admin link is the
/// approval link's Noise KK hybrid handshake (X25519 + ML-KEM-768) under
/// its own protocol name: only a device paired with the service completes
/// it, and only the service the device paired with answers it. Inside, the
/// admin protocol runs unchanged as a byte stream; its admin key is
/// derived from the handshake hash, one per session.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:tom_crypto/tom_crypto.dart' show TomHkdf;
import 'package:tom_secrets_client/admin.dart' show TomSecretsByteChannel;
import 'package:tom_secure_link/io.dart' show TomSocketChannel;
import 'package:tom_secure_link/tom_secure_link.dart';

import 'approval_link.dart';

/// The Noise protocol name of the admin link: the approval link's pattern
/// and ciphers, its own name, so neither handshake completes as the other.
const String tomSecretsAdminLinkProtocolName =
    'tsm-admin-v1_KK-hybrid_25519+MLKEM768_ChaChaPoly_SHA256';

/// The first frame of a connection that pairs with the service by code.
const String tomSecretsRemotePairFrame = 'tsm-remote-pair-v1';

/// The first frame of a connection that opens the admin link.
const String tomSecretsRemoteAdminFrame = 'tsm-remote-admin-v1';

/// The HKDF label of the per-session admin key.
const String _adminKeyLabel = 'tsm-admin-remote-key-v1';

/// The admin key of a session with [handshakeHash]: what the admin
/// protocol's `auth` proves and its bundle key is derived from.
Uint8List tomSecretsAdminLinkKey(List<int> handshakeHash) =>
    TomHkdf.sha256.derive(
      handshakeHash,
      salt: const [],
      info: utf8.encode(_adminKeyLabel),
      length: 32,
    );

/// An established admin link as the byte channel the admin protocol runs
/// over: `tom_secure_link`'s [TomKkLink] (each piece of at most 64 KiB one
/// encrypted frame with its type byte, `ready` first, `rekey` handled).
final class TomSecretsAdminLink implements TomSecretsByteChannel {
  TomSecretsAdminLink._(this._link, this.peer)
    : handshakeHash = _link.keys.handshakeHash,
      adminKey = tomSecretsAdminLinkKey(_link.keys.handshakeHash) {
    _link
      ..rekeyFrames = rekeyFrames
      ..rekeyAge = rekeyAge;
  }

  final TomKkLink _link;

  /// The other side: the device id (on the service) or the service's name
  /// (on the app).
  final String peer;

  /// The handshake hash.
  final Uint8List handshakeHash;

  /// This session's admin key ([tomSecretsAdminLinkKey]).
  final Uint8List adminKey;

  /// After how many frames, or how long, a side rekeys its direction (the
  /// links made from now on).
  static int rekeyFrames = 1 << 20;

  /// See [rekeyFrames].
  static Duration rekeyAge = const Duration(hours: 1);

  /// The admin bytes that arrive; a frame that does not decrypt ends the
  /// link and the stream.
  @override
  late final Stream<List<int>> input = _link.messages.handleError((_) {});

  /// Whether the link has ended.
  bool get isClosed => _link.isClosed;

  @override
  void add(List<int> bytes) {
    for (var at = 0; at < bytes.length; at += tomLinkMaxPlaintext) {
      final end = at + tomLinkMaxPlaintext < bytes.length
          ? at + tomLinkMaxPlaintext
          : bytes.length;
      unawaited(_link.send(bytes.sublist(at, end)));
    }
  }

  @override
  Future<void> flush() => _link.flush();

  @override
  void destroy() => unawaited(_link.close());

  /// The app's side: on [channel] (the first frame not sent yet) the
  /// handshake with the service recorded as [serviceKey], sending [device]
  /// (this app device's id). Throws [TomSecretsLinkException] when the
  /// service does not hold that key or does not know this device.
  static Future<TomSecretsAdminLink> connect(
    TomLinkChannel channel, {
    required TomLinkKey me,
    required TomLinkPublicKey serviceKey,
    required String device,
    TomLinkRandom random = const TomSystemLinkRandom(),
    Duration timeout = const Duration(seconds: 15),
  }) async {
    channel.send(tomLinkFrame(utf8.encode(tomSecretsRemoteAdminFrame)));
    String? service;
    try {
      final link = await TomKkLink.connect(
        channel,
        me: me,
        peer: serviceKey,
        protocolName: tomSecretsAdminLinkProtocolName,
        payload: utf8.encode(jsonEncode({'protocol': 1, 'device': device})),
        random: random,
        timeout: timeout,
        check: (payload) {
          final hello = jsonDecode(utf8.decode(payload));
          if (hello is! Map ||
              hello['protocol'] != 1 ||
              hello['service'] is! String) {
            throw TomSecretsLinkException('message 2 carries no service');
          }
          service = hello['service']! as String;
        },
      );
      return TomSecretsAdminLink._(link, service!);
    } on TomSecureLinkException catch (e) {
      throw TomSecretsLinkException(
        e.message.startsWith('the responder closed the link')
            ? 'the service closed the link: this device is not paired with '
                  'it, or it holds another key'
            : e.message,
      );
    } on FormatException {
      throw TomSecretsLinkException('message 2 carries no service');
    }
  }

  /// [connect] over a new TCP connection to [host]:[port] (the service's
  /// `remoteAdmin` address). A connection that cannot be made, or that the
  /// service ends (its limits, an unpaired device), throws
  /// [TomSecretsLinkException].
  static Future<TomSecretsAdminLink> connectTo(
    String host,
    int port, {
    required TomLinkKey me,
    required TomLinkPublicKey serviceKey,
    required String device,
    Duration timeout = const Duration(seconds: 15),
  }) async {
    final socket = await tomSecretsRemoteSocket(host, port, timeout);
    return connect(
      TomSocketChannel(socket),
      me: me,
      serviceKey: serviceKey,
      device: device,
      timeout: timeout,
    );
  }

  /// The service's side, after the first frame ([tomSecretsRemoteAdminFrame])
  /// was read from [frames]: reads message 1 from one of the [devices]
  /// paired with it, answers as [service], and waits for `ready`. Throws
  /// [TomSecretsLinkException] for a device that is not paired, a device
  /// id that is not the one paired with the key, or anything that does not
  /// decrypt.
  static Future<TomSecretsAdminLink> accept(
    TomLinkChannel channel,
    TomLinkFrameReader frames, {
    required TomLinkKey me,
    required List<({String device, TomLinkPublicKey key})> devices,
    required String service,
    TomLinkRandom random = const TomSystemLinkRandom(),
    Duration timeout = const Duration(seconds: 15),
  }) async {
    try {
      final link = await TomKkLink.accept(
        channel,
        me: me,
        candidates: [for (final d in devices) d.key],
        protocolName: tomSecretsAdminLinkProtocolName,
        reader: frames,
        random: random,
        timeout: timeout,
        answer: (index, payload) {
          Object? hello;
          try {
            hello = jsonDecode(utf8.decode(payload));
          } on FormatException {
            hello = null;
          }
          if (hello is! Map ||
              hello['protocol'] != 1 ||
              hello['device'] != devices[index].device) {
            throw TomSecretsLinkException(
              'the device id is not the one paired with the key',
            );
          }
          return utf8.encode(jsonEncode({'protocol': 1, 'service': service}));
        },
      );
      return TomSecretsAdminLink._(link, devices[link.peerIndex].device);
    } on TomSecureLinkException catch (e) {
      throw TomSecretsLinkException(switch (e.message) {
        'the initiator closed the link' => 'the device closed the link',
        'no accepted initiator sent message 1' =>
          'no paired device sent message 1',
        final m => m,
      });
    }
  }
}

/// A TCP connection to a service's `remoteAdmin` listener at [host]:[port]
/// whose write errors end the channel instead of escaping (a service that
/// refused the connection resets it). Throws [TomSecretsLinkException]
/// when it cannot be made within [timeout].
Future<Socket> tomSecretsRemoteSocket(
  String host,
  int port,
  Duration timeout,
) async {
  final Socket socket;
  try {
    socket = await Socket.connect(host, port, timeout: timeout);
  } on SocketException catch (e) {
    throw TomSecretsLinkException(
      'the service at $host:$port cannot be reached: ${e.message}',
    );
  }
  unawaited(socket.done.then<void>((_) {}, onError: (Object _) {}));
  return socket;
}
