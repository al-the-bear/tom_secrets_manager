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

import 'package:tom_secrets_age/tom_secrets_age.dart' show tomSecretsHkdf;
import 'package:tom_secrets_client/admin.dart' show TomSecretsByteChannel;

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

/// The largest piece of admin bytes in one frame.
const int _maxPiece = 64 * 1024;

// The first byte of a transport frame's plaintext.
const int _data = 0;
const int _rekey = 1;
const int _ready = 2;

/// The admin key of a session with [handshakeHash]: what the admin
/// protocol's `auth` proves and its bundle key is derived from.
Uint8List tomSecretsAdminLinkKey(List<int> handshakeHash) => tomSecretsHkdf(
  handshakeHash,
  salt: const [],
  info: utf8.encode(_adminKeyLabel),
  length: 32,
);

/// An established admin link as the byte channel the admin protocol runs
/// over: each piece of bytes one encrypted frame, `rekey` handled.
final class TomSecretsAdminLink implements TomSecretsByteChannel {
  TomSecretsAdminLink._(
    this._channel,
    this._send,
    this._receive,
    this.peer,
    this.handshakeHash,
  ) : adminKey = tomSecretsAdminLinkKey(handshakeHash);

  final TomSecretsApprovalChannel _channel;
  final TomSecretsLinkCipher _send;
  final TomSecretsLinkCipher _receive;

  /// The other side: the device id (on the service) or the service's name
  /// (on the app).
  final String peer;

  /// The handshake hash.
  final Uint8List handshakeHash;

  /// This session's admin key ([tomSecretsAdminLinkKey]).
  final Uint8List adminKey;

  final StreamController<List<int>> _input = StreamController();
  Future<void> _decrypting = Future<void>.value();
  Future<void> _sending = Future<void>.value();
  int _sentFrames = 0;
  DateTime _rekeyedAt = DateTime.now();
  bool _closed = false;

  /// After how many frames, or how long, a side rekeys its direction.
  static int rekeyFrames = 1 << 20;

  /// See [rekeyFrames].
  static Duration rekeyAge = const Duration(hours: 1);

  @override
  Stream<List<int>> get input => _input.stream;

  /// Whether the link has ended.
  bool get isClosed => _closed;

  void _listen(TomSecretsLinkFrameReader frames) => frames.deliver(
    (frame) => _decrypting = _decrypting.then((_) => _onFrame(frame)),
    destroy,
  );

  Future<void> _onFrame(Uint8List frame) async {
    if (_closed) return;
    try {
      final plain = await _receive.decrypt(frame);
      if (plain.isEmpty) throw TomSecretsLinkException('an empty frame');
      switch (plain[0]) {
        case _data:
          _input.add(Uint8List.sublistView(plain, 1));
        case _rekey:
          await _receive.rekey();
        default:
          throw TomSecretsLinkException('an unknown frame type');
      }
    } on Object {
      destroy();
    }
  }

  @override
  void add(List<int> bytes) {
    for (var at = 0; at < bytes.length; at += _maxPiece) {
      final end = at + _maxPiece < bytes.length ? at + _maxPiece : bytes.length;
      final piece = bytes.sublist(at, end);
      _sending = _sending.then((_) => _write(_data, piece));
    }
  }

  Future<void> _write(int type, List<int> bytes) async {
    if (_closed) return;
    if (type == _data &&
        (_sentFrames >= rekeyFrames ||
            DateTime.now().difference(_rekeyedAt) >= rekeyAge)) {
      await _frame(_rekey, const []);
      await _send.rekey();
      _sentFrames = 0;
      _rekeyedAt = DateTime.now();
    }
    await _frame(type, bytes);
  }

  Future<void> _frame(int type, List<int> bytes) async {
    final c = await _send.encrypt([type, ...bytes]);
    _sentFrames++;
    _channel.send(tomSecretsLinkFrame(c));
  }

  @override
  Future<void> flush() => _sending;

  @override
  void destroy() {
    if (_closed) return;
    _closed = true;
    unawaited(_channel.close());
    unawaited(_input.close());
  }

  /// The app's side: on [channel] (the first frame not sent yet) the
  /// handshake with the service recorded as [serviceKey], sending [device]
  /// (this app device's id). Throws [TomSecretsLinkException] when the
  /// service does not hold that key or does not know this device.
  static Future<TomSecretsAdminLink> connect(
    TomSecretsApprovalChannel channel, {
    required TomSecretsLinkKey me,
    required TomSecretsLinkPublicKey serviceKey,
    required String device,
    TomSecretsLinkRandom random = const TomSecretsSystemLinkRandom(),
    Duration timeout = const Duration(seconds: 15),
  }) async {
    final frames = TomSecretsLinkFrameReader(channel);
    try {
      channel.send(
        tomSecretsLinkFrame(utf8.encode(tomSecretsRemoteAdminFrame)),
      );
      final initiator = TomSecretsLinkInitiator(
        me,
        serviceKey,
        random: random,
        protocolName: tomSecretsAdminLinkProtocolName,
      );
      channel.send(
        tomSecretsLinkFrame(
          await initiator.writeMessage1(
            utf8.encode(jsonEncode({'protocol': 1, 'device': device})),
          ),
        ),
      );
      final message2 = await frames.next(timeout);
      if (message2 == null) {
        throw TomSecretsLinkException(
          'the service closed the link: this device is not paired with it, '
          'or it holds another key',
        );
      }
      final (payload, keys) = await initiator.readMessage2(message2);
      final hello = jsonDecode(utf8.decode(payload));
      if (hello is! Map ||
          hello['protocol'] != 1 ||
          hello['service'] is! String) {
        throw TomSecretsLinkException('message 2 carries no service');
      }
      final link = TomSecretsAdminLink._(
        channel,
        TomSecretsLinkCipher(keys.initiatorToResponder),
        TomSecretsLinkCipher(keys.responderToInitiator),
        hello['service']! as String,
        keys.handshakeHash,
      );
      // `ready` first: it proves this device holds its static ML-KEM key
      // before the service sends anything (as the approval link).
      await link._frame(_ready, const []);
      link._listen(frames);
      return link;
    } on Object {
      await frames.cancel();
      await channel.close();
      rethrow;
    }
  }

  /// [connect] over a new TCP connection to [host]:[port] (the service's
  /// `remoteAdmin` address). A connection that cannot be made, or that the
  /// service ends (its limits, an unpaired device), throws
  /// [TomSecretsLinkException].
  static Future<TomSecretsAdminLink> connectTo(
    String host,
    int port, {
    required TomSecretsLinkKey me,
    required TomSecretsLinkPublicKey serviceKey,
    required String device,
    Duration timeout = const Duration(seconds: 15),
  }) async {
    final socket = await tomSecretsRemoteSocket(host, port, timeout);
    return connect(
      TomSecretsSocketChannel(socket),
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
    TomSecretsApprovalChannel channel,
    TomSecretsLinkFrameReader frames, {
    required TomSecretsLinkKey me,
    required List<({String device, TomSecretsLinkPublicKey key})> devices,
    required String service,
    TomSecretsLinkRandom random = const TomSecretsSystemLinkRandom(),
    Duration timeout = const Duration(seconds: 15),
  }) async {
    try {
      final message1 = await frames.next(timeout);
      if (message1 == null) {
        throw TomSecretsLinkException('the device closed the link');
      }
      for (final (:device, :key) in devices) {
        final responder = TomSecretsLinkResponder(
          me,
          key,
          random: random,
          protocolName: tomSecretsAdminLinkProtocolName,
        );
        final Uint8List payload;
        try {
          payload = await responder.readMessage1(message1);
        } on TomSecretsLinkException {
          continue;
        }
        final hello = jsonDecode(utf8.decode(payload));
        if (hello is! Map ||
            hello['protocol'] != 1 ||
            hello['device'] != device) {
          throw TomSecretsLinkException(
            'the device id is not the one paired with the key',
          );
        }
        final (message2, keys) = await responder.writeMessage2(
          utf8.encode(jsonEncode({'protocol': 1, 'service': service})),
        );
        channel.send(tomSecretsLinkFrame(message2));
        final link = TomSecretsAdminLink._(
          channel,
          TomSecretsLinkCipher(keys.responderToInitiator),
          TomSecretsLinkCipher(keys.initiatorToResponder),
          device,
          keys.handshakeHash,
        );
        final readyFrame = await frames.next(timeout);
        if (readyFrame == null) throw TomSecretsLinkException('no ready');
        final ready = await link._receive.decrypt(readyFrame);
        if (ready.length != 1 || ready[0] != _ready) {
          throw TomSecretsLinkException('the first frame is not ready');
        }
        link._listen(frames);
        return link;
      }
      throw TomSecretsLinkException('no paired device sent message 1');
    } on Object {
      await frames.cancel();
      await channel.close();
      rethrow;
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
