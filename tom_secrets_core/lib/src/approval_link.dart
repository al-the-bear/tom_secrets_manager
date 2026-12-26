// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The approval link (protocol.md 9.7, DP-100, DP-160): a host's service and
/// the manager app of a paired approver device, over a [TomLinkChannel] (a
/// TCP connection in phase A, the relay in phase C). The handshake is Noise
/// KK with every Diffie-Hellman paired with an ML-KEM-768 encapsulation,
/// `tom_secure_link`'s [TomKkInitiator] / [TomKkResponder] under
/// [tomSecretsLinkProtocolName]; the transport is ChaCha20-Poly1305 with a
/// counter nonce ([TomLinkCipher]) and REKEY on an in-band `rekey`
/// message, which this library's JSON session handles. Both roles: the
/// approver initiates, the host responds.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:tom_secrets_age/tom_secrets_age.dart'
    show tomSecretsRealmMemberPrefix;
import 'package:tom_secure_link/tom_secure_link.dart';

/// The bytes the approval link's handshake hashes after the static keys
/// in the realm [realm] (a uid, protocol.md 6.15, 9.7): `lps("tsm-realm:"
/// + uid)`; null for a legacy realm.
Uint8List? tomSecretsLinkRealmPrologue(String? realm) =>
    realm == null ? null : tomLps('$tomSecretsRealmMemberPrefix$realm');

/// The protocol name hashed into the handshake.
const String tomSecretsLinkProtocolName =
    'tsm-link-v1_KK-hybrid_25519+MLKEM768_ChaChaPoly_SHA256';

/// The handshake or the transport failed: the link closes.
final class TomSecretsLinkException implements Exception {
  /// A failure: [message].
  TomSecretsLinkException(this.message);

  /// What failed.
  final String message;

  @override
  String toString() => 'TomSecretsLinkException: $message';
}

/// An established approval link: JSON messages (protocol.md 2.2) both ways,
/// encrypted per direction, `rekey` handled, closed on any failure.
final class TomSecretsLinkSession {
  TomSecretsLinkSession._(
    this._channel,
    this._send,
    this._receive,
    this.peerDevice,
    this.handshakeHash, {
    this.underPreviousKey = false,
  });

  final TomLinkChannel _channel;
  final TomLinkCipher _send;
  final TomLinkCipher _receive;

  /// The peer: the approver's device id (on the host) or the host's name
  /// (on the approver).
  final String peerDevice;

  /// On the host: whether the approver connected under the host's previous
  /// link key (`respond(previousMe:)`) — it does not know the new one yet,
  /// and the host passes it (`linkKey`). Always false on the approver.
  final bool underPreviousKey;

  /// The handshake hash.
  final Uint8List handshakeHash;

  final StreamController<Map<String, Object?>> _messages =
      StreamController.broadcast();
  TomLinkFrameReader? _frames;
  Future<void> _decrypting = Future<void>.value();
  Future<void> _sending = Future<void>.value();
  int _sentFrames = 0;
  DateTime _rekeyedAt = DateTime.now();
  bool _closed = false;

  /// After how many frames, or how long, a side sends `rekey` (9.7).
  static int rekeyFrames = 1 << 20;

  /// See [rekeyFrames].
  static Duration rekeyAge = const Duration(hours: 1);

  /// The messages the peer sends (`rekey` is handled here, not passed on).
  Stream<Map<String, Object?>> get messages => _messages.stream;

  /// Whether the link has ended.
  bool get isClosed => _closed;

  void _listen(TomLinkFrameReader frames) {
    _frames = frames;
    frames.deliver(
      (frame) => _decrypting = _decrypting.then((_) => _onFrame(frame)),
      () => unawaited(close()),
    );
  }

  Future<void> _onFrame(List<int> frame) async {
    if (_closed) return;
    try {
      final plain = _receive.decrypt(frame);
      final message = jsonDecode(utf8.decode(plain));
      if (message is! Map || message['op'] is! String) {
        throw TomSecretsLinkException('a message without op');
      }
      if (message['op'] == 'rekey') {
        _receive.rekey();
        return;
      }
      _messages.add(message.cast<String, Object?>());
    } on Object {
      await close();
    }
  }

  /// Sends [message] (JSON with `op`); after [rekeyFrames] frames or
  /// [rekeyAge] it sends `rekey` first and replaces its key.
  Future<void> send(Map<String, Object?> message) =>
      _sending = _sending.then((_) async {
        if (_closed) return;
        if (_sentFrames >= rekeyFrames ||
            DateTime.now().difference(_rekeyedAt) >= rekeyAge) {
          _write({'op': 'rekey'});
          _send.rekey();
          _sentFrames = 0;
          _rekeyedAt = DateTime.now();
        }
        _write(message);
      });

  void _write(Map<String, Object?> message) {
    final c = _send.encrypt(utf8.encode(jsonEncode(message)));
    _sentFrames++;
    _channel.send(tomLinkFrame(c));
  }

  /// Ends the link.
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    await _frames?.cancel();
    await _channel.close();
    // Not awaited: a listener that paused (a StreamIterator between reads)
    // would hold the close until it reads again.
    unawaited(_messages.close());
  }

  /// The approver's side: the handshake with the host recorded as
  /// [hostKey], sending [device] (this approver's device id); then `ready`.
  /// [realm] is the uid of the realm the link is of (protocol.md 6.15, 9.7;
  /// null: a legacy realm): a host of another realm cannot complete it.
  /// Throws [TomSecretsLinkException] when the host is not the recorded one.
  static Future<TomSecretsLinkSession> initiate(
    TomLinkChannel channel, {
    required TomLinkKey me,
    required TomLinkPublicKey hostKey,
    required String device,
    TomLinkRandom random = const TomSystemLinkRandom(),
    Duration timeout = const Duration(seconds: 15),
    String? realm,
  }) async {
    final frames = TomLinkFrameReader(channel);
    try {
      final initiator = TomKkInitiator(
        me,
        hostKey,
        protocolName: tomSecretsLinkProtocolName,
        random: random,
        prologue: tomSecretsLinkRealmPrologue(realm),
      );
      channel.send(
        tomLinkFrame(
          await initiator.writeMessage1(
            utf8.encode(jsonEncode({'protocol': 1, 'device': device})),
          ),
        ),
      );
      final message2 = await frames.next(timeout);
      if (message2 == null) {
        throw TomSecretsLinkException('the host closed the link');
      }
      final (payload, keys) = await initiator.readMessage2(message2);
      final Object? hello;
      try {
        hello = jsonDecode(utf8.decode(payload));
      } on FormatException {
        throw TomSecretsLinkException('message 2 carries no host');
      }
      if (hello is! Map || hello['protocol'] != 1 || hello['host'] is! String) {
        throw TomSecretsLinkException('message 2 carries no host');
      }
      final session = TomSecretsLinkSession._(
        channel,
        TomLinkCipher(keys.initiatorToResponder),
        TomLinkCipher(keys.responderToInitiator),
        hello['host']! as String,
        keys.handshakeHash,
      );
      session._listen(frames);
      await session.send({'op': 'ready'});
      return session;
    } on Object catch (e) {
      await frames.cancel();
      await channel.close();
      if (e is TomSecureLinkException) throw TomSecretsLinkException(e.message);
      rethrow;
    }
  }

  /// The host's side: reads message 1 from one of the [approvers] (a device
  /// id with a recorded link key; a device may appear twice, its previous key
  /// during the migration period), answers as [host], and waits for `ready`. Throws
  /// [TomSecretsLinkException] for an unknown peer, a device id that is not
  /// the one paired with the key, or anything that does not decrypt.
  /// [realm] as on [initiate].
  static Future<TomSecretsLinkSession> respond(
    TomLinkChannel channel, {
    required TomLinkKey me,
    required List<({String device, TomLinkPublicKey key})> approvers,
    required String host,
    TomLinkKey? previousMe,
    TomLinkRandom random = const TomSystemLinkRandom(),
    Duration timeout = const Duration(seconds: 15),
    String? realm,
  }) async {
    final frames = TomLinkFrameReader(channel);
    try {
      final message1 = await frames.next(timeout);
      if (message1 == null) {
        throw TomSecretsLinkException('the approver closed the link');
      }
      // KK: the responder knows the initiator's key; with several paired
      // approvers, only the one whose key it is decrypts message 1. After a
      // rotation of this host's own link key, an approver that still holds
      // its previous key ([previousMe]) is answered under that one.
      for (final (:device, :key, :mine) in [
        for (final a in approvers) (device: a.device, key: a.key, mine: me),
        if (previousMe != null)
          for (final a in approvers)
            (device: a.device, key: a.key, mine: previousMe),
      ]) {
        final responder = TomKkResponder(
          mine,
          key,
          protocolName: tomSecretsLinkProtocolName,
          random: random,
          prologue: tomSecretsLinkRealmPrologue(realm),
        );
        final Uint8List payload;
        try {
          payload = await responder.readMessage1(message1);
        } on TomSecureLinkException {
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
          utf8.encode(jsonEncode({'protocol': 1, 'host': host})),
        );
        channel.send(tomLinkFrame(message2));
        final session = TomSecretsLinkSession._(
          channel,
          TomLinkCipher(keys.responderToInitiator),
          TomLinkCipher(keys.initiatorToResponder),
          device,
          keys.handshakeHash,
          underPreviousKey: previousMe != null && identical(mine, previousMe),
        );
        // Nothing is sent before `ready` has decrypted: it proves the
        // approver holds its static ML-KEM key.
        final readyFrame = await frames.next(timeout);
        if (readyFrame == null) throw TomSecretsLinkException('no ready');
        final ready = jsonDecode(
          utf8.decode(session._receive.decrypt(readyFrame)),
        );
        if (ready is! Map || ready['op'] != 'ready') {
          throw TomSecretsLinkException('the first message is not ready');
        }
        session._listen(frames);
        return session;
      }
      throw TomSecretsLinkException('no paired approver sent message 1');
    } on Object catch (e) {
      await frames.cancel();
      await channel.close();
      if (e is TomSecureLinkException) throw TomSecretsLinkException(e.message);
      rethrow;
    }
  }
}
