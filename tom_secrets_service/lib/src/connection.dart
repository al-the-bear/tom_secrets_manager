// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// One connection of an endpoint (protocol.md 2): frames read with the
/// request limit checked before a payload is read, JSON payloads decoded
/// strictly, answers sent within the answer limit. An authenticated admin
/// connection that agreed on chunked members (protocol.md 2.7) also reads
/// requests whose large members follow as binary frames, and sends answers
/// over the answer limit the same way.
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:tom_secrets_client/admin.dart'
    show
        TomSecretsByteChannel,
        TomSecretsChunkAssembler,
        TomSecretsSocketByteChannel,
        tomSecretsChunkedFrames;
import 'package:tom_secrets_client/tom_secrets_client.dart';

import 'secret_frame.dart';

/// A connection to a client or an admin.
final class TomSecretsConnection {
  /// Reads [socket]; [onMessage] gets each JSON message, [onClosed] is told
  /// once when the connection ends.
  TomSecretsConnection(
    Socket socket, {
    required void Function(Map<String, Object?> message) onMessage,
    required void Function() onClosed,
  }) : this.channel(
         TomSecretsSocketByteChannel(socket),
         onMessage: onMessage,
         onClosed: onClosed,
       );

  /// Reads [channel] (a socket, or an in-app service's standard input and
  /// output, protocol.md 6.7); as the default constructor.
  TomSecretsConnection.channel(
    this.channel, {
    required this.onMessage,
    required this.onClosed,
  }) {
    _subscription = channel.input.listen(
      _data,
      onError: (Object _) => close(),
      onDone: close,
      cancelOnError: true,
    );
  }

  /// The bytes it runs over.
  final TomSecretsByteChannel channel;

  /// Called for every message.
  final void Function(Map<String, Object?> message) onMessage;

  /// Called once when the connection ends.
  final void Function() onClosed;

  final TomSecretsFrameReader _reader = TomSecretsFrameReader(
    maxPayload: tomSecretsMaxRequestPayload,
  );
  final TomSecretsChunkAssembler _chunks = TomSecretsChunkAssembler();

  /// Whether chunked members are agreed (protocol.md 2.7): set by the admin
  /// session once the admin is authenticated and offered them; never on
  /// the client endpoint.
  bool get chunked => _chunked;
  bool _chunked = false;

  /// Agrees on chunked members from now on.
  void enableChunked() {
    _chunked = true;
    _reader.binaryAllowed = true;
  }

  late final StreamSubscription<List<int>> _subscription;
  bool _closed = false;

  /// Whether the connection has ended.
  bool get isClosed => _closed;

  void _data(List<int> bytes) {
    if (_closed) return;
    final List<TomSecretsFrame> frames;
    try {
      frames = _reader.add(bytes);
    } on TomSecretsFrameException {
      // An oversized length or an unknown type: closed without reading on.
      unawaited(close());
      return;
    }
    for (final frame in frames) {
      if (_closed) return;
      Map<String, Object?>? message;
      try {
        if (frame.type == tomSecretsFrameBinary) {
          message = _chunks.add(frame.payload);
        } else {
          message = tomSecretsDecodePayload(frame.payload);
          if (TomSecretsChunkAssembler.isChunked(message)) {
            if (!_chunked) {
              throw TomSecretsFrameException('chunked members were not agreed');
            }
            message = _chunks.begin(message);
          }
        }
      } on TomSecretsFrameException catch (e) {
        sendError(null, 'malformed', e.message, {'reason': 'frame'});
        unawaited(close());
        return;
      }
      if (message != null) onMessage(message);
    }
  }

  /// Sends [message], its [TomSecretsSecretSlot]s written from their bytes
  /// (`tomSecretsSecretFrame`); an answer over the answer limit is replaced
  /// by an `internal` error. Frames are written in order, one at a time, and
  /// each is zeroed once the socket has flushed it: `Socket.add` keeps the
  /// buffer until it is written, so it cannot be wiped earlier.
  void send(Map<String, Object?> message) {
    if (_closed) return;
    onSend?.call(message);
    final frame = tomSecretsSecretFrame(message);
    if (frame != null) {
      _tail = _tail.then((_) => _write(frame));
      return;
    }
    if (_chunked && message['id'] is int) {
      // Over the answer limit: its large members follow as chunks.
      try {
        for (final f in tomSecretsChunkedFrames(
          message,
          limit: tomSecretsMaxAnswerPayload,
        )) {
          _tail = _tail.then((_) => _write(f));
        }
        return;
      } on TomSecretsFrameException {
        // Not even that fits: the error below.
      }
    }
    final error = tomSecretsJsonFrame({
      'op': 'error',
      'id': ?message['id'],
      'kind': 'internal',
      'message': 'the answer is larger than a frame',
      'details': {'code': 'answer_too_large'},
    });
    _tail = _tail.then((_) => _write(error));
  }

  /// Sends [chunk] as a binary frame of the request [id] (protocol.md 2.5):
  /// the id as 8 bytes big-endian, then the chunk. The frame is zeroed once
  /// written; [chunk] stays the caller's.
  void sendChunk(int id, List<int> chunk) {
    if (_closed) return;
    final payload = Uint8List(8 + chunk.length);
    ByteData.sublistView(payload).setUint64(0, id);
    payload.setRange(8, payload.length, chunk);
    final frame = tomSecretsEncodeFrame(tomSecretsFrameBinary, payload);
    payload.fillRange(0, payload.length, 0);
    _tail = _tail.then((_) => _write(frame));
  }

  /// Sends [frame], a frame another session encoded (a further realm's
  /// answer, protocol.md 6.15), after the frames queued before it; [frame]
  /// is this connection's from now on and zeroed once written.
  void sendFrame(Uint8List frame) {
    if (_closed) {
      frame.fillRange(0, frame.length, 0);
      return;
    }
    _tail = _tail.then((_) => _write(frame));
  }

  Future<void> _tail = Future<void>.value();

  Future<void> _write(Uint8List frame) async {
    try {
      channel.add(frame);
      await channel.flush();
    } on Object {
      // The peer went first; the connection closes on its own.
    } finally {
      frame.fillRange(0, frame.length, 0);
      onFrameWritten?.call(frame);
    }
  }

  /// Called with each message [send] sends, before it is framed (the
  /// metrics read its op, id and error kind, never its values).
  void Function(Map<String, Object?> message)? onSend;

  /// Called with each frame after it was written and zeroed (tests).
  void Function(Uint8List frame)? onFrameWritten;

  /// Sends an `error` of [kind]; without [id] it concerns the connection.
  void sendError(
    Object? id,
    String kind,
    String message, [
    Map<String, Object?>? details,
  ]) {
    errorsSent++;
    lastError = (
      id: id,
      kind: kind,
      reason: details?['reason'] is String
          ? details!['reason']! as String
          : null,
    );
    send({
      'op': 'error',
      'id': ?id,
      'kind': kind,
      'message': message,
      'details': ?details,
    });
  }

  /// How many errors this connection sent (the audit of admin requests).
  int errorsSent = 0;

  /// The last error sent: its request id, kind and reason.
  ({Object? id, String kind, String? reason})? lastError;

  /// Ends the connection.
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    _chunks.clear();
    await _subscription.cancel();
    // The queued frames are written (and wiped) first; a peer that stops
    // reading does not hold the close up for long.
    await _tail.timeout(const Duration(seconds: 5), onTimeout: () {});
    channel.destroy();
    onClosed();
  }
}
