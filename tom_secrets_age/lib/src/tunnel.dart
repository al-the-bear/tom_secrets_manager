// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Reaching a server through something that terminates the
/// connection (protocol.md 6.22): the server link key (an X-Wing key pair
/// signed by the identity key, `tsm-server-key-v1`), the end-to-end stream
/// (Noise NK with every Diffie-Hellman paired with an ML-KEM-768
/// encapsulation, `tsm-tunnel-v1_NK-hybrid_25519+MLKEM768_ChaChaPoly_SHA256`,
/// to the link key) over any byte stream, the tunnel's registration and its
/// multiplexed messages. The handshake and the stream are
/// `tom_secure_link`'s ([TomNkStream]) under tsm's protocol name. Shared by
/// the server (`tom_secrets_relay`), the
/// relay carrying the tunnel and the device (`tom_secrets_core`).
library;

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:tom_pqc/tom_pqc.dart';
import 'package:tom_secure_link/tom_secure_link.dart';

/// The Noise protocol name of the end-to-end stream.
const String tomSecretsTunnelProtocolName =
    'tsm-tunnel-v1_NK-hybrid_25519+MLKEM768_ChaChaPoly_SHA256';

/// The context of the identity key's signature over the link key.
const String tomSecretsServerKeyContext = 'tsm-server-key-v1';

/// The context of a tunnel registration's signature.
const String tomSecretsTunnelRegisterContext = 'tsm-tunnel-register-v1';

/// The largest frame of the stream (its 4-byte length excluded).
const int tomSecretsTunnelMaxFrame = 1024 * 1024;

/// The largest plaintext of one transport message.
const int tomSecretsTunnelMaxPlaintext = 64 * 1024;

/// A multiplexed message on the server's tunnel: a stream opened.
const int tomSecretsTunnelOpen = 1;

/// A multiplexed message: data of a stream.
const int tomSecretsTunnelData = 2;

/// A multiplexed message: a stream closed.
const int tomSecretsTunnelClose = 3;

/// The handshake or the stream failed.
final class TomSecretsTunnelException implements Exception {
  /// A failure: [message].
  const TomSecretsTunnelException(this.message);

  /// What failed.
  final String message;

  @override
  String toString() => 'TomSecretsTunnelException: $message';
}

/// A server link key: an X-Wing key pair (ML-KEM-768 with X25519, as `age`
/// uses it). Its X25519 and ML-KEM-768 halves are the static keys of the
/// end-to-end stream; the whole key is the `age` recipient admission
/// requests are sealed to.
final class TomSecretsServerLinkKey {
  TomSecretsServerLinkKey._(this._seed, this.key)
    : publicKey = key.publicKey.toXWing();

  /// The key of the 32-byte X-Wing [seed] (its halves expanded as X-Wing
  /// does: SHAKE256 of the seed, 64 bytes for ML-KEM-768, 32 for X25519).
  static Future<TomSecretsServerLinkKey> fromSeed(List<int> seed) async {
    if (seed.length != MlKem768X25519.secretKeyLength) {
      throw ArgumentError.value(seed.length, 'seed', 'a seed is 32 bytes');
    }
    return TomSecretsServerLinkKey._(
      SecretBytes.fromBytes(Uint8List.fromList(seed)),
      await TomLinkKey.fromXWingSeed(seed),
    );
  }

  /// A new key from the OS's secure generator.
  static Future<TomSecretsServerLinkKey> generate() async {
    final pair = await MlKem768X25519.generateKeyPair();
    final seed = pair.secretKey.extractBytes();
    pair.dispose();
    try {
      return await fromSeed(seed);
    } finally {
      seed.fillRange(0, seed.length, 0);
    }
  }

  final SecretBytes _seed;

  /// The key as `tom_secure_link`'s responder holds it.
  final TomLinkKey key;

  /// The X-Wing public key, 1,216 bytes: ML-KEM-768 (1,184), then X25519.
  final Uint8List publicKey;

  /// The seed (to keep the key).
  Uint8List get seed => _seed.extractBytes();

  /// Forgets the secret.
  void dispose() {
    _seed.dispose();
    key.dispose();
  }
}

/// The X25519 half of the X-Wing public key [key].
Uint8List tomSecretsServerKeyX25519(List<int> key) =>
    Uint8List.fromList(key.sublist(MlKem768.publicKeyLength));

/// The ML-KEM-768 half of the X-Wing public key [key].
Uint8List tomSecretsServerKeyMlKem(List<int> key) =>
    Uint8List.fromList(key.sublist(0, MlKem768.publicKeyLength));

/// The bytes the identity key signs over a link key: `lps(server) ||
/// lp(key) || lps(created)`.
Uint8List tomSecretsServerKeySignedBytes(
  String server,
  List<int> key,
  String created,
) => Uint8List.fromList([...tomLps(server), ...tomLp(key), ...tomLps(created)]);

/// The statement `serverKey {server, key, created, signature}` of [key],
/// signed by the identity key through [sign] (the composite signature of
/// the bytes under [tomSecretsServerKeyContext]).
Future<Map<String, Object?>> tomSecretsServerKeyStatement({
  required String server,
  required List<int> key,
  required String created,
  required Future<Uint8List> Function(Uint8List bytes) sign,
}) async => {
  'server': server,
  'key': base64.encode(key),
  'created': created,
  'signature': base64.encode(
    await sign(tomSecretsServerKeySignedBytes(server, key, created)),
  ),
};

/// The link key of [statement] when it verifies under [identity] (the
/// pinned identity key, whose fingerprint must be its `server`); else null.
Future<Uint8List?> tomSecretsVerifyServerKey(
  Object? statement,
  List<int> identity,
) async {
  if (statement is! Map) return null;
  final server = statement['server'];
  final created = statement['created'];
  final Uint8List key;
  final Uint8List signature;
  try {
    key = base64.decode('${statement['key']}');
    signature = base64.decode('${statement['signature']}');
  } on FormatException {
    return null;
  }
  if (server is! String ||
      created is! String ||
      key.length != MlKem768X25519.publicKeyLength ||
      identity.length != MlDsa65Ed25519.publicKeyLength ||
      crypto.sha256.convert(identity).toString() != server) {
    return null;
  }
  final ok = await MlDsa65Ed25519.verify(
    tomSecretsServerKeySignedBytes(server, key, created),
    signature,
    Uint8List.fromList(identity),
    context: Uint8List.fromList(utf8.encode(tomSecretsServerKeyContext)),
  );
  return ok ? key : null;
}

/// The bytes a tunnel registration's signature covers: `lps(server) ||
/// lps(relay address) || lps(time)`.
Uint8List tomSecretsTunnelRegisterBytes(
  String server,
  String relayAddress,
  String time,
) => Uint8List.fromList([
  ...tomLps(server),
  ...tomLps(relayAddress),
  ...tomLps(time),
]);

/// Whether the registration [register] (`tunnel.register {server,
/// identity, serverKey, time, signature}`) is the server's own for
/// [relayAddress] at [now]: `server` the fingerprint of `identity`, the
/// signature and the link key statement verifying, `time` within 5
/// minutes. Answers the server id, or null.
Future<String?> tomSecretsTunnelRegistrationValid(
  Map<String, Object?> register,
  String relayAddress,
  DateTime now,
) async {
  final server = register['server'];
  final time = register['time'];
  final Uint8List identity;
  final Uint8List signature;
  try {
    identity = base64.decode('${register['identity']}');
    signature = base64.decode('${register['signature']}');
  } on FormatException {
    return null;
  }
  if (register['op'] != 'tunnel.register' ||
      server is! String ||
      time is! String ||
      identity.length != MlDsa65Ed25519.publicKeyLength ||
      crypto.sha256.convert(identity).toString() != server) {
    return null;
  }
  final at = DateTime.tryParse(time);
  if (at == null || at.difference(now).abs() > const Duration(minutes: 5)) {
    return null;
  }
  if (!await MlDsa65Ed25519.verify(
    tomSecretsTunnelRegisterBytes(server, relayAddress, time),
    signature,
    identity,
    context: Uint8List.fromList(utf8.encode(tomSecretsTunnelRegisterContext)),
  )) {
    return null;
  }
  if (await tomSecretsVerifyServerKey(register['serverKey'], identity) ==
      null) {
    return null;
  }
  return server;
}

/// A multiplexed message of the server's tunnel: [type] (1 byte) ||
/// [stream] (4 bytes big-endian) || [bytes].
Uint8List tomSecretsTunnelMux(int type, int stream, [List<int>? bytes]) {
  final out = Uint8List(5 + (bytes?.length ?? 0));
  out[0] = type;
  ByteData.sublistView(out).setUint32(1, stream);
  if (bytes != null) out.setRange(5, out.length, bytes);
  return out;
}

/// The parts of a multiplexed message, or null for one too short.
({int type, int stream, Uint8List bytes})? tomSecretsTunnelDemux(
  List<int> message,
) {
  if (message.length < 5) return null;
  final bytes = Uint8List.fromList(message);
  return (
    type: bytes[0],
    stream: ByteData.sublistView(bytes).getUint32(1),
    bytes: Uint8List.sublistView(bytes, 5),
  );
}

// --- The handshake ----------------------------------------------------------

/// A byte duplex given by its callbacks, as `tom_secure_link` reads it.
final class _Duplex implements TomLinkChannel {
  _Duplex(this.incoming, this._send, this._close);

  @override
  final Stream<List<int>> incoming;

  final void Function(Uint8List bytes) _send;
  final void Function() _close;
  bool _closed = false;

  @override
  void send(List<int> bytes) =>
      _send(bytes is Uint8List ? bytes : Uint8List.fromList(bytes));

  @override
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    _close();
  }
}

/// An end-to-end stream over a byte duplex: the handshake as the device
/// ([connect]) or the server ([accept]), then plaintext both ways, each
/// transport message one frame (a 4-byte length, then the ciphertext of at
/// most [tomSecretsTunnelMaxPlaintext] bytes of plaintext): a
/// [TomNkStream] under [tomSecretsTunnelProtocolName].
final class TomSecretsTunnelSession {
  TomSecretsTunnelSession._(this._stream, this.server);

  final TomNkStream _stream;

  /// The server's fingerprint the handshake named (the device's side).
  final String? server;

  /// The plaintext that arrives; it ends when the stream ends.
  Stream<Uint8List> get plaintext => _stream.plaintext;

  /// Opens the device's side over [incoming] / [send]: the handshake to
  /// [serverKey], message 2 naming [server] (else it fails). Throws
  /// [TomSecretsTunnelException].
  static Future<TomSecretsTunnelSession> connect({
    required Stream<List<int>> incoming,
    required void Function(Uint8List bytes) send,
    required void Function() close,
    required Uint8List serverKey,
    required String server,
    Duration timeout = const Duration(seconds: 30),
  }) async {
    try {
      final stream = await TomNkStream.connect(
        _Duplex(incoming, send, close),
        responder: TomLinkPublicKey.fromXWing(serverKey),
        protocolName: tomSecretsTunnelProtocolName,
        payload: utf8.encode('{"protocol":1}'),
        timeout: timeout,
        check: (payload) {
          final Object? hello;
          try {
            hello = jsonDecode(utf8.decode(payload));
          } on FormatException {
            throw const TomSecretsTunnelException('message 2 is no JSON');
          }
          if (hello is! Map || hello['server'] != server) {
            throw const TomSecretsTunnelException(
              'the server named another identity key',
            );
          }
        },
      );
      return TomSecretsTunnelSession._(stream, server);
    } on TomSecureLinkException catch (e) {
      throw TomSecretsTunnelException(
        e.message == 'the responder did not answer'
            ? 'the server did not answer'
            : e.message,
      );
    }
  }

  /// Opens the server's side over [incoming] / [send] with its link [key],
  /// naming [server] (its identity key's fingerprint). Throws
  /// [TomSecretsTunnelException].
  static Future<TomSecretsTunnelSession> accept({
    required Stream<List<int>> incoming,
    required void Function(Uint8List bytes) send,
    required void Function() close,
    required TomSecretsServerLinkKey key,
    required String server,
    Duration timeout = const Duration(seconds: 30),
  }) async {
    try {
      final stream = await TomNkStream.accept(
        _Duplex(incoming, send, close),
        me: key.key,
        protocolName: tomSecretsTunnelProtocolName,
        timeout: timeout,
        answer: (_) =>
            utf8.encode(jsonEncode({'protocol': 1, 'server': server})),
      );
      return TomSecretsTunnelSession._(stream, null);
    } on TomSecureLinkException catch (e) {
      throw TomSecretsTunnelException(
        e.message == 'the initiator sent nothing'
            ? 'the device sent nothing'
            : e.message,
      );
    }
  }

  /// Sends [bytes], cut into messages of at most
  /// [tomSecretsTunnelMaxPlaintext] bytes, in order.
  Future<void> write(List<int> bytes) => _stream.write(bytes);

  /// Ends the stream.
  Future<void> close() => _stream.close();
}
