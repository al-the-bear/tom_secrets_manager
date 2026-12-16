// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Reaching a server through something that terminates the
/// connection (protocol.md 6.22): the server link key (an X-Wing key pair
/// signed by the identity key, `tsm-server-key-v1`), the end-to-end stream
/// (Noise NK with every Diffie-Hellman paired with an ML-KEM-768
/// encapsulation, `tsm-tunnel-v1_NK-hybrid_25519+MLKEM768_ChaChaPoly_SHA256`,
/// to the link key) over any byte stream, the tunnel's registration and its
/// multiplexed messages. Shared by the server (`tom_secrets_relay`), the
/// relay carrying the tunnel and the device (`tom_secrets_core`).
library;

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:cryptography/cryptography.dart';
import 'package:tom_pqc/tom_pqc.dart';

import 'handshake.dart';
import 'signed_objects.dart';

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

// --- Noise ------------------------------------------------------------------

Uint8List _sha256(List<int> data) =>
    Uint8List.fromList(crypto.sha256.convert(data).bytes);

(Uint8List, Uint8List) _hkdf2(List<int> chainingKey, List<int> ikm) {
  final temp = tomSecretsHmacSha256(chainingKey, ikm);
  final out1 = tomSecretsHmacSha256(temp, [1]);
  final out2 = tomSecretsHmacSha256(temp, [...out1, 2]);
  return (out1, out2);
}

Uint8List _nonce(int n) {
  final nonce = Uint8List(12);
  var v = n;
  for (var i = 4; i < 12; i++) {
    nonce[i] = v & 0xff;
    v >>= 8;
  }
  return nonce;
}

final Cipher _aead = Chacha20.poly1305Aead();

Future<Uint8List> _encrypt(
  List<int> key,
  int n,
  List<int> ad,
  List<int> plaintext,
) async {
  final box = await _aead.encrypt(
    plaintext,
    secretKey: SecretKey(List<int>.of(key)),
    nonce: _nonce(n),
    aad: ad,
  );
  return Uint8List.fromList([...box.cipherText, ...box.mac.bytes]);
}

Future<Uint8List> _decrypt(
  List<int> key,
  int n,
  List<int> ad,
  List<int> ciphertext,
) async {
  if (ciphertext.length < 16) {
    throw const TomSecretsTunnelException('a message is too short');
  }
  try {
    return Uint8List.fromList(
      await _aead.decrypt(
        SecretBox(
          ciphertext.sublist(0, ciphertext.length - 16),
          nonce: _nonce(n),
          mac: Mac(ciphertext.sublist(ciphertext.length - 16)),
        ),
        secretKey: SecretKey(List<int>.of(key)),
        aad: ad,
      ),
    );
  } on SecretBoxAuthenticationError {
    throw const TomSecretsTunnelException('a message does not decrypt');
  }
}

/// Noise's symmetric state with SHA-256 (protocol.md 9.7).
final class _State {
  _State(String protocolName) {
    h = _sha256(utf8.encode(protocolName));
    ck = Uint8List.fromList(h);
  }

  late Uint8List h;
  late Uint8List ck;
  Uint8List? k;
  int n = 0;

  void mixHash(List<int> data) => h = _sha256([...h, ...data]);

  void mixKey(List<int> ikm) {
    final (newCk, tempK) = _hkdf2(ck, ikm);
    ck = newCk;
    k = tempK;
    n = 0;
  }

  Future<Uint8List> encryptAndHash(List<int> plaintext) async {
    final c = await _encrypt(k!, n++, h, plaintext);
    mixHash(c);
    return c;
  }

  Future<Uint8List> decryptAndHash(List<int> ciphertext) async {
    final p = await _decrypt(k!, n++, h, ciphertext);
    mixHash(ciphertext);
    return p;
  }

  (Uint8List, Uint8List) split() => _hkdf2(ck, const []);
}

Future<Uint8List> _dh(SimpleKeyPair mine, List<int> theirs) async {
  if (theirs.length != 32) {
    throw const TomSecretsTunnelException('an X25519 key is not 32 bytes');
  }
  final secret = await X25519().sharedSecretKey(
    keyPair: mine,
    remotePublicKey: SimplePublicKey(theirs, type: KeyPairType.x25519),
  );
  final bytes = Uint8List.fromList(await secret.extractBytes());
  if (bytes.every((b) => b == 0)) {
    throw const TomSecretsTunnelException('a low-order X25519 point');
  }
  return bytes;
}

Uint8List _decapsulate(Uint8List ciphertext, SecretBytes secretKey) {
  try {
    final secret = MlKem768.decapsulate(ciphertext, secretKey);
    final bytes = secret.extractBytes();
    secret.dispose();
    return bytes;
  } on Object {
    throw const TomSecretsTunnelException(
      'an ML-KEM ciphertext does not decapsulate',
    );
  }
}

// --- The server link key ----------------------------------------------------

/// A server link key: an X-Wing key pair (ML-KEM-768 with X25519, as `age`
/// uses it). Its X25519 and ML-KEM-768 halves are the static keys of the
/// end-to-end stream; the whole key is the `age` recipient admission
/// requests are sealed to.
final class TomSecretsServerLinkKey {
  TomSecretsServerLinkKey._(
    this._seed,
    this.publicKey,
    this._x25519,
    this._mlKem,
  );

  /// The key of the 32-byte X-Wing [seed] (its halves expanded as X-Wing
  /// does: SHAKE256 of the seed, 64 bytes for ML-KEM-768, 32 for X25519).
  static Future<TomSecretsServerLinkKey> fromSeed(List<int> seed) async {
    if (seed.length != MlKem768X25519.secretKeyLength) {
      throw ArgumentError.value(seed.length, 'seed', 'a seed is 32 bytes');
    }
    final secret = SecretBytes.fromBytes(Uint8List.fromList(seed));
    final expanded = Sha3.shake256Secret(secret, 96);
    final mlKemSeed = expanded.sublist(0, 64);
    final mlKem = MlKem768.keyPairFromSeed(mlKemSeed);
    mlKemSeed.dispose();
    final xSecret = expanded.sublist(64);
    expanded.dispose();
    final xBytes = xSecret.extractBytes();
    xSecret.dispose();
    final x = await X25519().newKeyPairFromSeed(xBytes);
    xBytes.fillRange(0, xBytes.length, 0);
    final xPublic = (await x.extractPublicKey()).bytes;
    return TomSecretsServerLinkKey._(
      secret,
      Uint8List.fromList([...mlKem.publicKey, ...xPublic]),
      x,
      mlKem,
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
  final SimpleKeyPair _x25519;
  final MlKem768KeyPair _mlKem;

  /// The X-Wing public key, 1,216 bytes: ML-KEM-768 (1,184), then X25519.
  final Uint8List publicKey;

  /// The seed (to keep the key).
  Uint8List get seed => _seed.extractBytes();

  /// Forgets the secret.
  void dispose() {
    _seed.dispose();
    _mlKem.dispose();
    _x25519.destroy();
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
) => Uint8List.fromList([
  ...tomSecretsLps(server),
  ...tomSecretsLp(key),
  ...tomSecretsLps(created),
]);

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
  ...tomSecretsLps(server),
  ...tomSecretsLps(relayAddress),
  ...tomSecretsLps(time),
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

void _mixServerKey(_State s, List<int> serverKey) => s
  ..mixHash(tomSecretsServerKeyX25519(serverKey))
  ..mixHash(tomSecretsServerKeyMlKem(serverKey));

/// The device's side of the handshake (the initiator, anonymous).
final class TomSecretsTunnelInitiator {
  /// A handshake to the server link key [serverKey] (1,216 bytes).
  TomSecretsTunnelInitiator(this.serverKey)
    : _state = _State(tomSecretsTunnelProtocolName);

  /// The server link key.
  final Uint8List serverKey;

  final _State _state;
  late SimpleKeyPair _e;
  late MlKem768KeyPair _eKem;

  /// Message 1: e (32) || ek (1,184) || c0 (1,088) || the encrypted
  /// [payload].
  Future<Uint8List> writeMessage1(List<int> payload) async {
    _mixServerKey(_state, serverKey);
    _e = await X25519().newKeyPair();
    final ePub = (await _e.extractPublicKey()).bytes;
    _eKem = MlKem768.generateKeyPair();
    _state
      ..mixHash(ePub)
      ..mixHash(_eKem.publicKey)
      ..mixKey(await _dh(_e, tomSecretsServerKeyX25519(serverKey)));
    final sent = MlKem768.encapsulate(tomSecretsServerKeyMlKem(serverKey));
    _state
      ..mixHash(sent.ciphertext)
      ..mixKey(sent.sharedSecret.extractBytes());
    sent.sharedSecret.dispose();
    final c = await _state.encryptAndHash(payload);
    return Uint8List.fromList([
      ...ePub,
      ..._eKem.publicKey,
      ...sent.ciphertext,
      ...c,
    ]);
  }

  /// Reads message 2: its payload, and the keys (device to server, server
  /// to device).
  Future<(Uint8List, (Uint8List, Uint8List))> readMessage2(
    Uint8List message,
  ) async {
    const fixed = 32 + MlKem768.ciphertextLength;
    if (message.length < fixed + 16) {
      throw const TomSecretsTunnelException('message 2 has a wrong length');
    }
    final re = message.sublist(0, 32);
    _state
      ..mixHash(re)
      ..mixKey(await _dh(_e, re));
    final c1 = message.sublist(32, fixed);
    _state
      ..mixHash(c1)
      ..mixKey(_decapsulate(c1, _eKem.secretKey));
    final payload = await _state.decryptAndHash(message.sublist(fixed));
    _eKem.dispose();
    return (payload, _state.split());
  }
}

/// The server's side of the handshake (the responder).
final class TomSecretsTunnelResponder {
  /// A handshake with [key], the server's link key.
  TomSecretsTunnelResponder(this.key)
    : _state = _State(tomSecretsTunnelProtocolName);

  /// The server link key.
  final TomSecretsServerLinkKey key;

  final _State _state;
  late Uint8List _re;
  late Uint8List _reKem;

  /// Reads message 1: its payload.
  Future<Uint8List> readMessage1(Uint8List message) async {
    const fixed = 32 + MlKem768.publicKeyLength + MlKem768.ciphertextLength;
    if (message.length < fixed + 16) {
      throw const TomSecretsTunnelException('message 1 has a wrong length');
    }
    _mixServerKey(_state, key.publicKey);
    _re = message.sublist(0, 32);
    _reKem = message.sublist(32, 32 + MlKem768.publicKeyLength);
    final c0 = message.sublist(32 + MlKem768.publicKeyLength, fixed);
    _state
      ..mixHash(_re)
      ..mixHash(_reKem)
      ..mixKey(await _dh(key._x25519, _re))
      ..mixHash(c0)
      ..mixKey(_decapsulate(c0, key._mlKem.secretKey));
    return _state.decryptAndHash(message.sublist(fixed));
  }

  /// Message 2: e (32) || c1 (1,088) || the encrypted [payload]; and the
  /// keys (device to server, server to device).
  Future<(Uint8List, (Uint8List, Uint8List))> writeMessage2(
    List<int> payload,
  ) async {
    final e = await X25519().newKeyPair();
    final ePub = (await e.extractPublicKey()).bytes;
    _state
      ..mixHash(ePub)
      ..mixKey(await _dh(e, _re));
    if (!MlKem768.isValidPublicKey(_reKem)) {
      throw const TomSecretsTunnelException('not an ML-KEM-768 key');
    }
    final s1 = MlKem768.encapsulate(_reKem);
    _state
      ..mixHash(s1.ciphertext)
      ..mixKey(s1.sharedSecret.extractBytes());
    s1.sharedSecret.dispose();
    final c = await _state.encryptAndHash(payload);
    return (
      Uint8List.fromList([...ePub, ...s1.ciphertext, ...c]),
      _state.split(),
    );
  }
}

// --- The stream -------------------------------------------------------------

/// One direction of the transport: ChaCha20-Poly1305 with a counter nonce.
final class _Cipher {
  _Cipher(this.key);
  final Uint8List key;
  int n = 0;
  Future<Uint8List> encrypt(List<int> p) => _encrypt(key, n++, const [], p);
  Future<Uint8List> decrypt(List<int> c) => _decrypt(key, n++, const [], c);
}

/// An end-to-end stream over a byte duplex: the handshake as the device
/// ([connect]) or the server ([accept]), then plaintext both ways, each
/// transport message one frame (a 4-byte length, then the ciphertext of at
/// most [tomSecretsTunnelMaxPlaintext] bytes of plaintext).
final class TomSecretsTunnelSession {
  TomSecretsTunnelSession._(this._send, this._close);

  final void Function(Uint8List bytes) _send;
  final void Function() _close;
  late final _Frames _frames;
  late _Cipher _out;
  late _Cipher _in;
  final StreamController<Uint8List> _plaintext = StreamController();
  Future<void> _writing = Future.value();
  bool _closed = false;

  /// The server's fingerprint the handshake named (the device's side).
  String? server;

  /// The plaintext that arrives; it ends when the stream ends.
  Stream<Uint8List> get plaintext => _plaintext.stream;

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
    final s = TomSecretsTunnelSession._(send, close);
    s._frames = _Frames(incoming);
    final hs = TomSecretsTunnelInitiator(serverKey);
    s._sendFrame(await hs.writeMessage1(utf8.encode('{"protocol":1}')));
    final m2 = await s._frames.next(timeout);
    if (m2 == null) {
      throw const TomSecretsTunnelException('the server did not answer');
    }
    final (payload, (i2r, r2i)) = await hs.readMessage2(m2);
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
    s
      ..server = server
      .._out = _Cipher(i2r)
      .._in = _Cipher(r2i);
    unawaited(s._pump());
    return s;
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
    final s = TomSecretsTunnelSession._(send, close);
    s._frames = _Frames(incoming);
    final m1 = await s._frames.next(timeout);
    if (m1 == null) {
      throw const TomSecretsTunnelException('the device sent nothing');
    }
    final hs = TomSecretsTunnelResponder(key);
    await hs.readMessage1(m1);
    final (m2, (i2r, r2i)) = await hs.writeMessage2(
      utf8.encode(jsonEncode({'protocol': 1, 'server': server})),
    );
    s._sendFrame(m2);
    s
      .._out = _Cipher(r2i)
      .._in = _Cipher(i2r);
    unawaited(s._pump());
    return s;
  }

  void _sendFrame(List<int> body) {
    final out = Uint8List(4 + body.length);
    ByteData.sublistView(out).setUint32(0, body.length);
    out.setRange(4, out.length, body);
    _send(out);
  }

  Future<void> _pump() async {
    try {
      while (true) {
        final frame = await _frames.next(null);
        if (frame == null) break;
        _plaintext.add(await _in.decrypt(frame));
      }
    } on Object catch (e) {
      if (!_plaintext.isClosed) _plaintext.addError(e);
    } finally {
      await close();
    }
  }

  /// Sends [bytes], cut into messages of at most
  /// [tomSecretsTunnelMaxPlaintext] bytes, in order.
  Future<void> write(List<int> bytes) {
    final data = Uint8List.fromList(bytes);
    return _writing = _writing.then((_) async {
      for (var at = 0; at < data.length; at += tomSecretsTunnelMaxPlaintext) {
        if (_closed) return;
        final end = at + tomSecretsTunnelMaxPlaintext < data.length
            ? at + tomSecretsTunnelMaxPlaintext
            : data.length;
        _sendFrame(await _out.encrypt(Uint8List.sublistView(data, at, end)));
      }
    });
  }

  /// Ends the stream.
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    await _frames.cancel();
    if (!_plaintext.isClosed) await _plaintext.close();
    _close();
  }
}

/// The frames of a byte stream (a 4-byte length, then the frame).
final class _Frames {
  _Frames(Stream<List<int>> incoming) {
    _sub = incoming.listen(
      _add,
      onError: (Object _) => _end(),
      onDone: _end,
      cancelOnError: true,
    );
  }

  late final StreamSubscription<List<int>> _sub;
  final BytesBuilder _buffer = BytesBuilder();
  final List<Uint8List> _frames = [];
  Completer<void>? _waiting;
  bool _ended = false;

  void _add(List<int> bytes) {
    _buffer.add(bytes);
    while (true) {
      final all = _buffer.toBytes();
      if (all.length < 4) return;
      final length = ByteData.sublistView(all).getUint32(0);
      if (length > tomSecretsTunnelMaxFrame) return _end();
      if (all.length < 4 + length) return;
      _frames.add(Uint8List.fromList(all.sublist(4, 4 + length)));
      _buffer
        ..clear()
        ..add(all.sublist(4 + length));
      _wake();
    }
  }

  void _end() {
    _ended = true;
    _wake();
  }

  void _wake() {
    final w = _waiting;
    _waiting = null;
    if (w != null && !w.isCompleted) w.complete();
  }

  Future<Uint8List?> next(Duration? timeout) async {
    while (_frames.isEmpty) {
      if (_ended) return null;
      final w = _waiting = Completer<void>();
      if (timeout == null) {
        await w.future;
      } else {
        try {
          await w.future.timeout(timeout);
        } on TimeoutException {
          return null;
        }
      }
    }
    return _frames.removeAt(0);
  }

  Future<void> cancel() async {
    _end();
    await _sub.cancel();
  }
}
