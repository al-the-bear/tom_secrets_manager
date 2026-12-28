// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The channel between an enclave and its parent instance
/// (security.md, Measured key release; protocol.md 6.11): one connection
/// (vsock on a Nitro instance, a Unix socket as the loopback stand-in)
/// carrying framed streams, one per client connection, forwarded
/// connection or request.
///
/// A frame is a 9-byte header, the stream id (u32, big-endian), the type
/// (u8) and the payload's length (u32, at most [tomSecretsEnclaveMaxFrame]),
/// then the payload:
///
/// - `open` (1): a new stream, `{kind, header}` (canonical JSON); the
///   parent opens odd ids, the enclave even ones;
/// - `data` (2): bytes of the stream;
/// - `close` (3): the stream ends, both ways;
/// - `control` (4): one JSON message beside the bytes (an answer, a check);
/// - `refuse` (5): the stream was not taken, `{message}`.
///
/// A frame that breaks these rules ends the whole channel.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:tom_secrets_client/admin.dart'
    show TomSecretsByteChannel, TomSecretsSocketByteChannel;

import 'vsock.dart';

/// The largest payload of one frame (1 MiB); longer data is split.
const int tomSecretsEnclaveMaxFrame = 1 << 20;

const int _open = 1;
const int _data = 2;
const int _close = 3;
const int _control = 4;
const int _refuse = 5;

/// A stream of the channel: the bytes both ways ([input], [add]), the JSON
/// messages beside them ([controls], [control]), what it is for ([kind],
/// [header]).
final class TomSecretsEnclaveStream implements TomSecretsByteChannel {
  TomSecretsEnclaveStream._(this._mux, this.id, this.kind, this.header);

  final TomSecretsEnclaveMux _mux;

  /// The stream's id.
  final int id;

  /// What the stream is for (`client`, `tcp`, `start`, ...).
  final String kind;

  /// What its opener said about it.
  final Map<String, Object?> header;

  final StreamController<List<int>> _input = StreamController();
  final Completer<void> _done = Completer();
  final List<Map<String, Object?>> _queue = [];
  final List<Completer<Map<String, Object?>>> _waiting = [];
  StreamController<Map<String, Object?>>? _listener;
  bool _closed = false;

  @override
  Stream<List<int>> get input => _input.stream;

  /// The JSON messages the other side sends beside the bytes (one
  /// listener); messages that came before are delivered first.
  Stream<Map<String, Object?>> get controls {
    final c = StreamController<Map<String, Object?>>();
    _queue.forEach(c.add);
    _queue.clear();
    if (_closed) {
      unawaited(c.close());
    } else {
      _listener = c;
    }
    return c.stream;
  }

  /// The next JSON message the other side sends, or a [StateError] when
  /// the stream ends (or is refused) first.
  Future<Map<String, Object?>> nextControl() {
    if (_queue.isNotEmpty) return Future.value(_queue.removeAt(0));
    if (_closed) {
      return Future.error(StateError(_refusal ?? 'the stream ended'));
    }
    final c = Completer<Map<String, Object?>>();
    _waiting.add(c);
    return c.future;
  }

  String? _refusal;

  /// Why the other side refused the stream, once it did.
  String? get refusal => _refusal;

  /// Completes when the stream ended, from either side.
  Future<void> get done => _done.future;

  /// Whether it ended.
  bool get isClosed => _closed;

  @override
  void add(List<int> bytes) {
    if (_closed) return;
    for (var at = 0; at < bytes.length; at += tomSecretsEnclaveMaxFrame) {
      final end = at + tomSecretsEnclaveMaxFrame < bytes.length
          ? at + tomSecretsEnclaveMaxFrame
          : bytes.length;
      _mux._send(id, _data, bytes.sublist(at, end));
    }
  }

  /// Sends one JSON message beside the bytes.
  void control(Map<String, Object?> message) {
    if (_closed) return;
    _mux._send(id, _control, utf8.encode(jsonEncode(message)));
  }

  /// Refuses the stream with [message]; it ends.
  void refuse(String message) {
    if (_closed) return;
    _mux._send(id, _refuse, utf8.encode(jsonEncode({'message': message})));
    _end();
  }

  @override
  Future<void> flush() => _mux._flush();

  @override
  void destroy() => close();

  /// Ends the stream, both ways.
  void close() {
    if (_closed) return;
    _mux._send(id, _close, const []);
    _end();
  }

  void _end({String? refused}) {
    if (_closed) return;
    _closed = true;
    _refusal ??= refused;
    _mux._streams.remove(id);
    unawaited(_input.close());
    for (final c in _waiting) {
      c.completeError(StateError(_refusal ?? 'the stream ended'));
    }
    _waiting.clear();
    final listener = _listener;
    if (listener != null) unawaited(listener.close());
    if (!_done.isCompleted) _done.complete();
  }

  void _gotControl(Map<String, Object?> m) {
    if (_waiting.isNotEmpty) {
      _waiting.removeAt(0).complete(m);
    } else if (_listener case final l?) {
      l.add(m);
    } else {
      _queue.add(m);
    }
  }
}

/// The streams of one channel over [link]: [open] starts one, [incoming]
/// those the other side starts. [parent] decides which ids this side
/// opens (the parent odd ones, the enclave even ones).
final class TomSecretsEnclaveMux {
  /// The streams over [link].
  TomSecretsEnclaveMux(this.link, {required this.parent})
    : _next = parent ? 1 : 2 {
    _subscription = link.input.listen(
      _read,
      onError: (Object _) => close(),
      onDone: close,
      cancelOnError: true,
    );
  }

  /// The connection it runs over.
  final TomSecretsByteChannel link;

  /// Whether this is the parent's side.
  final bool parent;

  int _next;
  final Map<int, TomSecretsEnclaveStream> _streams = {};
  final StreamController<TomSecretsEnclaveStream> _incoming =
      StreamController();
  final Completer<void> _done = Completer();
  late final StreamSubscription<List<int>> _subscription;
  final BytesBuilder _buffer = BytesBuilder(copy: false);
  Uint8List _pending = Uint8List(0);

  /// The streams the other side opens.
  Stream<TomSecretsEnclaveStream> get incoming => _incoming.stream;

  /// Completes when the channel ended.
  Future<void> get done => _done.future;

  /// Whether the channel ended.
  bool get isClosed => _done.isCompleted;

  /// Opens a stream for [kind], telling the other side [header].
  TomSecretsEnclaveStream open(
    String kind, [
    Map<String, Object?> header = const {},
  ]) {
    final id = _next;
    _next += 2;
    final stream = TomSecretsEnclaveStream._(this, id, kind, header);
    if (isClosed) {
      stream._end(refused: 'the channel ended');
      return stream;
    }
    _streams[id] = stream;
    _send(id, _open, utf8.encode(jsonEncode({'kind': kind, 'header': header})));
    return stream;
  }

  /// A request on its own stream: opened for [kind] with [header], the
  /// first JSON message the other side answers, then closed. Throws
  /// [StateError] when it is refused or the channel ends.
  Future<Map<String, Object?>> request(
    String kind, [
    Map<String, Object?> header = const {},
  ]) async {
    final stream = open(kind, header);
    try {
      return await stream.nextControl();
    } finally {
      stream.close();
    }
  }

  /// Ends the channel and every stream.
  void close() {
    if (_done.isCompleted) return;
    _done.complete();
    for (final s in [..._streams.values]) {
      s._end(refused: 'the channel ended');
    }
    unawaited(_incoming.close());
    unawaited(_subscription.cancel());
    link.destroy();
  }

  void _send(int id, int type, List<int> payload) {
    if (isClosed) return;
    final header = ByteData(9)
      ..setUint32(0, id)
      ..setUint8(4, type)
      ..setUint32(5, payload.length);
    link.add([...header.buffer.asUint8List(), ...payload]);
  }

  Future<void> _flush() async {
    if (!isClosed) await link.flush();
  }

  void _read(List<int> bytes) {
    _buffer
      ..add(_pending)
      ..add(bytes);
    final all = _buffer.takeBytes();
    var at = 0;
    while (all.length - at >= 9) {
      final view = ByteData.sublistView(all, at, at + 9);
      final id = view.getUint32(0);
      final type = view.getUint8(4);
      final length = view.getUint32(5);
      if (length > tomSecretsEnclaveMaxFrame) {
        close();
        return;
      }
      if (all.length - at - 9 < length) break;
      final payload = Uint8List.sublistView(all, at + 9, at + 9 + length);
      at += 9 + length;
      if (!_frame(id, type, payload)) {
        close();
        return;
      }
    }
    _pending = Uint8List.fromList(Uint8List.sublistView(all, at));
  }

  /// Takes one frame; false for one that breaks the rules.
  bool _frame(int id, int type, Uint8List payload) {
    switch (type) {
      case _open:
        // The other side opens the ids of its own parity, each once.
        final theirs = parent ? id.isEven : id.isOdd;
        if (!theirs || id == 0 || _streams.containsKey(id)) return false;
        final Map<String, Object?> m;
        try {
          m = (jsonDecode(utf8.decode(payload)) as Map).cast();
        } on Object {
          return false;
        }
        final kind = m['kind'];
        final header = m['header'];
        if (kind is! String || header is! Map) return false;
        final stream = TomSecretsEnclaveStream._(this, id, kind, header.cast());
        _streams[id] = stream;
        _incoming.add(stream);
        return true;
      case _data:
        // A stream already closed on this side may still get data in
        // flight: ignored.
        _streams[id]?._input.add(Uint8List.fromList(payload));
        return true;
      case _close:
        _streams[id]?._end();
        return true;
      case _control:
        final stream = _streams[id];
        if (stream == null) return true;
        try {
          stream._gotControl((jsonDecode(utf8.decode(payload)) as Map).cast());
        } on Object {
          return false;
        }
        return true;
      case _refuse:
        final stream = _streams[id];
        if (stream == null) return true;
        String message;
        try {
          message = '${(jsonDecode(utf8.decode(payload)) as Map)['message']}';
        } on Object {
          message = 'refused';
        }
        stream._end(refused: message);
        return true;
      default:
        return false;
    }
  }
}

/// How the enclave and its parent reach each other: `vsock:<cid>:<port>`
/// on a Nitro instance (the enclave connects to the parent, CID 3), or
/// `unix:<path>`, the loopback stand-in for vsock (tests, and a parent and
/// an enclave on one machine without Nitro).
abstract interface class TomSecretsEnclaveTransport {
  /// The transport [text] names. Throws [FormatException].
  factory TomSecretsEnclaveTransport.parse(String text) {
    if (text.startsWith('unix:') && text.length > 5) {
      return TomSecretsUnixEnclaveTransport(text.substring(5));
    }
    final m = RegExp(r'^vsock:(\d+):(\d+)$').firstMatch(text);
    if (m != null) {
      return TomSecretsVsockEnclaveTransport(
        cid: int.parse(m.group(1)!),
        port: int.parse(m.group(2)!),
      );
    }
    throw FormatException(
      'an enclave channel is vsock:<cid>:<port> or unix:<path>, not $text',
    );
  }

  /// The enclave's side: connects to the parent.
  Future<TomSecretsByteChannel> connect();

  /// The parent's side: the connections the enclave makes.
  Future<TomSecretsEnclaveListener> listen();
}

/// The parent's listener of a [TomSecretsEnclaveTransport].
abstract interface class TomSecretsEnclaveListener {
  /// The enclave's connections.
  Stream<TomSecretsByteChannel> get connections;

  /// Stops listening.
  Future<void> close();
}

/// The loopback stand-in for vsock: a Unix socket at [path] (made the
/// user's alone).
final class TomSecretsUnixEnclaveTransport
    implements TomSecretsEnclaveTransport {
  /// The stand-in at [path].
  TomSecretsUnixEnclaveTransport(this.path);

  /// The socket's path.
  final String path;

  @override
  Future<TomSecretsByteChannel> connect() async => TomSecretsSocketByteChannel(
    await Socket.connect(
      InternetAddress(path, type: InternetAddressType.unix),
      0,
    ),
  );

  @override
  Future<TomSecretsEnclaveListener> listen() async {
    if (FileSystemEntity.typeSync(path, followLinks: false) !=
        FileSystemEntityType.notFound) {
      File(path).deleteSync();
    }
    final server = await ServerSocket.bind(
      InternetAddress(path, type: InternetAddressType.unix),
      0,
    );
    if (!Platform.isWindows) await Process.run('chmod', ['600', path]);
    return _SocketListener(server, path);
  }
}

/// vsock (Linux, AF_VSOCK through FFI): the enclave connects to [cid]
/// (the parent is 3) at [port]; the parent listens on [port] for any CID.
final class TomSecretsVsockEnclaveTransport
    implements TomSecretsEnclaveTransport {
  /// vsock at [cid] and [port].
  TomSecretsVsockEnclaveTransport({required this.cid, required this.port});

  /// The parent's CID, as the enclave reaches it.
  final int cid;

  /// The port.
  final int port;

  @override
  Future<TomSecretsByteChannel> connect() async =>
      TomSecretsSocketByteChannel(await TomSecretsVsock.connect(cid, port));

  @override
  Future<TomSecretsEnclaveListener> listen() async {
    final server = await TomSecretsVsock.bind(port);
    return _VsockListener(server);
  }
}

final class _SocketListener implements TomSecretsEnclaveListener {
  _SocketListener(this.server, this.path);

  final ServerSocket server;
  final String path;

  @override
  Stream<TomSecretsByteChannel> get connections =>
      server.map(TomSecretsSocketByteChannel.new);

  @override
  Future<void> close() async {
    await server.close();
    try {
      File(path).deleteSync();
    } on FileSystemException {
      // Gone already.
    }
  }
}

final class _VsockListener implements TomSecretsEnclaveListener {
  _VsockListener(this.server);

  final TomSecretsVsockServer server;

  @override
  Stream<TomSecretsByteChannel> get connections =>
      server.connections.map(TomSecretsSocketByteChannel.new);

  @override
  Future<void> close() => server.close();
}
