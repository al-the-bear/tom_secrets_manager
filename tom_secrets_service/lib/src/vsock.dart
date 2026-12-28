// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** vsock (AF_VSOCK, Linux) through FFI: the channel between a
/// Nitro enclave and its parent instance.
///
/// dart:io has no vsock and cannot take a vsock socket over (the VM aborts
/// on an address family it does not know), so each vsock connection is
/// bridged: an isolate of its own pumps its bytes to and from a Unix socket
/// of this process (in a folder only the user reaches, removed once
/// connected), which dart:io connects to as any Unix socket. The bridge
/// ends when either side closes and closes the other. The listener's
/// `accept` runs in an isolate too, polling so it can be stopped.
library;

import 'dart:async';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

import 'package:ffi/ffi.dart';

/// `AF_VSOCK`.
const int tomSecretsAfVsock = 40;

/// `VMADDR_CID_ANY`: listen for every CID.
const int tomSecretsVsockAnyCid = 0xFFFFFFFF;

/// The CID a Nitro enclave reaches its parent instance at.
const int tomSecretsVsockParentCid = 3;

/// vsock could not be used: [message] names the call and the errno.
final class TomSecretsVsockException implements Exception {
  /// A failure of [message].
  const TomSecretsVsockException(this.message);

  /// What failed.
  final String message;

  @override
  String toString() => 'TomSecretsVsockException: $message';
}

/// A vsock listener: the [connections] it accepts.
final class TomSecretsVsockServer {
  TomSecretsVsockServer._(this._fd, this._isolate, this._port, this.port);

  final int _fd;
  final Isolate _isolate;
  final ReceivePort _port;
  final StreamController<Socket> _connections = StreamController();
  bool _closed = false;

  /// The port it listens on.
  final int port;

  /// The connections, each a dart:io [Socket] (bridged).
  Stream<Socket> get connections => _connections.stream;

  /// Stops listening.
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    // The accept loop polls with a timeout, so the kill takes effect; the
    // descriptor is closed once the isolate is gone.
    final exited = ReceivePort();
    _isolate
      ..addOnExitListener(exited.sendPort)
      ..kill(priority: Isolate.immediate);
    await exited.first.timeout(
      const Duration(seconds: 5),
      onTimeout: () => null,
    );
    exited.close();
    _Libc().close(_fd);
    _port.close();
    await _connections.close();
  }
}

/// vsock through FFI; on Linux only ([available]).
abstract final class TomSecretsVsock {
  /// Whether this platform has vsock.
  static bool get available => Platform.isLinux;

  /// A connection to [port] at [cid]. Throws [TomSecretsVsockException].
  static Future<Socket> connect(int cid, int port) async {
    _check();
    final fd = await Isolate.run(() => _connectFd(cid, port));
    return _bridge(fd);
  }

  /// A listener on [port] for [cid] (default any). Throws
  /// [TomSecretsVsockException].
  static Future<TomSecretsVsockServer> bind(
    int port, {
    int cid = tomSecretsVsockAnyCid,
  }) async {
    _check();
    final libc = _Libc();
    final fd = libc.socket(tomSecretsAfVsock, 1, 0);
    if (fd < 0) throw TomSecretsVsockException('socket: ${libc.errno}');
    final address = _vsockAddress(cid, port);
    try {
      if (libc.bind(fd, address, 16) != 0) {
        final e = libc.errno;
        libc.close(fd);
        throw TomSecretsVsockException('bind $cid:$port: $e');
      }
      if (libc.listen(fd, 16) != 0) {
        final e = libc.errno;
        libc.close(fd);
        throw TomSecretsVsockException('listen: $e');
      }
    } finally {
      calloc.free(address);
    }
    final received = ReceivePort();
    final isolate = await Isolate.spawn(_acceptLoop, (fd, received.sendPort));
    final server = TomSecretsVsockServer._(fd, isolate, received, port);
    received.listen((message) {
      if (message is! int) return;
      if (server._closed) {
        _Libc().close(message);
        return;
      }
      unawaited(
        _bridge(message).then(
          server._connections.add,
          onError: (Object e) {
            // One connection that could not be bridged; the others go on.
          },
        ),
      );
    });
    return server;
  }

  static void _check() {
    if (!available) {
      throw const TomSecretsVsockException('vsock is Linux only');
    }
  }

  static Pointer<Uint8> _vsockAddress(int cid, int port) {
    final a = calloc<Uint8>(16);
    a.cast<Uint16>().value = tomSecretsAfVsock;
    (a + 4).cast<Uint32>().value = port;
    (a + 8).cast<Uint32>().value = cid;
    return a;
  }

  static int _connectFd(int cid, int port) {
    final libc = _Libc();
    final fd = libc.socket(tomSecretsAfVsock, 1, 0);
    if (fd < 0) throw TomSecretsVsockException('socket: ${libc.errno}');
    final address = _vsockAddress(cid, port);
    try {
      if (libc.connect(fd, address, 16) != 0) {
        final e = libc.errno;
        libc.close(fd);
        throw TomSecretsVsockException('connect $cid:$port: $e');
      }
      return fd;
    } finally {
      calloc.free(address);
    }
  }

  /// Accepts on [args]' listening descriptor, polling every 200 ms so the
  /// isolate can be killed; each connection's descriptor is sent.
  static void _acceptLoop((int, SendPort) args) {
    final (fd, port) = args;
    final libc = _Libc();
    final pollfd = calloc<Uint8>(8);
    try {
      while (true) {
        pollfd.cast<Int32>().value = fd;
        (pollfd + 4).cast<Int16>().value = _pollIn;
        (pollfd + 6).cast<Int16>().value = 0;
        final n = libc.poll(pollfd, 1, 200);
        if (n == 0 || (n < 0 && libc.errno == _eintr)) continue;
        if (n < 0) return;
        final revents = (pollfd + 6).cast<Int16>().value;
        if (revents & (_pollErr | _pollNval) != 0) return;
        final c = libc.accept(fd, nullptr, nullptr);
        if (c >= 0) port.send(c);
      }
    } finally {
      calloc.free(pollfd);
    }
  }

  /// [fd] (a connected vsock socket) as a dart:io [Socket]: a Unix socket
  /// listening in a folder of its own, a bridge isolate taking its one
  /// connection and pumping bytes between it and [fd], and dart:io
  /// connected to it.
  static Future<Socket> _bridge(int fd) async {
    final libc = _Libc();
    final dir = Directory.systemTemp.createTempSync('tsm_vsock');
    final path = '${dir.path}/b';
    final listening = libc.socket(_afUnix, 1, 0);
    if (listening < 0) {
      libc.close(fd);
      dir.deleteSync(recursive: true);
      throw TomSecretsVsockException('socket: ${libc.errno}');
    }
    final address = _unixAddress(path);
    try {
      if (libc.bind(listening, address, 110) != 0 ||
          libc.listen(listening, 1) != 0) {
        final e = libc.errno;
        libc.close(listening);
        libc.close(fd);
        throw TomSecretsVsockException('bridge: $e');
      }
    } finally {
      calloc.free(address);
    }
    await Isolate.spawn(_pump, (listening, fd));
    try {
      return await Socket.connect(
        InternetAddress(path, type: InternetAddressType.unix),
        0,
      );
    } finally {
      dir.deleteSync(recursive: true);
    }
  }

  static Pointer<Uint8> _unixAddress(String path) {
    final bytes = path.codeUnits;
    if (bytes.length > 107) {
      throw const TomSecretsVsockException('the bridge path is too long');
    }
    final un = calloc<Uint8>(110);
    un.cast<Uint16>().value = _afUnix;
    for (var i = 0; i < bytes.length; i++) {
      (un + 2 + i).value = bytes[i];
    }
    return un;
  }

  /// The bridge: accepts the one connection on [args]' Unix socket, then
  /// copies bytes both ways until either side ends, and closes both.
  static void _pump((int, int) args) {
    final (listening, vsock) = args;
    final libc = _Libc();
    final unix = libc.accept(listening, nullptr, nullptr);
    libc.close(listening);
    if (unix < 0) {
      libc.close(vsock);
      return;
    }
    final fds = calloc<Uint8>(16);
    final buffer = calloc<Uint8>(_chunk);
    try {
      while (true) {
        for (final (i, fd) in [(0, unix), (1, vsock)]) {
          (fds + 8 * i).cast<Int32>().value = fd;
          (fds + 8 * i + 4).cast<Int16>().value = _pollIn;
          (fds + 8 * i + 6).cast<Int16>().value = 0;
        }
        final n = libc.poll(fds, 2, -1);
        if (n < 0) {
          if (libc.errno == _eintr) continue;
          return;
        }
        for (final (i, from, to) in [(0, unix, vsock), (1, vsock, unix)]) {
          final revents = (fds + 8 * i + 6).cast<Int16>().value;
          if (revents == 0) continue;
          final got = libc.read(from, buffer, _chunk);
          if (got <= 0) return;
          if (!_writeAll(libc, to, buffer, got)) return;
        }
      }
    } finally {
      libc
        ..shutdown(unix, 2)
        ..shutdown(vsock, 2)
        ..close(unix)
        ..close(vsock);
      calloc.free(fds);
      calloc.free(buffer);
    }
  }

  static bool _writeAll(_Libc libc, int fd, Pointer<Uint8> data, int n) {
    var at = 0;
    while (at < n) {
      final w = libc.write(fd, data + at, n - at);
      if (w < 0) {
        if (libc.errno == _eintr) continue;
        return false;
      }
      at += w;
    }
    return true;
  }
}

const int _afUnix = 1;
const int _pollIn = 1;
const int _pollErr = 8;
const int _pollNval = 32;
const int _eintr = 4;
const int _chunk = 65536;

final class _Libc {
  _Libc() : _lib = DynamicLibrary.process();

  final DynamicLibrary _lib;

  late final int Function(int, int, int) socket = _lib
      .lookupFunction<
        Int32 Function(Int32, Int32, Int32),
        int Function(int, int, int)
      >('socket');
  late final int Function(int, Pointer<Uint8>, int) connect = _lib
      .lookupFunction<
        Int32 Function(Int32, Pointer<Uint8>, Uint32),
        int Function(int, Pointer<Uint8>, int)
      >('connect');
  late final int Function(int, Pointer<Uint8>, int) bind = _lib
      .lookupFunction<
        Int32 Function(Int32, Pointer<Uint8>, Uint32),
        int Function(int, Pointer<Uint8>, int)
      >('bind');
  late final int Function(int, int) listen = _lib
      .lookupFunction<Int32 Function(Int32, Int32), int Function(int, int)>(
        'listen',
      );
  late final int Function(int, Pointer<Void>, Pointer<Void>) accept = _lib
      .lookupFunction<
        Int32 Function(Int32, Pointer<Void>, Pointer<Void>),
        int Function(int, Pointer<Void>, Pointer<Void>)
      >('accept');
  late final int Function(int) close = _lib
      .lookupFunction<Int32 Function(Int32), int Function(int)>('close');
  late final int Function(int, int) shutdown = _lib
      .lookupFunction<Int32 Function(Int32, Int32), int Function(int, int)>(
        'shutdown',
      );
  late final int Function(Pointer<Uint8>, int, int) poll = _lib
      .lookupFunction<
        Int32 Function(Pointer<Uint8>, Uint64, Int32),
        int Function(Pointer<Uint8>, int, int)
      >('poll');
  late final int Function(int, Pointer<Uint8>, int) read = _lib
      .lookupFunction<
        IntPtr Function(Int32, Pointer<Uint8>, IntPtr),
        int Function(int, Pointer<Uint8>, int)
      >('read');
  late final int Function(int, Pointer<Uint8>, int) write = _lib
      .lookupFunction<
        IntPtr Function(Int32, Pointer<Uint8>, IntPtr),
        int Function(int, Pointer<Uint8>, int)
      >('write');
  late final Pointer<Int32> Function() _errno = _lib
      .lookupFunction<Pointer<Int32> Function(), Pointer<Int32> Function()>(
        '__errno_location',
      );

  /// The calling thread's errno.
  int get errno => _errno().value;
}
