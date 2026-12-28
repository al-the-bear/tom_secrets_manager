// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The Nitro Secure Module of an enclave (`/dev/nsm`): the
/// attestation document it signs for a public key and a nonce, which KMS
/// releases a key to (security.md, Measured key release; protocol.md
/// 6.11).
///
/// The device takes one CBOR request and answers one CBOR response through
/// `ioctl(fd, NSM_IOCTL_REQUEST, &struct nsm_message)`, where
/// `NSM_IOCTL_REQUEST` is `_IOWR(0x0A, 0, struct nsm_message)` and the
/// message is two `iovec`s (request, response; the response at most
/// 0x3000 bytes, its length written back). The request is a map
/// `Attestation` → {`user_data`: null, `nonce`: bytes, `public_key`:
/// bytes}; the answer `Attestation` → {`document`: bytes}, or `Error` →
/// its code.
library;

import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

/// The module could not attest: [message] says why (an `Error` it
/// answered, or the device).
final class TomSecretsNsmException implements Exception {
  /// A failure of [message].
  const TomSecretsNsmException(this.message);

  /// What failed.
  final String message;

  @override
  String toString() => 'TomSecretsNsmException: $message';
}

/// What an enclave asks its Nitro Secure Module.
abstract interface class TomSecretsNitroSecureModule {
  /// An attestation document signed by the module, carrying [publicKey]
  /// (a SubjectPublicKeyInfo) and [nonce]. Throws
  /// [TomSecretsNsmException].
  Future<Uint8List> attest({
    required Uint8List publicKey,
    required Uint8List nonce,
  });
}

/// The request bytes an attestation asks the module with.
Uint8List tomSecretsNsmAttestationRequest({
  required Uint8List publicKey,
  required Uint8List nonce,
}) => _encode({
  'Attestation': {'user_data': null, 'nonce': nonce, 'public_key': publicKey},
});

/// The attestation document of the module's [response]. Throws
/// [TomSecretsNsmException] for an `Error` or a response that is none.
Uint8List tomSecretsNsmAttestationDocument(Uint8List response) {
  final Object? decoded;
  try {
    decoded = _Reader(response).read();
  } on Object {
    throw const TomSecretsNsmException('a response that is no CBOR');
  }
  if (decoded is Map) {
    if (decoded['Error'] case final String error) {
      throw TomSecretsNsmException('the module answered $error');
    }
    if (decoded['Attestation'] case final Map a) {
      if (a['document'] case final Uint8List document) return document;
    }
  }
  throw const TomSecretsNsmException('a response with no document');
}

/// The module behind `/dev/nsm`, through FFI (Linux inside an enclave).
final class TomSecretsNsmDevice implements TomSecretsNitroSecureModule {
  /// The module at [path].
  TomSecretsNsmDevice({this.path = '/dev/nsm'});

  /// The device.
  final String path;

  /// `_IOWR(0x0A, 0, struct nsm_message)`: 32 bytes, read and write.
  static const int ioctlRequest = 0xC0200A00;

  /// The largest response the module writes.
  static const int maxResponse = 0x3000;

  /// Whether the device is there.
  bool get available =>
      Platform.isLinux &&
      FileSystemEntity.typeSync(path) != FileSystemEntityType.notFound;

  @override
  Future<Uint8List> attest({
    required Uint8List publicKey,
    required Uint8List nonce,
  }) async {
    if (!Platform.isLinux) {
      throw const TomSecretsNsmException('the module is inside an enclave');
    }
    return tomSecretsNsmAttestationDocument(
      _call(
        tomSecretsNsmAttestationRequest(publicKey: publicKey, nonce: nonce),
      ),
    );
  }

  Uint8List _call(Uint8List request) {
    final lib = DynamicLibrary.process();
    final open = lib
        .lookupFunction<
          Int32 Function(Pointer<Utf8>, Int32),
          int Function(Pointer<Utf8>, int)
        >('open');
    final close = lib.lookupFunction<Int32 Function(Int32), int Function(int)>(
      'close',
    );
    final ioctl = lib
        .lookupFunction<
          Int32 Function(Int32, UnsignedLong, VarArgs<(Pointer<Uint8>,)>),
          int Function(int, int, Pointer<Uint8>)
        >('ioctl');
    final name = path.toNativeUtf8();
    final fd = open(name, 2); // O_RDWR
    calloc.free(name);
    if (fd < 0) throw TomSecretsNsmException('$path could not be opened');
    final req = calloc<Uint8>(request.length);
    final res = calloc<Uint8>(maxResponse);
    final msg = calloc<Uint8>(32);
    try {
      req.asTypedList(request.length).setAll(0, request);
      msg.cast<IntPtr>().value = req.address;
      (msg + 8).cast<IntPtr>().value = request.length;
      (msg + 16).cast<IntPtr>().value = res.address;
      (msg + 24).cast<IntPtr>().value = maxResponse;
      if (ioctl(fd, ioctlRequest, msg) != 0) {
        throw const TomSecretsNsmException('the module refused the request');
      }
      final length = (msg + 24).cast<IntPtr>().value;
      if (length <= 0 || length > maxResponse) {
        throw const TomSecretsNsmException('the module answered nothing');
      }
      return Uint8List.fromList(res.asTypedList(length));
    } finally {
      close(fd);
      calloc.free(req);
      calloc.free(res);
      calloc.free(msg);
    }
  }
}

// ------------------------------------------------------- CBOR, as needed

Uint8List _encode(Object? value) {
  final out = BytesBuilder();
  void head(int major, int n) {
    if (n < 24) {
      out.addByte((major << 5) | n);
    } else if (n < 0x100) {
      out.add([(major << 5) | 24, n]);
    } else if (n < 0x10000) {
      out.add([(major << 5) | 25, n >> 8, n & 0xff]);
    } else {
      out.add([
        (major << 5) | 26,
        for (var s = 24; s >= 0; s -= 8) n >> s & 0xff,
      ]);
    }
  }

  void write(Object? v) {
    switch (v) {
      case null:
        out.addByte(0xf6);
      case Uint8List():
        head(2, v.length);
        out.add(v);
      case String():
        final b = utf8.encode(v);
        head(3, b.length);
        out.add(b);
      case Map():
        head(5, v.length);
        for (final MapEntry(:key, :value) in v.entries) {
          write(key);
          write(value);
        }
      default:
        throw ArgumentError.value(v, 'value', 'not encoded here');
    }
  }

  write(value);
  return out.toBytes();
}

final class _Reader {
  _Reader(this.bytes);

  final Uint8List bytes;
  int _at = 0;

  Object? read() {
    final b = bytes[_at++];
    final major = b >> 5;
    final info = b & 0x1f;
    if (major == 7) {
      return switch (info) {
        20 => false,
        21 => true,
        22 || 23 => null,
        _ => throw const FormatException('a CBOR simple value'),
      };
    }
    final n = _argument(info);
    switch (major) {
      case 0:
        return n;
      case 1:
        return -1 - n;
      case 2:
        return Uint8List.fromList(_take(n));
      case 3:
        return utf8.decode(_take(n));
      case 4:
        return [for (var i = 0; i < n; i++) read()];
      case 5:
        final m = <Object?, Object?>{};
        for (var i = 0; i < n; i++) {
          final k = read();
          m[k] = read();
        }
        return m;
      case 6:
        return read();
      default:
        throw const FormatException('a CBOR type');
    }
  }

  int _argument(int info) {
    if (info < 24) return info;
    final size = switch (info) {
      24 => 1,
      25 => 2,
      26 => 4,
      27 => 8,
      _ => throw const FormatException('a CBOR length'),
    };
    var n = 0;
    for (final x in _take(size)) {
      n = (n << 8) | x;
    }
    return n;
  }

  Uint8List _take(int n) {
    if (_at + n > bytes.length) throw const FormatException('truncated');
    final v = Uint8List.sublistView(bytes, _at, _at + n);
    _at += n;
    return v;
  }
}
