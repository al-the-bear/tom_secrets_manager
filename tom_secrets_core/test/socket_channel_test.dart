// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The TCP channel of pairing and the approval link: what was sent before
/// `close` reaches the other side. Destroyed at once, the last frame was
/// dropped (on Windows a declined pairing arrived as "closed").
@TestOn('vm')
library;

import 'dart:async';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

void main() {
  test('everything sent before close arrives, then the end', () async {
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(server.close);
    final received = Completer<int>();
    server.listen((peer) {
      var n = 0;
      peer.listen(
        (bytes) => n += bytes.length,
        onDone: () {
          peer.destroy();
          received.complete(n);
        },
      );
    });
    final socket = await Socket.connect(
      InternetAddress.loopbackIPv4,
      server.port,
    );
    final channel = TomSecretsSocketChannel(socket);
    // More than the socket's buffers hold: most of it is still in this
    // process when close is called.
    const size = 8 << 20;
    channel.send(List.filled(size, 7));
    await channel.close();
    expect(await received.future.timeout(const Duration(seconds: 20)), size);
  });

  test('a peer that has gone: close still returns', () async {
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((peer) => peer.destroy());
    final socket = await Socket.connect(
      InternetAddress.loopbackIPv4,
      server.port,
    );
    await server.close();
    final channel = TomSecretsSocketChannel(socket);
    await Future<void>.delayed(const Duration(milliseconds: 50));
    channel.send(List.filled(1 << 20, 1));
    await channel.close().timeout(const Duration(seconds: 10));
  });
}
