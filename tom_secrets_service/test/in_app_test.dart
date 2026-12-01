// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The in-app service (protocol.md 6.7): no endpoint, the in-app lock, its
/// one admin over a byte channel, the approval links left to a standalone
/// service that runs and taken back once it ended, and the stop when the
/// channel ends. Demo keys only.
@TestOn('vm')
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart'
    show TomSecretsPqcIdentityCrypto;
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

void main() {
  Future<void> until(bool Function() done, String what) async {
    for (var i = 0; i < 200 && !done(); i++) {
      await Future<void>.delayed(const Duration(milliseconds: 25));
    }
    expect(done(), isTrue, reason: what);
  }

  test('served over its channel alone; the links follow a standalone '
      'service; the end of the channel stops it', () async {
    final demo = await Demo.create();
    final runtime = demo.runtime();
    final service = await demo.start(
      inApp: true,
      refreshTick: const Duration(milliseconds: 50),
    );
    expect(File(runtime.adminSocket).existsSync(), isFalse);
    expect(File(runtime.clientPortFile).existsSync(), isFalse);
    expect(File(runtime.infoFile).existsSync(), isFalse);
    expect(await runtime.inAppRunning(), isTrue);

    // A standalone service of the same user runs (another process holds
    // the service lock).
    final standalone = await Process.start(Platform.resolvedExecutable, [
      'test/support/hold_service_lock.dart',
      runtime.directory,
    ]);
    addTearDown(() => standalone.kill(ProcessSignal.sigkill));
    expect(
      await standalone.stdout
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .first,
      'held',
    );

    final toService = StreamController<List<int>>();
    final toApp = StreamController<List<int>>();
    service.attachInApp(
      TomSecretsStreamByteChannel(toService.stream, IOSink(toApp.sink)),
      measured: TomSecretsSystemPeerMeasurer().measureProcess(pid),
    );
    final admin = await TomSecretsAdminClient.overChannel(
      TomSecretsStreamByteChannel(toApp.stream, IOSink(toService.sink)),
      demo.adminKey,
      identity: service.identityKey,
      crypto: const TomSecretsPqcIdentityCrypto(),
    );
    expect((await admin.request('status'))['inApp'], isTrue);
    await admin.unlock(primaryPassword);
    // The standalone service keeps the approval links.
    expect(service.approverLinks, isNull);
    expect(service.linkServer, isNull);

    await standalone.stdin.close();
    expect(await standalone.exitCode, 0);
    await until(() => service.approverLinks != null, 'links taken over');

    // The app closes the channel: the service stops and gives the lock up.
    await admin.close();
    await service.done.timeout(const Duration(seconds: 10));
    expect(await runtime.inAppRunning(), isFalse);
  });

  test('a second in-app service of the same user is refused', () async {
    final demo = await Demo.create();
    await demo.start(inApp: true);
    await expectLater(
      demo.start(inApp: true),
      throwsA(isA<TomSecretsAlreadyRunning>()),
    );
  });
}
