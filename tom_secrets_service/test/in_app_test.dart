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
  // Waits for what the service does in its own time (the lock it polls,
  // the links it opens): a loaded machine waits longer, never fails sooner.
  Future<void> until(bool Function() done, String what) =>
      waitUntil(done, what);

  /// A helper process's next line; when its output ends instead, the
  /// failure says what it wrote to its standard error.
  Future<String> nextLine(
    StreamIterator<String> lines,
    StringBuffer errors,
    String helper,
  ) async {
    final more = await lines.moveNext();
    expect(more, isTrue, reason: '$helper ended: $errors');
    return lines.current;
  }

  // The helpers compiled to kernel once: a helper started from its source
  // compiles it then, reading the package's `.dart_tool/package_config.json`
  // while other `dart test` runs of the package may be rewriting it, and a
  // start that fails there ends its output before its line. A kernel file
  // holds every library it needs and reads nothing of the package.
  late Directory helpers;
  final compiled = <String, String>{};
  setUpAll(() async {
    helpers = Directory.systemTemp.createTempSync('tsm_in_app_helpers_');
    for (final script in const [
      'test/support/hold_file_lock.dart',
      'test/support/hold_service_lock.dart',
    ]) {
      final dill =
          '${helpers.path}${Platform.pathSeparator}'
          '${script.split('/').last.replaceAll('.dart', '.dill')}';
      final result = await Process.run(Platform.resolvedExecutable, [
        'compile',
        'kernel',
        '-o',
        dill,
        script,
      ]);
      if (result.exitCode != 0) {
        throw StateError(
          'compiling $script failed: ${result.stdout}${result.stderr}',
        );
      }
      compiled[script] = dill;
    }
  });
  tearDownAll(() {
    if (helpers.existsSync()) helpers.deleteSync(recursive: true);
  });

  /// Starts the helper [script] (compiled in setUpAll) with [argument]: its
  /// lines, and its standard error kept for the failure message.
  Future<(Process, StreamIterator<String>, StringBuffer)> helper(
    String script,
    String argument,
  ) async {
    final process = await Process.start(Platform.resolvedExecutable, [
      compiled[script]!,
      argument,
    ]);
    addTearDown(() => process.kill(ProcessSignal.sigkill));
    final errors = StringBuffer();
    process.stderr.transform(utf8.decoder).listen(errors.write);
    return (
      process,
      StreamIterator(
        process.stdout.transform(utf8.decoder).transform(const LineSplitter()),
      ),
      errors,
    );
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
    final (standalone, standaloneSaid, standaloneErrors) = await helper(
      'test/support/hold_service_lock.dart',
      runtime.directory,
    );
    expect(
      await nextLine(standaloneSaid, standaloneErrors, 'the standalone'),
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
    await service.done.timeout(const Duration(seconds: 60));
    expect(await runtime.inAppRunning(), isFalse);
  });

  test('the device\'s audit chain follows the service that holds it: '
      'handed to a standalone service with a head signed over it, taken back '
      'once it ended', () async {
    final demo = await Demo.create();
    final runtime = demo.runtime();
    final service = await demo.start(
      inApp: true,
      refreshTick: const Duration(milliseconds: 50),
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
    addTearDown(admin.close);
    await admin.unlock(primaryPassword);
    final data = demo.bootstrap.dataDirectory;
    final sep = Platform.pathSeparator;
    // Alone, the in-app service writes the device's chain, under its lock.
    expect(service.audit!.directory, '$data${sep}audit');
    final chainLock = '$data${sep}audit.lock';
    final (other, said, otherErrors) = await helper(
      'test/support/hold_file_lock.dart',
      chainLock,
    );
    expect(
      await nextLine(said, otherErrors, 'the chain lock helper'),
      'busy',
      reason: 'the in-app service holds it',
    );
    final written = service.audit!.seq;
    expect(written, greaterThan(0));

    // A standalone service of the same user starts: the chain is handed
    // over, signed up to what the in-app service wrote.
    final (standalone, standaloneSaid, standaloneErrors) = await helper(
      'test/support/hold_service_lock.dart',
      runtime.directory,
    );
    expect(
      await nextLine(standaloneSaid, standaloneErrors, 'the standalone'),
      'held',
    );
    await until(
      () => service.audit?.directory == '$data${sep}audit-app',
      'the in-app service keeps its own records apart',
    );
    expect(
      await nextLine(said, otherErrors, 'the chain lock helper'),
      'held',
      reason: 'the standalone service may take it',
    );
    final chain = TomSecretsAuditLog(
      '$data${sep}audit',
      service.trust.auditKey,
    );
    await chain.open();
    expect(chain.seq, greaterThanOrEqualTo(written));
    expect(chain.signedSeq, chain.seq, reason: 'a head signed over it all');
    await chain.close();

    // The standalone service ends (and gives the chain up): taken back.
    await other.stdin.close();
    expect(await other.exitCode, 0);
    await standalone.stdin.close();
    expect(await standalone.exitCode, 0);
    await until(
      () => service.audit?.directory == '$data${sep}audit',
      'the in-app service writes the device\'s chain again',
    );
  });

  test('a standalone service whose in-app service still holds the chain '
      'keeps its records until it is given up', () async {
    final demo = await Demo.create();
    final data = demo.bootstrap.dataDirectory;
    final sep = Platform.pathSeparator;
    Directory(data).createSync(recursive: true);
    final (other, said, otherErrors) = await helper(
      'test/support/hold_file_lock.dart',
      '$data${sep}audit.lock',
    );
    expect(await nextLine(said, otherErrors, 'the chain lock helper'), 'held');
    final service = await demo.start(
      refreshTick: const Duration(milliseconds: 50),
    );
    final admin = await TomSecretsAdminClient.connect(
      demo.runtime(),
      demo.adminKey,
    );
    addTearDown(admin.close);
    await admin.unlock(primaryPassword);
    await Future<void>.delayed(const Duration(milliseconds: 300));
    expect(service.audit, isNull, reason: 'not two writers of one chain');

    await other.stdin.close();
    expect(await other.exitCode, 0);
    // The log is set as it opens; the records kept meanwhile go in once it
    // is open.
    await until(
      () => (service.audit?.seq ?? 0) > 0,
      'the chain taken, with the records kept meanwhile',
    );
    expect(service.audit!.directory, '$data${sep}audit');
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
