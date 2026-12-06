// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The service as a process (part-service, Lifecycle): compiled ahead of
/// time, started detached by the starter with the admin key handed over on
/// its standard input, a second start answering `already_running` (the OS
/// lock between processes), SIGTERM cleaning up, a bad handover refused.
@TestOn('mac-os || linux')
@Timeout(Duration(minutes: 4))
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart'
    show TomSecretsPqcIdentityCrypto;
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

void main() {
  late String exe;

  setUpAll(() async {
    final dir = Directory.systemTemp.createTempSync('tsmexe');
    // A bundle: tom_pqc's native library comes with the executable
    // (dart build cli; dart compile exe takes no build hooks).
    exe = '${dir.path}/bundle/bin/tom_secrets_service';
    final result = await Process.run(Platform.resolvedExecutable, [
      'build',
      'cli',
      '--target',
      'bin/tom_secrets_service.dart',
      '-o',
      dir.path,
    ]);
    expect(result.exitCode, 0, reason: '${result.stderr}');
    addTearDown(() => dir.deleteSync(recursive: true));
  });

  test('started detached with the handover; a second start attaches; '
      'SIGTERM stops it and removes the endpoints', () async {
    final demo = await Demo.create();
    final runtime = demo.runtime();
    final bootstrap = File('${demo.dir}/data/bootstrap.yaml')
      ..createSync(recursive: true)
      ..writeAsStringSync(
        'primary: ${demo.bootstrap.primary}\n'
        'runtime_dir: ${runtime.directory}\n'
        'device_key: keyfile\n'
        'identity_key: file\n'
        // This test process is the admin here.
        'admin_executables:\n'
        '  - "${tomSecretsProcessInfo(pid)!.exe}"\n',
      );

    final started = await tomSecretsStartService(
      executable: exe,
      bootstrap: bootstrap.path,
    );
    expect(started, isA<TomSecretsStarted>());
    final key = (started as TomSecretsStarted).adminKey;
    final info = jsonDecode(File(runtime.infoFile).readAsStringSync()) as Map;
    final servicePid = info['pid'] as int;
    expect(servicePid, isNot(pid));
    addTearDown(() => Process.killPid(servicePid));

    // The admin here is the test, not tsm beside the service: the service
    // built above is named as the one expected (what TSM_SERVICE does).
    final trust = TomSecretsServiceTrust(
      executables: {tomSecretsRealExecutable(exe)},
    );
    if (Platform.isLinux) {
      // Linux hides the executable of the hardened service from its own
      // user: its user is measured, its executable cannot be compared.
      final socket = await Socket.connect(
        InternetAddress(runtime.adminSocket, type: InternetAddressType.unix),
        0,
      );
      final peer = tomSecretsServicePeerOf(socket)!;
      socket.destroy();
      expect(peer.pid, servicePid);
      expect(peer.user, tomSecretsOwnUser());
      expect(peer.executableHidden, isTrue);
      expect(peer.executable, isNull);
    } else {
      // Without it the admin sends nothing: this service is not the one a
      // program in the Dart SDK's folder expects.
      await expectLater(
        TomSecretsAdminClient.connect(runtime, key),
        throwsA(
          isA<TomSecretsAdminException>()
              .having((e) => e.kind, 'kind', tomSecretsServiceUntrusted)
              .having((e) => e.details['reason'], 'reason', 'peer_executable'),
        ),
      );
      await expectLater(
        TomSecretsAdminClient.claim(runtime, password: primaryPassword),
        throwsA(
          isA<TomSecretsAdminException>().having(
            (e) => e.kind,
            'kind',
            tomSecretsServiceUntrusted,
          ),
        ),
      );
    }
    // The files of the real service pass as they are.
    final files = const TomSecretsSystemEndpointInspector().files(runtime);
    expect(tomSecretsJudgeEndpointFiles(files), isNull);
    expect(files.socket!.mode, 384, reason: '0600');
    // First contact: the starter read the service's identity key from the
    // pipe of the process it started, and pins it. From then on the admin
    // checks it, with the primitives of the service executable's helper
    // mode (what tsm does, which links no post-quantum code).
    final identity = started.identity!;
    expect(identity, hasLength(tomSecretsIdentityKeyLength));
    final pins = TomSecretsMemoryPins();
    final helper = TomSecretsIdentityHelper(exe);
    addTearDown(helper.close);
    TomSecretsServiceTrust pinned(TomSecretsServicePins pins) =>
        TomSecretsServiceTrust(
          executables: trust.executables,
          identity: TomSecretsIdentityTrust(
            pins: pins,
            crypto: helper,
            host: 'demo-host',
          ),
        );
    await expectLater(
      TomSecretsAdminClient.connect(runtime, key, trust: pinned(pins)),
      throwsA(
        isA<TomSecretsAdminException>()
            .having((e) => e.details['reason'], 'reason', 'unpinned')
            .having(
              (e) => e.details['words'],
              'words',
              tomSecretsIdentityWords(identity),
            ),
      ),
    );
    await pins.pin(
      'demo-host',
      runtime.directory,
      identity,
      TomSecretsPinSource.start,
    );
    final admin = await TomSecretsAdminClient.connect(
      runtime,
      key,
      trust: pinned(pins),
    );
    expect(admin.identity!.publicKey, identity);
    await admin.unlock(primaryPassword);
    final status = await admin.request('status');
    expect(status['locked'], isFalse);
    expect(
      (status['identity']! as Map)['words'],
      tomSecretsIdentityWords(identity),
    );
    // The helper answers nothing but its two operations.
    expect(
      await helper.verify(
        publicKey: identity,
        message: identity,
        signature: identity,
        context: identity,
      ),
      isFalse,
    );
    expect(
      status['hardening'],
      Platform.isLinux
          ? {'noCoreDumps': true, 'notDumpable': true, 'privateFiles': true}
          : Platform.isMacOS
          // macOS also denies attaching (PT_DENY_ATTACH, tsm_vuln28).
          ? {'noCoreDumps': true, 'notAttachable': true, 'privateFiles': true}
          : {'noCoreDumps': true, 'privateFiles': true},
      reason: 'hardened at start, before the handover was read',
    );
    final log = File('${demo.dir}/data/service.log').readAsStringSync();
    expect(log, contains(' INFO start '));
    expect(log, contains(' INFO unlock '));
    expect(log, isNot(contains(primaryPassword)));
    expect(log, isNot(contains(base64.encode(key))));
    await admin.close();

    expect(
      await tomSecretsStartService(executable: exe, bootstrap: bootstrap.path),
      isA<TomSecretsAlreadyStarted>(),
    );

    expect(Process.killPid(servicePid, ProcessSignal.sigterm), isTrue);
    for (var i = 0; i < 100 && File(runtime.infoFile).existsSync(); i++) {
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    expect(File(runtime.infoFile).existsSync(), isFalse);
    expect(
      FileSystemEntity.typeSync(runtime.adminSocket),
      FileSystemEntityType.notFound,
    );
  });

  test('an admin that is neither tsm, the app nor listed in admin_executables '
      'is refused even with the right key', () async {
    final demo = await Demo.create();
    final runtime = demo.runtime();
    final bootstrap = File('${demo.dir}/data/bootstrap.yaml')
      ..createSync(recursive: true)
      ..writeAsStringSync(
        'primary: ${demo.bootstrap.primary}\n'
        'runtime_dir: ${runtime.directory}\n'
        'device_key: keyfile\n'
        'identity_key: file\n',
      );
    final started = await tomSecretsStartService(
      executable: exe,
      bootstrap: bootstrap.path,
    );
    final key = (started as TomSecretsStarted).adminKey;
    final info = jsonDecode(File(runtime.infoFile).readAsStringSync()) as Map;
    final servicePid = info['pid'] as int;
    addTearDown(() async {
      // Stopped and gone before the demo folder is deleted: a service that
      // is still stopping writes its log there.
      Process.killPid(servicePid);
      for (var i = 0; i < 100 && File(runtime.infoFile).existsSync(); i++) {
        await Future<void>.delayed(const Duration(milliseconds: 50));
      }
    });
    await expectLater(
      TomSecretsAdminClient.connect(
        runtime,
        key,
        trust: TomSecretsServiceTrust(
          executables: {tomSecretsRealExecutable(exe)},
        ),
      ),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.details['reason'],
          'reason',
          'wrong_executable',
        ),
      ),
    );
    final log = File('${demo.dir}/data/service.log').readAsStringSync();
    expect(log, contains('INFO admin_refused reason=wrong_executable'));
  });

  test('a handover that cannot be read is refused with exit code 2', () async {
    final process = await Process.start(exe, const []);
    process.stdin.writeln('{"adminKey": "short", "bootstrap": "/x"}');
    await process.stdin.close();
    final line = await process.stdout
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .first;
    expect(jsonDecode(line), containsPair('code', 'handover'));
    expect(await process.exitCode, 2);
  });

  test('the in-app service: no endpoint, the admin protocol over its pipes, '
      'a standalone service beside it; it ends with its input', () async {
    final demo = await Demo.create();
    final runtime = demo.runtime();
    final bootstrap = File('${demo.dir}/data/bootstrap.yaml')
      ..createSync(recursive: true)
      ..writeAsStringSync(
        'primary: ${demo.bootstrap.primary}\n'
        'runtime_dir: ${runtime.directory}\n'
        'device_key: keyfile\n'
        'identity_key: file\n'
        // This test process is the app here.
        'admin_executables:\n'
        '  - "${tomSecretsProcessInfo(pid)!.exe}"\n',
      );
    final started = await tomSecretsStartInAppService(
      executable: exe,
      bootstrap: bootstrap.path,
      crypto: const TomSecretsPqcIdentityCrypto(),
    );
    expect(started, isA<TomSecretsInAppStarted>(), reason: '$started');
    final service = (started as TomSecretsInAppStarted).service;
    addTearDown(() => service.process.kill(ProcessSignal.sigkill));

    // No endpoint and no service.json: only the in-app lock tells it runs.
    expect(File(runtime.adminSocket).existsSync(), isFalse);
    expect(File(runtime.clientSocket).existsSync(), isFalse);
    expect(File(runtime.infoFile).existsSync(), isFalse);
    expect(await runtime.inAppRunning(), isTrue);

    final admin = service.admin;
    expect((await admin.request('status'))['inApp'], isTrue);
    await admin.unlock(primaryPassword);
    expect((await admin.request('status'))['locked'], isFalse);

    // A standalone service of the same user starts beside it and serves
    // the programs.
    final standalone = await tomSecretsStartService(
      executable: exe,
      bootstrap: bootstrap.path,
    );
    expect(standalone, isA<TomSecretsStarted>(), reason: '$standalone');
    final info = jsonDecode(File(runtime.infoFile).readAsStringSync()) as Map;
    final standalonePid = info['pid'] as int;
    addTearDown(() => Process.killPid(standalonePid, ProcessSignal.sigkill));
    expect(File(runtime.clientSocket).existsSync(), isTrue);
    // Both are this device: the same identity key.
    expect((standalone as TomSecretsStarted).identity, service.identity);
    Process.killPid(standalonePid);

    // Its log is its own.
    expect(File('${demo.dir}/data/service-app.log').existsSync(), isTrue);

    await service.stop();
    expect(await service.exitCode, 0);
    expect(await runtime.inAppRunning(), isFalse);
  });
}
