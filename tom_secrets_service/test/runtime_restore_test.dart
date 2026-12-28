// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The runtime directory made again (protocol.md 3.1): removed while the
/// service runs (logind ending the user's last session, a clean-up of
/// `/tmp`), the service makes the directory, its endpoints and
/// `service.json` again where they were, and a client is served there; one
/// that cannot be made is said once and tried again. Demo data only.
@TestOn('linux || mac-os')
@Timeout(Duration(minutes: 2))
library;

import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';

import 'support/setup.dart';

void main() {
  test('removed while the service runs: made again where it was, and a '
      'client is served there', () async {
    final demo = await Demo.create();
    final runtime = demo.runtime();
    await demo.start(runtimeCheck: const Duration(milliseconds: 100));
    Directory(runtime.directory).deleteSync(recursive: true);
    await waitUntil(
      () =>
          FileSystemEntity.typeSync(runtime.clientSocket, followLinks: false) ==
              FileSystemEntityType.unixDomainSock &&
          File(runtime.infoFile).existsSync(),
      'the runtime directory is made again',
    );
    expect(Directory(runtime.directory).statSync().mode & 0x1ff, 0x1c0);
    final client = await TomSecretsClient.connect(
      clientName: 'demo-client',
      environment: demo.clientEnvironment(),
    );
    addTearDown(client.close);
    // Served (locked: the answer says so, from the service itself).
    await expectLater(
      client.get('primary/Db/Main', wait: false),
      throwsA(
        isA<TomSecretsClientException>().having(
          (e) => e.kind,
          'kind',
          isNot('not_running'),
        ),
      ),
    );
  });

  test('a directory that cannot be made is said once and made once it can '
      'be', () async {
    final demo = await Demo.create();
    final runtime = demo.runtime();
    await demo.start(runtimeCheck: const Duration(milliseconds: 100));
    // A file where the directory was: it cannot be made.
    Directory(runtime.directory).deleteSync(recursive: true);
    File(runtime.directory).writeAsStringSync('');
    final log = File('${demo.bootstrap.dataDirectory}/service.log');
    await waitUntil(
      () => log.readAsStringSync().contains('runtime_directory_gone'),
      'the service says the directory is gone',
    );
    // Said once, not at every check.
    await Future<void>.delayed(const Duration(milliseconds: 500));
    expect(
      'runtime_directory_gone'.allMatches(log.readAsStringSync()).length,
      1,
    );
    File(runtime.directory).deleteSync();
    // The log line comes after the endpoints are bound: wait for it.
    await waitUntil(
      () => log.readAsStringSync().contains('runtime_restored'),
      'made again once it can be',
    );
    expect(
      FileSystemEntity.typeSync(runtime.adminSocket, followLinks: false),
      FileSystemEntityType.unixDomainSock,
    );
  });
}
