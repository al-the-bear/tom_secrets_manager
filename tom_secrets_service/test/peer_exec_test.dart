// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A process may not be served another program's grant by connecting and
/// then becoming that program (tsm_vuln2). The fixture `exec_attack.py`
/// connects, forks a driver child and execs into `sleep`, which holds a
/// grant; the child asks for a secret on the inherited socket. The service
/// measures the connection's peer pinned to it (peer_identity.dart) and
/// refuses it: macOS by the pid version of the connection's audit token,
/// Linux by the processes holding the client's end, Windows by the
/// connection's owning process (a socket handed to another process whose
/// owner left). The controls: the program itself, and a fork of it, are
/// served. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart'
    show readTomSecretsPortFile;
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

/// The Python the fixture runs with.
final String _python = Platform.isWindows ? 'py' : 'python3';
final List<String> _pythonArgs = Platform.isWindows ? ['-3'] : [];

final String _fixture = File('test/support/exec_attack.py').absolute.path;

/// The program holding a grant that the fixture becomes.
final String _sleep = Platform.isWindows
    ? ''
    : File('/bin/sleep').resolveSymbolicLinksSync();

bool _pythonThere() {
  try {
    return Process.runSync(_python, [..._pythonArgs, '--version']).exitCode ==
        0;
  } on ProcessException {
    return false;
  }
}

void main() {
  late TomSecretsService service;

  Future<void> grant(String subject) => service.approvals!.addGrant({
    'host': 'demo-host',
    'subject': subject,
    'secret': 'store team',
    'decision': 'allow',
    'pin': 'off',
  });

  /// A grant of the fixture's own scripts: only the controls have it.
  Future<void> grantFixture() => grant(
    // The real path, as the service measures it (a drive mapped with
    // subst on Windows names the same folder).
    'folder ${File(File(_fixture).resolveSymbolicLinksSync()).parent.path}',
  );

  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;
  late Demo demo;

  setUp(() async {
    demo = await Demo.create();
    // The real measurer and the service's own approvals and grants.
    service = await demo.start(
      transport: transport,
      policy: null,
      peerMeasurer: TomSecretsSystemPeerMeasurer(),
    );
    final admin = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(admin.close);
    await admin.unlock(primaryPassword);
    // A grant of the target program.
    if (!Platform.isWindows) await grant('exe $_sleep');
  });

  /// Runs the fixture in [mode]: the service's answers its driver saw.
  Future<String> attack(String mode) async {
    final runtime = demo.runtime(transport);
    final endpoint = Platform.isWindows
        ? 'tcp:${readTomSecretsPortFile(File(runtime.clientPortFile).readAsStringSync())}'
        : runtime.clientSocket;
    final result = await Process.run(_python, [
      ..._pythonArgs,
      _fixture,
      endpoint,
      Platform.isWindows ? service.clientToken : '-',
      Platform.isWindows ? '-' : _sleep,
      'team/Api/Token',
      mode,
    ]).timeout(const Duration(seconds: 60));
    final lines = '${result.stdout}'.trim().split('\n');
    expect(lines.last, isNotEmpty, reason: '${result.stderr}');
    return lines.last;
  }

  test('the program itself is served (the control)', () async {
    await grantFixture();
    expect(await attack('self'), contains('demo-api-token'));
  }, skip: _pythonThere() ? false : 'no python');

  test(
    'connect, fork, exec into a program holding a grant: the sibling '
    'driving the socket is refused, the grant is not served',
    () async {
      final answer = await attack('exec');
      expect(answer, isNot(contains('demo-api-token')));
      // Refused, or (the driver measured before the exec, as itself) asked
      // for an approval of its own program: never served under sleep's grant.
      expect(
        answer,
        anyOf(
          contains('unidentifiable'),
          contains('closed'),
          contains('"pending": "approval"'),
        ),
      );
    },
    skip: Platform.isWindows || !_pythonThere()
        ? 'no exec, or no python'
        : false,
  );

  test(
    'served once, then a child of the program becomes another program '
    'and keeps the socket: the next request is refused (the holders '
    'remembered are looked at again in full)',
    () async {
      await grantFixture();
      final answer = await attack('late');
      expect(
        RegExp('demo-api-token').allMatches(answer).length,
        1,
        reason: 'served once, before the child: $answer',
      );
      expect(answer, anyOf(contains('unidentifiable'), contains('closed')));
    },
    skip: Platform.isWindows || !_pythonThere()
        ? 'no exec, or no python'
        : false,
  );

  test(
    'the same with the socket kept across the exec: refused',
    () async {
      final answer = await attack('exec-inherit');
      expect(answer, isNot(contains('demo-api-token')));
      // Refused, or (the driver measured before the exec, as itself) asked
      // for an approval of its own program: never served under sleep's grant.
      expect(
        answer,
        anyOf(
          contains('unidentifiable'),
          contains('closed'),
          contains('"pending": "approval"'),
        ),
      );
    },
    skip: Platform.isWindows || !_pythonThere()
        ? 'no exec, or no python'
        : false,
  );

  test('a fork of the same program on the connection is served (Linux: '
      'every holder is that program)', () async {
    await grantFixture();
    expect(await attack('fork'), contains('demo-api-token'));
  }, skip: Platform.isLinux && _pythonThere() ? false : 'Linux only');

  test('Windows: a socket handed to another process whose owner left is '
      'refused', () async {
    await grantFixture();
    final answer = await attack('handoff');
    expect(answer, isNot(contains('demo-api-token')));
    expect(answer, anyOf(contains('unidentifiable'), contains('closed')));
  }, skip: Platform.isWindows && _pythonThere() ? false : 'Windows only');

  test(
    'the measurer: a peer that exec\'d after connecting is never '
    'identified as the program it became',
    () async {
      final dir = Directory.systemTemp.createTempSync('tsmexec');
      addTearDown(() => dir.deleteSync(recursive: true));
      final path = '${dir.path}/peer.sock';
      final server = await ServerSocket.bind(
        InternetAddress(path, type: InternetAddressType.unix),
        0,
      );
      addTearDown(server.close);
      final accepted = server.first;
      final child = await Process.start(_python, [
        ..._pythonArgs,
        _fixture,
        path,
        '-',
        _sleep,
        'team/Api/Token',
        'exec',
      ]);
      final socket = await accepted;
      // The parent has exec'd into sleep by now.
      await Future<void>.delayed(const Duration(milliseconds: 800));
      final measurer = TomSecretsSystemPeerMeasurer();
      // The accept-time measurement alone names the connection sleep: the
      // confusion this guards against.
      // (The fixture's process is the connector: it exec'd, its PID stayed.)
      final unpinned = measurer.measureProcess(child.pid);
      expect(
        (unpinned as TomSecretsPeerMeasured).identity.exe,
        _sleep,
        reason: 'the old measurement',
      );
      // Pinned, it is never sleep: refused (Linux: the sibling holding the
      // socket is another program), or measured as the driver itself
      // (macOS: the socket's last user, the sibling that spoke).
      final measured = await measurer.measure(socket);
      switch (measured) {
        case TomSecretsPeerRefused(:final detail):
          expect(detail, anyOf('exec', 'holder', 'no holder', 'no socket'));
        case TomSecretsPeerMeasured(:final identity):
          expect(Platform.isMacOS, isTrue, reason: 'Linux refuses it');
          expect(identity.exe, isNot(_sleep));
          expect(identity.pid, isNot(child.pid));
      }
      socket.destroy();
      await child.exitCode;
    },
    skip: Platform.isWindows || !_pythonThere()
        ? 'no exec, or no python'
        : false,
  );
}
