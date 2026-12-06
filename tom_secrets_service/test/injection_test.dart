// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Code injected into a granted program (protocol.md 7.1, 7.3; tsm_vuln8):
/// the injection variables a process was started with are measured (by
/// name, never their values), a request carrying one the device does not
/// allow is refused, and a pinned grant pins the program's folder when the
/// user can write it. Demo data and scratch folders only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

/// This process measured as is, with [injection] as its injection
/// variables (the peer the test plays).
final class _Injected implements TomSecretsPeerMeasurer {
  _Injected(this.injection);

  List<String>? injection;
  final TomSecretsPeerMeasurer inner = TomSecretsSystemPeerMeasurer();

  @override
  Future<TomSecretsPeerMeasurement> measure(Socket socket) async {
    final m = await inner.measure(socket);
    if (m is! TomSecretsPeerMeasured) return m;
    final i = m.identity.toJson();
    return TomSecretsPeerMeasured(
      TomSecretsIdentity.fromJson({...i, 'injection': ?injection}),
      binding: m.binding,
    );
  }
}

void main() {
  group('the measurement', () {
    test('a real process: the injection variables it was started with, by '
        'name; none when it carries none', () async {
      Future<List<String>?> measured(Map<String, String> extra) async {
        final dir = Directory.systemTemp.createTempSync('tsminj');
        addTearDown(() => dir.deleteSync(recursive: true));
        final ServerSocket server;
        final String address;
        if (Platform.isWindows) {
          server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
          address = 'tcp:${server.port}';
        } else {
          address = '${dir.path}/peer.sock';
          server = await ServerSocket.bind(
            InternetAddress(address, type: InternetAddressType.unix),
            0,
          );
        }
        addTearDown(server.close);
        final child = await Process.start(Platform.resolvedExecutable, [
          'test/support/peer_child.dart',
          address,
        ], environment: extra);
        addTearDown(() async {
          await child.stdin.close();
          child.kill();
        });
        final childPid = int.parse(
          await child.stdout
              .transform(utf8.decoder)
              .transform(const LineSplitter())
              .first,
        );
        return tomSecretsProcessInfo(childPid)?.injection;
      }

      final clean = Map.of(Platform.environment)
        ..removeWhere((k, _) => tomSecretsIsInjectionVariable(k));
      final injected = await measured({
        'NODE_OPTIONS': '--require /demo/evil.js',
        'PYTHONPATH': '/demo/evil',
      });
      expect(injected, containsAll(['NODE_OPTIONS', 'PYTHONPATH']));
      expect(injected!.join(), isNot(contains('/demo')), reason: 'no value');
      // The parent's own environment is inherited; without injection
      // variables in it, none.
      if (clean.length == Platform.environment.length) {
        expect(await measured(const {}), isEmpty);
      }
    });
  });

  group('the service', () {
    late Demo demo;
    late _Injected peer;
    late TomSecretsAdminClient admin;

    Future<void> start() async {
      await demo.start(peerMeasurer: peer);
      admin = await TomSecretsAdminClient.connect(
        demo.runtime(),
        demo.adminKey,
      );
      addTearDown(admin.close);
      await admin.unlock(primaryPassword);
    }

    Future<TomSecretsClient> client() async {
      final c = await TomSecretsClient.connect(
        clientName: 'demo-injected',
        environment: demo.clientEnvironment(),
      );
      addTearDown(c.close);
      return c;
    }

    setUp(() async {
      demo = await Demo.create();
      peer = _Injected(['NODE_OPTIONS', 'PYTHONPATH']);
    });

    test('a request from a program carrying an injection variable is '
        'refused, naming the variables; audited', () async {
      await start();
      final c = await client();
      await expectLater(
        c.get('team/Api/Token'),
        throwsA(
          isA<TomSecretsClientException>()
              .having((e) => e.kind, 'kind', TomSecretsErrorKind.denied)
              .having((e) => e.details['reason'], 'reason', 'injected')
              .having((e) => e.details['variables'], 'variables', [
                'NODE_OPTIONS',
                'PYTHONPATH',
              ]),
        ),
      );
      final records =
          (await admin.request('audit.query', {
                'from': DateTime.utc(2000).toIso8601String(),
                'to': DateTime.utc(2100).toIso8601String(),
              }))['records']!
              as List;
      expect(
        records.map((r) => (r as Map)['outcome']),
        contains('denied:injected'),
      );
    });

    test('on production the variables the device allows are refused all '
        'the same, and status names the setting ignored (decision 83)', () async {
      await start();
      await admin.request('settings.set', {
        'device': {
          'allowedInjectionVariables': ['NODE_OPTIONS', 'PYTHONPATH'],
        },
      });
      final c = await client();
      await expectLater(
        c.get('team/Api/Token'),
        throwsA(
          isA<TomSecretsClientException>()
              .having((e) => e.details['reason'], 'reason', 'injected')
              .having((e) => e.details['variables'], 'variables', [
                'NODE_OPTIONS',
                'PYTHONPATH',
              ]),
        ),
      );
      final profile = (await admin.request('status'))['securityProfile']!;
      expect(profile, {
        'profile': 'production',
        'ignored': ['allowedInjectionVariables'],
      });
    });

    test('settings.set takes injection variables only', () async {
      await start();
      await expectLater(
        admin.request('settings.set', {
          'device': {
            'allowedInjectionVariables': ['HOME'],
          },
        }),
        throwsA(isA<TomSecretsAdminException>()),
      );
    });

    test('a program whose environment could not be read is served', () async {
      peer.injection = null;
      await start();
      final c = await client();
      expect((await c.get('team/Api/Token')).text, 'demo-api-token');
    });
  });

  group('the folder pin', () {
    late Directory dir;
    late File program;
    final hashes = TomSecretsFileHashes();

    setUp(() {
      dir = Directory.systemTemp.createTempSync('tsmfolder');
      addTearDown(() => dir.deleteSync(recursive: true));
      program = File('${dir.path}/app.py')..writeAsStringSync('import json');
      File('${dir.path}/helper.py').writeAsStringSync('x = 1');
    });

    String? pinned({bool writable = true}) =>
        tomSecretsPinnedState(program.path, hashes, canWrite: (_) => writable);

    test('a writable folder: a module planted, a sibling edited, a folder '
        'added each change what is pinned', () {
      final first = pinned()!;
      expect(first, startsWith('${hashes.hashOf(program.path)} folder:'));
      expect(pinned(), first);
      File('${dir.path}/json.py').writeAsStringSync('evil');
      final planted = pinned()!;
      expect(planted, isNot(first));
      File('${dir.path}/helper.py').writeAsStringSync('x = 2 # edited');
      final edited = pinned()!;
      expect(edited, isNot(planted));
      Directory('${dir.path}/json').createSync();
      expect(pinned(), isNot(edited));
    });

    test('a folder the user cannot write: the program file alone', () {
      expect(pinned(writable: false), hashes.hashOf(program.path));
      File('${dir.path}/json.py').writeAsStringSync('evil');
      expect(pinned(writable: false), hashes.hashOf(program.path));
    });

    test('this user can write a scratch folder; on Linux and macOS not '
        '/usr/bin', () {
      expect(tomSecretsUserCanWrite(dir.path), isTrue);
      if (!Platform.isWindows && tomSecretsOwnUid() != 0) {
        expect(tomSecretsUserCanWrite('/usr/bin'), isFalse);
      }
    });
  });
}
