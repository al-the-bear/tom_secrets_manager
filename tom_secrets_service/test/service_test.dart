// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The secrets service (part-service, part-protocol, DP-14, DP-15): the
/// runtime directory and its lock, the client endpoint over a Unix socket
/// and over localhost TCP with the client token, the admin channel's mutual
/// challenge and `claim`, unlock and lock, the lock modes, and the device
/// settings container with its key modes. Demo data only.
@TestOn('mac-os || linux')
library;

import 'dart:async';
import 'dart:collection';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';
import 'support/siblings.dart';

/// A raw protocol connection: frames in, frames out.
final class Raw {
  Raw._(this.socket) {
    socket.listen(
      (bytes) {
        for (final f in reader.add(bytes)) {
          final m = tomSecretsDecodePayload(f.payload);
          if (waiting.isNotEmpty) {
            waiting.removeFirst().complete(m);
          } else {
            queue.add(m);
          }
        }
      },
      onDone: () {
        closed.complete();
        while (waiting.isNotEmpty) {
          waiting.removeFirst().completeError(StateError('closed'));
        }
      },
    );
  }

  static Future<Raw> connect(
    TomSecretsRuntime runtime, {
    bool admin = false,
  }) async {
    final socket = runtime.transport == TomSecretsTransport.unix
        ? await Socket.connect(
            InternetAddress(
              admin ? runtime.adminSocket : runtime.clientSocket,
              type: InternetAddressType.unix,
            ),
            0,
          )
        : await Socket.connect(
            InternetAddress.loopbackIPv4,
            readTomSecretsPortFile(
              File(
                admin ? runtime.adminPortFile : runtime.clientPortFile,
              ).readAsStringSync(),
            )!,
          );
    addTearDown(socket.destroy);
    return Raw._(socket);
  }

  final Socket socket;
  final TomSecretsFrameReader reader = TomSecretsFrameReader(
    maxPayload: tomSecretsMaxAnswerPayload,
  );
  final Queue<Map<String, Object?>> queue = Queue();
  final Queue<Completer<Map<String, Object?>>> waiting = Queue();
  final Completer<void> closed = Completer();

  void send(Map<String, Object?> m) => socket.add(tomSecretsJsonFrame(m));

  Future<Map<String, Object?>> next() {
    if (queue.isNotEmpty) return Future.value(queue.removeFirst());
    final c = Completer<Map<String, Object?>>();
    waiting.add(c);
    return c.future.timeout(const Duration(seconds: 10));
  }
}

Map<String, Object?> hello([Map<String, Object?> extra = const {}]) => {
  'op': 'hello',
  'protocol': 1,
  'client': {'name': 'demo', 'version': '1', 'language': 'dart'},
  ...extra,
};

void main() {
  group('the runtime directory', () {
    test('made 0700 at the start; one instance only; endpoints, service.json '
        'and the lock gone at the stop', () async {
      final demo = await Demo.create();
      final service = await demo.start();
      final runtime = demo.runtime();
      final stat = FileStat.statSync(runtime.directory);
      expect(stat.mode & 0x1FF, 0x1C0, reason: 'mode 0700');
      expect(
        FileSystemEntity.typeSync(runtime.clientSocket),
        FileSystemEntityType.unixDomainSock,
      );
      final info = jsonDecode(File(runtime.infoFile).readAsStringSync()) as Map;
      expect(info['pid'], pid);
      expect(info['start'], service.startedAt);
      expect(info['protocol'], 1);
      expect(info['client'], {'socket': runtime.clientSocket});

      await expectLater(demo.start(), throwsA(isA<TomSecretsAlreadyRunning>()));
      await service.stop();
      expect(File(runtime.infoFile).existsSync(), isFalse);
      expect(
        FileSystemEntity.typeSync(runtime.clientSocket),
        FileSystemEntityType.notFound,
      );
      final again = await demo.start();
      expect(again.isLocked, isTrue, reason: 'the lock was released');
    });

    test('a directory open to others is refused; a dead instance\'s socket '
        'is removed after the lock is taken', () async {
      final demo = await Demo.create();
      final runtime = demo.runtime();
      Directory(runtime.directory).createSync(recursive: true);
      Process.runSync('chmod', ['755', runtime.directory]);
      await expectLater(
        demo.start(),
        throwsA(isA<TomSecretsRuntimeException>()),
      );
      Process.runSync('chmod', ['700', runtime.directory]);
      File(runtime.clientSocket).writeAsStringSync('stale');
      final service = await demo.start();
      expect(
        FileSystemEntity.typeSync(runtime.clientSocket),
        FileSystemEntityType.unixDomainSock,
      );
      expect(service.isLocked, isTrue);
    });
  });

  group('the data directory', () {
    test('a looser one is made the user\'s alone at the start: the folder '
        '0700, its files 0600; the start logs how many it tightened', () async {
      final demo = await Demo.create();
      final data = demo.bootstrap.dataDirectory;
      Directory('$data/cache').createSync(recursive: true);
      File('$data/agent_keys.json').writeAsStringSync('{}');
      for (final (path, mode) in [
        (data, '755'),
        ('$data/cache', '755'),
        ('$data/agent_keys.json', '644'),
      ]) {
        Process.runSync('chmod', [mode, path]);
      }
      final service = await demo.start();
      expect(FileStat.statSync(data).mode & 0x1FF, 0x1C0, reason: '0700');
      expect(FileStat.statSync('$data/cache').mode & 0x1FF, 0x1C0);
      expect(
        FileStat.statSync('$data/agent_keys.json').mode & 0x1FF,
        0x180,
        reason: '0600',
      );
      await service.stop();
      final log = File(demo.bootstrap.logFile).readAsStringSync();
      expect(log, contains('data_directory_tightened'));
      expect(log, contains('entries=3'));
    });

    test('a fresh one is created 0700', () async {
      final demo = await Demo.create();
      final data = demo.bootstrap.dataDirectory;
      if (Directory(data).existsSync()) {
        Directory(data).deleteSync(recursive: true);
      }
      await demo.start();
      expect(FileStat.statSync(data).mode & 0x1FF, 0x1C0);
    });
  }, testOn: 'mac-os || linux');

  test('the admins: tsm and the app beside the service, the app of the '
      'distribution around it, the bootstrap\'s admin_executables', () {
    final root = Directory.systemTemp.createTempSync('tsmdist');
    addTearDown(() => root.deleteSync(recursive: true));
    final macos = Platform.isMacOS;
    final ext = Platform.isWindows ? '.exe' : '';
    final appDir = macos
        ? '${root.path}/Tom Secrets Manager.app/Contents/MacOS'
        : '${root.path}/app';
    final toolsDir = macos
        ? '${root.path}/Tom Secrets Manager.app/Contents/Resources/tsm/bin'
        : '$appDir/tsm/bin';
    final app = File('$appDir/tom_secrets_app$ext')
      ..createSync(recursive: true);
    final service = File('$toolsDir/tom_secrets_service$ext')
      ..createSync(recursive: true);
    final tsm = File('$toolsDir/tsm$ext')..createSync();
    final admins = tomSecretsAdminExecutables(
      service.path,
      TomSecretsBootstrap(
        primary: 'file:/demo/primary.kdbx',
        dataDirectory: '${root.path}/data',
        adminExecutables: ['${root.path}/dev/tom_secrets_app$ext'],
      ),
    );
    expect(admins, contains(app.resolveSymbolicLinksSync()));
    expect(admins, contains(tsm.resolveSymbolicLinksSync()));
    expect(admins, contains('${root.path}/dev/tom_secrets_app$ext'));
  });

  test('a service installed on its own (tsm_d12) admits the apps its install '
      'record names', () {
    final root = Directory.systemTemp.createTempSync('tsminstalled');
    addTearDown(() => root.deleteSync(recursive: true));
    final ext = Platform.isWindows ? '.exe' : '';
    final service = File('${root.path}/bin/tom_secrets_service$ext')
      ..createSync(recursive: true);
    final app = File('${root.path}/elsewhere/tom_secrets_app$ext')
      ..createSync(recursive: true);
    TomSecretsUserInstall(
      directory: root.path,
      version: '0.2.18',
      installed: DateTime.utc(2026, 11, 26),
      apps: [app.path],
    ).writeRecord();
    final admins = tomSecretsAdminExecutables(
      service.path,
      TomSecretsBootstrap(
        primary: 'file:/demo/primary.kdbx',
        dataDirectory: '${root.path}/data',
      ),
    );
    expect(admins, contains(app.resolveSymbolicLinksSync()));
    File('${root.path}/$tomSecretsUserInstallRecord').writeAsStringSync('no');
    expect(
      tomSecretsAdminExecutables(
        service.path,
        TomSecretsBootstrap(
          primary: 'file:/demo/primary.kdbx',
          dataDirectory: '${root.path}/data',
        ),
      ),
      isNot(contains(app.resolveSymbolicLinksSync())),
      reason: 'a record that cannot be read admits nothing',
    );
  });

  test('a service installed on its own takes the browser host, the helpers '
      'and the passkey plugin from the tools folders of the apps its record '
      'names too (Windows starts the plugin from the app\'s package)', () {
    final root = Directory.systemTemp.createTempSync('tsminstalled');
    addTearDown(() => root.deleteSync(recursive: true));
    final ext = Platform.isWindows ? '.exe' : '';
    final service = File('${root.path}/bin/tom_secrets_service$ext')
      ..createSync(recursive: true);
    final appDir = Platform.isMacOS
        ? '${root.path}/App.app/Contents/MacOS'
        : '${root.path}/app';
    final tools = Platform.isMacOS
        ? '${root.path}/App.app/Contents/Resources/tsm/bin'
        : '${root.path}/app/tsm/bin';
    final app = File('$appDir/tom_secrets_app$ext')
      ..createSync(recursive: true);
    final plugin = File('$tools/$tomSecretsPasskeyPluginName$ext')
      ..createSync(recursive: true);
    final host = File('$tools/$tomSecretsBrowserHostName$ext')
      ..createSync(recursive: true);
    TomSecretsUserInstall(
      directory: root.path,
      version: '0.2.18',
      installed: DateTime.utc(2026, 11, 26),
      apps: [app.path],
    ).writeRecord();
    final lookup = tomSecretsLookupExecutables(service.path);
    expect(lookup.passkeyPlugins, contains(plugin.resolveSymbolicLinksSync()));
    expect(lookup.browserHosts, contains(host.resolveSymbolicLinksSync()));
    expect(
      lookup.passkeyPlugins,
      contains(
        tomSecretsRealPath(
          '${root.path}/bin/'
          '$tomSecretsPasskeyPluginName$ext',
          null,
        ),
      ),
    );
  });

  group('the admin channel', () {
    test('the mutual challenge matches protocol/vectors/hmac.json', () {
      final vectors =
          jsonDecode(File('${clientVectors()}/hmac.json').readAsStringSync())
              as Map;
      for (final c in (vectors['cases'] as List).cast<Map>()) {
        final key = base64.decode(c['adminKey'] as String);
        final sn = base64.decode(c['serviceNonce'] as String);
        final an = base64.decode(c['adminNonce'] as String);
        final start = c['serviceStart'] as int;
        expect(
          base64.encode(
            tomSecretsChallengeMac(key, tomSecretsAdminLabel, sn, an, start),
          ),
          c['mac'],
          reason: '${c['name']}',
        );
        expect(
          base64.encode(
            tomSecretsChallengeMac(key, tomSecretsServiceLabel, sn, an, start),
          ),
          c['mac2'],
        );
      }
      expect(tomSecretsAuthDelay(0), Duration.zero);
      expect(tomSecretsAuthDelay(1), const Duration(seconds: 1));
      expect(tomSecretsAuthDelay(3), const Duration(seconds: 4));
      expect(tomSecretsAuthDelay(20), const Duration(seconds: 60));
    });

    test('the right key: authed, mac2 checked; a wrong key: denied bad_mac, '
        'the connection closed, the next attempt delayed', () async {
      final demo = await Demo.create();
      final delays = <int>[];
      await demo.start(
        authDelay: (n) {
          delays.add(n);
          return Duration(milliseconds: 5 * n);
        },
      );
      final admin = await TomSecretsAdminClient.connect(
        demo.runtime(),
        demo.adminKey,
      );
      final status = await admin.request('status');
      expect(status['locked'], isTrue);
      expect(status['protocol'], 1);
      await admin.close();

      await expectLater(
        TomSecretsAdminClient.connect(demo.runtime(), tomSecretsRandomBytes()),
        throwsA(
          isA<TomSecretsAdminException>()
              .having((e) => e.kind, 'kind', 'denied')
              .having((e) => e.details['reason'], 'reason', 'bad_mac'),
        ),
      );
      await expectLater(
        TomSecretsAdminClient.connect(demo.runtime(), tomSecretsRandomBytes()),
        throwsA(isA<TomSecretsAdminException>()),
      );
      expect(delays, [0, 0, 1], reason: 'failures counted into the delay');

      final raw = await Raw.connect(demo.runtime(), admin: true);
      expect((await raw.next())['op'], 'challenge');
      raw.send({'op': 'status', 'id': 1});
      final refused = await raw.next();
      expect(refused['kind'], 'malformed');
      await raw.closed.future;
    });

    test('an endpoint that proves no identity key gets no auth: the admin '
        'key\'s proof is never sent to it', () async {
      // A fake "service" that would answer authed with a made-up mac2 (the
      // mac2 check itself is tested in tom_secrets_client).
      final demo = await Demo.create();
      final runtime = demo.runtime();
      await runtime.prepare();
      final server = await ServerSocket.bind(
        InternetAddress(runtime.adminSocket, type: InternetAddressType.unix),
        0,
      );
      addTearDown(server.close);
      // It passes the check of who answers (this user's socket, this very
      // process): what it lacks is the key.
      tomSecretsOwnerOnly([runtime.adminSocket]);
      final got = <List<int>>[];
      server.listen((s) {
        s.add(
          tomSecretsJsonFrame({
            'op': 'challenge',
            'serviceNonce': base64.encode(tomSecretsRandomBytes()),
            'serviceStart': 1,
            'protocol': 1,
            'service': {'version': 'impostor'},
          }),
        );
        s.listen((bytes) {
          got.add(bytes);
          s.add(
            tomSecretsJsonFrame({
              'op': 'authed',
              'mac2': base64.encode(tomSecretsRandomBytes()),
            }),
          );
        });
      });
      await expectLater(
        TomSecretsAdminClient.connect(runtime, demo.adminKey),
        throwsA(
          isA<TomSecretsAdminException>().having(
            (e) => e.details['reason'],
            'reason',
            'no_identity',
          ),
        ),
      );
      expect(got, isEmpty);
    });

    test('claim: a wrong password is denied; the right one, locked or '
        'unlocked, issues a key of the claiming program alone: the '
        'starter\'s key and the other program\'s stay, its own earlier '
        'claim is revoked', () async {
      final demo = await Demo.create();
      final programs = ProgramPeerMeasurer('/opt/tsm/bin/tsm');
      final service = await demo.start(peerMeasurer: programs);
      final runtime = demo.runtime();
      await expectLater(
        TomSecretsAdminClient.claim(runtime, password: 'wrong'),
        throwsA(
          isA<TomSecretsAdminException>().having(
            (e) => e.details['reason'],
            'reason',
            'bad_password',
          ),
        ),
      );
      // The manager app holds the starter's key.
      programs.exe = '/Applications/Tom Secrets Manager.app/tom_secrets_app';
      final app = await TomSecretsAdminClient.connect(runtime, demo.adminKey);
      // tsm, which cannot read the app's keychain item, claims its own.
      programs.exe = '/opt/tsm/bin/tsm';
      final (claimer, tsmKey) = await TomSecretsAdminClient.claim(
        runtime,
        password: primaryPassword,
      );
      expect(tsmKey, hasLength(32));
      expect(tsmKey, isNot(demo.adminKey));
      await claimer.unlock(primaryPassword);
      expect(service.isLocked, isFalse);
      // The app's connection and key are untouched.
      expect(app.isClosed, isFalse);
      expect((await app.request('status'))['locked'], isFalse);
      final tsmAgain = await TomSecretsAdminClient.connect(runtime, tsmKey);
      // A key is the program's: the app cannot prove tsm's.
      programs.exe = '/Applications/Tom Secrets Manager.app/tom_secrets_app';
      await expectLater(
        TomSecretsAdminClient.connect(runtime, tsmKey),
        throwsA(isA<TomSecretsAdminException>()),
      );
      final appAgain = await TomSecretsAdminClient.connect(
        runtime,
        demo.adminKey,
      );
      // tsm claims again (unlocked too): its first claimed key is revoked
      // and its admins dropped; the app's stay.
      programs.exe = '/opt/tsm/bin/tsm';
      final (_, newer) = await TomSecretsAdminClient.claim(
        runtime,
        password: primaryPassword,
      );
      expect(newer, isNot(tsmKey));
      for (var i = 0; i < 100 && !tsmAgain.isClosed; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 50));
      }
      expect(tsmAgain.isClosed, isTrue, reason: 'the old key\'s admin dropped');
      await expectLater(
        TomSecretsAdminClient.connect(runtime, tsmKey),
        throwsA(isA<TomSecretsAdminException>()),
        reason: 'tsm\'s old key is revoked',
      );
      expect(appAgain.isClosed, isFalse);
      expect((await appAgain.request('status'))['locked'], isFalse);
      await appAgain.close();
      await app.close();
    });

    test('keychain.take: the First run\'s secrets, from the app only, while '
        'locked, only the First run\'s handles', () async {
      final demo = await Demo.create();
      final keychain = TomInMemorySecretStore();
      final programs = ProgramPeerMeasurer(
        '/Applications/Tom Secrets Manager.app/tom_secrets_app',
      );
      await demo.start(peerMeasurer: programs, keychain: keychain);
      final runtime = demo.runtime();
      final app = await TomSecretsAdminClient.connect(runtime, demo.adminKey);
      Future<String?> reason(Map<String, Object?> args) async {
        try {
          await app.request('keychain.take', args);
          return null;
        } on TomSecretsAdminException catch (e) {
          return e.details['reason'] as String?;
        }
      }

      expect(
        await reason({
          'secrets': {'tsm.github-app.session': 'demo'},
        }),
        'secrets',
      );
      expect(await reason({'secrets': {}}), 'secrets');
      expect(
        await reason({
          'secrets': {
            'tsm.key-file.0123456789abcdef': 'ZGVtby1rZXktZmlsZQ==',
            'tsm.github-token.demo:vault': 'demo-token',
            'tsm.device-settings.demo-host': 'demo-container-key',
          },
        }),
        isNull,
      );
      expect(await keychain.read('tsm.github-token.demo:vault'), 'demo-token');
      expect(
        await keychain.read('tsm.device-settings.demo-host'),
        'demo-container-key',
      );
      // tsm never hands secrets over.
      programs.exe = '/opt/tsm/bin/tsm';
      final (tsm, _) = await TomSecretsAdminClient.claim(
        runtime,
        password: primaryPassword,
      );
      await expectLater(
        tsm.request('keychain.take', {
          'secrets': {'tsm.key-file.0123456789abcdef': 'x'},
        }),
        throwsA(
          isA<TomSecretsAdminException>().having(
            (e) => e.details['reason'],
            'reason',
            'wrong_executable',
          ),
        ),
      );
      // Once unlocked, nothing is taken.
      await app.unlock(primaryPassword);
      expect(
        await reason({
          'secrets': {'tsm.key-file.0123456789abcdef': 'x'},
        }),
        'unlocked',
      );
      expect(
        await keychain.read('tsm.key-file.0123456789abcdef'),
        'ZGVtby1rZXktZmlsZQ==',
      );
      await tsm.close();
      await app.close();
    });

    test('unlock: a wrong password denied; the right one opens the primary '
        'and the vault it names; status, lock and shutdown', () async {
      final demo = await Demo.create();
      final service = await demo.start();
      final admin = await TomSecretsAdminClient.connect(
        demo.runtime(),
        demo.adminKey,
      );
      await admin.request('subscribe');
      final events = <String>[];
      admin.events.listen((e) => events.add(e['op']! as String));
      await expectLater(
        admin.unlock('wrong'),
        throwsA(
          isA<TomSecretsAdminException>().having(
            (e) => e.details['reason'],
            'reason',
            'bad_password',
          ),
        ),
      );
      await admin.unlock(primaryPassword);
      final status = await admin.request('status');
      expect(status['locked'], isFalse);
      expect((status['stores'] as List).map((s) => (s as Map)['name']), [
        'primary',
        'team',
      ]);
      expect((status['stores'] as List).map((s) => (s as Map)['state']), [
        'current',
        'current',
      ]);
      expect((status['stores'] as List).map((s) => (s as Map)['source']), [
        'file',
        'file',
      ]);
      expect(status['lockMode'], 'b', reason: 'lock mode (b), on idle');
      expect(await admin.request('reload'), {'op': 'ok', 'id': isA<int>()});
      expect(status['expiring'], isEmpty);
      await admin.request('lock');
      await expectLater(
        admin.request('reload'),
        throwsA(
          isA<TomSecretsAdminException>().having(
            (e) => e.kind,
            'kind',
            'locked',
          ),
        ),
      );
      expect(service.isLocked, isTrue);
      await Future<void>.delayed(const Duration(milliseconds: 20));
      expect(events, containsAllInOrder(['unlocked', 'locked']));
      await admin.request('shutdown');
      await service.done;
      expect(File(demo.runtime().infoFile).existsSync(), isFalse);
    });

    test('a .tsmx primary with a key file: its key file and repository key '
        'from the keychain, the master password alone unlocks; the '
        'service\'s own write keeps it .tsmx and AES-256-GCM', () async {
      final demo = await Demo.create(deviceKey: TomSecretsDeviceKeyMode.vault);
      final keyFile = TomSecretsKeyFile.generate().toBytes();
      final repositoryKey = TomSecretsRepositoryKey.generate();
      final path = '${demo.dir}/primary.kdbx.tsmx';
      final locator = TomSecretsVaultLocator.parse('file:$path');
      final primary = tomSecretsNewVault(
        tomSecretsVaultCredentials(password: primaryPassword, keyFile: keyFile),
        'primary',
        argon2: testArgon2,
      );
      File(path).writeAsBytesSync(
        await tomSecretsEncodeStored(
          locator.text,
          primary,
          outerKey: repositoryKey.toBase64(),
          cipher: TomSecretsOuterCipher.aes256Gcm,
        ),
      );
      demo.bootstrap = TomSecretsBootstrap(
        primary: locator.text,
        dataDirectory: '${demo.dir}/data',
        deviceKey: TomSecretsDeviceKeyMode.vault,
      );
      final keychain = TomInMemorySecretStore();
      await keychain.write(locator.keyFileHandle, base64.encode(keyFile));
      await keychain.write(
        locator.repositoryKeyHandle,
        repositoryKey.toBase64(),
      );
      final service = await demo.start(keychain: keychain);
      final admin = await TomSecretsAdminClient.connect(
        demo.runtime(),
        demo.adminKey,
      );
      await admin.unlock(primaryPassword);
      expect(service.isLocked, isFalse);
      // The vault mode wrote the device settings key into the primary.
      final written = File(path).readAsBytesSync();
      expect(tomSecretsOuterCipherOf(written), TomSecretsOuterCipher.aes256Gcm);
      final reread = await tomSecretsDecodeStored(
        locator.text,
        written,
        tomSecretsVaultCredentials(password: primaryPassword, keyFile: keyFile),
        outerKey: repositoryKey.toBase64(),
      );
      expect(
        reread.body.rootGroup.getAllEntries().map((e) => e.label),
        contains('device'),
      );
      await admin.request('lock');

      // Without the key file in the keychain, the password alone is wrong.
      await keychain.delete(locator.keyFileHandle);
      await expectLater(
        admin.unlock(primaryPassword),
        throwsA(
          isA<TomSecretsAdminException>().having(
            (e) => e.details['reason'],
            'reason',
            'bad_password',
          ),
        ),
      );
      await admin.unlock(primaryPassword, keyFile: keyFile);
      expect(service.isLocked, isFalse);
    });

    test('claim on a locked service whose .tsmx primary needs the '
        'keychain\'s key file and repository key: the claim takes them as '
        'the unlock does; without them the claim is answered, the service '
        'keeps running', () async {
      final demo = await Demo.create(deviceKey: TomSecretsDeviceKeyMode.vault);
      final keyFile = TomSecretsKeyFile.generate().toBytes();
      final repositoryKey = TomSecretsRepositoryKey.generate();
      final path = '${demo.dir}/primary.kdbx.tsmx';
      final locator = TomSecretsVaultLocator.parse('file:$path');
      final primary = tomSecretsNewVault(
        tomSecretsVaultCredentials(password: primaryPassword, keyFile: keyFile),
        'primary',
        argon2: testArgon2,
      );
      File(path).writeAsBytesSync(
        await tomSecretsEncodeStored(
          locator.text,
          primary,
          outerKey: repositoryKey.toBase64(),
        ),
      );
      demo.bootstrap = TomSecretsBootstrap(
        primary: locator.text,
        dataDirectory: '${demo.dir}/data',
        deviceKey: TomSecretsDeviceKeyMode.vault,
      );
      final keychain = TomInMemorySecretStore();
      await keychain.write(locator.keyFileHandle, base64.encode(keyFile));
      await keychain.write(
        locator.repositoryKeyHandle,
        repositoryKey.toBase64(),
      );
      final programs = ProgramPeerMeasurer('/opt/tsm/bin/tsm');
      final service = await demo.start(
        keychain: keychain,
        peerMeasurer: programs,
      );
      final runtime = demo.runtime();
      // The master password alone: the key file and the repository key are
      // the keychain's, as at the unlock.
      final (claimer, key) = await TomSecretsAdminClient.claim(
        runtime,
        password: primaryPassword,
      );
      expect(key, hasLength(32));
      await claimer.unlock(primaryPassword);
      expect(service.isLocked, isFalse);
      await claimer.request('lock');

      // The repository key gone from the keychain: the primary does not
      // open; the claim is refused with a reason, and the service runs on.
      await keychain.delete(locator.repositoryKeyHandle);
      await expectLater(
        TomSecretsAdminClient.claim(runtime, password: primaryPassword),
        throwsA(
          isA<TomSecretsAdminException>().having(
            (e) => e.details['reason'],
            'reason',
            'needs_key',
          ),
        ),
      );
      final again = await TomSecretsAdminClient.connect(runtime, demo.adminKey);
      expect((await again.request('status'))['locked'], isTrue);
    });

    test('an unlock missing the primary\'s repository key is needs_key '
        'naming it, one missing the key file says this device holds none; '
        'both given from the emergency sheet unlock and are kept '
        '(tsm_do16b)', () async {
      final demo = await Demo.create(deviceKey: TomSecretsDeviceKeyMode.vault);
      final keyFile = TomSecretsKeyFile.generate().toBytes();
      final repositoryKey = TomSecretsRepositoryKey.generate();
      final path = '${demo.dir}/primary.kdbx.tsmx';
      final locator = TomSecretsVaultLocator.parse('file:$path');
      final primary = tomSecretsNewVault(
        tomSecretsVaultCredentials(password: primaryPassword, keyFile: keyFile),
        'primary',
        argon2: testArgon2,
      );
      File(path).writeAsBytesSync(
        await tomSecretsEncodeStored(
          locator.text,
          primary,
          outerKey: repositoryKey.toBase64(),
        ),
      );
      demo.bootstrap = TomSecretsBootstrap(
        primary: locator.text,
        dataDirectory: '${demo.dir}/data',
        deviceKey: TomSecretsDeviceKeyMode.vault,
      );
      // The keychain lost both (tsm_do16b: a test run deleted them).
      final keychain = TomInMemorySecretStore();
      final service = await demo.start(keychain: keychain);
      final admin = await TomSecretsAdminClient.connect(
        demo.runtime(),
        demo.adminKey,
      );
      Matcher refused(String reason, String key, Object? value) => throwsA(
        isA<TomSecretsAdminException>()
            .having((e) => e.kind, 'kind', 'denied')
            .having((e) => e.details['reason'], 'reason', reason)
            .having((e) => e.details[key], key, value),
      );
      await expectLater(
        admin.request('unlock', {'password': primaryPassword}),
        refused('needs_key', 'key', 'repositoryKey'),
      );
      expect(service.isLocked, isTrue);
      // The repository key alone: the key file is still missing.
      await expectLater(
        admin.request('unlock', {
          'password': primaryPassword,
          'outerKey': repositoryKey.toBase64(),
        }),
        refused('bad_password', 'keyFileHeld', false),
      );
      expect(await keychain.read(locator.repositoryKeyHandle), isNull);
      await admin.request('unlock', {
        'password': primaryPassword,
        'keyFile': base64.encode(keyFile),
        'outerKey': repositoryKey.toBase64(),
      });
      expect(service.isLocked, isFalse);
      expect(
        await keychain.read(locator.repositoryKeyHandle),
        repositoryKey.toBase64(),
      );
      expect(
        await keychain.read(locator.keyFileHandle),
        base64.encode(keyFile),
      );
      await admin.request('lock');
      // Kept: the master password alone unlocks again.
      await admin.unlock(primaryPassword);
      expect(service.isLocked, isFalse);
    });

    test('a vault whose key does not open is needs_unlock; unlockStore opens '
        'it with its own password', () async {
      final demo = await Demo.create();
      // The team vault gets another password; the primary still names the
      // old one.
      final team = await KdbxFormat().read(
        File(demo.teamPath).readAsBytesSync(),
        Credentials(ProtectedValue.fromString(teamPassword)),
      );
      team.credentials = Credentials(ProtectedValue.fromString('changed-pw'));
      File(demo.teamPath).writeAsBytesSync(await team.save());
      await demo.start();
      final admin = await TomSecretsAdminClient.connect(
        demo.runtime(),
        demo.adminKey,
      );
      await admin.unlock(primaryPassword);
      final status = await admin.request('status');
      expect((status['stores'] as List).map((s) => (s as Map)['state']), [
        'current',
        'needs_unlock',
      ]);
      final client = await TomSecretsClient.connect(
        environment: demo.clientEnvironment(),
      );
      addTearDown(client.close);
      await expectLater(
        client.get('team/Api/Token'),
        throwsA(
          isA<TomSecretsClientException>().having(
            (e) => e.kind,
            'kind',
            TomSecretsErrorKind.needsUnlock,
          ),
        ),
      );
      await admin.request('unlockStore', {
        'store': 'team',
        'password': 'changed-pw',
      });
      expect((await client.get('team/Api/Token')).text, 'demo-api-token');
    });
  });

  group('the client endpoint', () {
    test('hello, then get and getMany through the client library', () async {
      final demo = await Demo.create();
      await demo.start();
      final admin = await TomSecretsAdminClient.connect(
        demo.runtime(),
        demo.adminKey,
      );
      await admin.unlock(primaryPassword);
      final client = await TomSecretsClient.connect(
        clientName: 'demo-client',
        environment: demo.clientEnvironment(),
      );
      addTearDown(client.close);
      final value = await client.get('primary/Db/Main');
      expect(value.text, 'demo-db-pw');
      expect(value.entry.store, 'primary');
      expect(value.entry.source, TomSecretSource.file, reason: 'a file: vault');
      expect(value.version.revision, hasLength(40));
      final many = await client.getMany([
        const TomSecretRequest('primary/Db/Main'),
        const TomSecretRequest('team/Api/Token'),
        const TomSecretRequest('primary/Nope'),
      ]);
      expect(many[0].value!.text, 'demo-db-pw');
      expect(many[1].value!.text, 'demo-api-token');
      expect(many[2].error!.kind, TomSecretsErrorKind.notFound);
      await expectLater(
        client.get('primary/Db/Main#KPEX_PASSKEY_PRIVATE_KEY_PEM'),
        throwsA(
          isA<TomSecretsClientException>().having(
            (e) => e.reason,
            'reason',
            'reserved_field',
          ),
        ),
      );
    });

    test('the default policy refuses every value', () async {
      final demo = await Demo.create();
      await demo.start(policy: const TomSecretsDenyAllPolicy());
      final admin = await TomSecretsAdminClient.connect(
        demo.runtime(),
        demo.adminKey,
      );
      await admin.unlock(primaryPassword);
      final client = await TomSecretsClient.connect(
        environment: demo.clientEnvironment(),
      );
      addTearDown(client.close);
      await expectLater(
        client.get('primary/Db/Main'),
        throwsA(
          isA<TomSecretsClientException>()
              .having((e) => e.kind, 'kind', TomSecretsErrorKind.denied)
              .having((e) => e.reason, 'reason', 'no_approver'),
        ),
      );
    });

    test('locked: no admin, locked at once; an admin subscribed, '
        'unlock_needed and progress, the answer after the unlock', () async {
      final demo = await Demo.create();
      await demo.start();
      final client = await TomSecretsClient.connect(
        environment: demo.clientEnvironment(),
      );
      addTearDown(client.close);
      await expectLater(
        client.get('primary/Db/Main'),
        throwsA(
          isA<TomSecretsClientException>().having(
            (e) => e.kind,
            'kind',
            TomSecretsErrorKind.locked,
          ),
        ),
      );
      final admin = await TomSecretsAdminClient.connect(
        demo.runtime(),
        demo.adminKey,
      );
      await admin.request('subscribe');
      final needed = admin.events.firstWhere((e) => e['op'] == 'unlock_needed');
      final pending = <String>[];
      final answer = client.get(
        'primary/Db/Main',
        onProgress: (p) => pending.add(p.pending.name),
      );
      final event = await needed;
      final identity = event['identity']! as Map;
      expect(identity['kind'], 'script', reason: 'the measured test process');
      expect(identity['uid'], tomSecretsOwnUid());
      await admin.unlock(primaryPassword);
      expect((await answer).text, 'demo-db-pw');
      expect(pending, ['unlock']);
    });

    test('protocol rules on raw frames: the first frame is hello, another '
        'protocol is unsupported, an unknown op keeps the connection, a '
        'duplicate id is refused, an oversized frame closes', () async {
      final demo = await Demo.create();
      await demo.start();
      final runtime = demo.runtime();

      var raw = await Raw.connect(runtime);
      raw.send({'op': 'get', 'id': 1, 'ref': 'x/y'});
      expect((await raw.next())['kind'], 'malformed');
      await raw.closed.future;

      raw = await Raw.connect(runtime);
      raw.send(hello({'protocol': 2}));
      final unsupported = await raw.next();
      expect(unsupported['kind'], 'unsupported');
      expect((unsupported['details']! as Map)['protocols'], [1]);
      await raw.closed.future;

      raw = await Raw.connect(runtime);
      raw.send(hello());
      final welcome = await raw.next();
      expect(welcome['op'], 'welcome');
      expect(welcome['host'], 'demo-host');
      expect(welcome['features'], tomSecretsServiceFeatures);
      // A hello without the features binary and getFile: getFile refused.
      raw.send({'op': 'getFile', 'id': 7, 'ref': 'x/y'});
      expect(await raw.next(), containsPair('kind', 'unsupported'));
      raw.send({'op': 'get', 'id': 8, 'ref': 'primary/Db/Main', 'wait': false});
      expect(await raw.next(), containsPair('kind', 'locked'));
      raw.send({'op': 'get', 'id': 1 << 54, 'ref': 'x/y'});
      expect(await raw.next(), containsPair('kind', 'malformed'));
      await raw.closed.future;

      raw = await Raw.connect(runtime);
      raw.send(hello());
      await raw.next();
      final header = ByteData(5)
        ..setUint32(0, tomSecretsMaxRequestPayload + 1)
        ..setUint8(4, 0);
      raw.socket.add(header.buffer.asUint8List());
      await raw.closed.future.timeout(const Duration(seconds: 5));
    });

    test('over TCP (Windows): ports and the client token in the runtime '
        'directory; a wrong token is denied bad_token', () async {
      final demo = await Demo.create();
      final service = await demo.start(transport: TomSecretsTransport.tcp);
      final runtime = demo.runtime(TomSecretsTransport.tcp);
      final token = File(runtime.clientTokenFile).readAsStringSync().trim();
      expect(token, service.clientToken);
      expect(base64.decode(token), hasLength(32));

      var raw = await Raw.connect(runtime);
      raw.send(hello({'token': 'not-the-token'}));
      final denied = await raw.next();
      expect(denied['kind'], 'denied');
      expect((denied['details']! as Map)['reason'], 'bad_token');
      await raw.closed.future;

      final admin = await TomSecretsAdminClient.connect(
        runtime,
        demo.adminKey,
        trust: Platform.isWindows
            ? const TomSecretsServiceTrust()
            : tcpAnywhereTrust,
      );
      await admin.unlock(primaryPassword);
      raw = await Raw.connect(runtime);
      raw.send(hello({'token': token}));
      expect((await raw.next())['op'], 'welcome');
      raw.send({'op': 'get', 'id': 1, 'ref': 'team/Api/Token'});
      final value = await raw.next();
      expect(value['op'], 'value');
      expect(value['value'], 'demo-api-token');
      expect(value['encoding'], 'utf8');
    });
  });

  group('lock modes (DP-14)', () {
    test('the policy: (a) never relocks, (b) after the idle period, the '
        'maximum unlocked time, headless only by the maximum time', () {
      const never = TomSecretsLockPolicy(mode: TomSecretsLockMode.never);
      const idle = TomSecretsLockPolicy(idle: Duration(minutes: 5));
      const capped = TomSecretsLockPolicy(
        mode: TomSecretsLockMode.never,
        maxUnlocked: Duration(hours: 8),
      );
      const h = Duration(hours: 1);
      expect(
        never.shouldLock(idle: const Duration(days: 1), unlockedFor: h),
        isFalse,
      );
      expect(
        idle.shouldLock(idle: const Duration(minutes: 4), unlockedFor: h),
        isFalse,
      );
      expect(
        idle.shouldLock(idle: const Duration(minutes: 5), unlockedFor: h),
        isTrue,
      );
      expect(
        capped.shouldLock(
          idle: Duration.zero,
          unlockedFor: const Duration(hours: 8),
        ),
        isTrue,
      );
      expect(
        capped.shouldLock(idle: null, unlockedFor: const Duration(days: 9)),
        isTrue,
        reason: 'headless: the maximum time still holds (tsm_vuln11)',
      );
      expect(
        idle.shouldLock(idle: null, unlockedFor: const Duration(days: 9)),
        isFalse,
        reason: 'headless never locks on idle',
      );
      expect(
        TomSecretsLockPolicy.fromJson(capped.toJson()).maxUnlocked,
        const Duration(hours: 8),
      );
    });

    test('the service relocks on idle, and not while headless', () async {
      final demo = await Demo.create();
      final service = await demo.start();
      final admin = await TomSecretsAdminClient.connect(
        demo.runtime(),
        demo.adminKey,
      );
      Future<void> configure() async {
        await admin.unlock(primaryPassword);
        await service.deviceContainer!.write(
          const TomSecretsDeviceSettings(
            serviceLock: TomSecretsLockPolicy(
              idle: Duration(milliseconds: 100),
            ),
          ),
        );
        await admin.request('lock');
      }

      await configure();
      demo.idle.idle = null; // headless
      await admin.unlock(primaryPassword);
      await Future<void>.delayed(const Duration(milliseconds: 200));
      expect(service.isLocked, isFalse, reason: 'headless');
      demo.idle.idle = const Duration(seconds: 1);
      await Future<void>.delayed(const Duration(milliseconds: 200));
      expect(service.isLocked, isTrue, reason: 'idle past the period');
    });

    test('a headless service locks after the longest unlocked time '
        '(tsm_vuln11)', () async {
      final demo = await Demo.create();
      final service = await demo.start();
      final admin = await TomSecretsAdminClient.connect(
        demo.runtime(),
        demo.adminKey,
      );
      addTearDown(admin.close);
      await admin.unlock(primaryPassword);
      await service.deviceContainer!.write(
        const TomSecretsDeviceSettings(
          serviceLock: TomSecretsLockPolicy(
            mode: TomSecretsLockMode.never,
            maxUnlocked: Duration(seconds: 2),
          ),
        ),
      );
      await admin.request('lock');
      demo.idle.idle = null; // headless
      await admin.unlock(primaryPassword);
      expect(service.isLocked, isFalse);
      final end = DateTime.now().add(const Duration(seconds: 10));
      while (!service.isLocked && DateTime.now().isBefore(end)) {
        await Future<void>.delayed(const Duration(milliseconds: 50));
      }
      expect(service.isLocked, isTrue, reason: 'the maximum time reached');
    });

    test(
      'the system idle source answers on this machine (or headless)',
      () async {
        final idle = await tomSecretsSystemIdleSource().idleTime();
        if (Platform.isMacOS) {
          expect(idle, isNotNull);
          expect(idle!, greaterThanOrEqualTo(Duration.zero));
        }
      },
    );
  });

  group('the device settings container (DP-15)', () {
    Future<(TomSecretsService, TomSecretsAdminClient)> unlocked(
      Demo demo, {
      TomSecretStore? keychain,
    }) async {
      final service = await demo.start(keychain: keychain);
      final admin = await TomSecretsAdminClient.connect(
        demo.runtime(),
        demo.adminKey,
      );
      await admin.unlock(primaryPassword);
      return (service, admin);
    }

    test(
      'settings are kept encrypted and read back after the next unlock',
      () async {
        final demo = await Demo.create();
        final (service, admin) = await unlocked(demo);
        expect(service.settings.refreshMinutes, 5, reason: 'the defaults');
        await service.deviceContainer!.write(
          const TomSecretsDeviceSettings(
            defaultEnvironment: 'prod',
            refreshMinutes: 0,
            serviceLock: TomSecretsLockPolicy(mode: TomSecretsLockMode.never),
          ),
        );
        await admin.request('lock');
        expect(service.deviceContainer, isNull);
        await admin.unlock(primaryPassword);
        expect(service.settings.defaultEnvironment, 'prod');
        expect(service.settings.refreshMinutes, 0);
        expect(service.settings.serviceLock.mode, TomSecretsLockMode.never);
        final bytes = File(demo.bootstrap.deviceContainer).readAsBytesSync();
        expect(
          utf8.decode(bytes, allowMalformed: true),
          isNot(contains('prod')),
        );
      },
    );

    test('keyfile: a 0600 key file beside the container', () async {
      final demo = await Demo.create();
      await unlocked(demo);
      final keyFile = File('${demo.bootstrap.deviceContainer}.key');
      expect(keyFile.existsSync(), isTrue);
      expect(FileStat.statSync(keyFile.path).mode & 0x1FF, 0x180);
    });

    test('vault: the key in @host:<host>/.tom-secrets/device of the primary, '
        'which no reference reaches', () async {
      final demo = await Demo.create(deviceKey: TomSecretsDeviceKeyMode.vault);
      final (service, admin) = await unlocked(demo);
      await admin.request('lock');
      final primary = await KdbxFormat().read(
        File(demo.primaryPath).readAsBytesSync(),
        Credentials(ProtectedValue.fromString(primaryPassword)),
      );
      final overlay = primary.body.rootGroup.groups.firstWhere(
        (g) => g.name.get() == '@host:demo-host',
      );
      final device = overlay.groups.single.entries.single;
      expect(device.label, 'device');
      expect(device.getString(KdbxKeyCommon.PASSWORD), isA<ProtectedValue>());
      await admin.unlock(primaryPassword);
      expect(service.deviceContainer, isNotNull, reason: 'the same key opens');
      final client = await TomSecretsClient.connect(
        environment: demo.clientEnvironment(),
      );
      addTearDown(client.close);
      await expectLater(
        client.get('primary/.tom-secrets/device'),
        throwsA(
          isA<TomSecretsClientException>().having(
            (e) => e.kind,
            'kind',
            TomSecretsErrorKind.notFound,
          ),
        ),
      );
    });

    test(
      'keychain: the key in the keychain; auto takes the keychain where '
      'one answers, else the vault; keychain without one refuses the start',
      () async {
        final keychain = TomInMemorySecretStore();
        final demo = await Demo.create(
          deviceKey: TomSecretsDeviceKeyMode.keychain,
        );
        await unlocked(demo, keychain: keychain);
        expect(await keychain.read('tsm.device-settings.demo-host'), isNotNull);

        final auto = await Demo.create();
        auto.bootstrap = TomSecretsBootstrap(
          primary: auto.bootstrap.primary,
          dataDirectory: auto.bootstrap.dataDirectory,
        );
        final keys = TomSecretsDeviceKeys(
          mode: TomSecretsDeviceKeyMode.auto,
          host: 'demo-host',
          containerPath: auto.bootstrap.deviceContainer,
          keychain: keychain,
        );
        expect(await keys.effectiveMode(), TomSecretsDeviceKeyMode.keychain);
        expect(
          await TomSecretsDeviceKeys(
            mode: TomSecretsDeviceKeyMode.auto,
            host: 'demo-host',
            containerPath: auto.bootstrap.deviceContainer,
          ).effectiveMode(),
          TomSecretsDeviceKeyMode.vault,
        );

        final refused = await Demo.create(
          deviceKey: TomSecretsDeviceKeyMode.keychain,
        );
        await expectLater(
          refused.start(),
          throwsA(isA<TomSecretsDeviceKeyException>()),
        );
        expect(File(refused.runtime().infoFile).existsSync(), isFalse);
      },
    );

    test('a store that says it is not available: auto takes the vault, '
        'keychain refuses the start', () async {
      final unavailable = _UnavailableStore();
      final auto = await Demo.create(deviceKey: TomSecretsDeviceKeyMode.auto);
      final (service, _) = await unlocked(auto, keychain: unavailable);
      expect(service.deviceContainer, isNotNull);
      expect(unavailable.reads, 0, reason: 'asked isAvailable, not read');
      final primary = await KdbxFormat().read(
        File(auto.primaryPath).readAsBytesSync(),
        Credentials(ProtectedValue.fromString(primaryPassword)),
      );
      expect(
        primary.body.rootGroup.groups.map((g) => g.name.get()),
        contains('@host:demo-host'),
        reason: 'the key went into the vault',
      );
      final keychain = await Demo.create(
        deviceKey: TomSecretsDeviceKeyMode.keychain,
      );
      await expectLater(
        keychain.start(keychain: unavailable),
        throwsA(isA<TomSecretsDeviceKeyException>()),
      );
    });

    test('bootstrap.yaml', () {
      final b = TomSecretsBootstrap.parse(
        'primary: github:al-the-bear/demo-vaults/primary.kdbx\n'
        'device_key: vault\n'
        'host: bigbeast\n',
        dataDirectory: '/data',
      );
      expect(b.primary, 'github:al-the-bear/demo-vaults/primary.kdbx');
      expect(b.deviceKey, TomSecretsDeviceKeyMode.vault);
      expect(b.deviceContainer, '/data/device-settings.kdbx');
      expect(b.cacheDirectory, '/data/cache');
      expect(b.host, 'bigbeast');
      expect(
        () => TomSecretsBootstrap.parse(
          'device_key: auto\n',
          dataDirectory: '/d',
        ),
        throwsFormatException,
      );
      expect(
        () => TomSecretsBootstrap.parse(
          'primary: x\ndevice_key: tpm\n',
          dataDirectory: '/d',
        ),
        throwsFormatException,
      );
    });
  });

  group('settings.get and settings.set (protocol.md 6.3)', () {
    Future<(TomSecretsService, TomSecretsAdminClient)> unlocked() async {
      final demo = await Demo.create();
      final service = await demo.start();
      final admin = await TomSecretsAdminClient.connect(
        demo.runtime(),
        demo.adminKey,
      );
      addTearDown(admin.close);
      await admin.unlock(primaryPassword);
      return (service, admin);
    }

    test('the settings, the command-line approval switch and the stores the '
        'primary names', () async {
      final (_, admin) = await unlocked();
      final answer = await admin.request('settings.get');
      expect(answer['op'], 'deviceSettings');
      expect(answer['cliApprovals'], isFalse);
      expect(answer['stores'], ['primary', 'team']);
      final device = (answer['device']! as Map).cast<String, Object?>();
      expect(device['refreshMinutes'], 5);
      expect(device['approvalTimeoutSeconds'], 180);
      expect((device['serviceLock']! as Map)['mode'], 'idle');
    });

    test('servePrimary off: at the next unlock the primary\'s own entries '
        'are not served, the vaults servedStores names are; the primary is '
        'still open for the app (tsm_vuln10)', () async {
      final demo = await Demo.create();
      await demo.start();
      final admin = await TomSecretsAdminClient.connect(
        demo.runtime(),
        demo.adminKey,
      );
      addTearDown(admin.close);
      await admin.unlock(primaryPassword);
      final set = await admin.request('settings.set', {
        'device': {'servePrimary': false},
      });
      expect(set['nextUnlock'], ['servePrimary']);
      expect(
        ((await admin.request('settings.get'))['device']!
            as Map)['servePrimary'],
        isFalse,
      );
      await admin.request('lock');
      await admin.unlock(primaryPassword);
      final c = await TomSecretsClient.connect(
        clientName: 'demo-client',
        environment: demo.clientEnvironment(),
      );
      addTearDown(c.close);
      await expectLater(
        c.get('primary/Db/Main', wait: false),
        throwsA(
          isA<TomSecretsClientException>().having(
            (e) => e.kind,
            'kind',
            TomSecretsErrorKind.notFound,
          ),
        ),
      );
      expect(
        (await c.get('team/Api/Token', wait: false)).text,
        'demo-api-token',
      );
      final file = await admin.request('vaultFile', {'store': 'primary'});
      expect(file['op'], isNotNull, reason: 'the app still edits the primary');
      final bad = await _refusedRequest(
        admin.request('settings.set', {
          'device': {'servePrimary': 'no'},
        }),
      );
      expect(bad.kind, 'malformed');
    });

    test('written into the container, applied now or named for the next '
        'unlock; refused when malformed or locked', () async {
      final (service, admin) = await unlocked();
      final answer = await admin.request('settings.set', {
        'device': {
          'serviceLock': {'mode': 'never', 'idleSeconds': 600},
          'refreshMinutes': 0,
          'approvalTimeoutSeconds': 30,
          'servedStores': ['team'],
          'defaultEnvironment': 'prod',
        },
      });
      expect(answer['nextUnlock'], ['servedStores', 'defaultEnvironment']);
      expect(service.settings.serviceLock.mode, TomSecretsLockMode.never);
      expect(service.settings.approvalTimeout, const Duration(seconds: 30));
      expect(service.settings.refreshMinutes, 0);
      final back = await admin.request('settings.get');
      expect((back['device']! as Map)['servedStores'], ['team']);

      for (final bad in [
        {'refreshMinutes': -1},
        {'approvalTimeoutSeconds': 1},
        {
          'serviceLock': {'mode': 'sometimes'},
        },
        {
          'servedStores': [1],
        },
        {'approvalLink': '10.8.0.7'},
        {'approvalLink': '0.0.0.0:47731'},
      ]) {
        final e = await _refusedRequest(
          admin.request('settings.set', {'device': bad}),
        );
        expect(e.kind, 'malformed', reason: '$bad');
      }
      await admin.request('lock');
      expect(
        (await _refusedRequest(admin.request('settings.get'))).kind,
        'locked',
      );
    });

    test('the security.alerts settings are kept, only stricter values than '
        'the defaults taken; no development vault named (protocol.md '
        '7.8)', () async {
      final (_, admin) = await unlocked();
      expect((await admin.request('settings.get'))['development'], isEmpty);
      await admin.request('settings.set', {
        'device': {
          'security': {
            'quieterAlerts': false,
            'alerts': {'firstUse': true, 'refusals': 3, 'volumeLimit': 12},
          },
        },
      });
      final device = (await admin.request('settings.get'))['device']! as Map;
      expect(device['security'], {
        'quieterAlerts': false,
        'alerts': {'firstUse': true, 'refusals': 3, 'volumeLimit': 12},
      });
      for (final bad in <Object>[
        'loud',
        {'refusals': 6},
        {'volumeLimit': 0},
        {'volumeFactor': 4},
        {'volumeFloor': 11},
        {'developmentFactor': '2'},
        {'firstUse': 1},
      ]) {
        final e = await _refusedRequest(
          admin.request('settings.set', {
            'device': {
              'security': {'alerts': bad},
            },
          }),
        );
        expect(e.kind, 'malformed', reason: '$bad');
      }
    });
  });
}

Future<TomSecretsAdminException> _refusedRequest(Future<Object?> f) async {
  try {
    await f;
  } on TomSecretsAdminException catch (e) {
    return e;
  }
  fail('the request was not refused');
}

/// A keychain that says it is not available, and counts reads.
final class _UnavailableStore
    implements TomSecretStore, TomSecretStoreAvailability {
  int reads = 0;

  @override
  Future<bool> isAvailable() async => false;

  @override
  Future<String?> read(String handle) async {
    reads++;
    return null;
  }

  @override
  Future<void> write(String handle, String secret) async {}

  @override
  Future<void> delete(String handle) async {}
}
