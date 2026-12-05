// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Pairing a server (protocol.md 9.8) end to end with two services: `mbp`, a
/// desktop on the primary, gives through a `TomSecretsPairingWindow` as its
/// app does (its keys from `pair.identity`, the device kept with
/// `pair.record` as a server in server mode, its vaults with
/// `host.keys.set`); `srv` receives through the service's pairing mode as
/// `tsm pair --server` drives it: a server's bundle without any vault, set
/// up in server mode with no master password. Its service then unlocks
/// without one, serves only the vault chosen and holds nothing of the
/// primary. Demo data under demo keys.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

void main() {
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  test(
    'a server pairs in server mode: a bundle without any vault, set up '
    'without a master password, its key file written by the giver; it '
    'serves only the vault chosen and holds nothing of the primary',
    () async {
      final demoA = await Demo.create();
      final demoB = await Demo.create();
      await demoA.start(transport: transport, host: 'mbp');
      final adminA = await TomSecretsAdminClient.connect(
        demoA.runtime(transport),
        demoA.adminKey,
      );
      addTearDown(adminA.close);
      await adminA.unlock(primaryPassword);

      // The giving side, as the app's Pairing screen runs it.
      final identity = TomSecretsPairingPeerKeys.fromJson(
        await adminA.request('pair.identity'),
      );
      final keyFile = 'file:${demoA.dir}/${tomSecretsHostKeysPath('srv')}';
      TomSecretsPairingBundle? sent;
      final code = TomSecretsPairingCode.generate();
      final w = await TomSecretsPairingWindow.open(
        addresses: [InternetAddress.loopbackIPv4],
        allowLoopback: true,
        code: code,
        device: 'mbp',
        bundleFor: (_) async => null,
        serverBundleFor: (_) async => sent = TomSecretsPairingBundle(
          vaults: const [],
          giverKeys: identity,
          hostKeys: keyFile,
        ),
      );

      // The receiving side: `tsm pair --server` through the pairing mode.
      final input = StreamController<String>();
      final lines = StreamIterator(input.stream);
      // A server's pairing reads no password line: the input is never
      // listened to, so its close is not waited for.
      addTearDown(() async {
        await lines.cancel();
        unawaited(input.close());
      });
      final answers = StreamController<Map<String, Object?>>();
      final answered = StreamIterator(answers.stream);
      final keychain = TomInMemorySecretStore();
      final exit = tomSecretsRunPairingMode(
        TomSecretsPairingHandover(
          dataDirectory: demoB.bootstrap.dataDirectory,
          address: '127.0.0.1',
          port: w.port,
          code: code.text,
          device: 'srv',
          server: true,
        ),
        lines: lines,
        answer: answers.add,
        keychain: keychain,
        serverIdentityFile: true,
      );
      expect(await answered.moveNext(), isTrue);
      final report = TomSecretsPairingReport.fromJson(answered.current);
      expect(report.giver, 'mbp');
      expect(report.vaults, isEmpty);
      expect(report.hostKeys, keyFile);
      // Set up at once: no master password is asked.
      expect(await answered.moveNext(), isTrue);
      expect(answered.current['status'], 'setUp');
      expect(answered.current['server'], isTrue);
      final bootstrapPath = answered.current['bootstrap']! as String;
      expect(await exit, 0);
      final given = await w.result;
      expect(given.receiverServer, isTrue);
      // The bundle carried no vault and no key; nothing went into a keychain.
      expect(sent!.vaults, isEmpty);
      expect(jsonEncode(sent!.toJson()), isNot(contains(primaryPassword)));
      expect(await keychain.read(tomSecretsSlotKeyHandle('srv')), isNull);

      // The giver keeps the device as a server and gives it the team vault.
      final keys = given.receiverKeys;
      await adminA.request('pair.record', {
        'device': given.receiver,
        'tokenKey': base64.encode(given.tokenKey),
        'host': {'linkKey': keys.linkKey.toJson()},
        'approver': {
          'approverKey': keys.approverKey!.toJson(),
          'linkKey': keys.linkKey.toJson(),
        },
        'record': {
          'keyIds': <String>[],
          'serviceKey': ?keys.serviceKey,
          'slotKey': ?keys.slotKey,
          'serverMode': true,
        },
      });
      final devices = (await adminA.request('pair.list'))['devices']! as List;
      expect(
        devices.cast<Map>().singleWhere((d) => d['device'] == 'srv'),
        containsPair('serverMode', true),
      );
      await adminA.request('host.keys.set', {
        'host': 'srv',
        'vaults': ['team'],
      });

      // The server: its bootstrap names the key file; unlocked with no
      // password; only the team vault; nothing of the primary.
      demoB.bootstrap = await TomSecretsBootstrap.read(bootstrapPath);
      expect(demoB.bootstrap.serverMode, isTrue);
      expect(demoB.bootstrap.hostKeys, keyFile);
      final srv = await demoB.start(transport: transport, host: 'srv');
      final adminB = await TomSecretsAdminClient.connect(
        demoB.runtime(transport),
        demoB.adminKey,
      );
      addTearDown(adminB.close);
      await adminB.request('unlock');
      expect(base64.encode(srv.identityKey), keys.serviceKey);
      expect((await adminB.request('status'))['hostKeys'], {
        'locator': keyFile,
        'state': 'current',
        'version': 1,
        'writer': 'mbp',
      });
      expect(srv.vaults.openFiles.keys, ['team']);
      expect(srv.vaults.primary, isNull);
      expect(srv.vaults.encodedPrimaryKeys(), isNull);
      expect(srv.trust.approver('mbp'), isNotNull);
      expect(srv.trust.host('mbp'), isNotNull);
      final c = await TomSecretsClient.connect(
        clientName: 'demo-client',
        environment: demoB.clientEnvironment(),
      );
      addTearDown(c.close);
      expect((await c.get('team/Api/Token')).text, 'demo-api-token');
      await expectLater(
        c.get('primary/Db/Main'),
        throwsA(
          isA<TomSecretsClientException>().having(
            (e) => e.kind,
            'kind',
            TomSecretsErrorKind.notFound,
          ),
        ),
      );
      // Neither master password is anywhere in the server's data directory.
      for (final f in Directory(
        demoB.bootstrap.dataDirectory,
      ).listSync(recursive: true).whereType<File>()) {
        final text = latin1.decode(f.readAsBytesSync());
        expect(text, isNot(contains(primaryPassword)), reason: f.path);
        expect(text, isNot(contains(teamPassword)), reason: f.path);
      }
    },
  );
}
