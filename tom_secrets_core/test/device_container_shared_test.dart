// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Two services of one user on one device container (protocol.md 6.7):
/// neither writes over the other's part, each takes up what the other
/// wrote, and a trust change not written yet survives a settings write.
/// Demo keys only.
@TestOn('vm')
library;

import 'dart:async';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

void main() {
  late Directory dir;
  late String path;
  const key = 'demo-device-settings-key';
  setUp(() async {
    dir = await Directory.systemTemp.createTemp('tsm_device_shared');
    path = '${dir.path}/device.kdbx';
  });
  tearDown(() => dir.delete(recursive: true));

  Future<TomSecretsDeviceContainer> open() =>
      TomSecretsDeviceContainer.open(path, key);

  test('a settings write and a trust write of two holders both stay', () async {
    final a = await open();
    final b = await open();
    final trustA = await a.trust('demo-host');
    final trustB = await b.trust('demo-host');
    expect(trustB.device, trustA.device);

    await a.write(a.settings.withQuickUnlockPin(true));
    trustB.cliApprovals = !trustB.cliApprovals;
    await b.writeTrust(trustB);

    final c = await open();
    expect(c.settings.quickUnlockPin, isTrue);
    expect((await c.trust('demo-host')).cliApprovals, trustB.cliApprovals);

    // The first holder takes the other's trust up into the object it holds.
    expect(await a.refresh(), isTrue);
    expect(trustA.cliApprovals, trustB.cliApprovals);
    expect(await a.refresh(), isFalse);
    // And the second the settings.
    await b.refresh();
    expect(b.settings.quickUnlockPin, isTrue);
  });

  test('re-keyed: everything it held opens under the new key only, its '
      'mode kept', () async {
    final a = await open();
    final trust = await a.trust('demo-host');
    await a.write(a.settings.withQuickUnlockPin(true));
    await a.seeVersions({'file:/demo/team.kdbx': 4});
    await a.writeServerTokens({
      'demo/vaults': (token: 'demo-t', expires: null),
    });
    if (!Platform.isWindows) {
      await Process.run('chmod', ['600', path]);
    }
    await a.rekey('demo-new-key');
    expect(File('$path.rekey').existsSync(), isFalse);
    if (!Platform.isWindows) {
      expect(File(path).statSync().mode & 0x1ff, 0x180);
    }
    // The holder writes on under the new key.
    await a.write(a.settings.withQuickUnlockPin(false));
    final b = await TomSecretsDeviceContainer.open(path, 'demo-new-key');
    expect((await b.trust('demo-host')).device, trust.device);
    expect(b.knownVersions.of('file:/demo/team.kdbx'), 4);
    expect(b.serverTokens['demo/vaults']!.token, 'demo-t');
    expect(b.settings.quickUnlockPin, isFalse);
    await expectLater(open(), throwsA(isA<Object>()));
  });

  test('a trust change not written yet survives a settings write', () async {
    final a = await open();
    final trust = await a.trust('demo-host');
    final before = trust.cliApprovals;
    trust.cliApprovals = !before;
    await a.write(a.settings.withQuickUnlockPin(true));
    expect(trust.cliApprovals, !before);
    await a.writeTrust(trust);
    expect((await (await open()).trust('demo-host')).cliApprovals, !before);
  });

  test(
    'two processes writing at once: neither loses the other\'s writes',
    () async {
      await (await open()).trust('demo-host');
      Future<int> run(String what) async {
        final p = await Process.start(Platform.resolvedExecutable, [
          'test/support/device_container_writer.dart',
          path,
          key,
          what,
          '15',
        ]);
        unawaited(p.stdout.drain<void>());
        unawaited(p.stderr.drain<void>());
        return p.exitCode;
      }

      expect(await Future.wait([run('settings'), run('trust')]), [0, 0]);
      final c = await open();
      expect(c.settings.refreshMinutes, 15);
      expect((await c.trust('demo-host')).pins, {
        for (var i = 1; i <= 15; i++) 'demo-$i': 'pin-$i',
      });
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}
