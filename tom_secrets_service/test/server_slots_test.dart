// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A server in server mode gets a slot only in the per-device vaults it
/// serves (protocol.md 6.6, 6.10): `mbp`, a desktop on the primary,
/// approves for `srv`, a server in server mode. Two format-2 vaults, fleet
/// and ops, were written with a slot for srv (as every device got one
/// before); mbp's unlock fits them (srv serves nothing yet). Giving srv
/// the fleet vault (`host.keys.set`) records it in its device record and
/// gives fleet srv's slot, not ops. Moving srv to ops swaps them; serving
/// nothing leaves no slot. A file written the old way by another device is
/// fitted at the next unlock. mbp opens both throughout. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 3))
library;

import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_core_storage/tom_core_storage.dart'
    show TomKeyRequiredException;
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

void main() {
  late Demo demo;
  late TomSecretsService mbp;
  late TomSecretsAdminClient admin;
  late TomSecretsTrust srv;
  late TomSecretsSlotKeyPair srvSlot;
  late TomSecretsSlotKeyPair mbpSlot;
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  String pathOf(String name) => '${demo.dir}/$name.kdbx.tsmx';
  String locatorOf(String name) => 'file:${pathOf(name)}';

  /// Whether [slot] opens the per-device vault [name] as it is on the disk.
  Future<bool> opens(String name, TomSecretsSlotKeyPair slot) async {
    try {
      await tomSecretsOuterDecrypt(
        File(pathOf(name)).readAsBytesSync(),
        path: TomSecretsVaultLocator.parse(locatorOf(name)).fileName,
        keys: const [],
        slotSecrets: [slot],
      );
      return true;
    } on TomKeyRequiredException {
      return false;
    }
  }

  Future<List<String>> served() async =>
      TomSecretsDeviceRecords(mbp.primary!).byDevice('srv')!.servedVaults;

  setUp(() async {
    demo = await Demo.create();
    mbp = await demo.start(transport: transport, host: 'mbp');
    admin = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(admin.close);
    await admin.unlock(primaryPassword);
    srv = TomSecretsTrust.create('srv');
    srvSlot = await srv.slotKey();
    mbpSlot = await mbp.trust.slotKey();

    // fleet and ops in format 2, each with a slot for mbp and for srv.
    final recovery = await TomSecretsSlotKeyPair.generate();
    final text = [
      TomSecretsOuterKeyText.recoveryItem(recovery.publicKey.toBase64()),
      for (final s in [mbpSlot, srvSlot])
        TomSecretsOuterKeyText.deviceItem(s.publicKey.toBase64()),
    ].join(',');
    await admin.request('lock');
    final primary = await KdbxFormat().read(
      File(demo.primaryPath).readAsBytesSync(),
      Credentials(ProtectedValue.fromString(primaryPassword)),
    );
    for (final name in ['fleet', 'ops']) {
      final vault = tomSecretsNewVault(
        Credentials(ProtectedValue.fromString('$name-demo-pw')),
        name,
        argon2: testArgon2,
      );
      addDemoEntry(vault, ['Ci'], 'Token', 'demo-$name-token');
      File(pathOf(name)).writeAsBytesSync(
        await tomSecretsEncodeStored(locatorOf(name), vault, outerKey: text),
      );
      TomSecretsPrimaryVaults(primary).put(
        TomSecretsVaultKeys(
          name: name,
          locator: locatorOf(name),
          password: '$name-demo-pw',
          outerKey: TomSecretsOuterKeyText.recoveryItem(
            recovery.publicKey.toBase64(),
          ),
        ),
      );
    }
    // srv, a server in server mode this device approves for.
    TomSecretsDeviceRecords(primary).put(
      TomSecretsDeviceRecord(
        device: 'srv',
        paired: DateTime.utc(2026, 12),
        approverKey: (await srv.approverKey()).publicKey.toJson(),
        outerKey: srvSlot.publicKey.toBase64(),
        serverMode: true,
      ),
    );
    File(demo.primaryPath).writeAsBytesSync(await primary.save());
    await admin.unlock(primaryPassword);
    mbp.trust.hosts.add(
      TomSecretsRecordedHost(
        host: 'srv',
        linkKey: (await srv.linkKey()).publicKey,
        tokenKey: Uint8List(32),
      ),
    );
    await mbp.writeTrust();
    // The unlock fitted the files written with a slot for every device:
    // srv serves nothing yet.
    for (final name in ['fleet', 'ops']) {
      expect(await opens(name, srvSlot), isFalse, reason: 'fitted: $name');
      expect(await opens(name, mbpSlot), isTrue, reason: 'mbp: $name');
    }
  });

  test('a server\'s slot is only in the per-device vaults it serves: given, '
      'moved and taken off with host.keys.set', () async {
    await admin.request('host.keys.set', {
      'host': 'srv',
      'vaults': ['fleet'],
    });
    expect(await served(), [locatorOf('fleet')]);
    expect(await opens('fleet', srvSlot), isTrue);
    expect(await opens('ops', srvSlot), isFalse, reason: 'not served');
    for (final name in ['fleet', 'ops']) {
      expect(await opens(name, mbpSlot), isTrue, reason: 'mbp: $name');
    }
    // vaultKeys tells the app which vault a write gives srv's slot.
    final keys = await admin.request('vaultKeys');
    expect((keys['slots']! as Map)['scoped'], {
      locatorOf('fleet'): [srvSlot.publicKey.toBase64()],
    });

    // Moved to ops.
    await admin.request('host.keys.set', {
      'host': 'srv',
      'vaults': ['ops'],
    });
    expect(await served(), [locatorOf('ops')]);
    expect(await opens('fleet', srvSlot), isFalse, reason: 'taken off');
    expect(await opens('ops', srvSlot), isTrue, reason: 'given');

    // A write of the served vault for another reason keeps the slot, one
    // of the other vault does not add it.
    await mbp.rewriteSlotVaults();
    expect(await opens('ops', srvSlot), isTrue);
    expect(await opens('fleet', srvSlot), isFalse);

    // Serving nothing: no slot anywhere.
    await admin.request('host.keys.set', {'host': 'srv', 'vaults': <String>[]});
    expect(await served(), isEmpty);
    for (final name in ['fleet', 'ops']) {
      expect(await opens(name, srvSlot), isFalse, reason: 'none: $name');
      expect(await opens(name, mbpSlot), isTrue, reason: 'mbp: $name');
    }
  });

  test('a per-device vault written before the server was scoped (a slot for '
      'every device) is fitted at the approver\'s next unlock', () async {
    await admin.request('host.keys.set', {
      'host': 'srv',
      'vaults': ['fleet'],
    });
    expect(await opens('ops', srvSlot), isFalse);
    // ops written again the old way, with srv's slot, by another device
    // (the same vault, its version raised).
    await admin.request('lock');
    final recovery = tomSecretsOuterRecoveryOf(
      File(pathOf('ops')).readAsBytesSync(),
    )!;
    final ops = await tomSecretsDecodeStored(
      locatorOf('ops'),
      File(pathOf('ops')).readAsBytesSync(),
      Credentials(ProtectedValue.fromString('ops-demo-pw')),
      outerKey: TomSecretsOuterKeyText.selfItem(mbpSlot.secretBase64()),
    );
    File(pathOf('ops')).writeAsBytesSync(
      await tomSecretsEncodeStored(
        locatorOf('ops'),
        ops,
        outerKey: [
          TomSecretsOuterKeyText.recoveryItem(recovery.toBase64()),
          for (final slot in [mbpSlot, srvSlot])
            TomSecretsOuterKeyText.deviceItem(slot.publicKey.toBase64()),
        ].join(','),
      ),
    );
    expect(await opens('ops', srvSlot), isTrue);
    await admin.unlock(primaryPassword);
    expect(await opens('ops', srvSlot), isFalse, reason: 'fitted');
    expect(await opens('ops', mbpSlot), isTrue);
    expect(await opens('fleet', srvSlot), isTrue);
  });
}
