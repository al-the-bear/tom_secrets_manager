// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Device changes (tsm_d15, protocol.md 9.4): a change approved by another
/// trusted device, or by the master password on the device that asked, is
/// accepted; one approved by the device it changes, by the device that
/// asked, or with a wrong signature is not; a writer drops a revoked
/// device's slot only for an accepted revocation. The device's slot key in
/// its trust material and its record. Demo keys only.
library;

import 'dart:convert';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'support/vaults.dart';

void main() {
  final now = DateTime.utc(2026, 11, 30, 12);
  late TomSecretsTrust mbp;
  late TomSecretsTrust bigbeast;
  late TomSecretsTrust laptop;

  setUpAll(() {
    mbp = TomSecretsTrust.create('mbp', now: now);
    bigbeast = TomSecretsTrust.create('bigbeast', now: now);
    laptop = TomSecretsTrust.create('laptop', now: now);
  });

  Future<TomSecretsDeviceRecord> record(TomSecretsTrust t) async =>
      TomSecretsDeviceRecord(
        device: t.device,
        paired: now,
        outerKey: (await t.slotKey()).publicKey.toBase64(),
        approverKey: (await t.approverKey()).publicKey.toJson(),
      );

  Map<String, Object?> revokeLaptop() => tomSecretsDeviceChange(
    action: TomSecretsDeviceChangeAction.revoke,
    device: 'laptop',
    preparedBy: 'mbp',
    created: now,
  );

  test('a new trust material has a slot key; an older one gets one once, '
      'and keeps it across its JSON', () async {
    final pair = await mbp.slotKey();
    expect(pair.publicKey.bytes, hasLength(1216));
    final again = TomSecretsTrust.fromJson(
      jsonDecode(jsonEncode(mbp.toJson())) as Map<String, Object?>,
    );
    expect((await again.slotKey()).publicKey, pair.publicKey);
    final json = mbp.toJson()..remove('slotSecret');
    final older = TomSecretsTrust.fromJson(json);
    expect(older.slotKey, throwsStateError);
    expect(older.ensureSlotKey(now), isTrue);
    expect(older.ensureSlotKey(now), isFalse);
    expect(older.slotKeySince, now);
  });

  test('approved by another device: accepted; by the device it changes, by '
      'the one that asked, or under another key: refused', () async {
    final change = revokeLaptop();
    final ok = await tomSecretsApproveDeviceChange(
      change,
      approver: 'bigbeast',
      key: await bigbeast.approverKey(),
      by: TomSecretsDeviceChangeBy.device,
    );
    final bigbeastKey = (await bigbeast.approverKey()).publicKey;
    expect(
      await tomSecretsDeviceChangeProblem(ok, signerKey: bigbeastKey),
      isNull,
    );
    expect(
      await tomSecretsDeviceChangeProblem(
        ok,
        signerKey: (await mbp.approverKey()).publicKey,
      ),
      'the signatures do not verify',
    );
    final byTarget = await tomSecretsApproveDeviceChange(
      change,
      approver: 'laptop',
      key: await laptop.approverKey(),
      by: TomSecretsDeviceChangeBy.device,
    );
    expect(
      await tomSecretsDeviceChangeProblem(
        byTarget,
        signerKey: (await laptop.approverKey()).publicKey,
      ),
      contains('the device it changes'),
    );
    final byAsker = await tomSecretsApproveDeviceChange(
      change,
      approver: 'mbp',
      key: await mbp.approverKey(),
      by: TomSecretsDeviceChangeBy.device,
    );
    expect(
      await tomSecretsDeviceChangeProblem(
        byAsker,
        signerKey: (await mbp.approverKey()).publicKey,
      ),
      contains('the device that asked'),
    );
    // A changed member breaks the signatures.
    final altered = {...ok, 'device': 'phone'};
    expect(
      await tomSecretsDeviceChangeProblem(altered, signerKey: bigbeastKey),
      'the signatures do not verify',
    );
    // The master password: signed by the device that asked.
    final byPassword = await tomSecretsApproveDeviceChange(
      change,
      approver: 'mbp',
      key: await mbp.approverKey(),
      by: TomSecretsDeviceChangeBy.masterPassword,
    );
    expect(
      await tomSecretsDeviceChangeProblem(
        byPassword,
        signerKey: (await mbp.approverKey()).publicKey,
      ),
      isNull,
    );
  });

  test('a writer keeps the slot of a device revoked without an accepted '
      'approval, and drops it with one', () async {
    final file = newTestVault(demoCredentials, 'primary');
    final records = TomSecretsDeviceRecords(file);
    for (final t in [mbp, bigbeast, laptop]) {
      records.put(await record(t));
    }
    var slots = await tomSecretsSlotDevices(records.list());
    expect(slots, hasLength(3));

    // Revoked with no approval (or one by itself): the slot stays.
    final selfApproved = await tomSecretsApproveDeviceChange(
      revokeLaptop(),
      approver: 'laptop',
      key: await laptop.approverKey(),
      by: TomSecretsDeviceChangeBy.device,
    );
    records.revoke('laptop', now, approval: selfApproved);
    final unapproved = <String>[];
    slots = await tomSecretsSlotDevices(records.list(), unapproved: unapproved);
    expect(slots, hasLength(3));
    expect(unapproved, ['laptop']);

    final approved = await tomSecretsApproveDeviceChange(
      revokeLaptop(),
      approver: 'bigbeast',
      key: await bigbeast.approverKey(),
      by: TomSecretsDeviceChangeBy.device,
    );
    records.revoke('laptop', now, approval: approved);
    slots = await tomSecretsSlotDevices(records.list());
    expect(slots, [
      (await mbp.slotKey()).publicKey,
      (await bigbeast.slotKey()).publicKey,
    ]);
    final laptopRecord = records.byDevice('laptop')!;
    expect(laptopRecord.revocation!['approver'], 'bigbeast');
    expect(laptopRecord.toJson()['outerKey'], isNotNull);

    expect(records.remove('laptop'), isTrue);
    expect(records.byDevice('laptop'), isNull);
  });

  test('a server in server mode gets a slot only in the vaults its record '
      'lists as served, never in every vault', () async {
    final file = newTestVault(demoCredentials, 'primary');
    final records = TomSecretsDeviceRecords(file);
    records.put(await record(mbp));
    const fleet = 'github:demo/vaults/fleet.kdbx.tsmx';
    records.put(
      (await record(bigbeast)).copy(serverMode: true, servedVaults: [fleet]),
    );
    final set = await tomSecretsSlotDeviceSet(records.list());
    expect(set.devices, [(await mbp.slotKey()).publicKey]);
    expect(set.scoped, {
      fleet: [(await bigbeast.slotKey()).publicKey],
    });
    expect(await tomSecretsSlotDevices(records.list()), set.devices);
    // The record keeps the list across the primary and its JSON.
    final kept = records.byDevice('bigbeast')!;
    expect(kept.servedVaults, [fleet]);
    expect(TomSecretsDeviceRecord.fromJson(kept.toJson()).servedVaults, [
      fleet,
    ]);
    // Serving nothing: no slot anywhere.
    records.put(kept.copy(servedVaults: const []));
    final none = await tomSecretsSlotDeviceSet(records.list());
    expect(none.scoped, isEmpty);
    expect(none.devices, hasLength(1));
  });

  test(
    'a slot change names its key; the records keep the device keys',
    () async {
      expect(
        () => tomSecretsDeviceChange(
          action: TomSecretsDeviceChangeAction.slot,
          device: 'laptop',
          preparedBy: 'mbp',
          created: now,
        ),
        throwsArgumentError,
      );
      final file = newTestVault(demoCredentials, 'primary');
      final records = TomSecretsDeviceRecords(file);
      final key = (await mbp.slotKey()).publicKey.toBase64();
      expect(records.setDeviceKeys('mbp', outerKey: key, now: now), isTrue);
      expect(records.setDeviceKeys('mbp', outerKey: key, now: now), isFalse);
      expect(records.byDevice('mbp')!.outerKey, key);
    },
  );
}
