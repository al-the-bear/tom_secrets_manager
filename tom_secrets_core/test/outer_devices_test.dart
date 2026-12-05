// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The outer format 2 (per-device slots, tsm_d15): a slot per device and
/// one for the recovery key, whose secret only the emergency sheet holds;
/// format 1 still read; a device without a slot in a file written after it
/// was left out does not open it, while the others need no new key; the
/// move to format 2 and back keeps the content; the outer key text's
/// tokens. Demo bytes only.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_core_storage/tom_core_storage.dart'
    show TomKeyRequiredException;
import 'package:tom_secrets_core/tom_secrets_core.dart';

void main() {
  const path = 'vaults/fleet.kdbx.tsmx';
  final content = Uint8List.fromList(utf8.encode('demo vault content'));
  late TomSecretsSlotKeyPair mbp;
  late TomSecretsSlotKeyPair bigbeast;
  late TomSecretsSlotKeyPair laptop;
  late TomSecretsSlotKeyPair recovery;

  setUpAll(() async {
    mbp = await TomSecretsSlotKeyPair.generate();
    bigbeast = await TomSecretsSlotKeyPair.generate();
    laptop = await TomSecretsSlotKeyPair.generate();
    recovery = await TomSecretsSlotKeyPair.generate();
  });

  Future<Uint8List> open(
    Uint8List file, {
    List<TomSecretsSlotKeyPair> devices = const [],
    List<TomSecretsRepositoryKey> keys = const [],
  }) => tomSecretsOuterDecrypt(
    file,
    path: path,
    keys: keys,
    slotSecrets: devices,
  );

  test('a key pair is its secret: the same public key and slot id', () async {
    final again = await TomSecretsSlotKeyPair.fromSecret(mbp.secret);
    expect(again.publicKey, mbp.publicKey);
    expect(again.keyIdHex, mbp.keyIdHex);
    expect(mbp.publicKey.bytes, hasLength(1216));
    expect(mbp.secret, hasLength(32));
  });

  test('format 2: every device and the recovery secret open it; the header '
      'names the recovery key; the slots are the devices\' and the '
      'recovery key\'s', () async {
    final file = await tomSecretsOuterEncryptDevices(
      content,
      path: path,
      recovery: recovery.publicKey,
      devices: [mbp.publicKey, bigbeast.publicKey, mbp.publicKey],
    );
    expect(tomSecretsOuterFormatOf(file), 2);
    expect(tomSecretsOuterRecoveryOf(file), recovery.publicKey);
    expect(tomSecretsOuterKeyIds(file), [
      recovery.keyIdHex,
      mbp.keyIdHex,
      bigbeast.keyIdHex,
    ], reason: 'a device named twice has one slot');
    expect(await open(file, devices: [mbp]), content);
    expect(await open(file, devices: [bigbeast]), content);
    // The emergency sheet's key, given as a 32-byte key.
    expect(
      await open(
        file,
        keys: [TomSecretsRepositoryKey.fromBytes(recovery.secret)],
      ),
      content,
    );
    await expectLater(
      open(file, devices: [laptop]),
      throwsA(isA<TomKeyRequiredException>()),
    );
    // Moved to another path, nothing opens.
    await expectLater(
      tomSecretsOuterDecrypt(
        file,
        path: 'vaults/other.kdbx.tsmx',
        keys: const [],
        slotSecrets: [mbp],
      ),
      throwsA(isA<TomSecretsOuterException>()),
    );
    // An altered byte in the recovery key (the header) fails.
    final altered = Uint8List.fromList(file)..[100] ^= 1;
    await expectLater(
      open(altered, devices: [mbp]),
      throwsA(isA<TomSecretsOuterException>()),
    );
  });

  test('format 1 is still read and written as before', () async {
    final key = TomSecretsRepositoryKey.generate();
    final file = await tomSecretsOuterEncrypt(content, path: path, keys: [key]);
    expect(tomSecretsOuterFormatOf(file), 1);
    expect(tomSecretsOuterRecoveryOf(file), isNull);
    expect(await open(file, keys: [key]), content);
  });

  test('a device left out of a write does not open the new file; the '
      'others open it with the keys they had', () async {
    String text(TomSecretsSlotKeyPair self, List<TomSecretsSlotKeyPair> all) =>
        [
          TomSecretsOuterKeyText.selfItem(self.secretBase64()),
          for (final d in all)
            TomSecretsOuterKeyText.deviceItem(d.publicKey.toBase64()),
        ].join(',');
    final before = await tomSecretsOuterEncryptDevices(
      content,
      path: path,
      recovery: recovery.publicKey,
      devices: [mbp.publicKey, bigbeast.publicKey, laptop.publicKey],
    );
    expect(await open(before, devices: [laptop]), content);
    // mbp writes it again: the laptop was revoked, so it is no longer among
    // the devices; the recovery key comes from the file.
    final codec = tomSecretsOuterCodecFor(path, text(mbp, [mbp, bigbeast]))!;
    expect(await codec.decode(before), content);
    expect(codec.writtenFormat, 2);
    final after = await codec.encode(content);
    expect(tomSecretsOuterFormatOf(after), 2);
    expect(tomSecretsOuterRecoveryOf(after), recovery.publicKey);
    await expectLater(
      open(after, devices: [laptop]),
      throwsA(isA<TomKeyRequiredException>()),
    );
    expect(await open(after, devices: [bigbeast]), content);
    expect(await open(after, devices: [mbp]), content);
  });

  test('a new device\'s slot is added at the next write by a device that '
      'opens the file', () async {
    final before = await tomSecretsOuterEncryptDevices(
      content,
      path: path,
      recovery: recovery.publicKey,
      devices: [mbp.publicKey],
    );
    await expectLater(
      open(before, devices: [bigbeast]),
      throwsA(isA<TomKeyRequiredException>()),
    );
    final codec = tomSecretsOuterCodecFor(
      path,
      tomSecretsJoinOuterKeys([
        TomSecretsOuterKeyText.selfItem(mbp.secretBase64()),
        TomSecretsOuterKeyText.deviceItem(bigbeast.publicKey.toBase64()),
      ]),
    )!;
    await codec.decode(before);
    final after = await codec.encode(content);
    expect(await open(after, devices: [bigbeast]), content);
    expect(await open(after, devices: [mbp]), content, reason: 'its own');
  });

  test(
    'a scoped device (a server) gets a slot only in a write of the vault '
    'it is scoped to; a writer that does not name its vault gives it none',
    () async {
      const served = 'github:demo/vaults/vaults/fleet.kdbx.tsmx';
      final directory = TomSecretsSlotDirectory(
        selfSecret: base64.decode(mbp.secretBase64()),
        devices: [bigbeast.publicKey],
        scoped: {
          served: [laptop.publicKey],
        },
      );
      expect(directory.devicesFor(served), [
        bigbeast.publicKey,
        laptop.publicKey,
      ]);
      expect(
        directory.devicesFor('github:demo/vaults/vaults/other.kdbx.tsmx'),
        [bigbeast.publicKey],
      );
      expect(directory.devicesFor(null), [bigbeast.publicKey]);
      final first = await tomSecretsOuterEncryptDevices(
        content,
        path: path,
        recovery: recovery.publicKey,
        devices: [mbp.publicKey],
      );
      Future<Uint8List> write(String? vault) async {
        final codec = tomSecretsOuterCodecFor(
          path,
          null,
          slots: directory,
          vault: vault,
        )!;
        await codec.decode(first);
        return codec.encode(content);
      }

      final servedFile = await write(served);
      expect(await open(servedFile, devices: [laptop]), content);
      expect(await open(servedFile, devices: [bigbeast]), content);
      for (final other in [
        await write('github:demo/vaults/vaults/other.kdbx.tsmx'),
        await write(null),
      ]) {
        expect(await open(other, devices: [bigbeast]), content);
        await expectLater(
          open(other, devices: [laptop]),
          throwsA(isA<TomKeyRequiredException>()),
        );
      }
      directory.clear();
      expect(directory.scoped, isEmpty);
    },
  );

  test('the move to format 2 and back keeps the content', () async {
    final key = TomSecretsRepositoryKey.generate();
    final v1 = await tomSecretsOuterEncrypt(content, path: path, keys: [key]);
    final self = TomSecretsOuterKeyText.selfItem(mbp.secretBase64());
    // To format 2: the recovery key named, the repository key opens the
    // file as kept before.
    final up = tomSecretsOuterCodecFor(
      path,
      [
        key.toBase64(),
        TomSecretsOuterKeyText.recoveryItem(recovery.publicKey.toBase64()),
        self,
      ].join(','),
    )!;
    final plain = await up.decode(v1);
    final v2 = await up.encode(plain);
    expect(tomSecretsOuterFormatOf(v2), 2);
    expect(await open(v2, devices: [mbp]), content);
    // A stale repository key in the text does not move it back: the file
    // decoded was format 2.
    final stale = tomSecretsOuterCodecFor(path, '${key.toBase64()},$self')!;
    expect(
      tomSecretsOuterFormatOf(await stale.encode(await stale.decode(v2))),
      2,
    );
    // Back to the shared key: format 1 with a new repository key alone.
    final shared = TomSecretsRepositoryKey.generate();
    final down = tomSecretsOuterCodecFor(
      path,
      [TomSecretsOuterKeyText.format1Item, shared.toBase64(), self].join(','),
    )!;
    final v1again = await down.encode(await down.decode(v2));
    expect(tomSecretsOuterFormatOf(v1again), 1);
    expect(tomSecretsOuterKeyIds(v1again), [shared.keyIdHex]);
    expect(await open(v1again, keys: [shared]), content);
  });

  test('the outer key text: repository keys and tokens apart; the device '
      'items are not kept', () {
    final key = TomSecretsRepositoryKey.generate().toBase64();
    final text = [
      key,
      TomSecretsOuterKeyText.recoveryItem('UkVD'),
      TomSecretsOuterKeyText.deviceItem('REVW'),
      TomSecretsOuterKeyText.selfItem('U0VMRg=='),
      TomSecretsOuterKeyText.format1Item,
    ].join(',');
    final parsed = TomSecretsOuterKeyText.parse(text);
    expect(parsed.repositoryKeys, [key]);
    expect(parsed.recovery, 'UkVD');
    expect(parsed.devices, ['REVW']);
    expect(parsed.selfSecrets, ['U0VMRg==']);
    expect(parsed.format1, isTrue);
    expect(tomSecretsOuterKeyList(text), [key]);
    expect(
      TomSecretsOuterKeyText.withoutDeviceItems(text),
      '$key,rec:UkVD,fmt:1',
    );
    expect(tomSecretsJoinOuterKeys([text, key]), text);
  });
}
