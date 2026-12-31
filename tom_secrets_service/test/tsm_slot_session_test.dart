// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A server-mode host reads a `tsm:` vault through a slot key's
/// session (protocol.md 6.11, 6.17 step 2), against the real tsm server,
/// `tom_secrets_relay`, started from its checkout on the loopback address
/// (`TSM_RELAY_DIR` names it; `buildkit -p tom_secrets_build :pipeline ci -- :test` sets it, and
/// without it these tests are skipped).
///
/// A client admin creates a realm whose vault's device list names the
/// admin (an approver, write) and the host `srv` by its slot key only. The
/// opener with srv's slot access reads what the admin wrote, takes a newer
/// head, writes nothing (`read_only`, before anything is sent), and loses
/// access once the list drops srv; another slot key gets `not_listed`. A
/// service in server mode whose key file names the vault without a realm
/// key serves its entry to a program. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 4))
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_core_storage/tom_core_storage.dart'
    show TomTokenRejectedException;
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';
import 'support/tsm_relay.dart';

const _vaultPassword = 'tsm-demo-slot-vault-pw';
const _path = 'svc.kdbx';

Uint8List _random(int n) {
  final r = Random.secure();
  return Uint8List.fromList([for (var i = 0; i < n; i++) r.nextInt(256)]);
}

/// A vault `svc` holding the entry `Token` with [value].
KdbxFile _vault(String value) {
  final file = tomSecretsNewVault(
    tomSecretsVaultCredentials(password: _vaultPassword),
    'svc',
    argon2: testArgon2,
  );
  TomSecretsMetadata(
    store: 'svc',
    kind: TomSecretsVaultKind.system,
  ).writeTo(file);
  final group = file.createGroup(parent: file.body.rootGroup, name: 'Svc');
  group.addEntry(
    KdbxEntry.create(file, group)
      ..setString(KdbxKeyCommon.TITLE, PlainValue('Token'))
      ..setString(KdbxKeyCommon.PASSWORD, ProtectedValue.fromString(value)),
  );
  return file;
}

String? _value(KdbxFile file) => file.body.rootGroup
    .getAllEntries()
    .where((e) => e.label == 'Token')
    .firstOrNull
    ?.getString(KdbxKeyCommon.PASSWORD)
    ?.getText();

Credentials get _credentials =>
    Credentials(ProtectedValue.fromString(_vaultPassword));

void main() {
  late TsmRelay relay;
  late Uint8List identity;
  late TomSecretsStoreClient store;
  late TomSecretsApproverKey adminKey;
  late String client;
  late TomSecretsStoreClientSession admin;
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  setUpAll(() async {
    if (tsmRelayDir == null) return;
    relay = await TsmRelay.start();
    identity = await relay.identity();
  });
  tearDownAll(() async {
    if (tsmRelayDir != null) await relay.stop();
  });

  String locator() => 'tsm:${relay.address}/$client/main/$_path';

  Map<String, Object?> adminEntry() => {
    'device': 'adm',
    'role': 'approver',
    'access': 'write',
    'approverKey': adminKey.publicKey.toJson(),
    'approverKeyId': adminKey.keyId,
  };

  Map<String, Object?> slotEntry(String device, TomSecretsSlotPublicKey key) =>
      {'device': device, 'slotKey': key.toBase64(), 'slotKeyId': key.keyIdHex};

  /// The admin writes [value] as the vault's next version over [previous];
  /// answers the blob.
  Future<String> write(String value, {String previous = '', int? at}) async {
    final file = _vault(value);
    tomSecretsSetVaultVersion(file, at ?? 1);
    return store.write(
      admin,
      vault: _path,
      bytes: await file.save(),
      version: at ?? 1,
      previousBlob: previous,
    );
  }

  /// A client of the server with the admin `adm`, a realm `main` whose
  /// vault lists the admin and the slot keys [slots] (device to key).
  Future<void> realm(Map<String, TomSecretsSlotPublicKey> slots) async {
    adminKey = await TomSecretsApproverKey.fromSeeds(_random(32), _random(32));
    client = 'demo-${Random.secure().nextInt(1 << 30).toRadixString(36)}';
    final created = await relay.owner({
      'op': 'owner.client.create',
      'client': client,
      'name': 'Demo',
      'policy': {
        'maxRealms': 2,
        'storageKinds': ['local'],
      },
      'admin': {'device': 'adm', 'approverKey': adminKey.publicKey.toJson()},
    });
    expect(created['op'], 'owner.clientInfo', reason: '$created');
    store = TomSecretsStoreClient(Uri.parse(relay.address), identity);
    await store.createRealm(
      client: client,
      realm: 'main',
      device: 'adm',
      key: adminKey,
      devices: await store.signDeviceList(
        client: client,
        realm: 'main',
        vault: _path,
        device: 'adm',
        key: adminKey,
        devices: [
          adminEntry(),
          for (final MapEntry(:key, :value) in slots.entries)
            slotEntry(key, value),
        ],
      ),
    );
    admin = await store.open(
      client: client,
      realm: 'main',
      device: 'adm',
      key: adminKey,
    );
  }

  group('the store client and the opener', () {
    late TomSecretsSlotKeyPair slot;

    setUp(() async {
      if (tsmRelayDir == null) return;
      slot = await TomSecretsSlotKeyPair.generate();
      addTearDown(slot.dispose);
      await realm({'srv': slot.publicKey});
    });

    TomSecretsTsmOpener opener(TomSecretsSlotKeyPair key) =>
        TomSecretsTsmOpener(
          access: (vault) async => TomSecretsTsmAccess.slot(
            identity: identity,
            device: 'srv',
            slotKey: () => TomSecretsSlotKeyPair.fromSecret(key.secret),
          ),
          admin: () =>
              throw StateError('a server-mode host is no client admin'),
        );

    test('a slot key opens a read-only session sealed to it; another slot '
        'key is not listed', () async {
      final session = await store.openWithSlotKey(
        client: client,
        realm: 'main',
        device: 'srv',
        slot: slot,
      );
      expect(session.readOnly, isTrue);
      expect(session.slotKeyId, slot.publicKey.keyIdHex);
      expect(session.key, isNull);
      await write('demo-slot-1');
      final heads = await store.heads(session);
      expect(heads.keys, contains(_path));
      // Nothing of a write is sent: the session has no key to sign with.
      await expectLater(
        store.write(session, vault: _path, bytes: [1, 2, 3], version: 9),
        throwsA(
          isA<TomSecretsStoreClientException>().having(
            (e) => e.reason,
            'reason',
            'read_only',
          ),
        ),
      );
      final other = await TomSecretsSlotKeyPair.generate();
      addTearDown(other.dispose);
      await expectLater(
        store.openWithSlotKey(
          client: client,
          realm: 'main',
          device: 'srv',
          slot: other,
        ),
        throwsA(
          isA<TomSecretsStoreClientException>().having(
            (e) => e.reason,
            'reason',
            'not_listed',
          ),
        ),
      );
    });

    test('the opener reads what the admin wrote, takes a newer head, writes '
        'nothing, and loses access once the list drops it', () async {
      final blob1 = await write('demo-slot-1');
      final o = opener(slot);
      addTearDown(o.drop);
      final first = await o.open(locator(), _credentials);
      expect(_value(first.file), 'demo-slot-1');
      expect(first.source, 'tsm');

      await write('demo-slot-2', previous: blob1, at: 2);
      final second = await o.open(locator(), _credentials);
      expect(_value(second.file), 'demo-slot-2');
      expect(second.revision, isNot(first.revision));

      await expectLater(
        o.commit(
          locator(),
          second.file,
          base: second.stored,
          credentials: _credentials,
        ),
        throwsA(
          isA<TomSecretsSaveException>().having(
            (e) => e.reason,
            'reason',
            'read_only',
          ),
        ),
      );
      final heads = await store.heads(admin);
      expect(heads[_path]?['version'], '2', reason: 'nothing was written');

      // The list drops srv: its session ends at its next request.
      await store.setDevices(
        admin,
        vault: _path,
        devices: [adminEntry()],
        version: 2,
      );
      await expectLater(
        o.open(locator(), _credentials),
        throwsA(isA<TomTokenRejectedException>()),
      );
    });

    test(
      'an opener with a slot key the list does not name is refused',
      () async {
        await write('demo-slot-1');
        final other = await TomSecretsSlotKeyPair.generate();
        addTearDown(other.dispose);
        final o = opener(other);
        addTearDown(o.drop);
        await expectLater(
          o.open(locator(), _credentials),
          throwsA(isA<TomTokenRejectedException>()),
        );
      },
    );
  }, skip: tsmRelayDir == null ? 'TSM_RELAY_DIR is not set' : false);

  group('a service in server mode', () {
    test('serves a tsm: vault its key file names without a realm key, read '
        'with its slot key', () async {
      final demoA = await Demo.create();
      final demoB = await Demo.create();
      demoB.bootstrap = TomSecretsBootstrap(
        hostKeys: 'file:${demoA.dir}/${tomSecretsHostKeysPath('srv')}',
        dataDirectory: '${demoB.dir}/data',
      );
      final mbp = await demoA.start(
        transport: transport,
        host: 'mbp',
        keychain: TomInMemorySecretStore(),
      );
      final srv = await demoB.start(
        transport: transport,
        host: 'srv',
        policy: const AllowAllPolicy(),
      );
      final adminA = await TomSecretsAdminClient.connect(
        demoA.runtime(transport),
        demoA.adminKey,
      );
      addTearDown(adminA.close);
      final adminB = await TomSecretsAdminClient.connect(
        demoB.runtime(transport),
        demoB.adminKey,
      );
      addTearDown(adminB.close);
      await adminA.unlock(primaryPassword);
      await adminB.request('unlock');

      // The realm lists srv by its slot key only; the admin writes the vault.
      await realm({'srv': (await srv.trust.slotKey()).publicKey});
      await write('demo-served-by-slot');

      final tokenKey = Uint8List(32)..[0] = 5;
      srv.trust.approvers.add(
        TomSecretsRecordedApprover(
          device: 'mbp',
          approverKey: (await mbp.trust.approverKey()).publicKey,
          linkKey: (await mbp.trust.linkKey()).publicKey,
          tokenKey: tokenKey,
        ),
      );
      await srv.writeTrust();
      mbp.trust.hosts.add(
        TomSecretsRecordedHost(
          host: 'srv',
          linkKey: (await srv.trust.linkKey()).publicKey,
          tokenKey: tokenKey,
        ),
      );
      await mbp.writeTrust();
      final mbpApprover = (await mbp.trust.approverKey()).publicKey.toJson();
      final mbpSlot = (await mbp.trust.slotKey()).publicKey.toBase64();
      await adminA.request('lock');
      final primary = await KdbxFormat().read(
        File(demoA.primaryPath).readAsBytesSync(),
        Credentials(ProtectedValue.fromString(primaryPassword)),
      );
      TomSecretsDeviceRecords(primary)
        ..put(
          TomSecretsDeviceRecord(
            device: 'mbp',
            paired: DateTime.utc(2026, 12),
            approverKey: mbpApprover,
            outerKey: mbpSlot,
          ),
        )
        ..put(
          TomSecretsDeviceRecord(
            device: 'srv',
            paired: DateTime.utc(2026, 12),
            approverKey: (await srv.trust.approverKey()).publicKey.toJson(),
            outerKey: (await srv.trust.slotKey()).publicKey.toBase64(),
            serverMode: true,
          ),
        );
      // The vault in the primary's list with the server's key and no realm
      // key: srv reads it with its slot key.
      TomSecretsPrimaryVaults(primary).put(
        TomSecretsVaultKeys(
          name: 'svc',
          locator: locator(),
          password: _vaultPassword,
          serverIdentity: base64.encode(identity),
        ),
      );
      File(demoA.primaryPath).writeAsBytesSync(await primary.save());
      await adminA.unlock(primaryPassword);
      await adminA.request('host.keys.set', {
        'host': 'srv',
        'vaults': ['svc'],
      });
      await adminB.request('reload');

      final c = await TomSecretsClient.connect(
        clientName: 'demo-client',
        environment: demoB.clientEnvironment(),
      );
      addTearDown(c.close);
      expect((await c.get('svc/Svc/Token')).text, 'demo-served-by-slot');
      final status = await adminB.request('status');
      final svc = [
        for (final s in status['stores']! as List)
          if ((s as Map)['name'] == 'svc') s,
      ].single;
      expect(svc['backend'], 'tsm', reason: '$svc');
    });
  }, skip: tsmRelayDir == null ? 'TSM_RELAY_DIR is not set' : false);

  group('an approver gives a server a tsm: vault', () {
    test('the server is listed by its slot key and holds no realm key; taken '
        'off with the vault and by its revocation', () async {
      final demoA = await Demo.create();
      final demoB = await Demo.create();
      demoB.bootstrap = TomSecretsBootstrap(
        hostKeys: 'file:${demoA.dir}/${tomSecretsHostKeysPath('srv')}',
        dataDirectory: '${demoB.dir}/data',
      );
      final mbp = await demoA.start(
        transport: transport,
        host: 'mbp',
        keychain: TomInMemorySecretStore(),
      );
      final srv = await demoB.start(
        transport: transport,
        host: 'srv',
        policy: const AllowAllPolicy(),
      );
      final adminA = await TomSecretsAdminClient.connect(
        demoA.runtime(transport),
        demoA.adminKey,
      );
      addTearDown(adminA.close);
      final adminB = await TomSecretsAdminClient.connect(
        demoB.runtime(transport),
        demoB.adminKey,
      );
      addTearDown(adminB.close);
      await adminA.unlock(primaryPassword);
      await adminB.request('unlock');

      // mbp is the admin of a new client; it creates the vault there, which
      // lists its realm key and mbp (the primary keeps the realm key).
      final me = await adminA.request('pair.identity');
      client = 'demo-${Random.secure().nextInt(1 << 30).toRadixString(36)}';
      final created = await relay.owner({
        'op': 'owner.client.create',
        'client': client,
        'name': 'Demo',
        'policy': {
          'maxRealms': 2,
          'storageKinds': ['local'],
        },
        'admin': {'device': me['device'], 'approverKey': me['approverKey']},
      });
      expect(created['op'], 'owner.clientInfo', reason: '$created');
      final file = _vault('demo-given-by-slot');
      await adminA.request('vault.create', {
        'store': 'svc',
        'location': locator(),
        'bytes': base64.encode(await tomSecretsEncodeStored(locator(), file)),
        'keys': {'password': _vaultPassword},
        'serverIdentity': base64.encode(identity),
      });

      final tokenKey = Uint8List(32)..[0] = 5;
      srv.trust.approvers.add(
        TomSecretsRecordedApprover(
          device: 'mbp',
          approverKey: (await mbp.trust.approverKey()).publicKey,
          linkKey: (await mbp.trust.linkKey()).publicKey,
          tokenKey: tokenKey,
        ),
      );
      await srv.writeTrust();
      mbp.trust.hosts.add(
        TomSecretsRecordedHost(
          host: 'srv',
          linkKey: (await srv.trust.linkKey()).publicKey,
          tokenKey: tokenKey,
        ),
      );
      await mbp.writeTrust();
      final mbpApprover = (await mbp.trust.approverKey()).publicKey.toJson();
      final mbpSlot = (await mbp.trust.slotKey()).publicKey.toBase64();
      final srvSlot = (await srv.trust.slotKey()).publicKey;
      await adminA.request('lock');
      final primary = await KdbxFormat().read(
        File(demoA.primaryPath).readAsBytesSync(),
        Credentials(ProtectedValue.fromString(primaryPassword)),
      );
      expect(
        TomSecretsPrimaryVaults(primary).byName('svc')?.realmKey,
        isNotNull,
        reason: 'the primary keeps the realm key',
      );
      TomSecretsDeviceRecords(primary)
        ..put(
          TomSecretsDeviceRecord(
            device: 'mbp',
            paired: DateTime.utc(2026, 12),
            approverKey: mbpApprover,
            outerKey: mbpSlot,
          ),
        )
        ..put(
          TomSecretsDeviceRecord(
            device: 'srv',
            paired: DateTime.utc(2026, 12),
            approverKey: (await srv.trust.approverKey()).publicKey.toJson(),
            outerKey: srvSlot.toBase64(),
            serverMode: true,
          ),
        );
      File(demoA.primaryPath).writeAsBytesSync(await primary.save());
      await adminA.unlock(primaryPassword);

      // The vault's device list as the client admin reads it.
      store = TomSecretsStoreClient(Uri.parse(relay.address), identity);
      final mbpSession = await store.open(
        client: client,
        realm: 'main',
        device: '${me['device']}',
        key: await mbp.trust.approverKey(),
      );
      Future<List<Map<String, Object?>>> servers() async {
        final got = await store.deviceLists(mbpSession, vault: _path);
        final list = (got['lists']! as List).cast<Map>().single;
        return [
          for (final d in list['devices']! as List)
            if ((d as Map)['role'] == 'server') d.cast<String, Object?>(),
        ];
      }

      Future<String?> served() async {
        final c = await TomSecretsClient.connect(
          clientName: 'demo-client',
          environment: demoB.clientEnvironment(),
        );
        try {
          return (await c.get('svc/Svc/Token')).text;
        } on TomSecretsClientException {
          return null;
        } finally {
          await c.close();
        }
      }

      // A key file written while the vault's list cannot be written (the
      // server down): the realm key stays, as in a key file of before, and
      // srv's status names it.
      await relay.stop(keepStorage: true);
      await adminA.request('host.keys.set', {
        'host': 'srv',
        'vaults': ['svc'],
      });
      await adminB.request('reload');
      final before =
          ((await adminB.request('status'))['control'] as Map?) ?? const {};
      expect(before['realmKeyVaults'], ['svc'], reason: '$before');
      expect(before['warnings'], contains('realm_key'), reason: '$before');
      relay = await TsmRelay.start(port: relay.port, storage: relay.storage);
      // mbp's next unlock writes the key file again: srv is listed by its
      // slot key and its key file holds no realm key.
      await adminA.request('lock');
      await adminA.unlock(primaryPassword);
      expect(await servers(), [
        {
          'device': 'srv',
          'role': 'server',
          'access': 'read',
          'slotKey': srvSlot.toBase64(),
          'slotKeyId': srvSlot.keyIdHex,
        },
      ]);
      await adminB.request('reload');
      expect(await served(), 'demo-given-by-slot');
      final control =
          ((await adminB.request('status'))['control'] as Map?) ?? const {};
      expect(
        control.containsKey('realmKeyVaults'),
        isFalse,
        reason: 'the key file holds no realm key: $control',
      );

      // The vault taken out of srv's key file: srv is off the list.
      await adminA.request('host.keys.set', {'host': 'srv', 'vaults': []});
      expect(await servers(), isEmpty);
      await adminA.request('host.keys.set', {
        'host': 'srv',
        'vaults': ['svc'],
      });
      expect(await servers(), hasLength(1));

      // srv revoked: off the list, refused at its next request.
      final revoked = await adminA.requestSealed(
        'device.change',
        fields: {'action': 'revoke', 'device': 'srv'},
        sealed: {'password': utf8.encode(primaryPassword)},
      );
      expect(revoked['state'], 'done', reason: '$revoked');
      expect(await servers(), isEmpty);
      final srvSession = store.openWithSlotKey(
        client: client,
        realm: 'main',
        device: 'srv',
        slot: await srv.trust.slotKey(),
      );
      await expectLater(
        srvSession,
        throwsA(
          isA<TomSecretsStoreClientException>().having(
            (e) => e.reason,
            'reason',
            'not_listed',
          ),
        ),
      );
    });
  }, skip: tsmRelayDir == null ? 'TSM_RELAY_DIR is not set' : false);
}
