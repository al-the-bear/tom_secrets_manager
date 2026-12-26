// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Pairing into a realm (protocol.md 6.15, 9.8) with two services: `mbp`
/// holds the realms `default` and `work` and gives through a
/// `TomSecretsPairingWindow` as its app does (its keys from `pair.identity`
/// and its record with `pair.record`, both naming the realm); `bigbeast`,
/// set up with a realm of its own, receives with `realm.pair`.
///
/// - Pairing into a second realm leaves the first intact; the bundle is the
///   realm's only and never carries another realm's keys.
/// - Revoking in one realm keeps the other working.
/// - Leaving a realm removes its keys and asks its approvers to revoke.
/// - A server pairs into a realm of its own (server mode in that realm).
/// - A realm's approver reaches only that realm's engine over its link.
/// - With TSM_RELAY_DIR, realms of two clients on one tsm server: the
///   device is linked to the giver's client, refused on the other's realm,
///   seen as two unrelated device keys; the client-admin flag is honoured;
///   a revocation makes the server refuse it at once.
///
/// Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 5))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomSecretStore;
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';
import 'support/tsm_relay.dart';

const _workPassword = 'work-demo-pw';

/// A keychain whose items the test reads.
final class _Keychain implements TomSecretStore {
  final Map<String, String> items = {};

  @override
  Future<String?> read(String handle) async => items[handle];

  @override
  Future<void> write(String handle, String secret) async =>
      items[handle] = secret;

  @override
  Future<void> delete(String handle) async => items.remove(handle);
}

Matcher _refused(String kind, String reason) => throwsA(
  isA<TomSecretsAdminException>()
      .having((e) => e.kind, 'kind', kind)
      .having((e) => e.details['reason'], 'reason', reason),
);

void main() {
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  late Demo giverDemo;
  late TomSecretsService giver;
  late TomSecretsAdminClient g;
  late String workPath;
  late String workUid;
  late Demo recvDemo;
  late TomSecretsService recv;
  late TomSecretsAdminClient r;
  late _Keychain keychain;

  Future<TomSecretsAdminClient> admin(Demo demo) async {
    final a = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(a.close);
    return a;
  }

  setUp(() async {
    giverDemo = await Demo.create();
    final dir = Directory('${giverDemo.dir}/work')..createSync();
    final work = tomSecretsNewVault(
      Credentials(ProtectedValue.fromString(_workPassword)),
      'primary',
      argon2: testArgon2,
    );
    addDemoEntry(work, ['Db'], 'Main', 'work-db-pw');
    workUid = tomSecretsGiveRealmUid(work);
    workPath = '${dir.path}/primary.kdbx';
    await File(workPath).writeAsBytes(await work.save());
    giverDemo.bootstrap = TomSecretsBootstrap(
      primary: giverDemo.bootstrap.primary,
      dataDirectory: giverDemo.bootstrap.dataDirectory,
      deviceKey: giverDemo.bootstrap.deviceKey,
      realms: [TomSecretsRealmEntry(name: 'work', primary: 'file:$workPath')],
    );
    giver = await giverDemo.start(
      transport: transport,
      host: 'mbp',
      keychain: _Keychain(),
    );
    g = await admin(giverDemo);
    await g.unlock(primaryPassword);
    await g.unlock(_workPassword, realm: 'work');

    recvDemo = await Demo.create(deviceKey: TomSecretsDeviceKeyMode.keychain);
    keychain = _Keychain();
    final data = Directory(recvDemo.bootstrap.dataDirectory)
      ..createSync(recursive: true);
    File('${data.path}/bootstrap.yaml').writeAsStringSync(
      'primary: file:${recvDemo.primaryPath}\ndevice_key: keychain\n',
    );
    recvDemo.bootstrap = await TomSecretsBootstrap.read(
      '${data.path}/bootstrap.yaml',
    );
    recv = await recvDemo.start(
      transport: transport,
      host: 'bigbeast',
      keychain: keychain,
    );
    r = await admin(recvDemo);
    await r.unlock(primaryPassword);
  });

  Future<TomSecretsClient> clientOf(Demo demo) async {
    final c = await TomSecretsClient.connect(
      clientName: 'demo-realm-pairing',
      environment: demo.clientEnvironment(),
    );
    addTearDown(c.close);
    return c;
  }

  Future<List<String>> names(TomSecretsAdminClient a) async => [
    for (final realm in await a.realms()) realm['name']! as String,
  ];

  /// The giving side of [realm], as the app's Pairing screen runs it: its
  /// keys from `pair.identity`, a bundle of [vaults] (a server's bundle
  /// naming [hostKeys]).
  Future<
    ({
      TomSecretsPairingWindow window,
      TomSecretsPairingCode code,
      TomSecretsPairingPeerKeys identity,
      Completer<TomSecretsPairingBundle> sent,
    })
  >
  giving(
    String? realm,
    List<TomSecretsPairingVault> vaults, {
    String? hostKeys,
    TomSecretsAdminClient? from,
  }) async {
    final identity = TomSecretsPairingPeerKeys.fromJson(
      await (from ?? g).request('pair.identity', {'realm': ?realm}),
    );
    final code = TomSecretsPairingCode.generate();
    final sent = Completer<TomSecretsPairingBundle>();
    TomSecretsPairingBundle bundle() => TomSecretsPairingBundle(
      vaults: vaults,
      giverKeys: identity,
      hostKeys: hostKeys,
    );
    final w = await TomSecretsPairingWindow.open(
      addresses: [InternetAddress.loopbackIPv4],
      allowLoopback: true,
      code: code,
      device: 'mbp',
      bundleFor: (_) async => hostKeys != null ? null : _sent(sent, bundle()),
      serverBundleFor: (_) async =>
          hostKeys == null ? null : _sent(sent, bundle()),
    );
    return (window: w, code: code, identity: identity, sent: sent);
  }

  /// The giver keeps the device it paired in [realm] (`pair.record`).
  Future<Map<String, Object?>> record(
    String? realm,
    TomSecretsPairingGiven given, {
    bool serverMode = false,
    bool? storeAdmin,
    TomSecretsAdminClient? from,
  }) {
    final keys = given.receiverKeys;
    return (from ?? g).request('pair.record', {
      'realm': ?realm,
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
        if (serverMode) 'serverMode': true,
      },
      if (keys.storeKeys case final store?)
        'store': {...store.toJson(), 'admin': storeAdmin ?? false},
    });
  }

  Future<Map<String, Object?>> pair(
    TomSecretsPairingWindow w,
    TomSecretsPairingCode code, {
    String? name,
    String? password = _workPassword,
    bool server = false,
  }) => r.requestSealed(
    'realm.pair',
    fields: {
      'address': '127.0.0.1',
      'port': w.port,
      'name': ?name,
      if (server) 'server': true,
    },
    sealed: {
      'code': utf8.encode(code.text),
      'password': ?(password == null ? null : utf8.encode(password)),
    },
  );

  TomSecretsPairingVault workVault() => TomSecretsPairingVault(
    name: 'primary',
    locator: 'file:$workPath',
    primary: true,
  );

  test('pairing into a second realm leaves the first intact; the bundle is '
      'that realm\'s alone and never carries another realm\'s keys', () async {
    final ownApprover = recv.trust.approvers.length;
    // The work realm's stores only, named by the realm.
    final stores = (await g.request('vaultKeys', {'realm': 'work'}))['stores'];
    expect(
      jsonEncode(stores),
      isNot(contains(giverDemo.primaryPath)),
      reason: 'the default realm\'s primary is not in the work realm\'s keys',
    );
    final (:window, :code, :identity, :sent) = await giving('work', [
      workVault(),
    ]);
    expect(identity.realm, workUid);
    expect(identity.realmName, 'work');
    final defaultIdentity = TomSecretsPairingPeerKeys.fromJson(
      await g.request('pair.identity'),
    );
    expect(
      identity.approverKey!.keyId,
      isNot(defaultIdentity.approverKey!.keyId),
    );
    expect(identity.linkKey.toJson(), isNot(defaultIdentity.linkKey.toJson()));

    final answer = await pair(window, code);
    expect(answer['realm'], 'work', reason: 'the giver\'s name proposed');
    expect(answer['giver'], 'mbp');
    expect(answer['uid'], workUid);
    final bundle = await sent.future;
    expect([for (final v in bundle.vaults) v.locator], ['file:$workPath']);
    final text = jsonEncode(bundle.toJson());
    expect(text, isNot(contains(defaultIdentity.approverKey!.keyId)));
    expect(text, isNot(contains(giverDemo.primaryPath)));

    final given = await window.result;
    await record('work', given);
    // The giver keeps the device in the work realm only.
    Future<List<String>> paired(String? realm) async => [
      for (final d
          in (await g.request('pair.list', {'realm': ?realm}))['devices']!
              as List)
        (d as Map)['device']! as String,
    ];
    expect(await paired('work'), contains('bigbeast'));
    expect(await paired(null), isNot(contains('bigbeast')));

    // The receiver: its own realm untouched, the work realm served.
    expect(await names(r), ['default', 'work']);
    expect(recv.trust.approvers, hasLength(ownApprover));
    final work = recv.realmEngines['work']!;
    expect(work.realmUid, workUid);
    expect(work.trust.approver('mbp'), isNotNull);
    final c = await clientOf(recvDemo);
    expect((await c.get('work:primary/Db/Main')).text, 'work-db-pw');
    expect((await c.get('primary/Db/Main')).text, 'demo-db-pw');
    expect(
      File(
        '${recvDemo.bootstrap.dataDirectory}/bootstrap.yaml',
      ).readAsStringSync(),
      contains('  - name: work\n    primary: "file:$workPath"'),
    );
    expect(
      File(
        '${recvDemo.bootstrap.dataDirectory}/realms/work/bootstrap.yaml',
      ).existsSync(),
      isFalse,
    );
    // A name taken is refused before anything is received.
    final again = await giving('work', [workVault()]);
    await expectLater(
      pair(again.window, again.code),
      _refused('denied', 'exists'),
    );
    await again.window.close();
  });

  test('revoking in one realm keeps the other working; leaving a realm '
      'removes its keys and asks its approvers to revoke it', () async {
    final (:window, :code, identity: _, sent: _) = await giving('work', [
      workVault(),
    ]);
    await pair(window, code, name: 'job');
    await record('work', await window.result);
    expect(
      keychain.items.keys.where((k) => k.startsWith('tsm.realm.')),
      isNotEmpty,
    );

    // Leaving: the own revocation in the realm's primary, approved by no
    // other device yet; the realm's keys, folder and entry gone here.
    await r.realmLeave('job', password: _workPassword);
    expect(await names(r), ['default']);
    expect(
      keychain.items.keys.where((k) => k.startsWith('tsm.realm.')),
      isEmpty,
    );
    expect(
      Directory('${recvDemo.bootstrap.dataDirectory}/realms/job').existsSync(),
      isFalse,
    );
    final file = await KdbxFormat().read(
      File(workPath).readAsBytesSync(),
      Credentials(ProtectedValue.fromString(_workPassword)),
    );
    final mine = TomSecretsDeviceRecords(file).byDevice('bigbeast')!;
    expect(mine.isRevoked, isTrue);
    expect(mine.revocation!['approver'], 'bigbeast');
    final unapproved = <String>[];
    await tomSecretsSlotDevices(
      TomSecretsDeviceRecords(file).list(),
      unapproved: unapproved,
      realm: workUid,
    );
    expect(unapproved, ['bigbeast'], reason: 'its approvers confirm it');

    // The giver confirms the revocation in the work realm; its default
    // realm and the receiver's own realm go on.
    final changed = await g.requestSealed(
      'device.change',
      fields: {'realm': 'work', 'action': 'revoke', 'device': 'bigbeast'},
      sealed: {'password': utf8.encode(_workPassword)},
    );
    expect(changed['state'], 'done');
    final c = await clientOf(recvDemo);
    expect((await c.get('primary/Db/Main')).text, 'demo-db-pw');
    final gc = await clientOf(giverDemo);
    expect((await gc.get('primary/Db/Main')).text, 'demo-db-pw');
    expect((await gc.get('work:primary/Db/Main')).text, 'work-db-pw');
  });

  test('a server pairs into a realm of its own in server mode: no master '
      'password, its key file written by the giver; unlocked, it serves '
      'only the vault chosen', () async {
    final keyFile =
        'file:${giverDemo.dir}/${tomSecretsHostKeysPath('bigbeast')}';
    final (:window, :code, identity: _, sent: _) = await giving(
      null,
      const [],
      hostKeys: keyFile,
    );
    final answer = await pair(
      window,
      code,
      name: 'fleet',
      password: null,
      server: true,
    );
    expect(answer['serverMode'], isTrue);
    expect(recv.realmEngines['fleet']!.isLocked, isTrue, reason: 'locked');
    await record(null, await window.result, serverMode: true);
    await g.request('host.keys.set', {
      'host': 'bigbeast',
      'vaults': ['team'],
    });
    expect(await names(r), ['default', 'fleet']);
    final fleet = recv.realmEngines['fleet']!;
    expect(fleet.serverMode, isTrue);
    expect(
      File(
        '${recvDemo.bootstrap.dataDirectory}/bootstrap.yaml',
      ).readAsStringSync(),
      contains('  - name: fleet\n    host_keys: "$keyFile"'),
    );
    await r.unlockServer(realm: 'fleet');
    final c = await clientOf(recvDemo);
    expect((await c.get('fleet:team/Api/Token')).text, 'demo-api-token');
    expect(fleet.vaults.primary, isNull);
    // The device's own realm goes on.
    expect((await c.get('primary/Db/Main')).text, 'demo-db-pw');
  });

  test('a realm\'s approver reaches only that realm\'s engine over the '
      'approval link: the other realm\'s settings stay', () async {
    // bigbeast's work realm listens on a link of its own.
    final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final port = probe.port;
    await probe.close();
    final (:window, :code, identity: _, sent: _) = await giving('work', [
      workVault(),
    ]);
    final pairing = r.requestSealed(
      'realm.pair',
      fields: {
        'address': '127.0.0.1',
        'port': window.port,
        'approvalLink': '127.0.0.1:$port',
      },
      sealed: {
        'code': utf8.encode(code.text),
        'password': utf8.encode(_workPassword),
      },
    );
    final given = await window.result;
    await pairing;
    await g.request('pair.record', {
      'realm': 'work',
      'device': given.receiver,
      'tokenKey': base64.encode(given.tokenKey),
      'host': {
        'linkKey': given.receiverKeys.linkKey.toJson(),
        'address': '127.0.0.1:$port',
      },
      'record': {'keyIds': <String>[]},
    });
    final workGiver = giver.realmEngines['work']!;
    for (var i = 0; i < 300; i++) {
      if (workGiver.approverLinks?.connected.contains('bigbeast') ?? false) {
        break;
      }
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    expect(workGiver.approverLinks!.connected, contains('bigbeast'));
    // The default realm keeps no link to it.
    expect(
      giver.approverLinks?.connected ?? const {},
      isNot(contains('bigbeast')),
    );

    final got = await g.request('link.settings.get', {
      'realm': 'work',
      'host': 'bigbeast',
    });
    final device = (got['device']! as Map).cast<String, Object?>();
    await g.request('link.settings.set', {
      'realm': 'work',
      'host': 'bigbeast',
      'device': {...device, 'refreshMinutes': 41},
    });
    expect(recv.realmEngines['work']!.settings.refreshMinutes, 41);
    expect(recv.settings.refreshMinutes, isNot(41));
    // The default realm of the giver is no approver of bigbeast.
    await expectLater(
      g.request('link.settings.get', {'host': 'bigbeast'}),
      throwsA(isA<TomSecretsAdminException>()),
    );
  });

  group('realms of two clients on one tsm server', () {
    late TsmRelay relay;

    Future<void> invite(String client) async {
      await relay.owner({
        'op': 'owner.client.create',
        'client': client,
        'name': client,
        'policy': {
          'maxRealms': 1,
          'storageKinds': ['local'],
        },
      });
      final invitation = await relay.owner({
        'op': 'owner.invite.create',
        'client': client,
      });
      await g.inviteRedeem(
        invitation['link']! as String,
        code: invitation['code']! as String,
        name: client,
        password: '$client-demo-pw',
        create: {'storage': 'local'},
        address: relay.address,
      );
    }

    String primaryOf(List<Map<String, Object?>> realms, String name) =>
        realms.singleWhere((x) => x['name'] == name)['locator']! as String;

    /// The record bigbeast keeps for [realm]'s server realm.
    TomSecretsServerRealm recordOf(String serverRealm) =>
        TomSecretsServerRealm.fromJson(
          (jsonDecode(
                    keychain.items.entries
                        .singleWhere(
                          (e) => e.key.endsWith(
                            tomSecretsServerRealmHandle(serverRealm),
                          ),
                        )
                        .value,
                  )
                  as Map)
              .cast(),
        );

    Future<TomSecretsStoreClientSession> sessionOf(
      TomSecretsStoreClient store,
      TomSecretsServerRealm record, {
      String? client,
    }) async {
      final seeds = base64.decode(record.realmKey);
      return store.open(
        client: client ?? record.client,
        realm: record.realm,
        device: record.realmDevice,
        key: await TomSecretsApproverKey.fromSeeds(
          seeds.sublist(0, 32),
          seeds.sublist(32),
        ),
      );
    }

    setUp(() async {
      if (tsmRelayDir == null) return;
      relay = await TsmRelay.start(publicUrl: 'https://tsm.example.org');
      addTearDown(relay.stop);
    });

    test('linked to the giver\'s client, refused on the other client\'s '
        'realm, two unrelated device keys; the client-admin flag honoured; '
        'a revocation makes the server refuse it at once', () async {
      if (tsmRelayDir == null) return markTestSkipped('TSM_RELAY_DIR unset');
      final suffix = Random.secure().nextInt(1 << 20).toRadixString(36);
      final acme = 'acme$suffix';
      final beta = 'beta$suffix';
      await invite(acme);
      await invite(beta);
      final realms = await g.realms();

      Future<void> join(String name, {required bool admin}) async {
        final (:window, :code, :identity, sent: _) = await giving(name, [
          TomSecretsPairingVault(
            name: 'primary',
            locator: primaryOf(realms, name),
            primary: true,
          ),
        ]);
        expect(identity.serverRealm!.client, name);
        expect(identity.serverRealm!.reach, relay.address);
        final pairing = pair(window, code, password: '$name-demo-pw');
        final given = await window.result;
        expect(given.receiverKeys.storeKeys, isNotNull);
        final recorded = await record(name, given, storeAdmin: admin);
        expect(recorded['storeLists'], greaterThan(0));
        final answer = await pairing;
        expect(answer['realm'], name);
        expect((answer['serverRealm']! as Map)['client'], name);
      }

      await join(acme, admin: false);
      await join(beta, admin: true);
      expect(await names(r), ['default', acme, beta]);
      expect(recv.realmEngines[acme]!.isLocked, isFalse);

      final acmeRecord = recordOf('$acme/main');
      final betaRecord = recordOf('$beta/main');
      final store = TomSecretsStoreClient(
        Uri.parse(relay.address),
        base64.decode(acmeRecord.serverIdentity),
        origin: Uri.parse('https://tsm.example.org'),
      );
      // Two unrelated device keys: one per client's realm.
      expect(acmeRecord.realmKey, isNot(betaRecord.realmKey));
      final acmeSession = await sessionOf(store, acmeRecord);
      final acmeLists = await store.deviceLists(acmeSession);
      final listed = [
        for (final l in acmeLists['lists']! as List)
          for (final d in (l as Map)['devices']! as List)
            if ((d as Map)['device'] == 'bigbeast') d['approverKeyId'],
      ];
      expect(listed, isNotEmpty);
      final betaSession = await sessionOf(store, betaRecord);
      final betaLists = await store.deviceLists(betaSession);
      final betaIds = {
        for (final l in betaLists['lists']! as List)
          for (final d in (l as Map)['devices']! as List)
            if ((d as Map)['device'] == 'bigbeast') d['approverKeyId'],
      };
      expect(betaIds.intersection(listed.toSet()), isEmpty);
      // The client-admin flag: a client admin of beta, not of acme.
      bool admin(Map<String, Object?> lists) => [
        for (final a in ((lists['admins'] as Map?)?['admins'] as List? ?? []))
          (a as Map)['device'],
      ].contains('bigbeast');
      expect(admin(acmeLists), isFalse);
      expect(admin(betaLists), isTrue);
      // Refused on the other client's realm with the acme key.
      await expectLater(
        sessionOf(store, acmeRecord, client: beta),
        throwsA(isA<TomSecretsStoreClientException>()),
      );

      // Revoked in acme: refused there at once; beta goes on.
      final changed = await g.requestSealed(
        'device.change',
        fields: {'realm': acme, 'action': 'revoke', 'device': 'bigbeast'},
        sealed: {'password': utf8.encode('$acme-demo-pw')},
      );
      expect(changed['state'], 'done');
      await expectLater(
        sessionOf(store, acmeRecord),
        throwsA(
          isA<TomSecretsStoreClientException>().having(
            (e) => e.reason,
            'reason',
            'not_listed',
          ),
        ),
      );
      expect(await sessionOf(store, betaRecord), isNotNull);
    });
  });
}

TomSecretsPairingBundle _sent(
  Completer<TomSecretsPairingBundle> sent,
  TomSecretsPairingBundle bundle,
) {
  if (!sent.isCompleted) sent.complete(bundle);
  return bundle;
}
