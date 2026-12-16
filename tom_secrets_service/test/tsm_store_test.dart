// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** `tsm:` vaults (protocol.md 6.16, 6.17) against the real tsm
/// server, `tom_secrets_relay`, started from its checkout on the loopback
/// address (`TSM_RELAY_DIR` names it; `tom_secrets_build/ci.sh :test` sets
/// it, and without it these tests are skipped). The service's device is
/// made the admin of a client by a signed owner request; then a vault is
/// created there, opened, saved, merged over a head another device moved,
/// an older head refused, a changed server key refused, and a vault moved
/// from `github:` (a fake GitHub) to `tsm:` and back with its content kept.
/// Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 4))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_core_storage/github.dart';
import 'package:tom_core_storage/settings.dart';
import 'package:tom_core_storage/tom_core_storage.dart';
import 'package:tom_github_api/testing.dart';
import 'package:tom_github_api/tom_github_api.dart';
import 'package:tom_pqc/tom_pqc.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

final String? _relayDir = Platform.environment['TSM_RELAY_DIR'];
const _vaultPassword = 'tsm-demo-vault-pw';
const _otherPassword = 'tsm-demo-other-pw';
const _repo = 'al-the-bear/demo-tsm-vaults';
const _other = 'github:$_repo/other.kdbx';

/// The relay started for this file.
final class _Relay {
  _Relay(this.process, this.port, this.storage);
  final Process process;
  final int port;
  final Directory storage;

  String get address => 'http://127.0.0.1:$port';

  static Future<_Relay> start() async {
    final storage = await Directory.systemTemp.createTemp('tsm_relay_e2e');
    final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final port = probe.port;
    await probe.close();
    final config = File('${storage.path}/relay.yaml')
      ..writeAsStringSync('''
port: $port
host: 127.0.0.1
logLevel: warn
relay:
  mode: open
  storage: ${storage.path}/data
  dos:
    perSecond: 1000
    perMinute: 100000
    perDay: 1000000
''');
    final process = await Process.start(Platform.resolvedExecutable, [
      'run',
      'bin/tom_secrets_relay.dart',
      'config=${config.path}',
    ], workingDirectory: _relayDir);
    unawaited(process.stdout.drain<void>());
    final errors = StringBuffer();
    process.stderr.transform(utf8.decoder).listen(errors.write);
    final client = HttpClient();
    try {
      for (var i = 0; i < 240; i++) {
        try {
          final r = await (await client.getUrl(
            Uri.parse('http://127.0.0.1:$port/health'),
          )).close();
          await r.drain<void>();
          if (r.statusCode == 200) return _Relay(process, port, storage);
        } on SocketException {
          // Not listening yet.
        }
        await Future<void>.delayed(const Duration(milliseconds: 500));
      }
    } finally {
      client.close(force: true);
    }
    process.kill();
    throw StateError('the relay did not start: $errors');
  }

  Future<Map<String, Object?>> json(
    String method,
    String path, [
    Object? body,
  ]) async {
    final client = HttpClient();
    try {
      final request = await client.openUrl(method, Uri.parse('$address$path'));
      if (body != null) {
        request.headers.contentType = ContentType.json;
        request.write(jsonEncode(body));
      }
      final response = await request.close();
      return (jsonDecode(await utf8.decodeStream(response)) as Map)
          .cast<String, Object?>();
    } finally {
      client.close(force: true);
    }
  }

  /// The server's identity key.
  Future<Uint8List> identity() async =>
      base64.decode((await json('GET', '/v1/identity'))['identity']! as String);

  /// An owner request signed with the owner key the server made.
  Future<Map<String, Object?>> owner(Map<String, Object?> request) async {
    final keyFile =
        jsonDecode(
              File(
                '${storage.path}/data/store/keys/owner-key.json',
              ).readAsStringSync(),
            )
            as Map;
    final pair = await MlDsa65Ed25519.keyPairFromSecretKey(
      SecretBytes.fromBytes(base64.decode(keyFile['secretKey'] as String)),
    );
    final server =
        (await json('GET', '/v1/identity'))['fingerprint']! as String;
    final body = jsonEncode(request);
    final r = Random.secure();
    final nonce = base64.encode([for (var i = 0; i < 16; i++) r.nextInt(256)]);
    final time = DateTime.now().toUtc().toIso8601String().replaceFirst(
      RegExp(r'\.\d+'),
      '',
    );
    final message = BytesBuilder()
      ..add(tomSecretsLps(server))
      ..add(tomSecretsLps(body))
      ..add(tomSecretsLps(nonce))
      ..add(tomSecretsLps(time));
    final signature = await MlDsa65Ed25519.sign(
      message.toBytes(),
      pair.secretKey,
      context: Uint8List.fromList(utf8.encode('tsm-owner-request-v1')),
    );
    pair.dispose();
    return json('POST', '/v1/owner', {
      'op': 'owner.request',
      'body': body,
      'nonce': nonce,
      'time': time,
      'signature': base64.encode(signature),
    });
  }

  Future<void> stop() async {
    process.kill();
    await process.exitCode;
    await storage.delete(recursive: true);
  }
}

/// A vault file [name] holding the entry [title] with [value].
KdbxFile _vault(String name, String password, String title, String value) {
  final file = tomSecretsNewVault(
    tomSecretsVaultCredentials(password: password),
    name,
    argon2: testArgon2,
  );
  TomSecretsMetadata(
    store: name,
    kind: TomSecretsVaultKind.personal,
  ).writeTo(file);
  final group = file.createGroup(parent: file.body.rootGroup, name: 'Svc');
  group.addEntry(
    KdbxEntry.create(file, group)
      ..setString(KdbxKeyCommon.TITLE, PlainValue(title))
      ..setString(KdbxKeyCommon.PASSWORD, ProtectedValue.fromString(value)),
  );
  return file;
}

String? _value(KdbxFile file, String title) => file.body.rootGroup
    .getAllEntries()
    .where((e) => e.label == title)
    .firstOrNull
    ?.getString(KdbxKeyCommon.PASSWORD)
    ?.getText();

void main() {
  late _Relay relay;
  late Demo demo;
  late FakeGitHubServer github;
  late TomSecretsAdminClient admin;
  late TomSecretsService service;
  late String client;
  late Uint8List identity;
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  setUpAll(() async {
    if (_relayDir == null) return;
    relay = await _Relay.start();
    identity = await relay.identity();
  });
  tearDownAll(() async {
    if (_relayDir != null) await relay.stop();
  });

  String locator(String path) => 'tsm:${relay.address}/$client/main/$path';

  Future<void> putGitHub(String at, Uint8List bytes) async {
    final storage = TomGitHubStorage.withClient(
      GitHubApiClient(
        token: 'demo-seed',
        httpClient: github.client,
        baseUrl: FakeGitHubServer.baseUrl,
        minMutativeInterval: Duration.zero,
      ),
      committer: tomSecretsDeviceCommitter('seed'),
    );
    try {
      String? head;
      try {
        head = await storage.headOf(at);
      } on TomStorageException {
        head = null;
      }
      await storage.commit(
        at,
        TomChangeset.singleFile(bytes),
        expectedHead: head,
        message: 'seed',
      );
    } finally {
      storage.close();
    }
  }

  setUp(() async {
    if (_relayDir == null) return;
    github = FakeGitHubServer()..repo(_repo);
    demo = await Demo.create();
    // The primary lists a github: vault with its own token.
    final primary = await KdbxFormat().read(
      File(demo.primaryPath).readAsBytesSync(),
      Credentials(ProtectedValue.fromString(primaryPassword)),
    );
    TomSecretsPrimaryVaults(primary).put(
      TomSecretsVaultKeys(
        name: 'other',
        locator: _other,
        password: _otherPassword,
        githubToken: 'demo-other-token',
      ),
    );
    File(demo.primaryPath).writeAsBytesSync(await primary.save());
    await putGitHub(
      _other,
      await tomSecretsSaveVersioned(
        _vault('other', _otherPassword, 'Key', 'github-value-1'),
      ),
    );
    service = await demo.start(
      transport: transport,
      policy: const AllowAllPolicy(),
      keychain: TomInMemorySecretStore(),
      githubClient: github.client,
    );
    admin = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(admin.close);
    await admin.unlock(primaryPassword);
    // This device is made the admin of a new client of the server.
    final me = await admin.request('pair.identity');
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
  });

  Future<String?> get(String ref) async {
    final c = await TomSecretsClient.connect(
      clientName: 'demo-client',
      environment: demo.clientEnvironment(),
    );
    try {
      return (await c.get(ref)).text;
    } finally {
      await c.close();
    }
  }

  Future<Map<String, Object?>> create(String path, String value) async =>
      admin.request('vault.create', {
        'store': 'tsmteam',
        'location': locator(path),
        'bytes': base64.encode(
          await tomSecretsEncodeStored(
            locator(path),
            _vault('tsmteam', _vaultPassword, 'Token', value),
          ),
        ),
        'keys': {'password': _vaultPassword},
        'serverIdentity': base64.encode(identity),
      });

  /// The realm key the primary keeps for the vault, as another device of
  /// the user holds it.
  Future<({String device, TomSecretsApproverKey key})> realmKeyOf() async {
    final file = await admin.request('vaultFile', {'store': 'primary'});
    final primary = await KdbxFormat().read(
      base64.decode(file['bytes']! as String),
      Credentials(ProtectedValue.fromString(primaryPassword)),
    );
    final keys = TomSecretsPrimaryVaults(primary).byName('tsmteam')!;
    final seeds = base64.decode(keys.realmKey!);
    return (
      device: keys.realmDevice!,
      key: await TomSecretsApproverKey.fromSeeds(
        seeds.sublist(0, 32),
        seeds.sublist(32),
      ),
    );
  }

  Future<TomSecretsStoreClientSession> realmSession(
    TomSecretsStoreClient store,
  ) async {
    final realm = await realmKeyOf();
    return store.open(
      client: client,
      realm: 'main',
      device: realm.device,
      key: realm.key,
    );
  }

  test('a vault is created on the server, opened, served and saved', () async {
    if (_relayDir == null) markTestSkipped('TSM_RELAY_DIR is not set');
    if (_relayDir == null) return;
    expect((await create('team.kdbx', 'tsm-value-1'))['op'], 'ok');
    expect(await get('tsmteam/Svc/Token'), 'tsm-value-1');
    final status = await admin.request('status');
    final team = (status['stores'] as List).cast<Map>().firstWhere(
      (s) => s['name'] == 'tsmteam',
    );
    expect(team['backend'], 'tsm');
    expect(team['source'], 'tsm');
    // The primary keeps the server's key and the realm key.
    final store = TomSecretsStoreClient(Uri.parse(relay.address), identity);
    final session = await realmSession(store);
    final heads = await store.heads(session);
    expect(heads.keys, ['team.kdbx']);
    // A save through the service is the vault's next head.
    final held = await admin.request('vaultFile', {'store': 'tsmteam'});
    final file = await KdbxFormat().read(
      base64.decode(held['bytes']! as String),
      Credentials(ProtectedValue.fromString(_vaultPassword)),
    );
    file.body.rootGroup
        .getAllEntries()
        .firstWhere((e) => e.label == 'Token')
        .setString(
          KdbxKeyCommon.PASSWORD,
          ProtectedValue.fromString('tsm-value-2'),
        );
    final saved = await admin.request('save', {
      'store': 'tsmteam',
      'bytes': base64.encode(await file.save()),
      'baseRevision': held['revision'],
    });
    expect(saved['op'], 'ok', reason: '$saved');
    expect(await get('tsmteam/Svc/Token'), 'tsm-value-2');
    final after = await store.heads(session);
    expect(after['team.kdbx']!['blob'], isNot(heads['team.kdbx']!['blob']));
  });

  test('a head another device moved is merged before the save', () async {
    if (_relayDir == null) return;
    expect((await create('team.kdbx', 'tsm-value-1'))['op'], 'ok');
    final held = await admin.request('vaultFile', {'store': 'tsmteam'});
    // Another device of the user adds an entry and writes it.
    final store = TomSecretsStoreClient(Uri.parse(relay.address), identity);
    final session = await realmSession(store);
    final head = (await store.heads(session))['team.kdbx']!;
    final theirs = await KdbxFormat().read(
      await store.fetch(session, head['blob']! as String),
      Credentials(ProtectedValue.fromString(_vaultPassword)),
    );
    final group = theirs.body.rootGroup.groups.firstWhere(
      (g) => g.name.get() == 'Svc',
    );
    group.addEntry(
      KdbxEntry.create(theirs, group)
        ..setString(KdbxKeyCommon.TITLE, PlainValue('Other'))
        ..setString(
          KdbxKeyCommon.PASSWORD,
          ProtectedValue.fromString('from-the-phone'),
        ),
    );
    final theirBytes = await tomSecretsSaveVersioned(theirs);
    await store.write(
      session,
      vault: 'team.kdbx',
      bytes: theirBytes,
      version: tomSecretsVaultVersionOf(theirs),
      previousBlob: head['blob']! as String,
    );
    // This device saves an edit over the head it held.
    final ours = await KdbxFormat().read(
      base64.decode(held['bytes']! as String),
      Credentials(ProtectedValue.fromString(_vaultPassword)),
    );
    ours.body.rootGroup
        .getAllEntries()
        .firstWhere((e) => e.label == 'Token')
        .setString(
          KdbxKeyCommon.PASSWORD,
          ProtectedValue.fromString('tsm-value-ours'),
        );
    final saved = await admin.request('save', {
      'store': 'tsmteam',
      'bytes': base64.encode(await ours.save()),
      'baseRevision': held['revision'],
    });
    expect(saved['op'], 'ok', reason: '$saved');
    expect(saved['merged'], isTrue);
    final now = (await store.heads(session))['team.kdbx']!;
    final merged = await KdbxFormat().read(
      await store.fetch(session, now['blob']! as String),
      Credentials(ProtectedValue.fromString(_vaultPassword)),
    );
    expect(_value(merged, 'Token'), 'tsm-value-ours');
    expect(_value(merged, 'Other'), 'from-the-phone');
  });

  test('an older head is refused as a rollback; the server refuses an older '
      'write', () async {
    if (_relayDir == null) return;
    expect((await create('team.kdbx', 'tsm-value-1'))['op'], 'ok');
    final store = TomSecretsStoreClient(Uri.parse(relay.address), identity);
    final session = await realmSession(store);
    final head = (await store.heads(session))['team.kdbx']!;
    final version = int.parse('${head['version']}');
    // A write that is no newer is refused by the server.
    final old = _vault('tsmteam', _vaultPassword, 'Token', 'old-value');
    tomSecretsSetVaultVersion(old, 0);
    final oldBytes = await old.save();
    await expectLater(
      store.write(
        session,
        vault: 'team.kdbx',
        bytes: oldBytes,
        version: 0,
        previousBlob: head['blob']! as String,
      ),
      throwsA(
        isA<TomSecretsStoreClientException>().having(
          (e) => e.reason,
          'reason',
          'rolled_back',
        ),
      ),
    );
    // The vault removed and an older file put in its place (a restored
    // server): the service, which saw a newer version, refuses it.
    await store.delete(
      session,
      vault: 'team.kdbx',
      previousBlob: head['blob']! as String,
      headVersion: version,
    );
    final me = await admin.request('pair.identity');
    expect(me['device'], isNotNull);
    final asAdmin = await store.open(
      client: client,
      realm: 'main',
      device: me['device']! as String,
      key: await service.trust.approverKey(),
    );
    final realmKey = await realmKeyOf();
    await store.write(asAdmin, vault: 'team.kdbx', bytes: oldBytes, version: 0);
    // The restored realm lists the user's realm key again.
    await store.setDevices(
      asAdmin,
      vault: 'team.kdbx',
      devices: [
        {
          'device': realmKey.device,
          'role': 'approver',
          'access': 'write',
          'approverKey': realmKey.key.publicKey.toJson(),
          'approverKeyId': realmKey.key.keyId,
        },
      ],
      version: 2,
    );
    try {
      await admin.request('reload');
    } on TomSecretsAdminException {
      // A store it cannot take is named in the status below.
    }
    final status = await admin.request('status');
    final team = (status['stores'] as List).cast<Map>().firstWhere(
      (s) => s['name'] == 'tsmteam',
    );
    expect(team['state'], 'rolled_back', reason: '$team');
    expect(await get('tsmteam/Svc/Token'), 'tsm-value-1');
  });

  test('a server whose key is not the one pinned is refused', () async {
    if (_relayDir == null) return;
    final other = await MlDsa65Ed25519.generateKeyPair();
    Future<Map<String, Object?>> createPinned(Uint8List key) async =>
        admin.request('vault.create', {
          'store': 'tsmteam',
          'location': locator('team.kdbx'),
          'bytes': base64.encode(
            await tomSecretsEncodeStored(
              locator('team.kdbx'),
              _vault('tsmteam', _vaultPassword, 'Token', 'v'),
            ),
          ),
          'keys': {'password': _vaultPassword},
          'serverIdentity': base64.encode(key),
        });
    // The server presents its own key, not the one given: nothing is sent.
    try {
      await createPinned(other.publicKey);
      fail('a changed server key was taken');
    } on TomSecretsAdminException catch (e) {
      expect(e.details['reason'], 'service_key_changed', reason: '$e');
    }
    expect(
      (await admin.request('status'))['stores'],
      isNot(contains(containsPair('name', 'tsmteam'))),
    );
    // With the server's key the vault is created; a second vault of the
    // realm pinned to another key is refused before anything is sent.
    expect((await createPinned(identity))['op'], 'ok');
    try {
      await admin.request('vault.create', {
        'store': 'team2',
        'location': locator('team2.kdbx'),
        'bytes': base64.encode(
          await tomSecretsEncodeStored(
            locator('team2.kdbx'),
            _vault('team2', _vaultPassword, 'Token', 'v'),
          ),
        ),
        'keys': {'password': _vaultPassword},
        'serverIdentity': base64.encode(other.publicKey),
      });
      fail('a changed server key was taken');
    } on TomSecretsAdminException catch (e) {
      expect(e.details['reason'], 'service_key_changed', reason: '$e');
    }
    other.dispose();
  });

  test(
    'a vault moves from github: to tsm: and back with its content kept',
    () async {
      if (_relayDir == null) return;
      expect(await get('other/Svc/Key'), 'github-value-1');
      // github: -> tsm:, the old copy kept until it is dropped.
      final to = locator('other.kdbx');
      final moved = await admin.request('vault.relocate', {
        'store': 'other',
        'location': to,
        'serverIdentity': base64.encode(identity),
      });
      expect(moved['op'], 'ok', reason: '$moved');
      expect(await get('other/Svc/Key'), 'github-value-1');
      var status = await admin.request('status');
      var other = (status['stores'] as List).cast<Map>().firstWhere(
        (s) => s['name'] == 'other',
      );
      expect(other['backend'], 'tsm');
      expect(github.bytesAt(_repo, 'other.kdbx'), isNotNull, reason: 'kept');
      expect(
        (await admin.request('vault.dropCopy', {'location': _other}))['op'],
        'ok',
      );
      expect(github.bytesAt(_repo, 'other.kdbx'), isNull, reason: 'dropped');
      try {
        await admin.request('vault.dropCopy', {'location': _other});
        fail('a second drop was taken');
      } on TomSecretsAdminException catch (e) {
        expect(e.details['reason'], 'not_moved');
      }
      // tsm: -> github: (another path), the old copy removed at once.
      const back = 'github:$_repo/moved/other.kdbx';
      final again = await admin.request('vault.relocate', {
        'store': 'other',
        'location': back,
        'keepSource': false,
        'githubToken': 'demo-other-token',
      });
      expect(again['op'], 'ok', reason: '$again');
      expect(await get('other/Svc/Key'), 'github-value-1');
      status = await admin.request('status');
      other = (status['stores'] as List).cast<Map>().firstWhere(
        (s) => s['name'] == 'other',
      );
      expect(other['backend'], 'github');
      final store = TomSecretsStoreClient(Uri.parse(relay.address), identity);
      final me = await admin.request('pair.identity');
      final session = await store.open(
        client: client,
        realm: 'main',
        device: me['device']! as String,
        key: await service.trust.approverKey(),
      );
      expect(await store.heads(session), isEmpty, reason: 'removed on tsm');
      expect(github.bytesAt(_repo, 'moved/other.kdbx'), isNotNull);
    },
  );
}
