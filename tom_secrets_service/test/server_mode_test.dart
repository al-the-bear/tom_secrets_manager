// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Server mode (protocol.md 6.11): a service whose bootstrap names its key
/// file `hosts/<host>.tsmx` unlocks without a master password, never opens
/// the primary, serves exactly the vaults its key file lists, takes the
/// grants written into it, refuses a file it has no slot in, one not signed
/// by an approver it recorded and an older one, and refuses the admin
/// requests that need the primary. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:test/test.dart';
import 'package:tom_core_storage/github.dart';
import 'package:tom_core_storage/settings.dart';
import 'package:tom_core_storage/tom_core_storage.dart';
import 'package:tom_github_api/testing.dart';
import 'package:tom_github_api/tom_github_api.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

/// The network to the fake GitHub, which a test can take down.
final class _Network extends http.BaseClient {
  _Network(this.inner);

  final http.Client inner;
  bool down = false;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) {
    if (down) throw const SocketException('demo: the network is down');
    return inner.send(request);
  }
}

Future<TomSecretsApproverKey> _approverKey(int seed) {
  final r = Random(seed);
  List<int> bytes() => [for (var i = 0; i < 32; i++) r.nextInt(256)];
  return TomSecretsApproverKey.fromSeeds(bytes(), bytes());
}

void main() {
  late Demo demo;
  late TomSecretsApproverKey mbpKey;
  late TomSecretsSlotKeyPair mbpSlot;

  setUpAll(() async {
    mbpKey = await _approverKey(1);
    mbpSlot = await TomSecretsSlotKeyPair.generate();
  });

  String keyFilePath() => '${demo.dir}/hosts/demo-host.tsmx';

  setUp(() async {
    demo = await Demo.create();
    demo.bootstrap = TomSecretsBootstrap(
      hostKeys: 'file:${keyFilePath()}',
      dataDirectory: '${demo.dir}/data',
    );
  });

  Future<TomSecretsAdminClient> admin() async {
    final a = await TomSecretsAdminClient.connect(
      demo.runtime(),
      demo.adminKey,
    );
    addTearDown(a.close);
    return a;
  }

  Future<TomSecretsClient> client() async {
    final c = await TomSecretsClient.connect(
      clientName: 'demo-client',
      environment: demo.clientEnvironment(),
    );
    addTearDown(c.close);
    return c;
  }

  /// The server's own slot public key, as its status shows it.
  Future<TomSecretsSlotPublicKey> serverSlot(TomSecretsAdminClient a) async =>
      TomSecretsSlotPublicKey.fromBase64(
        (await a.request('status'))['slotKey']! as String,
      );

  /// The server records mbp as its approver (what pairing records).
  Future<void> recordApprover(TomSecretsService service) async {
    service.trust.approvers.add(
      TomSecretsRecordedApprover(
        device: 'mbp',
        approverKey: mbpKey.publicKey,
        linkKey: null,
        tokenKey: Uint8List(32)..[0] = 5,
      ),
    );
    await service.writeTrust();
  }

  /// A grant of every value to this test process, signed by [signer].
  Future<Map<String, Object?>> grantForThisProcess({
    TomSecretsApproverKey? signer,
  }) async {
    final self = tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!);
    final created = DateTime.now().toUtc();
    return (signer ?? mbpKey).signObject(TomSecretsSignedLabels.grant, {
      'id': 'g-server-1',
      'host': 'demo-host',
      'subject': self.kind == 'script'
          ? 'script ${self.interpreter} ${self.script}'
          : 'exe ${self.exe}',
      'secret': 'all',
      'decision': 'allow',
      'created': created.toIso8601String(),
      'pin': 'off',
      'approver': 'mbp',
      'expires': created.add(const Duration(days: 30)).toIso8601String(),
    });
  }

  /// Writes the key file of demo-host: [content] sealed by mbp to [slot]
  /// (the server's) and mbp's slot key.
  Future<TomSecretsHostKeys> writeKeyFile(
    TomSecretsHostKeys content,
    TomSecretsSlotPublicKey slot, {
    TomSecretsApproverKey? signer,
  }) async {
    final sealed = await tomSecretsSealHostKeys(
      content,
      writer: 'mbp',
      signer: signer ?? mbpKey,
      serverSlot: slot,
      written: DateTime.now().toUtc(),
    );
    File(keyFilePath())
      ..parent.createSync(recursive: true)
      ..writeAsBytesSync(sealed.file);
    return sealed.keys;
  }

  TomSecretsHostKeys teamOnly() =>
      TomSecretsHostKeys(
        host: 'demo-host',
        approvers: [
          TomSecretsHostApprover(
            'mbp',
            approverKey: mbpKey.publicKey,
            slotKey: mbpSlot.publicKey,
          ),
        ],
      ).withVault(
        TomSecretsVaultKeys(
          name: 'team',
          locator: 'file:${demo.teamPath}',
          password: teamPassword,
        ),
      );

  Matcher refusedFor(String reason) => throwsA(
    isA<TomSecretsAdminException>()
        .having((e) => e.kind, 'kind', 'unavailable')
        .having((e) => e.details['reason'], 'reason', reason),
  );

  test('the bootstrap names a primary or a key file, never both', () {
    final server = TomSecretsBootstrap.parse(
      'host_keys: github:owner/vaults/hosts/bigbeast.tsmx\n',
      dataDirectory: '/data',
    );
    expect(server.serverMode, isTrue);
    expect(server.primary, isNull);
    expect(
      () => TomSecretsBootstrap.parse(
        'primary: file:/p.kdbx\nhost_keys: file:/hosts/x.tsmx\n',
        dataDirectory: '/data',
      ),
      throwsFormatException,
    );
    expect(
      tomSecretsServerRootLocator('github:owner/vaults/hosts/bigbeast.tsmx'),
      'github:owner/vaults/primary',
    );
  });

  test('unlocked without a password; serves exactly its key file\'s vaults '
      'and never opens the primary; takes the grant written into it', () async {
    final service = await demo.start(policy: null);
    final a = await admin();
    await a.request('unlock');
    var status = await a.request('status');
    expect(status['locked'], isFalse);
    expect(status['mode'], 'server');
    expect(status['hostKeys'], containsPair('state', 'unavailable'));
    expect(status['stores'], isEmpty);
    // Nothing of the primary is held: no store, no keys.
    expect(service.vaults.primary, isNull);
    expect(service.vaults.encodedPrimaryKeys(), isNull);

    await recordApprover(service);
    await writeKeyFile(
      teamOnly().withGrants([await grantForThisProcess()]),
      await serverSlot(a),
    );
    await a.request('reload');
    status = await a.request('status');
    expect(
      status['hostKeys'],
      allOf(containsPair('state', 'current'), containsPair('version', 1)),
    );
    expect(
      [for (final s in status['stores']! as List) (s as Map)['name']],
      ['team'],
    );
    // What it holds: the team vault's keys and file, nothing of the
    // primary (whose list names every vault's keys) nor another vault.
    expect(service.vaults.openFiles.keys, ['team']);
    expect(service.vaults.listed.map((k) => k.name), ['team']);
    expect(service.vaults.primary, isNull);
    expect(service.vaults.unserved, isEmpty);
    expect(service.approvals!.grants.map((g) => g.id), ['g-server-1']);

    final c = await client();
    expect((await c.get('team/Api/Token')).text, 'demo-api-token');
    // The primary's own entries are not there to serve.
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

    // Locked and unlocked again, still without a password.
    await a.request('lock');
    await a.request('unlock');
    expect((await c.get('team/Api/Token')).text, 'demo-api-token');
  });

  test('no OS keychain in server mode: a store that fails is never asked '
      '(no keychain_failed); on a desktop its failure is still logged', () async {
    final failing = _FailingStore();
    final service = await demo.start(policy: null, keychain: failing);
    final a = await admin();
    await a.request('unlock');
    await recordApprover(service);
    await writeKeyFile(
      teamOnly().withGrants([await grantForThisProcess()]),
      await serverSlot(a),
    );
    await a.request('reload');
    final c = await client();
    expect((await c.get('team/Api/Token')).text, 'demo-api-token');
    await service.auditNow();
    await a.request('status');
    await a.request('lock');
    await a.request('unlock');
    await a.request('reload');
    expect(failing.calls, 0, reason: 'server mode asks no OS keychain');
    final log = File('${demo.bootstrap.dataDirectory}/service.log');
    expect(log.readAsStringSync(), isNot(contains('keychain_failed')));

    // A desktop with the same failing keychain: its failures are logged.
    final desktop = await Demo.create();
    final desktopFailing = _FailingStore();
    await desktop.start(policy: null, keychain: desktopFailing);
    final d = await TomSecretsAdminClient.connect(
      desktop.runtime(),
      desktop.adminKey,
    );
    addTearDown(d.close);
    await d.unlock(primaryPassword);
    expect(desktopFailing.calls, greaterThan(0));
    expect(
      File(
        '${desktop.bootstrap.dataDirectory}/service.log',
      ).readAsStringSync(),
      contains('keychain_failed'),
    );
  });

  test('a tsm get grant of a script, pinned and bound to its unit, covers '
      'the same call again (tsm_do16)', () async {
    final service = await demo.start(policy: null);
    final a = await admin();
    await a.request('unlock');
    await recordApprover(service);
    final dir = Directory.systemTemp.createTempSync('tsm_get_grant');
    addTearDown(() => dir.deleteSync(recursive: true));
    final script = File('${dir.path}/get.sh')
      ..writeAsStringSync('#!/bin/bash\ntsm get team/Api/Token\n');
    final caller = script.resolveSymbolicLinksSync();
    const tsm = '/opt/tom-secrets-manager/bin/tsm';
    final created = DateTime.now().toUtc();
    final grant = await mbpKey.signObject(TomSecretsSignedLabels.grant, {
      'id': 'g-tsm-get',
      'host': 'demo-host',
      'subject': 'tsm-get - => $caller => $tsm',
      'secret': 'team/Api/Token',
      'decision': 'allow',
      'created': created.toIso8601String(),
      'pin': 'hash',
      'approver': 'mbp',
      'expires': created.add(const Duration(days: 30)).toIso8601String(),
      'unit': 'ssh.service',
    });
    await writeKeyFile(teamOnly().withGrants([grant]), await serverSlot(a));
    await a.request('reload');
    expect(service.approvals!.grants.map((g) => g.id), ['g-tsm-get']);
    final identity = TomSecretsIdentity(
      kind: 'exe',
      exe: tsm,
      args: const ['get', 'team/Api/Token'],
      cwd: '/home/demo',
      uid: 1000,
      parent: {'exe': '/usr/bin/bash', 'script': caller},
      unit: 'ssh.service',
    ).withTsm(productTsm: true);
    for (var i = 0; i < 2; i++) {
      final coverage = await service.approvals!.coverage(
        identity,
        entryOf: (_) => (store: 'team', uuid: 'u'),
      );
      expect(coverage.hasAllowGrant, isTrue, reason: 'use ${i + 1}');
    }
  });

  test('a github: key file goes into the offline cache with the vaults; '
      'an unlock without GitHub takes it from there and serves read-only, '
      'state offline with its age (tsm_do16a)', () async {
    const keyFile = 'github:al-the-bear/demo-vaults/hosts/demo-host.tsmx';
    final github = FakeGitHubServer()..repo('al-the-bear/demo-vaults');
    final network = _Network(github.client);
    demo.bootstrap = TomSecretsBootstrap(
      hostKeys: keyFile,
      dataDirectory: '${demo.dir}/data',
    );
    final service = await demo.start(policy: null, githubClient: network);
    final a = await admin();
    await a.request('unlock');
    // The repository's token as its pairing keeps it (server mode uses no
    // OS keychain).
    await service.deviceContainer!.writeServerTokens({
      'al-the-bear/demo-vaults': (token: 'demo-server-token', expires: null),
    });
    await recordApprover(service);
    final sealed = await tomSecretsSealHostKeys(
      teamOnly().withGrants([await grantForThisProcess()]),
      writer: 'mbp',
      signer: mbpKey,
      serverSlot: await serverSlot(a),
      written: DateTime.now().toUtc(),
    );
    final storage = TomGitHubStorage.withClient(
      GitHubApiClient(
        token: 'demo-seed',
        httpClient: github.client,
        baseUrl: FakeGitHubServer.baseUrl,
        minMutativeInterval: Duration.zero,
      ),
      committer: tomSecretsDeviceCommitter('seed'),
    );
    await storage.commit(
      keyFile,
      TomChangeset.singleFile(sealed.file),
      message: 'seed',
    );
    storage.close();
    await a.request('reload');
    expect(
      service.statusReport()['hostKeys'],
      containsPair('state', 'current'),
    );

    // The offline cache switched on (as an approver does over the link):
    // the key file goes to the disk with the vaults' copies.
    await service.writeSettings(
      const TomSecretsDeviceSettings(offlineCache: true),
    );
    expect(
      File(
        TomSecretsOfflineCache(
          Directory(demo.bootstrap.cacheDirectory),
        ).fileFor(keyFile).path,
      ).existsSync(),
      isTrue,
    );

    // GitHub cannot be reached: a new unlock takes the cached key file.
    network.down = true;
    await a.request('lock');
    await a.request('unlock');
    final hostKeys = (service.statusReport()['hostKeys']! as Map)
        .cast<String, Object?>();
    expect(hostKeys['state'], 'offline');
    expect(hostKeys['version'], 1);
    expect(hostKeys['fetchedAt'], isA<String>());
    final c = await client();
    expect((await c.get('team/Api/Token')).text, 'demo-api-token');

    // A refresh while still offline keeps serving it, and says so.
    await a.request('reload');
    final still = (service.statusReport()['hostKeys']! as Map)
        .cast<String, Object?>();
    expect(still['state'], 'offline');
    expect(still['fetchedAt'], hostKeys['fetchedAt']);
    expect((await c.get('team/Api/Token')).text, 'demo-api-token');

    // Back online, the next refresh reads the remote file again.
    network.down = false;
    await a.request('reload');
    expect(
      service.statusReport()['hostKeys'],
      containsPair('state', 'current'),
    );
  });

  group('process hardening (tsm_vuln28)', () {
    const protectedProcess = {
      'noCoreDumps': true,
      'notDumpable': true,
      'notAttachable': true,
      'memoryAccessDenied': true,
      'privateFiles': true,
    };

    test('production: core dumps not off refuses the unlock, naming the '
        'fix, and the service stops', () async {
      final service = await demo.start(
        policy: null,
        harden: () => {...protectedProcess, 'noCoreDumps': false},
        serverHardening: () =>
            const TomSecretsServerHardening(memoryLocked: true),
      );
      final a = await admin();
      expect((await a.request('status'))['hardeningWarnings'], isEmpty);
      await expectLater(
        a.request('unlock'),
        throwsA(
          isA<TomSecretsAdminException>()
              .having((e) => e.kind, 'kind', 'unavailable')
              .having((e) => e.details['reason'], 'reason', 'hardening')
              .having(
                (e) => e.message,
                'message',
                contains(
                  Platform.isWindows
                      ? 'Windows Error Reporting'
                      : 'LimitCORE=0',
                ),
              ),
        ),
      );
      await service.done.timeout(const Duration(seconds: 10));
    });

    test('production: attaching not denied refuses it too', () async {
      final service = await demo.start(
        policy: null,
        harden: () => const {'noCoreDumps': true},
      );
      final a = await admin();
      await expectLater(a.request('unlock'), refusedFor('hardening'));
      await service.done.timeout(const Duration(seconds: 10));
    });

    test('a low memory-lock limit and unencrypted swap are warnings: '
        'unlocked, in status and in the audit its approvers get', () async {
      final service = await demo.start(
        policy: null,
        harden: () => protectedProcess,
        serverHardening: () => const TomSecretsServerHardening(
          memoryLocked: false,
          memlockLimit: 65536,
          unencryptedSwap: ['/dev/sda3'],
          ptraceScope: 1,
        ),
      );
      final a = await admin();
      await a.request('unlock');
      final status = await a.request('status');
      expect(status['locked'], isFalse);
      final warnings = (status['hardeningWarnings']! as List).cast<Map>();
      expect(warnings.map((w) => w['kind']), ['memory_lock', 'swap']);
      expect(warnings.first['message'], contains('LimitMEMLOCK=infinity'));
      expect(warnings.first['limit'], 65536);
      expect(status['hardening'], containsPair('memoryLocked', false));
      final records =
          (await a.request('audit.query', {
                'from': DateTime.utc(2000).toIso8601String(),
                'to': DateTime.utc(2100).toIso8601String(),
              }))['records']!
              as List;
      final hardening = records.cast<Map>().lastWhere(
        (r) => r['outcome'] == 'hardening',
      );
      expect(hardening['refs'], ['memory_lock', 'swap']);
      expect(service.hardeningGaps, isEmpty);
    });

    test('an in-process service (not hardened) and a desktop are not held '
        'to it', () async {
      await demo.start(policy: null);
      final a = await admin();
      await a.request('unlock');
      expect((await a.request('status'))['hardeningWarnings'], isEmpty);
    });
  });

  test('a request waiting with an approval code is published beside the '
      'primary for the approvers the key file names; the key file is fetched '
      'quickly meanwhile, and an approval record written into it answers '
      'the request', () async {
    final service = await demo.start(
      policy: null,
      waitingRefresh: const Duration(milliseconds: 300),
      waitingPublishDelay: const Duration(milliseconds: 100),
    );
    final a = await admin();
    await a.request('unlock');
    await recordApprover(service);
    final slot = await serverSlot(a);
    final first = await writeKeyFile(teamOnly(), slot);
    await a.request('reload');

    final c = await client();
    final value = c.get('team/Api/Token');
    final waitingFile = File(
      '${demo.dir}/${tomSecretsWaitingPath('demo-host')}',
    );
    final end = DateTime.now().add(const Duration(seconds: 15));
    while (!waitingFile.existsSync() && DateTime.now().isBefore(end)) {
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    expect(waitingFile.existsSync(), isTrue, reason: 'published');
    // mbp reads it with its slot key, under the server's approver key.
    final list = await tomSecretsOpenWaiting(
      waitingFile.readAsBytesSync(),
      host: 'demo-host',
      secret: mbpSlot,
      hostKey: (await service.trust.approverKey()).publicKey,
    );
    final request = list.requests.single;
    expect(request['refs'], ['team/Api/Token']);

    // mbp answers it in the key file; the quick fetch takes it.
    final record = await mbpKey.signObject(TomSecretsSignedLabels.approval, {
      'host': 'demo-host',
      'code': request['approvalCode'],
      'decision': 'once',
      'approver': 'mbp',
      'created': DateTime.now().toUtc().toIso8601String(),
    });
    await writeKeyFile(first.withGrants([record]), slot);
    expect(
      (await value.timeout(const Duration(seconds: 15))).text,
      'demo-api-token',
    );
  });

  test('a key file without a slot for it, one not signed by an approver it '
      'recorded, and an older one are refused; the one taken stays', () async {
    final service = await demo.start(policy: null);
    final a = await admin();
    await a.request('unlock');
    await recordApprover(service);
    final slot = await serverSlot(a);
    final first = await writeKeyFile(teamOnly(), slot);
    final firstBytes = File(keyFilePath()).readAsBytesSync();
    await a.request('reload');
    final second = await writeKeyFile(
      first.withGrants([await grantForThisProcess()]),
      slot,
    );
    await a.request('reload');
    expect(
      (await a.request('status'))['hostKeys'],
      containsPair('version', second.version),
    );

    Future<Map> stateAfterReload() async {
      await a.request('reload');
      return (await a.request('status'))['hostKeys']! as Map;
    }

    // Sealed for another device's slot only.
    final stranger = await TomSecretsSlotKeyPair.generate();
    await writeKeyFile(second, stranger.publicKey);
    expect(
      await stateAfterReload(),
      allOf(
        containsPair('state', 'refused'),
        containsPair('reason', 'no_slot'),
      ),
    );
    // Signed by a key no approver recorded at pairing holds.
    await writeKeyFile(second, slot, signer: await _approverKey(9));
    expect(await stateAfterReload(), containsPair('reason', 'unsigned'));
    // The older file put back.
    File(keyFilePath()).writeAsBytesSync(firstBytes);
    expect(await stateAfterReload(), containsPair('reason', 'rolled_back'));
    // What was taken is served all the same.
    expect(service.vaults.openFiles.keys, ['team']);
    expect(service.approvals!.grants.map((g) => g.id), ['g-server-1']);
    // The version seen holds across a lock.
    await a.request('lock');
    await a.request('unlock');
    expect(
      (await a.request('status'))['hostKeys'],
      allOf(
        containsPair('state', 'refused'),
        containsPair('reason', 'rolled_back'),
      ),
    );
  });

  test('a vault taken off in a newer key file is no longer served', () async {
    final service = await demo.start(policy: null);
    final a = await admin();
    await a.request('unlock');
    await recordApprover(service);
    final slot = await serverSlot(a);
    final first = await writeKeyFile(teamOnly(), slot);
    await a.request('reload');
    expect(service.vaults.openFiles.keys, ['team']);
    await writeKeyFile(first.withoutVault('team'), slot);
    await a.request('reload');
    expect(service.vaults.openFiles, isEmpty);
    expect((await a.request('status'))['stores'], isEmpty);
  });

  test('the requests that need the primary or a master password are '
      'refused with reason server_mode; a claim too', () async {
    await demo.start(policy: null);
    final a = await admin();
    await expectLater(
      a.request('unlock', {'pin': '123456'}),
      refusedFor('server_mode'),
    );
    await a.request('unlock');
    for (final op in [
      'vaultKeys',
      'vaultFile',
      'save',
      'pair.list',
      'pair.identity',
      'keys.rotate',
      'device.change',
      'grants.add',
      'approvals.watch',
      'quickUnlock.set',
      'vault.create',
    ]) {
      await expectLater(a.request(op), refusedFor('server_mode'), reason: op);
    }
    expect((await a.request('settings.get'))['op'], isNotNull);
    // No master password to claim the service with.
    await expectLater(
      TomSecretsAdminClient.claim(demo.runtime(), password: 'anything'),
      refusedFor('server_mode'),
    );
  });

  test('tsm (an admin that is not the app) changes no device setting: there '
      'is no master password to prove', () async {
    await demo.start(
      policy: null,
      // This process is an admin, but not the app: as tsm is.
      adminExecutables: {tomSecretsProcessInfo(pid)!.exe},
    );
    final a = await admin();
    await a.request('unlock');
    await expectLater(
      a.request('settings.set', {'device': <String, Object?>{}}),
      refusedFor('server_mode'),
    );
  });

  test('an identity key in a plain file rules server mode out', () async {
    await demo.start(policy: null, serverModeIdentityFile: false);
    final a = await admin();
    await expectLater(a.request('unlock'), refusedFor('identity_store'));
    expect((await a.request('status'))['locked'], isTrue);
  });

  test('a key file of another host\'s name is refused at the unlock', () async {
    demo.bootstrap = TomSecretsBootstrap(
      hostKeys: 'file:${demo.dir}/hosts/other.tsmx',
      dataDirectory: '${demo.dir}/data',
    );
    await demo.start(policy: null);
    final a = await admin();
    await expectLater(a.request('unlock'), refusedFor('host_keys'));
  });
}

/// A secret store that fails at every call, as a headless machine's
/// keychain does (no session bus, no unlocked keyring).
final class _FailingStore implements TomSecretStore {
  int calls = 0;

  Never _fail(TomSecretStoreStep step) {
    calls++;
    throw TomSecretStoreException(step, StateError('no keyring'));
  }

  @override
  Future<String?> read(String handle) async => _fail(TomSecretStoreStep.read);

  @override
  Future<void> write(String handle, String secret) async =>
      _fail(TomSecretStoreStep.write);

  @override
  Future<void> delete(String handle) async => _fail(TomSecretStoreStep.write);
}
