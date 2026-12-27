// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The two other ways an enrollment request goes (protocol.md
/// 6.27), besides the relay mailboxes:
///
/// - **through the tsm server** (`POST /v1/enroll`): against the real
///   `tom_secrets_relay` started from `TSM_RELAY_DIR` (skipped without
///   it). `mbp` is the admin of a client whose realm the group names; the
///   enrollment mode posts the machine's request there, `mbp` takes it as
///   the client's admin and approves it, the server answers the machine
///   `approved` with the group key file's locator, and a member that
///   waited on another place of the file reads it from there and serves;
/// - **through a writable group's control location** (a fake GitHub): the
///   member, no member yet, writes `enroll/<group>/<device>.json` there,
///   `mbp` reads it at its sync, approves it, the file is deleted, the
///   member serves.
///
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
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_core_storage/tom_core_storage.dart';
import 'package:tom_github_api/testing.dart';
import 'package:tom_github_api/tom_github_api.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';
import 'support/tsm_relay.dart';
import 'support/workload_fakes.dart';

const _group = 'web-api';
const _repo = 'al-the-bear/demo-tsm-web-api';
const _control = 'github:$_repo';

/// A member service in server mode reading [keyFile], trusting [approver].
Future<({Demo demo, TomSecretsService service, TomSecretsAdminClient admin})>
_member(
  String name,
  String keyFile,
  TomSecretsService approver, {
  required TomSecretsTransport transport,
  FakeGitHubServer? github,
}) async {
  final demo = await Demo.create();
  demo.bootstrap = TomSecretsBootstrap(
    hostKeys: keyFile,
    dataDirectory: '${demo.dir}/data',
  );
  final service = await demo.start(
    transport: transport,
    host: name,
    policy: const AllowAllPolicy(),
    githubClient: github?.client,
  );
  final admin = await TomSecretsAdminClient.connect(
    demo.runtime(transport),
    demo.adminKey,
  );
  addTearDown(admin.close);
  await admin.request('unlock');
  // The control repository's token as its enrollment keeps it (server
  // mode uses no OS keychain).
  await service.deviceContainer!.writeServerTokens({
    _repo: (token: 'demo-pat', expires: null),
  });
  service.trust.approvers.add(
    TomSecretsRecordedApprover(
      device: 'mbp',
      approverKey: (await approver.trust.approverKey()).publicKey,
      linkKey: (await approver.trust.linkKey()).publicKey,
      tokenKey: Uint8List(32),
    ),
  );
  await service.writeTrust();
  return (demo: demo, service: service, admin: admin);
}

/// [service]'s request to join [_group], with [token].
Future<TomSecretsEnrollRequest> _requestOf(
  String name,
  TomSecretsService service,
  TomSecretsEnrollToken token,
) async {
  final slot = await service.trust.slotKey();
  try {
    return await TomSecretsEnrollRequest.make(
      group: _group,
      device: name,
      identity: service.identityKey,
      approver: await service.trust.approverKey(),
      slotKey: slot.publicKey,
      platform: 'linux',
      versions: const {'service': 'test', 'protocol': 1, 'state': 1},
      created: DateTime.now().toUtc(),
      token: token,
    );
  } finally {
    slot.dispose();
  }
}

/// The bundle and request [member] would have from the enrollment mode,
/// kept as `enrollment.json` in its data directory.
void _writeEnrollment(
  Demo member,
  TomSecretsEnrollmentBundle bundle,
  TomSecretsEnrollRequest request, {
  String? storeId,
}) => File('${member.dir}/data/enrollment.json').writeAsStringSync(
  jsonEncode({
    'bundle': bundle.toJson(),
    'request': request.json,
    'storeId': ?storeId,
  }),
);

Future<String?> _get(Demo demo, String reference) async {
  final c = await TomSecretsClient.connect(
    clientName: 'demo-client',
    environment: demo.clientEnvironment(),
  );
  try {
    return (await c.get(reference)).text;
  } on TomSecretsClientException {
    return null;
  } finally {
    await c.close();
  }
}

Future<void> _until(
  FutureOr<bool> Function() done,
  String what, {
  Duration within = const Duration(seconds: 30),
}) async {
  final end = DateTime.now().add(within);
  while (DateTime.now().isBefore(end)) {
    if (await done()) return;
    await Future<void>.delayed(const Duration(milliseconds: 100));
  }
  fail('not within $within: $what');
}

void main() {
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  group('through the tsm server', () {
    late TsmRelay relay;

    setUpAll(() async {
      if (tsmRelayDir == null) return;
      relay = await TsmRelay.start();
    });
    tearDownAll(() async {
      if (tsmRelayDir != null) await relay.stop();
    });

    test('[E4] a pod\'s request with its platform proof, posted to the '
        'group\'s tsm server, is admitted by the policy\'s agent without a '
        'person; the server answers it approved', () async {
      final identity = await relay.identity();
      final signer = DemoTokenSigner();
      final demoA = await Demo.create();
      final mbp = await demoA.start(
        transport: transport,
        host: 'mbp',
        keychain: TomInMemorySecretStore(),
      );
      final adminA = await TomSecretsAdminClient.connect(
        demoA.runtime(transport),
        demoA.adminKey,
      );
      addTearDown(adminA.close);
      await adminA.unlock(primaryPassword);
      final me = await adminA.request('pair.identity');
      final client =
          'demo-${Random.secure().nextInt(1 << 30).toRadixString(36)}';
      await relay.owner({
        'op': 'owner.client.create',
        'client': client,
        'name': 'Demo',
        'policy': {
          'maxRealms': 2,
          'storageKinds': ['local'],
        },
        'admin': {'device': me['device'], 'approverKey': me['approverKey']},
      });
      await adminA.request('serverRealm.create', {
        'server': relay.address,
        'client': client,
        'realm': 'main',
        'serverIdentity': base64.encode(identity),
      });
      await adminA.request('group.create', {
        'group': _group,
        'vaults': ['team'],
        'store': {
          'server': relay.address,
          'client': client,
          'realm': 'main',
          'serverIdentity': base64.encode(identity),
        },
      });
      await adminA.request('group.policy.set', {
        'group': _group,
        'policy': {
          'rules': [
            {
              'platform': 'kubernetes',
              'match': {'issuer': demoClusterIssuer, 'namespace': 'web'},
              'jwks': signer.keySet,
            },
          ],
          'maxMembers': 4,
        },
      });
      final bundle = TomSecretsEnrollmentBundle.fromJson(
        ((await adminA.request('group.bundle', {'group': _group}))['bundle']!
                as Map)
            .cast<String, Object?>(),
      );
      final trust = TomSecretsTrust.create('web-api-k1');
      final slot = await trust.slotKey();
      final request = await TomSecretsEnrollRequest.make(
        group: _group,
        device: 'web-api-k1',
        identity: Uint8List.fromList(List.generate(64, (i) => i)),
        approver: await trust.approverKey(),
        slotKey: slot.publicKey,
        platform: 'linux',
        versions: const {'service': 'test', 'protocol': 1, 'state': 1},
        created: DateTime.now().toUtc(),
        platformProof: (_) async => {
          'kind': 'kubernetes',
          'jwt': signer.kubernetesToken(now: DateTime.now().toUtc()),
        },
      );
      slot.dispose();
      final sent = await tomSecretsSendEnrollment(
        request,
        bundle,
        relayFor: (relay, token) => throw StateError('no relay'),
        storeFor: (s) => TomSecretsStoreClient(s.server, s.identity),
        now: DateTime.now().toUtc(),
      );
      expect(sent.via, 'store');
      final server = TomSecretsStoreClient(Uri.parse(relay.address), identity);
      await _until(() async {
        await adminA.request('group.enrollments', {'group': _group});
        return (await server.enrollStatus(sent.storeId!)).state == 'approved';
      }, 'admitted by the policy and answered on the server');
      final members =
          (await adminA.request('group.members', {'group': _group}))['members']!
              as List;
      expect((members.single as Map)['device'], 'web-api-k1');
      expect(mbp.isLocked, isFalse);
    }, skip: tsmRelayDir == null ? 'TSM_RELAY_DIR is not set' : false);

    test('the enrollment mode posts the request to the group\'s tsm server; '
        'the client admin approves it there; the machine takes its key file '
        'from enroll.state and serves', () async {
      final identity = await relay.identity();
      final demoA = await Demo.create();
      final mbp = await demoA.start(
        transport: transport,
        host: 'mbp',
        keychain: TomInMemorySecretStore(),
      );
      final adminA = await TomSecretsAdminClient.connect(
        demoA.runtime(transport),
        demoA.adminKey,
      );
      addTearDown(adminA.close);
      await adminA.unlock(primaryPassword);
      // mbp is the admin of a client with the realm `main`.
      final me = await adminA.request('pair.identity');
      final client =
          'demo-${Random.secure().nextInt(1 << 30).toRadixString(36)}';
      await relay.owner({
        'op': 'owner.client.create',
        'client': client,
        'name': 'Demo',
        'policy': {
          'maxRealms': 2,
          'storageKinds': ['local'],
        },
        'admin': {'device': me['device'], 'approverKey': me['approverKey']},
      });
      await adminA.request('serverRealm.create', {
        'server': relay.address,
        'client': client,
        'realm': 'main',
        'serverIdentity': base64.encode(identity),
      });
      await adminA.request('group.create', {
        'group': _group,
        'vaults': ['team'],
        'store': {
          'server': relay.address,
          'client': client,
          'realm': 'main',
          'serverIdentity': base64.encode(identity),
        },
      });
      // The group's line names its tsm server (never its key).
      expect(
        ((await adminA.request('groups.list'))['groups']! as List).single,
        containsPair('store', {
          'server': relay.address,
          'client': client,
          'realm': 'main',
        }),
      );
      final bundle = TomSecretsEnrollmentBundle.fromJson(
        ((await adminA.request('group.bundle', {'group': _group}))['bundle']!
                as Map)
            .cast<String, Object?>(),
      );
      expect(bundle.store?.client, client);
      expect(bundle.relays, isEmpty);
      final token = (await adminA.request('group.token.create', {
        'group': _group,
      }))['token']!;

      // The enrollment mode on a fresh machine: posted to the server.
      final dir = Directory.systemTemp.createTempSync('tsm_enroll_store');
      addTearDown(() {
        tomSecretsDeleteDataDirectoryKeychainItems('${dir.path}/data');
        dir.deleteSync(recursive: true);
      });
      final answers = <Map<String, Object?>>[];
      final code = await tomSecretsRunEnrollMode(
        TomSecretsEnrollHandover(
          dataDirectory: '${dir.path}/data',
          bundle: bundle.toJson(),
          device: 'web-api-s0',
          platform: 'linux',
          send: true,
        ),
        lines: StreamIterator(Stream.value(jsonEncode({'token': token}))),
        answer: answers.add,
        serverIdentityFile: true,
      );
      expect(code, 0, reason: '$answers');
      expect(answers.single['via'], 'store');
      final kept =
          jsonDecode(
                File('${dir.path}/data/enrollment.json').readAsStringSync(),
              )
              as Map;
      final storeId = kept['storeId']! as String;
      final server = TomSecretsStoreClient(Uri.parse(relay.address), identity);
      expect((await server.enrollStatus(storeId)).state, 'waiting');

      // mbp takes it from the server as the client's admin.
      final waiting =
          (await adminA.request('group.enrollments', {
                'group': _group,
              }))['requests']!
              as List;
      final listed = (waiting.single as Map).cast<String, Object?>();
      expect(listed['device'], 'web-api-s0');
      expect(listed['via'], 'store');
      expect(listed['proof'], 'token');
      await adminA.request('group.enroll.answer', {
        'group': _group,
        'request': listed['id'],
        'decision': 'approve',
      });
      final approved = await server.enrollStatus(storeId);
      expect(approved.state, 'approved');
      expect(approved.groupKeys, bundle.keyFile);

      // A member that waits on another place of the file, its request on
      // the server: it asks, is told where the file is, reads it, serves.
      final elsewhere =
          '${(await Demo.create()).dir}/${tomSecretsGroupKeysPath(_group)}';
      final m = await _member(
        'web-api-s1',
        'file:$elsewhere',
        mbp,
        transport: transport,
      );
      final request = await _requestOf(
        'web-api-s1',
        m.service,
        TomSecretsEnrollToken.parse(
          (await adminA.request('group.token.create', {
                'group': _group,
              }))['token']!
              as String,
        ),
      );
      final posted = await tomSecretsSendEnrollment(
        request,
        bundle,
        relayFor: (_, _) => throw StateError('no relay'),
        storeFor: (s) => TomSecretsStoreClient(s.server, s.identity),
        now: DateTime.now().toUtc(),
      );
      expect(posted.via, 'store');
      _writeEnrollment(m.demo, bundle, request, storeId: posted.storeId);
      // Its bootstrap as the enrollment mode wrote it: rewritten once the
      // server names the key file's place.
      File(
        '${m.demo.dir}/data/bootstrap.yaml',
      ).writeAsStringSync('host_keys: "file:$elsewhere"\n');
      Map? second;
      await _until(() async {
        // mbp reads the server at most every 5 seconds on asking.
        second =
            ((await adminA.request('group.enrollments', {
                      'group': _group,
                    }))['requests']!
                    as List)
                .cast<Map>()
                .where((r) => r['device'] == 'web-api-s1')
                .firstOrNull;
        return second != null;
      }, 'mbp took the second request from the server');
      await adminA.request('group.enroll.answer', {
        'group': _group,
        'request': second!['id'],
        'decision': 'approve',
      });
      await _until(() async {
        await m.admin.request('reload');
        return await _get(m.demo, 'team/Api/Token') == 'demo-api-token';
      }, 'the member read the key file the server named and served');
      expect(m.service.hostKeysLocator, bundle.keyFile);
      expect(
        (await TomSecretsBootstrap.read(
          '${m.demo.dir}/data/bootstrap.yaml',
        )).hostKeys,
        bundle.keyFile,
      );
      expect(File('${m.demo.dir}/data/enrollment.json').existsSync(), false);
    }, skip: tsmRelayDir == null ? 'TSM_RELAY_DIR is not set' : false);
  });

  test('a writable group\'s member writes its request into the control '
      'location; the approver reads it at its sync, approves it, the file '
      'is deleted and the member serves', () async {
    final github = FakeGitHubServer()
      ..repo(_repo)
      ..commitFiles(_repo, {'README.md': 'control location'});
    final demoA = await Demo.create();
    final keychain = TomInMemorySecretStore();
    final [owner, repo] = _repo.split('/');
    await keychain.write(tomSecretsGitHubTokenHandle(owner, repo), 'demo-pat');
    final mbp = await demoA.start(
      transport: transport,
      host: 'mbp',
      keychain: keychain,
      githubClient: github.client,
    );
    final adminA = await TomSecretsAdminClient.connect(
      demoA.runtime(transport),
      demoA.adminKey,
    );
    addTearDown(adminA.close);
    await adminA.unlock(primaryPassword);
    await adminA.request('group.create', {
      'group': _group,
      'vaults': ['team'],
      'control': _control,
      'layout': 'per_type',
      'readOnly': false,
    });
    final bundle = TomSecretsEnrollmentBundle.fromJson(
      ((await adminA.request('group.bundle', {'group': _group}))['bundle']!
              as Map)
          .cast<String, Object?>(),
    );
    expect(bundle.writable, isTrue);
    expect(bundle.keyFile, '$_control/${tomSecretsGroupKeysPath(_group)}');

    final m = await _member(
      'web-api-c1',
      bundle.keyFile,
      mbp,
      transport: transport,
      github: github,
    );
    final request = await _requestOf(
      'web-api-c1',
      m.service,
      TomSecretsEnrollToken.parse(
        (await adminA.request('group.token.create', {
              'group': _group,
            }))['token']!
            as String,
      ),
    );
    _writeEnrollment(m.demo, bundle, request);
    // No member yet: the key file has no slot for it, so it sends its
    // request; no tsm server and no relay, so into the control location.
    await m.admin.request('reload');
    final storage = TomGitHubStorage.withClient(
      GitHubApiClient(
        token: 'demo-reader',
        httpClient: github.client,
        baseUrl: FakeGitHubServer.baseUrl,
        minMutativeInterval: Duration.zero,
      ),
      committer: tomSecretsDeviceCommitter('reader'),
    );
    addTearDown(storage.close);
    final path = '$_control/${tomSecretsEnrollFilePath(_group, 'web-api-c1')}';
    Future<bool> present() async {
      try {
        await storage.readBytes(path);
        return true;
      } on TomStorageException {
        return false;
      }
    }

    await _until(present, 'the request file in the control location');
    final written = TomSecretsEnrollRequest.parse(
      utf8.decode(await storage.readBytes(path)),
    );
    expect(written.id, request.id);

    final listed =
        ((await adminA.request('group.enrollments', {
                  'group': _group,
                }))['requests']!
                as List)
            .cast<Map>()
            .single;
    expect(listed['device'], 'web-api-c1');
    expect(listed['via'], 'control');
    await adminA.request('group.enroll.answer', {
      'group': _group,
      'request': listed['id'],
      'decision': 'approve',
    });
    expect(await present(), isFalse, reason: 'answered: the file deleted');
    await _until(() async {
      await m.admin.request('reload');
      return await _get(m.demo, 'team/Api/Token') == 'demo-api-token';
    }, 'the member served');
  });
}
