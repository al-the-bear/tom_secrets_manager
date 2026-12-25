// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** State that survives a new image (protocol.md 6.31):
///
/// - the sealed state's format against a fake KMS of each provider (AWS
///   KMS, Google Cloud KMS, Azure Key Vault): sealed and opened bound to its
///   member, refused for another identity, a changed file, a newer state;
///   the stores (a file, S3, Parameter Store, a Kubernetes Secret);
/// - a service restarted on the same data directory (the state volume):
///   the same identity key, the audit chain continuous;
/// - a server group member whose group allows sealed state seals it, is
///   replaced by an instance with an empty data directory that restores it
///   and continues as the same device; refused where the group does not
///   allow it.
///
/// Demo keys and values only.
@TestOn('vm')
@Timeout(Duration(minutes: 4))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'server_read_only_test.dart' show MemoryMailbox;
import 'support/setup.dart';
import 'support/workload_fakes.dart';

/// A fake cloud: the KMS of [provider], its identity endpoint, an S3
/// bucket and Parameter Store on one loopback port. Only [allowed] (an
/// access key id or a token) may use the key; a "wrapped" key names its
/// binding and the key reversed.
final class _FakeCloud {
  _FakeCloud._(this.server, this.provider);

  static Future<_FakeCloud> start(String provider) async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final cloud = _FakeCloud._(server, provider);
    server.listen(cloud._handle);
    return cloud;
  }

  final HttpServer server;
  final String provider;
  String allowed = 'instance-role';
  String identity = 'instance-role';
  final List<String> unwrapped = [];
  final Map<String, List<int>> objects = {};
  final Map<String, String> parameters = {};

  String get base => 'http://127.0.0.1:${server.port}';

  String get kms => switch (provider) {
    'aws' => 'aws:arn:aws:kms:eu-central-1:111122223333:key/demo-state',
    'gcp' =>
      'gcp:projects/acme-demo/locations/europe-west3/keyRings/tsm/'
          'cryptoKeys/state',
    _ => 'azure:$base/keys/tsm-state',
  };

  Uri? get endpoint => provider == 'azure' ? null : Uri.parse('$base/');

  Map<String, String> environment(String who) => {
    'AWS_ACCESS_KEY_ID': who,
    'AWS_SECRET_ACCESS_KEY': 'demo-secret-of-$who',
    'AWS_SESSION_TOKEN': 'demo-session',
    'AWS_REGION': 'eu-central-1',
    'AWS_ENDPOINT_URL_S3': '$base/s3/',
    'AWS_ENDPOINT_URL_SSM': '$base/ssm/',
    'GCE_METADATA_HOST': '127.0.0.1:${server.port}',
    'IDENTITY_ENDPOINT': '$base/identity',
    'IDENTITY_HEADER': 'demo-identity-header',
  };

  static String _wrap(String binding, List<int> key) => base64.encode(
    utf8.encode(
      jsonEncode({'b': binding, 'k': base64.encode(key.reversed.toList())}),
    ),
  );

  static List<int>? _unwrap(String binding, String wrapped) {
    final m = jsonDecode(utf8.decode(base64.decode(wrapped))) as Map;
    if (m['b'] != binding) return null;
    return base64.decode(m['k'] as String).reversed.toList();
  }

  static List<int> _b64url(String s) =>
      base64Url.decode(base64Url.normalize(s));

  Future<void> _handle(HttpRequest request) async {
    final r = request.response..headers.contentType = ContentType.json;
    final raw = await request.fold<List<int>>([], (a, b) => a..addAll(b));
    final path = request.uri.path;
    final auth = request.headers.value('authorization') ?? '';
    void deny(int status, Map<String, Object?> json) {
      r.statusCode = status;
      r.write(jsonEncode(json));
    }

    // S3 (path style) and Parameter Store, whatever the KMS provider.
    if (path.startsWith('/s3/')) {
      if (!auth.contains('Credential=$allowed/')) {
        deny(403, {'error': 'AccessDenied'});
      } else if (request.method == 'PUT') {
        objects[path] = raw;
      } else if (objects[path] case final data?) {
        r.headers.contentType = ContentType.binary;
        r.add(data);
      } else {
        deny(404, {'error': 'NoSuchKey'});
      }
      await r.close();
      return;
    }
    final text = utf8.decode(raw);
    final body = text.isEmpty ? const {} : jsonDecode(text) as Map;
    if (path.startsWith('/ssm')) {
      final target = request.headers.value('x-amz-target') ?? '';
      if (target.endsWith('PutParameter')) {
        parameters['${body['Name']}'] = '${body['Value']}';
        r.write(jsonEncode({'Version': 1}));
      } else if (target.endsWith('GetParameter')) {
        final value = parameters['${body['Name']}'];
        value == null
            ? deny(400, {'__type': 'ParameterNotFound'})
            : r.write(
                jsonEncode({
                  'Parameter': {
                    'Name': body['Name'],
                    'Value': value,
                    'Version': 1,
                  },
                }),
              );
      } else if (target.endsWith('ListTagsForResource')) {
        r.write(jsonEncode({'TagList': <Object?>[]}));
      } else {
        // AddTagsToResource and the like.
        r.write('{}');
      }
      await r.close();
      return;
    }
    switch (provider) {
      case 'aws':
        final target = request.headers.value('x-amz-target');
        final binding = jsonEncode(body['EncryptionContext']);
        if (!auth.contains('Credential=$allowed/')) {
          deny(400, {'__type': 'AccessDeniedException'});
        } else if (target == 'TrentService.Encrypt') {
          r.write(
            jsonEncode({
              'CiphertextBlob': _wrap(
                binding,
                base64.decode(body['Plaintext'] as String),
              ),
            }),
          );
        } else if (target == 'TrentService.Decrypt') {
          unwrapped.add(binding);
          final key = _unwrap(binding, body['CiphertextBlob'] as String);
          key == null
              ? deny(400, {'__type': 'InvalidCiphertextException'})
              : r.write(jsonEncode({'Plaintext': base64.encode(key)}));
        }
      case 'gcp':
        final binding = utf8.decode(
          base64.decode('${body['additionalAuthenticatedData'] ?? ''}'),
        );
        if (path.startsWith('/computeMetadata/')) {
          r.write(jsonEncode({'access_token': identity, 'expires_in': 3600}));
        } else if (auth != 'Bearer $allowed') {
          deny(403, {
            'error': {'code': 403, 'status': 'PERMISSION_DENIED'},
          });
        } else if (path.endsWith(':encrypt')) {
          r.write(
            jsonEncode({
              'ciphertext': _wrap(
                binding,
                base64.decode(body['plaintext'] as String),
              ),
            }),
          );
        } else if (path.endsWith(':decrypt')) {
          unwrapped.add(binding);
          final key = _unwrap(binding, body['ciphertext'] as String);
          key == null
              ? deny(400, {
                  'error': {'status': 'INVALID_ARGUMENT'},
                })
              : r.write(jsonEncode({'plaintext': base64.encode(key)}));
        }
      default:
        if (path == '/identity') {
          r.write(jsonEncode({'access_token': identity, 'expires_in': '3600'}));
        } else if (auth != 'Bearer $allowed') {
          deny(403, {
            'error': {'code': 'Forbidden'},
          });
        } else if (request.method == 'GET' && path == '/keys/tsm-state') {
          r.write(
            jsonEncode({
              'key': {'kid': '$base/keys/tsm-state/v1'},
            }),
          );
        } else if (path == '/keys/tsm-state/v1/wrapkey') {
          r.write(
            jsonEncode({
              'kid': '$base/keys/tsm-state/v1',
              'value': base64Url
                  .encode(
                    utf8.encode(
                      _wrap('azure', _b64url(body['value'] as String)),
                    ),
                  )
                  .replaceAll('=', ''),
            }),
          );
        } else if (path == '/keys/tsm-state/v1/unwrapkey') {
          final frame = _unwrap(
            'azure',
            utf8.decode(_b64url(body['value'] as String)),
          )!;
          unwrapped.add(utf8.decode(frame.sublist(1, 1 + frame[0])));
          r.write(
            jsonEncode({
              'kid': '$base/keys/tsm-state/v1',
              'value': base64Url.encode(frame).replaceAll('=', ''),
            }),
          );
        } else {
          deny(404, {
            'error': {'code': 'NotFound'},
          });
        }
    }
    await r.close();
  }

  Future<void> close() => server.close(force: true);
}

/// A data directory with a member's kind of state, the cache and a log.
Directory _stateDir(Directory root) {
  void write(String path, String text) => File('${root.path}/$path')
    ..parent.createSync(recursive: true)
    ..writeAsStringSync(text);
  write('bootstrap.yaml', 'host_keys: file:/control/hosts/groups/g.tsmx\n');
  write('service-identity.json', '{"publicKey":"demo-identity"}');
  write('device-settings.kdbx', 'demo-container');
  write('audit/chain.state', 'demo-chain 42');
  write('cache/acme/repo/team.kdbx', 'fetched again');
  write('service.log', 'never sealed');
  write('device-settings.kdbx.lock', '');
  return root;
}

void main() {
  late Directory tmp;
  setUp(() => tmp = Directory.systemTemp.createTempSync('tsm_sealed'));
  tearDown(() => tmp.deleteSync(recursive: true));

  for (final provider in ['aws', 'gcp', 'azure']) {
    group('$provider:', () {
      late _FakeCloud cloud;
      setUp(() async => cloud = await _FakeCloud.start(provider));
      tearDown(() => cloud.close());

      Future<Uint8List> seal({String member = 'web-api-7f3k'}) =>
          tomSecretsSealState(
            dataDirectory: _stateDir(Directory('${tmp.path}/a')).path,
            member: member,
            kms: TomSecretsStateKmsKey.parse(cloud.kms),
            environment: cloud.environment('instance-role'),
            endpoint: cloud.endpoint,
          );

      test('sealed and restored into an empty directory: the same files, '
          'the data key bound to the member', () async {
        final data = await seal();
        expect(
          utf8.decode(data, allowMalformed: true),
          isNot(contains('demo-container')),
        );
        final header = TomSecretsSealedStateHeader.read(data);
        expect(header.member, 'web-api-7f3k');
        expect(header.stateVersion, tomSecretsStateVersion);
        final opened = await tomSecretsOpenSealedState(
          data,
          environment: cloud.environment('instance-role'),
          endpoint: cloud.endpoint,
        );
        expect(
          cloud.unwrapped.single,
          contains('tsm-sealed-state:web-api-7f3k'),
        );
        expect(
          [for (final f in opened.files) f.$1],
          [
            'audit/chain.state',
            'bootstrap.yaml',
            'device-settings.kdbx',
            'service-identity.json',
          ],
        );
        final b = '${tmp.path}/b';
        await tomSecretsRestoreState(b, opened.files);
        expect(
          File('$b/service-identity.json').readAsStringSync(),
          '{"publicKey":"demo-identity"}',
        );
        expect(
          File('$b/audit/chain.state').readAsStringSync(),
          'demo-chain 42',
        );
        expect(Directory('$b/cache').existsSync(), isFalse);
        if (!Platform.isWindows) {
          expect(
            File('$b/device-settings.kdbx').statSync().modeString(),
            'rw-------',
          );
        }
        // A volume's state is never overwritten by a sealed copy.
        await expectLater(
          tomSecretsRestoreState(b, opened.files),
          throwsA(
            isA<TomSecretsSealedStateException>().having(
              (e) => e.reason,
              'reason',
              'exists',
            ),
          ),
        );
      });

      test('refused: another identity, a changed file, a newer state, '
          'another member\'s binding', () async {
        final data = await seal();
        Future<String> reason(
          List<int> d, {
          String who = 'instance-role',
        }) async {
          try {
            await tomSecretsOpenSealedState(
              d,
              environment: cloud.environment(who),
              endpoint: cloud.endpoint,
            );
            return 'opened';
          } on TomSecretsSealedStateException catch (e) {
            return e.reason;
          }
        }

        // Another role: AWS checks the access key, the others the token the
        // identity endpoint hands out.
        cloud.identity = 'another-role';
        expect(await reason(data, who: 'another-role'), 'kms');
        cloud.identity = 'instance-role';
        final changed = Uint8List.fromList(data)..[data.length - 5] ^= 1;
        expect(await reason(changed), 'sealed');
        // The header names another member: unwrapped under that binding,
        // which the data key was not wrapped for.
        final header = TomSecretsSealedStateHeader.read(data);
        String relabel(Map<String, Object?> h) {
          final keys = h.keys.toList()..sort();
          return '{${keys.map((k) => '${jsonEncode(k)}:${jsonEncode(h[k])}').join(',')}}\n';
        }

        final other = [
          ...utf8.encode(relabel({...header.header, 'member': 'web-api-0000'})),
          ...data.sublist(header.aad.length),
        ];
        expect(await reason(other), isNot('opened'));
        final newer = [
          ...utf8.encode(relabel({...header.header, 'stateVersion': 99})),
          ...data.sublist(header.aad.length),
        ];
        expect(await reason(newer), 'state_version');
      });
    });
  }

  test('the stores: a file, S3, Parameter Store (8 KB at most), a '
      'Kubernetes Secret', () async {
    final cloud = await _FakeCloud.start('aws');
    addTearDown(cloud.close);
    final env = cloud.environment('instance-role');
    final data = Uint8List.fromList(List.generate(3000, (i) => i % 251));
    for (final locator in [
      'file:${tmp.path}/state/web-api.tsmstate',
      's3://tsm-state/groups/web-api/web-api-7f3k.tsmstate',
      'ssm:/tsm/web-api-7f3k',
    ]) {
      final store = TomSecretsStateStore.parse(locator, environment: env);
      expect(await store.read(), isNull, reason: locator);
      await store.write(data);
      expect(await store.read(), data, reason: locator);
    }
    // Parameter Store takes at most 8 KB.
    await expectLater(
      TomSecretsStateStore.parse(
        'ssm:/tsm/big',
        environment: env,
      ).write(Uint8List(9000)),
      throwsA(
        isA<TomSecretsSealedStateException>().having(
          (e) => e.reason,
          'reason',
          'too_large',
        ),
      ),
    );
    // S3 refuses another role.
    await expectLater(
      TomSecretsStateStore.parse(
        's3://tsm-state/x',
        environment: cloud.environment('another-role'),
      ).write(data),
      throwsA(isA<TomSecretsSealedStateException>()),
    );
    // A Kubernetes Secret through the cluster's API (mocked).
    final account = Directory('${tmp.path}/sa')..createSync();
    File('${account.path}/token').writeAsStringSync('demo-sa-token');
    File('${account.path}/namespace').writeAsStringSync('tsm');
    final secrets = <String, Map<String, Object?>>{};
    final api = MockClient((request) async {
      final path = request.url.path;
      if (request.method == 'GET') {
        final s = secrets[path];
        return s == null
            ? http.Response(jsonEncode({'kind': 'Status', 'code': 404}), 404)
            : http.Response(jsonEncode(s), 200);
      }
      final body = (jsonDecode(request.body) as Map).cast<String, Object?>();
      final name = (body['metadata']! as Map)['name'];
      final at = request.method == 'POST' ? '$path/$name' : path;
      secrets[at] = {
        ...body,
        'metadata': {...body['metadata']! as Map, 'resourceVersion': '1'},
      };
      return http.Response(jsonEncode(secrets[at]), 200);
    });
    final k8s = TomSecretsStateStore.parse(
      'k8s-secret:tsm/web-api-7f3k-state',
      environment: {'KUBERNETES_SERVICE_HOST': '10.0.0.1'},
      httpClient: api,
      kubernetesServiceAccountDir: account.path,
    );
    expect(await k8s.read(), isNull);
    await k8s.write(data);
    expect(await k8s.read(), data);
    expect(
      () => TomSecretsStateStore.parse('nfs:/x'),
      throwsA(isA<TomSecretsSealedStateException>()),
    );
  });

  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  test('the state volume: a service started again on the same data '
      'directory is the same device, its audit chain continuous', () async {
    final demo = await Demo.create();
    var service = await demo.start(transport: transport);
    var admin = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    await admin.unlock(primaryPassword);
    final identity = List<int>.of(service.identityKey);
    final seq =
        ((await admin.request('status'))['audit']! as Map)['seq']! as int;
    await admin.close();
    await service.stop();
    // A new image, the same volume.
    service = await demo.start(transport: transport);
    admin = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(admin.close);
    await admin.unlock(primaryPassword);
    expect(service.identityKey, identity);
    final after =
        ((await admin.request('status'))['audit']! as Map)['seq']! as int;
    expect(after, greaterThan(seq), reason: 'the chain goes on');
    final status = await admin.request('status');
    expect(
      (status['identity']! as Map)['fingerprint'],
      tomSecretsIdentityFingerprint(identity),
    );
  });

  test('a group member seals its state where its group allows it; a '
      'replacement restores it and is the same device', () async {
    final cloud = await _FakeCloud.start('aws');
    addTearDown(cloud.close);
    final env = cloud.environment('instance-role');
    final mailbox = MemoryMailbox();
    final demoA = await Demo.create();
    final mbp = await demoA.start(
      transport: transport,
      host: 'mbp',
      keychain: TomInMemorySecretStore(),
      linkRelayFor: mailbox.client,
    );
    final adminA = await TomSecretsAdminClient.connect(
      demoA.runtime(transport),
      demoA.adminKey,
    );
    addTearDown(adminA.close);
    await adminA.unlock(primaryPassword);
    await adminA.request('relay.token.set', {
      'relay': 'tsm:https://relay.example',
      'token': mailbox.token,
    });
    await adminA.request('group.create', {
      'group': 'web-api',
      'vaults': ['team'],
      'relays': ['tsm:https://relay.example'],
    });
    final signer = DemoTokenSigner();
    Future<void> policy({required bool sealed}) =>
        adminA.request('group.policy.set', {
          'group': 'web-api',
          'policy': {
            'rules': [
              {
                'platform': 'kubernetes',
                'match': {
                  'issuer': demoClusterIssuer,
                  'namespace': 'web',
                  'serviceAccount': 'web-api',
                },
                'jwks': signer.keySet,
              },
            ],
            'maxMembers': 5,
            'sealedState': sealed,
          },
        });

    final demo = await Demo.create();
    final dataDir = '${demo.dir}/data';
    demo.bootstrap = TomSecretsBootstrap(
      hostKeys: 'file:${demoA.dir}/${tomSecretsGroupKeysPath('web-api')}',
      dataDirectory: dataDir,
    );
    Future<(TomSecretsService, TomSecretsAdminClient)> startMember() async {
      final service = await demo.start(
        transport: transport,
        host: 'web-api-7f3k',
        linkRelayFor: mailbox.client,
        workloadEnvironment: env,
        sealedStateInterval: const Duration(milliseconds: 200),
      );
      final admin = await TomSecretsAdminClient.connect(
        demo.runtime(transport),
        demo.adminKey,
      );
      await admin.request('unlock');
      return (service, admin);
    }

    var (member, admin) = await startMember();
    member.trust.approvers.add(
      TomSecretsRecordedApprover(
        device: 'mbp',
        approverKey: (await mbp.trust.approverKey()).publicKey,
        linkKey: (await mbp.trust.linkKey()).publicKey,
        tokenKey: Uint8List(32),
      ),
    );
    await member.writeTrust();
    final slot = await member.trust.slotKey();
    final request = await TomSecretsEnrollRequest.make(
      group: 'web-api',
      device: 'web-api-7f3k',
      identity: member.identityKey,
      approver: await member.trust.approverKey(),
      slotKey: slot.publicKey,
      platform: 'linux',
      versions: const {'service': 'test', 'protocol': 1, 'state': 1},
      created: DateTime.now().toUtc(),
    );
    slot.dispose();
    await adminA.request('group.enroll.answer', {
      'group': 'web-api',
      'request': request.toText(),
      'decision': 'approve',
    });
    final store = 'file:${demo.dir}/sealed/web-api-7f3k.tsmstate';
    final seal = {
      'to': cloud.kms,
      'store': store,
      'kmsEndpoint': '${cloud.endpoint}',
    };

    // Not allowed by the group (a policy without the flag): refused.
    await policy(sealed: false);
    await admin.request('reload');
    await expectLater(
      admin.request('state.seal', seal),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.details['reason'],
          'reason',
          'sealed_state_off',
        ),
      ),
    );
    // Allowed: sealed now and again after each change.
    await policy(sealed: true);
    await admin.request('reload');
    final sealed = await admin.request('state.seal', seal);
    expect(sealed['bytes'], greaterThan(0));
    final status = (await admin.request('status'))['sealedState']! as Map;
    expect(status['allowed'], isTrue);
    expect(status['store'], store);
    final identity = List<int>.of(member.identityKey);
    final fingerprint = tomSecretsIdentityFingerprint(identity);
    final first = File(store.substring(5)).readAsBytesSync();
    member.trust.pins['demo-grant'] = 'a' * 64;
    await member.writeTrust();
    final end = DateTime.now().add(const Duration(seconds: 10));
    while (DateTime.now().isBefore(end) &&
        _same(File(store.substring(5)).readAsBytesSync(), first)) {
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
    expect(
      _same(File(store.substring(5)).readAsBytesSync(), first),
      isFalse,
      reason: 'sealed again after the change',
    );
    final seq =
        ((await admin.request('status'))['audit']! as Map)['seq']! as int;
    await admin.close();
    await member.stop();

    // The instance is replaced: an empty data directory.
    Directory(dataDir).deleteSync(recursive: true);
    final opened = await tomSecretsOpenSealedState(
      (await TomSecretsStateStore.parse(store).read())!,
      environment: env,
      endpoint: cloud.endpoint,
    );
    expect(opened.header.member, 'web-api-7f3k');
    await tomSecretsRestoreState(dataDir, opened.files);
    (member, admin) = await startMember();
    addTearDown(admin.close);
    expect(member.identityKey, identity);
    final after = await admin.request('status');
    expect((after['identity']! as Map)['fingerprint'], fingerprint);
    expect(
      (after['hostKeys']! as Map)['state'],
      'current',
      reason: 'the same member, no enrollment',
    );
    expect((after['audit']! as Map)['seq'] as int, greaterThan(seq));
    expect(member.trust.pins['demo-grant'], 'a' * 64);
    expect(
      (after['sealedState']! as Map)['store'],
      store,
      reason: 'it goes on sealing',
    );
  });
}

bool _same(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}
