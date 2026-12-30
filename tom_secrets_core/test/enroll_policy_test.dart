// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Enrollment by platform identity (E4, protocol.md 6.27) against
/// fake identity providers, no cloud account: a fake STS, Google's and
/// Entra ID's key sets and a cluster's OIDC discovery served by a mock
/// client, tokens signed with a demo RSA key, and an instance identity
/// signature recorded with openssl (`test/fixtures/aws_iid`, a demo signer).
/// The policy signs and verifies; valid proofs of each platform are
/// admitted by its rules; a wrong account, role, project, tenant,
/// namespace or audience is refused, so is a replayed proof, a token that
/// lives too long and an ended policy; the machine's side makes each proof
/// from its platform's endpoints. Demo data only.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:pointycastle/export.dart' as pc;
import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

String _b64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

Uint8List _bytesOf(BigInt value) {
  var hex = value.toRadixString(16);
  if (hex.length.isOdd) hex = '0$hex';
  return Uint8List.fromList([
    for (var i = 0; i < hex.length; i += 2)
      int.parse(hex.substring(i, i + 2), radix: 16),
  ]);
}

/// A demo RSA key that signs tokens and publishes itself as a JWK.
final class _Signer {
  _Signer(this.kid) {
    final random = pc.FortunaRandom()
      ..seed(pc.KeyParameter(Uint8List.fromList(List.filled(32, 7))));
    final pair =
        (pc.RSAKeyGenerator()..init(
              pc.ParametersWithRandom(
                pc.RSAKeyGeneratorParameters(BigInt.from(65537), 2048, 64),
                random,
              ),
            ))
            .generateKeyPair();
    public = pair.publicKey;
    private = pair.privateKey;
  }

  final String kid;
  late final pc.RSAPublicKey public;
  late final pc.RSAPrivateKey private;

  Map<String, Object?> get jwk => {
    'kty': 'RSA',
    'kid': kid,
    'use': 'sig',
    'alg': 'RS256',
    'n': _b64(_bytesOf(public.modulus!)),
    'e': _b64(_bytesOf(public.exponent!)),
  };

  Map<String, Object?> get keySet => {
    'keys': [jwk],
  };

  String sign(Map<String, Object?> claims) {
    final input =
        '${_b64(utf8.encode(jsonEncode({'alg': 'RS256', 'typ': 'JWT', 'kid': kid})))}'
        '.${_b64(utf8.encode(jsonEncode(claims)))}';
    final signer = pc.RSASigner(pc.SHA256Digest(), '0609608648016503040201')
      ..init(true, pc.PrivateKeyParameter<pc.RSAPrivateKey>(private));
    final sig = signer.generateSignature(
      Uint8List.fromList(utf8.encode(input)),
    );
    return '$input.${_b64(sig.bytes)}';
  }
}

const _cluster = 'https://oidc.cluster.example/demo';
const _tenant = '11111111-2222-3333-4444-555555555555';

void main() {
  // The instance identity document was signed at 08:00 (its pendingTime).
  var now = DateTime.utc(2026, 12, 17, 8, 5);
  DateTime clock() => now;
  final signer = _Signer('demo-1');
  late TomSecretsApproverKey approver;
  late TomSecretsApproverKey stranger;
  final stsCalls = <http.BaseRequest>[];

  /// Google, Entra ID, the cluster's discovery and STS, all fakes.
  final client = MockClient((r) async {
    final url = r.url.toString();
    if (url == 'https://www.googleapis.com/oauth2/v3/certs' ||
        url == 'https://login.microsoftonline.com/common/discovery/v2.0/keys' ||
        url == '$_cluster/keys') {
      return http.Response(jsonEncode(signer.keySet), 200);
    }
    if (url == '$_cluster/.well-known/openid-configuration') {
      return http.Response(
        jsonEncode({'issuer': _cluster, 'jwks_uri': '$_cluster/keys'}),
        200,
      );
    }
    if (r.url.host == 'sts.amazonaws.com') {
      stsCalls.add(r);
      final auth = r.headers['authorization'] ?? '';
      final role = auth.contains('Credential=AKIADEMOWEB/')
          ? 'web-api'
          : 'other-role';
      return http.Response(
        '<GetCallerIdentityResponse><GetCallerIdentityResult>'
        '<Arn>arn:aws:sts::123456789012:assumed-role/$role/i-0abc</Arn>'
        '<UserId>AROADEMO:i-0abc</UserId><Account>123456789012</Account>'
        '</GetCallerIdentityResult></GetCallerIdentityResponse>',
        200,
      );
    }
    return http.Response('no such endpoint: $url', 404);
  });

  setUpAll(() async {
    final r = Random(3);
    List<int> bytes() => [for (var i = 0; i < 32; i++) r.nextInt(256)];
    approver = await TomSecretsApproverKey.fromSeeds(bytes(), bytes());
    stranger = await TomSecretsApproverKey.fromSeeds(bytes(), bytes());
  });

  Future<TomSecretsEnrollRequest> request(
    Future<Map<String, Object?>> Function(String binding) proof,
  ) async {
    final r = Random(9);
    List<int> bytes() => [for (var i = 0; i < 32; i++) r.nextInt(256)];
    final key = await TomSecretsApproverKey.fromSeeds(bytes(), bytes());
    final slot = await TomSecretsSlotKeyPair.fromSecret(bytes());
    return TomSecretsEnrollRequest.make(
      group: 'web-api',
      device: 'web-api-${r.nextInt(1 << 20)}',
      identity: bytes(),
      approver: key,
      slotKey: slot.publicKey,
      platform: 'linux',
      versions: const {'service': 'test', 'protocol': 1, 'state': 1},
      created: now,
      platformProof: proof,
      random: Random(),
    );
  }

  Future<TomSecretsEnrollPolicy> policy(
    List<TomSecretsEnrollRule> rules, {
    DateTime? expires,
    String group = 'web-api',
  }) => TomSecretsEnrollPolicy.sign(
    group: group,
    issuer: 'mbp',
    signer: approver,
    rules: rules,
    maxMembers: 8,
    created: now,
    expires: expires,
  );

  TomSecretsPlatformProofs proofs() =>
      TomSecretsPlatformProofs(httpClient: client, clock: clock);

  Matcher refused([String reason = 'enroll_policy']) => throwsA(
    isA<TomSecretsEnrollmentException>().having(
      (e) => e.reason,
      'reason',
      reason,
    ),
  );

  group('the policy', () {
    test('signed by an approver, verified under it, refused under another or '
        'changed', () async {
      final p = await policy([
        TomSecretsEnrollRule(
          platform: 'kubernetes',
          match: {'issuer': _cluster, 'namespace': 'web'},
        ),
      ]);
      expect(p.group, 'web-api');
      expect(p.agents, [approver.publicKey.keyId]);
      expect(p.confirm, isFalse, reason: 'Kubernetes: no person by default');
      expect(p.staleAfter, const Duration(hours: 24));
      final again = await TomSecretsEnrollPolicy.verify(
        p.json,
        trusted: [approver.publicKey],
      );
      expect(again.id, p.id);
      await expectLater(
        TomSecretsEnrollPolicy.verify(p.json, trusted: [stranger.publicKey]),
        refused(),
      );
      await expectLater(
        TomSecretsEnrollPolicy.verify(
          {...p.json, 'maxMembers': 1000},
          trusted: [approver.publicKey],
        ),
        refused(),
      );
      await expectLater(
        TomSecretsEnrollPolicy.verify(
          {...p.json, 'confirm': true},
          trusted: [approver.publicKey],
        ),
        refused(),
        reason: 'confirm is signed',
      );
    });

    test('confirm defaults: a person for AWS, none for Kubernetes or an '
        'autoscaling group', () {
      final aws = TomSecretsEnrollRule(
        platform: 'aws',
        match: {'account': '123456789012'},
      );
      final k8s = TomSecretsEnrollRule(
        platform: 'kubernetes',
        match: {'issuer': _cluster, 'namespace': 'web'},
      );
      expect(TomSecretsEnrollPolicy.defaultConfirm([aws]), isTrue);
      expect(TomSecretsEnrollPolicy.defaultConfirm([k8s]), isFalse);
      expect(TomSecretsEnrollPolicy.defaultConfirm([aws, k8s]), isTrue);
      expect(
        TomSecretsEnrollPolicy.defaultConfirm([aws], autoscaling: true),
        isFalse,
      );
    });

    test('a rule names its platform\'s boundary and only values it knows; '
        'the command-line form reads', () {
      expect(
        () => TomSecretsEnrollRule(platform: 'aws', match: const {}),
        throwsA(isA<TomSecretsEnrollmentException>()),
      );
      expect(
        () => TomSecretsEnrollRule(
          platform: 'kubernetes',
          match: const {'issuer': _cluster},
        ),
        throwsA(isA<TomSecretsEnrollmentException>()),
        reason: 'a namespace is required',
      );
      expect(
        () => TomSecretsEnrollRule(
          platform: 'gcp',
          match: const {'project': 'p', 'colour': 'blue'},
        ),
        throwsA(isA<TomSecretsEnrollmentException>()),
      );
      final rule = TomSecretsEnrollRule.parse(
        'aws:account=123456789012,role=arn:aws:iam::123456789012:role/web-api,'
        'proof=aws-sts,stsRegion=eu-central-1',
      );
      expect(rule.match, {
        'account': '123456789012',
        'role': 'arn:aws:iam::123456789012:role/web-api',
      });
      expect(rule.proofs, ['aws-sts']);
      expect(rule.regions, ['eu-central-1']);
      expect(
        TomSecretsEnrollRule.fromJson(rule.toJson()).toJson(),
        rule.toJson(),
      );
    });
  });

  group('aws-sts', () {
    final rule = TomSecretsEnrollRule(
      platform: 'aws',
      match: {
        'account': '123456789012',
        'role': 'arn:aws:iam::123456789012:role/web-api',
      },
    );
    Future<Map<String, Object?>> Function(String) made(String key) =>
        (binding) => tomSecretsMakePlatformProof(
          'aws-sts',
          binding,
          environment: {
            'AWS_ACCESS_KEY_ID': key,
            'AWS_SECRET_ACCESS_KEY': 'demo-secret',
          },
          clock: clock,
        );

    test('the role admitted; STS asked once; the proof replayed is refused, '
        'so is another role', () async {
      final p = await policy([rule]);
      final r = await request(made('AKIADEMOWEB'));
      stsCalls.clear();
      final admitted = await proofs().verify(r, p);
      expect(admitted.shows['role'], 'arn:aws:iam::123456789012:role/web-api');
      expect(admitted.shows['account'], '123456789012');
      expect(stsCalls, hasLength(1));
      expect(
        stsCalls.single.headers['x-tom-server-id'],
        r.binding,
        reason: 'the binding is signed in',
      );
      final verifier = proofs();
      await verifier.verify(await request(made('AKIADEMOWEB')), p);
      // The same request presented again.
      final once = await request(made('AKIADEMOWEB'));
      await verifier.verify(once, p);
      await expectLater(verifier.verify(once, p), refused());
      await expectLater(
        proofs().verify(await request(made('AKIADEMOOTHER')), p),
        refused(),
        reason: 'another role',
      );
    });

    test('a proof made for another request is refused; another account is '
        'refused', () async {
      final p = await policy([rule]);
      final mine = await request(made('AKIADEMOWEB'));
      final other = await request(made('AKIADEMOWEB'));
      final stolen = TomSecretsEnrollRequest.fromJson({
        ...other.json,
        'proof': mine.json['proof'],
      });
      await expectLater(proofs().verify(stolen, p), refused());
      final elsewhere = await policy([
        TomSecretsEnrollRule(
          platform: 'aws',
          match: {'account': '999999999999'},
        ),
      ]);
      await expectLater(
        proofs().verify(await request(made('AKIADEMOWEB')), elsewhere),
        refused(),
      );
    });
  });

  group('aws-iid', () {
    String fixture(String name) =>
        File('test/fixtures/aws_iid/$name').readAsStringSync();
    TomSecretsEnrollRule rule([String account = '123456789012']) =>
        TomSecretsEnrollRule(
          platform: 'aws',
          match: {'account': account, 'region': 'eu-central-1'},
          proofs: const ['aws-iid'],
          certificates: [fixture('aws_cert.pem')],
        );

    test('an instance enrolls once, within ten minutes of its launch, of '
        'its account', () async {
      final p = await policy([rule()]);
      final machine = MockClient(
        (r) async => r.method == 'PUT'
            ? http.Response('imds-token', 200)
            : http.Response(fixture('rsa2048.pem'), 200),
      );
      Future<Map<String, Object?>> made(String binding) =>
          tomSecretsMakePlatformProof('aws-iid', binding, httpClient: machine);
      final verifier = proofs();
      final admitted = await verifier.verify(await request(made), p);
      expect(admitted.shows['instanceId'], 'i-0123456789abcdef0');
      await expectLater(
        verifier.verify(await request(made), p),
        refused(),
        reason: 'the same instance again',
      );
      await expectLater(
        proofs().verify(await request(made), await policy([rule('1')])),
        refused(),
      );
      now = DateTime.utc(2026, 12, 17, 8, 30);
      addTearDown(() => now = DateTime.utc(2026, 12, 17, 8, 5));
      await expectLater(
        proofs().verify(await request(made), p),
        refused(),
        reason: 'launched more than ten minutes ago',
      );
    });
  });

  group('gcp', () {
    Map<String, Object?> claims(String audience, {String project = 'demo'}) => {
      'iss': 'https://accounts.google.com',
      'aud': audience,
      'sub': '1234567890',
      'email': 'web-api@$project.iam.gserviceaccount.com',
      'email_verified': true,
      'iat': now.millisecondsSinceEpoch ~/ 1000,
      'exp': now.add(const Duration(hours: 1)).millisecondsSinceEpoch ~/ 1000,
      'google': {
        'compute_engine': {
          'project_id': project,
          'zone': 'europe-west3-a',
          'instance_id': '42',
        },
      },
    };
    final rule = TomSecretsEnrollRule(
      platform: 'gcp',
      match: {
        'project': 'demo',
        'serviceAccount': 'web-api@demo.iam.gserviceaccount.com',
      },
    );

    test('the metadata server\'s token for the request\'s audience is '
        'admitted once; another audience or project is refused', () async {
      final p = await policy([rule]);
      final metadata = MockClient((r) async {
        expect(r.headers['Metadata-Flavor'], 'Google');
        return http.Response(
          signer.sign(claims(r.url.queryParameters['audience']!)),
          200,
        );
      });
      Future<Map<String, Object?>> made(String binding) =>
          tomSecretsMakePlatformProof('gcp', binding, httpClient: metadata);
      final verifier = proofs();
      final r = await request(made);
      final admitted = await verifier.verify(r, p);
      expect(admitted.shows['zone'], 'europe-west3-a');
      await expectLater(verifier.verify(r, p), refused(), reason: 'replayed');
      final wrongAudience = await request(
        (_) async => {'kind': 'gcp', 'jwt': signer.sign(claims('tsm:other'))},
      );
      await expectLater(proofs().verify(wrongAudience, p), refused());
      final otherProject = await request(
        (binding) async => {
          'kind': 'gcp',
          'jwt': signer.sign(
            claims('tsm-enroll:$binding', project: 'elsewhere'),
          ),
        },
      );
      await expectLater(proofs().verify(otherProject, p), refused());
    });
  });

  group('azure', () {
    Map<String, Object?> claims({String tenant = _tenant}) => {
      'iss': 'https://sts.windows.net/$tenant/',
      'aud': 'api://tsm-enroll',
      'tid': tenant,
      'oid': 'oid-web-api',
      'sub': 'oid-web-api',
      'xms_mirid':
          '/subscriptions/sub-1/resourcegroups/web/providers/'
          'Microsoft.Compute/virtualMachines/web-1',
      'iat': now.millisecondsSinceEpoch ~/ 1000,
      'exp': now.add(const Duration(hours: 1)).millisecondsSinceEpoch ~/ 1000,
    };

    test('the managed identity\'s token is admitted once; another tenant or '
        'principal is refused', () async {
      final p = await policy([
        TomSecretsEnrollRule(
          platform: 'azure',
          match: {'tenant': _tenant, 'subscription': 'sub-1'},
        ),
      ]);
      final imds = MockClient((r) async {
        expect(r.url.queryParameters['resource'], 'api://tsm-enroll');
        return http.Response(
          jsonEncode({
            'access_token': signer.sign(claims()),
            'expires_in': '3600',
            'token_type': 'Bearer',
          }),
          200,
        );
      });
      Future<Map<String, Object?>> made(String binding) =>
          tomSecretsMakePlatformProof('azure', binding, httpClient: imds);
      final verifier = proofs();
      final r = await request(made);
      final admitted = await verifier.verify(r, p);
      expect(admitted.shows['resourceGroup'], 'web');
      await expectLater(verifier.verify(r, p), refused(), reason: 'replayed');
      await expectLater(
        proofs().verify(
          await request(
            (_) async => {
              'kind': 'azure',
              'jwt': signer.sign(claims(tenant: 'other-tenant')),
            },
          ),
          p,
        ),
        refused(),
      );
      final principal = await policy([
        TomSecretsEnrollRule(
          platform: 'azure',
          match: {'tenant': _tenant, 'principal': 'someone-else'},
        ),
      ]);
      await expectLater(
        proofs().verify(await request(made), principal),
        refused(),
      );
    });
  });

  group('azure under AKS workload identity', () {
    // A token of a user-assigned identity got through its federated
    // credential, as Entra ID answers the pod: with or without
    // `xms_mirid`.
    Map<String, Object?> claims({bool managed = false}) => {
      'iss': 'https://login.microsoftonline.com/$_tenant/v2.0',
      'aud': 'api://tsm-enroll',
      'tid': _tenant,
      'oid': 'oid-pod-identity',
      'sub': 'oid-pod-identity',
      'azp': 'pod-identity-client-id',
      if (managed)
        'xms_mirid':
            '/subscriptions/sub-1/resourcegroups/aks/providers/'
            'Microsoft.ManagedIdentity/userAssignedIdentities/tsm-member',
      'iat': now.millisecondsSinceEpoch ~/ 1000,
      'exp': now.add(const Duration(hours: 1)).millisecondsSinceEpoch ~/ 1000,
    };
    const environment = {
      'AZURE_FEDERATED_TOKEN_FILE': '/var/run/secrets/azure/tokens/token',
      'AZURE_CLIENT_ID': 'pod-identity-client-id',
      'AZURE_TENANT_ID': _tenant,
      'AZURE_AUTHORITY_HOST': 'https://login.example.test/',
      // The node pool's managed identity is there too; it must not be
      // asked.
      'IDENTITY_ENDPOINT': 'http://169.254.169.254/metadata/identity',
    };

    Future<Map<String, Object?>> Function(String) made({
      bool managed = false,
      List<Map<String, String>>? requests,
    }) => (binding) => tomSecretsMakePlatformProof(
      'azure',
      binding,
      environment: environment,
      readFile: (path) async {
        expect(path, environment['AZURE_FEDERATED_TOKEN_FILE']);
        return 'projected-service-account-token';
      },
      httpClient: MockClient((r) async {
        expect(
          r.url.toString(),
          'https://login.example.test/$_tenant/oauth2/v2.0/token',
          reason: 'only Entra ID\'s token endpoint is asked',
        );
        requests?.add(Uri.splitQueryString(r.body));
        return http.Response(
          jsonEncode({
            'access_token': signer.sign(claims(managed: managed)),
            'expires_in': 3600,
            'token_type': 'Bearer',
          }),
          200,
        );
      }),
    );

    test('the proof carries the pod\'s own identity\'s token', () async {
      final requests = <Map<String, String>>[];
      final r = await request(made(requests: requests));
      expect(requests, hasLength(1));
      expect(requests.single['client_id'], 'pod-identity-client-id');
      expect(
        requests.single['client_assertion'],
        'projected-service-account-token',
      );
      expect(requests.single['scope'], 'api://tsm-enroll/.default');
      final admitted = await proofs().verify(
        r,
        await policy([
          TomSecretsEnrollRule(
            platform: 'azure',
            match: {'tenant': _tenant, 'principal': 'oid-pod-identity'},
          ),
        ]),
      );
      expect(admitted.shows['principal'], 'oid-pod-identity');
    });

    test('a token without xms_mirid is admitted only by a rule naming its '
        'principal; with it a tenant\'s rule takes it', () async {
      final tenantOnly = await policy([
        TomSecretsEnrollRule(platform: 'azure', match: {'tenant': _tenant}),
      ]);
      await expectLater(
        proofs().verify(await request(made()), tenantOnly),
        refused(),
      );
      final managed = await proofs().verify(
        await request(made(managed: true)),
        tenantOnly,
      );
      expect(managed.shows['resourceGroup'], 'aks');
      final other = await policy([
        TomSecretsEnrollRule(
          platform: 'azure',
          match: {'tenant': _tenant, 'principal': 'someone-else'},
        ),
      ]);
      await expectLater(
        proofs().verify(await request(made()), other),
        refused(),
      );
    });
  });

  group('kubernetes', () {
    Map<String, Object?> claims({
      String namespace = 'web',
      String audience = 'tsm',
      Duration life = const Duration(minutes: 10),
    }) => {
      'iss': _cluster,
      'aud': [audience],
      'sub': 'system:serviceaccount:$namespace:web-api',
      'iat': now.millisecondsSinceEpoch ~/ 1000,
      'nbf': now.millisecondsSinceEpoch ~/ 1000,
      'exp': now.add(life).millisecondsSinceEpoch ~/ 1000,
      'kubernetes.io': {
        'namespace': namespace,
        'serviceaccount': {'name': 'web-api', 'uid': 'sa-uid'},
        'pod': {'name': 'web-api-7f3k', 'uid': 'pod-uid'},
      },
    };
    TomSecretsEnrollRule rule({bool fixed = false}) => TomSecretsEnrollRule(
      platform: 'kubernetes',
      match: {
        'issuer': _cluster,
        'namespace': 'web',
        'serviceAccount': 'web-api',
      },
      jwks: fixed ? signer.keySet : null,
    );

    test('the projected token is admitted by the issuer\'s discovered or '
        'the rule\'s key set, once; another namespace, audience or a long '
        'life is refused', () async {
      for (final fixed in [false, true]) {
        final p = await policy([rule(fixed: fixed)]);
        Future<Map<String, Object?>> made(String binding) =>
            tomSecretsMakePlatformProof(
              'kubernetes',
              binding,
              environment: {'TSM_ENROLL_TOKEN_PATH': '/demo/token'},
              readFile: (path) async {
                expect(path, '/demo/token');
                return signer.sign(claims());
              },
            );
        final verifier = proofs();
        final r = await request(made);
        final admitted = await verifier.verify(r, p);
        expect(admitted.shows['pod'], 'web-api-7f3k');
        expect(admitted.shows['issuer'], _cluster);
        await expectLater(verifier.verify(r, p), refused(), reason: 'replayed');
      }
      final p = await policy([rule()]);
      for (final bad in [
        claims(namespace: 'other'),
        claims(audience: 'vault'),
        claims(life: const Duration(hours: 1)),
      ]) {
        await expectLater(
          proofs().verify(
            await request(
              (_) async => {'kind': 'kubernetes', 'jwt': signer.sign(bad)},
            ),
            p,
          ),
          refused(),
          reason: '$bad',
        );
      }
    });
  });

  test('an ended policy, another group\'s, and a kind no rule takes are '
      'refused', () async {
    final k8s = TomSecretsEnrollRule(
      platform: 'kubernetes',
      match: {'issuer': _cluster, 'namespace': 'web'},
      jwks: signer.keySet,
    );
    final r = await request(
      (_) async => {
        'kind': 'kubernetes',
        'jwt': signer.sign({
          'iss': _cluster,
          'aud': ['tsm'],
          'sub': 'system:serviceaccount:web:web-api',
          'exp':
              now.add(const Duration(minutes: 5)).millisecondsSinceEpoch ~/
              1000,
          'kubernetes.io': {
            'namespace': 'web',
            'serviceaccount': {'name': 'web-api'},
            'pod': {'name': 'p', 'uid': 'u'},
          },
        }),
      },
    );
    await expectLater(
      proofs().verify(
        r,
        await policy([k8s], expires: now.subtract(const Duration(minutes: 1))),
      ),
      refused(),
    );
    await expectLater(
      proofs().verify(r, await policy([k8s], group: 'batch-jobs')),
      refused(),
    );
    await expectLater(
      proofs().verify(
        r,
        await policy([
          TomSecretsEnrollRule(platform: 'gcp', match: {'project': 'demo'}),
        ]),
      ),
      refused(),
    );
  });
}
