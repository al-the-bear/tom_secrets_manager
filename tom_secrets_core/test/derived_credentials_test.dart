// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Derived credentials (protocol.md 5.2, decision 78): a source entry's
/// fields, the deriver against fake STS and GitHub endpoints (the request it
/// signs, the App's JWT, the answer, failing closed with tsm's messages) and
/// the cache. SigV4 and RS256 themselves are tom_core_cloud_credentials' and
/// tom_github_api's, checked there against their published vectors. Demo
/// data and published demo keys only.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:pointycastle/export.dart' as pc;
import 'package:test/test.dart';
import 'package:tom_core_cloud_credentials/tom_core_cloud_credentials.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'support/rfc7515_key.dart';
import 'support/vaults.dart';

void main() {
  group('a source entry', () {
    test('AWS: the mark, the defaults, the bounds', () {
      final v = DemoVault();
      final plain = v.add('Ci/Plain', password: 'x');
      expect(TomSecretsDerivationSource.isSource(plain), isFalse);
      expect(TomSecretsDerivationSource.of(plain), isNull);

      final aws = v.add(
        'Ci/Aws',
        password: 'demo-secret',
        fields: {
          'UserName': 'AKIADEMO',
          'tsm.derive.aws.roleArn': 'arn:aws:iam::123456789012:role/demo',
        },
      );
      final source = TomSecretsDerivationSource.of(aws)! as TomSecretsAwsSource;
      expect(source.kind, TomSecretsDerivationKind.aws);
      expect(source.durationSeconds, 3600);
      expect(source.roleArn, 'arn:aws:iam::123456789012:role/demo');
      expect(source.externalId, isNull);

      // Marked without a role: GetSessionToken.
      final session = v.add(
        'Ci/Session',
        password: 'demo-secret',
        fields: {'UserName': 'AKIADEMO', 'tsm.derive': 'aws'},
      );
      expect(
        (TomSecretsDerivationSource.of(session)! as TomSecretsAwsSource)
            .roleArn,
        isNull,
      );

      for (final bad in [
        {'tsm.derive': 'aws'}, // no keys
        {'UserName': 'AKIADEMO', 'tsm.derive.aws.durationSeconds': '899'},
        {'UserName': 'AKIADEMO', 'tsm.derive.aws.durationSeconds': '43201'},
        {'UserName': 'AKIADEMO', 'tsm.derive.aws.roleArn': 'role/demo'},
        {'UserName': 'AKIADEMO', 'tsm.derive': 'gcp'},
      ]) {
        final e = v.add(
          'Ci/Bad',
          password: bad.containsKey('UserName') ? 'demo-secret' : null,
          fields: bad,
        );
        expect(TomSecretsDerivationSource.isSource(e), isTrue);
        expect(
          () => TomSecretsDerivationSource.of(e),
          throwsA(
            isA<TomSecretsDeriveException>().having((x) => x.config, 'c', true),
          ),
          reason: '$bad',
        );
      }
    });

    test('GitHub App: the fields, the key, the narrowing; serveSource', () {
      final v = DemoVault();
      final entry = v.add(
        'Ci/App',
        fields: {
          'tsm.derive.github.appId': '123456',
          'tsm.derive.github.installationId': '7890',
          'tsm.derive.github.repositories': 'tom_core, tom_secrets_manager',
          'tsm.derive.github.permissions': 'contents:read,metadata:read',
        },
      );
      expect(
        () => TomSecretsDerivationSource.of(entry),
        throwsA(isA<TomSecretsDeriveException>()),
        reason: 'no key yet',
      );
      entry.createBinary(
        isProtected: true,
        name: TomSecretsDeriveFields.githubPem,
        bytes: Uint8List.fromList(utf8.encode(rfc7515Pem())),
      );
      final source =
          TomSecretsDerivationSource.of(entry)! as TomSecretsGitHubAppSource;
      expect(source.repositories, ['tom_core', 'tom_secrets_manager']);
      expect(source.permissions, {'contents': 'read', 'metadata': 'read'});
      expect(TomSecretsDerivationSource.allowsServingSource(entry), isFalse);
      entry.setString(
        TomSecretsDeriveFields.serveSource,
        PlainValue('allowed'),
      );
      expect(TomSecretsDerivationSource.allowsServingSource(entry), isTrue);
    });

    test('the session name', () {
      expect(
        tomSecretsDerivationSessionName('mbp', '/usr/bin/aws cli'),
        'tsm-mbp--usr-bin-aws-cli',
      );
      expect(tomSecretsDerivationSessionName('h', 'x' * 100).length, 64);
    });
  });

  group('the deriver', () {
    final now = DateTime.utc(2026, 12, 5, 12);
    const aws = TomSecretsAwsSource(
      accessKeyId: 'AKIADEMO',
      secretAccessKey: 'demo-secret',
      roleArn: 'arn:aws:iam::123456789012:role/demo',
      externalId: 'ext-1',
      durationSeconds: 900,
    );
    const stsAnswer = '''
<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <Credentials>
      <AccessKeyId>ASIADEMO</AccessKeyId>
      <SecretAccessKey>demo-temp-secret</SecretAccessKey>
      <SessionToken>demo-session-token</SessionToken>
      <Expiration>2026-12-05T12:15:00Z</Expiration>
    </Credentials>
  </AssumeRoleResult>
</AssumeRoleResponse>''';

    test('AWS: AssumeRole signed with SigV4, the credential_process '
        'answer', () async {
      late http.Request seen;
      final deriver = TomSecretsDeriver(
        client: MockClient((r) async {
          seen = r;
          return http.Response(stsAnswer, 200);
        }),
        stsEndpoint: Uri.parse('http://127.0.0.1:9/'),
        now: () => now,
      );
      final c = await deriver.derive(aws, sessionName: 'tsm-mbp-aws');
      expect(c.kind, TomSecretsDerivationKind.aws);
      expect(c.expires, DateTime.utc(2026, 12, 5, 12, 15));
      expect(jsonDecode(c.value), {
        'Version': 1,
        'AccessKeyId': 'ASIADEMO',
        'SecretAccessKey': 'demo-temp-secret',
        'SessionToken': 'demo-session-token',
        'Expiration': '2026-12-05T12:15:00.000Z',
      });
      expect(Uri.splitQueryString(seen.body), {
        'Action': 'AssumeRole',
        'RoleArn': 'arn:aws:iam::123456789012:role/demo',
        'RoleSessionName': 'tsm-mbp-aws',
        'ExternalId': 'ext-1',
        'Version': '2011-06-15',
        'DurationSeconds': '900',
      });
      // The signature is the one SigV4 gives for exactly this request.
      final expected =
          const TomAwsV4Signer(
            credentials: TomAwsCredentials(
              accessKeyId: 'AKIADEMO',
              secretAccessKey: 'demo-secret',
            ),
            region: 'us-east-1',
            service: 'sts',
          ).signedHeaders(
            method: 'POST',
            uri: Uri.parse('http://127.0.0.1:9/'),
            headers: const {
              'content-type':
                  'application/x-www-form-urlencoded; charset=utf-8',
            },
            payloadHash: TomAwsV4Signer.hashPayload(seen.bodyBytes),
            now: now,
          );
      expect(seen.headers['x-amz-date'], '20261205T120000Z');
      expect(seen.headers['authorization'], expected['authorization']);
      expect(seen.headers['authorization'], isNot(contains('demo-secret')));
    });

    test('AWS without a role: GetSessionToken', () async {
      late http.Request seen;
      final deriver = TomSecretsDeriver(
        client: MockClient((r) async {
          seen = r;
          return http.Response(
            stsAnswer.replaceAll('AssumeRole', 'GetSessionToken'),
            200,
          );
        }),
        stsEndpoint: Uri.parse('http://127.0.0.1:9/'),
        now: () => now,
      );
      await deriver.derive(
        const TomSecretsAwsSource(
          accessKeyId: 'AKIADEMO',
          secretAccessKey: 'demo-secret',
        ),
        sessionName: 'unused',
      );
      expect(Uri.splitQueryString(seen.body), {
        'Action': 'GetSessionToken',
        'Version': '2011-06-15',
        'DurationSeconds': '3600',
      });
    });

    test(
      'AWS: the global endpoint, or the region named on the source',
      () async {
        final seen = <Uri>[];
        final deriver = TomSecretsDeriver(
          client: MockClient((r) async {
            seen.add(r.url);
            return http.Response(stsAnswer, 200);
          }),
          now: () => now,
        );
        for (final region in [null, 'us-east-1', 'eu-central-1']) {
          await deriver.derive(
            TomSecretsAwsSource(
              accessKeyId: 'AKIADEMO',
              secretAccessKey: 'demo-secret',
              region: region,
            ),
            sessionName: 's',
          );
        }
        expect(seen, [
          Uri.parse('https://sts.amazonaws.com/'),
          Uri.parse('https://sts.us-east-1.amazonaws.com/'),
          Uri.parse('https://sts.eu-central-1.amazonaws.com/'),
        ]);
      },
    );

    test('GitHub: the token from a JWT, narrowed', () async {
      late http.Request seen;
      final deriver = TomSecretsDeriver(
        client: MockClient((r) async {
          seen = r;
          return http.Response(
            jsonEncode({
              'token': 'ghs_demo',
              'expires_at': '2026-12-05T13:00:00Z',
            }),
            201,
          );
        }),
        githubApi: Uri.parse('http://127.0.0.1:9/api/v3/'),
        now: () => now,
      );
      final c = await deriver.derive(
        TomSecretsGitHubAppSource(
          appId: '123456',
          installationId: '7890',
          privateKey: Uint8List.fromList(utf8.encode(rfc7515Pem())),
          repositories: const ['tom_core'],
          permissions: const {'contents': 'read'},
        ),
        sessionName: 'unused',
      );
      expect(c.kind, TomSecretsDerivationKind.github);
      expect(c.value, 'ghs_demo');
      expect(c.expires, DateTime.utc(2026, 12, 5, 13));
      expect(
        seen.url.toString(),
        'http://127.0.0.1:9/api/v3/app/installations/7890/access_tokens',
      );
      final auth = seen.headers['authorization']!;
      expect(auth, startsWith('Bearer '));
      final jwt = auth.substring(7);
      expect(_verifies(jwt), isTrue);
      // The App's JWT: issued a minute back, 9 minutes ahead, by the App.
      final parts = jwt.split('.');
      Object? json(String s) => jsonDecode(
        utf8.decode(base64Url.decode(s.padRight((s.length + 3) ~/ 4 * 4, '='))),
      );
      expect(json(parts[0]), {'alg': 'RS256', 'typ': 'JWT'});
      final seconds = now.millisecondsSinceEpoch ~/ 1000;
      expect(json(parts[1]), {
        'iat': seconds - 60,
        'exp': seconds + 540,
        'iss': '123456',
      });
      expect(jsonDecode(seen.body), {
        'repositories': ['tom_core'],
        'permissions': {'contents': 'read'},
      });
    });

    test('GitHub: a key that does not read is the source\'s fault', () async {
      var calls = 0;
      final deriver = TomSecretsDeriver(
        client: MockClient((_) async {
          calls++;
          return http.Response('{}', 201);
        }),
        githubApi: Uri.parse('http://127.0.0.1:9/'),
        now: () => now,
      );
      await expectLater(
        deriver.derive(
          TomSecretsGitHubAppSource(
            appId: '1',
            installationId: '2',
            privateKey: Uint8List.fromList(utf8.encode('no key')),
          ),
          sessionName: 's',
        ),
        throwsA(
          isA<TomSecretsDeriveException>()
              .having((e) => e.config, 'config', true)
              .having(
                (e) => e.message,
                'message',
                'github-app.pem holds no readable private key',
              ),
        ),
      );
      expect(calls, 0, reason: 'nothing is asked of GitHub');
    });

    test('AWS: a session name STS takes no part of is refused as STS refuses '
        'it, without asking', () async {
      var calls = 0;
      final deriver = TomSecretsDeriver(
        client: MockClient((_) async {
          calls++;
          return http.Response(stsAnswer, 200);
        }),
        stsEndpoint: Uri.parse('http://127.0.0.1:9/'),
        now: () => now,
      );
      await expectLater(
        deriver.derive(aws, sessionName: 's'),
        throwsA(
          isA<TomSecretsDeriveException>()
              .having((e) => e.config, 'config', false)
              .having(
                (e) => e.message,
                'message',
                'STS refused: ValidationError',
              ),
        ),
      );
      expect(calls, 0);
    });

    test('fails closed: unreachable, refused, no credentials', () async {
      for (final (client, stsMessage, githubMessage) in [
        (
          MockClient((_) async => throw const SocketLikeException()),
          'STS could not be reached',
          'GitHub could not be reached',
        ),
        (
          MockClient(
            (_) async => http.Response(
              '<ErrorResponse><Error><Code>AccessDenied</Code></Error>'
              '</ErrorResponse>',
              403,
            ),
          ),
          'STS refused: AccessDenied',
          'GitHub refused the token: HTTP 403',
        ),
        (
          MockClient((_) async => http.Response('<x/>', 403)),
          'STS refused: HTTP 403',
          'GitHub refused the token: HTTP 403',
        ),
        (
          MockClient((_) async => http.Response('<x/>', 200)),
          'STS answered no credentials',
          'GitHub answered no token',
        ),
      ]) {
        final deriver = TomSecretsDeriver(
          client: client,
          stsEndpoint: Uri.parse('http://127.0.0.1:9/'),
          githubApi: Uri.parse('http://127.0.0.1:9/'),
          now: () => now,
        );
        await expectLater(
          deriver.derive(aws, sessionName: 'tsm-h-p'),
          throwsA(
            isA<TomSecretsDeriveException>()
                .having((e) => e.config, 'config', false)
                .having((e) => e.message, 'message', stsMessage),
          ),
        );
        await expectLater(
          deriver.derive(
            TomSecretsGitHubAppSource(
              appId: '1',
              installationId: '2',
              privateKey: Uint8List.fromList(utf8.encode(rfc7515Pem())),
            ),
            sessionName: 's',
          ),
          throwsA(
            isA<TomSecretsDeriveException>()
                .having((e) => e.config, 'config', false)
                .having((e) => e.message, 'message', githubMessage),
          ),
        );
      }
      final refused = TomSecretsDeriver(
        client: MockClient(
          (_) async => http.Response(
            '<ErrorResponse><Error><Code>AccessDenied</Code></Error>'
            '</ErrorResponse>',
            403,
          ),
        ),
        stsEndpoint: Uri.parse('http://127.0.0.1:9/'),
      );
      await expectLater(
        refused.derive(aws, sessionName: 'tsm-h-p'),
        throwsA(
          isA<TomSecretsDeriveException>().having(
            (e) => e.message,
            'message',
            'STS refused: AccessDenied',
          ),
        ),
      );
    });
  });

  test('the cache: reused, renewed 5 minutes before the expiry', () {
    var now = DateTime.utc(2026, 12, 5, 12);
    final cache = TomSecretsDerivationCache(now: () => now);
    final key = TomSecretsDerivationCache.key('prog', 'fleet', 'uuid');
    expect(cache.get(key), isNull);
    final c = TomSecretsDerivedCredential(
      kind: TomSecretsDerivationKind.github,
      value: 'ghs_demo',
      expires: DateTime.utc(2026, 12, 5, 13),
    );
    cache.put(key, c);
    expect(cache.get(key), same(c));
    expect(
      cache.get(TomSecretsDerivationCache.key('other', 'fleet', 'uuid')),
      isNull,
      reason: 'per program',
    );
    now = DateTime.utc(2026, 12, 5, 12, 54, 59);
    expect(cache.get(key), same(c));
    now = DateTime.utc(2026, 12, 5, 12, 55);
    expect(cache.get(key), isNull, reason: 'renewed');
    expect(cache.length, 0);
    cache.put(key, c);
    cache.clear();
    expect(cache.length, 0);
  });
}

/// An exception as a dropped connection throws.
final class SocketLikeException implements Exception {
  const SocketLikeException();
}

/// Whether the RS256 [jwt] verifies under the RFC 7515 key's public half.
bool _verifies(String jwt) {
  final parts = jwt.split('.');
  final sig = base64Url.decode(
    parts[2].padRight((parts[2].length + 3) ~/ 4 * 4, '='),
  );
  final verifier = pc.RSASigner(pc.SHA256Digest(), '0609608648016503040201')
    ..init(
      false,
      pc.PublicKeyParameter<pc.RSAPublicKey>(
        pc.RSAPublicKey(rfc7515N, rfc7515E),
      ),
    );
  return verifier.verifySignature(
    Uint8List.fromList(utf8.encode('${parts[0]}.${parts[1]}')),
    pc.RSASignature(sig),
  );
}
