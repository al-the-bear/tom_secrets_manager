// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Derived credentials (protocol.md 5.2, decision 78): SigV4 and RS256
/// against their published test vectors (AWS's SigV4 test suite, RFC 7515
/// Appendix A.2), a source entry's fields, the deriver against fake STS and
/// GitHub endpoints (the request it signs, the answer, failing closed) and
/// the cache. Demo data and published demo keys only.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:pointycastle/export.dart' as pc;
import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'support/rfc7515_key.dart';
import 'support/vaults.dart';

void main() {
  group('SigV4 (AWS SigV4 test suite)', () {
    final time = DateTime.utc(2015, 8, 30, 12, 36);
    const id = 'AKIDEXAMPLE';
    const secret = 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY';

    test('get-vanilla', () {
      final s = tomSecretsSigV4(
        method: 'GET',
        path: '/',
        headers: {
          'Host': 'example.amazonaws.com',
          'X-Amz-Date': tomSecretsAmzDate(time),
        },
        accessKeyId: id,
        secretAccessKey: secret,
        region: 'us-east-1',
        service: 'service',
        time: time,
      );
      expect(
        s.canonicalRequest,
        'GET\n/\n\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n'
        '\nhost;x-amz-date\n'
        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      );
      expect(
        s.stringToSign,
        'AWS4-HMAC-SHA256\n20150830T123600Z\n'
        '20150830/us-east-1/service/aws4_request\n'
        'bb579772317eb040ac9ed261061d46c1f17a8133879d6129b6e1c25292927e63',
      );
      expect(
        s.authorization,
        'AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/'
        'aws4_request, SignedHeaders=host;x-amz-date, '
        'Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d'
        '763fbf31',
      );
    });

    test('post-x-www-form-urlencoded', () {
      final s = tomSecretsSigV4(
        method: 'POST',
        path: '/',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'Host': 'example.amazonaws.com',
          'X-Amz-Date': '20150830T123600Z',
        },
        body: utf8.encode('Param1=value1'),
        accessKeyId: id,
        secretAccessKey: secret,
        region: 'us-east-1',
        service: 'service',
        time: time,
      );
      expect(
        s.canonicalRequest.split('\n').last,
        '9095672bbd1f56dfc5b65f3e153adc8731a4a654192329106275f4c7b24d0b6e',
      );
      expect(
        s.authorization,
        endsWith(
          'SignedHeaders=content-type;host;x-amz-date, '
          'Signature=ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0'
          'fe09473a',
        ),
      );
    });
  });

  group('RS256 (RFC 7515 A.2)', () {
    test('the example JWS', () async {
      final key = await TomSecretsSshPrivateKey.decode(
        utf8.encode(rfc7515Pem()),
      );
      final jws = await tomSecretsJwtRs256(
        key,
        header: '{"alg":"RS256"}',
        payload:
            '{"iss":"joe",\r\n "exp":1300819380,\r\n '
            '"http://example.com/is_root":true}',
      );
      expect(
        jws,
        'eyJhbGciOiJSUzI1NiJ9'
        '.'
        'eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFt'
        'cGxlLmNvbS9pc19yb290Ijp0cnVlfQ'
        '.'
        'cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7'
        'AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4'
        'BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K'
        '0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqv'
        'hJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrB'
        'p0igcN_IoypGlUPQGe77Rw',
      );
      key.dispose();
    });

    test('a GitHub App JWT: issued a minute back, 9 minutes ahead, by the '
        'App, verifying under its public key', () async {
      final now = DateTime.utc(2026, 12, 5, 12);
      final jwt = await tomSecretsGitHubAppJwt(
        appId: '123456',
        pem: utf8.encode(rfc7515Pem()),
        now: now,
      );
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
      expect(_verifies(jwt), isTrue);
      await expectLater(
        tomSecretsGitHubAppJwt(
          appId: '1',
          pem: utf8.encode('no key'),
          now: now,
        ),
        throwsA(
          isA<TomSecretsDeriveException>().having((e) => e.config, 'c', true),
        ),
      );
    });
  });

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
      final expected = tomSecretsSigV4(
        method: 'POST',
        path: '/',
        headers: {
          'content-type': 'application/x-www-form-urlencoded; charset=utf-8',
          'host': '127.0.0.1:9',
          'x-amz-date': '20261205T120000Z',
        },
        body: seen.bodyBytes,
        accessKeyId: 'AKIADEMO',
        secretAccessKey: 'demo-secret',
        region: 'us-east-1',
        service: 'sts',
        time: now,
      );
      expect(seen.headers['authorization'], expected.authorization);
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
      expect(_verifies(auth.substring(7)), isTrue);
      expect(jsonDecode(seen.body), {
        'repositories': ['tom_core'],
        'permissions': {'contents': 'read'},
      });
    });

    test('fails closed: unreachable, refused, no credentials', () async {
      for (final client in [
        MockClient((_) async => throw const SocketLikeException()),
        MockClient(
          (_) async => http.Response(
            '<ErrorResponse><Error><Code>AccessDenied</Code></Error>'
            '</ErrorResponse>',
            403,
          ),
        ),
        MockClient((_) async => http.Response('<x/>', 200)),
      ]) {
        final deriver = TomSecretsDeriver(
          client: client,
          stsEndpoint: Uri.parse('http://127.0.0.1:9/'),
          githubApi: Uri.parse('http://127.0.0.1:9/'),
          now: () => now,
        );
        await expectLater(
          deriver.derive(aws, sessionName: 's'),
          throwsA(
            isA<TomSecretsDeriveException>().having(
              (e) => e.config,
              'config',
              false,
            ),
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
          throwsA(isA<TomSecretsDeriveException>()),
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
        refused.derive(aws, sessionName: 's'),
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
