// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Derived credentials (protocol.md 5.2, decision 78) against fake STS and
/// GitHub endpoints. The demo's `team` vault is a development vault holding
/// an AWS source, a GitHub App source and a login whose password is derived
/// from the App; the primary holds an AWS source too.
///
/// - A program allowed to read a source gets only the derived credential,
///   with its expiry, never the source, on `production` whatever the entry
///   says; a login naming `tsm.derive.source` answers the token for its
///   password, its user name as stored; a source in another vault is not
///   followed.
/// - The credential is kept per program and secret and made again 5
///   minutes before it expires; the lock forgets it.
/// - An endpoint that cannot be reached, or a source that is set up wrong,
///   is `unavailable` with reason `derive`: never the source.
/// - A development profile serves a development vault's source directly
///   only when the entry allows it and a field is named; a personal
///   vault's never.
/// - A revoked grant stops new derivations at once.
/// - The audit names each derivation, never a value.
///
/// Demo data and the published RFC 7515 demo key only.
@TestOn('vm')
@Timeout(Duration(minutes: 3))
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

/// The RSA key of RFC 7515 Appendix A.2 (published), PKCS#1.
const _appPem = '''
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd/wWJcyQoTbji9k0
l8W26mPddxHmfHQp+Vaw+4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL+yRT+SFd2lZS+pC
gNMsD1W/YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb/7OMg0LOL+bSf63kpaSHSX
ndS5z5rexMdbBYUsLA9e+KXBdQOS+UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uD
Zlxvb3qCo5ZwKh9kG4LT6/I5IhlJH7aGhyxXFvUK+DWNmoudF8NAco9/h9iaGNj8
q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQIDAQABAoIBABKucaRpzQorw35S
bEUAVx8dYXUdZOlJcHtiWQ+dC6V8ljxAHj/PLyzTveyI5QO/xkObCyjIL303l2cf
UhPu2MFaJdjVzqACXuOrLot/eSFvxjvqVidTtAZExqFRJ9mylUVAoLvhowVWmC1O
n95fZCXxTUtxNEG1Xcc7m0rtzJKs45J+N/V9DP1edYH6USyPSWGp6wuA+KgHRnKK
Vf9GRx80JQY7nVNkL17eHoTWEwga+lwi0FEoW9Y7lDtWXYmKBWhUE+U8PGxlJf8f
40493HDw1WRQ/aSLoS4QTp3rn7gYgeHEvfJdkkf0UMhlknlo53M09EFPdadQ4TlU
bjqKc50CgYEA4BzEEOtIpmVdVEZNCqS7baC4crd0pqnRH/5IB3jw3bcxGn6QLvnE
tfdUdiYrqBdss1l58BQ3KhooKeQTa9AB0Hw/Py5PJdTJNPY8cQn7ouZ2KKDcmnPG
BY5t7yLc1QlQ5xHdwW1VhvKn+nXqhJTBgIPgtldC+KDV5z+y2XDwGUcCgYEAuQPE
fgmVtjL0Uyyx88GZFF1fOunH3+7cepKmtH4pxhtCoHqpWmT8YAmZxaewHgHAjLYs
p1ZSe7zFYHj7C6ul7TjeLQeZD/YwD66t62wDmpe/HlB+TnBA+njbglfIsRLtXlnD
zQkv5dTltRJ11BKBBypeeF6689rjcJIDEz9RWdcCgYAHAp9XcCSrn8wVkMVkKdb7
DOX4IKjzdahm+ctDAJN4O/y7OW5FKebvUjdAIt2GuoTZ71iTG+7F0F+lP88jtjP4
U4qe7VHoewl4MKOfXZKTe+YCS1XbNvfgwJ3Ltyl1OH9hWvu2yza7q+d5PCsDzqtm
27kxuvULVeya+TEdAB1ijQKBgQCH/3r6YrVH/uCWGy6bzV1nGNOdjKc9tmkfOJmN
54dxdixdpozCQ6U4OxZrsj3FcOhHBsqAHvX2uuYjagqvo3cOj1TRqNocX40omfCC
Mx3bD1yPPf/6TI2XECva/ggqEY2mYzmIiA5LVVmc5nrybr+lssFKneeyxN2Wq93S
0iJMdQKBgCGHewxzoa1r8ZMD0LETNrToK423K377UCYqXfg5XMclbrjPbEC3YI1Z
NqMtuhdBJqUnBi6tjKMF+34Xf0CUN8ncuXGO2CAYvO8PdyCixHX52ybaDjy1FtCE
6yUXjoKNXKvUm7MWGsAYH6f4IegOetN5NvmUMFStCSkh7ixZLkN1
-----END RSA PRIVATE KEY-----
''';

/// A fake STS and GitHub: counts the calls, answers credentials valid for
/// an hour from [now], or fails while [down].
final class _Endpoints {
  _Endpoints(this.now);

  final DateTime Function() now;
  int sts = 0;
  int github = 0;
  bool down = false;
  final List<String> sessionNames = [];

  late final http.Client client = MockClient((r) async {
    if (down) throw const SocketException('down');
    final expires = now().toUtc().add(const Duration(hours: 1));
    if (r.url.host == 'sts.test') {
      sts++;
      final form = Uri.splitQueryString(r.body);
      if (form['RoleSessionName'] case final n?) sessionNames.add(n);
      if (!(r.headers['authorization'] ?? '').startsWith(
        'AWS4-HMAC-SHA256 Credential=AKIADEMO/',
      )) {
        return http.Response('<Error><Code>AccessDenied</Code></Error>', 403);
      }
      return http.Response('''
<AssumeRoleResponse><AssumeRoleResult><Credentials>
<AccessKeyId>ASIADEMO$sts</AccessKeyId>
<SecretAccessKey>demo-temp-secret-$sts</SecretAccessKey>
<SessionToken>demo-session-token-$sts</SessionToken>
<Expiration>${expires.toIso8601String()}</Expiration>
</Credentials></AssumeRoleResult></AssumeRoleResponse>''', 200);
    }
    if (r.url.path.endsWith('/app/installations/7890/access_tokens')) {
      github++;
      if (!(r.headers['authorization'] ?? '').startsWith('Bearer ey')) {
        return http.Response('{}', 401);
      }
      return http.Response(
        jsonEncode({
          'token': 'ghs_demo_$github',
          'expires_at': expires.toIso8601String(),
        }),
        201,
      );
    }
    return http.Response('not found', 404);
  });
}

const _awsFields = {
  'UserName': 'AKIADEMO',
  'tsm.derive.aws.roleArn': 'arn:aws:iam::123456789012:role/demo',
};

/// Adds the sources and the login to `team` (made a development vault) and
/// an AWS source to the primary.
Future<void> _prepare(Demo demo) async {
  final team = await KdbxFormat().read(
    await File(demo.teamPath).readAsBytes(),
    Credentials(ProtectedValue.fromString(teamPassword)),
  );
  TomSecretsMetadata(
    store: 'team',
    kind: TomSecretsVaultKind.development,
  ).writeTo(team);
  KdbxEntry add(
    KdbxFile file,
    String title,
    String password,
    Map<String, String> fields,
  ) {
    final e = addDemoEntry(file, ['Cloud'], title, password);
    for (final MapEntry(:key, :value) in fields.entries) {
      e.setString(KdbxKey(key), PlainValue(value));
    }
    return e;
  }

  add(team, 'Aws', 'demo-long-lived-secret', {
    ..._awsFields,
    'tsm.derive.serveSource': 'allowed',
  });
  add(team, 'AwsStrict', 'demo-long-lived-secret', _awsFields);
  add(team, 'AwsBroken', 'demo-long-lived-secret', {
    ..._awsFields,
    'tsm.derive.aws.durationSeconds': '60',
  });
  add(team, 'App', '', {
    'tsm.derive.github.appId': '123456',
    'tsm.derive.github.installationId': '7890',
  }).createBinary(
    isProtected: true,
    name: TomSecretsDeriveFields.githubPem,
    bytes: Uint8List.fromList(utf8.encode(_appPem)),
  );
  add(team, 'GitHubLogin', 'unused', {
    'UserName': 'x-access-token',
    'tsm.derive.source': 'team/Cloud/App',
  });
  add(team, 'ForeignLogin', 'unused', {
    'UserName': 'x-access-token',
    'tsm.derive.source': 'primary/Cloud/Aws',
  });
  await File(demo.teamPath).writeAsBytes(await team.save());

  final primary = await KdbxFormat().read(
    await File(demo.primaryPath).readAsBytes(),
    Credentials(ProtectedValue.fromString(primaryPassword)),
  );
  add(primary, 'Aws', 'demo-long-lived-secret', {
    ..._awsFields,
    'tsm.derive.serveSource': 'allowed',
  });
  await File(demo.primaryPath).writeAsBytes(await primary.save());
}

Matcher _unavailable(String reason) => throwsA(
  isA<TomSecretsClientException>()
      .having((e) => e.kind, 'kind', TomSecretsErrorKind.unavailable)
      .having((e) => e.reason, 'reason', reason),
);

void main() {
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;
  late Demo demo;
  late TomSecretsService service;
  late TomSecretsAdminClient admin;
  late _Endpoints endpoints;
  late Map<String, Object?> grant;
  var offset = Duration.zero;
  DateTime now() => DateTime.now().add(offset);

  setUp(() async {
    offset = Duration.zero;
    demo = await Demo.create();
    await _prepare(demo);
    endpoints = _Endpoints(now);
    service = await demo.start(
      transport: transport,
      policy: null,
      deriveClient: endpoints.client,
      stsEndpoint: Uri.parse('https://sts.test/'),
      clock: now,
    );
    admin = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(admin.close);
    await admin.unlock(primaryPassword);
    final self = tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!);
    await admin.request('grants.add', {
      'grant': {
        'host': 'demo-host',
        'subject': self.kind == 'script'
            ? 'script ${self.interpreter} ${self.script}'
            : 'exe ${self.exe}',
        'secret': 'all',
        'decision': 'allow',
        'pin': 'off',
      },
    });
    final listed = await admin.request('grants.list', {'host': 'demo-host'});
    grant = ((listed['grants']! as List).single as Map).cast();
  });

  Future<TomSecretsClient> client() async {
    final c = await TomSecretsClient.connect(
      clientName: 'demo-derive',
      environment: demo.clientEnvironment(),
    );
    addTearDown(c.close);
    return c;
  }

  Future<List<Map<String, Object?>>> audit() async {
    final records = await admin.request('audit.query', {
      'from': DateTime.now()
          .subtract(const Duration(hours: 1))
          .toIso8601String(),
      'to': DateTime.now().add(const Duration(days: 1)).toIso8601String(),
    });
    return [
      for (final r in records['records']! as List)
        (r as Map).cast<String, Object?>(),
    ];
  }

  test('AWS: only the derived credential, with its expiry, never the '
      'source; on production whatever the entry says', () async {
    final c = await client();
    for (final field in [null, 'Password', 'UserName']) {
      final v = await c.get('team/Cloud/Aws', field: field);
      expect(v.derived, 'aws', reason: '$field');
      final json = jsonDecode(v.text) as Map<String, Object?>;
      expect(json['Version'], 1);
      expect(json['AccessKeyId'], 'ASIADEMO1');
      expect(json['SessionToken'], 'demo-session-token-1');
      expect(v.text, isNot(contains('demo-long-lived-secret')));
      expect(v.expires, isNotNull);
      expect(
        v.expires!.difference(DateTime.now()).inMinutes,
        inInclusiveRange(55, 60),
      );
      expect(DateTime.parse(json['Expiration']! as String), v.expires);
    }
    expect(endpoints.sts, 1, reason: 'cached for this program');
    expect(endpoints.sessionNames.single, startsWith('tsm-demo-host-'));
    // getMany and getFile alike.
    final many = await c.getMany(const [
      TomSecretRequest('team/Cloud/AwsStrict'),
      TomSecretRequest('team/Api/Token'),
    ]);
    expect(many[0].value!.derived, 'aws');
    expect(many[1].value!.derived, isNull);
    expect(many[1].value!.text, 'demo-api-token');
    final file = await c.getFile('team/Cloud/AwsStrict');
    expect(file.name, 'aws-credentials.json');
    expect(utf8.decode(file.bytes), contains('ASIADEMO'));
    expect(utf8.decode(file.bytes), isNot(contains('demo-long-lived')));

    // The audit names each derivation, never a value.
    await service.audit!.flush();
    final derived = [
      for (final r in await audit())
        if (r['derived'] != null) r,
    ];
    expect(derived, isNotEmpty);
    expect(derived.first['outcome'], 'derived');
    expect((derived.first['derived']! as Map)['kind'], 'aws');
    expect([
      for (final r in derived) (r['derived']! as Map)['cached'],
    ], contains(true));
    expect(jsonEncode(await audit()), isNot(contains('ASIADEMO')));
    expect(jsonEncode(await audit()), isNot(contains('demo-long-lived')));
  });

  test('the cache: reused, made again 5 minutes before the expiry, '
      'forgotten at the lock', () async {
    final c = await client();
    final first = await c.get('team/Cloud/AwsStrict');
    offset = const Duration(minutes: 54);
    expect((await c.get('team/Cloud/AwsStrict')).text, first.text);
    expect(endpoints.sts, 1);
    offset = const Duration(minutes: 55, seconds: 1);
    final renewed = await c.get('team/Cloud/AwsStrict');
    expect(renewed.text, isNot(first.text));
    expect(endpoints.sts, 2);
    await admin.request('lock');
    await admin.unlock(primaryPassword);
    await c.get('team/Cloud/AwsStrict');
    expect(endpoints.sts, 3, reason: 'the lock forgot it');
  });

  test('GitHub App: the token, and a login\'s password derived from the '
      'source it names in its own vault', () async {
    final c = await client();
    final token = await c.get('team/Cloud/App');
    expect(token.derived, 'github');
    expect(token.text, 'ghs_demo_1');
    expect(token.expires, isNotNull);
    final login = await c.get('team/Cloud/GitHubLogin', field: 'Password');
    expect(login.derived, 'github');
    expect(login.text, 'ghs_demo_1', reason: 'the source\'s, cached');
    final user = await c.get('team/Cloud/GitHubLogin', field: 'UserName');
    expect(user.derived, isNull);
    expect(user.text, 'x-access-token');
    // A source in another vault is not followed.
    await expectLater(
      c.get('team/Cloud/ForeignLogin', field: 'Password'),
      _unavailable('derive'),
    );
    expect(endpoints.github, 1);

    // The app's test button: made now, its kind and expiry, never the
    // token; a source set up wrong says so.
    final tested = await admin.request('derive.test', {
      'store': 'team',
      'uuid': token.entry.uuid,
    });
    expect(tested['kind'], 'github');
    expect(tested['expires'], isA<String>());
    expect(tested.toString(), isNot(contains('ghs_demo')));
    expect(endpoints.github, 2, reason: 'not from the cache');
    final broken = (await c.get('team/Api/Token')).entry.uuid;
    await expectLater(
      admin.request('derive.test', {'store': 'team', 'uuid': broken}),
      throwsA(
        isA<TomSecretsAdminException>()
            .having((e) => e.kind, 'kind', 'unavailable')
            .having((e) => e.details['config'], 'config', true),
      ),
    );
  });

  test(
    'fails closed: an unreachable endpoint, a source set up wrong',
    () async {
      final c = await client();
      endpoints.down = true;
      await expectLater(c.get('team/Cloud/AwsStrict'), _unavailable('derive'));
      await expectLater(c.get('team/Cloud/App'), _unavailable('derive'));
      endpoints.down = false;
      await expectLater(c.get('team/Cloud/AwsBroken'), _unavailable('derive'));
      expect(endpoints.sts, 0, reason: 'the broken source asks nothing');
      expect((await c.get('team/Cloud/AwsStrict')).derived, 'aws');
      await service.audit!.flush();
      expect([
        for (final r in await audit()) r['outcome'],
      ], contains('unavailable:derive'));
    },
  );

  test('a development profile serves a development vault\'s source '
      'directly only when the entry allows it and a field is named', () async {
    await admin.requestSealed(
      'device.profile',
      fields: {'device': service.trust.device, 'profile': 'dev-workstation'},
      sealed: {'password': utf8.encode(primaryPassword)},
    );
    final c = await client();
    final direct = await c.get('team/Cloud/Aws', field: 'Password');
    expect(direct.derived, isNull);
    expect(direct.text, 'demo-long-lived-secret');
    // Without a named field: derived.
    expect((await c.get('team/Cloud/Aws')).derived, 'aws');
    // The entry does not allow it.
    expect(
      (await c.get('team/Cloud/AwsStrict', field: 'Password')).derived,
      'aws',
    );
    // A personal vault's source never.
    expect(
      (await c.get('primary/Cloud/Aws', field: 'Password')).derived,
      'aws',
    );
    // A setting turns the relaxation off.
    final device = (await admin.request('settings.get'))['device']! as Map;
    await admin.request('settings.set', {
      'device': {
        ...device,
        'security': {'serveDerivationSource': false},
      },
    });
    expect((await c.get('team/Cloud/Aws', field: 'Password')).derived, 'aws');
  });

  test('a revoked grant stops new derivations at once', () async {
    final c = await client();
    await c.get('team/Cloud/AwsStrict');
    await admin.request('grants.revoke', {
      'host': 'demo-host',
      'grantId': grant['id'],
    });
    // The app attached: the next read waits at its prompt (unanswered).
    await admin.request('subscribe');
    await expectLater(
      c.get('team/Cloud/AwsStrict', timeout: const Duration(seconds: 1)),
      throwsA(
        isA<TomSecretsClientException>().having(
          (e) => e.kind,
          'kind',
          TomSecretsErrorKind.timeout,
        ),
      ),
    );
    expect(endpoints.sts, 1);
  });
}
