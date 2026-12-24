// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** L-B, the network gateway (protocol.md 6.30), end to end: `mbp`
/// approves the group `web-api`; a member in server mode (enrolled by a pod
/// token, E4) runs the gateway on loopback (`TSM_GATEWAY_LISTEN`), its trust
/// rules a demo cluster's issuer and an AWS account; a function (the
/// protocol spoken here as `tom_secrets_provider`'s gateway client speaks it:
/// `_Function`, the session checked with `tomSecretsCheckGatewaySession`)
/// proves its identity against fake providers (the demo cluster's key set,
/// a fake STS):
///
/// - a function whose subject a grant names gets the value over HTTPS; one
///   no grant names is refused (`approval_needed`); the approvers' member
///   statement checks;
/// - an identity no trust rule takes is refused, a replayed AWS proof too;
///   ten failed proofs block the address;
/// - an AWS role gets its value under `gateway aws:<account>:<role>`;
/// - HTTP/2 is served beside HTTP/1.1;
/// - sessions and values are audited, never a value.
///
/// Demo data, fake providers.
@TestOn('vm')
@Timeout(Duration(minutes: 4))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:http2/transport.dart';
import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'server_read_only_test.dart' show MemoryMailbox;
import 'support/setup.dart';
import 'support/workload_fakes.dart';

const _relay = 'tsm:https://relay.example';
const _group = 'web-api';

/// A gateway call refused.
final class _Refused implements Exception {
  _Refused(this.kind, this.reason);
  final String kind;
  final String? reason;
  @override
  String toString() => '_Refused($kind, $reason)';
}

/// A function: the session opened with [proof] and checked against
/// [approvers] (the member statement, the member's signature, the TLS
/// certificate), then `get` with the session's token.
final class _Function {
  _Function(this.port, this.approvers, this.proof);

  final int port;
  final List<TomSecretsApproverPublicKey> approvers;
  final Future<Map<String, Object?>> Function(String binding) proof;
  final HttpClient _http = HttpClient()
    ..badCertificateCallback = (cert, host, port) => true;
  TomSecretsGatewaySession? session;

  Future<(Map<String, Object?>, String)> _post(
    String path,
    Map<String, Object?> body, {
    String? token,
  }) async {
    final request = await _http.postUrl(
      Uri.parse('https://127.0.0.1:$port$path'),
    );
    if (token != null) request.headers.set('authorization', 'Tsm $token');
    request.add(utf8.encode(jsonEncode(body)));
    final response = await request.close();
    final der = response.certificate!.der;
    final text = await utf8.decodeStream(response);
    return (
      (jsonDecode(text) as Map).cast<String, Object?>(),
      crypto.sha256.convert(der).toString(),
    );
  }

  Future<TomSecretsGatewaySession> openSession() async {
    final nonce = List<int>.generate(
      32,
      (i) => (i * 37 + DateTime.now().microsecond) & 0xff,
    );
    final p = await proof(tomSecretsGatewayBinding(_group, nonce));
    final (answer, tls) = await _post('/v1/session', {
      'op': 'gateway.auth',
      'proof': p,
      'nonce': base64.encode(nonce),
    });
    if (answer['op'] == 'error') {
      throw _Refused(
        '${answer['kind']}',
        (answer['details'] as Map?)?['reason'] as String?,
      );
    }
    return session = await tomSecretsCheckGatewaySession(
      answer,
      nonce: nonce,
      group: _group,
      approvers: approvers,
      tls: tls,
      fingerprint: tomSecretsIdentityFingerprint,
      verifyIdentity: (key, message, signature, context) =>
          const TomSecretsPqcIdentityCrypto().verify(
            publicKey: key,
            message: message,
            signature: signature,
            context: context,
          ),
    );
  }

  Future<String> get(String ref) async {
    final s = session ?? await openSession();
    final (answer, _) = await _post('/v1/client', {
      'op': 'get',
      'ref': ref,
      'wait': false,
    }, token: s.token);
    if (answer['op'] != 'value') {
      throw _Refused(
        '${answer['kind']}',
        (answer['details'] as Map?)?['reason'] as String?,
      );
    }
    return answer['value']! as String;
  }

  void close() => _http.close(force: true);
}

void main() {
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;
  final signer = DemoTokenSigner();
  final providers = DemoIdentityProviders(signer);
  late TomSecretsService mbp;
  late TomSecretsAdminClient adminA;
  late TomSecretsService member;
  late TomSecretsAdminClient adminM;
  late MemoryMailbox mailbox;
  late Demo demoA;

  Future<void> until(
    FutureOr<bool> Function() done,
    String what, {
    Duration within = const Duration(seconds: 20),
  }) async {
    final end = DateTime.now().add(within);
    while (DateTime.now().isBefore(end)) {
      if (await done()) return;
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
    fail('not within $within: $what');
  }

  setUp(() async {
    mailbox = MemoryMailbox();
    demoA = await Demo.create();
    mbp = await demoA.start(
      transport: transport,
      host: 'mbp',
      keychain: TomInMemorySecretStore(),
      linkRelayFor: mailbox.client,
      waitingRefresh: const Duration(milliseconds: 300),
      workloadClient: providers.client,
    );
    adminA = await TomSecretsAdminClient.connect(
      demoA.runtime(transport),
      demoA.adminKey,
    );
    addTearDown(adminA.close);
    await adminA.unlock(primaryPassword);
    await adminA.request('relay.token.set', {
      'relay': _relay,
      'token': mailbox.token,
    });
    await adminA.request('group.create', {
      'group': _group,
      'vaults': ['team'],
      'relays': [_relay],
    });
    await adminA.request('group.policy.set', {
      'group': _group,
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
        'maxMembers': 4,
      },
    });
    final bundle = TomSecretsEnrollmentBundle.fromJson(
      ((await adminA.request('group.bundle', {'group': _group}))['bundle']!
              as Map)
          .cast<String, Object?>(),
    );

    // The member: server mode, the gateway on loopback.
    final dir = Directory.systemTemp.createTempSync('tsm_gateway_trust');
    addTearDown(() => dir.deleteSync(recursive: true));
    final demo = await Demo.create();
    demo.bootstrap = TomSecretsBootstrap(
      hostKeys: 'file:${demoA.dir}/${tomSecretsGroupKeysPath(_group)}',
      dataDirectory: '${demo.dir}/data',
    );
    member = await demo.start(
      transport: transport,
      host: 'gw-1',
      // The real approvals: the grants of the group key file decide.
      policy: null,
      linkRelayFor: mailbox.client,
      workloadClient: providers.client,
      gateway: TomSecretsGatewayConfig(
        address: InternetAddress.loopbackIPv4,
        port: 0,
        rules: [
          {
            'platform': 'kubernetes',
            'match': {'issuer': demoClusterIssuer, 'namespace': 'fn'},
            'jwks': signer.keySet,
          },
          {
            'platform': 'aws',
            'match': {
              'account': '123456789012',
              'role': 'arn:aws:iam::123456789012:role/webapi',
            },
            'proofs': ['aws-sts'],
          },
        ],
        clusters: {demoClusterIssuer: 'demo'},
      ),
    );
    adminM = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(adminM.close);
    await adminM.request('unlock');
    member.trust.approvers.add(
      TomSecretsRecordedApprover(
        device: 'mbp',
        approverKey: (await mbp.trust.approverKey()).publicKey,
        linkKey: (await mbp.trust.linkKey()).publicKey,
        tokenKey: Uint8List(32),
      ),
    );
    await member.writeTrust();
    File('${demo.dir}/data/enrollment.json').writeAsStringSync('{}');
    final slot = await member.trust.slotKey();
    final request = await TomSecretsEnrollRequest.make(
      group: _group,
      device: 'gw-1',
      identity: member.identityKey,
      approver: await member.trust.approverKey(),
      slotKey: slot.publicKey,
      platform: 'linux',
      versions: const {'service': 'test', 'protocol': 1, 'state': 1},
      created: DateTime.now().toUtc(),
      platformProof: (_) async => {
        'kind': 'kubernetes',
        'jwt': signer.kubernetesToken(now: DateTime.now().toUtc(), pod: 'gw-1'),
      },
    );
    slot.dispose();
    await tomSecretsSendEnrollment(
      request,
      bundle,
      relayFor: (relay, t) => mailbox.client(relay, t),
      now: DateTime.now().toUtc(),
    );
    await until(() async {
      await adminA.request('group.enrollments', {'group': _group});
      return ((await adminM.request('status'))['hostKeys']! as Map)['state'] ==
          'current';
    }, 'the member admitted and serving');
  });

  Future<void> grant(String subject, String secret) async {
    await adminA.request('grants.add', {
      'grant': {
        'host': 'group:$_group',
        'subject': subject,
        'secret': secret,
        'decision': 'allow',
      },
    });
    await adminM.request('reload');
  }

  Future<List<TomSecretsApproverPublicKey>> approvers() async => [
    (await mbp.trust.approverKey()).publicKey,
  ];

  Future<_Function> function(
    Future<Map<String, Object?>> Function(String binding) proof,
  ) async {
    final client = _Function(member.gatewayPort!, await approvers(), proof);
    addTearDown(client.close);
    return client;
  }

  Future<Map<String, Object?>> Function(String) pod({
    String namespace = 'fn',
    String account = 'fn',
  }) =>
      (_) async => {
        'kind': 'kubernetes',
        'jwt': signer.kubernetesToken(
          now: DateTime.now().toUtc(),
          namespace: namespace,
          account: account,
          pod: 'fn-${DateTime.now().microsecondsSinceEpoch}',
        ),
      };

  test('a granted function gets its value over HTTPS; an ungranted '
      'reference is refused; an identity no rule takes is refused; audited, '
      'never a value', () async {
    await grant('gateway k8s:demo/fn/fn', 'team/Api/Token');
    final fn = await function(pod());
    expect(await fn.get('team/Api/Token'), 'demo-api-token');
    expect(fn.session!.subject, 'k8s:demo/fn/fn');
    expect(fn.session!.member, 'gw-1');
    // Another function the trust rules take but no grant names.
    final ungranted = await function(pod(account: 'batch'));
    await expectLater(
      ungranted.get('team/Api/Token'),
      throwsA(
        isA<_Refused>()
            .having((e) => e.kind, 'kind', 'denied')
            .having((e) => e.reason, 'reason', 'approval_needed'),
      ),
    );
    expect(ungranted.session!.subject, 'k8s:demo/fn/batch');
    // Another namespace: the trust rules take it not.
    final stranger = await function(pod(namespace: 'other'));
    await expectLater(
      stranger.get('team/Api/Token'),
      throwsA(
        isA<_Refused>()
            .having((e) => e.kind, 'kind', 'denied')
            .having((e) => e.reason, 'reason', 'identity'),
      ),
    );
    final records = await member.audit!.query(
      from: DateTime.now().subtract(const Duration(hours: 1)),
      to: DateTime.now().add(const Duration(hours: 1)),
    );
    expect(records.where((r) => r.outcome == 'gateway_session'), hasLength(2));
    expect(records.where((r) => r.outcome == 'denied:identity'), hasLength(1));
    final served = records.where(
      (r) =>
          r.identity['gateway'] == 'k8s:demo/fn/fn' && r.outcome == 'allowed',
    );
    expect(served, isNotEmpty);
    expect(
      jsonEncode([for (final r in records) r.toJson()]),
      isNot(contains('demo-api-token')),
    );
  });

  test(
    'an AWS role is served under gateway aws:<account>:<role>; a '
    'replayed proof is refused; ten failed proofs block the address',
    () async {
      await grant('gateway aws:123456789012:webapi', 'team/Api/Token');
      Map<String, Object?>? last;
      final fn = await function((binding) async {
        return last = await tomSecretsMakePlatformProof(
          'aws-sts',
          binding,
          environment: {
            'AWS_ACCESS_KEY_ID': 'AKIADEMOWEBAPI',
            'AWS_SECRET_ACCESS_KEY': 'demo-secret',
          },
        );
      });
      expect(await fn.get('team/Api/Token'), 'demo-api-token');
      expect(fn.session!.subject, 'aws:123456789012:webapi');
      // The same signed request again, for a new session: refused.
      final replay = await function((_) async => last!);
      await expectLater(
        replay.openSession(),
        throwsA(isA<_Refused>().having((e) => e.reason, 'reason', 'identity')),
      );
      // Nine more failures from this address: blocked.
      final bad = await function(pod(namespace: 'other'));
      for (var i = 0; i < 9; i++) {
        await expectLater(bad.openSession(), throwsA(isA<_Refused>()));
      }
      await expectLater(
        fn.openSession(),
        throwsA(
          isA<_Refused>()
              .having((e) => e.kind, 'kind', 'rate_limited')
              .having((e) => e.reason, 'reason', 'blocked'),
        ),
      );
    },
  );

  test('HTTP/2 is served beside HTTP/1.1', () async {
    final socket = await SecureSocket.connect(
      '127.0.0.1',
      member.gatewayPort!,
      onBadCertificate: (_) => true,
      supportedProtocols: const ['h2'],
    );
    expect(socket.selectedProtocol, 'h2');
    final connection = ClientTransportConnection.viaSocket(socket);
    addTearDown(connection.finish);
    final stream = connection.makeRequest([
      Header.ascii(':method', 'POST'),
      Header.ascii(':path', '/v1/session'),
      Header.ascii(':scheme', 'https'),
      Header.ascii(':authority', 'gateway'),
      Header.ascii('content-type', 'application/json'),
    ]);
    stream.sendData(utf8.encode('{"op":"gateway.auth"}'), endStream: true);
    String? status;
    final body = BytesBuilder();
    await for (final m in stream.incomingMessages) {
      if (m is HeadersStreamMessage) {
        for (final h in m.headers) {
          if (ascii.decode(h.name) == ':status') status = ascii.decode(h.value);
        }
      } else if (m is DataStreamMessage) {
        body.add(m.bytes);
      }
    }
    expect(status, '400');
    final answer = jsonDecode(utf8.decode(body.takeBytes())) as Map;
    expect(answer['kind'], 'malformed');
  });

  test('a gateway subject is a grant subject only in its forms', () {
    for (final ok in [
      'gateway aws:123456789012:webapi',
      'gateway gcp:acme-demo:fn@acme-demo.iam.gserviceaccount.com',
      'gateway azure:11111111-2222-3333-4444-555555555555:'
          '66666666-7777-8888-9999-000000000000',
      'gateway k8s:demo/fn/fn',
    ]) {
      expect(tomSecretsIsGatewaySubject(ok), isTrue, reason: ok);
    }
    for (final bad in [
      'gateway aws:12:webapi',
      'gateway k8s:Demo/fn/fn',
      'gateway gcp:x:y',
      'gatewayaws:123456789012:webapi',
    ]) {
      expect(tomSecretsIsGatewaySubject(bad), isFalse, reason: bad);
    }
  });
}
