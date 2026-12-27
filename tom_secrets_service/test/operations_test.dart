// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Operations (protocol.md 6.32): `/health`, `/ready`,
/// `/v1/version` and `/metrics` on the operations listener
/// (`TSM_METRICS_LISTEN`), and the first three on the gateway's HTTPS
/// listener; `/ready` by `status.notReady`: locked, server mode's key file
/// not current, no route for a waiting request, draining. The metrics
/// never name a secret, a reference or a program. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:http2/transport.dart';
import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

/// `GET` [path] on the plain HTTP listener at [port]: its status, content
/// type and body.
Future<(int, String, String)> _get(int port, String path, {String? method}) =>
    _request(Uri.parse('http://127.0.0.1:$port$path'), method ?? 'GET');

Future<(int, String, String)> _request(Uri uri, String method) async {
  final client = HttpClient()
    ..badCertificateCallback = (cert, host, port) => true;
  try {
    final request = await client.openUrl(method, uri);
    final response = await request.close();
    final body = await utf8.decodeStream(response);
    return (
      response.statusCode,
      response.headers.contentType?.mimeType ?? '',
      body,
    );
  } finally {
    client.close(force: true);
  }
}

/// `GET` [path] over HTTP/2 on the TLS listener at [port].
Future<(int, String)> _getH2(int port, String path) async {
  final socket = await SecureSocket.connect(
    '127.0.0.1',
    port,
    supportedProtocols: const ['h2'],
    onBadCertificate: (_) => true,
  );
  expect(socket.selectedProtocol, 'h2');
  final connection = ClientTransportConnection.viaSocket(socket);
  try {
    final stream = connection.makeRequest([
      Header.ascii(':method', 'GET'),
      Header.ascii(':scheme', 'https'),
      Header.ascii(':path', path),
      Header.ascii(':authority', '127.0.0.1'),
    ], endStream: true);
    var status = 0;
    final body = BytesBuilder();
    await for (final m in stream.incomingMessages) {
      if (m is HeadersStreamMessage) {
        for (final h in m.headers) {
          if (ascii.decode(h.name) == ':status') {
            status = int.parse(ascii.decode(h.value));
          }
        }
      } else if (m is DataStreamMessage) {
        body.add(m.bytes);
      }
    }
    return (status, utf8.decode(body.takeBytes()));
  } finally {
    await connection.finish();
  }
}

Map<String, Object?> _json(String body) =>
    (jsonDecode(body) as Map).cast<String, Object?>();

Future<TomSecretsApproverKey> _approverKey(int seed) {
  final r = Random(seed);
  List<int> bytes() => [for (var i = 0; i < 32; i++) r.nextInt(256)];
  return TomSecretsApproverKey.fromSeeds(bytes(), bytes());
}

/// One sample line of the Prometheus text: its name, labels and value.
typedef _Sample = ({String name, Map<String, String> labels, double value});

/// The samples of [text] (exposition format 0.0.4), every comment line
/// checked to be `# HELP` or `# TYPE`.
List<_Sample> _parsePrometheus(String text) {
  final samples = <_Sample>[];
  final line = RegExp(
    r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.*)\})? ([-+0-9.eEInfNa]+)$',
  );
  final label = RegExp(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"');
  for (final l in const LineSplitter().convert(text)) {
    if (l.isEmpty) continue;
    if (l.startsWith('#')) {
      expect(l, matches(RegExp(r'^# (HELP|TYPE) ')));
      continue;
    }
    final m = line.firstMatch(l);
    expect(m, isNotNull, reason: 'not a sample line: $l');
    samples.add((
      name: m!.group(1)!,
      labels: {
        for (final x in label.allMatches(m.group(2) ?? ''))
          x.group(1)!: x.group(2)!,
      },
      value: double.parse(m.group(3)!),
    ));
  }
  return samples;
}

void main() {
  final loopback = (address: InternetAddress.loopbackIPv4, port: 0);

  group('the operations listener of a desktop service', () {
    late Demo demo;
    late TomSecretsService service;
    late int port;

    setUp(() async {
      demo = await Demo.create();
      service = await demo.start(metricsListen: loopback);
      port = service.operationsServer!.port;
    });

    test('loopback by default; /health alive, /ready locked, /v1/version '
        'the versions; nothing else', () async {
      expect(service.operationsServer!.address, InternetAddress.loopbackIPv4);
      var (status, type, body) = await _get(port, '/health');
      expect(
        (status, type, body),
        (200, 'application/json', jsonEncode({'status': 'alive'})),
      );
      (status, type, body) = await _get(port, '/ready');
      expect(
        (status, body),
        (503, jsonEncode({'status': 'not_ready', 'reason': 'locked'})),
      );
      (status, type, body) = await _get(port, '/v1/version');
      expect(status, 200);
      expect(_json(body)['versions'], service.versionsReport);
      expect((await _get(port, '/nothing')).$1, 404);
      expect((await _get(port, '/health', method: 'POST')).$1, 405);
      // HEAD answers the status without a body.
      final head = await _get(port, '/ready', method: 'HEAD');
      expect((head.$1, head.$3), (503, ''));
    });

    test('unlocked: /ready ready; the status report names no notReady; '
        'tsm\'s rule and /ready agree', () async {
      final admin = await TomSecretsAdminClient.connect(
        demo.runtime(),
        demo.adminKey,
      );
      addTearDown(admin.close);
      expect((await admin.request('status'))['notReady'], 'locked');
      await admin.unlock(primaryPassword);
      final (status, _, body) = await _get(port, '/ready');
      expect((status, body), (200, jsonEncode({'status': 'ready'})));
      expect((await admin.request('status')).containsKey('notReady'), isFalse);
    });

    test('draining: the listener stays open and answers not ready until the '
        'service stops', () async {
      final admin = await TomSecretsAdminClient.connect(
        demo.runtime(),
        demo.adminKey,
      );
      addTearDown(admin.close);
      await admin.request('subscribe');
      final needed = admin.events.firstWhere((e) => e['op'] == 'unlock_needed');
      final client = await TomSecretsClient.connect(
        environment: demo.clientEnvironment(),
      );
      addTearDown(client.close);
      // An open request keeps the drain going.
      final answer = client.get('primary/Db/Main');
      await needed;
      final drained = service.drain(within: const Duration(seconds: 8));
      await Future<void>.delayed(const Duration(milliseconds: 200));
      final (status, _, body) = await _get(port, '/ready');
      expect(
        (status, body),
        (503, jsonEncode({'status': 'not_ready', 'reason': 'draining'})),
      );
      expect((await _get(port, '/health')).$1, 200);
      await admin.unlock(primaryPassword);
      expect((await answer).text, 'demo-db-pw');
      await drained;
      // Closed: nothing answers there any more. Refused, or reset where
      // another process on the machine took the freed port meanwhile.
      await expectLater(
        _get(port, '/health'),
        throwsA(anyOf(isA<SocketException>(), isA<HttpException>())),
      );
    });

    test('/metrics: requests by op and outcome, approvals, unlocked, the '
        'build; no reference, value or program anywhere', () async {
      final admin = await TomSecretsAdminClient.connect(
        demo.runtime(),
        demo.adminKey,
      );
      addTearDown(admin.close);
      await admin.unlock(primaryPassword);
      final client = await TomSecretsClient.connect(
        environment: demo.clientEnvironment(),
      );
      addTearDown(client.close);
      expect((await client.get('primary/Db/Main')).text, 'demo-db-pw');
      expect((await client.get('primary/Db/Main')).text, 'demo-db-pw');
      await expectLater(
        client.get('primary/No/Such'),
        throwsA(isA<TomSecretsClientException>()),
      );
      final (status, type, text) = await _get(port, '/metrics');
      expect((status, type), (200, 'text/plain'));
      final samples = _parsePrometheus(text);
      double value(String name, [Map<String, String> labels = const {}]) =>
          samples
              .where(
                (s) =>
                    s.name == name &&
                    labels.entries.every((e) => s.labels[e.key] == e.value),
              )
              .fold(0.0, (a, s) => a + s.value);
      expect(
        value('tsm_service_requests_total', {'op': 'get', 'outcome': 'ok'}),
        2,
      );
      expect(
        value('tsm_service_requests_total', {
          'op': 'get',
          'outcome': 'not_found',
        }),
        1,
      );
      expect(value('tsm_service_unlocked'), 1);
      expect(
        samples.singleWhere((s) => s.name == 'tsm_service_build_info').labels,
        {'version': tomSecretsServiceVersion, 'protocol': '1'},
      );
      // A desktop has no key file.
      expect(samples.where((s) => s.name.contains('key_file')), isEmpty);
      // Never a reference, a value, an entry or this program.
      for (final secret in [
        'Db/Main',
        'primary/',
        'No/Such',
        'demo-db-pw',
        Platform.resolvedExecutable,
        'dart',
      ]) {
        expect(text, isNot(contains(secret)), reason: secret);
      }
      await admin.request('lock');
      expect(
        _parsePrometheus(
          (await _get(port, '/metrics')).$3,
        ).singleWhere((s) => s.name == 'tsm_service_unlocked').value,
        0,
      );
    });

    test(
      'the access decisions are counted by outcome and what decided',
      () async {
        // The service's own approvals: a grant refuses this process the
        // primary at once, and allows the team vault.
        final transport = Platform.isWindows
            ? TomSecretsTransport.tcp
            : TomSecretsTransport.unix;
        final demo2 = await Demo.create();
        final s2 = await demo2.start(
          transport: transport,
          policy: null,
          metricsListen: loopback,
        );
        final admin = await TomSecretsAdminClient.connect(
          demo2.runtime(transport),
          demo2.adminKey,
        );
        addTearDown(admin.close);
        await admin.unlock(primaryPassword);
        final self = tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!);
        final subject = self.kind == 'script'
            ? 'script ${self.interpreter} ${self.script}'
            : 'exe ${self.exe}';
        for (final (store, decision) in [
          ('primary', 'never'),
          ('team', 'allow'),
        ]) {
          await admin.request('grants.add', {
            'grant': {
              'host': 'demo-host',
              'subject': subject,
              'secret': 'store $store',
              'decision': decision,
              'pin': 'off',
            },
          });
        }
        final client = await TomSecretsClient.connect(
          clientName: 'demo-client',
          environment: demo2.clientEnvironment(),
        );
        addTearDown(client.close);
        await expectLater(
          client.get('primary/Db/Main'),
          throwsA(
            isA<TomSecretsClientException>().having(
              (e) => e.kind,
              'kind',
              TomSecretsErrorKind.denied,
            ),
          ),
        );
        expect((await client.get('team/Api/Token')).text, 'demo-api-token');
        final samples = _parsePrometheus(
          (await _get(s2.operationsServer!.port, '/metrics')).$3,
        );
        final approvals = {
          for (final s in samples)
            if (s.name == 'tsm_service_approvals_total')
              '${s.labels['outcome']}|${s.labels['reason']}|${s.labels['by']}':
                  s.value,
        };
        expect(approvals, {'denied|never|grant': 1, 'allowed||grant': 1});
        final requests = {
          for (final s in samples)
            if (s.name == 'tsm_service_requests_total')
              '${s.labels['op']}|${s.labels['outcome']}': s.value,
        };
        expect(requests, {'get|denied': 1, 'get|ok': 1});
      },
    );
  });

  test('without TSM_METRICS_LISTEN no listener; the address is parsed as '
      'host:port, a bare port on loopback', () async {
    final demo = await Demo.create();
    final service = await demo.start();
    expect(service.operationsServer, isNull);
    expect(tomSecretsMetricsListen({}), isNull);
    expect(tomSecretsMetricsListen({'TSM_METRICS_LISTEN': ''}), isNull);
    expect(tomSecretsMetricsListen({'TSM_METRICS_LISTEN': '9464'}), (
      address: InternetAddress.loopbackIPv4,
      port: 9464,
    ));
    expect(tomSecretsMetricsListen({'TSM_METRICS_LISTEN': ':9464'}), (
      address: InternetAddress.loopbackIPv4,
      port: 9464,
    ));
    expect(tomSecretsMetricsListen({'TSM_METRICS_LISTEN': '0.0.0.0:9464'}), (
      address: InternetAddress.anyIPv4,
      port: 9464,
    ));
    expect(tomSecretsMetricsListen({'TSM_METRICS_LISTEN': '[::1]:9464'}), (
      address: InternetAddress.loopbackIPv6,
      port: 9464,
    ));
    expect(
      () => tomSecretsMetricsListen({'TSM_METRICS_LISTEN': 'here:port'}),
      throwsFormatException,
    );
    expect(
      () => tomSecretsMetricsListen({'TSM_METRICS_LISTEN': 'nowhere:9464'}),
      throwsFormatException,
    );
  });

  group('server mode', () {
    late Demo demo;
    late TomSecretsApproverKey mbpKey;
    late TomSecretsSlotKeyPair mbpSlot;

    setUpAll(() async {
      mbpKey = await _approverKey(7);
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

    Future<void> writeKeyFile(
      TomSecretsService service,
      TomSecretsAdminClient a, {
      bool readOnly = false,
    }) async {
      service.trust.approvers.add(
        TomSecretsRecordedApprover(
          device: 'mbp',
          approverKey: mbpKey.publicKey,
          linkKey: null,
          tokenKey: Uint8List(32)..[0] = 5,
        ),
      );
      await service.writeTrust();
      final slot = TomSecretsSlotPublicKey.fromBase64(
        (await a.request('status'))['slotKey']! as String,
      );
      final content =
          TomSecretsHostKeys(
                host: 'demo-host',
                approvers: [
                  TomSecretsHostApprover(
                    'mbp',
                    approverKey: mbpKey.publicKey,
                    slotKey: mbpSlot.publicKey,
                  ),
                ],
              )
              .withVault(
                TomSecretsVaultKeys(
                  name: 'team',
                  locator: 'file:${demo.teamPath}',
                  password: teamPassword,
                ),
              )
              .withServer(
                readOnly
                    ? const TomSecretsHostKeysServer(readOnly: true)
                    : null,
              );
      final sealed = await tomSecretsSealHostKeys(
        content,
        writer: 'mbp',
        signer: mbpKey,
        serverSlot: slot,
        written: DateTime.now().toUtc(),
      );
      File(keyFilePath())
        ..parent.createSync(recursive: true)
        ..writeAsBytesSync(sealed.file);
      await a.request('reload');
    }

    test('unlocked with the key file not current: not ready; current: '
        'ready, its age in the metrics', () async {
      final service = await demo.start(policy: null, metricsListen: loopback);
      final port = service.operationsServer!.port;
      final a = await TomSecretsAdminClient.connect(
        demo.runtime(),
        demo.adminKey,
      );
      addTearDown(a.close);
      await a.request('unlock');
      var (status, _, body) = await _get(port, '/ready');
      expect(
        (status, body),
        (
          503,
          jsonEncode({'status': 'not_ready', 'reason': 'key_file:unavailable'}),
        ),
      );
      expect((await a.request('status'))['notReady'], 'key_file:unavailable');
      var samples = _parsePrometheus((await _get(port, '/metrics')).$3);
      expect(
        samples.where((s) => s.name == 'tsm_service_key_file_age_seconds'),
        isEmpty,
      );

      await writeKeyFile(service, a);
      (status, _, body) = await _get(port, '/ready');
      expect((status, body), (200, jsonEncode({'status': 'ready'})));
      samples = _parsePrometheus((await _get(port, '/metrics')).$3);
      final age = samples
          .singleWhere((s) => s.name == 'tsm_service_key_file_age_seconds')
          .value;
      expect(age, inInclusiveRange(0, 60));
    });

    test('a read-only server without a route for a waiting request is not '
        'ready (no_route)', () async {
      final service = await demo.start(policy: null, metricsListen: loopback);
      final a = await TomSecretsAdminClient.connect(
        demo.runtime(),
        demo.adminKey,
      );
      addTearDown(a.close);
      await a.request('unlock');
      await writeKeyFile(service, a, readOnly: true);
      final status = await a.request('status');
      expect((status['control']! as Map)['routes'], ['no_route']);
      expect(status['notReady'], 'no_route');
      final (code, _, body) = await _get(
        service.operationsServer!.port,
        '/ready',
      );
      expect(
        (code, body),
        (503, jsonEncode({'status': 'not_ready', 'reason': 'no_route'})),
      );
    });
  });

  test('the gateway\'s HTTPS listener answers /health, /ready and '
      '/v1/version over HTTP/1.1 and HTTP/2, never /metrics', () async {
    final demo = await Demo.create();
    final service = await demo.start(
      gateway: TomSecretsGatewayConfig(
        address: InternetAddress.loopbackIPv4,
        port: 0,
        rules: const [],
      ),
    );
    final port = service.gatewayServer!.port;
    Uri at(String path) => Uri.parse('https://127.0.0.1:$port$path');
    var (status, _, body) = await _request(at('/health'), 'GET');
    expect((status, body), (200, jsonEncode({'status': 'alive'})));
    (status, _, body) = await _request(at('/ready'), 'GET');
    expect((status, _json(body)['reason']), (503, 'locked'));
    (status, _, body) = await _request(at('/v1/version'), 'GET');
    expect(_json(body)['versions'], service.versionsReport);
    expect((await _request(at('/metrics'), 'GET')).$1, 405);
    // HTTP/2 too.
    final (h2Status, h2Body) = await _getH2(port, '/ready');
    expect((h2Status, _json(h2Body)['reason']), (503, 'locked'));

    final admin = await TomSecretsAdminClient.connect(
      demo.runtime(),
      demo.adminKey,
    );
    addTearDown(admin.close);
    await admin.unlock(primaryPassword);
    expect((await _getH2(port, '/ready')).$1, 200);
    expect((await _request(at('/ready'), 'GET')).$1, 200);
  });
}
