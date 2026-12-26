// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** L-B, the network gateway (protocol.md 6.30): a group member in
/// server mode that serves functions over HTTPS inside a VPC.
///
/// - `POST /v1/session` takes `gateway.auth {proof, nonce}`: the platform
///   proof (6.27; AWS `aws-sts`, `gcp`, `azure`, `kubernetes`) is verified
///   with tom_core's verifiers against the gateway's trust rules
///   (`TSM_GATEWAY_TRUST`), its binding `tomSecretsGatewayBinding(group,
///   nonce)`; the identity is mapped to a subject and answered with
///   `gateway.session`: a token for 15 minutes, the member's identity key,
///   the approvers' member statement and the member's signature over the
///   nonce, the subject, the token and the TLS certificate's hash.
/// - `POST /v1/client` with `Authorization: Tsm <token>` carries one client
///   endpoint request (`get`, `getMany`), answered as the client endpoint
///   answers it: it runs over a client session inside the service whose
///   identity is the function's subject, so the grants
///   (`gateway <subject>`), approvals, profiles, rate limits and audit are
///   the client endpoint's.
/// - HTTPS on an address of its own, HTTP/2 and HTTP/1.1 (ALPN); off unless
///   `TSM_GATEWAY_LISTEN` is set.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:http2/transport.dart';
import 'package:tom_core_cloud_credentials/tom_core_cloud_credentials.dart'
    show TomWorkloadReplayGuard;
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'operations.dart';

/// The paths of the gateway.
abstract final class TomSecretsGatewayPaths {
  /// Opens a session.
  static const String session = '/v1/session';

  /// One client-endpoint request.
  static const String client = '/v1/client';
}

/// Whether [subject] is a grant subject naming a gateway function:
/// `gateway aws:<account>:<role>`, `gateway gcp:<project>:<email>`,
/// `gateway azure:<tenant>:<objectId>`,
/// `gateway k8s:<cluster>/<namespace>/<sa>`.
bool tomSecretsIsGatewaySubject(String subject) => RegExp(
  r'^gateway (aws:\d{12}:[\w+=,.@/-]+'
  r'|gcp:[a-z][-a-z0-9]{4,28}[a-z0-9]:[^\s@]+@[^\s@]+'
  r'|azure:[0-9a-f-]{36}:[0-9a-f-]{36}'
  r'|k8s:[a-z0-9]([-a-z0-9]*[a-z0-9])?/[a-z0-9]([-a-z0-9]*[a-z0-9])?/'
  r'[a-z0-9]([-.a-z0-9]*[a-z0-9])?)$',
).hasMatch(subject);

/// The subject a verified platform identity [admission] maps to (protocol.md
/// 6.30): `aws:<account>:<role>` (the role of an assumed-role ARN, else the
/// ARN's last part), `gcp:<project>:<email>`, `azure:<tenant>:<objectId>`,
/// `k8s:<cluster>/<namespace>/<sa>` ([clusters] names the cluster of the
/// token's issuer; default its host).
String tomSecretsGatewaySubject(
  TomSecretsPlatformAdmission admission, {
  Map<String, String> clusters = const {},
}) {
  final s = admission.shows;
  switch (TomSecretsPlatformProofKind.platformOf(admission.kind)) {
    case 'aws':
      final arn = s['role'] ?? s['arn'] ?? '';
      final parts = arn.split(':').last.split('/');
      final role = parts.first == 'assumed-role' && parts.length > 1
          ? parts[1]
          : parts.last;
      return 'aws:${s['account']}:$role';
    case 'gcp':
      return 'gcp:${s['project']}:${s['serviceAccount']}';
    case 'azure':
      return 'azure:${s['tenant']}:${s['principal']}';
    default:
      final issuer = s['issuer'] ?? '';
      final cluster =
          clusters[issuer] ?? Uri.tryParse(issuer)?.host ?? 'cluster';
      return 'k8s:$cluster/${s['namespace']}/${s['serviceAccount']}';
  }
}

/// The gateway's settings: [address] and [port] it listens on, the trust
/// [rules] a platform proof must match (the enrollment rules' form,
/// protocol.md 6.27: platform, the account, project, tenant or issuer and
/// namespace, a key set), the [clusters] by issuer, and the TLS
/// [certificate] and [privateKey] (PEM; none: a self-signed one made at the
/// start).
final class TomSecretsGatewayConfig {
  /// A configuration.
  const TomSecretsGatewayConfig({
    required this.address,
    required this.port,
    required this.rules,
    this.clusters = const {},
    this.certificate,
    this.privateKey,
  });

  /// The address it listens on.
  final InternetAddress address;

  /// The port (0: any; the bound one is the server's).
  final int port;

  /// The trust rules (JSON, as an enrollment policy's `rules`).
  final List<Map<String, Object?>> rules;

  /// A Kubernetes issuer's cluster name.
  final Map<String, String> clusters;

  /// The certificate chain (PEM).
  final String? certificate;

  /// Its private key (PEM).
  final String? privateKey;

  /// From [environment]: `TSM_GATEWAY_LISTEN` (`host:port`; unset: no
  /// gateway), `TSM_GATEWAY_TRUST` (a JSON file `{rules, clusters?}`,
  /// required), `TSM_GATEWAY_CERT` and `TSM_GATEWAY_KEY` (PEM files, both or
  /// neither). Throws [FormatException] for a setting it cannot read.
  static TomSecretsGatewayConfig? fromEnvironment(
    Map<String, String> environment,
  ) {
    final listen = environment['TSM_GATEWAY_LISTEN'];
    if (listen == null || listen.isEmpty) return null;
    final colon = listen.lastIndexOf(':');
    final port = int.tryParse(listen.substring(colon + 1));
    final host = colon < 0 ? '' : listen.substring(0, colon);
    final address = InternetAddress.tryParse(
      host.startsWith('[') ? host.substring(1, host.length - 1) : host,
    );
    if (colon < 0 ||
        port == null ||
        port < 0 ||
        port > 65535 ||
        address == null) {
      throw FormatException('TSM_GATEWAY_LISTEN is host:port: $listen');
    }
    final trustPath = environment['TSM_GATEWAY_TRUST'];
    if (trustPath == null || trustPath.isEmpty) {
      throw const FormatException(
        'TSM_GATEWAY_TRUST names the trust rules the gateway checks '
        'platform proofs against',
      );
    }
    final trust = jsonDecode(File(trustPath).readAsStringSync());
    if (trust is! Map || trust['rules'] is! List) {
      throw FormatException('$trustPath is not {rules, clusters?}');
    }
    final cert = environment['TSM_GATEWAY_CERT'];
    final key = environment['TSM_GATEWAY_KEY'];
    if ((cert == null) != (key == null)) {
      throw const FormatException(
        'TSM_GATEWAY_CERT and TSM_GATEWAY_KEY go together',
      );
    }
    return TomSecretsGatewayConfig(
      address: address,
      port: port,
      rules: [
        for (final r in trust['rules'] as List)
          (r as Map).cast<String, Object?>(),
      ],
      clusters: {
        for (final e in ((trust['clusters'] as Map?) ?? const {}).entries)
          '${e.key}': '${e.value}',
      },
      certificate: cert == null ? null : File(cert).readAsStringSync(),
      privateKey: key == null ? null : File(key).readAsStringSync(),
    );
  }
}

/// A refusal of the gateway: an HTTP [status] and the protocol's error
/// [kind] with its [reason].
final class TomSecretsGatewayRefusal implements Exception {
  /// A refusal.
  const TomSecretsGatewayRefusal(
    this.status,
    this.kind,
    this.message, {
    this.reason,
    this.retryAfter,
  });

  /// The HTTP status.
  final int status;

  /// The error kind (`denied`, `unavailable`, `malformed`, `rate_limited`).
  final String kind;

  /// What is wrong.
  final String message;

  /// The reason.
  final String? reason;

  /// For `rate_limited`: when to try again.
  final Duration? retryAfter;

  /// The answer.
  Map<String, Object?> toJson() => {
    'op': 'error',
    'kind': kind,
    'message': message,
    'details': {'reason': ?reason, 'retryAfterMs': ?retryAfter?.inMilliseconds},
  };
}

/// What the gateway needs of the service.
abstract interface class TomSecretsGatewayHost {
  /// The group this member serves, or null (not a member in server mode,
  /// locked).
  String? get group;

  /// The approvers' member statement of [group], or null.
  Map<String, Object?>? get memberStatement;

  /// The member's public identity key.
  Uint8List get identityPublicKey;

  /// Signs [message] with the member's identity key under [context].
  Future<Uint8List> signIdentity(Uint8List message, Uint8List context);

  /// Runs one client-endpoint [request] as the function [subject]; answers
  /// the client endpoint's answer (`value`, `values` or `error`).
  Future<Map<String, Object?>> clientRequest(
    String subject,
    Map<String, Object?> request,
  );

  /// Records a session's outcome in the audit (never a value).
  void auditSession(String subject, String outcome, {String? address});

  /// Logs.
  void log(String event, Map<String, Object?> fields);
}

/// A session: its [subject] and when it ends.
typedef TomSecretsGatewaySessionRecord = ({String subject, DateTime expires});

/// The gateway's logic, apart from HTTP: sessions, proofs, limits.
final class TomSecretsGateway {
  /// The gateway of [host] with [config]; [proofs] verifies platform proofs
  /// (its replay guard is the gateway's: an AWS request and a GCP token,
  /// bound to the session's nonce, are taken once; an Azure or Kubernetes
  /// token, which the platform hands out again for a while, may open
  /// several sessions); [clock] reads the time.
  TomSecretsGateway({
    required this.host,
    required this.config,
    TomSecretsPlatformProofs? proofs,
    DateTime Function()? clock,
  }) : _clock = clock ?? (() => DateTime.now().toUtc()),
       _proofs =
           proofs ??
           TomSecretsPlatformProofs(
             clock: clock,
             replayGuard: TomSecretsGatewayReplayGuard(clock: clock),
           );

  /// The service.
  final TomSecretsGatewayHost host;

  /// The settings.
  final TomSecretsGatewayConfig config;

  final TomSecretsPlatformProofs _proofs;
  final DateTime Function() _clock;
  final Map<String, TomSecretsGatewaySessionRecord> _sessions = {};
  final Map<String, List<DateTime>> _failures = {};
  final Map<String, DateTime> _blocked = {};
  final Map<String, List<DateTime>> _opened = {};

  /// The SHA-256 (hex) of the TLS certificate served.
  String tls = '';

  /// Failed proofs per address and minute before the address is blocked.
  static const int failuresPerMinute = 10;

  /// How long a blocked address waits.
  static const Duration blockFor = Duration(hours: 1);

  /// Sessions per subject and minute.
  static const int sessionsPerMinute = 100;

  /// The open sessions (for a test).
  int get sessionCount => _sessions.length;

  List<DateTime> _window(Map<String, List<DateTime>> m, String key) {
    final now = _clock();
    return (m[key] ??= [])
      ..removeWhere((t) => now.difference(t) > const Duration(minutes: 1));
  }

  /// `POST /v1/session`: [body] a `gateway.auth`, from [address]. Throws
  /// [TomSecretsGatewayRefusal].
  Future<Map<String, Object?>> openSession(
    Map<String, Object?> body,
    String address,
  ) async {
    final now = _clock();
    if (_blocked[address] case final until? when until.isAfter(now)) {
      throw TomSecretsGatewayRefusal(
        429,
        'rate_limited',
        'too many failed proofs from this address',
        reason: 'blocked',
        retryAfter: until.difference(now),
      );
    }
    final group = host.group;
    final statement = host.memberStatement;
    if (group == null || statement == null) {
      throw const TomSecretsGatewayRefusal(
        503,
        'unavailable',
        'the gateway serves no group yet (unlocked, its key file read, '
            'with the approvers\' member statement)',
        reason: 'not_member',
      );
    }
    final proof = body['proof'];
    final nonceText = body['nonce'];
    if (body['op'] != 'gateway.auth' || proof is! Map || nonceText is! String) {
      throw const TomSecretsGatewayRefusal(
        400,
        'malformed',
        'not a gateway.auth',
        reason: 'gateway',
      );
    }
    final List<int> nonce;
    try {
      nonce = base64.decode(nonceText);
    } on FormatException {
      throw const TomSecretsGatewayRefusal(
        400,
        'malformed',
        'the nonce is no base64',
        reason: 'gateway',
      );
    }
    if (nonce.length != 32) {
      throw const TomSecretsGatewayRefusal(
        400,
        'malformed',
        'the nonce is 32 bytes',
        reason: 'gateway',
      );
    }
    final TomSecretsPlatformAdmission admission;
    try {
      admission = await _proofs.verifyProof(
        kind: '${proof['kind']}',
        proof: proof.cast<String, Object?>(),
        binding: tomSecretsGatewayBinding(group, nonce),
        group: group,
        policy: TomSecretsEnrollPolicy.fromJson({
          'id': 'gateway',
          'group': group,
          'issuer': 'gateway',
          'created': '${now.toIso8601String().split('.').first}Z',
          'rules': config.rules,
          'maxMembers': 1,
        }),
      );
    } on TomSecretsEnrollmentException catch (e) {
      if (e.reason == 'platform') {
        throw TomSecretsGatewayRefusal(
          503,
          'unavailable',
          e.message,
          reason: 'platform',
        );
      }
      final failures = _window(_failures, address)..add(now);
      if (failures.length >= failuresPerMinute) {
        _blocked[address] = now.add(blockFor);
      }
      host.auditSession('', 'denied:identity', address: address);
      host.log('gateway_refused', {
        'address': address,
        'reason': 'identity',
        'message': e.message,
      });
      throw TomSecretsGatewayRefusal(
        403,
        'denied',
        e.message,
        reason: 'identity',
      );
    }
    final subject = tomSecretsGatewaySubject(
      admission,
      clusters: config.clusters,
    );
    final opened = _window(_opened, subject);
    if (opened.length >= sessionsPerMinute) {
      throw const TomSecretsGatewayRefusal(
        429,
        'rate_limited',
        'too many sessions for this identity',
        reason: 'sessions',
        retryAfter: Duration(seconds: 60),
      );
    }
    opened.add(now);
    _sessions.removeWhere((_, s) => !s.expires.isAfter(now));
    final random = Random.secure();
    final token = base64Url
        .encode([for (var i = 0; i < 32; i++) random.nextInt(256)])
        .replaceAll('=', '');
    final expires = now.add(tomSecretsGatewaySessionLifetime);
    _sessions[token] = (subject: subject, expires: expires);
    final signature = await host.signIdentity(
      tomSecretsGatewaySessionBytes(
        nonce: nonce,
        subject: subject,
        token: token,
        tls: tls,
      ),
      Uint8List.fromList(utf8.encode(tomSecretsGatewayContext)),
    );
    host.auditSession(subject, 'session', address: address);
    host.log('gateway_session', {'subject': subject, 'address': address});
    return {
      'op': 'gateway.session',
      'token': token,
      'expires': '${expires.toIso8601String().split('.').first}Z',
      'subject': subject,
      'identity': base64.encode(host.identityPublicKey),
      'group': statement,
      'tls': tls,
      'signature': base64.encode(signature),
    };
  }

  /// `POST /v1/client`: [body] one client-endpoint request under the session
  /// [authorization] names (`Tsm <token>`). Throws
  /// [TomSecretsGatewayRefusal].
  Future<Map<String, Object?>> client(
    String? authorization,
    Map<String, Object?> body,
  ) async {
    final token = authorization != null && authorization.startsWith('Tsm ')
        ? authorization.substring(4).trim()
        : null;
    final session = token == null ? null : _sessions[token];
    if (session == null || !session.expires.isAfter(_clock())) {
      if (token != null) _sessions.remove(token);
      throw const TomSecretsGatewayRefusal(
        401,
        'denied',
        'no session: open one with POST /v1/session',
        reason: 'session',
      );
    }
    final op = body['op'];
    if (op != 'get' && op != 'getMany') {
      throw const TomSecretsGatewayRefusal(
        400,
        'malformed',
        'one client-endpoint request: get or getMany',
        reason: 'gateway',
      );
    }
    return host.clientRequest(session.subject, body);
  }
}

/// The gateway's replay guard: an AWS request and a GCP token (both bound
/// to the session's nonce) are taken once; an Azure or Kubernetes token
/// (not bound to it, and handed out again by the platform for a while) is
/// not remembered, so one token may open several sessions until it ends.
final class TomSecretsGatewayReplayGuard implements TomWorkloadReplayGuard {
  /// A guard; [clock] reads the time.
  TomSecretsGatewayReplayGuard({DateTime Function()? clock})
    : _clock = clock ?? (() => DateTime.now().toUtc());

  final DateTime Function() _clock;
  final Map<String, DateTime> _taken = {};

  @override
  Future<bool> claim(String id, DateTime until) async {
    if (id.startsWith('azure:') || id.startsWith('kubernetes:')) return true;
    final now = _clock();
    _taken.removeWhere((_, t) => !t.isAfter(now));
    if (_taken.containsKey(id)) return false;
    _taken[id] = until;
    return true;
  }
}

/// The gateway's HTTPS server: one TLS listener, HTTP/2 and HTTP/1.1 by
/// ALPN, a JSON body in and out.
final class TomSecretsGatewayServer {
  TomSecretsGatewayServer._(
    this._socket,
    this.gateway,
    this._http,
    this.operations,
  );

  final SecureServerSocket _socket;
  final HttpServer _http;

  /// The logic.
  final TomSecretsGateway gateway;

  /// **[D]** What `/health`, `/ready` and `/v1/version` answer from
  /// (protocol.md 6.32), or null: those paths are not served.
  final TomSecretsOperationsHost? operations;

  /// The port bound.
  int get port => _socket.port;

  /// The largest body taken.
  static const int maxBody = 256 * 1024;

  /// Binds [gateway]'s address with its certificate (a self-signed one when
  /// none is configured) and serves it; the certificate's hash is set on
  /// [gateway]. With [operations] it answers `GET /health`, `/ready` and
  /// `/v1/version` too (protocol.md 6.32; `/metrics` never: it is on the
  /// operations listener).
  static Future<TomSecretsGatewayServer> bind(
    TomSecretsGateway gateway, {
    TomSecretsOperationsHost? operations,
  }) async {
    final config = gateway.config;
    var certificate = config.certificate;
    var key = config.privateKey;
    if (certificate == null || key == null) {
      final made = tomSecretsGenerateCertificate(commonName: 'tsm-gateway');
      certificate = made.certificatePem;
      key = made.privateKeyPem;
    }
    gateway.tls = tomSecretsCertificateSha256(certificate);
    final context = SecurityContext()
      ..useCertificateChainBytes(utf8.encode(certificate))
      ..usePrivateKeyBytes(utf8.encode(key))
      ..setAlpnProtocols(const ['h2', 'http/1.1'], true);
    final socket = await SecureServerSocket.bind(
      config.address,
      config.port,
      context,
    );
    final http1 = StreamController<Socket>();
    final http = HttpServer.listenOn(_SocketServer(http1.stream, socket));
    final server = TomSecretsGatewayServer._(socket, gateway, http, operations);
    http.listen(server._serveHttp1);
    socket.listen(
      (s) => s.selectedProtocol == 'h2' ? server._acceptHttp2(s) : http1.add(s),
      onError: (Object _) {},
    );
    return server;
  }

  Future<(int, Map<String, Object?>)> _handle(
    String method,
    String path,
    String? authorization,
    List<int> body,
    String address,
  ) async {
    try {
      if (method != 'POST') {
        throw const TomSecretsGatewayRefusal(
          405,
          'malformed',
          'POST only',
          reason: 'gateway',
        );
      }
      final Object? json;
      try {
        json = jsonDecode(utf8.decode(body));
      } on FormatException {
        throw const TomSecretsGatewayRefusal(
          400,
          'malformed',
          'the body is not JSON',
          reason: 'gateway',
        );
      }
      if (json is! Map) {
        throw const TomSecretsGatewayRefusal(
          400,
          'malformed',
          'the body is not an object',
          reason: 'gateway',
        );
      }
      final m = json.cast<String, Object?>();
      return switch (path) {
        TomSecretsGatewayPaths.session => (
          200,
          await gateway.openSession(m, address),
        ),
        TomSecretsGatewayPaths.client => (
          200,
          await gateway.client(authorization, m),
        ),
        _ => throw const TomSecretsGatewayRefusal(
          404,
          'malformed',
          'no such path',
          reason: 'gateway',
        ),
      };
    } on TomSecretsGatewayRefusal catch (e) {
      return (e.status, e.toJson());
    } on Object catch (e) {
      gateway.host.log('gateway_error', {'error': '$e'});
      return (
        500,
        const TomSecretsGatewayRefusal(
          500,
          'internal',
          'the gateway failed',
        ).toJson(),
      );
    }
  }

  Future<void> _serveHttp1(HttpRequest request) async {
    if (await _operationsAnswer(request.method, request.uri.path)
        case final op?) {
      try {
        request.response
          ..statusCode = op.status
          ..headers.set(HttpHeaders.contentTypeHeader, op.contentType);
        if (request.method != 'HEAD') {
          request.response.add(utf8.encode(op.body));
        }
        await request.response.close();
      } on Object {
        // The prober went away.
      }
      return;
    }
    final body = BytesBuilder(copy: false);
    var size = 0;
    var tooLarge = false;
    await for (final chunk in request) {
      size += chunk.length;
      if (size > maxBody) {
        tooLarge = true;
        break;
      }
      body.add(chunk);
    }
    final (status, answer) = tooLarge
        ? (
            413,
            const TomSecretsGatewayRefusal(
              413,
              'malformed',
              'the body is too large',
              reason: 'gateway',
            ).toJson(),
          )
        : await _handle(
            request.method,
            request.uri.path,
            request.headers.value(HttpHeaders.authorizationHeader),
            body.takeBytes(),
            request.connectionInfo?.remoteAddress.address ?? '',
          );
    request.response
      ..statusCode = status
      ..headers.contentType = ContentType.json
      ..add(utf8.encode(jsonEncode(answer)));
    await request.response.close();
  }

  void _acceptHttp2(SecureSocket socket) {
    final address = socket.remoteAddress.address;
    final connection = ServerTransportConnection.viaSocket(socket);
    connection.incomingStreams.listen(
      (stream) => unawaited(_serveHttp2(stream, address)),
      onError: (Object _) {},
    );
  }

  Future<void> _serveHttp2(ServerTransportStream stream, String address) async {
    final headers = <String, String>{};
    final body = BytesBuilder(copy: false);
    try {
      await for (final m in stream.incomingMessages) {
        if (m is HeadersStreamMessage) {
          for (final h in m.headers) {
            headers[ascii.decode(h.name).toLowerCase()] = utf8.decode(
              h.value,
              allowMalformed: true,
            );
          }
        } else if (m is DataStreamMessage) {
          body.add(m.bytes);
          if (body.length > maxBody) break;
        }
      }
    } on Object {
      return;
    }
    final method = headers[':method'] ?? '';
    final path = Uri.parse(headers[':path'] ?? '/').path;
    if (await _operationsAnswer(method, path) case final op?) {
      try {
        stream.sendHeaders([
          Header.ascii(':status', '${op.status}'),
          Header.ascii('content-type', op.contentType),
        ], endStream: method == 'HEAD');
        if (method != 'HEAD') {
          stream.sendData(utf8.encode(op.body), endStream: true);
        }
      } on Object {
        // The prober went away.
      }
      return;
    }
    final (status, answer) = body.length > maxBody
        ? (
            413,
            const TomSecretsGatewayRefusal(
              413,
              'malformed',
              'the body is too large',
              reason: 'gateway',
            ).toJson(),
          )
        : await _handle(
            method,
            path,
            headers['authorization'],
            body.takeBytes(),
            address,
          );
    try {
      stream
        ..sendHeaders([
          Header.ascii(':status', '$status'),
          Header.ascii('content-type', 'application/json'),
        ])
        ..sendData(utf8.encode(jsonEncode(answer)), endStream: true);
    } on Object {
      // The function went away.
    }
  }

  Future<TomSecretsOperationsAnswer?> _operationsAnswer(
    String method,
    String path,
  ) async {
    final host = operations;
    if (host == null || (method != 'GET' && method != 'HEAD')) return null;
    return tomSecretsOperationsAnswer(host, method, path, withMetrics: false);
  }

  /// Stops listening; open requests finish.
  Future<void> close() async {
    await _socket.close();
    await _http.close(force: true);
  }
}

/// The SHA-256 (hex) of the first certificate of [pem] (its DER), as a TLS
/// peer sees it.
String tomSecretsCertificateSha256(String pem) {
  final match = RegExp(
    r'-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----',
  ).firstMatch(pem);
  if (match == null) throw const FormatException('no certificate in the PEM');
  final der = base64.decode(match.group(1)!.replaceAll(RegExp(r'\s'), ''));
  return crypto.sha256.convert(der).toString();
}

/// A [ServerSocket] over the HTTP/1.1 connections the TLS listener hands on.
final class _SocketServer extends Stream<Socket> implements ServerSocket {
  _SocketServer(this._sockets, this._listener);

  final Stream<Socket> _sockets;
  final SecureServerSocket _listener;

  @override
  StreamSubscription<Socket> listen(
    void Function(Socket event)? onData, {
    Function? onError,
    void Function()? onDone,
    bool? cancelOnError,
  }) => _sockets.listen(
    onData,
    onError: onError,
    onDone: onDone,
    cancelOnError: cancelOnError,
  );

  @override
  InternetAddress get address => _listener.address;

  @override
  int get port => _listener.port;

  @override
  Future<ServerSocket> close() async => this;
}
