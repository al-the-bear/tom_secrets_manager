// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Operations (protocol.md 6.32): `/health`, `/ready`,
/// `GET /v1/version` and `/metrics` in the Prometheus text format.
///
/// The answers are worked out here, apart from HTTP: the gateway's HTTPS
/// listener serves `/health`, `/ready` and `/v1/version`, and the
/// operations listener (`TSM_METRICS_LISTEN`, [TomSecretsOperationsServer])
/// serves all four over plain HTTP, on loopback unless the address says
/// otherwise. The metrics are kept in `tom_core_kernel`'s
/// [TomMetricRegistry] and rendered by its [tomPrometheusText]. A metric
/// never names a secret, a reference or a program: its labels are the
/// protocol's op names, outcomes and reasons, which come from fixed lists.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:tom_core_kernel/tom_core_kernel.dart'
    show
        TomCounter,
        TomMetricRegistry,
        TomObservedValue,
        tomPrometheusContentType,
        tomPrometheusText;

/// The paths of the operations endpoints.
abstract final class TomSecretsOperationsPaths {
  /// Alive: the process answers.
  static const String health = '/health';

  /// Ready to serve.
  static const String ready = '/ready';

  /// The versions (protocol.md 6.32).
  static const String version = '/v1/version';

  /// The metrics, on the operations listener only.
  static const String metrics = '/metrics';
}

/// What the operations endpoints read of the service.
abstract interface class TomSecretsOperationsHost {
  /// Why the service does not serve, or null when it does: draining,
  /// locked, in server mode its key file not current, or no route for a
  /// waiting request (protocol.md 6.31, 6.32).
  String? get notReadyReason;

  /// `versions {service, protocol, features, state}` (protocol.md 6.32).
  Map<String, Object?> get versionsReport;

  /// The metrics, or null where none are kept.
  TomSecretsServiceMetrics? get metrics;
}

/// One answer: [status], [contentType], [body].
typedef TomSecretsOperationsAnswer = ({
  int status,
  String contentType,
  String body,
});

/// The answer to `GET` (or `HEAD`) [path] on an operations endpoint, or
/// null when [path] is none of them (the caller answers it). [withMetrics]
/// serves `/metrics` too (the operations listener, never the gateway's
/// public listener).
Future<TomSecretsOperationsAnswer?> tomSecretsOperationsAnswer(
  TomSecretsOperationsHost host,
  String method,
  String path, {
  required bool withMetrics,
}) async {
  final known = {
    TomSecretsOperationsPaths.health,
    TomSecretsOperationsPaths.ready,
    TomSecretsOperationsPaths.version,
    if (withMetrics) TomSecretsOperationsPaths.metrics,
  };
  if (!known.contains(path)) return null;
  if (method != 'GET' && method != 'HEAD') {
    return _json(405, {
      'op': 'error',
      'kind': 'malformed',
      'message': 'GET only',
    });
  }
  switch (path) {
    case TomSecretsOperationsPaths.health:
      return _json(200, {'status': 'alive'});
    case TomSecretsOperationsPaths.ready:
      final why = host.notReadyReason;
      return why == null
          ? _json(200, {'status': 'ready'})
          : _json(503, {'status': 'not_ready', 'reason': why});
    case TomSecretsOperationsPaths.version:
      return _json(200, {'versions': host.versionsReport});
    default:
      final metrics = host.metrics;
      if (metrics == null) {
        return _json(404, {
          'op': 'error',
          'kind': 'malformed',
          'message': 'no metrics',
        });
      }
      return (
        status: 200,
        contentType: tomPrometheusContentType,
        body: await metrics.text(),
      );
  }
}

TomSecretsOperationsAnswer _json(int status, Map<String, Object?> body) =>
    (status: status, contentType: 'application/json', body: jsonEncode(body));

/// The service's metrics (protocol.md 6.32): requests by op and outcome,
/// approvals, enrollments, the key file's age, whether it is unlocked, the
/// build.
final class TomSecretsServiceMetrics {
  /// Metrics whose observed gauges read [unlocked], [keyFileAge] (null
  /// outside server mode or before the key file was read) and the build
  /// [version]; [clock] is the registry's.
  TomSecretsServiceMetrics({
    required bool Function() unlocked,
    required Duration? Function() keyFileAge,
    required String version,
    DateTime Function()? clock,
  }) : registry = TomMetricRegistry(clock: clock) {
    _requests = registry.counter(
      'tsm_service_requests',
      help: 'Client requests answered, by op and outcome.',
    );
    _approvals = registry.counter(
      'tsm_service_approvals',
      help:
          'Access decisions, by outcome, its reason and what decided '
          '(a grant, an approver, none).',
    );
    _enrollments = registry.counter(
      'tsm_service_enrollments',
      help: 'Enrollments of group members, by outcome and reason.',
    );
    registry
      ..observe(
        'tsm_service_unlocked',
        help: '1 while the service is unlocked, else 0.',
        observer: () => [TomObservedValue(unlocked() ? 1 : 0)],
      )
      ..observe(
        'tsm_service_key_file_age_seconds',
        help:
            'Server mode: seconds since the key file was last read or '
            'confirmed current.',
        unit: 'seconds',
        observer: () {
          final age = keyFileAge();
          return [if (age != null) TomObservedValue(age.inMilliseconds / 1000)];
        },
      )
      ..observe(
        'tsm_service_build_info',
        help: 'The build: 1, with the service version and protocol.',
        observer: () => [
          TomObservedValue(1, {'version': version, 'protocol': '1'}),
        ],
      );
  }

  /// The registry the metrics are kept in.
  final TomMetricRegistry registry;

  late final TomCounter _requests;
  late final TomCounter _approvals;
  late final TomCounter _enrollments;

  /// A client request [op] answered with [outcome] (`ok` or an error
  /// kind).
  void request(String op, String outcome) =>
      _requests.add(1, {'op': op, 'outcome': outcome});

  /// An access decision: [outcome] (`allowed`, `denied:<reason>`, an error
  /// kind) by [by] (`grant`, `approver`, `none`).
  void approval(String outcome, String by) {
    final (kind, reason) = _split(outcome);
    _approvals.add(1, {'outcome': kind, 'reason': reason, 'by': by});
  }

  /// An enrollment's audited [outcome] (`enrolled:policy`,
  /// `enrollment_approved`, `enrollment_refused:<reason>`).
  void enrollment(String outcome) {
    final (kind, reason) = _split(outcome);
    _enrollments.add(1, {'outcome': kind, 'reason': reason});
  }

  static (String, String) _split(String outcome) {
    final colon = outcome.indexOf(':');
    return colon < 0
        ? (outcome, '')
        : (outcome.substring(0, colon), outcome.substring(colon + 1));
  }

  /// The metrics now, in the Prometheus text format.
  Future<String> text() async => tomPrometheusText(await registry.collect());
}

/// The operations listener (protocol.md 6.32): plain HTTP on the address
/// `TSM_METRICS_LISTEN` names (`host:port`), `/health`, `/ready`,
/// `/v1/version` and `/metrics`; it stays open while the service drains,
/// so a probe sees it not ready.
final class TomSecretsOperationsServer {
  TomSecretsOperationsServer._(this._http, this.host);

  final HttpServer _http;

  /// What it answers from.
  final TomSecretsOperationsHost host;

  /// The address bound.
  InternetAddress get address => _http.address;

  /// The port bound.
  int get port => _http.port;

  /// Binds [address]:[port] and serves [host].
  static Future<TomSecretsOperationsServer> bind(
    InternetAddress address,
    int port,
    TomSecretsOperationsHost host,
  ) async {
    final http = await HttpServer.bind(address, port);
    final server = TomSecretsOperationsServer._(http, host);
    http.listen((r) => unawaited(server._serve(r)), onError: (Object _) {});
    return server;
  }

  Future<void> _serve(HttpRequest request) async {
    final answer =
        await tomSecretsOperationsAnswer(
          host,
          request.method,
          request.uri.path,
          withMetrics: true,
        ) ??
        _json(404, {
          'op': 'error',
          'kind': 'malformed',
          'message': 'no such path',
        });
    try {
      request.response
        ..statusCode = answer.status
        ..headers.set(HttpHeaders.contentTypeHeader, answer.contentType);
      if (request.method != 'HEAD') {
        request.response.add(utf8.encode(answer.body));
      }
      await request.response.close();
    } on Object {
      // The scraper went away.
    }
  }

  /// Stops listening.
  Future<void> close() => _http.close(force: true);
}

/// The operations listener's address from `TSM_METRICS_LISTEN`
/// (`host:port`, a bare `:port` or `port` meaning loopback), or null when
/// it is unset or empty; a malformed value is a [FormatException].
({InternetAddress address, int port})? tomSecretsMetricsListen(
  Map<String, String> environment,
) {
  final raw = environment['TSM_METRICS_LISTEN']?.trim();
  if (raw == null || raw.isEmpty) return null;
  final colon = raw.lastIndexOf(':');
  final hostPart = colon < 0 ? '' : raw.substring(0, colon);
  final port = int.tryParse(colon < 0 ? raw : raw.substring(colon + 1));
  if (port == null || port < 0 || port > 65535) {
    throw FormatException('TSM_METRICS_LISTEN is host:port: $raw');
  }
  final host = hostPart.startsWith('[') && hostPart.endsWith(']')
      ? hostPart.substring(1, hostPart.length - 1)
      : hostPart;
  final InternetAddress address;
  if (host.isEmpty || host == 'localhost') {
    address = InternetAddress.loopbackIPv4;
  } else {
    final parsed = InternetAddress.tryParse(host);
    if (parsed == null) {
      throw FormatException('TSM_METRICS_LISTEN names no address: $raw');
    }
    address = parsed;
  }
  return (address: address, port: port);
}
