// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A server split into an enclave and its parent instance
/// (security.md, Measured key release, M3; protocol.md 6.11).
///
/// - **The enclave** ([TomSecretsEnclave]) holds everything that opens a
///   vault: the identity key, the slot key, the key file, the served
///   vaults, the grants and the audit chain. It runs no endpoint of its
///   own. It gets its state from the parent as a sealed state (protocol.md
///   6.31) whose data key only an attested enclave unwraps
///   ([TomSecretsNitroRecipientKek]), restores it into its own memory,
///   unlocks in server mode and answers the client connections the parent
///   forwards.
/// - **The parent** ([TomSecretsEnclaveParent]) runs the client endpoint,
///   measures each client as the service does (protocol.md 7.1) and
///   forwards its connection with that identity; it answers the enclave's
///   re-checks of a connection's binding, connects the enclave's outgoing
///   connections (KMS, GitHub, a relay, the instance's credentials) as
///   opaque bytes, forwards inbound connections (the approval link) and
///   writes the sealed state the enclave seals again. It holds no key: the
///   bytes it carries are TLS or the protocol's own encryption, and KMS
///   answers the enclave's key to the enclave's key pair alone.
///
/// The streams (`TomSecretsEnclaveMux`):
///
/// | Kind | Opened by | Header | Then |
/// | --- | --- | --- | --- |
/// | `start` | enclave | | the parent answers the start: `dataDirectory`, `sealedState` (base64), `kms` (`region`, `endpoint`), `executables` |
/// | `aws-credentials` | enclave | | the instance's credentials (`accessKeyId`, `secretAccessKey`, `sessionToken`) |
/// | `tcp` | enclave | `host`, `port` | `{connected: true}`, then the connection's bytes |
/// | `state` | enclave | `store` | the sealed state's bytes, `{end: true}`; the parent writes it and answers `{written: n}` |
/// | `client` | parent | `identity` | the client protocol's bytes; the enclave asks `{check: n}`, the parent answers `{checked: n, problem}` |
/// | `inbound` | parent | `port` | an inbound connection's bytes, for the enclave's own port |
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';
import 'package:tom_core_cloud_credentials/tom_core_cloud_credentials.dart'
    show TomAwsCredentials, TomAwsCredentialsSource;
import 'package:tom_core_secrets_providers/aws.dart'
    show TomAwsKmsKeyEncryptionKey;
import 'package:tom_secrets_core/tom_secrets_core.dart'
    show tomSecretsNitroAttestationPcrState;
import 'package:tom_secrets_client/admin.dart'
    show TomSecretsByteChannel, TomSecretsRuntime, TomSecretsTransport;
import 'package:tom_secrets_client/tom_secrets_client.dart'
    show tomSecretsJsonFrame;

import 'enclave_channel.dart';
import 'identity.dart';
import 'nitro_kek.dart';
import 'nitro_nsm.dart';
import 'peer_identity.dart';
import 'sealed_state.dart';
import 'service.dart';

/// What the parent answers the enclave's `start`.
final class TomSecretsEnclaveStart {
  /// A start.
  const TomSecretsEnclaveStart({
    required this.dataDirectory,
    required this.sealedState,
    required this.region,
    this.kmsEndpoint,
    this.executables = const {},
    this.expectedPcrs,
  });

  /// [json] read. Throws [FormatException].
  factory TomSecretsEnclaveStart.fromJson(Map<String, Object?> json) {
    final dir = json['dataDirectory'];
    final sealed = json['sealedState'];
    final kms = json['kms'];
    if (dir is! String || sealed is! String || kms is! Map) {
      throw const FormatException(
        'a start names dataDirectory, sealedState and kms',
      );
    }
    final region = kms['region'];
    if (region is! String || region.isEmpty) {
      throw const FormatException('the KMS key\'s region');
    }
    final endpoint = kms['endpoint'];
    return TomSecretsEnclaveStart(
      dataDirectory: dir,
      sealedState: base64.decode(sealed),
      region: region,
      kmsEndpoint: endpoint is String ? Uri.parse(endpoint) : null,
      executables: {
        for (final MapEntry(:key, :value)
            in ((json['executables'] as Map?) ?? const {}).entries)
          '$key': {for (final e in (value as List)) '$e'},
      },
      expectedPcrs: json['expectedPcrs'] as String?,
    );
  }

  /// Where the enclave keeps the restored state (the same path the parent
  /// sealed it from, so its bootstrap reads as written).
  final String dataDirectory;

  /// The sealed state.
  final Uint8List sealedState;

  /// The KMS key's region.
  final String region;

  /// Another KMS endpoint (a VPC endpoint, a test).
  final Uri? kmsEndpoint;

  /// The parent's programs the service admits by path: `admin`, `helper`,
  /// `browserHost`, `passkeyPlugin`.
  final Map<String, Set<String>> executables;

  /// The PCR state the operator expects the enclave to run (the release's
  /// `enclave.pcrs.json`), or null: named when KMS refuses the enclave.
  final String? expectedPcrs;

  /// The JSON the parent answers.
  Map<String, Object?> toJson() => {
    'dataDirectory': dataDirectory,
    'sealedState': base64.encode(sealedState),
    'kms': {'region': region, 'endpoint': ?kmsEndpoint?.toString()},
    'executables': {
      for (final MapEntry(:key, :value) in executables.entries)
        key: value.toList(),
    },
    'expectedPcrs': ?expectedPcrs,
  };
}

/// KMS released nothing to this enclave: the key policy names other
/// measurements than its attestation carries (security.md, Measured key
/// release). [pcrs] what it runs (from its own attestation), [expected]
/// what its parent named, [cause] KMS's refusal.
final class TomSecretsEnclaveRefused implements Exception {
  /// A refusal.
  const TomSecretsEnclaveRefused({
    required this.pcrs,
    required this.expected,
    required this.cause,
  });

  /// The PCR state of this enclave's attestation, or null.
  final String? pcrs;

  /// The PCR state its parent expects, or null.
  final String? expected;

  /// KMS's refusal.
  final String cause;

  /// What happened, for the operator.
  String get message =>
      'KMS released no key to this enclave: it runs ${pcrs ?? 'unknown PCRs'}'
      '${expected == null ? '' : ', the parent expects $expected'}; the key '
      'policy names other measurements (tsm server enclave-policy writes '
      'it) ($cause)';

  @override
  String toString() => 'TomSecretsEnclaveRefused: $message';
}

/// The enclave's outgoing connections through the parent: `tcp` streams
/// made into dart:io sockets (each over a Unix socket of its own in
/// [scratch], made and removed at once), an [HttpClient] whose connections
/// go that way (TLS inside the enclave), and with [install] every
/// connection of the process.
final class TomSecretsEnclaveTunnel {
  /// The tunnel over [mux].
  TomSecretsEnclaveTunnel(this.mux, {required this.scratch});

  /// The channel to the parent.
  final TomSecretsEnclaveMux mux;

  /// A folder of the enclave's own for the handover sockets.
  final String scratch;

  int _next = 0;

  /// A connection to [host] at [port], made by the parent. Throws
  /// [SocketException] when the parent cannot make it.
  Future<Socket> connect(String host, int port) async {
    final stream = mux.open('tcp', {'host': host, 'port': port});
    try {
      await stream.nextControl();
    } on StateError catch (e) {
      throw SocketException(
        'the parent could not connect to $host:$port: ${e.message}',
      );
    }
    final path = '$scratch/tunnel-$pid-${_next++}';
    final server = await ServerSocket.bind(
      InternetAddress(path, type: InternetAddressType.unix),
      0,
    );
    try {
      final accepted = server.first;
      final client = await _direct(
        InternetAddress(path, type: InternetAddressType.unix),
        0,
      );
      final inner = await accepted;
      _pipe(inner, stream);
      return client;
    } finally {
      await server.close();
      try {
        File(path).deleteSync();
      } on FileSystemException {
        // Gone already.
      }
    }
  }

  /// An [HttpClient] whose connections the parent makes; https is secured
  /// here, in the enclave.
  HttpClient httpClient() => _withFactory(HttpClient());

  HttpClient _withFactory(HttpClient client) => client
    ..connectionFactory = (uri, proxyHost, proxyPort) async {
      final host = proxyHost ?? uri.host;
      final port = proxyPort ?? (uri.hasPort ? uri.port : _defaultPort(uri));
      final Future<Socket> socket = connect(host, port).then(
        (s) => uri.scheme == 'https' && proxyHost == null
            ? SecureSocket.secure(s, host: uri.host)
            : s,
      );
      return ConnectionTask.fromSocket(socket, () {});
    };

  /// An `http` client over [httpClient].
  http.Client client() => IOClient(httpClient());

  /// Every connection of the process goes through the parent from now on:
  /// [HttpClient]s (and so every HTTP and WebSocket client) and
  /// `Socket.connect`, but for Unix sockets and the enclave's own loopback.
  void install() {
    HttpOverrides.global = _TunnelHttp(this);
    IOOverrides.global = _TunnelIo(this);
  }

  static int _defaultPort(Uri uri) => uri.scheme == 'https' ? 443 : 80;
}

Future<Socket> _direct(Object host, int port) =>
    IOOverrides.current is _TunnelIo
    ? (IOOverrides.current! as _TunnelIo).direct(host, port)
    : Socket.connect(host, port);

final class _TunnelHttp extends HttpOverrides {
  _TunnelHttp(this.tunnel);

  final TomSecretsEnclaveTunnel tunnel;

  @override
  HttpClient createHttpClient(SecurityContext? context) =>
      tunnel._withFactory(super.createHttpClient(context));
}

final class _TunnelIo extends IOOverrides {
  _TunnelIo(this.tunnel);

  final TomSecretsEnclaveTunnel tunnel;

  static bool _local(Object host) =>
      host is InternetAddress &&
      (host.type == InternetAddressType.unix || host.isLoopback);

  Future<Socket> direct(Object host, int port) =>
      super.socketConnect(host, port);

  @override
  Future<Socket> socketConnect(
    dynamic host,
    int port, {
    dynamic sourceAddress,
    int sourcePort = 0,
    Duration? timeout,
  }) {
    if (_local(host as Object)) {
      return super.socketConnect(
        host,
        port,
        sourceAddress: sourceAddress,
        sourcePort: sourcePort,
        timeout: timeout,
      );
    }
    final at = host is InternetAddress ? host.address : '$host';
    final connected = tunnel.connect(at, port);
    return timeout == null ? connected : connected.timeout(timeout);
  }

  @override
  Future<ConnectionTask<Socket>> socketStartConnect(
    dynamic host,
    int port, {
    dynamic sourceAddress,
    int sourcePort = 0,
  }) async {
    if (_local(host as Object)) {
      return super.socketStartConnect(
        host,
        port,
        sourceAddress: sourceAddress,
        sourcePort: sourcePort,
      );
    }
    final at = host is InternetAddress ? host.address : '$host';
    return ConnectionTask.fromSocket(tunnel.connect(at, port), () {});
  }
}

void _pipe(Socket socket, TomSecretsEnclaveStream stream) {
  socket.listen(
    stream.add,
    onDone: stream.close,
    onError: (Object _) => stream.close(),
    cancelOnError: true,
  );
  stream.input.listen(
    socket.add,
    onDone: () => socket.destroy(),
    onError: (Object _) => socket.destroy(),
  );
}

/// A client connection's binding, checked by the parent that measured it
/// (protocol.md 7.1): before every request the enclave asks, the parent
/// re-checks the connection it forwards and answers the problem.
final class _ParentBinding implements TomSecretsPeerBinding {
  _ParentBinding(this.stream);

  final TomSecretsEnclaveStream stream;
  int _next = 0;
  Future<void> _last = Future.value();

  @override
  Future<String?> check() {
    final result = _last.then((_) async {
      final n = _next++;
      stream.control({'check': n});
      try {
        final answer = await stream.nextControl().timeout(
          const Duration(seconds: 10),
        );
        if (answer['checked'] != n) return 'binding';
        final problem = answer['problem'];
        return problem == null ? null : '$problem';
      } on Object {
        return 'parent';
      }
    });
    _last = result;
    return result;
  }
}

/// The enclave's side: started over [mux], serving [service].
final class TomSecretsEnclave {
  TomSecretsEnclave._(this.mux, this.service, this.tunnel);

  /// The channel to the parent.
  final TomSecretsEnclaveMux mux;

  /// The service holding the keys.
  final TomSecretsService service;

  /// The outgoing connections.
  final TomSecretsEnclaveTunnel tunnel;

  /// Starts the enclave over [channel] (its connection to the parent):
  /// asks the parent for the start, unwraps the sealed state's data key
  /// through KMS's attested release ([nsm] attests a key pair made for it;
  /// the request goes through the parent as opaque bytes, at [kmsEndpoint]
  /// when given), restores the state, has [launch] start the service on it
  /// (with the parent as its sealed state's store), unlocks it in server
  /// mode and serves what the parent forwards. [installTunnel] routes
  /// every connection of the process through the parent (the enclave has
  /// no network of its own). [scratch] holds the tunnel's handover sockets.
  static Future<TomSecretsEnclave> start({
    required TomSecretsByteChannel channel,
    required TomSecretsNitroSecureModule nsm,
    required String scratch,
    required Future<TomSecretsService> Function(
      TomSecretsEnclaveStart start,
      TomSecretsStateStore Function(String locator) stores,
    )
    launch,
    bool installTunnel = false,
  }) async {
    final mux = TomSecretsEnclaveMux(channel, parent: false);
    try {
      await Directory(scratch).create(recursive: true);
      final tunnel = TomSecretsEnclaveTunnel(mux, scratch: scratch);
      if (installTunnel) tunnel.install();
      final start = TomSecretsEnclaveStart.fromJson(await mux.request('start'));
      final header = TomSecretsSealedStateHeader.read(start.sealedState);
      if (header.kms.provider != 'aws') {
        throw const TomSecretsSealedStateException(
          'kms',
          'an enclave unwraps its state only through AWS KMS',
        );
      }
      final kms = TomAwsKmsKeyEncryptionKey(
        id: 'tsm-sealed-state',
        kmsKeyId: header.kms.key,
        region: start.region,
        credentials: _parentCredentials(mux),
        endpoint: start.kmsEndpoint,
        httpClient: tunnel.client(),
      );
      final kek = TomSecretsNitroRecipientKek(kms: kms, nsm: nsm);
      final ({
        TomSecretsSealedStateHeader header,
        List<(String, int, Uint8List)> files,
      })
      opened;
      try {
        opened = await tomSecretsOpenSealedState(start.sealedState, kek: kek);
      } on TomSecretsSealedStateException catch (e) {
        // KMS released nothing to this image: say what it is, and what
        // the operator expects (protocol.md 6.11).
        final document = kek.lastDocument;
        if (e.reason != 'kms' || document == null) rethrow;
        throw TomSecretsEnclaveRefused(
          pcrs: tomSecretsNitroAttestationPcrState(document),
          expected: start.expectedPcrs,
          cause: e.message,
        );
      }
      await tomSecretsRestoreState(start.dataDirectory, opened.files);
      final service = await launch(
        start,
        (locator) => _ParentStateStore(mux, locator),
      );
      if (kek.lastDocument case final document?) {
        service.enclavePcrs = tomSecretsNitroAttestationPcrState(document);
      }
      await service.unlockServer();
      final enclave = TomSecretsEnclave._(mux, service, tunnel);
      mux.incoming.listen(enclave._serve);
      unawaited(mux.done.then((_) => service.stop()));
      return enclave;
    } on Object {
      mux.close();
      rethrow;
    }
  }

  void _serve(TomSecretsEnclaveStream stream) {
    switch (stream.kind) {
      case 'client':
        final TomSecretsIdentity identity;
        try {
          identity = tomSecretsEnclaveIdentityFromJson(
            (stream.header['identity']! as Map).cast(),
          );
        } on Object {
          stream.refuse('a client stream names its identity');
          return;
        }
        service.attachEnclaveClient(
          stream,
          identity,
          binding: _ParentBinding(stream),
        );
      case 'status':
        // The parent's status socket (`tsm status` on the parent instance):
        // a status without names, keys or links (protocol.md 6.11).
        try {
          stream.control(service.enclaveParentStatusReport());
        } on Object catch (e) {
          stream.control({'error': e.runtimeType.toString()});
        }
      case 'inbound':
        final port = stream.header['port'];
        if (port is! int) {
          stream.refuse('an inbound stream names its port');
          return;
        }
        unawaited(
          _direct(InternetAddress.loopbackIPv4, port).then(
            (socket) => _pipe(socket, stream),
            onError: (Object _) => stream.refuse('nothing listens on $port'),
          ),
        );
      default:
        stream.refuse('the enclave takes no ${stream.kind} stream');
    }
  }

  /// Stops the service and ends the channel.
  Future<void> close() async {
    await service.stop();
    mux.close();
  }
}

TomAwsCredentialsSource _parentCredentials(TomSecretsEnclaveMux mux) =>
    () async {
      final m = await mux.request('aws-credentials');
      final id = m['accessKeyId'];
      final secret = m['secretAccessKey'];
      if (id is! String || secret is! String) {
        throw StateError('the parent has no AWS credentials: ${m['error']}');
      }
      return TomAwsCredentials(
        accessKeyId: id,
        secretAccessKey: secret,
        sessionToken: m['sessionToken'] as String?,
      );
    };

/// The sealed state's store as the parent keeps it: written through a
/// `state` stream, never read from inside (the enclave restores only at
/// its start).
final class _ParentStateStore implements TomSecretsStateStore {
  _ParentStateStore(this.mux, this.locator);

  final TomSecretsEnclaveMux mux;
  final String locator;

  @override
  Future<Uint8List?> read() async => null;

  @override
  Future<void> write(Uint8List data) async {
    final stream = mux.open('state', {'store': locator});
    try {
      stream
        ..add(data)
        ..control({'end': true});
      final answer = await stream.nextControl();
      if (answer['written'] != data.length) {
        throw TomSecretsSealedStateException(
          'store',
          'the parent did not write the sealed state: ${answer['error']}',
        );
      }
    } on StateError catch (e) {
      throw TomSecretsSealedStateException(
        'store',
        'the parent did not write the sealed state: ${e.message}',
      );
    } finally {
      stream.close();
    }
  }
}

/// A client's identity as the parent forwards it: the protocol's identity
/// object (7.1) with what the service keeps beside it (`pid`, `complete`,
/// `gateway`).
Map<String, Object?> tomSecretsEnclaveIdentityToJson(TomSecretsIdentity i) => {
  ...i.toJson(),
  'pid': ?i.pid,
  if (!i.complete) 'complete': false,
};

/// The identity [tomSecretsEnclaveIdentityToJson] wrote. Throws
/// [FormatException].
TomSecretsIdentity tomSecretsEnclaveIdentityFromJson(
  Map<String, Object?> json,
) => TomSecretsIdentity.fromJson(json);

/// The parent's side: the client endpoint in [runtime], each client
/// measured by [measurer] and forwarded to the enclave connected through
/// [transport]; the enclave's start ([start]), credentials ([credentials]),
/// outgoing connections, sealed state writes ([stores]) and inbound
/// forwards ([inbound]: a listening address of the parent → the enclave's
/// own port).
final class TomSecretsEnclaveParent {
  TomSecretsEnclaveParent._(
    this.runtime,
    this.measurer,
    this.start,
    this._credentials,
    this._stores,
    this._log,
  );

  /// The client endpoint's runtime directory.
  final TomSecretsRuntime runtime;

  /// Measures each client (protocol.md 7.1).
  final TomSecretsPeerMeasurer measurer;

  /// What the enclave is started with.
  final TomSecretsEnclaveStart start;

  final TomAwsCredentialsSource? _credentials;
  final TomSecretsStateStore Function(String locator) _stores;
  final void Function(String event, Map<String, Object?> fields) _log;

  late final TomSecretsEnclaveListener _listener;
  late final ServerSocket _clients;
  ServerSocket? _status;
  final DateTime _started = DateTime.now().toUtc();
  DateTime? _enclaveSince;
  final List<ServerSocket> _inbound = [];
  TomSecretsEnclaveMux? _enclave;
  final Completer<void> _connected = Completer();

  /// Completes once an enclave is connected.
  Future<void> get connected => _connected.future;

  /// The enclave's channel, while one is connected.
  TomSecretsEnclaveMux? get enclave => _enclave;

  /// Starts the parent: listens for the enclave on [transport] and for
  /// clients in [runtime] (prepared and held as a service's is).
  static Future<TomSecretsEnclaveParent> listen({
    required TomSecretsEnclaveTransport transport,
    required TomSecretsRuntime runtime,
    required TomSecretsPeerMeasurer measurer,
    required TomSecretsEnclaveStart start,
    TomAwsCredentialsSource? credentials,
    TomSecretsStateStore Function(String locator)? stores,
    Map<int, ({InternetAddress address, int port})> inbound = const {},
    void Function(String event, Map<String, Object?> fields)? log,
  }) async {
    final parent = TomSecretsEnclaveParent._(
      runtime,
      measurer,
      start,
      credentials,
      stores ?? TomSecretsStateStore.parse,
      log ?? (_, _) {},
    );
    await runtime.prepare();
    await runtime.acquire();
    final path = runtime.clientSocket;
    if (FileSystemEntity.typeSync(path, followLinks: false) !=
        FileSystemEntityType.notFound) {
      File(path).deleteSync();
    }
    parent._clients = await ServerSocket.bind(
      InternetAddress(path, type: InternetAddressType.unix),
      0,
    );
    await Process.run('chmod', ['600', path]);
    parent._clients.listen(parent._client);
    // The enclave's status for `tsm status` (it has no admin endpoint):
    // the user's alone, as the client endpoint is.
    if (runtime.transport == TomSecretsTransport.unix) {
      final status = runtime.enclaveStatusSocket;
      if (FileSystemEntity.typeSync(status, followLinks: false) !=
          FileSystemEntityType.notFound) {
        File(status).deleteSync();
      }
      parent._status = await ServerSocket.bind(
        InternetAddress(status, type: InternetAddressType.unix),
        0,
      );
      await Process.run('chmod', ['600', status]);
      parent._status!.listen(parent._answerStatus);
    }
    parent._listener = await transport.listen();
    parent._listener.connections.listen(parent._attach);
    for (final MapEntry(key: enclavePort, value: at) in inbound.entries) {
      final server = await ServerSocket.bind(at.address, at.port);
      parent._inbound.add(server);
      server.listen((socket) => parent._forwardInbound(socket, enclavePort));
    }
    return parent;
  }

  /// The port an inbound forward listens on, by the enclave's port.
  List<int> get inboundPorts => [for (final s in _inbound) s.port];

  void _attach(TomSecretsByteChannel channel) {
    // One enclave: a new connection replaces the one before.
    _enclave?.close();
    final mux = TomSecretsEnclaveMux(channel, parent: true);
    _enclave = mux;
    _enclaveSince = DateTime.now().toUtc();
    mux.incoming.listen(_serve);
    _log('enclave_connected', const {});
    if (!_connected.isCompleted) _connected.complete();
  }

  void _serve(TomSecretsEnclaveStream stream) {
    switch (stream.kind) {
      case 'start':
        stream.control(start.toJson());
      case 'aws-credentials':
        unawaited(_answerCredentials(stream));
      case 'tcp':
        unawaited(_connect(stream));
      case 'state':
        unawaited(_writeState(stream));
      default:
        stream.refuse('the parent takes no ${stream.kind} stream');
    }
  }

  Future<void> _answerCredentials(TomSecretsEnclaveStream stream) async {
    final source = _credentials;
    if (source == null) {
      stream.control({'error': 'no credentials'});
      return;
    }
    try {
      final c = await source();
      stream.control({
        'accessKeyId': c.accessKeyId,
        'secretAccessKey': c.secretAccessKey,
        'sessionToken': ?c.sessionToken,
      });
    } on Object catch (e) {
      stream.control({'error': e.runtimeType.toString()});
    }
  }

  Future<void> _connect(TomSecretsEnclaveStream stream) async {
    final host = stream.header['host'];
    final port = stream.header['port'];
    if (host is! String || port is! int) {
      stream.refuse('a tcp stream names host and port');
      return;
    }
    try {
      final socket = await Socket.connect(
        host,
        port,
        timeout: const Duration(seconds: 15),
      );
      stream.control({'connected': true});
      _pipe(socket, stream);
    } on Object {
      stream.refuse('$host:$port could not be reached');
    }
  }

  Future<void> _writeState(TomSecretsEnclaveStream stream) async {
    final store = stream.header['store'];
    if (store is! String) {
      stream.refuse('a state stream names its store');
      return;
    }
    final bytes = BytesBuilder(copy: false);
    final input = stream.input.listen(bytes.add);
    try {
      final m = await stream.nextControl();
      if (m['end'] != true) throw StateError('no end');
      await input.cancel();
      final data = bytes.takeBytes();
      await _stores(store).write(data);
      _log('enclave_state_written', {'store': store, 'bytes': data.length});
      stream.control({'written': data.length});
    } on Object catch (e) {
      stream.control({'error': e.runtimeType.toString()});
    }
  }

  void _forwardInbound(Socket socket, int enclavePort) {
    final mux = _enclave;
    if (mux == null || mux.isClosed) {
      socket.destroy();
      return;
    }
    _pipe(socket, mux.open('inbound', {'port': enclavePort}));
  }

  Future<void> _client(Socket socket) async {
    final measured = await measurer.measure(socket);
    switch (measured) {
      case TomSecretsPeerRefused(:final reason):
        _log('client_refused', {'reason': reason});
        _refuse(socket, 'denied', 'the client is refused', reason);
      case TomSecretsPeerMeasured(:final identity, :final binding):
        final mux = _enclave;
        if (mux == null || mux.isClosed) {
          _refuse(
            socket,
            'unavailable',
            'the enclave is not running',
            'enclave',
          );
          return;
        }
        final stream = mux.open('client', {
          'identity': tomSecretsEnclaveIdentityToJson(identity),
        });
        // The enclave's re-checks of the binding (protocol.md 7.1).
        stream.controls.listen((m) async {
          final n = m['check'];
          if (n is! int) return;
          final problem = binding == null ? null : await binding.check();
          stream.control({'checked': n, 'problem': ?problem});
          if (problem != null) {
            _log('client_refused', {
              'reason': 'unidentifiable',
              'detail': problem,
            });
          }
        });
        _pipe(socket, stream);
    }
  }

  void _refuse(Socket socket, String kind, String message, String reason) {
    socket.add(
      tomSecretsJsonFrame({
        'op': 'error',
        'id': null,
        'kind': kind,
        'message': message,
        'details': {'reason': reason},
      }),
    );
    Timer(const Duration(seconds: 5), socket.destroy);
    unawaited(socket.flush().then((_) {}, onError: (Object _) {}));
  }

  /// The status `tsm status` reads on [TomSecretsRuntime.enclaveStatusSocket]:
  /// the parent's own facts and, while an enclave is connected, the status
  /// it answers (a `status` stream). Without an enclave, `enclave` is
  /// missing and `error` says why.
  Future<Map<String, Object?>> status({
    Duration timeout = const Duration(seconds: 10),
  }) async {
    final mux = _enclave;
    final connected = mux != null && !mux.isClosed;
    final parent = <String, Object?>{
      'version': tomSecretsServiceVersion,
      'pid': pid,
      'started': _started.toIso8601String(),
      'connected': connected,
      if (connected) 'since': ?_enclaveSince?.toIso8601String(),
      'expectedPcrs': ?start.expectedPcrs,
    };
    if (!connected) {
      return {'parent': parent, 'error': 'no_enclave'};
    }
    try {
      final answer = await mux.request('status').timeout(timeout);
      if (answer['error'] case final Object error) {
        return {'parent': parent, 'error': '$error'};
      }
      return {'parent': parent, 'enclave': answer};
    } on Object catch (e) {
      return {'parent': parent, 'error': 'no_answer: ${e.runtimeType}'};
    }
  }

  Future<void> _answerStatus(Socket socket) async {
    try {
      // Only this user's programs (protocol.md 3.3): the socket is 0600 in
      // the user's directory; the peer is checked as the client endpoint's.
      final measured = await measurer.measure(socket);
      if (measured is TomSecretsPeerRefused) {
        socket.destroy();
        return;
      }
      socket.writeln(jsonEncode(await status()));
      await socket.flush();
    } on Object {
      // The asking side went away.
    } finally {
      socket.destroy();
    }
  }

  /// Stops listening and ends the enclave's channel.
  Future<void> close() async {
    await _clients.close();
    await _status?.close();
    for (final s in _inbound) {
      await s.close();
    }
    await _listener.close();
    _enclave?.close();
    for (final path in [runtime.clientSocket, runtime.enclaveStatusSocket]) {
      try {
        File(path).deleteSync();
      } on FileSystemException {
        // Gone already.
      }
    }
    await runtime.release();
  }
}
