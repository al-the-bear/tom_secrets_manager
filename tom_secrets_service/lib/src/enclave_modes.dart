// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The service executable's enclave modes (security.md, Measured
/// key release):
///
/// - `--enclave`, inside a Nitro enclave: connects to its parent
///   (`TSM_ENCLAVE_CHANNEL`, default `vsock:3:5005`), routes every
///   connection through it, takes its state through KMS's attested release
///   (the Nitro Secure Module at `/dev/nsm`) and serves the clients the
///   parent forwards;
/// - `--enclave-parent <config.json>`, on the parent instance: the client
///   endpoint, the channel's listener, the instance's credentials, the
///   sealed state's store and the inbound forwards, as the file names them;
///   the enclave's status on `enclave-status.sock` for `tsm status`. `tsm
///   enclave parent` starts it, its log in the file `TSM_ENCLAVE_PARENT_LOG`
///   names (else standard error).
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:tom_core_cloud_credentials/tom_core_cloud_credentials.dart';
import 'package:tom_secrets_client/admin.dart'
    show
        TomSecretsByteChannel,
        TomSecretsRuntime,
        TomSecretsTransport,
        tomSecretsNitroPcrState,
        tomSecretsNitroPcrsOfJson;
import 'package:tom_secrets_client/hardening.dart' show tomSecretsHardenServer;

import 'bootstrap.dart';
import 'enclave.dart';
import 'enclave_channel.dart';
import 'nitro_nsm.dart';
import 'peer_identity.dart';
import 'sealed_state.dart';
import 'service.dart';

/// The channel an enclave connects to by default: the parent (CID 3) at
/// port 5005.
const String tomSecretsEnclaveDefaultChannel = 'vsock:3:5005';

/// The executable's argument of the enclave mode.
const String tomSecretsEnclaveArgument = '--enclave';

/// The executable's argument of the parent mode (followed by the
/// configuration file).
const String tomSecretsEnclaveParentArgument = '--enclave-parent';

/// The parent's configuration file (JSON):
///
/// ```json
/// {
///   "channel": "vsock:3:5005",
///   "runtimeDirectory": "/run/user/1000/tsm",
///   "dataDirectory": "/home/svc/.local/share/tom-secrets-manager",
///   "sealedState": "s3://acme-tsm/web-api-7f3k.tsmstate",
///   "kms": {"region": "eu-central-1"},
///   "inbound": [{"listen": "0.0.0.0:7443", "port": 7443}],
///   "expectedPcrs": "/opt/tsm/enclave.pcrs.json"
/// }
/// ```
///
/// `channel` is where it listens for the enclave (vsock: the port, any
/// CID; `unix:<path>` the stand-in); `runtimeDirectory` the client
/// endpoint's (default the user's); `dataDirectory` where the state was
/// sealed from (the enclave restores it at that path); `sealedState` the
/// store it is read from and written to; `kms` the KMS key's region and
/// endpoint; `inbound` the connections forwarded to the enclave's own
/// ports (the approval link); `expectedPcrs` the measurements file of the
/// enclave image it starts (the release's `enclave.pcrs.json`), named when
/// KMS refuses the enclave.
final class TomSecretsEnclaveParentConfig {
  /// [json] read. Throws [FormatException].
  factory TomSecretsEnclaveParentConfig.fromJson(Map<String, Object?> json) {
    final store = json['sealedState'];
    final data = json['dataDirectory'];
    final kms = json['kms'];
    if (store is! String || data is! String || kms is! Map) {
      throw const FormatException(
        'the parent\'s configuration names sealedState, dataDirectory and kms',
      );
    }
    final inbound = <int, ({InternetAddress address, int port})>{};
    for (final f in (json['inbound'] as List? ?? const []).cast<Map>()) {
      final listen = '${f['listen']}';
      final colon = listen.lastIndexOf(':');
      final port = f['port'];
      if (colon <= 0 || port is! int) {
        throw FormatException('an inbound forward: $f');
      }
      inbound[port] = (
        address: InternetAddress(listen.substring(0, colon)),
        port: int.parse(listen.substring(colon + 1)),
      );
    }
    return TomSecretsEnclaveParentConfig._(
      channel: TomSecretsEnclaveTransport.parse(
        '${json['channel'] ?? tomSecretsEnclaveDefaultChannel}',
      ),
      runtimeDirectory: json['runtimeDirectory'] as String?,
      dataDirectory: data,
      sealedState: store,
      region: '${kms['region']}',
      kmsEndpoint: kms['endpoint'] == null
          ? null
          : Uri.parse('${kms['endpoint']}'),
      inbound: inbound,
      expectedPcrs: switch (json['expectedPcrs']) {
        final String path => tomSecretsNitroPcrState(
          tomSecretsNitroPcrsOfJson(
            (jsonDecode(File(path).readAsStringSync()) as Map).cast(),
          ),
        ),
        _ => null,
      },
    );
  }

  TomSecretsEnclaveParentConfig._({
    required this.channel,
    required this.runtimeDirectory,
    required this.dataDirectory,
    required this.sealedState,
    required this.region,
    required this.kmsEndpoint,
    required this.inbound,
    this.expectedPcrs,
  });

  /// Where the enclave connects.
  final TomSecretsEnclaveTransport channel;

  /// The client endpoint's runtime directory, or null for the user's.
  final String? runtimeDirectory;

  /// Where the state was sealed from.
  final String dataDirectory;

  /// The sealed state's store.
  final String sealedState;

  /// The KMS key's region.
  final String region;

  /// Another KMS endpoint.
  final Uri? kmsEndpoint;

  /// The inbound forwards: the enclave's port → where the parent listens.
  final Map<int, ({InternetAddress address, int port})> inbound;

  /// The PCR state of the enclave image it starts, or null.
  final String? expectedPcrs;
}

/// The parent mode: reads [configFile], starts the parent and runs until
/// SIGINT or SIGTERM. Answers its exit code.
Future<int> tomSecretsRunEnclaveParentMode(String configFile) async {
  final TomSecretsEnclaveParentConfig config;
  final Uint8List sealed;
  try {
    config = TomSecretsEnclaveParentConfig.fromJson(
      (jsonDecode(await File(configFile).readAsString()) as Map).cast(),
    );
    final read = await TomSecretsStateStore.parse(config.sealedState).read();
    if (read == null) {
      throw TomSecretsSealedStateException(
        'store',
        'no sealed state in ${config.sealedState}: seal it on the server '
            'first (tsm state seal)',
      );
    }
    sealed = read;
  } on Object catch (e) {
    stderr.writeln(e);
    return 2;
  }
  final lookup = tomSecretsLookupExecutables(Platform.resolvedExecutable);
  final env = Platform.environment;
  // Started in the background by `tsm enclave parent`: its log goes to the
  // file it names, since nobody reads its standard error.
  final IOSink logSink = switch (env['TSM_ENCLAVE_PARENT_LOG']) {
    final String path when path.isNotEmpty => File(
      path,
    ).openWrite(mode: FileMode.append),
    _ => stderr,
  };
  final parent = await TomSecretsEnclaveParent.listen(
    transport: config.channel,
    runtime: config.runtimeDirectory == null
        ? TomSecretsRuntime.current()
        : TomSecretsRuntime(
            config.runtimeDirectory!,
            transport: TomSecretsTransport.unix,
          ),
    measurer: TomSecretsSystemPeerMeasurer(),
    start: TomSecretsEnclaveStart(
      dataDirectory: config.dataDirectory,
      sealedState: sealed,
      region: config.region,
      kmsEndpoint: config.kmsEndpoint,
      expectedPcrs: config.expectedPcrs,
      executables: {
        'helper': lookup.helpers,
        'browserHost': lookup.browserHosts,
        'passkeyPlugin': lookup.passkeyPlugins,
      },
    ),
    credentials: _instanceCredentials(env),
    inbound: config.inbound,
    log: (event, fields) => logSink.writeln(
      jsonEncode({
        'at': DateTime.now().toUtc().toIso8601String(),
        'event': event,
        ...fields,
      }),
    ),
  );
  stdout.writeln(jsonEncode({'status': 'ready', 'mode': 'enclave-parent'}));
  await stdout.flush();
  final stopped = Completer<void>();
  final signals = [
    ProcessSignal.sigint.watch().listen((_) => stopped.complete()),
    ProcessSignal.sigterm.watch().listen((_) => stopped.complete()),
  ];
  await stopped.future;
  for (final s in signals) {
    await s.cancel();
  }
  await parent.close();
  if (logSink != stderr) await logSink.close();
  return 0;
}

TomAwsCredentialsSource _instanceCredentials(Map<String, String> env) {
  final id = env['AWS_ACCESS_KEY_ID'];
  final secret = env['AWS_SECRET_ACCESS_KEY'];
  if (id != null && id.isNotEmpty && secret != null && secret.isNotEmpty) {
    final credentials = TomAwsCredentials(
      accessKeyId: id,
      secretAccessKey: secret,
      sessionToken: env['AWS_SESSION_TOKEN'],
    );
    return () async => credentials;
  }
  return TomAwsRoleCredentials(environment: env).source;
}

/// The enclave mode: connects to the parent, starts and serves until the
/// channel ends. [hardening] is what the process hardening did. Answers
/// its exit code.
Future<int> tomSecretsRunEnclaveMode(Map<String, bool> hardening) async {
  final env = Platform.environment;
  final scratch =
      env['TSM_ENCLAVE_SCRATCH'] ??
      '${Directory.systemTemp.path}${Platform.pathSeparator}tsm-enclave';
  final TomSecretsEnclave enclave;
  try {
    final channel = await tomSecretsConnectToParent(
      TomSecretsEnclaveTransport.parse(
        env['TSM_ENCLAVE_CHANNEL'] ?? tomSecretsEnclaveDefaultChannel,
      ),
    );
    enclave = await TomSecretsEnclave.start(
      channel: channel,
      nsm: TomSecretsNsmDevice(),
      scratch: scratch,
      installTunnel: true,
      launch: (start, stores) async => TomSecretsService.launch(
        TomSecretsServiceConfig(
          // Never bound: the parent runs the endpoints.
          runtime: TomSecretsRuntime(
            '$scratch${Platform.pathSeparator}runtime',
            transport: TomSecretsTransport.unix,
          ),
          bootstrap: await TomSecretsBootstrap.read(
            '${start.dataDirectory}${Platform.pathSeparator}bootstrap.yaml',
          ),
          adminKey: _random(32),
          harden: () => hardening,
          serverHardening: tomSecretsHardenServer,
          helperExecutables: start.executables['helper'],
          browserHostExecutables: start.executables['browserHost'],
          passkeyPluginExecutables: start.executables['passkeyPlugin'],
          // The identity key lives in the enclave's memory, which the
          // enclave keeps from the parent and its root: kept `measured`.
          enclave: true,
          stateStoreFor: stores,
        ),
      ),
    );
  } on TomSecretsEnclaveRefused catch (e) {
    // An image the key policy does not name: what it is, what was expected.
    stderr.writeln(
      jsonEncode({
        'status': 'error',
        'code': 'enclave_refused',
        'pcrs': e.pcrs,
        'expected': e.expected,
        'message': e.message,
      }),
    );
    return 3;
  } on Object catch (e) {
    stderr.writeln(jsonEncode({'status': 'error', 'message': '$e'}));
    return 2;
  }
  stdout.writeln(
    jsonEncode({
      'status': 'ready',
      'mode': 'enclave',
      'identity': base64.encode(enclave.service.identityKey),
    }),
  );
  await stdout.flush();
  await enclave.mux.done;
  await enclave.service.stop();
  return 0;
}

/// Connects to the parent at [transport], trying again every [every] for
/// up to [within]: the enclave may start before its parent listens (both
/// started by one unit). Throws the last failure.
Future<TomSecretsByteChannel> tomSecretsConnectToParent(
  TomSecretsEnclaveTransport transport, {
  Duration within = const Duration(seconds: 60),
  Duration every = const Duration(seconds: 1),
}) async {
  final deadline = DateTime.now().add(within);
  while (true) {
    try {
      return await transport.connect();
    } on Object {
      if (DateTime.now().isAfter(deadline)) rethrow;
      await Future<void>.delayed(every);
    }
  }
}

Uint8List _random(int n) {
  final r = Random.secure();
  return Uint8List.fromList([for (var i = 0; i < n; i++) r.nextInt(256)]);
}
