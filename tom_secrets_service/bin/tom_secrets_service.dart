// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The secrets service executable. Started detached by the app or
/// `tsm start` (`tomSecretsStartService`): it reads the handover line from
/// its standard input, answers one status line on its standard output, and
/// runs until `shutdown`, SIGTERM or SIGHUP (logout).
///
/// Started by the manager app as its in-app service (a handover naming
/// `inApp`, protocol.md 6.7), it opens no endpoint: after its status line its
/// standard output carries its admin frames and its standard input the
/// app's, and it stops when its standard input ends.
///
/// Exit codes: 0 stopped, 2 the handover or the bootstrap cannot be read,
/// 3 already running, 4 the runtime directory is refused, 5 the device key's
/// keychain is not available, 8 the data directory is refused, 9 the
/// identity key cannot be read (where it is kept, or a system install's).
///
/// Installed with `tsm install --system` (Linux: root's, set-group-ID to
/// tsm-identity), it takes the real user's identity key first and drops
/// the group (system_mode.dart). On Windows the install runs it as a
/// Windows service per user, under an account of its own, started by the
/// service host: it then serves the user the install's record names, from
/// its own data directory and key store, and stops when the host closes
/// its standard input (system_mode.dart, TomSecretsWindowsSystemMode).
///
/// Started by `tsm pair` with a pairing handover instead, it runs the
/// pairing mode (`tomSecretsRunPairingMode`): it receives a pairing, sets
/// the machine up with the master password tsm sends, and ends (0 set up,
/// 2 the handover cannot be used, 6 the pairing failed, 7 the setup failed).
/// Started by `tsm invite` with an invitation handover, it runs the
/// invitation mode (`tomSecretsRunInvitationMode`): it redeems the
/// invitation with the code tsm sends and writes the realm's primary with
/// the master password, and ends (0 admitted, 2 the handover cannot be
/// used, 3 tsm stopped, 6 the redemption failed, 7 a primary is there or
/// the write failed).
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:tom_core_storage/settings.dart'
    show TomSecretStore, TomSecretStoreAvailability;
import 'package:tom_secrets_core/tom_secrets_core.dart'
    show
        TomSecretsIdentityKeyUnavailable,
        TomSecretsServiceIdentityKey,
        TomSecretsStateVersionException,
        tomSecretsIdentityHelperAnswer;
import 'package:tom_secrets_service/tom_secrets_service.dart';

Future<void> main(List<String> arguments) async {
  // First, before the admin key or anything secret is in memory: no core
  // dumps, not dumpable, the Windows process DACL (status.hardening).
  final hardening = {...tomSecretsHardenProcess()};

  // A Nitro enclave and its parent instance (security.md, Measured key
  // release): the modes run on their own, without a handover.
  if (arguments.contains(tomSecretsEnclaveArgument)) {
    exit(await tomSecretsRunEnclaveMode(hardening));
  }
  final parentAt = arguments.indexOf(tomSecretsEnclaveParentArgument);
  if (parentAt >= 0) {
    if (parentAt + 1 >= arguments.length) {
      stderr.writeln('$tomSecretsEnclaveParentArgument <config.json>');
      exit(2);
    }
    exit(await tomSecretsRunEnclaveParentMode(arguments[parentAt + 1]));
  }

  Future<Never> answer(Map<String, Object?> status, int code) async {
    stdout.writeln(jsonEncode(status));
    await stdout.flush();
    exit(code);
  }

  // A system install (Linux, set-group-ID to tsm-identity): the real
  // user's identity key is taken with the group's rights, then the group
  // is dropped for good, before the handover or the environment is read.
  TomSecretsSystemMode? system;
  TomSecretsServiceIdentityKey? systemKey;
  // Started as an identity helper (tsm, the app), it never uses the key:
  // the group goes at once, nothing read or unsealed from the TPM.
  final helperOnly = arguments.contains(tomSecretsIdentityHelperArgument);
  try {
    system = TomSecretsSystemMode.detect();
    if (helperOnly) {
      if (system != null) tomSecretsDropGroup();
    } else {
      systemKey = await system?.takeIdentity();
    }
  } on TomSecretsSystemModeException catch (e) {
    await answer({
      'status': 'error',
      'code': 'identity',
      'message': e.message,
    }, 9);
  }

  // A Windows system install: the service runs as the account of its
  // Windows service and serves the user the record names for it.
  TomSecretsWindowsSystemMode? windowsSystem;
  try {
    windowsSystem = TomSecretsWindowsSystemMode.detect();
  } on TomSecretsSystemModeException catch (e) {
    await answer({
      'status': 'error',
      'code': 'system',
      'message': e.message,
    }, 9);
  }
  if (windowsSystem != null) {
    tomSecretsServedUser = windowsSystem.user.sid;
    // The user's programs run as another account: measuring them needs
    // the debug privilege, which the install granted this account.
    hardening['debugPrivilege'] = tomSecretsEnableDebugPrivilege();
    // The user's programs check who answers (protocol.md 3.3).
    hardening['peerQuery'] = tomSecretsAllowPeerQuery(
      windowsSystem.user.sid,
      windowsSystem.serviceSid,
    );
    // The host keeps standard error in the service's log, where an
    // administrator reads what the service could not set up.
    stderr.writeln(
      'system mode for ${windowsSystem.user.sid}: debug privilege '
      '${hardening['debugPrivilege']}, peer query ${hardening['peerQuery']}',
    );
  }

  // The first line raw: an in-app service's admin frames follow it on the
  // same input, which the line modes read as lines.
  final input = _FirstLine(stdin);
  final lines = StreamIterator(
    input.rest.transform(utf8.decoder).transform(const LineSplitter()),
  );
  final TomSecretsHandover handover;
  final TomSecretsBootstrap bootstrap;
  try {
    final line = await input.line;
    if (line == null) throw const _Refused('no handover');
    // An admin's identity helper (`tsm`, which links no post-quantum code):
    // the two primitives, one JSON line in and one out, until the input
    // ends. No secret of a vault passes it.
    final first = jsonDecode(line);
    final isHelper =
        first is Map && first[tomSecretsIdentityHelperHandover] != null;
    // Started as a helper, it runs nothing else (a system install holds no
    // key then).
    if (helperOnly && !isHelper) throw const _Refused('not a helper handover');
    if (isHelper) {
      while (await lines.moveNext()) {
        Object? request;
        try {
          request = jsonDecode(lines.current);
        } on FormatException {
          request = null;
        }
        stdout.writeln(
          jsonEncode(
            await tomSecretsIdentityHelperAnswer(request, more: _releaseHash),
          ),
        );
        await stdout.flush();
      }
      exit(0);
    }
    // `tsm doctor --update` and `tsm state rollback` (protocol.md 6.31):
    // the state versions this executable reads and the data directory's
    // manifest; the rollback of the last migration (no service of the data
    // directory may run). Then it ends.
    if (first is Map && first['stateVersions'] is Map) {
      stdout.writeln(
        jsonEncode(
          await _stateVersions((first['stateVersions'] as Map).cast()),
        ),
      );
      await stdout.flush();
      exit(0);
    }
    if (first is Map && first['stateRollback'] is Map) {
      stdout.writeln(
        jsonEncode(
          await _stateRollback((first['stateRollback'] as Map).cast()),
        ),
      );
      await stdout.flush();
      exit(0);
    }
    // `tsm start --state-from` (protocol.md 6.31): the restore mode puts a
    // replaced instance's sealed state into its empty data directory with
    // this instance's cloud identity, then ends.
    if (first is Map && first['stateRestore'] is Map) {
      stdout.writeln(
        jsonEncode(
          await _restoreState((first['stateRestore'] as Map).cast(), system),
        ),
      );
      await stdout.flush();
      exit(0);
    }
    // `tsm pair`: the pairing mode sets the machine up and ends.
    final pairing = TomSecretsPairingHandover.fromJson(first);
    if (pairing != null) {
      if (system != null &&
          !_samePath(pairing.dataDirectory, system.dataDirectory)) {
        throw _Refused(
          'a system-installed service sets up only the user\'s own data '
          'directory (${system.dataDirectory})',
        );
      }
      // `tsm pair --system` (Windows): the keys go into the system
      // service's own key store, not into the user's keychain.
      final TomSecretStore? keychain;
      if (pairing.keyStore case final file?) {
        keychain = TomSecretsFileSecretStore(file);
      } else {
        // The service's own keychain item (macOS), the one the service
        // started from this data directory reads.
        final store = await tomSecretsServiceKeychain(pairing.dataDirectory);
        final available = switch (store) {
          final TomSecretStoreAvailability a => await a.isAvailable(),
          _ => true,
        };
        keychain = available ? store : null;
      }
      final code = await tomSecretsRunPairingMode(
        pairing,
        lines: lines,
        answer: (m) => stdout.writeln(jsonEncode(m)),
        keychain: keychain,
        systemIdentityKey: systemKey,
      );
      await stdout.flush();
      exit(code);
    }
    // `tsm enroll` / `tsm start` with a token (protocol.md 6.27): the
    // enrollment mode sets a workload machine up to join a server group.
    final enrollment = TomSecretsEnrollHandover.fromJson(first);
    if (enrollment != null) {
      if (system != null &&
          !_samePath(enrollment.dataDirectory, system.dataDirectory)) {
        throw _Refused(
          'a system-installed service enrolls only the user\'s own data '
          'directory (${system.dataDirectory})',
        );
      }
      final code = await tomSecretsRunEnrollMode(
        enrollment,
        lines: lines,
        answer: (m) => stdout.writeln(jsonEncode(m)),
        systemIdentityKey: systemKey,
      );
      await stdout.flush();
      exit(code);
    }
    // `tsm invite` (protocol.md 6.19): the invitation mode admits this
    // device to a tsm server and writes the realm's primary, then ends.
    final invitation = TomSecretsInvitationHandover.fromJson(first);
    if (invitation != null) {
      if (system != null &&
          !_samePath(invitation.dataDirectory, system.dataDirectory)) {
        throw _Refused(
          'a system-installed service takes invitations only for the user\'s '
          'own data directory (${system.dataDirectory})',
        );
      }
      final code = await tomSecretsRunInvitationMode(
        invitation,
        lines: lines,
        answer: (m) => stdout.writeln(jsonEncode(m)),
      );
      await stdout.flush();
      exit(code);
    }
    handover = TomSecretsHandover.parse(line);
    // A system-installed service starts only with the user's own bootstrap
    // in the user's own data directory (the environment does not move it).
    if (system != null &&
        !_samePath(handover.bootstrap, system.bootstrapPath)) {
      throw _Refused(
        'the system install\'s service serves only this account\'s own '
        'folders (${system.bootstrapPath}); the data directory tsm names '
        '(TSM_DATA_DIR) is another (${handover.bootstrap}): unset '
        'TSM_DATA_DIR, or name another service with TSM_SERVICE or '
        '--service',
      );
    }
    if (windowsSystem != null &&
        !_samePath(handover.bootstrap, windowsSystem.bootstrapPath)) {
      throw _Refused(
        'the system install\'s service serves only its user\'s own '
        'folders (${windowsSystem.bootstrapPath}); the data directory tsm '
        'names (TSM_DATA_DIR) is another (${handover.bootstrap}): unset '
        'TSM_DATA_DIR, or name another service with TSM_SERVICE or '
        '--service',
      );
    }
    if (handover.inApp && (system != null || windowsSystem != null)) {
      throw const _Refused('a system install runs no in-app service');
    }
    bootstrap = await TomSecretsBootstrap.read(handover.bootstrap);
  } on _Refused catch (e) {
    await answer({
      'status': 'error',
      'code': 'handover',
      'message': e.message,
    }, 2);
  } on Object catch (e) {
    // Only the type: a decoding error's message may quote the handover.
    await answer({
      'status': 'error',
      'code': 'handover',
      'message': e.runtimeType.toString(),
    }, 2);
  }

  final runtime = system != null
      // The user's own runtime directory, from the account.
      ? system.runtime
      : windowsSystem != null
      // The served user's runtime directory, which the install grants this
      // service's account.
      ? windowsSystem.runtime
      : bootstrap.runtimeDirectory == null
      ? TomSecretsRuntime.current()
      : TomSecretsRuntime(
          bootstrap.runtimeDirectory!,
          transport: Platform.isWindows
              ? TomSecretsTransport.tcp
              : TomSecretsTransport.unix,
        );
  // The service's own keychain (macOS: one item trusting the service
  // alone; the legacy items moved into it in the user's data directory).
  var migrated = const <String>[];
  final keychain =
      windowsSystem?.keyStore ??
      await tomSecretsServiceKeychain(
        bootstrap.dataDirectory,
        migrated: (handles) => migrated = handles,
      );
  final lookup = tomSecretsLookupExecutables(Platform.resolvedExecutable);
  final measurer = TomSecretsSystemPeerMeasurer();
  final inApp = handover.inApp;
  final TomSecretsService service;
  try {
    service = await TomSecretsService.launch(
      TomSecretsServiceConfig(
        runtime: runtime,
        bootstrap: bootstrap,
        adminKey: handover.adminKey,
        peerMeasurer: measurer,
        inApp: inApp,
        // Its own operational log: a standalone service of the user may
        // write `service.log` at the same time.
        log: inApp
            ? TomSecretsLog(
                '${bootstrap.dataDirectory}${Platform.pathSeparator}'
                'service-app.log',
                level: bootstrap.logLevel,
              )
            : null,
        // The OS keychain, for the device key's `keychain` and `auto` modes
        // (not available in a session without one: `auto` then takes the
        // vault, `keychain` refuses the start), and the GitHub token of each
        // vault repository.
        keychain: keychain,
        harden: () => hardening,
        // Server mode: the memory lock, the ptrace scope, swap (tsm_vuln28).
        serverHardening: tomSecretsHardenServer,
        // Only tsm and the manager app administer it (protocol.md 6.1).
        adminExecutables: tomSecretsAdminExecutables(
          Platform.resolvedExecutable,
          bootstrap,
        ),
        // The browser host, the helpers and the Windows passkey plugin
        // beside it (protocol.md 5.5, 5.8).
        browserHostExecutables: lookup.browserHosts,
        helperExecutables: lookup.helpers,
        passkeyPluginExecutables: lookup.passkeyPlugins,
        // The Safari extension's way in (macOS, the team-signed app): the
        // client endpoint in the app's App Group container too.
        groupClientSocket: tomSecretsAppGroupClientSocketFor(
          Platform.resolvedExecutable,
        ),
        // A node service (K-A, Linux): the pods' client endpoint, their
        // peers named through the node's kubelet.
        kubernetes: Platform.isLinux
            ? TomSecretsKubernetesNode.fromEnvironment(Platform.environment)
            : null,
        // A Docker host (D-A, Linux): the containers' client endpoint, their
        // peers named through the host's Docker Engine.
        docker: Platform.isLinux
            ? TomSecretsDockerHost.fromEnvironment(Platform.environment)
            : null,
        // The Secrets Store CSI driver's provider (K-B, Linux): beside the
        // pods' endpoint, with TSM_CSI_SOCKET.
        csi: Platform.isLinux
            ? TomSecretsCsiConfig.fromEnvironment(Platform.environment)
            : null,
        // The network gateway (L-B): off unless TSM_GATEWAY_LISTEN is set.
        gateway: TomSecretsGatewayConfig.fromEnvironment(Platform.environment),
        // The operations listener (/health, /ready, /v1/version,
        // /metrics): off unless TSM_METRICS_LISTEN is set.
        metricsListen: tomSecretsMetricsListen(Platform.environment),
        // The identity key's secret: a system install's, read before the
        // group was dropped, else this platform's store (the macOS
        // keychain, DPAPI on Windows, the file on Linux).
        identityKey: systemKey,
        // A Windows system install seals it to the TPM (a non-exportable key
        // of its account), else keeps it in its data directory, which only
        // its account and SYSTEM reach.
        identityStore: windowsSystem != null
            ? TomSecretsTpmIdentityStore()
            : systemKey == null && !bootstrap.identityKeyInFile
            ? tomSecretsPlatformIdentityStore(
                dataDirectory: bootstrap.dataDirectory,
              )
            : null,
        agentPipe: windowsSystem?.agentPipe ?? TomSecretsRuntime.agentPipe,
        windowsSystem: windowsSystem,
      ),
    );
  } on TomSecretsAlreadyRunning {
    await answer({'status': 'already_running'}, 3);
  } on TomSecretsRuntimeException catch (e) {
    await answer({
      'status': 'error',
      'code': 'runtime',
      'message': e.message,
    }, 4);
  } on TomSecretsDeviceKeyException catch (e) {
    await answer({
      'status': 'error',
      'code': 'device_key',
      'message': e.message,
    }, 5);
  } on TomSecretsDataDirectoryException catch (e) {
    await answer({
      'status': 'error',
      'code': 'data_directory',
      'message': e.message,
    }, 8);
  } on TomSecretsIdentityKeyUnavailable catch (e) {
    // Its store does not give it (a locked keychain, a refused prompt): it
    // is never replaced silently.
    await answer({
      'status': 'error',
      'code': 'identity',
      'message': e.message,
    }, 9);
  } on TomSecretsStateVersionException catch (e) {
    // A state a newer service wrote (protocol.md 6.31): not read, not
    // changed; tsm state rollback puts back the state before that update.
    await answer({
      'status': 'error',
      'code': 'state_version',
      'component': e.component,
      'found': e.found,
      'known': e.known,
      'message': e.message,
    }, 10);
  } on FileSystemException catch (e) {
    // The identity key in the data directory cannot be read: it is never
    // replaced silently (protocol.md 6.1).
    await answer({
      'status': 'error',
      'code': 'identity',
      'message': e.message,
    }, 9);
  }

  if (migrated.isNotEmpty) {
    // Counted, never named: the handles name vaults and repositories.
    service.log.info('keychain_migrated', {'items': migrated.length});
  }

  // The starter pins the identity key this line names: it comes through
  // the pipe of the process it started, which nothing else writes to.
  stdout.writeln(
    jsonEncode({
      'status': 'ready',
      'identity': base64.encode(service.identityKey),
    }),
  );
  await stdout.flush();

  // The in-app service: the app that started it, the parent, is its one
  // admin, over the pipes; the service stops when they end.
  if (inApp) {
    final parent = tomSecretsProcessInfo(pid)?.parentPid;
    service.attachInApp(
      TomSecretsStreamByteChannel(input.rest, stdout),
      measured: parent == null
          ? const TomSecretsPeerRefused('unidentifiable', 'no parent')
          : measurer.measureProcess(parent),
    );
  }

  // Started by the Windows service host: it stops the service by closing
  // the service's standard input.
  if (windowsSystem != null) {
    unawaited(() async {
      while (await lines.moveNext()) {}
      await service.stop();
    }());
  }

  final signals = <StreamSubscription<ProcessSignal>>[
    ProcessSignal.sigint.watch().listen((_) => unawaited(service.stop())),
    if (!Platform.isWindows) ...[
      // The drain (protocol.md 6.31): no new connection, open requests
      // finish for up to 10 seconds; a second SIGTERM stops at once.
      ProcessSignal.sigterm.watch().listen((_) => unawaited(service.drain())),
      ProcessSignal.sighup.watch().listen((_) => unawaited(service.stop())),
    ],
  ];
  await service.done;
  for (final s in signals) {
    await s.cancel();
  }
  exit(0);
}

/// A handover this service refuses on purpose: its [message] says why and
/// what to do, and is answered as it is.
final class _Refused implements Exception {
  const _Refused(this.message);

  /// Why, and what to do.
  final String message;
}

/// Whether [a] and [b] name the same place.
bool _samePath(String a, String b) =>
    File(a).absolute.uri.normalizePath().path ==
    File(b).absolute.uri.normalizePath().path;

/// The first line of [input] (null when it ends before one), and the bytes
/// after it as they come.
final class _FirstLine {
  _FirstLine(Stream<List<int>> input) {
    _subscription = input.listen(
      _data,
      onError: _rest.addError,
      onDone: () {
        if (!_line.isCompleted) {
          _line.complete(
            _buffer.isEmpty ? null : utf8.decode(_buffer.takeBytes()),
          );
        }
        unawaited(_rest.close());
      },
    );
    _rest.onListen = _subscription.resume;
    _rest.onPause = _subscription.pause;
    _rest.onResume = _subscription.resume;
    _rest.onCancel = _subscription.cancel;
  }

  late final StreamSubscription<List<int>> _subscription;
  final Completer<String?> _line = Completer();
  final StreamController<List<int>> _rest = StreamController();
  final BytesBuilder _buffer = BytesBuilder(copy: false);

  /// The first line.
  Future<String?> get line => _line.future;

  /// What follows it.
  Stream<List<int>> get rest => _rest.stream;

  void _data(List<int> bytes) {
    if (_line.isCompleted) {
      _rest.add(bytes);
      return;
    }
    final end = bytes.indexOf(0x0a);
    if (end < 0) {
      _buffer.add(bytes);
      return;
    }
    _buffer.add(bytes.sublist(0, end));
    _line.complete(utf8.decode(_buffer.takeBytes()));
    if (end + 1 < bytes.length) _rest.add(bytes.sublist(end + 1));
    // Until someone reads the rest.
    if (!_rest.hasListener) _subscription.pause();
  }
}

/// `release.hash` of the helper mode (`tsm release sign --file`,
/// protocol.md 6.31): the pinned state of `{file}` as a member records it
/// (7.3), its SHA-256, with `withFolder` its folder's digest too
/// (`<sha256> folder:<sha256>`, for a program the user can write beside).
Future<Map<String, Object?>?> _releaseHash(Map<Object?, Object?> r) async {
  if (r['op'] != 'release.hash') return null;
  final file = r['file'];
  if (file is! String) return {'error': 'malformed'};
  final state = tomSecretsPinnedState(
    File(file).absolute.path,
    TomSecretsFileHashes(),
    canWrite: (_) => r['withFolder'] == true,
  );
  return state == null
      ? {'error': 'unreadable'}
      : {'hash': state, 'path': File(file).absolute.path};
}

/// The restore mode (`tsm start --state-from`, protocol.md 6.31): the
/// sealed state at `{from}` (a store) opened with this instance's cloud
/// identity (the KMS at `{endpoint}` when named) and written into
/// `{dataDirectory}`, which must hold no state yet. Answers `{restored,
/// member, files, sealedAt}` or `{error, message}`.
Future<Map<String, Object?>> _restoreState(
  Map<String, Object?> r,
  TomSecretsSystemMode? system,
) async {
  final dir = r['dataDirectory'];
  final from = r['from'];
  final endpoint = r['endpoint'];
  if (dir is! String || from is! String) {
    return {'error': 'format', 'message': 'dataDirectory and from'};
  }
  if (system != null && !_samePath(dir, system.dataDirectory)) {
    return {
      'error': 'format',
      'message':
          'a system-installed service restores only its own data '
          'directory',
    };
  }
  try {
    final uri = endpoint is String ? Uri.parse(endpoint) : null;
    final data = await TomSecretsStateStore.parse(from).read();
    if (data == null) {
      return {'error': 'store', 'message': 'no sealed state at $from'};
    }
    final opened = await tomSecretsOpenSealedState(data, endpoint: uri);
    await tomSecretsRestoreState(dir, opened.files);
    return {
      'restored': true,
      'member': opened.header.member,
      'files': opened.files.length,
      'sealedAt': opened.header.created.toIso8601String(),
    };
  } on TomSecretsSealedStateException catch (e) {
    return {'error': e.reason, 'message': e.message};
  }
}

/// The state versions this executable reads, its version, and the manifest
/// of the data directory the request names (null when it has none).
Future<Map<String, Object?>> _stateVersions(Map<String, Object?> m) async {
  final dir = m['dataDirectory'];
  TomSecretsStateManifest? manifest;
  if (dir is String) {
    try {
      manifest = await TomSecretsStateManifest.read(dir);
    } on Object catch (e) {
      return {'error': 'manifest', 'message': '$e'};
    }
  }
  return {
    'versions': tomSecretsServiceVersions(),
    'known': tomSecretsKnownStateVersions,
    'manifest': manifest?.toJson(),
  };
}

/// Rolls the data directory the request names back to the state before its
/// last migration; refused while a service of it runs.
Future<Map<String, Object?>> _stateRollback(Map<String, Object?> m) async {
  final dir = m['dataDirectory'];
  if (dir is! String) return {'error': 'malformed', 'message': 'no folder'};
  final runtime = TomSecretsRuntime.current();
  var held = false;
  var running = false;
  try {
    running = await runtime.inAppRunning();
    if (!running) {
      await runtime.acquire();
      held = true;
    }
  } on TomSecretsAlreadyRunning {
    running = true;
  } on Object {
    // No runtime directory to lock (none was ever made): nothing runs.
  }
  if (running) {
    return {
      'error': 'running',
      'message':
          'a service of this data directory runs: stop it first (tsm stop)',
    };
  }
  try {
    final done = await tomSecretsStateRollback(dir);
    return {
      'rolledBack': true,
      'restored': done.restored,
      'service': done.service,
      'stateVersion': done.stateVersion,
    };
  } on StateError catch (e) {
    return {'error': 'nothing', 'message': e.message};
  } finally {
    if (held) await runtime.release();
  }
}
