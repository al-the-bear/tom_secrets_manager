// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A demo installation for the service's tests: a primary vault naming a
/// second vault, both `file:` vaults under demo keys, a bootstrap, a
/// runtime directory. Demo data only.
library;

import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart';
import 'package:tom_github_api/testing.dart' show FakeGitHubServer;
import 'package:tom_kdbx_store/tom_kdbx_store.dart';
import 'package:tom_secrets_core/confidential_testing.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

/// The primary's demo master password.
const primaryPassword = 'primary-demo-pw';

/// The team vault's demo password.
const teamPassword = 'team-demo-pw';

/// The floor's Argon2id (`tomSecretsKdfFloor`), the lightest a vault may
/// have, so a test opens a vault quickly.
const testArgon2 = KdbxArgon2(
  type: KdbxArgon2Type.argon2id,
  memory: 19 << 20,
  iterations: 2,
);

/// Allows every value (the tests of the endpoint, not of the allow list).
final class AllowAllPolicy
    implements
        TomSecretsAccessPolicy,
        TomSecretsLookupPolicy,
        TomSecretsGenerationPolicy,
        TomSecretsEntryRequestPolicy {
  /// The policy.
  const AllowAllPolicy();

  @override
  Future<TomSecretsAccess> decideEntryRequest(
    TomSecretsAccessBatch batch, {
    required String reference,
    required String store,
  }) async => const TomSecretsAccessAllowed();

  @override
  Future<TomSecretsAccess> decideGeneration(
    TomSecretsAccessBatch batch,
    TomSecretsGenerationAsk ask,
  ) async => const TomSecretsAccessAllowed();

  @override
  Future<List<TomSecretsAccess>> check(TomSecretsAccessBatch batch) async => [
    for (final _ in batch.items) const TomSecretsAccessAllowed(),
  ];

  @override
  Future<TomSecretsCoverage> coverage(
    TomSecretsIdentity identity, {
    String? clientTokenHash,
    required ({String store, String uuid})? Function(String reference) entryOf,
  }) async => TomSecretsCoverage(covers: (_, _) => true, hasAllowGrant: true);
}

/// The identity of this process, for the tests' TCP runs on Linux and
/// macOS: TCP is the Windows transport, and a TCP connection there carries
/// no peer credentials, so the system measurer refuses it; the tests' client
/// is this process.
final class SelfPeerMeasurer implements TomSecretsPeerMeasurer {
  /// The measurer.
  const SelfPeerMeasurer();

  @override
  Future<TomSecretsPeerMeasurement> measure(Socket socket) async =>
      TomSecretsPeerMeasured(tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!));
}

/// The arguments a Chromium browser starts the browser host with for the
/// extension [id].
List<String> chromiumHostArgs(String id) => ['chrome-extension://$id/'];

/// The arguments Firefox starts the browser host with for the product's
/// extension.
const List<String> firefoxHostArgs = [
  '/home/demo/.mozilla/native-messaging-hosts/net.tom.secrets.json',
  tomSecretsFirefoxExtensionId,
];

/// This process (or the [inner] measurer's peer) measured with [args] in
/// place of its own: the arguments a browser starts the browser host with,
/// which name the calling extension (protocol.md 5.5).
final class ArgsPeerMeasurer implements TomSecretsPeerMeasurer {
  /// The measurer.
  ArgsPeerMeasurer(
    this.args, [
    TomSecretsPeerMeasurer? inner,
    this.parentArgs,
    this.parentUnread = false,
  ]) : inner = inner ?? TomSecretsSystemPeerMeasurer();

  /// The arguments answered.
  final List<String> args;

  /// The parent's (the browser's) arguments answered instead of its own,
  /// or null.
  final List<String>? parentArgs;

  /// Whether the parent's arguments are answered as unread.
  final bool parentUnread;

  /// What measures the peer.
  final TomSecretsPeerMeasurer inner;

  @override
  Future<TomSecretsPeerMeasurement> measure(Socket socket) async {
    final m = await inner.measure(socket);
    if (m is! TomSecretsPeerMeasured) return m;
    final i = m.identity;
    return TomSecretsPeerMeasured(
      TomSecretsIdentity(
        kind: i.kind,
        exe: i.exe,
        args: args,
        cwd: i.cwd,
        uid: i.uid,
        pid: i.pid,
        exeHash: i.exeHash,
        interpreter: i.interpreter,
        script: i.script,
        scriptHash: i.scriptHash,
        packageRoot: i.packageRoot,
        parent: parentUnread
            ? {'exe': i.parent?['exe'] ?? '/usr/bin/demo-browser'}
            : parentArgs == null
            ? i.parent
            : {
                'exe': i.parent?['exe'] ?? '/usr/bin/demo-browser',
                'args': parentArgs,
              },
        complete: i.complete,
      ),
      binding: m.binding,
    );
  }
}

/// This process (or the [inner] measurer's peer) measured as the program
/// [exe] names, which the test changes between connections: the manager
/// app and `tsm` as two admin programs (protocol.md 6.2).
final class ProgramPeerMeasurer implements TomSecretsPeerMeasurer {
  /// The measurer.
  ProgramPeerMeasurer(this.exe, [TomSecretsPeerMeasurer? inner])
    : inner = inner ?? TomSecretsSystemPeerMeasurer();

  /// The executable the next connections are measured as.
  String exe;

  /// What measures the peer.
  final TomSecretsPeerMeasurer inner;

  @override
  Future<TomSecretsPeerMeasurement> measure(Socket socket) async {
    final m = await inner.measure(socket);
    if (m is! TomSecretsPeerMeasured) return m;
    final i = m.identity;
    return TomSecretsPeerMeasured(
      TomSecretsIdentity(
        kind: 'exe',
        exe: exe,
        args: i.args,
        cwd: i.cwd,
        uid: i.uid,
        pid: i.pid,
        parent: i.parent,
        complete: i.complete,
      ),
      binding: m.binding,
    );
  }
}

/// An idle source the test sets.
final class FakeIdle implements TomSecretsIdleSource {
  /// The idle time answered (null: headless).
  Duration? idle = Duration.zero;

  /// How often the service asked (each a check of its lock policy).
  int asked = 0;

  @override
  Future<Duration?> idleTime() async {
    asked++;
    return idle;
  }

  /// Waits until the service asked [checks] more times from now: that many
  /// checks of its lock policy have run, however slowly the machine goes.
  Future<void> checked([int checks = 2]) async {
    final target = asked + checks;
    final end = DateTime.now().add(const Duration(seconds: 60));
    while (asked < target) {
      if (DateTime.now().isAfter(end)) {
        throw StateError('the service did not check its lock policy');
      }
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
  }
}

/// Waits until [done] holds (polled every 20 ms), up to [within]; [what]
/// names it when it does not. For tests that wait on what the service does
/// in its own time: a slow machine waits longer, never fails sooner.
Future<void> waitUntil(
  bool Function() done,
  String what, {
  Duration within = const Duration(seconds: 60),
}) async {
  final end = DateTime.now().add(within);
  while (!done()) {
    if (DateTime.now().isAfter(end)) {
      throw StateError('timed out waiting until $what');
    }
    await Future<void>.delayed(const Duration(milliseconds: 20));
  }
}

KdbxEntry addDemoEntry(
  KdbxFile file,
  List<String> path,
  String title,
  String pw,
) {
  var group = file.body.rootGroup;
  for (final name in path) {
    group =
        group.groups.where((g) => g.name.get() == name).firstOrNull ??
        file.createGroup(parent: group, name: name);
  }
  final entry = KdbxEntry.create(file, group)
    ..setString(KdbxKeyCommon.TITLE, PlainValue(title))
    ..setString(KdbxKeyCommon.PASSWORD, ProtectedValue.fromString(pw));
  group.addEntry(entry);
  return entry;
}

/// A demo installation in a temporary directory (the system's temp: a Unix
/// socket path is limited to 104 bytes on macOS, which the workspace path
/// exceeds).
/// The check of who answers (protocol.md 6.0) for a test that runs
/// Windows' TCP transport on another OS, where the owner of a TCP
/// connection cannot be measured: handed facts that pass. The check itself
/// is tested in `tom_secrets_client` and, with the built service, in
/// process_test.dart.
const tcpAnywhereTrust = TomSecretsServiceTrust(inspector: _PassingFacts());

final class _PassingFacts implements TomSecretsEndpointInspector {
  const _PassingFacts();

  @override
  TomSecretsEndpointFacts files(TomSecretsRuntime runtime) =>
      TomSecretsEndpointFacts(
        operatingSystem: 'linux',
        ownUser: 1000,
        ownPid: pid,
        directory: (owner: 1000, mode: 448, type: 'directory'),
        socket: (owner: 1000, mode: 384, type: 'socket'),
        peer: TomSecretsServicePeer(pid: pid, user: 1000, executable: null),
      );

  @override
  TomSecretsEndpointFacts withPeer(TomSecretsEndpointFacts f, Socket s) => f;
}

/// The tests' admin connections check the identity key of the service
/// they started themselves with the real primitives, and pin it as it
/// presents itself (the pins are tested in identity_key_test.dart).
void trustTestServices() =>
    TomSecretsServiceTrust.fallbackIdentity ??= TomSecretsIdentityTrust(
      pins: TomSecretsMemoryPins(),
      crypto: const TomSecretsPqcIdentityCrypto(),
      pinOnFirstUse: true,
    );

/// The transport the service uses on this platform: Unix sockets on Linux
/// and macOS, localhost TCP on Windows.
final TomSecretsTransport demoTransport = Platform.isWindows
    ? TomSecretsTransport.tcp
    : TomSecretsTransport.unix;

final class Demo {
  Demo._(this.dir, [this._teamDir]);

  final String? _teamDir;

  /// Makes the vaults and the bootstrap.
  static Future<Demo> create({
    TomSecretsDeviceKeyMode deviceKey = TomSecretsDeviceKeyMode.keyfile,
    // Where the team vault is written (a folder another machine shares, the
    // kind check's); default beside the primary.
    Directory? teamIn,
    // More entries of the team vault (an environment profile's test).
    void Function(KdbxFile team)? team,
  }) async {
    trustTestServices();
    final dir = Directory.systemTemp.createTempSync('tsm');
    addTearDown(() {
      // A service started from this installation (the real binary too)
      // kept its identity key and its own item in the login keychain
      // (macOS): removed with it.
      tomSecretsDeleteDataDirectoryKeychainItems('${dir.path}/data');
      if (dir.existsSync()) dir.deleteSync(recursive: true);
    });
    final demo = Demo._(dir.path, teamIn?.path);
    final teamVault = tomSecretsNewVault(
      Credentials(ProtectedValue.fromString(teamPassword)),
      'team',
      argon2: testArgon2,
    );
    addDemoEntry(teamVault, ['Api'], 'Token', 'demo-api-token');
    team?.call(teamVault);
    await File(demo.teamPath).writeAsBytes(await teamVault.save());

    final primary = tomSecretsNewVault(
      Credentials(ProtectedValue.fromString(primaryPassword)),
      'primary',
      argon2: testArgon2,
    );
    addDemoEntry(primary, ['Db'], 'Main', 'demo-db-pw');
    TomSecretsPrimaryVaults(primary).put(
      TomSecretsVaultKeys(
        name: 'team',
        locator: 'file:${demo.teamPath}',
        password: teamPassword,
      ),
    );
    await File(demo.primaryPath).writeAsBytes(await primary.save());
    demo.bootstrap = TomSecretsBootstrap(
      primary: 'file:${demo.primaryPath}',
      dataDirectory: '${dir.path}/data',
      deviceKey: deviceKey,
    );
    return demo;
  }

  /// **[C]** Another device on the same vault files as [first] (its own
  /// runtime and data directories, device container and admin key): the
  /// guided rotation's second machine.
  static Demo sameFilesAs(Demo first) {
    final dir = Directory.systemTemp.createTempSync('tsm');
    addTearDown(() {
      // A service started from this installation (the real binary too)
      // kept its identity key and its own item in the login keychain
      // (macOS): removed with it.
      tomSecretsDeleteDataDirectoryKeychainItems('${dir.path}/data');
      if (dir.existsSync()) dir.deleteSync(recursive: true);
    });
    return Demo._(dir.path)
      ..bootstrap = TomSecretsBootstrap(
        primary: first.bootstrap.primary,
        dataDirectory: '${dir.path}/data',
        deviceKey: first.bootstrap.deviceKey,
      );
  }

  /// The directory.
  final String dir;

  /// The primary vault's file.
  String get primaryPath => '$dir/primary.kdbx';

  /// The team vault's file.
  String get teamPath => '${_teamDir ?? dir}/team.kdbx';

  /// The bootstrap.
  late TomSecretsBootstrap bootstrap;

  /// The admin key the tests start the service with.
  final Uint8List adminKey = tomSecretsRandomBytes();

  /// The idle source.
  final FakeIdle idle = FakeIdle();

  /// A runtime directory of [transport]: by default the platform's (Unix
  /// sockets on Linux and macOS, localhost TCP on Windows, as the service
  /// itself chooses).
  TomSecretsRuntime runtime([TomSecretsTransport? transport]) =>
      TomSecretsRuntime('$dir/run', transport: transport ?? demoTransport);

  /// Starts a service, by default on the platform's transport.
  Future<TomSecretsService> start({
    TomSecretsTransport? transport,
    // Null: the service's own approvals and grants.
    TomSecretsAccessPolicy? policy = const AllowAllPolicy(),
    TomSecretStore? keychain,
    Duration Function(int)? authDelay,
    TomSecretsPeerMeasurer? peerMeasurer,
    Set<String>? adminExecutables,
    Set<String>? browserHostExecutables,
    Set<String>? helperExecutables,
    Set<String>? passkeyPluginExecutables,
    String? groupClientSocket,
    Duration? lastUsedInterval,
    http.Client? githubClient,
    // Derived credentials (protocol.md 5.2): the fake STS and GitHub.
    http.Client? deriveClient,
    http.Client? workloadClient,
    TomSecretsCodeSigning? codeSigning,
    TomSecretsImageSignatures? imageSignatures,
    Map<String, String>? workloadEnvironment,
    Duration sealedStateInterval = const Duration(seconds: 30),
    Uri? stsEndpoint,
    // The audit's minute and its repository interval (protocol.md 7.7).
    Duration auditTick = const Duration(minutes: 1),
    Duration auditRepoInterval = const Duration(minutes: 5),
    DateTime Function()? clock,
    Duration refreshTick = const Duration(minutes: 1),
    Duration runtimeCheck = const Duration(seconds: 30),
    TomSecretsGitRemoteFor? githubRemoteFor,
    TomSecretsCommitReaderFor? githubReaderFor,
    String host = 'demo-host',
    Duration approverLinkRetry = const Duration(milliseconds: 100),
    Duration linkKeepalive = tomSecretsLinkKeepaliveInterval,
    TomSecretsRateLimitSettings rateLimits =
        const TomSecretsRateLimitSettings(),
    DateTime Function()? rateLimitClock,
    String? knownHostsFile,
    String agentPipe = TomSecretsRuntime.agentPipe,
    TomSecretsRelay Function(String relay, String? token)? linkRelayFor,
    bool inApp = false,
    TomSecretsRemoteAdminLimits Function()? remoteAdminLimits,
    // A small Argon2id for the quick unlock's PIN, so tests run quickly.
    TomSecretsPinKdf quickUnlockKdf = const TomSecretsPinKdf(
      memoryKiB: 256,
      iterations: 1,
    ),
    // The arguments the measured peer is given: a browser host's, naming
    // its extension (null: its own).
    List<String>? peerArgs,
    // The browser's (the peer's parent's) arguments, or none read.
    List<String>? peerParentArgs,
    bool peerParentUnread = false,
    bool developmentBuild = false,
    Duration waitingRefresh = const Duration(seconds: 20),
    Duration waitingPublishDelay = const Duration(seconds: 2),
    // Server mode with the tests' identity key, kept in a file.
    bool serverModeIdentityFile = true,
    // A confidential VM (security.md, Measured key release, M2): the fake
    // guest, the approver's trust in the fake chains, the wait.
    TomSecretsConfidentialGuest? confidentialGuest,
    Duration confidentialReleaseTimeout = const Duration(seconds: 30),
    Duration confidentialServerAfter = const Duration(seconds: 30),
    bool fakeConfidentialRoots = false,
    TomSecretsAmdKds? amdKds,
    TomSecretsIntelPcs? intelPcs,
    // Where the identity key is kept (a fake store) and whether a macOS
    // service is ad-hoc signed (protocol.md 6.11).
    TomSecretsIdentitySecretStore? identityStore,
    bool? adHocSigned,
    // The process hardening measured (tsm_vuln28): fakes; null: none run.
    Map<String, bool> Function()? harden,
    TomSecretsServerHardening Function()? serverHardening,
    // A node service (K-A): the pods' endpoint and its measurer.
    TomSecretsKubernetesNode? kubernetes,
    // A Docker host (D-A): the containers' endpoint (its measurer is
    // podMeasurer).
    TomSecretsDockerHost? docker,
    TomSecretsPeerMeasurer? podMeasurer,
    // Its CSI provider (K-B).
    TomSecretsCsiConfig? csi,
    TomSecretsGatewayConfig? gateway,
    // The operations listener (protocol.md 6.32).
    ({InternetAddress address, int port})? metricsListen,
    // How soon a member still enrolling fetches its key file again.
    Duration enrollmentRetry = const Duration(milliseconds: 200),
    // The state versions it runs as (protocol.md 6.31): an older or newer
    // version's, and their migrations.
    Map<String, int> stateVersions = tomSecretsKnownStateVersions,
    List<TomSecretsStateMigration>? stateMigrations,
    Map<String, Object?>? versions,
    // Inside a Nitro enclave (security.md, Measured key release): no
    // endpoint; the sealed state written through the parent.
    bool enclave = false,
    TomSecretsStateStore Function(String locator)? stateStoreFor,
  }) async {
    final measurer =
        peerMeasurer ??
        (transport == TomSecretsTransport.tcp && !Platform.isWindows
            ? const SelfPeerMeasurer()
            : null);
    final service = await TomSecretsService.launch(
      TomSecretsServiceConfig(
        runtime: runtime(transport ?? demoTransport),
        bootstrap: bootstrap,
        adminKey: adminKey,
        idleSource: idle,
        keychain: keychain,
        policy: policy,
        host: host,
        lockCheckInterval: const Duration(milliseconds: 20),
        authDelay: authDelay ?? (n) => Duration(milliseconds: 10 * n),
        peerMeasurer: peerArgs == null
            ? measurer
            : ArgsPeerMeasurer(
                peerArgs,
                measurer,
                peerParentArgs,
                peerParentUnread,
              ),
        adminExecutables: adminExecutables,
        browserHostExecutables: browserHostExecutables,
        developmentBuild: developmentBuild,
        helperExecutables: helperExecutables,
        passkeyPluginExecutables: passkeyPluginExecutables,
        groupClientSocket: groupClientSocket,
        lastUsedInterval: lastUsedInterval,
        githubBaseUrl: FakeGitHubServer.baseUrl,
        githubClient: githubClient,
        deriveClient: deriveClient,
        workloadClient: workloadClient,
        codeSigning: codeSigning,
        imageSignatures: imageSignatures,
        stateVersions: stateVersions,
        stateMigrations: stateMigrations,
        versions: versions,
        workloadEnvironment: workloadEnvironment,
        sealedStateInterval: sealedStateInterval,
        stsEndpoint: stsEndpoint,
        auditTick: auditTick,
        auditRepoInterval: auditRepoInterval,
        clock: clock,
        refreshTick: refreshTick,
        runtimeCheck: runtimeCheck,
        enrollmentRetry: enrollmentRetry,
        githubRemoteFor: githubRemoteFor,
        githubReaderFor: githubReaderFor,
        approverLinkRetry: approverLinkRetry,
        linkKeepalive: linkKeepalive,
        waitingRefresh: waitingRefresh,
        waitingPublishDelay: waitingPublishDelay,
        rateLimits: rateLimits,
        rateLimitClock: rateLimitClock,
        knownHostsFile: knownHostsFile,
        agentPipe: agentPipe,
        linkRelayFor: linkRelayFor,
        quickUnlockKdf: quickUnlockKdf,
        inApp: inApp,
        remoteAdminLimits: remoteAdminLimits,
        serverModeIdentityFile: serverModeIdentityFile,
        identityStore: identityStore,
        adHocSigned: adHocSigned,
        harden: harden,
        serverHardening: serverHardening,
        kubernetes: kubernetes,
        docker: docker,
        csi: csi,
        gateway: gateway,
        metricsListen: metricsListen,
        podMeasurer: podMeasurer,
        enclave: enclave,
        stateStoreFor: stateStoreFor,
        confidentialGuest: confidentialGuest,
        confidentialReleaseTimeout: confidentialReleaseTimeout,
        confidentialServerAfter: confidentialServerAfter,
        // Fake roots: the collateral from the test's own server, or from no
        // server at all (never AMD's or Intel's).
        amdKds:
            amdKds ??
            (fakeConfidentialRoots
                ? TomSecretsAmdKds(base: Uri.parse('http://127.0.0.1:9'))
                : null),
        intelPcs:
            intelPcs ??
            (fakeConfidentialRoots
                ? TomSecretsIntelPcs(
                    base: Uri.parse('http://127.0.0.1:9'),
                    rootCrl: Uri.parse('http://127.0.0.1:9/root.crl'),
                  )
                : null),
        confidentialArks: fakeConfidentialRoots
            ? TomSecretsFakeConfidential.trustedArks
            : tomSecretsAmdArkFingerprints,
        confidentialTdxRoots: fakeConfidentialRoots
            ? TomSecretsFakeConfidential.trustedTdxRoots
            : const {tomSecretsIntelSgxRootFingerprint},
      ),
    );
    addTearDown(service.stop);
    return service;
  }

  /// The environment a client library finds this runtime directory with.
  Map<String, String> clientEnvironment() => {'TSM_RUNTIME_DIR': '$dir/run'};
}
