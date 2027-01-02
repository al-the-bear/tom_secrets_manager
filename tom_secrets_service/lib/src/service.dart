// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The secrets service (part-service): the runtime directory and its lock,
/// the client endpoint (read-only `get`), the admin endpoint (the mutual
/// challenge or `claim`, then unlock, lock, status, subscribe, shutdown),
/// the vaults while unlocked, the device settings container, and the lock
/// policy.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:http/http.dart' as http;
import 'package:tom_core_storage/io.dart' show TomDesktopSecretStore;
import 'package:tom_core_storage/settings.dart';
import 'package:tom_core_storage/tom_core_storage.dart'
    show
        TomContainerNotFoundException,
        TomKeyRequiredException,
        TomTokenRejectedException,
        TomUnreachableException;
import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_crypto/protected_value.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secure_link/tom_secure_link.dart' show TomLinkPublicKey;

import 'access.dart';
import 'agent.dart';
import 'approvals.dart';
import 'approver_links.dart';
import 'audit.dart';
import 'audit_inbox.dart';
import 'bootstrap.dart';
import 'browser_automation.dart';
import 'code_signing.dart';
import 'confidential.dart';
import 'connection.dart';
import 'github_app.dart';
import 'github_opener.dart';
import 'hardening.dart';
import 'identity.dart';
import 'image_signatures.dart';
import 'key_expiry.dart';
import 'csi_provider.dart';
import 'docker.dart';
import 'gateway.dart';
import 'kubernetes.dart';
import 'link_client.dart';
import 'link_server.dart';
import 'lock_policy.dart';
import 'operations.dart';
import 'invitation_mode.dart' show tomSecretsRecordInvitedRealm;
import 'invitation_redeem.dart';
import 'log.dart';
import 'state_versions.dart';
import 'logged_keychain.dart';
import 'peer_identity.dart';
import 'quick_unlock.dart';
import 'relay_links.dart';
import 'remote_admin.dart';
import 'rate_limits.dart';
import 'realms.dart';
import 'sealed_state.dart';
import 'secret_frame.dart';
import 'service_keychain.dart' show tomSecretsFirstRunKeychainHandle;
import 'settings_change.dart';
import 'system_mode.dart' show TomSecretsWindowsSystemMode;
import 'token_check.dart';
import 'split_views.dart';
import 'store_push.dart';
import 'tsm_opener.dart';
import 'vault_set.dart';

part 'service_groups.dart';
part 'service_sealed_state.dart';
part 'service_realms.dart';

/// The service's version, sent in `welcome` and `challenge`.
const String tomSecretsServiceVersion = '0.144.0';

/// **[D]** How often a host pings its approvers over the approval link
/// (protocol.md 9.7); a peer silent for twice that and a fifth is gone.
const Duration tomSecretsLinkKeepaliveInterval = Duration(seconds: 30);

/// **[D]** How long the drain lets open requests finish (protocol.md 6.31).
const Duration tomSecretsDrainTime = Duration(seconds: 10);

/// **[D]** The protocol version this service speaks (section 8): features
/// carry additions; a group tolerates n and n-1 (protocol.md 6.31).
const int tomSecretsProtocolVersion = 1;

/// **[D]** The versions a service reports (protocol.md 6.32): the service,
/// the protocol, its features and the state versions it reads ([states],
/// this version's by default).
Map<String, Object?> tomSecretsServiceVersions({
  Map<String, int> states = tomSecretsKnownStateVersions,
}) => {
  'service': tomSecretsServiceVersion,
  'protocol': tomSecretsProtocolVersion,
  'features': tomSecretsServiceFeatures,
  'state': {
    'container': states['container'],
    'hostKeys': states['hostKeys'],
    'groupKeys': states['groupKeys'],
  },
};

/// The label of the key the device settings container is opened with in
/// server mode (protocol.md 6.11), derived from the service's identity key.
const String tomSecretsServerContainerLabel = 'tsm-server-container-v1';

/// Why server mode (protocol.md 6.11) cannot unlock: `identity_store` (on
/// `production`, the identity key protected only by the user's account: a
/// plain file, Windows DPAPI in the user's scope), `host_keys` (the
/// bootstrap's key file is not this host's `hosts/<host>.tsmx`), ...
final class TomSecretsServerModeException implements Exception {
  /// A refusal [reason] and [message], with the [fix] to name.
  const TomSecretsServerModeException(this.reason, this.message, {this.fix});

  /// The reason.
  final String reason;

  /// What is wrong, for the operator.
  final String message;

  /// What to do about it (`identity_store`: the install that protects the
  /// key), or null.
  final String? fix;

  @override
  String toString() => 'TomSecretsServerModeException($reason): $message';
}

/// What a service is started with.
final class TomSecretsServiceConfig {
  /// A configuration; [adminKey] is the key the starter handed over.
  TomSecretsServiceConfig({
    required this.runtime,
    required this.bootstrap,
    required this.adminKey,
    this.opener,
    this.githubBaseUrl = 'https://api.github.com',
    this.githubWebUrl = 'https://github.com',
    this.githubClient,
    this.stsEndpoint,
    this.deriveClient,
    this.workloadClient,
    this.workloadEnvironment,
    this.auditTick = const Duration(minutes: 1),
    this.auditPushDelay = const Duration(seconds: 3),
    this.auditRepoInterval = const Duration(minutes: 5),
    this.githubRemoteFor,
    this.githubReaderFor,
    this.refreshTick = const Duration(minutes: 1),
    this.runtimeCheck = const Duration(seconds: 30),
    this.enrollmentRetry = const Duration(seconds: 5),
    this.sealedStateInterval = const Duration(seconds: 30),
    DateTime Function()? clock,
    TomSecretsIdleSource? idleSource,
    Future<List<String>> Function()? localAddresses,
    this._keychain,
    this.policy,
    String? host,
    this.lockCheckInterval = const Duration(seconds: 15),
    this.authDelay = tomSecretsAuthDelay,
    this.remoteAdminLimits,
    this.harden,
    this.serverHardening,
    TomSecretsLog? log,
    TomSecretsPeerMeasurer? peerMeasurer,
    this.adminExecutables,
    this.browserHostExecutables,
    this.developmentBuild = tomSecretsDevelopmentBuild,
    this.helperExecutables,
    this.passkeyPluginExecutables,
    this.groupClientSocket,
    this.kubernetes,
    this.docker,
    this.csi,
    this.gateway,
    this.metricsListen,
    this._podMeasurer,
    this.lastUsedInterval,
    this.quickUnlockKdf = const TomSecretsPinKdf(),
    this.approverLinkRetry = const Duration(seconds: 5),
    this.linkKeepalive = tomSecretsLinkKeepaliveInterval,
    this.waitingRefresh = const Duration(seconds: 20),
    this.waitingPublishDelay = const Duration(seconds: 2),
    this.linkRelayFor,
    this.rateLimits = const TomSecretsRateLimitSettings(),
    this.rateLimitClock,
    this.sshAgent = true,
    this.agentPipe = TomSecretsRuntime.agentPipe,
    this.identityStore,
    this.identityKey,
    this.codeSigning,
    this.imageSignatures,
    this.stateVersions = tomSecretsKnownStateVersions,
    this.stateMigrations,
    this.versions,
    this.windowsSystem,
    this.inApp = false,
    this.serverModeIdentityFile = false,
    this.adHocSigned,
    String? knownHostsFile,
    this.realmEngine = false,
    this.realmStartedAt,
    this.enclave = false,
    this.stateStoreFor,
    this.confidentialGuest,
    this.confidentialReleaseTimeout = const Duration(minutes: 10),
    this.confidentialServerAfter = const Duration(seconds: 30),
    this.amdKds,
    this.intelPcs,
    this.confidentialArks = tomSecretsAmdArkFingerprints,
    this.confidentialTdxRoots = const {tomSecretsIntelSgxRootFingerprint},
  }) : knownHostsFile = knownHostsFile ?? tomSecretsDefaultKnownHosts(),
       clock = clock ?? DateTime.now,
       peerMeasurer = peerMeasurer ?? TomSecretsSystemPeerMeasurer(),
       idleSource = idleSource ?? tomSecretsSystemIdleSource(),
       localAddresses = localAddresses ?? tomSecretsLocalAddresses,
       host = host ?? bootstrap.host ?? tomSecretsDefaultHost(),
       log = log ?? TomSecretsLog(bootstrap.logFile, level: bootstrap.logLevel);

  /// **[D]** Where a server on a confidential VM reads its evidence
  /// (security.md, Measured key release, M2); null: configfs-tsm
  /// ([TomSecretsConfigfsTsmGuest.detect]), else Azure's vTPM
  /// ([TomSecretsAzureVtpmGuest.detect]).
  final TomSecretsConfidentialGuest? confidentialGuest;

  /// **[D]** How long a server on a confidential VM waits at its start for
  /// an approver to release its slot key.
  final Duration confidentialReleaseTimeout;

  /// **[D]** How long a server on a confidential VM waits for an approver
  /// device before it asks the tsm server its key file names
  /// (`releaseServer`), and between its asks.
  final Duration confidentialServerAfter;

  /// **[D]** AMD's key distribution service, for the VCEKs and chains a
  /// guest did not hand over; null: AMD's own.
  final TomSecretsAmdKds? amdKds;

  /// **[D]** Intel's PCS, for a TDX quote's collateral (TCB info, QE
  /// identity, revocation lists); null: Intel's own.
  final TomSecretsIntelPcs? intelPcs;

  /// **[D]** The AMD root keys an approver trusts (product → SHA-256
  /// fingerprint): AMD's.
  final Map<String, String> confidentialArks;

  /// **[D]** The Intel roots an approver trusts: the Intel SGX Root CA.
  final Set<String> confidentialTdxRoots;

  /// **[D]** Whether this service runs inside a Nitro enclave (security.md,
  /// Measured key release): it holds no runtime directory and binds no
  /// endpoint; the parent instance runs the client endpoint and forwards
  /// each client with its measured identity
  /// ([TomSecretsService.attachEnclaveClient]).
  final bool enclave;

  /// **[D]** Where the sealed state is written, by its locator (protocol.md
  /// 6.31); default [TomSecretsStateStore.parse]. An enclave writes it
  /// through its parent instance.
  final TomSecretsStateStore Function(String locator)? stateStoreFor;

  /// **[D]** Whether this service is a further realm's engine (protocol.md
  /// 6.15): run inside the default realm's service, which owns the
  /// endpoints, the runtime directory and the lock; it binds nothing and
  /// is reached through the default realm's service.
  final bool realmEngine;

  /// **[D]** A further realm's engine: the start of the default realm's
  /// service it runs inside (`TomSecretsService.startedAt`); null
  /// otherwise.
  final int? realmStartedAt;

  /// **[D]** The configuration of a further realm's engine: [bootstrap]
  /// its own (`TomSecretsBootstrap.forRealm`), [keychain] its own names,
  /// [log] its own, [identityKey] the device's one identity key; no
  /// endpoint, listener or agent of its own.
  TomSecretsServiceConfig forRealm({
    required TomSecretsBootstrap bootstrap,
    required TomSecretStore? keychain,
    required TomSecretsLog log,
    required TomSecretsServiceIdentityKey identityKey,
    required int startedAt,
  }) => TomSecretsServiceConfig(
    runtime: runtime,
    bootstrap: bootstrap,
    adminKey: adminKey,
    opener: opener,
    githubBaseUrl: githubBaseUrl,
    githubWebUrl: githubWebUrl,
    githubClient: githubClient,
    stsEndpoint: stsEndpoint,
    deriveClient: deriveClient,
    workloadClient: workloadClient,
    workloadEnvironment: workloadEnvironment,
    auditTick: auditTick,
    auditPushDelay: auditPushDelay,
    auditRepoInterval: auditRepoInterval,
    githubRemoteFor: githubRemoteFor,
    githubReaderFor: githubReaderFor,
    refreshTick: refreshTick,
    runtimeCheck: runtimeCheck,
    enrollmentRetry: enrollmentRetry,
    sealedStateInterval: sealedStateInterval,
    clock: clock,
    idleSource: idleSource,
    localAddresses: localAddresses,
    keychain: keychain,
    policy: policy,
    host: host,
    lockCheckInterval: lockCheckInterval,
    authDelay: authDelay,
    remoteAdminLimits: remoteAdminLimits,
    harden: harden,
    serverHardening: serverHardening,
    log: log,
    peerMeasurer: peerMeasurer,
    adminExecutables: adminExecutables,
    browserHostExecutables: browserHostExecutables,
    developmentBuild: developmentBuild,
    helperExecutables: helperExecutables,
    passkeyPluginExecutables: passkeyPluginExecutables,
    groupClientSocket: null,
    kubernetes: kubernetes,
    docker: docker,
    csi: null,
    gateway: null,
    metricsListen: null,
    podMeasurer: _podMeasurer,
    lastUsedInterval: lastUsedInterval,
    quickUnlockKdf: quickUnlockKdf,
    approverLinkRetry: approverLinkRetry,
    linkKeepalive: linkKeepalive,
    waitingRefresh: waitingRefresh,
    waitingPublishDelay: waitingPublishDelay,
    linkRelayFor: linkRelayFor,
    rateLimits: rateLimits,
    rateLimitClock: rateLimitClock,
    sshAgent: false,
    agentPipe: agentPipe,
    identityStore: identityStore,
    identityKey: identityKey,
    codeSigning: codeSigning,
    imageSignatures: imageSignatures,
    stateVersions: stateVersions,
    stateMigrations: stateMigrations,
    versions: versions,
    windowsSystem: windowsSystem,
    inApp: false,
    serverModeIdentityFile: serverModeIdentityFile,
    adHocSigned: adHocSigned,
    knownHostsFile: knownHostsFile,
    realmEngine: true,
    realmStartedAt: startedAt,
  );

  /// The runtime directory.
  final TomSecretsRuntime runtime;

  /// The bootstrap file.
  final TomSecretsBootstrap bootstrap;

  /// The admin key (32 bytes).
  final Uint8List adminKey;

  /// Opens and saves vault files; null (the default): `file:` vaults on the
  /// disk and `github:` vaults through the GitHub opener, with the offline
  /// cache in `bootstrap.cacheDirectory` and each repository's token from
  /// the keychain or the primary's vault list.
  final TomSecretsVaultOpener? opener;

  /// GitHub's API, for `github:` vaults.
  final String githubBaseUrl;

  /// GitHub's web endpoints, for the App's device flow (part-key-rotation
  /// §3).
  final String githubWebUrl;

  /// The HTTP client `github:` vaults are fetched through (null: its own).
  final http.Client? githubClient;

  /// The STS endpoint derived AWS credentials are asked from (null: AWS's,
  /// protocol.md 5.2); tests point it at a fake.
  final Uri? stsEndpoint;

  /// How often the audit chain's head is considered for signing, shipped
  /// over the approval link, and the alerts looked at (protocol.md 7.7).
  final Duration auditTick;

  /// How soon after new audit entries they are sent to the approvers
  /// connected over the link (the heads follow at the next tick).
  final Duration auditPushDelay;

  /// How often the audit chain goes into the repository while no approver
  /// is connected, and an approver collects its hosts' batches from there.
  final Duration auditRepoInterval;

  /// The HTTP client derived credentials are asked through (null:
  /// [githubClient], else its own); the GitHub App's token is asked from
  /// [githubBaseUrl].
  final http.Client? deriveClient;

  /// **[D]** The HTTP client enrollment proofs are checked through (STS,
  /// the identity providers' key sets, a cluster's issuer; protocol.md
  /// 6.27), null: its own; tests point it at fakes.
  final http.Client? workloadClient;

  /// **[D]** The environment a machine enrolling by platform identity makes
  /// its proofs from (the platform's endpoints and files; null: this
  /// process's).
  final Map<String, String>? workloadEnvironment;

  /// **[D]** How often a member sealing its state (protocol.md 6.31) looks
  /// whether it changed and seals it again.
  final Duration sealedStateInterval;

  /// The git remote a compaction pushes to (null: GitHub's smart HTTP).
  final TomSecretsGitRemoteFor? githubRemoteFor;

  /// The commit reader a compaction reads with (null: GitHub's REST API).
  final TomSecretsCommitReaderFor? githubReaderFor;

  /// How often the refresh looks for stores that are due; each store is
  /// fetched every `refreshMinutes` (the device settings), or after its
  /// backoff.
  final Duration refreshTick;

  /// **[D]** How often a service with Unix sockets checks that its runtime
  /// directory still holds them (protocol.md 3.1): removed (logind ending
  /// the user's last session, a clean-up of `/tmp`), the directory, the
  /// lock, the endpoints and `service.json` are made again where they were.
  final Duration runtimeCheck;

  /// **[D]** How soon a machine in server mode that holds no key file yet
  /// (still enrolling, protocol.md 6.27) fetches it again: it starts serving
  /// within this of its admission, not at the next refresh.
  final Duration enrollmentRetry;

  /// The time of the refresh and the key-expiry reminders.
  final DateTime Function() clock;

  /// The input idle time (lock mode (b)).
  final TomSecretsIdleSource idleSource;

  /// This machine's network addresses, which its device record keeps for
  /// grant maintenance (default [tomSecretsLocalAddresses]).
  final Future<List<String>> Function() localAddresses;

  final TomSecretStore? _keychain;

  /// **[D]** The OS keychain as this realm sees it (protocol.md 6.15): a
  /// further realm's engine is handed its own; the default realm keeps
  /// today's names (or those its data directory's
  /// `tomSecretsRealmKeychainNamesFile` names), indexed so its items can be
  /// moved and removed with it. Null where no keychain is available.
  late final TomSecretsRealmKeychain? realmKeychain = switch (_keychain) {
    null => null,
    final TomSecretsRealmKeychain own => own,
    final store => TomSecretsRealmKeychain.named(
      store,
      bootstrap.realm,
      tomSecretsReadRealmKeychainNames(bootstrap.dataDirectory) ?? '',
    ),
  };

  /// The OS keychain, or null where none is available; every write and
  /// delete is in the operational log (tsm_do16b), never a value.
  late final TomSecretStore? keychain = realmKeychain == null
      ? null
      : TomSecretsLoggedKeychain(
          realmKeychain!,
          log,
          name: _keychain is TomDesktopSecretStore ? _keychain.service : null,
        );

  /// Who may read a value; null (the default): the service's own approvals
  /// and grants ([TomSecretsApprovals]).
  final TomSecretsAccessPolicy? policy;

  /// This machine's host name.
  final String host;

  /// How often the lock policy is checked.
  final Duration lockCheckInterval;

  /// The delay after a number of failed admin authentications.
  final Duration Function(int failures) authDelay;

  /// The remote admin listener's limits (protocol.md 6.9); null: the
  /// defaults. Tests make them tighter.
  final TomSecretsRemoteAdminLimits Function()? remoteAdminLimits;

  /// Hardens the process at start and answers what it achieved
  /// (`status.hardening`); the binary passes `tomSecretsHardenProcess`, an
  /// in-process service (tests) none.
  final Map<String, bool> Function()? harden;

  /// Server mode only (tsm_vuln28): locks the memory, reads the ptrace
  /// scope and checks swap at start (`status.hardeningWarnings`); the binary
  /// passes `tomSecretsHardenServer`, tests a fake.
  final TomSecretsServerHardening Function()? serverHardening;

  /// The operational log (default `<data>/service.log`).
  final TomSecretsLog log;

  /// Measures the process at the other end of each accepted connection
  /// (part-protocol, the peer identity); default this OS's.
  final TomSecretsPeerMeasurer peerMeasurer;

  /// The real paths of the executables an admin may be (the manager app's,
  /// `tsm`'s; protocol.md 6.1): any other admin is refused even with the
  /// right key (`denied`, `wrong_executable`). The binary always passes the
  /// set; null (an in-process service in tests) does not check.
  final Set<String>? adminExecutables;

  /// The real paths of the browser host (`tsm-browser-host`), the client
  /// `match` and `propose` answer (protocol.md 5.5); null (an in-process
  /// service in tests): any executable of that file name.
  final Set<String>? browserHostExecutables;

  /// Whether server mode (protocol.md 6.11) takes an identity key kept in a
  /// plain file: the tests' services on Linux, never a release start. A
  /// release refuses server mode with such a key, since the device settings
  /// container's key is derived from it.
  final bool serverModeIdentityFile;

  /// Whether this macOS service is ad-hoc signed (its keychain item then
  /// trusts a signature every build changes, protocol.md 6.11); null: read
  /// from its executable's signature ([codeSigning]).
  final bool? adHocSigned;

  /// Whether this service is a development build (`-Dtsm.development=true`,
  /// [tomSecretsDevelopmentBuild]): only then may the device setting
  /// `browserDevelopmentExtension` admit the browser extension's development
  /// build, whose key is public (protocol.md 5.5). A release build admits
  /// the published extensions alone.
  final bool developmentBuild;

  /// **[C]** The real paths of the Windows passkey plugin
  /// (`tsm-passkey-plugin`), which the passkey requests answer as the
  /// browser host's (protocol.md 5.8); null (an in-process service in
  /// tests): any executable of that file name.
  final Set<String>? passkeyPluginExecutables;

  /// **[C]** A second path of the client endpoint (macOS): the socket in
  /// the app's App Group container the sandboxed Safari extension
  /// reaches (`tomSecretsAppGroupClientSocketFor`); null: none.
  final String? groupClientSocket;

  /// **[D]** The node service's Kubernetes settings (K-A, protocol.md
  /// 6.29, Linux): a second client endpoint for the node's pods
  /// ([TomSecretsKubernetesNode.socket], every user may connect, the
  /// folder root's), its peers measured with their pods; null: none.
  final TomSecretsKubernetesNode? kubernetes;

  /// **[D]** A Docker host's settings (D-A, protocol.md 6.34, Linux): a
  /// second client endpoint for the host's containers
  /// ([TomSecretsDockerHost.socket], every user may connect, the folder
  /// root's), its peers measured with their containers through the host's
  /// Docker Engine; null: none. Never with [kubernetes].
  final TomSecretsDockerHost? docker;

  /// The containers' or pods' client socket, or null.
  String? get nodeSocket => kubernetes?.socket ?? docker?.socket;

  /// **[D]** The Secrets Store CSI provider's settings (K-B, protocol.md
  /// 6.29): with [kubernetes], the provider socket the driver dials, the
  /// pods' values read as their pods; null: none.
  final TomSecretsCsiConfig? csi;

  /// **[D]** The network gateway's settings (L-B, protocol.md 6.30): the
  /// HTTPS address functions open sessions at with their platform identity;
  /// null: none.
  final TomSecretsGatewayConfig? gateway;

  /// **[D]** The operations listener (protocol.md 6.32,
  /// `TSM_METRICS_LISTEN`): plain HTTP serving `/health`, `/ready`,
  /// `/v1/version` and `/metrics`; null: none (an in-app service never
  /// listens).
  final ({InternetAddress address, int port})? metricsListen;

  final TomSecretsPeerMeasurer? _podMeasurer;

  /// The measurer of the pods' endpoint: the system's, naming the pod a
  /// peer runs in through [kubernetes]' kubelet (K-A); a sidecar's, naming
  /// every peer as its own pod (K-C); a test's own when given.
  late final TomSecretsPeerMeasurer podMeasurer =
      _podMeasurer ??
      switch (kubernetes) {
        TomSecretsKubernetesNode(:final sidecar?) =>
          TomSecretsSidecarPeerMeasurer(sidecar),
        TomSecretsKubernetesNode(:final cluster, :final kubelet?) =>
          TomSecretsSystemPeerMeasurer(
            pods: TomSecretsPodResolver(cluster: cluster, source: kubelet),
          ),
        _ when docker != null => TomSecretsSystemPeerMeasurer(
          containers: TomSecretsContainerResolver(
            host: docker!.host,
            engine: docker!.engine,
          ),
        ),
        _ => peerMeasurer,
      };

  /// The real paths of the developer-tool helpers (`tsm`, which
  /// `git-credential-tsm` and `docker-credential-tsm` resolve to, or copies
  /// of those names), which `match` answers too; null: by file name.
  final Set<String>? helperExecutables;

  /// How often the grants' last use is written to the primary vault; null:
  /// the refresh interval (`refreshMinutes`, so a `github:` primary is not
  /// committed more often than it is fetched), or an hour with refresh off.
  final Duration? lastUsedInterval;

  /// The Argon2id parameters of the quick unlock's PIN (tests take smaller
  /// ones).
  final TomSecretsPinKdf quickUnlockKdf;

  /// The first pause before a session to a paired host is opened again
  /// (doubling up to five minutes); tests make it short.
  final Duration approverLinkRetry;

  /// **[D]** How often a host pings its approvers over the approval link,
  /// and how often both sides check that the other still answers
  /// (protocol.md 9.7); tests make it short.
  final Duration linkKeepalive;

  /// How often the primary vault is fetched while requests wait with an
  /// approval code: an approval record answers them (protocol.md 7.5).
  final Duration waitingRefresh;

  /// How long a change of the waiting requests waits before they are
  /// published, so a burst of requests is one write.
  final Duration waitingPublishDelay;

  /// **[C]** Builds the relay server an approval link goes through, with
  /// the instance token the keychain keeps for it (tests hand in their own);
  /// null: `TomSecretsServerRelay`.
  final TomSecretsRelay Function(String relay, String? token)? linkRelayFor;

  /// The client endpoint's rate limits (protocol.md 11).
  final TomSecretsRateLimitSettings rateLimits;

  /// The clock the rate limits run on (tests); null: the system clock.
  final DateTime Function()? rateLimitClock;

  /// Whether the ssh-agent endpoint is offered (part-os-integration).
  final bool sshAgent;

  /// An in-app service (protocol.md 6.7): the manager app's child process,
  /// administered over its standard input and output alone
  /// ([TomSecretsService.attachInApp]). It opens no endpoint, no ssh-agent,
  /// no App Group socket and no approval-link listener, holds the runtime
  /// directory's in-app lock instead of the service lock, and keeps the
  /// approval links only while no standalone service runs.
  final bool inApp;

  /// The ssh-agent's named pipe on Windows; one name per machine, so tests
  /// that run services side by side give each its own.
  final String agentPipe;

  /// Windows system install (`tsm install --system`): the service runs as
  /// an account of its own for one user; its data directory, made by the
  /// install and `tsm pair --system`, is checked (the account's and
  /// SYSTEM's alone), never tightened to the account's user. Null: the
  /// service runs as the user it serves.
  final TomSecretsWindowsSystemMode? windowsSystem;

  /// Where the identity key's secret is kept: the binary passes
  /// this platform's store (`tomSecretsPlatformIdentityStore`: the macOS
  /// keychain, Windows' DPAPI); null (tests, Linux): the key file itself.
  final TomSecretsIdentitySecretStore? identityStore;

  /// The identity key read before the service dropped a system install's
  /// group (`TomSecretsSystemMode`, Linux): used instead of the data
  /// directory's, and never rotated by the service (it can no longer write
  /// where the key is kept).
  final TomSecretsServiceIdentityKey? identityKey;

  /// **[D]** How code signatures are read and checked for signer pins
  /// (protocol.md 7.3); null: this platform's.
  final TomSecretsCodeSigning? codeSigning;

  /// **[D]** How pod images' Sigstore signatures are fetched and checked
  /// (protocol.md 6.31); null: from the environment
  /// (`TSM_SIGSTORE_TRUST_ROOT`), else none.
  final TomSecretsImageSignatures? imageSignatures;

  /// **[D]** The state versions it reads and writes (protocol.md 6.31); a
  /// test names others to run as an older or newer version.
  final Map<String, int> stateVersions;

  /// **[D]** The state migrations; null: this version's
  /// ([tomSecretsStateMigrations]).
  final List<TomSecretsStateMigration>? stateMigrations;

  /// **[D]** The versions it reports (protocol.md 6.32); null: this
  /// version's ([tomSecretsServiceVersions] of [stateVersions]). A test
  /// runs a member as an older or newer version with it.
  final Map<String, Object?>? versions;

  /// The user's `known_hosts`, read for the names of a destination in an
  /// agent prompt; null: none.
  final String? knownHostsFile;
}

/// `~/.ssh/known_hosts` of this user, or null when no home is set.
String? tomSecretsDefaultKnownHosts() {
  final home =
      Platform.environment['HOME'] ?? Platform.environment['USERPROFILE'];
  if (home == null || home.isEmpty) return null;
  final sep = Platform.pathSeparator;
  return '$home$sep.ssh${sep}known_hosts';
}

/// The executables that may administer a service started from
/// [serviceExecutable] with [bootstrap] (protocol.md 6.1), as real paths:
/// `tsm` and the manager app (`tom_secrets_desktop`, `tom_secrets_app`)
/// beside the service's executable, the app of the distribution the service
/// is part of (`tomSecretsDistributionApp`: the app carries `tsm` and the
/// service in its `tsm/bin` folder), and the bootstrap's
/// `admin_executables`.
Set<String> tomSecretsAdminExecutables(
  String serviceExecutable,
  TomSecretsBootstrap bootstrap,
) {
  final dir = File(serviceExecutable).parent.path;
  final ext = Platform.isWindows ? '.exe' : '';
  return {
    for (final name in ['tsm', 'tom_secrets_desktop', 'tom_secrets_app'])
      tomSecretsRealPath('$dir${Platform.pathSeparator}$name$ext', null),
    tomSecretsRealPath(
      tomSecretsDistributionApp(dir, operatingSystem: Platform.operatingSystem),
      null,
    ),
    for (final path in bootstrap.adminExecutables)
      tomSecretsRealPath(path, null),
    // A service installed on its own: the manager apps its
    // install record names (the record in the folder above `bin/`).
    for (final path in _installedApps(dir)) tomSecretsRealPath(path, null),
  };
}

/// The apps the install record beside [binDirectory] names, or none.
List<String> _installedApps(String binDirectory) {
  final record = File(
    '${File(binDirectory).parent.path}${Platform.pathSeparator}'
    '$tomSecretsUserInstallRecord',
  );
  try {
    final json = jsonDecode(record.readAsStringSync());
    return [
      if (json is Map)
        for (final a in json['apps'] as List? ?? const []) '$a',
    ];
  } on Object {
    return const [];
  }
}

/// The file name of the browser host (protocol.md 5.5), without `.exe`.
const String tomSecretsBrowserHostName = 'tsm-browser-host';

/// **[C]** The file name of the Windows passkey plugin (protocol.md 5.8),
/// without `.exe`.
const String tomSecretsPasskeyPluginName = 'tsm-passkey-plugin';

/// The file names the developer-tool helpers run as (protocol.md 5.5),
/// without `.exe`: `tsm` and its multi-call names.
const List<String> tomSecretsHelperNames = [
  'tsm',
  'git-credential-tsm',
  'docker-credential-tsm',
  'office-credential-tsm',
];

/// The browser host, the helpers and the Windows passkey plugin of a
/// service started from [serviceExecutable], as real paths beside it
/// (protocol.md 5.5, 5.8). A service installed on its own also
/// takes them from the tools folders of the apps its install record names:
/// Windows starts the passkey plugin from the app's package.
({Set<String> browserHosts, Set<String> helpers, Set<String> passkeyPlugins})
tomSecretsLookupExecutables(String serviceExecutable) {
  final bin = File(serviceExecutable).parent.path;
  final dirs = {
    bin,
    for (final app in _installedApps(bin))
      for (final c in tomSecretsServiceCandidates(
        File(app).parent.path,
        operatingSystem: Platform.operatingSystem,
      ))
        File(c).parent.path,
  };
  final ext = Platform.isWindows ? '.exe' : '';
  Set<String> at(String name) => {
    for (final dir in dirs)
      tomSecretsRealPath('$dir${Platform.pathSeparator}$name$ext', null),
  };
  return (
    browserHosts: at(tomSecretsBrowserHostName),
    helpers: {for (final name in tomSecretsHelperNames) ...at(name)},
    passkeyPlugins: at(tomSecretsPasskeyPluginName),
  );
}

/// Whether [exe] is one of [allowed], or the same packaged Windows app's
/// file in another version (an app update while the service runs).
bool _admitsLookup(Set<String> allowed, String? exe) =>
    exe != null &&
    (allowed.contains(exe) ||
        allowed.any((a) => tomSecretsSamePackagedApp(a, exe)));

/// The optional features this service offers (protocol.md 8).
const List<String> tomSecretsServiceFeatures = [
  'binary',
  'getFile',
  'match',
  'propose',
  'passkey',
  tomSecretsRealmsFeature,
  tomSecretsProfilesFeature,
  tomSecretsFileKeysFeature,
  tomSecretsGenerateFeature,
  tomSecretsRequestsFeature,
  tomSecretsFingerprintsFeature,
  tomSecretsConfigFeature,
  tomSecretsVaultsFeature,
];

/// **[D]** The feature of the vault listing (protocol.md 5.14):
/// `vaults.list` and `vaults`.
const String tomSecretsVaultsFeature = 'vaults';

/// **[D]** The feature of configuration entries (protocol.md 5.13):
/// `config.get` and `config`.
const String tomSecretsConfigFeature = 'config';

/// **[D]** The feature of fingerprints of values (protocol.md 5.12):
/// `fingerprint` and `fingerprint.compare`.
const String tomSecretsFingerprintsFeature = 'fingerprints';

/// **[D]** The feature of requested entries (protocol.md 5.11):
/// `entry.request` and `entry.state`.
const String tomSecretsRequestsFeature = 'requests';

/// **[D]** The feature of generated entries (protocol.md 5.10): `generate`
/// and `generated`.
const String tomSecretsGenerateFeature = 'generate';

/// **[D]** The feature of file keys (protocol.md 5.5, 5.7): `fileKey` in
/// `match` and `propose`, and `rekeyFile`, for the helpers.
const String tomSecretsFileKeysFeature = 'fileKeys';

/// **[D]** The feature of environment profiles (protocol.md 5.9):
/// `profile.resolve` and a `getMany` naming its profile.
const String tomSecretsProfilesFeature = 'profiles';

/// The size of a `getFile` chunk (protocol.md 2.5: at most 1 MiB less the
/// 8 id bytes).
const int tomSecretsFileChunkSize = 256 * 1024;

/// [locator] as a key that is the same for every way of writing the same
/// vault: a `file:` locator's path with its separators as `/`, `.` and
/// empty segments dropped, and on [windows] (default: this system) its case
/// folded; any other locator as written.
String tomSecretsLocatorKey(String locator, {bool? windows}) {
  const scheme = 'file:';
  if (!locator.startsWith(scheme)) return locator;
  final win = windows ?? Platform.isWindows;
  final path = locator.substring(scheme.length).replaceAll(r'\', '/');
  final absolute = path.startsWith('/');
  final segments = [
    for (final s in path.split('/'))
      if (s.isNotEmpty && s != '.') s,
  ];
  final joined = '${absolute ? '/' : ''}${segments.join('/')}';
  return '$scheme${win ? joined.toLowerCase() : joined}';
}

/// A running service.
final class TomSecretsService
    implements
        TomSecretsApprovalHost,
        TomSecretsAgentHost,
        TomSecretsRemoteAdminHost,
        TomSecretsGroupMemberHost,
        TomSecretsReleaseHost {
  TomSecretsService._(this.config)
    : _adminKey = config.adminKey,
      startedAt =
          config.realmStartedAt ?? DateTime.now().millisecondsSinceEpoch;

  /// **[D]** Server mode as a member of a server group (protocol.md 6.28):
  /// the group its key file names (`hosts/groups/<group>.tsmx`), else null.
  @override
  String? get memberGroup =>
      serverMode ? tomSecretsGroupOfKeyFile(hostKeysLocator ?? '') : null;

  /// **[D]** The members replaced as cattle, read last at `at`
  /// (`memberReplacements`).
  ({
    DateTime at,
    ({Map<String, String> replacedBy, Map<String, String> replaces}) value,
  })?
  _replacements;

  /// **[D]** The pin the approvers wrote into the group's key file for its
  /// grant [grantId] (protocol.md 6.31), or null.
  @override
  String? groupPin(String grantId) =>
      memberGroup == null ? null : _hostKeys?.pinOf(grantId);

  /// The grant host this server's key file is for: its own name, or a
  /// member's group's `group:<group>`.
  String get _keyFileHost => switch (memberGroup) {
    final group? => tomSecretsGroupHost(group),
    null => config.host,
  };

  /// Starts the service: makes the data directory (and a cache directory
  /// outside it) the user's alone, tightening a looser one
  /// (`tomSecretsPrepareDataDirectory`; another user's refuses the start),
  /// prepares and locks the runtime directory, checks
  /// the device key's mode (a `keychain` mode without a keychain refuses the
  /// start), removes a dead instance's endpoint files, opens both endpoints
  /// and writes `service.json`. It starts locked. Throws
  /// [TomSecretsAlreadyRunning] when another service holds the lock.
  static Future<TomSecretsService> launch(
    TomSecretsServiceConfig config,
  ) async {
    final service = TomSecretsService._(config);
    service._hardening = config.harden?.call() ?? const {};
    if (config.bootstrap.serverMode) {
      service._serverHardening = config.serverHardening?.call();
    }
    // Why first: everything the service writes (its log, the cache, the
    // audit log, the agent's keys) goes below it.
    var tightened = 0;
    if (config.windowsSystem case final system?) {
      system.checkDataDirectory();
    } else {
      tightened = await _prepareDataDirectories(config.bootstrap);
    }
    final runtime = config.runtime;
    // A further realm's engine runs inside the default realm's service,
    // which holds the runtime directory (protocol.md 6.15).
    if (!config.realmEngine && !config.enclave) {
      await runtime.prepare();
      if (config.inApp) {
        await runtime.acquireInApp();
      } else {
        await runtime.acquire();
      }
    }
    try {
      // Its state versions (protocol.md 6.31), before anything reads the
      // data directory: a newer state stops the start, an older one is
      // migrated forward with backups. An in-app service beside a running
      // standalone one only checks: the other one may be reading it.
      await service._checkStateVersions(
        migrate: !(config.inApp && await service._standaloneRunning()),
      );
      await service._deviceKeys.effectiveMode();
      // Its identity key (protocol.md 6.1): made at the first start, the
      // same from then on; one that cannot be read stops the start, since
      // every admin has pinned it.
      // A Windows system install keeps it in its data directory, which
      // only its account and SYSTEM reach (`kept` `system`).
      service._identityKey =
          config.identityKey ??
          await TomSecretsServiceIdentityKey.loadOrCreateFile(
            File(
              '${config.bootstrap.dataDirectory}${Platform.pathSeparator}'
              '$tomSecretsServiceIdentityFile',
            ),
            secretStore: config.identityStore,
            // In a Nitro enclave it came out of the state KMS released to
            // the measured image alone (security.md, Measured key release).
            kept: config.windowsSystem != null
                ? 'system'
                : config.enclave
                ? 'measured'
                : null,
          );
      try {
        await service._githubApp.load();
      } on Object catch (e) {
        config.log.error('github_app_unreadable', e);
      }
      // The further realms (protocol.md 6.15): an engine each, before the
      // endpoints open, so a client finds every realm there.
      if (!config.realmEngine) await service._launchRealmEngines();
      if (!config.inApp && !config.realmEngine && !config.enclave) {
        await runtime.removeStaleEndpoints();
        await service._bind();
        await service._startRemoteAdmin();
        service._watchRuntime();
      }
    } on Object catch (e) {
      config.log.error('start_failed', e);
      for (final engine in service._realmEngines.values) {
        await engine.stop();
      }
      service._realmEngines.clear();
      await service._closeServers();
      await service._operationsServer?.close();
      service._operationsServer = null;
      await service._releaseRuntime();
      rethrow;
    }
    config.log.info('start', {
      'version': tomSecretsServiceVersion,
      'pid': pid,
      'platform': Platform.operatingSystem,
      'transport': config.realmEngine
          ? 'realm'
          : config.enclave
          ? 'enclave'
          : config.inApp
          ? 'in-app'
          : runtime.transport.name,
      'realm': config.bootstrap.realm,
      'host': config.host,
      // The OS keychain it writes (Windows, Linux): the user's own, or a
      // test's or scratch installation's name of its own (tsm_do16b).
      'keychain': ?switch (config.keychain) {
        TomSecretsLoggedKeychain(:final name?) => name,
        _ => null,
      },
      for (final e in service._hardening.entries) e.key: e.value,
      if (service._serverHardening case final s?) ...{
        'memoryLocked': s.memoryLocked,
        'ptraceScope': ?s.ptraceScope,
      },
    });
    if (tightened > 0) {
      config.log.info('data_directory_tightened', {
        'directory': config.bootstrap.dataDirectory,
        'entries': tightened,
      });
    }
    return service;
  }

  /// Makes the data directory, and the cache directory when it lies
  /// elsewhere, the user's alone; answers how many entries others could
  /// reach before.
  static Future<int> _prepareDataDirectories(
    TomSecretsBootstrap bootstrap,
  ) async {
    final data = Directory(bootstrap.dataDirectory).absolute.path;
    var tightened = (await tomSecretsPrepareDataDirectory(
      bootstrap.dataDirectory,
    )).tightened;
    final cache = Directory(bootstrap.cacheDirectory).absolute.path;
    if (!cache.startsWith('$data${Platform.pathSeparator}') && cache != data) {
      tightened += (await tomSecretsPrepareDataDirectory(
        bootstrap.cacheDirectory,
      )).tightened;
    }
    return tightened;
  }

  Map<String, bool> _hardening = const {};

  /// What a server-mode start measured beyond [_hardening] (tsm_vuln28).
  TomSecretsServerHardening? _serverHardening;

  /// The protections a server on `production` requires and this process
  /// lacks (security.md, Process hardening); empty outside server mode and
  /// where the process was not hardened (an in-process service).
  List<TomSecretsHardeningGap> get hardeningGaps =>
      !serverMode || config.harden == null
      ? const []
      : tomSecretsHardeningGaps(
          _hardening,
          os: Platform.operatingSystem,
          ptraceScope: _serverHardening?.ptraceScope,
        );

  /// The server-mode warnings (`status.hardeningWarnings`): the memory
  /// lock and swap, and on a development profile the protections
  /// [hardeningGaps] names (production refuses to unlock without them).
  List<Map<String, Object?>> get hardeningWarnings => [
    if (securityProfile != TomSecretsSecurityProfile.production)
      for (final g in hardeningGaps) g.toJson(),
    ...?_serverHardening?.warnings,
    // The identity key behind the user's account only: production refuses
    // it, a development profile runs with this warning (protocol.md 6.11).
    if (identityProtection.weak &&
        !config.serverModeIdentityFile &&
        securityProfile != TomSecretsSecurityProfile.production)
      {
        'kind': 'identity_store',
        'message':
            'the identity key is protected only by the user\'s account '
            '(${_identityKey.keptIn}): a production server refuses this; '
            '${_identityStoreFix()}',
      },
    if (adHocSigned)
      {
        'kind': 'identity_signature',
        'message':
            'the service is ad-hoc signed: an update asks for its keychain '
            'item again, and a user who answers Allow hands the identity key '
            'to the asking program, until the team-signed service is '
            'installed',
      },
  ];

  /// How the identity key's secret is protected (`status.identity
  /// .protection`, protocol.md 6.11).
  TomSecretsIdentityProtection get identityProtection {
    final kept = TomSecretsIdentityProtection.fromKept(
      _identityKey.keptIn,
      rootKeepsFile: tomSecretsRootKeepsIdentityFile(),
    );
    // [D] A confidential server whose slot key an approver released to its
    // attested launch measurement (protocol.md 6.11): above the system
    // install, below a measured key release; never for a key only the
    // user's account protects.
    return _trust?.confidential != null &&
            _confidentialRelease != null &&
            !kept.weak &&
            kept.isBelow(TomSecretsIdentityProtection.confidential)
        ? TomSecretsIdentityProtection.confidential
        : kept;
  }

  bool? _adHocSigned;

  /// Whether the identity key is in a macOS keychain item of an ad-hoc
  /// signed service, whose signature every build changes.
  bool get adHocSigned => _adHocSigned ??=
      _identityKey.keptIn == 'keychain' &&
      (config.adHocSigned ??
          (TomSecretsCodeSigning.platform().signerOf(
                Platform.resolvedExecutable,
              ) ==
              null));

  /// The command that protects the identity key on this OS.
  String _identityStoreFixCommand() => Platform.isWindows
      ? 'tsm install --system --user <name>'
      : Platform.isMacOS
      ? 'security unlock-keychain'
      : 'sudo tsm install --system';

  /// What protects the identity key better on this OS, for the operator.
  String _identityStoreFix() => Platform.isWindows
      ? 'install the service as a Windows service: tsm install --system '
            '--user <name> (elevated)'
      : Platform.isMacOS
      ? 'let the service keep it in the login keychain: unlock the keychain '
            '(security unlock-keychain) and start the service again, which '
            'moves the key there'
      : 'install the service system-wide: sudo tsm install --system';

  /// Refuses a production server whose identity key only the user's account
  /// protects (a plain file, Windows DPAPI in the user's scope): any program
  /// of the user reads or unseals it (protocol.md 6.11). Throws
  /// [TomSecretsServerModeException] `identity_store`, naming the fix.
  void _checkIdentityStore() {
    if (!identityProtection.weak ||
        config.serverModeIdentityFile ||
        securityProfile != TomSecretsSecurityProfile.production) {
      return;
    }
    log.info('identity_store_refused', {'kept': _identityKey.keptIn});
    throw TomSecretsServerModeException(
      'identity_store',
      'a production server needs its identity key behind a boundary only '
          'the installed service passes, not only the user\'s account '
          '(${_identityKey.keptIn}): ${_identityStoreFix()}',
      fix: _identityStoreFixCommand(),
    );
  }

  /// `status.adminRisk` (server mode, protocol.md 6.11): the vaults served
  /// and the protection level now, the acknowledgement the operator gave on
  /// this machine, and whether one is due (`needed`, with its `reason`).
  Map<String, Object?> get adminRiskStatus {
    final ack = tomSecretsReadAdminRisk(config.bootstrap.dataDirectory);
    final vaults = {for (final s in _vaults.status) s.name}.toList()..sort();
    final raised = tomSecretsAdminRiskRaised(
      ack,
      vaults: vaults,
      protection: identityProtection,
    );
    return {
      'needed': raised != null,
      'reason': ?raised,
      'vaults': vaults,
      'level': identityProtection.id,
      'acknowledgement': ?ack,
    };
  }

  /// Each paired host's hardening warnings from its last server-mode
  /// unlock (its audit's `hardening` record), read lazily, dropped when its
  /// audit grows.
  final Map<String, List<String>> _hostHardening = {};

  /// The operational log.
  @override
  TomSecretsLog get log => config.log;

  /// The configuration.
  final TomSecretsServiceConfig config;

  /// The start time, milliseconds since the epoch.
  ///
  /// A further realm's engine takes its default realm's (protocol.md
  /// 6.15): what an admin seals is bound to the start it was told.
  final int startedAt;

  late TomSecretsServiceIdentityKey _identityKey;

  /// The public identity key (protocol.md 6.1): what the starter's `ready`
  /// line names and the admins pin.
  @override
  Uint8List get identityKey => _identityKey.publicKey;

  /// Rotates the identity key (`keys.rotate {identity}`): the old key signs
  /// the new one, the admins that pinned the old one follow that statement,
  /// and this device's record in the primary names the new key. Answers
  /// the new public key.
  Future<Uint8List> rotateIdentityKey() async {
    if (config.identityKey != null) {
      throw const TomSecretsIdentityKeyUnavailable(
        'a system-installed service cannot rewrite its identity key: an '
        'administrator replaces it (the operator guide)',
      );
    }
    _identityKey = await _identityKey.rotate(now: now);
    log.info('identity_rotated');
    // The remote admin state is sealed under a key of the identity key.
    try {
      await _remoteState?.rekey(
        _identityKey.deriveKey(tomSecretsRemoteAdminFileLabel),
      );
    } on Object catch (e) {
      log.error('remote_admin_state_failed', e);
    }
    final primary = _vaults.primary;
    if (primary != null) {
      try {
        if (_recordServiceKey(primary.file)) await savePrimary();
      } on Object catch (e) {
        log.error('device_record_failed', e);
      }
    }
    return identityKey;
  }

  /// **[C]** This device's slot secret as the keychain keeps it, or null.
  Future<Uint8List?> _keychainSlotSecret() async {
    final keychain = _osKeychain;
    if (keychain == null) return null;
    try {
      if (keychain is TomSecretStoreAvailability &&
          !await (keychain as TomSecretStoreAvailability).isAvailable()) {
        return null;
      }
      final text = await keychain.read(tomSecretsSlotKeyHandle(config.host));
      if (text == null || text.isEmpty) return null;
      final bytes = base64.decode(text);
      return bytes.length == 32 ? bytes : null;
    } on Object catch (e) {
      log.error('keychain_failed', e);
      return null;
    }
  }

  /// **[C]** This device's slot key: the keychain's copy when
  /// there is one (it opened the primary), else the trust material's, made
  /// now when it has none, copied into the keychain. The directory holds it
  /// from then on.
  Future<void> _takeSlotKey(
    TomSecretsTrust trust, {
    bool keychainCopy = true,
  }) async {
    final kept = _slots.selfSecret;
    final changed = kept != null
        ? trust.setSlotSecret(kept, now)
        : trust.ensureSlotKey(now);
    if (changed) await _device!.writeTrust(trust);
    if (kept == null && keychainCopy) {
      try {
        await _osKeychain?.write(
          tomSecretsSlotKeyHandle(config.host),
          trust.slotSecretBase64,
        );
      } on Object catch (e) {
        log.error('keychain_failed', e);
      }
    }
    _slots.selfSecret = base64.decode(trust.slotSecretBase64);
    _slotPublicKey = (await trust.slotKey()).publicKey;
  }

  /// **[D]** Waits for an approver to release this confidential server's
  /// slot secret ([TomSecretsConfidentialRelease]), held in memory only.
  /// Throws [TomSecretsServerModeException] `confidential` when this VM
  /// gives no evidence of its platform or no approver released it in time.
  Future<void> _receiveConfidentialSlot(TomSecretsTrust trust) async {
    final platform = trust.confidential!;
    final guest =
        config.confidentialGuest ?? await tomSecretsDetectConfidentialGuest();
    if (guest == null || guest.platform.id != platform) {
      throw TomSecretsServerModeException(
        'confidential',
        'this server waits for its slot key released to its $platform '
            'attestation, and this machine gives no $platform evidence '
            '(configfs-tsm or, on Azure, the vTPM; root)',
      );
    }
    final release = TomSecretsConfidentialRelease(
      trust: trust,
      host: config.host,
      guest: guest,
      version: tomSecretsServiceVersion,
      log: log,
      address: settings.approvalLink,
      relayFor: linkRelay,
      states: _linkStates,
      retry: config.approverLinkRetry,
      server: TomSecretsConfidentialServerAsk.of(
        _readConfidentialServer(),
        host: config.host,
      ),
      serverAfter: config.confidentialServerAfter,
    );
    final Uint8List secret;
    try {
      secret = await release.receive(config.confidentialReleaseTimeout);
    } on TimeoutException catch (e) {
      throw TomSecretsServerModeException(
        'confidential',
        '${e.message}: an approver releases it once it checked this VM\'s '
            'attestation (tsm server confidential on an approver)',
      );
    }
    // Held in memory: the trust material in confidential mode writes none.
    trust.setSlotSecret(secret, now);
    _slots.selfSecret = Uint8List.fromList(secret);
    _slotPublicKey = (await trust.slotKey()).publicKey;
    _confidentialRelease = {
      'platform': platform,
      'releasedBy': ?release.releasedBy,
      'releasedAt': now.toUtc().toIso8601String(),
    };
  }

  /// **[D]** The release this confidential server's slot key came with
  /// (`status.identity.confidential`), or null.
  Map<String, Object?>? _confidentialRelease;

  @override
  Future<Uint8List> confidentialEscrow(String platform) async {
    final trust = _trust;
    if (!serverMode || trust == null || isLocked) {
      throw const TomSecretsConfidentialRefused(
        'platform',
        'only an unlocked server in server mode hands its slot key over',
      );
    }
    if (trust.confidential != null) {
      throw const TomSecretsConfidentialRefused(
        'platform',
        'this server\'s slot key is in escrow already',
      );
    }
    final guest =
        config.confidentialGuest ?? await tomSecretsDetectConfidentialGuest();
    if (guest == null || guest.platform.id != platform) {
      throw TomSecretsConfidentialRefused(
        'platform',
        'this machine gives no $platform evidence (configfs-tsm or, on '
        'Azure, the vTPM; root)',
      );
    }
    // Evidence it can make: a report of zeros, sent nowhere.
    await guest.report(Uint8List(64));
    log.info('confidential_escrow_given', {'platform': platform});
    return base64.decode(trust.slotSecretBase64);
  }

  @override
  Future<void> confidentialRestore(Uint8List secret) async {
    final trust = _trust;
    if (trust == null || trust.confidential == null) {
      throw const TomSecretsConfidentialRefused(
        'platform',
        'this server is not in confidential mode',
      );
    }
    final current = _slots.selfSecret;
    if (current != null && base64.encode(current) != base64.encode(secret)) {
      throw const TomSecretsConfidentialRefused(
        'platform',
        'that is not this server\'s slot key',
      );
    }
    trust.leaveConfidential(secret, now);
    await _device!.writeTrust(trust);
    _confidentialRelease = null;
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: const {'kind': 'service'},
        refs: const [],
        outcome: 'confidential_left',
      ),
    );
    log.info('confidential_left', const {});
  }

  /// **[D]** Its key file escrows this server's slot secret: from now on
  /// it is held in memory only (the trust material written without it), and
  /// released by an approver at each start (security.md, Measured key
  /// release, M2).
  /// **[D]** Where a confidential server keeps the tsm server its key file
  /// names as releasing its slot key too (`releaseServer`: address, client,
  /// realm), read at its next start before the key file opens.
  File get _confidentialServerFile => File(
    '${config.bootstrap.dataDirectory}${Platform.pathSeparator}'
    'confidential-server.json',
  );

  Map<String, Object?>? _readConfidentialServer() {
    try {
      final f = _confidentialServerFile;
      return f.existsSync()
          ? (jsonDecode(f.readAsStringSync()) as Map).cast()
          : null;
    } on Object {
      return null;
    }
  }

  Future<void> _takeConfidentialEscrow() async {
    final trust = _trust;
    final expectation = _hostKeys?.server?.confidential;
    // The releasing tsm server its key file names, for its next start.
    if (serverMode && _hostKeys != null) {
      final server = expectation?.releaseServer;
      final f = _confidentialServerFile;
      if (server == null) {
        if (f.existsSync()) f.deleteSync();
      } else {
        await f.writeAsString(
          jsonEncode({
            'address': server['address'],
            'client': server['client'],
            'realm': server['realm'],
          }),
        );
      }
    }
    final secret = expectation?.slotSecret;
    if (trust == null || trust.confidential != null || secret == null) return;
    if (base64.encode(secret) != trust.slotSecretBase64) return;
    trust.enterConfidential(expectation!.platform.id, forget: false);
    await _device!.writeTrust(trust);
    _confidentialRelease = {
      'platform': expectation.platform.id,
      'releasedAt': now.toUtc().toIso8601String(),
    };
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: const {'kind': 'service'},
        refs: [expectation.platform.id],
        outcome: 'confidential_entered',
      ),
    );
    log.info('confidential_entered', {'platform': expectation.platform.id});
  }

  /// **[D]** AMD's key distribution service for this approver's checks.
  late final TomSecretsAmdKds _amdKds = config.amdKds ?? TomSecretsAmdKds();

  /// **[D]** Intel's PCS for this approver's checks.
  late final TomSecretsIntelPcs _intelPcs =
      config.intelPcs ?? TomSecretsIntelPcs();

  @override
  Future<void> answerConfidentialRelease(
    String host,
    TomSecretsLinkSession session,
    Map<String, Object?> m,
  ) async {
    TomSecretsConfidentialExpectation? expectation;
    try {
      expectation = (await _readHostKeysOf(host))?.keys.server?.confidential;
    } on Object catch (e) {
      log.info('confidential_key_file_unread', {
        'host': host,
        'error': e.runtimeType.toString(),
      });
    }
    try {
      final released = await tomSecretsCheckReleaseRequest(
        m,
        session: session,
        expectation: expectation,
        now: now,
        kds: _amdKds,
        pcs: _intelPcs,
        trustedArks: config.confidentialArks,
        trustedTdxRoots: config.confidentialTdxRoots,
      );
      await session.send({
        'op': 'release_key',
        'sealed': base64.encode(released.sealed),
        'state': released.state,
      });
      auditAdd(
        TomSecretsAuditRecord(
          time: now,
          host: config.host,
          identity: const {'kind': 'service'},
          refs: [
            'host: $host',
            'platform: ${released.report.platform.id}',
            'state: ${released.state}',
            'version: ${m['version']}',
            if (released.report.chip case final c?) 'chip: $c',
            ...released.tcb.refs,
          ],
          outcome: 'confidential_release',
        ),
      );
      log.info('confidential_release', {'host': host});
    } on TomSecretsConfidentialRefused catch (e) {
      await session.send({
        'op': 'release_refused',
        'reason': e.reason,
        'message': e.message,
      });
      auditAdd(
        TomSecretsAuditRecord(
          time: now,
          host: config.host,
          identity: const {'kind': 'service'},
          refs: ['host: $host', 'platform: ${m['platform']}', e.message],
          outcome: 'confidential_refused:${e.reason}',
        ),
      );
      log.info('confidential_release_refused', {
        'host': host,
        'reason': e.reason,
      });
    }
  }

  /// **[C]** This device's slot public key, what another device
  /// sets for it by hand (`device.change` `slot`); null until the first
  /// unlock made it. Not secret: kept across a lock.
  TomSecretsSlotPublicKey? _slotPublicKey;

  /// **[C]** This device's record names its slot public key and its approver
  /// public key, unless it is revoked; whether it changed.
  Future<bool> _recordDeviceKeys(KdbxFile primary) async {
    final trust = _trust;
    if (trust == null) return false;
    final records = TomSecretsDeviceRecords(primary);
    if (records.byDevice(trust.device)?.isRevoked ?? false) return false;
    return records.setDeviceKeys(
      trust.device,
      outerKey: (await trust.slotKey()).publicKey.toBase64(),
      approverKey: (await trust.approverKey()).publicKey.toJson(),
      now: now,
    );
  }

  /// **[C]** The devices a format-2 write carries, from the primary's device
  /// records ([tomSecretsSlotDeviceSet]): at every unlock, refresh and save
  /// of the primary. A server in server mode is scoped to the vaults it
  /// serves. A revocation nobody approved is logged, and that device keeps
  /// its slot.
  Future<void> _syncSlotDevices() async {
    final primary = _vaults.primary;
    if (primary == null) return;
    // A host reading the primary takes its release statements (6.31).
    if (!serverMode) await _loadReleases();
    final unapproved = <String>[];
    final set = await tomSecretsSlotDeviceSet(
      TomSecretsDeviceRecords(primary.file).list(),
      unapproved: unapproved,
      realm: realmUid,
    );
    _slots
      ..devices = set.devices
      ..scoped = set.scoped;
    if (unapproved.isNotEmpty) {
      log.info('revocation_unapproved', {'devices': unapproved.length});
    }
    // A device whose revocation stands is no approver or host here any
    // more: its approval-link keys go, and with them its link and prompts.
    final trust = _trust;
    if (trust == null) return;
    final revoked = {
      for (final r in TomSecretsDeviceRecords(primary.file).list())
        if (r.isRevoked && !unapproved.contains(r.device)) r.device,
    };
    final before = trust.approvers.length + trust.hosts.length;
    trust.approvers.removeWhere((a) => revoked.contains(a.device));
    trust.hosts.removeWhere((h) => revoked.contains(h.host));
    if (trust.approvers.length + trust.hosts.length != before) {
      await writeTrust();
      _approverLinks?.refresh();
      _relayLinkHost?.refresh();
      await _approvals?.reload();
      log.info('revoked_links_removed', {
        'removed': before - trust.approvers.length - trust.hosts.length,
      });
    }
  }

  /// **[C]** Writes every format-2 vault this machine holds again (the
  /// primary first), with a slot for each device of the moment and under a
  /// new file key: after a pairing (the new device's slot) and a revocation
  /// (without the revoked device's slot). The vaults of one `github:`
  /// repository go in one commit, so no other device writes between them
  /// (`TomSecretsVaultSet.rewrite`); a `file:` vault is one write. Answers
  /// the stores written; one that cannot be written is logged and left to
  /// its next write.
  Future<List<String>> rewriteSlotVaults() async {
    await _syncSlotDevices();
    final names = <String>[];
    for (final name in [
      ?_vaults.primaryName,
      for (final s in _vaults.status)
        if (s.name != _vaults.primaryName) s.name,
    ]) {
      final held = _vaults.heldStored(name);
      if (held == null) continue;
      try {
        if (tomSecretsOuterFormatOf(held) == tomSecretsOuterVersionDevices) {
          names.add(name);
        }
      } on TomSecretsOuterException {
        continue; // A plain `.kdbx`.
      }
    }
    final written = await _vaults.rewrite(
      names,
      failed: (_, e) => log.error('slot_rewrite_failed', e),
    );
    log.info('slot_rewrite', {'stores': written.length});
    return written;
  }

  /// This device's record names its network addresses (LAN and VPN, as the
  /// interfaces have them), which grant maintenance selects devices by;
  /// whether the record changed.
  Future<bool> _recordAddresses(KdbxFile primary) async {
    final addresses = await config.localAddresses();
    if (addresses.isEmpty) return false;
    return TomSecretsDeviceRecords(
      primary,
    ).setAddresses(_trust?.device ?? config.host, addresses, now: now);
  }

  /// **[D]** This device's record names the adopted repositories it
  /// reaches through their tsm server (protocol.md 6.20), so the realm's
  /// other devices show which of them still write the repository directly;
  /// written only once the primary records an adopted realm. Whether the
  /// record changed.
  bool _recordViaServer(KdbxFile primary, {String? adding}) {
    final adopted = {
      for (final r in TomSecretsServerRealms(primary).list()) r.repository,
    };
    final device = _trust?.device ?? config.host;
    final records = TomSecretsDeviceRecords(primary);
    if (adopted.isEmpty && records.byDevice(device)?.viaServer == null) {
      return false;
    }
    return records.setViaServer(device, [
      for (final repository in {..._serverRealms.keys, ?adding})
        if (adopted.contains(repository)) repository,
    ], now: now);
  }

  /// **[D]** This device's record names where its approval link listens
  /// (protocol.md 9.8), so its approvers follow a link switched on, moved or
  /// off after the pairing: written once it has a link, and again when the
  /// address changes or the link goes. The app's own service never says
  /// (it leaves the links to a standalone service beside it). Whether the
  /// record changed.
  bool _recordLinkAddress(KdbxFile primary) {
    if (config.inApp) return false;
    final device = _trust?.device ?? config.host;
    final records = TomSecretsDeviceRecords(primary);
    final address = _linkServer?.address;
    if (address == null && records.byDevice(device)?.linkAddressSeen == null) {
      return false;
    }
    return records.setLinkAddress(device, address, now: now);
  }

  /// **[D]** The link addresses the hosts this device approves for reported
  /// since the pairing (their device records): followed, the link keys
  /// pinned at the pairing kept, the links opened or closed again.
  Future<void> _followLinkAddresses() async {
    final trust = _trust;
    final primary = _vaults.primary;
    if (trust == null || primary == null) return;
    final records = TomSecretsDeviceRecords(primary.file);
    var changed = false;
    for (final h in [...trust.hosts]) {
      final record = records.byDevice(h.host);
      if (record == null || record.linkAddressSeen == null) continue;
      changed |= _followLinkAddress(h.host, record.linkAddress);
    }
    if (changed) {
      await writeTrust();
      _approverLinks?.refresh();
    }
  }

  /// A server's audit [entries] name how it protects its identity key
  /// (`identity`) and the admin-breach warning its operator acknowledged
  /// (`admin_risk`, protocol.md 6.11): the newest of each written into its
  /// device record.
  Future<void> _takeServerIdentityReports(
    String host,
    List<TomSecretsAuditEntry> entries,
  ) async {
    String? protection;
    Map<String, Object?>? ack;
    for (final e in entries) {
      switch (e.record) {
        case {'outcome': 'identity', 'refs': [final String level, ...]}:
          protection = level;
        case {'outcome': 'admin_risk', 'refs': [final String json]}:
          try {
            final decoded = jsonDecode(json);
            if (decoded is Map) ack = decoded.cast<String, Object?>();
          } on FormatException {
            // Not one: ignored.
          }
      }
    }
    final primary = _vaults.primary;
    if (primary == null || (protection == null && ack == null)) return;
    final records = TomSecretsDeviceRecords(primary.file);
    var changed = false;
    if (protection != null) {
      changed |= records.setIdentityProtection(host, protection, now: now);
    }
    if (ack != null && ack['acknowledged'] == true) {
      changed |= records.setAdminRisk(host, ack, now: now);
    }
    if (changed) await savePrimary();
  }

  /// The link address [address] (null: off) of the host [host] followed;
  /// whether it changed.
  bool _followLinkAddress(String host, String? address) {
    final trust = _trust;
    if (trust == null || !trust.setHostAddress(host, address)) return false;
    log.info('link_address_followed', {'host': host, 'address': ?address});
    return true;
  }

  /// This device's record names how its service protects its identity key
  /// (protocol.md 6.11), which the app's admin-breach warning names when it
  /// makes the device a server; whether the record changed. The app's own
  /// service never says (a standalone service beside it does).
  bool _recordIdentityProtection(KdbxFile primary) => config.inApp
      ? false
      : TomSecretsDeviceRecords(primary).setIdentityProtection(
          _trust?.device ?? config.host,
          identityProtection.id,
          now: now,
        );

  /// Records [acknowledgement] of the admin-breach warning for the server
  /// [host] (`host.adminRisk`, protocol.md 6.11) in its device record and
  /// audits it; answers whether the record changed. Throws [StateError]
  /// while locked or in server mode, [ArgumentError] for an
  /// acknowledgement that is none.
  Future<bool> recordAdminRisk(
    String host,
    Map<String, Object?> acknowledgement,
  ) async {
    final primary = _vaults.primary;
    if (serverMode || primary == null) {
      throw StateError('unlock the service on the primary first');
    }
    if (acknowledgement['acknowledged'] != true ||
        TomSecretsIdentityProtection.of(
              acknowledgement['level'] as String?,
            ) ==
            null ||
        acknowledgement['vaults'] is! List ||
        acknowledgement['by'] is! String) {
      throw ArgumentError(
        'adminRisk needs acknowledged: true, by, level and vaults',
      );
    }
    final changed = TomSecretsDeviceRecords(
      primary.file,
    ).setAdminRisk(host, acknowledgement, now: now);
    if (changed) await savePrimary();
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: const {'kind': 'admin'},
        refs: ['host: $host', jsonEncode(acknowledgement)],
        outcome: 'admin_risk',
      ),
    );
    return changed;
  }

  /// This device's record names its service's identity key; whether the
  /// record changed.
  bool _recordServiceKey(KdbxFile primary) =>
      TomSecretsDeviceRecords(primary).setServiceKey(
        _trust?.device ?? config.host,
        base64.encode(identityKey),
        now: now,
      );

  /// The admin key the starter handed over (protocol.md 6.1): any admin
  /// program proves it.
  final Uint8List _adminKey;

  /// The admin keys claimed (protocol.md 6.2), one per admin program (its
  /// measured executable): a claim replaces that program's key alone, so
  /// the manager app and `tsm` each keep their own (on macOS neither reads
  /// the other's keychain item).
  final Map<String, Uint8List> _claimedAdminKeys = {};

  /// The `github:` opener, when the service built its own.
  late final TomSecretsGitHubOpener? _github = config.opener == null
      ? TomSecretsGitHubOpener(
          device: config.host,
          tokens: _githubToken,
          cacheDirectory: config.bootstrap.cacheDirectory,
          useCache: _useOfflineCache,
          baseUrl: config.githubBaseUrl,
          httpClient: config.githubClient,
          clock: config.clock,
          remoteFor: config.githubRemoteFor,
          readerFor: config.githubReaderFor,
          slots: _slots,
        )
      : null;

  /// **[C]** This device's slot secret and the devices a format-2 write
  /// carries, shared by the vault set and the openers.
  final TomSecretsSlotDirectory _slots = TomSecretsSlotDirectory();

  /// **[D]** The `tsm:` opener, when the service built its own: the server
  /// key and realm key of each vault from the primary's entry, this
  /// device's approver key to create realms and vaults.
  late final TomSecretsTsmOpener? _tsm = config.opener == null
      ? TomSecretsTsmOpener(
          access: _tsmAccess,
          admin: _tsmAdmin,
          clientAdmins: _tsmClientAdmins,
          cacheDirectory: config.bootstrap.cacheDirectory,
          useCache: _useOfflineCache,
          slots: _slots,
          clock: config.clock,
          book: _loadHeadBook(),
          saveBook: _saveHeadBook,
          onSplitView: _splitViewFound,
          onHeadsChanged: _headsChanged,
          // [D] A vault's mirror on GitHub (protocol.md 6.17).
          readMirror: (mirror) => _github!.read(mirror),
          writeMirror: (mirror, bytes, version) =>
              _github!.writeMirror(mirror, bytes, version: version),
          knownVersion: (locator) => _vaults.knownVersions.of(locator),
          reachFor: _tsmReach,
        )
      : null;

  /// **[D]** The file in a realm's data directory naming the addresses its
  /// tsm servers are reached at when not at their public URLs (protocol.md
  /// 6.22 R2): `{<public origin>: <address>}`, written when an invitation
  /// is redeemed with an address. No secret.
  static const String serverReachFile = 'server-reach.json';

  /// **[D]** The address the server of public URL [origin] is reached at
  /// on this device ([serverReachFile]), or null.
  Uri? _tsmReach(Uri origin) {
    final device = _realmHost ?? this;
    return _ownReach(origin) ??
        // [D] Another realm of this device reaches that server elsewhere (a
        // realm joined by invitation with an address, protocol.md 6.15).
        [
          device,
          ...device._realmEngines.values,
        ].map((e) => e._ownReach(origin)).nonNulls.firstOrNull;
  }

  /// The address this realm's own reach file names for [origin], or null.
  Uri? _ownReach(Uri origin) {
    final file = File(
      '${config.bootstrap.dataDirectory}${Platform.pathSeparator}'
      '$serverReachFile',
    );
    if (!file.existsSync()) return null;
    try {
      final map = jsonDecode(file.readAsStringSync());
      final key = origin.toString().replaceFirst(RegExp(r'/$'), '');
      final reach = map is Map ? map[key] : null;
      return reach is String ? Uri.parse(reach) : null;
    } on FormatException {
      return null;
    }
  }

  // --- subscriptions to tsm server realms (protocol.md 6.17) --------------

  /// **[D]** This device's subscriptions to the realms of its `tsm:`
  /// vaults, while unlocked.
  late final TomSecretsStorePushes? _pushes = _tsm == null
      ? null
      : TomSecretsStorePushes(
          subscribe: (locator, {required asAdmin}) =>
              _tsm.subscribe(locator, asAdmin: asAdmin),
          readAudit: _tsm.realmAudit,
          onChange: _pushedChange,
          onAlert: _storeAlert,
          directory: config.bootstrap.dataDirectory,
          onLog: log.info,
          clock: config.clock,
        );

  Timer? _pushRefresh;
  Timer? _pushSync;
  int _pushHolds = 0;
  bool _pushedWhileHeld = false;

  /// Holds back the refresh a server's push asks for, until the answered
  /// function is called; a push meanwhile refreshes then. For tests that
  /// write a server vault from another device and save over the revision
  /// held before it (the merge before the save, protocol.md 6.4): without
  /// it the push's refresh can move the held copy first, and the save is
  /// refused `stale_base` instead. The normal refresh is not held.
  void Function() holdPushedRefreshes() {
    _pushHolds++;
    // A push that came just before waits too.
    if (_pushRefresh?.isActive ?? false) {
      _pushRefresh!.cancel();
      _pushedWhileHeld = true;
    }
    var released = false;
    return () {
      if (released) return;
      released = true;
      _pushHolds--;
      if (_pushHolds == 0 && _pushedWhileHeld) {
        _pushedWhileHeld = false;
        _pushedChange('');
      }
    };
  }

  /// Subscribes to the served realms now and keeps the subscriptions in
  /// step with the vaults served (a vault created, added, moved or
  /// removed) while unlocked.
  void _startPushes() {
    if (_pushes == null) return;
    _syncPushes();
    _pushSync?.cancel();
    _pushSync = Timer.periodic(const Duration(seconds: 2), (_) {
      if (!isLocked) _syncPushes();
    });
  }

  /// The alerts of tsm server realms since the unlock (`status.storeAlerts`),
  /// the newest last, at most 50.
  final List<Map<String, Object?>> _storeAlerts = [];

  /// The served `tsm:` vaults' realms are subscribed to; the others ended.
  void _syncPushes() => _pushes?.sync([
    for (final s in _vaults.status)
      if (s.locator case final l?)
        if (l.startsWith('tsm:'))
          l
        // A repository adopted by a tsm server and used through it.
        else
          ?_routeLocator(l),
  ]);

  /// A pushed change: the vaults are refreshed at once (several pushes in
  /// a moment are one refresh).
  void _pushedChange(String realmKey) {
    if (isLocked) return;
    if (_pushHolds > 0) {
      _pushedWhileHeld = true;
      return;
    }
    _pushRefresh?.cancel();
    _pushRefresh = Timer(const Duration(milliseconds: 150), () {
      if (!isLocked) unawaited(refresh(force: true));
    });
  }

  /// An alert of a tsm server realm (`outside_write`, `revoked`,
  /// `audit_broken`): the apps are told (`store_alert`, its realm the
  /// service's), the status and the audit keep it.
  void _storeAlert(Map<String, Object?> alert) {
    final vault = alert['vault'];
    final stores = vault is String
        ? _storesOfServerRealm('${alert['client']}', '${alert['serverRealm']}')
        : const <String, String>{};
    final json = {
      'realm': 'default',
      ...alert,
      'store': ?stores[vault],
      'message': switch (alert['kind']) {
        'outside_write' =>
          '$vault was written to the repository directly, not through the '
              'server, while only the server may write it',
        'revoked' => 'the server no longer lists this device',
        'audit_broken' =>
          'the server\'s audit does not check (${alert['problem']})',
        _ => null,
      },
      'at': now.toUtc().toIso8601String(),
    };
    _storeAlerts.add(json);
    while (_storeAlerts.length > 50) {
      _storeAlerts.removeAt(0);
    }
    log.info('store_alert', {
      'kind': alert['kind'],
      'client': alert['client'],
      'serverRealm': alert['serverRealm'],
      'vault': vault,
    });
    _emit({'op': 'store_alert', ...json});
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: const {'kind': 'store-alert'},
        refs: [
          'realm: ${alert['address']}/${alert['client']}/'
              '${alert['serverRealm']}',
          if (vault != null) 'vault: $vault',
          if (alert['problem'] != null) 'problem: ${alert['problem']}',
        ],
        outcome: '${alert['kind']}',
      ),
    );
  }

  /// **[D]** The realms whose audit this device keeps as a client admin
  /// (`audit.stores`).
  List<Map<String, Object?>> storeAudits() =>
      _pushes?.auditRealms() ?? const [];

  /// **[D]** The audit of the server realm whose audit id is [audit]
  /// after [from] (`audit.store.query`).
  List<Map<String, Object?>> storeAuditQuery(
    String audit, {
    int from = 0,
    int limit = 1000,
  }) => _pushes?.auditQuery(audit, from: from, limit: limit) ?? const [];

  // --- split-view protection (protocol.md 6.21) ----------------------------

  /// **[D]** Where the device keeps what it knows of the tsm server realms'
  /// head logs: `store-heads.json` in the data directory (0600; no secret,
  /// it names vaults, versions and blobs).
  String get _headBookPath =>
      '${config.bootstrap.dataDirectory}${Platform.pathSeparator}'
      'store-heads.json';

  TomSecretsHeadBook _loadHeadBook() {
    try {
      final file = File(_headBookPath);
      if (!file.existsSync()) return TomSecretsHeadBook();
      return TomSecretsHeadBook.fromJson(jsonDecode(file.readAsStringSync()));
    } on TomSecretsStateVersionException {
      // A newer service's book is never replaced by an empty one.
      rethrow;
    } on Object catch (e) {
      log.info('store_heads_unreadable', {'error': e.runtimeType.toString()});
      return TomSecretsHeadBook();
    }
  }

  Future<void> _saveHeadBook(TomSecretsHeadBook book) {
    // Why: saves one after another; two at once share the temporary file,
    // which Windows refuses to open or rename while the other holds it.
    final text = jsonEncode(book.toJson());
    final write = _headBookWriting.then((_) => _writeHeadBook(text));
    _headBookWriting = write.then<void>((_) {}, onError: (Object _) {});
    return write;
  }

  /// The head book's last save, which the next one waits for.
  Future<void> _headBookWriting = Future<void>.value();

  Future<void> _writeHeadBook(String text) async {
    final temp = File('$_headBookPath.tmp');
    await temp.writeAsString(text, flush: true);
    if (!Platform.isWindows) await Process.run('chmod', ['600', temp.path]);
    await temp.rename(_headBookPath);
  }

  /// The split view [split] as the `split_view` event and `status` name it.
  Map<String, Object?> _splitViewJson(TomSecretsSplitView split) =>
      split.toWire(
        stores: _storesOfServerRealm(split.client, split.serverRealm),
        held: _heldRevision,
      );

  /// The stores whose vaults are in [client]'s [serverRealm], by vault path.
  Map<String, String> _storesOfServerRealm(String client, String serverRealm) {
    final stores = <String, String>{};
    for (final s in _vaults.status) {
      final locator = s.locator;
      if (locator == null) continue;
      final tsm = _tsmLocatorOf(locator);
      if (tsm == null) continue;
      final parsed = TomSecretsTsmLocator.parse(tsm);
      if (parsed.client == client && parsed.realm == serverRealm) {
        stores[parsed.path] = s.name;
      }
    }
    return stores;
  }

  /// The revision of the copy of [store] this device holds, or null.
  String? _heldRevision(String store) =>
      _vaults.status.where((s) => s.name == store).firstOrNull?.revision;

  /// The `tsm:` locator a store's [locator] is read through (its own, or
  /// the server's for an adopted repository), or null.
  String? _tsmLocatorOf(String locator) {
    final routed = _routeLocator(locator);
    if (routed != null) return routed;
    try {
      return TomSecretsVaultLocator.parse(locator) is TomSecretsTsmLocator
          ? locator
          : null;
    } on TomSecretsLocatorException {
      return null;
    }
  }

  /// A split view found: writes to the vault stop (the opener refuses
  /// them), the apps are told, the audit records it, and this device's
  /// heads go to every linked device, whose services find it too and tell
  /// their apps.
  void _splitViewFound(TomSecretsSplitView split) {
    final json = _splitViewJson(split);
    log.info('split_view', {
      'vault': split.vault,
      'reason': split.reason,
      'heads': split.heads.length,
    });
    _emit({'op': 'split_view', ...json});
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: const {'kind': 'split-view'},
        refs: [
          'vault: ${split.realmKey}/${split.vault}',
          'reason: ${split.reason}',
          for (final h in split.heads)
            '${h['device'] ?? h['writer'] ?? 'tree head'}: '
                '${h['version'] ?? h['size']} ${h['blob'] ?? h['root']}',
        ],
        outcome: 'split_view',
      ),
    );
    _headsChanged(split.realmKey);
  }

  /// This device took a new head of the realm [realmKey]: its gossip goes
  /// to every device linked to it, either way round.
  void _headsChanged(String realmKey) {
    for (final m in _storeHeadsMessages(only: realmKey)) {
      _approvals?.sendToLinks(m);
      _approverLinks?.sendAll(m);
    }
  }

  List<Map<String, Object?>> _storeHeadsMessages({String? only}) => [
    for (final g in _tsm?.gossip() ?? const [])
      if ((only == null || g.realmKey == only) && g.sth != null)
        {
          'op': 'storeHeads',
          'realm': 'default',
          'sth': g.sth,
          'heads': g.heads.take(256).toList(),
        },
  ];

  @override
  List<Map<String, Object?>> storeHeadsMessages() =>
      isLocked ? const [] : _storeHeadsMessages();

  @override
  Future<void> storeHeadsTake(
    String device,
    Map<String, Object?> message,
  ) async {
    final tsm = _tsm;
    if (tsm == null || isLocked) return;
    final sth = message['sth'];
    final heads = message['heads'];
    try {
      await tsm.takeGossip(sth is Map ? sth.cast<String, Object?>() : null, [
        if (heads is List)
          for (final h in heads.take(256))
            if (h is Map) h.cast<String, Object?>(),
      ]);
    } on Object catch (e) {
      log.info('store_heads_failed', {
        'device': device,
        'error': e.runtimeType.toString(),
      });
    }
  }

  /// **[D]** The split views this device holds open (`status.splitViews`).
  List<Map<String, Object?>> get splitViews => [
    for (final s in _tsm?.book.splitViews ?? const <TomSecretsSplitView>[])
      if (!s.resolved) _splitViewJson(s),
  ];

  /// **[D]** Ends the split view of [store] (`splitView.resolve`): the head
  /// with the blob [keep] (one of the split view's, or this device's copy:
  /// absent, or the copy's revision) is fetched, the split view resolved in
  /// this device's book, the store read again from its current head, and
  /// the kept file written over it as a new version above every version
  /// seen. A split view of the whole realm ends with any of its stores.
  Future<TomSecretsSaveResult> resolveSplitView(
    String store,
    String? keep,
  ) async {
    final tsm = _tsm;
    if (tsm == null) {
      throw TomSecretsSaveException(
        'not_found',
        'no vault on a tsm server named $store',
        reason: 'store',
      );
    }
    final locator = _vaults.status
        .where((s) => s.name == store)
        .firstOrNull
        ?.locator;
    final done = await tomSecretsResolveSplitView(
      tsm: tsm,
      vaults: _vaults,
      store: store,
      tsmLocator: locator == null ? null : _tsmLocatorOf(locator),
      keep: keep,
      refresh: () => refresh(force: true),
      save: (kept, base) => save(store, kept, baseRevision: base),
    );
    final split = done.split;
    log.info('split_view_resolved', {
      'vault': split.vault,
      'keep': done.ownCopy ? 'held' : done.kept,
    });
    _emit({'op': 'split_view', ..._splitViewJson(split), 'resolved': true});
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: const {'kind': 'split-view'},
        refs: ['vault: ${split.realmKey}/${split.vault}', 'kept: ${done.kept}'],
        outcome: 'split_view_resolved',
      ),
    );
    return done.result;
  }

  /// **[D]** The access the primary (or a server's key file) keeps for the
  /// `tsm:` vault [vault]: its own entry, else one of its realm, else the
  /// copy a move left there.
  Future<TomSecretsTsmAccess?> _tsmAccess(TomSecretsTsmLocator vault) async {
    // An adopted repository reached through the server (protocol.md 6.20).
    for (final r in [
      ..._serverRealms.values,
      if (_vaults.primary case final primary?)
        ...TomSecretsServerRealms(primary.file).list(),
    ]) {
      if (r.realmLocator == vault.repositoryIdentity) {
        final access = TomSecretsTsmAccess.ofServerRealm(r);
        if (access != null) return access;
      }
    }
    final entries = <TomSecretsVaultKeys>[
      if (serverMode) ...?_hostKeys?.served,
      if (_vaults.primary case final primary?)
        ...TomSecretsPrimaryVaults(primary.file).list(),
    ];
    TomSecretsTsmAccess? ofRealm;
    for (final keys in entries) {
      if (keys.locator == vault.text) {
        final own = TomSecretsTsmAccess.of(keys) ?? _tsmSlotAccess(keys);
        if (own != null) return own;
      }
      final at = TomSecretsVaultLocator.parse(keys.locator);
      if (ofRealm == null &&
          at is TomSecretsTsmLocator &&
          at.repositoryIdentity == vault.repositoryIdentity) {
        ofRealm = TomSecretsTsmAccess.of(keys) ?? _tsmSlotAccess(keys);
      }
    }
    if (ofRealm != null) return ofRealm;
    final moved = _vaults.movedCopyAt(vault.text);
    return moved == null ? null : TomSecretsTsmAccess.of(moved);
  }

  /// **[D]** A server-mode host's read-only access to a `tsm:` vault its
  /// key file names with the server's identity key and no realm key
  /// (protocol.md 6.11, 6.17 step 2): a session from its slot key, under its
  /// host name, which the realm's device lists name with that slot key.
  /// Null outside server mode or for an entry without the server's key.
  TomSecretsTsmAccess? _tsmSlotAccess(TomSecretsVaultKeys keys) {
    final identity = keys.serverIdentity;
    final trust = _trust;
    if (!serverMode || identity == null || trust == null) return null;
    if (keys.realmKey != null) return null;
    final Uint8List key;
    try {
      key = base64.decode(identity);
    } on FormatException {
      return null;
    }
    return TomSecretsTsmAccess.slot(
      identity: key,
      device: host,
      slotKey: trust.slotKey,
    );
  }

  /// **[D]** The realm keys this device holds, in any of its realms, for
  /// the server and client of [vault] (protocol.md 6.15, 6.19): a realm
  /// joined by invitation enrolled its realm key as the client's admin.
  Future<List<TomSecretsTsmAccess>> _tsmClientAdmins(
    TomSecretsTsmLocator vault,
  ) async {
    final prefix = 'tsm:${vault.serverAddress}/${vault.client}/';
    // A further realm's engine looks in every realm of the device too.
    final device = _realmHost ?? this;
    return [
      for (final s in {this, device, ...device._realmEngines.values})
        for (final r in [
          ...s._serverRealms.values,
          if (s._vaults.primary case final primary?)
            ...TomSecretsServerRealms(primary.file).list(),
        ])
          if (r.realmLocator.startsWith(prefix))
            ?TomSecretsTsmAccess.ofServerRealm(r),
    ];
  }

  /// **[D]** The pinned identity key (base64) of the tsm server at
  /// [address], from a realm of [client] this device holds; refused when it
  /// holds none.
  Future<String> _heldServerIdentity(String address, String client) async {
    final TomSecretsTsmLocator at;
    try {
      at = TomSecretsTsmLocator.parse(
        'tsm:${address.replaceFirst(RegExp(r'/$'), '')}/$client/realms/x',
      );
    } on TomSecretsLocatorException catch (e) {
      throw TomSecretsSaveException('malformed', e.message, reason: 'server');
    }
    for (final a in await _tsmClientAdmins(at)) {
      return base64.encode(a.identity);
    }
    throw TomSecretsSaveException(
      'denied',
      'this device holds no realm of that client on that server',
      reason: 'not_client',
    );
  }

  /// **[D]** This device's name and approver key: the client admin that
  /// creates a realm and a vault on a tsm server.
  Future<({String device, TomSecretsApproverKey key})> _tsmAdmin() async {
    final trust = _trust;
    if (trust == null) {
      throw TomSecretsSaveException('locked', 'unlock the service first');
    }
    return (device: config.host, key: await trust.approverKey());
  }

  late final TomSecretsVaultSet _vaults =
      TomSecretsVaultSet(
          opener:
              config.opener ??
              TomSecretsLocatorOpener(
                file: TomSecretsFileOpener(slots: _slots),
                github: _github,
                tsm: _tsm,
                route: _routeLocator,
              ),
          clock: config.clock,
          slots: _slots,
        )
        ..onPrimaryKeysChanged = _primaryKeysTaken
        // Another member's shared vault on a tsm server, read as this device.
        ..tsmAdminReader = _tsm?.readBesideAsAdmin;

  /// The set took up the primary's next keys (part-key-rotation): they are
  /// its keys in the keychain from now on.
  Future<void> _primaryKeysTaken(TomSecretsHeldKeys keys) async {
    await _keepPrimaryKeys(_primaryLocator, keys);
    log.info('primary_next_keys_taken', {});
  }

  Timer? _refreshTimer;

  // The look at the other service of this user (protocol.md 6.7): the
  // device container it wrote, and for an in-app service whether a
  // standalone one runs. Independent of the refresh, which may be off.
  Timer? _deviceTimer;
  final Map<String, String> _reminded = {};
  late final TomSecretsDeviceKeys _deviceKeys = TomSecretsDeviceKeys(
    mode: config.bootstrap.deviceKey,
    host: config.host,
    containerPath: config.bootstrap.deviceContainer,
    // The configured keychain even in server mode: its container opens
    // under the identity key's derived key, never through these keys, but
    // a keychain mode is checked against the store at the start.
    keychain: config.keychain,
  );
  late final TomSecretsLockTimer _lockTimer = TomSecretsLockTimer(
    source: config.idleSource,
    lock: (reason) => lock(reason: reason),
    interval: config.lockCheckInterval,
  );
  TomSecretsDeviceContainer? _device;
  TomSecretsTrust? _trust;

  /// The primary's locator: the bootstrap's, until a move of the primary
  /// (`vault.move`) changes it (and the bootstrap file with it); empty in
  /// server mode, which opens no primary.
  late String _primaryLocator = config.bootstrap.primary ?? '';
  TomSecretsApprovals? _approvals;
  TomSecretsApproverLinks? _approverLinks;
  TomSecretsRelayLinkHost? _relayLinkHost;
  final TomSecretsLinkStates _linkStates = TomSecretsLinkStates();
  TomSecretsAuditLog? _audit;
  TomSecretsLinkServer? _linkServer;
  // Remote admin (protocol.md 6.9): the state read at the start, the
  // listener while `remoteAdmin` names an address (a standalone service).
  TomSecretsRemoteAdminState? _remoteState;
  TomSecretsRemoteAdminServer? _remoteServer;
  Timer? _lastUsedTimer;
  ServerSocket? _clientServer;
  ServerSocket? _groupClientServer;
  ServerSocket? _nodeClientServer;
  TomSecretsCsiServer? _csiServer;

  /// **[D]** The network gateway (L-B), when configured.
  TomSecretsGatewayServer? _gatewayServer;

  /// **[D]** The operations listener (protocol.md 6.32); open until the
  /// service stops, through a drain.
  TomSecretsOperationsServer? _operationsServer;

  /// The operations listener, or null.
  TomSecretsOperationsServer? get operationsServer => _operationsServer;

  /// The gateway's listener (L-B), or null.
  TomSecretsGatewayServer? get gatewayServer => _gatewayServer;

  /// **[D]** The service's metrics (protocol.md 6.32).
  @override
  late final TomSecretsServiceMetrics metrics = TomSecretsServiceMetrics(
    unlocked: () => !isLocked,
    keyFileAge: () => switch (_hostKeysCurrentAt) {
      final at? when serverMode => now.difference(at),
      _ => null,
    },
    version: tomSecretsServiceVersion,
  );

  /// Server mode: when the key file was last read or confirmed current.
  DateTime? _hostKeysCurrentAt;

  /// **[D]** Why the service does not serve (protocol.md 6.31, 6.32), or
  /// null: `draining`, `locked`, in server mode `key_file:<state>` (its key
  /// file not current) or `no_route` (no route for a waiting request).
  String? get notReadyReason {
    if (_draining || _stopping) return 'draining';
    if (isLocked) return 'locked';
    if (!serverMode) return null;
    final state = _hostKeysState['state'];
    if (state != 'current') return 'key_file:${state ?? 'unread'}';
    final routes = controlStatus['routes'];
    if (routes is List && routes.contains('no_route')) return 'no_route';
    return null;
  }

  /// The gateway's port, when it listens (for a test or a probe).
  int? get gatewayPort => _gatewayServer?.port;

  /// The gateway's logic, when it listens.
  TomSecretsGateway? get gateway => _gatewayServer?.gateway;
  ServerSocket? _adminServer;
  String _clientToken = '';
  final Set<_ClientSession> _clients = {};

  /// The client endpoint's rate limits, per measured identity.
  late final TomSecretsRateLimits _rateLimits = TomSecretsRateLimits(
    settings: config.rateLimits,
    now: config.rateLimitClock,
  );
  final Set<_AdminSession> _admins = {};

  /// **[D]** The further realms' engines by local name (protocol.md 6.15),
  /// while running; empty on a device with one primary and in an engine.
  final Map<String, TomSecretsService> _realmEngines = {};

  /// **[D]** The default realm's service this engine runs inside, or null
  /// (the default realm's service itself).
  TomSecretsService? _realmHost;

  /// **[D]** This service's realm's local name (protocol.md 6.15).
  String get realmName => config.bootstrap.realm;

  /// **[D]** The uid of this service's realm (protocol.md 6.15), as its
  /// trust material recorded it, or null for a legacy realm (and while
  /// locked): every realm-bound object this service signs or checks, and
  /// its approval links, are bound to it.
  String? get realmUid => _trust?.realm;

  /// **[D]** The further realms' engines by local name.
  Map<String, TomSecretsService> get realmEngines =>
      Map.unmodifiable(_realmEngines);

  /// **[D]** The service of the realm [name]: this one for its own realm,
  /// an engine for a further realm, null for a realm the device does not
  /// hold.
  TomSecretsService? realmService(String name) =>
      name == realmName ? this : _realmEngines[name];

  /// **[D]** The file in a further realm's data directory naming its uid
  /// (protocol.md 6.15): its keychain names are known from it before the
  /// unlock. No secret.
  static const String realmUidFile = 'realm-uid';

  /// **[D]** Records [uid] (the primary's `tsm.realm`) in [trust] when it
  /// holds none yet (a realm others knew as legacy stays one); whether the
  /// trust changed. A primary naming another uid than the one recorded is
  /// logged and changes nothing: the recorded uid stays authoritative. A
  /// further realm's engine keeps the uid beside its state too
  /// ([realmUidFile]), for its keychain names.
  Future<bool> _recordRealmUid(TomSecretsTrust trust, String? uid) async {
    var changed = false;
    try {
      changed = trust.recordRealm(
        uid,
        legacyKnown: trust.approvers.isNotEmpty || trust.hosts.isNotEmpty,
      );
    } on StateError {
      log.info('realm_uid_mismatch', {'recorded': trust.realm, 'primary': uid});
    }
    if (changed) log.info('realm_uid', {'realm': realmName});
    final recorded = trust.realm;
    if (config.realmEngine && recorded != null) {
      final file = File(
        '${config.bootstrap.dataDirectory}${Platform.pathSeparator}'
        '$realmUidFile',
      );
      if (!await file.exists() || await file.readAsString() != recorded) {
        await file.writeAsString(recorded);
      }
      if (config.realmKeychain case final keychain?) {
        keychain.uid = recorded;
        await keychain.moveFallback();
      }
    }
    return changed;
  }

  /// **[D]** Starts an engine for every further realm of the bootstrap
  /// (protocol.md 6.15): its own data directory, keychain names and log,
  /// the device's identity key; it binds nothing.
  Future<void> _launchRealmEngines() async {
    for (final entry in config.bootstrap.realms) {
      _realmEngines[entry.name] = await _startRealmEngine(entry);
    }
  }

  /// **[D]** Starts the engine of the further realm [entry] (protocol.md
  /// 6.15): its data directory below this one's, its keychain names (those
  /// its data directory names, else its uid's as an earlier unlock
  /// recorded it, else its name's), its log, the device's identity key.
  Future<TomSecretsService> _startRealmEngine(
    TomSecretsRealmEntry entry,
  ) async {
    final bootstrap = config.bootstrap.forRealm(entry);
    final keychain = config._keychain is TomSecretsRealmKeychain
        ? (config._keychain as TomSecretsRealmKeychain).inner
        : config._keychain;
    final uidFile = File(
      '${bootstrap.dataDirectory}${Platform.pathSeparator}$realmUidFile',
    );
    final text = await uidFile.exists()
        ? (await uidFile.readAsString()).trim()
        : null;
    final known = text != null && tomSecretsRealmUidPattern.hasMatch(text)
        ? text
        : null;
    final named = tomSecretsReadRealmKeychainNames(bootstrap.dataDirectory);
    final engine = await TomSecretsService.launch(
      config.forRealm(
        bootstrap: bootstrap,
        keychain: keychain == null
            ? null
            : named != null
            ? TomSecretsRealmKeychain.named(keychain, entry.name, named)
            : TomSecretsRealmKeychain(keychain, entry.name, uid: known),
        log: TomSecretsLog(bootstrap.logFile, level: bootstrap.logLevel),
        identityKey: _identityKey,
        startedAt: startedAt,
      ),
    );
    engine._realmHost = this;
    log.info('realm_engine', {
      'realm': entry.name,
      'serverMode': bootstrap.serverMode,
    });
    return engine;
  }

  /// **[D]** The realms of this device (`realm.list`, `status.realms`):
  /// each with its kind, locator, whether it is the default and locked.
  List<Map<String, Object?>> realmsReport() => [
    for (final service in [this, ..._realmEngines.values])
      {
        'name': service.realmName,
        // Its uid as recorded (an engine's known from its folder before its
        // unlock); none for a legacy realm.
        'uid': ?(service.realmUid ?? service.config.realmKeychain?.uid),
        'kind': service._realmKind,
        'locator': service.serverMode
            ? (service.config.bootstrap.hostKeys ?? '')
            : service._primaryLocator,
        'default': identical(service, this),
        'locked': service.isLocked,
        'primary': service.config.bootstrap.primary ?? '',
        if (service.serverMode) 'serverMode': true,
      },
  ];

  String get _realmKind {
    final locator = serverMode
        ? (config.bootstrap.hostKeys ?? '')
        : _primaryLocator;
    final colon = locator.indexOf(':');
    return colon < 0 ? 'file' : locator.substring(0, colon);
  }

  int _authFailures = 0;

  /// The logins a browser prompt allowed `once` (protocol.md 5.5): by the
  /// browser host as started by its browser (the grant subject an `always`
  /// would have written), the entries (`<store>/<uuid>`) and until when. The
  /// browser host lists them and reads each once until then; the extension's
  /// list and its fill are separate host processes, so this is the
  /// service's, not one connection's. Forgotten at the lock.
  final Map<String, Map<String, DateTime>> _browserOnce = {};

  /// The hosts' audit chains this device holds as their approver
  /// (protocol.md 7.7), while unlocked.
  TomSecretsAuditInbox? _auditInbox;
  Timer? _auditTimer;
  DateTime? _auditRepoAt;
  bool _auditTicking = false;

  /// Records made while the audit log is closed (locked: a failed unlock),
  /// written when it opens.
  final List<TomSecretsAuditRecord> _auditPending = [];

  /// The alert last told per host (its kind), so each is told once.
  final Map<String, String> _auditAlerted = {};

  /// Derived credentials kept per program and secret until 5 minutes
  /// before they expire (protocol.md 5.2); forgotten at the lock.
  late final TomSecretsDerivationCache _derived = TomSecretsDerivationCache(
    now: config.clock,
  );

  /// Makes derived credentials (protocol.md 5.2).
  late final TomSecretsDeriver _deriver = TomSecretsDeriver(
    client: config.deriveClient ?? config.githubClient ?? http.Client(),
    stsEndpoint: config.stsEndpoint,
    githubApi: Uri.parse(config.githubBaseUrl),
    now: config.clock,
  );

  /// How long a browser prompt's `once` holds.
  static const browserOnceFor = Duration(minutes: 10);
  final Completer<void> _done = Completer<void>();
  Completer<void> _unlocked = Completer<void>();
  bool _stopping = false;

  /// Whether [drain] began: nothing listens any more.
  bool _draining = false;

  /// Whether the listening endpoints are closed.
  bool _serversClosed = false;

  /// Completes when the service has stopped.
  Future<void> get done => _done.future;

  /// Whether the service is locked.
  @override
  bool get isLocked => !_vaults.isUnlocked;

  /// Whether the browser extension's development build is admitted: a
  /// development build whose user turned on `browserDevelopmentExtension`.
  bool get admitsDevelopmentExtension =>
      config.developmentBuild && settings.browserDevelopmentExtension;

  /// The device settings (defaults while locked).
  @override
  TomSecretsDeviceSettings get settings =>
      _device?.settings ?? const TomSecretsDeviceSettings();

  /// The quick unlock (protocol.md 6.4): the primary's keys sealed in this
  /// process's memory under the PIN and the biometric's token.
  late final TomSecretsQuickUnlock quickUnlock = TomSecretsQuickUnlock(
    kdf: config.quickUnlockKdf,
    now: () => now,
  );

  /// Unlocks with [keys] the user typed (the master password) or the app
  /// remembered for them: the quick unlock's age limit counts from now.
  Future<void> unlockWithPassword(TomSecretsHeldKeys keys) async {
    await unlock(keys);
    _notePasswordUnlock();
  }

  void _notePasswordUnlock() {
    final encoded = _vaults.encodedPrimaryKeys();
    if (encoded == null) return;
    try {
      quickUnlock.passwordUnlocked(encoded);
    } finally {
      encoded.fillRange(0, encoded.length, 0);
    }
  }

  /// Unlocks with the keys the quick unlock opened ([encoded], wiped here).
  /// Keys the vault no longer takes (re-keyed elsewhere) end the quick
  /// unlock; the error is rethrown.
  Future<void> unlockQuick(Uint8List encoded, String via) async {
    final keys = TomSecretsHeldKeys.decode(encoded);
    encoded.fillRange(0, encoded.length, 0);
    try {
      await unlock(keys);
    } on KdbxInvalidKeyException {
      quickUnlock.wipe();
      rethrow;
    }
    log.info('unlock', {'via': via});
  }

  /// Seals the primary's keys under [pin] and turns the switch on in the
  /// device settings.
  Future<void> setQuickPin(String pin) async {
    final encoded = _vaults.encodedPrimaryKeys()!;
    try {
      await quickUnlock.setPin(pin, encoded);
    } finally {
      encoded.fillRange(0, encoded.length, 0);
    }
    if (!settings.quickUnlockPin) {
      await _device!.write(settings.withQuickUnlockPin(true));
    }
    log.info('quick_unlock', {'pin': 'set'});
  }

  /// Forgets the PIN and turns the switch off.
  Future<void> removeQuickPin() async {
    quickUnlock.removePin();
    if (settings.quickUnlockPin) {
      await _device!.write(settings.withQuickUnlockPin(false));
    }
    log.info('quick_unlock', {'pin': 'removed'});
  }

  /// Seals the primary's keys under a new token for the biometric and
  /// answers it (the caller wipes it).
  Future<Uint8List> newQuickToken() async {
    final encoded = _vaults.encodedPrimaryKeys()!;
    try {
      final token = await quickUnlock.newToken(encoded);
      log.info('quick_unlock', {'token': 'set'});
      return token;
    } finally {
      encoded.fillRange(0, encoded.length, 0);
    }
  }

  /// The offline cache, under the bootstrap's cache directory.
  TomSecretsOfflineCache get _offlineCache =>
      TomSecretsOfflineCache(Directory(config.bootstrap.cacheDirectory));

  /// Whether the `github:` opener keeps and reads the offline cache: the
  /// device setting once the settings are open; before (the primary opened
  /// at the unlock, ahead of the settings) whether a cache is on the disk,
  /// which only a device whose setting is on keeps (turning it off deletes
  /// it).
  bool _useOfflineCache() {
    if (_device != null) return settings.offlineCache;
    final root = Directory(config.bootstrap.cacheDirectory);
    return root.existsSync() &&
        root
            .listSync(recursive: true, followLinks: false)
            .any((e) => e is File);
  }

  /// Puts the copy held of every open `github:` store into the offline
  /// cache; answers how many.
  Future<int> _fillOfflineCache() async {
    final cache = _offlineCache;
    var count = 0;
    for (final status in _vaults.status) {
      final locator = status.locator;
      if (locator == null || !locator.startsWith('github:')) continue;
      if (_vaults.hasUnwritten(status.name)) continue;
      final held = await _vaults.heldCopy(status.name);
      if (held == null) continue;
      await cache.put(
        TomSecretsCachedVault(
          locator: locator,
          bytes: held.stored,
          head: held.revision,
          blobId: tomSecretsBlobId(held.stored),
          fetchedAt: status.fetchedAt ?? DateTime.now().toUtc(),
        ),
      );
      count++;
    }
    // In server mode the key file holds the vaults' keys: without it the
    // cached copies open nothing.
    final keyFile = hostKeysLocator;
    final keyBytes = _hostKeysBytes;
    final keyRevision = _hostKeysRevision;
    if (keyFile != null &&
        keyBytes != null &&
        keyRevision != null &&
        !keyRevision.startsWith('cache:')) {
      await cache.put(
        TomSecretsCachedVault(
          locator: keyFile,
          bytes: keyBytes,
          head: keyRevision,
          fetchedAt: DateTime.now().toUtc(),
        ),
      );
      count++;
    }
    return count;
  }

  /// When this start applied the in-memory default to settings stored
  /// before it and deleted their cache (`status.offlineCacheRemoved`), or
  /// null.
  DateTime? _offlineCacheRemoved;

  /// Applies the in-memory default once to settings stored before it
  /// (decision (a)): the offline cache turned off and deleted, the
  /// marker written. Then the vault set keeps a save the remote cannot take
  /// in memory whenever the cache is off.
  Future<void> _applyMemoryOnlyDefault() async {
    final device = _device!;
    if (!device.settings.memoryOnlyApplied) {
      await device.write(device.settings.withMemoryOnlyApplied());
      final files = await _offlineCache.wipe();
      _offlineCacheRemoved = DateTime.now().toUtc();
      log.info('offline_cache_removed', {'files': files, 'why': 'default'});
    }
    _vaults.keepUnwrittenSaves = !settings.offlineCache;
  }

  /// The device settings container, open while unlocked.
  TomSecretsDeviceContainer? get deviceContainer => _device;

  /// The vaults.
  TomSecretsVaultSet get vaults => _vaults;

  /// The client token of this start (TCP transport).
  String get clientToken => _clientToken;

  /// The machine resolution runs for.
  TomSecretsMachine get machine => TomSecretsMachine.current(
    host: config.host,
    values: {'env': ?settings.defaultEnvironment},
  );

  Future<void> _bind() async {
    final runtime = config.runtime;
    switch (runtime.transport) {
      case TomSecretsTransport.unix:
        _clientServer = await ServerSocket.bind(
          InternetAddress(runtime.clientSocket, type: InternetAddressType.unix),
          0,
        );
        _adminServer = await ServerSocket.bind(
          InternetAddress(runtime.adminSocket, type: InternetAddressType.unix),
          0,
        );
        // The user's alone whatever the umask is: an admin checks the
        // socket's owner and mode before it sends anything (protocol.md
        // 6.0).
        tomSecretsOwnerOnly([runtime.clientSocket, runtime.adminSocket]);
      case TomSecretsTransport.tcp:
        _clientServer = await ServerSocket.bind(
          InternetAddress.loopbackIPv4,
          0,
        );
        _adminServer = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        _clientToken = base64.encode(tomSecretsRandomBytes());
        await runtime.writeToken(_clientToken);
        await runtime.writePort(runtime.clientPortFile, _clientServer!.port);
        await runtime.writePort(runtime.adminPortFile, _adminServer!.port);
    }
    _clientServer!.listen((socket) => _ClientSession(this, socket));
    _adminServer!.listen((socket) => _AdminSession(this, socket));
    if (config.kubernetes case final node?
        when runtime.transport == TomSecretsTransport.unix) {
      // The node's pods (K-A): a start without it refuses, the node's
      // whole purpose.
      _nodeClientServer = await _bindNodeClient(node.socket);
      _nodeClientServer!.listen(
        (socket) => _ClientSession(this, socket, measurer: config.podMeasurer),
      );
      if (config.csi case final csi?) {
        // The CSI driver's provider (K-B): a start without it refuses,
        // as it was asked for; a sidecar (no kubelet) serves none.
        final kubelet = node.kubelet;
        if (kubelet == null) {
          throw StateError(
            'TSM_CSI_SOCKET is for a node service, not a sidecar '
            '(TSM_KUBERNETES_SIDECAR)',
          );
        }
        _csiServer = await TomSecretsCsiServer.bind(
          csi.socket,
          TomSecretsCsiProvider(
            cluster: node.cluster,
            kubelet: kubelet,
            verifier: csi.verifier,
            audience: csi.audience,
            values: _csiValues,
            log: config.log.info,
          ),
          version: tomSecretsServiceVersion,
        );
      }
    }
    if (config.docker case final host?
        when runtime.transport == TomSecretsTransport.unix) {
      // The host's containers (D-A): asked for, so a start without it
      // refuses.
      if (config.kubernetes != null) {
        throw StateError(
          'a service serves a Docker host or a Kubernetes node, not both',
        );
      }
      _nodeClientServer = await _bindNodeClient(host.socket);
      _nodeClientServer!.listen(
        (socket) => _ClientSession(this, socket, measurer: config.podMeasurer),
      );
      config.log.info('docker_host_listening', {
        'host': host.host,
        'socket': host.socket,
      });
    }
    if (config.gateway case final gateway?) {
      // The network gateway (L-B): asked for, so a start without it
      // refuses; it serves once the member's key file is read.
      _gatewayServer = await TomSecretsGatewayServer.bind(
        operations: _OperationsHost(this),
        TomSecretsGateway(
          host: _GatewayHost(this),
          config: gateway,
          proofs: TomSecretsPlatformProofs(
            httpClient: config.workloadClient,
            clock: () => now,
            replayGuard: TomSecretsGatewayReplayGuard(clock: () => now),
          ),
          clock: () => now,
        ),
      );
      config.log.info('gateway_listening', {
        'address': gateway.address.address,
        'port': _gatewayServer!.port,
        'tls': _gatewayServer!.gateway.tls,
      });
    }
    if (config.metricsListen case final listen? when !config.inApp) {
      // Asked for, so a start without it refuses.
      _operationsServer = await TomSecretsOperationsServer.bind(
        listen.address,
        listen.port,
        _OperationsHost(this),
      );
      config.log.info('operations_listening', {
        'address': _operationsServer!.address.address,
        'port': _operationsServer!.port,
      });
    }
    if (config.groupClientSocket case final path?
        when runtime.transport == TomSecretsTransport.unix) {
      // An extra like the agent: a start goes on without it.
      try {
        _groupClientServer = await _bindGroupClient(path);
        _groupClientServer!.listen((socket) => _ClientSession(this, socket));
      } on Object catch (e) {
        config.log.error('group_socket_unavailable', e);
      }
    }
    if (config.sshAgent) {
      // The agent is an extra: a start goes on without it (another process
      // holds the pipe, a socket path too long), and says so in the log.
      try {
        switch (runtime.transport) {
          case TomSecretsTransport.unix:
            await _agent.listenSocket(runtime.agentSocket);
          case TomSecretsTransport.tcp:
            await _agent.listenPipe(config.agentPipe);
        }
      } on Object catch (e) {
        config.log.error('agent_unavailable', e);
      }
    }
    Map<String, Object?> endpoint(ServerSocket server, String socket) =>
        runtime.transport == TomSecretsTransport.unix
        ? {'socket': socket}
        : {'port': server.port};
    await runtime.writeInfo(
      start: startedAt,
      client: endpoint(_clientServer!, runtime.clientSocket),
      admin: endpoint(_adminServer!, runtime.adminSocket),
      agent: _agent.endpoint,
    );
  }

  /// Binds the client endpoint at [path] in the App Group container: its
  /// folder made only the user's, a socket a dead service left replaced.
  static Future<ServerSocket> _bindGroupClient(String path) async {
    final dir = Directory(File(path).parent.path);
    await dir.create(recursive: true);
    await Process.run('chmod', ['700', dir.path]);
    if (await FileSystemEntity.type(path, followLinks: false) !=
        FileSystemEntityType.notFound) {
      await File(path).delete();
    }
    final server = await ServerSocket.bind(
      InternetAddress(path, type: InternetAddressType.unix),
      0,
    );
    tomSecretsOwnerOnly([path]);
    return server;
  }

  /// The entries each sync refused at its last plan
  /// (`<reference> <reason>`, by `<destination> <scope>`), so a refusal is
  /// audited once, not at every plan.
  final Map<String, Set<String>> _syncRefusedSeen = {};

  /// **[D]** A sync plan into Kubernetes Secrets (K-D, protocol.md 6.29)
  /// of [namespaces] for [cluster] (`sync.plan`): [syncPlan] for
  /// Kubernetes.
  ({Map<String, Object?> answer, List<TomSecretsFieldValue> held})
  kubernetesSyncPlan({
    required String cluster,
    required Set<String> namespaces,
    Map<String, String> have = const {},
  }) => syncPlan(
    destination: TomSecretsSyncDestination.kubernetes,
    scope: cluster,
    namespaces: namespaces,
    have: have,
  );

  /// **[D]** A sync plan (`sync.plan`) to [destination]: Kubernetes Secrets
  /// of [namespaces] for the cluster [scope] (K-D, protocol.md 6.29), or a
  /// cloud's secret store named [scope] (L-D, 6.30). The targets the served
  /// vaults' entries ask to be synced to; a production secret (outside a
  /// development vault) only under a sync exception (a grant
  /// `k8s-sync <cluster>/<namespace>` or `cloud-sync <store>/<name>` naming
  /// it, allowed, not expired). [have] maps a target's path
  /// (`<namespace>/<name>`, or the cloud secret's name) to the version it
  /// holds: an item at that version is answered without its values
  /// (`unchanged`), every other with them and audited `synced` (tsm's audit
  /// ends at the write). A refused entry is audited `denied:<reason>` once
  /// while it stays refused. The values ([TomSecretsFieldValue]s in `held`)
  /// are the caller's to dispose once sent.
  ({Map<String, Object?> answer, List<TomSecretsFieldValue> held}) syncPlan({
    required TomSecretsSyncDestination destination,
    required String scope,
    Set<String> namespaces = const {},
    Map<String, String> have = const {},
  }) {
    final resolver = _vaults.resolver;
    if (resolver == null) throw StateError('locked');
    final grants = _approvals?.grants ?? const <TomSecretsGrant>[];
    String canonical(String ref) {
      try {
        return TomSecretReference.parse(ref, realms: false).canonical;
      } on FormatException {
        return ref;
      }
    }

    final plan = tomSecretsSyncPlan(
      stores: resolver.stores,
      destination: destination,
      namespaces: namespaces,
      exception: (namespace, reference, uuidReference) {
        final path = canonical(reference);
        final uuid = canonical(uuidReference);
        final subject = tomSecretsSyncExceptionSubject(
          destination,
          scope,
          namespace: namespace,
        );
        return grants.any(
          (g) => tomSecretsIsSyncExceptionFor(
            subject: g.subject,
            secret: g.secret,
            decision: g.decision,
            expires: tomSecretsGrantExpiry(g.object),
            expectedSubject: subject,
            reference: path,
            uuidReference: uuid,
            now: now,
          ),
        );
      },
    );
    final cloud = destination.isCloud;
    final scopeKey = cloud ? 'name' : 'cluster';
    String auditTarget(String path) =>
        '${destination.exceptionKind} '
        '${cloud ? '${destination.id}/$scope' : scope}/$path';
    final held = <TomSecretsFieldValue>[];
    final secrets = <Map<String, Object?>>[];
    final refused = [for (final r in plan.refused) r.toJson()];
    final identity = {'kind': 'sync', 'to': destination.id, scopeKey: scope};
    Map<String, Object?> target(TomSecretsSyncItem item) => {
      if (!cloud) 'namespace': item.target.namespace,
      'name': item.target.name,
      'reference': item.reference,
      'version': item.version,
      if (cloud) 'single': item.target.single,
    };
    for (final item in plan.items) {
      final path = item.target.path;
      final version = item.version;
      if (have[path] == version) {
        secrets.add({...target(item), 'unchanged': true});
        continue;
      }
      final data = <String, Object?>{};
      String? missing;
      for (final MapEntry(key: key, value: field) in item.target.keys.entries) {
        try {
          final resolution = resolver.resolve(item.uuidReference, field: field);
          held.add(resolution.value);
          data[key] = {
            'value': TomSecretsSecretSlot.ofValue(resolution.value),
            'encoding': resolution.value.isText ? 'utf8' : 'base64',
          };
        } on Object {
          missing = field;
          break;
        }
      }
      if (missing != null) {
        refused.add({
          'reference': item.reference,
          'reason': 'invalid',
          'target': path,
          'message': 'no field $missing',
        });
        continue;
      }
      secrets.add({...target(item), 'data': data});
      auditAdd(
        TomSecretsAuditRecord(
          time: now,
          host: config.host,
          identity: identity,
          refs: [item.reference, auditTarget(path)],
          outcome: 'synced',
          entries: [item.entry.uuid],
        ),
      );
    }
    final seen = <String>{};
    final seenBefore =
        _syncRefusedSeen['${destination.id} $scope'] ?? const <String>{};
    for (final r in refused) {
      final key = '${r['reference']} ${r['reason']}';
      seen.add(key);
      if (seenBefore.contains(key)) continue;
      auditAdd(
        TomSecretsAuditRecord(
          time: now,
          host: config.host,
          identity: identity,
          refs: [
            '${r['reference']}',
            if (r['target'] != null) auditTarget('${r['target']}'),
          ],
          outcome: 'denied:${r['reason']}',
        ),
      );
    }
    _syncRefusedSeen['${destination.id} $scope'] = seen;
    log.info('sync_plan', {
      'to': destination.id,
      scopeKey: scope,
      if (!cloud) 'namespaces': namespaces.join(','),
      'secrets': secrets.length,
      'written': secrets.where((x) => x['unchanged'] != true).length,
      'refused': refused.length,
    });
    return (
      answer: {scopeKey: scope, 'secrets': secrets, 'refused': refused},
      held: held,
    );
  }

  /// **[D]** The values a CSI mount asks for (K-B, protocol.md 6.29): a
  /// `getMany` of [refs] over a client session inside the service for
  /// [identity] (the pod, read from its verified token and the kubelet), so
  /// the same grants, refusals (`pod`, `image`), limits and audit apply as
  /// to a client of the pods' endpoint. Never waits for an unlock. Throws
  /// [TomSecretsCsiRefusal] when the request is refused as a whole.
  Future<List<Map<String, Object?>>> _csiValues(
    TomSecretsIdentity identity,
    List<Map<String, Object?>> refs,
    Duration timeout,
  ) async {
    final m = await _internalClientRequest(identity, 'tsm-csi-provider', {
      'op': 'getMany',
      'id': 1,
      'refs': refs,
      'wait': false,
      'timeoutMs': timeout.inMilliseconds,
    }, timeout);
    if (m['op'] == 'values') {
      return [
        for (final r in (m['results'] as List? ?? const []))
          (r as Map).cast<String, Object?>(),
      ];
    }
    final kind = '${m['kind'] ?? 'internal'}';
    final reason = (m['details'] as Map?)?['reason'] as String?;
    if (reason == 'timeout' && kind == 'unavailable') {
      throw const TomSecretsCsiRefusal(
        TomSecretsCsiRefusal.unavailable,
        'no answer within the mount\'s deadline',
        reason: 'timeout',
      );
    }
    throw TomSecretsCsiRefusal(
      switch (kind) {
        'denied' => TomSecretsCsiRefusal.permissionDenied,
        'locked' || 'rate_limited' => TomSecretsCsiRefusal.unavailable,
        'malformed' => TomSecretsCsiRefusal.invalidArgument,
        _ => TomSecretsCsiRefusal.internal,
      },
      '$kind${reason == null ? '' : ' ($reason)'}: ${m['message'] ?? ''}',
      reason: reason ?? kind,
    );
  }

  /// **[D]** Serves a client the parent instance of this enclave measured
  /// as [identity] over [channel] (security.md, Measured key release): a
  /// client session as the endpoint's, its grants, approvals, limits and
  /// audit decided here; [binding] re-checks, before every request, that the
  /// parent's connection is still the measured program's (protocol.md 7.1).
  void attachEnclaveClient(
    TomSecretsByteChannel channel,
    TomSecretsIdentity identity, {
    TomSecretsPeerBinding? binding,
  }) {
    _ClientSession.internal(this, channel, identity, binding: binding);
  }

  /// One client-endpoint [request] (with `id` 1) over a client session
  /// inside the service for [identity], greeted as [clientName]: the
  /// client endpoint's answer (`value`, `values` or `error`), so the
  /// grants, approvals, limits and audit are a client's. No answer within
  /// [timeout] (and a second) answers `unavailable`, reason `timeout`.
  Future<Map<String, Object?>> _internalClientRequest(
    TomSecretsIdentity identity,
    String clientName,
    Map<String, Object?> request,
    Duration timeout,
  ) async {
    final toService = StreamController<List<int>>();
    final toProvider = StreamController<List<int>>();
    final session = _ClientSession.internal(
      this,
      _MemoryByteChannel(toService.stream, toProvider),
      identity,
    );
    final reader = TomSecretsFrameReader(
      maxPayload: tomSecretsMaxAnswerPayload,
    );
    final answer = Completer<Map<String, Object?>>();
    final reading = toProvider.stream.listen(
      (bytes) {
        try {
          final frames = reader.add(bytes);
          if (bytes is Uint8List) bytes.fillRange(0, bytes.length, 0);
          for (final frame in frames) {
            if (frame.type != tomSecretsFrameJson) continue;
            final m = tomSecretsDecodePayload(frame.payload);
            frame.payload.fillRange(0, frame.payload.length, 0);
            final op = m['op'];
            if (op == 'welcome' || op == 'progress') continue;
            if (!answer.isCompleted) answer.complete(m);
          }
        } on Object catch (e) {
          if (!answer.isCompleted) answer.completeError(e);
        }
      },
      onDone: () {
        if (!answer.isCompleted) {
          answer.completeError(StateError('the session ended'));
        }
      },
    );
    toService
      ..add(
        tomSecretsJsonFrame({
          'op': 'hello',
          'protocol': 1,
          'client': {
            'name': clientName,
            'version': tomSecretsServiceVersion,
            'language': 'dart',
          },
          // Why: on TCP (Windows) the client endpoint takes a hello only
          // with the client token, and this session is answered by it.
          if (config.runtime.transport == TomSecretsTransport.tcp)
            'token': clientToken,
        }),
      )
      ..add(tomSecretsJsonFrame({...request, 'id': 1}));
    try {
      return await answer.future.timeout(timeout + const Duration(seconds: 1));
    } on TimeoutException {
      return {
        'op': 'error',
        'id': 1,
        'kind': 'unavailable',
        'message': 'no answer within the request\'s deadline',
        'details': {'reason': 'timeout'},
      };
    } finally {
      await reading.cancel();
      unawaited(session.connection.close());
      await toService.close();
    }
  }

  /// **[D]** Binds the pods' client endpoint at [path] (K-A): its folder
  /// the service user's, read and searched by all; the socket open to every
  /// user (a pod's program runs as any user); a socket a dead service left
  /// replaced. A client checks the folder and the socket are root's
  /// (protocol.md 3.3, the node service).
  static Future<ServerSocket> _bindNodeClient(String path) async {
    final dir = Directory(File(path).parent.path);
    await dir.create(recursive: true);
    await Process.run('chmod', ['755', dir.path]);
    if (await FileSystemEntity.type(path, followLinks: false) !=
        FileSystemEntityType.notFound) {
      await File(path).delete();
    }
    final server = await ServerSocket.bind(
      InternetAddress(path, type: InternetAddressType.unix),
      0,
    );
    await Process.run('chmod', ['666', path]);
    return server;
  }

  /// Gives the runtime directory up: the endpoint files and the service
  /// lock, or an in-app service's lock.
  Future<void> _releaseRuntime() async {
    final runtime = config.runtime;
    if (config.realmEngine || config.enclave) return;
    if (config.inApp) {
      await runtime.releaseInApp();
      return;
    }
    await runtime.removeEndpoints();
    await runtime.release();
  }

  /// Serves the manager app that started this in-app service over
  /// [channel], its standard input and output (protocol.md 6.7): one admin
  /// session, its peer [measured] (the parent process). The service stops
  /// when the channel ends.
  void attachInApp(
    TomSecretsByteChannel channel, {
    required TomSecretsPeerMeasurement measured,
  }) {
    _AdminSession.overChannel(
      this,
      channel,
      measured: Future.value(measured),
      onEnded: () => unawaited(stop()),
    );
  }

  Timer? _runtimeTimer;
  bool _runtimeGoneTold = false;
  bool _restoringRuntime = false;

  /// Checks every [TomSecretsServiceConfig.runtimeCheck] that the runtime
  /// directory still holds the endpoints (Unix sockets only).
  void _watchRuntime() {
    if (config.runtime.transport != TomSecretsTransport.unix) return;
    _runtimeTimer?.cancel();
    _runtimeTimer = Timer.periodic(
      config.runtimeCheck,
      (_) => unawaited(_checkRuntime()),
    );
  }

  /// **[D]** Makes the runtime directory and its endpoints again where they
  /// were when they are gone (protocol.md 3.1): the directory (the user's
  /// alone), the lock, the client and admin sockets (the listeners bound
  /// again), the agent's socket and `service.json`. A directory that
  /// cannot be made (logind removed `/run/user/<uid>` with the user's last
  /// session, without lingering) is said once and tried again at each
  /// check: it is back at the next login.
  Future<void> _checkRuntime() async {
    if (_serversClosed || _restoringRuntime) return;
    final runtime = config.runtime;
    bool there(String path) =>
        FileSystemEntity.typeSync(path, followLinks: false) ==
        FileSystemEntityType.unixDomainSock;
    if (there(runtime.clientSocket) && there(runtime.adminSocket)) return;
    _restoringRuntime = true;
    try {
      try {
        await runtime.prepare();
      } on Object catch (e) {
        if (!_runtimeGoneTold) {
          _runtimeGoneTold = true;
          config.log.info('runtime_directory_gone', {
            'directory': runtime.directory,
            'error': '$e',
            'advice':
                'the directory cannot be made: when it was /run/user/<uid>, '
                'removed with the last session, keep it with loginctl '
                'enable-linger',
          });
        }
        return;
      }
      if (_serversClosed) return;
      // The lock file went with the directory: taken again on the new one.
      await runtime.release();
      await runtime.acquire();
      await _clientServer?.close();
      await _adminServer?.close();
      for (final path in [runtime.clientSocket, runtime.adminSocket]) {
        if (FileSystemEntity.typeSync(path, followLinks: false) !=
            FileSystemEntityType.notFound) {
          await File(path).delete();
        }
      }
      _clientServer = await ServerSocket.bind(
        InternetAddress(runtime.clientSocket, type: InternetAddressType.unix),
        0,
      );
      _adminServer = await ServerSocket.bind(
        InternetAddress(runtime.adminSocket, type: InternetAddressType.unix),
        0,
      );
      tomSecretsOwnerOnly([runtime.clientSocket, runtime.adminSocket]);
      _clientServer!.listen((socket) => _ClientSession(this, socket));
      _adminServer!.listen((socket) => _AdminSession(this, socket));
      if (config.sshAgent) {
        try {
          await _agent.reopenSocket();
        } on Object catch (e) {
          config.log.error('agent_unavailable', e);
        }
      }
      await runtime.writeInfo(
        start: startedAt,
        client: {'socket': runtime.clientSocket},
        admin: {'socket': runtime.adminSocket},
        agent: _agent.endpoint,
      );
      _runtimeGoneTold = false;
      config.log.info('runtime_restored', {'directory': runtime.directory});
    } on Object catch (e) {
      config.log.error('runtime_restore_failed', e);
    } finally {
      _restoringRuntime = false;
    }
  }

  Future<void> _closeServers() async {
    if (_serversClosed) return;
    _serversClosed = true;
    _runtimeTimer?.cancel();
    await _clientServer?.close();
    await _csiServer?.close();
    _csiServer = null;
    await _gatewayServer?.close();
    _gatewayServer = null;
    if (_nodeClientServer != null) {
      await _nodeClientServer!.close();
      _nodeClientServer = null;
      try {
        await File(config.nodeSocket!).delete();
      } on FileSystemException {
        // Gone already.
      }
    }
    if (_groupClientServer != null) {
      await _groupClientServer!.close();
      _groupClientServer = null;
      final path = config.groupClientSocket;
      if (path != null) {
        try {
          await File(path).delete();
        } on FileSystemException {
          // Gone already.
        }
      }
    }
    await _adminServer?.close();
    await _agent.close();
  }

  // ── The GitHub App sign-in (part-key-rotation §3, DP-83) ────────────────

  late final TomSecretsGitHubApp _githubApp = TomSecretsGitHubApp(
    keychain: _osKeychain,
    webBaseUrl: config.githubWebUrl,
    apiBaseUrl: config.githubBaseUrl,
    client: config.githubClient,
    clock: config.clock,
  );

  /// The device's App sign-in.
  TomSecretsGitHubApp get githubApp => _githubApp;

  /// The client id of the user's GitHub App the primary names, or null.
  String? get githubAppClientId {
    final primary = _vaults.primary;
    if (primary == null) return null;
    try {
      return TomSecretsMetadata.read(primary.file).githubAppClientId;
    } on TomSecretsMetadataException {
      return null;
    }
  }

  /// Writes the App's client id into the primary's metadata ([clientId]
  /// empty: removes it) and saves the primary; every device learns it with
  /// its next refresh.
  Future<void> setGitHubAppClientId(String clientId) async {
    final primary = _vaults.primary;
    if (primary == null) throw StateError('locked');
    final m = TomSecretsMetadata.read(primary.file);
    (clientId.isEmpty
            ? m.copyWith(clearGithubAppClientId: true)
            : m.copyWith(githubAppClientId: clientId))
        .writeTo(primary.file);
    await savePrimary();
  }

  /// Starts "Sign in with GitHub" for the App the primary names (or
  /// [clientId] when the service is locked and the primary unread): the
  /// device code; the outcome comes as the event `github_sign_in`, and a
  /// sign-in fetches every store again with the new token.
  Future<TomSecretsDeviceCode> startGitHubSignIn([String? clientId]) {
    final id = githubAppClientId ?? clientId;
    if (id == null || id.isEmpty) {
      throw const TomSecretsGitHubAppException(
        'not_configured',
        'no GitHub App is registered',
      );
    }
    return _githubApp.startSignIn(
      id,
      onDone: (outcome, {login}) {
        log.info('github_sign_in', {'outcome': outcome});
        _emit({'op': 'github_sign_in', 'outcome': outcome, 'login': ?login});
        if (outcome == 'signed_in') {
          unawaited(_recordGitHubAuth(TomSecretsGitHubAuth.app));
          if (!isLocked) unawaited(refresh(force: true));
        }
      },
    );
  }

  /// Signs the device out of the App: its pasted tokens are used again.
  Future<void> signOutOfGitHub() async {
    await _githubApp.signOut();
    log.info('github_signed_out', {});
    _emit({'op': 'github_sign_in', 'outcome': 'signed_out'});
    await _recordGitHubAuth(null);
    if (!isLocked) unawaited(refresh(force: true));
  }

  /// This device's record in the primary names how it reaches GitHub
  /// (part-sharing; the Pairing screen's lost-device advice reads it).
  Future<void> _recordGitHubAuth(
    TomSecretsGitHubAuth? auth, {
    DateTime? expires,
  }) async {
    final primary = _vaults.primary;
    if (primary == null) return;
    try {
      final changed = TomSecretsDeviceRecords(primary.file).setGitHub(
        config.host,
        auth,
        auth == TomSecretsGitHubAuth.app ? _githubApp.refreshExpires : expires,
      );
      if (changed) await savePrimary();
    } on Object catch (e) {
      log.error('device_record_failed', e);
    }
  }

  DateTime? _lastForcedRenewal;

  /// GitHub refused the App's token (401) on a store: the token is renewed
  /// once (at most once a minute) and the stores fetched again.
  Future<bool> _renewAfterRefusal(TomSecretsRefreshReport report) async {
    if (!report.states.any(
      (s) => s.state == TomSecretsStoreState.tokenExpired,
    )) {
      return false;
    }
    if (!await _githubApp.signedIn) return false;
    final now = config.clock();
    final last = _lastForcedRenewal;
    if (last != null && now.difference(last) < const Duration(minutes: 1)) {
      return false;
    }
    _lastForcedRenewal = now;
    return await _githubApp.accessToken(force: true) != null;
  }

  // ── The ssh-agent (part-os-integration) ─────────────────────────────────

  late final TomSecretsSshAgent _agent = TomSecretsSshAgent(this);

  /// The agent's endpoint as `service.json` names it (`{socket}` or
  /// `{pipe}`), or null when it is not offered.
  Map<String, Object?>? get agentEndpoint => _agent.endpoint;

  @override
  bool askUnlock(TomSecretsIdentity identity) {
    if (!_hasSubscribers) return false;
    _emit({
      'op': 'unlock_needed',
      'identity': identity.toJson(),
      'realm': realmName,
    });
    return true;
  }

  @override
  Duration get approvalTimeout => settings.approvalTimeout;

  @override
  TomSecretsResolver? get resolver => _vaults.resolver;

  @override
  TomSecretsAccessPolicy? get agentPolicy => config.policy ?? _approvals;

  @override
  TomSecretsPeerMeasurer get peerMeasurer => config.peerMeasurer;

  @override
  String get agentKeysFile =>
      '${config.bootstrap.dataDirectory}${Platform.pathSeparator}agent_keys.json';

  @override
  String? get knownHostsFile => config.knownHostsFile;

  /// Unlocks with [keys] (the master password and key file, which the
  /// service holds masked while unlocked): opens the primary, the device
  /// settings container (its key where `bootstrap.yaml` says), then the
  /// stores the machine serves; starts the lock policy. Throws
  /// [KdbxInvalidKeyException] for a wrong password; [keys] are disposed
  /// when the unlock fails.
  Future<void> unlock(TomSecretsHeldKeys given) async {
    final primaryLocator = _primaryLocator;
    final TomSecretsOpenedVault primary;
    var keys = await _withKeychainKeys(primaryLocator, given);
    // The adopted repositories this device reaches through a tsm server:
    // the primary may be one of their vaults (protocol.md 6.20).
    await _loadServerRealms();
    // This device's slot secret from the keychain: it opens a format-2
    // primary before the device settings container is read.
    _slots.selfSecret = await _keychainSlotSecret();
    TomSecretsOpenedVault? opened;
    Object? refused;
    StackTrace? refusedTrace;
    try {
      opened = await _vaults.openPrimary(primaryLocator, keys);
    } on Object catch (e, trace) {
      if (e is! KdbxInvalidKeyException && e is! TomKeyRequiredException) {
        keys.dispose();
        rethrow;
      }
      refused = e;
      refusedTrace = trace;
    }
    if (opened == null ||
        opened.offlineReason is TomSecretsKeyChangedException) {
      // Another device switched a guided rotation of the primary's keys
      // (part-key-rotation): the next keys this device took before are in
      // its keychain.
      final next = await _withNextKeychainKeys(primaryLocator, keys);
      if (next != null) {
        try {
          final withNext = await _vaults.openPrimary(primaryLocator, next);
          if (withNext.offlineReason == null) {
            keys.dispose();
            keys = next;
            opened = withNext;
            await _keepPrimaryKeys(primaryLocator, next);
          } else {
            next.dispose();
          }
        } on Object {
          next.dispose();
        }
      }
    }
    if (opened == null) {
      keys.dispose();
      Error.throwWithStackTrace(refused!, refusedTrace!);
    }
    primary = opened;
    try {
      final key = await _deviceKeys.keyFor(
        primary: primary.file,
        savePrimary: _vaults.writePrimary,
      );
      _device = await TomSecretsDeviceContainer.open(
        config.bootstrap.deviceContainer,
        key,
      );
      await _applyMemoryOnlyDefault();
      final refreshMinutes = settings.refreshMinutes;
      _vaults.refreshInterval = Duration(
        minutes: refreshMinutes > 0 ? refreshMinutes : 5,
      );
      final trust = _trust = await _device!.trust(config.host, now: now);
      // Trust material written before the key dates were kept counts its
      // keys' rotation age from this unlock.
      if (trust.stampKeyDates(now)) await _device!.writeTrust(trust);
      // The realm's uid (protocol.md 6.15): recorded once, from the primary,
      // before anything is signed or checked.
      if (await _recordRealmUid(trust, tomSecretsRealmUidOf(primary.file))) {
        await _device!.writeTrust(trust);
      }
      // The slot key opens the format-2 vaults: taken before
      // they are opened.
      await _takeSlotKey(trust);
      // The versions this device has seen (protocol.md 6.8): no older file
      // is taken as current; what rises is kept.
      await _takeUpVersions();
      _vaults.checkVersions();
      // The security profile (protocol.md 6.12) decides what is served
      // before any store is.
      await _applyProfile();
      await _vaults.openStores(
        machine: machine,
        served: settings.servedStores,
        servePrimary: settings.servePrimary,
        // A server (no desktop session: no input idle time) serves a
        // development vault only when servedStores names it.
        serveDevelopment:
            settings.servedStores != null ||
            await config.idleSource.idleTime() != null,
      );
      _vaults.checkVersions();
      for (final s in _vaults.status) {
        if (s.state == TomSecretsStoreState.rolledBack) {
          log.info('rolled_back', {'store': s.name});
        }
      }
      await _startUnlocked();
    } on Object {
      await _dropApprovals();
      _vaults.lock();
      _device = null;
      rethrow;
    }
    _startTimers();
    _announceUnlocked();
    // This device's record names its service's identity key (protocol.md
    // 6.1). Written before the unlock is announced: an app that reads the
    // primary on `unlocked` then holds the copy this write made, and its
    // next save is no merge.
    try {
      final primary = _vaults.primary;
      if (primary != null &&
          (_recordServiceKey(primary.file) |
              await _recordDeviceKeys(primary.file) |
              await _recordAddresses(primary.file) |
              _recordViaServer(primary.file) |
              _recordLinkAddress(primary.file) |
              _recordIdentityProtection(primary.file))) {
        await savePrimary();
      }
      // [D] The hosts this device approves for that moved their link since
      // the pairing (protocol.md 9.8).
      await _followLinkAddresses();
    } on Object catch (e) {
      log.error('device_record_failed', e);
    }
    _emit({'op': 'unlocked'});
    _startPushes();
    await _takeNextKeys();
    await _readTokenExpiries();
    _remindKeys();
    // The servers' key files catch up with what changed while this device
    // was away.
    try {
      await syncServerKeyFiles();
      // A per-device vault another device wrote with a server's slot it
      // should not have (or without one it should) is fitted.
      await _fitServerSlots();
    } on Object catch (e) {
      log.error('server_keys_sync_failed', e);
    }
  }

  /// What every unlock starts once its stores are open: the audit log, the
  /// approvals with their grants, the approval links, the last-use flush,
  /// the link listener and remote admin.
  Future<void> _startUnlocked() async {
    // [D] One service of the device writes its chain, the one holding the
    // chain lock (protocol.md 6.7, 7.7). An in-app service beside a
    // standalone one keeps its own records apart and ships none; a
    // standalone service whose in-app one still holds the chain keeps its
    // records until that one hands it over (`_followAuditChain`).
    final beside = config.inApp && await _standaloneRunning();
    if (!beside && await _takeAuditChain()) {
      await _openAudit(device: true);
    } else if (config.inApp) {
      await _openAudit(device: false);
    } else {
      log.info('audit_chain_waiting', {'holder': 'in-app'});
    }
    _auditInbox = TomSecretsAuditInbox(
      '${config.bootstrap.dataDirectory}${Platform.pathSeparator}audit-hosts',
      _trust!.auditKey,
      realm: () => realmUid,
    );
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: const {'kind': 'service'},
        refs: const [],
        outcome: 'unlock',
      ),
    );
    if (!config.inApp || _auditChainLock != null) {
      _auditTimer = Timer.periodic(
        config.auditTick,
        (_) => unawaited(_auditTick()),
      );
    }
    final approvals = _approvals = TomSecretsApprovals(
      this,
      linkKeepalive: config.linkKeepalive,
      codeSigning: config.codeSigning,
      imageSignatures:
          config.imageSignatures ??
          TomSecretsImageSignatures.fromEnvironment(Platform.environment),
    );
    await approvals.reload();
    // An in-app service leaves the links to a standalone service of the
    // user that runs beside it (protocol.md 6.7).
    if (!config.inApp || !await _standaloneRunning()) _startLinks();
    final refresh = settings.refreshMinutes;
    _lastUsedTimer = Timer.periodic(
      config.lastUsedInterval ?? Duration(minutes: refresh > 0 ? refresh : 60),
      (_) => unawaited(_flushLastUsed()),
    );
    final link = settings.approvalLink;
    if (link != null && !config.inApp) {
      _linkServer = await TomSecretsLinkServer.start(
        address: link,
        trust: _trust!,
        host: config.host,
        onSession: (s, key) => approvals.addLinkSession(s, linkKey: key),
        log: log,
      );
      log.info('link_listening', {'address': _linkServer!.address});
    }
    // The setting decides; what the start read from the remote admin
    // state follows it.
    await _setRemoteAdmin(settings.remoteAdmin);
  }

  /// The timers of an unlocked service: the lock, the look at the other
  /// service, the refresh; then the unlock completes.
  void _startTimers() {
    // The lock modes hold for the device (protocol.md 6.15): the default
    // realm's timer locks every realm.
    if (!config.realmEngine) _lockTimer.start(settings.serviceLock);
    _deviceTimer = Timer.periodic(
      config.refreshTick,
      (_) => unawaited(_lookAtOtherService()),
    );
    if (settings.refreshMinutes > 0) {
      _refreshTimer = Timer.periodic(
        config.refreshTick,
        (_) => unawaited(_tick()),
      );
    }
    if (!_unlocked.isCompleted) _unlocked.complete();
  }

  /// Logs the unlock with its stores' states; the first unlock of a start
  /// is its good start (protocol.md 6.31).
  void _announceUnlocked() {
    unawaited(_confirmGoodStart());
    final states = _vaults.status.map((s) => s.state.wireName).toList();
    log.info('unlock', {
      'mode': serverMode ? 'server' : 'primary',
      'stores': states.length,
      'current': states.where((s) => s == 'current').length,
      'needsUnlock': states.where((s) => s == 'needs_unlock').length,
      'unavailable': states.where((s) => s == 'unavailable').length,
    });
  }

  // ── Server mode (protocol.md 6.11) ─────────────────────────────────────

  /// Whether the service runs in server mode: its bootstrap names its key
  /// file (`host_keys:`) in place of a primary. It never opens the primary.
  @override
  bool get serverMode => config.bootstrap.serverMode;

  /// **[D]** The OS keychain this service uses: none in server mode, whose
  /// keys, tokens and slot key are in its key file and its device settings
  /// container (protocol.md 6.11); a headless server's keychain would only
  /// fail at every read (`keychain_failed`). [TomSecretsServiceConfig.keychain]
  /// itself is still named in the status.
  TomSecretStore? get _osKeychain => serverMode ? null : config.keychain;

  // ── The security profile (protocol.md 6.12) ─────────────────────────

  TomSecretsVerifiedProfile? _profile;
  List<String> _profileIgnored = const [];
  Set<TomSecretsProfileRelaxation> _profileRelaxations = const {};
  String? _profileRefused;
  final Map<String, String> _profilesSeen = {};

  /// This device's security profile: its record's statement (in server mode
  /// its key file's), signed by a recorded approver; `production` without
  /// one that verifies.
  TomSecretsSecurityProfile get securityProfile =>
      _profile?.profile ?? TomSecretsSecurityProfile.production;

  @override
  String get securityProfileId => securityProfile.id;

  /// The relaxations in effect for development secrets: the profile's,
  /// tightened by the `security.*` device settings.
  Set<TomSecretsProfileRelaxation> get profileRelaxations =>
      _profileRelaxations;

  /// Reads this device's profile (its record, or in server mode its key
  /// file: a group member's own statement there, else the group's) and
  /// applies it: the vault kinds served, the relaxations in
  /// effect, the local settings that would loosen it ignored (named in
  /// status). In server mode a key file naming a vault the profile may not
  /// serve is refused: nothing is served. The other devices' profiles are
  /// watched, so a change made elsewhere is told (`security_profile`).
  Future<void> _applyProfile() async {
    final trust = _trust;
    final self = trust?.device ?? config.host;
    TomSecretsVerifiedProfile? verified;
    if (serverMode) {
      final keys = _hostKeys;
      if (keys != null && trust != null) {
        // A member of a group without a statement of its own takes the
        // group's (protocol.md 6.12, 6.28).
        verified = await tomSecretsServerSecurityProfile(
          config.host,
          keys.securityProfiles,
          (approver) => trust.approver(approver)?.approverKey,
          groupHost: switch (memberGroup) {
            final group? => tomSecretsGroupHost(group),
            null => null,
          },
          realm: realmUid,
        );
      }
    } else if (_vaults.primary case final primary?) {
      final records = TomSecretsDeviceRecords(primary.file).list();
      verified = await tomSecretsRecordedSecurityProfile(
        self,
        records,
        realm: realmUid,
      );
      for (final r in records) {
        if (r.device == self || r.isRevoked) continue;
        final other =
            (await tomSecretsRecordedSecurityProfile(
              r.device,
              records,
              realm: realmUid,
            ))?.profile ??
            TomSecretsSecurityProfile.production;
        final seen = _profilesSeen[r.device];
        _profilesSeen[r.device] = other.id;
        if (seen != null && seen != other.id) {
          log.info('security_profile_seen', {
            'device': r.device,
            'profile': other.id,
          });
          _emit({
            'op': 'security_profile',
            'device': r.device,
            'profile': other.id,
          });
        }
      }
    }
    final before = securityProfile;
    _profile = verified;
    final profile = securityProfile;
    final ignored = <String>[];
    _profileRelaxations = tomSecretsEffectiveRelaxations(
      profile,
      settings.security,
      ignored: ignored,
    );
    // The local list of injection variables never applies where the
    // profile allows no injection relaxation (decision 83).
    if (settings.allowedInjectionVariables.isNotEmpty &&
        !profile.allowed.contains(
          TomSecretsProfileRelaxation.injectionVariables,
        )) {
      ignored.add(tomSecretsAllowedInjectionVariablesSetting);
    }
    if (ignored.isNotEmpty && ignored.join() != _profileIgnored.join()) {
      log.info('security_settings_ignored', {'settings': ignored.join(',')});
    }
    _profileIgnored = ignored;
    var kinds = profile.servedKinds;
    _profileRefused = null;
    if (serverMode) {
      for (final s in _vaults.status) {
        final kind = _vaults.kindOf(s.name);
        if (kind != null && !profile.serves(kind)) _profileRefused = s.name;
      }
      if (_profileRefused != null) {
        kinds = const {};
        _hostKeysState = {
          ..._hostKeysState,
          'state': 'refused',
          'reason': 'profile',
        };
        log.info('host_keys_refused', {
          'reason': 'profile',
          'store': _profileRefused,
        });
      }
    }
    // A server its approver made production while it lacks the protection
    // a production server requires (tsm_vuln28) serves nothing from then
    // on; its start refuses to unlock (unlockServer).
    if (serverMode &&
        profile == TomSecretsSecurityProfile.production &&
        hardeningGaps.isNotEmpty) {
      kinds = const {};
    }
    _vaults.servedKinds = kinds;
    if (before != profile) {
      log.info('security_profile', {'profile': profile.id});
      _emit({'op': 'security_profile', 'device': self, 'profile': profile.id});
    }
  }

  /// The profile part of `status`.
  Map<String, Object?> get _profileReport => {
    'profile': securityProfile.id,
    'approver': ?_profile?.approver,
    if (_profile?.set case final set?) 'set': set.toIso8601String(),
    if (_profileIgnored.isNotEmpty) 'ignored': _profileIgnored,
    'refused': ?_profileRefused,
  };

  /// `device.profile` (protocol.md 6.12): [device]'s security profile set to
  /// [profile], as a statement signed by this device's approver key in its
  /// record (in a server's key file too, whose vaults the profile may not
  /// serve are taken off), audited and told to the subscribers. The caller
  /// checked the master password for a development profile. Throws
  /// [TomSecretsSaveException] (`locked`, `not_found` / `device`).
  Future<void> setSecurityProfile(
    String device,
    TomSecretsSecurityProfile profile, {
    required String by,
  }) async {
    final primary = _vaults.primary;
    if (primary == null) {
      throw TomSecretsSaveException('locked', 'unlock the service first');
    }
    final self = trust.device;
    final records = TomSecretsDeviceRecords(primary.file);
    final record = records.byDevice(device);
    if (device != self && (record == null || record.isRevoked)) {
      throw TomSecretsSaveException(
        'not_found',
        'no paired device $device',
        reason: 'device',
      );
    }
    final statement = await tomSecretsSignSecurityProfile(
      device: device,
      profile: profile,
      approver: self,
      key: await trust.approverKey(),
      set: now,
      realm: realmUid,
    );
    records.put(
      (record ?? TomSecretsDeviceRecord(device: device, paired: now)).copy(
        securityProfile: statement,
      ),
    );
    await savePrimary();
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: {'kind': 'security-profile', 'exe': 'set by $by on $self'},
        refs: ['profile:$device=${profile.id}'],
        outcome: 'security_profile',
        approver: self,
      ),
    );
    log.info('security_profile_set', {'device': device, 'profile': profile.id});
    if (record != null && record.serverMode && trust.host(device) != null) {
      // The server reads it from its key file; what it may no longer serve
      // leaves the file now.
      final written = await updateServerKeys(device, (keys) async {
        var next = keys.withSecurityProfile(statement);
        for (final v in keys.vaults) {
          if (v.removed) continue;
          final kind = _vaults.kindOf(v.name);
          if (kind == null ? profile.isDevelopment : !profile.serves(kind)) {
            next = next.withoutVault(v.name);
          }
        }
        return next;
      });
      await _recordServerKeys(device, written);
    }
    _profilesSeen[device] = profile.id;
    if (device == self) {
      await _applyProfile();
    } else {
      _emit({
        'op': 'security_profile',
        'device': device,
        'profile': profile.id,
      });
    }
  }

  /// Refuses (`denied`, reason `profile`) giving the server [host] the
  /// vaults [names] when its profile may not serve one of them: a vault
  /// whose kind this device cannot read is refused for a development
  /// profile.
  Future<void> _checkServerProfile(String host, List<String> names) async {
    final primary = _vaults.primary;
    if (primary == null) return;
    final profile =
        (await tomSecretsRecordedSecurityProfile(
          host,
          TomSecretsDeviceRecords(primary.file).list(),
          realm: realmUid,
        ))?.profile ??
        TomSecretsSecurityProfile.production;
    for (final name in names) {
      final kind = _vaults.kindOf(name);
      if (kind == null ? profile.isDevelopment : !profile.serves(kind)) {
        throw TomSecretsSaveException(
          'denied',
          '$host runs the ${profile.id} profile and may not serve $name '
              '(${kind?.name ?? 'its kind is not known here'})',
          reason: 'profile',
        );
      }
    }
  }

  /// **[D]** The enrollment requests waiting for this approver's answer,
  /// by request id (protocol.md 6.27).
  final Map<String, _PendingEnrollment> _enrollments = {};

  /// **[D]** The verifier of enrollment requests' platform proofs (E4,
  /// protocol.md 6.27), made at first use; its replay guard remembers the
  /// proofs taken while the service runs.
  TomSecretsPlatformProofs? _platformProofs;

  /// **[D]** When this member last sent its enrollment request again.
  DateTime? _enrollmentResent;

  /// When this machine last asked the tsm server after its enrollment
  /// request (protocol.md 6.27).
  DateTime? _enrollmentPolled;

  /// How long the next poll of the enrollment's status on the group's tsm
  /// server waits after the last ([TomSecretsServiceConfig.enrollmentRetry],
  /// doubling while it waits, at most a minute); null: the first.
  Duration? _enrollmentPollWait;

  /// The next poll of the enrollment's status goes at once (a `reload`).
  void _pollEnrollmentNow() {
    _enrollmentPolled = null;
    _enrollmentPollWait = null;
  }

  /// The key file taken last (server mode), or null.
  TomSecretsHostKeys? _hostKeys;

  /// **[D]** The PCR state of the enclave this service runs in (its own
  /// attestation's), set by the enclave's start; null outside one.
  String? enclavePcrs;

  /// **[D]** `status.identity.enclave` (protocol.md 6.11): the PCRs this
  /// enclave runs with, the images its key file expects, and whether they
  /// are one of them; null outside an enclave.
  Map<String, Object?>? get enclaveStatus {
    final pcrs = enclavePcrs;
    if (pcrs == null) return null;
    final expected = _hostKeys?.enclave;
    String? state(Map<int, Uint8List>? m) =>
        m == null || m.isEmpty ? null : tomSecretsNitroPcrState(m);
    final current = state(expected?.current);
    final next = state(expected?.next);
    // Its own state names more PCRs (PCR3, PCR4 of the instance): it is an
    // expected image when it holds every PCR the expectation names.
    bool holds(Map<int, Uint8List>? want) {
      if (want == null || want.isEmpty) return false;
      final have = tomSecretsNitroPcrsOfState(pcrs);
      return want.entries.every(
        (e) =>
            have[e.key] != null &&
            tomSecretsNitroPcrState({0: have[e.key]!}) ==
                tomSecretsNitroPcrState({0: e.value}),
      );
    }

    return {
      'pcrs': pcrs,
      'current': ?current,
      'currentVersion': ?expected?.currentVersion,
      'next': ?next,
      'nextVersion': ?expected?.nextVersion,
      'expected': holds(expected?.current) || holds(expected?.next),
    };
  }
  String? _hostKeysRevision;

  /// The bytes of [_hostKeys] as read from the remote (for the offline
  /// cache), or null.
  Uint8List? _hostKeysBytes;
  DateTime? _hostKeysNext;

  /// The key file's state for `status` (server mode): `current`, or
  /// `unavailable` (reason `missing`, `offline`, `token_expired`) or
  /// `refused` (reason: why tomSecretsOpenHostKeys refused it), with the
  /// version taken.
  Map<String, Object?> _hostKeysState = const {'state': 'unavailable'};

  /// The device settings container's key in server mode: derived from the
  /// service's identity key, so it lies behind the identity key's boundary
  /// (the macOS keychain item that trusts the service alone, the TPM or the
  /// service account on Windows, the Linux system install's directory) and
  /// no master password is needed. Whether a production server may use a
  /// key only the user's account protects is [_checkIdentityStore]'s.
  String _serverContainerKey() {
    final key = _identityKey.deriveKey(tomSecretsServerContainerLabel);
    try {
      return base64Url.encode(key);
    } finally {
      key.fillRange(0, key.length, 0);
    }
  }

  /// Unlocks in server mode (protocol.md 6.11), without a master password:
  /// the device settings container under the identity key's derived key,
  /// the trust material and slot key in it, then the key file opened with
  /// the slot key against the approvers recorded at pairing, and the vaults
  /// it lists. A key file that is missing, cannot be fetched or is refused
  /// leaves the service unlocked serving nothing until a refresh takes one
  /// (`status.hostKeys`). Throws [TomSecretsServerModeException] when the
  /// identity key or the key file's locator rules server mode out.
  Future<void> unlockServer() async {
    final locator = hostKeysLocator!;
    if (!locator.endsWith('/${tomSecretsHostKeysPath(config.host)}') &&
        memberGroup == null) {
      throw TomSecretsServerModeException(
        'host_keys',
        'host_keys names ${tomSecretsHostKeysPath(config.host)} (or a server '
            'group\'s hosts/groups/<group>.tsmx) in its control location',
      );
    }
    final containerKey = _serverContainerKey();
    try {
      _device = await TomSecretsDeviceContainer.open(
        config.bootstrap.deviceContainer,
        containerKey,
      );
      await _applyMemoryOnlyDefault();
      final refreshMinutes = settings.refreshMinutes;
      _vaults.refreshInterval = Duration(
        minutes: refreshMinutes > 0 ? refreshMinutes : 5,
      );
      final trust = _trust = await _device!.trust(config.host, now: now);
      if (trust.stampKeyDates(now)) await _device!.writeTrust(trust);
      // The slot key stays in the container: no keychain copy, which on
      // Linux would sit outside the system install's boundary. [D] On a
      // confidential VM it is nowhere at rest: an approver releases it to
      // this VM's attested launch measurement (security.md, Measured key
      // release, M2).
      _slots.selfSecret = null;
      if (trust.confidential != null) {
        await _receiveConfidentialSlot(trust);
      } else {
        await _takeSlotKey(trust, keychainCopy: false);
      }
      await _takeUpVersions();
      _hostKeys = null;
      _hostKeysBytes = null;
      _hostKeysRevision = null;
      await _fetchHostKeys();
      final keys = _hostKeys;
      // The security profile (protocol.md 6.12) decides what is served
      // before any store is, and once they are open, whether the key file
      // names a vault its profile may not serve.
      await _applyProfile();
      // A production server serves nothing with its identity key behind the
      // user's account only (a plain file, DPAPI per user); a development
      // profile warns (protocol.md 6.11).
      _checkIdentityStore();
      // A production server serves nothing without core dumps off and
      // attaching denied (tsm_vuln28); a development profile warns.
      final gaps = hardeningGaps;
      if (gaps.isNotEmpty &&
          securityProfile == TomSecretsSecurityProfile.production) {
        log.info('hardening_refused', {
          'missing': [for (final g in gaps) g.measure],
        });
        throw TomSecretsServerModeException(
          'hardening',
          'a production server needs this protection: '
              '${gaps.map((g) => g.fix).join('; ')}',
        );
      }
      await _vaults.openServerStores(
        // Where the key file was taken from: a moved one's new place.
        keyFileLocator: hostKeysLocator!,
        vaults: keys?.served ?? const [],
        configYaml: keys?.configYaml,
        machine: machine,
      );
      await _applyProfile();
      _vaults.checkVersions();
      await _startUnlocked();
      // What this server lacks reaches its approvers with its audit
      // (their Pairing screen): the warning kinds, none when it has all.
      auditAdd(
        TomSecretsAuditRecord(
          time: now,
          host: config.host,
          identity: const {'kind': 'service'},
          refs: [for (final w in hardeningWarnings) '${w['kind']}'],
          outcome: 'hardening',
        ),
      );
      // How it protects its identity key, and the admin-breach warning its
      // operator acknowledged on this machine (protocol.md 6.11): its
      // approvers write both into its device record.
      auditAdd(
        TomSecretsAuditRecord(
          time: now,
          host: config.host,
          identity: const {'kind': 'service'},
          refs: [identityProtection.id, if (adHocSigned) 'ad_hoc'],
          outcome: 'identity',
        ),
      );
      if (tomSecretsReadAdminRisk(config.bootstrap.dataDirectory)
          case final ack?) {
        auditAdd(
          TomSecretsAuditRecord(
            time: now,
            host: config.host,
            identity: const {'kind': 'service'},
            refs: [jsonEncode(ack)],
            outcome: 'admin_risk',
          ),
        );
      }
      // [D] It writes no primary: its approvers learn where its approval
      // link listens (none: off) from its audit (protocol.md 9.8).
      auditAdd(
        TomSecretsAuditRecord(
          time: now,
          host: config.host,
          identity: const {'kind': 'service'},
          refs: [?_linkServer?.address],
          outcome: 'link_address',
        ),
      );
    } on Object {
      await _dropApprovals();
      _vaults.lock();
      _device = null;
      _hostKeys = null;
      _hostKeysBytes = null;
      rethrow;
    }
    _startTimers();
    _startSealing();
    _announceUnlocked();
    _emit({'op': 'unlocked'});
    _startPushes();
    await _readTokenExpiries();
    _remindKeys();
  }

  /// Fetches the key file and takes it when it moved (server mode): opened
  /// with this device's slot key, taken only when an approver recorded at
  /// pairing signed it, it names this host and it is not older than the
  /// version seen (kept in the device settings container). Whether a newer
  /// one was taken; a refused one leaves the one held. With the offline
  /// cache on, the file taken is kept in it beside the vaults' copies, and a
  /// start that cannot reach the remote and holds no key file takes the
  /// cached one, checked the same way (state `offline` with its age): a
  /// server then serves its vaults' cached copies read-only, as a desktop
  /// serves its primary's.
  /// [_fetchHostKeys], then this host's state sent to its approvers when it
  /// changed (`hostState`, protocol.md 9.7).
  Future<bool> _fetchHostKeys() async {
    try {
      return await _fetchHostKeysOnce();
    } finally {
      _hostStateChanged();
      await _loadReleases();
      // [D] Its slot secret escrowed in the key file: confidential mode.
      try {
        await _takeConfidentialEscrow();
      } on Object catch (e) {
        log.error('confidential_escrow_failed', e);
      }
    }
  }

  /// **[D]** The release statements taken from this member's group
  /// (protocol.md 6.31), newest first; none outside a group.
  List<TomSecretsRelease> _releases = const [];

  /// The texts of the statement files read, by path and revision, so a
  /// refresh reads only new ones.
  final Map<String, (String, String)> _releaseTexts = {};

  @override
  List<TomSecretsRelease> get releases => _releases;

  @override
  String? hostKeysNextPin(String grantId) =>
      serverMode ? _hostKeys?.nextPinOf(grantId) : null;

  /// Reads the group's release folder in its control location
  /// (`releases/<group>/`) and takes the statements its key file's release
  /// keys accept (protocol.md 6.31); a refused one is logged and audited
  /// once (`release_refused`). A key removed from the key file stops its
  /// statements at once. A folder that cannot be read keeps the
  /// statements taken.
  Future<void> _loadReleases() async {
    // Where this host's release keys and statements are (protocol.md
    // 6.31): a group member's in its group key file and `releases/<group>/`
    // of the control location; a server's in its key file and
    // `releases/<host>/` there; any other host's in the primary
    // (`.tom-secrets/release-keys`) and `releases/<host>/` beside it.
    // [D] A host whose keys are in the primary also takes the keys and
    // statements of every such host (`*`, `releases/_all/`): a tool the
    // workspace builds for the whole fleet.
    final primary = _vaults.primary;
    final List<String> scopes;
    final List<Map<String, Object?>> entries;
    final String? anchor;
    if (serverMode) {
      scopes = [memberGroup ?? config.host];
      entries = _hostKeys?.releaseKeys ?? const [];
      anchor = hostKeysLocator == null
          ? null
          : '${tomSecretsControlOfKeyFile(hostKeysLocator!)}/enroll.tsmx';
    } else if (primary != null) {
      scopes = [config.host, tomSecretsAllHostsReleaseScope];
      final inPrimary = TomSecretsHostReleaseKeys(primary.file);
      entries = [
        ...inPrimary.of(config.host),
        ...inPrimary.of(tomSecretsAllHostsReleaseScope),
      ];
      anchor = _primaryLocator.isEmpty ? null : _primaryLocator;
    } else {
      scopes = const [];
      entries = const [];
      anchor = null;
    }
    final keys = TomSecretsReleaseKey.listOf(entries);
    if (scopes.isEmpty || keys.isEmpty || anchor == null) {
      _releases = const [];
      _releaseTexts.clear();
      return;
    }
    final files = <String, String>{};
    try {
      for (final scope in scopes) {
        files.addAll(
          await _vaults.opener.listBeside(
            anchor,
            tomSecretsReleasesFolder(scope),
          ),
        );
      }
    } on Object catch (e) {
      log.info('releases_unreadable', {'error': e.runtimeType.toString()});
      return;
    }
    _releaseTexts.removeWhere((path, _) => !files.containsKey(path));
    final fresh = <String>{};
    for (final MapEntry(key: path, value: revision) in files.entries) {
      if (!path.endsWith('.json')) continue;
      if (_releaseTexts[path]?.$1 == revision) continue;
      try {
        final got = await _vaults.opener.readBeside(anchor, path);
        if (got == null) continue;
        _releaseTexts[path] = (revision, utf8.decode(got.bytes));
        fresh.add(path);
      } on Object catch (e) {
        log.info('release_unreadable', {
          'path': path,
          'error': e.runtimeType.toString(),
        });
      }
    }
    final freshTexts = {for (final p in fresh) _releaseTexts[p]!.$2};
    _releases = await TomSecretsRelease.acceptAll(
      [for (final t in _releaseTexts.values) t.$2],
      keys,
      now: now,
      refused: (id, e) {
        log.info('release_refused', {'release': id, 'reason': e.reason});
        // Audited when first read, not at every refresh.
        if (!freshTexts.any((t) => id == null || t.contains('"$id"'))) return;
        auditAdd(
          TomSecretsAuditRecord(
            time: now,
            host: config.host,
            identity: const {'kind': 'release'},
            refs: ['release: ${id ?? '?'}'],
            outcome: 'release_refused:${e.reason}',
          ),
        );
      },
    );
  }

  Future<bool> _fetchHostKeysOnce() async {
    final locator = hostKeysLocator!;
    if (_trust == null) return false;
    _hostKeysNext = now.add(_vaults.refreshInterval);
    try {
      final revision = await _vaults.opener.revision(locator);
      if (_hostKeys != null && revision == _hostKeysRevision) {
        _hostKeysState = {..._hostKeysState, 'state': 'current'}
          ..remove('reason')
          ..remove('fetchedAt');
        _hostKeysCurrentAt = now;
        return false;
      }
      final bytes = await _vaults.opener.read(locator);
      await _takeHostKeysBytes(bytes, revision);
      // The pointer left at the old place (protocol.md 6.14): the key file
      // at its new place is read from now on.
      if (_hostKeys!.moved != null) await _followMovedHostKeys();
      _hostKeysState = {
        'state': 'current',
        'version': _hostKeys!.version,
        'writer': ?_hostKeys!.writer,
      };
      _hostKeysCurrentAt = now;
      if (_device != null && settings.offlineCache) {
        await _offlineCache.put(
          TomSecretsCachedVault(
            locator: locator,
            bytes: bytes,
            head: revision,
            fetchedAt: DateTime.now().toUtc(),
          ),
        );
      }
      return true;
    } on TomSecretsHostKeysException catch (e) {
      _hostKeysState = {
        'state': 'refused',
        'reason': e.reason,
        'version': ?_hostKeys?.version,
      };
      log.info('host_keys_refused', {'reason': e.reason});
      // Not a member yet (protocol.md 6.27): the request goes again, and
      // the key file is fetched again soon.
      if (e.reason == 'no_slot') {
        await _resendEnrollment();
        _retryKeyFileSoon();
      }
      return false;
    } on Object catch (e) {
      final reason = tomSecretsIsFetchFailure(e)
          ? TomSecretsStoreState.offlineFor(e).wireName
          : 'missing';
      if (_hostKeys == null &&
          tomSecretsIsFetchFailure(e) &&
          await _takeCachedHostKeys(locator, reason)) {
        return true;
      }
      final held = _hostKeys;
      if (held != null && tomSecretsIsFetchFailure(e)) {
        // The key file held is still served: offline, as the vaults' copies
        // are; a copy from the cache keeps when it was read.
        _hostKeysState = {
          'state': 'offline',
          'reason': reason,
          'version': held.version,
          'writer': ?held.writer,
          'fetchedAt': ?_hostKeysState['fetchedAt'],
        };
        log.info('host_keys_unavailable', {'reason': reason, 'held': true});
        return false;
      }
      _hostKeysState = {
        'state': 'unavailable',
        'reason': reason,
        'version': ?_hostKeys?.version,
      };
      log.info('host_keys_unavailable', {'reason': reason});
      // A machine still enrolling (protocol.md 6.27) whose key file is not
      // there yet, or not where the tsm server will name it: it asks after
      // its request, and fetches the key file again soon.
      if (_hostKeys == null) {
        await _resendEnrollment();
        _retryKeyFileSoon();
      }
      return false;
    }
  }

  Timer? _keyFileRetry;

  /// **[D]** Sealed state (protocol.md 6.31): the timer that seals again,
  /// the digest sealed last, what `status` reports, a seal in progress.
  Timer? _sealTimer;
  String? _sealedDigest;
  Map<String, Object?> _sealedReport = {};
  bool _sealing = false;

  /// **[D]** A machine holding no key file yet (still enrolling): the key
  /// file is due again after [TomSecretsServiceConfig.enrollmentRetry], and
  /// a refresh then runs, so it serves within that of its admission.
  void _retryKeyFileSoon() {
    if (_hostKeys != null) return;
    final wait = config.enrollmentRetry;
    _hostKeysNext = now.add(wait);
    _keyFileRetry?.cancel();
    _keyFileRetry = Timer(wait, () {
      _keyFileRetry = null;
      if (!isLocked) unawaited(refresh().then((_) {}, onError: (_) {}));
    });
  }

  /// The key file a moved server reads from now on (protocol.md 6.14),
  /// before its `bootstrap.yaml` is read again; null when it never moved.
  String? _movedHostKeys;

  /// A group member's own token, opened from its member entry.
  TomSecretsServerToken? _memberToken;

  /// The token this server reads with (protocol.md 6.14, 6.28): a group
  /// member's own, else its key file's.
  TomSecretsServerToken? get _ownServerToken =>
      (_hostKeys?.isGroup ?? false) ? _memberToken : _hostKeys?.server?.token;

  /// Server mode: the locator of this server's key file, where its control
  /// files are (`bootstrap.yaml`'s `host_keys:`, or the place a pointer
  /// moved it to); null outside server mode.
  String? get hostKeysLocator => _movedHostKeys ?? config.bootstrap.hostKeys;

  /// Server mode: where its control files are (`status.control`,
  /// protocol.md 6.14): the location, its layout as the key file says
  /// (L0 for a file without one), whether it is read-only, the routes it
  /// has now and what is to be fixed.
  Map<String, Object?> get controlStatus {
    final locator = hostKeysLocator;
    if (locator == null) return const {};
    final server = _hostKeys?.server;
    final layout =
        server?.layout ??
        (server?.control == null ? TomSecretsServerLayout.besidePrimary : null);
    final readOnly = server?.readOnly ?? false;
    final linked = _approvals?.approversConnected ?? false;
    final routes = <String>{
      if (linked) 'link',
      for (final r in server?.relays ?? const <TomSecretsServerRelayGrant>[])
        if (!_unreachableRelays.contains(r.relay)) 'relay',
      if (!readOnly) 'control',
    }.toList();
    final token = _ownServerToken;
    final warnings = [
      if (layout == TomSecretsServerLayout.besidePrimary)
        'control_beside_primary',
      if (readOnly && token != null && token.writes) 'token_writes',
      // [D] A key file written before servers were listed by their slot
      // keys: the server still holds a tsm: vault's realm key (6.11).
      if (realmKeyVaults.isNotEmpty) 'realm_key',
    ];
    return {
      'location': tomSecretsControlOfKeyFile(locator),
      'layout': ?layout?.wireName,
      'readOnly': readOnly,
      'routes': routes.isEmpty ? const ['no_route'] : routes,
      // Its own token's reach, never the token (protocol.md 6.14).
      'token': ?token?.reach(),
      if (warnings.isNotEmpty) 'warnings': warnings,
      if (realmKeyVaults.isNotEmpty) 'realmKeyVaults': realmKeyVaults,
    };
  }

  /// **[D]** Server mode: the `tsm:` vaults its key file still names with
  /// a realm key (written before its approvers listed servers by their
  /// slot keys, protocol.md 6.11): read and written with that key until an
  /// approver writes the key file again.
  List<String> get realmKeyVaults => [
    for (final k in _hostKeys?.served ?? const <TomSecretsVaultKeys>[])
      if (k.realmKey != null &&
          TomSecretsVaultLocator.parse(k.locator) is TomSecretsTsmLocator)
        k.name,
  ];

  /// Whether this is a server in server mode whose key file says it is
  /// read-only (protocol.md 6.14): it writes nothing to any repository.
  bool get readOnlyServer =>
      serverMode && (_hostKeys?.server?.readOnly ?? false);

  /// How each waiting request of a read-only server reached its approvers
  /// (`link`, `relay`, `no_route`), by approval id.
  final Map<String, String> _waitingRoutes = {};

  /// The waiting requests a read-only server put into the relay mailboxes
  /// and has not withdrawn yet.
  final Set<String> _mailedWaiting = {};

  /// The relays a put into failed last (not a route in `status.control`
  /// until one into them works again).
  final Set<String> _unreachableRelays = {};

  /// How the waiting request [approvalId] reached the approvers, or null
  /// (not a read-only server's).
  String? waitingRoute(String approvalId) => _waitingRoutes[approvalId];

  /// The approvers' slot keys a read-only server sends its mail to: those
  /// its key file lists that it recorded at pairing with the same approver
  /// key.
  List<TomSecretsSlotPublicKey> _mailApprovers() => [
    for (final a in _hostKeys?.approvers ?? const <TomSecretsHostApprover>[])
      if (trust.approver(a.device) case final recorded?
          when recorded.approverKey.keyId == a.approverKey.keyId)
        a.slotKey,
  ];

  /// The relay server [grant] names, with the instance token the key file
  /// gives (one client per relay and token while the service runs).
  TomSecretsRelay _mailRelay(TomSecretsServerRelayGrant grant) {
    final build = config.linkRelayFor;
    if (build != null) return build(grant.relay, grant.token);
    final key = '${grant.relay}\u0000${grant.token}';
    return _serverRelays[key] ??= TomSecretsServerRelay(
      TomSecretsRelayId.parse(grant.relay),
      token: grant.token,
    );
  }

  /// Puts [mail] into the mailbox of every approver on every relay the key
  /// file names; whether at least one put went through.
  Future<bool> _sendMail(TomSecretsServerMail mail) async {
    final approvers = _mailApprovers();
    final relays = _hostKeys?.server?.relays ?? const [];
    var sent = false;
    for (final grant in relays) {
      var reached = false;
      for (final slot in approvers) {
        try {
          await _mailRelay(grant).put(
            TomSecretsMailboxItem(
              recipient: tomSecretsSlotMailbox(slot),
              itemId: tomSecretsNewInboxName(now: now),
              bytes: await tomSecretsSealServerMail(mail, to: slot),
              expires: now.add(tomSecretsInboxExpiry),
            ),
          );
          reached = true;
        } on Object catch (e) {
          log.info('mail_put_failed', {
            'relay': grant.relay,
            'kind': mail.kind.name,
            'error': e.runtimeType.toString(),
          });
        }
      }
      if (reached) {
        _unreachableRelays.remove(grant.relay);
        sent = true;
      } else {
        _unreachableRelays.add(grant.relay);
      }
    }
    return sent;
  }

  /// A read-only server's waiting requests (protocol.md 6.14): over the
  /// approval link when an approver is connected (its prompts go there), else
  /// the signed list into each approver's relay mailbox, once per new
  /// request, and a withdrawal once a request ended; with neither the
  /// request waits with its approval code, route `no_route` (also in the
  /// audit).
  Future<void> _mailWaiting(TomSecretsApprovals approvals) async {
    final requests = approvals.publishedRequests;
    final ids = {for (final r in requests) '${r['approvalId']}'};
    _waitingRoutes.removeWhere((id, _) => !ids.contains(id));
    final ended = _mailedWaiting.difference(ids).toList();
    try {
      if (ended.isNotEmpty &&
          await _sendMail(
            TomSecretsServerMail.withdrawn(host, ended, sent: now),
          )) {
        _mailedWaiting.removeAll(ended);
        log.info('waiting_withdrawn', {'requests': ended.length});
      }
      final fresh = ids.difference(_mailedWaiting);
      if (fresh.isEmpty) return;
      if (approvals.hasApproverLinks) {
        for (final id in fresh) {
          _waitingRoutes[id] = 'link';
        }
        return;
      }
      final signed = await tomSecretsSignWaiting(
        host: host,
        requests: requests,
        published: now,
        signer: await trust.approverKey(),
        realm: realmUid,
      );
      final mailed =
          _mailApprovers().isNotEmpty &&
          await _sendMail(
            TomSecretsServerMail.waiting(host, signed, sent: now),
          );
      for (final id in fresh) {
        final had = _waitingRoutes[id];
        _waitingRoutes[id] = mailed ? 'relay' : 'no_route';
        if (mailed) _mailedWaiting.add(id);
        if (!mailed && had != 'no_route') {
          auditAdd(
            TomSecretsAuditRecord(
              time: now,
              host: host,
              identity: const {'kind': 'service'},
              refs: [id],
              outcome: 'no_route',
            ),
          );
        }
      }
      log.info('waiting_mailed', {
        'requests': fresh.length,
        'route': mailed ? 'relay' : 'no_route',
      });
    } on Object catch (e) {
      log.error('waiting_mail_failed', e);
    }
  }

  /// A read-only server's audit (protocol.md 6.14): over the approval link
  /// while an approver is connected (as always), else the entries not yet
  /// acknowledged or sent into the approvers' relay mailboxes, every
  /// [TomSecretsServiceConfig.auditRepoInterval]; with neither they stay
  /// until an approver acknowledges them.
  Future<void> _mailAudit(TomSecretsAuditLog audit) async {
    if (_approvals?.hasApproverLinks ?? false) return;
    if ((_hostKeys?.server?.relays ?? const []).isEmpty) return;
    final extra = {...audit.extra};
    final mailed = extra['mailSeq'] is int ? extra['mailSeq']! as int : 0;
    final from = mailed > audit.acked ? mailed : audit.acked;
    var entries = await audit.entriesAfter(from);
    if (entries.length > tomSecretsAuditBatchMax) {
      entries = entries.sublist(0, tomSecretsAuditBatchMax);
    }
    final heads = audit.headsAfter(from);
    if (entries.isEmpty && heads.isEmpty) return;
    if (!await _sendMail(
      TomSecretsServerMail.audit(host, entries, heads, sent: now),
    )) {
      return;
    }
    final to = entries.isEmpty ? from : entries.last.seq;
    extra['mailSeq'] = to;
    audit.extra = extra;
    log.info('audit_mailed', {'to': to, 'entries': entries.length});
  }

  /// The key file held is the pointer its approver left at the old place
  /// (protocol.md 6.14; a group's, 6.28): the file at the new place is read
  /// and checked with
  /// this server's slot key under the approvers it recorded, `bootstrap.yaml`
  /// names it from now on, the control files are read and written there,
  /// and the approvers are told (`hostState.control`). A new place that
  /// cannot be read or does not open leaves the pointer held: the vaults
  /// it served stay served, and the next fetch tries again.
  Future<void> _followMovedHostKeys() async {
    final target = _hostKeys?.moved;
    if (target == null) return;
    final group = memberGroup;
    final own = group == null
        ? tomSecretsHostKeysPath(config.host)
        : tomSecretsGroupKeysPath(group);
    if (!target.endsWith('/$own')) {
      throw TomSecretsHostKeysException(
        'malformed',
        'the pointer names $target, not this host\'s key file',
      );
    }
    final pointer = _hostKeys!;
    final revision = await _vaults.opener.revision(target);
    final bytes = await _vaults.opener.read(target);
    final seen = _device?.knownVersions.of(target) ?? 0;
    if (seen < pointer.version) {
      await _device?.seeVersions({target: pointer.version});
    }
    await _takeHostKeysBytes(bytes, revision, at: target);
    if (_hostKeys!.moved != null) {
      // One step only: a pointer to a pointer is no key file.
      _hostKeys = pointer;
      throw const TomSecretsHostKeysException(
        'malformed',
        'the key file at the new place is a pointer too',
      );
    }
    _movedHostKeys = target;
    if (_vaults.serverMode) _vaults.moveServerRoot(target);
    final bootstrap = File(
      '${config.bootstrap.dataDirectory}${Platform.pathSeparator}bootstrap.yaml',
    );
    if (bootstrap.existsSync()) {
      try {
        await bootstrap.writeAsString(
          tomSecretsBootstrapWithHostKeys(
            await bootstrap.readAsString(),
            target,
          ),
          flush: true,
        );
      } on Object catch (e) {
        log.error('bootstrap_write_failed', e);
      }
    }
    log.info('control_followed', {'version': _hostKeys!.version});
    // Its approvers learn the new place from its audit too (a member of a
    // group reaches them by relay; protocol.md 6.28).
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: const {'kind': 'service'},
        refs: [tomSecretsControlOfKeyFile(target)],
        outcome: 'control_followed',
      ),
    );
  }

  /// Opens the key file [bytes] read at [revision] and takes it
  /// ([_fetchHostKeys]); throws [TomSecretsHostKeysException] when it is
  /// refused.
  Future<void> _takeHostKeysBytes(
    Uint8List bytes,
    String revision, {
    String? at,
  }) async {
    final locator = at ?? hostKeysLocator!;
    final trust = _trust!;
    final seen = _device?.knownVersions.of(locator) ?? 0;
    final held = _hostKeys?.version ?? 0;
    final slot = await trust.slotKey();
    TomSecretsHostKeys keys;
    Future<TomSecretsHostKeys> open() => tomSecretsOpenHostKeys(
      bytes,
      host: _keyFileHost,
      secret: slot,
      trusted: [for (final a in trust.approvers) a.approverKey],
      versionSeen: seen > held ? seen : held,
      realm: realmUid,
    );
    try {
      try {
        keys = await open();
      } on TomSecretsHostKeysException catch (e) {
        // An approver rotated its approver key and signed the file with
        // the new one: its key-change statement in the file (signed by
        // the old key this server recorded) is taken first.
        if (e.reason != 'unsigned' || !await _takeHostKeysKeyChanges(bytes)) {
          rethrow;
        }
        keys = await open();
      }
      // A group member's own token (protocol.md 6.28), sealed to its slot.
      _memberToken = null;
      final sealedToken = keys.member(config.host)?.token;
      if (keys.isGroup && sealedToken != null) {
        try {
          _memberToken = await sealedToken.open(slot);
        } on TomSecretsHostKeysException catch (e) {
          log.info('member_token_unreadable', {'reason': e.reason});
        }
      }
    } finally {
      slot.dispose();
    }
    _hostKeys = keys;
    _hostKeysRevision = revision;
    _hostKeysBytes = bytes;
    // A member of a group (protocol.md 6.28): the versions the group has
    // seen of its vaults, never its own first use; the enrollment that
    // made it a member is done.
    if (keys.isGroup) {
      if (keys.versionsSeen.isNotEmpty) {
        // Into the versions the vault set checks with, not only the device
        // container: a store opened (or held) older than the group saw is
        // `rolled_back` from its first open.
        var raised = false;
        for (final MapEntry(:key, :value) in keys.versionsSeen.entries) {
          raised = _vaults.knownVersions.see(key, value) || raised;
        }
        await _device?.seeVersions(keys.versionsSeen);
        if (raised) _vaults.checkVersions();
      }
      await _enrollmentDone(keys);
      _reportVersions(keys);
    }
    // Read-only (protocol.md 6.14): every write refused from now on.
    _vaults.readOnlyServer = keys.server?.readOnly ?? false;
    // An approver's acknowledgement of the audit written into the file.
    final acked = keys.server?.auditAcked ?? 0;
    final audit = _audit;
    if (audit != null && acked > audit.acked) await audit.acknowledge(acked);
    await _device?.seeVersions({locator: keys.version});
    log.info('host_keys_taken', {
      'version': keys.version,
      'vaults': keys.served.length,
      'grants': keys.grants.length,
    });
  }

  /// The key file's copy in the offline cache, taken when the remote cannot
  /// be reached ([reason]) and none is held; whether it was. Its revision is
  /// not the remote's, so the next refresh that reaches the remote reads
  /// the file again.
  Future<bool> _takeCachedHostKeys(String locator, String reason) async {
    if (_device == null || !settings.offlineCache) return false;
    final cached = await _offlineCache.get(locator);
    if (cached == null) return false;
    try {
      await _takeHostKeysBytes(cached.bytes, 'cache:${cached.head}');
    } on TomSecretsHostKeysException catch (e) {
      log.info('host_keys_cache_refused', {'reason': e.reason});
      return false;
    }
    _hostKeysState = {
      'state': 'offline',
      'reason': reason,
      'version': _hostKeys!.version,
      'writer': ?_hostKeys!.writer,
      'fetchedAt': cached.fetchedAt.toIso8601String(),
    };
    log.info('host_keys_from_cache', {
      'version': _hostKeys!.version,
      'ageMinutes': cached.ageAt(DateTime.now()).inMinutes,
    });
    return true;
  }

  /// Takes the key-change statements in the key file [bytes] whose old key
  /// is an approver's this server recorded (signed by the old and the new
  /// key, as from the primary); whether an approver key changed.
  Future<bool> _takeHostKeysKeyChanges(Uint8List bytes) async {
    final trust = _trust;
    if (trust == null) return false;
    final slot = await trust.slotKey();
    final List<Map<String, Object?>> statements;
    try {
      statements = await tomSecretsHostKeysKeyChanges(
        bytes,
        host: _keyFileHost,
        secret: slot,
      );
    } finally {
      slot.dispose();
    }
    var changed = false;
    var progress = true;
    while (progress) {
      progress = false;
      for (final statement in statements) {
        final recorded = trust.approver('${statement['device']}');
        if (recorded == null ||
            statement['oldKeyId'] != recorded.approverKey.keyId) {
          continue;
        }
        final newKey = await tomSecretsAcceptKeyChange(
          statement,
          recorded.approverKey,
          realm: realmUid,
        );
        if (newKey == null) continue;
        recorded
          ..approverKey = newKey
          ..approverKeySince = now;
        log.info('keychange_taken', {
          'device': recorded.device,
          'keyId': newKey.keyId,
        });
        changed = progress = true;
      }
    }
    if (changed) await writeTrust();
    return changed;
  }

  /// The key file fetched when due (or [now]), a newer one's vaults handed
  /// to the set; whether a newer one was taken.
  Future<bool> _refreshHostKeys({bool force = false}) async {
    if (!serverMode || isLocked) return false;
    final next = _hostKeysNext;
    if (!force && next != null && now.isBefore(next)) return false;
    if (!await _fetchHostKeys()) return false;
    final keys = _hostKeys!;
    _vaults.setServerVaults(keys.served, configYaml: keys.configYaml);
    return true;
  }

  /// **[C]** This device taking the keys of the guided rotations running in
  /// the primary (part-key-rotation, step 1), at every unlock, refresh and
  /// save of the primary: the primary's own next keys go into the keychain
  /// beside its keys (`<handle>.next`, where the unlock and the refresh find
  /// them after another device switched), the set holds them, and the ids
  /// of the keys this device now holds go into its device record, so the
  /// app lists the devices still missing. A finished rotation's next keys
  /// leave the keychain.
  Future<void> _takeNextKeys() async {
    await _syncSlotDevices();
    final primary = _vaults.primary;
    final trust = _trust;
    if (primary == null || trust == null) return;
    final next = TomSecretsPrimaryNextKeys.of(primary.file);
    _vaults.primaryNextKeys = next;
    final ids = <String>[];
    if (next != null) {
      if (await _keepPrimaryNextKeys(next)) {
        ids.addAll(
          tomSecretsVaultKeyIds(keyFile: next.keyFile, outerKey: next.outerKey),
        );
      }
    } else {
      await _dropPrimaryNextKeys();
    }
    if (await _serial(_vaults.adoptPrimaryNext)) {
      final status = _vaults.statusOf(_vaults.primaryName ?? '');
      if (status != null) _emitState(status);
    }
    if (tomSecretsTakeNextKeys(
      primary.file,
      device: trust.device,
      now: now,
      primaryKeyIds: ids,
    )) {
      log.info('next_keys_taken', {'device': trust.device});
      await savePrimary();
    }
  }

  /// Keeps the primary's next keys in the keychain beside its keys; answers
  /// whether this device holds them now (none needed, or kept).
  Future<bool> _keepPrimaryNextKeys(TomSecretsPrimaryNextKeys next) async {
    final keychain = _osKeychain;
    if (keychain == null) return false;
    try {
      final vault = TomSecretsVaultLocator.parse(_primaryLocator);
      if (next.keyFile != null) {
        await keychain.write(
          '${vault.keyFileHandle}.next',
          base64.encode(next.keyFile!),
        );
      }
      if (next.outerKey != null) {
        await keychain.write(
          '${vault.repositoryKeyHandle}.next',
          next.outerKey!,
        );
      }
      return true;
    } on TomSecretStoreException catch (e) {
      log.error('keychain_failed', e);
      return false;
    }
  }

  Future<void> _dropPrimaryNextKeys() async {
    final keychain = _osKeychain;
    if (keychain == null) return;
    try {
      final vault = TomSecretsVaultLocator.parse(_primaryLocator);
      await keychain.delete('${vault.keyFileHandle}.next');
      await keychain.delete('${vault.repositoryKeyHandle}.next');
    } on TomSecretStoreException catch (e) {
      log.error('keychain_failed', e);
    }
  }

  /// The primary's keys [held] with the next keys this device took into
  /// its keychain before (`<handle>.next`), or null when it holds none.
  Future<TomSecretsHeldKeys?> _withNextKeychainKeys(
    String locator,
    TomSecretsHeldKeys held,
  ) async {
    final keychain = _osKeychain;
    if (keychain == null) return null;
    try {
      final vault = TomSecretsVaultLocator.parse(locator);
      final keyFile = await keychain.read('${vault.keyFileHandle}.next');
      final outerKey = await keychain.read('${vault.repositoryKeyHandle}.next');
      if ((keyFile == null || keyFile.isEmpty) &&
          (outerKey == null || outerKey.isEmpty)) {
        return null;
      }
      if (keyFile != null && keyFile.isNotEmpty && held.compositeKey != null) {
        // The OS unlock's composite key binds the old key file.
        return null;
      }
      return TomSecretsHeldKeys(
        password: held.password == null
            ? null
            : TomProtectedValue.of(held.password!.reveal()),
        keyFile: keyFile != null && keyFile.isNotEmpty
            ? TomProtectedValue.fromBytes(base64.decode(keyFile))
            : (held.keyFile == null
                  ? null
                  : TomProtectedValue.fromBytes(
                      held.keyFile!.withRevealed(Uint8List.fromList),
                    )),
        outerKey: outerKey != null && outerKey.isNotEmpty
            ? TomProtectedValue.of(outerKey)
            : (held.outerKey == null
                  ? null
                  : TomProtectedValue.of(held.outerKey!.reveal())),
        compositeKey: held.compositeKey == null
            ? null
            : TomProtectedValue.fromBytes(
                held.compositeKey!.withRevealed(Uint8List.fromList),
              ),
      );
    } on Object catch (e) {
      log.error('keychain_failed', e);
      return null;
    }
  }

  bool _ticking = false;

  Future<void> _tick() async {
    if (_ticking || isLocked) return;
    _ticking = true;
    try {
      await refresh();
    } on Object catch (e) {
      log.error('refresh_failed', e);
    } finally {
      _ticking = false;
    }
  }

  Future<void> _queue = Future<void>.value();

  /// Runs [body] after every refresh and save before it: a refresh and a
  /// save never interleave on one store.
  Future<T> _serial<T>(Future<T> Function() body) {
    final result = _queue.then((_) => body());
    _queue = result.then((_) {}, onError: (_) {});
    return result;
  }

  /// Fetches the stores that are due ([force]: every store, the `reload`)
  /// and reopens the moved ones (part-service, Refresh), then tells the
  /// subscribers: `store_state` for every store whose state or source
  /// changed, `store_changed` for every store reopened with new content; and
  /// sends the key-expiry reminders that are due.
  Future<TomSecretsRefreshReport> refresh({
    bool force = false,
    bool primaryNow = false,
  }) =>
      _serial(() async {
        if (isLocked) return const TomSecretsRefreshReport();
        // Server mode: the key file first; a newer one names the vaults the
        // set opens, re-keys or drops now.
        final hostKeysTaken = await _refreshHostKeys(
          force: force || primaryNow,
        );
        if (isLocked) return const TomSecretsRefreshReport();
        var report = await _vaults.refresh(
          force: force || hostKeysTaken,
          primaryNow: primaryNow,
        );
        if (isLocked) return report;
        if (await _renewAfterRefusal(report)) {
          report = await _vaults.refresh(force: true);
          if (isLocked) return report;
        }
        // A new key file or primary may change the profile, a vault
        // reopened its kind.
        if (hostKeysTaken || report.reopened.isNotEmpty) await _applyProfile();
        report.states.forEach(_emitState);
        for (final name in report.reopened) {
          _emit({
            'op': 'store_changed',
            'store': name,
            'revision': ?_vaults.statusOf(name)?.revision,
          });
        }
        // The primary (in server mode the key file) holds the grants and
        // the approval records.
        if (hostKeysTaken || report.reopened.contains(_vaults.primaryName)) {
          await _approvals?.reload();
        }
        if (force || report.states.isNotEmpty || report.reopened.isNotEmpty) {
          log.info('refresh', {
            'forced': force,
            'reopened': report.reopened.length,
            'states': [
              for (final s in report.states) '${s.name}:${s.state.wireName}',
            ],
          });
        }
        await _readTokenExpiries();
        _remindKeys();
        return report;
      }).then((report) async {
        // Outside the refresh's turn: a host that did not answer must not
        // hold up the saves.
        if (!isLocked) await deliverToHosts();
        // What read-only servers sent this device (protocol.md 6.14).
        if (!isLocked && !serverMode) await readMailboxes();
        // The realms of the tsm: vaults now served (protocol.md 6.17).
        if (!isLocked) _syncPushes();
        if (!isLocked && report.reopened.contains(_vaults.primaryName)) {
          await _takeNextKeys();
          // A host moved its approval link (protocol.md 9.8).
          await _followLinkAddresses();
          // Another device changed the primary's vault list: the servers'
          // key files follow it.
          await syncServerKeyFiles();
        }
        // A vault file another device wrote: its slots for the servers.
        if (!isLocked && report.reopened.isNotEmpty) {
          try {
            await _fitServerSlots();
          } on Object catch (e) {
            log.error('slot_rewrite_failed', e);
          }
        }
        // The addresses follow the device at each sync (a laptop moving
        // between networks).
        final primary = _vaults.primary;
        if (!isLocked && primary != null) {
          try {
            if (await _recordAddresses(primary.file)) await savePrimary();
          } on Object catch (e) {
            log.error('device_record_failed', e);
          }
        }
        return report;
      });

  /// Answers `compact {repository}` (part-stores, `tsm compact`): the cut
  /// of [repository]'s history through the GitHub opener, in turn with the
  /// refresh and the saves.
  Future<void> _compact(
    int id,
    String repository,
    TomSecretsConnection connection, {
    int? retentionDays,
  }) async {
    final github = _github;
    if (github == null || !github.repositories.contains(repository)) {
      connection.sendError(id, 'not_found', 'no open vault in $repository', {
        'repository': repository,
      });
      return;
    }
    try {
      final result = await _serial(
        () => github.compact(repository, retentionDays: retentionDays),
      );
      log.info('compact', {
        'repository': repository,
        'compacted': result.compacted,
        'kept': result.kept,
      });
      connection.send({
        'op': 'compacted',
        'id': id,
        'repository': repository,
        'compacted': result.compacted,
        'oldHead': result.oldHead,
        'newHead': result.newHead,
        'kept': result.kept,
      });
    } on TomSecretsCompactionException catch (e) {
      // Saves kept landing on every attempt: the user tries again later.
      if (e.race) {
        connection.sendError(id, 'denied', e.message, {
          'reason': 'branch_moving',
        });
      } else {
        log.error('compact_failed', e, {'repository': repository});
        connection.sendError(id, 'internal', e.message, {'code': 'compaction'});
      }
    } on Object catch (e) {
      final failure = tomSecretsFetchFailureOf(e);
      if (failure == null) rethrow;
      final state = TomSecretsStoreState.offlineFor(failure);
      connection.sendError(
        id,
        state.wireName,
        state == TomSecretsStoreState.offline
            ? 'GitHub could not be reached'
            : 'GitHub refused the token',
        {
          'stores': [
            for (final s in _vaults.status)
              if ((s.locator ?? '').startsWith('github:$repository/') ||
                  (s.locator ?? '').startsWith('github:$repository@'))
                s.name,
          ],
        },
      );
    }
  }

  /// Keeps the primary's re-keyed [keys] in the device keychain, where the
  /// unlock takes them (part-stores): its key file (`tsm.key-file.<id>`,
  /// removed when the primary has none any more) and for a `.tsmx` primary
  /// its repository key (`tsm.repository-key.<id>`). A keychain that fails
  /// is logged; the keys are still held until the lock.
  Future<void> _keepPrimaryKeys(String locator, TomSecretsHeldKeys keys) async {
    final keychain = _osKeychain;
    if (keychain == null) return;
    try {
      final vault = TomSecretsVaultLocator.parse(locator);
      final keyFile = keys.keyFile;
      if (keyFile == null) {
        await keychain.delete(vault.keyFileHandle);
      } else {
        await keychain.write(
          vault.keyFileHandle,
          keyFile.withRevealed(base64.encode),
        );
      }
      final outerKey = keys.newestOuterKey;
      if (vault.fileName.endsWith(tomSecretsOuterSuffix) && outerKey != null) {
        await keychain.write(vault.repositoryKeyHandle, outerKey);
      }
      log.info('keychain_keys_replaced', {'store': vault.fileName});
    } on TomSecretStoreException catch (e) {
      log.error('keychain_failed', e);
    }
  }

  /// Whether the keychain holds the primary's key file (the unlock's
  /// answer says so when the vault does not open, tsm_do16b).
  Future<bool> _primaryKeyFileHeld() async {
    final keychain = _osKeychain;
    if (keychain == null) return false;
    // A store that says it is not available (a locked keychain) is not
    // read, as at the unlock.
    if (keychain is TomSecretStoreAvailability &&
        !await (keychain as TomSecretStoreAvailability).isAvailable()) {
      return false;
    }
    try {
      final handle = TomSecretsVaultLocator.parse(
        _primaryLocator,
      ).keyFileHandle;
      final value = await keychain.read(handle);
      return value != null && value.isNotEmpty;
    } on Object {
      return false;
    }
  }

  /// Keeps the key file and repository key an unlock carried (from the
  /// emergency sheet, base64) in the keychain once they opened the primary,
  /// so the next unlock takes the master password alone (tsm_do16b). A
  /// format-2 primary's recovery key is never kept: it is the emergency
  /// sheet's alone, and the device gets its own slot by a device change.
  Future<void> _keepGivenPrimaryKeys({
    String? keyFile,
    String? outerKey,
  }) async {
    final keychain = _osKeychain;
    if (keychain == null || (keyFile == null && outerKey == null)) return;
    try {
      final vault = TomSecretsVaultLocator.parse(_primaryLocator);
      if (keyFile != null) await keychain.write(vault.keyFileHandle, keyFile);
      final held = _vaults.primaryName == null
          ? null
          : _vaults.heldStored(_vaults.primaryName!);
      var formatOne = false;
      if (held != null) {
        try {
          formatOne = tomSecretsOuterFormatOf(held) == tomSecretsOuterVersion;
        } on TomSecretsOuterException {
          formatOne = false;
        }
      }
      if (outerKey != null && formatOne) {
        await keychain.write(vault.repositoryKeyHandle, outerKey);
      }
      log.info('keychain_keys_given', {
        'store': vault.fileName,
        'keyFile': keyFile != null,
        'repositoryKey': outerKey != null && formatOne,
      });
    } on TomSecretStoreException catch (e) {
      log.error('keychain_failed', e);
    }
  }

  /// [given] (the master password and the key file the unlock carries)
  /// completed from the device keychain for the primary at [locator]
  /// (part-stores): its key file when [given] carries none
  /// (`tsm.key-file.<id>`, base64), and for a `.tsmx` primary its
  /// repository key (`tsm.repository-key.<id>`). A keychain that fails is
  /// logged, and the unlock goes on with what it has.
  Future<TomSecretsHeldKeys> _withKeychainKeys(
    String locator,
    TomSecretsHeldKeys given,
  ) async {
    final keychain = _osKeychain;
    if (keychain == null) return given;
    // A store that can say it is not available (a locked keychain) is not
    // read: the unlock goes on with what it carries.
    if (keychain is TomSecretStoreAvailability &&
        !await (keychain as TomSecretStoreAvailability).isAvailable()) {
      return given;
    }
    final TomSecretsVaultLocator vault;
    try {
      vault = TomSecretsVaultLocator.parse(locator);
    } on TomSecretsLocatorException {
      return given;
    }
    Future<String?> read(String handle) async {
      try {
        final value = await keychain.read(handle);
        return value == null || value.isEmpty ? null : value;
      } on TomSecretStoreException catch (e) {
        log.error('keychain_failed', e);
        return null;
      }
    }

    // A composite key (an OS unlock) already holds the key file's part; the
    // key file is still kept beside it, for the editing path's `vaultKeys`
    // (pairing, the emergency sheet, a new vault sharing it), while the
    // composite key opens the vault.
    final keyFile = given.keyFile == null
        ? await read(vault.keyFileHandle)
        : null;
    final outerKey =
        given.outerKey == null && vault.fileName.endsWith(tomSecretsOuterSuffix)
        ? await read(vault.repositoryKeyHandle)
        : null;
    if (keyFile == null && outerKey == null) return given;
    final Uint8List? keyFileBytes;
    try {
      keyFileBytes = keyFile == null ? null : base64.decode(keyFile);
    } on FormatException {
      log.info('keychain_key_file_unreadable', {'store': vault.fileName});
      return given;
    }
    final keys = TomSecretsHeldKeys(
      password: given.password,
      keyFile: keyFileBytes == null
          ? given.keyFile
          : TomProtectedValue.fromBytes(keyFileBytes),
      outerKey: outerKey == null
          ? given.outerKey
          : TomProtectedValue.of(outerKey),
      compositeKey: given.compositeKey,
    );
    return keys;
  }

  /// The token of [vault]'s repository: the device keychain's
  /// (`tsm.github-token.<owner>:<repository>`), else one the primary's vault
  /// list keeps for a vault in that repository, never for the primary's own
  /// repository (part-stores).
  Future<String?> _githubToken(TomSecretsGitHubLocator vault) async {
    final offered = _offeredTokens[vault.repositorySlug];
    if (offered != null) return offered;
    // Signed in with the GitHub App (DP-83): its user token, renewed first
    // when it runs out; a device that must sign in again has none.
    if (await _githubApp.signedIn) return _githubApp.accessToken();
    final keychain = _osKeychain;
    if (keychain != null) {
      try {
        final token = await keychain.read(vault.tokenHandle);
        if (token != null && token.isNotEmpty) return token;
      } on TomSecretStoreException catch (e) {
        log.error('keychain_failed', e);
      }
    }
    if (serverMode) {
      // Server mode: the token its pairing gave (kept in its device
      // settings container, protocol.md 9.8), else one the key file keeps
      // for a vault in that repository.
      // The key file's first: its approvers keep it current (a renewed
      // token, protocol.md 6.10); the pairing's token until it names one.
      // Its own token first (protocol.md 6.14): one per server machine.
      final own = _ownServerToken;
      if (own != null) return own.token;
      for (final keys in _hostKeys?.served ?? const <TomSecretsVaultKeys>[]) {
        final at = TomSecretsVaultLocator.parse(keys.locator);
        if (keys.githubToken != null &&
            at is TomSecretsGitHubLocator &&
            at.repositorySlug == vault.repositorySlug) {
          return keys.githubToken;
        }
      }
      return _device?.serverTokens[vault.repositorySlug]?.token;
    }
    final primary = _vaults.primary;
    if (primary == null) return null;
    final own = TomSecretsVaultLocator.parse(primary.locator);
    if (own is TomSecretsGitHubLocator &&
        own.repositorySlug == vault.repositorySlug) {
      return null;
    }
    for (final keys in TomSecretsPrimaryVaults(primary.file).list()) {
      final at = TomSecretsVaultLocator.parse(keys.locator);
      if (keys.githubToken != null &&
          at is TomSecretsGitHubLocator &&
          at.repositorySlug == vault.repositorySlug) {
        return keys.githubToken;
      }
    }
    // The copy a move to another backend left in its repository (dropped
    // once the user confirms).
    final moved = _vaults.movedCopyAt(vault.text);
    if (moved?.githubToken != null) return moved!.githubToken;
    // A control repository that holds no vault (protocol.md 6.14).
    return TomSecretsControlRepositories(
      primary.file,
    ).of(vault.repositorySlug)?.token;
  }

  /// The expiry recorded with each repository's GitHub token when it was
  /// entered (`owner/repository` → UTC): the keychain's
  /// (`tsm.github-token-expiry.<owner>:<repository>`), else the primary's
  /// vault list's for a vault in that repository.
  final Map<String, DateTime> _storedTokenExpiries = {};

  /// Reads [_storedTokenExpiries] for the repositories of the vaults open
  /// or listed.
  Future<void> _readTokenExpiries() async {
    final primary = _vaults.primary;
    // Server mode: the vaults of its key file (protocol.md 6.11).
    if (primary == null && !serverMode) return;
    final repositories = <String, TomSecretsGitHubLocator>{};
    final listed = <String, DateTime>{};
    for (final locator in [
      ?primary?.locator,
      for (final keys in _vaults.listed) keys.locator,
    ]) {
      final parsed = TomSecretsVaultLocator.parse(locator);
      if (parsed is TomSecretsGitHubLocator) {
        repositories[parsed.repositorySlug] = parsed;
      }
    }
    for (final keys in _vaults.listed) {
      final parsed = TomSecretsVaultLocator.parse(keys.locator);
      final at = keys.githubTokenExpires;
      if (parsed is TomSecretsGitHubLocator && at != null) {
        listed[parsed.repositorySlug] = at;
      }
    }
    _storedTokenExpiries.clear();
    for (final MapEntry(key: slug, value: vault) in repositories.entries) {
      DateTime? at;
      final keychain = _osKeychain;
      if (keychain != null) {
        try {
          final text = await keychain.read(vault.tokenExpiryHandle);
          at = text == null ? null : DateTime.tryParse(text)?.toUtc();
        } on TomSecretStoreException catch (e) {
          log.error('keychain_failed', e);
        }
      }
      at ??= listed[slug];
      // A server's pairing token, until its key file names one.
      if (serverMode) at ??= _device?.serverTokens[slug]?.expires;
      if (at != null) _storedTokenExpiries[slug] = at;
    }
  }

  /// The keys due for a reminder now (part-key-rotation):
  /// - each repository's GitHub token, from `keyExpiryWarningDays` before
  ///   the expiry GitHub reported for it, else the one recorded with it;
  /// - the key file and repository key of each further vault, from
  ///   `otherKeyWarningDays` (default 30) before the Expires of its entry in
  ///   the primary, and of the primary, before its metadata's
  ///   `tsm.keys-due`;
  /// - this device's approver and approval-link key pairs and those of the
  ///   peers it recorded, from `otherKeyWarningDays` before their rotation
  ///   age (`keyPairAgeMonths`, default 24, DP-85) is over.
  List<TomSecretsExpiringKey> get expiring {
    final now = this.now;
    return [for (final k in keys) ?k.dueAt(now)];
  }

  /// The typed certificate and PGP key entries of [file] that expire, with
  /// their reminder kind (`certificate`, `pgp_key`); the recycle bin and
  /// history versions left out.
  static List<(String, KdbxEntry)> _typedKeyEntries(KdbxFile file) {
    final bin = file.recycleBin;
    final out = <(String, KdbxEntry)>[];
    void walk(KdbxGroup group) {
      if (bin != null && group.uuid == bin.uuid) return;
      for (final e in group.entries) {
        if (e.times.expires.get() != true) continue;
        final type = TomSecretsEntryType.of(
          e.getString(TomSecretsEntryFields.type)?.getText(),
        );
        if (type == TomSecretsEntryType.certificate) {
          out.add(('certificate', e));
        } else if (type == TomSecretsEntryType.pgpKey) {
          out.add(('pgp_key', e));
        }
      }
      group.groups.forEach(walk);
    }

    walk(file.body.rootGroup);
    return out;
  }

  /// Every key the service knows a due date of (`tsm keys`), whether or not
  /// a reminder is due: the GitHub tokens, the vaults' key files and
  /// repository keys, the key pairs, **[C]** the member key and the typed
  /// certificates and PGP keys of the stores served; [expiring] are those due now.
  List<TomSecretsKeyDate> get keys {
    if (isLocked) return const [];
    final trust = _trust;
    final tokens = {..._storedTokenExpiries, ...?_github?.tokenExpiries};
    final primary = _vaults.primary;
    final primaryName = _vaults.primaryName;
    DateTime? primaryDue;
    try {
      primaryDue = primary == null
          ? null
          : TomSecretsMetadata.read(primary.file).keysDue;
    } on TomSecretsMetadataException {
      // An unreadable date reminds of nothing; the app shows the metadata.
      primaryDue = null;
    }
    TomSecretsKeyDate? other(
      String kind,
      String key,
      DateTime? expiresAt, {
      String? vault,
      bool own = false,
    }) => expiresAt == null
        ? null
        : TomSecretsKeyDate(
            kind: kind,
            key: key,
            vault: vault,
            expiresAt: expiresAt,
            firstDays: settings.otherKeyWarningDays,
            own: own,
          );
    TomSecretsKeyDate? pair(
      String kind,
      String key,
      DateTime? since, {
      bool own = false,
    }) => other(
      kind,
      key,
      TomSecretsExpiringKey.keyPairDue(
        since,
        months: settings.keyPairAgeMonths,
      ),
      own: own,
    );
    final appRefresh = _githubApp.refreshExpires;
    return [
      if (appRefresh != null)
        TomSecretsKeyDate(
          kind: 'github_app',
          key: 'github-app:${config.host}',
          expiresAt: appRefresh,
          firstDays: settings.keyExpiryWarningDays,
        ),
      for (final MapEntry(key: slug, value: at) in tokens.entries)
        TomSecretsKeyDate(
          kind: 'github_token',
          key: 'github-token:$slug',
          expiresAt: at,
          firstDays: settings.keyExpiryWarningDays,
        ),
      // A server's own token (protocol.md 6.14): on its approvers, per
      // server; on the server itself, its own.
      for (final MapEntry(key: server, value: token) in {
        ..._hostServerTokens,
        if (serverMode && _ownServerToken != null)
          config.host: _ownServerToken!,
      }.entries)
        if (token.expires != null)
          TomSecretsKeyDate(
            kind: 'server_token',
            key: 'server-token:$server',
            expiresAt: token.expires!,
            firstDays: settings.keyExpiryWarningDays,
          ),
      if (primaryName != null)
        ?other(
          'vault_keys',
          'vault-keys:$primaryName',
          primaryDue,
          vault: primaryName,
        ),
      for (final keys in _vaults.listed)
        ?other(
          'vault_keys',
          'vault-keys:${keys.name}',
          keys.expires,
          vault: keys.name,
        ),
      // [C] Typed certificates and PGP keys (part-sharing, BP-33): their
      // own expiry, copied into the entry's Expires (a certificate's
      // notAfter), reminded of 30 days before (otherKeyWarningDays).
      for (final MapEntry(key: store, value: file) in _vaults.openFiles.entries)
        for (final entry in _typedKeyEntries(file))
          ?other(
            entry.$1,
            '${entry.$1 == 'certificate' ? 'certificate' : 'pgp-key'}:'
            '$store/${entry.$2.label ?? ''}',
            entry.$2.times.expiryTime.get(),
            vault: store,
          ),
      // The secrets programs use (tsm_vuln28): every entry of a system
      // vault served here against its maximum age, reminded of once a week
      // from 30 days before; a development vault's only where the device
      // opts in (`security.ageReminders: true`).
      for (final MapEntry(key: store, value: file) in _vaults.openFiles.entries)
        for (final age in tomSecretsSecretAges(
          file,
          store: store,
          deviceMaxAgeDays: settings.secretMaxAgeDays,
          development: settings.security['security.ageReminders'] == true,
        ))
          TomSecretsKeyDate(
            kind: 'secret_age',
            key: age.key,
            vault: store,
            expiresAt: age.due,
            firstDays: tomSecretsSecretAgeWarningDays,
            weekly: true,
          ),
      // [C] The user's member key (part-sharing): its rotation age counted
      // from its entry's creation; one in rotation (the old key kept until
      // the finish) is reminded of by its newest key only.
      if (primary != null)
        if (tomSecretsMemberKeyEntries(primary.file).firstOrNull
            case final memberKey?)
          if (tomSecretsMemberKeyRecipientOf(memberKey) case final recipient?)
            ?other(
              'member_key',
              'member-key:${recipient.fingerprint.substring(0, 16)}',
              TomSecretsExpiringKey.keyPairDue(
                memberKey.times.creationTime.get(),
                months: settings.memberKeyAgeMonths,
              ),
              own: true,
            ),
      if (trust != null) ...[
        ?pair(
          'approver_key',
          'approver-key:${trust.device}',
          trust.approverKeySince,
          own: true,
        ),
        ?pair(
          'link_key',
          'link-key:${trust.device}',
          trust.linkKeySince,
          own: true,
        ),
        for (final a in trust.approvers) ...[
          ?pair('approver_key', 'approver-key:${a.device}', a.approverKeySince),
          if (a.linkKey != null)
            ?pair('link_key', 'link-key:${a.device}', a.linkKeySince),
        ],
        for (final h in trust.hosts)
          ?pair('link_key', 'link-key:${h.host}', h.linkKeySince),
      ],
    ];
  }

  /// Sends `key_expiry` for every key that reached a new reminder step to
  /// the subscribers; with none attached nothing is recorded, so the next
  /// check after one attaches sends it.
  void _remindKeys() {
    if (!_hasSubscribers) return;
    for (final key in expiring) {
      if (_reminded[key.key] == key.step) continue;
      _reminded[key.key] = key.step;
      _emit(key.toEvent());
      log.info('key_expiry', {'key': key.key, 'daysLeft': key.daysLeft});
    }
  }

  /// Locks: drops the vaults, the index, the device settings and every
  /// protected value the service holds; the admin key survives.
  Future<void> lock({String reason = 'admin'}) async {
    // A lock locks every realm (protocol.md 6.15).
    for (final engine in _realmEngines.values) {
      try {
        await engine.lock(reason: reason);
      } on Object catch (e) {
        log.error('realm_lock_failed', e, {'realm': engine.realmName});
      }
    }
    // "Lock completely" and a stop end the quick unlock; another lock keeps
    // it, unless the keys sealed are no longer the primary's (re-keyed).
    if (reason == 'completely' || reason == 'stop') {
      quickUnlock.wipe();
    } else {
      final encoded = _vaults.encodedPrimaryKeys();
      if (encoded != null) {
        if (!quickUnlock.matches(encoded)) {
          quickUnlock.wipe();
          log.info('quick_unlock', {'ended': 'rekeyed'});
        }
        encoded.fillRange(0, encoded.length, 0);
      }
    }
    if (isLocked) return;
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: const {'kind': 'service'},
        refs: [reason],
        outcome: 'lock',
      ),
    );
    _sealTimer?.cancel();
    _sealTimer = null;
    _lockTimer.stop();
    _refreshTimer?.cancel();
    _refreshTimer = null;
    _deviceTimer?.cancel();
    _deviceTimer = null;
    _publishTimer?.cancel();
    _publishTimer = null;
    _waitingRefreshTimer?.cancel();
    _waitingRefreshTimer = null;
    _mailboxTimer?.cancel();
    _mailboxTimer = null;
    _mailboxWaiting.clear();
    _hostMailRelays.clear();
    _mailedWaiting.clear();
    _waitingRoutes.clear();
    await _dropApprovals();
    // The last state sealed before the instance goes (protocol.md 6.31),
    // after the audit log wrote its last records.
    if (serverMode) await sealStateIfChanged();
    _pushRefresh?.cancel();
    _pushSync?.cancel();
    await _pushes?.stopAll();
    _storeAlerts.clear();
    _vaults.lock();
    _device = null;
    _hostKeys = null;
    _hostKeysBytes = null;
    _hostKeysRevision = null;
    _hostKeysNext = null;
    _keyFileRetry?.cancel();
    _keyFileRetry = null;
    _hostKeysState = const {'state': 'unavailable'};
    _unlocked = Completer<void>();
    log.info('lock', {'reason': reason});
    _emit({'op': 'locked'});
  }

  /// **[D]** The drain (protocol.md 6.31), on `SIGTERM`: the service stops
  /// taking connections (every endpoint closes; a client finds it not
  /// running and tries again within its retry window), lets the requests
  /// open on the connections it has finish for up to [within] (10 seconds),
  /// then [stop]s. A second call while it drains stops at once.
  Future<void> drain({Duration within = tomSecretsDrainTime}) async {
    if (_stopping) return _done.future;
    if (_draining) return stop();
    _draining = true;
    log.info('drain', {
      'open': [
        for (final c in _clients) c._open.length,
      ].fold<int>(0, (a, b) => a + b),
    });
    await _remoteServer?.close();
    _remoteServer = null;
    await _closeServers();
    final end = DateTime.now().add(within);
    while (!_stopping &&
        _clients.any((c) => c._open.isNotEmpty) &&
        DateTime.now().isBefore(end)) {
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    await stop();
  }

  /// Whether [drain] began.
  bool get draining => _draining;

  /// Stops: locks, closes the endpoints, deletes the endpoint files and
  /// `service.json`, releases the lock.
  Future<void> stop() async {
    if (_stopping) return _done.future;
    _stopping = true;
    await lock(reason: 'stop');
    for (final engine in [..._realmEngines.values]) {
      await engine.stop();
    }
    _realmEngines.clear();
    await _remoteServer?.close();
    _remoteServer = null;
    await _closeServers();
    for (final c in [..._clients]) {
      await c.connection.close();
    }
    for (final a in [..._admins]) {
      await a.connection.close();
    }
    _github?.close();
    for (final r in _serverRelays.values) {
      r.close();
    }
    _serverRelays.clear();
    await _operationsServer?.close();
    _operationsServer = null;
    await _releaseRuntime();
    log.info('stop');
    if (!_done.isCompleted) _done.complete();
  }

  /// Waits up to [timeout] for an unlock; whether the service is unlocked.
  @override
  Future<bool> waitUnlocked(Duration timeout) async {
    if (!isLocked) return true;
    try {
      await _unlocked.future.timeout(timeout);
    } on TimeoutException {
      return false;
    }
    return !isLocked;
  }

  bool get _hasSubscribers =>
      _realmHost?._hasSubscribers ?? _admins.any((a) => a.subscribed);

  /// [event] of a further realm's engine, naming its realm (protocol.md
  /// 6.15).
  Map<String, Object?> _ofRealm(Map<String, Object?> event) => {
    ...event,
    'realm': realmName,
  };

  /// Sends [event] to every subscribed manager app (not `tsm`); whether one
  /// got it (protocol.md 5.5 `propose`: with none attached the proposal is
  /// dropped).
  bool _emitToApps(Map<String, Object?> event) {
    if (_realmHost case final host?) return host._emitToApps(_ofRealm(event));
    var sent = false;
    for (final a in _admins) {
      if (a.subscribed && a.isApp) {
        a.connection.send(event);
        sent = true;
      }
    }
    return sent;
  }

  void _emit(Map<String, Object?> event) {
    if (_realmHost case final host?) return host._emit(_ofRealm(event));
    for (final a in _admins) {
      if (a.subscribed) a.connection.send(event);
    }
  }

  /// Reads the remote admin state (protocol.md 6.9) and listens where it
  /// names: before any unlock, so a paired app can unlock the service. A
  /// state that does not open is logged and nothing listens.
  Future<void> _startRemoteAdmin() async {
    try {
      _remoteState = await TomSecretsRemoteAdminState.load(
        config.bootstrap.dataDirectory,
        _identityKey.deriveKey(tomSecretsRemoteAdminFileLabel),
      );
    } on Object catch (e) {
      log.error('remote_admin_state_unreadable', e);
      return;
    }
    await _listenRemote(_remoteState!.listen);
  }

  /// Sets where remote admin listens ([address], null: nowhere), keeps it
  /// in the remote admin state and restarts the listener. An in-app
  /// service never listens.
  Future<void> _setRemoteAdmin(String? address) async {
    final state = _remoteState;
    if (config.inApp || config.realmEngine || state == null) return;
    if (state.listen != address) {
      state.listen = address;
      await state.save();
    }
    if (_remoteServer != null &&
        address != null &&
        _remoteListensOn == address) {
      return;
    }
    await _listenRemote(address);
  }

  String? _remoteListensOn;

  Future<void> _listenRemote(String? address) async {
    await _remoteServer?.close();
    _remoteServer = null;
    _remoteListensOn = null;
    final state = _remoteState;
    if (address == null || state == null) return;
    // Why: right after a restart the port may still be held by the
    // listener before it for a moment; a bind that fails is tried again a
    // few times before the service goes on without remote admin.
    for (var attempt = 0; ; attempt++) {
      try {
        _remoteServer = await TomSecretsRemoteAdminServer.start(
          listen: address,
          state: state,
          host: this,
          log: log,
          limits: config.remoteAdminLimits?.call(),
          clock: () => now,
        );
        _remoteListensOn = address;
        log.info('remote_admin_listening', {
          'address': _remoteServer!.address,
        });
        return;
      } on SocketException catch (e) {
        if (attempt >= 4) {
          log.error('remote_admin_listen_failed', e, {'address': address});
          return;
        }
        await Future<void>.delayed(Duration(milliseconds: 100 << attempt));
      } on Object catch (e) {
        log.error('remote_admin_listen_failed', e, {'address': address});
        return;
      }
    }
  }

  /// The listener of remote admin, while one runs.
  TomSecretsRemoteAdminServer? get remoteAdminServer => _remoteServer;

  /// `status.remoteAdmin`: where it listens and the paired devices.
  Map<String, Object?> remoteAdminReport() => {
    'listen': ?_remoteState?.listen,
    'address': ?_remoteServer?.address,
    'devices': _remoteState?.devices.length ?? 0,
  };

  @override
  String get serviceName => config.host;

  @override
  void attachRemote(TomSecretsAdminLink link) {
    _AdminSession.remote(this, link);
  }

  @override
  void remoteAdminEvent(String outcome, {String? device, String? address}) {
    log.info('remote_admin', {
      'outcome': outcome,
      'device': ?device,
      'address': ?address,
    });
    // Audited while unlocked (the audit log's key is the primary's).
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: {'remoteAdmin': device ?? '', 'address': ?address},
        refs: const [],
        outcome: 'remote:$outcome',
      ),
    );
  }

  /// Opens a remote admin pairing window (`remote.pair`): its code, where
  /// the listener is and when it closes. Throws [StateError] while nothing
  /// listens.
  Map<String, Object?> openRemotePairing() {
    final server = _remoteServer;
    if (server == null) throw StateError('remote admin is off');
    final window = server.openWindow();
    remoteAdminEvent('window');
    return {
      'code': window.code.text,
      'address': server.address,
      'expires': window.expires.toUtc().toIso8601String(),
      'identity': tomSecretsIdentityWords(identityKey),
    };
  }

  /// The devices paired for remote admin (`remote.list`).
  List<Map<String, Object?>> get remoteDevices => [
    for (final d
        in _remoteState?.devices ?? const <TomSecretsRemoteAdminDevice>[])
      d.toJson(withKey: false),
  ];

  /// Revokes the remote admin device [device] (`remote.revoke`): it is
  /// forgotten and its sessions end; whether it was paired.
  Future<bool> revokeRemoteDevice(String device) async {
    final state = _remoteState;
    if (state == null || !state.remove(device)) return false;
    await state.save();
    for (final a in [..._admins]) {
      if (a.remoteDevice == device) await a.connection.close();
    }
    remoteAdminEvent('revoked', device: device);
    return true;
  }

  /// **[D]** The data directory's state manifest as this start found or
  /// wrote it (protocol.md 6.31).
  TomSecretsStateManifest? _stateManifest;

  // Whether this start's good-start cleanup ran (once, at the first
  // unlock).
  bool _goodStartConfirmed = false;

  // Whether this start reported its versions to its group's approvers (a
  // member whose entry names other versions, protocol.md 6.32).
  bool _versionsReported = false;

  /// Checks (and, when [migrate], migrates) the state versions of the data
  /// directory; throws [TomSecretsStateVersionException] for a newer state.
  Future<void> _checkStateVersions({required bool migrate}) async {
    final dir = config.bootstrap.dataDirectory;
    if (!migrate) {
      final manifest = await TomSecretsStateManifest.read(dir);
      for (final MapEntry(:key, :value) in config.stateVersions.entries) {
        final found = manifest?.of(key) ?? 0;
        if (found > value) {
          throw TomSecretsStateVersionException(
            key,
            found,
            value,
            service: manifest?.service,
          );
        }
      }
      _stateManifest = manifest;
      return;
    }
    final result = await tomSecretsMigrateState(
      dir,
      service: tomSecretsServiceVersion,
      start: '$startedAt',
      known: config.stateVersions,
      migrations: config.stateMigrations,
      now: now,
    );
    _stateManifest = result.manifest;
    if (result.migrated.isNotEmpty) {
      log.info('state_migrated', {
        'components': result.migrated.join(', '),
        'from': result.manifest.previous?.service ?? '',
        'backups': result.manifest.backups.length,
      });
    }
  }

  /// After the first unlock of a start: the backups of an earlier start's
  /// migration are deleted (its next good start, protocol.md 6.31).
  Future<void> _confirmGoodStart() async {
    if (_goodStartConfirmed) return;
    _goodStartConfirmed = true;
    try {
      if (await tomSecretsConfirmGoodStart(
        config.bootstrap.dataDirectory,
        '$startedAt',
      )) {
        _stateManifest = await TomSecretsStateManifest.read(
          config.bootstrap.dataDirectory,
        );
        log.info('state_backups_removed', const {});
      }
    } on Object catch (e) {
      log.error('state_backups_unremoved', e);
    }
  }

  /// **[D]** The versions this service runs (protocol.md 6.32): `versions
  /// {service, protocol, features[], state {container, hostKeys,
  /// groupKeys}}`, in `status`, in its group record and in its enrollment
  /// request.
  Map<String, Object?> get versionsReport =>
      config.versions ??
      tomSecretsServiceVersions(states: config.stateVersions);

  /// **[D]** The status an enclave answers its parent (`tsm status` on the
  /// parent instance, protocol.md 6.11): [statusReport] without what the
  /// parent, outside the measured boundary, has no need to learn — no vault
  /// or repository name, no key, no link, no store. The served vaults are
  /// counted in `adminRisk`, never named.
  Map<String, Object?> enclaveParentStatusReport() {
    final full = statusReport();
    final risk = (full['adminRisk'] as Map?)?.cast<String, Object?>();
    return {
      for (final k in const [
        'locked',
        'host',
        'lockMode',
        'protocol',
        'service',
        'versions',
        'mode',
        'notReady',
        'securityProfile',
        'sealedState',
        'hardeningWarnings',
        'identity',
      ])
        if (full.containsKey(k)) k: full[k],
      if (full['hostKeys'] case final Map keys)
        'hostKeys': {
          for (final e in keys.entries)
            if (e.key != 'locator') e.key: e.value,
        },
      if (risk != null)
        'adminRisk': {
          'needed': risk['needed'],
          'reason': ?risk['reason'],
          'level': risk['level'],
          'vaultCount': (risk['vaults'] as List? ?? const []).length,
          if (risk['acknowledgement'] case final Map ack)
            'acknowledgement': {
              for (final e in ack.entries)
                if (e.key != 'vaults') e.key: e.value,
            },
        },
    };
  }

  /// The `statusReport` members.
  Map<String, Object?> statusReport() => {
    'locked': isLocked,
    // [D] The realm reported and, from the default realm's service, every
    // realm of the device (protocol.md 6.15).
    'realm': realmName,
    // The device it runs as (its trust's name), which a server setup's
    // admin-breach warning names (protocol.md 6.11).
    'host': _trust?.device ?? config.host,
    if (_realmHost == null) 'realms': realmsReport(),
    // The protocol's letters (DP-14): (a) never relock, (b) on idle, (c) on
    // idle or at the screen lock (part-os-unlock).
    'lockMode': switch (settings.serviceLock.mode) {
      TomSecretsLockMode.never => 'a',
      TomSecretsLockMode.idle => 'b',
      TomSecretsLockMode.osUnlock => 'c',
    },
    'protocol': 1,
    'service': {'version': tomSecretsServiceVersion, 'start': startedAt},
    // Its versions and its state's (protocol.md 6.31, 6.32).
    'versions': versionsReport,
    if (_stateManifest case final manifest?)
      'state': tomSecretsStateStatus(manifest),
    // Server mode (protocol.md 6.11): the key file in place of a primary.
    'mode': serverMode ? 'server' : 'primary',
    // Why it does not serve yet (protocol.md 6.31, 6.32): the rule of
    // `tsm status --ready` and `/ready`.
    'notReady': ?notReadyReason,
    // The security profile (protocol.md 6.12), read while unlocked.
    if (!isLocked) 'securityProfile': _profileReport,
    // This device's audit chain (protocol.md 7.7): how far it goes, is
    // signed and acknowledged by an approver.
    if (_audit case final audit?)
      'audit': {
        'seq': audit.seq,
        'signedSeq': audit.signedSeq,
        'acked': audit.acked,
        'signedAt': ?audit.signedAt?.toIso8601String(),
      },
    if (serverMode)
      'hostKeys': {
        'locator': hostKeysLocator,
        if (!isLocked) ..._hostKeysState,
      },
    // Where its control files are (protocol.md 6.14).
    if (serverMode && !isLocked) 'control': controlStatus,
    // Its sealed state (protocol.md 6.31): where, when, whether allowed.
    if (serverMode && !isLocked) 'sealedState': ?sealedStateStatus,
    // The manager app's own service (protocol.md 6.7): no endpoint.
    if (config.inApp) 'inApp': true,
    // The quick unlock (protocol.md 6.4): never a key or a PIN. The switch
    // is the device settings' (read while unlocked; locked, the slots tell).
    'quickUnlock': quickUnlock.toStatus(pinOn: settings.quickUnlockPin),
    // The identity key the admins pinned (protocol.md 6.1).
    'identity': {
      'fingerprint': tomSecretsIdentityFingerprint(identityKey),
      // Where its secret is kept: `keychain`, `dpapi`, `tpm`, `system`,
      // `file`; how well that protects it (protocol.md 6.11).
      'kept': _identityKey.keptIn,
      'protection': identityProtection.id,
      if (adHocSigned) 'adHocSigned': true,
      // [D] In a Nitro enclave: what it runs, what its key file expects
      // (security.md, Measured key release).
      'enclave': ?enclaveStatus,
      // [D] On a confidential VM: its platform and who released its slot
      // key, when.
      'confidential': ?_confidentialRelease,
      'words': tomSecretsIdentityWords(identityKey),
      'since': _identityKey.created.toIso8601String(),
    },
    'stores': [for (final s in _vaults.status) _storeJson(s)],
    // [C] This device's slot public key (protocol.md 6.6).
    if (_slotPublicKey case final key?) ...{
      'slotKey': key.toBase64(),
      'slotKeyId': key.keyIdHex,
    },
    'expiring': [for (final k in expiring) k.toJson()],
    // [C] The approval links and their state (part-relay).
    if (!isLocked) 'links': _linkStates.report,
    // [D] The split views of tsm server vaults (protocol.md 6.21).
    if (!isLocked && splitViews.isNotEmpty) 'splitViews': splitViews,
    // [D] The subscriptions to tsm server realms and their alerts
    // (protocol.md 6.17).
    if (!isLocked && (_pushes?.report.isNotEmpty ?? false))
      'push': _pushes!.report,
    if (!isLocked && _storeAlerts.isNotEmpty) 'storeAlerts': _storeAlerts,
    // Remote admin (protocol.md 6.9): where it listens, how many devices.
    if (!config.inApp) 'remoteAdmin': remoteAdminReport(),
    // The browser extensions admitted (protocol.md 5.5): a development
    // build says so, and whether it admits the development extension.
    if (config.developmentBuild)
      'browser': {
        'developmentBuild': true,
        'developmentExtension': admitsDevelopmentExtension,
      },
    'admins': _admins.where((a) => a.authenticated).length,
    'hardening': {
      ..._hardening,
      if (_serverHardening case final s?) 'memoryLocked': s.memoryLocked,
    },
    // Server mode (tsm_vuln28): the memory lock, swap, and on a development
    // profile the protections production requires.
    if (serverMode) 'hardeningWarnings': hardeningWarnings,
    // What root or an administrator of this server reads, and whether its
    // operator acknowledged it (protocol.md 6.11).
    if (serverMode && !isLocked) 'adminRisk': adminRiskStatus,
    // The offline cache this start deleted when it applied the in-memory
    // default to settings stored before it (the app tells the user once).
    'offlineCacheRemoved': ?_offlineCacheRemoved?.toIso8601String(),
    // Whether a save GitHub cannot take waits in memory (the offline cache
    // off): the app then lets an offline vault be edited.
    if (!isLocked) 'keepsUnwritten': _vaults.keepUnwrittenSaves,
    // [B] The ssh-agent's endpoint, when it runs (part-os-integration).
    'agent': ?_agent.endpoint,
    // [B] The GitHub App sign-in (part-key-rotation §3).
    'github': {
      'state': _githubApp.state(githubAppClientId).wireName,
      'login': ?_githubApp.describe(null)['login'],
    },
  };

  /// Writes the grants' last use now (the timer, the lock).
  Future<void> _flushLastUsed() async {
    try {
      await _approvals?.flushLastUsed();
    } on Object catch (e) {
      log.error('last_used_failed', e);
    }
  }

  /// Opens the sessions to the paired hosts this device approves for, and
  /// [C] the channels the approvers with a relay link come through.
  void _startLinks() {
    _approverLinks = TomSecretsApproverLinks(
      this,
      _approvals!,
      retry: config.approverLinkRetry,
      keepalive: config.linkKeepalive,
      relayFor: linkRelay,
      states: _linkStates,
    )..start();
    _relayLinkHost = TomSecretsRelayLinkHost(
      trust: _trust!,
      host: config.host,
      onSession: (s, key) => _approvals!.addLinkSession(s, linkKey: key),
      relayFor: linkRelay,
      states: _linkStates,
      log: log,
      retry: config.approverLinkRetry,
    )..start();
  }

  Future<void> _stopLinks() async {
    await _approverLinks?.stop();
    _approverLinks = null;
    await _relayLinkHost?.stop();
    _relayLinkHost = null;
  }

  /// **[D]** The device's audit chain lock (`<data>/audit.lock`), held by
  /// the one service of the device that writes its chain; null when this
  /// service does not.
  RandomAccessFile? _auditChainLock;

  /// Takes the chain lock; whether it is held now.
  Future<bool> _takeAuditChain() async {
    if (_auditChainLock != null) return true;
    final file = File(
      '${config.bootstrap.dataDirectory}${Platform.pathSeparator}audit.lock',
    );
    final RandomAccessFile lock;
    try {
      lock = await file.open(mode: FileMode.append);
    } on FileSystemException catch (e) {
      log.error('audit_chain_lock_failed', e);
      return false;
    }
    try {
      await lock.lock(FileLock.exclusive);
    } on FileSystemException {
      await lock.close();
      return false;
    }
    _auditChainLock = lock;
    return true;
  }

  /// Gives the chain lock up.
  Future<void> _releaseAuditChain() async {
    final lock = _auditChainLock;
    _auditChainLock = null;
    if (lock == null) return;
    try {
      await lock.unlock();
    } on FileSystemException {
      // Closing it below gives it up all the same.
    }
    await lock.close();
  }

  /// Opens the audit log: the device's chain ([device], under the chain
  /// lock), else an in-app service's own records beside a standalone one
  /// (`audit-app`, local only); the records kept meanwhile go in.
  Future<void> _openAudit({required bool device}) async {
    final audit = _audit = TomSecretsAuditLog(
      '${config.bootstrap.dataDirectory}${Platform.pathSeparator}'
      '${device ? 'audit' : 'audit-app'}',
      _trust!.auditKey,
      now: config.clock,
      localOnly: device ? _auditLocalOnly : (_) => true,
      requireAck: () =>
          device && (_trust?.approvers.any((a) => a.device != host) ?? false),
      onEntries: _auditEntriesCame,
      realm: () => realmUid,
    );
    await audit.open();
    for (final r in _auditPending) {
      audit.add(r);
    }
    _auditPending.clear();
  }

  /// **[D]** The device's audit chain follows the service that holds it
  /// (protocol.md 6.7, 7.7): an in-app service hands it to a standalone
  /// service that started (a head signed over what it wrote, the lock given
  /// up, its own records kept apart from then on) and takes it back once
  /// that one ended; a standalone service waiting for it takes it once the
  /// in-app service gave it up.
  Future<void> _followAuditChain() async {
    if (isLocked || _trust == null) return;
    final audit = _audit;
    if (config.inApp) {
      final standalone = await _standaloneRunning();
      if (standalone && _auditChainLock != null && audit != null) {
        await audit.maybeSign(host, () => trust.approverKey(), force: true);
        await audit.close();
        _audit = null;
        _auditTimer?.cancel();
        _auditTimer = null;
        _auditPushTimer?.cancel();
        _auditPushTimer = null;
        await _releaseAuditChain();
        await _openAudit(device: false);
        log.info('audit_chain_handed_over');
      } else if (!standalone &&
          _auditChainLock == null &&
          await _takeAuditChain()) {
        await audit?.close();
        _audit = null;
        await _openAudit(device: true);
        _auditTimer ??= Timer.periodic(
          config.auditTick,
          (_) => unawaited(_auditTick()),
        );
        log.info('audit_chain_taken_over');
      }
      return;
    }
    if (audit == null && await _takeAuditChain()) {
      await _openAudit(device: true);
      _auditTimer ??= Timer.periodic(
        config.auditTick,
        (_) => unawaited(_auditTick()),
      );
      log.info('audit_chain_taken_over');
    }
  }

  /// Whether a standalone service of this user runs: another process holds
  /// the runtime directory's service lock.
  Future<bool> _standaloneRunning() async {
    final file = File(config.runtime.lockFile);
    if (!await file.exists()) return false;
    final RandomAccessFile lock;
    try {
      lock = await file.open(mode: FileMode.append);
    } on FileSystemException {
      return false;
    }
    try {
      await lock.lock(FileLock.exclusive);
      await lock.unlock();
      return false;
    } on FileSystemException {
      return true;
    } finally {
      await lock.close();
    }
  }

  bool _looking = false;

  Future<void> _lookAtOtherService() async {
    if (_looking || isLocked) return;
    _looking = true;
    try {
      await _takeUpDevice();
      await _followStandalone();
      await _followAuditChain();
    } on Object catch (e) {
      log.error('device_take_up_failed', e);
    } finally {
      _looking = false;
    }
  }

  /// Joins the versions this device has seen (the device settings
  /// container's and the ones the vault set saw) and keeps them in both:
  /// from now on every version that rises is written there.
  Future<void> _takeUpVersions() async {
    final device = _device;
    if (device == null) return;
    _vaults.knownVersions.merge(device.knownVersions);
    await device.seeVersions(_vaults.knownVersions.all);
    _vaults.onVersionsSeen = (raised) => unawaited(
      _device?.seeVersions(raised).catchError((Object e) {
        log.error('versions_not_kept', e);
        return false;
      }),
    );
    _vaults.onVersionAccepted = (locator, version) async =>
        _device?.acceptVersion(locator, version);
  }

  /// Takes up the device container's changes another service of this user
  /// wrote (protocol.md 6.7): the trust into the object held, the settings
  /// applied as a `settings.set` applies them.
  Future<void> _takeUpDevice() async {
    final device = _device;
    if (device == null) return;
    final old = device.settings;
    if (!await device.refresh()) return;
    _vaults.knownVersions.merge(device.knownVersions);
    if (jsonEncode(old.toJson()) != jsonEncode(device.settings.toJson())) {
      await _applySettings(old, device.settings);
    }
    log.info('device_taken_up');
  }

  /// An in-app service hands the approval links over to a standalone
  /// service that started, and takes them back when it ended.
  Future<void> _followStandalone() async {
    if (!config.inApp || isLocked || _approvals == null) return;
    final standalone = await _standaloneRunning();
    if (standalone && _approverLinks != null) {
      await _stopLinks();
      log.info('links_handed_over');
    } else if (!standalone && _approverLinks == null) {
      _startLinks();
      log.info('links_taken_over');
    }
  }

  Future<void> _dropApprovals() async {
    _lastUsedTimer?.cancel();
    _lastUsedTimer = null;
    await _flushLastUsed();
    await _stopLinks();
    _approvals?.abandonAll();
    _browserOnce.clear();
    _derived.clear();
    await _approvals?.closeLinks();
    await _linkServer?.close();
    _auditTimer?.cancel();
    _auditTimer = null;
    _auditPushTimer?.cancel();
    _auditPushTimer = null;
    // The lock's own record signed before the log closes.
    try {
      if (_trust != null && _audit?.localOnly == _auditLocalOnly) {
        await _audit?.maybeSign(host, () => trust.approverKey(), force: true);
      }
    } on Object catch (e) {
      log.error('audit_sign_failed', e);
    }
    await _audit?.close();
    await _releaseAuditChain();
    _approvals = null;
    _linkServer = null;
    _audit = null;
    _auditInbox = null;
    _auditAlerted.clear();
    _trust = null;
    _slots.clear();
    _pendingStatement = null;
    _statementDelivered.clear();
    _lastDelivery = null;
  }

  /// The approvals and grants, while unlocked.
  TomSecretsApprovals? get approvals => _approvals;

  /// The sessions to the paired hosts this device approves for, while
  /// unlocked.
  TomSecretsApproverLinks? get approverLinks => _approverLinks;

  /// What waits for an answer: this host's prompts and those of the paired
  /// hosts this device approves for.
  List<Map<String, Object?>> get waitingPrompts => [
    ...?_approvals?.waitingEvents,
    ...?_approverLinks?.waitingEvents,
  ];

  /// The approval link's listener, while unlocked and configured.
  TomSecretsLinkServer? get linkServer => _linkServer;

  /// **[C]** The channels on relay servers the approvers come through,
  /// while unlocked.
  TomSecretsRelayLinkHost? get relayLinkHost => _relayLinkHost;

  /// **[C]** The state of every approval link (`statusReport.links`).
  List<Map<String, Object?>> get linkStates => _linkStates.report;

  /// **[C]** The instance token the keychain keeps for the relay server
  /// [relay] (`tsm:<url>`), or null.
  Future<String?> relayToken(String relay) async {
    final keychain = _osKeychain;
    if (keychain == null) return null;
    try {
      return await keychain.read(tomSecretsRelayTokenHandle(relay));
    } on TomSecretStoreException catch (e) {
      log.error('keychain_failed', e);
      return null;
    }
  }

  /// **[C]** Keeps [token] in the keychain as the instance token of the
  /// relay server [relay] (null or empty: removes it), and opens the links
  /// through it again. Throws [StateError] where no keychain is available,
  /// [FormatException] for no relay server.
  Future<void> setRelayToken(String relay, String? token) async {
    final keychain = _osKeychain;
    if (keychain == null) throw StateError('no keychain on this machine');
    if (!tomSecretsIsLinkRelay(relay)) {
      throw FormatException('not a relay server (tsm:<url>): $relay');
    }
    final handle = tomSecretsRelayTokenHandle(
      TomSecretsRelayId.parse(relay).text,
    );
    if (token == null || token.isEmpty) {
      await keychain.delete(handle);
    } else {
      await keychain.write(handle, token);
    }
    log.info('relay_token_set', {'kept': token != null && token.isNotEmpty});
    // The links through it go again with the token.
    await _relayLinkHost?.stop();
    _relayLinkHost?.start();
    final links = _approverLinks;
    if (links != null) {
      await links.stop();
      links.start();
    }
  }

  /// **[C]** Puts the share [bytes] into the mailbox of each of [members]
  /// (their member ids) on the relay server [relay], with the instance token
  /// the keychain keeps for it (part-relay, a shared vault's mailbox relay):
  /// one name for all, `tomSecretsNewInboxName`, kept 30 days. Answers the
  /// name. Throws `TomSecretsRelayException` when the relay refuses it.
  Future<String> putIntoMailbox(
    String relay,
    List<String> members,
    Uint8List bytes,
  ) async {
    final r = await linkRelay(relay);
    final name = tomSecretsNewInboxName(now: now);
    final expires = now.add(tomSecretsInboxExpiry);
    for (final member in members) {
      await r.put(
        TomSecretsMailboxItem(
          recipient: member,
          itemId: name,
          bytes: bytes,
          expires: expires,
        ),
      );
    }
    log.info('relay_put', {'members': members.length, 'bytes': bytes.length});
    return name;
  }

  /// **[C]** The relay server [relay] for an approval link or a mailbox
  /// put, with the instance token kept for it: one client per relay and
  /// token while the service runs (its HTTP client reused; its requests
  /// paced with every other client of that relay in the process).
  Future<TomSecretsRelay> linkRelay(String relay) async {
    final token = await relayToken(relay);
    final build = config.linkRelayFor;
    if (build != null) return build(relay, token);
    final key = '$relay\u0000${token ?? ''}';
    final kept = _serverRelays[key];
    if (kept != null) return kept;
    // A token changed since: the client with the old one is closed.
    for (final old in [
      ..._serverRelays.keys.where((k) => k.startsWith('$relay\u0000')),
    ]) {
      _serverRelays.remove(old)!.close();
    }
    return _serverRelays[key] = TomSecretsServerRelay(
      TomSecretsRelayId.parse(relay),
      token: token,
    );
  }

  /// The relay server clients [linkRelay] built, by relay and token.
  final Map<String, TomSecretsServerRelay> _serverRelays = {};

  // ── TomSecretsApprovalHost ───────────────────────────────────────────

  @override
  String get host => config.host;

  @override
  TomSecretsTrust get trust => _trust!;

  @override
  DateTime get now => config.clock().toUtc();

  @override
  KdbxFile? get primary => _vaults.primary?.file;

  // ── Servers' key files, as their approver (protocol.md 6.10) ───────────

  @override
  bool isServerHost(String host) {
    if (serverMode || host == config.host) return false;
    final primary = _vaults.primary;
    if (primary == null) return false;
    // A server group's grant host (`group:<g>`, protocol.md 6.28): its
    // grants live in the group key file, so a pre-approval for every member
    // is written there.
    if (tomSecretsGroupOfHost(host) case final group?) {
      return TomSecretsServerGroups(primary.file).of(group) != null;
    }
    final record = TomSecretsDeviceRecords(primary.file).byDevice(host);
    return record != null && record.serverMode && !record.isRevoked;
  }

  /// The key under which this device keeps the version it has seen of
  /// [host]'s key file (with the vaults' versions, protocol.md 6.8).
  static String _hostKeysSeen(String host) =>
      'hosts:${tomSecretsHostKeysPath(host)}';

  /// The key file of the server [host] as this device opens it (one of its
  /// approvers): with its revision, or null when there is none. Taken only
  /// when a device of the primary's records other than [host] signed it,
  /// and not older than the version this device saw. Throws
  /// [TomSecretsHostKeysException] for one it refuses.
  Future<({TomSecretsHostKeys keys, String revision})?> _readHostKeysOf(
    String host,
  ) async {
    final primary = _vaults.primary;
    if (primary == null) {
      throw TomSecretsSaveException('locked', 'unlock the service first');
    }
    // A member of a server group: its key file is the group's.
    if (_groupOfServer(host) case final group?) return _readGroupKeysOf(group);
    final read = await _atControl(
      host,
      (root) =>
          _vaults.readBesidePrimary(tomSecretsHostKeysPath(host), root: root),
    );
    if (read == null) return null;
    // Signed by this device or the user's other devices, never by a server
    // (a server's approver key signs only its own lists and audit heads).
    final trusted = await _keyFileSigners();
    final slot = await trust.slotKey();
    try {
      final keys = await tomSecretsOpenHostKeys(
        read.bytes,
        host: host,
        secret: slot,
        trusted: trusted,
        versionSeen: _device?.knownVersions.of(_hostKeysSeen(host)) ?? 0,
        realm: realmUid,
      );
      await _device?.seeVersions({_hostKeysSeen(host): keys.version});
      _noteMailRelays(host, keys);
      return (keys: keys, revision: read.revision);
    } finally {
      slot.dispose();
    }
  }

  /// The approvers a server's key file lists: those it listed, this
  /// device with its current approver and slot keys.
  Future<List<TomSecretsHostApprover>> _withSelfApprover(
    List<TomSecretsHostApprover> listed,
  ) async {
    final slot = await trust.slotKey();
    final self = TomSecretsHostApprover(
      trust.device,
      approverKey: (await trust.approverKey()).publicKey,
      slotKey: slot.publicKey,
    );
    slot.dispose();
    return [
      for (final a in listed)
        if (a.device != trust.device) a,
      self,
    ];
  }

  /// Changes the key file of the server [host] as one of its approvers
  /// (protocol.md 6.10): [change] runs on the file as it is (an empty one
  /// when there is none yet) and the result is sealed to the server's slot
  /// key (its device record's) and its approvers', signed by this device and
  /// written over the revision read; when another writer moved it meanwhile
  /// it is read and [change] runs again. Answers the content written (or as
  /// it was, when [change] answered it unchanged). Throws
  /// [TomSecretsSaveException]: `not_found` / `not_server` (no server in
  /// server mode), `denied` / `not_approver`, `unavailable` /
  /// `no_slot_key`; and [TomSecretsHostKeysException] for a file it
  /// refuses.
  Future<TomSecretsHostKeys> updateServerKeys(
    String host,
    Future<TomSecretsHostKeys> Function(TomSecretsHostKeys keys) change, {
    bool create = true,
    ({TomSecretsHostKeys keys, String revision})? readBefore,
    TomSecretsHostKeys? seed,
  }) async {
    final primary = _vaults.primary;
    if (primary == null) {
      throw TomSecretsSaveException('locked', 'unlock the service first');
    }
    // A member of a server group, or the group itself: the group's file.
    if (_groupOfServer(host) case final group?) {
      return updateGroupKeys(group, change, create: create);
    }
    final record = TomSecretsDeviceRecords(primary.file).byDevice(host);
    if (record == null || !record.serverMode || record.isRevoked) {
      throw TomSecretsSaveException(
        'not_found',
        '$host is no server in server mode',
        reason: 'not_server',
      );
    }
    if (trust.host(host) == null) {
      throw TomSecretsSaveException(
        'denied',
        'this device does not approve for $host',
        reason: 'not_approver',
      );
    }
    final slotText = record.outerKey;
    if (slotText == null) {
      throw TomSecretsSaveException(
        'unavailable',
        '$host has no device key in its record',
        reason: 'no_slot_key',
      );
    }
    final serverSlot = TomSecretsSlotPublicKey.fromBase64(slotText);
    for (var attempt = 0; ; attempt++) {
      // [readBefore]: the file as read before this device's approver key
      // changed (keys.rotate), which it could not open under the new key.
      final held = attempt == 0 && readBefore != null
          ? readBefore
          : await _readHostKeysOf(host);
      // Without [create] a server that has no key file yet keeps none.
      if (held == null && !create) return TomSecretsHostKeys(host: host);
      final base = held?.keys ?? seed ?? TomSecretsHostKeys(host: host);
      final changed = _withServerSection(await change(base), record);
      if (held != null && identical(changed, base)) return base;
      // [D] Listed by its slot key in the tsm: vaults it serves, which it
      // then holds no realm key of (protocol.md 6.11, 6.17).
      final listed = await _listServersBySlot(
        changed,
        {host: serverSlot},
        {host},
      );
      final next = listed.withApprovers(
        await _withSelfApprover(listed.approvers),
      );
      final sealed = await tomSecretsSealHostKeys(
        next,
        writer: trust.device,
        signer: await trust.approverKey(),
        serverSlot: serverSlot,
        written: now,
        realm: realmUid,
      );
      try {
        await _atControl(
          host,
          (root) => _serial(
            () => _vaults.writeBesidePrimaryOver(
              tomSecretsHostKeysPath(host),
              sealed.file,
              baseRevision: held?.revision,
              root: root,
            ),
          ),
        );
      } on TomSecretsSaveException catch (e) {
        if (e.reason != 'stale_base' || attempt >= 3) rethrow;
        continue;
      }
      await _device?.seeVersions({_hostKeysSeen(host): sealed.keys.version});
      await _unlistLeftVaults(held?.keys, sealed.keys, {host});
      _noteMailRelays(host, sealed.keys);
      log.info('host_keys_written', {
        'host': host,
        'version': sealed.keys.version,
      });
      return sealed.keys;
    }
  }

  @override
  Future<void> changeServerGrants(
    String host,
    Future<void> Function(TomSecretsGrantStore grants) change,
  ) => updateServerKeys(host, (keys) async {
    final store = TomSecretsHostKeysGrants(keys);
    await change(store);
    return store.changed ? store.keys : keys;
  });

  @override
  Future<TomSecretsGrantStore?> readServerGrants(String host) async {
    final held = await _readHostKeysOf(host);
    return held == null ? null : TomSecretsHostKeysGrants(held.keys);
  }

  /// The lasting [decision] of an approval code [code] shown on the server
  /// [host] (`approval.issue`), written into its key file: the request it
  /// published with that code (protocol.md 7.5) answered as the watch
  /// answers it, its grants and an approval record. Whether it was written;
  /// a request not published (or no longer) is not, and the token alone
  /// answers it once.
  Future<bool> _writeIssuedDecision(
    String host,
    String code,
    String decision, {
    Object? secret,
    Object? pin,
  }) async {
    final approvals = _approvals;
    if (approvals == null) return false;
    try {
      final list = await watchApprovals(host);
      final wanted = tomSecretsNormalizeCode(code);
      final request = list?.requests
          .where(
            (r) => tomSecretsNormalizeCode('${r['approvalCode']}') == wanted,
          )
          .firstOrNull;
      if (request == null) {
        log.info('issued_not_written', {'host': host, 'reason': 'unpublished'});
        return false;
      }
      await approvals.answerPublished(
        host,
        request,
        TomSecretsApprovalAnswer(
          decision: decision,
          secret: secret is String ? secret : 'ref',
          approver: trust.device,
          pin: pin,
        ),
      );
      return true;
    } on Object catch (e) {
      log.info('issued_not_written', {
        'host': host,
        'error': e.runtimeType.toString(),
      });
      return false;
    }
  }

  /// `host.keys.get` (protocol.md 6.10): what the server [host]'s key file
  /// holds, without a secret: its version, writer, vaults (by name and
  /// locator), approvers and how many signed objects; and the vaults of the
  /// primary's list it may be given.
  Future<Map<String, Object?>> hostKeysReport(String host) async {
    final primary = _vaults.primary;
    if (primary == null) {
      throw TomSecretsSaveException('locked', 'unlock the service first');
    }
    if (!isServerHost(host)) {
      throw TomSecretsSaveException(
        'not_found',
        '$host is no server in server mode',
        reason: 'not_server',
      );
    }
    final held = await _readHostKeysOf(host);
    final keys = held?.keys;
    return {
      'host': host,
      'exists': keys != null,
      if (keys != null) ...{
        'version': keys.version,
        'writer': ?keys.writer,
        'written': ?keys.written?.toIso8601String(),
        'vaults': [
          for (final v in keys.vaults)
            if (!v.removed) {'name': v.name, 'locator': v.keys!.locator},
        ],
        'approvers': [for (final a in keys.approvers) a.device],
        'grants': keys.grants.length,
      },
      // Where its control files are (protocol.md 6.14).
      'server': {
        'control': _controlOf(host),
        'layout': ?TomSecretsDeviceRecords(
          primary.file,
        ).byDevice(host)?.effectiveLayout?.wireName,
        'readOnly': keys?.server?.readOnly ?? false,
        // Its own token's reach, never the token (protocol.md 6.14).
        'token': ?keys?.server?.token?.reach(),
        // The relays it sends through, never their tokens.
        'relays': [
          for (final r
              in keys?.server?.relays ?? const <TomSecretsServerRelayGrant>[])
            r.relay,
        ],
        'movedFrom': ?TomSecretsDeviceRecords(
          primary.file,
        ).byDevice(host)?.controlMovedFrom,
      },
      'available': [
        for (final k in TomSecretsPrimaryVaults(primary.file).list())
          {'name': k.name, 'locator': k.locator},
      ],
    };
  }

  /// `host.keys.set` (protocol.md 6.10): the server [host] serves the
  /// vaults [names] of the primary's list from now on: each written into
  /// its key file with its keys as the primary lists them, the ones no
  /// longer named removed, the shared configuration with them. Answers the
  /// key file's new version. Throws [TomSecretsSaveException] (`not_found`
  /// with reason `vault` for a name the primary does not list).
  Future<int> setHostKeys(
    String host,
    List<String>? names, {
    bool? readOnly,
    List<String>? relays,
  }) async {
    final primary = _vaults.primary;
    if (primary == null) {
      throw TomSecretsSaveException('locked', 'unlock the service first');
    }
    final listed = {
      for (final k in TomSecretsPrimaryVaults(primary.file).list()) k.name: k,
    };
    // The relays a read-only server sends through, with the instance token
    // this device keeps for each (protocol.md 6.14).
    final grants = <TomSecretsServerRelayGrant>[];
    for (final relay in relays ?? const <String>[]) {
      if (!tomSecretsIsLinkRelay(relay) || !relay.startsWith('tsm:')) {
        throw TomSecretsSaveException(
          'malformed',
          '$relay is no relay server (tsm:<url>)',
          reason: 'relay',
        );
      }
      final token = await relayToken(relay);
      if (token == null) {
        throw TomSecretsSaveException(
          'not_found',
          'this device keeps no instance token for $relay',
          reason: 'relay_token',
        );
      }
      grants.add((relay: relay, token: token));
    }
    if (names == null) {
      final written = await updateServerKeys(host, (keys) async {
        final had = _serverSectionOf(keys);
        final next = had.copyWith(
          readOnly: readOnly,
          relays: relays == null ? null : grants,
        );
        if (next.readOnly == had.readOnly &&
            _sameRelays(next.relays, had.relays) &&
            keys.server != null) {
          return keys;
        }
        return keys.withServer(next);
      });
      log.info('host_keys_set', {
        'host': host,
        'readOnly': written.server?.readOnly,
        'relays': written.server?.relays.length,
      });
      return written.version;
    }
    for (final name in names) {
      if (!listed.containsKey(name)) {
        throw TomSecretsSaveException(
          'not_found',
          'the primary lists no vault $name',
          reason: 'vault',
        );
      }
    }
    await _checkServerProfile(host, names);
    final configYaml = TomSecretsMetadata.read(primary.file).configYaml;
    final written = await updateServerKeys(host, (keys) async {
      var next = keys;
      for (final v in keys.vaults) {
        if (!v.removed && !names.contains(v.name)) {
          next = next.withoutVault(v.name);
        }
      }
      for (final name in names) {
        final now = next.vault(name)?.keys;
        final want = _servedFor(next, listed[name]!);
        if (now == null || !_sameServedKeys(now, want)) {
          next = next.withVault(want);
        }
      }
      if (next.configYaml != configYaml) next = next.withConfig(configYaml);
      if (readOnly != null || relays != null) {
        final had = _serverSectionOf(next);
        next = next.withServer(
          had.copyWith(
            readOnly: readOnly,
            relays: relays == null ? null : grants,
          ),
        );
      }
      return next;
    });
    await _recordServerKeys(host, written);
    log.info('host_keys_set', {'host': host, 'vaults': names.length});
    return written.version;
  }

  /// [keys]'s server section, or the one a file without it starts from: a
  /// key file written for the first time is read-only (a server paired or
  /// made from now on, protocol.md 6.14); one written before the section
  /// existed stays writable.
  static TomSecretsHostKeysServer _serverSectionOf(TomSecretsHostKeys keys) =>
      keys.server ?? TomSecretsHostKeysServer(readOnly: keys.version == 0);

  static bool _sameRelays(
    List<TomSecretsServerRelayGrant> a,
    List<TomSecretsServerRelayGrant> b,
  ) =>
      a.length == b.length &&
      [for (var i = 0; i < a.length; i++) a[i] == b[i]].every((x) => x);

  /// `host.serverMode` (protocol.md 6.11): the paired device [host], paired
  /// before server mode and holding the primary, becomes a server in server
  /// mode. Its record says so, and that it held the primary's keys until
  /// now (`heldPrimary`: the primary's keys are to be rotated); its grants,
  /// revocations and approval records move from the primary's
  /// `tsm.grants/<host>` into its key file, which is written with the
  /// vaults [names]. The server then switches itself (`server.switch`).
  /// Answers the key file's locator and version. Throws
  /// [TomSecretsSaveException]: `not_found` / `device` (no such device,
  /// revoked), `conflict` / `server_mode` (a server already), `unavailable`
  /// / `no_slot_key`, `denied` / `not_approver`, and as `host.keys.set`.
  Future<({String locator, int version})> makeServer(
    String host,
    List<String> names, {
    String? control,
    TomSecretsServerLayout? layout,
    bool readOnly = true,
  }) async {
    final primary = _vaults.primary;
    if (primary == null) {
      throw TomSecretsSaveException('locked', 'unlock the service first');
    }
    final records = TomSecretsDeviceRecords(primary.file);
    final record = records.byDevice(host);
    if (record == null || record.isRevoked || host == config.host) {
      throw TomSecretsSaveException(
        'not_found',
        'no paired device $host',
        reason: 'device',
      );
    }
    if (record.serverMode) {
      throw TomSecretsSaveException(
        'conflict',
        '$host runs in server mode already',
        reason: 'server_mode',
      );
    }
    if (record.outerKey == null) {
      throw TomSecretsSaveException(
        'unavailable',
        '$host has no device key in its record: set it first',
        reason: 'no_slot_key',
      );
    }
    if (trust.host(host) == null) {
      throw TomSecretsSaveException(
        'denied',
        'this device does not approve for $host',
        reason: 'not_approver',
      );
    }
    final listed = {
      for (final k in TomSecretsPrimaryVaults(primary.file).list()) k.name,
    };
    for (final name in names) {
      if (!listed.contains(name)) {
        throw TomSecretsSaveException(
          'not_found',
          'the primary lists no vault $name',
          reason: 'vault',
        );
      }
    }
    if (control != null && _inPrimaryRepository(control)) {
      throw TomSecretsSaveException(
        'malformed',
        'a control location is never in the primary vault\'s repository',
        reason: 'control',
      );
    }
    records.put(
      record.copy(
        serverMode: true,
        heldPrimary: now,
        // Its control files where its owner chose (protocol.md 6.14).
        control: control,
        layout:
            layout ??
            (control == null ? TomSecretsServerLayout.besidePrimary : null),
      ),
    );
    await savePrimary();
    final TomSecretsHostKeys written;
    try {
      // What it was granted on the primary goes with it, signatures and all.
      final grants = TomSecretsGrantsGroup(primary.file);
      await updateServerKeys(host, (keys) async {
        final store = TomSecretsHostKeysGrants(keys);
        for (final kind in TomSecretsSignedKind.values) {
          for (final o in grants.read(host, kind)) {
            store.write(host, kind, o);
          }
        }
        return store.changed ? store.keys : keys;
      });
      // Read-only unless said otherwise (protocol.md 6.14).
      await setHostKeys(host, names, readOnly: readOnly);
      written = (await _readHostKeysOf(host))!.keys;
    } on Object {
      // Nothing written for it: it stays a device on the primary.
      final now = TomSecretsDeviceRecords(primary.file).byDevice(host);
      if (now != null) {
        TomSecretsDeviceRecords(
          primary.file,
        ).put(now.copy(serverMode: false, heldPrimary: null));
        await savePrimary();
      }
      rethrow;
    }
    final grants = TomSecretsGrantsGroup(primary.file);
    var removed = false;
    for (final kind in TomSecretsSignedKind.values) {
      for (final o in grants.read(host, kind)) {
        removed = grants.remove(host, kind, o) || removed;
      }
    }
    if (removed) await savePrimary();
    await _approvals?.reload();
    // Its slot stays only in the per-device vaults it serves now: every
    // other one is written again without it.
    await _fitServerSlots();
    log.info('server_made', {'host': host, 'vaults': names.length});
    return (locator: _keyFileLocatorOf(host), version: written.version);
  }

  /// The control location of the server [host] (protocol.md 6.14): its
  /// device record's, else the primary's folder (L0).
  String _controlOf(String host) {
    final primary = _vaults.primary;
    final control = primary == null
        ? null
        : TomSecretsDeviceRecords(primary.file).byDevice(host)?.control;
    return control ?? tomSecretsFolderOf(_primaryLocator);
  }

  /// Whether the control location [control] is in the primary vault's
  /// repository (`github:`) or its folder (`file:`), which a server's
  /// control files leave (protocol.md 6.14).
  bool _inPrimaryRepository(String control) {
    final primary = TomSecretsVaultLocator.parse(_primaryLocator);
    if (primary is TomSecretsGitHubLocator) {
      return tomSecretsControlRepository(control) == primary.repositorySlug;
    }
    return control == tomSecretsFolderOf(_primaryLocator);
  }

  /// The locator of the server [host]'s key file in its control location.
  String _keyFileLocatorOf(String host) {
    final primary = _vaults.primary;
    final control = primary == null
        ? null
        : TomSecretsDeviceRecords(primary.file).byDevice(host)?.control;
    return control == null
        ? _besidePrimaryLocator(tomSecretsHostKeysPath(host))
        : tomSecretsControlKeyFileLocator(control, host);
  }

  /// The locator the server [host]'s control files are resolved against,
  /// or null beside the primary (L0, and every file in server mode).
  String? _controlRootOf(String host) {
    final primary = _vaults.primary;
    final control = primary == null
        ? null
        : TomSecretsDeviceRecords(primary.file).byDevice(host)?.control;
    return control == null
        ? null
        : tomSecretsServerRootLocator(
            tomSecretsControlKeyFileLocator(control, host),
          );
  }

  /// [keys] with the server section [record] says (its control location
  /// and layout, protocol.md 6.14): [keys] itself when it says so already.
  static TomSecretsHostKeys _withServerSection(
    TomSecretsHostKeys keys,
    TomSecretsDeviceRecord record,
  ) {
    final had = keys.server;
    final layout = record.effectiveLayout;
    if (had != null && had.layout == layout && had.control == record.control) {
      return keys;
    }
    return keys.withServer(
      (had ?? _serverSectionOf(keys)).copyWith(
        layout: layout,
        control: record.control,
      ),
    );
  }

  /// `host.control.move` (protocol.md 6.14): the server [host]'s control
  /// files move to [control] laid out as [layout]. The key file is written
  /// at the new place first (its version one above the pointer's), the
  /// record names the new place and the old key file, and the old key file
  /// becomes the pointer `moved`, which the server follows at its next
  /// fetch. The old files are deleted once the server reports the new
  /// place ([serverReportedControl]). Answers the new key file's version.
  /// Throws [TomSecretsSaveException]: as [updateServerKeys]; `not_found`
  /// / `host_keys` (no key file to move), `malformed` / `control`,
  /// `unavailable` / `control` (either place cannot be reached).
  Future<int> moveControl(
    String host,
    String control,
    TomSecretsServerLayout layout,
  ) async {
    final primary = _vaults.primary;
    if (primary == null) {
      throw TomSecretsSaveException('locked', 'unlock the service first');
    }
    final String target;
    try {
      target = tomSecretsCheckControlLocation(control);
      tomSecretsControlKeyFileLocator(target, host);
    } on Object catch (e) {
      throw TomSecretsSaveException(
        'malformed',
        'no control location: $e',
        reason: 'control',
      );
    }
    if (layout == TomSecretsServerLayout.besidePrimary ||
        _inPrimaryRepository(target)) {
      throw TomSecretsSaveException(
        'malformed',
        'a control location is never in the primary vault\'s repository',
        reason: 'control',
      );
    }
    final records = TomSecretsDeviceRecords(primary.file);
    final record = records.byDevice(host);
    if (record == null || !record.serverMode || record.isRevoked) {
      throw TomSecretsSaveException(
        'not_found',
        '$host is no server in server mode',
        reason: 'not_server',
      );
    }
    if (record.control == target && record.layout == layout) {
      final held = await _readHostKeysOf(host);
      return held?.keys.version ?? 0;
    }
    if (record.control == target) {
      // The same place, another layout: only the record and the section.
      records.put(record.copy(layout: layout));
      await savePrimary();
      final written = await updateServerKeys(host, (k) async => k);
      return written.version;
    }
    final oldLocator = _keyFileLocatorOf(host);
    final oldRoot = _controlRootOf(host);
    final held = await _readHostKeysOf(host);
    if (held == null) {
      throw TomSecretsSaveException(
        'not_found',
        '$host has no key file to move',
        reason: 'host_keys',
      );
    }
    final newLocator = tomSecretsControlKeyFileLocator(target, host);
    records.put(
      record.copy(
        control: target,
        layout: layout,
        // A move begun before and not finished keeps its first old place.
        controlMovedFrom: record.controlMovedFrom ?? oldLocator,
      ),
    );
    await savePrimary();
    // 1. The key file at the new place, one version above the pointer.
    final written = await updateServerKeys(
      host,
      (k) async => k,
      seed: held.keys.withoutPointer().atVersion(held.keys.version + 1),
    );
    // 2. The pointer at the old place.
    final slotText = records.byDevice(host)!.outerKey!;
    final pointer = await tomSecretsSealHostKeys(
      held.keys.pointerTo(newLocator),
      writer: trust.device,
      signer: await trust.approverKey(),
      serverSlot: TomSecretsSlotPublicKey.fromBase64(slotText),
      written: now,
      realm: realmUid,
    );
    try {
      await _serial(
        () => _vaults.writeBesidePrimary(
          tomSecretsHostKeysPath(host),
          pointer.file,
          root: oldRoot,
        ),
      );
    } on TomSecretsSaveException catch (e) {
      throw TomSecretsSaveException(
        'unavailable',
        'the key file is written at $newLocator, the pointer at the old '
            'place not: ${e.message}',
        reason: 'control',
      );
    }
    log.info('control_moved', {
      'host': host,
      'layout': layout.wireName,
      'version': written.version,
    });
    return written.version;
  }

  /// The server [host] reported over its approval link that it reads its
  /// control files at [location] (`hostState.control`, protocol.md 6.14):
  /// when that is the place its record names and a move left files at the
  /// old place, they are deleted (the key file's pointer and the waiting
  /// requests; the audit batches there once taken) and the record no
  /// longer names the old place.
  @override
  Future<void> serverReportedControl(String host, String location) async {
    final primary = _vaults.primary;
    if (primary == null || serverMode) return;
    final records = TomSecretsDeviceRecords(primary.file);
    final record = records.byDevice(host);
    // A group member: its group's move (protocol.md 6.28).
    if (record?.group != null) {
      return memberFollowedGroupControl(host, location);
    }
    final from = record?.controlMovedFrom;
    if (record == null || from == null || record.control != location) return;
    final oldRoot = tomSecretsServerRootLocator(from);
    try {
      // What its audit left there is taken (and deleted) first.
      await _auditCollectAt(host, oldRoot);
      final left = await _vaults.listBesidePrimary(
        tomSecretsAuditFolder(host),
        root: oldRoot,
      );
      await _serial(() async {
        await _vaults.writeBesidePrimary(
          tomSecretsHostKeysPath(host),
          null,
          root: oldRoot,
        );
        await _vaults.writeBesidePrimary(
          tomSecretsWaitingPath(host),
          null,
          root: oldRoot,
        );
      });
      if (left.isNotEmpty) return;
    } on TomSecretsSaveException catch (e) {
      log.info('control_old_place_unreachable', {'host': host, 'kind': e.kind});
      return;
    }
    records.put(record.copy(controlMovedFrom: null));
    await savePrimary();
    log.info('control_move_finished', {'host': host});
  }

  /// Runs [io] on the server [host]'s control location; a control location
  /// of its own that cannot be reached or refuses the token is
  /// `unavailable`, reason `control` (protocol.md 6.14).
  Future<T> _atControl<T>(
    String host,
    Future<T> Function(String? root) io,
  ) async {
    final root = _controlRootOf(host);
    // A file: control location whose folder is not there (a disk not
    // mounted) cannot be read: nothing is created in its place.
    if (root != null && root.startsWith('file:')) {
      final folder = tomSecretsControlOfKeyFile(
        tomSecretsControlKeyFileLocator(_controlOf(host), host),
      ).substring('file:'.length);
      if (!Directory(folder).existsSync()) {
        throw TomSecretsSaveException(
          'unavailable',
          'the control location of $host (${_controlOf(host)}) is not there',
          reason: 'control',
        );
      }
    }
    try {
      return await io(root);
    } on TomSecretsSaveException catch (e) {
      if (root == null || (e.kind != 'offline' && e.kind != 'token_expired')) {
        rethrow;
      }
      throw TomSecretsSaveException(
        'unavailable',
        'the control location of $host (${_controlOf(host)}) cannot be '
            'read: ${e.message}',
        reason: 'control',
      );
    } on FileSystemException catch (e) {
      // A file: control location on a disk not there.
      if (root == null) rethrow;
      throw TomSecretsSaveException(
        'unavailable',
        'the control location of $host (${_controlOf(host)}) cannot be '
            'read: ${e.message}',
        reason: 'control',
      );
    }
  }

  /// The locator of [path] beside the primary vault.
  String _besidePrimaryLocator(String path) =>
      '${_primaryLocator.substring(0, _primaryLocator.lastIndexOf('/') + 1)}'
      '$path';

  /// `server.switch` (protocol.md 6.11), on a server paired before server
  /// mode once an approver made it a server (`host.serverMode`): the device
  /// settings container is put under the key derived from the identity key,
  /// `bootstrap.yaml` names the key file in place of the primary, and every
  /// key of the primary this machine kept is forgotten (its key file and
  /// repository key in the keychain, the container's old key, the slot
  /// key's keychain copy). The service then locks completely; started
  /// again it unlocks in server mode without a password. Answers the key
  /// file's locator. Throws [TomSecretsServerModeException]: `primary_mode`
  /// (locked, or in server mode already), `not_server` (no approver made it
  /// a server), `bootstrap` (no bootstrap file), `host_keys` (its key file
  /// missing or refused), `identity_store` (the identity key in a plain
  /// file: on Linux the system install first).
  Future<String> switchToServerMode() async {
    final primary = _vaults.primary;
    final device = _device;
    if (serverMode || primary == null || device == null) {
      throw const TomSecretsServerModeException(
        'primary_mode',
        'unlock the service on the primary first',
      );
    }
    final record = TomSecretsDeviceRecords(primary.file).byDevice(config.host);
    if (record == null || !record.serverMode || record.isRevoked) {
      throw TomSecretsServerModeException(
        'not_server',
        '${config.host} is no server yet: make it one on a desktop first '
            '(Pairing, Make it a server)',
      );
    }
    final bootstrap = File(
      '${config.bootstrap.dataDirectory}${Platform.pathSeparator}bootstrap.yaml',
    );
    if (!bootstrap.existsSync()) {
      throw const TomSecretsServerModeException(
        'bootstrap',
        'this service was started without bootstrap.yaml',
      );
    }
    final locator = _besidePrimaryLocator(tomSecretsHostKeysPath(config.host));
    final nextBootstrap = tomSecretsBootstrapInServerMode(
      await bootstrap.readAsString(),
      locator,
    );
    _checkIdentityStore();
    final containerKey = _serverContainerKey();
    // Its key file must be there and open for it before anything changes.
    final read = await _vaults.readBesidePrimary(
      tomSecretsHostKeysPath(config.host),
    );
    if (read == null) {
      throw const TomSecretsServerModeException(
        'host_keys',
        'its key file is not written yet: make it a server on a desktop',
      );
    }
    final slot = await trust.slotKey();
    try {
      await tomSecretsOpenHostKeys(
        read.bytes,
        host: config.host,
        secret: slot,
        trusted: [for (final a in trust.approvers) a.approverKey],
        realm: realmUid,
      );
    } on TomSecretsHostKeysException catch (e) {
      throw TomSecretsServerModeException(
        'host_keys',
        'its key file is refused (${e.reason}): ${e.message}',
      );
    } finally {
      slot.dispose();
    }
    // The slot key and trust material stay in the container, written there.
    await device.writeTrust(trust);
    await device.rekey(containerKey);
    final temp = File('${bootstrap.path}.tmp');
    await temp.writeAsString(nextBootstrap, flush: true);
    await temp.rename(bootstrap.path);
    await _forgetPrimaryKeys();
    log.info('server_mode_switched', {});
    await lock(reason: 'completely');
    return locator;
  }

  /// Forgets every key of the primary this machine kept (the switch to
  /// server mode): the device settings container's old key (the keychain
  /// item, the key file beside it, the primary's entry for this host), the
  /// primary's key file and repository key (and their next keys) and the
  /// slot key's copy in the keychain. A keychain that fails is logged.
  Future<void> _forgetPrimaryKeys() async {
    final keychain = config.keychain;
    if (keychain != null) {
      final vault = TomSecretsVaultLocator.parse(_primaryLocator);
      for (final handle in [
        _deviceKeys.keychainHandle,
        tomSecretsSlotKeyHandle(config.host),
        vault.keyFileHandle,
        '${vault.keyFileHandle}.next',
        vault.repositoryKeyHandle,
        '${vault.repositoryKeyHandle}.next',
      ]) {
        try {
          await keychain.delete(handle);
        } on Object catch (e) {
          log.error('keychain_failed', e);
        }
      }
    }
    final keyFile = File(_deviceKeys.keyFilePath);
    if (keyFile.existsSync()) {
      final length = keyFile.lengthSync();
      await keyFile.writeAsBytes(List.filled(length, 0), flush: true);
      await keyFile.delete();
    }
    final primary = _vaults.primary;
    if (primary == null) return;
    if (_removeDeviceKeyEntry(primary.file)) await savePrimary();
  }

  /// Removes the primary's entry holding this host's device settings key
  /// (`@host:<host>/.tom-secrets/device`) and its group when empty; whether
  /// there was one.
  bool _removeDeviceKeyEntry(KdbxFile primary) {
    final path = _deviceKeys.vaultPath;
    KdbxGroup? group = primary.body.rootGroup;
    final groups = <KdbxGroup>[];
    for (final name in path.take(2)) {
      group = group?.groups.where((g) => g.name.get() == name).firstOrNull;
      if (group == null) return false;
      groups.add(group);
    }
    final entry = group!.entries.where((e) => e.label == path.last).firstOrNull;
    if (entry == null) return false;
    primary.deletePermanently(entry);
    for (final g in groups.reversed) {
      if (g.entries.isEmpty && g.groups.isEmpty) {
        primary.deleteGroupPermanently(g);
      }
    }
    return true;
  }

  /// Records in the primary what the server [host] holds now that [written]
  /// is its key file: its vaults' key ids in its device record (what a
  /// revocation offers to rotate), the vaults it serves (which per-device
  /// vaults give it a slot, protocol.md 6.6), and its part in the running
  /// rotations (`tomSecretsTakeServerKeys`); the primary written when that
  /// changed. Then the per-device vaults are fitted to the servers' slots
  /// ([_fitServerSlots]).
  Future<void> _recordServerKeys(
    String host,
    TomSecretsHostKeys written,
  ) async {
    final primary = _vaults.primary;
    if (primary == null) return;
    var changed = tomSecretsTakeServerKeys(
      primary.file,
      server: host,
      served: written.served,
      now: now,
    );
    final records = TomSecretsDeviceRecords(primary.file);
    final record = records.byDevice(host);
    final served = <String>{
      for (final k in written.served)
        TomSecretsVaultLocator.parse(k.locator).vaultIdentity,
    }.toList()..sort();
    if (record != null &&
        (record.servedVaults.length != served.length ||
            !record.servedVaults.every(served.contains))) {
      records.put(record.copy(servedVaults: served));
      changed = true;
    }
    if (changed) await savePrimary();
    await _fitServerSlots();
  }

  /// **[C]** Writes again every per-device vault this device holds whose
  /// slots for the servers in server mode are not what their records say
  /// (protocol.md 6.6): a server's slot only in the vaults it serves. A
  /// vault given to a server gets its slot, one taken off it (or written
  /// before the server was scoped) loses it. Read from the files' headers;
  /// nothing is written when every file fits.
  Future<List<String>> _fitServerSlots() async {
    final primary = _vaults.primary;
    if (primary == null) return const [];
    await _syncSlotDevices();
    final servers = <String, Set<String>>{}; // slot key id → vaults served
    for (final r in TomSecretsDeviceRecords(primary.file).list()) {
      final key = r.outerKey;
      if (!r.serverMode || r.isRevoked || key == null) continue;
      try {
        servers[TomSecretsSlotPublicKey.fromBase64(key).keyIdHex] = {
          ...r.servedVaults,
        };
      } on Object {
        continue;
      }
    }
    if (servers.isEmpty) return const [];
    final names = <String>[];
    for (final name in [
      ?_vaults.primaryName,
      for (final s in _vaults.status)
        if (s.name != _vaults.primaryName) s.name,
    ]) {
      final locator = _vaults.locatorOf(name);
      final held = _vaults.heldStored(name);
      if (locator == null || held == null) continue;
      final List<String> slots;
      try {
        if (tomSecretsOuterFormatOf(held) != tomSecretsOuterVersionDevices) {
          continue;
        }
        slots = tomSecretsOuterKeyIds(held);
      } on TomSecretsOuterException {
        continue; // A plain `.kdbx` has no slots.
      }
      final vault = TomSecretsVaultLocator.parse(locator).vaultIdentity;
      final fits = servers.entries.every(
        (s) => slots.contains(s.key) == s.value.contains(vault),
      );
      if (!fits) names.add(name);
    }
    if (names.isEmpty) return const [];
    final rewritten = await _vaults.rewrite(
      names,
      failed: (_, e) => log.error('slot_rewrite_failed', e),
    );
    log.info('server_slots_fitted', {'stores': rewritten.length});
    return rewritten;
  }

  /// The primary's vault list and shared configuration as last written into
  /// the servers' key files (a SHA-256 over them), or null.
  String? _serverKeysSynced;
  bool _syncingServerKeys = false;

  /// Keeps the key files of the servers this device approves for current
  /// (protocol.md 6.10): each vault a server's key file lists is written
  /// again with the keys the primary lists for it now (a rotation by hand
  /// or guided, a renewed token kept in the primary, a shared vault
  /// re-keyed, a moved vault), a vault the primary no longer lists is taken
  /// off, the shared configuration follows; then what each server holds is
  /// recorded ([_recordServerKeys]). Nothing happens while the primary's list
  /// is as last synced, unless [force]. A server without a key file is left
  /// alone; one whose file cannot be written is logged and tried again at
  /// the next call.
  Future<void> syncServerKeyFiles({bool force = false}) async {
    final primary = _vaults.primary;
    if (primary == null || serverMode || _syncingServerKeys) return;
    final listed = TomSecretsPrimaryVaults(primary.file).list();
    final configYaml = TomSecretsMetadata.read(primary.file).configYaml;
    final fingerprint = crypto.sha256
        .convert(
          utf8.encode(
            jsonEncode([
              configYaml,
              for (final k in listed) _servedKeysJson(k),
            ]),
          ),
        )
        .toString();
    if (!force && fingerprint == _serverKeysSynced) return;
    final servers = [
      for (final r in TomSecretsDeviceRecords(primary.file).list())
        if (r.serverMode &&
            !r.isRevoked &&
            r.group == null &&
            trust.host(r.device) != null)
          r.device,
    ];
    final byName = {for (final k in listed) k.name: k};
    _syncingServerKeys = true;
    var allWritten = true;
    try {
      // The server groups' key files (protocol.md 6.28), as a server's.
      allWritten = await _syncGroupKeyFiles(byName, configYaml);
      for (final host in servers) {
        try {
          final written = await updateServerKeys(host, (keys) async {
            var next = keys;
            for (final v in keys.vaults) {
              if (v.removed) continue;
              final listedKeys = byName[v.name];
              if (listedKeys == null) {
                next = next.withoutVault(v.name);
                continue;
              }
              final want = _servedFor(next, listedKeys);
              if (!_sameServedKeys(v.keys!, want)) {
                next = next.withVault(want);
              }
            }
            if (next.configYaml != configYaml) {
              next = next.withConfig(configYaml);
            }
            return next;
          }, create: false);
          if (written.version > 0) await _recordServerKeys(host, written);
          // [D] A tsm: vault whose device list could not be written keeps
          // its realm key: tried again at the next sync (protocol.md 6.10).
          if (_servedTsm(written).values.any((k) => k.realmKey != null)) {
            allWritten = false;
          }
        } on Object catch (e) {
          allWritten = false;
          log.error('server_keys_sync_failed', e);
        }
      }
    } finally {
      _syncingServerKeys = false;
    }
    if (allWritten) _serverKeysSynced = fingerprint;
    if (servers.isNotEmpty) {
      log.info('server_keys_synced', {
        'servers': servers.length,
        'complete': allWritten,
      });
    }
  }

  /// The fields of a vault's keys a server's key file carries, for the
  /// fingerprint of [syncServerKeyFiles].
  static Map<String, Object?> _servedKeysJson(TomSecretsVaultKeys k) => {
    'name': k.name,
    'locator': k.locator,
    'password': k.password,
    'keyFile': k.keyFile == null ? null : base64.encode(k.keyFile!),
    'outerKey': k.outerKey,
    'previousOuterKey': k.previousOuterKey,
    'githubToken': k.githubToken,
    'githubTokenExpires': k.githubTokenExpires?.toIso8601String(),
    'expires': k.expires?.toIso8601String(),
    'nextPassword': k.nextPassword,
    'nextKeyFile': k.nextKeyFile == null ? null : base64.encode(k.nextKeyFile!),
    'nextOuterKey': k.nextOuterKey,
  };

  /// The repositories (`owner/name`) a server's own token must reach: the
  /// GitHub repositories of the vaults [keys] serves and of its control
  /// location [control] (protocol.md 6.14).
  static List<String> _serverTokenRepositories(
    TomSecretsHostKeys keys,
    String? control,
  ) => {
    for (final v in keys.served)
      if (TomSecretsVaultLocator.parse(v.locator) case TomSecretsGitHubLocator(
        :final repositorySlug,
      ))
        repositorySlug,
    if (control != null) ?tomSecretsControlRepository(control),
  }.toList()..sort();

  /// `host.token.set` (protocol.md 6.14): checks the server [host]'s own
  /// fine-grained [token] against the repositories its layout gives it,
  /// then writes it into its key file (`server.token`, its vault entries
  /// then carrying no token of the primary's list). With [check] nothing is
  /// written and [host] need not be a server yet: [repositories] and
  /// [readOnly] say what it must reach and whether it may write (a server
  /// being paired). Answers `{version?, repositories, readOnly, expires?,
  /// beyond?}`. Throws [TomSecretsServerTokenException] for a token the
  /// checks refuse, [TomSecretsTokenCheckException] for one GitHub refuses
  /// or a GitHub not reached, [TomSecretsSaveException] as
  /// [updateServerKeys] does and `malformed` / `control` for a server whose
  /// control files are still beside the primary.
  Future<Map<String, Object?>> setServerToken(
    String host,
    String token, {
    bool allowWrite = false,
    bool check = false,
    List<String>? repositories,
    bool? readOnly,
  }) async {
    final primary = _vaults.primary;
    if (primary == null) {
      throw TomSecretsSaveException('locked', 'unlock the service first');
    }
    final List<String> expected;
    final bool readOnlyServer;
    if (check && repositories != null) {
      expected = [...repositories]..sort();
      readOnlyServer = readOnly ?? true;
    } else {
      final record = TomSecretsDeviceRecords(primary.file).byDevice(host);
      if (record == null || !record.serverMode || record.isRevoked) {
        throw TomSecretsSaveException(
          'not_found',
          '$host is no server in server mode',
          reason: 'not_server',
        );
      }
      if (record.control == null) {
        throw TomSecretsSaveException(
          'malformed',
          '$host keeps its control files beside the primary vault: move '
              'them first, a token of its own never reaches the primary',
          reason: 'control',
        );
      }
      final held = await _readHostKeysOf(host);
      final keys = held?.keys ?? TomSecretsHostKeys(host: host);
      expected = _serverTokenRepositories(keys, record.control);
      readOnlyServer = readOnly ?? _serverSectionOf(keys).readOnly;
    }
    final checked = await _checkOwnToken(
      token,
      expected: expected,
      readOnlyServer: readOnlyServer,
      allowWrite: allowWrite,
    );
    final answer = checked.answer;
    if (check) return answer;
    final written = await updateServerKeys(host, (keys) async {
      var next = keys.withServer(
        _serverSectionOf(keys).copyWith(token: checked.token),
      );
      // The primary's tokens leave its vault entries.
      for (final v in next.vaults) {
        final k = v.keys;
        if (k != null && k.githubToken != null) {
          next = next.withVault(_servedFor(next, k));
        }
      }
      return next;
    });
    log.info('server_token_set', {
      'host': host,
      'repositories': checked.token.repositories.length,
      'readOnly': checked.token.readOnly,
    });
    return {'version': written.version, ...answer};
  }

  /// Checks a server's or a group member's own [token] (protocol.md 6.14,
  /// 6.28): it reaches every one of [expected], never the primary's
  /// repository, and writes only when the server may ([readOnlyServer],
  /// [allowWrite]). Answers the token with its reach and the answer's
  /// fields. Throws [TomSecretsServerTokenException] and
  /// [TomSecretsTokenCheckException].
  Future<({TomSecretsServerToken token, Map<String, Object?> answer})>
  _checkOwnToken(
    String token, {
    required List<String> expected,
    required bool readOnlyServer,
    required bool allowWrite,
  }) async {
    final own = TomSecretsVaultLocator.parse(_primaryLocator);
    final primaryRepository = own is TomSecretsGitHubLocator
        ? own.repositorySlug
        : null;
    final reach = await tomSecretsCheckServerToken(
      token: token,
      repositories: expected,
      primary: primaryRepository,
      baseUrl: config.githubBaseUrl,
      client: config.githubClient,
    );
    if (reach.missing.isNotEmpty) {
      throw TomSecretsServerTokenException(
        'token_missing_repository',
        'the token does not reach ${reach.missing.join(', ')}: grant it '
            'these repositories',
        repositories: reach.missing,
      );
    }
    if (reach.reachesPrimary) {
      throw TomSecretsServerTokenException(
        'token_reaches_primary',
        'the token reaches the primary vault\'s repository '
            '$primaryRepository: a server\'s token never may; choose "Only '
            'select repositories" without it',
        repositories: [?primaryRepository],
      );
    }
    if (readOnlyServer && reach.writes && !allowWrite) {
      throw const TomSecretsServerTokenException(
        'token_writes',
        'the token can write, and the server is read-only: give it '
            'Contents: Read-only, or take it anyway',
      );
    }
    if (!readOnlyServer && !reach.writes) {
      throw const TomSecretsServerTokenException(
        'token_cannot_write',
        'the server writes its waiting requests and audit, and the token '
            'cannot write: give it Contents: Read and write',
      );
    }
    final answer = <String, Object?>{
      'repositories': reach.reached,
      'readOnly': !reach.writes,
      'expires': ?reach.expires?.toUtc().toIso8601String(),
      if (reach.beyond.isNotEmpty) 'beyond': reach.beyond,
    };
    return (
      token: TomSecretsServerToken(
        token: token,
        expires: reach.expires,
        readOnly: !reach.writes,
        writes: reach.writes && readOnlyServer,
        repositories: reach.reached,
      ),
      answer: answer,
    );
  }

  /// **[D]** [devices] (a `tsm:` vault's device list) with the servers
  /// [slots] listed by their slot keys (role `server`, access `read`,
  /// protocol.md 6.17) and every other `server` entry of the devices
  /// [owned] (those a key file answers for) taken off.
  static List<Map<String, Object?>> _withServerSlots(
    List<Map<String, Object?>> devices,
    Map<String, TomSecretsSlotPublicKey> slots,
    Set<String> owned,
  ) => [
    for (final d in devices)
      if (!(d['role'] == 'server' && owned.contains(d['device']))) d,
    for (final MapEntry(:key, :value) in slots.entries)
      {
        'device': key,
        'role': 'server',
        'access': 'read',
        'slotKey': value.toBase64(),
        'slotKeyId': value.keyIdHex,
      },
  ];

  /// [keys] without the realm key: a server reads the `tsm:` vault with its
  /// slot key (protocol.md 6.11).
  static TomSecretsVaultKeys _withoutRealmKey(TomSecretsVaultKeys keys) =>
      TomSecretsVaultKeys(
        name: keys.name,
        locator: keys.locator,
        password: keys.password,
        keyFile: keys.keyFile,
        outerKey: keys.outerKey,
        githubToken: keys.githubToken,
        githubTokenExpires: keys.githubTokenExpires,
        expires: keys.expires,
        nextPassword: keys.nextPassword,
        nextKeyFile: keys.nextKeyFile,
        nextOuterKey: keys.nextOuterKey,
        previousOuterKey: keys.previousOuterKey,
        serverIdentity: keys.serverIdentity,
        mirror: keys.mirror,
      );

  /// The `tsm:` vaults [file] serves, by name.
  static Map<String, TomSecretsVaultKeys> _servedTsm(
    TomSecretsHostKeys file,
  ) => {
    for (final v in file.vaults)
      if (!v.removed &&
          v.keys != null &&
          TomSecretsVaultLocator.parse(v.keys!.locator) is TomSecretsTsmLocator)
        v.name: v.keys!,
  };

  /// **[D]** Before a key file is written (protocol.md 6.10, 6.11): the
  /// servers [slots] it is for (a server, or a group's active members) are
  /// listed by their slot keys in the device list of every `tsm:` vault
  /// [next] serves, as a client admin, and every vault so listed is written
  /// without its realm key; [owned] are the devices the file answers for,
  /// whose other `server` entries go. A vault whose list cannot be written
  /// keeps its realm key this time (logged), so the server still reads it.
  Future<TomSecretsHostKeys> _listServersBySlot(
    TomSecretsHostKeys next,
    Map<String, TomSecretsSlotPublicKey> slots,
    Set<String> owned,
  ) async {
    final tsm = _tsm;
    if (tsm == null) return next;
    var out = next;
    for (final MapEntry(key: name, value: keys) in _servedTsm(next).entries) {
      try {
        await tsm.changeDeviceList(
          keys.locator,
          (devices) => _withServerSlots(devices, slots, owned),
        );
      } on Object catch (e) {
        log.info('server_slot_listing_failed', {
          'vault': name,
          'reason': '$e'.split('\n').first,
        });
        // The next sync of the servers' key files runs again, whatever
        // changed, and lists the server then.
        _serverKeysSynced = null;
        continue;
      }
      if (keys.realmKey != null || keys.realmDevice != null) {
        out = out.withVault(_withoutRealmKey(keys));
      }
    }
    return out;
  }

  /// **[D]** After a key file was written: the `tsm:` vaults [before]
  /// served and [written] serves no more take the `server` entries of
  /// [owned] off their device lists, so those servers' sessions end at
  /// their next request (protocol.md 6.17).
  Future<void> _unlistLeftVaults(
    TomSecretsHostKeys? before,
    TomSecretsHostKeys written,
    Set<String> owned,
  ) async {
    if (before == null) return;
    final kept = _servedTsm(written).keys.toSet();
    for (final MapEntry(key: name, value: keys) in _servedTsm(before).entries) {
      if (kept.contains(name)) continue;
      await _unlistServersFrom(keys.locator, owned);
    }
  }

  /// **[D]** Takes the `server` entries of [owned] off the device list of
  /// the `tsm:` vault [locator]; a failure is logged.
  Future<void> _unlistServersFrom(String locator, Set<String> owned) async {
    final tsm = _tsm;
    if (tsm == null) return;
    try {
      await tsm.changeDeviceList(
        locator,
        (devices) => _withServerSlots(devices, const {}, owned),
      );
    } on Object catch (e) {
      log.info('server_slot_unlisting_failed', {
        'vault': locator,
        'reason': '$e'.split('\n').first,
      });
    }
  }

  /// **[D]** Takes [device]'s `server` entries off the device list of every
  /// `tsm:` vault of the primary's list (a revoked or compromised server,
  /// protocol.md 6.17). Answers the vaults looked at.
  Future<int> _unlistServerEverywhere(String device) async {
    final primary = _vaults.primary;
    if (primary == null || _tsm == null) return 0;
    var n = 0;
    for (final k in TomSecretsPrimaryVaults(primary.file).list()) {
      if (TomSecretsVaultLocator.parse(k.locator) is! TomSecretsTsmLocator) {
        continue;
      }
      await _unlistServersFrom(k.locator, {device});
      n++;
    }
    return n;
  }

  /// [keys] as the key file [file] serves them: without the GitHub token
  /// of the primary's list when the server has a token of its own, or
  /// every active member of a group has one (protocol.md 6.14, 6.28: an
  /// approver's token, which reaches the primary, is never given to a
  /// server).
  static TomSecretsVaultKeys _servedFor(
    TomSecretsHostKeys file,
    TomSecretsVaultKeys keys,
  ) {
    final members = file.activeMembers;
    final ownTokens =
        file.server?.token != null ||
        (members.isNotEmpty && members.every((m) => m.token != null));
    if (!ownTokens || keys.githubToken == null) return keys;
    return TomSecretsVaultKeys(
      name: keys.name,
      locator: keys.locator,
      password: keys.password,
      keyFile: keys.keyFile,
      outerKey: keys.outerKey,
      expires: keys.expires,
      nextPassword: keys.nextPassword,
      nextKeyFile: keys.nextKeyFile,
      nextOuterKey: keys.nextOuterKey,
      previousOuterKey: keys.previousOuterKey,
      serverIdentity: keys.serverIdentity,
      realmDevice: keys.realmDevice,
      realmKey: keys.realmKey,
    );
  }

  static bool _sameServedKeys(TomSecretsVaultKeys a, TomSecretsVaultKeys b) {
    bool sameBytes(Uint8List? x, Uint8List? y) =>
        x == null || y == null ? x == y : base64.encode(x) == base64.encode(y);
    return a.locator == b.locator &&
        a.password == b.password &&
        a.outerKey == b.outerKey &&
        a.previousOuterKey == b.previousOuterKey &&
        a.githubToken == b.githubToken &&
        a.githubTokenExpires == b.githubTokenExpires &&
        a.expires == b.expires &&
        a.nextPassword == b.nextPassword &&
        a.nextOuterKey == b.nextOuterKey &&
        a.serverIdentity == b.serverIdentity &&
        // [D] A server's entry of a tsm: vault holds no realm key once it is
        // listed by its slot key (protocol.md 6.11); one that still holds
        // it is written again, so the server gets listed instead.
        a.realmDevice == null &&
        a.realmKey == null &&
        sameBytes(a.keyFile, b.keyFile) &&
        sameBytes(a.nextKeyFile, b.nextKeyFile);
  }

  @override
  TomSecretsGrantReader? get grantReader {
    if (isLocked) return null;
    if (serverMode) {
      final read = tomSecretsHostKeysGrantReader(_hostKeys?.grants ?? const []);
      final group = memberGroup;
      if (group == null) return read;
      // A member reads its own objects and its group's.
      return (host, kind) => [
        ...read(host, kind),
        if (host == config.host) ...read(tomSecretsGroupHost(group), kind),
      ];
    }
    final primary = _vaults.primary;
    return primary == null ? null : TomSecretsGrantsGroup(primary.file).read;
  }

  /// Runs [write] and sends `store_state` for every store whose state or
  /// source it changed (a write that found the remote unreachable).
  Future<T> _tellingStates<T>(Future<T> Function() write) async {
    final before = {for (final s in _vaults.status) s.name: s};
    try {
      return await write();
    } finally {
      for (final s in _vaults.status) {
        final was = before[s.name];
        if (was != null &&
            (was.state != s.state ||
                was.wireSource != s.wireSource ||
                was.rewrittenHead != s.rewrittenHead ||
                was.notPushed != s.notPushed ||
                was.reason != s.reason)) {
          _emitState(s);
        }
      }
    }
  }

  /// What [hostState] answered when it was last sent to the approvers.
  String? _hostStateSent;

  /// Sends [hostState] to the approvers connected when it differs from what
  /// was sent last (a store's or the key file's state changed).
  void _hostStateChanged() {
    final approvals = _approvals;
    if (approvals == null) return;
    final now = jsonEncode(hostState);
    if (now == _hostStateSent) return;
    _hostStateSent = now;
    approvals.sendHostState();
  }

  @override
  Map<String, Object?> get hostState => {
    if (serverMode) 'hostKeys': {..._hostKeysState},
    if (serverMode) 'control': controlStatus,
    'stores': [for (final s in _vaults.status) s.toJson()],
  };

  /// A store's status as `status` answers it: for a `github:` store this
  /// device reaches through a tsm server (an adopted repository, protocol.md
  /// 6.20), `via: "server"`, and `parallelAccess` while the realm still
  /// lets devices write its repository directly.
  Map<String, Object?> _storeJson(TomSecretsStoreStatus status) {
    final json = status.toJson();
    final locator = status.locator;
    if (locator == null) return json;
    final routed = _routeLocator(locator);
    final tsmLocator =
        routed ??
        (TomSecretsVaultLocator.parse(locator) is TomSecretsTsmLocator
            ? locator
            : null);
    // A store saved through the server holds the routed locator itself.
    if (routed != null || _isRoutedTsm(locator)) json['via'] = 'server';
    if (tsmLocator != null && (_tsm?.parallelAccessAt(tsmLocator) ?? false)) {
      json['parallelAccess'] = true;
    }
    // [D] Its mirror on GitHub (protocol.md 6.17).
    if (tsmLocator != null) {
      if (_tsm?.mirrorReport()[tsmLocator] case final mirror?) {
        json['mirror'] = mirror;
      }
    }
    return json;
  }

  void _emitState(TomSecretsStoreStatus status) {
    _emitStateEvent(status);
    _hostStateChanged();
  }

  void _emitStateEvent(TomSecretsStoreStatus status) => _emit({
    'op': 'store_state',
    'store': status.name,
    'state': status.state.wireName,
    'source': status.wireSource,
    'backend': status.backend,
    'fetchedAt': ?status.fetchedAt?.toUtc().toIso8601String(),
    'notPushed': status.notPushed,
    if (status.rewrittenHead != null)
      'rewritten': {'head': status.rewrittenHead},
    if (status.keyChanged) 'keyChanged': true,
    'reason': ?status.reason,
    if (status.rollback case final r?)
      'rollback': {'known': r.known, 'found': r.found},
  });

  /// Answers the rewritten branch of [store] (`history.resolve`, protocol.md
  /// 6.3), tells the subscribers (`store_state`, `store_changed`) and logs
  /// it.
  Future<TomSecretsSaveResult> resolveRewritten(
    String store, {
    required bool takeRemote,
  }) async {
    // A rolled-back store (protocol.md 6.8): `remote` takes the older file,
    // `merge` writes this device's copy back over it.
    final rolledBack = _vaults.status.any(
      (s) => s.name == store && s.state == TomSecretsStoreState.rolledBack,
    );
    final result = await _serial(
      () => _tellingStates(
        () => rolledBack
            ? _vaults.resolveRollback(store, keepLocal: !takeRemote)
            : _vaults.resolveRewritten(store, takeRemote: takeRemote),
      ),
    );
    log.info(rolledBack ? 'rollback_resolved' : 'history_resolved', {
      'store': store,
      'take': takeRemote ? 'remote' : 'merge',
      'conflicts': result.conflicts,
    });
    _emit({'op': 'store_changed', 'store': store, 'revision': result.revision});
    if (store == _vaults.primaryName) await _approvals?.reload();
    return result;
  }

  /// Whether [repository] (`owner/name`) holds the primary vault this
  /// device's bootstrap names (not in server mode).
  bool isPrimaryRepository(String repository) =>
      primaryRepository == repository;

  /// The repository (`owner/name`) of the primary vault this device's
  /// bootstrap names, or null (a `file:` primary, server mode).
  String? get primaryRepository {
    final named = config.bootstrap.primary;
    if (named == null) return null;
    final at = TomSecretsVaultLocator.parse(named);
    return at is TomSecretsGitHubLocator ? at.repositorySlug : null;
  }

  /// `token.set` while locked (protocol.md 6.3): the token of the primary's
  /// own repository, checked as [setGitHubToken] checks it and kept in the
  /// device keychain with its expiry, where the next unlock takes it; no
  /// store is fetched (the unlock does that). Throws as [setGitHubToken].
  Future<({String where, DateTime? expiresAt})> setPrimaryTokenWhileLocked(
    String repository,
    String token,
  ) async {
    final at =
        TomSecretsVaultLocator.parse(config.bootstrap.primary!)
            as TomSecretsGitHubLocator;
    final keychain = _osKeychain;
    if (keychain == null) {
      throw UnsupportedError(
        'no keychain on this device to keep the token of the primary\'s '
        'repository in',
      );
    }
    final expiresAt = await tomSecretsCheckGitHubToken(
      owner: at.owner,
      repository: at.repository,
      token: token,
      baseUrl: config.githubBaseUrl,
      client: config.githubClient,
    );
    await keychain.write(at.tokenHandle, token);
    if (expiresAt == null) {
      await keychain.delete(at.tokenExpiryHandle);
    } else {
      await keychain.write(
        at.tokenExpiryHandle,
        expiresAt.toUtc().toIso8601String(),
      );
    }
    log.info('token_set', {
      'repository': repository,
      'where': 'keychain',
      'locked': true,
    });
    return (where: 'keychain', expiresAt: expiresAt);
  }

  /// Replaces the GitHub token of [repository] (`owner/name`, the
  /// repository of the primary or of a vault the primary lists) with
  /// [token] (`token.set`, part-key-rotation §3): first checks it with
  /// [tomSecretsCheckGitHubToken] (it sees the repository and can write
  /// there; the expiry GitHub reports), then writes it where the old one
  /// lives — the device keychain's `tsm.github-token.<owner>:<repository>`
  /// with its expiry (`tsm.github-token-expiry.…`), else the entries of the
  /// primary's vault list that keep a token for that repository (never for
  /// the primary's own repository) — and fetches every store again. A
  /// repository with no token yet takes the keychain, else the vault list.
  /// Throws [StateError] for a repository no vault is in,
  /// [TomSecretsTokenCheckException] for a refused token, and
  /// [UnsupportedError] when there is nowhere to keep it (no keychain, the
  /// primary's own repository).
  Future<({String where, DateTime? expiresAt})> setGitHubToken(
    String repository,
    String token, {
    bool control = false,
  }) async {
    final primary = _vaults.primary;
    if (primary == null) throw StateError('locked');
    final listed = TomSecretsPrimaryVaults(primary.file).list();
    TomSecretsGitHubLocator? vault;
    for (final locator in [
      primary.locator,
      for (final k in listed) k.locator,
    ]) {
      final parsed = TomSecretsVaultLocator.parse(locator);
      if (parsed is TomSecretsGitHubLocator &&
          parsed.repositorySlug == repository) {
        vault = parsed;
        break;
      }
    }
    // A control repository that holds no vault (protocol.md 6.14): named
    // by a server's record, or by [control] before a server is moved there.
    final controlOnly =
        vault == null &&
        (control ||
            TomSecretsDeviceRecords(primary.file).list().any(
              (r) =>
                  r.control != null &&
                  tomSecretsControlRepository(r.control!) == repository,
            ));
    if (controlOnly) {
      final [owner, name] = repository.split('/');
      vault = TomSecretsGitHubLocator(
        owner: owner,
        repository: name,
        path: tomSecretsHostKeysFolder,
      );
    }
    if (vault == null) throw StateError(repository);
    final expiresAt = await tomSecretsCheckGitHubToken(
      owner: vault.owner,
      repository: vault.repository,
      token: token,
      baseUrl: config.githubBaseUrl,
      client: config.githubClient,
    );
    final own = TomSecretsVaultLocator.parse(primary.locator);
    final ownRepository =
        own is TomSecretsGitHubLocator && own.repositorySlug == repository;
    bool inRepository(TomSecretsVaultKeys k) {
      final at = TomSecretsVaultLocator.parse(k.locator);
      return at is TomSecretsGitHubLocator && at.repositorySlug == repository;
    }

    final holders = [
      if (!ownRepository)
        for (final k in listed)
          if (inRepository(k) && k.githubToken != null) k,
    ];
    final keychain = _osKeychain;
    var inKeychain = false;
    if (keychain != null) {
      try {
        final old = await keychain.read(vault.tokenHandle);
        inKeychain = old != null && old.isNotEmpty;
      } on TomSecretStoreException catch (e) {
        log.error('keychain_failed', e);
      }
    }
    final String where;
    if (controlOnly && !inKeychain) {
      // Kept in the primary, so every approver writes the key files there.
      TomSecretsControlRepositories(
        primary.file,
      ).put(repository, token, expires: expiresAt);
      await savePrimary();
      where = 'primary';
    } else if (keychain != null && (inKeychain || holders.isEmpty)) {
      await keychain.write(vault.tokenHandle, token);
      if (expiresAt == null) {
        await keychain.delete(vault.tokenExpiryHandle);
      } else {
        await keychain.write(
          vault.tokenExpiryHandle,
          expiresAt.toUtc().toIso8601String(),
        );
      }
      where = 'keychain';
    } else if (!ownRepository) {
      final list = TomSecretsPrimaryVaults(primary.file);
      final targets = holders.isEmpty ? listed.where(inRepository) : holders;
      for (final k in targets) {
        list.put(
          TomSecretsVaultKeys(
            name: k.name,
            locator: k.locator,
            password: k.password,
            keyFile: k.keyFile,
            outerKey: k.outerKey,
            githubToken: token,
            githubTokenExpires: expiresAt,
            expires: k.expires,
            // A guided rotation's keys stay (part-key-rotation).
            nextPassword: k.nextPassword,
            nextKeyFile: k.nextKeyFile,
            nextOuterKey: k.nextOuterKey,
            previousOuterKey: k.previousOuterKey,
            serverIdentity: k.serverIdentity,
            realmDevice: k.realmDevice,
            realmKey: k.realmKey,
          ),
        );
      }
      await savePrimary();
      where = 'primary';
    } else {
      throw UnsupportedError(
        'no keychain on this device to keep the token of the primary\'s '
        'repository in',
      );
    }
    log.info('token_set', {'repository': repository, 'where': where});
    // A device not signed in with the App reaches GitHub with this pasted
    // token: its record says so (part-sharing).
    if (!await _githubApp.signedIn) {
      await _recordGitHubAuth(TomSecretsGitHubAuth.token, expires: expiresAt);
    }
    await refresh(force: true);
    // A token kept in the primary's list goes into the servers' key files
    // that list a vault of the repository.
    await syncServerKeyFiles();
    return (where: where, expiresAt: expiresAt);
  }

  /// Rotates this device's key pairs by hand (`keys.rotate`,
  /// part-key-rotation §4): with [approver] a new approver pair, every grant
  /// and revocation this device signed signed again with it, and the
  /// key-change statement written into the group of every host it approves
  /// for (the primary saved); with [link] a new approval-link pair, the
  /// previous one kept for the hosts the new one has not reached and the
  /// approvers that connect here, for the migration period (14 days). Then
  /// both go to every recorded host with a link address at once
  /// ([deliverToHosts]). An approver device puts both into one rotation.
  Future<TomSecretsPairsRotated> rotateKeyPairs({
    bool approver = true,
    bool link = true,
  }) async {
    final trust = _trust;
    final approvals = _approvals;
    if (trust == null || approvals == null) throw StateError('locked');
    if (!approver && !link) {
      throw ArgumentError('nothing to rotate');
    }
    Map<String, Object?>? statement;
    var resigned = 0;
    // The key files of the servers this device approves for, read while
    // its old approver key still opens what it signed (protocol.md 6.10).
    final serverFiles =
        <String, ({TomSecretsHostKeys keys, String revision})>{};
    if (approver) {
      for (final h in trust.hosts) {
        if (!isServerHost(h.host)) continue;
        try {
          final held = await _readHostKeysOf(h.host);
          if (held != null) serverFiles[h.host] = held;
        } on Object catch (e) {
          log.error('server_keys_unread', e);
        }
      }
    }
    if (approver) {
      statement = await trust.rotateApproverKey(now: now, realm: realmUid);
      resigned = await approvals.resignAfterRotation(statement);
      _pendingStatement = statement;
      resigned += await _resignServerFiles(serverFiles, statement);
    }
    if (link) trust.rotateLinkKey(now: now);
    await writeTrust();
    if (approver) await savePrimary();
    log.info('pairs_rotated', {
      'approver': approver,
      'link': link,
      'resigned': resigned,
    });
    final delivery = await deliverToHosts(force: true);
    _remindKeys();
    return TomSecretsPairsRotated(
      approverKeyId: approver ? (await trust.approverKey()).keyId : null,
      resigned: resigned,
      delivered: delivery.delivered,
      pending: delivery.pending,
    );
  }

  /// After this device rotated its approver key: in each server's key file
  /// read before ([files]) every grant and revocation this device signed
  /// signed again with the new key, and the key-change [statement] written,
  /// the file sealed and signed with the new key; the server takes the
  /// statement from it before it trusts the new key (protocol.md 6.11).
  /// Answers how many objects were signed again.
  Future<int> _resignServerFiles(
    Map<String, ({TomSecretsHostKeys keys, String revision})> files,
    Map<String, Object?> statement,
  ) async {
    final key = await trust.approverKey();
    final device = trust.device;
    var count = 0;
    for (final MapEntry(key: host, value: held) in files.entries) {
      try {
        var here = 0;
        await updateServerKeys(host, (keys) async {
          here = 0;
          final store = TomSecretsHostKeysGrants(keys);
          for (final kind in [
            TomSecretsSignedKind.grant,
            TomSecretsSignedKind.revocation,
          ]) {
            for (final object in store.read(host, kind)) {
              if (object['approver'] != device) continue;
              store.write(
                host,
                kind,
                await key.signObject(
                  kind.label,
                  {...object}..remove('signatures'),
                  realm: realmUid,
                ),
              );
              here++;
            }
          }
          store.write(host, TomSecretsSignedKind.keyChange, statement);
          return store.keys;
        }, readBefore: held);
        count += here;
      } on Object catch (e) {
        log.error('server_keys_resign_failed', e);
      }
    }
    return count;
  }

  /// The key-change statement of this device's last approver rotation,
  /// sent to the hosts the link reaches; a host not reached finds it in the
  /// vault. Kept until the lock.
  Map<String, Object?>? _pendingStatement;

  /// The hosts the statement reached over the link since the rotation.
  final Set<String> _statementDelivered = {};

  DateTime? _lastDelivery;

  /// Sends this device's new link key (and the key-change statement of a
  /// rotation in this unlock) to every recorded host with a link address
  /// that has not received it, over a link session under the key that host
  /// knows; a host that answers `ok` is marked delivered. Without [force],
  /// at most every 15 minutes (the refresh calls it). Drops the previous
  /// link key once the migration period is over.
  Future<({List<String> delivered, List<String> pending})> deliverToHosts({
    bool force = false,
  }) async {
    final trust = _trust;
    if (trust == null) return (delivered: <String>[], pending: <String>[]);
    if (trust.expirePreviousLinkKey(now)) await writeTrust();
    final statement = _pendingStatement;
    final due = [
      for (final h in trust.hosts)
        if (!h.linkKeyDelivered ||
            (statement != null && !_statementDelivered.contains(h.host)))
          h,
    ];
    if (due.isEmpty) return (delivered: <String>[], pending: <String>[]);
    final last = _lastDelivery;
    if (!force &&
        last != null &&
        now.difference(last) < const Duration(minutes: 15)) {
      return (delivered: <String>[], pending: [for (final h in due) h.host]);
    }
    _lastDelivery = now;
    final link = (await trust.linkKey()).publicKey;
    final delivered = <String>[];
    final pending = <String>[];
    var changed = false;
    for (final host in due) {
      final address = host.address;
      if (address == null) {
        pending.add(host.host);
        continue;
      }
      final sendStatement =
          statement != null && !_statementDelivered.contains(host.host);
      try {
        await tomSecretsDeliverOverLink(
          address: address,
          me: await trust.linkKeyFor(host.host, now: now),
          hostKey: host.linkKey,
          device: trust.device,
          // The host rotated its own link key: it is recorded at once.
          onHostLinkKey: (key) async {
            host
              ..linkKey = key
              ..linkKeySince = now;
            changed = true;
            log.info('host_link_key_taken', {'host': host.host});
          },
          messages: [
            if (sendStatement) {'op': 'keychange', 'statement': statement},
            if (!host.linkKeyDelivered)
              {
                'op': 'linkKey',
                'device': trust.device,
                'x25519': base64.encode(link.x25519),
                'mlKem768': base64.encode(link.mlKem768),
              },
          ],
          realm: realmUid,
        );
        if (sendStatement) _statementDelivered.add(host.host);
        if (!host.linkKeyDelivered) {
          trust.markLinkKeyDelivered(host.host);
          changed = true;
        }
        delivered.add(host.host);
      } on TomSecretsLinkDeliveryException catch (e) {
        log.info('link_delivery_failed', {'host': host.host, 'kind': e.kind});
        pending.add(host.host);
      }
    }
    if (changed) await writeTrust();
    log.info('link_delivery', {
      'delivered': delivered.length,
      'pending': pending.length,
    });
    return (delivered: delivered, pending: pending);
  }

  /// Moves [store] to [location] (`vault.move`, protocol.md 6.4): its outer
  /// encryption added or removed ([TomSecretsVaultSet.move]). For the
  /// primary, the bootstrap file's `primary:` takes the new locator (the
  /// next start opens it there), and the device keychain the keys under the
  /// new locator's handles: its key file (`tsm.key-file.<id>` of the new
  /// path; the old handle removed) and, for a `.tsmx` primary, its
  /// repository key. Answers the new revision; tells the subscribers.
  Future<String> moveVault(
    String store,
    String location,
    Uint8List stored, {
    String? baseRevision,
    required TomSecretsHeldKeys newKeys,
  }) async {
    final isPrimary = store == _vaults.primaryName;
    final from = _vaults.statusOf(store)?.locator;
    final revision = await _serial(
      () => _tellingStates(
        () => _vaults.move(
          store,
          location,
          stored,
          baseRevision: baseRevision,
          newKeys: newKeys,
        ),
      ),
    );
    log.info('vault_moved', {
      'store': store,
      'outer': location.endsWith(tomSecretsOuterSuffix),
    });
    if (isPrimary) {
      _primaryLocator = location;
      await _rewriteBootstrap(location);
      if (from != null) await _keepMovedPrimaryKeys(from, location, newKeys);
      await _approvals?.reload();
    }
    _emit({'op': 'store_changed', 'store': store, 'revision': revision});
    return revision;
  }

  /// **[C]** The recipients file of the shared vault [store], or of the
  /// vault at [location] not listed yet (`vault.recipients`, part-sharing:
  /// joining it), read with [githubToken] for that repository when given
  /// (held for this read only). Null when the vault has none.
  Future<({String location, Uint8List bytes, String revision})?> recipients({
    String? store,
    String? location,
    String? githubToken,
    Uint8List? serverIdentity,
  }) async {
    final at = location ?? (store == null ? null : _vaults.locatorOf(store));
    if (at == null) {
      throw TomSecretsSaveException('not_found', 'no store $store');
    }
    final parsed = TomSecretsVaultLocator.parse(at);
    final slug = parsed is TomSecretsGitHubLocator
        ? parsed.repositorySlug
        : null;
    if (githubToken != null && slug != null) _offeredTokens[slug] = githubToken;
    try {
      final read = await _vaults.recipientsAt(
        at,
        serverIdentity: serverIdentity,
      );
      return read == null
          ? null
          : (location: at, bytes: read.bytes, revision: read.revision);
    } finally {
      if (slug != null) _offeredTokens.remove(slug);
    }
  }

  /// **[C]** The packages in the inbox folders beside the store [store]
  /// (`inbox.list`, part-sharing).
  Future<List<({String member, String name, String revision})>> inbox(
    String store,
  ) => _vaults.inbox(store);

  /// **[C]** Runs [io] on the relay folder of the `github:` store [store]'s
  /// repository (its root; `relay.*`, part-relay: GitHub as the relay for the app's
  /// pairing), failures mapped as for the files beside a store.
  Future<T> relay<T>(
    String store,
    Future<T> Function(TomSecretsRelayFolder folder) io,
  ) {
    final folder = _vaults.relayFolder(store);
    return _vaults.relayIo(() => io(folder));
  }

  /// **[C]** One package of the inbox of [member] beside [store]
  /// (`inbox.read`), or null when it is gone.
  Future<({Uint8List bytes, String revision})?> inboxFile(
    String store,
    String member,
    String name,
  ) => _vaults.inboxFile(store, member, name);

  /// **[C]** Puts the package [bytes] into the inboxes of [members] beside
  /// [store] (`inbox.put`); answers its file name.
  Future<String> inboxPut(
    String store,
    List<String> members,
    Uint8List bytes,
  ) async {
    final name = await _serial(() => _vaults.inboxPut(store, members, bytes));
    log.info('inbox_put', {'store': store, 'members': members.length});
    return name;
  }

  /// **[C]** Deletes [files] from the inbox folders beside [store]
  /// (`inbox.delete`).
  Future<void> inboxDelete(
    String store,
    List<({String member, String name})> files,
  ) async {
    await _serial(() => _vaults.inboxDelete(store, files));
    log.info('inbox_deleted', {'store': store, 'files': files.length});
  }

  /// GitHub tokens a request brings for one read of a repository not listed
  /// yet ([recipients]), by `owner/repository`.
  final Map<String, String> _offeredTokens = {};

  /// **[C]** Writes the recipients file of the shared vault [store]
  /// (`vault.recipients.set`, part-sharing: a member added) over
  /// [baseRevision]; answers its new revision.
  Future<String> setRecipients(
    String store,
    Uint8List bytes, {
    required String? baseRevision,
  }) async {
    final revision = await _serial(
      () => _vaults.setRecipients(store, bytes, baseRevision: baseRevision),
    );
    log.info('recipients_written', {'store': store});
    return revision;
  }

  /// **[D]** Moves the further vault [store] to [location] on another
  /// backend (`vault.relocate`, protocol.md 6.4), tells the subscribers
  /// and logs it; the old copy stays until [dropVaultCopy] unless
  /// [keepSource] is false. Answers the new revision and the location the
  /// vault had (`previous`).
  Future<({String revision, String? previous})> relocateVault(
    String store,
    String location, {
    bool keepSource = true,
    String? githubToken,
    String? serverIdentity,
    Uint8List? recipients,
    TomSecretsSharedVaultServer? sharedServer,
  }) async {
    final from = _vaults.statusOf(store)?.locator;
    final revision = await _serial(
      () => _tellingStates(
        () => _vaults.relocate(
          store,
          location,
          keepSource: keepSource,
          githubToken: githubToken,
          serverIdentity: serverIdentity,
          recipients: recipients,
          sharedServer: sharedServer,
        ),
      ),
    );
    log.info('vault_relocated', {
      'store': store,
      'from': tomSecretsBackendOf(from ?? ''),
      'to': tomSecretsBackendOf(location),
      'keptSource': keepSource,
    });
    _emit({'op': 'store_changed', 'store': store, 'revision': revision});
    return (revision: revision, previous: from);
  }

  Future<Map<String, Object?>> _restoreOntoNewServer(
    String store,
    String location,
    String? serverIdentity,
  ) async {
    final primary = _vaults.primary;
    final tsm = _tsm;
    if (primary == null || tsm == null) {
      throw TomSecretsSaveException('locked', 'unlock the service first');
    }
    final keys = TomSecretsPrimaryVaults(primary.file).byName(store);
    final from = keys == null ? null : _tsmLocatorOf(keys.locator);
    final oldIdentity = keys?.serverIdentity;
    if (keys == null || from == null || oldIdentity == null) {
      throw TomSecretsSaveException(
        'not_found',
        'the primary lists no vault $store on a tsm server',
        reason: 'store',
      );
    }
    if (serverIdentity == null) {
      throw TomSecretsSaveException(
        'malformed',
        'a restore onto another server names its identity key',
        reason: 'serverIdentity',
      );
    }
    final mirrored = await tsm.readFromMirror(
      from,
      credentials: keys.credentials,
      outerKey: keys.outerKey,
    );
    final revision = await _serial(
      () => _vaults.restoreOnto(
        store,
        location,
        serverIdentity: serverIdentity,
        file: mirrored.file,
        stored: mirrored.bytes,
      ),
    );
    await tsm.forgetServerOf(from, base64.decode(oldIdentity));
    final version = tomSecretsVaultVersionOf(mirrored.file);
    log.info('vault_restored_from_mirror', {
      'store': store,
      'version': version,
      'to': 'another server',
    });
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: const {'kind': 'mirror-restore'},
        refs: ['store: $store', 'version: $version', 'to: $location'],
        outcome: 'restored',
      ),
    );
    _emit({'op': 'store_changed', 'store': store, 'revision': revision});
    return {
      'store': store,
      'version': version,
      'revision': revision,
      'location': location,
      'logRestarted': true,
    };
  }

  /// **[D]** Sets the mirror of the `tsm:` store [store] to the `github:`
  /// locator [mirror], or removes it (null), in the primary's vault list
  /// (`vault.mirror`, protocol.md 6.17); a new mirror gets the version held
  /// at once. Answers the mirror's state.
  Future<Map<String, Object?>?> setVaultMirror(
    String store,
    String? mirror,
  ) async {
    final primary = _vaults.primary;
    final tsm = _tsm;
    if (primary == null || tsm == null) {
      throw TomSecretsSaveException('locked', 'unlock the service first');
    }
    final list = TomSecretsPrimaryVaults(primary.file);
    final keys = list.byName(store);
    if (keys == null) {
      throw TomSecretsSaveException(
        'not_found',
        'the primary lists no vault $store',
        reason: 'store',
      );
    }
    final locator = _tsmLocatorOf(keys.locator);
    if (locator == null) {
      throw TomSecretsSaveException(
        'malformed',
        '$store is no vault on a tsm server: only those have a mirror',
        reason: 'store',
      );
    }
    Object? parsed;
    if (mirror != null) {
      try {
        parsed = TomSecretsVaultLocator.parse(mirror);
      } on TomSecretsLocatorException {
        parsed = null;
      }
    }
    if (mirror != null && parsed is! TomSecretsGitHubLocator) {
      throw TomSecretsSaveException(
        'malformed',
        'a mirror is a github: locator, not $mirror',
        reason: 'mirror',
      );
    }
    list.put(keys.copyWith(mirror: mirror, removeMirror: mirror == null));
    await savePrimary();
    if (mirror == null) return null;
    final held = _vaults.heldStored(store);
    if (held != null) {
      final file = await tsm.decode(
        locator,
        held,
        keys.credentials,
        outerKey: keys.outerKey,
      );
      await tsm.mirrorNow(locator, held, tomSecretsVaultVersionOf(file));
    }
    return tsm.mirrorReport()[locator];
  }

  /// **[D]** "Restore the server from the mirror" (`vault.restoreFromMirror`,
  /// protocol.md 6.17): the mirror's newest file of the `tsm:` store
  /// [store] written to its server, new or emptied, as a new version; the
  /// realm's head log begins again in this device's book. With [location]
  /// and [serverIdentity] (the new server's identity key the user compared,
  /// base64) the vault is restored onto that realm of another server
  /// instead, its old server and keys gone: created there as the client's
  /// admin, its entry's locator, server key and realm key replaced in the
  /// same save of the primary, the old realm's book dropped; every other
  /// device takes the new entry at its next sync. Answers the version
  /// restored, the server's revision and, moved, the new location.
  Future<Map<String, Object?>> restoreVaultFromMirror(
    String store, {
    String? location,
    String? serverIdentity,
  }) async {
    if (location != null) {
      return _restoreOntoNewServer(store, location, serverIdentity);
    }
    final primary = _vaults.primary;
    final tsm = _tsm;
    if (primary == null || tsm == null) {
      throw TomSecretsSaveException('locked', 'unlock the service first');
    }
    final keys = TomSecretsPrimaryVaults(primary.file).byName(store);
    final locator = keys == null ? null : _tsmLocatorOf(keys.locator);
    if (keys == null || locator == null) {
      throw TomSecretsSaveException(
        'not_found',
        'the primary lists no vault $store on a tsm server',
        reason: 'store',
      );
    }
    final opened = await tsm.restoreFromMirror(
      locator,
      credentials: keys.credentials,
      outerKey: keys.outerKey,
    );
    final version = tomSecretsVaultVersionOf(opened.file);
    log.info('vault_restored_from_mirror', {
      'store': store,
      'version': version,
    });
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: const {'kind': 'mirror-restore'},
        refs: ['store: $store', 'version: $version'],
        outcome: 'restored',
      ),
    );
    await refresh(force: true);
    return {
      'store': store,
      'version': version,
      'revision': ?opened.revision,
      'logRestarted': true,
    };
  }

  /// **[D]** Removes the copy a [relocateVault] left at [location]
  /// (`vault.dropCopy`).
  Future<void> dropVaultCopy(String location) async {
    await _serial(() => _vaults.dropCopy(location));
    log.info('vault_copy_dropped', {'backend': tomSecretsBackendOf(location)});
  }

  // --- realms on a tsm server, adopted repositories (protocol.md 6.20) -----

  /// The keychain item listing the repositories this device reaches
  /// through a tsm server.
  static const String serverRealmsIndexHandle = 'tsm.server-realms';

  /// The adopted repositories this device uses the server for, by
  /// `owner/name`: their records as the keychain keeps them, read before
  /// the primary is opened (it may be one of their vaults).
  final Map<String, TomSecretsServerRealm> _serverRealms = {};

  KdbxFile? _forcedFor;
  List<TomSecretsServerRealm> _forced = const [];

  /// The server-only realms the primary records: every device reaches
  /// their vaults through the server, used or not.
  List<TomSecretsServerRealm> get _serverOnlyRealms {
    final file = _vaults.primary?.file;
    if (file == null) return const [];
    if (!identical(file, _forcedFor)) {
      _forcedFor = file;
      _forced = [
        for (final r in TomSecretsServerRealms(file).list())
          if (r.serverOnly) r,
      ];
    }
    return _forced;
  }

  /// The adopted realm whose repository holds [locator], when this device
  /// reaches it through the server.
  TomSecretsServerRealm? _serverRealmOf(String locator) {
    for (final r in [..._serverRealms.values, ..._serverOnlyRealms]) {
      if (r.tsmLocatorFor(locator) != null) return r;
    }
    return null;
  }

  /// The `tsm:` locator a `github:` vault is served under on this device,
  /// or null when it is reached directly.
  String? _routeLocator(String locator) =>
      _serverRealmOf(locator)?.tsmLocatorFor(locator);

  /// **[D]** Whether the `tsm:` [locator] is the route of a vault of an
  /// adopted repository this device reaches through the server.
  bool _isRoutedTsm(String locator) => [
    ..._serverRealms.values,
    ..._serverOnlyRealms,
  ].any((r) => locator.startsWith('${r.realmLocator}/'));

  /// **[D]** Whether [locator] is reached through a tsm server on this
  /// device although it names a GitHub repository.
  bool servedThroughServer(String locator) => _routeLocator(locator) != null;

  /// Reads the records of the repositories this device uses the server
  /// for from the keychain.
  Future<void> _loadServerRealms() async {
    final keychain = _osKeychain;
    if (keychain == null) return;
    try {
      if (keychain is TomSecretStoreAvailability &&
          !await (keychain as TomSecretStoreAvailability).isAvailable()) {
        return;
      }
      final index = await keychain.read(serverRealmsIndexHandle);
      _serverRealms.clear();
      if (index == null || index.isEmpty) return;
      for (final repository in (jsonDecode(index) as List).cast<String>()) {
        final text = await keychain.read(
          tomSecretsServerRealmHandle(repository),
        );
        if (text == null || text.isEmpty) continue;
        _serverRealms[repository] = TomSecretsServerRealm.fromJson(
          (jsonDecode(text) as Map).cast<String, Object?>(),
        );
      }
    } on Object catch (e) {
      log.error('server_realms_unreadable', e);
    }
  }

  Future<void> _writeServerRealmsIndex(TomSecretStore keychain) =>
      keychain.write(
        serverRealmsIndexHandle,
        jsonEncode(_serverRealms.keys.toList()..sort()),
      );

  TomSecretsTsmOpener get _tsmOpener =>
      _tsm ??
      (throw TomSecretsSaveException(
        'unsupported',
        'this service opens no tsm: vaults',
      ));

  /// `tsm:<server>/<client>/<realm>` from what a request names, checked as
  /// a locator is; refused `malformed`, reason `server`.
  static String _realmBase(String address, String client, String realm) {
    try {
      return TomSecretsTsmLocator.parse(
        'tsm:$address/$client/$realm/realm',
      ).repositoryIdentity;
    } on TomSecretsLocatorException catch (e) {
      throw TomSecretsSaveException('malformed', e.message, reason: 'server');
    }
  }

  static Uint8List _serverKeyOf(String serverIdentity) {
    try {
      return base64.decode(serverIdentity);
    } on FormatException {
      throw TomSecretsSaveException(
        'malformed',
        'serverIdentity is the server key in base64',
        reason: 'serverIdentity',
      );
    }
  }

  /// **[D]** The realms of [client] on the server at [address] whose key
  /// [serverIdentity] the user compared (`serverRealm.list`).
  Future<List<Map<String, Object?>>> serverRealmList({
    required String address,
    required String client,
    required String serverIdentity,
  }) async {
    final listed = await serverRealmListing(
      address: address,
      client: client,
      serverIdentity: serverIdentity,
    );
    return [
      for (final r in (listed['realms'] as List? ?? const []))
        if (r is Map) r.cast<String, Object?>(),
    ];
  }

  /// **[D]** [client]'s realms on the server at [address] with its policy
  /// (`store.realms`: `{realms, policy}`), so a device shows its limits
  /// before it asks.
  Future<Map<String, Object?>> serverRealmListing({
    required String address,
    required String client,
    required String serverIdentity,
  }) {
    _realmBase(address, client, 'realms');
    _serverKeyOf(serverIdentity);
    return tomSecretsServerRealmListing(
      _tsmOpener,
      address: address,
      client: client,
      identity: serverIdentity,
    );
  }

  /// **[D]** A client-admin request of the tenant key service on the
  /// server at [address] (`serverRealm.keys`, protocol.md 6.33): [request]
  /// `{op: key.*, ...}` signed as this device, a client admin of [client].
  /// Answers the server's `key.done` or `key.listed`.
  Future<Map<String, Object?>> serverKeyRequest({
    required String address,
    required String client,
    required String serverIdentity,
    required Map<String, Object?> request,
  }) {
    const ops = {
      'key.list',
      'key.create',
      'key.disable',
      'key.enable',
      'key.delete',
      'key.rotate',
      'key.trust.set',
      'key.trust.remove',
      'key.grant.set',
      'key.grant.revoke',
    };
    if (!ops.contains(request['op'])) {
      throw TomSecretsSaveException(
        'malformed',
        'request is a key service request: ${ops.join(', ')}',
        reason: 'request',
      );
    }
    return _tsmOpener.asClientAdmin(
      _realmBase(address, client, 'realms'),
      _serverKeyOf(serverIdentity),
      (c, device, key) => c.adminRequest(
        client: client,
        device: device,
        key: key,
        body: {...request, 'client': client},
      ),
    );
  }

  /// **[D]** A client-admin request of the confidential releases on the
  /// server at [address] (protocol.md 6.11): [request] `{op:
  /// confidential.set | confidential.get | confidential.remove, realm,
  /// host, expectation?}` signed as this device, a client admin of [client].
  Future<Map<String, Object?>> serverConfidentialRequest({
    required String address,
    required String client,
    required String serverIdentity,
    required Map<String, Object?> request,
  }) => _tsmOpener.asClientAdmin(
    _realmBase(address, client, 'realms'),
    _serverKeyOf(serverIdentity),
    (c, device, key) => c.adminRequest(
      client: client,
      device: device,
      key: key,
      body: {...request, 'client': client},
    ),
  );

  /// **[D]** Creates [client]'s realm [realm] on the server at [address]
  /// (`serverRealm.create`): in `local` storage, or `github` in [repository]
  /// with [token], which the server checks with a short-lived branch and
  /// keeps sealed. Further vaults are then created in it or moved there
  /// (`vault.create`, `vault.relocate`).
  Future<List<Map<String, Object?>>> createServerRealm({
    required String address,
    required String client,
    required String realm,
    required String serverIdentity,
    String storage = 'local',
    String? repository,
    String? token,
  }) async {
    final realms = await _tsmOpener.asClientAdmin(
      _realmBase(address, client, realm),
      _serverKeyOf(serverIdentity),
      (c, device, key) => c.createRealm(
        client: client,
        realm: realm,
        device: device,
        key: key,
        storage: storage,
        repository: repository,
        token: token,
      ),
    );
    log.info('server_realm_created', {'realm': realm, 'storage': storage});
    return realms;
  }

  /// **[D]** Adopts [repository] (`owner/name`; null: the repository of
  /// this device's `github:` primary) as
  /// [client]'s realm [realm] on the server at [address] (`serverRealm.adopt`,
  /// protocol.md 6.20): the server checks [token] and reads the current
  /// heads, nothing is copied. Every vault of the repository the primary
  /// knows (the primary and the further vaults there) gets a device list
  /// naming a new realm key and this device, both approvers; the realm key
  /// goes into the primary's record of the adopted realm, from which every
  /// device of the user reaches the server. Answers the realms and heads.
  Future<Map<String, Object?>> adoptServerRealm({
    required String address,
    required String client,
    required String realm,
    required String serverIdentity,
    required String token,
    String? repository,
  }) async {
    final primary = _vaults.primary;
    final at = TomSecretsVaultLocator.parse(_primaryLocator);
    final slug =
        repository ??
        (at is TomSecretsGitHubLocator ? at.repositorySlug : null);
    if (primary == null || slug == null) {
      throw TomSecretsSaveException(
        'malformed',
        'name the repository: the primary is not on GitHub',
        reason: 'primary',
      );
    }
    if (TomSecretsServerRealms(primary.file).of(slug) != null) {
      throw TomSecretsSaveException(
        'denied',
        '$slug is adopted already',
        reason: 'exists',
      );
    }
    final base = _realmBase(address, client, realm);
    final record0 = TomSecretsServerRealm(
      repository: slug,
      address: TomSecretsTsmLocator.parse('$base/realm').serverAddress,
      client: client,
      realm: realm,
      serverIdentity: serverIdentity,
      realmDevice: 'pending',
      realmKey: 'pending',
    );
    final paths = <String>{
      for (final locator in [
        _primaryLocator,
        for (final v in TomSecretsPrimaryVaults(primary.file).list()) v.locator,
      ])
        if (record0.tsmLocatorFor(locator) case final tsm?)
          TomSecretsTsmLocator.parse(tsm).path,
    };
    if (paths.isEmpty) {
      throw TomSecretsSaveException(
        'denied',
        'the primary knows no vault in $slug',
        reason: 'empty',
      );
    }
    final realmKey = tomSecretsNewRealmKey();
    final seeds = base64.decode(realmKey.seeds);
    final realmApprover = await TomSecretsApproverKey.fromSeeds(
      seeds.sublist(0, 32),
      seeds.sublist(32),
    );
    final adopted = await _tsmOpener.asClientAdmin(
      base,
      _serverKeyOf(serverIdentity),
      (c, device, key) async {
        Map<String, Object?> entry(String name, TomSecretsApproverKey k) => {
          'device': name,
          'role': 'approver',
          'access': 'write',
          'approverKey': k.publicKey.toJson(),
          'approverKeyId': k.keyId,
        };
        final lists = [
          for (final path in paths)
            await c.signDeviceList(
              client: client,
              realm: realm,
              vault: path,
              device: device,
              key: key,
              devices: [
                entry(realmKey.device, realmApprover),
                entry(device, key),
              ],
            ),
        ];
        return c.adoptRealm(
          client: client,
          realm: realm,
          device: device,
          key: key,
          repository: slug,
          token: token,
          devices: lists,
        );
      },
    );
    final record = TomSecretsServerRealm(
      repository: record0.repository,
      address: record0.address,
      client: client,
      realm: realm,
      serverIdentity: serverIdentity,
      realmDevice: realmKey.device,
      realmKey: realmKey.seeds,
      adopted: config.clock().toUtc(),
    );
    TomSecretsServerRealms(primary.file).put(record);
    _recordViaServer(primary.file);
    await savePrimary();
    log.info('server_realm_adopted', {'realm': realm, 'vaults': paths.length});
    return {
      'repository': record.repository,
      'realms': adopted.realms,
      'heads': adopted.heads,
    };
  }

  /// **[D]** The realms of this realm's primary adopted by a tsm server
  /// (`serverRealm.adopted`, protocol.md 6.20): per realm its repository,
  /// server, client, server realm, whether it is server-only, whether this
  /// device reaches it through the server, `parallelAccess` while any
  /// device may write the repository directly, and each device's state
  /// (`server`, `direct`, or `unknown` for a device that never said) from
  /// the devices' records (`adopted`); and the GitHub repositories of the primary's
  /// list not adopted yet (`candidates`, the primary's first).
  Map<String, Object?> adoptedServerRealms() {
    final primary = _vaults.primary;
    if (primary == null) return {'adopted': const [], 'candidates': const []};
    final self = _trust?.device ?? config.host;
    final at = TomSecretsVaultLocator.parse(_primaryLocator);
    final primaryRepository = at is TomSecretsGitHubLocator
        ? at.repositorySlug
        : null;
    final records = TomSecretsDeviceRecords(primary.file).list();
    final adopted = TomSecretsServerRealms(primary.file).list();
    final realms = <Map<String, Object?>>[];
    for (final r in adopted) {
      final devices = <Map<String, Object?>>[];
      var direct = false;
      for (final d in records) {
        if (d.isRevoked || d.serverMode) continue;
        final isSelf = d.device == self;
        final state = r.serverOnly
            ? 'server'
            : isSelf
            ? (_serverRealms.containsKey(r.repository) ? 'server' : 'direct')
            : switch (d.viaServer) {
                null => 'unknown',
                final via when via.contains(r.repository) => 'server',
                _ => 'direct',
              };
        if (state != 'server') direct = true;
        devices.add({
          'device': d.device,
          'platform': ?d.platform,
          if (isSelf) 'self': true,
          'state': state,
        });
      }
      if (!records.any((d) => d.device == self)) {
        final state = _serverRealms.containsKey(r.repository) || r.serverOnly
            ? 'server'
            : 'direct';
        if (state != 'server') direct = true;
        devices.add({'device': self, 'self': true, 'state': state});
      }
      realms.add({
        'repository': r.repository,
        'server': r.address,
        'client': r.client,
        'realm': r.realm,
        'adopted': ?r.adopted?.toIso8601String(),
        'primary': r.repository == primaryRepository,
        'serverOnly': r.serverOnly,
        'viaServer': r.serverOnly || _serverRealms.containsKey(r.repository),
        'parallelAccess': !r.serverOnly && direct,
        'devices': devices,
      });
    }
    final taken = {for (final r in adopted) r.repository};
    final candidates = <String>[
      ?primaryRepository,
      for (final v in TomSecretsPrimaryVaults(primary.file).list())
        ?_githubRepositoryOf(v.locator),
    ];
    return {
      'adopted': realms,
      'candidates': [
        for (final c in {...candidates})
          if (!taken.contains(c)) c,
      ],
    };
  }

  static String? _githubRepositoryOf(String locator) {
    try {
      final at = TomSecretsVaultLocator.parse(locator);
      return at is TomSecretsGitHubLocator ? at.repositorySlug : null;
    } on TomSecretsLocatorException {
      return null;
    }
  }

  /// The record of the adopted realm of [repository] (`owner/name`; null:
  /// the primary's repository) the primary keeps; refused `not_found`
  /// when it keeps none.
  TomSecretsServerRealm _adoptedRealm(String? repository) {
    final primary = _vaults.primary;
    final at = TomSecretsVaultLocator.parse(_primaryLocator);
    final repo =
        repository ??
        (at is TomSecretsGitHubLocator ? at.repositorySlug : null);
    final record = primary == null || repo == null
        ? null
        : TomSecretsServerRealms(primary.file).of(repo);
    if (record == null) {
      throw TomSecretsSaveException(
        'not_found',
        'no adopted realm of ${repo ?? 'the primary'}: adopt it first',
        reason: 'realm',
      );
    }
    return record;
  }

  /// **[D]** Uses the server for the adopted realm of [repository] (null:
  /// the primary's) on this device, or reaches it directly again ([on]
  /// false; refused while the realm is server-only) (`serverRealm.useServer`):
  /// the record is kept in this device's keychain, and the stores are
  /// fetched again, through the server from then on. Answers the record.
  Future<TomSecretsServerRealm> useServerRealm({
    String? repository,
    required bool on,
  }) async {
    final record = _adoptedRealm(repository);
    final keychain = _osKeychain;
    if (keychain == null) {
      throw TomSecretsSaveException(
        'unavailable',
        'no keychain to keep the realm key in',
        reason: 'keychain',
      );
    }
    if (on) {
      // The record says it before the route is on: the primary is saved
      // the way it was fetched.
      if (_vaults.primary case final primary?
          when _recordViaServer(primary.file, adding: record.repository)) {
        await savePrimary();
      }
      _serverRealms[record.repository] = record;
      await keychain.write(
        tomSecretsServerRealmHandle(record.repository),
        jsonEncode(record.toJson()),
      );
    } else {
      if (record.serverOnly) {
        throw TomSecretsSaveException(
          'denied',
          '${record.repository} is server-only: its vaults are reached '
              'through the server alone',
          reason: 'server_only',
        );
      }
      _serverRealms.remove(record.repository);
      await keychain.delete(tomSecretsServerRealmHandle(record.repository));
    }
    await _writeServerRealmsIndex(keychain);
    if (!on) {
      if (_vaults.primary case final primary?
          when _recordViaServer(primary.file)) {
        await savePrimary();
      }
    }
    log.info('server_realm_used', {'on': on, 'realm': record.realm});
    await refresh(force: true);
    return record;
  }

  /// **[D]** Ends parallel access to the adopted realm of [repository]
  /// (null: the primary's), or allows it again ([on] false)
  /// (`serverRealm.serverOnly`, protocol.md 6.20). Refused until this device
  /// uses the server for it. The server records `serverOnly`; the primary's
  /// record says so, so every device reaches the realm's vaults through the
  /// server; the repository's GitHub tokens are removed from the primary's
  /// list and this device's keychain. Answers the record and the devices
  /// whose own GitHub access the user revokes on GitHub (the server cannot
  /// revoke another's fine-grained token).
  Future<({TomSecretsServerRealm record, List<Map<String, Object?>> revoke})>
  setServerOnlyRealm({String? repository, required bool on}) async {
    final record = _adoptedRealm(repository);
    if (on && !_serverRealms.containsKey(record.repository)) {
      throw TomSecretsSaveException(
        'denied',
        'this device reaches ${record.repository} directly: use the server '
            'for it first (serverRealm.useServer)',
        reason: 'use_server_first',
      );
    }
    await _tsmOpener.asClientAdmin(
      record.realmLocator,
      _serverKeyOf(record.serverIdentity),
      (c, device, key) => c.setServerOnly(
        client: record.client,
        realm: record.realm,
        device: device,
        key: key,
        on: on,
      ),
    );
    final primary = _vaults.primary!;
    final updated = record.withServerOnly(on);
    TomSecretsServerRealms(primary.file).put(updated);
    final revoke = <Map<String, Object?>>[];
    if (on) {
      final list = TomSecretsPrimaryVaults(primary.file);
      for (final v in list.list()) {
        if (v.githubToken != null && record.tsmLocatorFor(v.locator) != null) {
          list.put(v.copyWith(removeGitHubToken: true));
        }
      }
      final parts = record.repository.split('/');
      await _osKeychain?.delete(
        tomSecretsGitHubTokenHandle(parts[0], parts[1]),
      );
      for (final d in TomSecretsDeviceRecords(primary.file).list()) {
        if (d.revoked != null) continue;
        revoke.add({
          'device': d.device,
          'githubAuth': ?d.githubAuth?.name,
          'githubTokenExpires': ?d.githubTokenExpires?.toIso8601String(),
        });
      }
    }
    await savePrimary();
    if (_serverRealms.containsKey(record.repository)) {
      _serverRealms[record.repository] = updated;
      await _osKeychain?.write(
        tomSecretsServerRealmHandle(record.repository),
        jsonEncode(updated.toJson()),
      );
    }
    _forcedFor = null;
    log.info('server_realm_server_only', {'on': on, 'realm': record.realm});
    return (record: updated, revoke: revoke);
  }

  /// **[D]** Moves the realm [realm] of [client] on the server at
  /// [address] to [storage] (`serverRealm.migrate`, protocol.md 6.20); with
  /// [dryRun] only what would be left behind is answered. Answers the
  /// server's `store.migration`.
  Future<Map<String, Object?>> migrateServerRealm({
    required String address,
    required String client,
    required String realm,
    required String serverIdentity,
    required String storage,
    String? repository,
    String? token,
    bool dryRun = false,
  }) async {
    final answer = await _tsmOpener.asClientAdmin(
      _realmBase(address, client, realm),
      _serverKeyOf(serverIdentity),
      (c, device, key) => c.migrateRealm(
        client: client,
        realm: realm,
        device: device,
        key: key,
        storage: storage,
        repository: repository,
        token: token,
        dryRun: dryRun,
      ),
    );
    if (!dryRun) {
      log.info('server_realm_migrated', {'realm': realm, 'to': storage});
      await refresh(force: true);
    }
    return answer;
  }

  /// Creates the further vault [store] at [location] (`vault.create`,
  /// protocol.md 6.4) as [TomSecretsVaultSet.create] says: the file written
  /// where it lives, then listed in the primary with its keys. Answers the
  /// new vault's revision; tells the subscribers about both stores.
  Future<String> createVault(
    String store,
    String location,
    Uint8List stored, {
    required TomSecretsHeldKeys keys,
    String? githubToken,
    DateTime? keysDue,
    Uint8List? recipients,
    String? serverIdentity,
    TomSecretsSharedVaultServer? sharedServer,
  }) async {
    final revision = await _serial(
      () => _tellingStates(
        () => _vaults.create(
          store,
          location,
          stored,
          keys: keys,
          githubToken: githubToken,
          keysDue: keysDue,
          recipients: recipients,
          serverIdentity: serverIdentity,
          sharedServer: sharedServer,
        ),
      ),
    );
    log.info('vault_created', {
      'store': store,
      'backend': tomSecretsBackendOf(location),
      'github': location.startsWith('github:'),
      'outer': location.endsWith(tomSecretsOuterSuffix),
      if (recipients != null) 'shared': true,
    });
    final primary = _vaults.primaryName;
    if (primary != null) {
      _emit({
        'op': 'store_changed',
        'store': primary,
        'revision': ?_vaults.statusOf(primary)?.revision,
      });
    }
    _emit({'op': 'store_changed', 'store': store, 'revision': revision});
    return revision;
  }

  /// Removes the further vault [store] (`vault.remove`, protocol.md 6.4):
  /// with [deleteFile] its file is deleted, with [keepKeys] its keys stay in
  /// the primary for adding it again, with [cutHistory] (a `github:` vault
  /// whose file was deleted) the repository's history is cut to its current
  /// state, as `compact` with a retention of 0 does, so no commit keeps the
  /// file. Answers the location and whether the history was cut, with the
  /// reason when the cut failed (the vault is removed all the same).
  Future<({String location, bool historyCut, String? historyError})>
  removeVault(
    String store, {
    required bool keepKeys,
    required bool deleteFile,
    required bool cutHistory,
  }) async {
    if (cutHistory && !deleteFile) {
      throw TomSecretsSaveException(
        'malformed',
        'the history is cut only when the file is deleted',
        reason: 'cutHistory',
      );
    }
    return _serial(() async {
      // The file first, then the cut while the vault is still listed (its
      // repository's token is found through its entry), then the list.
      final location = deleteFile
          ? await _tellingStates(() => _vaults.deleteVaultFile(store))
          : _vaults.listedLocatorOf(store);
      final parsed = TomSecretsVaultLocator.parse(location);
      final github = _github;
      if (parsed is TomSecretsGitHubLocator) github?.release(location);
      var historyCut = false;
      String? historyError;
      if (cutHistory) {
        if (parsed is! TomSecretsGitHubLocator || github == null) {
          historyError = 'a file: vault has no history to cut';
        } else {
          try {
            final result = await github.compact(
              parsed.repositorySlug,
              retentionDays: 0,
              via: location,
            );
            historyCut = true;
            log.info('compact', {
              'repository': parsed.repositorySlug,
              'compacted': result.compacted,
              'kept': result.kept,
              'why': 'vault_removed',
            });
          } on Object catch (e) {
            log.error('compact_failed', e, {
              'repository': parsed.repositorySlug,
            });
            historyError = e is TomSecretsCompactionException
                ? e.message
                : 'the history could not be cut: $e';
          }
        }
      }
      await _tellingStates(
        () => _vaults.retire(store, keepKeys: keepKeys, deleteFile: false),
      );
      log.info('vault_removed', {
        'store': store,
        'fileDeleted': deleteFile,
        'keysKept': keepKeys,
        'historyCut': historyCut,
      });
      final primary = _vaults.primaryName;
      if (primary != null) {
        _emit({
          'op': 'store_changed',
          'store': primary,
          'revision': ?_vaults.statusOf(primary)?.revision,
        });
      }
      return (
        location: location,
        historyCut: historyCut,
        historyError: historyError,
      );
    });
  }

  /// Lists the existing vault file at [location] as the further vault
  /// [store] (`vault.add`, protocol.md 6.4), with [keys] or the keys kept
  /// when it was removed. Answers its revision.
  Future<String> addVault(
    String store,
    String location, {
    TomSecretsHeldKeys? keys,
    String? githubToken,
    TomSecretsSharedVaultServer? sharedServer,
  }) async {
    final revision = await _serial(
      () => _tellingStates(
        () => _vaults.addExisting(
          store,
          location,
          keys: keys,
          githubToken: githubToken,
          sharedServer: sharedServer,
        ),
      ),
    );
    log.info('vault_added', {
      'store': store,
      'github': location.startsWith('github:'),
    });
    final primary = _vaults.primaryName;
    if (primary != null) {
      _emit({
        'op': 'store_changed',
        'store': primary,
        'revision': ?_vaults.statusOf(primary)?.revision,
      });
    }
    _emit({'op': 'store_changed', 'store': store, 'revision': revision});
    return revision;
  }

  /// The vaults that could be added (`vault.candidates`, protocol.md 6.4):
  /// those removed with their keys kept, then the vault files in the
  /// repositories and folders the listed vaults are in that no listed vault
  /// is at. A repository GitHub does not answer for is named in
  /// `unreachable`.
  Future<({List<Map<String, Object?>> vaults, List<String> unreachable})>
  vaultCandidates() async {
    final listed = _vaults.listedLocators;
    final kept = _vaults.removedVaults;
    final keptAt = {for (final k in kept) k.location};
    final samples = <String, String>{};
    final folders = <String>{};
    for (final locator in [...listed, ...keptAt]) {
      final parsed = TomSecretsVaultLocator.parse(locator);
      switch (parsed) {
        case TomSecretsGitHubLocator():
          samples.putIfAbsent(
            '${parsed.repositorySlug}@${parsed.branch ?? ''}',
            () => locator,
          );
        case TomSecretsFileLocator():
          folders.add(File(parsed.path).parent.path);
        default:
      }
    }
    final found = <String>[];
    final unreachable = <String>[];
    final github = _github;
    for (final sample in samples.values) {
      if (github == null) break;
      try {
        found.addAll(await github.vaultFiles(sample));
      } on Object catch (e) {
        if (tomSecretsFetchFailureOf(e) == null) rethrow;
        unreachable.add(
          (TomSecretsVaultLocator.parse(sample) as TomSecretsGitHubLocator)
              .repositorySlug,
        );
      }
    }
    for (final folder in folders) {
      final dir = Directory(folder);
      if (!dir.existsSync()) continue;
      for (final f in dir.listSync().whereType<File>()) {
        if (f.path.endsWith('.kdbx') ||
            f.path.endsWith('.kdbx$tomSecretsOuterSuffix')) {
          found.add(TomSecretsFileLocator(f.absolute.path).text);
        }
      }
    }
    // A file found in a listed vault's folder is that vault when its path is
    // (on Windows a listed C:\vaults/team.kdbx is the C:\vaults\team.kdbx
    // found there): compared by location, not as written.
    final known = {
      for (final l in [...listed, ...keptAt]) tomSecretsLocatorKey(l),
    };
    final seen = <String>{};
    String suggest(String locator) {
      final name = TomSecretsVaultLocator.parse(locator).fileName
          .replaceAll(tomSecretsOuterSuffix, '')
          .replaceAll('.kdbx', '')
          .toLowerCase()
          .replaceAll(RegExp(r'[^a-z0-9_-]'), '-');
      return name.isEmpty ? 'vault' : name;
    }

    return (
      vaults: [
        for (final k in kept)
          {'location': k.location, 'name': k.name, 'keysKept': true},
        for (final f in found)
          if (!known.contains(tomSecretsLocatorKey(f)) &&
              seen.add(tomSecretsLocatorKey(f)))
            {'location': f, 'name': suggest(f), 'keysKept': false},
      ],
      unreachable: unreachable,
    );
  }

  /// Writes [primary] into the bootstrap file (`bootstrap.yaml` in the data
  /// directory), when there is one; a failure is logged (this run already
  /// serves the moved primary, the next start would not find it).
  Future<void> _rewriteBootstrap(String primary) async {
    final file = File(
      '${config.bootstrap.dataDirectory}${Platform.pathSeparator}bootstrap.yaml',
    );
    try {
      if (!file.existsSync()) return;
      final text = await file.readAsString();
      final temp = File('${file.path}.tmp');
      await temp.writeAsString(tomSecretsBootstrapWithPrimary(text, primary));
      await temp.rename(file.path);
      log.info('bootstrap_primary_written', {});
    } on Object catch (e) {
      log.error('bootstrap_write_failed', e);
    }
  }

  /// Keeps the moved primary's keys in the device keychain under the
  /// handles of its new locator [to] (the key file's handle names the
  /// vault's path), removing the key file under [from]'s.
  Future<void> _keepMovedPrimaryKeys(
    String from,
    String to,
    TomSecretsHeldKeys keys,
  ) async {
    final keychain = _osKeychain;
    if (keychain == null) return;
    try {
      final old = TomSecretsVaultLocator.parse(from);
      final vault = TomSecretsVaultLocator.parse(to);
      final keyFile = keys.keyFile;
      if (keyFile != null) {
        await keychain.write(
          vault.keyFileHandle,
          keyFile.withRevealed(base64.encode),
        );
      }
      if (old.keyFileHandle != vault.keyFileHandle) {
        await keychain.delete(old.keyFileHandle);
      }
      final outerKey = keys.newestOuterKey;
      if (outerKey != null) {
        await keychain.write(vault.repositoryKeyHandle, outerKey);
      }
      log.info('keychain_keys_moved', {'store': vault.fileName});
    } on TomSecretStoreException catch (e) {
      log.error('keychain_failed', e);
    }
  }

  /// This device's public keys for a pairing (`pair.identity`,
  /// part-sharing): its approver key, its approval-link key and the address
  /// its link listens on (null when it does not).
  ///
  /// **[C]** With [relay], a relay server (`tsm:<url>`), the keys name it
  /// and a fresh link id: the approval link may go through it (part-relay).
  Future<TomSecretsPairingPeerKeys> pairingIdentity({String? relay}) async {
    final trust = _trust;
    if (trust == null) throw StateError('locked');
    if (relay != null && !tomSecretsIsLinkRelay(relay)) {
      throw FormatException('not a relay server (tsm:<url>): $relay');
    }
    return TomSecretsPairingPeerKeys(
      linkKey: (await trust.linkKey()).publicKey,
      approverKey: (await trust.approverKey()).publicKey,
      linkAddress: _linkServer?.address,
      linkRelay: relay == null ? null : TomSecretsRelayId.parse(relay).text,
      linkId: relay == null ? null : tomSecretsNewLinkId(),
      serviceKey: base64.encode(identityKey),
      slotKey: (await trust.slotKey()).publicKey.toBase64(),
      // The realm the new device pairs into (protocol.md 6.15, 9.8): its
      // uid, its local name here (a proposal for the new device's) and, on
      // a tsm server, its server realm.
      realm: trust.realm,
      realmName: realmName,
      serverRealm: _pairingServerRealm,
    );
  }

  /// Records what a pairing gave (`pair.record`, part-sharing): the peer
  /// [device] as an approver of this host (its approver and link keys) and
  /// as a host this device approves for (its link key and address), with
  /// the approval-token key both derived, every key dated now; a device
  /// paired again replaces what was recorded. With [record] the giving
  /// side's device record goes into the primary (DP-62).
  Future<void> recordPairing({
    required String device,
    required Uint8List tokenKey,
    TomSecretsApproverPublicKey? approverKey,
    TomLinkPublicKey? approverLinkKey,
    TomLinkPublicKey? hostLinkKey,
    String? hostAddress,
    ({String relay, String linkId})? link,
    ({
      String? platform,
      List<String> keyIds,
      bool serverMode,
      String? control,
      TomSecretsServerLayout? layout,
      String? group,
    })?
    record,
    String? serviceKey,
    String? slotKey,
  }) async {
    final trust = _trust;
    final primary = _vaults.primary;
    if (trust == null || primary == null) throw StateError('locked');
    if (slotKey != null) TomSecretsSlotPublicKey.fromBase64(slotKey);
    // A server paired into a group (E1, protocol.md 6.27): a group this
    // device's primary keeps, and the keys its member entry needs.
    final group = record?.group;
    if (group != null) {
      if (_groups().of(group) == null) {
        throw ArgumentError('the primary keeps no server group $group');
      }
      if (!(record?.serverMode ?? false) ||
          slotKey == null ||
          serviceKey == null ||
          approverKey == null) {
        throw ArgumentError(
          'a member of a server group pairs as a server with its slot, '
          'approver and identity keys',
        );
      }
    }
    final at = now;
    trust.recordPeer(
      device: device,
      tokenKey: tokenKey,
      at: at,
      approverKey: approverKey,
      approverLinkKey: approverLinkKey,
      hostLinkKey: hostLinkKey,
      hostAddress: hostAddress,
      link: link,
    );
    await writeTrust();
    if (record != null) {
      final records = TomSecretsDeviceRecords(primary.file);
      final before = records.byDevice(device);
      // [D] Paired again under its name with a new approver key: what it
      // signed with the old one (its grants and approval records) no reader
      // takes any more, and goes with the old record.
      if (before?.approverKeyId case final old?
          when old != approverKey?.keyId) {
        final forgotten = TomSecretsGrantsGroup(
          primary.file,
        ).forgetSignedBy(device);
        log.info('paired_again', {'device': device, 'forgotten': forgotten});
      }
      records.put(
        TomSecretsDeviceRecord(
          device: device,
          platform: record.platform,
          paired: at,
          pairedBy: trust.device,
          keyIds: record.keyIds,
          approverKeyId: approverKey?.keyId,
          approverKeySince: approverKey == null ? null : at,
          linkKeySince: hostLinkKey == null && approverLinkKey == null
              ? null
              : at,
          // The identity key of the service that device runs.
          serviceKey: serviceKey,
          // [C] Its slot key and approver key.
          outerKey: slotKey,
          approverKey: approverKey?.toJson(),
          // A server pairing in server mode (protocol.md 9.8): its
          // approvers write its key file.
          serverMode: record.serverMode,
          // Its control location and layout (protocol.md 6.14); a server
          // paired without one keeps its files beside the primary (L0).
          control: record.serverMode ? record.control : null,
          layout: record.serverMode
              ? record.layout ??
                    (record.control == null
                        ? TomSecretsServerLayout.besidePrimary
                        : null)
              : null,
          group: group,
        ),
      );
      await savePrimary();
      if (group != null) {
        await updateGroupKeys(
          group,
          (keys) async => keys
              .withMember(
                TomSecretsGroupMember(
                  device: device,
                  identity: tomSecretsIdentityFingerprint(
                    base64.decode(serviceKey!),
                  ),
                  approverKey: approverKey!,
                  slotKey: TomSecretsSlotPublicKey.fromBase64(slotKey!),
                  added: at,
                  addedBy: trust.device,
                  versions: {'protocol': 1},
                ),
              )
              .withVersionsSeen({
                for (final v in keys.served)
                  if ((_device?.knownVersions.of(v.locator) ?? 0) > 0)
                    v.locator: _device!.knownVersions.of(v.locator),
              }),
        );
        log.info('group_member_paired', {'group': group, 'device': device});
      }
      // The new device's slot in every format-2 vault this machine holds,
      // so it opens them at its first unlock.
      if (slotKey != null) await rewriteSlotVaults();
    }
    await _approvals?.reload();
    _approverLinks?.refresh();
    _relayLinkHost?.refresh();
    log.info('paired', {
      'device': device,
      'approver': approverKey != null,
      'host': hostLinkKey != null,
    });
    _remindKeys();
  }

  /// **[C]** The device changes this device prepared that wait for an
  /// approval, by change id.
  final Map<String, Map<String, Object?>> _preparedChanges = {};

  /// **[C]** The device changes waiting for another device's approval.
  List<Map<String, Object?>> get preparedChanges => [
    for (final c in _preparedChanges.values)
      {
        ...c,
        'approvers': _approvals?.deviceChangeApprovers(c['device']! as String),
      },
  ];

  /// **[C]** Prepares the device change [action] of [device]
  /// (`device.change`): a revocation, a slot key set by hand ([outerKey]), a
  /// revoked device's record forgotten. With an approver recorded at pairing
  /// other than [device] itself the change waits for one of them to approve
  /// it over the approval link, and is carried out then (answered `pending`
  /// with the approvers; the outcome comes as a `device_change` event).
  /// Without one, [passwordProven] (the master password typed now) lets this
  /// device approve it itself; otherwise it is refused
  /// ([TomSecretsDeviceChangeNeedsPassword]). Throws [ArgumentError] for a
  /// change that cannot be made (an unknown device, this device itself, a
  /// device not revoked forgotten, a slot key that cannot be read).
  Future<({String changeId, bool done, List<String> approvers})> changeDevice({
    required TomSecretsDeviceChangeAction action,
    required String device,
    String? outerKey,
    bool passwordProven = false,
  }) => _changeDevice(
    action: action,
    device: device,
    outerKey: outerKey,
    passwordProven: passwordProven,
  );

  Future<({String changeId, bool done, List<String> approvers})> _changeDevice({
    required TomSecretsDeviceChangeAction action,
    required String device,
    String? outerKey,
    bool passwordProven = false,
    _CompromisePlan? compromise,
  }) async {
    final trust = _trust;
    final primary = _vaults.primary;
    final approvals = _approvals;
    if (trust == null || primary == null || approvals == null) {
      throw StateError('locked');
    }
    if (device == trust.device) {
      throw ArgumentError.value(device, 'device', 'this device itself');
    }
    final record = TomSecretsDeviceRecords(primary.file).byDevice(device);
    final trusted =
        trust.approver(device) != null || trust.host(device) != null;
    if (record == null && !trusted) {
      throw ArgumentError.value(device, 'device', 'no paired device');
    }
    switch (action) {
      case TomSecretsDeviceChangeAction.slot:
        if (outerKey == null) throw ArgumentError('a device key');
        TomSecretsSlotPublicKey.fromBase64(outerKey);
        if (record == null) {
          throw ArgumentError.value(device, 'device', 'no device record');
        }
      case TomSecretsDeviceChangeAction.forget:
        if (record != null && !record.isRevoked) {
          throw ArgumentError.value(device, 'device', 'revoke it first');
        }
      case TomSecretsDeviceChangeAction.revoke:
        break;
    }
    final change = tomSecretsDeviceChange(
      action: action,
      device: device,
      preparedBy: trust.device,
      created: now,
      outerKey: action == TomSecretsDeviceChangeAction.slot ? outerKey : null,
    );
    final changeId = change['id']! as String;
    if (compromise != null) _compromisePlans[changeId] = compromise;
    final approvers = approvals.deviceChangeApprovers(device);
    if (approvers.isEmpty) {
      if (!passwordProven) throw const TomSecretsDeviceChangeNeedsPassword();
      final signed = await tomSecretsApproveDeviceChange(
        change,
        approver: trust.device,
        key: await trust.approverKey(),
        by: TomSecretsDeviceChangeBy.masterPassword,
        realm: realmUid,
      );
      await _applyDeviceChange(signed);
      return (changeId: changeId, done: true, approvers: const <String>[]);
    }
    _preparedChanges[changeId] = change;
    unawaited(
      approvals
          .requestDeviceChange(change)
          .then(_applyDeviceChange)
          .catchError((Object e) {
            _emit({
              'op': 'device_change',
              'changeId': changeId,
              'action': action.name,
              'device': device,
              'state': 'refused',
              'reason': e is TomSecretsDeviceChangeRefused ? e.reason : '$e',
            });
          })
          .whenComplete(() => _preparedChanges.remove(changeId)),
    );
    _emit({
      'op': 'device_change',
      'changeId': changeId,
      'action': action.name,
      'device': device,
      'state': 'pending',
      'approvers': approvers,
    });
    return (changeId: changeId, done: false, approvers: approvers);
  }

  // ── "This device was compromised" (protocol.md 6.13) ──────────────────

  /// The compromises waiting for their revocation to be approved, by the
  /// device change's id.
  final Map<String, _CompromisePlan> _compromisePlans = {};

  /// "This device was compromised" (`device.compromised`, protocol.md
  /// 6.13): [device] is revoked as a device change (another trusted
  /// device's approval where one is recorded, else the master password
  /// typed now, [passwordProven]), its record marked compromised, its
  /// grants revoked in the same write of the primary, its approval links
  /// and waiting prompts dropped at once and its waiting requests removed;
  /// then the report: the secrets its shipped audit shows it served and
  /// the derived credentials still live (certain), the vaults it held keys
  /// for (the worst case), with a note when the audit is behind, broken,
  /// unsigned or not held here. Once revoked, with [rotate] a guided
  /// rotation of every reachable vault is started (in one write of the
  /// primary), and with [mark] the served entries are tagged `rotate`,
  /// expiring today. Answers the report as it stands: `pending` while the
  /// approval waits (the rest follows as the `device_compromised` event),
  /// else done. Throws [ArgumentError] for this device or an unknown one,
  /// [TomSecretsDeviceChangeNeedsPassword] without the password where no
  /// other device approves.
  Future<TomSecretsCompromiseReport> declareCompromised(
    String device, {
    required bool passwordProven,
    bool rotate = true,
    bool mark = true,
  }) async {
    final trust = _trust;
    final primary = _vaults.primary;
    if (trust == null || primary == null) throw StateError('locked');
    if (device == trust.device || device == host) {
      throw ArgumentError.value(device, 'device', 'this device itself');
    }
    final records = TomSecretsDeviceRecords(primary.file);
    final record = records.byDevice(device);
    if (record == null &&
        trust.approver(device) == null &&
        trust.host(device) == null) {
      throw ArgumentError.value(device, 'device', 'no paired device');
    }
    final at = now.toUtc();
    final report = await _compromiseReport(device, record, at);
    final plan = _CompromisePlan(report, rotate: rotate, mark: mark);
    // At once, whatever the approval: no session to it, its prompts gone,
    // its published waiting requests removed.
    final linked =
        trust.hosts.any((h) => h.host == device) ||
        trust.approvers.any((a) => a.device == device);
    if (linked) {
      trust.hosts.removeWhere((h) => h.host == device);
      trust.approvers.removeWhere((a) => a.device == device);
      await writeTrust();
      _approverLinks?.refresh();
      _relayLinkHost?.refresh();
      await _approvals?.reload();
    }
    try {
      final path = tomSecretsWaitingPath(device);
      if (await _vaults.readBesidePrimary(path) != null) {
        await _serial(() => _vaults.writeBesidePrimary(path, null));
      }
    } on Object catch (e) {
      log.error('compromise_waiting_failed', e);
    }
    log.info('device_compromised', {'device': device, 'state': 'started'});
    if (record != null && record.isRevoked) {
      // Revoked before: marked now, the rest as for a new revocation.
      records.put(record.copy(compromised: at));
      await savePrimary();
      return _finishCompromise(plan, grantsRevoked: 0);
    }
    final started = await _changeDevice(
      action: TomSecretsDeviceChangeAction.revoke,
      device: device,
      passwordProven: passwordProven,
      compromise: plan,
    );
    if (started.done) return plan.finished ?? plan.report;
    return plan.report.copyWith(state: 'pending', approvers: started.approvers);
  }

  /// The report's first part, before anything is changed: what [device]
  /// served (from its audit this device holds as its approver), the
  /// derived credentials still live, the vaults it held keys for, and its
  /// GitHub access.
  Future<TomSecretsCompromiseReport> _compromiseReport(
    String device,
    TomSecretsDeviceRecord? record,
    DateTime at,
  ) async {
    final inbox = _auditInbox;
    var held = false;
    String? incomplete;
    var served = const <TomSecretsServedSecret>[];
    var derived = const <TomSecretsLiveDerived>[];
    if (inbox != null) {
      final state = await inbox.state(device, since: at);
      held = state.seq > 0;
      if (held) {
        final records = await inbox.query(
          device,
          from: DateTime.utc(2000),
          to: at.add(const Duration(days: 1)),
        );
        final r = tomSecretsServedFromAudit([
          for (final x in records) x.record.toJson(),
        ], now: at);
        served = r.served;
        derived = r.derived;
        incomplete = state
            .alert(at, lagAfter: await _auditLagOf(device))
            ?.message;
      }
    }
    if (!held) {
      incomplete = 'this device holds no audit of $device';
    }
    final primary = _vaults.primary!;
    final list = TomSecretsPrimaryVaults(primary.file);
    final primaryName = _vaults.primaryName ?? 'primary';
    final server = (record?.serverMode ?? false) && record?.heldPrimary == null;
    if (server && !_hostServerTokens.containsKey(device)) {
      // Its own token, from its key file (named in the report).
      try {
        await _readHostKeysOf(device);
      } on Object catch (e) {
        log.info('compromise_key_file_unread', {
          'error': e.runtimeType.toString(),
        });
      }
    }
    final reachable = server
        ? [
            for (final v in list.list())
              if (record!.servedVaults.contains(_identityOf(v.locator))) v.name,
          ]
        : [primaryName, for (final v in list.list()) v.name];
    final repositories = <String>{
      for (final locator in [
        primary.locator,
        for (final v in list.list())
          if (reachable.contains(v.name)) v.locator,
      ])
        if (TomSecretsVaultLocator.parse(locator)
            case final TomSecretsGitHubLocator g)
          g.repositorySlug,
    }.toList()..sort();
    if (server) repositories.retainWhere((r) => r != _repoOf(primary.locator));
    final profile = await tomSecretsRecordedSecurityProfile(
      device,
      TomSecretsDeviceRecords(primary.file).list(),
      realm: realmUid,
    );
    return TomSecretsCompromiseReport(
      device: device,
      at: at,
      profile: (profile?.profile ?? TomSecretsSecurityProfile.production).id,
      served: served,
      derived: derived,
      reachable: reachable,
      auditHeld: held,
      incomplete: incomplete,
      // A server's own token (protocol.md 6.14) is the one to delete on
      // GitHub, by its name `tsm-<host>`.
      githubAuth: _hostServerTokens.containsKey(device)
          ? 'token'
          : record?.githubAuth?.name,
      githubTokenExpires:
          _hostServerTokens[device]?.expires ?? record?.githubTokenExpires,
      githubTokenName: _hostServerTokens.containsKey(device)
          ? TomSecretsServerToken.nameFor(device)
          : null,
      repositories: repositories,
    );
  }

  static String? _identityOf(String locator) {
    try {
      return TomSecretsVaultLocator.parse(locator).vaultIdentity;
    } on Object {
      return null;
    }
  }

  static String? _repoOf(String locator) {
    try {
      final l = TomSecretsVaultLocator.parse(locator);
      return l is TomSecretsGitHubLocator ? l.repositorySlug : null;
    } on Object {
      return null;
    }
  }

  /// The compromise's second part, once [plan]'s device is revoked: the
  /// guided rotations of its reachable vaults, the served entries marked,
  /// the derivation sources named; audited, told as `device_compromised`.
  Future<TomSecretsCompromiseReport> _finishCompromise(
    _CompromisePlan plan, {
    required int grantsRevoked,
  }) async {
    var report = plan.report.copyWith(grantsRevoked: grantsRevoked);
    if (plan.rotate) report = await _compromiseRotations(report);
    report = await _compromiseMarks(report, mark: plan.mark);
    plan.finished = report;
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: const {'kind': 'device-compromised'},
        refs: [
          'device: ${report.device}',
          for (final s in report.served) s.ref,
        ],
        outcome: 'device_compromised',
        approver: _trust?.device,
      ),
    );
    log.info('device_compromised', {
      'device': report.device,
      'served': report.served.length,
      'rotations': report.rotations.length,
      'marked': report.marked.length,
    });
    _emit({
      'op': 'device_compromised',
      'device': report.device,
      'report': report.toJson(),
      'markdown': report.toMarkdown(),
    });
    return report;
  }

  /// A guided rotation of each reachable vault, prepared in one write of
  /// the primary: a new key file, and a new repository key for a `.tsmx`
  /// vault under a shared key (one per repository and old key; a
  /// per-device vault lost the device's slot with the revocation), the
  /// primary prepared last. A
  /// shared vault (its members re-key it on the Sharing screen), a vault
  /// whose rotation runs already and one the primary does not list are
  /// named with why.
  Future<TomSecretsCompromiseReport> _compromiseRotations(
    TomSecretsCompromiseReport report,
  ) async {
    final primary = _vaults.primary;
    final trust = _trust;
    if (primary == null || trust == null) return report;
    final primaryName = _vaults.primaryName ?? '';
    final list = TomSecretsPrimaryVaults(primary.file);
    final rotations = TomSecretsRotations(primary.file);
    final held = _vaults.primaryHeldKeys();
    final started = <String>[];
    final skipped = <String, String>{};
    final newOuter = <String, String>{};
    final order = [
      for (final v in report.reachable)
        if (v != primaryName) v,
      if (report.reachable.contains(primaryName)) primaryName,
    ];
    for (final name in order) {
      final isPrimary = name == primaryName;
      final listed = isPrimary ? null : list.byName(name);
      if (!isPrimary && listed == null) {
        skipped[name] = 'the primary does not list it';
        continue;
      }
      final location = isPrimary ? primary.locator : listed!.locator;
      if (!isPrimary && _vaults.kindOf(name) == TomSecretsVaultKind.shared) {
        skipped[name] = 'a shared vault: re-key it on the Sharing screen';
        continue;
      }
      final oldOuter = isPrimary ? held.outerKey : listed!.outerKey;
      // A per-device vault (format 2) has no shared repository key: the
      // revocation rewrote it without the device's slot.
      final outer =
          location.endsWith(tomSecretsOuterSuffix) &&
          TomSecretsOuterKeyText.parse(oldOuter).recovery == null;
      final repository = tomSecretsRepositoryOf(location);
      if (rotations.of(TomSecretsRotationKind.vaultKeys, name) != null ||
          rotations.of(TomSecretsRotationKind.repositoryKey, repository) !=
              null) {
        skipped[name] = 'a guided rotation of it runs already';
        continue;
      }
      try {
        tomSecretsPrepareGuidedRotation(
          primary.file,
          primaryStore: primaryName,
          primaryLocation: primary.locator,
          primaryOuterKey: held.outerKey,
          store: name,
          newKeyFile: true,
          newRepositoryKey: outer,
          oldKeyFile: isPrimary ? held.keyFile : listed!.keyFile,
          oldOuterKey: oldOuter,
          by: trust.device,
          now: now,
          outerKey: outer
              ? newOuter.putIfAbsent(
                  '$repository|$oldOuter',
                  () => TomSecretsRepositoryKey.generate().toBase64(),
                )
              : null,
        );
        started.add(name);
      } on TomSecretsRotationException catch (e) {
        skipped[name] = e.message;
      } on Object catch (e) {
        skipped[name] = '$e';
      }
    }
    if (started.isNotEmpty) {
      try {
        await savePrimary();
      } on Object catch (e) {
        log.error('compromise_rotation_failed', e);
        return report.copyWith(
          rotationsSkipped: {
            ...skipped,
            for (final n in started) n: 'the primary could not be written',
          },
        );
      }
    }
    return report.copyWith(rotations: started, rotationsSkipped: skipped);
  }

  /// The served entries (by their UUID in this device's vaults), each
  /// vault's in one write, marked for rotation when [mark]; the derivation
  /// sources among the served and derived named for rotation at their
  /// provider either way.
  Future<TomSecretsCompromiseReport> _compromiseMarks(
    TomSecretsCompromiseReport report, {
    required bool mark,
  }) async {
    final resolver = _vaults.resolver;
    if (resolver == null) return report;
    final wanted = {
      for (final s in report.served) ?s.entry,
      for (final d in report.derived) ?d.entry,
    };
    final byStore = <String, List<TomSecretsIndexedEntry>>{};
    for (final store in resolver.stores) {
      for (final e in store.entries) {
        if (wanted.contains(e.uuid)) {
          byStore.putIfAbsent(store.name, () => []).add(e);
        }
      }
    }
    String nameOf(TomSecretsIndexedEntry e) =>
        '${e.store}/${e.entry.label ?? e.uuid}';
    final sources = <String>[
      for (final entries in byStore.values)
        for (final e in entries)
          if (TomSecretsDerivationSource.isSource(e.entry))
            '${nameOf(e)} (${_sourceKind(e.entry)})',
    ];
    final marked = <String>[];
    final skipped = <String, String>{};
    final servedUuids = {for (final s in report.served) ?s.entry};
    if (mark) {
      final today = now.toUtc();
      for (final MapEntry(key: store, value: entries) in byStore.entries) {
        final uuids = {
          for (final e in entries)
            if (servedUuids.contains(e.uuid)) e.uuid,
        };
        if (uuids.isEmpty) continue;
        try {
          await _serial(
            () => _vaults.edit(store, (file) {
              for (final entry in file.body.rootGroup.getAllEntries()) {
                if (uuids.contains(tomSecretsUuidHex(entry.uuid))) {
                  tomSecretsMarkForRotation(entry, today);
                }
              }
            }),
          );
          marked.addAll([
            for (final e in entries)
              if (uuids.contains(e.uuid)) nameOf(e),
          ]);
        } on Object catch (e) {
          log.error('compromise_mark_failed', e);
          for (final x in entries) {
            if (uuids.contains(x.uuid)) {
              skipped[nameOf(x)] = 'its vault could not be written';
            }
          }
        }
      }
    }
    for (final s in report.served) {
      if (s.entry == null ||
          !byStore.values.any((l) => l.any((e) => e.uuid == s.entry))) {
        if (mark) skipped[s.ref] = 'not in a vault this device holds';
      }
    }
    return report.copyWith(
      marked: marked,
      markedSkipped: skipped,
      sources: sources,
    );
  }

  static String _sourceKind(KdbxEntry entry) {
    try {
      return TomSecretsDerivationSource.of(entry)?.kind.wireName ?? 'source';
    } on Object {
      return 'source';
    }
  }

  /// **[C]** Ends the device change [changeId] this device prepared without
  /// carrying it out; whether one waited.
  bool cancelDeviceChange(String changeId) =>
      _approvals?.cancelDeviceChange(changeId) ?? false;

  /// Carries out the approved device change [signed]: what it changes in
  /// the trust material and the primary's device records, then every
  /// format-2 vault written again with the devices of the moment.
  Future<void> _applyDeviceChange(Map<String, Object?> signed) async {
    final trust = _trust;
    final primary = _vaults.primary;
    final changeId = signed['id']! as String;
    final device = signed['device']! as String;
    final action = TomSecretsDeviceChangeAction.of(
      signed['action'] as String?,
    )!;
    void emit(String state, [Map<String, Object?> more = const {}]) => _emit({
      'op': 'device_change',
      'changeId': changeId,
      'action': action.name,
      'device': device,
      'state': state,
      ...more,
    });
    if (trust == null || primary == null) {
      emit('failed', {'reason': 'locked'});
      return;
    }
    final records = TomSecretsDeviceRecords(primary.file);
    // A server in server mode: its key file goes with it (protocol.md 6.10).
    final server =
        action == TomSecretsDeviceChangeAction.revoke &&
        (records.byDevice(device)?.serverMode ?? false);
    // "This device was compromised" (protocol.md 6.13): its grants revoked
    // and the record marked in the same write of the primary.
    final plan = _compromisePlans.remove(changeId);
    var grantsRevoked = 0;
    switch (action) {
      case TomSecretsDeviceChangeAction.revoke:
        trust.approvers.removeWhere((a) => a.device == device);
        trust.hosts.removeWhere((h) => h.host == device);
        await writeTrust();
        records.revoke(
          device,
          now,
          approval: signed,
          compromised: plan != null,
        );
        if (plan != null && server) {
          // Its grants live in its key file, deleted below.
          grantsRevoked =
              (await _approvals?.listGrants(device) ?? const []).length;
        } else if (plan != null) {
          final grants = await _approvals?.listGrants(device) ?? const [];
          final ids = [
            for (final g in grants)
              if (g['id'] is String)
                (host: device, grantId: g['id']! as String),
          ];
          await _approvals?.revokeGrants(ids, by: 'compromised', save: false);
          grantsRevoked = ids.length;
        }
      case TomSecretsDeviceChangeAction.slot:
        final record = records.byDevice(device);
        if (record != null) {
          records.put(record.copy(outerKey: signed['outerKey']));
        }
      case TomSecretsDeviceChangeAction.forget:
        trust.approvers.removeWhere((a) => a.device == device);
        trust.hosts.removeWhere((h) => h.host == device);
        await writeTrust();
        records.remove(device);
    }
    try {
      await savePrimary();
    } on Object catch (e) {
      log.error('device_change_failed', e);
      emit('failed', {'reason': 'save'});
      return;
    }
    await _approvals?.reload();
    _approverLinks?.refresh();
    _relayLinkHost?.refresh();
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: {
          'kind': 'device-change',
          'exe': 'device change approved by ${signed['approver']}',
        },
        refs: [_deviceChangeRef(action, device, signed['outerKey'])],
        outcome: 'device_change',
        approver: signed['approver'] as String?,
      ),
    );
    final memberOf = records.byDevice(device)?.group;
    if (server && memberOf != null) {
      // A member of a server group (protocol.md 6.28): the group's file is
      // written again without its slot; the other members keep serving.
      try {
        await _removeGroupMember(memberOf, device, compromised: plan != null);
      } on Object catch (e) {
        log.error('group_member_remove_failed', e);
      }
    } else if (server) {
      try {
        await _atControl(
          device,
          (root) => _serial(
            () => _vaults.writeBesidePrimary(
              tomSecretsHostKeysPath(device),
              null,
              root: root,
            ),
          ),
        );
        log.info('host_keys_deleted', {'host': device});
      } on Object catch (e) {
        log.error('host_keys_delete_failed', e);
      }
    }
    final rewritten = await rewriteSlotVaults();
    // A server realm (protocol.md 9.8): the server refuses the device at
    // once, its keys out of the realm's device lists.
    var unlisted = 0;
    if (action != TomSecretsDeviceChangeAction.slot) {
      try {
        unlisted = await _unlistStoreDevice(device);
      } on Object catch (e) {
        log.error('store_device_unlist_failed', e);
      }
      // [D] A server listed by its slot key in tsm: vaults (6.17).
      await _unlistServerEverywhere(device);
    }
    log.info('device_changed', {
      'action': action.name,
      'by': signed['by'],
      'rewritten': rewritten.length,
    });
    emit('done', {
      'approver': signed['approver'],
      'rewritten': rewritten,
      if (unlisted > 0) 'storeLists': unlisted,
    });
    if (plan != null) {
      await _finishCompromise(plan, grantsRevoked: grantsRevoked);
    }
  }

  /// The audit reference of a device change: `<action>: <device>`, and for
  /// a device key set by hand its id (`slot: laptop (device key <id>)`),
  /// which the device's own status shows.
  static String _deviceChangeRef(
    TomSecretsDeviceChangeAction action,
    String device,
    Object? outerKey,
  ) {
    final ref = '${action.name}: $device';
    if (action != TomSecretsDeviceChangeAction.slot || outerKey is! String) {
      return ref;
    }
    try {
      return '$ref (device key '
          '${TomSecretsSlotPublicKey.fromBase64(outerKey).keyIdHex})';
    } on Object {
      return ref;
    }
  }

  /// The device records of the primary (`pair.list`).
  List<TomSecretsDeviceRecord> get pairedDevices {
    final primary = _vaults.primary;
    return primary == null
        ? const []
        : TomSecretsDeviceRecords(primary.file).list();
  }

  /// Writes the service's own edits of the primary (grants, revocations,
  /// approval records, their last use). When the remote cannot be reached
  /// or refuses the token, the edits stay in the held copy, in effect on
  /// this host, and the next refresh delivers them
  /// ([TomSecretsVaultSet.primaryWritePending]); that is no failure of the
  /// change itself. Any other failure is thrown.
  @override
  Future<void> savePrimary() async {
    // Server mode holds no primary: nothing of it is written.
    if (_vaults.primary == null) return;
    // In turn with the refresh and the saves: they share the primary's
    // held copy and, for a `github:` primary, its unit.
    final String revision;
    try {
      revision = await _serial(() {
        // [D] One entry per device and no history of earlier pairings' keys
        // (a primary written before a pairing replaced them, or a merge
        // that kept another copy's older state): cleaned in the write that
        // goes out anyway, never a write of its own.
        if (_vaults.primary case final primary?) {
          TomSecretsDeviceRecords(primary.file).compact();
        }
        return _tellingStates(_vaults.writePrimary);
      });
    } on Object catch (e) {
      if (!_vaults.primaryWritePending || tomSecretsFetchFailureOf(e) == null) {
        rethrow;
      }
      log.info('primary_write_pending', {'code': e.runtimeType.toString()});
      return;
    }
    // The service's own write (grants, their last use): an attached app sees
    // the new revision.
    _emit({
      'op': 'store_changed',
      'store': _vaults.primaryName,
      'revision': revision,
    });
  }

  @override
  Future<void> writeTrust() => _device!.writeTrust(_trust!);

  /// The highest version this device has seen of each vault (protocol.md
  /// 6.8), by locator.
  Map<String, int> get knownVaultVersions => _vaults.knownVersions.all;

  @override
  Set<String> get rememberedRevocations => _device?.revokedGrants ?? const {};

  @override
  Future<void> rememberRevocations(Iterable<String> ids) async {
    await _device?.rememberRevoked(ids);
  }

  /// The device settings of `settings.get` (protocol.md 6.3): the settings,
  /// the command-line approval switch, the stores the primary names and
  /// which of the open ones are development vaults (the unusual-use alerts
  /// an approver computes, 7.8).
  @override
  Map<String, Object?> settingsReport() {
    final stores = [
      ?_vaults.primaryName,
      for (final k in _vaults.listed) k.name,
      for (final k in _vaults.unserved) k.name,
    ];
    return {
      'device': settings.toJson(),
      'cliApprovals': _trust?.cliApprovals ?? false,
      'stores': stores,
      'development': [
        for (final s in stores)
          if (_vaults.kindOf(s) == TomSecretsVaultKind.development) s,
      ],
    };
  }

  /// Checks [device] (a `settings.set`'s `device`, from the admin endpoint
  /// or a trusted approver over the approval link) and writes it: the
  /// types and ranges ([tomSecretsSettingsProblem]), and served stores the
  /// primary names. The quick unlock's switch is kept as it is (it follows
  /// the PIN). Throws [TomSecretsSettingsRefused] for a change it cannot
  /// take; logs who made it ([by]).
  @override
  Future<TomSecretsSettingsChange> changeSettings(
    Object? device, {
    required String by,
  }) async {
    if (device is! Map) {
      throw const TomSecretsSettingsRefused(
        'malformed',
        'settings',
        'device is an object',
      );
    }
    final map = device.cast<String, Object?>();
    final problem = tomSecretsSettingsProblem(map);
    if (problem != null) {
      throw TomSecretsSettingsRefused('malformed', 'settings', problem);
    }
    final known = {for (final s in settingsReport()['stores']! as List) '$s'};
    final served = map['servedStores'];
    if (served is List) {
      final unknown = [
        for (final s in served)
          if (!known.contains(s)) '$s',
      ];
      if (unknown.isNotEmpty) {
        throw TomSecretsSettingsRefused(
          'not_found',
          'store',
          'the primary vault lists no store ${unknown.join(', ')} '
              '(it lists ${known.join(', ')})',
        );
      }
    }
    // A dev-server serves development vaults only (protocol.md 6.12).
    if (served is List &&
        securityProfile == TomSecretsSecurityProfile.devServer) {
      final other = [
        for (final s in served)
          if (_vaults.kindOf('$s') != TomSecretsVaultKind.development) '$s',
      ];
      if (other.isNotEmpty) {
        throw TomSecretsSettingsRefused(
          'denied',
          'profile',
          'this device runs the dev-server profile and serves development '
              'vaults only, not ${other.join(', ')}',
        );
      }
    }
    final old = settings.toJson();
    final value = TomSecretsDeviceSettings.fromJson(
      map,
    ).withQuickUnlockPin(settings.quickUnlockPin);
    // The browser extension's development build is admitted by a development
    // build only (protocol.md 5.5): a release build says so rather than keep
    // a switch it never honours.
    if (value.browserDevelopmentExtension &&
        !settings.browserDevelopmentExtension &&
        !config.developmentBuild) {
      throw const TomSecretsSettingsRefused(
        'denied',
        'release_build',
        'a release build never admits the browser extension\'s development '
            'build; use a development build (-Dtsm.development=true)',
      );
    }
    final changed = [
      for (final k in {...old.keys, ...value.toJson().keys})
        if (k != 'memoryOnlyApplied' &&
            jsonEncode(old[k]) != jsonEncode(value.toJson()[k]))
          k,
    ]..sort();
    final later = await writeSettings(value);
    log.info('settings', {'nextUnlock': later.length, 'by': by});
    return TomSecretsSettingsChange(changed: changed, nextUnlock: later);
  }

  /// Writes [value] as the device settings (`settings.set`) and applies what
  /// can change while unlocked: the lock policy, the refresh interval and
  /// timer, the timeouts (read when used), the offline cache and the
  /// reminder period. Answers the settings that apply at the next unlock
  /// (the stores served, the default environment, the approval link).
  Future<List<String>> writeSettings(TomSecretsDeviceSettings value) async {
    final old = settings;
    // The app writes the settings it shows, which carry no marker: they
    // have taken the in-memory default as these did.
    if (!value.memoryOnlyApplied) {
      value = TomSecretsDeviceSettings.fromJson({
        ...value.toJson(),
        'memoryOnlyApplied': true,
      });
    }
    await _device!.write(value);
    return _applySettings(old, value);
  }

  /// Applies what of [value] can change while unlocked (see
  /// [writeSettings]); answers the settings that apply at the next unlock.
  Future<List<String>> _applySettings(
    TomSecretsDeviceSettings old,
    TomSecretsDeviceSettings value,
  ) async {
    _vaults.keepUnwrittenSaves = !value.offlineCache;
    // The `security.*` switches tighten the profile's relaxations at once.
    if (!isLocked) await _applyProfile();
    if (old.offlineCache && !value.offlineCache) {
      // Turned off: no vault file stays on the disk.
      final files = await _offlineCache.wipe();
      log.info('offline_cache_removed', {'files': files, 'why': 'setting'});
    } else if (!old.offlineCache && value.offlineCache) {
      // Turned on: the copies held now go to the disk at once, the primary
      // among them (the next unlock reads it before the settings).
      log.info('offline_cache_filled', {'files': await _fillOfflineCache()});
    }
    if (!config.realmEngine) _lockTimer.update(value.serviceLock);
    if (old.remoteAdmin != value.remoteAdmin) {
      await _setRemoteAdmin(value.remoteAdmin);
    }
    _vaults.refreshInterval = Duration(
      minutes: value.refreshMinutes > 0 ? value.refreshMinutes : 5,
    );
    if (value.refreshMinutes > 0 && _refreshTimer == null) {
      _refreshTimer = Timer.periodic(
        config.refreshTick,
        (_) => unawaited(_tick()),
      );
    } else if (value.refreshMinutes <= 0) {
      _refreshTimer?.cancel();
      _refreshTimer = null;
    }
    bool sameList(List<String>? a, List<String>? b) =>
        a == null || b == null ? a == b : a.join('\u0000') == b.join('\u0000');
    return [
      if (!sameList(old.servedStores, value.servedStores)) 'servedStores',
      if (old.servePrimary != value.servePrimary) 'servePrimary',
      if (old.defaultEnvironment != value.defaultEnvironment)
        'defaultEnvironment',
      if (old.approvalLink != value.approvalLink) 'approvalLink',
    ];
  }

  @override
  bool get hasLocalApprover =>
      _realmHost?.hasLocalApprover ??
      _admins.any((a) => a.subscribed && a.isApprover);

  @override
  Future<bool> deliverToHost(String host, Map<String, Object?> message) =>
      _approverLinks?.deliver(host, message) ?? Future.value(false);

  @override
  void waitingChanged() {
    _publishTimer?.cancel();
    _publishTimer = Timer(
      config.waitingPublishDelay,
      () => unawaited(_publishWaiting()),
    );
    final waiting = _approvals?.waitingCodes.isNotEmpty ?? false;
    if (waiting && _waitingRefreshTimer == null) {
      _waitingRefreshTimer = Timer.periodic(
        config.waitingRefresh,
        (_) => unawaited(_refreshForWaiting()),
      );
    } else if (!waiting) {
      _waitingRefreshTimer?.cancel();
      _waitingRefreshTimer = null;
    }
  }

  Timer? _publishTimer;
  Timer? _waitingRefreshTimer;
  bool _refreshingForWaiting = false;

  /// Whether a waiting-requests file of this host may be beside the
  /// primary: true at the start (one left from before is withdrawn at the
  /// first change), then whether the last write published one.
  bool _waitingPublished = true;

  /// Fetches the primary vault while requests wait with an approval code
  /// (protocol.md 7.5): an approval record written for one answers it at
  /// the reload the fetch brings.
  Future<void> _refreshForWaiting() async {
    if (_refreshingForWaiting || isLocked) return;
    _refreshingForWaiting = true;
    try {
      await refresh(primaryNow: true);
    } on Object catch (e) {
      log.error('waiting_refresh_failed', e);
    } finally {
      _refreshingForWaiting = false;
    }
  }

  /// The slot keys the waiting requests are encrypted to: this device's
  /// own and those of the approvers it recorded at pairing, from their
  /// device records (a revoked device or one without a slot key left out).
  Future<({List<TomSecretsSlotPublicKey> keys, int approvers})>
  _waitingReaders() async {
    final out = <TomSecretsSlotPublicKey>[];
    final self = _slots.selfSecret;
    if (self != null) {
      final pair = await TomSecretsSlotKeyPair.fromSecret(self);
      out.add(pair.publicKey);
      pair.dispose();
    }
    if (serverMode) {
      // Server mode: the approvers' slot keys as the key file lists them,
      // for the approvers recorded at pairing with the same approver key.
      var count = 0;
      for (final a
          in _hostKeys?.approvers ?? const <TomSecretsHostApprover>[]) {
        final recorded = trust.approver(a.device);
        if (recorded == null ||
            recorded.approverKey.keyId != a.approverKey.keyId) {
          continue;
        }
        out.add(a.slotKey);
        count++;
      }
      return (keys: out, approvers: count);
    }
    final primary = _vaults.primary;
    if (primary == null) return (keys: out, approvers: 0);
    final approvers = {for (final a in trust.approvers) a.device};
    var count = 0;
    for (final r in TomSecretsDeviceRecords(primary.file).list()) {
      final key = r.outerKey;
      if (!approvers.contains(r.device) || r.isRevoked || key == null) {
        continue;
      }
      try {
        out.add(TomSecretsSlotPublicKey.fromBase64(key));
        count++;
      } on Object {
        // A record whose slot key does not read reads nothing.
      }
    }
    return (keys: out, approvers: count);
  }

  /// Publishes the requests waiting with an approval code beside the
  /// primary vault for this host's approvers, or withdraws the file when
  /// none waits (protocol.md 7.5): a trusted device that cannot reach
  /// this host lists and answers them from there.
  Future<void> _publishWaiting() async {
    final approvals = _approvals;
    if (approvals == null ||
        isLocked ||
        (_vaults.primary == null && !serverMode)) {
      return;
    }
    // A read-only server writes nothing: the link, the relay mailboxes or
    // no route (protocol.md 6.14).
    if (readOnlyServer) {
      await _mailWaiting(approvals);
      return;
    }
    final requests = approvals.publishedRequests;
    try {
      final path = tomSecretsWaitingPath(host);
      if (requests.isEmpty) {
        if (!_waitingPublished) return;
        await _serial(() => _vaults.writeBesidePrimary(path, null));
        _waitingPublished = false;
        log.info('waiting_withdrawn', {});
        return;
      }
      final readers = await _waitingReaders();
      if (readers.approvers == 0) {
        log.info('waiting_unpublished', {'reason': 'no_approver_slot_key'});
        return;
      }
      final bytes = await tomSecretsSealWaiting(
        host: host,
        requests: requests,
        published: now,
        signer: await trust.approverKey(),
        readers: readers.keys,
        realm: realmUid,
      );
      await _serial(() => _vaults.writeBesidePrimary(path, bytes));
      _waitingPublished = true;
      log.info('waiting_published', {'requests': requests.length});
    } on Object catch (e) {
      log.error('waiting_publish_failed', e);
    }
  }

  /// The relays each server's key file names (protocol.md 6.14), from the
  /// last read or write of it: where this device reads its mailbox.
  final Map<String, Set<String>> _hostMailRelays = {};

  /// The waiting requests read-only servers put into this device's
  /// mailboxes, by host, as last sent (withdrawals taken out).
  final Map<String, TomSecretsWaitingList> _mailboxWaiting = {};

  DateTime? _mailboxReadAt;
  Future<void>? _mailboxReading;
  Timer? _mailboxTimer;

  /// The servers' own GitHub tokens (their reach and expiry) as their key
  /// files said when last read or written: the key-expiry reminders name
  /// each server and its token (protocol.md 6.14).
  final Map<String, TomSecretsServerToken> _hostServerTokens = {};

  void _noteMailRelays(String host, TomSecretsHostKeys keys) {
    final token = keys.server?.token;
    if (token == null) {
      _hostServerTokens.remove(host);
    } else {
      _hostServerTokens[host] = token;
    }
    // A group's members, each with its own token (protocol.md 6.28).
    for (final m in keys.members) {
      final own = m.token;
      if (own == null || !m.active) {
        _hostServerTokens.remove(m.device);
      } else {
        _hostServerTokens[m.device] = own.reachToken();
      }
    }
    _hostMailRelays[host] = {
      for (final r
          in keys.server?.relays ?? const <TomSecretsServerRelayGrant>[])
        r.relay,
    };
  }

  /// Reads this device's relay mailboxes on every relay a server it
  /// approves for names (protocol.md 6.14): waiting requests go to the
  /// approval watch, withdrawals take them out, audit batches into the
  /// audit intake (acknowledged in the server's key file); each item
  /// deleted once taken. At each sync, while the approval watch asks (at
  /// most every [throttle]) and every 20 seconds while a request it knows
  /// waits. Failures are logged; nothing is thrown.
  Future<void> readMailboxes({Duration? throttle}) {
    final at = _mailboxReadAt;
    if (throttle != null && at != null && now.difference(at) < throttle) {
      return Future.value();
    }
    return _mailboxReading ??= _readMailboxesNow().whenComplete(
      () => _mailboxReading = null,
    );
  }

  Future<void> _readMailboxesNow() async {
    final primary = _vaults.primary;
    if (primary == null || serverMode || isLocked) return;
    _mailboxReadAt = now;
    final servers = [
      for (final r in TomSecretsDeviceRecords(primary.file).list())
        if (r.serverMode &&
            !r.isRevoked &&
            r.group == null &&
            trust.host(r.device) != null)
          r.device,
    ];
    for (final h in servers) {
      if (_hostMailRelays.containsKey(h)) continue;
      try {
        await _readHostKeysOf(h);
      } on Object catch (e) {
        _hostMailRelays[h] = const {};
        log.info('mailbox_relays_unknown', {
          'host': h,
          'error': e.runtimeType.toString(),
        });
      }
    }
    // Enrollment requests posted to a tsm server or written into a
    // writable group's control location (protocol.md 6.27).
    await _readStoreEnrollments();
    await _readControlEnrollments();
    final relays = {
      for (final h in servers) ...?_hostMailRelays[h],
      // The groups' relays: their members' mail and enrollment requests.
      ...await _groupMailRelays(),
    };
    final pair = relays.isEmpty ? null : await _selfSlot();
    if (pair != null) {
      final me = await tomSecretsSlotMemberKey(pair);
      try {
        for (final relay in relays) {
          try {
            final r = await linkRelay(relay);
            for (final entry in await r.list(me)) {
              await _takeMail(r, me, entry.itemId);
            }
          } on Object catch (e) {
            log.info('mailbox_read_failed', {
              'relay': relay,
              'error': e.runtimeType.toString(),
            });
          }
        }
      } finally {
        me.dispose();
        pair.dispose();
        _scheduleMailboxReads();
      }
    }
    // Members a policy admitted that left (protocol.md 6.27), after their
    // mail: an audit batch waiting in a mailbox shows a member alive.
    await cleanStaleMembers();
  }

  /// Takes the item [itemId] of this device's mailbox on [relay] and
  /// deletes it (one that does not open or names no server of this device
  /// is deleted too: nothing else reads it).
  Future<void> _takeMail(
    TomSecretsRelay relay,
    TomSecretsMemberKey me,
    String itemId,
  ) async {
    try {
      final mail = await tomSecretsOpenServerMail(
        await relay.fetch(me, itemId),
        me: me,
      );
      // An enrollment request (protocol.md 6.27) comes from a machine no
      // approver knows yet: its own signatures and proof decide.
      if (mail.kind == TomSecretsServerMailKind.enroll) {
        await _takeEnrollMail(mail);
        await relay.delete(me, itemId);
        return;
      }
      final hostKey = _auditHostKey(mail.host);
      if (hostKey == null ||
          (trust.host(mail.host) == null &&
              _groupOfServer(mail.host) == null)) {
        log.info('mail_refused', {'reason': 'unknown_host'});
      } else {
        await _takeServerMail(mail, hostKey);
      }
    } on TomSecretsServerMailException catch (e) {
      log.info('mail_refused', {'reason': e.reason});
    } on TomSecretsWaitingException catch (e) {
      log.info('mail_refused', {'reason': e.reason});
    }
    await relay.delete(me, itemId);
  }

  Future<void> _takeServerMail(
    TomSecretsServerMail mail,
    TomSecretsApproverPublicKey hostKey,
  ) async {
    final h = mail.host;
    switch (mail.kind) {
      case TomSecretsServerMailKind.waiting:
        final list = await tomSecretsVerifyWaiting(
          mail.waiting!,
          host: h,
          hostKey: hostKey,
          realm: realmUid,
        );
        final had = _mailboxWaiting[h];
        // An older list sent before does not replace a newer one.
        if (had == null || !list.published.isBefore(had.published)) {
          _mailboxWaiting[h] = list;
          _emit({'op': 'approval_watch', 'host': h});
        }
        log.info('mail_waiting', {'host': h, 'requests': list.requests.length});
      case TomSecretsServerMailKind.withdrawn:
        final had = _mailboxWaiting[h];
        if (had == null) return;
        final left = [
          for (final r in had.requests)
            if (!mail.approvalIds.contains('${r['approvalId']}')) r,
        ];
        if (left.isEmpty) {
          _mailboxWaiting.remove(h);
        } else {
          _mailboxWaiting[h] = TomSecretsWaitingList(h, had.published, left);
        }
        _emit({'op': 'approval_watch', 'host': h});
      case TomSecretsServerMailKind.audit:
        final taken = await _auditTakeEntries(h, mail.entries, mail.heads);
        await _acknowledgeInKeyFile(h, taken.state.seq);
        log.info('mail_audit', {'host': h, 'seq': taken.state.seq});
      case TomSecretsServerMailKind.enroll:
        await _takeEnrollMail(mail);
    }
  }

  /// Writes this device's acknowledgement of [h]'s audit up to [seq] into
  /// its key file (`server.auditAcks`), which a read-only server reads:
  /// nothing else tells it (protocol.md 6.14).
  Future<void> _acknowledgeInKeyFile(String h, int seq) async {
    if (seq <= 0) return;
    try {
      await updateServerKeys(h, (keys) async {
        final had = keys.server ?? const TomSecretsHostKeysServer();
        final next = had.acknowledged(trust.device, seq);
        return identical(next, had) ? keys : keys.withServer(next);
      }, create: false);
    } on Object catch (e) {
      log.info('audit_ack_failed', {
        'host': h,
        'error': e.runtimeType.toString(),
      });
    }
  }

  /// Every 20 seconds while a request read from a mailbox waits; none
  /// otherwise.
  void _scheduleMailboxReads() {
    final waiting = _mailboxWaiting.values.any(
      (l) => l.current(now).isNotEmpty,
    );
    if (waiting && _mailboxTimer == null) {
      _mailboxTimer = Timer.periodic(
        config.waitingRefresh,
        (_) => unawaited(readMailboxes()),
      );
    } else if (!waiting) {
      _mailboxTimer?.cancel();
      _mailboxTimer = null;
    }
  }

  /// The requests [watched] published for its approvers (protocol.md 7.5,
  /// `approvals.watch`): read beside the primary vault, opened with this
  /// device's slot key and taken only when [watched]'s approver key (its
  /// device record) signed them; the ones still waiting. Throws
  /// [TomSecretsSaveException] (`not_found`, `denied`, the store states).
  Future<TomSecretsWaitingList?> watchApprovals(String watched) async {
    // A member of a server group needs no pairing with this device: the
    // group's approvers answer it (protocol.md 6.28).
    if (trust.host(watched) == null && _groupOfServer(watched) == null) {
      throw TomSecretsSaveException(
        'not_found',
        'this device approves for no host $watched',
      );
    }
    final primary = _vaults.primary;
    final record = primary == null
        ? null
        : TomSecretsDeviceRecords(
            primary.file,
          ).list().where((r) => r.device == watched).firstOrNull;
    final hostKey = record?.approverKey;
    if (hostKey == null) {
      throw TomSecretsSaveException(
        'not_found',
        'the primary vault holds no approver key of $watched',
        reason: 'no_host_key',
      );
    }
    final self = _slots.selfSecret;
    if (self == null) {
      throw TomSecretsSaveException(
        'denied',
        'this device has no device key to read the waiting requests with',
        reason: 'no_slot_key',
      );
    }
    final String path;
    try {
      path = tomSecretsWaitingPath(watched);
    } on ArgumentError {
      throw TomSecretsSaveException(
        'malformed',
        'no host name',
        reason: 'host',
      );
    }
    // A read-only server's requests come through the relay mailboxes.
    await readMailboxes(throttle: const Duration(seconds: 5));
    final mailed = _mailboxWaiting[watched];
    final file = await _atControl(
      watched,
      (root) => _vaults.readBesidePrimary(path, root: root),
    );
    if (file == null) return mailed;
    final pair = await TomSecretsSlotKeyPair.fromSecret(self);
    try {
      return await tomSecretsOpenWaiting(
        file.bytes,
        host: watched,
        secret: pair,
        hostKey: TomSecretsApproverPublicKey.fromJson(hostKey),
        realm: realmUid,
      );
    } on TomSecretsWaitingException catch (e) {
      throw TomSecretsSaveException('denied', e.message, reason: e.reason);
    } finally {
      pair.dispose();
    }
  }

  // ── The audit chain (protocol.md 7.7) ─────────────────────────────────

  /// Whether entries were added or a head signed since the last ship.
  bool _auditChanged = false;
  Timer? _auditPushTimer;

  /// New entries (or a head): sent to the connected approvers within
  /// [TomSecretsServiceConfig.auditPushDelay], several at once.
  void _auditEntriesCame() {
    _auditChanged = true;
    if (_auditTimer == null) return; // Not shipping (beside a standalone).
    _auditPushTimer ??= Timer(config.auditPushDelay, () {
      _auditPushTimer = null;
      if (isLocked) return;
      unawaited(
        (_approvals?.pushAudit() ?? Future<void>.value()).catchError(
          (Object e) => log.error('audit_push_failed', e),
        ),
      );
    });
  }

  /// Adds [record] to the audit log, or keeps it until the log opens
  /// (while locked: a failed unlock); at most 1,000 are kept.
  void auditAdd(TomSecretsAuditRecord record) {
    if (record.outcome.startsWith('enroll')) {
      metrics.enrollment(record.outcome);
    }
    final audit = _audit;
    if (audit != null) {
      audit.add(record);
      return;
    }
    if (_auditPending.length < 1000) _auditPending.add(record);
  }

  /// Whether [record] stays on this device, outside the shipped chain: on
  /// a device whose profile keeps development records local
  /// (`security.auditShipDevelopment: false`, `dev-workstation` only), a
  /// record whose every reference is in a development vault.
  bool _auditLocalOnly(TomSecretsAuditRecord record) {
    if (!profileRelaxations.contains(
          TomSecretsProfileRelaxation.keepDevelopmentAuditLocal,
        ) ||
        record.refs.isEmpty) {
      return false;
    }
    for (final ref in record.refs) {
      final store = _ClientSession._storeOf(ref);
      if (store == null ||
          _vaults.kindOf(store) != TomSecretsVaultKind.development) {
        return false;
      }
    }
    return true;
  }

  /// The audit's minute: the head signed when due, what is new sent to the
  /// connected approvers, the repository shipped to or collected from every
  /// [TomSecretsServiceConfig.auditRepoInterval], the alerts looked at.
  Future<void> _auditTick() async {
    if (_auditTicking || isLocked) return;
    _auditTicking = true;
    try {
      final audit = _audit;
      if (audit == null) return;
      final head = await audit.maybeSign(host, () => trust.approverKey());
      if (head != null || _auditChanged) {
        _auditChanged = false;
        await _approvals?.pushAudit();
      }
      final repoAt = _auditRepoAt;
      if (repoAt == null ||
          now.difference(repoAt) >= config.auditRepoInterval) {
        _auditRepoAt = now;
        await _auditShipToRepository();
        await _auditCollect();
      }
      await _auditAlerts();
    } on Object catch (e) {
      log.error('audit_tick_failed', e);
    } finally {
      _auditTicking = false;
    }
  }

  /// Runs the audit's work now (tests, and `audit.ship`), the repository
  /// included.
  Future<void> auditNow() async {
    _auditRepoAt = null;
    await _audit?.maybeSign(host, () => trust.approverKey(), force: true);
    _auditChanged = true;
    await _auditTick();
  }

  /// Whether this device has approvers its audit goes to.
  bool get _hasAuditApprovers =>
      _trust?.approvers.any((a) => a.device != host) ?? false;

  /// The entries since the last acknowledged or shipped one, into
  /// `hosts/<host>.audit/<from>-<to>.tsmx` beside the primary vault, while
  /// no approver is connected over the link; and the batches written
  /// before that are gone (an approver took and deleted them) counted as
  /// acknowledged. A heartbeat head alone goes at most every 6 hours.
  Future<void> _auditShipToRepository() async {
    final audit = _audit;
    if (audit == null ||
        !_hasAuditApprovers ||
        (_vaults.primary == null && !serverMode)) {
      return;
    }
    // A read-only server: the relay mailboxes instead (protocol.md 6.14).
    if (readOnlyServer) {
      await _mailAudit(audit);
      return;
    }
    final extra = {...audit.extra};
    final files = <String, Object?>{
      ...((extra['repoFiles'] as Map?) ?? const {}).cast<String, Object?>(),
    };
    // Batches an approver took: acknowledged.
    if (files.isNotEmpty) {
      final present = await _vaults.listBesidePrimary(
        tomSecretsAuditFolder(host),
      );
      var acked = 0;
      for (final MapEntry(key: path, value: to) in [...files.entries]) {
        if (!present.containsKey(path)) {
          files.remove(path);
          if (to is int && to > acked) acked = to;
        }
      }
      if (acked > 0) await audit.acknowledge(acked);
    }
    if (_approvals?.hasApproverLinks ?? false) {
      extra['repoFiles'] = files;
      audit.extra = extra;
      return;
    }
    final shipped = extra['repoSeq'] is int ? extra['repoSeq']! as int : 0;
    final from = shipped > audit.acked ? shipped : audit.acked;
    final entries = await audit.entriesAfter(from);
    final heads = audit.headsAfter(from);
    final lastWrite = DateTime.tryParse('${extra['repoWritten']}');
    final newestHead = heads.isEmpty
        ? null
        : TomSecretsAuditHead.parse(heads.last)?.time;
    final headWritten = DateTime.tryParse('${extra['repoHead']}');
    final heartbeatDue =
        newestHead != null &&
        (headWritten == null || newestHead.isAfter(headWritten)) &&
        (lastWrite == null ||
            now.difference(lastWrite) >= const Duration(hours: 6));
    if (entries.isEmpty && !heartbeatDue) {
      extra['repoFiles'] = files;
      audit.extra = extra;
      return;
    }
    final readers = await _waitingReaders();
    if (readers.approvers == 0) {
      log.info('audit_unshipped', {'reason': 'no_approver_slot_key'});
      return;
    }
    final batch = await tomSecretsSealAuditBatch(
      host: host,
      entries: entries,
      heads: heads,
      readers: readers.keys,
    );
    await _serial(() => _vaults.writeBesidePrimary(batch.path, batch.bytes));
    final to = entries.isEmpty ? from : entries.last.seq;
    files[batch.path] = to;
    extra
      ..['repoFiles'] = files
      ..['repoSeq'] = to
      ..['repoWritten'] = now.toUtc().toIso8601String();
    if (newestHead != null) extra['repoHead'] = newestHead.toIso8601String();
    audit.extra = extra;
    log.info('audit_shipped', {'to': to, 'entries': entries.length});
  }

  /// This device's slot key pair, or null.
  Future<TomSecretsSlotKeyPair?> _selfSlot() async {
    final self = _slots.selfSecret;
    return self == null ? null : TomSecretsSlotKeyPair.fromSecret(self);
  }

  /// The audit batches the hosts this device approves for wrote into their
  /// control locations (beside the primary vault on L0; a moved server's
  /// old place too, until it is cleared): opened, verified, held, and
  /// deleted once held.
  Future<void> _auditCollect() async {
    final inbox = _auditInbox;
    if (inbox == null || (_vaults.primary == null && !serverMode)) return;
    final hosts = [
      for (final h in trust.hosts)
        if (h.host != host) h.host,
    ];
    final primary = _vaults.primary;
    // The members of the groups this device approves for ship their audit
    // into their group's control location (protocol.md 6.28, 7.7).
    if (primary != null && !serverMode) {
      for (final m in await _groupMemberAudits()) {
        if (hosts.contains(m.host)) continue;
        try {
          await _auditCollectAt(m.host, m.root);
        } on TomSecretsSaveException catch (e) {
          log.info('audit_control_unreachable', {
            'host': m.host,
            'kind': e.kind,
          });
        }
      }
    }
    for (final h in hosts) {
      final roots = <String?>{_controlRootOf(h)};
      final from = primary == null
          ? null
          : TomSecretsDeviceRecords(primary.file).byDevice(h)?.controlMovedFrom;
      if (from != null) roots.add(tomSecretsServerRootLocator(from));
      for (final root in roots) {
        try {
          await _auditCollectAt(h, root);
        } on TomSecretsSaveException catch (e) {
          // One server's control location out of reach holds up no other.
          if (root == null) rethrow;
          log.info('audit_control_unreachable', {'host': h, 'kind': e.kind});
        }
      }
    }
  }

  /// Per host and folder, the batches (path → revision) sealed without a
  /// slot for this device: written before it was the host's approver
  /// (protocol.md 7.7; those records are its approvers' of that time).
  final Map<String, Map<String, String>> _auditNoSlot = {};

  /// [_auditCollect] for the host [h] in the folder of [root] (null: beside
  /// the primary).
  Future<void> _auditCollectAt(String h, String? root) async {
    final pair = await _selfSlot();
    if (pair == null) return;
    try {
      final Map<String, String> files;
      try {
        files = await _vaults.listBesidePrimary(
          tomSecretsAuditFolder(h),
          root: root,
        );
      } on ArgumentError {
        return;
      }
      final batches = [
        for (final path in files.keys)
          if (tomSecretsAuditBatchRange(path) case final r?)
            (path: path, range: r),
      ]..sort((a, b) => a.range.from.compareTo(b.range.from));
      final held = <String>[];
      // [D] Batches sealed before this device was an approver hold no slot
      // for it and never will: skipped (by their revision) without being
      // read again, one line naming how many there are.
      final notForUs = _auditNoSlot.putIfAbsent('$h ${root ?? ''}', () => {});
      notForUs.removeWhere((path, _) => !files.containsKey(path));
      var newlyNotForUs = 0;
      for (final b in batches) {
        if (notForUs[b.path] == files[b.path]) continue;
        final file = await _vaults.readBesidePrimary(b.path, root: root);
        if (file == null) continue;
        try {
          final opened = await tomSecretsOpenAuditBatch(
            file.bytes,
            host: h,
            path: b.path,
            secret: pair,
          );
          final taken = await _auditTakeEntries(
            h,
            opened.entries,
            opened.heads,
          );
          if (taken.state.seq >= b.range.to) held.add(b.path);
        } on TomSecretsAuditException catch (e) {
          if (e.reason == 'no_slot') {
            notForUs[b.path] = files[b.path]!;
            newlyNotForUs++;
          } else {
            log.info('audit_batch_refused', {'host': h, 'reason': e.reason});
          }
        }
      }
      if (newlyNotForUs > 0) {
        log.info('audit_batches_not_for_this_device', {
          'host': h,
          'batches': newlyNotForUs,
        });
      }
      if (held.isNotEmpty) {
        await _serial(() => _vaults.deleteBesidePrimary(held, root: root));
        log.info('audit_collected', {'host': h, 'batches': held.length});
      }
    } finally {
      pair.dispose();
    }
  }

  /// [host]'s approver key, from its device record in the primary (the
  /// key file's approvers in server mode do not sign hosts' audits).
  TomSecretsApproverPublicKey? _auditHostKey(String host) {
    final primary = _vaults.primary;
    if (primary == null) return null;
    final record = TomSecretsDeviceRecords(
      primary.file,
    ).list().where((r) => r.device == host).firstOrNull;
    final key = record?.approverKey;
    if (key == null) return null;
    try {
      return TomSecretsApproverPublicKey.fromJson(key);
    } on Object {
      return null;
    }
  }

  Future<TomSecretsAuditTaken> _auditTakeEntries(
    String host,
    List<TomSecretsAuditEntry> entries,
    List<Map<String, Object?>> heads,
  ) async {
    final taken = await _auditInbox!.take(
      host,
      entries,
      heads,
      hostKey: _auditHostKey(host),
      now: now,
    );
    if (taken.added > 0) {
      log.info('audit_taken', {'host': host, 'entries': taken.added});
      _hostHardening.remove(host);
    }
    if (taken.brokeNow) await _auditAlerts();
    // [D] A server in server mode reports where its approval link listens
    // in its audit (protocol.md 9.8): its approver follows the newest.
    if (!taken.brokeNow) {
      String? reported;
      var said = false;
      for (final e in entries) {
        if (e.record case {
          'outcome': 'link_address',
          'refs': final List<Object?> refs,
        }) {
          reported = refs.isEmpty ? null : '${refs.first}';
          said = true;
        }
      }
      if (said && _followLinkAddress(host, reported)) {
        await writeTrust();
        _approverLinks?.refresh();
      }
      await _takeServerIdentityReports(host, entries);
    }
    // A group member reports the new place of a moved key file (6.28).
    if (!taken.brokeNow && _groupOfServer(host) != null) {
      for (final e in entries) {
        if (e.record case {
          'outcome': 'control_followed',
          'refs': [final String location, ...],
        }) {
          await memberFollowedGroupControl(host, location);
        }
        // Its versions after an update (protocol.md 6.32).
        if (e.record case {
          'outcome': 'versions',
          'identity': {'versions': final Map<Object?, Object?> versions},
        }) {
          await memberReportedVersions(host, versions.cast());
        }
      }
    }
    return taken;
  }

  @override
  Future<int> auditHeld(String host) async {
    final inbox = _auditInbox;
    if (inbox == null) return 0;
    return (await inbox.state(host, since: now)).seq;
  }

  @override
  Future<int> auditTake(String host, Map<String, Object?> message) async {
    if (_auditInbox == null) return 0;
    final entries = [
      for (final e in (message['entries'] as List?) ?? const [])
        TomSecretsAuditEntry.fromJson((e as Map).cast()),
    ];
    final heads = [
      for (final h in (message['heads'] as List?) ?? const [])
        (h as Map).cast<String, Object?>(),
    ];
    return (await _auditTakeEntries(host, entries, heads)).state.seq;
  }

  @override
  Future<void> auditAcknowledged(String device, int seq) async {
    final audit = _audit;
    if (audit == null || trust.approver(device) == null) return;
    await audit.acknowledge(seq);
    log.info('audit_acknowledged', {'device': device, 'seq': audit.acked});
  }

  /// How long [host] may be behind before its approvers alert: 24 hours,
  /// 7 days on a development profile (its record's verified statement).
  Future<Duration> _auditLagOf(String host) async {
    final primary = _vaults.primary;
    if (primary == null) return tomSecretsAuditLagProduction;
    final verified = await tomSecretsRecordedSecurityProfile(
      host,
      TomSecretsDeviceRecords(primary.file).list(),
      realm: realmUid,
    );
    return (verified?.profile.isDevelopment ?? false)
        ? tomSecretsAuditLagDevelopment
        : tomSecretsAuditLagProduction;
  }

  /// The alerts of the hosts this device approves for, each told once to
  /// the attached apps (`audit_alert`) and logged; one that cleared is
  /// told as cleared.
  Future<void> _auditAlerts() async {
    final inbox = _auditInbox;
    if (inbox == null || isLocked) return;
    Map<String, String>? replaced;
    for (final h in trust.hosts) {
      if (h.host == host) continue;
      final state = await inbox.state(h.host, since: now);
      var alert = state.alert(now, lagAfter: await _auditLagOf(h.host));
      // A group member replaced as cattle (protocol.md 6.28): its audit
      // ends, no gap.
      if (alert?.kind == TomSecretsAuditAlertKind.lag &&
          (replaced ??= (await memberReplacements()).replacedBy).containsKey(
            h.host,
          )) {
        alert = null;
      }
      final kind = alert?.kind.wireName;
      if (kind == _auditAlerted[h.host]) continue;
      if (kind == null) {
        _auditAlerted.remove(h.host);
        emitToApprovers({'op': 'audit_alert', 'host': h.host, 'kind': null});
        continue;
      }
      _auditAlerted[h.host] = kind;
      log.info('audit_alert', {'host': h.host, 'kind': kind});
      emitToApprovers({
        'op': 'audit_alert',
        'host': h.host,
        'kind': kind,
        'message': alert!.message,
      });
    }
  }

  /// What `hosts.state` answers: the key file and store states the hosts
  /// this device approves for last sent over the approval link.
  List<Map<String, Object?>> get hostStates =>
      _approverLinks?.hostStates ?? const [];

  /// What `audit.hosts` answers: per host this device approves for (and
  /// any other it holds a chain of), how far its chain is held and
  /// verified, and its alert.
  Future<List<Map<String, Object?>>> auditHosts() async {
    final inbox = _auditInbox;
    if (inbox == null) return const [];
    final names = {
      for (final h in trust.hosts)
        if (h.host != host) h.host,
      ...await inbox.hosts(),
    }.toList()..sort();
    final replacements = await memberReplacements();
    return [
      for (final name in names)
        await () async {
          final state = await inbox.state(name, since: now);
          var alert = state.alert(now, lagAfter: await _auditLagOf(name));
          final replacedBy = replacements.replacedBy[name];
          if (alert?.kind == TomSecretsAuditAlertKind.lag &&
              replacedBy != null) {
            alert = null;
          }
          final hardening = _hostHardening[name] ??= await () async {
            final records = await inbox.query(
              name,
              from: DateTime.utc(2000),
              to: now,
              outcome: 'hardening',
            );
            return records.isEmpty
                ? const <String>[]
                : records.last.record.refs;
          }();
          return {
            ...state.toJson(),
            if (alert != null)
              'alert': {'kind': alert.kind.wireName, 'message': alert.message},
            // What the server lacked at its last unlock (tsm_vuln28).
            if (hardening.isNotEmpty) 'hardening': hardening,
            // A member as cattle (protocol.md 6.28): who took its place,
            // and whom a new member replaced.
            'replacedBy': ?replacedBy,
            'replaces': ?replacements.replaces[name],
          };
        }(),
    ];
  }

  /// "Verify the audit of [host]": its held chain walked again.
  Future<Map<String, Object?>> auditVerify(String host) async {
    final inbox = _auditInbox;
    if (inbox == null) throw StateError('locked');
    final v = await inbox.verify(host, hostKey: _auditHostKey(host), now: now);
    final state = await inbox.state(host, since: now);
    return {
      'host': host,
      'ok': v.broken == null && v.seq == state.seq,
      'baseSeq': state.baseSeq,
      'seq': v.seq,
      'signedSeq': v.signedSeq,
      'signedTime': ?v.signedTime?.toIso8601String(),
      if (v.broken case final b?) ...{
        'brokenSeq': b.seq,
        'brokenReason': b.reason.wireName,
      },
      if (v.broken == null && v.seq != state.seq) ...{
        'brokenSeq': v.seq + 1,
        'brokenReason': 'gap',
      },
    };
  }

  /// The hosts' audit chains this device holds, while unlocked.
  TomSecretsAuditInbox? get auditInbox => _auditInbox;

  @override
  void emitToApprovers(Map<String, Object?> event) {
    if (_realmHost case final host?) {
      return host.emitToApprovers(_ofRealm(event));
    }
    for (final a in _admins) {
      if (a.subscribed && a.isApprover) a.connection.send(event);
    }
  }

  @override
  TomSecretsAuditLog? get audit => _audit;

  /// Takes the app's edited file of [store] (protocol.md 6.4), tells the
  /// subscribers (`store_changed`) and logs it.
  ///
  /// A re-keyed file (part-key-rotation) is taken as [TomSecretsVaultSet.save]
  /// says: a further vault's with the keys the primary lists for it now, the
  /// primary's with [newKeys]; the primary's new key file and repository
  /// key then replace the old ones in the device keychain, where the unlock
  /// takes them.
  Future<TomSecretsSaveResult> save(
    String store,
    Uint8List stored, {
    String? baseRevision,
    TomSecretsHeldKeys? newKeys,
    Uint8List? recipients,
  }) async {
    final primaryLocator = _vaults.primary?.locator;
    final result = await _serial(
      () => _tellingStates(
        () => _vaults.save(
          store,
          stored,
          baseRevision: baseRevision,
          newKeys: newKeys,
          recipients: recipients,
        ),
      ),
    );
    log.info('save', {
      'store': store,
      'merged': result.merged,
      'conflicts': result.conflicts,
      if (result.rekeyed) 'rekeyed': true,
      if (result.pending) 'pending': true,
    });
    if (result.pending) {
      // Kept in memory (the offline cache is off and the remote cannot be
      // reached): the app reads it back with vaultFile; it is written at the
      // next refresh that reaches the remote.
      _emit({
        'op': 'store_changed',
        'store': store,
        'revision': result.revision,
      });
      return result;
    }
    if (result.rekeyed && newKeys != null && primaryLocator != null) {
      await _keepPrimaryKeys(primaryLocator, newKeys);
      // The servers moved into server mode held the old keys, not these.
      final primary = _vaults.primary;
      if (primary != null &&
          TomSecretsDeviceRecords(primary.file).primaryRekeyed(now)) {
        await savePrimary();
      }
    }
    _emit({'op': 'store_changed', 'store': store, 'revision': result.revision});
    // The primary holds the grants and the approval records.
    if (store == _vaults.primaryName) {
      await _approvals?.reload();
      await _takeNextKeys();
      // The servers' key files follow the primary's vault list.
      await syncServerKeyFiles();
    }
    return result;
  }

  /// **[C]** The service's own edit of [store] (a passkey the browser host
  /// created, protocol.md 5.8): [change] on a copy of the held file, written
  /// as an app's `save` is, the subscribers told (`store_changed`).
  Future<TomSecretsSaveResult> editStore(
    String store,
    void Function(KdbxFile file) change,
  ) async {
    final result = await _serial(
      () => _tellingStates(() => _vaults.edit(store, change)),
    );
    log.info('edit', {'store': store, 'merged': result.merged});
    _emit({'op': 'store_changed', 'store': store, 'revision': result.revision});
    if (store == _vaults.primaryName) await _approvals?.reload();
    return result;
  }
}

/// What makes [device] unacceptable as device settings (`settings.set`), or
/// null: the types and ranges a setting must have. Members it does not know
/// are ignored, as every reader does (protocol.md 8).
String? tomSecretsSettingsProblem(Map<String, Object?> device) {
  String? range(String key, int min, int max) {
    final v = device[key];
    if (v == null) return null;
    if (v is! int || v < min || v > max) return '$key is $min..$max';
    return null;
  }

  String? lock(String key) {
    final v = device[key];
    if (v == null) return null;
    if (v is! Map) return '$key is an object';
    final mode = v['mode'];
    if (mode != null && !TomSecretsLockMode.values.any((m) => m.name == mode)) {
      return '$key.mode is never, idle or osUnlock';
    }
    for (final k in ['idleSeconds', 'maxUnlockedSeconds']) {
      final s = v[k];
      if (s != null && (s is! int || s < 60 || s > 7 * 24 * 3600)) {
        return '$key.$k is 60..604800';
      }
    }
    return null;
  }

  final served = device['servedStores'];
  if (served != null && (served is! List || served.any((s) => s is! String))) {
    return 'servedStores is a list of store names';
  }
  final servePrimary = device['servePrimary'];
  if (servePrimary != null && servePrimary is! bool) {
    return 'servePrimary is true or false';
  }
  final allowed = device['allowedInjectionVariables'];
  if (allowed != null &&
      (allowed is! List ||
          allowed.any(
            (v) => v is! String || !tomSecretsIsInjectionVariable(v),
          ))) {
    return 'allowedInjectionVariables is a list of injection variables '
        '(protocol.md 7.1)';
  }
  for (final key in ['defaultEnvironment', 'approvalLink']) {
    final v = device[key];
    if (v != null && (v is! String || v.isEmpty)) return '$key is a string';
  }
  final link = device['approvalLink'];
  if (link is String) {
    // Port 0: the system picks one (a machine's own tests).
    final problem = tomSecretsApprovalLinkProblem(link, anyPort: true);
    if (problem != null) return problem;
  }
  final remote = device['remoteAdmin'];
  if (remote != null) {
    if (remote is! String || remote.isEmpty) return 'remoteAdmin is a string';
    final problem = tomSecretsRemoteAdminProblem(remote, anyPort: true);
    if (problem != null) return problem;
  }
  if (device['offlineCache'] case final v? when v is! bool) {
    return 'offlineCache is true or false';
  }
  // The unusual-use alerts' thresholds (protocol.md 7.8): only stricter
  // than the defaults, so their largest value is the default.
  if (device['security'] case {'alerts': final Object alerts}) {
    if (alerts is! Map) return 'security.alerts is an object';
    const limits = {
      'volumeLimit': 20,
      'volumeFactor': 3,
      'volumeFloor': 10,
      'developmentFactor': 5,
      'refusals': 5,
    };
    for (final MapEntry(:key, :value) in alerts.entries) {
      final max = limits[key];
      if (key == 'firstUse' && value is! bool) {
        return 'security.alerts.firstUse is true or false';
      }
      if (max != null && (value is! int || value < 1 || value > max)) {
        return 'security.alerts.$key is 1..$max';
      }
    }
  }
  return lock('serviceLock') ??
      lock('appLock') ??
      range('refreshMinutes', 0, 24 * 60) ??
      range('keyExpiryWarningDays', 1, 365) ??
      range('otherKeyWarningDays', 1, 365) ??
      range('secretMaxAgeDays', 1, 3650) ??
      range('keyPairAgeMonths', 1, 120) ??
      range('primaryKeyAgeMonths', 1, 120) ??
      range('vaultKeyAgeMonths', 1, 120) ??
      range('memberKeyAgeMonths', 1, 120) ??
      range('approvalTimeoutSeconds', 5, 3600) ??
      range('codeTimeoutSeconds', 60, 3600);
}

/// The keys a request's `password` and `keyFile` (base64) carry, held masked;
/// null when they cannot be read.
TomSecretsHeldKeys? _keysOf(
  Map<String, Object?> m, {
  bool keyFileOnly = false,
}) {
  final password = m['password'];
  final keyFile = m['keyFile'];
  // A shared vault (part-sharing) is opened by its key file alone.
  final passwordOk =
      password is String ||
      (keyFileOnly && password == null && keyFile is String);
  if (!passwordOk || (keyFile != null && keyFile is! String)) {
    return null;
  }
  try {
    return TomSecretsHeldKeys.of(
      password: password as String?,
      keyFile: keyFile == null ? null : base64.decode(keyFile as String),
    );
  } on FormatException {
    return null;
  }
}

/// **[D]** A shared vault's own key on a tsm server from [m]
/// (`sharedKey {device, seeds}` with `serverIdentity`, protocol.md 6.4):
/// null when the request names none, false when it cannot be read.
Object? _sharedServerOf(Map<String, Object?> m) {
  final key = m['sharedKey'];
  if (key == null) return null;
  final identity = m['serverIdentity'];
  if (key is! Map ||
      key['device'] is! String ||
      key['seeds'] is! String ||
      identity is! String) {
    return false;
  }
  return (
    identity: identity,
    device: key['device'] as String,
    seeds: key['seeds'] as String,
  );
}

/// The primary's new keys a re-keyed `save` carries (`keys`, protocol.md
/// 6.4): `password`, `keyFile` (base64) and `outerKey` (a repository key,
/// base64); null when they cannot be read.
///
/// With [allowComposite] (the primary's own keys of `save` and `vault.move`)
/// `compositeKey` (32 bytes, base64) may take the place of `password` and
/// `keyFile`: a service unlocked by an OS unlock holds no password, and the
/// app hands back what it was given (protocol.md 6.4); `keyFile` may still
/// come with it, for the keychain.
TomSecretsHeldKeys? _newKeysOf(
  Map<String, Object?> m, {
  bool allowComposite = false,
  bool keyFileOnly = false,
}) {
  final composite = m['compositeKey'];
  TomSecretsHeldKeys? keys;
  if (allowComposite && composite != null) {
    final keyFile = m['keyFile'];
    if (composite is! String || (keyFile != null && keyFile is! String)) {
      return null;
    }
    try {
      final bytes = base64.decode(composite);
      if (bytes.length != 32) return null;
      keys = TomSecretsHeldKeys(
        compositeKey: TomProtectedValue.fromBytes(bytes),
        keyFile: keyFile == null
            ? null
            : TomProtectedValue.fromBytes(base64.decode(keyFile as String)),
      );
    } on FormatException {
      return null;
    }
  } else {
    keys = _keysOf(m, keyFileOnly: keyFileOnly);
  }
  final outerKey = m['outerKey'];
  if (keys == null) return null;
  if (outerKey == null) return keys;
  if (outerKey is! String) {
    keys.dispose();
    return null;
  }
  // [C] During a guided rotation's migration period the old repository key
  // the file keeps a slot for (part-key-rotation).
  final previous = m['previousOuterKey'];
  if (previous != null && previous is! String) {
    keys.dispose();
    return null;
  }
  try {
    TomSecretsRepositoryKey.fromBase64(outerKey);
    if (previous is String) TomSecretsRepositoryKey.fromBase64(previous);
  } on Object {
    keys.dispose();
    return null;
  }
  return keys.withOuterKey(
    TomProtectedValue.of(
      tomSecretsJoinOuterKeys([outerKey, previous as String?])!,
    ),
  );
}

const int _maxId = 9007199254740991; // 2^53 - 1

bool _validId(Object? id) => id is int && id >= 1 && id <= _maxId;

/// One client connection.
final class _ClientSession {
  _ClientSession(
    TomSecretsService service,
    Socket socket, {
    TomSecretsPeerMeasurer? measurer,
  }) : this._over(
         service,
         TomSecretsSocketByteChannel(socket),
         () => (measurer ?? service.config.peerMeasurer).measure(socket),
       );

  /// **[D]** A session inside the service for a client measured as
  /// [identity] (the CSI provider's mount, K-B): the same checks, grants,
  /// limits and audit as a client of the endpoint.
  _ClientSession.internal(
    TomSecretsService service,
    TomSecretsByteChannel channel,
    TomSecretsIdentity identity, {
    TomSecretsPeerBinding? binding,
  }) : this._over(
         service,
         channel,
         () async => TomSecretsPeerMeasured(identity, binding: binding),
       );

  /// **[D]** A session in the realm [service] (a further realm's engine,
  /// or the default realm's service for its part of a request naming
  /// several realms) for the client of [from] (protocol.md 6.15): its
  /// identity, hello and client token taken over; nothing is sent before
  /// its first request.
  _ClientSession.relay(
    TomSecretsService service,
    TomSecretsByteChannel channel,
    _ClientSession from,
  ) : this._over(
        service,
        channel,
        () async => TomSecretsPeerMeasured(from._identity!),
        adopt: from,
      );

  _ClientSession._over(
    this.service,
    TomSecretsByteChannel channel,
    Future<TomSecretsPeerMeasurement> Function() measure, {
    _ClientSession? adopt,
  }) : _relayed = adopt != null {
    if (adopt != null) {
      _greeted = true;
      _features = adopt._features;
      _client = adopt._client;
      _clientTokenHash = adopt._clientTokenHash;
    }
    // Measured once, when accepted (part-protocol); messages wait for it,
    // in the order they came.
    final measured = _ready = _measure(measure());
    connection = TomSecretsConnection.channel(
      channel,
      onMessage: (m) => measured.then((ok) {
        if (ok) {
          _message(m);
        } else {
          // Refused: the answer went out; its hello is read, then it ends.
          unawaited(connection.close());
        }
      }),
      onClosed: () {
        service._clients.remove(this);
        final key = _admitted;
        if (key != null) service._rateLimits.release(key);
        for (final relay in _relays.values) {
          unawaited(relay.connection.close());
        }
        _relays.clear();
        for (final done in _finished.values) {
          if (!done.isCompleted) done.complete();
        }
        _finished.clear();
      },
    )..onSend = _answering;
    service._clients.add(this);
  }

  /// **[D]** Whether this session serves a client of another session (a
  /// realm's part of its requests, protocol.md 6.15): a refusal of the
  /// client is told by that session, not here.
  final bool _relayed;

  /// **[D]** Whether the client was admitted.
  late final Future<bool> _ready;

  /// **[D]** The sessions of this client in the further realms it asked,
  /// by realm.
  final Map<String, _ClientSession> _relays = {};

  /// **[D]** A relay session's requests still open, completed when
  /// answered.
  final Map<int, Completer<void>> _finished = {};

  /// **[D]** The outcomes a relay session reported, for the metrics.
  void Function(int id, String outcome)? _onFinished;

  /// **[D]** The outcome of each open request so far, for the metrics
  /// (protocol.md 6.32): `ok` once anything but an error answered it, an
  /// error's kind once one did (an error after progress wins).
  final Map<int, String> _outcomes = {};

  void _answering(Map<String, Object?> message) {
    final id = message['id'];
    if (id is! int || !_open.contains(id)) return;
    if (message['op'] == 'error') {
      // A second request under an open id is refused on its own.
      final details = message['details'];
      if (details is Map && details['reason'] == 'duplicate_id') return;
      _outcomes[id] = '${message['kind']}';
    } else {
      _outcomes.putIfAbsent(id, () => 'ok');
    }
  }

  /// Counts request [id] of [op] in the metrics, with its outcome.
  void _counted(int id, String op) =>
      service.metrics.request(op, _outcomes.remove(id) ?? 'ok');

  /// The identity key this connection counts under, once admitted.
  String? _admitted;

  static String _keyOf(TomSecretsIdentity i) =>
      '${i.kind}|${i.exe}|${i.script}';

  final TomSecretsService service;
  late final TomSecretsConnection connection;
  TomSecretsIdentity? _identity;
  // What re-checks, before every request, that the connection is still the
  // program measured (peer_identity.dart): null for a measurer that pins
  // nothing (a test's).
  TomSecretsPeerBinding? _binding;
  String? _clientTokenHash;
  bool _greeted = false;

  Future<bool> _measure(Future<TomSecretsPeerMeasurement> measuring) async {
    var measurement = await measuring;
    // A pod whose service account no grant names (K-A), a Docker container
    // whose Compose service none names (D-A): refused at once while the
    // grants are known (unlocked); `check` refuses it otherwise.
    if (measurement case TomSecretsPeerMeasured(:final identity)
        when identity.contained) {
      if (service._approvals?.admissionRefusal(identity) case final reason?) {
        measurement = TomSecretsPeerRefused(reason);
      }
    }
    switch (measurement) {
      case TomSecretsPeerMeasured(:final identity):
        final key = _keyOf(identity);
        if (!service._rateLimits.admit(key)) {
          service.log.info('client_refused', {'reason': 'connections'});
          if (_relayed) return false;
          connection.sendError(
            null,
            'rate_limited',
            'too many connections are open',
            {'reason': 'connections', 'retryAfterMs': 1000},
          );
          Timer(
            const Duration(seconds: 5),
            () => unawaited(connection.close()),
          );
          return false;
        }
        _admitted = key;
        _identity = identity;
        // The service's own tsm hands the values on: its grants name who
        // receives them (protocol.md 7.3, tsm_vuln7).
        _identity = identity.withTsm(productTsm: _isOwnTsm);
        _binding = measurement.binding;
        service.log.debug('client_identity', {
          'kind': identity.kind,
          'exe': identity.exe,
          'script': identity.script,
          'pid': identity.pid,
          'pod': ?identity.pod?.accountSubject,
          'container': ?identity.container?.serviceSubject,
        });
        return true;
      case TomSecretsPeerRefused(:final reason, :final detail):
        service.log.info('client_refused', {
          'reason': reason,
          'detail': detail,
        });
        if (_relayed) return false;
        // Answered at once and closed once its hello has come (or after 5
        // s): closed before that, the client's hello would meet a closed
        // socket and never read the answer.
        connection.sendError(null, 'denied', 'the client is refused', {
          'reason': reason,
        });
        Timer(const Duration(seconds: 5), () => unawaited(connection.close()));
        return false;
    }
  }

  Map<String, Object?> _client = const {};
  final Set<int> _open = {};

  /// The features both sides named (protocol.md 8): the client's
  /// `hello.features` that this service offers.
  Set<String> _features = const {};

  String get _exeName {
    final exe = _identity?.exe ?? '';
    final name = exe.split(RegExp(r'[/\\]')).last;
    return name.toLowerCase().endsWith('.exe')
        ? name.substring(0, name.length - 4)
        : name;
  }

  /// Whether the client is the browser host (protocol.md 5.5).
  /// **[D]** Whether the client runs in a pod (K-A) or a Docker container
  /// (D-A): its path is its container's, so no check by path admits it as
  /// one of the product's programs.
  bool get _inPod => _identity?.contained ?? false;

  bool get _isBrowserHost {
    if (_inPod) return false;
    final allowed = service.config.browserHostExecutables;
    return allowed == null
        ? _exeName == tomSecretsBrowserHostName
        : _admitsLookup(allowed, _identity?.exe);
  }

  /// **[C]** Whether the client is the Windows passkey plugin (protocol.md
  /// 5.8): it may send the passkey requests and nothing that reads a value.
  bool get _isPasskeyPlugin {
    if (_inPod) return false;
    final allowed = service.config.passkeyPluginExecutables;
    return allowed == null
        ? _exeName == tomSecretsPasskeyPluginName
        : _admitsLookup(allowed, _identity?.exe);
  }

  /// Whether the client is the service's own `tsm`: named `tsm` and, with
  /// an executable check configured, one of the admitted admin executables
  /// (protocol.md 6.1). Another program named `tsm` is not.
  bool get _isOwnTsm {
    if (_inPod || _exeName != 'tsm') return false;
    final allowed = service.config.adminExecutables;
    return allowed == null || _admitsLookup(allowed, _identity?.exe);
  }

  /// The identity one value request is decided for: the service's own
  /// `tsm` with the command its `tsm run` reports it starts (the request's
  /// `command`, a real path; protocol.md 5.2, 7.3), believed from no other
  /// client.
  ///
  /// [profile] is the environment profile its `tsm env` runs the command
  /// with, as the service checked it (protocol.md 5.9).
  TomSecretsIdentity _requestIdentity(
    Map<String, Object?> m, {
    Map<String, Object?>? profile,
  }) {
    final identity = _identity!;
    final command = m['command'];
    if (!identity.productTsm || command is! String || command.isEmpty) {
      return identity;
    }
    return identity.withTsm(
      productTsm: true,
      command: tomSecretsRealPath(command, identity.cwd),
      profile: profile,
    );
  }

  /// Whether the client is a developer-tool helper (protocol.md 5.5).
  bool get _isHelper {
    if (_inPod) return false;
    final allowed = service.config.helperExecutables;
    return allowed == null
        ? tomSecretsHelperNames.contains(_exeName)
        : _admitsLookup(allowed, _identity?.exe);
  }

  void _message(Map<String, Object?> m) {
    final op = m['op'] as String;
    if (!_greeted) {
      _hello(op, m);
      return;
    }
    final id = m['id'];
    if (const {
      'get',
      'getMany',
      'getFile',
      'match',
      'propose',
      'passkeys',
      'passkeyGet',
      'passkeyCreate',
      'profile.resolve',
      'rekeyFile',
      'generate',
      'entry.request',
      'entry.state',
      'fingerprint',
      'fingerprint.compare',
      'config.get',
      'vaults.list',
    }.contains(op)) {
      if (!_validId(id)) {
        connection.sendError(null, 'malformed', 'a request carries an id', {
          'reason': 'frame',
        });
        unawaited(connection.close());
        return;
      }
      if (!_open.add(id as int)) {
        connection.sendError(id, 'malformed', 'the id is in use', {
          'reason': 'duplicate_id',
        });
        return;
      }
      final wait = service._rateLimits.take(_admitted!);
      if (wait != null) {
        _open.remove(id);
        service.metrics.request(op, 'rate_limited');
        connection.sendError(id, 'rate_limited', 'too many requests', {
          'reason': 'requests',
          'retryAfterMs': wait.inMilliseconds < 1 ? 1 : wait.inMilliseconds,
        });
        return;
      }
      // The connection is still the program measured, before any grant is
      // matched or any value served (connect-then-exec, a sibling holding
      // the socket: tsm_vuln2).
      final Future<void> work = _stillThePeer(id).then(
        (ok) => !ok || !_browserExtensionAdmitted(id)
            ? null
            : _routed(id, op, m),
      );
      unawaited(
        work
            .catchError((Object e) {
              // A request never goes unanswered, and its failure never ends
              // the service.
              service.log.error('client_request_failed', e, {'op': op});
              connection.sendError(id, 'internal', 'the request failed', {
                'code': e.runtimeType.toString(),
              });
            })
            .whenComplete(() {
              final outcome = _outcomes[id] ?? 'ok';
              _counted(id, op);
              _open.remove(id);
              _onFinished?.call(id, outcome);
              _finished.remove(id)?.complete();
            }),
      );
      return;
    }
    connection.sendError(
      _validId(id) ? id : null,
      'unsupported',
      'unknown op $op',
      {'op': op},
    );
  }

  /// Serves request [id] of [op] in this session's realm.
  Future<void> _serve(int id, String op, Map<String, Object?> m) =>
      switch (op) {
        'match' => _match(id, m),
        'propose' => _propose(id, m),
        'passkeys' => _passkeys(id, m),
        'passkeyGet' => _passkeyGet(id, m),
        'passkeyCreate' => _passkeyCreate(id, m),
        'profile.resolve' => _profileResolve(id, m),
        'rekeyFile' => _rekeyFile(id, m),
        'generate' => _generate(id, m),
        'entry.request' => _entryRequest(id, m),
        'entry.state' => _entryState(id, m),
        'config.get' => _configGet(id, m),
        'vaults.list' => _vaultsList(id, m),
        _ => _request(id, op, m),
      };

  /// **[D]** Serves request [id] of [op] in the realms its references name
  /// (protocol.md 4.8, 6.15): a client that named the feature `realms`
  /// reaches a further realm by a `<realm>:` prefix or a `realm:` binding;
  /// every other request is the default realm's. A realm the device does
  /// not hold is `not_found`, reason `realm`; a `getMany` naming several
  /// realms is answered as one, each realm's part decided by that realm.
  Future<void> _routed(int id, String op, Map<String, Object?> m) {
    if (_relayed || !_features.contains(tomSecretsRealmsFeature)) {
      return _serve(id, op, m);
    }
    final home = service.realmName;
    // [D] The browser's and the helpers' lookups (protocol.md 5.5, 5.8)
    // name no realm: every unlocked realm answers, each candidate naming
    // its realm. A helper's pick stays the default realm's (one prompt).
    if ((op == 'match' && m['pick'] != true) || op == 'passkeys') {
      return _acrossRealmsLookup(id, op, m);
    }
    // [D] A further realm's vaults (protocol.md 5.14).
    if (op == 'vaults.list') {
      final realm = m['realm'];
      if (realm is String && realm != home) {
        return _inRealm(id, op, {...m}..remove('realm'), realm);
      }
      return _serve(id, op, m);
    }
    if (op == 'passkeyGet') {
      final at = tomSecretsEntryRealm(m['entryId'], defaultRealm: home);
      if (at != null) {
        return _inRealm(id, op, {...m, 'entryId': at.entryId}, at.realm);
      }
      return _serve(id, op, m);
    }
    if (const {
      'get',
      'getFile',
      'generate',
      'entry.request',
      'entry.state',
      'fingerprint.compare',
      'config.get',
    }.contains(op)) {
      final ref = m['ref'];
      if (ref is! String) return _serve(id, op, m);
      final r = tomSecretsRealmOf(ref, realms: true, defaultRealm: home);
      return _inRealm(id, op, {...m, 'ref': r.reference}, r.realm);
    }
    // [D] A profile is resolved in its realm, its variables with it.
    if (op == 'profile.resolve') {
      final ref = m['profile'];
      if (ref is! String) return _serve(id, op, m);
      final r = tomSecretsRealmOf(ref, realms: true, defaultRealm: home);
      return _inRealm(id, op, {...m, 'profile': r.reference}, r.realm);
    }
    if (m['profile'] case {'ref': final String ref} when op == 'getMany') {
      final r = tomSecretsRealmOf(ref, realms: true, defaultRealm: home);
      m = {
        ...m,
        'profile': {...(m['profile']! as Map).cast<String, Object?>(),
          'ref': r.reference},
        // The variables are the profile's realm's (protocol.md 5.9).
        if (m['refs'] case final List refs)
          'refs': [
            for (final x in refs)
              if (x case {'ref': final String v})
                {...x.cast<String, Object?>(),
                  'ref': '${r.realm == home ? '' : '${r.realm}:'}'
                      '${tomSecretsRealmOf(v, realms: true, defaultRealm: home).reference}'}
              else
                x,
          ],
      };
    }
    if (op == 'getMany' || op == 'fingerprint') {
      final refs = m['refs'];
      if (refs is! List ||
          refs.isEmpty ||
          refs.length > 256 ||
          refs.any((r) => r is! Map || r['ref'] is! String)) {
        return _serve(id, op, m);
      }
      final parts = [
        for (final r in refs)
          () {
            final item = (r as Map).cast<String, Object?>();
            final at = tomSecretsRealmOf(
              item['ref'] as String,
              realms: true,
              defaultRealm: home,
            );
            return (realm: at.realm, item: {...item, 'ref': at.reference});
          }(),
      ];
      final realms = {for (final p in parts) p.realm};
      if (realms.length == 1) {
        return _inRealm(id, op, {
          ...m,
          'refs': [for (final p in parts) p.item],
        }, realms.single);
      }
      // [D] Fingerprints are of one realm: its vaults' keys.
      if (op == 'fingerprint') {
        connection.sendError(
          id,
          'malformed',
          'a fingerprint request names references of one realm',
          {'reason': 'realms'},
        );
        return Future.value();
      }
      return _acrossRealms(id, m, parts);
    }
    return _serve(id, op, m);
  }

  /// **[D]** A `match` or `passkeys` answered by every unlocked realm
  /// (protocol.md 5.5, 5.8, 6.15): the default realm always (it waits for
  /// its unlock as before), each further realm while it is unlocked; each
  /// realm's grants, approvals and system vaults decide its own part. The
  /// candidates come in the realms' order, each naming its `realm`, a
  /// further realm's `entryId` prefixed `<realm>:` so its fill and
  /// passkeyGet go to it. A further realm's refusal leaves its part out;
  /// the default realm's refusal is the answer when no realm answered.
  Future<void> _acrossRealmsLookup(
    int id,
    String op,
    Map<String, Object?> m,
  ) async {
    final home = service.realmName;
    final further = [
      for (final MapEntry(key: name, value: engine)
          in service._realmEngines.entries)
        if (!engine.isLocked) (name: name, engine: engine),
    ];
    if (further.isEmpty) return _serve(id, op, m);
    final realms = [(name: home, engine: service), ...further];
    final answers = await Future.wait([
      for (final r in realms) _collect(r.engine, id, {...m, 'id': id}),
    ]);
    final answerOp = op == 'match' ? 'matches' : 'passkeyCandidates';
    final candidates = <Map<String, Object?>>[];
    var answered = false;
    for (var i = 0; i < realms.length; i++) {
      final answer = answers[i];
      if (answer['op'] != answerOp) continue;
      answered = true;
      final name = realms[i].name;
      for (final c in (answer['candidates'] as List? ?? const [])) {
        if (c is! Map) continue;
        candidates.add({
          ...c.cast<String, Object?>(),
          if (name != home) 'entryId': '$name:${c['entryId']}',
          'realm': name,
        });
      }
    }
    if (!answered) {
      connection.send({...answers.first, 'id': id});
      return;
    }
    connection.send({'op': answerOp, 'id': id, 'candidates': candidates});
  }

  Map<String, Object?> _noRealm(String realm) => {
    'op': 'error',
    'kind': 'not_found',
    'message': 'no realm $realm',
    'details': {'reason': 'realm'},
  };

  /// **[D]** Serves request [id] in [realm]: here for this session's own,
  /// through this client's session in a further realm's engine otherwise,
  /// whose frames go to the client as they are.
  Future<void> _inRealm(
    int id,
    String op,
    Map<String, Object?> m,
    String realm,
  ) async {
    final target = service.realmService(realm);
    if (target == null) {
      connection.send({..._noRealm(realm), 'id': id});
      return;
    }
    if (identical(target, service)) return _serve(id, op, m);
    final relay = _relays[realm] ??= _ClientSession.relay(
      target,
      _RelayByteChannel(connection),
      this,
    ).._onFinished = (rid, outcome) => _outcomes[rid] = outcome;
    if (!await relay._ready) {
      connection.sendError(id, 'denied', 'the client is refused', {
        'reason': 'realm',
      });
      return;
    }
    final done = Completer<void>();
    relay._finished[id] = done;
    relay._message({...m, 'id': id});
    if (!relay._open.contains(id)) {
      relay._finished.remove(id);
      return;
    }
    await done.future;
  }

  /// **[D]** A `getMany` naming several realms (protocol.md 6.15): each
  /// realm's part decided in that realm, the results put back in the order
  /// asked and sent as one answer. Unlike a request in one realm, its
  /// values pass through this session decoded.
  Future<void> _acrossRealms(
    int id,
    Map<String, Object?> m,
    List<({String realm, Map<String, Object?> item})> parts,
  ) async {
    final results = List<Object?>.filled(parts.length, null);
    final groups = <String, List<int>>{};
    for (var i = 0; i < parts.length; i++) {
      groups.putIfAbsent(parts[i].realm, () => []).add(i);
    }
    await Future.wait([
      for (final MapEntry(key: realm, value: indices) in groups.entries)
        () async {
          final target = service.realmService(realm);
          if (target == null) {
            for (final i in indices) {
              results[i] = _noRealm(realm);
            }
            return;
          }
          final answer = await _collect(target, id, {
            ...m,
            'id': id,
            'refs': [for (final i in indices) parts[i].item],
          });
          final got = answer['op'] == 'values' ? answer['results'] : null;
          for (var k = 0; k < indices.length; k++) {
            results[indices[k]] = got is List && k < got.length
                ? got[k]
                : ({...answer}..remove('id'));
          }
        }(),
    ]);
    connection.send({'op': 'values', 'id': id, 'results': results});
  }

  /// **[D]** The answer of [request] in [target]'s realm for this client,
  /// its progress passed on under [id].
  Future<Map<String, Object?>> _collect(
    TomSecretsService target,
    int id,
    Map<String, Object?> request,
  ) async {
    final answer = Completer<Map<String, Object?>>();
    final session = _ClientSession.relay(
      target,
      _CollectingByteChannel((message) {
        if (message['op'] == 'progress') {
          connection.send({...message, 'id': id});
        } else if (!answer.isCompleted) {
          answer.complete(message);
        }
      }),
      this,
    );
    try {
      if (!await session._ready) {
        return {
          'op': 'error',
          'kind': 'denied',
          'message': 'the client is refused',
          'details': {'reason': 'realm'},
        };
      }
      session._message(request);
      return await answer.future;
    } finally {
      unawaited(session.connection.close());
    }
  }

  /// Whether the connection is still driven by the program measured at
  /// accept ([_binding]); otherwise the request is refused (`denied`,
  /// reason `unidentifiable`), logged, and the connection ends.
  Future<bool> _stillThePeer(int id) async {
    final binding = _binding;
    if (binding == null) return true;
    final problem = await binding.check();
    if (problem == null) return true;
    service.log.info('client_refused', {
      'reason': 'unidentifiable',
      'detail': 'peer changed: $problem',
      'exe': ?_identity?.exe,
    });
    connection.sendError(
      id,
      'denied',
      'the connection is no longer the program that opened it',
      {'reason': 'unidentifiable'},
    );
    unawaited(connection.close());
    return false;
  }

  /// Whether the browser host's extension is admitted (protocol.md 5.5,
  /// decision 64); true for every other client. At hello ([id] null) a
  /// development build lets its development extension through while locked;
  /// a request then is answered `locked` until the unlock tells whether the
  /// device setting `browserDevelopmentExtension` is on. A refused extension
  /// is answered `denied` (reason `extension`), audited, and the connection
  /// ends.
  bool _browserExtensionAdmitted(int? id) {
    if (!_isBrowserHost) return true;
    final extension = TomSecretsBrowserExtension.fromArguments(_identity!.args);
    // The browser itself: not under remote control, no program run in its
    // place (decision 64); its command line unread is refused too.
    if (extension != null) {
      final problem = _browserLaunchProblem(extension.family);
      if (problem != null) {
        service.log.info('client_refused', {
          'reason': 'browser_automation',
          'detail': problem,
        });
        _auditLookup(
          'browser ${extension.canonical} $problem',
          'denied:browser_automation',
        );
        connection.sendError(
          id,
          'denied',
          'the browser runs under automation or with a command prefix',
          {'reason': 'browser_automation'},
        );
        unawaited(connection.close());
        return false;
      }
    }
    final developmentPending =
        extension != null &&
        extension.isDevelopment &&
        service.config.developmentBuild &&
        service.isLocked;
    if (developmentPending) {
      if (id != null) {
        connection.sendError(id, 'locked', 'the service is locked');
        return false;
      }
      _identity = _identity!.withBrowserExtension(extension.canonical);
      return true;
    }
    if (extension != null &&
        extension.admitted(development: service.admitsDevelopmentExtension)) {
      _identity = _identity!.withBrowserExtension(extension.canonical);
      return true;
    }
    final named = extension?.canonical ?? 'none';
    service.log.info('client_refused', {
      'reason': 'extension',
      'detail': named,
    });
    _auditLookup('extension $named', 'denied:extension');
    connection.sendError(
      id,
      'denied',
      'this browser extension is not '
          'admitted',
      {'reason': 'extension'},
    );
    unawaited(connection.close());
    return false;
  }

  /// Why the browser that started the browser host is not served, or
  /// null: an automation or launcher option in its measured command line
  /// (`browser_automation.dart`), or `unreadable` when it could not be read.
  String? _browserLaunchProblem(TomSecretsBrowserFamily family) {
    if (!tomSecretsBrowserAutomationOptions.containsKey(family)) return null;
    final args = _identity!.parent?['args'];
    if (args is! List) return 'unreadable';
    return tomSecretsBrowserAutomationOption(family, [
      for (final a in args) '$a',
    ]);
  }

  void _hello(String op, Map<String, Object?> m) {
    if (op != 'hello') {
      connection.sendError(null, 'malformed', 'the first frame is hello', {
        'reason': 'frame',
      });
      unawaited(connection.close());
      return;
    }
    if (m['protocol'] != 1) {
      connection.sendError(
        null,
        'unsupported',
        'the service speaks protocol 1',
        {
          'protocols': [1],
        },
      );
      unawaited(connection.close());
      return;
    }
    if (service.config.runtime.transport == TomSecretsTransport.tcp) {
      final token = m['token'];
      if (token is! String ||
          !tomSecretsConstantTimeEquals(
            utf8.encode(token),
            utf8.encode(service.clientToken),
          )) {
        connection.sendError(null, 'denied', 'the client token is wrong', {
          'reason': 'bad_token',
        });
        unawaited(connection.close());
        return;
      }
    }
    // The browser host serves the extension the browser started it for,
    // named in the arguments measured of its process: only the product's
    // published extensions, the development build's only where admitted
    // (protocol.md 5.5, decision 64). While locked the device setting is
    // not known yet: a development build lets its development extension
    // greet, and each request decides.
    if (!_browserExtensionAdmitted(null)) return;
    _greeted = true;
    // A client token from an earlier `always` (protocol.md 7.4): only its
    // hash is kept; an unreadable one is no token (the bare executable).
    final token = m['clientToken'];
    if (token is String) {
      try {
        final bytes = base64.decode(token);
        if (bytes.length == 32) {
          _clientTokenHash = tomSecretsClientTokenHash(bytes);
        }
        bytes.fillRange(0, bytes.length, 0);
      } on FormatException {
        _clientTokenHash = null;
      }
    }
    final features = m['features'];
    _features = {
      if (features is List)
        for (final f in features)
          if (f is String && tomSecretsServiceFeatures.contains(f)) f,
    };
    final client = m['client'];
    _client = client is Map ? client.cast<String, Object?>() : const {};
    service.log.debug('client', {
      'name': _client['name'],
      'version': _client['version'],
      'language': _client['language'],
    });
    connection.send({
      'op': 'welcome',
      'protocol': 1,
      'service': {'version': tomSecretsServiceVersion},
      'features': tomSecretsServiceFeatures,
      'host': service.config.host,
      'platform': Platform.operatingSystem,
    });
  }

  /// Waits for an unlock as `get` does (protocol.md 5.6 step 3): true when
  /// the service is unlocked, else the client was answered `locked`. Unless
  /// [checkInjection] is false (a value request checks it once it knows
  /// which vaults it reads), a client carrying an injection variable is
  /// refused here ([_injected]).
  Future<bool> _unlocked(
    int id,
    Map<String, Object?> m, {
    bool checkInjection = true,
  }) async {
    bool ready() => !checkInjection || !_injected(id);
    if (!service.isLocked) return ready();
    final wait = m['wait'] != false;
    final timeoutMs = m['timeoutMs'];
    var timeout = service.settings.approvalTimeout;
    if (timeoutMs is int &&
        timeoutMs >= 0 &&
        timeoutMs < timeout.inMilliseconds) {
      timeout = Duration(milliseconds: timeoutMs);
    }
    if (wait && service._hasSubscribers) {
      service._emit({
        'op': 'unlock_needed',
        'identity': _identity!.toJson(),
        'realm': service.realmName,
      });
      connection.send({'op': 'progress', 'id': id, 'pending': 'unlock'});
      if (await service.waitUnlocked(timeout)) return ready();
    }
    connection.sendError(id, 'locked', 'the service is locked');
    return false;
  }

  /// Whether the client carries an injection variable the device does not
  /// allow (protocol.md 7.1): a program started with `LD_PRELOAD`,
  /// `PYTHONPATH`, `NODE_OPTIONS` and the like may run another program's
  /// code inside the one a grant names (tsm_vuln8). Such a request is
  /// answered `denied` (reason `injected`, the variables by name) and
  /// audited. [allowed] are the ones let through: the device setting
  /// `allowedInjectionVariables` only for a value request of development
  /// secrets on a development profile ([tomSecretsAllowedInjectionVariables],
  /// decision 83), none for every other request.
  bool _injected(int id, {Set<String> allowed = const {}}) {
    final found = _identity!.injectionToCheck.difference(allowed).toList()
      ..sort();
    if (found.isEmpty) return false;
    service.log.info('client_refused', {
      'reason': 'injected',
      'variables': found.join(','),
      'exe': _identity!.exe,
    });
    _auditLookup('environment ${found.join(',')}', 'denied:injected');
    connection.sendError(
      id,
      'denied',
      'the program was started with ${found.join(', ')}, which can run '
          'other code inside it',
      {'reason': 'injected', 'variables': found},
    );
    return true;
  }

  Future<void> _request(int id, String op, Map<String, Object?> m) async {
    final List<Map<String, Object?>> items;
    if (_isPasskeyPlugin) {
      // The Windows passkey plugin asks for passkeys and nothing else.
      service._rateLimits.refused(_admitted!, 1);
      connection.sendError(id, 'denied', '$op is not for this client', {
        'reason': 'not_allowed_op',
      });
      return;
    }
    if (op == 'getFile') {
      final missing = [
        for (final f in const ['binary', 'getFile'])
          if (!_features.contains(f)) f,
      ];
      if (missing.isNotEmpty) {
        connection.sendError(
          id,
          'unsupported',
          'getFile needs the features binary and getFile in hello',
          {'op': op, 'features': missing},
        );
        return;
      }
    }
    // [D] Fingerprints (protocol.md 5.12): decided as a value request of
    // the same references, answered with keyed hashes, never a value.
    final fingerprintOp = op == 'fingerprint' || op == 'fingerprint.compare';
    final Map<String, Object?>? fingerprintAsk;
    Uint8List? candidate;
    if (fingerprintOp) {
      if (!_features.contains(tomSecretsFingerprintsFeature)) {
        connection.sendError(
          id,
          'unsupported',
          '$op needs the feature fingerprints in hello',
          {
            'op': op,
            'features': [tomSecretsFingerprintsFeature],
          },
        );
        return;
      }
      final context = m['context'];
      if (!tomSecretsIsFingerprintContext(context)) {
        connection.sendError(
          id,
          'malformed',
          'the context is one line of at most 256 bytes',
          {'reason': 'context'},
        );
        return;
      }
      if (op == 'fingerprint.compare') {
        candidate = _candidateOf(m);
        if (candidate == null) {
          connection.sendError(
            id,
            'malformed',
            'the candidate is text (utf8) or bytes (base64) of at most '
                '1 MiB',
            {'reason': 'candidate'},
          );
          return;
        }
      }
      fingerprintAsk = {
        'context': context,
        if (op == 'fingerprint.compare') 'compare': true,
      };
    } else {
      fingerprintAsk = null;
    }
    if (op == 'get' || op == 'getFile' || op == 'fingerprint.compare') {
      items = [m];
    } else {
      final refs = m['refs'];
      if (refs is! List || refs.isEmpty || refs.length > 256) {
        connection.sendError(id, 'malformed', 'refs is a list of 1 to 256', {
          'reason': 'refs',
        });
        return;
      }
      if (refs.any((r) => r is! Map)) {
        connection.sendError(id, 'malformed', 'each ref is an object', {
          'reason': 'refs',
        });
        return;
      }
      items = [for (final r in refs) (r as Map).cast<String, Object?>()];
    }
    // [D] Why the client reads (protocol.md 5.2): shown and audited, never
    // deciding.
    final named = m['purpose'];
    if (named != null && !_isPurpose(named)) {
      connection.sendError(
        id,
        'malformed',
        'the purpose is one line of at most 512 bytes',
        {'reason': 'purpose'},
      );
      return;
    }
    final purpose = named as String?;
    // An identity slowed down by repeated refusals waits (protocol.md 11).
    final delay = service._rateLimits.delayFor(_admitted!);
    if (delay > Duration.zero) await Future<void>.delayed(delay);
    if (!await _unlocked(id, m, checkInjection: false)) return;
    // [D] `tsm env`'s request names its profile (protocol.md 5.9): checked
    // against the profile's plan now, believed from the service's own tsm
    // alone.
    Map<String, Object?>? profile;
    if (m['profile'] case final Object named
        when op == 'getMany' && _identity!.productTsm) {
      profile = _checkedProfile(id, named, items);
      if (profile == null) return;
    }
    // The values stay masked until the frame is written from their bytes,
    // and are zeroed right after.
    final held = <TomSecretsFieldValue>[];
    try {
      final identity = _requestIdentity(m, profile: profile);
      final resolved = [
        for (final item in items) _resolve(item, held, identity: identity),
      ];
      final requests = [
        for (final r in resolved)
          if (r case (final TomSecretsAccessRequest request, null)) request,
      ];
      // The checks this request's vaults relax: only when every secret it
      // names is in a development vault relaxing them (protocol.md 7.1).
      final vaultRelaxations = _vaultRelaxationsOf(requests);
      // Only what the device's security profile allows (protocol.md 6.12):
      // none on `production`.
      final relaxations = tomSecretsProfileDevelopmentRelaxations(
        vaultRelaxations,
        service.profileRelaxations,
      );
      if (!relaxations.contains(
            TomSecretsDevelopmentRelaxation.injectionVariables,
          ) &&
          _injected(
            id,
            allowed: tomSecretsAllowedInjectionVariables(
              service.settings.allowedInjectionVariables,
              profile: service.securityProfile,
              vault: vaultRelaxations,
            ),
          )) {
        return;
      }
      // A login picked `once` at this connection's pick prompt is read once
      // without asking again (protocol.md 5.5).
      final picked = <int, TomSecretsAccess>{};
      for (var i = 0; i < requests.length; i++) {
        final entry = requests[i].resolution.entry;
        final key = '${entry.store}/${entry.uuid}';
        if (_pickedOnce.containsKey(key)) {
          final approver = _pickedOnce.remove(key);
          picked[i] = TomSecretsAccessAllowed(approver: approver);
          _auditPicked(requests[i], approver, purpose: purpose);
        }
      }
      // A login a browser prompt allowed `once`: every field of it this
      // request reads (a fill reads user name, password and code at once),
      // then it is spent.
      if (_isBrowserHost) {
        final once = _browserOnceEntries();
        final spent = <String>{};
        for (var i = 0; i < requests.length; i++) {
          final entry = requests[i].resolution.entry;
          final key = '${entry.store}/${entry.uuid}';
          if (!picked.containsKey(i) && once.contains(key)) {
            picked[i] = const TomSecretsAccessAllowed();
            _auditPicked(requests[i], null, purpose: purpose);
            spent.add(key);
          }
        }
        service._browserOnce[_browserSubject()]?.removeWhere(
          (key, _) => spent.contains(key),
        );
      }
      final batch = [
        for (var i = 0; i < requests.length; i++)
          if (!picked.containsKey(i)) requests[i],
      ];
      final checked = batch.isEmpty
          ? const <TomSecretsAccess>[]
          : await (service.config.policy ?? service.approvals!).check(
              TomSecretsAccessBatch(
                identity: identity,
                client: _client,
                items: batch,
                timeout: switch (m['timeoutMs']) {
                  final int ms when ms >= 0 => Duration(milliseconds: ms),
                  _ => null,
                },
                wait: m['wait'] != false,
                onProgress: (p) =>
                    connection.send({'op': 'progress', 'id': id, ...p}),
                clientTokenHash: _clientTokenHash,
                relaxations: relaxations,
                purpose: purpose,
                fingerprint: fingerprintAsk,
              ),
            );
      var nextChecked = 0;
      final decisions = [
        for (var i = 0; i < requests.length; i++)
          picked[i] ?? checked[nextChecked++],
      ];
      var next = 0;
      final derived = <int, TomSecretsDerivedCredential>{};
      final results = <Map<String, Object?>>[];
      for (final (request, error) in resolved) {
        if (error != null) {
          results.add(error);
          continue;
        }
        final access = decisions[next++];
        if (fingerprintAsk != null) {
          results.add(
            await _fingerprintAnswer(
              request!,
              access,
              fingerprintAsk['context']! as String,
              candidate: candidate,
            ),
          );
          continue;
        }
        final (answer, credential) = await _deriveFor(
          request!,
          access,
          identity,
          held,
          explicitField: items[results.length]['field'] != null,
          purpose: purpose,
        );
        if (credential != null) derived[results.length] = credential;
        results.add(answer ?? _answer(request, access));
      }
      service._rateLimits.refused(
        _admitted!,
        [
          for (final r in results)
            if (r['op'] == 'error' &&
                tomSecretsRefusalKinds.contains(r['kind']))
              r,
        ].length,
      );
      if (op == 'fingerprint') {
        connection.send({
          'op': 'fingerprints',
          'id': id,
          'context': fingerprintAsk!['context'],
          'results': results,
        });
      } else if (op == 'fingerprint.compare') {
        connection.send({...results.single, 'id': id});
      } else if (op == 'getFile') {
        final result = results.single;
        if (result['op'] == 'value') {
          _sendFile(id, resolved.single.$1!, derived: derived[0]);
        } else {
          connection.send({...result, 'id': id});
        }
      } else if (op == 'get') {
        connection.send({...results.single, 'id': id});
      } else {
        connection.send({'op': 'values', 'id': id, 'results': results});
      }
      service.log.info(op, {
        'outcome': [for (final r in results) r['kind'] ?? 'value'],
      });
      service.log.debug(op, {
        'refs': [for (final item in items) item['ref']],
      });
    } finally {
      for (final value in held) {
        value.dispose();
      }
    }
  }

  /// Streams the value of [request] (protocol.md 5.5 `getFile`): `file
  /// {id, name, size}`, the binary chunks, `end {id, sha256}`. The name is
  /// the field's (an attachment's without `attachment:`). Each chunk is
  /// zeroed once its frame is built.
  void _sendFile(
    int id,
    TomSecretsAccessRequest request, {
    TomSecretsDerivedCredential? derived,
  }) {
    final resolution = request.resolution;
    final field = resolution.field;
    final name = derived != null
        ? switch (derived.kind) {
            TomSecretsDerivationKind.aws => 'aws-credentials.json',
            TomSecretsDerivationKind.github => 'github-token',
          }
        : field.startsWith(TomSecretsEntryFields.attachmentPrefix)
        ? field.substring(TomSecretsEntryFields.attachmentPrefix.length)
        : field;
    final value = derived == null
        ? resolution.value
        : TomSecretsFieldValue.text(derived.value, isProtected: true);
    try {
      value.withBytes((bytes) => _sendBytes(id, name, bytes));
    } finally {
      if (derived != null) value.dispose();
    }
  }

  void _sendBytes(int id, String name, Uint8List bytes) {
    {
      connection.send({
        'op': 'file',
        'id': id,
        'name': name,
        'size': bytes.length,
      });
      for (var at = 0; at < bytes.length; at += tomSecretsFileChunkSize) {
        final end = at + tomSecretsFileChunkSize < bytes.length
            ? at + tomSecretsFileChunkSize
            : bytes.length;
        connection.sendChunk(id, Uint8List.sublistView(bytes, at, end));
      }
      connection.send({
        'op': 'end',
        'id': id,
        'sha256': crypto.sha256.convert(bytes).toString(),
      });
    }
  }

  void _auditPicked(
    TomSecretsAccessRequest request,
    String? approver, {
    String? purpose,
  }) =>
      service.audit?.add(
        TomSecretsAuditRecord(
          time: DateTime.now().toUtc(),
          host: service.host,
          identity: _identity!.toJson(),
          refs: [request.reference],
          outcome: 'allowed',
          approver: approver,
          entries: [request.resolution.entry.uuid],
          purpose: purpose,
        ),
      );

  /// The coverage of this client's grants (protocol.md 5.5).
  Future<TomSecretsCoverage> _coverage(TomSecretsResolver resolver) async {
    final policy = service.config.policy ?? service.approvals;
    if (policy is! TomSecretsLookupPolicy) return TomSecretsCoverage.none;
    return (policy as TomSecretsLookupPolicy).coverage(
      _identity!,
      clientTokenHash: _clientTokenHash,
      entryOf: (reference) {
        try {
          final resolution = resolver.resolve(reference);
          resolution.value.dispose();
          return (store: resolution.entry.store, uuid: resolution.entry.uuid);
        } on Object {
          return null;
        }
      },
    );
  }

  void _auditLookup(String what, String outcome, [List<String>? uuids]) =>
      service.audit?.add(
        TomSecretsAuditRecord(
          time: DateTime.now().toUtc(),
          host: service.host,
          identity: _identity!.toJson(),
          refs: [what],
          outcome: outcome,
          entries: uuids ?? const [],
        ),
      );

  /// `match` (protocol.md 5.5): the login entries of a page that this
  /// client's grants cover (with `userName`, only that user's), never a
  /// value; only for the browser host and the helpers; audited. The browser
  /// host gets no entry of a system vault; when no grant covers a login of
  /// the page it asks the approvers (the browser prompt, DP-44). A helper's
  /// `pick` answers one login, asking the user to pick when the grants do
  /// not decide.
  Future<void> _match(int id, Map<String, Object?> m) async {
    if (m.containsKey('fileKey')) return _matchFile(id, m);
    final url = m['url'];
    final frameUrl = m['frameUrl'];
    final userName = m['userName'];
    final pick = m['pick'] ?? false;
    if (url is! String ||
        url.isEmpty ||
        url.length > 4096 ||
        (frameUrl != null && (frameUrl is! String || frameUrl.length > 4096)) ||
        (userName != null && userName is! String) ||
        pick is! bool) {
      connection.sendError(id, 'malformed', 'match carries a url', {
        'reason': 'url',
      });
      return;
    }
    final site = TomSecretsSiteUrl.parse(url)?.host ?? '';
    final browser = _isBrowserHost;
    // A pick prompt is for the developer-tool helpers (git asks one
    // credential; the browser host shows its own list).
    if ((!browser && !_isHelper) || (pick && !_isHelper)) {
      service._rateLimits.refused(_admitted!, 1);
      _auditLookup('match $site', 'denied:not_allowed_op');
      connection.sendError(id, 'denied', 'match is not for this client', {
        'reason': 'not_allowed_op',
      });
      return;
    }
    final delay = service._rateLimits.delayFor(_admitted!);
    if (delay > Duration.zero) await Future<void>.delayed(delay);
    if (!await _unlocked(id, m)) return;
    final resolver = service.vaults.resolver;
    if (resolver == null) {
      connection.sendError(id, 'locked', 'the service is locked');
      return;
    }
    final coverage = await _coverage(resolver);
    final eligible = [
      for (final store in resolver.stores)
        if (!browser || store.metadata.kind != TomSecretsVaultKind.system)
          ...store.entries,
    ];
    List<TomSecretsLoginMatch> matching(Iterable<TomSecretsIndexedEntry> e) => [
      for (final f in tomSecretsMatchLogins(
        e,
        url,
        frameUrl: frameUrl as String?,
      ))
        // A helper's pick looks up by the host rule (part-os-integration:
        // git asks for one host), not the entries' own (by default the
        // site).
        if ((userName == null || f.userName == userName) &&
            (!pick || f.level == TomSecretsUrlMatchLevel.exactHost))
          f,
    ];
    final once = browser ? _browserOnceEntries() : const <String>{};
    bool listed(TomSecretsIndexedEntry e) =>
        coverage.covers(e.store, e.uuid) ||
        once.contains('${e.store}/${e.uuid}');
    var found = matching(eligible.where(listed));
    if (pick) {
      found = await _picked(id, url, found, coverage, eligible, matching);
    } else if (browser && found.isEmpty) {
      found = await _browserApproved(id, url, matching(eligible));
    }
    connection.send({
      'op': 'matches',
      'id': id,
      'candidates': [
        for (final f in found)
          {
            'entryId': '${f.entry.store}/~${f.entry.uuid}',
            'title': f.title,
            'userName': f.userName,
            'matchedUrl': f.matchedUrl,
            'hasTotp': f.hasTotp,
          },
      ],
    });
    _auditLookup('match $site', 'matched', [
      for (final f in found) f.entry.uuid,
    ]);
    service.log.info('match', {'candidates': found.length});
  }

  /// **[D]** `match` with `fileKey` (protocol.md 5.5, 5.7): the logins
  /// naming that file (the rule `file`) that this client's grants cover;
  /// with `pick` one of them, asking the approvers to pick when the grants
  /// do not decide. For the helpers only; a browser host's is `denied`.
  Future<void> _matchFile(int id, Map<String, Object?> m) async {
    final fileKey = m['fileKey'];
    final userName = m['userName'];
    final pick = m['pick'] ?? false;
    if (m.containsKey('url') ||
        m.containsKey('frameUrl') ||
        fileKey is! String ||
        !tomSecretsIsFileKey(fileKey) ||
        (userName != null && userName is! String) ||
        pick is! bool) {
      connection.sendError(id, 'malformed', 'match carries one file key', {
        'reason': 'match',
      });
      return;
    }
    if (_isBrowserHost || !_isHelper) {
      service._rateLimits.refused(_admitted!, 1);
      _auditLookup('match file', 'denied:not_allowed_op');
      connection.sendError(id, 'denied', 'match of a file is for the helpers', {
        'reason': 'not_allowed_op',
      });
      return;
    }
    final delay = service._rateLimits.delayFor(_admitted!);
    if (delay > Duration.zero) await Future<void>.delayed(delay);
    if (!await _unlocked(id, m)) return;
    final resolver = service.vaults.resolver;
    if (resolver == null) {
      connection.sendError(id, 'locked', 'the service is locked');
      return;
    }
    final coverage = await _coverage(resolver);
    final eligible = [
      for (final store in resolver.stores) ...store.entries,
    ];
    List<TomSecretsLoginMatch> matching(Iterable<TomSecretsIndexedEntry> e) => [
      for (final f in tomSecretsMatchFileLogins(e, fileKey))
        if (userName == null || f.userName == userName) f,
    ];
    var found = matching(
      eligible.where((e) => coverage.covers(e.store, e.uuid)),
    );
    if (pick) {
      found = await _picked(id, fileKey, found, coverage, eligible, matching);
    }
    connection.send({
      'op': 'matches',
      'id': id,
      'candidates': [
        for (final f in found)
          {
            'entryId': '${f.entry.store}/~${f.entry.uuid}',
            'title': f.title,
            'userName': f.userName,
            'matchedUrl': f.matchedUrl,
            'hasTotp': f.hasTotp,
          },
      ],
    });
    _auditLookup('match file', 'matched', [
      for (final f in found) f.entry.uuid,
    ]);
    service.log.info('match', {'candidates': found.length, 'file': true});
  }

  /// **[D]** `rekeyFile` (protocol.md 5.5): a helper moves the file key
  /// `fromKey` to `toKey` on the logins its `allow` grants cover, never a
  /// system vault's, and the service writes each vault changed itself,
  /// without a prompt; an entry no grant covers is left alone. Answers
  /// `rekeyed` with how many entries changed; audited.
  Future<void> _rekeyFile(int id, Map<String, Object?> m) async {
    final fromKey = m['fromKey'];
    final toKey = m['toKey'];
    if (fromKey is! String ||
        toKey is! String ||
        !tomSecretsIsFileKey(fromKey) ||
        !tomSecretsIsFileKey(toKey)) {
      connection.sendError(id, 'malformed', 'rekeyFile carries two file keys', {
        'reason': 'rekeyFile',
      });
      return;
    }
    if (_isBrowserHost || !_isHelper) {
      service._rateLimits.refused(_admitted!, 1);
      _auditLookup('rekeyFile', 'denied:not_allowed_op');
      connection.sendError(id, 'denied', 'rekeyFile is for the helpers', {
        'reason': 'not_allowed_op',
      });
      return;
    }
    if (!await _unlocked(id, m)) return;
    final resolver = service.vaults.resolver;
    if (resolver == null) {
      connection.sendError(id, 'locked', 'the service is locked');
      return;
    }
    final coverage = await _coverage(resolver);
    final byStore = <String, Set<String>>{};
    if (fromKey != toKey) {
      for (final store in resolver.stores) {
        if (store.metadata.kind == TomSecretsVaultKind.system) continue;
        for (final f in tomSecretsMatchFileLogins(store.entries, fromKey)) {
          if (!coverage.covers(f.entry.store, f.entry.uuid)) continue;
          byStore.putIfAbsent(f.entry.store, () => {}).add(f.entry.uuid);
        }
      }
    }
    final changed = <String>[];
    for (final MapEntry(key: store, value: uuids) in byStore.entries) {
      try {
        await service.editStore(store, (file) {
          for (final entry in file.body.rootGroup.getAllEntries()) {
            final uuid = tomSecretsUuidHex(entry.uuid);
            if (uuids.contains(uuid) &&
                tomSecretsRekeyFileEntry(entry, fromKey, toKey)) {
              changed.add(uuid);
            }
          }
        });
      } on TomSecretsSaveException catch (e) {
        // The vaults written before it keep the new key.
        _auditLookup('rekeyFile ${changed.length}', e.kind, changed);
        connection.sendError(id, e.kind, e.message, {
          'reason': ?e.reason,
          'store': store,
        });
        return;
      }
    }
    _auditLookup('rekeyFile ${changed.length}', 'rekeyed', changed);
    service.log.info('rekey_file', {'entries': changed.length});
    connection.send({'op': 'rekeyed', 'id': id, 'entries': changed.length});
  }

  /// **[D]** `generate` (protocol.md 5.10): an entry whose value the
  /// service makes, at the path the reference names (an overlay of the
  /// dimensions asked for), answered with its reference, UUID and, for a
  /// key pair, its public half; never the value. A `never` grant covering
  /// the reference refuses it; in a development vault on a device whose
  /// security profile is not `production`, an allowing grant decides it;
  /// every other generation is confirmed by an approver (once or never),
  /// or waits with an approval code. `wait` false or `timeoutMs` 0 answers
  /// `denied` reason `approval_needed` at once, no prompt. An existing
  /// entry is `denied` reason `exists` unless `replace` (its old value kept
  /// in its history). Audited with the purpose.
  Future<void> _generate(int id, Map<String, Object?> m) async {
    if (!_features.contains(tomSecretsGenerateFeature)) {
      connection.sendError(
        id,
        'unsupported',
        'generate needs the feature generate in hello',
        {
          'op': 'generate',
          'features': [tomSecretsGenerateFeature],
        },
      );
      return;
    }
    void malformed(String reason, String message) =>
        connection.sendError(id, 'malformed', message, {'reason': reason});
    if (_isBrowserHost || _isPasskeyPlugin) {
      service._rateLimits.refused(_admitted!, 1);
      _auditLookup('generate', 'denied:not_allowed_op');
      connection.sendError(id, 'denied', 'generate is not for this client', {
        'reason': 'not_allowed_op',
      });
      return;
    }
    final ref = m['ref'];
    final kind = m['kind'];
    final params = m['params'] ?? const <String, Object?>{};
    final dims = m['dimensions'] ?? const <String, Object?>{};
    final purpose = m['purpose'];
    final replace = m['replace'] ?? false;
    if (ref is! String || utf8.encode(ref).length > 1024) {
      return malformed('ref', 'generate names a reference');
    }
    if (kind is! String) return malformed('kind', 'generate names a kind');
    if (params is! Map || params.keys.any((k) => k is! String)) {
      return malformed('params', 'params is an object');
    }
    if (dims is! Map ||
        dims.keys.any((k) => k is! String) ||
        dims.values.any((v) => v is! String)) {
      return malformed('dimensions', 'dimensions map names to strings');
    }
    if (purpose is! String || !_isPurpose(purpose)) {
      return malformed('purpose', 'generate names its purpose, one line');
    }
    if (replace is! bool) return malformed('replace', 'replace is a boolean');
    final TomSecretReference parsed;
    try {
      parsed = TomSecretReference.parse(ref, realms: false);
    } on TomSecretsClientException catch (e) {
      connection.sendError(id, e.kind.wireName, e.message, e.details);
      return;
    }
    final target = parsed.target;
    if (target is! TomSecretPathTarget || parsed.fieldGiven) {
      return malformed(
        'ref',
        'generate names an entry by its store and path, without a field',
      );
    }
    final dimensions = <String, String>{...dims.cast<String, String>()};
    for (final q in parsed.qualifiers) {
      if (dimensions[q.dimension] case final v? when v != q.value) {
        return malformed('dimensions', '${q.dimension} is given twice');
      }
      dimensions[q.dimension] = q.value;
    }
    final destination = TomSecretsGenerationTarget(
      store: target.store,
      path: target.segments,
      dimensions: dimensions,
    );
    final TomSecretsGenerationSpec spec;
    try {
      tomSecretsCheckGenerationPath(destination);
      spec = TomSecretsGenerationSpec.parse(
        kind,
        params.cast<String, Object?>(),
        title: destination.title,
      );
    } on TomSecretsGenerationException catch (e) {
      return malformed(e.reason, e.message);
    }
    final delay = service._rateLimits.delayFor(_admitted!);
    if (delay > Duration.zero) await Future<void>.delayed(delay);
    if (!await _unlocked(id, m)) return;
    final resolver = service.vaults.resolver;
    if (resolver == null) {
      connection.sendError(id, 'locked', 'the service is locked');
      return;
    }
    final store = resolver.stores
        .where((s) => s.name == destination.store)
        .firstOrNull;
    if (store == null) {
      connection.sendError(id, 'not_found', 'no store ${destination.store}', {
        'store': destination.store,
      });
      return;
    }
    final canonical = TomSecretReference(
      qualifiers: [
        for (final d in (dimensions.keys.toList()..sort()))
          TomSecretBinding(d, dimensions[d]!),
      ],
      target: target,
    ).canonical;
    final what = 'generate ${spec.kind.wireName} $canonical: $purpose';
    void refuse(String kind, String reason, String message) {
      if (tomSecretsRefusalKinds.contains(kind)) {
        service._rateLimits.refused(_admitted!, 1);
      }
      _auditLookup(what, '$kind:$reason');
      connection.sendError(id, kind, message, {'reason': reason});
    }

    try {
      if (tomSecretsGenerationEntryOf(store.file, destination) != null &&
          !replace) {
        return refuse('denied', 'exists', '$canonical exists');
      }
    } on TomSecretsGenerationException catch (e) {
      return malformed(e.reason, e.message);
    }
    final identity = _requestIdentity(m);
    final relaxations = tomSecretsProfileDevelopmentRelaxations(
      tomSecretsRequestRelaxations([store.metadata]),
      service.profileRelaxations,
    );
    final policy = service.config.policy ?? service.approvals;
    if (policy is! TomSecretsGenerationPolicy) {
      return refuse('denied', 'no_approver', 'no approver');
    }
    final entryType = switch (spec.kind) {
      TomSecretsGenerationKind.ssh => TomSecretsEntryType.sshKey,
      TomSecretsGenerationKind.pgp => TomSecretsEntryType.pgpKey,
      TomSecretsGenerationKind.androidKeystore ||
      TomSecretsGenerationKind.x509SelfSigned =>
        TomSecretsEntryType.certificate,
      _ => TomSecretsEntryType.login,
    };
    // Only a development vault on a device whose profile relaxes its
    // checks lets a grant decide a generation; everywhere else an approver
    // confirms it (the value is new or replaced: a write, not a read).
    final decision = await (policy as TomSecretsGenerationPolicy)
        .decideGeneration(
          TomSecretsAccessBatch(
            identity: identity,
            client: _client,
            items: const [],
            wait: m['wait'] != false,
            timeout: switch (m['timeoutMs']) {
              final int ms when ms >= 0 => Duration(milliseconds: ms),
              _ => null,
            },
            onProgress: (p) =>
                connection.send({'op': 'progress', 'id': id, ...p}),
            clientTokenHash: _clientTokenHash,
            relaxations: relaxations,
          ),
          TomSecretsGenerationAsk(
            reference: canonical,
            store: store.name,
            development:
                store.metadata.kind == TomSecretsVaultKind.development &&
                service.securityProfile != TomSecretsSecurityProfile.production,
            prompt: {
              'ref': canonical,
              'store': store.name,
              'path': destination.path.join('/'),
              'kind': spec.kind.wireName,
              'purpose': purpose,
              'replace': replace,
              if (dimensions.isNotEmpty) 'dimensions': dimensions,
              'entryType': entryType.wireName,
            },
          ),
        );
    if (decision is TomSecretsAccessDenied) {
      return refuse(
        decision.kind,
        decision.reason,
        decision.reason == 'approval_needed'
            ? 'generating $canonical needs an approval'
            : 'not generated',
      );
    }
    final allowed = decision as TomSecretsAccessAllowed;
    final TomSecretsGeneratedMaterial material;
    try {
      material = await tomSecretsGenerateMaterial(spec);
    } on Object catch (e) {
      service.log.error('generate_failed', e, {'kind': spec.kind.wireName});
      _auditLookup(what, 'internal');
      connection.sendError(id, 'internal', 'the value could not be made', {
        'code': e.runtimeType.toString(),
      });
      return;
    }
    TomSecretsGenerationWrite? written;
    try {
      await service.editStore(store.name, (file) {
        written = tomSecretsWriteGenerated(
          file,
          destination,
          material,
          purpose: purpose,
          replace: replace,
        );
      });
    } on TomSecretsGenerationException catch (e) {
      // The file moved while the approver answered: an entry there now.
      return e.reason == 'conflict'
          ? refuse('denied', 'exists', e.message)
          : malformed(e.reason, e.message);
    } on TomSecretsSaveException catch (e) {
      _auditLookup(what, '${e.kind}:${e.reason ?? ''}');
      connection.sendError(id, e.kind, e.message, {
        'reason': ?e.reason,
        'store': store.name,
      });
      return;
    }
    final w = written!;
    service.audit?.add(
      TomSecretsAuditRecord(
        time: DateTime.now().toUtc(),
        host: service.host,
        identity: identity.toJson(),
        refs: [what],
        outcome: w.replaced ? 'replaced' : 'generated',
        grantId: allowed.grantId,
        approver: allowed.approver,
        entries: [w.uuid],
      ),
    );
    service.log.info('generated', {
      'kind': spec.kind.wireName,
      'replaced': w.replaced,
    });
    connection.send({
      'op': 'generated',
      'id': id,
      'ref': canonical,
      'store': store.name,
      'uuid': w.uuid,
      'replaced': w.replaced,
      if (material.public case final public?) 'public': public.toJson(),
    });
  }

  /// **[D]** Whether request [id] of [op] (protocol.md 5.11) may go on:
  /// the feature `requests` named in `hello`, a client that is neither the
  /// browser host nor the passkey plugin; else answers it and is false.
  bool _requestsAllowed(
    int id,
    String op, {
    String feature = tomSecretsRequestsFeature,
  }) {
    if (!_features.contains(feature)) {
      connection.sendError(
        id,
        'unsupported',
        '$op needs the feature $feature in hello',
        {
          'op': op,
          'features': [feature],
        },
      );
      return false;
    }
    if (_isBrowserHost || _isPasskeyPlugin) {
      service._rateLimits.refused(_admitted!, 1);
      _auditLookup(op, 'denied:not_allowed_op');
      connection.sendError(id, 'denied', '$op is not for this client', {
        'reason': 'not_allowed_op',
      });
      return false;
    }
    return true;
  }

  /// **[D]** The decision of the entry request policy for [reference] in
  /// [store] (protocol.md 5.11), no prompt.
  Future<TomSecretsAccess> _decideEntryRequest(
    Map<String, Object?> m,
    String reference,
    String store,
  ) async {
    final policy = service.config.policy ?? service.approvals;
    if (policy is! TomSecretsEntryRequestPolicy) {
      return const TomSecretsAccessDenied('not_granted');
    }
    return (policy as TomSecretsEntryRequestPolicy).decideEntryRequest(
      TomSecretsAccessBatch(
        identity: _requestIdentity(m),
        client: _client,
        items: const [],
        clientTokenHash: _clientTokenHash,
      ),
      reference: reference,
      store: store,
    );
  }

  /// **[D]** `entry.request` (protocol.md 5.11): an entry with the fields
  /// named and empty, marked requested (who asked, why, the fields), or the
  /// entry there with the fields it lacks added empty, its values kept;
  /// answered with its reference and the `tsm-entry:` link, never a value.
  /// Decided by the grant of the reference with no prompt (none: `denied`,
  /// `not_granted`). Audited (`requested`).
  Future<void> _entryRequest(int id, Map<String, Object?> m) async {
    if (!_requestsAllowed(id, 'entry.request')) return;
    void malformed(String reason, String message) =>
        connection.sendError(id, 'malformed', message, {'reason': reason});
    final ref = m['ref'];
    final rawFields = m['fields'];
    final dims = m['dimensions'] ?? const <String, Object?>{};
    final purpose = m['purpose'];
    if (ref is! String || utf8.encode(ref).length > 1024) {
      return malformed('ref', 'entry.request names a reference');
    }
    if (rawFields is! List) {
      return malformed('fields', 'fields is a list of 1 to 32 fields');
    }
    if (dims is! Map ||
        dims.keys.any((k) => k is! String) ||
        dims.values.any((v) => v is! String)) {
      return malformed('dimensions', 'dimensions map names to strings');
    }
    if (purpose is! String || !_isPurpose(purpose)) {
      return malformed('purpose', 'entry.request names its purpose, one line');
    }
    final TomSecretReference parsed;
    try {
      parsed = TomSecretReference.parse(ref, realms: false);
    } on TomSecretsClientException catch (e) {
      connection.sendError(id, e.kind.wireName, e.message, e.details);
      return;
    }
    final target = parsed.target;
    if (target is! TomSecretPathTarget || parsed.fieldGiven) {
      return malformed(
        'ref',
        'entry.request names an entry by its store and path, without a field',
      );
    }
    final dimensions = <String, String>{...dims.cast<String, String>()};
    for (final q in parsed.qualifiers) {
      if (dimensions[q.dimension] case final v? when v != q.value) {
        return malformed('dimensions', '${q.dimension} is given twice');
      }
      dimensions[q.dimension] = q.value;
    }
    final destination = TomSecretsGenerationTarget(
      store: target.store,
      path: target.segments,
      dimensions: dimensions,
    );
    final List<TomSecretsRequestedField> fields;
    try {
      tomSecretsCheckGenerationPath(destination);
      fields = [for (final f in rawFields) TomSecretsRequestedField.fromJson(f)];
      tomSecretsCheckRequestedFields(fields);
    } on TomSecretsGenerationException catch (e) {
      return malformed(e.reason, e.message);
    }
    final delay = service._rateLimits.delayFor(_admitted!);
    if (delay > Duration.zero) await Future<void>.delayed(delay);
    if (!await _unlocked(id, m)) return;
    final resolver = service.vaults.resolver;
    if (resolver == null) {
      connection.sendError(id, 'locked', 'the service is locked');
      return;
    }
    final store = resolver.stores
        .where((s) => s.name == destination.store)
        .firstOrNull;
    if (store == null) {
      connection.sendError(id, 'not_found', 'no store ${destination.store}', {
        'store': destination.store,
      });
      return;
    }
    final canonical = TomSecretReference(
      qualifiers: [
        for (final d in (dimensions.keys.toList()..sort()))
          TomSecretBinding(d, dimensions[d]!),
      ],
      target: target,
    ).canonical;
    final what = 'entry.request $canonical: $purpose';
    final decision = await _decideEntryRequest(m, canonical, store.name);
    if (decision is TomSecretsAccessDenied) {
      service._rateLimits.refused(_admitted!, 1);
      _auditLookup(what, '${decision.kind}:${decision.reason}');
      connection.sendError(id, decision.kind, 'not requested', {
        'reason': decision.reason,
      });
      return;
    }
    final identity = _requestIdentity(m);
    final request = TomSecretsEntryRequest(
      program: identity.script ?? identity.exe,
      client: _client['name'] as String?,
      purpose: purpose,
      at: DateTime.now().toUtc(),
      fields: fields,
    );
    TomSecretsRequestWrite? written;
    try {
      await service.editStore(store.name, (file) {
        written = tomSecretsWriteRequest(file, destination, request);
      });
    } on TomSecretsGenerationException catch (e) {
      return malformed(e.reason, e.message);
    } on TomSecretsSaveException catch (e) {
      _auditLookup(what, '${e.kind}:${e.reason ?? ''}');
      connection.sendError(id, e.kind, e.message, {
        'reason': ?e.reason,
        'store': store.name,
      });
      return;
    }
    final w = written!;
    service.audit?.add(
      TomSecretsAuditRecord(
        time: DateTime.now().toUtc(),
        host: service.host,
        identity: identity.toJson(),
        refs: [what],
        outcome: 'requested',
        grantId: (decision as TomSecretsAccessAllowed).grantId,
        entries: [w.uuid],
      ),
    );
    service.log.info('requested', {'existed': w.existed});
    connection.send({
      'op': 'entry.requested',
      'id': id,
      'ref': canonical,
      'store': store.name,
      'uuid': w.uuid,
      'link': tomSecretsEntryLink(
        store.name,
        w.uuid,
        realm: service.config.realmEngine ? service.realmName : null,
      ),
      'existed': w.existed,
    });
  }

  /// **[D]** `entry.state` (protocol.md 5.11): which fields of the entry
  /// are set (those named, else the requested ones), and who requested it;
  /// never a value. Decided by the grant of the reference with no prompt.
  Future<void> _entryState(int id, Map<String, Object?> m) async {
    if (!_requestsAllowed(id, 'entry.state')) return;
    final ref = m['ref'];
    final dims = m['dimensions'] ?? const <String, Object?>{};
    final names = m['fields'];
    if (ref is! String || utf8.encode(ref).length > 1024) {
      connection.sendError(id, 'malformed', 'entry.state names a reference', {
        'reason': 'ref',
      });
      return;
    }
    if (dims is! Map ||
        dims.keys.any((k) => k is! String) ||
        dims.values.any((v) => v is! String)) {
      connection.sendError(id, 'malformed', 'dimensions map names to strings', {
        'reason': 'dimensions',
      });
      return;
    }
    if (names != null &&
        (names is! List ||
            names.length > tomSecretsMaxRequestedFields ||
            names.any((n) => n is! String || n.isEmpty))) {
      connection.sendError(id, 'malformed', 'fields names up to 32 fields', {
        'reason': 'fields',
      });
      return;
    }
    if (!await _unlocked(id, m)) return;
    final resolver = service.vaults.resolver;
    if (resolver == null) {
      connection.sendError(id, 'locked', 'the service is locked');
      return;
    }
    final TomSecretsResolution found;
    try {
      // Found by its title, which every entry has: no value is read.
      found = resolver.resolve(
        ref,
        dimensions: dims.cast<String, String>(),
        field: KdbxKeyCommon.TITLE.key,
      );
      found.value.dispose();
    } on TomSecretsResolveException catch (e) {
      connection.sendError(id, e.kind.wireName, e.message, e.details);
      return;
    }
    final canonical = _canonicalRef(ref);
    final decision = await _decideEntryRequest(
      m,
      canonical,
      found.entry.store,
    );
    if (decision is TomSecretsAccessDenied) {
      service._rateLimits.refused(_admitted!, 1);
      connection.sendError(id, decision.kind, 'not answered', {
        'reason': decision.reason,
      });
      return;
    }
    final entry = found.entry.entry;
    final request = TomSecretsEntryRequest.of(entry);
    final fields = names == null
        ? request?.fields ?? const <TomSecretsRequestedField>[]
        : [
            for (final n in (names as List).cast<String>())
              request?.fields.where((f) => f.name == n).firstOrNull ??
                  TomSecretsRequestedField(
                    name: n,
                    kind: entry.getBinary(KdbxKey(n)) != null
                        ? TomSecretsRequestedFieldKind.file
                        : TomSecretsRequestedFieldKind.secret,
                  ),
          ];
    connection.send({
      'op': 'entry.fields',
      'id': id,
      'ref': canonical,
      'store': found.entry.store,
      'uuid': found.entry.uuid,
      'fields': {
        for (final MapEntry(:key, :value) in tomSecretsRequestedFieldStates(
          entry,
          fields,
        ).entries)
          key: value ? 'set' : 'empty',
      },
      if (request != null)
        'requested': {
          'program': request.program,
          'client': ?request.client,
          'purpose': request.purpose,
          'at': request.at.toUtc().toIso8601String(),
        },
    });
  }

  /// **[D]** `config.get` (protocol.md 5.13): the plain fields of the
  /// configuration entry [m] names, decided by the grant of the reference
  /// with no prompt (as a requested entry); an entry of another type is
  /// `denied` `not_config`, one holding a protected value or an attachment
  /// `denied` `secret_field`, so no secret is ever answered. Audited
  /// (`config`).
  Future<void> _configGet(int id, Map<String, Object?> m) async {
    if (!_requestsAllowed(id, 'config.get', feature: tomSecretsConfigFeature)) {
      return;
    }
    final ref = m['ref'];
    final dims = m['dimensions'] ?? const <String, Object?>{};
    final purpose = m['purpose'];
    if (ref is! String || utf8.encode(ref).length > 1024) {
      connection.sendError(id, 'malformed', 'config.get names a reference', {
        'reason': 'ref',
      });
      return;
    }
    if (dims is! Map ||
        dims.keys.any((k) => k is! String) ||
        dims.values.any((v) => v is! String)) {
      connection.sendError(id, 'malformed', 'dimensions map names to strings', {
        'reason': 'dimensions',
      });
      return;
    }
    if (purpose != null && !_isPurpose(purpose)) {
      connection.sendError(
        id,
        'malformed',
        'the purpose is one line of at most 512 bytes',
        {'reason': 'purpose'},
      );
      return;
    }
    try {
      if (TomSecretReference.parse(ref, realms: false).fieldGiven) {
        connection.sendError(id, 'malformed', 'config.get names an entry', {
          'reason': 'ref',
        });
        return;
      }
    } on TomSecretsClientException catch (e) {
      connection.sendError(id, e.kind.wireName, e.message, e.details);
      return;
    }
    if (!await _unlocked(id, m)) return;
    final resolver = service.vaults.resolver;
    if (resolver == null) {
      connection.sendError(id, 'locked', 'the service is locked');
      return;
    }
    final TomSecretsResolution found;
    try {
      // Found by its title, which every entry has: no value is read.
      found = resolver.resolve(
        ref,
        dimensions: dims.cast<String, String>(),
        field: KdbxKeyCommon.TITLE.key,
      );
      found.value.dispose();
    } on TomSecretsResolveException catch (e) {
      connection.sendError(id, e.kind.wireName, e.message, e.details);
      return;
    }
    final canonical = _canonicalRef(ref);
    void audit(String outcome) => service.audit?.add(
      TomSecretsAuditRecord(
        time: DateTime.now().toUtc(),
        host: service.host,
        identity: _identity!.toJson(),
        refs: [canonical],
        outcome: outcome,
        entries: [found.entry.uuid],
        purpose: purpose as String?,
      ),
    );
    void refuse(String reason, String message, [Map<String, Object?>? more]) {
      service._rateLimits.refused(_admitted!, 1);
      audit('denied:$reason');
      connection.sendError(id, 'denied', message, {'reason': reason, ...?more});
    }

    final decision = await _decideEntryRequest(
      m,
      canonical,
      found.entry.store,
    );
    if (decision is TomSecretsAccessDenied) {
      return refuse(decision.reason, 'not answered');
    }
    final entry = found.entry.entry;
    if (!tomSecretsIsConfigEntry(entry)) {
      return refuse('not_config', 'the entry is no configuration entry');
    }
    final secret = tomSecretsConfigSecretField(entry);
    if (secret != null) {
      return refuse('secret_field', 'the configuration entry holds a secret', {
        'field': secret,
      });
    }
    final storeStatus = service.vaults.statusOf(found.entry.store);
    final fetchedAt = (storeStatus?.fetchedAt ?? DateTime.now()).toUtc();
    audit('config');
    connection.send({
      'op': 'config',
      'id': id,
      'ref': canonical,
      'store': found.entry.store,
      'uuid': found.entry.uuid,
      'fields': tomSecretsConfigFieldsOf(entry),
      'version': {
        'modified': (found.modified?.toUtc() ?? fetchedAt).toIso8601String(),
        'revision': storeStatus?.revision ?? '',
      },
    });
  }

  /// **[D]** `vaults.list` (protocol.md 5.14): the stores this device
  /// serves in this realm with their kinds, environments and the realm's
  /// security profile, to a client holding at least one `allow` grant, with
  /// no prompt (`denied` `not_granted` otherwise); no entry and no value.
  /// Audited (`vaults`).
  Future<void> _vaultsList(int id, Map<String, Object?> m) async {
    if (!_requestsAllowed(id, 'vaults.list', feature: tomSecretsVaultsFeature)) {
      return;
    }
    if (m['realm'] case final Object realm when realm is! String) {
      connection.sendError(id, 'malformed', 'realm names a realm', {
        'reason': 'realm',
      });
      return;
    }
    if (!await _unlocked(id, m)) return;
    final resolver = service.vaults.resolver;
    if (resolver == null) {
      connection.sendError(id, 'locked', 'the service is locked');
      return;
    }
    void audit(String outcome) => service.audit?.add(
      TomSecretsAuditRecord(
        time: DateTime.now().toUtc(),
        host: service.host,
        identity: _identity!.toJson(),
        refs: const ['vaults.list'],
        outcome: outcome,
      ),
    );
    if (!(await _coverage(resolver)).hasAllowGrant) {
      service._rateLimits.refused(_admitted!, 1);
      audit('denied:not_granted');
      connection.sendError(id, 'denied', 'the client holds no grant', {
        'reason': 'not_granted',
      });
      return;
    }
    final stores = [...resolver.stores]..sort((a, b) => a.name.compareTo(b.name));
    audit('vaults');
    connection.send({
      'op': 'vaults',
      'id': id,
      'items': [
        for (final store in stores)
          {
            'store': store.name,
            if (_features.contains(tomSecretsRealmsFeature))
              'realm': service.realmName,
            'kind': store.metadata.kind.name,
            'dimensions': tomSecretsVaultDimensions(store),
            'securityProfile': service.securityProfileId,
          },
      ],
    });
  }

  /// The browser host's `once` entries (`<store>/<uuid>`) still held.
  Set<String> _browserOnceEntries() {
    final held = service._browserOnce[_browserSubject()];
    if (held == null) return const {};
    final now = DateTime.now();
    held.removeWhere((_, until) => !until.isAfter(now));
    return held.keys.toSet();
  }

  /// The browser host as its grants name it: started by its browser.
  String _browserSubject() => tomSecretsGrantSubject(
    _identity!,
    const TomSecretsApprovalAnswer(
      decision: 'always',
      secret: 'all',
      approver: '',
    ),
    browser: true,
  );

  /// The browser host's `match` that no grant covers (protocol.md 5.5,
  /// DP-44): when the page has logins in the personal and shared vaults
  /// ([options]), the approvers are asked once for all of them
  /// (`approval_needed` with `browser` and `url`). `always` writes the
  /// grants for the browser host as started by its browser (`exe-from`) with
  /// the scope picked, `never` its never grants; `once` lets it list those
  /// logins and read each once for [TomSecretsService.browserOnceFor]. The
  /// logins allowed are listed. No approver connected, refused or
  /// unanswered: none.
  Future<List<TomSecretsLoginMatch>> _browserApproved(
    int id,
    String url,
    List<TomSecretsLoginMatch> options,
  ) async {
    final allowed = await _browserAllowed(id, url, [
      for (final f in options) (store: f.entry.store, uuid: f.entry.uuid),
    ]);
    return [
      for (var i = 0; i < options.length; i++)
        if (allowed.contains(i)) options[i],
    ];
  }

  /// The browser prompt (protocol.md 5.5, 5.8) for the entries [options]
  /// of the page [url] (logins, or passkeys with [passkey]): the approvers
  /// asked once for all of them; `always` writes the grants for the browser
  /// host as started by its browser, `once` lets it use them for
  /// [TomSecretsService.browserOnceFor]. Answers the indices allowed; none
  /// with no approver connected, refused or unanswered.
  Future<Set<int>> _browserAllowed(
    int id,
    String url,
    List<({String store, String uuid})> options, {
    bool passkey = false,
  }) async {
    if (options.isEmpty) return const {};
    final policy = service.config.policy ?? service.approvals;
    final resolver = service.vaults.resolver;
    if (policy is! TomSecretsApprovals || resolver == null) return const {};
    final items = <TomSecretsAccessRequest>[];
    for (final o in options) {
      final resolution = resolver.resolve(
        '${o.store}/~${o.uuid}',
        field: 'Title',
      );
      resolution.value.dispose();
      items.add(
        TomSecretsAccessRequest(
          reference: '${o.store}/~${o.uuid}',
          resolution: resolution,
          client: _client,
          identity: _identity!,
        ),
      );
    }
    final answers = await policy.askBrowser(
      TomSecretsAccessBatch(
        identity: _identity!,
        client: _client,
        items: items,
        onProgress: (p) => connection.send({'op': 'progress', 'id': id, ...p}),
        clientTokenHash: _clientTokenHash,
      ),
      url,
      passkey: passkey,
    );
    if (answers == null) return const {};
    final allowed = {
      for (var i = 0; i < options.length; i++)
        if (answers[i] is TomSecretsAccessAllowed) i,
    };
    // An `always` wrote grants; a `once` did not: remember it.
    final coverage = await _coverage(resolver);
    final held = service._browserOnce.putIfAbsent(_browserSubject(), () => {});
    final until = DateTime.now().add(TomSecretsService.browserOnceFor);
    for (final i in allowed) {
      final o = options[i];
      if (!coverage.covers(o.store, o.uuid)) {
        held['${o.store}/${o.uuid}'] = until;
      }
    }
    return allowed;
  }

  /// The entries this connection may read once without asking: a login the
  /// user picked `once` at a helper's pick prompt (protocol.md 5.5), by
  /// `<store>/<uuid>`; the next `get` of it takes it.
  final Map<String, String?> _pickedOnce = {};

  /// `match` with `pick` (protocol.md 5.5, part-os-integration): one login
  /// for a helper. One covered login answers; of several, the one an allow
  /// grant names by its reference (a remembered pick); else, when the vaults
  /// hold logins of the site (covered or not), the approvers pick one of
  /// them at a prompt (the covered ones when there are several): `always`
  /// writes a grant for it, `once` lets this connection read it once.
  /// Refused, unanswered or with no approver: none.
  Future<List<TomSecretsLoginMatch>> _picked(
    int id,
    String url,
    List<TomSecretsLoginMatch> covered,
    TomSecretsCoverage coverage,
    List<TomSecretsIndexedEntry> eligible,
    List<TomSecretsLoginMatch> Function(Iterable<TomSecretsIndexedEntry>)
    matching,
  ) async {
    if (covered.length == 1) return covered;
    if (covered.length > 1) {
      final named = [
        for (final f in covered)
          if (coverage.named(f.entry.store, f.entry.uuid)) f,
      ];
      if (named.length == 1) return named;
    }
    final options = covered.length > 1 ? covered : matching(eligible);
    if (options.isEmpty) return const [];
    final policy = service.config.policy ?? service.approvals;
    final resolver = service.vaults.resolver;
    if (policy is! TomSecretsApprovals || resolver == null) return const [];
    final items = <TomSecretsAccessRequest>[];
    for (final f in options) {
      final ref = '${f.entry.store}/~${f.entry.uuid}';
      final resolution = resolver.resolve(ref, field: 'Title');
      resolution.value.dispose();
      items.add(
        TomSecretsAccessRequest(
          reference: ref,
          resolution: resolution,
          client: _client,
          identity: _identity!,
        ),
      );
    }
    final answer = await policy.askPick(
      TomSecretsAccessBatch(
        identity: _identity!,
        client: _client,
        items: items,
        onProgress: (p) => connection.send({'op': 'progress', 'id': id, ...p}),
        clientTokenHash: _clientTokenHash,
      ),
      [
        for (final f in options)
          {
            'entryId': '${f.entry.store}/~${f.entry.uuid}',
            'title': f.title,
            'userName': f.userName,
            'matchedUrl': f.matchedUrl,
          },
      ],
      url,
    );
    if (answer == null) return const [];
    final picked = options[answer.index];
    _pickedOnce['${picked.entry.store}/${picked.entry.uuid}'] = answer.approver;
    return [picked];
  }

  /// `propose` (protocol.md 5.5): a login the browser host or a helper
  /// (git's `store`) proposes, passed to the attached manager app as the
  /// event `proposal`; nothing is kept. Only for a client holding an `allow`
  /// grant; a helper's credential the vaults hold already is ignored
  /// (`accepted` with `known`, DP-52).
  Future<void> _propose(int id, Map<String, Object?> m) async {
    if (m.containsKey('fileKey')) return _proposeFile(id, m);
    final url = m['url'];
    final title = m['title'];
    final userName = m['userName'];
    final password = m['password'];
    if (url is! String ||
        url.isEmpty ||
        url.length > 4096 ||
        userName is! String ||
        password is! String ||
        (title != null && title is! String)) {
      connection.sendError(
        id,
        'malformed',
        'propose carries url, userName and password',
        {'reason': 'propose'},
      );
      return;
    }
    final site = TomSecretsSiteUrl.parse(url)?.host ?? '';
    Future<void> refuse() async {
      service._rateLimits.refused(_admitted!, 1);
      _auditLookup('propose $site', 'denied:not_allowed_op');
      connection.sendError(id, 'denied', 'propose is not for this client', {
        'reason': 'not_allowed_op',
      });
    }

    final helper = !_isBrowserHost && _isHelper;
    if (!_isBrowserHost && !helper) return refuse();
    if (!await _unlocked(id, m)) return;
    final resolver = service.vaults.resolver;
    if (resolver == null) {
      connection.sendError(id, 'locked', 'the service is locked');
      return;
    }
    if (!(await _coverage(resolver)).hasAllowGrant) return refuse();
    // A helper's `store` (git saw the credential work, DP-52): a credential
    // the vaults hold already is ignored; only a new one is proposed.
    if (helper && _known(resolver, url, userName, password)) {
      _auditLookup('propose $site', 'known');
      connection.send({'op': 'accepted', 'id': id, 'known': true});
      return;
    }
    final sent = service._emitToApps({
      'op': 'proposal',
      'url': url,
      'title': ?title,
      'userName': userName,
      'password': password,
    });
    if (!sent) {
      _auditLookup('propose $site', 'unavailable');
      connection.sendError(id, 'unavailable', 'no app is attached', {
        'reason': 'no_app',
      });
      return;
    }
    _auditLookup('propose $site', 'accepted');
    service.log.info('proposal', {});
    connection.send({'op': 'accepted', 'id': id});
  }

  /// **[D]** `propose` with `fileKey` (protocol.md 5.5): a helper's file
  /// password (an office application saw it open the file), passed to the
  /// attached app as the event `proposal` with `fileKey`, `title` (the
  /// file's name) and `toModify`. A login naming the file that holds that
  /// password already (`OfficeModifyPassword` for a password to modify) is
  /// `known` and not passed on.
  Future<void> _proposeFile(int id, Map<String, Object?> m) async {
    final fileKey = m['fileKey'];
    final title = m['title'];
    final userName = m['userName'] ?? '';
    final password = m['password'];
    final toModify = m['toModify'] ?? false;
    if (m.containsKey('url') ||
        fileKey is! String ||
        !tomSecretsIsFileKey(fileKey) ||
        title is! String ||
        title.isEmpty ||
        title.length > 4096 ||
        userName is! String ||
        password is! String ||
        toModify is! bool) {
      connection.sendError(
        id,
        'malformed',
        'propose carries fileKey, title and password',
        {'reason': 'propose'},
      );
      return;
    }
    Future<void> refuse() async {
      service._rateLimits.refused(_admitted!, 1);
      _auditLookup('propose file', 'denied:not_allowed_op');
      connection.sendError(id, 'denied', 'propose is not for this client', {
        'reason': 'not_allowed_op',
      });
    }

    if (_isBrowserHost || !_isHelper) return refuse();
    if (!await _unlocked(id, m)) return;
    final resolver = service.vaults.resolver;
    if (resolver == null) {
      connection.sendError(id, 'locked', 'the service is locked');
      return;
    }
    if (!(await _coverage(resolver)).hasAllowGrant) return refuse();
    final field = toModify
        ? KdbxKey(tomSecretsOfficeModifyPasswordField)
        : KdbxKeyCommon.PASSWORD;
    final known = tomSecretsMatchFileLogins([
      for (final store in resolver.stores) ...store.entries,
    ], fileKey).any((f) => f.entry.entry.getString(field)?.getText() == password);
    if (known) {
      _auditLookup('propose file', 'known');
      connection.send({'op': 'accepted', 'id': id, 'known': true});
      return;
    }
    final sent = service._emitToApps({
      'op': 'proposal',
      'fileKey': fileKey,
      'title': title,
      'userName': userName,
      'password': password,
      if (toModify) 'toModify': true,
    });
    if (!sent) {
      _auditLookup('propose file', 'unavailable');
      connection.sendError(id, 'unavailable', 'no app is attached', {
        'reason': 'no_app',
      });
      return;
    }
    _auditLookup('propose file', 'accepted');
    service.log.info('proposal', {'file': true});
    connection.send({'op': 'accepted', 'id': id});
  }

  // ── Passkeys [C] (protocol.md 5.8) ───────────────────────────────────

  /// The request's `url` and `rpId` when they are well formed and the page
  /// may use that relying party; otherwise the refusal was sent and null
  /// answered. Only the browser host is answered (`not_allowed_op`).
  ({String url, String rpId})? _passkeyRequest(
    int id,
    String op,
    Map<String, Object?> m,
  ) {
    final url = m['url'];
    final rpId = m['rpId'];
    if (!_isBrowserHost && !_isPasskeyPlugin) {
      service._rateLimits.refused(_admitted!, 1);
      _auditLookup(
        '$op ${rpId is String ? rpId : ''}',
        'denied:not_allowed_op',
      );
      connection.sendError(id, 'denied', '$op is not for this client', {
        'reason': 'not_allowed_op',
      });
      return null;
    }
    if (url is! String || url.isEmpty || url.length > 4096 || rpId is! String) {
      connection.sendError(id, 'malformed', '$op carries url and rpId', {
        'reason': 'url',
      });
      return null;
    }
    if (!tomSecretsRpIdValidFor(url, rpId)) {
      _auditLookup('$op $rpId', 'denied:rp_id');
      connection.sendError(id, 'denied', 'the page may not use $rpId', {
        'reason': 'rp_id',
      });
      return null;
    }
    return (url: url, rpId: rpId.toLowerCase());
  }

  /// The passkeys of [rpId] in the personal and shared vaults (never a
  /// system vault's), with [allowed] credential ids only when it names some.
  static List<({TomSecretsIndexedEntry entry, TomSecretsPasskey passkey})>
  _passkeysOf(
    TomSecretsResolver resolver,
    String rpId, [
    Set<String> allowed = const {},
  ]) => [
    for (final store in resolver.stores)
      if (store.metadata.kind != TomSecretsVaultKind.system)
        for (final e in store.entries)
          if (!e.isOverlay)
            if (TomSecretsPasskey.fromEntry(e.entry) case final p?)
              if (p.relyingParty.toLowerCase() == rpId &&
                  (allowed.isEmpty ||
                      allowed.contains(tomSecretsBase64Url(p.credentialId))))
                (entry: e, passkey: p),
  ];

  /// The passkeys of a `passkeys` / `passkeyGet` the browser host may use:
  /// those a grant covers or a `once` holds; when none is and the vaults
  /// hold some ([ask]), the browser prompt decides.
  Future<List<({TomSecretsIndexedEntry entry, TomSecretsPasskey passkey})>>
  _usablePasskeys(
    int id,
    String url,
    TomSecretsResolver resolver,
    String rpId,
    Set<String> allowed, {
    required bool ask,
  }) async {
    final all = _passkeysOf(resolver, rpId, allowed);
    final coverage = await _coverage(resolver);
    final once = _browserOnceEntries();
    final usable = [
      for (final p in all)
        if (coverage.covers(p.entry.store, p.entry.uuid) ||
            once.contains('${p.entry.store}/${p.entry.uuid}'))
          p,
    ];
    if (usable.isNotEmpty || !ask) return usable;
    final picked = await _browserAllowed(id, url, [
      for (final p in all) (store: p.entry.store, uuid: p.entry.uuid),
    ], passkey: true);
    return [
      for (var i = 0; i < all.length; i++)
        if (picked.contains(i)) all[i],
    ];
  }

  static String _b64url(List<int> bytes) =>
      base64Url.encode(bytes).replaceAll('=', '');

  /// `passkeys` (protocol.md 5.8): the page's passkeys the browser host may
  /// use, by their names and credential ids, never a key; audited.
  Future<void> _passkeys(int id, Map<String, Object?> m) async {
    final request = _passkeyRequest(id, 'passkeys', m);
    if (request == null) return;
    final allowedIds = m['allowCredentials'];
    if (allowedIds != null &&
        (allowedIds is! List || allowedIds.any((a) => a is! String))) {
      connection.sendError(id, 'malformed', 'allowCredentials are strings', {
        'reason': 'credentials',
      });
      return;
    }
    final delay = service._rateLimits.delayFor(_admitted!);
    if (delay > Duration.zero) await Future<void>.delayed(delay);
    if (!await _unlocked(id, m)) return;
    final resolver = service.vaults.resolver;
    if (resolver == null) {
      connection.sendError(id, 'locked', 'the service is locked');
      return;
    }
    final found =
        await _usablePasskeys(id, request.url, resolver, request.rpId, {
          for (final a in (allowedIds as List?) ?? const [])
            tomSecretsBase64Url(a as String),
        }, ask: true);
    connection.send({
      'op': 'passkeyCandidates',
      'id': id,
      'candidates': [
        for (final p in found)
          {
            'entryId': '${p.entry.store}/~${p.entry.uuid}',
            'title': p.entry.entry.label ?? p.passkey.relyingParty,
            'userName':
                p.passkey.userName ??
                p.entry.entry.getString(KdbxKeyCommon.USER_NAME)?.getText() ??
                '',
            'credentialId': tomSecretsBase64Url(p.passkey.credentialId),
          },
      ],
    });
    _auditLookup('passkeys ${request.rpId}', 'matched', [
      for (final p in found) p.entry.uuid,
    ]);
  }

  /// `passkeyGet` (protocol.md 5.8): a sign-in signed with the passkey the
  /// user picked from the extension's list; only one `passkeys` answers for
  /// the page; never the key; audited.
  Future<void> _passkeyGet(int id, Map<String, Object?> m) async {
    final request = _passkeyRequest(id, 'passkeyGet', m);
    if (request == null) return;
    final entryId = m['entryId'];
    final hash = m['clientDataHash'];
    Uint8List? clientDataHash;
    if (hash is String) {
      try {
        clientDataHash = tomSecretsDecodeBase64(hash);
      } on FormatException {
        clientDataHash = null;
      }
    }
    if (entryId is! String || clientDataHash?.length != 32) {
      connection.sendError(
        id,
        'malformed',
        'passkeyGet carries an entryId and a 32-byte clientDataHash',
        {'reason': 'client_data'},
      );
      return;
    }
    if (!await _unlocked(id, m)) return;
    final resolver = service.vaults.resolver;
    if (resolver == null) {
      connection.sendError(id, 'locked', 'the service is locked');
      return;
    }
    final usable = await _usablePasskeys(
      id,
      request.url,
      resolver,
      request.rpId,
      const {},
      ask: false,
    );
    final picked = usable
        .where((p) => '${p.entry.store}/~${p.entry.uuid}' == entryId)
        .firstOrNull;
    if (picked == null) {
      _auditLookup('passkey ${request.rpId}', 'denied:not_matched');
      connection.sendError(id, 'denied', 'not a passkey of this page', {
        'reason': 'not_matched',
      });
      return;
    }
    final TomSecretsPasskeyAssertion assertion;
    try {
      assertion = await tomSecretsPasskeyAssertion(
        picked.passkey,
        clientDataHash!,
      );
    } on TomSecretsPasskeyException catch (e) {
      _auditLookup('passkey ${request.rpId}', 'failed', [picked.entry.uuid]);
      connection.sendError(id, 'unavailable', 'the passkey cannot sign', {
        'reason': 'key',
        'detail': e.message,
      });
      return;
    }
    connection.send({
      'op': 'passkeyAssertion',
      'id': id,
      'credentialId': _b64url(assertion.credentialId),
      'authenticatorData': _b64url(assertion.authenticatorData),
      'signature': _b64url(assertion.signature),
      if (assertion.userHandle case final h?) 'userHandle': _b64url(h),
    });
    _auditLookup('passkey ${request.rpId}', 'signed', [picked.entry.uuid]);
    service.log.info('passkey_signed', {});
  }

  /// `passkeyCreate` (protocol.md 5.8): a new passkey once the user
  /// confirms in the app, kept in a personal or shared vault and written
  /// before the page gets it; audited.
  Future<void> _passkeyCreate(int id, Map<String, Object?> m) async {
    final request = _passkeyRequest(id, 'passkeyCreate', m);
    if (request == null) return;
    final userId = m['userId'];
    final userName = m['userName'];
    final algorithms = m['algorithms'];
    final excluded = m['excludeCredentials'];
    Uint8List? userHandle;
    if (userId is String) {
      try {
        userHandle = tomSecretsDecodeBase64(userId);
      } on FormatException {
        userHandle = null;
      }
    }
    if (userHandle == null ||
        userHandle.isEmpty ||
        userHandle.length > 64 ||
        userName is! String ||
        algorithms is! List ||
        algorithms.any((a) => a is! int) ||
        (excluded != null &&
            (excluded is! List || excluded.any((e) => e is! String)))) {
      connection.sendError(
        id,
        'malformed',
        'passkeyCreate carries userId, userName and algorithms',
        {'reason': 'passkey'},
      );
      return;
    }
    final what = 'passkey-create ${request.rpId}';
    if (!algorithms.any((a) => a == -7 || a == -8)) {
      _auditLookup(what, 'unsupported:algorithm');
      connection.sendError(id, 'unsupported', 'no algorithm made here', {
        'reason': 'algorithm',
      });
      return;
    }
    if (!await _unlocked(id, m)) return;
    final resolver = service.vaults.resolver;
    if (resolver == null) {
      connection.sendError(id, 'locked', 'the service is locked');
      return;
    }
    final excludedIds = {
      for (final e in (excluded as List?) ?? const [])
        tomSecretsBase64Url(e as String),
    };
    if (excludedIds.isNotEmpty &&
        _passkeysOf(resolver, request.rpId, excludedIds).isNotEmpty) {
      _auditLookup(what, 'denied:excluded');
      connection.sendError(id, 'denied', 'the vaults hold this passkey', {
        'reason': 'excluded',
      });
      return;
    }
    final policy = service.config.policy ?? service.approvals;
    if (policy is! TomSecretsApprovals) {
      connection.sendError(id, 'denied', 'no approver', {
        'reason': 'no_approver',
      });
      return;
    }
    // The key pair is made before the prompt, so the prompt can name the
    // vault that holds the site (its home) or ask for one (5.8); a refused
    // prompt keeps nothing of it.
    final made = await tomSecretsCreatePasskey(
      rpId: request.rpId,
      userHandle: userHandle,
      userName: userName.isEmpty ? null : userName,
      algorithms: algorithms.cast<int>(),
    );
    final candidates = {
      for (final store in resolver.stores)
        if (store.metadata.kind != TomSecretsVaultKind.system)
          store.name: store.file,
    };
    if (candidates.isEmpty) {
      _auditLookup(what, 'unavailable:no_vault');
      connection.sendError(id, 'unavailable', 'no vault may take it', {
        'reason': 'no_vault',
      });
      return;
    }
    final ownHome = tomSecretsPasskeyHomeOf(candidates, made.passkey);
    final answer = await policy.askPasskeyCreate(
      TomSecretsAccessBatch(
        identity: _identity!,
        client: _client,
        items: const [],
        onProgress: (p) => connection.send({'op': 'progress', 'id': id, ...p}),
        clientTokenHash: _clientTokenHash,
      ),
      url: request.url,
      rpId: request.rpId,
      userName: userName,
      vaults: candidates.keys.toList(),
      home: ownHome,
    );
    if (answer.refusal != null) {
      _auditLookup(what, 'denied:${answer.refusal}');
      connection.sendError(id, 'denied', 'the passkey was not confirmed', {
        'reason': answer.refusal,
      });
      return;
    }
    final home = ownHome ?? answer.store ?? candidates.keys.first;
    if (!candidates.containsKey(home)) {
      _auditLookup(what, 'unavailable:no_vault');
      connection.sendError(id, 'unavailable', 'no vault may take it', {
        'reason': 'no_vault',
      });
      return;
    }
    try {
      await service.editStore(
        home,
        (file) => tomSecretsKeepPasskey(file, made.passkey),
      );
    } on TomSecretsSaveException catch (e) {
      _auditLookup(what, 'unavailable:${e.kind}');
      connection.sendError(id, 'unavailable', 'the vault cannot be written', {
        'reason': 'offline',
        'detail': e.kind,
      });
      return;
    }
    connection.send({
      'op': 'passkeyCreated',
      'id': id,
      'credentialId': _b64url(made.credentialId),
      'authenticatorData': _b64url(made.authenticatorData),
      'attestationObject': _b64url(made.attestationObject),
      'publicKey': _b64url(made.publicKeySpki),
      'publicKeyAlgorithm': made.algorithm.cose,
    });
    _auditLookup(what, 'created');
    service.log.info('passkey_created', {});
  }

  /// Whether a login of the vaults matching [url] holds [userName] and
  /// [password].
  static bool _known(
    TomSecretsResolver resolver,
    String url,
    String userName,
    String password,
  ) {
    for (final f in tomSecretsMatchLogins([
      for (final store in resolver.stores) ...store.entries,
    ], url)) {
      if (f.userName != userName) continue;
      final value = f.entry.entry.getString(KdbxKeyCommon.PASSWORD);
      if (value?.getText() == password) return true;
    }
    return false;
  }

  Map<String, Object?> _error(
    String kind,
    String message, [
    Map<String, Object?>? details,
  ]) => {'op': 'error', 'kind': kind, 'message': message, 'details': ?details};

  /// [item] resolved, or the error it ends in; the resolved value is added
  /// to [held] for the caller to dispose once the frame is written.
  /// **[D]** The plan of environment profile [ref] under [dims] (protocol.md
  /// 5.9): a variable whose profile names no delivery gets `pipe` when it
  /// reads a system vault on a `production` device where the OS has named
  /// pipes, else `env`.
  TomSecretsProfilePlan _profilePlan(
    TomSecretsResolver resolver,
    String ref,
    Map<String, String> dims,
  ) => tomSecretsResolveProfile(
    resolver,
    ref,
    dimensions: dims,
    deliveryOf: (entry) =>
        !Platform.isWindows &&
            service.securityProfile == TomSecretsSecurityProfile.production &&
            _isSystemStore(resolver, entry.store)
        ? TomSecretsProfileDelivery.pipe
        : TomSecretsProfileDelivery.env,
  );

  /// The profile and dimensions of a `profile.resolve` or a `getMany`'s
  /// `profile` member [m], or null after answering [id] with the refusal.
  (String, Map<String, String>)? _profileArgs(int id, Object? m) {
    final ref = m is Map ? m['profile'] ?? m['ref'] : null;
    final dims = m is Map ? m['dims'] ?? const <String, String>{} : null;
    if (ref is! String || ref.isEmpty || utf8.encode(ref).length > 1024) {
      connection.sendError(id, 'malformed', 'profile names a reference', {
        'reason': 'profile',
      });
      return null;
    }
    if (dims is! Map ||
        dims.keys.any((k) => k is! String) ||
        dims.values.any((v) => v is! String)) {
      connection.sendError(id, 'malformed', 'dims map names to strings', {
        'reason': 'dimensions',
      });
      return null;
    }
    return (ref, dims.cast<String, String>());
  }

  /// **[D]** `profile.resolve` (protocol.md 5.9): the plan of a profile
  /// without a value. It reads no secret, so no grant decides it; the
  /// values come through `getMany`, which the grants decide.
  Future<void> _profileResolve(int id, Map<String, Object?> m) async {
    if (!_features.contains(tomSecretsProfilesFeature)) {
      connection.sendError(
        id,
        'unsupported',
        'profile.resolve needs the feature profiles in hello',
        {'op': 'profile.resolve', 'features': [tomSecretsProfilesFeature]},
      );
      return;
    }
    final args = _profileArgs(id, m);
    if (args == null) return;
    if (!await _unlocked(id, m)) return;
    final resolver = service.vaults.resolver;
    if (resolver == null) {
      connection.sendError(id, 'locked', 'the service is locked');
      return;
    }
    try {
      final plan = _profilePlan(resolver, args.$1, args.$2);
      connection.send({'op': 'profile.plan', 'id': id, ...plan.toJson()});
    } on TomSecretsResolveException catch (e) {
      connection.sendError(id, e.kind.wireName, e.message, e.details);
    }
  }

  /// **[D]** A `getMany`'s `profile` member [named] (`{ref, dims, digest}`)
  /// checked against the profile's plan now (protocol.md 5.9): the digest
  /// the same, every requested reference one of its variables under its
  /// dimensions. Answers `{ref, dims, digest}` for the identity, or null
  /// after refusing [id]: a changed profile `malformed` with reason
  /// `profile_changed` (tsm resolves it again and asks again).
  Map<String, Object?>? _checkedProfile(
    int id,
    Object named,
    List<Map<String, Object?>> items,
  ) {
    final args = _profileArgs(id, named);
    if (args == null) return null;
    final digest = (named as Map)['digest'];
    final resolver = service.vaults.resolver;
    if (resolver == null) {
      connection.sendError(id, 'locked', 'the service is locked');
      return null;
    }
    final TomSecretsProfilePlan plan;
    try {
      plan = _profilePlan(resolver, args.$1, args.$2);
    } on TomSecretsResolveException catch (e) {
      connection.sendError(id, e.kind.wireName, e.message, e.details);
      return null;
    }
    if (digest != plan.digest) {
      connection.sendError(id, 'malformed', 'the profile changed', {
        'reason': 'profile_changed',
        'digest': plan.digest,
      });
      return null;
    }
    final references = {for (final v in plan.variables) v.reference};
    for (final item in items) {
      final dims = (item['dimensions'] as Map?) ?? const {};
      final same =
          dims.length == plan.dimensions.length &&
          plan.dimensions.entries.every((e) => dims[e.key] == e.value);
      if (!references.contains(item['ref']) || !same) {
        connection.sendError(
          id,
          'malformed',
          'a reference is no variable of the profile',
          {'reason': 'profile', 'ref': item['ref']},
        );
        return null;
      }
    }
    return {
      'ref': plan.profile,
      'dims': plan.dimensions,
      'digest': plan.digest,
    };
  }

  (TomSecretsAccessRequest?, Map<String, Object?>?) _resolve(
    Map<String, Object?> item,
    List<TomSecretsFieldValue> held, {
    required TomSecretsIdentity identity,
  }) {
    (TomSecretsAccessRequest?, Map<String, Object?>?) fail(
      Map<String, Object?> error,
    ) => (null, error);
    final ref = item['ref'];
    if (ref is! String) {
      return fail(_error('malformed', 'ref is missing', {'reason': 'ref'}));
    }
    if (utf8.encode(ref).length > 1024) {
      return fail(
        _error('malformed', 'the reference is over 1 KiB', {
          'reason': 'too_long',
        }),
      );
    }
    final dims = item['dimensions'];
    if (dims != null &&
        (dims is! Map || dims.values.any((v) => v is! String))) {
      return fail(
        _error('malformed', 'dimensions map names to strings', {
          'reason': 'dimensions',
        }),
      );
    }
    final field = item['field'];
    if (field != null && field is! String) {
      return fail(
        _error('malformed', 'field is a string', {'reason': 'field'}),
      );
    }
    final storeName = _storeOf(ref);
    final status = storeName == null
        ? null
        : service.vaults.statusOf(storeName);
    // A copy under the old key (part-key-rotation, keyChanged) is served
    // read-only during the migration period.
    if (status?.state == TomSecretsStoreState.needsUnlock &&
        !status!.keyChanged) {
      return fail(
        _error('needs_unlock', 'the store needs its own unlock', {
          'store': storeName,
        }),
      );
    }
    if (status?.state == TomSecretsStoreState.unavailable) {
      return fail(
        _error('unavailable', 'the store could not be opened', {
          'store': storeName,
          'reason': 'no_cache',
        }),
      );
    }
    final resolver = service.vaults.resolver;
    if (resolver == null) {
      return fail(_error('locked', 'the service is locked'));
    }
    final TomSecretsResolution resolution;
    try {
      final dimensions = dims == null
          ? const <String, String>{}
          : (dims as Map).cast<String, String>();
      var want = field as String?;
      if (item['op'] == 'getFile' &&
          want == null &&
          !TomSecretReference.parse(ref, realms: false).fieldGiven) {
        // [C] getFile of a typed key without a field (part-protocol): a
        // certificate's private key (or PKCS#12 bundle), a PGP key's secret
        // key (else its public key). The entry is found by its title first,
        // which every entry has.
        final found = resolver.resolve(
          ref,
          dimensions: dimensions,
          field: KdbxKeyCommon.TITLE.key,
        );
        found.value.dispose();
        want = tomSecretsTypedFileField(found.entry.entry);
      }
      resolution = resolver.resolve(ref, dimensions: dimensions, field: want);
    } on TomSecretsResolveException catch (e) {
      return fail(_error(e.kind.wireName, e.message, e.details));
    }
    held.add(resolution.value);
    if (_isBrowserHost && _isSystemStore(resolver, resolution.entry.store)) {
      // DP-44: a system vault is never served to the browser, whatever a
      // grant says.
      _auditLookup(_canonicalRef(ref), 'denied:system_vault', [
        resolution.entry.uuid,
      ]);
      return fail(
        _error('denied', 'a system vault is not served to the browser', {
          'reason': 'system_vault',
        }),
      );
    }
    return (
      TomSecretsAccessRequest(
        reference: ref,
        resolution: resolution,
        client: _client,
        identity: identity,
        wantClientToken: item['wantClientToken'] == true,
      ),
      null,
    );
  }

  /// The checks the vaults of [requests] relax: those of their metadata in
  /// common ([tomSecretsRequestRelaxations]), before the device's profile
  /// is applied; none without a request.
  Set<TomSecretsDevelopmentRelaxation> _vaultRelaxationsOf(
    List<TomSecretsAccessRequest> requests,
  ) {
    final resolver = service.vaults.resolver;
    if (resolver == null || requests.isEmpty) return const {};
    final byName = {for (final s in resolver.stores) s.name: s.metadata};
    final stores = <TomSecretsMetadata>[];
    for (final r in requests) {
      final m = byName[r.resolution.entry.store];
      if (m == null) return const {};
      stores.add(m);
    }
    return tomSecretsRequestRelaxations(stores);
  }

  bool _isSystemStore(TomSecretsResolver resolver, String store) =>
      resolver.stores.any(
        (s) => s.name == store && s.metadata.kind == TomSecretsVaultKind.system,
      );

  static String _canonicalRef(String ref) {
    try {
      return TomSecretReference.parse(ref, realms: false).canonical;
    } on Object {
      return ref;
    }
  }

  /// A derived credential's answer (protocol.md 5.2, decision 78): when
  /// [request] reads a derivation source (or a login's password whose
  /// `tsm.derive.source` names one) and [access] allows it, the credential
  /// derived from the source, made or taken from the cache for this
  /// program; `unavailable` with reason `derive` when it cannot be made,
  /// never the source. `(null, null)` for every other request, and for a
  /// source a development device may serve directly: on a development
  /// profile that allows it, a development vault's source entry saying
  /// `tsm.derive.serveSource: allowed`, read with a field named
  /// ([explicitField]).
  Future<(Map<String, Object?>?, TomSecretsDerivedCredential?)> _deriveFor(
    TomSecretsAccessRequest request,
    TomSecretsAccess access,
    TomSecretsIdentity identity,
    List<TomSecretsFieldValue> held, {
    required bool explicitField,
    String? purpose,
  }) async {
    if (access is! TomSecretsAccessAllowed) return (null, null);
    final resolution = request.resolution;
    final entry = resolution.entry;
    final resolver = service.vaults.resolver;
    if (resolver == null) return (null, null);
    var sourceEntry = entry;
    if (!TomSecretsDerivationSource.isSource(entry.entry)) {
      final named = entry.entry
          .getString(TomSecretsDeriveFields.source)
          ?.getText()
          ?.trim();
      if (named == null ||
          named.isEmpty ||
          resolution.field != KdbxKeyCommon.PASSWORD.key) {
        return (null, null);
      }
      // A login's password from the source it names, in the same vault
      // only: a writer of one vault never reaches another's source.
      try {
        final found = resolver.resolve(named, field: KdbxKeyCommon.TITLE.key);
        found.value.dispose();
        sourceEntry = found.entry;
      } on TomSecretsResolveException {
        return (
          _deriveRefused(request, 'the source it names is not found', purpose),
          null,
        );
      }
      if (sourceEntry.store != entry.store ||
          !TomSecretsDerivationSource.isSource(sourceEntry.entry)) {
        return (
          _deriveRefused(request, 'it names no source in its own vault', purpose),
          null,
        );
      }
    } else if (explicitField &&
        TomSecretsDerivationSource.allowsServingSource(entry.entry) &&
        service.profileRelaxations.contains(
          TomSecretsProfileRelaxation.serveDerivationSource,
        ) &&
        _storeKind(resolver, entry.store) == TomSecretsVaultKind.development) {
      _auditDerived(request, 'allowed:source', null, purpose: purpose);
      return (null, null);
    }
    final TomSecretsDerivationSource source;
    try {
      source = TomSecretsDerivationSource.of(sourceEntry.entry)!;
    } on TomSecretsDeriveException catch (e) {
      return (_deriveRefused(request, e.message, purpose), null);
    }
    final program = _programOf(identity);
    final key = TomSecretsDerivationCache.key(
      program,
      sourceEntry.store,
      sourceEntry.uuid,
    );
    var credential = service._derived.get(key);
    final cached = credential != null;
    if (credential == null) {
      try {
        credential = await service._deriver.derive(
          source,
          sessionName: tomSecretsDerivationSessionName(
            service.host,
            program.split(RegExp(r'[/\\]')).last,
          ),
        );
      } on TomSecretsDeriveException catch (e) {
        return (_deriveRefused(request, e.message, purpose), null);
      }
      service._derived.put(key, credential);
    }
    _auditDerived(
      request,
      'derived',
      credential,
      cached: cached,
      purpose: purpose,
    );
    final value = TomSecretsFieldValue.text(
      credential.value,
      isProtected: true,
    );
    // Zeroed with the request's other values once the frame is written.
    held.add(value);
    final storeStatus = service.vaults.statusOf(entry.store);
    final fetchedAt = (storeStatus?.fetchedAt ?? DateTime.now()).toUtc();
    return (
      {
        'op': 'value',
        'value': TomSecretsSecretSlot.ofValue(value),
        'encoding': 'utf8',
        'entry': {
          if (_features.contains(tomSecretsRealmsFeature))
            'realm': service.realmName,
          'store': entry.store,
          'uuid': tomSecretsUuidHex(entry.entry.uuid),
          'source': storeStatus?.wireSource ?? 'github',
          'fetchedAt': fetchedAt.toIso8601String(),
        },
        'bound': resolution.bound,
        'version': {
          'modified': (resolution.modified?.toUtc() ?? fetchedAt)
              .toIso8601String(),
          'revision': storeStatus?.revision ?? '',
        },
        'expires': credential.expires.toUtc().toIso8601String(),
        'derived': credential.kind.wireName,
      },
      credential,
    );
  }

  Map<String, Object?> _deriveRefused(
    TomSecretsAccessRequest request,
    String message,
    String? purpose,
  ) {
    _auditDerived(request, 'unavailable:derive', null, purpose: purpose);
    service.log.info('derive_refused', {'message': message});
    return _error('unavailable', 'no credential could be derived: $message', {
      'reason': 'derive',
    });
  }

  void _auditDerived(
    TomSecretsAccessRequest request,
    String outcome,
    TomSecretsDerivedCredential? credential, {
    bool cached = false,
    String? purpose,
  }) => service.audit?.add(
    TomSecretsAuditRecord(
      time: DateTime.now().toUtc(),
      host: service.host,
      identity: _identity!.toJson(),
      refs: [request.reference],
      outcome: outcome,
      entries: [request.resolution.entry.uuid],
      derived: credential == null
          ? null
          : {
              'kind': credential.kind.wireName,
              'expires': credential.expires.toUtc().toIso8601String(),
              'cached': cached,
            },
      purpose: purpose,
    ),
  );

  /// The program a derived credential is kept for: the command `tsm run`
  /// starts, the caller of `tsm get` (or a helper), a script, else the
  /// executable.
  static String _programOf(TomSecretsIdentity identity) =>
      identity.command ??
      (identity.productTsm ? identity.caller : null) ??
      identity.script ??
      identity.exe;

  static TomSecretsVaultKind? _storeKind(
    TomSecretsResolver resolver,
    String store,
  ) => resolver.stores.where((s) => s.name == store).firstOrNull?.metadata.kind;

  /// The answer to [request] under [access]: its value, or the refusal.
  /// **[D]** The candidate of a `fingerprint.compare` [m] (protocol.md
  /// 5.12): its text's UTF-8 bytes, or its base64 bytes; null when it is
  /// neither or over 1 MiB.
  static Uint8List? _candidateOf(Map<String, Object?> m) {
    final text = m['candidate'];
    if (text is! String) return null;
    final Uint8List bytes;
    switch (m['encoding'] ?? 'utf8') {
      case 'utf8':
        bytes = Uint8List.fromList(utf8.encode(text));
      case 'base64':
        try {
          bytes = base64.decode(text);
        } on FormatException {
          return null;
        }
      default:
        return null;
    }
    return bytes.length > 1024 * 1024 ? null : bytes;
  }

  /// **[D]** The fingerprint answer of [request] (protocol.md 5.12): the
  /// refusal [access] says, `unsupported` reason `derived` for a derived
  /// credential (its value is made anew), else the keyed hash of the
  /// field's value in [context] under its vault's fingerprint key (made and
  /// written at the vault's first fingerprint; a vault that cannot be
  /// written then is `unavailable` reason `fingerprint_key`) with the
  /// entry's version; with [candidate] whether it is the same. Never a
  /// value or the key.
  Future<Map<String, Object?>> _fingerprintAnswer(
    TomSecretsAccessRequest request,
    TomSecretsAccess access,
    String context, {
    Uint8List? candidate,
  }) async {
    if (access is TomSecretsAccessDenied) return _answer(request, access);
    final resolution = request.resolution;
    final entry = resolution.entry;
    final named = entry.entry
        .getString(TomSecretsDeriveFields.source)
        ?.getText()
        ?.trim();
    final derived =
        TomSecretsDerivationSource.isSource(entry.entry) ||
        (resolution.field == KdbxKeyCommon.PASSWORD.key &&
            named != null &&
            named.isNotEmpty);
    if (derived) {
      return _error('unsupported', 'a derived credential has no fingerprint', {
        'reason': 'derived',
      });
    }
    final store = service.vaults.resolver?.stores
        .where((s) => s.name == entry.store)
        .firstOrNull;
    if (store == null) {
      return _error('not_found', 'no store ${entry.store}', {
        'store': entry.store,
      });
    }
    var key = tomSecretsFingerprintKeyOf(store.file);
    if (key == null) {
      try {
        await service.editStore(store.name, (file) {
          key = tomSecretsEnsureFingerprintKey(file).key;
        });
      } on TomSecretsSaveException catch (e) {
        service.log.info('fingerprint_key_unwritten', {'kind': e.kind});
        return _error(
          'unavailable',
          'the vault has no fingerprint key yet and cannot be written',
          {'reason': 'fingerprint_key', 'store': entry.store},
        );
      }
    }
    final vaultKey = key!;
    final fingerprint = resolution.value.withBytes(
      (bytes) => tomSecretsFingerprint(vaultKey, context, bytes),
    );
    final storeStatus = service.vaults.statusOf(entry.store);
    final fetchedAt = (storeStatus?.fetchedAt ?? DateTime.now()).toUtc();
    return {
      'op': candidate == null ? 'fingerprint' : 'fingerprint.compared',
      'ref': request.reference,
      if (candidate != null)
        'same': tomSecretsFingerprintsEqual(
          fingerprint,
          tomSecretsFingerprint(vaultKey, context, candidate),
        ),
      'fingerprint': fingerprint,
      'entry': {
        if (_features.contains(tomSecretsRealmsFeature))
          'realm': service.realmName,
        'store': entry.store,
        'uuid': tomSecretsUuidHex(entry.entry.uuid),
      },
      'version': {
        'modified': (resolution.modified?.toUtc() ?? fetchedAt)
            .toIso8601String(),
        'revision': storeStatus?.revision ?? '',
      },
    };
  }

  Map<String, Object?> _answer(
    TomSecretsAccessRequest request,
    TomSecretsAccess access,
  ) {
    if (access case TomSecretsAccessDenied(
      :final kind,
      :final reason,
      :final details,
    )) {
      return _error(kind, 'not allowed', {
        if (kind == 'denied') 'reason': reason,
        ...details,
      });
    }
    final resolution = request.resolution;
    final value = resolution.value;
    final entry = resolution.entry;
    final storeStatus = service.vaults.statusOf(entry.store);
    final fetchedAt = (storeStatus?.fetchedAt ?? DateTime.now()).toUtc();
    return {
      'op': 'value',
      'value': TomSecretsSecretSlot.ofValue(value),
      'encoding': value.isText ? 'utf8' : 'base64',
      'entry': {
        if (_features.contains(tomSecretsRealmsFeature))
          'realm': service.realmName,
        'store': entry.store,
        'uuid': tomSecretsUuidHex(entry.entry.uuid),
        'source': storeStatus?.wireSource ?? 'github',
        'fetchedAt': fetchedAt.toIso8601String(),
      },
      'bound': resolution.bound,
      'version': {
        'modified': (resolution.modified?.toUtc() ?? fetchedAt)
            .toIso8601String(),
        'revision': storeStatus?.revision ?? '',
      },
      'expires': ?resolution.expires?.toUtc().toIso8601String(),
      if (access case TomSecretsAccessAllowed(:final clientToken?))
        'clientToken': TomSecretsSecretSlot.ofText(
          TomProtectedValue.of(clientToken),
        ),
    };
  }

  static String? _storeOf(String ref) {
    try {
      final target = TomSecretReference.parse(ref, realms: false).target;
      return switch (target) {
        TomSecretPathTarget(:final store) => store,
        TomSecretUuidTarget(:final store) => store,
        _ => null,
      };
    } on Object {
      return null;
    }
  }
}

/// One admin connection.
final class _AdminSession {
  _AdminSession(TomSecretsService service, Socket socket)
    : this.overChannel(
        service,
        TomSecretsSocketByteChannel(socket),
        measured: service.config.peerMeasurer.measure(socket),
      );

  /// A session of the paired remote device on [link] (protocol.md 6.9):
  /// Noise KK proved the device, the admin key is the session's own.
  _AdminSession.remote(TomSecretsService service, TomSecretsAdminLink link)
    : this.overChannel(
        service,
        link,
        measured: Future.value(const TomSecretsPeerRefused('remote')),
        remote: link,
      );

  /// A session over [channel] (an in-app service's standard input and
  /// output, protocol.md 6.7; a remote device's admin link, 6.9), its peer
  /// [measured]; [onEnded] is told once the channel ends.
  _AdminSession.overChannel(
    this.service,
    TomSecretsByteChannel channel, {
    required Future<TomSecretsPeerMeasurement> measured,
    void Function()? onEnded,
    TomSecretsAdminLink? remote,
  }) : remoteDevice = remote?.peer,
       _remoteKey = remote?.adminKey {
    _measured = measured;
    connection = TomSecretsConnection.channel(
      channel,
      onMessage: (m) => unawaited(_message(m)),
      onClosed: () {
        service._admins.remove(this);
        for (final session in _realmSessions.values) {
          unawaited(session.connection.close());
        }
        _realmSessions.clear();
        _bundleKey?.fillRange(0, _bundleKey!.length, 0);
        _oneTime?.dispose();
        _oneTime = null;
        onEnded?.call();
      },
    );
    service._admins.add(this);
    connection.send({
      'op': 'challenge',
      'serviceNonce': base64.encode(_serviceNonce),
      'serviceStart': service.startedAt,
      'protocol': 1,
      'service': {'version': tomSecretsServiceVersion},
      // Chunked members (protocol.md 2.7), from the authentication on;
      // the identity exchange (6.1) before it.
      'features': const [tomSecretsChunkedFeature, tomSecretsIdentityFeature],
    });
  }

  /// **[D]** A session in the further realm [service] (an engine) for the
  /// admin of [from] (protocol.md 6.15): authenticated as [from] is, its
  /// bundle key copied, its answers written into [from]'s connection.
  _AdminSession.realm(this.service, _AdminSession from)
    : remoteDevice = from.remoteDevice,
      _remoteKey = from._remoteKey {
    _identity = from._identity;
    _measured = Future.value(
      from._identity == null
          ? const TomSecretsPeerRefused('realm')
          : TomSecretsPeerMeasured(from._identity!),
    );
    authenticated = true;
    claimed = from.claimed;
    _usedAdminKey = from._usedAdminKey;
    if (from._bundleKey case final key?) _bundleKey = Uint8List.fromList(key);
    connection = TomSecretsConnection.channel(
      _RelayByteChannel(from.connection),
      onMessage: (_) {},
      onClosed: () => _bundleKey?.fillRange(0, _bundleKey!.length, 0),
    );
    if (from.connection.chunked) connection.enableChunked();
  }

  /// **[D]** This admin's sessions in the further realms it addressed.
  final Map<String, _AdminSession> _realmSessions = {};

  /// **[D]** The admin requests that are the device's, whatever `realm`
  /// they name (protocol.md 6.15): the lock locks every realm.
  static const Set<String> _deviceOps = {
    'subscribe',
    'lock',
    'stop',
    'realm.list',
    'realm.add',
    'realm.create',
    'realm.remove',
    'realm.rename',
    'realm.default',
    'realm.pair',
    'realm.leave',
    'invite.server',
    'invite.redeem',
    'invite.admission',
    'invite.import',
  };

  /// **[D]** The admin requests whose `realm` is a tsm server's realm id
  /// (protocol.md 6.20), not a realm of this device: the default realm's.
  static const Set<String> _serverRealmOps = {
    'serverRealm.create',
    'serverRealm.adopt',
    'serverRealm.migrate',
  };

  /// **[D]** Answers request [id] in the realm its `realm` names, when that
  /// is a further realm (through this admin's session in its engine); true
  /// when it was answered so, false when it is this realm's.
  Future<bool> _inRealm(int id, String op, Map<String, Object?> m) async {
    // **[D]** A server realm request names the device realm it acts in
    // (whose primary it adopts) as `deviceRealm`: its `realm` is the
    // server's.
    if (_serverRealmOps.contains(op) && m['deviceRealm'] != null) {
      final deviceRealm = m['deviceRealm'];
      return _inRealm(id, 'serverRealm.inRealm', {
        ...m,
        'realm': deviceRealm,
        '_op': op,
        '_serverRealm': m['realm'],
      });
    }
    final realm = m['realm'];
    if (realm == null ||
        _deviceOps.contains(op) ||
        _serverRealmOps.contains(op) ||
        op.startsWith('remote.')) {
      return false;
    }
    if (realm is! String) {
      connection.sendError(id, 'malformed', 'realm is a realm\'s name', {
        'reason': 'realm',
      });
      return true;
    }
    final target = service.realmService(realm);
    if (target == null) {
      connection.sendError(id, 'not_found', 'no realm $realm', {
        'reason': 'realm',
      });
      return true;
    }
    final forwarded = op == 'serverRealm.inRealm'
        ? <String, Object?>{
            ...m,
            'op': m['_op'],
            'realm': ?m['_serverRealm'],
          }
        : ({...m}..remove('realm'));
    forwarded
      ..remove('_op')
      ..remove('_serverRealm')
      ..remove('deviceRealm');
    if (identical(target, service)) {
      if (op != 'serverRealm.inRealm') return false;
      await _message(forwarded);
      return true;
    }
    final session = _realmSessions[realm] ??= _AdminSession.realm(
      target,
      this,
    );
    await session._message(forwarded);
    return true;
  }

  // The one-time key of this connection's identity exchange and the bytes
  // signed with it: a claim is sealed to it.
  TomSecretsOneTimeKey? _oneTime;
  Uint8List? _transcript;

  final TomSecretsService service;
  late final TomSecretsConnection connection;
  final Uint8List _serviceNonce = tomSecretsRandomBytes();
  // The OS unlock's bundle key of this connection (protocol.md 6.4); null
  // before `auth` and on a connection that claimed the service.
  Uint8List? _bundleKey;
  bool authenticated = false;

  /// Whether this connection claimed the service: the master password was
  /// proved at the claim (protocol.md 6.2).
  bool claimed = false;
  bool subscribed = false;
  bool _authenticating = false;
  late final Future<TomSecretsPeerMeasurement> _measured;
  TomSecretsIdentity? _identity;

  String get _exeName => (_identity?.exe ?? '')
      .split(RegExp(r'[/\\]'))
      .last
      .toLowerCase()
      .replaceAll('.exe', '');

  /// The paired device of a remote session (protocol.md 6.9), or null.
  final String? remoteDevice;

  // A remote session's admin key, derived from its handshake.
  final Uint8List? _remoteKey;

  /// The admin program this connection is, by its measured executable.
  String get _program => _identity?.exe ?? '';

  /// The admin keys `auth` may prove: a remote session's own; else this
  /// program's claimed key and the starter's.
  List<Uint8List> get _acceptedAdminKeys => [
    if (_remoteKey case final remote?)
      remote
    else ...[
      ?service._claimedAdminKeys[_program],
      service._adminKey,
    ],
  ];

  /// The admin key this connection proved (`auth`) or was given (`claim`).
  Uint8List? _usedAdminKey;

  /// Whether this admin is `tsm` (which cannot answer a prompt, DP-19).
  bool get isTsm => remoteDevice == null && _exeName == 'tsm';

  /// Whether this admin is an approver: subscribed and not `tsm` (the
  /// manager app, or, without an executable check, any admin).
  bool get isApprover => !isTsm;

  /// Whether this admin is the manager app's executable (or no executable
  /// check is configured: an in-process service in tests).
  bool get isApp =>
      remoteDevice != null ||
      !isTsm &&
          (service.config.adminExecutables == null ||
              const {
                'tom_secrets_desktop',
                'tom_secrets_app',
              }.contains(_exeName));

  /// Whether the admin's measured executable may administer (protocol.md
  /// 6.1); refuses and closes the connection otherwise.
  Future<bool> _checkExecutable() async {
    // A remote device is the manager app its pairing named.
    if (remoteDevice != null) return true;
    final measurement = await _measured;
    final String reason;
    switch (measurement) {
      case TomSecretsPeerRefused(reason: final r):
        reason = r;
      case TomSecretsPeerMeasured(:final identity, :final binding):
        _identity = identity;
        // The executable is still the one measured: no process connected
        // and then became the app or tsm (tsm_vuln2).
        final changed = await binding?.check();
        if (changed != null) {
          service.log.info('admin_refused', {
            'reason': 'unidentifiable',
            'detail': 'peer changed: $changed',
          });
          connection.sendError(
            null,
            'denied',
            'this program may not administer',
            {'reason': 'unidentifiable'},
          );
          await connection.close();
          return false;
        }
        final allowed = service.config.adminExecutables;
        if (allowed == null ||
            allowed.contains(identity.exe) ||
            // The packaged app in a newer version: an app update must not
            // lock out a service that kept running.
            allowed.any((a) => tomSecretsSamePackagedApp(a, identity.exe))) {
          return true;
        }
        reason = 'wrong_executable';
        service.log.debug('admin_executable', {'exe': identity.exe});
    }
    service.log.info('admin_refused', {'reason': reason});
    connection.sendError(null, 'denied', 'this program may not administer', {
      'reason': reason,
    });
    await connection.close();
    return false;
  }

  Future<void> _message(Map<String, Object?> m) async {
    final op = m['op'] as String;
    if (!authenticated) {
      if (_authenticating) return;
      if (op == 'identify' && _oneTime == null) {
        _authenticating = true;
        // Only a program that may administer is answered at all.
        if (!await _checkExecutable()) return;
        await _identify(m);
        _authenticating = false;
        return;
      }
      if (op != 'auth' && op != 'claim') {
        connection.sendError(null, 'malformed', 'authenticate first', {
          'reason': 'frame',
        });
        await connection.close();
        return;
      }
      _authenticating = true;
      // Who is asking first: the right key from the wrong program is
      // refused (protocol.md 6.1).
      if (!await _checkExecutable()) return;
      final delay = service.config.authDelay(service._authFailures);
      if (delay > Duration.zero) await Future<void>.delayed(delay);
      if (op == 'auth') {
        await _auth(m);
      } else if (remoteDevice != null) {
        // A remote device is proved by its pairing; a claim would replace
        // the local admin key and drop the local admins.
        await _fail('remote', 'a remote device does not claim the service');
      } else {
        await _claim(m);
      }
      _authenticating = false;
      return;
    }
    final id = m['id'];
    if (!_validId(id)) {
      connection.sendError(null, 'malformed', 'a request carries an id', {
        'reason': 'frame',
      });
      await connection.close();
      return;
    }
    try {
      // A further realm's request goes to its engine (protocol.md 6.15).
      if (await _inRealm(id as int, op, m)) return;
      // What another service of this user wrote first (protocol.md 6.7):
      // a stat of the device container while nothing changed.
      try {
        await service._takeUpDevice();
      } on Object catch (e) {
        service.log.error('device_take_up_failed', e);
      }
      final errors = connection.errorsSent;
      await _request(id, op, m);
      _auditAdmin(
        op,
        m,
        connection.errorsSent != errors && connection.lastError?.id == id
            ? connection.lastError
            : null,
      );
    } on Object catch (e) {
      // A request never goes unanswered, and its failure never ends the
      // service.
      service.log.error('admin_request_failed', e, {'op': op});
      connection.sendError(id, 'internal', 'the request failed', {
        'code': e.runtimeType.toString(),
      });
    }
  }

  /// The admin requests that change nothing: not audited.
  static const Set<String> _readOnlyOps = {
    'status',
    // Audited by what it plans (synced, denied), not at every pass.
    'sync.plan',
    'subscribe',
    'vaultKeys',
    'vaultFile',
    'settings.get',
    'grants.list',
    'audit.query',
    'audit.hosts',
    'hosts.state',
    'audit.host.query',
    'audit.verify',
    'audit.stores',
    'audit.store.query',
    'approvals.list',
    'approvals.watch',
    'keys',
    'pair.list',
    'vault.candidates',
    'vault.recipients',
    'inbox.list',
    'inbox.read',
    'relay.list',
    'relay.read',
    'relay.revision',
    'relay.token.list',
    'host.keys.get',
    'groups.list',
    'group.members',
    'group.enrollments',
    'github.app',
    'github.repository.targets',
    'remote.list',
    'device.changes',
    'link.settings.get',
    // Recorded by the lock itself (`lock`), whoever asked.
    'lock',
  };

  /// Audits an admin request that changes something (protocol.md 7.7):
  /// `admin:<op>`, `admin:<op>:<error kind>` when it was refused; an
  /// unlock that failed as `unlock_failed:<reason>` (one that worked is
  /// audited by the unlock). The record names the request's store, host,
  /// device or repository, never a value.
  void _auditAdmin(
    String op,
    Map<String, Object?> m,
    ({Object? id, String kind, String? reason})? error,
  ) {
    if (_readOnlyOps.contains(op)) return;
    final String outcome;
    if (op == 'unlock') {
      if (error == null) return;
      outcome = 'unlock_failed:${error.reason ?? error.kind}';
    } else {
      outcome = error == null ? 'admin:$op' : 'admin:$op:${error.kind}';
    }
    service.auditAdd(
      TomSecretsAuditRecord(
        time: service.now,
        host: service.host,
        identity: {
          'kind': 'admin',
          'exe': isApp
              ? 'app'
              : isTsm
              ? 'tsm'
              : _exeName,
          'remoteDevice': ?remoteDevice,
        },
        refs: [
          for (final k in const [
            'store',
            'host',
            'device',
            'vault',
            'repository',
          ])
            if (m[k] is String) '$k:${m[k]}',
        ],
        outcome: outcome,
      ),
    );
  }

  Future<void> _fail(String reason, String message) async {
    service._authFailures++;
    service.log.info('admin_refused', {
      'reason': reason,
      'failures': service._authFailures,
    });
    connection.sendError(null, 'denied', message, {'reason': reason});
    await connection.close();
  }

  /// `identify` (protocol.md 6.1): the service proves which service it
  /// is. It signs the admin's nonce, its own nonce and start, and a
  /// one-time key made for this connection, with its identity key.
  Future<void> _identify(Map<String, Object?> m) async {
    final Uint8List clientNonce;
    try {
      clientNonce = base64.decode(m['clientNonce'] as String);
      if (clientNonce.length != tomSecretsIdentityNonceLength) {
        throw const FormatException('length');
      }
    } on Object {
      connection.sendError(null, 'malformed', 'identify carries a nonce', {
        'reason': 'frame',
      });
      await connection.close();
      return;
    }
    final oneTime = _oneTime = await TomSecretsOneTimeKey.generate();
    _transcript = tomSecretsIdentityMessage(
      clientNonce: clientNonce,
      serviceNonce: _serviceNonce,
      serviceStart: service.startedAt,
      oneTimeKey: oneTime.publicKey,
    );
    connection.send({
      'op': 'identity',
      ...await service._identityKey.present(
        clientNonce: clientNonce,
        serviceNonce: _serviceNonce,
        serviceStart: service.startedAt,
        oneTimeKey: oneTime,
      ),
    });
  }

  Future<void> _auth(Map<String, Object?> m) async {
    final Uint8List adminNonce;
    final Uint8List mac;
    try {
      adminNonce = base64.decode(m['adminNonce'] as String);
      mac = base64.decode(m['mac'] as String);
    } on Object {
      return _fail('bad_mac', 'the authentication cannot be read');
    }
    if (adminNonce.length != tomSecretsKeyBytes) {
      return _fail('bad_mac', 'the admin nonce is not 32 bytes');
    }
    Uint8List? proved;
    for (final key in _acceptedAdminKeys) {
      final expected = tomSecretsChallengeMac(
        key,
        tomSecretsAdminLabel,
        _serviceNonce,
        adminNonce,
        service.startedAt,
      );
      if (tomSecretsConstantTimeEquals(mac, expected)) proved = key;
    }
    if (proved == null) {
      return _fail('bad_mac', 'the authentication is wrong');
    }
    _usedAdminKey = proved;
    service._authFailures = 0;
    authenticated = true;
    _agreeFeatures(m);
    _bundleKey = tomSecretsBundleKey(proved, _serviceNonce, adminNonce);
    service.log.info('admin_authed');
    connection.send({
      'op': 'authed',
      'mac2': base64.encode(
        tomSecretsChallengeMac(
          proved,
          tomSecretsServiceLabel,
          _serviceNonce,
          adminNonce,
          service.startedAt,
        ),
      ),
    });
  }

  /// The features the admin offered in `auth` or `claim` that this
  /// service has: chunked members (protocol.md 2.7), only once
  /// authenticated, so a peer that has not proved itself is never read past
  /// the request limit.
  void _agreeFeatures(Map<String, Object?> m) {
    final features = m['features'];
    if (features is List && features.contains(tomSecretsChunkedFeature)) {
      connection.enableChunked();
    }
  }

  Future<void> _claim(Map<String, Object?> m) async {
    // Server mode (protocol.md 6.11) has no master password to claim with:
    // its admin key comes from the start (`tsm start`).
    if (service.serverMode) {
      connection.sendError(
        null,
        'unavailable',
        'a server in server mode is not claimed: tsm start starts it and '
            'keeps its admin key',
        {'reason': 'server_mode'},
      );
      await connection.close();
      return;
    }
    // The master password comes sealed to the one-time key of this
    // connection's identity exchange (protocol.md 6.2), never in the clear.
    final sealed = m['sealed'];
    final oneTime = _oneTime;
    final transcript = _transcript;
    if (sealed is! Map || oneTime == null || transcript == null) {
      connection.sendError(
        null,
        'malformed',
        'a claim is sealed to the one-time key of the identity exchange',
        {'reason': 'unsealed'},
      );
      await connection.close();
      return;
    }
    final Map<String, Object?> opened;
    try {
      final secret = await oneTime.decapsulate(
        base64.decode(sealed['kem'] as String),
      );
      try {
        final claim = await tomSecretsOpenClaim(
          sharedSecret: secret,
          transcript: transcript,
          sealed: sealed.cast(),
        );
        opened = {
          'password': claim.password,
          'keyFile': ?(claim.keyFile == null
              ? null
              : base64.encode(claim.keyFile!)),
        };
      } finally {
        secret.fillRange(0, secret.length, 0);
      }
    } on Object {
      return _fail('bad_seal', 'the sealed claim does not open');
    }
    final given = _keysOf(opened);
    // The keys the unlock takes too: the keychain's key file and repository
    // key, and this device's slot secret for a format-2 primary.
    final keys = given == null
        ? null
        : await service._withKeychainKeys(service._primaryLocator, given);
    service._slots.selfSecret ??= await service._keychainSlotSecret();
    final bool ok;
    try {
      ok =
          keys != null &&
          await service.vaults.checkPrimary(
            service._primaryLocator,
            keys.credentials,
            outerKey: keys.outerKeyText,
          );
    } on TomKeyRequiredException {
      return _fail(
        'needs_key',
        'this device holds no key that opens the primary vault\'s file',
      );
    } finally {
      keys?.dispose();
    }
    if (!ok) return _fail('bad_password', 'the master password is wrong');
    service.log.info('claim');
    service._authFailures = 0;
    // This program's earlier claimed key is revoked, and every admin
    // authenticated with it dropped; the other programs' keys and the
    // starter's stay (protocol.md 6.2).
    final old = service._claimedAdminKeys[_program];
    final key = service._claimedAdminKeys[_program] = tomSecretsRandomBytes();
    if (old != null) {
      for (final other in [...service._admins]) {
        if (other != this &&
            other.authenticated &&
            identical(other._usedAdminKey, old)) {
          await other.connection.close();
        }
      }
    }
    _usedAdminKey = key;
    authenticated = true;
    claimed = true;
    _agreeFeatures(m);
    connection.send({'op': 'claimed', 'adminKey': base64.encode(key)});
  }

  /// The approval and grant requests (protocol.md 6.3, 7.2 to 7.5).
  Future<void> _approvalRequest(
    int id,
    String op,
    Map<String, Object?> m,
  ) async {
    void malformed(String reason) => connection.sendError(
      id,
      'malformed',
      'the request cannot be read',
      {'reason': reason},
    );
    void notAllowed() => connection.sendError(
      id,
      'denied',
      'not from this program',
      {'reason': 'not_allowed_op'},
    );
    final approvals = service.approvals;
    if (approvals == null) {
      connection.sendError(id, 'locked', 'unlock the service first');
      return;
    }
    // tsm pre-approves and issues tokens only where command-line approvals
    // are switched on (DP-19), and never answers a prompt.
    final cli = service.trust.cliApprovals;
    switch (op) {
      case 'approvals.watch' || 'approvals.watch.answer':
        // A paired host's waiting requests published beside the primary
        // (protocol.md 7.5): listed by any admin, answered by the app, or
        // by tsm where command-line approvals are on.
        final host = m['host'];
        if (host is! String) return malformed('host');
        if (op == 'approvals.watch.answer' && isTsm && !cli) {
          return notAllowed();
        }
        final TomSecretsWaitingList? list;
        try {
          list = await service.watchApprovals(host);
        } on TomSecretsSaveException catch (e) {
          connection.sendError(id, e.kind, e.message, {'reason': ?e.reason});
          return;
        }
        final now = service.now;
        final current = list?.current(now) ?? const <Map<String, Object?>>[];
        if (op == 'approvals.watch') {
          connection.send({
            'op': 'watchedApprovals',
            'id': id,
            'host': host,
            'published': ?list?.published.toIso8601String(),
            'requests': current,
          });
          return;
        }
        final approvalId = m['approvalId'];
        final decision = m['decision'];
        final secret = m['secret'] ?? 'ref';
        final request = current
            .where((r) => r['approvalId'] == approvalId)
            .firstOrNull;
        if (approvalId is! String || decision is! String || secret is! String) {
          return malformed('approval');
        }
        if (request == null) {
          connection.sendError(
            id,
            'not_found',
            'no request $approvalId waits on $host',
          );
          return;
        }
        try {
          await approvals.answerPublished(
            host,
            request,
            TomSecretsApprovalAnswer(
              decision: decision,
              secret: secret,
              approver: service.trust.device,
              folder: m['folder'] as String?,
              pin: m['pin'],
              unit: m['unit'] == true,
              podImage: m['image'] != false,
              podProgram: m['program'] == true,
              podSigner: m['imageSigner'] == true,
              // "For every member of <group>" (protocol.md 6.28).
              grantHost: m['forGroup'] == true
                  ? switch (service._groupOfServer(host)) {
                      final group? => tomSecretsGroupHost(group),
                      null => throw ArgumentError('no group'),
                    }
                  : null,
            ),
          );
        } on ArgumentError {
          return malformed('approval');
        }
        connection.send({'op': 'ok', 'id': id});
      case 'approve':
        if (isTsm) return notAllowed();
        final approvalId = m['approvalId'];
        final decision = m['decision'];
        final secret = m['secret'];
        final clientToken = m['clientToken'];
        final sshHost = m['sshHost'] ?? false;
        final withParent = m['withParent'] ?? false;
        final unit = m['unit'] ?? false;
        final podImage = m['image'] ?? true;
        final podProgram = m['program'] ?? false;
        final podSigner = m['imageSigner'] ?? false;
        if (approvalId is! String ||
            decision is! String ||
            secret is! String ||
            (clientToken != null && clientToken is! String) ||
            sshHost is! bool ||
            withParent is! bool ||
            unit is! bool ||
            podImage is! bool ||
            podProgram is! bool ||
            podSigner is! bool) {
          return malformed('approve');
        }
        final answer = TomSecretsApprovalAnswer(
          decision: decision,
          secret: secret,
          folder: m['folder'] as String?,
          pin: m['pin'],
          approver: service.trust.device,
          // The app made the token (DP-20); this device signs its grant.
          clientToken: clientToken as String?,
          sshHost: sshHost,
          withParent: withParent,
          pick: m['pick'] is String ? m['pick'] as String : null,
          unit: unit,
          store: m['store'] is String ? m['store'] as String : null,
          podImage: podImage,
          podProgram: podProgram,
          podSigner: podSigner,
        );
        try {
          // A paired host's prompt goes back over its approval link.
          final links = service.approverLinks;
          final remote = links?.hostOf(approvalId);
          if (links != null && remote != null) {
            try {
              await links.approve(approvalId, answer);
            } on TomSecretsLinkDeliveryException catch (e) {
              connection.sendError(id, 'unavailable', e.message, {
                'host': remote,
                'reason': ?e.kind,
              });
              return;
            }
          } else {
            await approvals.approve(approvalId, answer);
          }
          connection.send({'op': 'ok', 'id': id});
        } on StateError {
          connection.sendError(id, 'not_found', 'no prompt $approvalId');
        } on ArgumentError {
          malformed('approve');
        }
      case 'approval.redeem':
        final token = m['token'];
        if (token is! String) return malformed('token');
        final outcome = approvals.redeem(token);
        if (outcome == 'answered') {
          connection.send({'op': 'ok', 'id': id});
        } else {
          // A token that fails counts as a failed authentication (9.6).
          if (outcome == 'bad') service._authFailures++;
          service.log.info('token_refused', {'outcome': outcome});
          connection.sendError(id, 'denied', 'the token answers nothing', {
            'reason': 'bad_token',
          });
        }
      case 'approval.issue':
        if (isTsm && !cli) return notAllowed();
        final host = m['host'];
        final code = m['code'];
        final decision = m['decision'];
        if (host is! String ||
            code is! String ||
            decision is! String ||
            !tomSecretsDecisions.contains(decision)) {
          return malformed('approval');
        }
        final String token;
        try {
          token = approvals.issue(host, code, decision);
        } on StateError {
          connection.sendError(id, 'not_found', 'no paired host $host');
          return;
        }
        // A server in server mode (protocol.md 6.11): a lasting decision is
        // written into its key file by this device, for the request it
        // published with that code (the token itself only answers it).
        bool? written;
        if (decision != 'once' && service.isServerHost(host)) {
          written = await service._writeIssuedDecision(
            host,
            code,
            decision,
            secret: m['secret'],
            pin: m['pin'],
          );
        }
        connection.send({
          'op': 'approvalToken',
          'id': id,
          'token': token,
          'written': ?written,
        });
      case 'grants.list':
        // Grant maintenance (protocol.md 7.3): tsm only where command-line
        // approvals are on, as for `tsm allow`.
        if (isTsm && !cli) return notAllowed();
        final host = m['host'];
        if (host != null && host is! String) return malformed('host');
        final TomSecretsGrantFilter? filter;
        try {
          filter = switch (m['filter']) {
            null => null,
            final Map f => TomSecretsGrantFilter.fromJson(
              f.cast<String, Object?>(),
            ),
            _ => throw const FormatException('filter is an object'),
          };
        } on FormatException catch (e) {
          connection.sendError(id, 'malformed', e.message, {
            'reason': 'filter',
          });
          return;
        }
        connection.send({
          'op': 'grantList',
          'id': id,
          'grants': await approvals.listGrants(host as String?, filter),
        });
      // [D] The release keys and statements this device sees (6.31).
      case 'releaseKeys.list':
        if (service.serverMode || service.isLocked) {
          connection.sendError(
            id,
            service.isLocked ? 'locked' : 'denied',
            'an unlocked approver lists the release keys',
            {if (service.serverMode) 'reason': 'server_mode'},
          );
          return;
        }
        connection.send({
          'op': 'releaseKeys',
          'id': id,
          ...await service.listReleaseKeys(),
        });
      // [D] The next version approved ahead (protocol.md 7.3).
      case 'grants.prepare':
        if (isTsm && !cli) return notAllowed();
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        final next = m['hash'];
        final host = m['host'];
        final grantId = m['grantId'];
        final program = m['program'];
        if (next is! String ||
            (host != null && host is! String) ||
            (grantId != null && grantId is! String) ||
            (program != null && program is! String) ||
            (grantId == null && program == null)) {
          return malformed(
            'a preparation names its hash and a grant or program',
          );
        }
        try {
          final prepared = await service.prepareGrants(
            host: host as String?,
            grantId: grantId as String?,
            program: program as String?,
            next: next,
          );
          connection.send({'op': 'ok', 'id': id, 'grants': prepared});
        } on ArgumentError catch (e) {
          connection.sendError(id, 'malformed', '${e.message}', {
            'reason': 'prepare',
          });
        }
      // [D] A confidential server's expectation and escrow (protocol.md
      // 6.11, security.md, Measured key release, M2).
      case 'host.confidential.get' || 'host.confidential.set':
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        if (service.serverMode) {
          connection.sendError(id, 'denied', 'a server approves nothing', {
            'reason': 'server_mode',
          });
          return;
        }
        final host = m['host'];
        if (host is! String) return malformed('$op names a host');
        try {
          if (op == 'host.confidential.get') {
            final e = await service.hostConfidential(host);
            connection.send({
              'op': 'confidential',
              'id': id,
              'confidential': ?e?.toPublicJson(),
            });
            return;
          }
          if (!isApp && !await _passwordProven(id, op, m)) return;
          final release = m['release'];
          final hostData = m['hostData'];
          final platform = m['platform'];
          final releaseServer = m['releaseServer'];
          if (releaseServer != null &&
              releaseServer != false &&
              (releaseServer is! Map ||
                  ['address', 'client', 'realm', 'serverIdentity'].any(
                    (k) => releaseServer[k] is! String,
                  ))) {
            return malformed(
              'releaseServer {address, client, realm, serverIdentity}, or '
              'false',
            );
          }
          final minimumTcb = m['minimumTcb'];
          final accepted = m['acceptedTcbStatuses'];
          final requireCollateral = m['requireCollateral'];
          if ((release != null && release is! Map) ||
              (hostData != null && hostData is! String) ||
              (platform != null && platform is! String) ||
              (minimumTcb != null &&
                  (minimumTcb is! Map || minimumTcb.values.any((v) => v is! int))) ||
              (accepted != null &&
                  (accepted is! List || accepted.any((v) => v is! String))) ||
              (requireCollateral != null && requireCollateral is! bool)) {
            return malformed(
              'platform, release {...}, hostData hex, minimumTcb {component: '
              'int}, acceptedTcbStatuses [...], requireCollateral bool',
            );
          }
          final e = await service.setHostConfidential(
            host,
            platform: platform as String?,
            release: (release as Map?)?.cast<String, Object?>(),
            finish: m['finish'] == true,
            cancelNext: m['cancelNext'] == true,
            hostData: hostData as String?,
            escrow: m['escrow'] == true,
            remove: m['remove'] == true,
            minimumTcb: (minimumTcb as Map?)?.map(
              (k, v) => MapEntry('$k', v as int),
            ),
            acceptedTcbStatuses: (accepted as List?)?.cast<String>(),
            requireCollateral: requireCollateral as bool?,
            releaseServer: releaseServer is Map
                ? releaseServer.map((k, v) => MapEntry('$k', '$v'))
                : null,
            removeReleaseServer: releaseServer == false,
          );
          connection.send({
            'op': 'confidential',
            'id': id,
            'confidential': ?e?.toPublicJson(),
          });
        } on TomSecretsReleaseException catch (e) {
          connection.sendError(id, 'denied', e.message, {
            'reason': 'release_${e.reason}',
          });
        } on TomSecretsLinkDeliveryException catch (e) {
          connection.sendError(id, 'unavailable', e.message, {
            'reason': 'link',
          });
        } on ArgumentError catch (e) {
          connection.sendError(id, 'malformed', '${e.message}', {
            'reason': 'confidential',
          });
        } on StateError catch (e) {
          connection.sendError(id, 'unavailable', e.message, {
            'reason': 'link',
          });
        }
      // [D] Release keys and statements of a host outside a group
      // (protocol.md 6.31).
      case 'host.releaseKey.set' || 'host.release.publish':
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        if (service.serverMode) {
          connection.sendError(id, 'denied', 'a server approves nothing', {
            'reason': 'server_mode',
          });
          return;
        }
        final host = m['host'];
        if (host is! String) return malformed('$op names a host');
        if (!isApp && !await _passwordProven(id, op, m)) return;
        try {
          if (op == 'host.release.publish') {
            final statement = m['release'];
            if (statement is! Map) return malformed('the release');
            final path = await service.publishHostRelease(
              host,
              statement.cast<String, Object?>(),
            );
            connection.send({'op': 'ok', 'id': id, 'path': path});
            return;
          }
          final keyId = m['keyId'];
          final key = m['key'];
          final scope = m['scope'];
          if (keyId is! String ||
              (key != null && key is! Map) ||
              (scope != null && scope is! Map)) {
            return malformed('a release key names its keyId');
          }
          final programs = (scope as Map?)?['programs'];
          final expires = scope?['expires'];
          if ((programs != null && programs is! List) ||
              (expires != null && DateTime.tryParse('$expires') == null)) {
            return malformed('scope {programs, expires}');
          }
          final where = await service.setHostReleaseKey(
            host,
            keyId: keyId,
            key: (key as Map?)?.cast<String, Object?>(),
            programs: [for (final p in programs as List? ?? const []) '$p'],
            expires: expires == null ? null : DateTime.parse('$expires'),
            remove: m['remove'] == true,
          );
          connection.send({'op': 'ok', 'id': id, 'where': where});
        } on TomSecretsReleaseException catch (e) {
          connection.sendError(
            id,
            op == 'host.release.publish' ? 'denied' : 'malformed',
            e.message,
            {
              'reason': op == 'host.release.publish'
                  ? (e.reason.startsWith('release_')
                        ? e.reason
                        : 'release_${e.reason}')
                  : 'release',
            },
          );
        } on ArgumentError catch (e) {
          malformed('${e.message}');
        }
      case 'grants.revokeMany' || 'grants.update':
        if (isTsm && !cli) return notAllowed();
        final listed = m['grants'];
        if (listed is! List ||
            listed.isEmpty ||
            listed.length > 10000 ||
            listed.any(
              (g) =>
                  g is! Map || g['host'] is! String || g['grantId'] is! String,
            )) {
          return malformed('grants');
        }
        final ids = [
          for (final g in listed.cast<Map>())
            (host: g['host'] as String, grantId: g['grantId'] as String),
        ];
        final by = isTsm ? 'tsm' : (isApp ? 'app' : 'admin');
        if (op == 'grants.revokeMany') {
          final revoked = await approvals.revokeGrants(ids, by: by);
          connection.send({
            'op': 'grantsRevoked',
            'id': id,
            'revoked': [
              for (final r in revoked)
                {
                  'host': r.host,
                  'grantId': r.grantId,
                  'delivered': r.delivered,
                },
            ],
          });
          return;
        }
        final decision = m['decision'];
        final expires = m['expires'];
        DateTime? ends;
        if (expires != null) {
          ends = expires is String ? DateTime.tryParse(expires)?.toUtc() : null;
          if (ends == null) return malformed('expires');
        }
        if ((decision != null && decision != 'confirm') ||
            (decision == null && ends == null)) {
          return malformed('decision');
        }
        try {
          final result = await approvals.updateGrants(
            ids,
            decision: decision as String?,
            expires: ends,
            by: by,
          );
          connection.send({
            'op': 'grantsUpdated',
            'id': id,
            'updated': [
              for (final u in result.updated)
                {
                  'host': u.host,
                  'grantId': u.grantId,
                  'delivered': u.delivered,
                },
            ],
            'refused': [
              for (final r in result.refused)
                {'host': r.host, 'grantId': r.grantId, 'reason': r.reason},
            ],
          });
        } on ArgumentError catch (e) {
          connection.sendError(id, 'malformed', '${e.message}', {
            'reason': 'expires',
          });
        }
      case 'device.label':
        if (isTsm && !cli) return notAllowed();
        final device = m['device'];
        final labels = m['labels'];
        if (device is! String ||
            labels is! List ||
            labels.length > 32 ||
            labels.any(
              (l) => l is! String || l.length > 64 || l.contains(','),
            )) {
          return malformed('labels');
        }
        final primary = service.primary;
        if (primary == null ||
            !TomSecretsDeviceRecords(
              primary,
            ).setLabels(device, labels.cast<String>())) {
          connection.sendError(id, 'not_found', 'no device $device');
          return;
        }
        await service.savePrimary();
        service.log.info('device_labels', {'device': device});
        connection.send({'op': 'ok', 'id': id});
      case 'grants.add':
        if (isTsm && !cli) return notAllowed();
        final grant = m['grant'];
        if (grant is! Map) return malformed('grant');
        final spec = grant.cast<String, Object?>();
        final subject = spec['subject'];
        final secret = spec['secret'];
        final ssh = secret is String
            ? TomSecretsSshGrantSecret.parse(secret)
            : null;
        bool target(String t) =>
            t == 'all' || t.startsWith('store ') || _parses(t);
        if (spec['host'] is! String ||
            subject is! String ||
            (!RegExp(
                  r'^(exe|script|interpreter|folder) \S',
                ).hasMatch(subject) &&
                !RegExp(
                  r'^tsm-run \S.* => \S.* => \S.* => ',
                ).hasMatch(subject) &&
                !RegExp(r'^tsm-get \S.* => \S.* => \S').hasMatch(subject) &&
                !RegExp(
                  r'^tsm-env [0-9a-f]{64} \S.* => \S.* => \S.* => ',
                ).hasMatch(subject) &&
                !RegExp(r'^exe-from \S.* => \S').hasMatch(subject) &&
                !RegExp(
                  r'^exe-from-chain \S.* => \S.* => \S',
                ).hasMatch(subject) &&
                // A pod's service account (K-A, protocol.md 7.3).
                TomSecretsPodSubject.parse(subject) == null &&
                // A Docker host's Compose service (D-A, protocol.md 7.3).
                TomSecretsDockerSubject.parse(subject) == null &&
                // A sync exception (K-D, protocol.md 6.29).
                !tomSecretsIsSyncExceptionSubject(subject) &&
                // A gateway function's subject (L-B, protocol.md 6.30).
                !tomSecretsIsGatewaySubject(subject) &&
                !_extensionSubject(subject)) ||
            secret is! String ||
            (secret.startsWith(TomSecretsSshGrantSecret.prefix)
                ? ssh == null || !ssh.valid || !target(ssh.target)
                : !target(secret)) ||
            !const ['allow', 'never', 'confirm'].contains(spec['decision'])) {
          return malformed('grant');
        }
        final pin = spec['pin'];
        if (pin != null) {
          try {
            TomSecretsPin.parse(pin);
          } on FormatException {
            return malformed('pin');
          }
        }
        // A sync exception (K-D) names one secret and allows it; its
        // expiry may be shorter than a grant's lifetime.
        if (tomSecretsIsSyncExceptionSubject(subject) &&
            (secret == 'all' ||
                secret.startsWith('store ') ||
                spec['decision'] != 'allow')) {
          return malformed('grant');
        }
        DateTime? expires;
        if (spec['expires'] != null) {
          expires = DateTime.tryParse('${spec['expires']}')?.toUtc();
          if (expires == null ||
              !expires.isAfter(service.now) ||
              expires.isAfter(service.now.add(tomSecretsGrantLifetime))) {
            return malformed('expires');
          }
        }
        // A pre-approval pinned to a systemd unit (protocol.md 7.3).
        final unit = spec['unit'];
        if (unit != null &&
            (unit is! String ||
                !RegExp(r'^[^/\s]+\.service$').hasMatch(unit) ||
                spec['decision'] == 'never')) {
          return malformed('unit');
        }
        await approvals.addGrant({
          'host': spec['host'],
          'unit': ?unit,
          'subject': subject,
          'secret': ssh != null
              ? TomSecretsSshGrantSecret(
                  _canonicalTarget(ssh.target),
                  hosts: ssh.hosts,
                  forward: ssh.forward,
                ).text
              : _canonicalTarget(secret),
          'decision': spec['decision'],
          'pin': ?pin,
          'expires': ?expires?.toIso8601String(),
        });
        connection.send({'op': 'ok', 'id': id});
      case 'sync.plan':
        // K-D (protocol.md 6.29): what a sync controller writes into
        // Kubernetes Secrets; the guard is the service's.
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        // L-D (6.30): the same for a cloud's secret store, named `name`.
        final label = RegExp(r'^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$');
        final to = TomSecretsSyncDestination.byId('${m['to']}');
        final cloud = to?.isCloud ?? false;
        final scope = cloud ? m['name'] : m['cluster'];
        final namespaces = m['namespaces'] ?? const [];
        final have = m['have'] ?? const {};
        if (to == null ||
            scope is! String ||
            !label.hasMatch(scope) ||
            namespaces is! List ||
            (cloud ? namespaces.isNotEmpty : namespaces.isEmpty) ||
            namespaces.any((n) => n is! String || !label.hasMatch(n)) ||
            have is! Map ||
            have.values.any((v) => v is! String)) {
          return malformed('sync');
        }
        final plan = service.syncPlan(
          destination: to,
          scope: scope,
          namespaces: {for (final n in namespaces) n as String},
          have: {for (final e in have.entries) '${e.key}': e.value as String},
        );
        try {
          connection.send({'op': 'syncPlan', 'id': id, ...plan.answer});
        } finally {
          for (final v in plan.held) {
            v.dispose();
          }
        }
      case 'grants.revoke':
        if (isTsm && !cli) return notAllowed();
        final host = m['host'];
        final grantId = m['grantId'];
        if (host is! String || grantId is! String) return malformed('grant');
        await approvals.revokeGrant(host, grantId);
        connection.send({'op': 'ok', 'id': id});
      case 'approvers.cliSwitch':
        final on = m['on'];
        if (on is! bool) return malformed('on');
        if (!isApp) {
          connection.sendError(id, 'denied', 'only the manager app', {
            'reason': 'wrong_executable',
          });
          return;
        }
        service.trust.cliApprovals = on;
        await service.writeTrust();
        service.log.info('cli_approvals', {'on': on});
        connection.send({'op': 'ok', 'id': id});
      case 'audit.query':
        final DateTime from;
        final DateTime to;
        try {
          from = DateTime.parse(m['from']! as String).toUtc();
          to = DateTime.parse(m['to']! as String).toUtc();
        } on Object {
          return malformed('time');
        }
        final records = await service.audit!.query(
          from: from,
          to: to,
          subject: m['subject'] as String?,
          ref: switch (m['ref']) {
            final String r when _parses(r) => TomSecretReference.parse(
              r,
              realms: false,
            ).canonical,
            final String r => r,
            _ => null,
          },
        );
        connection.send({
          'op': 'auditRecords',
          'id': id,
          'records': [for (final r in records) r.toJson()],
        });
      // The states the hosts this device approves for sent over their
      // approval links (protocol.md 9.7).
      case 'hosts.state':
        connection.send({
          'op': 'hostsState',
          'id': id,
          'hosts': service.hostStates,
        });
      // The hosts' audit chains this device holds (protocol.md 7.7).
      case 'audit.hosts':
        connection.send({
          'op': 'auditHosts',
          'id': id,
          'hosts': await service.auditHosts(),
        });
      // [D] The tsm server realms' audit this client admin's device keeps
      // (protocol.md 6.17).
      case 'audit.stores':
        connection.send({
          'op': 'auditStores',
          'id': id,
          'stores': service.storeAudits(),
        });
      case 'audit.store.query':
        final audit = m['audit'];
        if (audit is! String) return malformed('audit');
        final from = m['from'];
        final limit = m['limit'];
        connection.send({
          'op': 'auditStore',
          'id': id,
          'audit': audit,
          'records': service.storeAuditQuery(
            audit,
            from: from is int ? from : 0,
            limit: limit is int && limit > 0 && limit <= 5000 ? limit : 1000,
          ),
        });
      case 'audit.host.query':
        final host = m['host'];
        final DateTime from;
        final DateTime to;
        try {
          from = DateTime.parse(m['from']! as String).toUtc();
          to = DateTime.parse(m['to']! as String).toUtc();
        } on Object {
          return malformed('time');
        }
        if (host is! String) return malformed('host');
        final inbox = service.auditInbox;
        if (inbox == null) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        final List<({int seq, TomSecretsAuditRecord record})> records;
        try {
          records = await inbox.query(
            host,
            from: from,
            to: to,
            subject: m['subject'] as String?,
            ref: m['ref'] as String?,
            outcome: m['outcome'] as String?,
          );
        } on ArgumentError {
          return malformed('host');
        }
        connection.send({
          'op': 'auditRecords',
          'id': id,
          'host': host,
          'records': [
            for (final r in records) {'seq': r.seq, ...r.record.toJson()},
          ],
        });
      case 'audit.verify':
        final host = m['host'];
        if (host is! String) return malformed('host');
        try {
          connection.send({
            'op': 'auditVerified',
            'id': id,
            ...await service.auditVerify(host),
          });
        } on ArgumentError {
          return malformed('host');
        }
    }
  }

  /// A grant's secret target as written: `all` and `store <name>` as they
  /// are, a reference canonical.
  static String _canonicalTarget(String t) =>
      t == 'all' || t.startsWith('store ')
      ? t
      : TomSecretReference.parse(t, realms: false).canonical;

  /// Whether [subject] is a browser grant's
  /// `exe-from-extension <family>:<id> <browser> => <host>`.
  static bool _extensionSubject(String subject) {
    final m = RegExp(
      r'^exe-from-extension (\S+) \S.* => \S',
    ).firstMatch(subject);
    return m != null && TomSecretsBrowserExtension.parse(m[1]!) != null;
  }

  static bool _parses(String ref) {
    try {
      TomSecretReference.parse(ref, realms: false);
      return true;
    } on Object {
      return false;
    }
  }

  /// **[C]** The inbox requests (protocol.md 6.4, part-sharing): the
  /// packages in a shared vault's `inbox/<member-id>/` folders listed, read,
  /// put and deleted; the app encrypts and decrypts them.
  Future<void> _inbox(int id, String op, Map<String, Object?> m) async {
    void malformed(String text) =>
        connection.sendError(id, 'malformed', text, {'reason': 'inbox'});
    final store = m['store'];
    if (store is! String) return malformed('$op names a store');
    try {
      switch (op) {
        case 'inbox.list':
          final files = await service.inbox(store);
          connection.send({
            'op': 'inbox',
            'id': id,
            'store': store,
            'files': [
              for (final f in files)
                {'member': f.member, 'name': f.name, 'revision': f.revision},
            ],
          });
        case 'inbox.read':
          final member = m['member'];
          final name = m['name'];
          if (member is! String || name is! String) {
            return malformed('inbox.read names a member and a name');
          }
          final file = await service.inboxFile(store, member, name);
          if (file == null) {
            connection.sendError(id, 'not_found', 'the package is gone', {
              'reason': 'inbox',
            });
            return;
          }
          connection.send({
            'op': 'inboxFile',
            'id': id,
            'store': store,
            'member': member,
            'name': name,
            'revision': file.revision,
            'bytes': base64.encode(file.bytes),
          });
        case 'inbox.put':
          final members = m['members'];
          final bytes = m['bytes'];
          if (members is! List ||
              members.isEmpty ||
              members.any((x) => x is! String) ||
              bytes is! String) {
            return malformed('inbox.put carries members and bytes');
          }
          final Uint8List package;
          try {
            package = base64.decode(bytes);
          } on FormatException {
            return malformed('bytes is not base64');
          }
          final name = await service.inboxPut(
            store,
            members.cast<String>(),
            package,
          );
          connection.send({'op': 'ok', 'id': id, 'name': name});
        case 'inbox.delete':
          final files = m['files'];
          if (files is! List ||
              files.any(
                (f) =>
                    f is! Map || f['member'] is! String || f['name'] is! String,
              )) {
            return malformed('inbox.delete carries files (member, name)');
          }
          await service.inboxDelete(store, [
            for (final f in files.cast<Map<Object?, Object?>>())
              (member: f['member']! as String, name: f['name']! as String),
          ]);
          connection.send({'op': 'ok', 'id': id});
      }
    } on TomSecretsSaveException catch (e) {
      connection.sendError(id, e.kind, e.message, {'reason': ?e.reason});
    } on Object catch (e) {
      service.log.error('inbox_failed', e, {'store': store, 'op': op});
      connection.sendError(id, 'internal', 'the inbox request failed', {
        'code': e.runtimeType.toString(),
      });
    }
  }

  /// The largest relay file (a pairing frame is at most 1 MiB).
  static const _relayMaxBytes = 1 << 20;

  static final RegExp _relayPathPattern = RegExp(
    r'^relay(/[A-Za-z0-9][A-Za-z0-9._-]*)+$',
  );

  /// **[C]** The relay requests (protocol.md 6.4, part-relay): the files of
  /// a `github:` store's `relay/` folder, which carry the app's pairing
  /// through GitHub — revision, list, read, create (once), delete.
  Future<void> _relay(int id, String op, Map<String, Object?> m) async {
    void malformed(String text) =>
        connection.sendError(id, 'malformed', text, {'reason': 'relay'});
    final store = m['store'];
    if (store is! String) return malformed('$op names a store');
    final key =
        op == 'relay.revision' ||
            op == 'relay.list' ||
            op == 'relay.deleteFolder'
        ? 'folder'
        : 'path';
    final path = m[key];
    if (path is! String ||
        !_relayPathPattern.hasMatch(path) ||
        path.split('/').any((p) => p == '..' || p == '.')) {
      return malformed('$op names a $key below relay/');
    }
    try {
      switch (op) {
        case 'relay.revision':
          final revision = await service.relay(
            store,
            (f) => f.revisionOf(path),
          );
          connection.send({
            'op': 'relayRevision',
            'id': id,
            'revision': revision,
          });
        case 'relay.list':
          final files = await service.relay(store, (f) => f.list(path));
          connection.send({'op': 'relayFiles', 'id': id, 'files': files});
        case 'relay.read':
          final bytes = await service.relay(store, (f) => f.read(path));
          connection.send({
            'op': 'relayFile',
            'id': id,
            'bytes': bytes == null ? null : base64.encode(bytes),
          });
        case 'relay.create':
          final text = m['bytes'];
          if (text is! String) return malformed('relay.create carries bytes');
          final Uint8List bytes;
          try {
            bytes = base64.decode(text);
          } on FormatException {
            return malformed('bytes is not base64');
          }
          if (bytes.length > _relayMaxBytes) {
            return malformed('a relay file is 1 MiB at most');
          }
          final message = m['message'];
          try {
            await service.relay(
              store,
              (f) => f.create(
                path,
                bytes,
                message: message is String && message.isNotEmpty
                    ? message
                    : 'tsm: relay file',
              ),
            );
          } on TomSecretsRelayFileExists {
            connection.sendError(id, 'denied', 'the file is there already', {
              'reason': 'exists',
            });
            return;
          }
          connection.send({'op': 'ok', 'id': id});
        case 'relay.deleteFolder':
          await service.relay(store, (f) => f.deleteFolder(path));
          connection.send({'op': 'ok', 'id': id});
        case 'relay.deleteFile':
          await service.relay(store, (f) => f.deleteFile(path));
          connection.send({'op': 'ok', 'id': id});
      }
    } on TomSecretsSaveException catch (e) {
      connection.sendError(id, e.kind, e.message, {'reason': ?e.reason});
    } on Object catch (e) {
      service.log.error('relay_failed', e, {'store': store, 'op': op});
      connection.sendError(id, 'internal', 'the relay request failed', {
        'code': e.runtimeType.toString(),
      });
    }
  }

  /// **[C]** The relay servers' instance tokens in the keychain
  /// (part-relay): `relay.token.set {relay, token}` keeps one (an empty or
  /// absent token removes it), `relay.token.list {relays}` answers which of
  /// [relays] have one; a token is never answered.
  /// `keychain.take` (protocol.md 6.3): the secrets the app's First run
  /// made (the primary's and further vaults' key files and repository
  /// keys, the device settings container's key, the GitHub tokens and their
  /// expiry, the slot key), kept in the service's own keychain, which no
  /// other program reads silently. Only while locked: the First run hands
  /// them over between the start and the unlock.
  Future<void> _keychainTake(int id, Map<String, Object?> m) async {
    final secrets = m['secrets'];
    if (secrets is! Map ||
        secrets.isEmpty ||
        secrets.entries.any(
          (e) =>
              e.key is! String ||
              e.value is! String ||
              !tomSecretsFirstRunKeychainHandle(e.key as String),
        )) {
      connection.sendError(
        id,
        'malformed',
        'keychain.take carries the First run\'s secrets by handle',
        {'reason': 'secrets'},
      );
      return;
    }
    if (!service.isLocked) {
      connection.sendError(
        id,
        'denied',
        'the First run hands its secrets over before the unlock',
        {'reason': 'unlocked'},
      );
      return;
    }
    final keychain = service._osKeychain;
    if (keychain == null) {
      connection.sendError(id, 'unsupported', 'no keychain on this machine', {
        'reason': 'no_keychain',
      });
      return;
    }
    try {
      for (final MapEntry(:key, :value) in secrets.entries) {
        await keychain.write(key as String, value as String);
      }
    } on TomSecretStoreException catch (e) {
      connection.sendError(id, 'unavailable', 'the keychain: $e', {
        'reason': 'keychain',
      });
      return;
    }
    // Counted, never named: the handles name vaults and repositories.
    service.log.info('keychain_taken', {'items': secrets.length});
    connection.send({'op': 'ok', 'id': id});
  }

  Future<void> _relayTokens(int id, String op, Map<String, Object?> m) async {
    try {
      switch (op) {
        case 'relay.put':
          final relay = m['relay'];
          final members = m['members'];
          final bytes = m['bytes'];
          if (relay is! String ||
              !tomSecretsIsLinkRelay(relay) ||
              members is! List ||
              members.isEmpty ||
              members.any((r) => r is! String || !tomSecretsIsInboxMember(r)) ||
              bytes is! String) {
            throw const FormatException(
              'relay.put names a relay server, member ids and the bytes',
            );
          }
          final package = base64.decode(bytes);
          final name = await service.putIntoMailbox(
            relay,
            members.cast<String>(),
            package,
          );
          connection.send({'op': 'relayPut', 'id': id, 'name': name});
        case 'relay.token.set':
          final relay = m['relay'];
          final token = m['token'];
          if (relay is! String || (token != null && token is! String)) {
            throw const FormatException(
              'relay.token.set names a relay server and its token',
            );
          }
          await service.setRelayToken(relay, token as String?);
          connection.send({'op': 'ok', 'id': id});
        case 'relay.token.list':
          final relays = m['relays'];
          if (relays is! List || relays.any((r) => r is! String)) {
            throw const FormatException('relay.token.list names relays');
          }
          connection.send({
            'op': 'relayTokens',
            'id': id,
            'relays': {
              for (final r in relays.cast<String>())
                r:
                    tomSecretsIsLinkRelay(r) &&
                    await service.relayToken(r) != null,
            },
          });
      }
    } on FormatException catch (e) {
      connection.sendError(id, 'malformed', e.message, {'reason': 'relay'});
    } on TomSecretsRelayException catch (e) {
      connection.sendError(
        id,
        'unavailable',
        'the relay ${e.relay}: ${e.message}',
        {'reason': 'relay', 'relay': e.relay},
      );
    } on StateError catch (e) {
      connection.sendError(id, 'unavailable', e.message, {
        'reason': 'no_keychain',
      });
    } on TomSecretStoreException catch (e) {
      connection.sendError(id, 'unavailable', 'the keychain: $e', {
        'reason': 'keychain',
      });
    }
  }

  /// The pairing requests (protocol.md 6.3, part-sharing): the app runs the
  /// pairing itself; the service gives this device's public keys and keeps
  /// what the pairing gave.
  Future<void> _pairing(int id, String op, Map<String, Object?> m) async {
    Never malformed(String reason) => throw FormatException(reason);
    try {
      switch (op) {
        case 'pair.identity':
          final relay = m['relay'];
          if (relay != null && relay is! String) {
            malformed('pair.identity names a relay server');
          }
          final keys = await service.pairingIdentity(relay: relay as String?);
          connection.send({
            'op': 'pairIdentity',
            'id': id,
            'device': service.trust.device,
            ...keys.toJson(),
            // For the bundle (protocol.md 6.8): the new device takes no
            // file older than these.
            'vaultVersions': service.knownVaultVersions,
          });
        case 'pair.record':
          final device = m['device'];
          final tokenKey = m['tokenKey'];
          if (device is! String || device.isEmpty || tokenKey is! String) {
            malformed('pair.record names a device and its tokenKey');
          }
          final token = base64.decode(tokenKey);
          if (token.length != 32) malformed('tokenKey is 32 bytes');
          final approver = m['approver'];
          final host = m['host'];
          final record = m['record'];
          if ((approver != null && approver is! Map) ||
              (host != null && host is! Map) ||
              (record != null && record is! Map) ||
              (approver == null && host == null)) {
            malformed('pair.record carries an approver, a host or both');
          }
          final a = (approver as Map?)?.cast<String, Object?>();
          final h = (host as Map?)?.cast<String, Object?>();
          final r = (record as Map?)?.cast<String, Object?>();
          final link = m['link'];
          ({String relay, String linkId})? relayLink;
          if (link != null) {
            if (link is! Map ||
                link['relay'] is! String ||
                link['linkId'] is! String ||
                !tomSecretsIsLinkRelay(link['relay'] as String) ||
                !tomSecretsLinkIdPattern.hasMatch(link['linkId'] as String)) {
              malformed('pair.record\'s link is a relay server and a link id');
            }
            relayLink = (
              relay: TomSecretsRelayId.parse(link['relay'] as String).text,
              linkId: link['linkId'] as String,
            );
          }
          await service.recordPairing(
            link: relayLink,
            device: device,
            tokenKey: token,
            approverKey: a == null
                ? null
                : TomSecretsApproverPublicKey.fromJson(
                    (a['approverKey']! as Map).cast(),
                  ),
            approverLinkKey: a?['linkKey'] == null
                ? null
                : TomLinkPublicKey.fromJson((a!['linkKey']! as Map).cast()),
            hostLinkKey: h == null
                ? null
                : TomLinkPublicKey.fromJson((h['linkKey']! as Map).cast()),
            hostAddress: h?['address'] as String?,
            record: r == null
                ? null
                : (
                    platform: r['platform'] as String?,
                    keyIds: [
                      for (final k in (r['keyIds'] as List? ?? const [])) '$k',
                    ],
                    serverMode: r['serverMode'] == true,
                    control: r['control'] == null
                        ? null
                        : _controlArgument(r['control'], malformed),
                    layout: r['layout'] == null
                        ? null
                        : _layoutArgument(r['layout'], malformed),
                    group: r['group'] as String?,
                  ),
            serviceKey: r?['serviceKey'] as String?,
            slotKey: r?['slotKey'] as String?,
          );
          // [D] A device paired into a realm on a tsm server (protocol.md
          // 9.8): its own store keys into the realm's device lists, the
          // admin list when the giver chose it.
          final store = m['store'];
          if (store != null) {
            final keys = TomSecretsPairingStoreKeys.tryParse(store);
            if (keys == null || (store as Map)['admin'] is! bool?) {
              malformed('pair.record\'s store is {approverKey, slotKey, admin}');
            }
            try {
              final lists = await service._listStoreDevice(
                device,
                keys,
                admin: store['admin'] == true,
              );
              connection.send({'op': 'ok', 'id': id, 'storeLists': lists});
            } on Object catch (e) {
              service.log.error('store_device_list_failed', e);
              connection.sendError(
                id,
                'unavailable',
                'the device is paired, and the tsm server did not take it '
                    'into the realm\'s device lists: $e',
                {'reason': 'store'},
              );
            }
            return;
          }
          connection.send({'op': 'ok', 'id': id});
        case 'pair.list':
          final devices = service.pairedDevices;
          connection.send({
            'op': 'pairedDevices',
            'id': id,
            'devices': [
              for (final d in devices)
                {
                  ...d.toJson(),
                  // The profile its signed statement verifies to (protocol.md
                  // 6.12); `production` without one.
                  'profile':
                      (await tomSecretsRecordedSecurityProfile(
                        d.device,
                        devices,
                        realm: service.realmUid,
                      ))?.profile.id ??
                      'production',
                },
            ],
          });
      }
    } on ArgumentError catch (e) {
      connection.sendError(id, 'malformed', '${e.message}', {'reason': 'pair'});
    } on FormatException catch (e) {
      connection.sendError(id, 'malformed', e.message, {'reason': 'pair'});
    } on TypeError {
      connection.sendError(id, 'malformed', 'a key cannot be read', {
        'reason': 'pair',
      });
    }
  }

  /// The device-change requests (protocol.md 6.3).
  Future<void> _deviceChange(int id, String op, Map<String, Object?> m) async {
    void malformed(String message, [String reason = 'device_change']) =>
        connection.sendError(id, 'malformed', message, {'reason': reason});
    switch (op) {
      case 'device.change':
        final action = TomSecretsDeviceChangeAction.of(m['action'] as String?);
        final device = m['device'];
        final outerKey = m['outerKey'];
        if (action == null ||
            device is! String ||
            (outerKey != null && outerKey is! String)) {
          return malformed('device.change names an action and a device');
        }
        var proven = false;
        if (m['password'] != null) {
          // Taken only where no other device approves (the service checks).
          final key = _bundleKey;
          if (key == null) {
            connection.sendError(
              id,
              'unsupported',
              'a connection that claimed the service sends no sealed fields',
            );
            return;
          }
          final delay = service.config.authDelay(service._authFailures);
          if (delay > Duration.zero) await Future<void>.delayed(delay);
          final sealed = await _sealedField(id, key, op, 'password', m);
          if (sealed == null) return;
          try {
            proven = service.vaults.primaryPasswordMatches(utf8.decode(sealed));
          } on FormatException {
            proven = false;
          } finally {
            sealed.fillRange(0, sealed.length, 0);
          }
          if (!proven) {
            service._authFailures++;
            connection.sendError(id, 'denied', 'the master password is wrong', {
              'reason': 'bad_password',
            });
            return;
          }
          service._authFailures = 0;
        }
        try {
          final started = await service.changeDevice(
            action: action,
            device: device,
            outerKey: outerKey as String?,
            passwordProven: proven,
          );
          connection.send({
            'op': 'deviceChange',
            'id': id,
            'changeId': started.changeId,
            'state': started.done ? 'done' : 'pending',
            'approvers': started.approvers,
          });
        } on TomSecretsDeviceChangeNeedsPassword {
          connection.sendError(
            id,
            'denied',
            'no other trusted device can approve it: the master password does',
            {'reason': 'password_needed'},
          );
        } on ArgumentError catch (e) {
          if (e.message == 'no paired device') {
            connection.sendError(id, 'not_found', 'no paired device $device');
            return;
          }
          malformed('${e.message}');
        } on FormatException catch (e) {
          malformed(e.message);
        }
      case 'device.change.cancel':
        final changeId = m['changeId'];
        if (changeId is! String) return malformed('device.change.cancel');
        if (!service.cancelDeviceChange(changeId)) {
          connection.sendError(id, 'not_found', 'no change $changeId waits');
          return;
        }
        connection.send({'op': 'ok', 'id': id});
      case 'device.changes':
        connection.send({
          'op': 'deviceChanges',
          'id': id,
          'changes': service.preparedChanges,
        });
      case 'devicechange.approve':
        final approvalId = m['approvalId'];
        final decision = m['decision'];
        final links = service.approverLinks;
        if (approvalId is! String ||
            (decision != 'approve' && decision != 'never')) {
          return malformed(
            'devicechange.approve names an approvalId and a '
            'decision (approve or never)',
          );
        }
        if (links == null) {
          connection.sendError(id, 'not_found', 'no change $approvalId waits');
          return;
        }
        try {
          await links.answerDeviceChange(
            approvalId,
            approve: decision == 'approve',
          );
          connection.send({'op': 'ok', 'id': id});
        } on StateError {
          connection.sendError(id, 'not_found', 'no change $approvalId waits');
        } on TomSecretsLinkDeliveryException catch (e) {
          connection.sendError(
            id,
            e.kind ?? 'unavailable',
            e.hostMessage ?? e.message,
            {'reason': e.reason ?? 'link'},
          );
        }
    }
  }

  /// `unlock {vault, bundle}` (protocol.md 6.4): the OS unlock's key bundle,
  /// sealed under this connection's bundle key. While the service is locked
  /// it unlocks the service, the bundle being the primary's (checked once
  /// the primary is open: another store's name locks again); unlocked, it
  /// opens the store [vault] names, as `unlockStore` does.
  Future<void> _unlockWithBundle(int id, Map<String, Object?> m) async {
    final vault = m['vault'];
    final sealed = m['bundle'];
    if (vault is! String || sealed is! Map) {
      connection.sendError(id, 'malformed', 'vault and bundle', {
        'reason': 'bundle',
      });
      return;
    }
    final key = _bundleKey;
    if (key == null) {
      connection.sendError(
        id,
        'unsupported',
        'a connection that claimed the service sends no bundle',
      );
      return;
    }
    final TomSecretsUnlockBundle bundle;
    try {
      final plain = await tomSecretsOpenBundle(
        bundleKey: key,
        vault: vault,
        serviceStart: service.startedAt,
        bundle: sealed.cast<String, Object?>(),
      );
      try {
        bundle = TomSecretsUnlockBundle.decode(plain);
      } finally {
        plain.fillRange(0, plain.length, 0);
      }
    } on TomSecretsBundleException {
      service._authFailures++;
      service.log.info('unlock_refused', {'reason': 'bad_bundle'});
      connection.sendError(id, 'denied', 'the key bundle does not open', {
        'reason': 'bad_bundle',
      });
      return;
    }
    final keys = TomSecretsHeldKeys.ofBundle(bundle);
    bundle.dispose();
    void refusedKey() {
      service.log.info('unlock_refused', {
        'reason': 'bad_password',
        'via': 'bundle',
      });
      connection.sendError(
        id,
        'denied',
        'the key bundle no longer opens the vault',
        {'reason': 'bad_password'},
      );
    }

    if (service.isLocked) {
      try {
        // The bundle is the master password remembered (BP-37): it counts as
        // an unlock with it for the quick unlock's age.
        await service.unlockWithPassword(keys);
      } on KdbxInvalidKeyException {
        // A re-keyed vault: not a failed authentication, the bundle opened.
        return refusedKey();
      } on Object catch (e) {
        _unlockFailed(service, connection, id, e);
        return;
      }
      if (service.vaults.primaryName != vault) {
        await service.lock(reason: 'bundle_vault');
        connection.sendError(id, 'not_found', 'no primary $vault');
        return;
      }
      service.log.info('unlock', {'via': 'bundle'});
      connection.send({'op': 'ok', 'id': id});
      return;
    }
    if (vault == service.vaults.primaryName) {
      keys.dispose();
      connection.send({'op': 'ok', 'id': id});
      return;
    }
    try {
      await service.vaults.unlockStore(vault, keys, machine: service.machine);
      service.log.info('unlock_store', {'store': vault, 'via': 'bundle'});
      connection.send({'op': 'ok', 'id': id});
    } on KdbxInvalidKeyException {
      keys.dispose();
      refusedKey();
    } on StateError {
      keys.dispose();
      connection.sendError(id, 'not_found', 'no store $vault');
    }
  }

  /// Refuses a quick-unlock message from anything but the manager app
  /// (`tsm` takes the master password only) or over a connection without
  /// a bundle key (a claim); answers the bundle key otherwise.
  Uint8List? _quickKey(int id) {
    if (!isApp) {
      connection.sendError(id, 'denied', 'only the manager app', {
        'reason': 'wrong_executable',
      });
      return null;
    }
    final key = _bundleKey;
    if (key == null) {
      connection.sendError(
        id,
        'unsupported',
        'a connection that claimed the service sends no sealed fields',
      );
    }
    return key;
  }

  /// Whether an admin other than the app (`tsm`) proved the master
  /// password for [op] (protocol.md 6.3): by the claim this connection
  /// made, or by `password` sealed under the bundle key and compared with
  /// the primary's held keys. Answers the refusal itself (a wrong password
  /// counts as an authentication failure and waits as `auth` does).
  /// **[D]** The realm requests on a tsm server (protocol.md 6.18, 6.20):
  /// from the manager app, or another admin (`tsm realms`) with the master
  /// password. A refusal of the server is answered with its kind and
  /// reason; an unreachable server `unavailable`, reason `server`.
  /// `github.repository.targets` and `github.repository.create`
  /// (protocol.md 6.14): the manager app only, unlocked.
  Future<void> _githubRepositoryRequest(
    Object? id,
    String op,
    Map<String, Object?> m,
  ) async {
    if (!isApp) {
      connection.sendError(id, 'denied', 'only the manager app', {
        'reason': 'wrong_executable',
      });
      return;
    }
    if (service.isLocked) {
      connection.sendError(id, 'locked', 'unlock the service first');
      return;
    }
    final app = service.githubApp;
    try {
      if (op == 'github.repository.targets') {
        final targets = await app.installations();
        connection.send({
          'op': 'githubRepositoryTargets',
          'id': id,
          'targets': [for (final t in targets) t.toJson()],
        });
        return;
      }
      final owner = m['owner'];
      final name = m['name'];
      if (name is! String ||
          !RegExp(r'^[A-Za-z0-9._-]{1,100}$').hasMatch(name) ||
          name == '.' ||
          name == '..' ||
          (owner != null &&
              (owner is! String ||
                  !RegExp(r'^[A-Za-z0-9-]{1,39}$').hasMatch(owner)))) {
        connection.sendError(
          id,
          'malformed',
          'github.repository.create names a repository name and an owner',
          {'reason': 'name'},
        );
        return;
      }
      final slug = await app.createRepository(
        owner: owner as String?,
        name: name,
      );
      service.log.info('github_repository_created', {'repository': slug});
      connection.send({'op': 'githubRepository', 'id': id, 'repository': slug});
    } on TomSecretsGitHubAppException catch (e) {
      switch (e.kind) {
        case 'not_signed_in':
          connection.sendError(id, 'not_found', e.message, {
            'reason': 'not_signed_in',
          });
        case 'not_installed':
          connection.sendError(id, 'denied', e.message, {
            'reason': 'not_installed',
          });
        case 'no_permission':
          connection.sendError(
            id,
            'denied',
            'the App may not create repositories there: give it '
                'Administration: write',
            {
              'reason': 'no_permission',
              if (e.message.isNotEmpty) 'settingsUrl': e.message,
            },
          );
        case 'exists':
          connection.sendError(id, 'denied', e.message, {
            'reason': 'target_exists',
          });
        default:
          connection.sendError(id, 'unavailable', e.message, {
            'reason': 'github',
          });
      }
    } on Object catch (e) {
      service.log.error('github_repository_failed', e);
      connection.sendError(id, 'offline', 'GitHub could not be reached');
    }
  }

  Future<void> _realmRequest(int id, String op, Map<String, Object?> m) async {
    if (service.isLocked) {
      connection.sendError(id, 'locked', 'unlock the service first');
      return;
    }
    String? text(String k) =>
        m[k] is String && (m[k]! as String).isNotEmpty ? m[k]! as String : null;
    String need(String k) =>
        text(k) ??
        (throw TomSecretsSaveException('malformed', '$op names $k', reason: k));
    if (!isApp && !await _passwordProven(id, op, m)) return;
    try {
      final Map<String, Object?> answer = switch (op) {
        'serverRealm.list' => await () async {
          final listed = await service.serverRealmListing(
            address: need('server'),
            client: need('client'),
            // [D] Without it: the key of a realm of that client this
            // device holds (a realm joined by invitation).
            serverIdentity:
                text('serverIdentity') ??
                await service._heldServerIdentity(
                  need('server'),
                  need('client'),
                ),
          );
          return <String, Object?>{
            'realms': listed['realms'] ?? const <Object?>[],
            'policy': ?listed['policy'],
          };
        }(),
        'serverRealm.keys' => {
          'keyService': await service.serverKeyRequest(
            address: need('server'),
            client: need('client'),
            serverIdentity: need('serverIdentity'),
            request: switch (m['request']) {
              final Map r => r.cast<String, Object?>(),
              _ => throw TomSecretsSaveException(
                'malformed',
                '$op names request',
                reason: 'request',
              ),
            },
          ),
        },
        'serverRealm.create' => {
          'realms': await service.createServerRealm(
            address: need('server'),
            client: need('client'),
            realm: need('realm'),
            serverIdentity: need('serverIdentity'),
            storage: text('storage') ?? 'local',
            repository: text('repository'),
            token: text('token'),
          ),
        },
        'serverRealm.adopted' => service.adoptedServerRealms(),
        'serverRealm.adopt' => await service.adoptServerRealm(
          address: need('server'),
          client: need('client'),
          realm: need('realm'),
          serverIdentity:
              text('serverIdentity') ??
              await service._heldServerIdentity(
                need('server'),
                need('client'),
              ),
          token: need('token'),
          repository: text('repository'),
        ),
        'serverRealm.useServer' => await () async {
          final record = await service.useServerRealm(
            repository: text('repository'),
            on: m['on'] != false,
          );
          return <String, Object?>{
            'repository': record.repository,
            'realm': record.realmLocator,
            'on': m['on'] != false,
          };
        }(),
        'serverRealm.serverOnly' => await () async {
          final done = await service.setServerOnlyRealm(
            repository: text('repository'),
            on: m['on'] != false,
          );
          return <String, Object?>{
            'repository': done.record.repository,
            'serverOnly': done.record.serverOnly,
            'revoke': done.revoke,
          };
        }(),
        _ => {
          'migration': await service.migrateServerRealm(
            address: need('server'),
            client: need('client'),
            realm: need('realm'),
            serverIdentity:
                text('serverIdentity') ??
                await service._heldServerIdentity(
                  need('server'),
                  need('client'),
                ),
            storage: need('storage'),
            repository: text('repository'),
            token: text('token'),
            dryRun: m['dryRun'] == true,
          ),
        },
      };
      connection.send({'op': 'ok', 'id': id, ...answer});
    } on TomSecretsSaveException catch (e) {
      service.log.info('realm_refused', {
        'op': op,
        'kind': e.kind,
        'reason': e.reason,
      });
      connection.sendError(id, e.kind, e.message, {'reason': ?e.reason});
    } on TomUnreachableException catch (e) {
      connection.sendError(id, 'unavailable', e.message, {'reason': 'server'});
    } on TomTokenRejectedException catch (e) {
      connection.sendError(id, 'denied', e.message, {'reason': 'not_listed'});
    } on TomContainerNotFoundException {
      connection.sendError(id, 'not_found', 'no such realm on the server', {
        'reason': 'realm',
      });
    }
  }

  Future<bool> _passwordProven(
    int id,
    String op,
    Map<String, Object?> m, {
    bool typed = false,
  }) async {
    // [typed]: the password typed again, whatever the connection proved.
    if (claimed && !typed) return true;
    final key = _bundleKey;
    if (key == null || m['password'] == null) {
      connection.sendError(id, 'denied', 'the master password is needed', {
        'reason': 'password_needed',
      });
      return false;
    }
    // Wrong passwords before wait, as `auth` and `claim` do.
    final delay = service.config.authDelay(service._authFailures);
    if (delay > Duration.zero) await Future<void>.delayed(delay);
    final sealed = await _sealedField(id, key, op, 'password', m);
    if (sealed == null) return false;
    final bool ok;
    try {
      ok = service.vaults.primaryPasswordMatches(utf8.decode(sealed));
    } on FormatException {
      return false;
    } finally {
      sealed.fillRange(0, sealed.length, 0);
    }
    if (ok) {
      service._authFailures = 0;
      return true;
    }
    service._authFailures++;
    service.log.info('password_refused', {
      'op': op,
      'failures': service._authFailures,
    });
    connection.sendError(id, 'denied', 'the master password is wrong', {
      'reason': 'bad_password',
    });
    return false;
  }

  /// The field [field] of [op] in [m], opened with [key]; null (answered)
  /// when it is missing or does not open.
  Future<Uint8List?> _sealedField(
    int id,
    Uint8List key,
    String op,
    String field,
    Map<String, Object?> m,
  ) async {
    try {
      return await tomSecretsOpenField(
        bundleKey: key,
        op: op,
        field: field,
        serviceStart: service.startedAt,
        sealed: m[field],
      );
    } on TomSecretsBundleException {
      service._authFailures++;
      connection.sendError(id, 'denied', 'the sealed $field does not open', {
        'reason': 'bad_bundle',
      });
      return null;
    }
  }

  /// `unlock {pin}` / `unlock {quick}` (protocol.md 6.4): the quick unlock,
  /// the PIN or the biometric's token sealed under the bundle key.
  Future<void> _unlockQuick(int id, Map<String, Object?> m) async {
    final key = _quickKey(id);
    if (key == null) return;
    final pin = m['pin'] != null;
    final field = pin ? 'pin' : 'quick';
    final secret = await _sealedField(id, key, 'unlock', field, m);
    if (secret == null) return;
    if (!service.isLocked) {
      secret.fillRange(0, secret.length, 0);
      connection.send({'op': 'ok', 'id': id});
      return;
    }
    final Uint8List keys;
    try {
      keys = pin
          ? await service.quickUnlock.openWithPin(utf8.decode(secret))
          : await service.quickUnlock.openWithToken(secret);
    } on TomSecretsQuickUnlockException catch (e) {
      service.log.info('unlock_refused', {
        'reason': e.refusal.reason,
        'via': field,
      });
      connection.sendError(
        id,
        'denied',
        switch (e.refusal) {
          TomSecretsQuickRefusal.badPin => 'the PIN is wrong',
          TomSecretsQuickRefusal.wiped =>
            'too many wrong PINs: unlock with the master password',
          TomSecretsQuickRefusal.expired =>
            'the quick unlock ended: unlock with the master password',
          TomSecretsQuickRefusal.badToken => 'the token does not open',
          TomSecretsQuickRefusal.none =>
            'no quick unlock: unlock with the master password',
        },
        {'reason': e.refusal.reason, 'attemptsLeft': ?e.attemptsLeft},
      );
      return;
    } on FormatException {
      connection.sendError(id, 'malformed', 'the PIN is not UTF-8', {
        'reason': 'pin',
      });
      return;
    } finally {
      secret.fillRange(0, secret.length, 0);
    }
    try {
      await service.unlockQuick(keys, pin ? 'pin' : 'biometric');
      connection.send({'op': 'ok', 'id': id});
    } on KdbxInvalidKeyException {
      service.log.info('unlock_refused', {'reason': 'rekeyed', 'via': field});
      connection.sendError(
        id,
        'denied',
        'the vault was re-keyed: unlock with the master password',
        {'reason': 'rekeyed'},
      );
    } on Object catch (e) {
      _unlockFailed(service, connection, id, e);
    }
  }

  /// `quickUnlock.set {pin}`: seals the primary's keys under the PIN.
  Future<void> _quickUnlockSet(int id, Map<String, Object?> m) async {
    final key = _quickKey(id);
    if (key == null) return;
    if (service.isLocked) {
      connection.sendError(id, 'locked', 'unlock the service first');
      return;
    }
    final secret = await _sealedField(id, key, 'quickUnlock.set', 'pin', m);
    if (secret == null) return;
    try {
      await service.setQuickPin(utf8.decode(secret));
      connection.send({'op': 'ok', 'id': id});
    } on ArgumentError catch (e) {
      connection.sendError(id, 'malformed', '${e.message}', {'reason': 'pin'});
    } on StateError catch (e) {
      connection.sendError(id, 'denied', e.message, {
        'reason': 'password_first',
      });
    } on FormatException {
      connection.sendError(id, 'malformed', 'the PIN is not UTF-8', {
        'reason': 'pin',
      });
    } finally {
      secret.fillRange(0, secret.length, 0);
    }
  }

  /// `quickUnlock.token`: a new token for the biometric, sealed back.
  Future<void> _quickUnlockToken(int id) async {
    final key = _quickKey(id);
    if (key == null) return;
    if (service.isLocked) {
      connection.sendError(id, 'locked', 'unlock the service first');
      return;
    }
    final Uint8List token;
    try {
      token = await service.newQuickToken();
    } on StateError catch (e) {
      connection.sendError(id, 'denied', e.message, {
        'reason': 'password_first',
      });
      return;
    }
    try {
      connection.send({
        'op': 'quickToken',
        'id': id,
        'token': await tomSecretsSealField(
          bundleKey: key,
          op: 'quickUnlock.token',
          field: 'token',
          serviceStart: service.startedAt,
          plaintext: token,
        ),
      });
    } finally {
      token.fillRange(0, token.length, 0);
    }
  }

  /// `quickUnlock.remove {pin?, token?}`: forgets the PIN (the switch off)
  /// and/or the token.
  Future<void> _quickUnlockRemove(int id, Map<String, Object?> m) async {
    if (_quickKey(id) == null) return;
    if (m['pin'] == true) {
      if (service.isLocked || service.deviceContainer == null) {
        connection.sendError(id, 'locked', 'unlock the service first');
        return;
      }
      await service.removeQuickPin();
    }
    if (m['token'] == true) service.quickUnlock.removeToken();
    connection.send({'op': 'ok', 'id': id});
  }

  Future<void> _request(int id, String op, Map<String, Object?> m) async {
    // Server mode (protocol.md 6.11): what needs the primary or a master
    // password is refused.
    if (service.serverMode &&
        (!_serverModeOps.contains(op) ||
            (op == 'unlock' &&
                (m['bundle'] != null ||
                    m['pin'] != null ||
                    m['quick'] != null)) ||
            (op == 'settings.set' && !isApp))) {
      connection.sendError(
        id,
        'unavailable',
        op == 'settings.set'
            ? 'a server in server mode has no master password: its device '
                  'settings are changed from a paired desktop or its app'
            : 'a server in server mode holds no primary vault: $op is done '
                  'on a desktop',
        {'reason': 'server_mode'},
      );
      return;
    }
    switch (op) {
      case 'unlock' when service.serverMode:
        // No master password: the key file opens with the device key. One
        // sent all the same is dropped unread.
        _keysOf(m)?.dispose();
        if (!service.isLocked) {
          connection.send({'op': 'ok', 'id': id});
          return;
        }
        try {
          await service.unlockServer();
          connection.send({'op': 'ok', 'id': id});
        } on TomSecretsServerModeException catch (e) {
          service.log.info('unlock_refused', {'reason': e.reason});
          connection.sendError(id, 'unavailable', e.message, {
            'reason': e.reason,
            'fix': ?e.fix,
          });
          if (e.reason == 'hardening') {
            // The start fails (security.md, Process hardening): a
            // production server without core dumps off and attaching
            // denied does not wait locked either.
            await connection.close();
            await service.stop();
          }
        } on Object catch (e) {
          _unlockFailed(service, connection, id, e);
        }
      case 'unlock' when m['bundle'] != null:
        await _unlockWithBundle(id, m);
      case 'unlock' when m['pin'] != null || m['quick'] != null:
        await _unlockQuick(id, m);
      case 'quickUnlock.set':
        await _quickUnlockSet(id, m);
      case 'quickUnlock.token':
        await _quickUnlockToken(id);
      case 'quickUnlock.remove':
        await _quickUnlockRemove(id, m);
      case 'unlock':
        final outerKey = m['outerKey'];
        final password = _keysOf(m);
        if (password == null || (outerKey != null && outerKey is! String)) {
          password?.dispose();
          connection.sendError(id, 'malformed', 'unlock needs a password', {
            'reason': 'password',
          });
          return;
        }
        // The key file and the repository key from the emergency sheet,
        // where this device does not hold them (tsm_do16b).
        final keys = TomSecretsHeldKeys(
          password: password.password,
          keyFile: password.keyFile,
          outerKey: outerKey == null
              ? null
              : TomProtectedValue.of(outerKey as String),
        );
        if (!service.isLocked) {
          keys.dispose();
          connection.send({'op': 'ok', 'id': id});
          return;
        }
        final keyFileHeld =
            keys.keyFile != null || await service._primaryKeyFileHeld();
        final given = (
          keyFile: m['keyFile'] as String?,
          outerKey: outerKey as String?,
        );
        try {
          await service.unlockWithPassword(keys);
          await service._keepGivenPrimaryKeys(
            keyFile: given.keyFile,
            outerKey: given.outerKey,
          );
          connection.send({'op': 'ok', 'id': id});
        } on KdbxInvalidKeyException {
          service._authFailures++;
          service.log.info('unlock_refused', {
            'reason': 'bad_password',
            'keyFileHeld': keyFileHeld,
          });
          connection.sendError(
            id,
            'denied',
            keyFileHeld
                ? 'the master password is wrong'
                : 'the master password is wrong, or the primary vault has '
                      'a key file, which this device does not hold: give it '
                      'from the emergency sheet',
            {'reason': 'bad_password', 'keyFileHeld': keyFileHeld},
          );
        } on Object catch (e) {
          _unlockFailed(service, connection, id, e);
        }
      case 'unlockStore':
        final keys = _keysOf(m);
        final store = m['store'];
        if (keys == null || store is! String) {
          keys?.dispose();
          connection.sendError(id, 'malformed', 'store and password', {
            'reason': 'store',
          });
          return;
        }
        if (service.isLocked) {
          keys.dispose();
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        try {
          await service.vaults.unlockStore(
            store,
            keys,
            machine: service.machine,
          );
          service.log.info('unlock_store', {'store': store});
          connection.send({'op': 'ok', 'id': id});
        } on KdbxInvalidKeyException {
          keys.dispose();
          service.log.info('unlock_store_refused', {
            'store': store,
            'reason': 'bad_password',
          });
          connection.sendError(id, 'denied', 'the password is wrong', {
            'reason': 'bad_password',
          });
        } on StateError {
          keys.dispose();
          connection.sendError(id, 'not_found', 'no store $store');
        }
      case 'derive.test':
        // The app's test of a derivation source (protocol.md 6.3, 5.2): a
        // credential made now (never taken from or kept in the cache), its
        // kind and expiry answered, never the credential.
        final store = m['store'];
        final uuid = m['uuid'];
        if (store is! String || uuid is! String) {
          connection.sendError(id, 'malformed', 'store and uuid', {
            'reason': 'derive',
          });
          return;
        }
        if (!isApp) {
          connection.sendError(id, 'denied', 'only the manager app', {
            'reason': 'wrong_executable',
          });
          return;
        }
        final resolver = service.vaults.resolver;
        if (service.isLocked || resolver == null) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        final want = uuid.toLowerCase();
        final entry = resolver.stores
            .where((s) => s.name == store)
            .expand((s) => s.entries)
            .where(
              (e) =>
                  e.uuid.toLowerCase() == want ||
                  tomSecretsUuidHex(e.entry.uuid) == want,
            )
            .firstOrNull;
        if (entry == null) {
          connection.sendError(id, 'not_found', 'no such entry', {
            'store': store,
          });
          return;
        }
        try {
          final source = TomSecretsDerivationSource.of(entry.entry);
          if (source == null) {
            throw const TomSecretsDeriveException(
              'the entry is no derivation source',
              config: true,
            );
          }
          final credential = await service._deriver.derive(
            source,
            sessionName: tomSecretsDerivationSessionName(service.host, 'test'),
          );
          service.log.info('derive_test', {'kind': credential.kind.wireName});
          connection.send({
            'op': 'ok',
            'id': id,
            'kind': credential.kind.wireName,
            'expires': credential.expires.toUtc().toIso8601String(),
          });
        } on TomSecretsDeriveException catch (e) {
          connection.sendError(id, 'unavailable', e.message, {
            'reason': 'derive',
            if (e.config) 'config': true,
          });
        }
      case 'vaultKeys':
        final stores = m['stores'];
        if (stores != null &&
            (stores is! List || stores.any((s) => s is! String))) {
          connection.sendError(id, 'malformed', 'stores is a list of names', {
            'reason': 'stores',
          });
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        try {
          final keys = service.vaults.vaultKeys(
            stores: (stores as List?)?.cast<String>(),
          );
          connection.send({
            'op': 'vaultKeySet',
            'id': id,
            'stores': keys,
            'unserved': [
              for (final v in service.vaults.unserved)
                {'store': v.name, 'location': v.locator},
            ],
            // [C] What opens and writes a format-2 file: this
            // device's slot secret and the devices a write carries.
            if (service.vaults.slots.selfSecret case final secret?)
              'slots': {
                'self': TomSecretsSecretSlot.ofBytes(
                  TomProtectedValue.fromBytes(Uint8List.fromList(secret)),
                ),
                'devices': [
                  for (final d in service.vaults.slots.devices) d.toBase64(),
                ],
                // The servers in server mode, each for the vaults it serves
                // (by vault identity).
                if (service.vaults.slots.scoped.isNotEmpty)
                  'scoped': {
                    for (final MapEntry(:key, :value)
                        in service.vaults.slots.scoped.entries)
                      key: [for (final d in value) d.toBase64()],
                  },
              },
          });
          service.log.info('vault_keys', {'stores': keys.length});
        } on StateError catch (e) {
          connection.sendError(id, 'not_found', 'no open store ${e.message}', {
            'store': e.message,
          });
        }
      case 'vaultFile':
        final store = m['store'];
        if (store is! String) {
          connection.sendError(id, 'malformed', 'vaultFile names a store', {
            'reason': 'store',
          });
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        final ({
          String location,
          String revision,
          Uint8List stored,
          bool served,
        })
        file;
        try {
          file = await service.vaults.vaultFile(store);
        } on StateError catch (e) {
          connection.sendError(id, 'not_found', 'no store ${e.message}', {
            'store': e.message,
          });
          return;
        } on KdbxInvalidKeyException {
          connection.sendError(
            id,
            'needs_unlock',
            'the listed keys do not open $store',
            {'store': store},
          );
          return;
        } on TomKeyRequiredException {
          connection.sendError(
            id,
            'needs_unlock',
            'the listed keys do not open $store',
            {'store': store},
          );
          return;
        } on Object catch (e) {
          final failure = tomSecretsFetchFailureOf(e);
          if (failure != null) {
            final kind = TomSecretsStoreState.offlineFor(failure).wireName;
            connection.sendError(id, kind, '$store cannot be read now', {
              'stores': [store],
            });
          } else {
            service.log.error('vault_file_failed', e, {'store': store});
            connection.sendError(id, 'unavailable', '$store cannot be read', {
              'store': store,
            });
          }
          return;
        }
        final bytes = base64.encode(file.stored);
        // An answer frame holds at most 1 MiB (protocol.md 2.3); a larger
        // file goes as chunks (2.7) to an admin that agreed on them, and is
        // refused to one that did not.
        if (!connection.chunked &&
            bytes.length + 1024 > tomSecretsMaxAnswerPayload) {
          connection.sendError(
            id,
            'unsupported',
            'the file of $store is too large for one answer frame',
            {'reason': 'too_large', 'size': file.stored.length},
          );
          return;
        }
        connection.send({
          'op': 'vaultFileData',
          'id': id,
          'store': store,
          'location': file.location,
          'revision': file.revision,
          if (!file.served) 'served': false,
          'bytes': bytes,
        });
        service.log.info('vault_file', {
          'store': store,
          'size': file.stored.length,
          if (!file.served) 'served': false,
        });
      case 'save':
        final store = m['store'];
        final bytes = m['bytes'];
        final base = m['baseRevision'];
        if (store is! String ||
            bytes is! String ||
            (base != null && base is! String)) {
          connection.sendError(
            id,
            'malformed',
            'save carries store and bytes',
            {'reason': 'save'},
          );
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        final Uint8List stored;
        try {
          stored = base64.decode(bytes);
        } on FormatException {
          connection.sendError(id, 'malformed', 'bytes is not base64', {
            'reason': 'bytes',
          });
          return;
        }
        final wireKeys = m['keys'];
        final wireRecipients = m['recipients'];
        final Uint8List? recipients;
        try {
          recipients = wireRecipients is String
              ? base64.decode(wireRecipients)
              : null;
        } on FormatException {
          connection.sendError(id, 'malformed', 'recipients is not base64', {
            'reason': 'recipients',
          });
          return;
        }
        if (wireRecipients != null && wireRecipients is! String) {
          connection.sendError(id, 'malformed', 'recipients is base64', {
            'reason': 'recipients',
          });
          return;
        }
        final newKeys = wireKeys is Map
            ? _newKeysOf(
                wireKeys.cast<String, Object?>(),
                allowComposite: store == service.vaults.primaryName,
              )
            : null;
        if (wireKeys != null && newKeys == null) {
          connection.sendError(
            id,
            'malformed',
            'keys carries the primary\'s password, keyFile? and outerKey?',
            {'reason': 'keys'},
          );
          return;
        }
        try {
          final result = await service.save(
            store,
            stored,
            baseRevision: base as String?,
            newKeys: newKeys,
            recipients: recipients,
          );
          // The revision the file has now, and whether it was merged: an
          // app whose file was written as it sent it keeps that file and
          // reads nothing back (a vault with large attachments).
          connection.send({
            'op': 'ok',
            'id': id,
            'revision': result.revision,
            if (result.merged) 'merged': true,
            if (result.pending) 'pending': true,
          });
        } on TomSecretsSaveException catch (e) {
          service.log.info('save_refused', {
            'store': store,
            'kind': e.kind,
            'reason': e.reason,
          });
          connection.sendError(id, e.kind, e.message, {
            if (e.kind == 'needs_unlock' || e.kind == 'unavailable')
              'store': store,
            if (e.kind == 'offline' || e.kind == 'token_expired')
              'stores': [store],
            'reason': ?e.reason,
          });
        } on Object catch (e) {
          service.log.error('save_failed', e, {'store': store});
          connection.sendError(id, 'internal', 'the save failed', {
            'code': e.runtimeType.toString(),
          });
        }
      case 'reload':
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        // Asked now: a machine still enrolling asks its tsm server now too.
        service._pollEnrollmentNow();
        await service.refresh(force: true);
        List<String> named(TomSecretsStoreState state) => [
          for (final s in service.vaults.status)
            if (s.state == state) s.name,
        ];
        final refused = named(TomSecretsStoreState.tokenExpired);
        final offline = named(TomSecretsStoreState.offline);
        if (refused.isNotEmpty) {
          connection.sendError(
            id,
            'token_expired',
            'a store refused its credentials (a GitHub token, a tsm '
                'server\'s realm key)',
            {'stores': refused},
          );
        } else if (offline.isNotEmpty) {
          connection.sendError(id, 'offline', 'a store could not be reached', {
            'stores': offline,
          });
        } else {
          connection.send({'op': 'ok', 'id': id});
        }
      case 'keys':
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        final now = service.now;
        connection.send({
          'op': 'keyList',
          'id': id,
          'keys': [for (final k in service.keys) k.toJson(now)],
        });
      case 'approvals.list':
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        connection.send({
          'op': 'approvalList',
          'id': id,
          'approvals': [
            // This host's prompts (tsm approvals); a paired host's prompts
            // go to the app's subscription only.
            for (final event in service.approvals?.waitingEvents ?? const [])
              {
                for (final e in event.entries)
                  if (e.key != 'op') e.key: e.value,
                // How a read-only server's request reached its approvers
                // (protocol.md 6.14).
                'route': ?service.waitingRoute('${event['approvalId']}'),
              },
          ],
        });
      case 'compact':
        final repository = m['repository'];
        if (repository is! String ||
            !RegExp(r'^[^/\s]+/[^/\s]+$').hasMatch(repository)) {
          connection.sendError(id, 'malformed', 'repository is owner/name', {
            'reason': 'repository',
          });
          return;
        }
        final retention = m['retentionDays'];
        if (retention != null && (retention is! int || retention < 0)) {
          connection.sendError(
            id,
            'malformed',
            'retentionDays is a whole number of at least 0',
            {'reason': 'retentionDays'},
          );
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        await service._compact(
          id,
          repository,
          connection,
          retentionDays: retention as int?,
        );
      case 'lock':
        // `completely` ends the quick unlock too (protocol.md 6.4).
        await service.lock(
          reason: m['completely'] == true ? 'completely' : 'admin',
        );
        connection.send({'op': 'ok', 'id': id});
      case 'shutdown':
        connection.send({'op': 'ok', 'id': id});
        await connection.close();
        await service.stop();
      case 'status':
        connection.send({
          'op': 'statusReport',
          'id': id,
          ...service.statusReport(),
        });
      case 'realm.add' ||
          'realm.create' ||
          'realm.remove' ||
          'realm.rename' ||
          'realm.default' ||
          'realm.pair' ||
          'realm.leave' ||
          'invite.server' ||
          'invite.redeem' ||
          'invite.admission' ||
          'invite.import':
        await _deviceRealmRequest(id, op, m);
      case 'realm.list':
        connection.send({
          'op': 'realms',
          'id': id,
          'realms': service.realmsReport(),
        });
      case 'subscribe':
        subscribed = true;
        connection.send({'op': 'ok', 'id': id});
        // A prompt that waits gets to an approver who attaches late.
        if (isApprover) {
          for (final event in [
            ...service.waitingPrompts,
            // [D] The further realms' prompts, naming their realm (6.15).
            for (final engine in service._realmEngines.values)
              for (final e in engine.waitingPrompts) engine._ofRealm(e),
          ]) {
            connection.send(event);
          }
        }
        // The reminders due now, to an app that attached after they were
        // first sent.
        for (final key in service.expiring) {
          service._reminded[key.key] = key.step;
          connection.send(key.toEvent());
        }
      case 'history.resolve':
        final store = m['store'];
        final take = m['take'];
        if (store is! String || (take != 'remote' && take != 'merge')) {
          connection.sendError(
            id,
            'malformed',
            'history.resolve names a store and take: remote or merge',
            {'reason': 'history'},
          );
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        // The app as it is; `tsm` (a server without the app) behind the
        // master password, as `settings.set` (protocol.md 6.3).
        if (!isApp && !await _passwordProven(id, 'history.resolve', m)) {
          return;
        }
        try {
          final result = await service.resolveRewritten(
            store,
            takeRemote: take == 'remote',
          );
          connection.send({
            'op': 'ok',
            'id': id,
            'revision': result.revision,
            'conflicts': result.conflicts,
          });
        } on TomSecretsSaveException catch (e) {
          connection.sendError(id, e.kind, e.message, {
            if (e.kind == 'offline' || e.kind == 'token_expired')
              'stores': [store],
            'reason': ?e.reason,
          });
        }
      case 'vault.move':
        final store = m['store'];
        final location = m['location'];
        final bytes = m['bytes'];
        final base = m['baseRevision'];
        final wireKeys = m['keys'];
        if (store is! String ||
            location is! String ||
            bytes is! String ||
            (base != null && base is! String) ||
            wireKeys is! Map) {
          connection.sendError(
            id,
            'malformed',
            'vault.move carries store, location, bytes and keys',
            {'reason': 'move'},
          );
          return;
        }
        if (!isApp) {
          connection.sendError(id, 'denied', 'only the manager app', {
            'reason': 'wrong_executable',
          });
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        final newKeys = _newKeysOf(
          wireKeys.cast<String, Object?>(),
          allowComposite: store == service.vaults.primaryName,
        );
        final Uint8List stored;
        try {
          stored = base64.decode(bytes);
        } on FormatException {
          newKeys?.dispose();
          connection.sendError(id, 'malformed', 'bytes is not base64', {
            'reason': 'bytes',
          });
          return;
        }
        if (newKeys == null) {
          connection.sendError(id, 'malformed', 'keys cannot be read', {
            'reason': 'keys',
          });
          return;
        }
        try {
          final revision = await service.moveVault(
            store,
            location,
            stored,
            baseRevision: base as String?,
            newKeys: newKeys,
          );
          connection.send({
            'op': 'ok',
            'id': id,
            'location': location,
            'revision': revision,
          });
        } on TomSecretsSaveException catch (e) {
          service.log.info('move_refused', {
            'store': store,
            'kind': e.kind,
            'reason': e.reason,
          });
          connection.sendError(id, e.kind, e.message, {
            if (e.kind == 'offline' || e.kind == 'token_expired')
              'stores': [store],
            'reason': ?e.reason,
          });
        }
      case 'vault.relocate':
        final store = m['store'];
        final location = m['location'];
        final keep = m['keepSource'];
        final token = m['githubToken'];
        final serverIdentity = m['serverIdentity'];
        final wireRecipients = m['recipients'];
        final shared = _sharedServerOf(m);
        Uint8List? recipients;
        try {
          recipients = wireRecipients is String
              ? base64.decode(wireRecipients)
              : null;
        } on FormatException {
          recipients = null;
        }
        if (store is! String ||
            location is! String ||
            (keep != null && keep is! bool) ||
            (token != null && (token is! String || token.isEmpty)) ||
            (serverIdentity != null && serverIdentity is! String) ||
            (wireRecipients != null && recipients == null) ||
            shared == false) {
          connection.sendError(
            id,
            'malformed',
            'vault.relocate carries store, location and perhaps keepSource, '
                'githubToken, serverIdentity, recipients, sharedKey',
            {'reason': 'relocate'},
          );
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        // The app, or tsm with the master password (as settings.set).
        if (!isApp && !await _passwordProven(id, 'vault.relocate', m)) return;
        try {
          final moved = await service.relocateVault(
            store,
            location,
            keepSource: keep != false,
            githubToken: token as String?,
            serverIdentity: serverIdentity as String?,
            recipients: recipients,
            sharedServer: shared as TomSecretsSharedVaultServer?,
          );
          connection.send({
            'op': 'ok',
            'id': id,
            'store': store,
            'location': location,
            'revision': moved.revision,
            'previous': ?moved.previous,
            'keptSource': keep != false,
          });
        } on TomSecretsSaveException catch (e) {
          service.log.info('relocate_refused', {
            'store': store,
            'kind': e.kind,
            'reason': e.reason,
          });
          connection.sendError(id, e.kind, e.message, {
            if (e.kind == 'offline' || e.kind == 'token_expired')
              'stores': [store],
            'reason': ?e.reason,
          });
        }
      case 'serverRealm.list' ||
          'serverRealm.adopted' ||
          'serverRealm.keys' ||
          'serverRealm.create' ||
          'serverRealm.adopt' ||
          'serverRealm.useServer' ||
          'serverRealm.serverOnly' ||
          'serverRealm.migrate':
        await _realmRequest(id, op, m);
      case 'splitView.resolve':
        final store = m['store'];
        final keep = m['keep'];
        if (store is! String || (keep != null && keep is! String)) {
          connection.sendError(
            id,
            'malformed',
            'splitView.resolve names a store and the blob it keeps',
            {'reason': store is! String ? 'store' : 'keep'},
          );
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        if (!isApp && !await _passwordProven(id, 'splitView.resolve', m)) {
          return;
        }
        try {
          final result = await service.resolveSplitView(store, keep as String?);
          connection.send({
            'op': 'ok',
            'id': id,
            'store': store,
            'revision': result.revision,
          });
        } on TomSecretsSaveException catch (e) {
          connection.sendError(id, e.kind, e.message, {'reason': ?e.reason});
        }
      // [D] A tsm: vault's mirror on GitHub (protocol.md 6.17).
      case 'vault.mirror':
        final store = m['store'];
        final mirror = m['mirror'];
        if (store is! String || (mirror != null && mirror is! String)) {
          connection.sendError(
            id,
            'malformed',
            'vault.mirror names a store and a github: mirror or null',
            {'reason': store is! String ? 'store' : 'mirror'},
          );
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        if (!isApp && !await _passwordProven(id, 'vault.mirror', m)) return;
        try {
          final state = await service.setVaultMirror(store, mirror as String?);
          connection.send({
            'op': 'vaultMirror',
            'id': id,
            'store': store,
            'mirror': ?state,
          });
        } on TomSecretsSaveException catch (e) {
          connection.sendError(id, e.kind, e.message, {'reason': ?e.reason});
        }
      case 'vault.restoreFromMirror':
        final store = m['store'];
        if (store is! String) {
          connection.sendError(
            id,
            'malformed',
            'vault.restoreFromMirror names a store',
            {'reason': 'store'},
          );
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        if (!isApp &&
            !await _passwordProven(id, 'vault.restoreFromMirror', m)) {
          return;
        }
        try {
          final location = m['location'];
          final serverIdentity = m['serverIdentity'];
          if ((location != null && location is! String) ||
              (serverIdentity != null && serverIdentity is! String) ||
              (location == null) != (serverIdentity == null)) {
            connection.sendError(
              id,
              'malformed',
              'vault.restoreFromMirror onto another server names both its '
                  'location and its serverIdentity',
              {'reason': 'location'},
            );
            return;
          }
          final restored = await service.restoreVaultFromMirror(
            store,
            location: location as String?,
            serverIdentity: serverIdentity as String?,
          );
          connection.send({'op': 'vaultRestored', 'id': id, ...restored});
        } on TomSecretsSaveException catch (e) {
          connection.sendError(id, e.kind, e.message, {'reason': ?e.reason});
        } on TomUnreachableException catch (e) {
          connection.sendError(id, 'offline', e.message, {'reason': 'offline'});
        }
      case 'vault.dropCopy':
        final location = m['location'];
        if (location is! String) {
          connection.sendError(
            id,
            'malformed',
            'vault.dropCopy names a location',
            {'reason': 'location'},
          );
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        if (!isApp && !await _passwordProven(id, 'vault.dropCopy', m)) return;
        try {
          await service.dropVaultCopy(location);
          connection.send({'op': 'ok', 'id': id, 'location': location});
        } on TomSecretsSaveException catch (e) {
          connection.sendError(id, e.kind, e.message, {'reason': ?e.reason});
        }
      case 'vault.remove':
        final store = m['store'];
        bool flag(String key) => m[key] == true;
        if (store is! String ||
            [
              'keepKeys',
              'deleteFile',
              'cutHistory',
            ].any((k) => m[k] != null && m[k] is! bool)) {
          connection.sendError(
            id,
            'malformed',
            'vault.remove carries store and the flags keepKeys, deleteFile, '
                'cutHistory',
            {'reason': 'remove'},
          );
          return;
        }
        if (!isApp) {
          connection.sendError(id, 'denied', 'only the manager app', {
            'reason': 'wrong_executable',
          });
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        try {
          final removed = await service.removeVault(
            store,
            keepKeys: flag('keepKeys'),
            deleteFile: flag('deleteFile'),
            cutHistory: flag('cutHistory'),
          );
          connection.send({
            'op': 'vaultRemoved',
            'id': id,
            'store': store,
            'location': removed.location,
            'historyCut': removed.historyCut,
            'historyError': ?removed.historyError,
          });
        } on TomSecretsSaveException catch (e) {
          service.log.info('remove_refused', {
            'store': store,
            'kind': e.kind,
            'reason': e.reason,
          });
          connection.sendError(id, e.kind, e.message, {
            if (e.kind == 'offline' || e.kind == 'token_expired')
              'stores': [store],
            'reason': ?e.reason,
          });
        }
      case 'vault.add':
        final store = m['store'];
        final location = m['location'];
        final wireKeys = m['keys'];
        final token = m['githubToken'];
        final shared = _sharedServerOf(m);
        if (shared == false ||
            store is! String ||
            location is! String ||
            (wireKeys != null && wireKeys is! Map) ||
            (token != null && (token is! String || token.isEmpty))) {
          connection.sendError(
            id,
            'malformed',
            'vault.add carries store, location and perhaps keys',
            {'reason': 'add'},
          );
          return;
        }
        if (!isApp) {
          connection.sendError(id, 'denied', 'only the manager app', {
            'reason': 'wrong_executable',
          });
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        TomSecretsHeldKeys? keys;
        if (wireKeys != null) {
          keys = _newKeysOf(
            (wireKeys as Map).cast<String, Object?>(),
            // A shared vault opens by its key file alone.
            keyFileOnly: shared != null,
          );
          if (keys == null) {
            connection.sendError(id, 'malformed', 'keys cannot be read', {
              'reason': 'keys',
            });
            return;
          }
        }
        try {
          final revision = await service.addVault(
            store,
            location,
            keys: keys,
            githubToken: token as String?,
            sharedServer: shared as TomSecretsSharedVaultServer?,
          );
          connection.send({
            'op': 'ok',
            'id': id,
            'store': store,
            'location': location,
            'revision': revision,
          });
        } on TomSecretsSaveException catch (e) {
          service.log.info('add_refused', {
            'store': store,
            'kind': e.kind,
            'reason': e.reason,
          });
          connection.sendError(id, e.kind, e.message, {
            if (e.kind == 'offline' || e.kind == 'token_expired')
              'stores': [store],
            'reason': ?e.reason,
          });
        }
      case 'vault.candidates':
        if (!isApp) {
          connection.sendError(id, 'denied', 'only the manager app', {
            'reason': 'wrong_executable',
          });
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        final candidates = await service.vaultCandidates();
        connection.send({
          'op': 'vaultCandidates',
          'id': id,
          'vaults': candidates.vaults,
          'unreachable': candidates.unreachable,
        });
      case 'vault.create':
        final store = m['store'];
        final location = m['location'];
        final bytes = m['bytes'];
        final wireKeys = m['keys'];
        final token = m['githubToken'];
        final due = m['keysDue'];
        final keysDue = due is String ? DateTime.tryParse(due) : null;
        final wireRecipients = m['recipients'];
        final serverIdentity = m['serverIdentity'];
        final shared = _sharedServerOf(m);
        if (shared == false ||
            store is! String ||
            location is! String ||
            bytes is! String ||
            wireKeys is! Map ||
            (token != null && (token is! String || token.isEmpty)) ||
            (due != null && keysDue == null) ||
            (wireRecipients != null && wireRecipients is! String) ||
            (serverIdentity != null && serverIdentity is! String)) {
          connection.sendError(
            id,
            'malformed',
            'vault.create carries store, location, bytes and keys',
            {'reason': 'create'},
          );
          return;
        }
        if (!isApp) {
          connection.sendError(id, 'denied', 'only the manager app', {
            'reason': 'wrong_executable',
          });
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        final newKeys = _newKeysOf(
          wireKeys.cast<String, Object?>(),
          keyFileOnly: wireRecipients != null,
        );
        if (newKeys == null) {
          connection.sendError(id, 'malformed', 'keys cannot be read', {
            'reason': 'keys',
          });
          return;
        }
        final Uint8List stored;
        final Uint8List? recipients;
        try {
          stored = base64.decode(bytes);
          recipients = wireRecipients == null
              ? null
              : base64.decode(wireRecipients as String);
        } on FormatException {
          newKeys.dispose();
          connection.sendError(id, 'malformed', 'bytes is not base64', {
            'reason': 'bytes',
          });
          return;
        }
        try {
          final revision = await service.createVault(
            store,
            location,
            stored,
            keys: newKeys,
            githubToken: token as String?,
            keysDue: keysDue,
            recipients: recipients,
            serverIdentity: serverIdentity as String?,
            sharedServer: shared as TomSecretsSharedVaultServer?,
          );
          connection.send({
            'op': 'ok',
            'id': id,
            'store': store,
            'location': location,
            'revision': revision,
          });
        } on TomSecretsSaveException catch (e) {
          service.log.info('create_refused', {
            'store': store,
            'kind': e.kind,
            'reason': e.reason,
          });
          connection.sendError(id, e.kind, e.message, {
            if (e.kind == 'offline' || e.kind == 'token_expired')
              'stores': [store],
            'reason': ?e.reason,
          });
        } on Object catch (e) {
          service.log.error('create_failed', e, {'store': store});
          connection.sendError(id, 'internal', 'the vault was not created', {
            'code': e.runtimeType.toString(),
          });
        }
      case 'vault.recipients':
        final store = m['store'];
        final location = m['location'];
        final token = m['githubToken'];
        final identity = m['serverIdentity'];
        Uint8List? identityKey;
        try {
          identityKey = identity is String ? base64.decode(identity) : null;
        } on FormatException {
          identityKey = null;
        }
        if ((store == null) == (location == null) ||
            (store != null && store is! String) ||
            (location != null && location is! String) ||
            (token != null && (token is! String || token.isEmpty)) ||
            (identity != null && identityKey == null)) {
          connection.sendError(
            id,
            'malformed',
            'vault.recipients names a store or a location',
            {'reason': 'recipients'},
          );
          return;
        }
        if (!isApp) {
          connection.sendError(id, 'denied', 'only the manager app', {
            'reason': 'wrong_executable',
          });
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        try {
          final read = await service.recipients(
            store: store as String?,
            location: location as String?,
            githubToken: token as String?,
            serverIdentity: identityKey,
          );
          if (read == null) {
            connection.sendError(
              id,
              'not_found',
              'the vault has no recipients file',
              {'reason': 'no_recipients'},
            );
            return;
          }
          connection.send({
            'op': 'recipientsData',
            'id': id,
            'store': ?store,
            'location': read.location,
            'revision': read.revision,
            'bytes': base64.encode(read.bytes),
          });
        } on TomSecretsSaveException catch (e) {
          connection.sendError(id, e.kind, e.message, {'reason': ?e.reason});
        } on TomSecretsLocatorException {
          connection.sendError(id, 'malformed', '$location is no locator', {
            'reason': 'location',
          });
        } on Object catch (e) {
          final failure = tomSecretsFetchFailureOf(e);
          if (failure != null) {
            connection.sendError(
              id,
              TomSecretsStoreState.offlineFor(failure).wireName,
              'the recipients file cannot be read now',
            );
          } else {
            service.log.error('recipients_failed', e);
            connection.sendError(
              id,
              'unavailable',
              'the recipients file cannot be read',
            );
          }
        }
      case 'vault.recipients.set':
        final store = m['store'];
        final bytes = m['bytes'];
        final base = m['baseRevision'];
        if (store is! String ||
            bytes is! String ||
            (base != null && base is! String)) {
          connection.sendError(
            id,
            'malformed',
            'vault.recipients.set carries store and bytes',
            {'reason': 'recipients'},
          );
          return;
        }
        if (!isApp) {
          connection.sendError(id, 'denied', 'only the manager app', {
            'reason': 'wrong_executable',
          });
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        final Uint8List file;
        try {
          file = base64.decode(bytes);
        } on FormatException {
          connection.sendError(id, 'malformed', 'bytes is not base64', {
            'reason': 'bytes',
          });
          return;
        }
        try {
          final revision = await service.setRecipients(
            store,
            file,
            baseRevision: base as String?,
          );
          connection.send({'op': 'ok', 'id': id, 'revision': revision});
        } on TomSecretsSaveException catch (e) {
          connection.sendError(id, e.kind, e.message, {'reason': ?e.reason});
        } on Object catch (e) {
          service.log.error('recipients_write_failed', e, {'store': store});
          connection.sendError(
            id,
            'internal',
            'the recipients file was not written',
            {'code': e.runtimeType.toString()},
          );
        }
      case 'inbox.list' || 'inbox.read' || 'inbox.put' || 'inbox.delete':
        if (!isApp) {
          connection.sendError(id, 'denied', 'only the manager app', {
            'reason': 'wrong_executable',
          });
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        await _inbox(id, op, m);
      case 'relay.revision' ||
          'relay.list' ||
          'relay.read' ||
          'relay.create' ||
          'relay.deleteFolder' ||
          'relay.deleteFile':
        if (!isApp) {
          connection.sendError(id, 'denied', 'only the manager app', {
            'reason': 'wrong_executable',
          });
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        await _relay(id, op, m);
      case 'keychain.take':
        if (!isApp) {
          connection.sendError(id, 'denied', 'only the manager app', {
            'reason': 'wrong_executable',
          });
          return;
        }
        await _keychainTake(id, m);
      case 'relay.token.set' || 'relay.token.list' || 'relay.put':
        if (!isApp) {
          connection.sendError(id, 'denied', 'only the manager app', {
            'reason': 'wrong_executable',
          });
          return;
        }
        await _relayTokens(id, op, m);
      // [C] Device changes: prepared here, approved by another
      // trusted device over the approval link, or by the master password.
      case 'device.change' ||
          'device.change.cancel' ||
          'device.changes' ||
          'devicechange.approve':
        if (!isApp) {
          connection.sendError(id, 'denied', 'only the manager app', {
            'reason': 'wrong_executable',
          });
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        await _deviceChange(id, op, m);
      case 'pair.identity' || 'pair.record' || 'pair.list':
        // The device records hold no secret, and tsm reads them for the
        // other devices' service keys (protocol.md 6.1); everything that
        // changes a pairing is the app's.
        if (op != 'pair.list' && !isApp) {
          connection.sendError(id, 'denied', 'only the manager app', {
            'reason': 'wrong_executable',
          });
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        await _pairing(id, op, m);
      case 'keys.rotate':
        final approver = m['approver'] ?? true;
        final link = m['link'] ?? true;
        final identity = m['identity'] ?? false;
        if (approver is! bool ||
            link is! bool ||
            identity is! bool ||
            (!approver && !link && !identity)) {
          connection.sendError(
            id,
            'malformed',
            'keys.rotate takes approver, link and identity, at least one true',
            {'reason': 'keys'},
          );
          return;
        }
        if (!isApp) {
          connection.sendError(id, 'denied', 'only the manager app', {
            'reason': 'wrong_executable',
          });
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        if (identity && service.config.identityKey != null) {
          // A system install's key is where only an administrator writes.
          connection.sendError(
            id,
            'unsupported',
            'a system-installed service\'s identity key is replaced by an '
                'administrator',
            {'reason': 'system_install'},
          );
          return;
        }
        final rotated = approver || link
            ? await service.rotateKeyPairs(approver: approver, link: link)
            : null;
        // The service's own identity key: the old one signs the new one,
        // and this admin follows that statement at its next connection.
        final newIdentity = identity ? await service.rotateIdentityKey() : null;
        connection.send({
          'op': 'keysRotated',
          'id': id,
          'approverKeyId': ?rotated?.approverKeyId,
          'resigned': rotated?.resigned ?? 0,
          'delivered': rotated?.delivered ?? const <String>[],
          'pending': rotated?.pending ?? const <String>[],
          'identity': ?(newIdentity == null
              ? null
              : {
                  'key': base64.encode(newIdentity),
                  'fingerprint': tomSecretsIdentityFingerprint(newIdentity),
                  'words': tomSecretsIdentityWords(newIdentity),
                }),
        });
      case 'token.set':
        final repository = m['repository'];
        final token = m['token'];
        if (repository is! String ||
            !RegExp(r'^[^/\s]+/[^/\s]+$').hasMatch(repository) ||
            token is! String ||
            token.trim().isEmpty) {
          connection.sendError(
            id,
            'malformed',
            'token.set names a repository owner/name and a token',
            {'reason': 'token'},
          );
          return;
        }
        if (!isApp) {
          connection.sendError(id, 'denied', 'only the manager app', {
            'reason': 'wrong_executable',
          });
          return;
        }
        // Locked, only the primary's own repository: an unlock that waits
        // on a refused token gets a new one before it can open anything.
        if (service.isLocked && !service.isPrimaryRepository(repository)) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        try {
          final set = service.isLocked
              ? await service.setPrimaryTokenWhileLocked(
                  repository,
                  token.trim(),
                )
              : await service.setGitHubToken(
                  repository,
                  token.trim(),
                  // A control repository that holds no vault yet
                  // (protocol.md 6.14).
                  control: m['control'] == true,
                );
          connection.send({
            'op': 'tokenSet',
            'id': id,
            'repository': repository,
            'where': set.where,
            if (set.expiresAt != null)
              'expiresAt': set.expiresAt!.toUtc().toIso8601String(),
          });
        } on TomSecretsTokenCheckException catch (e) {
          service.log.info('token_refused', {
            'repository': repository,
            'reason': e.reason,
          });
          if (e.problem == TomSecretsTokenProblem.unreachable) {
            connection.sendError(id, 'offline', e.message, {
              'repository': repository,
            });
          } else {
            connection.sendError(id, 'denied', e.message, {'reason': e.reason});
          }
        } on StateError {
          connection.sendError(id, 'not_found', 'no vault in $repository', {
            'repository': repository,
          });
        } on UnsupportedError catch (e) {
          connection.sendError(id, 'unsupported', '${e.message}', {
            'reason': 'no_keychain',
          });
        }
      case 'settings.get':
        if (service.isLocked || service.deviceContainer == null) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        connection.send({
          'op': 'deviceSettings',
          'id': id,
          ...service.settingsReport(),
        });
      case 'settings.set':
        if (service.isLocked || service.deviceContainer == null) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        // The app as it is; `tsm` (any admin but the app) behind the master
        // password.
        if (!isApp && !await _passwordProven(id, 'settings.set', m)) return;
        try {
          final change = await service.changeSettings(
            m['device'],
            by: isApp ? 'app' : 'tsm',
          );
          connection.send({
            'op': 'ok',
            'id': id,
            'nextUnlock': change.nextUnlock,
          });
        } on TomSecretsSettingsRefused catch (e) {
          connection.sendError(id, e.kind, e.message, {'reason': e.reason});
        }
      // Remote admin (protocol.md 6.9): the pairing window, the devices
      // paired, a revocation. Locked or not: a server is set up from tsm.
      case 'remote.pair':
        if (service.remoteAdminServer == null) {
          connection.sendError(
            id,
            'unavailable',
            'remote admin is off: set remoteAdmin first (tsm remote enable)',
            {'reason': 'remote_admin_off'},
          );
          return;
        }
        connection.send({
          'op': 'remotePairing',
          'id': id,
          ...service.openRemotePairing(),
        });
      case 'remote.list':
        connection.send({
          'op': 'remoteDevices',
          'id': id,
          ...service.remoteAdminReport(),
          'paired': service.remoteDevices,
        });
      case 'remote.revoke':
        final device = m['device'];
        if (device is! String || device.isEmpty) {
          connection.sendError(id, 'malformed', 'device', {'reason': 'device'});
          return;
        }
        // Answered first: a device revoking itself loses this session.
        final paired = service.remoteDevices.any((d) => d['device'] == device);
        if (!paired) {
          connection.sendError(id, 'not_found', 'no such device', {
            'reason': 'device',
          });
          return;
        }
        connection.send({'op': 'ok', 'id': id});
        await service.revokeRemoteDevice(device);
      // A paired host's settings over its approval link (protocol.md 6.3,
      // 9.7): the app only, as the approver the host trusts.
      case 'link.settings.get' || 'link.settings.set':
        if (!isApp) {
          connection.sendError(id, 'denied', 'only the manager app', {
            'reason': 'wrong_executable',
          });
          return;
        }
        final host = m['host'];
        if (host is! String) {
          connection.sendError(id, 'malformed', 'host', {'reason': 'host'});
          return;
        }
        final links = service.approverLinks;
        if (service.isLocked || links == null) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        try {
          if (op == 'link.settings.get') {
            connection.send({
              'op': 'deviceSettings',
              'id': id,
              'host': host,
              ...await links.hostSettings(host),
            });
          } else {
            final device = m['device'];
            if (device is! Map) {
              connection.sendError(id, 'malformed', 'device is an object', {
                'reason': 'settings',
              });
              return;
            }
            final later = await links.setHostSettings(
              host,
              device.cast<String, Object?>(),
            );
            service.log.info('link_settings', {'host': host});
            connection.send({'op': 'ok', 'id': id, 'nextUnlock': later});
          }
        } on TomSecretsLinkDeliveryException catch (e) {
          // The host's own refusal keeps its kind and reason; a host not
          // reached is unavailable.
          final kind = e.kind;
          connection.sendError(
            id,
            kind ?? 'unavailable',
            e.hostMessage ?? e.message,
            {'host': host, 'reason': e.reason ?? kind ?? 'link'},
          );
        }
      case 'github.app':
        connection.send({
          'op': 'githubApp',
          'id': id,
          ...service.githubApp.describe(service.githubAppClientId),
        });
      case 'github.app.configure':
        final clientId = m['clientId'];
        if (clientId is! String ||
            (clientId.isNotEmpty &&
                !RegExp(r'^[A-Za-z0-9._-]{4,64}$').hasMatch(clientId))) {
          connection.sendError(id, 'malformed', 'a client id', {
            'reason': 'clientId',
          });
          return;
        }
        if (!isApp) {
          connection.sendError(id, 'denied', 'only the manager app', {
            'reason': 'wrong_executable',
          });
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        await service.setGitHubAppClientId(clientId);
        connection.send({'op': 'ok', 'id': id});
      case 'github.signIn':
        final clientId = m['clientId'];
        if (clientId != null && clientId is! String) {
          connection.sendError(id, 'malformed', 'a client id', {
            'reason': 'clientId',
          });
          return;
        }
        try {
          final code = await service.startGitHubSignIn(clientId as String?);
          connection.send({
            'op': 'deviceCode',
            'id': id,
            'userCode': code.userCode,
            'verificationUri': code.verificationUri,
            'expiresIn': code.expiresIn.inSeconds,
            'interval': code.interval.inSeconds,
          });
        } on TomSecretsGitHubAppException catch (e) {
          switch (e.kind) {
            case 'not_configured':
              connection.sendError(id, 'not_found', e.message, {
                'reason': 'no_github_app',
              });
            case 'no_keychain':
              connection.sendError(id, 'unsupported', e.message, {
                'reason': 'no_keychain',
              });
            default:
              connection.sendError(id, 'denied', e.message, {'reason': e.kind});
          }
        } on Object catch (e) {
          service.log.error('github_sign_in_failed', e);
          connection.sendError(id, 'offline', 'GitHub could not be reached');
        }
      case 'github.signOut':
        await service.signOutOfGitHub();
        connection.send({'op': 'ok', 'id': id});
      // **[D]** Repositories through the App sign-in (protocol.md 6.14): the
      // accounts the App is installed on, and a control repository created
      // with the user token, which never leaves the service.
      case 'github.repository.targets' || 'github.repository.create':
        await _githubRepositoryRequest(id, op, m);
      // A device paired before server mode moved into it (protocol.md
      // 6.11): made a server by an approver, then switched on the server.
      // A device's security profile (protocol.md 6.12): a development
      // profile only with the master password typed again; tsm only where
      // command-line approvals are on.
      case 'device.profile':
        final device = m['device'];
        final profile = TomSecretsSecurityProfile.of(m['profile'] as String?);
        if (device is! String || profile == null) {
          connection.sendError(
            id,
            'malformed',
            'device.profile names a device and a profile (production, '
                'dev-server, dev-workstation)',
            {'reason': 'profile'},
          );
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        if (!isApp && !service.trust.cliApprovals) {
          connection.sendError(
            id,
            'denied',
            'command-line approvals are off on this device',
            {'reason': 'cli_approvals_off'},
          );
          return;
        }
        if (profile.isDevelopment &&
            !await _passwordProven(id, 'device.profile', m, typed: true)) {
          return;
        }
        try {
          await service.setSecurityProfile(
            device,
            profile,
            by: isApp ? 'app' : 'tsm',
          );
          connection.send({'op': 'ok', 'id': id, 'profile': profile.id});
        } on TomSecretsSaveException catch (e) {
          connection.sendError(id, e.kind, e.message, {'reason': ?e.reason});
        } on TomSecretsHostKeysException catch (e) {
          connection.sendError(id, 'denied', e.message, {
            'reason': 'host_keys',
            'hostKeys': e.reason,
          });
        }
      case 'device.compromised':
        // "This device was compromised" (protocol.md 6.13): the master
        // password typed again, always; the revocation approved by another
        // trusted device where one is recorded.
        final device = m['device'];
        final rotate = m['rotate'] ?? true;
        final mark = m['mark'] ?? true;
        if (device is! String || rotate is! bool || mark is! bool) {
          connection.sendError(
            id,
            'malformed',
            'device.compromised names a device (rotate, mark: booleans)',
            {'reason': 'device_change'},
          );
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        if (!isApp && !service.trust.cliApprovals) {
          connection.sendError(
            id,
            'denied',
            'command-line approvals are off on this device',
            {'reason': 'cli_approvals_off'},
          );
          return;
        }
        if (!await _passwordProven(id, 'device.compromised', m, typed: true)) {
          return;
        }
        try {
          final report = await service.declareCompromised(
            device,
            passwordProven: true,
            rotate: rotate,
            mark: mark,
          );
          connection.send({
            'op': 'deviceCompromised',
            'id': id,
            'report': report.toJson(),
            'markdown': report.toMarkdown(),
          });
        } on ArgumentError catch (e) {
          if (e.message == 'no paired device') {
            connection.sendError(id, 'not_found', 'no paired device $device');
            return;
          }
          connection.sendError(id, 'malformed', '${e.message}', {
            'reason': 'device_change',
          });
        } on TomSecretsSaveException catch (e) {
          connection.sendError(id, e.kind, e.message, {'reason': ?e.reason});
        }
      // The admin-breach warning acknowledged for a server (protocol.md
      // 6.11): written into its device record and audited.
      case 'host.adminRisk':
        final host = m['host'];
        final ack = m['adminRisk'];
        if (host is! String || ack is! Map) {
          connection.sendError(
            id,
            'malformed',
            'host.adminRisk names a host and its adminRisk',
            {'reason': 'adminRisk'},
          );
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        try {
          final changed = await service.recordAdminRisk(
            host,
            ack.cast<String, Object?>(),
          );
          connection.send({'op': 'ok', 'id': id, 'changed': changed});
        } on ArgumentError catch (e) {
          connection.sendError(id, 'malformed', '${e.message}', {
            'reason': 'adminRisk',
          });
        } on StateError catch (e) {
          connection.sendError(id, 'denied', e.message, {
            'reason': 'server_mode',
          });
        }
      case 'host.serverMode':
        final host = m['host'];
        final names = m['vaults'];
        final control = m['control'];
        final layout = m['layout'];
        if (host is! String ||
            names is! List ||
            names.any((n) => n is! String) ||
            (control != null && control is! String) ||
            (layout != null && TomSecretsServerLayout.of('$layout') == null)) {
          connection.sendError(
            id,
            'malformed',
            'host.serverMode names a host and its vaults',
            {'reason': 'host'},
          );
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        if (!isApp && !await _passwordProven(id, 'host.serverMode', m)) {
          return;
        }
        try {
          final String? checked;
          try {
            checked = control == null
                ? null
                : tomSecretsCheckControlLocation(control as String);
          } on TomSecretsLocatorException catch (e) {
            connection.sendError(id, 'malformed', e.message, {
              'reason': 'control',
            });
            return;
          }
          final made = await service.makeServer(
            host,
            [for (final n in names) n as String],
            control: checked,
            layout: TomSecretsServerLayout.of(layout as String?),
            readOnly: m['readOnly'] != false,
          );
          connection.send({
            'op': 'ok',
            'id': id,
            'hostKeys': made.locator,
            'version': made.version,
          });
        } on TomSecretsSaveException catch (e) {
          connection.sendError(id, e.kind, e.message, {'reason': ?e.reason});
        } on TomSecretsHostKeysException catch (e) {
          connection.sendError(id, 'denied', e.message, {
            'reason': 'host_keys',
            'hostKeys': e.reason,
          });
        }
      // A server's own GitHub token, checked and written (protocol.md 6.14).
      case 'host.token.set':
        final host = m['host'];
        final repositories = m['repositories'];
        if (host is! String ||
            (m['allowWrite'] != null && m['allowWrite'] is! bool) ||
            (m['check'] != null && m['check'] is! bool) ||
            (m['readOnly'] != null && m['readOnly'] is! bool) ||
            (repositories != null &&
                (repositories is! List ||
                    repositories.any((r) => r is! String)))) {
          connection.sendError(id, 'malformed', 'names a host and a token', {
            'reason': 'host',
          });
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        final key = _bundleKey;
        if (key == null) {
          connection.sendError(id, 'denied', 'the token is sealed', {
            'reason': 'not_sealed',
          });
          return;
        }
        final sealed = await _sealedField(id, key, op, 'token', m);
        if (sealed == null) return;
        final token = utf8.decode(sealed).trim();
        sealed.fillRange(0, sealed.length, 0);
        final check = m['check'] == true;
        // A check alone answers what it found; the write is the app's or
        // tsm's with the master password.
        if (!check && !isApp && !await _passwordProven(id, op, m)) return;
        try {
          final answer = await service.setServerToken(
            host,
            token,
            allowWrite: m['allowWrite'] == true,
            check: check,
            repositories: repositories == null
                ? null
                : [for (final r in repositories as List) '$r'],
            readOnly: m['readOnly'] as bool?,
          );
          connection.send({'op': 'ok', 'id': id, ...answer});
        } on TomSecretsServerTokenException catch (e) {
          connection.sendError(id, 'malformed', e.message, {
            'reason': 'token',
            'problem': e.problem,
            if (e.repositories.isNotEmpty) 'repositories': e.repositories,
          });
        } on TomSecretsTokenCheckException catch (e) {
          if (e.problem == TomSecretsTokenProblem.unreachable) {
            connection.sendError(id, 'offline', e.message);
          } else {
            connection.sendError(id, 'denied', e.message, {'reason': e.reason});
          }
        } on TomSecretsSaveException catch (e) {
          connection.sendError(id, e.kind, e.message, {'reason': ?e.reason});
        } on TomSecretsHostKeysException catch (e) {
          connection.sendError(id, 'denied', e.message, {
            'reason': 'host_keys',
            'hostKeys': e.reason,
          });
        }
      // A server's control files moved (protocol.md 6.14).
      case 'host.control.move':
        final host = m['host'];
        final control = m['control'];
        final layout = TomSecretsServerLayout.of(m['layout'] as String?);
        if (host is! String) {
          connection.sendError(id, 'malformed', 'names a host', {
            'reason': 'host',
          });
          return;
        }
        if (control is! String) {
          connection.sendError(id, 'malformed', 'names a control location', {
            'reason': 'control',
          });
          return;
        }
        if (layout == null || layout == TomSecretsServerLayout.besidePrimary) {
          connection.sendError(
            id,
            'malformed',
            'layout is per_server, per_type, separate_control or all_servers',
            {'reason': 'layout'},
          );
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        if (!isApp && !await _passwordProven(id, 'host.control.move', m)) {
          return;
        }
        try {
          final version = await service.moveControl(host, control, layout);
          connection.send({'op': 'ok', 'id': id, 'version': version});
        } on TomSecretsSaveException catch (e) {
          connection.sendError(id, e.kind, e.message, {'reason': ?e.reason});
        } on TomSecretsHostKeysException catch (e) {
          connection.sendError(id, 'denied', e.message, {
            'reason': 'host_keys',
            'hostKeys': e.reason,
          });
        }
      case 'server.switch':
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        if (!isApp && !await _passwordProven(id, 'server.switch', m)) return;
        try {
          final locator = await service.switchToServerMode();
          connection.send({'op': 'ok', 'id': id, 'hostKeys': locator});
        } on TomSecretsServerModeException catch (e) {
          connection.sendError(id, 'denied', e.message, {
            'reason': 'server_mode',
            'serverMode': e.reason,
            'fix': ?e.fix,
          });
          return;
        }
        // Started again, it reads the bootstrap in server mode.
        await connection.close();
        await service.stop();
      // A server's key file (protocol.md 6.10): its vaults, read and
      // changed by one of its approvers.
      // [D] Sealed state (protocol.md 6.31): a group member's data
      // directory sealed under a cloud KMS key, sealed again after each
      // change; `remove` stops it.
      case 'state.seal':
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        final to = m['to'];
        final store = m['store'];
        final endpoint = m['kmsEndpoint'];
        final remove = m['remove'] == true;
        if (!remove && (to is! String || store is! String) ||
            (endpoint != null && endpoint is! String)) {
          connection.sendError(
            id,
            'malformed',
            'state.seal names the KMS key (to) and the store',
            {'reason': 'format'},
          );
          return;
        }
        try {
          final bytes = await service.sealStateTo(
            to: to as String?,
            store: store as String?,
            endpoint: endpoint as String?,
            remove: remove,
          );
          connection.send({'op': 'ok', 'id': id, 'bytes': ?bytes});
        } on TomSecretsSealedStateException catch (e) {
          connection.sendError(
            id,
            e.reason == 'sealed_state_off' ? 'denied' : 'unavailable',
            e.message,
            {'reason': e.reason},
          );
        }
      // [D] Server groups and enrollment (protocol.md 6.27, 6.28).
      case 'groups.list' ||
          'group.create' ||
          'group.vaults.set' ||
          'group.members' ||
          'group.member.remove' ||
          'group.token.create' ||
          'group.bundle' ||
          'group.enrollments' ||
          'group.enroll.answer' ||
          'group.policy.set' ||
          'group.profile' ||
          'group.releaseKey.set' ||
          'group.enclave.get' ||
          'group.enclave.set' ||
          'group.release.publish' ||
          'group.pin.set' ||
          'group.member.token.set' ||
          'group.control.move':
        await _groupRequest(id, op, m);
      case 'host.keys.get' || 'host.keys.set':
        final host = m['host'];
        final names = m['vaults'];
        final readOnly = m['readOnly'];
        final relays = m['relays'];
        if (host is! String ||
            (op == 'host.keys.set' &&
                ((names != null &&
                        (names is! List || names.any((n) => n is! String))) ||
                    (readOnly != null && readOnly is! bool) ||
                    (relays != null &&
                        (relays is! List || relays.any((r) => r is! String))) ||
                    (names == null && readOnly == null && relays == null)))) {
          connection.sendError(
            id,
            'malformed',
            op == 'host.keys.set'
                ? 'host.keys.set names a host and its vaults, read-only '
                      'flag or relays'
                : 'host.keys.get names a host',
            {'reason': 'host'},
          );
          return;
        }
        if (service.isLocked) {
          connection.sendError(id, 'locked', 'unlock the service first');
          return;
        }
        // tsm changes the read-only flag and the relays with the master
        // password (`tsm server read-only`); the vaults only the app.
        if (op == 'host.keys.set' && !isApp) {
          if (names != null) {
            connection.sendError(id, 'denied', 'only the manager app', {
              'reason': 'wrong_executable',
            });
            return;
          }
          if (!await _passwordProven(id, 'host.keys.set', m)) return;
        }
        try {
          if (op == 'host.keys.get') {
            connection.send({
              'op': 'hostKeys',
              'id': id,
              ...await service.hostKeysReport(host),
            });
          } else {
            final version = await service.setHostKeys(
              host,
              names == null ? null : [for (final n in names as List) '$n'],
              readOnly: readOnly as bool?,
              relays: relays == null
                  ? null
                  : [for (final r in relays as List) '$r'],
            );
            connection.send({'op': 'ok', 'id': id, 'version': version});
          }
        } on TomSecretsSaveException catch (e) {
          connection.sendError(id, e.kind, e.message, {'reason': ?e.reason});
        } on TomSecretsHostKeysException catch (e) {
          connection.sendError(id, 'denied', e.message, {
            'reason': 'host_keys',
            'hostKeys': e.reason,
          });
        }
      case 'approve' ||
          'approval.redeem' ||
          'approval.issue' ||
          'grants.list' ||
          'grants.add' ||
          'grants.revoke' ||
          'grants.revokeMany' ||
          'grants.update' ||
          'grants.prepare' ||
          'releaseKeys.list' ||
          'host.releaseKey.set' ||
          'host.release.publish' ||
          'host.confidential.get' ||
          'host.confidential.set' ||
          'device.label' ||
          'approvers.cliSwitch' ||
          'audit.query' ||
          'audit.hosts' ||
          'hosts.state' ||
          'audit.host.query' ||
          'audit.verify' ||
          'audit.stores' ||
          'audit.store.query' ||
          'approvals.watch' ||
          'approvals.watch.answer' ||
          'sync.plan':
        try {
          await _approvalRequest(id, op, m);
          // A server's key file that could not be written (protocol.md
          // 6.10): what refused it.
        } on TomSecretsSaveException catch (e) {
          connection.sendError(id, e.kind, e.message, {'reason': ?e.reason});
        } on TomSecretsHostKeysException catch (e) {
          connection.sendError(id, 'denied', e.message, {
            'reason': 'host_keys',
            'hostKeys': e.reason,
          });
        }
      default:
        connection.sendError(id, 'unsupported', 'unknown op $op', {'op': op});
    }
    // The requests that change the primary's vault list: the servers' key
    // files follow it (protocol.md 6.10).
    if (const {
      'vault.move',
      'vault.relocate',
      'vault.mirror',
      'vault.remove',
      'vault.add',
      'vault.create',
      'vault.recipients.set',
      'history.resolve',
    }.contains(op)) {
      try {
        await service.syncServerKeyFiles();
      } on Object catch (e) {
        service.log.error('server_keys_sync_failed', e);
      }
    }
  }
}

/// What `keys.rotate` did.
final class TomSecretsPairsRotated {
  /// The result.
  const TomSecretsPairsRotated({
    required this.approverKeyId,
    required this.resigned,
    required this.delivered,
    required this.pending,
  });

  /// The new approver key's id, or null when it was not rotated.
  final String? approverKeyId;

  /// The grants and revocations signed again.
  final int resigned;

  /// The hosts the new keys reached over the link.
  final List<String> delivered;

  /// The hosts not reached: they find the key change in the vault at their
  /// next refresh, and the new link key is sent again at the refresh.
  final List<String> pending;
}

/// Answers an unlock that failed with [e]: the primary could not be fetched
/// and no copy of it is kept on this device (the offline cache off) is
/// `offline` or `token_expired` with reason `no_copy`, so the app says it
/// waits for GitHub; anything else is `internal`.
/// The admin requests a service in server mode answers (protocol.md 6.11);
/// every other one needs the primary or a master password.
const Set<String> _serverModeOps = {
  // [D] The realms of the device (protocol.md 6.15).
  'realm.list',
  // A sync controller is a group member in server mode (K-D).
  'sync.plan',
  // Sealed state is a group member's (protocol.md 6.31).
  'state.seal',
  'unlock',
  'lock',
  'shutdown',
  'status',
  'subscribe',
  'reload',
  'approvals.list',
  'approve',
  'approval.redeem',
  'audit.query',
  'approvers.cliSwitch',
  'settings.get',
  'settings.set',
  'remote.pair',
  'remote.list',
  'remote.revoke',
  'github.app',
  'github.signOut',
  'relay.token.set',
  'relay.token.list',
};

void _unlockFailed(
  TomSecretsService service,
  TomSecretsConnection connection,
  Object? id,
  Object e,
) {
  if (tomSecretsIsFetchFailure(e)) {
    final state = TomSecretsStoreState.offlineFor(e);
    service.log.info('unlock_waiting', {'state': state.wireName});
    connection.sendError(
      id,
      state.wireName,
      state == TomSecretsStoreState.offline
          ? 'GitHub cannot be reached, and this device keeps no copy of '
                'the primary vault: unlock again once GitHub answers'
          : 'GitHub refused this device\'s token for the primary vault',
      {'reason': 'no_copy', 'repository': ?service.primaryRepository},
    );
    return;
  }
  if (e is TomKeyRequiredException) {
    // The primary is outer encrypted and no key held opens it: the
    // repository key (format 1) or this device's slot key (format 2) is
    // gone from the keychain; the emergency sheet's repository or recovery
    // key opens it (tsm_do16b).
    service.log.info('unlock_refused', {
      'reason': 'needs_key',
      'key': 'repositoryKey',
    });
    connection.sendError(
      id,
      'denied',
      'this device holds no key that opens the primary vault\'s file: give '
          'its repository key (or recovery key) from the emergency sheet',
      {'reason': 'needs_key', 'key': 'repositoryKey', 'detail': e.reason},
    );
    return;
  }
  service.log.error('unlock_failed', e);
  connection.sendError(id, 'internal', 'the unlock failed', {
    'code': e.runtimeType.toString(),
  });
}

/// This machine's network addresses: every interface's IPv4 and IPv6
/// address but the loopback and link-local ones (LAN and VPN), sorted;
/// none when the interfaces cannot be read.
Future<List<String>> tomSecretsLocalAddresses() async {
  try {
    final interfaces = await NetworkInterface.list();
    return {
      for (final i in interfaces)
        for (final a in i.addresses)
          if (!a.isLoopback && !a.isLinkLocal) a.address,
    }.toList()..sort();
  } on Object {
    return const [];
  }
}

/// A compromise declared ("This device was compromised"), carried until
/// its device's revocation is carried out.
final class _CompromisePlan {
  _CompromisePlan(this.report, {required this.rotate, required this.mark});

  /// The report's first part.
  final TomSecretsCompromiseReport report;

  /// Start the guided rotation of the reachable vaults.
  final bool rotate;

  /// Mark the served entries for rotation.
  final bool mark;

  /// The whole report, once carried out.
  TomSecretsCompromiseReport? finished;
}

/// [value] read as a control location (protocol.md 6.14), else
/// [malformed].
String _controlArgument(Object? value, Never Function(String) malformed) {
  if (value is! String) malformed('control is a locator');
  try {
    return tomSecretsCheckControlLocation(value);
  } on TomSecretsLocatorException catch (e) {
    malformed(e.message);
  }
}

/// [value] read as a layout (protocol.md 6.14), else [malformed].
TomSecretsServerLayout _layoutArgument(
  Object? value,
  Never Function(String) malformed,
) =>
    TomSecretsServerLayout.of(value is String ? value : null) ??
    malformed(
      'layout is one of '
      '${TomSecretsServerLayout.values.map((l) => l.wireName).join(', ')}',
    );

/// **[D]** One side of an in-process byte channel: reads [input], writes
/// into [output] (the CSI provider's session, K-B).
/// **[D]** A further realm's client session writing into the client's own
/// connection (protocol.md 6.15): each frame queued there as it is, after
/// the frames before it; it reads nothing.
final class _RelayByteChannel implements TomSecretsByteChannel {
  _RelayByteChannel(this._to);

  final TomSecretsConnection _to;
  final StreamController<List<int>> _input = StreamController();

  @override
  Stream<List<int>> get input => _input.stream;

  @override
  void add(List<int> bytes) {
    // A copy: the sender zeroes its frame once flushed; the client's
    // connection zeroes the copy once written.
    _to.sendFrame(Uint8List.fromList(bytes));
  }

  @override
  Future<void> flush() async {}

  @override
  void destroy() {
    if (!_input.isClosed) unawaited(_input.close());
  }
}

/// **[D]** A realm's part of a request naming several realms: every JSON
/// frame decoded and handed to [onMessage]; it reads nothing.
final class _CollectingByteChannel implements TomSecretsByteChannel {
  _CollectingByteChannel(this.onMessage);

  final void Function(Map<String, Object?> message) onMessage;
  final TomSecretsFrameReader _reader = TomSecretsFrameReader(
    maxPayload: tomSecretsMaxAnswerPayload,
  );
  final StreamController<List<int>> _input = StreamController();

  @override
  Stream<List<int>> get input => _input.stream;

  @override
  void add(List<int> bytes) {
    final copy = Uint8List.fromList(bytes);
    try {
      for (final frame in _reader.add(copy)) {
        if (frame.type == tomSecretsFrameJson) {
          onMessage(tomSecretsDecodePayload(frame.payload));
        }
        frame.payload.fillRange(0, frame.payload.length, 0);
      }
    } finally {
      copy.fillRange(0, copy.length, 0);
    }
  }

  @override
  Future<void> flush() async {}

  @override
  void destroy() {
    if (!_input.isClosed) unawaited(_input.close());
  }
}

final class _MemoryByteChannel implements TomSecretsByteChannel {
  _MemoryByteChannel(this.input, this.output);

  @override
  final Stream<List<int>> input;

  /// Where the bytes go.
  final StreamController<List<int>> output;

  @override
  void add(List<int> bytes) {
    // A copy: the sender zeroes its frame once it is flushed, before the
    // other side has read it; the reader zeroes the copy.
    if (!output.isClosed) output.add(Uint8List.fromList(bytes));
  }

  @override
  Future<void> flush() async {}

  @override
  void destroy() {
    if (!output.isClosed) unawaited(output.close());
  }
}

/// **[D]** The service as the network gateway's host (L-B, protocol.md
/// 6.30): the group and member statement of its key file, its identity
/// key, and a function's request run over a client session inside the
/// service as `gateway:<subject>`.
final class _GatewayHost implements TomSecretsGatewayHost {
  _GatewayHost(this._service);

  final TomSecretsService _service;

  @override
  String? get group => _service.isLocked ? null : _service._hostKeys?.group;

  @override
  Map<String, Object?>? get memberStatement =>
      _service.isLocked ? null : _service._hostKeys?.memberStatement;

  @override
  Uint8List get identityPublicKey => _service._identityKey.publicKey;

  @override
  Future<Uint8List> signIdentity(Uint8List message, Uint8List context) =>
      _service._identityKey.sign(message, context);

  @override
  Future<Map<String, Object?>> clientRequest(
    String subject,
    Map<String, Object?> request,
  ) {
    final timeoutMs = request['timeoutMs'];
    final timeout = Duration(
      milliseconds: timeoutMs is int && timeoutMs > 0
          ? timeoutMs.clamp(1, 600000)
          : 60000,
    );
    // A function that asks not to wait for an approval (protocol.md 6.30)
    // is refused at once (`approval_needed`) where no grant covers it.
    final wait = request['wait'] == true;
    return _service._internalClientRequest(
      TomSecretsIdentity(
        kind: 'gateway',
        // No local program: the function is named by its subject alone.
        exe: 'gateway:$subject',
        args: const [],
        cwd: '/',
        uid: 0,
        gateway: subject,
      ),
      'tsm-gateway',
      {
        ...request,
        'wait': wait,
        'timeoutMs': wait ? timeout.inMilliseconds : 0,
      },
      timeout,
    );
  }

  @override
  void auditSession(String subject, String outcome, {String? address}) =>
      _service.auditAdd(
        TomSecretsAuditRecord(
          time: _service.now,
          host: _service.config.host,
          identity: {
            'kind': 'gateway',
            if (subject.isNotEmpty) 'gateway': subject,
            'address': ?address,
          },
          refs: const [],
          outcome: outcome == 'session' ? 'gateway_session' : outcome,
        ),
      );

  @override
  void log(String event, Map<String, Object?> fields) =>
      _service.log.info(event, fields);
}

/// The operations endpoints' view of the service (protocol.md 6.32).
final class _OperationsHost implements TomSecretsOperationsHost {
  _OperationsHost(this.service);

  final TomSecretsService service;

  @override
  String? get notReadyReason => service.notReadyReason;

  @override
  Map<String, Object?> get versionsReport => service.versionsReport;

  @override
  TomSecretsServiceMetrics? get metrics => service.metrics;
}

/// **[D]** Whether [purpose] is a purpose as a request names it
/// (protocol.md 5.2, 5.10, 5.11): one line of text, not blank, at most
/// [tomSecretsMaxPurposeBytes] bytes.
bool _isPurpose(Object? purpose) =>
    purpose is String &&
    purpose.trim().isNotEmpty &&
    !purpose.contains('\n') &&
    utf8.encode(purpose).length <= tomSecretsMaxPurposeBytes;
