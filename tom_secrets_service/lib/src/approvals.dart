// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Approvals and grants (part-protocol, protocol.md 7.2 to 7.5, 9; DP-17,
/// DP-18, DP-19, DP-100, DP-160, TD-3): the allow list of this host read
/// from the primary vault (`tsm.grants/<host>`, only grants whose Ed25519
/// and ML-DSA-65 signatures verify against a recorded approver key), the
/// matching with its pins, the prompt to the attached app and over the
/// approval link, the approval code and its single-use token when no
/// approver is connected, prompt flooding held back, and the audit record
/// of every decision.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:tom_secrets_client/admin.dart'
    show
        TomSecretsBrowserExtension,
        TomSecretsGrantDevice,
        TomSecretsGrantFilter,
        TomSecretsGrantInfo,
        tomSecretsGrantKindOf,
        tomSecretsGrantPrograms;
import 'package:tom_secrets_client/tom_secrets_client.dart'
    show TomSecretReference;
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secure_link/tom_secure_link.dart' show TomLinkPublicKey;

import 'access.dart';
import 'audit.dart';
import 'code_signing.dart';
import 'docker.dart';
import 'identity.dart';
import 'image_signatures.dart';
import 'kubernetes.dart';
import 'link_keepalive.dart';
import 'log.dart';
import 'operations.dart' show TomSecretsServiceMetrics;
import 'peer_identity.dart' show tomSecretsUserCanWrite;
import 'settings_change.dart';

/// Reads a host's signed objects of one kind (grants, revocations, approval
/// records, key-change statements): from the primary's `tsm.grants/<host>`,
/// or in server mode from the server's key file (protocol.md 6.11).
typedef TomSecretsGrantReader =
    List<Map<String, Object?>> Function(String host, TomSecretsSignedKind kind);

/// The signed objects of a server's key file (protocol.md 6.11) as a
/// [TomSecretsGrantReader]: each sorted to its kind by its members (an
/// approval record names a `code`, a revocation a `grantId`, a key-change
/// statement an `oldKeyId`, a grant a `subject`), kept only for its host.
TomSecretsGrantReader tomSecretsHostKeysGrantReader(
  List<Map<String, Object?>> objects,
) {
  TomSecretsSignedKind? kindOf(Map<String, Object?> o) => switch (o) {
    {'code': _} => TomSecretsSignedKind.approval,
    {'grantId': _} => TomSecretsSignedKind.revocation,
    {'oldKeyId': _} => TomSecretsSignedKind.keyChange,
    {'subject': _} => TomSecretsSignedKind.grant,
    _ => null,
  };
  return (host, kind) => [
    for (final o in objects)
      if (kindOf(o) == kind && (o['host'] == host || o['host'] == null)) o,
  ];
}

/// **[D]** A service that is a member of a server group (protocol.md
/// 6.28): the group's grants (host `group:<group>`) hold on it beside its
/// own.
abstract interface class TomSecretsGroupMemberHost {
  /// The group it is a member of, or null.
  String? get memberGroup;

  /// The pinned state the group's approvers wrote for the group's grant
  /// [grantId] (protocol.md 6.31), or null.
  String? groupPin(String grantId);
}

/// **[D]** A service that takes release statements (protocol.md 6.31): a
/// server group member, the statements of its group's release keys.
abstract interface class TomSecretsReleaseHost {
  /// The release statements taken (checked against the release keys when
  /// read), newest first.
  List<TomSecretsRelease> get releases;

  /// The next version its approvers approved ahead for the grant [grantId]
  /// in this host's key file (a group's or a server's; protocol.md 7.3),
  /// or null.
  String? hostKeysNextPin(String grantId);
}

/// What the approvals need from the service.
abstract interface class TomSecretsApprovalHost {
  /// This host's name.
  String get host;

  /// The device settings (timeouts).
  TomSecretsDeviceSettings get settings;

  /// **[D]** The metrics (protocol.md 6.32).
  TomSecretsServiceMetrics get metrics;

  /// The device's trust material, while unlocked.
  TomSecretsTrust get trust;

  /// The open primary vault, while unlocked (never in server mode).
  KdbxFile? get primary;

  /// Where this host's grants, revocations, approval records and key-change
  /// statements are read from: the primary's group, or in server mode the
  /// server's key file; null while locked.
  TomSecretsGrantReader? get grantReader;

  /// Whether the service runs in server mode (protocol.md 6.11): it writes
  /// no grant; its approvers write them into its key file.
  bool get serverMode;

  /// This device's security profile (protocol.md 6.12), its id.
  String get securityProfileId;

  /// Whether [host] runs in server mode (its device record in the primary
  /// says so): its grants are kept in its key file `hosts/<host>.tsmx`, not
  /// in the primary's `tsm.grants/<host>` (protocol.md 6.10, 6.11).
  bool isServerHost(String host);

  /// Changes the grants of the server [host] in its key file: [change] runs
  /// on its grants (again, on the newer file, when another writer moved it
  /// meanwhile) and the file is sealed and written by this device.
  Future<void> changeServerGrants(
    String host,
    Future<void> Function(TomSecretsGrantStore grants) change,
  );

  /// The grants of the server [host] as its key file holds them (this
  /// device opens it as one of its approvers); empty when there is none.
  Future<TomSecretsGrantStore?> readServerGrants(String host);

  /// Writes the primary vault (after a grant or revocation was added).
  Future<void> savePrimary();

  /// Commits the trust material (recorded pins, keys).
  Future<void> writeTrust();

  /// The grant revocations this device has seen (its device settings
  /// container, protocol.md 7.3): applied whatever the vault holds, so a
  /// rolled-back vault cannot bring a revoked grant back.
  Set<String> get rememberedRevocations;

  /// Keeps the revoked grant [ids].
  Future<void> rememberRevocations(Iterable<String> ids);

  /// Whether an approver app is attached (a subscribed admin that is not
  /// `tsm`).
  bool get hasLocalApprover;

  /// Sends [event] to the attached approver apps.
  void emitToApprovers(Map<String, Object?> event);

  /// The audit log, while unlocked.
  TomSecretsAuditLog? get audit;

  /// How far this device holds [host]'s audit chain (protocol.md 7.7): the
  /// last entry verified.
  Future<int> auditHeld(String host);

  /// Takes the `audit` [message] [host] sent over the approval link;
  /// answers how far this device now holds its chain.
  Future<int> auditTake(String host, Map<String, Object?> message);

  /// The approver [device] holds this device's audit chain up to [seq].
  Future<void> auditAcknowledged(String device, int seq);

  /// The `storeHeads` messages of every tsm server realm this device
  /// reaches (protocol.md 6.21): its latest verified tree head and the
  /// latest signed heads it saw, gossiped to every linked device.
  List<Map<String, Object?>> storeHeadsMessages();

  /// Takes the `storeHeads` [message] the linked [device] sent: its heads
  /// and tree head compared with this device's (a split view raised).
  Future<void> storeHeadsTake(String device, Map<String, Object?> message);

  /// The operational log.
  TomSecretsLog get log;

  /// The current time (UTC) the key dates are recorded at.
  DateTime get now;

  /// The device settings as `settings.get` answers them (protocol.md 6.3).
  Map<String, Object?> settingsReport();

  /// Checks and writes the device settings [device] (`settings.set`);
  /// throws `TomSecretsSettingsRefused` for a change it cannot take.
  Future<TomSecretsSettingsChange> changeSettings(
    Object? device, {
    required String by,
  });

  /// The requests waiting with an approval code changed (one began, one
  /// ended): the service publishes them for its approvers and refreshes
  /// the primary vault quickly while any waits (protocol.md 7.5).
  void waitingChanged();

  /// This host's key file state (server mode, as `status.hostKeys` without
  /// its locator) and its stores' states (as `status.stores`), which it
  /// sends its approvers over the approval link (`hostState`, protocol.md
  /// 9.7) so their apps show a headless server's state.
  Map<String, Object?> get hostState;

  /// The server [host] reported over its approval link that it reads its
  /// control files at [location] (`hostState.control`, protocol.md 6.14):
  /// a move's old files can go.
  Future<void> serverReportedControl(String host, String location);

  /// **[D]** This server hands an approver its slot secret for escrow
  /// (`confidential.escrow`, security.md, Measured key release, M2), once
  /// it checked that this machine gives [platform] evidence. Throws
  /// [TomSecretsConfidentialRefused] otherwise.
  Future<Uint8List> confidentialEscrow(String platform);

  /// **[D]** This server takes its slot secret [secret] back from escrow
  /// (`confidential.restore`) and keeps it at rest again.
  Future<void> confidentialRestore(Uint8List secret);

  /// **[D]** An approver answers [host]'s `release_needed` [m] over
  /// [session]: the escrowed slot secret sealed to the guest's key when its
  /// evidence holds and matches what the key file expects, else
  /// `release_refused` with the reason; audited either way.
  Future<void> answerConfidentialRelease(
    String host,
    TomSecretsLinkSession session,
    Map<String, Object?> m,
  );

  /// Sends [message] (a `revoke` or `grant`) to the paired [host] over its
  /// approval link, when it is open; whether the host took it. Where the
  /// link is not open the host takes it from the primary at its next
  /// refresh.
  Future<bool> deliverToHost(String host, Map<String, Object?> message);
}

/// An answer to a prompt.
final class TomSecretsApprovalAnswer {
  /// [decision] (`once`, `always`, `folder`, `never`) for [secret] (`ref`,
  /// `store`, `all`) with [folder] and [pin], by [approver].
  const TomSecretsApprovalAnswer({
    required this.decision,
    required this.secret,
    required this.approver,
    this.folder,
    this.pin,
    this.clientToken,
    this.sshHost = false,
    this.withParent = false,
    this.pick,
    this.unit = false,
    this.store,
    this.grantHost,
    this.podImage = true,
    this.podProgram = false,
    this.podSigner = false,
  });

  /// **[D]** For a client in a pod whose image the node service found
  /// signed (protocol.md 6.31): the lasting grant holds for any image that
  /// signer signs (`k8s ... signer <identity>|<issuer>`), not one digest.
  final bool podSigner;

  /// **[D]** For a client in a pod (K-A): the lasting grant holds only for
  /// the image digest it runs (`k8s ... image <digest>`, the default).
  final bool podImage;

  /// **[D]** For a client in a pod: the lasting grant holds only for the
  /// program measured (`k8s ... exe <path>`).
  final bool podProgram;

  /// **[D]** The host a lasting decision's grants name instead of the
  /// asking host: a group's `group:<group>`, so they hold on every member
  /// (protocol.md 6.28; pinned by hash).
  final String? grantHost;

  /// **[C]** For a new passkey's prompt without a home (protocol.md 5.8):
  /// the vault the approver picked, one of the prompt's `vaults`.
  final String? store;

  /// The lasting grant holds only while the client runs in the systemd
  /// unit it was measured in (`unit` of the request's identity,
  /// protocol.md 7.3); ignored when the identity names none.
  final bool unit;

  /// The decision.
  final String decision;

  /// What a lasting decision covers.
  final String secret;

  /// The folder of a `folder` decision.
  final String? folder;

  /// The pin of a lasting decision (`hash`, `off`, `{relaxedUntil}`).
  final Object? pin;

  /// The approver device.
  final String approver;

  /// The client token the approving app issued for an `always` of a request
  /// with `wantClientToken` (32 bytes, base64; protocol.md 7.4).
  final String? clientToken;

  /// For an ssh-agent prompt: the lasting grant holds only for the
  /// request's destination host (its host key).
  final bool sshHost;

  /// The lasting grant names the client together with its parent process's
  /// executable (`exe-from`; ssh started by git, for example).
  final bool withParent;

  /// For a helper's pick prompt (protocol.md 5.5 `match` with `pick`): the
  /// `entryId` of the login picked.
  final String? pick;
}

/// A request that went to the approvers.
final class _Waiting {
  _Waiting(
    this.approvalId,
    this.batch,
    this.items,
    this.key,
    this.code, {
    this.confirmOnly = false,
    this.grantId,
    this.pick,
    this.url,
    this.browser = false,
    this.passkey = false,
    this.passkeyCreate,
    this.generate,
    this.pinned,
    this.signer,
    this.podSigner,
  });

  /// **[D]** For a client in a pod: the verified Sigstore signer of its image
  /// (`<identity>|<issuer>`), which a lasting answer may name instead of
  /// its digest ("Any image signed by …").
  final String? podSigner;

  /// **[D]** The program's signer, when it is signed (protocol.md 7.3): a
  /// lasting answer may pin it (`pin` `signer`, "Any build signed by
  /// <label>").
  final TomSecretsSigner? signer;

  /// **[D]** A server group member's request (protocol.md 6.31): the pinned
  /// state of each file of the program as measured
  /// (`<sha256>[ folder:<sha256>]` by path), which an approver writes as the group grant's pin
  /// when it answers "for every member".
  final Map<String, String>? pinned;

  final String approvalId;
  final TomSecretsAccessBatch batch;
  final List<TomSecretsAccessRequest> items;
  final String key;
  final String? code;

  /// An ssh-agent signature a grant allows that the user confirms each time
  /// (forwarded, or the key or vault asks): answered `once` or `never`,
  /// never written as a grant.
  final bool confirmOnly;

  /// The grant behind a [confirmOnly] prompt.
  final String? grantId;

  /// A helper's pick prompt: the logins to pick from (`entryId`, `title`,
  /// `userName`, `matchedUrl`), in the order of [items].
  final List<Map<String, Object?>>? pick;

  /// The page or host the logins of a pick or browser prompt match.
  final String? url;

  /// A browser prompt (protocol.md 5.5): the browser host asks for the
  /// logins of the page [url]; its lasting grants name the browser
  /// (`exe-from`).
  final bool browser;

  /// **[C]** A browser prompt of passkeys (protocol.md 5.8).
  final bool passkey;

  /// **[C]** A new passkey to confirm (protocol.md 5.8): `rpId`,
  /// `userName`, `url`; no items, answered once or never.
  final Map<String, Object?>? passkeyCreate;

  /// **[D]** An entry to generate (protocol.md 5.10): `ref`, `store`,
  /// `path`, `kind`, `purpose`, `replace`, `dimensions`; no items, answered
  /// once or never, one answer.
  final Map<String, Object?>? generate;

  /// How many answers the request takes: one per item, one for a
  /// generation.
  int get answers => generate != null ? 1 : items.length;
  final Completer<List<TomSecretsAccess>> done = Completer();

  /// When the request began to wait, and when its approval code expires
  /// (null without a code).
  DateTime since = DateTime.now().toUtc();
  DateTime? expires;
  final Set<String> redeemedTokens = {};
  int badTokens = 0;
  Timer? timer;

  Map<String, Object?> event(String host, {String profile = 'production'}) => {
    'op': 'approval_needed',
    'approvalId': approvalId,
    'host': host,
    'identity': batch.identity.toJson(),
    'refs': [
      for (final i in items) _canonical(i.reference),
      if (generate case {'ref': final String ref}) ref,
    ],
    'resolved': [
      for (final i in items)
        {
          'store': i.resolution.entry.store,
          'path': i.resolution.entry.pathText,
          'kind': i.resolution.type.wireName,
        },
      if (generate != null)
        {
          'store': generate!['store'],
          'path': generate!['path'],
          'kind': generate!['entryType'],
        },
    ],
    if (_remote(batch.identity)) 'hostHint': 'remote',
    'approvalCode': ?code,
    if (wantsToken) 'wantClientToken': true,
    if (batch.ssh case final ssh?) 'ssh': ssh.toJson(),
    'purpose': ?batch.purpose,
    'fingerprint': ?batch.fingerprint,
    if (confirmOnly) 'confirmOnly': true,
    // A helper's call: its lasting grant names the tool and who started it
    // (`exe-from-chain`, tsm_vuln6).
    if (tomSecretsIsHelperCall(batch.identity)) 'helper': true,
    'pick': ?pick,
    'url': ?url,
    if (browser) 'browser': true,
    if (passkey) 'passkey': true,
    'passkeyCreate': ?passkeyCreate,
    if (generate != null)
      'generate': {
        for (final MapEntry(:key, :value) in generate!.entries)
          if (key != 'entryType') key: value,
      },
    // The checks relaxed for this request's development secrets
    // (protocol.md 7.1), which the prompt names and preselects by.
    if (batch.relaxations.isNotEmpty)
      'development': [
        for (final r in TomSecretsDevelopmentRelaxation.values)
          if (batch.relaxations.contains(r)) r.id,
      ],
    // The asking device's security profile (protocol.md 6.12), which the
    // prompt shows.
    'profile': profile,
    'pinned': ?pinned,
    'signer': ?signer?.toJson(),
    'podSigner': ?podSigner,
  };

  /// Whether the client asked for a client token.
  bool get wantsToken => items.any((i) => i.wantClientToken);
}

String _canonical(String ref) {
  try {
    return TomSecretReference.parse(ref, realms: false).canonical;
  } on Object {
    return ref;
  }
}

String _base(String path) =>
    path.split(RegExp(r'[/\\]')).last.toLowerCase().replaceAll('.exe', '');

/// A peer forwarded over SSH: the prompt says it comes from another machine.
bool _remote(TomSecretsIdentity identity) =>
    _base(identity.exe) == 'sshd' ||
    _base((identity.parent?['exe'] as String?) ?? '') == 'sshd';

/// The subject a lasting answer [a] to a request of [i] is granted for: a
/// `folder` decision its folder (with the interpreter); the service's own
/// `tsm` ([TomSecretsIdentity.productTsm]) the program it hands the values
/// to (tsm_vuln7): `tsm run` its folder, the command it starts and its
/// arguments (`tsm-run`), `tsm get` its caller and who started the caller
/// (`tsm-get`); else the script, the interpreter or the executable. The
/// browser host's grants ([browser], a browser prompt) always name the
/// browser that started it and the extension that called it
/// (`exe-from-extension`, DP-44 and protocol.md decision 64: one grant per
/// browser and extension); a helper's names the tool that started it and
/// who started the tool (`exe-from-chain <launcher> => <tool> => <exe>`,
/// tsm_vuln6: git run from the terminal, not git run by any other program),
/// or the tool alone when its launcher could not be read; an answer
/// [TomSecretsApprovalAnswer.withParent] names the parent (`exe-from`).
String tomSecretsGrantSubject(
  TomSecretsIdentity i,
  TomSecretsApprovalAnswer a, {
  bool browser = false,
  String? podSigner,
}) {
  // A function at the gateway is named by its platform identity's subject
  // (L-B, protocol.md 6.30).
  if (i.gateway case final subject?) return 'gateway $subject';
  // A client in a pod is named by its pod (K-A, protocol.md 7.3), never by
  // a path, which is its container's.
  if (i.pod case final pod?) {
    return TomSecretsPodSubject(
      cluster: pod.cluster,
      namespace: pod.namespace,
      serviceAccount: pod.serviceAccount,
      imageDigest: a.podSigner && podSigner != null
          ? null
          : a.podImage
          ? pod.imageDigest
          : null,
      signer: a.podSigner ? podSigner : null,
      // A sidecar's peer (K-C) names no program: the pod alone.
      exe: a.podProgram && i.exe.startsWith('/') ? i.exe : null,
      // "Only for this program" pins its file too.
      exeHash: a.podProgram && i.exe.startsWith('/') ? pod.exeHash : null,
    ).text;
  }
  // A client in a Docker container is named by its Compose service (D-A,
  // protocol.md 7.3), its image pinned unless untick, as a pod's.
  if (i.container case final c?) {
    final program = a.podProgram && i.exe.startsWith('/');
    return TomSecretsDockerSubject(
      host: c.host,
      project: c.project,
      service: c.service,
      imageDigest: a.podImage ? c.imageDigest : null,
      exe: program ? i.exe : null,
      exeHash: program ? c.exeHash : null,
    ).text;
  }
  if (a.decision == 'folder') {
    return i.interpreter == null
        ? 'folder ${a.folder}'
        : 'folder ${a.folder} ${i.interpreter}';
  }
  final tsm = tomSecretsTsmSubject(i);
  if (tsm != null) return tsm;
  final parent = i.parent?['exe'];
  final extension = tomSecretsBrowserExtensionOf(i);
  if (browser && extension != null && parent is String) {
    return 'exe-from-extension ${extension.canonical} $parent => ${i.exe}';
  }
  final launcher = i.launcherExe;
  if (tomSecretsIsHelperCall(i) &&
      i.kind == 'exe' &&
      parent is String &&
      launcher != null) {
    return 'exe-from-chain $launcher => $parent => ${i.exe}';
  }
  if ((a.withParent || browser || tomSecretsIsHelperCall(i)) &&
      i.kind == 'exe' &&
      parent is String) {
    return 'exe-from $parent => ${i.exe}';
  }
  return switch (i.kind) {
    'script' => 'script ${i.interpreter} ${i.script}',
    'interpreter' => 'interpreter ${i.exe}',
    _ => 'exe ${i.exe}',
  };
}

/// The `tsm-run` or `tsm-get` subject of a call of the service's own `tsm`
/// (protocol.md 7.3), or null for any other client, a helper's call
/// (`exe-from-chain`), or a call that names no program receiving the
/// values (`tsm run` without its command, `tsm get` without its caller):
///
/// - `tsm-run <tsm> => <cwd> => <command> => <arguments>`: `tsm` in that
///   working directory, starting that command with those arguments;
/// - `tsm-get <launcher> => <caller> => <tsm>`: `tsm get` called by that
///   program (its script for an interpreter), which that launcher started
///   (`-` when it could not be read);
/// - **[D]** `tsm-env <digest> <tsm> => <cwd> => <command> => <arguments>`:
///   `tsm env` (or `tsm run --profile`) starting that command with the
///   environment profile whose plan has that digest (protocol.md 5.9): the
///   profile, its dimensions and every variable's reference and delivery,
///   so a changed profile asks again.
String? tomSecretsTsmSubject(TomSecretsIdentity i) {
  if (!i.productTsm || i.args.isEmpty || tomSecretsIsHelperCall(i)) {
    return null;
  }
  if (i.profileDigest case final digest?
      when const {'env', 'run'}.contains(i.args.first)) {
    final command = i.command;
    if (command == null || i.cwd.isEmpty) return null;
    return 'tsm-env $digest ${i.exe} => ${i.cwd} => $command => '
        '${i.args.join(' ')}';
  }
  switch (i.args.first) {
    case 'run':
      final command = i.command;
      if (command == null || i.cwd.isEmpty) return null;
      return 'tsm-run ${i.exe} => ${i.cwd} => $command => ${i.args.join(' ')}';
    case 'get':
      final caller = i.caller;
      if (caller == null) return null;
      return 'tsm-get ${i.launcherExe ?? '-'} => $caller => ${i.exe}';
  }
  return null;
}

/// Whether [i] is the browser host serving an admitted extension
/// ([TomSecretsIdentity.browserExtension], set by the service).
bool tomSecretsIsBrowserHostIdentity(TomSecretsIdentity i) =>
    i.browserExtension != null;

/// The browser extension the browser host [i] serves, or null for any other
/// client.
TomSecretsBrowserExtension? tomSecretsBrowserExtensionOf(
  TomSecretsIdentity i,
) => switch (i.browserExtension) {
  final String e => TomSecretsBrowserExtension.parse(e),
  null => null,
};

/// Whether [i] is a developer-tool helper's call: `git-credential-tsm get`,
/// `docker-credential-tsm list`, **[D]** `office-credential-tsm update`, ...
/// (`tsm` or one of its multi-call names with one helper verb), or `tsm aws-credentials <ref>` and
/// `tsm kube-credential <ref>` (AWS's `credential_process`, kubectl's exec
/// plugin). Its lasting grants name the tool that started it and who
/// started the tool (`exe-from-chain`), so they never cover `tsm get` typed
/// in a shell, nor the tool run by another program.
bool tomSecretsIsHelperCall(TomSecretsIdentity i) {
  final name = _base(i.exe);
  if (const {
        'tsm',
        'git-credential-tsm',
        'docker-credential-tsm',
      }.contains(name) &&
      i.args.length == 1 &&
      const {'get', 'store', 'erase', 'list'}.contains(i.args.single)) {
    return true;
  }
  if (name == 'office-credential-tsm' &&
      i.args.length == 1 &&
      const {'get', 'store', 'update', 'erase'}.contains(i.args.single)) {
    return true;
  }
  return name == 'tsm' &&
      i.args.length == 2 &&
      const {'aws-credentials', 'kube-credential'}.contains(i.args.first);
}

/// The secrets a lasting answer [a] writes grants for: of a value request
/// with [refs] (canonical) resolved in [stores], its references, stores or
/// `all`; of an ssh-agent request ([ssh], `approval_needed.ssh`) the agent
/// secret of the key, its vault or all keys, limited to the destination
/// host when [TomSecretsApprovalAnswer.sshHost] asks and the request has one.
Set<String> tomSecretsGrantSecrets(
  TomSecretsApprovalAnswer a, {
  required List<String> refs,
  required List<String> stores,
  Map<String, Object?>? ssh,
}) {
  final targets = switch (a.secret) {
    'all' => {'all'},
    'store' => {for (final s in stores) 'store $s'},
    _ => {...refs},
  };
  if (ssh == null) return targets;
  final host = ssh['host'];
  return {
    for (final t in targets)
      TomSecretsSshGrantSecret(
        t,
        hosts: a.sshHost && host is String ? [host] : const [],
      ).text,
  };
}

/// An accepted grant of this host.
final class TomSecretsGrant {
  TomSecretsGrant._(this.object, this.approverKeyId);

  /// The grant as stored (members, signatures).
  final Map<String, Object?> object;

  /// The recorded key that signed it.
  final String approverKeyId;

  /// Its id.
  String get id => object['id']! as String;

  /// `exe <path>`, `script <interpreter> <path>`, ...
  String get subject => object['subject']! as String;

  /// A canonical reference, `store <name>` or `all`.
  String get secret => object['secret']! as String;

  /// `allow`, `never` or `confirm` (allowed, with a one-click
  /// confirmation at each use).
  String get decision => object['decision']! as String;

  /// Whether the grant lets the client have the secret: `allow`, or
  /// `confirm` once confirmed.
  bool get allows => decision == 'allow' || decision == 'confirm';

  /// Its pin.
  TomSecretsPin get pin => object['pin'] == null
      ? const TomSecretsPinOff()
      : TomSecretsPin.parse(object['pin']);

  /// The systemd unit it is pinned to (protocol.md 7.3), or null.
  String? get unit => tomSecretsGrantUnit(object);

  /// Whether its unit pin holds for [identity]: no pin, or the client runs
  /// in that unit.
  bool unitHolds(TomSecretsIdentity identity) =>
      unit == null || identity.unit == unit;
}

/// Approvals and grants of one unlocked service.
final class TomSecretsApprovals
    implements
        TomSecretsAccessPolicy,
        TomSecretsLookupPolicy,
        TomSecretsGenerationPolicy,
        TomSecretsEntryRequestPolicy {
  /// The approvals of [service].
  TomSecretsApprovals(
    this.service, {
    TomSecretsFileHashes? hashes,
    this.canWriteFolder = tomSecretsUserCanWrite,
    this.linkKeepalive = const Duration(seconds: 30),
    TomSecretsCodeSigning? codeSigning,
    this.imageSignatures,
  }) : hashes = hashes ?? TomSecretsFileHashes(),
       codeSigning = codeSigning ?? TomSecretsCodeSigning.platform();

  /// **[D]** How code signatures are read and checked (signer pins,
  /// protocol.md 7.3).
  final TomSecretsCodeSigning codeSigning;

  /// **[D]** How pod images' Sigstore signatures are fetched and checked
  /// (`k8s ... signer` grants, protocol.md 6.31); null: none, and such a
  /// grant never holds.
  final TomSecretsImageSignatures? imageSignatures;

  /// The service.
  final TomSecretsApprovalHost service;

  /// **[D]** How often the approvers are pinged over the approval link
  /// (protocol.md 9.7).
  final Duration linkKeepalive;

  /// The file hashes pins are checked with.
  final TomSecretsFileHashes hashes;

  /// Whether this user can write a folder: a pinned grant pins the
  /// program's folder too when it can (tsm_vuln8).
  final bool Function(String folder) canWriteFolder;

  final List<TomSecretsGrant> _grants = [];
  final List<TomSecretsGrant> _pending = [];
  final Set<String> _revoked = {};
  final Map<String, _Waiting> _waiting = {};
  final Map<String, List<DateTime>> _refusals = {};
  final Map<String, DateTime> _heldBack = {};
  final Map<String, DateTime> _lastUsed = {};
  final List<_LinkPeer> _links = [];

  /// Whether an approver is connected over the approval link now (a
  /// server's route `link`, protocol.md 6.14).
  bool get approversConnected => _links.isNotEmpty;
  int _nextApproval = 1;

  /// The grants this host applies (from the vault, and pending copies from
  /// the link).
  List<TomSecretsGrant> get grants => [..._grants, ..._pending];

  /// The approval codes of the requests waiting with one.
  List<String> get waitingCodes => [
    for (final w in _waiting.values)
      if (w.code != null) w.code!,
  ];

  /// The waiting requests' `approval_needed` events.
  List<Map<String, Object?>> get waitingEvents => [
    for (final w in _waiting.values)
      w.event(service.host, profile: service.securityProfileId),
  ];

  /// The requests this host publishes for its approvers (protocol.md 7.5,
  /// the approval watch): those waiting with an approval code that a
  /// lasting or a one-time answer decides (a value or an ssh-agent
  /// request; no pick, passkey or confirmation), oldest first, each as its
  /// `approval_needed` event reads without `op`, with `since` and
  /// `expires`. Never a value.
  List<Map<String, Object?>> get publishedRequests => [
    for (final w in _waiting.values)
      if (w.code != null &&
          w.pick == null &&
          w.passkeyCreate == null &&
          !w.passkey &&
          !w.confirmOnly &&
          !w.browser)
        {
          ...w.event(service.host, profile: service.securityProfileId)
            ..remove('op'),
          'since': w.since.toIso8601String(),
          'expires': ?w.expires?.toIso8601String(),
        },
  ];

  // ── The allow list ──────────────────────────────────────────────────────

  /// **[D]** The signer of [identity]'s program a lasting answer may pin
  /// (protocol.md 7.3): its executable's (a script is not signed); none
  /// for a pod (its image is its pin) or an unsigned or ad hoc signed
  /// program.
  TomSecretsSigner? _signerOf(TomSecretsIdentity identity) {
    if (identity.contained || identity.kind != 'exe') return null;
    try {
      return codeSigning.signerOf(identity.exe);
    } on Object {
      return null;
    }
  }

  /// **[D]** The Sigstore signer (`<identity>|<issuer>`) a pod's grant [g]
  /// requires: its subject's ` signer ...`, or its pin
  /// `signer:sigstore:<identity>|<issuer>` (the same); null for none.
  static String? _podSignerOfGrant(TomSecretsGrant g) {
    final fromSubject = TomSecretsPodSubject.parse(g.subject)?.signer;
    if (fromSubject != null) return fromSubject;
    final pin = g.object['pin'];
    final parsed = tomSecretsParseSignerPin(pin);
    return parsed != null && parsed.$1 == 'sigstore' ? parsed.$2 : null;
  }

  /// **[D]** The verified Sigstore signer of [identity]'s pod image
  /// (`<identity>|<issuer>`, the first one), or null.
  Future<String?> _podSignerOf(TomSecretsIdentity identity) async {
    final pod = identity.pod;
    final image = pod?.image;
    final digest = pod?.imageDigest;
    if (image == null || digest == null) return null;
    final found = await imageSignatures?.signers(image, digest);
    if (found == null || found.isEmpty) return null;
    return '${found.first.identity}|${found.first.issuer}';
  }

  /// **[D]** A lasting answer's pin: `signer` names [signer] (refused
  /// without one), anything else as it is.
  static Object? _resolvePin(Object? pin, Object? signer) {
    if (pin != 'signer') return pin;
    if (signer case {
      'kind': final String kind,
      'value': final String value,
    } when tomSecretsSignerKinds.contains(kind)) {
      return 'signer:$kind:$value';
    }
    throw ArgumentError('the program is not signed: no signer to pin');
  }

  /// **[D]** On a server group member: the pinned state of each file a
  /// grant of [identity] may pin (its executable, script, `tsm run`'s
  /// command, `tsm get`'s caller), by path; null elsewhere and for a pod.
  Map<String, String>? _measuredPins(TomSecretsIdentity identity) {
    final s = service;
    if (s is! TomSecretsGroupMemberHost ||
        (s as TomSecretsGroupMemberHost).memberGroup == null ||
        identity.contained) {
      return null;
    }
    final out = <String, String>{};
    for (final file in {
      identity.exe,
      ?identity.script,
      ?identity.command,
      ?identity.caller,
    }) {
      final state = tomSecretsPinnedState(
        file,
        hashes,
        canWrite: canWriteFolder,
      );
      if (state != null) out[file] = state;
    }
    return out.isEmpty ? null : out;
  }

  /// **[D]** Whether [g] is the grant of this member's group
  /// (`group:<group>`), not one of its own.
  bool _isGroupGrant(TomSecretsGrant g) {
    final s = service;
    if (s is! TomSecretsGroupMemberHost) return false;
    final group = (s as TomSecretsGroupMemberHost).memberGroup;
    return group != null && g.object['host'] == tomSecretsGroupHost(group);
  }

  /// Whether a signed object naming [host] is this host's: its own, or
  /// (a member of a server group) the group's `group:<group>`.
  bool _ours(Object? host) {
    if (host == service.host) return true;
    final s = service;
    if (s is! TomSecretsGroupMemberHost) return false;
    final group = (s as TomSecretsGroupMemberHost).memberGroup;
    return group != null && host == tomSecretsGroupHost(group);
  }

  /// Reads this host's grants and revocations from the primary vault (in
  /// server mode its key file): only those signed by a recorded approver
  /// key (or this device's own). An unsigned or wrongly signed object is
  /// ignored and logged. Approval records for waiting codes are taken too.
  Future<void> reload() async {
    final read = service.grantReader;
    if (read == null) return;
    // A key change written into this host's group (part-key-rotation): an
    // approver that rotated while this host was not connected; taken
    // before the grants, which its new key signed again.
    if (await _takeKeyChanges(read)) await service.writeTrust();
    final keys = await service.trust.grantKeys();
    _revoked
      ..clear()
      ..addAll(service.rememberedRevocations);
    final seen = <String>[];
    for (final r in read(service.host, TomSecretsSignedKind.revocation)) {
      if (_ours(r['host']) &&
          await tomSecretsAcceptedBy(
                TomSecretsSignedLabels.revoke,
                r,
                keys,
                realm: service.trust.realm,
              ) !=
              null) {
        final id = r['grantId']! as String;
        if (_revoked.add(id)) seen.add(id);
      } else {
        service.log.info('revocation_ignored', {'grantId': r['grantId']});
      }
    }
    // Kept by the device, so they hold even when the vault loses them.
    if (seen.isNotEmpty) await service.rememberRevocations(seen);
    final now = service.now;
    _grants.clear();
    for (final g in read(service.host, TomSecretsSignedKind.grant)) {
      final key = _ours(g['host'])
          ? await tomSecretsAcceptedBy(
              TomSecretsSignedLabels.grant,
              g,
              keys,
              realm: service.trust.realm,
            )
          : null;
      if (key == null) {
        service.log.info('grant_ignored', {'grantId': g['id']});
        continue;
      }
      if (_revoked.contains(g['id'])) continue;
      if (tomSecretsGrantExpired(g, now)) {
        service.log.info('grant_expired', {'grantId': g['id']});
        continue;
      }
      _grants.add(TomSecretsGrant._(g, key.keyId));
    }
    _pending.removeWhere(
      (p) => _revoked.contains(p.id) || _grants.any((g) => g.id == p.id),
    );
    await _takeApprovalRecords(read, keys);
    await _pruneTokens();
  }

  /// Takes the key-change statements in this host's group of the vault
  /// whose old key is a recorded approver's current key (`tsm-keychange-v1`,
  /// signed by the old and the new key): the approver's key becomes the new
  /// one, dated now; a chain of changes is followed. Whether a key changed.
  Future<bool> _takeKeyChanges(TomSecretsGrantReader read) async {
    final statements = read(service.host, TomSecretsSignedKind.keyChange);
    if (statements.isEmpty) return false;
    var changed = false;
    var progress = true;
    while (progress) {
      progress = false;
      for (final statement in statements) {
        final recorded = service.trust.approver(
          (statement['device'] as String?) ?? '',
        );
        if (recorded == null ||
            statement['oldKeyId'] != recorded.approverKey.keyId) {
          continue;
        }
        final newKey = await tomSecretsAcceptKeyChange(
          statement,
          recorded.approverKey,
          realm: service.trust.realm,
        );
        if (newKey == null) {
          service.log.info('keychange_ignored', {'device': recorded.device});
          continue;
        }
        recorded
          ..approverKey = newKey
          ..approverKeySince = service.now;
        service.log.info('keychange_taken', {
          'device': recorded.device,
          'keyId': newKey.keyId,
        });
        changed = progress = true;
      }
    }
    return changed;
  }

  Future<void> _takeApprovalRecords(
    TomSecretsGrantReader read,
    List<TomSecretsApproverPublicKey> keys,
  ) async {
    if (!_waiting.values.any((w) => w.code != null)) return;
    for (final record in read(service.host, TomSecretsSignedKind.approval)) {
      final waiting = _waiting.values
          .where((w) => w.code != null && w.code == record['code'])
          .firstOrNull;
      if (waiting == null || !_ours(record['host'])) continue;
      if (await tomSecretsAcceptedBy(
            TomSecretsSignedLabels.approval,
            record,
            keys,
            realm: service.trust.realm,
          ) ==
          null) {
        continue;
      }
      _answer(
        waiting,
        TomSecretsApprovalAnswer(
          decision: record['decision']! as String,
          secret: 'ref',
          approver: (record['approver'] as String?) ?? '',
        ),
      );
    }
  }

  static int _subjectRank(String subject) => switch (subject.split(' ').first) {
    'k8s' when subject.contains(' image ') || subject.contains(' exe ') => 4,
    'k8s' => 3,
    'exe-from-extension' || 'exe-from-chain' => 5,
    'exe-from' => 4,
    'tsm-run' || 'tsm-get' || 'tsm-env' => 5,
    'exe' || 'script' || 'exe-token' => 3,
    'folder' => 2,
    'interpreter' => 1,
    _ => 0,
  };

  /// Whether `<parent> => <exe>` ([rest] of an `exe-from` subject) names
  /// [identity]: the executable started by that parent (of kind `exe`
  /// unless [anyKind]: the browser host's grant names its executable
  /// whatever runs it).
  static bool _exeFromMatches(
    String rest,
    TomSecretsIdentity identity, {
    bool anyKind = false,
  }) {
    final cut = rest.indexOf(' => ');
    return cut > 0 &&
        (anyKind || identity.kind == 'exe') &&
        identity.exe == rest.substring(cut + 4) &&
        identity.parent?['exe'] == rest.substring(0, cut);
  }

  static bool _under(String path, String folder) {
    final f = folder.endsWith('/') || folder.endsWith(r'\')
        ? folder
        : '$folder${path.contains(r'\') ? r'\' : '/'}';
    return path.startsWith(f);
  }

  /// Whether [subject] names [identity]; [complete] identities only for
  /// anything but a plain executable. The browser host is named only by a
  /// grant of its extension (`exe-from-extension`): a grant of the browser
  /// alone, or of the host's executable, never covers an extension
  /// (protocol.md decision 64).
  static bool subjectMatches(
    String subject,
    TomSecretsIdentity identity, {
    String? clientTokenId,
  }) {
    final space = subject.indexOf(' ');
    if (space < 0) return false;
    final kind = subject.substring(0, space);
    final rest = subject.substring(space + 1);
    // A function at the gateway: only a `gateway` grant names it, and a
    // `gateway` grant names nothing else (L-B, protocol.md 6.30).
    if (identity.gateway case final subject?) {
      return kind == 'gateway' && rest == subject;
    }
    if (kind == 'gateway') return false;
    // A client in a pod: only a `k8s` grant names it, and a `k8s` grant
    // names nothing else (K-A, protocol.md 7.3).
    if (identity.pod case final pod?) {
      return kind == 'k8s' &&
          (TomSecretsPodSubject.parse(subject)?.matches(pod, identity.exe) ??
              false);
    }
    if (kind == 'k8s') return false;
    // A client in a Docker container: only a `docker` grant names it, and a
    // `docker` grant names nothing else (D-A, protocol.md 7.3).
    if (identity.container case final c?) {
      return kind == 'docker' &&
          (TomSecretsDockerSubject.parse(subject)?.matches(c, identity.exe) ??
              false);
    }
    if (kind == 'docker') return false;
    if (tomSecretsIsBrowserHostIdentity(identity) &&
        kind != 'exe-from-extension') {
      return false;
    }
    // The service's own tsm hands the values on: only a grant naming who
    // receives them covers it, never one of tsm itself, its folder or its
    // parent (tsm_vuln7); a helper's call only a helper's grant.
    if (identity.productTsm &&
        !(tomSecretsIsHelperCall(identity)
            ? const {'exe-from-chain', 'exe-from'}.contains(kind)
            : const {'tsm-run', 'tsm-get', 'tsm-env'}.contains(kind))) {
      return false;
    }
    // A run with a profile only a grant naming that profile's plan covers.
    if (kind == 'tsm-run' && identity.profile != null) return false;
    switch (kind) {
      case 'tsm-env':
        // `tsm-env <digest> <tsm> => <cwd> => <command> => <arguments>`.
        final cut = rest.indexOf(' ');
        if (cut <= 0 || !identity.productTsm) return false;
        final parts = rest.substring(cut + 1).split(' => ');
        if (parts.length < 4) return false;
        return identity.args.isNotEmpty &&
            const {'env', 'run'}.contains(identity.args.first) &&
            identity.profileDigest == rest.substring(0, cut) &&
            identity.exe == parts[0] &&
            identity.cwd == parts[1] &&
            identity.command == parts[2] &&
            identity.args.join(' ') == parts.sublist(3).join(' => ');
      case 'tsm-run':
        // `tsm-run <tsm> => <cwd> => <command> => <arguments>`.
        final parts = rest.split(' => ');
        if (parts.length < 4 || !identity.productTsm) return false;
        return identity.args.isNotEmpty &&
            identity.args.first == 'run' &&
            identity.exe == parts[0] &&
            identity.cwd == parts[1] &&
            identity.command == parts[2] &&
            identity.args.join(' ') == parts.sublist(3).join(' => ');
      case 'tsm-get':
        // `tsm-get <launcher> => <caller> => <tsm>`.
        final parts = rest.split(' => ');
        if (parts.length != 3 || !identity.productTsm) return false;
        return identity.args.isNotEmpty &&
            identity.args.first == 'get' &&
            !tomSecretsIsHelperCall(identity) &&
            (identity.launcherExe ?? '-') == parts[0] &&
            identity.caller == parts[1] &&
            identity.exe == parts[2];
      case 'exe-from-extension':
        // `exe-from-extension <extension> <parent> => <exe>`: the browser
        // host started by that browser for that extension.
        final cut = rest.indexOf(' ');
        if (cut <= 0) return false;
        final named = TomSecretsBrowserExtension.parse(rest.substring(0, cut));
        return named != null &&
            named == tomSecretsBrowserExtensionOf(identity) &&
            _exeFromMatches(rest.substring(cut + 1), identity, anyKind: true);
      case 'exe':
        return identity.kind == 'exe' && identity.exe == rest;
      case 'exe-from':
        // A helper call whose launcher was read is named only with it
        // (`exe-from-chain`): a grant of the tool alone, written before,
        // would cover the tool run by any program.
        if (tomSecretsIsHelperCall(identity) && identity.launcherExe != null) {
          return false;
        }
        return _exeFromMatches(rest, identity);
      case 'exe-from-chain':
        // `exe-from-chain <launcher> => <parent> => <exe>`.
        final cut = rest.indexOf(' => ');
        return cut > 0 &&
            identity.launcherExe == rest.substring(0, cut) &&
            _exeFromMatches(rest.substring(cut + 4), identity);
      case 'script':
        return identity.kind == 'script' &&
            rest == '${identity.interpreter} ${identity.script}';
      case 'interpreter':
        return identity.interpreter == rest;
      case 'folder':
        final target = identity.script ?? identity.exe;
        final interpreter = identity.interpreter;
        if (interpreter != null && rest.endsWith(' $interpreter')) {
          final folder = rest.substring(
            0,
            rest.length - interpreter.length - 1,
          );
          if (_under(target, folder)) return true;
        }
        return _under(target, rest);
      case 'exe-token':
        // The grant's executable and the token the connection's hello
        // carried; without the token it is the bare executable.
        final cut = rest.lastIndexOf(' ');
        return cut > 0 &&
            clientTokenId != null &&
            identity.exe == rest.substring(0, cut) &&
            rest.substring(cut + 1) == clientTokenId;
      default:
        return false;
    }
  }

  static int _secretRank(String secret, TomSecretsAccessRequest item) =>
      _secretRankOf(secret, item.reference, item.resolution.entry.store);

  static int _secretRankOf(String secret, String reference, String store) {
    if (secret == 'all') return 1;
    if (secret.startsWith('store ')) {
      return store == secret.substring(6) ? 2 : 0;
    }
    return _canonical(reference) == secret ? 3 : 0;
  }

  /// The file a pin of [subject] names for [identity]: for `tsm run` the
  /// command it starts, for `tsm get` its caller (tsm_vuln7).
  static String _pinnedFile(String subject, TomSecretsIdentity identity) =>
      switch (subject.split(' ').first) {
        'script' || 'folder' => identity.script ?? identity.exe,
        'tsm-run' || 'tsm-env' => identity.command ?? identity.exe,
        'tsm-get' => identity.caller ?? identity.exe,
        _ => identity.exe,
      };

  /// The grant that decides [item], or null: the most specific subject, then
  /// the most specific secret; `never` beats `allow` at equal rank. A pinned
  /// grant whose file changed does not decide.
  Future<TomSecretsGrant?> match(
    TomSecretsIdentity identity,
    TomSecretsAccessRequest item, {
    String? clientTokenId,
    TomSecretsSshUse? ssh,
    Set<TomSecretsDevelopmentRelaxation> relaxations = const {},
  }) async {
    if (ssh != null) return _matchSsh(identity, item, ssh);
    return _matchSecret(
      identity,
      (secret) => _secretRank(secret, item),
      clientTokenId: clientTokenId,
      relaxations: relaxations,
    );
  }

  /// **[D]** The grant that decides a generation of [reference] in [store]
  /// for [identity] (protocol.md 5.10): the grant that would decide a value
  /// request of it, by the same ranks.
  Future<TomSecretsGrant?> matchReference(
    TomSecretsIdentity identity,
    String reference,
    String store, {
    String? clientTokenId,
    Set<TomSecretsDevelopmentRelaxation> relaxations = const {},
  }) => _matchSecret(
    identity,
    (secret) => _secretRankOf(secret, reference, store),
    clientTokenId: clientTokenId,
    relaxations: relaxations,
  );

  Future<TomSecretsGrant?> _matchSecret(
    TomSecretsIdentity identity,
    int Function(String secret) rankOf, {
    String? clientTokenId,
    Set<TomSecretsDevelopmentRelaxation> relaxations = const {},
  }) async {
    TomSecretsGrant? best;
    var bestRank = -1;
    for (final g in grants) {
      if (!identity.complete &&
          !(g.subject.startsWith('exe ') &&
              const TomSecretsInterpreters().ruleFor(identity.exe) == null)) {
        // Arguments or working directory unread: only a plain executable's
        // grant is no guess.
        continue;
      }
      if (!subjectMatches(g.subject, identity, clientTokenId: clientTokenId)) {
        continue;
      }
      final secretRank = rankOf(g.secret);
      if (secretRank == 0) continue;
      final rank = _subjectRank(g.subject) * 10 + secretRank;
      if (rank > bestRank ||
          (rank == bestRank &&
              g.decision == 'never' &&
              best?.decision != 'never')) {
        if (g.allows && !await _pinHolds(g, identity, relaxations)) {
          continue;
        }
        best = g;
        bestRank = rank;
      }
    }
    return best;
  }

  /// The agent grant (`ssh-key ...`) that decides the ssh-agent's use of
  /// [item]'s key: the most specific subject, then the most specific key
  /// (the key, its vault, all), then a grant limited to the destination
  /// before one for any host; `never` beats `allow` at equal rank. A grant
  /// limited to hosts decides only for a request bound to one of them, and a
  /// forwarded request only an `allow` that permits forwarding.
  Future<TomSecretsGrant?> _matchSsh(
    TomSecretsIdentity identity,
    TomSecretsAccessRequest item,
    TomSecretsSshUse ssh,
  ) async {
    TomSecretsGrant? best;
    var bestRank = -1;
    for (final g in grants) {
      final secret = TomSecretsSshGrantSecret.parse(g.secret);
      if (secret == null || !secret.valid) continue;
      if (!identity.complete &&
          !(g.subject.startsWith('exe ') &&
              const TomSecretsInterpreters().ruleFor(identity.exe) == null)) {
        continue;
      }
      if (!subjectMatches(g.subject, identity)) continue;
      final secretRank = _secretRank(secret.target, item);
      if (secretRank == 0) continue;
      if (secret.hosts.isNotEmpty &&
          !secret.hosts.contains(ssh.hostKeyFingerprint)) {
        continue;
      }
      if (ssh.forwarded && g.allows && !secret.forward) continue;
      final rank =
          _subjectRank(g.subject) * 100 +
          secretRank * 10 +
          (secret.hosts.isEmpty ? 0 : 1);
      if (rank > bestRank ||
          (rank == bestRank &&
              g.decision == 'never' &&
              best?.decision != 'never')) {
        if (g.allows && !await _pinHolds(g, identity)) continue;
        best = g;
        bestRank = rank;
      }
    }
    return best;
  }

  /// What the grants of [identity] cover without asking (protocol.md 5.5):
  /// an entry is covered when, among the grants whose subject names the
  /// client, the most specific one for the entry (subject, then secret:
  /// its reference, its store, `all`) is `allow`; `never` beats `allow` at
  /// equal rank, and a pinned grant whose file changed does not count. A
  /// reference grant names the entry its reference resolves to ([entryOf]).
  @override
  Future<TomSecretsCoverage> coverage(
    TomSecretsIdentity identity, {
    String? clientTokenHash,
    required ({String store, String uuid})? Function(String reference) entryOf,
  }) async {
    final tokenId = clientTokenHash == null
        ? null
        : service.trust.clientTokenIdOf(clientTokenHash);
    final mine = <(TomSecretsGrant, int, ({String store, String uuid})?)>[];
    for (final g in grants) {
      if (!identity.complete &&
          !(g.subject.startsWith('exe ') &&
              const TomSecretsInterpreters().ruleFor(identity.exe) == null)) {
        continue;
      }
      if (!subjectMatches(g.subject, identity, clientTokenId: tokenId)) {
        continue;
      }
      if (g.allows && !g.unitHolds(identity)) continue;
      if (g.allows && !await _pinHolds(g, identity)) continue;
      final secret = g.secret;
      final named = secret == 'all' || secret.startsWith('store ')
          ? null
          : entryOf(secret);
      mine.add((g, _subjectRank(g.subject), named));
    }
    (TomSecretsGrant?, int) decide(String store, String uuid) {
      TomSecretsGrant? best;
      var bestRank = -1;
      for (final (g, subjectRank, named) in mine) {
        final secretRank = g.secret == 'all'
            ? 1
            : g.secret.startsWith('store ')
            ? (g.secret.substring(6) == store ? 2 : 0)
            : (named != null && named.store == store && named.uuid == uuid
                  ? 3
                  : 0);
        if (secretRank == 0) continue;
        final rank = subjectRank * 10 + secretRank;
        if (rank > bestRank ||
            (rank == bestRank &&
                g.decision == 'never' &&
                best?.decision != 'never')) {
          best = g;
          bestRank = rank;
        }
      }
      return (best, bestRank);
    }

    bool covers(String store, String uuid) =>
        decide(store, uuid).$1?.allows ?? false;

    // An allow grant naming the entry by its reference decides it.
    bool named(String store, String uuid) {
      final (best, rank) = decide(store, uuid);
      return (best?.allows ?? false) && rank % 10 == 3;
    }

    return TomSecretsCoverage(
      covers: covers,
      named: named,
      hasAllowGrant: mine.any((m) => m.$1.allows),
    );
  }

  /// Whether [g]'s pin holds for [identity]. A request of development
  /// secrets ([relaxations]) may skip parts: `tsm-run-command` a `tsm run`
  /// grant's pin on its command, `folder-pin` the folder beside the
  /// program (its file is still compared, and the folder as it is now is
  /// what is recorded, so a strict request later compares it whole).
  Future<bool> _pinHolds(
    TomSecretsGrant g,
    TomSecretsIdentity identity, [
    Set<TomSecretsDevelopmentRelaxation> relaxations = const {},
  ]) async {
    final pin = g.pin;
    // A pod's grant pins its image digest, not a file on this node; one
    // naming a Sigstore signer holds only for an image that signer signed.
    if (g.subject.startsWith('k8s ')) {
      final signer = _podSignerOfGrant(g);
      if (signer == null) return true;
      final pod = identity.pod;
      final image = pod?.image;
      final digest = pod?.imageDigest;
      if (image == null || digest == null) return false;
      return await imageSignatures?.signedBy(image, digest, signer) ?? false;
    }
    // A Docker container's grant pins its image in its subject, never a
    // file on this host (D-A).
    if (g.subject.startsWith('docker ')) return true;
    if (pin is TomSecretsPinOff) return true;
    // A signer (protocol.md 7.3): any build its signer signed, the
    // signature checked here; nothing recorded.
    if (pin is TomSecretsPinSigner) {
      return codeSigning.satisfies(
        _pinnedFile(g.subject, identity),
        pin.kind,
        pin.value,
      );
    }
    if (relaxations.contains(TomSecretsDevelopmentRelaxation.tsmRunCommand) &&
        (g.subject.startsWith('tsm-run ') ||
            g.subject.startsWith('tsm-env '))) {
      return true;
    }
    final current = tomSecretsPinnedState(
      _pinnedFile(g.subject, identity),
      hashes,
      canWrite: canWriteFolder,
    );
    // A group's grant on a member (protocol.md 6.31): the pin its approvers
    // wrote into the group's key file, so a fresh member trusts nothing at
    // its first use.
    final groupGrant = _isGroupGrant(g);
    final groupPin = groupGrant
        ? (service as TomSecretsGroupMemberHost).groupPin(g.id)
        : null;
    final local = service.trust.pins[g.id];
    if (groupPin != null && current != null && local != groupPin) {
      final byGroup = pin.check(recorded: groupPin, current: current);
      if (byGroup.accepted && byGroup.record == null) return true;
    }
    // The next version approved ahead (`grants.prepare`, protocol.md 7.3):
    // recorded as the pin at its first request.
    if (current != null && await _takeNext(g, identity, current)) {
      return true;
    }
    final recorded = local ?? groupPin;
    if (recorded == null &&
        groupGrant &&
        service.securityProfileId == TomSecretsSecurityProfile.production.id) {
      // No approver wrote its pin: asked, never trusted at first use (a
      // development profile keeps first use).
      return false;
    }
    if (relaxations.contains(TomSecretsDevelopmentRelaxation.folderPin) &&
        recorded != null &&
        current != null) {
      String own(String state) => state.split(' folder:').first;
      final check = pin.check(recorded: own(recorded), current: own(current));
      if (check.record != null ||
          (check.accepted && own(recorded) != own(current))) {
        service.trust.pins[g.id] = current;
        await service.writeTrust();
      }
      return check.accepted;
    }
    // A pin recorded before the folder was pinned (the file's hash alone):
    // the folder as it is now is recorded at this first use (tsm_vuln8).
    if (recorded != null &&
        !recorded.contains(' ') &&
        current != null &&
        current.startsWith('$recorded folder:')) {
      service.trust.pins[g.id] = current;
      await service.writeTrust();
      return true;
    }
    if (recorded == null) {
      // First use on this host: the hash it was granted for (DP-18).
      if (current == null) return false;
      service.trust.pins[g.id] = current;
      await service.writeTrust();
      return true;
    }
    final check = pin.check(recorded: recorded, current: current);
    if (check.record != null) {
      service.trust.pins[g.id] = check.record!;
      await service.writeTrust();
    }
    if (!check.accepted &&
        current != null &&
        await _takeRelease(g, identity, recorded: recorded, current: current)) {
      return true;
    }
    return check.accepted;
  }

  /// **[D]** The next version approved ahead for [g] (`grants.prepare`,
  /// protocol.md 7.3), this host's own (`nextPins`) or its approvers' in
  /// its key file: when the program as it is now ([current]) is that
  /// version (the whole state where the folder is pinned too, else the
  /// file's hash), it becomes the grant's recorded pin, the host's own
  /// entry goes, and it is audited (`next_version`). Whether it was.
  Future<bool> _takeNext(
    TomSecretsGrant g,
    TomSecretsIdentity identity,
    String current,
  ) async {
    final own = service.trust.nextPins[g.id];
    final s = service;
    final next =
        own ??
        (s is TomSecretsReleaseHost
            ? (s as TomSecretsReleaseHost).hostKeysNextPin(g.id)
            : null);
    if (next == null) return false;
    final matches = current.contains(' folder:')
        ? next == current
        : next.split(' folder:').first == current;
    if (!matches) return false;
    service.trust.pins[g.id] = current;
    service.trust.nextPins.remove(g.id);
    await service.writeTrust();
    service.log.info('next_version_taken', {'grantId': g.id});
    service.audit?.add(
      TomSecretsAuditRecord(
        time: service.now,
        host: service.host,
        identity: identity.toJson(),
        refs: [
          'program: ${_pinnedFile(g.subject, identity)}',
          'state: $current',
          'approved: ${own != null ? 'here' : 'key file'}',
        ],
        outcome: 'next_version',
        grantId: g.id,
      ),
    );
    return true;
  }

  /// **[D]** A pod's grant pinned to another image digest ([g], found by
  /// `_imageChanged`), carried to the image the pod runs now: approved
  /// ahead (`grants.prepare` with the digest, this host's or its key
  /// file's), recorded before (an image pin taken), or named by an image
  /// release statement (protocol.md 6.31) whose `previousHash` is the
  /// grant's digest (or the image pin recorded). The new digest is
  /// recorded as the grant's image pin and audited (`next_version` or
  /// `release`). Whether it holds.
  Future<bool> _takeImage(
    TomSecretsGrant g,
    TomSecretsIdentity identity,
  ) async {
    final pod = identity.pod;
    final digest = pod?.imageDigest;
    if (pod == null || digest == null) return false;
    final granted = TomSecretsPodSubject.parse(g.subject)?.imageDigest;
    if (granted == null) return false;
    final recorded = service.trust.pins[g.id] ?? granted;
    if (recorded == digest) return true;
    final s = service;
    final next =
        service.trust.nextPins[g.id] ??
        (s is TomSecretsReleaseHost
            ? (s as TomSecretsReleaseHost).hostKeysNextPin(g.id)
            : null);
    String? release;
    String? version;
    String? releaseKey;
    if (next != digest) {
      final image = pod.image;
      if (s is! TomSecretsReleaseHost || image == null) return false;
      final repository = tomSecretsImageRepository(image);
      final now = service.now;
      final r = (s as TomSecretsReleaseHost).releases
          .where(
            (r) =>
                !r.key.expiredAt(now) &&
                r.carriesImage(
                  repository: repository,
                  recorded: recorded,
                  current: digest,
                ),
          )
          .firstOrNull;
      if (r == null) return false;
      release = r.id;
      version = r.version;
      releaseKey = r.key.keyId;
    }
    service.trust.pins[g.id] = digest;
    service.trust.nextPins.remove(g.id);
    await service.writeTrust();
    service.log.info(release == null ? 'next_version_taken' : 'release_taken', {
      'grantId': g.id,
      'release': ?release,
    });
    service.audit?.add(
      TomSecretsAuditRecord(
        time: service.now,
        host: service.host,
        identity: identity.toJson(),
        refs: [
          'image: ${pod.image ?? ''}',
          'digest: $digest',
          if (release != null) ...[
            'version: $version',
            'release: $release',
            'releaseKey: $releaseKey',
          ],
        ],
        outcome: release == null ? 'next_version' : 'release',
        grantId: g.id,
      ),
    );
    return true;
  }

  /// **[D]** A pinned grant whose program changed, carried to the new
  /// version by a release statement of the group's release keys
  /// (protocol.md 6.31): the statement's program and platform this one, in
  /// its key's scope, naming the recorded version (when it names one) and
  /// the program as it is now. The new state is recorded as the grant's pin
  /// and audited (`release`); nothing else of the grant changes. Whether
  /// one carried it.
  Future<bool> _takeRelease(
    TomSecretsGrant g,
    TomSecretsIdentity identity, {
    required String recorded,
    required String current,
  }) async {
    final s = service;
    if (s is! TomSecretsReleaseHost) return false;
    final releases = (s as TomSecretsReleaseHost).releases;
    if (releases.isEmpty) return false;
    final path = _pinnedFile(g.subject, identity);
    final platform = tomSecretsReleasePlatform();
    final now = service.now;
    for (final r in releases) {
      if (r.key.expiredAt(now)) continue;
      if (!r.carries(
        path: path,
        platform: platform,
        recorded: recorded,
        current: current,
      )) {
        continue;
      }
      service.trust.pins[g.id] = current;
      await service.writeTrust();
      service.log.info('release_taken', {
        'grantId': g.id,
        'release': r.id,
        'version': r.version,
        'releaseKey': r.key.keyId,
      });
      service.audit?.add(
        TomSecretsAuditRecord(
          time: now,
          host: service.host,
          identity: identity.toJson(),
          refs: [
            'program: $path',
            'version: ${r.version}',
            'release: ${r.id}',
            'releaseKey: ${r.key.keyId}',
          ],
          outcome: 'release',
          grantId: g.id,
        ),
      );
      return true;
    }
    return false;
  }

  // ── Deciding a request ──────────────────────────────────────────────────

  String _keyOf(TomSecretsIdentity i) => '${i.kind}|${i.exe}|${i.script}';

  /// **[D]** For a client in a pod that no grant names: an allowing grant
  /// of its service account covering [item] that is pinned to another image
  /// digest, or null.
  TomSecretsGrant? _imageChanged(
    TomSecretsIdentity identity,
    TomSecretsAccessRequest item,
  ) {
    if (identity.container case final c?) {
      // A Docker container: a grant of its Compose service pinned to
      // another image (D-A).
      for (final g in grants) {
        final subject = TomSecretsDockerSubject.parse(g.subject);
        if (g.allows &&
            subject != null &&
            subject.imageDigest != null &&
            subject.imageDigest != c.imageDigest &&
            subject.namesServiceOf(c) &&
            (subject.exe == null || subject.exe == identity.exe) &&
            _secretRank(g.secret, item) > 0) {
          return g;
        }
      }
      return null;
    }
    final pod = identity.pod;
    if (pod == null) return null;
    for (final g in grants) {
      final subject = TomSecretsPodSubject.parse(g.subject);
      if (g.allows &&
          subject != null &&
          (_podSignerOfGrant(g) != null ||
              (subject.imageDigest != null &&
                  subject.imageDigest != pod.imageDigest)) &&
          subject.namesAccountOf(pod) &&
          (subject.exe == null || subject.exe == identity.exe) &&
          _secretRank(g.secret, item) > 0) {
        return g;
      }
    }
    return null;
  }

  /// **[D]** Whether a client in a pod may use the node service (K-A,
  /// protocol.md 6.29): a grant of any decision names its service account.
  /// True for a client in no pod.
  bool podAdmitted(TomSecretsIdentity identity) {
    final pod = identity.pod;
    if (pod == null) return true;
    return grants.any(
      (g) =>
          TomSecretsPodSubject.parse(g.subject)?.namesAccountOf(pod) ?? false,
    );
  }

  /// **[D]** Whether a client in a Docker container may use the host's
  /// containers' socket (D-A, protocol.md 6.34): a grant of any decision
  /// names its Compose service. True for a client in no container.
  bool containerAdmitted(TomSecretsIdentity identity) {
    final c = identity.container;
    if (c == null) return true;
    return grants.any(
      (g) =>
          TomSecretsDockerSubject.parse(g.subject)?.namesServiceOf(c) ?? false,
    );
  }

  /// **[D]** The reason a client in a pod or a container is refused before
  /// any grant is matched (`pod`, `container`), or null.
  String? admissionRefusal(TomSecretsIdentity identity) =>
      !podAdmitted(identity)
      ? 'pod'
      : !containerAdmitted(identity)
      ? 'container'
      : null;

  @override
  Future<List<TomSecretsAccess>> check(TomSecretsAccessBatch batch) async {
    if (batch.ssh != null) return [await _checkSsh(batch)];
    final identity = batch.identity;
    if (admissionRefusal(identity) case final reason?) {
      // No grant names its service account or Compose service: refused
      // without a prompt.
      final refused = [
        for (final _ in batch.items) TomSecretsAccessDenied(reason),
      ];
      _auditBatch(batch, refused);
      return refused;
    }
    final clientTokenId = await _clientTokenOf(batch);
    final decisions = List<TomSecretsAccess?>.filled(batch.items.length, null);
    final open = <int>[];
    final confirm = <int>[];
    String? confirmGrant;
    for (var i = 0; i < batch.items.length; i++) {
      final grant = await match(
        identity,
        batch.items[i],
        clientTokenId: clientTokenId,
        relaxations: batch.relaxations,
      );
      if (grant == null) {
        if (_imageChanged(identity, batch.items[i]) case final pinned?) {
          // A grant of its service account pinned to another image: the
          // pod's image changed (K-A, protocol.md 7.3). Approved ahead or
          // named by an image release (6.31): it holds for the new image;
          // else refused, no prompt.
          if (pinned.allows &&
              pinned.decision == 'allow' &&
              pinned.unitHolds(identity) &&
              await _takeImage(pinned, identity)) {
            _lastUsed[pinned.id] = DateTime.now().toUtc();
            decisions[i] = TomSecretsAccessAllowed(grantId: pinned.id);
            continue;
          }
          decisions[i] = TomSecretsAccessDenied('image', grantId: pinned.id);
          continue;
        }
        open.add(i);
      } else if (grant.allows && !grant.unitHolds(identity)) {
        // Pinned to a systemd unit the program does not run in now: the
        // same program started outside its unit (protocol.md 7.3).
        decisions[i] = TomSecretsAccessDenied('unit', grantId: grant.id);
      } else {
        _lastUsed[grant.id] = DateTime.now().toUtc();
        if (grant.decision == 'confirm') {
          // Allowed, but confirmed at each use (tsm_vuln6); the value read
          // right after a pick is the pick's (the service's own once).
          confirm.add(i);
          confirmGrant ??= grant.id;
          continue;
        }
        decisions[i] = grant.allows
            ? TomSecretsAccessAllowed(grantId: grant.id)
            : TomSecretsAccessDenied('never', grantId: grant.id);
      }
    }
    if (open.isNotEmpty && batch.timeout == Duration.zero) {
      // A request that may not wait (`timeoutMs` 0; a gateway function's
      // `wait: false`, protocol.md 6.30): refused at once, no prompt.
      for (final i in open) {
        decisions[i] = const TomSecretsAccessDenied('approval_needed');
      }
    } else if (open.isNotEmpty && !batch.wait) {
      // [D] A request that asks not to wait (`wait: false`, protocol.md
      // 5.6): answered at once; the prompt still goes to the approvers,
      // answered without the client (Always writes the grant the next
      // request finds), its own timeout closing it.
      final asked = [for (final i in open) batch.items[i]];
      unawaited(
        _ask(
          TomSecretsAccessBatch(
            identity: batch.identity,
            client: batch.client,
            items: batch.items,
            clientTokenHash: batch.clientTokenHash,
            relaxations: batch.relaxations,
            purpose: batch.purpose,
            fingerprint: batch.fingerprint,
          ),
          asked,
        ).then<void>((_) {}, onError: (Object e) {
          service.log.error('approval_failed', e);
        }),
      );
      for (final i in open) {
        decisions[i] = const TomSecretsAccessDenied('approval_needed');
      }
    } else if (open.isNotEmpty) {
      final answers = await _ask(batch, [for (final i in open) batch.items[i]]);
      for (var k = 0; k < open.length; k++) {
        decisions[open[k]] = answers[k];
      }
    }
    if (confirm.isNotEmpty && !batch.wait) {
      // A grant confirmed at each use cannot confirm a request that does
      // not wait: refused at once, no prompt (nothing would be kept).
      for (final i in confirm) {
        decisions[i] = const TomSecretsAccessDenied('approval_needed');
      }
    } else if (confirm.isNotEmpty) {
      final answers = await _ask(
        batch,
        [for (final i in confirm) batch.items[i]],
        confirmOnly: true,
        grantId: confirmGrant,
      );
      for (var k = 0; k < confirm.length; k++) {
        decisions[confirm[k]] = answers[k];
      }
    }
    final result = decisions.cast<TomSecretsAccess>();
    _auditBatch(batch, result);
    return result;
  }

  /// An ssh-agent request (part-os-integration, DP-49): a `never` grant
  /// refuses; a forwarded request without an agent grant that permits
  /// forwarding is refused without a prompt; an `allow` grant answers, but
  /// a forwarded request, or a key or vault that asks for it, is confirmed
  /// each time (`confirmOnly`); without a grant the approvers are asked.
  /// A listing ([TomSecretsSshUse.listing]) only consults the grants.
  Future<TomSecretsAccess> _checkSsh(TomSecretsAccessBatch batch) async {
    final ssh = batch.ssh!;
    final item = batch.items.single;
    final grant = await match(batch.identity, item, ssh: ssh);
    if (ssh.listing) {
      return grant?.decision == 'never'
          ? TomSecretsAccessDenied('never', grantId: grant!.id)
          : TomSecretsAccessAllowed(grantId: grant?.id);
    }
    final TomSecretsAccess decision;
    if (grant?.decision == 'never') {
      decision = TomSecretsAccessDenied('never', grantId: grant!.id);
    } else if (grant != null && !grant.unitHolds(batch.identity)) {
      decision = TomSecretsAccessDenied('unit', grantId: grant.id);
    } else if (ssh.forwarded && grant == null) {
      decision = const TomSecretsAccessDenied('forwarding');
    } else if (grant != null &&
        !ssh.forwarded &&
        !ssh.confirm &&
        grant.decision != 'confirm') {
      decision = TomSecretsAccessAllowed(grantId: grant.id);
    } else {
      decision = (await _ask(
        batch,
        [item],
        confirmOnly: grant != null,
        grantId: grant?.id,
      )).single;
    }
    if (grant != null) _lastUsed[grant.id] = DateTime.now().toUtc();
    _auditBatch(batch, [decision]);
    return decision;
  }

  void _auditBatch(TomSecretsAccessBatch batch, List<TomSecretsAccess> out) {
    final audit = service.audit;
    if (audit == null) return;
    for (var i = 0; i < out.length; i++) {
      final d = out[i];
      // The metrics (protocol.md 6.32): the outcome and what decided,
      // never the reference.
      service.metrics.approval(
        switch (d) {
          TomSecretsAccessAllowed() => 'allowed',
          TomSecretsAccessDenied(:final kind, :final reason) =>
            kind == 'denied' ? 'denied:$reason' : kind,
        },
        switch (d) {
          TomSecretsAccessAllowed(approver: _?) => 'approver',
          TomSecretsAccessAllowed(grantId: _?) ||
          TomSecretsAccessDenied(grantId: _?) => 'grant',
          _ => 'none',
        },
      );
      audit.add(
        TomSecretsAuditRecord(
          time: DateTime.now().toUtc(),
          host: service.host,
          identity: batch.identity.toJson(),
          refs: [_canonical(batch.items[i].reference)],
          outcome: switch (d) {
            TomSecretsAccessAllowed() => 'allowed',
            TomSecretsAccessDenied(:final kind, :final reason) =>
              kind == 'denied' ? 'denied:$reason' : kind,
          },
          grantId: switch (d) {
            TomSecretsAccessAllowed(:final grantId) => grantId,
            TomSecretsAccessDenied(:final grantId) => grantId,
          },
          approver: switch (d) {
            TomSecretsAccessAllowed(:final approver) => approver,
            _ => null,
          },
          entries: [
            tomSecretsUuidHex(batch.items[i].resolution.entry.entry.uuid),
          ],
          ssh: batch.ssh?.toJson(),
          purpose: batch.purpose,
          fingerprint: batch.fingerprint,
        ),
      );
    }
  }

  Future<List<TomSecretsAccess>> _ask(
    TomSecretsAccessBatch batch,
    List<TomSecretsAccessRequest> items, {
    bool confirmOnly = false,
    String? grantId,
    List<Map<String, Object?>>? pick,
    String? url,
    bool browser = false,
    bool passkey = false,
    Map<String, Object?>? passkeyCreate,
    Map<String, Object?>? generate,
  }) async {
    final identity = batch.identity;
    final answers = generate != null ? 1 : items.length;
    List<TomSecretsAccess> all(TomSecretsAccess a) => [
      for (var i = 0; i < answers; i++) a,
    ];
    if (!identity.complete) {
      return all(const TomSecretsAccessDenied('unidentifiable'));
    }
    // The pod image's signer, read before the prompt is built (protocol.md
    // 6.31): the registry asked once, the answer cached.
    final podSigner = await _podSignerOf(identity);
    final key = _keyOf(identity);
    final now = DateTime.now();
    // Development secrets may relax the prompts' limits: no hold-back after
    // refusals, no cap on prompts per program, a longer wait.
    final relaxedPrompts = batch.relaxations.contains(
      TomSecretsDevelopmentRelaxation.prompts,
    );
    final held = relaxedPrompts ? null : _heldBack[key];
    if (held != null && held.isAfter(now)) {
      return Future.value(
        all(
          TomSecretsAccessDenied(
            'held_back',
            kind: 'rate_limited',
            details: {'retryAfterMs': held.difference(now).inMilliseconds},
          ),
        ),
      );
    }
    final refs = [for (final i in items) _canonical(i.reference)]..sort();
    // One pending prompt per identity and reference: a repeat joins it.
    for (final w in _waiting.values) {
      final wRefs = [for (final i in w.items) _canonical(i.reference)]..sort();
      if (passkeyCreate == null &&
          w.passkeyCreate == null &&
          generate == null &&
          w.generate == null &&
          w.passkey == passkey &&
          w.key == key &&
          _sameList(wRefs, refs) &&
          w.confirmOnly == confirmOnly &&
          (w.pick == null) == (pick == null) &&
          w.browser == browser &&
          (w.batch.ssh == null) == (batch.ssh == null)) {
        _progress(batch, w);
        return w.done.future;
      }
    }
    if (!relaxedPrompts &&
        _waiting.values.where((w) => w.key == key).length >= 3) {
      return Future.value(
        all(
          const TomSecretsAccessDenied(
            'too_many_prompts',
            kind: 'rate_limited',
            details: {'retryAfterMs': 10000},
          ),
        ),
      );
    }
    final approvalId = 'a-${_nextApproval++}';
    final connected = service.hasLocalApprover || _links.isNotEmpty;
    final code = connected
        ? null
        : tomSecretsApprovalCode(service.host, approvalId, identity.toJson(), [
            for (final i in items) i.reference,
            if (generate case {'ref': final String ref}) ref,
          ]);
    final waiting = _Waiting(
      approvalId,
      batch,
      items,
      key,
      code,
      confirmOnly: confirmOnly,
      grantId: grantId,
      pick: pick,
      url: url,
      browser: browser,
      passkey: passkey,
      passkeyCreate: passkeyCreate,
      generate: generate,
      pinned: _measuredPins(identity),
      signer: _signerOf(identity),
      podSigner: podSigner,
    );
    _waiting[approvalId] = waiting;
    var limit = connected
        ? service.settings.approvalTimeout
        : service.settings.codeTimeout;
    if (relaxedPrompts && limit < tomSecretsDevelopmentApprovalTimeout) {
      limit = tomSecretsDevelopmentApprovalTimeout;
    }
    if (connected && batch.timeout != null && batch.timeout! < limit) {
      limit = batch.timeout!;
    }
    waiting.since = service.now;
    if (code != null) {
      waiting.expires = waiting.since.add(limit);
      service.waitingChanged();
    }
    waiting.timer = Timer(limit, () {
      _close(
        waiting,
        connected ? 'timeout' : 'no_approver',
        all(
          connected
              ? const TomSecretsAccessDenied('timeout', kind: 'timeout')
              : const TomSecretsAccessDenied('no_approver'),
        ),
      );
    });
    final event = waiting.event(
      service.host,
      profile: service.securityProfileId,
    );
    service.emitToApprovers(event);
    for (final link in _links) {
      unawaited(link.session.send(event));
    }
    _progress(batch, waiting);
    service.log.info('approval_needed', {
      'approvalId': approvalId,
      'refs': refs.length,
      'code': code != null,
    });
    return waiting.done.future;
  }

  /// Asks the approvers to pick one of the logins of [batch] (its items,
  /// in the order of [candidates]) for a developer-tool helper's `match`
  /// with `pick` (protocol.md 5.5, part-os-integration: "several are listed
  /// by the app's approval prompt for the user to pick, and the pick is
  /// remembered in the grant"). Answers the index picked and who picked it,
  /// or null when the
  /// user refused, nobody answered in time, or no approver is connected (a
  /// pick needs the app; there is no approval code for it). Audited.
  Future<({int index, String? approver})?> askPick(
    TomSecretsAccessBatch batch,
    List<Map<String, Object?>> candidates,
    String url,
  ) async {
    if (!service.hasLocalApprover && _links.isEmpty) return null;
    final answers = await _ask(batch, batch.items, pick: candidates, url: url);
    _auditBatch(batch, answers);
    final index = answers.indexWhere((a) => a is TomSecretsAccessAllowed);
    if (index < 0) return null;
    return (
      index: index,
      approver: (answers[index] as TomSecretsAccessAllowed).approver,
    );
  }

  /// Asks the approvers whether the browser host may have the logins of the
  /// page [url] (its [batch] items, `<store>/~<uuid>`), for the browser
  /// host's `match` that no grant covers (protocol.md 5.5, DP-44). Items a
  /// grant decides are answered by it; the others go to one prompt
  /// (`approval_needed` with `browser` and `url`). Answers each item's
  /// decision, or null when no approver is connected (no approval code:
  /// a list in a page cannot wait for one). Audited.
  Future<List<TomSecretsAccess>?> askBrowser(
    TomSecretsAccessBatch batch,
    String url, {
    bool passkey = false,
  }) async {
    if (!service.hasLocalApprover && _links.isEmpty) return null;
    final decisions = List<TomSecretsAccess?>.filled(batch.items.length, null);
    final open = <int>[];
    for (var i = 0; i < batch.items.length; i++) {
      final grant = await match(batch.identity, batch.items[i]);
      if (grant == null) {
        open.add(i);
      } else {
        decisions[i] = grant.decision == 'allow'
            ? TomSecretsAccessAllowed(grantId: grant.id)
            : TomSecretsAccessDenied('never', grantId: grant.id);
      }
    }
    if (open.isNotEmpty) {
      final answers = await _ask(
        batch,
        [for (final i in open) batch.items[i]],
        url: url,
        browser: true,
        passkey: passkey,
      );
      for (var k = 0; k < open.length; k++) {
        decisions[open[k]] = answers[k];
      }
    }
    final result = decisions.cast<TomSecretsAccess>();
    _auditBatch(batch, result);
    return result;
  }

  /// **[C]** Asks the approvers to confirm a new passkey for [userName] at
  /// [rpId] that the browser host's page [url] creates (protocol.md 5.8,
  /// `approval_needed` with `passkeyCreate` and `confirmOnly`): answered
  /// once or never, nothing written. [vaults] are the vaults that may take
  /// it, [home] the one holding the site, if any; without it, among several
  /// vaults, the approver picks one. Answers the approver and the vault
  /// picked, or the reason it is not made: `no_approver` (none connected: a
  /// page cannot wait for an approval code), `refused`, `timeout`.
  Future<({String? approver, String? refusal, String? store})> askPasskeyCreate(
    TomSecretsAccessBatch batch, {
    required String url,
    required String rpId,
    required String userName,
    List<String> vaults = const [],
    String? home,
  }) async {
    if (!service.hasLocalApprover && _links.isEmpty) {
      return (approver: null, refusal: 'no_approver', store: null);
    }
    final answers = await _ask(
      batch,
      const [],
      confirmOnly: true,
      url: url,
      passkeyCreate: {
        'rpId': rpId,
        'userName': userName,
        'url': url,
        'vaults': vaults,
        'home': ?home,
      },
    );
    final answer = answers.firstOrNull;
    if (answer is TomSecretsAccessAllowed) {
      return (approver: answer.approver, refusal: null, store: answer.store);
    }
    return (
      approver: null,
      refusal: answer is TomSecretsAccessDenied ? answer.reason : 'timeout',
      store: null,
    );
  }

  /// **[D]** Decides a generated entry (protocol.md 5.10): a `never` grant
  /// of the reference refuses it; in a development vault on a device whose
  /// profile relaxes its checks an `allow` grant decides it; every other
  /// generation is confirmed by an approver ([_askGenerate]), or with
  /// `wait` false or a timeout of 0 answered `approval_needed` at once, no
  /// prompt.
  @override
  Future<TomSecretsAccess> decideGeneration(
    TomSecretsAccessBatch batch,
    TomSecretsGenerationAsk ask,
  ) async {
    final grant = await matchReference(
      batch.identity,
      ask.reference,
      ask.store,
      clientTokenId: await _clientTokenOf(batch),
      relaxations: batch.relaxations,
    );
    if (grant != null && !grant.allows) {
      return TomSecretsAccessDenied('never', grantId: grant.id);
    }
    if (grant != null && ask.development) {
      return TomSecretsAccessAllowed(grantId: grant.id);
    }
    if (!batch.wait || batch.timeout == Duration.zero) {
      return const TomSecretsAccessDenied('approval_needed');
    }
    return _askGenerate(batch, ask.prompt);
  }

  /// **[D]** Decides a requested entry's `entry.request` or `entry.state`
  /// (protocol.md 5.11) by the grant that would decide a value request of
  /// [reference]: `allow` allows it, `never` refuses it (`never`), none
  /// refuses it (`not_granted`); never a prompt.
  @override
  Future<TomSecretsAccess> decideEntryRequest(
    TomSecretsAccessBatch batch, {
    required String reference,
    required String store,
  }) async {
    final grant = await matchReference(
      batch.identity,
      reference,
      store,
      clientTokenId: await _clientTokenOf(batch),
      relaxations: batch.relaxations,
    );
    if (grant == null) return const TomSecretsAccessDenied('not_granted');
    if (!grant.allows) {
      return TomSecretsAccessDenied('never', grantId: grant.id);
    }
    return TomSecretsAccessAllowed(grantId: grant.id);
  }

  /// **[D]** Asks the approvers to confirm an entry a program generates
  /// (protocol.md 5.10, `approval_needed` with `generate` and
  /// `confirmOnly`): answered once or never, nothing written as a grant.
  /// Without a connected approver the request waits with an approval code,
  /// as a value request does. Answers the decision: allowed (with the
  /// approver), or denied with its reason (`refused`, `timeout`,
  /// `no_approver`, `bad_token`, `held_back`, `too_many_prompts`, ...).
  Future<TomSecretsAccess> _askGenerate(
    TomSecretsAccessBatch batch,
    Map<String, Object?> generate,
  ) async {
    final answers = await _ask(
      batch,
      const [],
      confirmOnly: true,
      generate: generate,
    );
    return answers.firstOrNull ??
        const TomSecretsAccessDenied('abandoned', kind: 'locked');
  }

  void _progress(TomSecretsAccessBatch batch, _Waiting w) =>
      batch.onProgress?.call({'pending': 'approval', 'approvalCode': ?w.code});

  void _close(_Waiting w, String outcome, List<TomSecretsAccess> answer) {
    if (w.done.isCompleted) return;
    w.timer?.cancel();
    _waiting.remove(w.approvalId);
    w.done.complete(answer);
    if (w.code != null) service.waitingChanged();
    final event = {
      'op': 'approval_closed',
      'approvalId': w.approvalId,
      'outcome': outcome,
    };
    service.emitToApprovers(event);
    for (final link in _links) {
      unawaited(link.session.send(event));
    }
    if (outcome == 'denied') {
      final key = w.key;
      final now = DateTime.now();
      final recent = (_refusals[key] ??= [])
        ..add(now)
        ..removeWhere((t) => now.difference(t) > const Duration(minutes: 10));
      if (recent.length >= 3) {
        final until = now.add(const Duration(minutes: 10));
        _heldBack[key] = until;
        recent.clear();
        service.emitToApprovers({
          'op': 'rate_limited',
          'identity': w.batch.identity.toJson(),
          'until': until.toUtc().toIso8601String(),
        });
      }
    }
    service.log.info('approval_closed', {
      'approvalId': w.approvalId,
      'outcome': outcome,
    });
  }

  /// Ends every waiting request (`abandoned`, the client gets `locked`):
  /// the service locked.
  void abandonAll() {
    for (final w in [..._waiting.values]) {
      _close(w, 'abandoned', [
        for (final _ in w.items)
          const TomSecretsAccessDenied('abandoned', kind: 'locked'),
      ]);
    }
  }

  // ── Answers ─────────────────────────────────────────────────────────────

  /// Answers the prompt [approvalId] (`approve`). A lasting decision from
  /// this device ([lasting]) is written as a grant signed with its approver
  /// key; one from a remote approver comes as its own signed grant over the
  /// link. Throws [StateError] for an unknown or ended prompt and
  /// [ArgumentError] for a malformed answer.
  Future<void> approve(
    String approvalId,
    TomSecretsApprovalAnswer answer, {
    bool lasting = true,
  }) async {
    final w = _waiting[approvalId];
    if (w == null) throw StateError('no prompt $approvalId');
    if (w.pick != null) {
      await _answerPick(w, answer, lasting: lasting);
      return;
    }
    if (w.passkeyCreate != null) {
      // A new passkey: this one only, nothing written as a grant. Without
      // a home among several vaults the approver names the vault.
      if (answer.decision == 'once') {
        final vaults = (w.passkeyCreate!['vaults'] as List?)?.cast<String>();
        final home = w.passkeyCreate!['home'] as String?;
        final store = answer.store;
        if (store != null && !(vaults ?? const []).contains(store)) {
          throw ArgumentError('$store is no vault this passkey may go into');
        }
        if (store == null && home == null && (vaults?.length ?? 0) > 1) {
          throw ArgumentError('a new passkey without a home names its store');
        }
        _close(w, 'approved', [
          TomSecretsAccessAllowed(approver: answer.approver, store: store),
        ]);
      } else if (answer.decision == 'never') {
        _close(w, 'denied', [const TomSecretsAccessDenied('refused')]);
      } else {
        throw ArgumentError('a new passkey is answered once or never');
      }
      return;
    }
    if (w.confirmOnly) {
      // A confirmation: this signature only, nothing written.
      if (answer.decision != 'once' && answer.decision != 'never') {
        throw ArgumentError('a confirmation is answered once or never');
      }
      _answer(w, answer);
      return;
    }
    if (!tomSecretsPromptDecisions.contains(answer.decision) ||
        !const ['ref', 'store', 'all'].contains(answer.secret) ||
        (answer.decision == 'folder' && answer.folder == null)) {
      throw ArgumentError('decision, secret and folder');
    }
    if (answer.decision == 'confirm' &&
        (w.browser || answer.clientToken != null)) {
      throw ArgumentError(
        'confirm answers a client\'s prompt, not a browser\'s or a token\'s',
      );
    }
    if (w.browser && answer.decision == 'folder') {
      throw ArgumentError('a browser prompt is answered once, always or never');
    }
    final token = answer.clientToken;
    if (token != null &&
        (answer.decision != 'always' || !w.wantsToken || !lasting)) {
      throw ArgumentError(
        'a client token answers an always of a request '
        'that asked for one',
      );
    }
    String? tokenId;
    if (token != null) tokenId = await _recordToken(token);
    if (lasting && answer.decision != 'once') {
      await _writeGrants(w, answer, clientTokenId: tokenId);
    }
    _answer(w, answer);
  }

  /// A pick prompt's answer: `once` or `always` with the login picked
  /// (`always` from this device writes a grant for that login's reference,
  /// so the next `match` answers it without asking), or `never` (nothing
  /// picked, nothing written).
  Future<void> _answerPick(
    _Waiting w,
    TomSecretsApprovalAnswer answer, {
    required bool lasting,
  }) async {
    if (answer.decision == 'never') {
      _close(w, 'denied', [
        for (final _ in w.items) const TomSecretsAccessDenied('refused'),
      ]);
      return;
    }
    final index = w.pick!.indexWhere((c) => c['entryId'] == answer.pick);
    if (!const ['once', 'always', 'confirm'].contains(answer.decision) ||
        index < 0) {
      throw ArgumentError(
        'a pick is answered once, always or confirm with a login',
      );
    }
    final item = w.items[index];
    if (lasting && answer.decision != 'once') {
      await addGrant({
        'host': service.host,
        'subject': tomSecretsGrantSubject(w.batch.identity, answer),
        'secret': _canonical(item.reference),
        'decision': answer.decision == 'confirm' ? 'confirm' : 'allow',
        'pin': 'off',
      });
    }
    _close(w, 'approved', [
      for (var i = 0; i < w.items.length; i++)
        i == index
            ? TomSecretsAccessAllowed(approver: answer.approver)
            : const TomSecretsAccessDenied('not_picked'),
    ]);
  }

  void _answer(_Waiting w, TomSecretsApprovalAnswer answer) {
    final allowed = answer.decision != 'never';
    _close(w, allowed ? 'approved' : 'denied', [
      for (var i = 0; i < w.answers; i++)
        allowed
            ? TomSecretsAccessAllowed(
                approver: answer.approver,
                clientToken: answer.clientToken,
                grantId: w.grantId,
              )
            : const TomSecretsAccessDenied('refused'),
    ]);
  }

  // ── Client tokens (protocol.md 7.4, DP-20) ──────────────────────────────

  /// Records the client token [token] (base64 of 32 bytes) an approver
  /// issued: only its hash. Returns its id. Throws [ArgumentError] for a
  /// token that is not 32 bytes.
  Future<String> _recordToken(String token) async {
    final List<int> bytes;
    try {
      bytes = base64.decode(token);
    } on FormatException {
      throw ArgumentError('the client token is not base64');
    }
    if (bytes.length != 32) {
      throw ArgumentError('a client token is 32 bytes');
    }
    final hash = tomSecretsClientTokenHash(bytes);
    final id = tomSecretsClientTokenId(hash);
    service.trust.clientTokens[id] ??= TomSecretsClientTokenRecord(
      hash: hash,
      created: DateTime.now().toUtc(),
    );
    await service.writeTrust();
    return id;
  }

  /// The token id the batch's connection brought, recording the identity
  /// it came with (the first one, and the last when it changes).
  Future<String?> _clientTokenOf(TomSecretsAccessBatch batch) async {
    final hash = batch.clientTokenHash;
    if (hash == null) return null;
    final id = service.trust.clientTokenIdOf(hash);
    if (id == null) return null;
    final record = service.trust.clientTokens[id]!;
    final identity = batch.identity.toJson();
    record.lastSeen = DateTime.now().toUtc();
    final changed = jsonEncode(record.lastIdentity) != jsonEncode(identity);
    record.firstIdentity ??= identity;
    record.lastIdentity = identity;
    if (changed) await service.writeTrust();
    return id;
  }

  /// The token id of an `exe-token` [subject], or null.
  static String? _tokenIdOf(String subject) => subject.startsWith('exe-token ')
      ? subject.substring(subject.lastIndexOf(' ') + 1)
      : null;

  /// Drops the token records no `exe-token` grant of this host names any
  /// more (a revoked or removed grant invalidates its token).
  Future<void> _pruneTokens() async {
    final named = {for (final g in grants) ?_tokenIdOf(g.subject)};
    final before = service.trust.clientTokens.length;
    service.trust.clientTokens.removeWhere((id, _) => !named.contains(id));
    if (service.trust.clientTokens.length != before) {
      await service.writeTrust();
    }
  }

  Future<void> _writeGrants(
    _Waiting w,
    TomSecretsApprovalAnswer a, {
    String? clientTokenId,
  }) async {
    final identity = w.batch.identity;
    final subject = clientTokenId == null
        ? tomSecretsGrantSubject(
            identity,
            a,
            browser: w.browser,
            podSigner: w.podSigner,
          )
        : 'exe-token ${identity.exe} $clientTokenId';
    final secrets = tomSecretsGrantSecrets(
      a,
      refs: [for (final i in w.items) _canonical(i.reference)],
      stores: [for (final i in w.items) i.resolution.entry.store],
      ssh: w.batch.ssh?.toJson(),
    );
    // Scripts are pinned by default, executables by path only (DP-18);
    // development secrets relaxing `pins` are not pinned unless asked.
    // A pod's grant pins its image digest, never a file (K-A).
    final pin = identity.contained
        ? 'off'
        : _resolvePin(a.pin, w.signer?.toJson()) ??
              (identity.kind == 'script' &&
                      !w.batch.relaxations.contains(
                        TomSecretsDevelopmentRelaxation.pins,
                      )
                  ? 'hash'
                  : 'off');
    for (final secret in secrets) {
      final grant = await addGrant({
        'host': service.host,
        'subject': subject,
        'secret': secret,
        'decision': switch (a.decision) {
          'never' => 'never',
          'confirm' => 'confirm',
          _ => 'allow',
        },
        'pin': pin,
        if (a.unit && a.decision != 'never') 'unit': ?identity.unit,
      }, save: false);
      if (pin != 'off' && tomSecretsParseSignerPin(pin) == null) {
        final state = tomSecretsPinnedState(
          _pinnedFile(subject, identity),
          hashes,
          canWrite: canWriteFolder,
        );
        if (state != null) service.trust.pins[grant['id']! as String] = state;
      }
    }
    await service.savePrimary();
    await service.writeTrust();
  }

  static String _newId(String prefix) {
    final r = Random.secure();
    return '$prefix-${List.generate(8, (_) => r.nextInt(256).toRadixString(16).padLeft(2, '0')).join()}';
  }

  /// Runs [change] on where [host]'s grants are kept: a server's key file
  /// (written at once), else the primary's group ([save]: the primary
  /// saved after it).
  Future<void> _withStore(
    String host,
    Future<void> Function(TomSecretsGrantStore store) change, {
    bool save = true,
  }) async {
    if (service.isServerHost(host)) {
      await service.changeServerGrants(host, change);
      return;
    }
    final primary = service.primary;
    if (primary == null) throw StateError('locked');
    await change(TomSecretsGrantsGroup(primary));
    if (save) await service.savePrimary();
  }

  /// Adds a grant ([spec]: `host`, `subject`, `secret`, `decision`, `pin?`,
  /// `unit?`: the systemd unit it holds in, protocol.md 7.3) signed by this
  /// device (`grants.add`); for this host it applies at once.
  /// A server's grant goes into its key file ([into]: the store of a change
  /// already running there). Returns the signed grant.
  Future<Map<String, Object?>> addGrant(
    Map<String, Object?> spec, {
    bool save = true,
    TomSecretsGrantStore? into,
  }) async {
    final grant = await signGrant(spec);
    if (_held.containsKey(grant['id'])) return grant;
    await storeGrants(spec['host']! as String, [grant], save: save, into: into);
    return grant;
  }

  /// Signs the grant [spec] (as [addGrant] takes it) with this device's
  /// approver key, without keeping it anywhere yet: [storeGrants] keeps it.
  /// On a server in server mode a grant of its own is held at once
  /// (protocol.md 6.11) and sent to its approvers. A paired host's lasting
  /// answer is signed first, sent over the approval link, then stored, so
  /// the host has it before a server's key file is written (seconds).
  Future<Map<String, Object?>> signGrant(Map<String, Object?> spec) async {
    final primary = service.primary;
    // Server mode (protocol.md 6.11): a lasting answer given on the server
    // itself holds for it until its approvers write it into its key file;
    // it writes nothing, and grants no other host.
    final held = primary == null && service.serverMode;
    if (primary == null && (!held || spec['host'] != service.host)) {
      throw StateError(held ? 'server_mode' : 'locked');
    }
    final key = await service.trust.approverKey();
    final created = service.now;
    final grant = await key.signObject(TomSecretsSignedLabels.grant, {
      'id': _newId('g'),
      'host': spec['host'],
      'subject': spec['subject'],
      'secret': spec['secret'],
      'decision': spec['decision'],
      'created': created.toIso8601String(),
      'pin': ?spec['pin'],
      'approver': service.trust.device,
      // Every grant ends (protocol.md 7.3); one in use is signed again. A
      // shorter end where the request named one (a sync exception).
      'expires':
          spec['expires'] ??
          created.add(tomSecretsGrantLifetime).toIso8601String(),
      'unit': ?tomSecretsGrantUnit(spec),
    }, realm: service.trust.realm);
    if (held) {
      _pending
        ..removeWhere((p) => p.id == grant['id'])
        ..add(TomSecretsGrant._(grant, key.keyId));
      // Its approvers write it into the key file (protocol.md 6.11); sent
      // again until the key file brings it.
      _held[grant['id']! as String] = grant;
      _sendToApprovers({'op': 'held', 'grant': grant});
      service.log.info('grant_held', {'grantId': grant['id']});
    }
    return grant;
  }

  /// Keeps [grants] of [host], signed by [signGrant]: in a server's key
  /// file (one write), else in the primary's group ([save]: the primary
  /// saved after them); [into] is the store of a change already running.
  Future<void> storeGrants(
    String host,
    List<Map<String, Object?>> grants, {
    bool save = true,
    TomSecretsGrantStore? into,
  }) async {
    if (grants.isEmpty) return;
    void writeAll(TomSecretsGrantStore store) {
      for (final grant in grants) {
        store.write(host, TomSecretsSignedKind.grant, grant);
      }
    }

    if (into != null) {
      writeAll(into);
    } else {
      await _withStore(host, (store) async => writeAll(store), save: save);
    }
    final keyId = (await service.trust.approverKey()).keyId;
    for (final grant in grants) {
      if (host == service.host) _grants.add(TomSecretsGrant._(grant, keyId));
      service.log.info('grant_added', {
        'host': host,
        'grantId': grant['id'],
        'decision': grant['decision'],
      });
    }
  }

  /// Answers [request], one of the requests [host] published for its
  /// approvers (protocol.md 7.5, the approval watch), from this device: a
  /// lasting decision as grants signed by this device's approver key, as
  /// for its own prompts; every decision as an approval record for the
  /// request's code (`tsm-approval-v1`), which [host] takes at its next
  /// refresh and which answers the waiting request. Approval records of
  /// [host] older than two hours are removed. One write of the primary.
  /// Throws [ArgumentError] for a malformed answer or request.
  Future<void> answerPublished(
    String host,
    Map<String, Object?> request,
    TomSecretsApprovalAnswer a,
  ) async {
    if (service.primary == null) throw StateError('locked');
    if (!tomSecretsPromptDecisions.contains(a.decision) ||
        !const ['ref', 'store', 'all'].contains(a.secret) ||
        (a.decision == 'folder' && a.folder == null)) {
      throw ArgumentError('decision, secret and folder');
    }
    final code = request['approvalCode'];
    final identityJson = request['identity'];
    if (code is! String || identityJson is! Map) {
      throw ArgumentError('a published request names its code and program');
    }
    // One write: a server's key file, else the primary.
    await _withStore(host, (group) async {
      await _answerPublishedInto(group, host, code, identityJson, request, a);
    });
    service.log.info('published_answered', {
      'host': host,
      'approvalId': request['approvalId'],
      'decision': a.decision,
    });
  }

  Future<void> _answerPublishedInto(
    TomSecretsGrantStore group,
    String host,
    String code,
    Map identityJson,
    Map<String, Object?> request,
    TomSecretsApprovalAnswer a,
  ) async {
    if (a.decision != 'once') {
      final identity = TomSecretsIdentity.fromJson(
        identityJson.cast<String, Object?>(),
      );
      final refs = [for (final r in request['refs'] as List? ?? const []) '$r'];
      final stores = [
        for (final r in request['resolved'] as List? ?? const [])
          '${(r as Map)['store']}',
      ];
      final ssh = request['ssh'];
      final secrets = tomSecretsGrantSecrets(
        a,
        refs: refs,
        stores: stores,
        ssh: ssh is Map ? ssh.cast<String, Object?>() : null,
      );
      final subject = tomSecretsGrantSubject(
        identity,
        a,
        podSigner: request['podSigner'] as String?,
      );
      // A group's grant holds on every member: only for the program by its
      // hash (protocol.md 6.28); a pod's by its image digest, never a file
      // (K-A).
      final pin = identity.contained
          ? 'off'
          : a.pin == 'signer'
          ? _resolvePin('signer', request['signer'])
          : a.grantHost != null
          ? 'hash'
          : a.pin ?? (identity.kind == 'script' ? 'hash' : 'off');
      // A group grant's pin is the member's measured state of the file it
      // names, written into the group's key file (protocol.md 6.31); a
      // grant the group holds already for it gets the pin, not a twin.
      final pinned = request['pinned'];
      final pinState = a.grantHost != null && pin == 'hash' && pinned is Map
          ? pinned[_pinnedFile(subject, identity)]
          : null;
      final pins = group is TomSecretsHostKeysGrants && group.keys.isGroup
          ? group
          : null;
      final writer = service.trust.device;
      for (final secret in secrets) {
        if (pinState is String && pins != null && a.decision != 'never') {
          final decision = a.decision == 'confirm' ? 'confirm' : 'allow';
          final twin = group
              .read(a.grantHost!, TomSecretsSignedKind.grant)
              .where(
                (o) =>
                    o['host'] == a.grantHost &&
                    o['subject'] == subject &&
                    o['secret'] == secret &&
                    o['decision'] == decision &&
                    o['pin'] == 'hash',
              )
              .firstOrNull;
          if (twin != null) {
            pins.setPin('${twin['id']}', pinState, by: writer, at: service.now);
            continue;
          }
          final grant = await addGrant({
            'host': a.grantHost!,
            'subject': subject,
            'secret': secret,
            'decision': decision,
            'pin': pin,
            if (a.unit) 'unit': ?identity.unit,
          }, into: group);
          pins.setPin('${grant['id']}', pinState, by: writer, at: service.now);
          continue;
        }
        await addGrant({
          'host': a.grantHost ?? host,
          'subject': subject,
          'secret': secret,
          'decision': switch (a.decision) {
            'never' => 'never',
            'confirm' => 'confirm',
            _ => 'allow',
          },
          'pin': pin,
          if (a.unit && a.decision != 'never') 'unit': ?identity.unit,
        }, into: group);
      }
    }
    final key = await service.trust.approverKey();
    final now = service.now;
    // The records answered their requests long ago: an approval code lives
    // an hour at most.
    for (final old in group.read(host, TomSecretsSignedKind.approval)) {
      final created = DateTime.tryParse('${old['created']}');
      if (created == null ||
          now.difference(created) > const Duration(hours: 2)) {
        group.remove(host, TomSecretsSignedKind.approval, old);
      }
    }
    group.write(
      host,
      TomSecretsSignedKind.approval,
      await key.signObject(TomSecretsSignedLabels.approval, {
        'host': host,
        'code': code,
        'decision': switch (a.decision) {
          'never' => 'never',
          'once' => 'once',
          'folder' => 'folder',
          _ => 'always',
        },
        'approver': service.trust.device,
        'created': now.toIso8601String(),
      }, realm: service.trust.realm),
    );
  }

  /// After this device rotated its approver key (part-key-rotation): signs
  /// again with the new key every grant and revocation this device signed,
  /// in every host's group (its pre-approvals for other hosts included), and
  /// writes the key-change [statement] into the group of every host it
  /// approves for, where a host not connected finds it at its next refresh;
  /// then reads this host's allow list again. Answers how many objects it
  /// signed again. The caller saves the primary.
  Future<int> resignAfterRotation(Map<String, Object?> statement) async {
    final primary = service.primary;
    if (primary == null) throw StateError('locked');
    final key = await service.trust.approverKey();
    final device = service.trust.device;
    final group = TomSecretsGrantsGroup(primary);
    var count = 0;
    for (final host in group.hosts) {
      for (final kind in [
        TomSecretsSignedKind.grant,
        TomSecretsSignedKind.revocation,
      ]) {
        for (final object in group.read(host, kind)) {
          if (object['approver'] != device) continue;
          group.write(
            host,
            kind,
            await key.signObject(
              kind.label,
              {...object}..remove('signatures'),
              realm: service.trust.realm,
            ),
          );
          count++;
        }
      }
    }
    for (final host in service.trust.hosts) {
      group.write(host.host, TomSecretsSignedKind.keyChange, statement);
    }
    await reload();
    service.log.info('resigned', {'objects': count});
    return count;
  }

  /// The grants used since the last write, by id (written by
  /// [flushLastUsed]).
  Map<String, DateTime> get unwrittenLastUse => Map.unmodifiable(_lastUsed);

  // ── Server mode: the approvers keep the grants (protocol.md 6.11) ─────

  /// The grants answered on this server itself (server mode), by id, until
  /// its key file brings them: sent to its approvers, who write them.
  final Map<String, Map<String, Object?>> _held = {};

  /// Sends [message] to every approver connected over the approval link.
  /// Whether an approver is connected over the approval link.
  bool get hasApproverLinks => _links.isNotEmpty;

  /// Sends every connected approver that said how far it holds this
  /// device's audit chain (`auditHave`) what came after it, with the signed
  /// heads (`audit`, protocol.md 7.7).
  Future<void> pushAudit() async {
    for (final peer in [..._links]) {
      try {
        await _sendAudit(peer);
      } on Object catch (e) {
        service.log.info('audit_send_failed', {
          'device': peer.session.peerDevice,
          'error': e.runtimeType.toString(),
        });
      }
    }
  }

  Future<void> _sendAudit(_LinkPeer peer) async {
    final log = service.audit;
    final from = peer.auditSent;
    if (log == null || from == null) return;
    final entries = await log.entriesAfter(from);
    final heads = log.headsAfter(from);
    final newest = heads.isEmpty ? null : heads.last;
    if (entries.isEmpty && identical(newest, peer.auditHeadSent)) return;
    if (entries.isNotEmpty) peer.auditSent = entries.last.seq;
    peer.auditHeadSent = newest;
    await peer.session.send({
      'op': 'audit',
      'host': service.host,
      'entries': [for (final e in entries) e.toJson()],
      'heads': heads,
    });
  }

  /// Sends the approvers connected this host's key file and store states
  /// (`hostState`, protocol.md 9.7): the service calls it when they change.
  void sendHostState() => _sendToApprovers(_hostStateMessage());

  Map<String, Object?> _hostStateMessage() => {
    'op': 'hostState',
    'host': service.host,
    ...service.hostState,
  };

  void _sendToApprovers(Map<String, Object?> message) {
    for (final link in _links) {
      unawaited(
        link.session.send(message).catchError((Object e) {
          service.log.info('link_send_failed', {'op': message['op']});
        }),
      );
    }
  }

  /// Server mode: asks the approvers connected to write the grants held
  /// here and to sign again the grants used since the last ask that end
  /// within [tomSecretsGrantRenewWithin] (`held`, `renew`, protocol.md 6.11);
  /// whether anything was sent. A grant the key file brought is no longer
  /// held, one it renewed no longer due.
  Future<bool> _askApprovers() async {
    _held.removeWhere((id, _) => _grants.any((g) => g.id == id));
    final now = service.now;
    final due = <String>[];
    for (final g in _grants) {
      final at = tomSecretsGrantExpiry(g.object);
      if (_lastUsed.containsKey(g.id) &&
          at != null &&
          at.isAfter(now) &&
          !at.isAfter(now.add(tomSecretsGrantRenewWithin))) {
        due.add(g.id);
      }
    }
    // A use outside the window needs no renewal; one inside is asked for
    // until the key file brings the renewed grant.
    _lastUsed.removeWhere((id, _) => !due.contains(id));
    if (_links.isEmpty || (_held.isEmpty && due.isEmpty)) return false;
    for (final grant in _held.values) {
      _sendToApprovers({'op': 'held', 'grant': grant});
    }
    if (due.isNotEmpty) _sendToApprovers({'op': 'renew', 'grantIds': due});
    service.log.info('approvers_asked', {
      'held': _held.length,
      'renew': due.length,
    });
    return true;
  }

  /// An approver's side of `held` (protocol.md 6.11): the server [host]
  /// granted [grant] itself (signed by its own approver key, as its device
  /// record names it); it goes into the server's key file, unless revoked
  /// there or there already. Whether it was written.
  Future<bool> takeHeldGrant(String host, Map<String, Object?> grant) async {
    final primary = service.primary;
    if (primary == null || !service.isServerHost(host)) return false;
    if (grant['host'] != host || service.trust.host(host) == null) {
      return false;
    }
    final record = TomSecretsDeviceRecords(primary).byDevice(host);
    final hostKey = record?.approverKey;
    if (hostKey == null ||
        await tomSecretsAcceptedBy(TomSecretsSignedLabels.grant, grant, [
              TomSecretsApproverPublicKey.fromJson(hostKey),
            ], realm: service.trust.realm) ==
            null) {
      service.log.info('held_grant_refused', {'host': host});
      return false;
    }
    var wrote = false;
    await service.changeServerGrants(host, (store) async {
      wrote = false;
      final revoked = store
          .read(host, TomSecretsSignedKind.revocation)
          .any((r) => r['grantId'] == grant['id']);
      final there = store
          .read(host, TomSecretsSignedKind.grant)
          .any((g) => g['id'] == grant['id']);
      if (revoked || there) return;
      store.write(host, TomSecretsSignedKind.grant, grant);
      wrote = true;
    });
    if (wrote) {
      service.log.info('held_grant_written', {
        'host': host,
        'grantId': grant['id'],
      });
    }
    return wrote;
  }

  /// An approver's side of `renew` (protocol.md 6.11): signs again, for
  /// another [tomSecretsGrantLifetime], the grants [grantIds] of the server
  /// [host] that end within [tomSecretsGrantRenewWithin] (the server used
  /// them), in its key file; a revoked or ended grant is never renewed.
  /// Answers how many.
  Future<int> renewServerGrants(String host, List<String> grantIds) async {
    if (service.primary == null ||
        !service.isServerHost(host) ||
        service.trust.host(host) == null) {
      return 0;
    }
    final key = await service.trust.approverKey();
    var count = 0;
    await service.changeServerGrants(host, (store) async {
      count = 0;
      final now = service.now;
      final revoked = {
        for (final r in store.read(host, TomSecretsSignedKind.revocation))
          '${r['grantId']}',
      };
      for (final g in store.read(host, TomSecretsSignedKind.grant)) {
        final at = tomSecretsGrantExpiry(g);
        if (!grantIds.contains(g['id']) ||
            revoked.contains(g['id']) ||
            at == null ||
            !at.isAfter(now) ||
            at.isAfter(now.add(tomSecretsGrantRenewWithin))) {
          continue;
        }
        final renewed = {...g}
          ..remove('signatures')
          ..remove('lastUsed')
          ..['approver'] = service.trust.device
          ..['expires'] = now.add(tomSecretsGrantLifetime).toIso8601String();
        store.write(
          host,
          TomSecretsSignedKind.grant,
          await key.signObject(
            TomSecretsSignedLabels.grant,
            renewed,
            realm: service.trust.realm,
          ),
        );
        count++;
      }
    });
    if (count > 0) {
      service.log.info('server_grants_renewed', {
        'host': host,
        'grants': count,
      });
    }
    return count;
  }

  /// Writes the last use of every grant used since the last write into its
  /// entry in the primary vault (the unsigned `lastUsed`, protocol.md 7.3),
  /// in one save; whether it wrote. A grant not in the vault yet (a pending
  /// copy from the link) waits for its vault copy. In server mode the
  /// approvers are asked instead ([_askApprovers]).
  Future<bool> flushLastUsed() async {
    if (service.serverMode) return _askApprovers();
    final primary = service.primary;
    if (_lastUsed.isEmpty || primary == null) return false;
    final group = TomSecretsGrantsGroup(primary);
    final renewed = await _renewUsed(group);
    final written = [
      for (final MapEntry(key: id, value: time) in _lastUsed.entries)
        if (group.setLastUsed(service.host, id, time)) id,
    ];
    if (written.isEmpty && renewed == 0) return false;
    written.forEach(_lastUsed.remove);
    await service.savePrimary();
    service.log.info('last_used_written', {
      'grants': written.length,
      if (renewed > 0) 'renewed': renewed,
    });
    if (renewed > 0) await reload();
    return true;
  }

  /// Signs again, for another [tomSecretsGrantLifetime], every grant of
  /// this host used since the last write that ends within
  /// [tomSecretsGrantRenewWithin], with this device's key (it applies to this
  /// host, which accepts its own key); a revoked grant is never renewed.
  /// Answers how many.
  Future<int> _renewUsed(TomSecretsGrantsGroup group) async {
    final now = service.now;
    bool renewable(Map<String, Object?> g) {
      final at = tomSecretsGrantExpiry(g);
      return at != null &&
          _lastUsed.containsKey(g['id']) &&
          !_revoked.contains(g['id']) &&
          at.isAfter(now) &&
          !at.isAfter(now.add(tomSecretsGrantRenewWithin));
    }

    final due = [
      for (final g in group.read(service.host, TomSecretsSignedKind.grant))
        if (renewable(g)) g,
    ];
    if (due.isEmpty) return 0;
    final key = await service.trust.approverKey();
    for (final g in due) {
      final renewed = {...g}
        ..remove('signatures')
        ..remove('lastUsed')
        ..['approver'] = service.trust.device
        ..['expires'] = now.add(tomSecretsGrantLifetime).toIso8601String();
      group.write(
        service.host,
        TomSecretsSignedKind.grant,
        await key.signObject(
          TomSecretsSignedLabels.grant,
          renewed,
          realm: service.trust.realm,
        ),
      );
    }
    service.log.info('grants_renewed', {'grants': due.length});
    return due.length;
  }

  /// Revokes the grant [grantId] of [host] (`grants.revoke`): a signed
  /// revocation is written and the grant's entry removed.
  Future<void> revokeGrant(String host, String grantId) =>
      revokeGrants([(host: host, grantId: grantId)]);

  /// Revokes the grants [ids] (`grants.revokeMany`) in one write of the
  /// primary: a signed revocation for each, its entry removed, this host's
  /// applied and kept at once, the others sent to their hosts over the
  /// approval link where it is open (else taken at their next refresh);
  /// audited as one action by [by]. Answers each with whether its host took
  /// it already (this host's always).
  Future<List<({String host, String grantId, bool delivered})>> revokeGrants(
    List<({String host, String grantId})> ids, {
    String by = 'admin',
    bool save = true,
  }) async {
    final primary = service.primary;
    if (primary == null) throw StateError('locked');
    if (ids.isEmpty) return const [];
    final key = await service.trust.approverKey();
    final revocations = <Map<String, Object?>>[];
    final own = <String>[];
    final at = service.now.toIso8601String();
    Future<Map<String, Object?>> revocationOf(String host, String grantId) =>
        key.signObject(TomSecretsSignedLabels.revoke, {
          'host': host,
          'grantId': grantId,
          'revoked': at,
          'approver': service.trust.device,
        }, realm: service.trust.realm);
    // The servers' in their key files, one write each; the others in one
    // write of the primary.
    final byServer = <String, List<String>>{};
    final group = TomSecretsGrantsGroup(primary);
    var primaryChanged = false;
    for (final (:host, :grantId) in ids) {
      if (service.isServerHost(host)) {
        byServer.putIfAbsent(host, () => []).add(grantId);
        continue;
      }
      final revocation = await revocationOf(host, grantId);
      revocations.add(revocation);
      group
        ..write(host, TomSecretsSignedKind.revocation, revocation)
        ..remove(host, TomSecretsSignedKind.grant, {'id': grantId});
      primaryChanged = true;
      if (host == service.host) {
        _applyRevocation(grantId);
        own.add(grantId);
      }
    }
    for (final MapEntry(key: host, value: grantIds) in byServer.entries) {
      final signed = [for (final id in grantIds) await revocationOf(host, id)];
      await service.changeServerGrants(host, (store) async {
        for (final r in signed) {
          store
            ..write(host, TomSecretsSignedKind.revocation, r)
            ..remove(host, TomSecretsSignedKind.grant, {'id': r['grantId']});
        }
      });
      revocations.addAll(signed);
    }
    // Kept by the device at once (protocol.md 7.3).
    if (own.isNotEmpty) await service.rememberRevocations(own);
    // [save] false: the caller writes the primary with its own changes, in
    // one write ("This device was compromised").
    if (primaryChanged && save) await service.savePrimary();
    await service.writeTrust();
    final out = <({String host, String grantId, bool delivered})>[];
    for (final r in revocations) {
      final host = r['host']! as String;
      final delivered =
          host == service.host ||
          (save && await service.deliverToHost(host, {'op': 'revoke', ...r}));
      out.add((
        host: host,
        grantId: r['grantId']! as String,
        delivered: delivered,
      ));
    }
    _auditMaintenance('revoke', [
      for (final i in ids) '${i.host}/${i.grantId}',
    ], by);
    service.log.info('grants_revoked', {'grants': ids.length});
    return out;
  }

  /// Rewrites the grants [ids] (`grants.update`) signed by this device:
  /// [decision] `confirm` turns an `allow` grant into one confirmed at each
  /// use; [expires] renews or shortens it (after now, at most a grant's
  /// lifetime ahead). One write of the primary; sent to their hosts over
  /// the approval link where it is open; audited as one action by [by].
  /// Only this host's grants and those of hosts this device approves for:
  /// another host would not accept this device's signature, and its grant
  /// would stop counting. Answers the grants rewritten and those refused
  /// with the reason (`not_found`, `not_approver`, `never`).
  Future<
    ({
      List<({String host, String grantId, bool delivered})> updated,
      List<({String host, String grantId, String reason})> refused,
    })
  >
  updateGrants(
    List<({String host, String grantId})> ids, {
    String? decision,
    DateTime? expires,
    String by = 'admin',
  }) async {
    final primary = service.primary;
    if (primary == null) throw StateError('locked');
    if (decision != null && decision != 'confirm') {
      throw ArgumentError.value(decision, 'decision', 'only confirm');
    }
    if (decision == null && expires == null) {
      throw ArgumentError('a decision or an expiry');
    }
    final now = service.now;
    if (expires != null &&
        (!expires.isAfter(now) ||
            expires.isAfter(now.add(tomSecretsGrantLifetime)))) {
      throw ArgumentError.value(expires, 'expires', 'after now, within a year');
    }
    final key = await service.trust.approverKey();
    final refused = <({String host, String grantId, String reason})>[];
    final written = <Map<String, Object?>>[];
    // Rewrites [grantIds] of [host] in [store]; answers the grants written.
    Future<List<Map<String, Object?>>> rewrite(
      TomSecretsGrantStore store,
      String host,
      List<String> grantIds,
      List<({String host, String grantId, String reason})> refusedHere,
    ) async {
      final out = <Map<String, Object?>>[];
      for (final grantId in grantIds) {
        final g = store
            .read(host, TomSecretsSignedKind.grant)
            .where((g) => g['id'] == grantId)
            .firstOrNull;
        if (g == null) {
          refusedHere.add((host: host, grantId: grantId, reason: 'not_found'));
          continue;
        }
        if (decision != null && g['decision'] == 'never') {
          refusedHere.add((host: host, grantId: grantId, reason: 'never'));
          continue;
        }
        final ends =
            expires ??
            DateTime.tryParse(g['expires'] as String? ?? '') ??
            now.add(tomSecretsGrantLifetime);
        final rewritten = {...g}
          ..remove('signatures')
          ..remove('lastUsed')
          ..['approver'] = service.trust.device
          ..['decision'] = decision ?? g['decision']
          ..['expires'] = ends.toUtc().toIso8601String();
        final signed = await key.signObject(
          TomSecretsSignedLabels.grant,
          rewritten,
          realm: service.trust.realm,
        );
        store.write(host, TomSecretsSignedKind.grant, signed);
        out.add(signed);
      }
      return out;
    }

    final byHost = <String, List<String>>{};
    for (final (:host, :grantId) in ids) {
      if (host != service.host && service.trust.host(host) == null) {
        refused.add((host: host, grantId: grantId, reason: 'not_approver'));
        continue;
      }
      byHost.putIfAbsent(host, () => []).add(grantId);
    }
    final group = TomSecretsGrantsGroup(primary);
    var primaryChanged = false;
    for (final MapEntry(key: host, value: grantIds) in byHost.entries) {
      if (service.isServerHost(host)) {
        // Run again on a newer file: what it decides is the last run's.
        var outcome = (
          written: <Map<String, Object?>>[],
          refused: <({String host, String grantId, String reason})>[],
        );
        await service.changeServerGrants(host, (store) async {
          final refusedHere =
              <({String host, String grantId, String reason})>[];
          outcome = (
            written: await rewrite(store, host, grantIds, refusedHere),
            refused: refusedHere,
          );
        });
        written.addAll(outcome.written);
        refused.addAll(outcome.refused);
        continue;
      }
      final done = await rewrite(group, host, grantIds, refused);
      if (done.isNotEmpty) primaryChanged = true;
      written.addAll(done);
    }
    if (primaryChanged) await service.savePrimary();
    if (written.isNotEmpty) await reload();
    final updated = <({String host, String grantId, bool delivered})>[];
    for (final g in written) {
      final host = g['host']! as String;
      final delivered =
          host == service.host ||
          await service.deliverToHost(host, {'op': 'grant', 'grant': g});
      updated.add((
        host: host,
        grantId: g['id']! as String,
        delivered: delivered,
      ));
    }
    if (written.isNotEmpty) {
      _auditMaintenance(decision != null ? 'confirm' : 'expires', [
        for (final g in written) '${g['host']}/${g['id']}',
      ], by);
    }
    service.log.info('grants_updated', {
      'updated': written.length,
      'refused': refused.length,
    });
    return (updated: updated, refused: refused);
  }

  /// Audits one grant maintenance [action] on [grants] by [by].
  void _auditMaintenance(String action, List<String> grants, String by) =>
      service.audit?.add(
        TomSecretsAuditRecord(
          time: service.now,
          host: service.host,
          identity: {'kind': 'grant-maintenance', 'exe': by},
          refs: [for (final g in grants) '$action: $g'],
          outcome: 'grants_$action',
          approver: service.trust.device,
        ),
      );

  void _applyRevocation(String grantId) {
    _revoked.add(grantId);
    for (final g in grants.where((g) => g.id == grantId)) {
      // Revoking the grant invalidates its client token (protocol.md 7.4).
      final token = _tokenIdOf(g.subject);
      if (token != null) service.trust.clientTokens.remove(token);
    }
    _grants.removeWhere((g) => g.id == grantId);
    _pending.removeWhere((g) => g.id == grantId);
    service.trust.pins.remove(grantId);
  }

  /// The grants of [host], or of every host (`grants.list`), as stored,
  /// each with `accepted` (its signatures verify) and, for this host's, the
  /// last use not written yet.
  Future<List<Map<String, Object?>>> listGrants([
    String? host,
    TomSecretsGrantFilter? filter,
  ]) async {
    final primary = service.primary;
    if (primary == null) return const [];
    final group = TomSecretsGrantsGroup(primary);
    final keys = await service.trust.grantKeys();
    // A server's grants are read from its key file (protocol.md 6.10).
    final servers = <String, TomSecretsGrantStore>{};
    final hosts = <String>{
      if (host != null) host else ...group.hosts,
      if (host == null)
        for (final r in TomSecretsDeviceRecords(primary).list())
          if (r.serverMode && !r.isRevoked) r.device,
    };
    for (final h in hosts) {
      if (!service.isServerHost(h)) continue;
      try {
        final store = await service.readServerGrants(h);
        if (store != null) servers[h] = store;
      } on Object catch (e) {
        service.log.info('server_grants_unread', {
          'host': h,
          'error': e.runtimeType.toString(),
        });
      }
    }
    final all = [
      for (final h in hosts)
        for (final g in (servers[h] ?? group).read(
          h,
          TomSecretsSignedKind.grant,
        ))
          {
            ...g,
            // A use not written yet shows already.
            if (h == service.host && _lastUsed[g['id']] != null)
              'lastUsed': _lastUsed[g['id']]!.toIso8601String(),
            'accepted':
                await tomSecretsAcceptedBy(
                  TomSecretsSignedLabels.grant,
                  g,
                  keys,
                  realm: service.trust.realm,
                ) !=
                null,
            'kind': tomSecretsGrantKindOf(
              g['subject'] as String? ?? '',
              g['secret'] as String? ?? '',
            ).id,
            if (h == service.host) 'pinHolds': ?_pinHoldsNow(g),
          },
    ];
    if (filter == null || filter.isEmpty) return all;
    final devices = filter.needsDevices
        ? {
            for (final r in TomSecretsDeviceRecords(primary).list())
              r.device: TomSecretsGrantDevice(
                r.device,
                addresses: r.addresses,
                labels: r.labels,
              ),
          }
        : const <String, TomSecretsGrantDevice>{};
    return [
      for (final g in all)
        if (filter.matches(
          TomSecretsGrantInfo(g),
          devices: devices,
          now: service.now,
        ))
          g,
    ];
  }

  /// Whether this host's pinned grant [g] still matches the program it
  /// pinned, as its subject names it; null for a grant without a pin, one
  /// not used yet (nothing recorded), or a `folder` grant.
  /// The file a pinned grant of [subject] pins, as its subject names it:
  /// `tsm run`'s command, `tsm get`'s caller, a script, the executable;
  /// null for a folder grant or a subject naming no program.
  String? grantFileOf(String subject) {
    final programs = tomSecretsGrantPrograms(subject);
    if (programs.isEmpty) return null;
    return switch (subject.split(' ').first) {
      'tsm-run' || 'tsm-env' => programs.length >= 3 ? programs[2] : null,
      'tsm-get' => programs.length >= 2 ? programs[programs.length - 2] : null,
      'folder' => null,
      _ => programs.last,
    };
  }

  bool? _pinHoldsNow(Map<String, Object?> g) {
    final pin = g['pin'];
    if (pin == null || pin == 'off') return null;
    final s = service;
    final recorded =
        service.trust.pins[g['id']] ??
        (s is TomSecretsGroupMemberHost
            ? (s as TomSecretsGroupMemberHost).groupPin('${g['id']}')
            : null);
    if (recorded == null) return null;
    final file = grantFileOf(g['subject'] as String? ?? '');
    if (file == null) return null;
    final current = tomSecretsPinnedState(
      file,
      hashes,
      canWrite: canWriteFolder,
    );
    if (current == null) return false;
    try {
      return TomSecretsPin.parse(
        pin,
      ).check(recorded: recorded, current: current).accepted;
    } on FormatException {
      return null;
    }
  }

  // ── Approval codes and tokens ───────────────────────────────────────────

  /// Redeems [token] (`approval.redeem`, protocol.md 9.6): the outcome is
  /// `answered`, `used` (redeemed before) or `bad` (it matches nothing; it
  /// counts against every request waiting with a code, the third ends it
  /// `denied`).
  String redeem(String token) {
    final keys = [for (final a in service.trust.approvers) a.tokenKey];
    final normal = tomSecretsNormalizeCode(token);
    final match = tomSecretsRedeemToken(
      normal,
      waitingCodes,
      keys,
      service.host,
    );
    if (match == null) {
      for (final w in [..._waiting.values]) {
        if (w.code == null) continue;
        if (++w.badTokens >= 3) {
          _close(w, 'denied', [
            for (var i = 0; i < w.answers; i++)
              const TomSecretsAccessDenied('bad_token'),
          ]);
        }
      }
      return 'bad';
    }
    final w = _waiting.values.firstWhere((w) => w.code == match.code);
    if (!w.redeemedTokens.add(normal)) return 'used';
    _answer(
      w,
      TomSecretsApprovalAnswer(
        decision: match.decision,
        secret: 'ref',
        approver: 'token',
      ),
    );
    return 'answered';
  }

  /// The token this device issues for [code] shown on [host] (protocol.md
  /// 9.6, `approval.issue`). Throws [StateError] for a host it does not
  /// approve for.
  String issue(String host, String code, String decision) {
    final recorded = service.trust.host(host);
    if (recorded == null) throw StateError('no host $host');
    return tomSecretsCodeToken(
      recorded.tokenKey,
      host,
      tomSecretsNormalizeCode(code),
      decision,
    );
  }

  // ── The approval link ───────────────────────────────────────────────────

  /// Serves [session] (an approver connected over the approval link): sends
  /// it every waiting prompt, takes its answers, grants, revocations, key
  /// changes and new link keys (protocol.md 9.7).
  ///
  /// An approver that connected under this host's previous link key (a
  /// rotation, `keys.rotate`) is first sent the current one, [linkKey]
  /// (`linkKey {id, device, x25519, mlKem768}`, protocol.md 9.7), before
  /// anything else, so even a short session takes it.
  void addLinkSession(
    TomSecretsLinkSession session, {
    TomLinkPublicKey? linkKey,
  }) {
    final peer = _LinkPeer(session);
    _links.add(peer);
    // [D] The keepalive (protocol.md 9.7): this host pings; an approver
    // that answered once and then falls silent (it slept, its network
    // changed) is dropped, and it opens the link again when it can.
    final keepalive = peer.keepalive = TomSecretsLinkKeepalive(
      session,
      interval: linkKeepalive,
      pings: true,
      onDead: () {
        _links.remove(peer);
        service.log.info('link_peer_silent', {'device': session.peerDevice});
      },
    )..start();
    if (session.underPreviousKey && linkKey != null) {
      unawaited(
        session.send({
          'op': 'linkKey',
          'id': 'host-link-key',
          'device': service.host,
          'x25519': base64.encode(linkKey.x25519),
          'mlKem768': base64.encode(linkKey.mlKem768),
        }),
      );
      service.log.info('link_key_sent', {'device': session.peerDevice});
    }
    for (final event in waitingEvents) {
      unawaited(session.send(event));
    }
    // The key file and stores as they stand (protocol.md 9.7).
    unawaited(session.send(_hostStateMessage()));
    for (final w in _changes.values) {
      if (w.approvers.contains(session.peerDevice)) {
        unawaited(session.send(w.event(service.host)));
      }
    }
    // Server mode: the grants answered here, for the key file.
    for (final grant in _held.values) {
      unawaited(session.send({'op': 'held', 'grant': grant}));
    }
    // The heads of the tsm server realms it reaches (protocol.md 6.21).
    for (final heads in service.storeHeadsMessages()) {
      unawaited(session.send(heads));
    }
    session.messages.listen(
      (m) {
        if (keepalive.heard(m)) return;
        unawaited(_onLinkMessage(peer, m));
      },
      onDone: () {
        keepalive.stop();
        _links.remove(peer);
      },
    );
    service.log.info('link_connected', {'device': session.peerDevice});
  }

  /// Sends [message] to every approver connected over the approval link
  /// (a session that fails is left to end by itself).
  void sendToLinks(Map<String, Object?> message) {
    for (final peer in _links) {
      unawaited(peer.session.send(message).catchError((Object _) {}));
    }
  }

  // ── Device changes (protocol.md 9.4, 9.7) ──────────────────────

  final Map<String, _DeviceChangeWait> _changes = {};

  /// **[C]** The devices that may approve a change of [target]: the
  /// approvers this host recorded at pairing, the device the change is
  /// about left out. None: the change takes the master password instead.
  List<String> deviceChangeApprovers(String target) => [
    for (final a in service.trust.approvers)
      if (a.device != target && a.device != service.host) a.device,
  ];

  /// **[C]** The device changes waiting for an approval, as
  /// `devicechange_needed` events.
  List<Map<String, Object?>> get waitingChanges => [
    for (final w in _changes.values) w.event(service.host),
  ];

  /// **[C]** Asks the approvers of [change] (a device change this host
  /// prepared, `tomSecretsDeviceChange`) over the approval link
  /// (`devicechange_needed`); completes with the change approved and signed
  /// by one of them (checked against the approver key recorded at pairing),
  /// or with a [TomSecretsDeviceChangeRefused] when one refuses or
  /// [cancelDeviceChange] ends it. It waits until then: an approver that is
  /// not connected gets it when it connects.
  Future<Map<String, Object?>> requestDeviceChange(
    Map<String, Object?> change,
  ) {
    final target = change['device']! as String;
    final approvers = deviceChangeApprovers(target);
    if (approvers.isEmpty) {
      throw StateError('no approver for a change of $target');
    }
    final wait = _DeviceChangeWait(change, approvers);
    _changes[change['id']! as String] = wait;
    final event = wait.event(service.host);
    for (final link in _links) {
      if (approvers.contains(link.session.peerDevice)) {
        unawaited(link.session.send(event));
      }
    }
    service.log.info('devicechange_needed', {
      'action': change['action'],
      'approvers': approvers.length,
    });
    return wait.done.future;
  }

  /// **[C]** Ends the waiting device change [id] without carrying it out;
  /// whether one waited.
  bool cancelDeviceChange(String id) {
    final wait = _changes.remove(id);
    if (wait == null) return false;
    wait.done.completeError(const TomSecretsDeviceChangeRefused('cancelled'));
    _closeChange(id, 'cancelled');
    return true;
  }

  void _closeChange(String id, String outcome) {
    final event = {
      'op': 'devicechange_closed',
      'approvalId': id,
      'host': service.host,
      'outcome': outcome,
    };
    for (final link in _links) {
      unawaited(link.session.send(event));
    }
  }

  /// An approver's answer to a device change (`devicechange.answer`): its refusal,
  /// or the change signed by it, accepted when it is the change asked, from
  /// an approver it may come from, signed by the key recorded for it.
  Future<String?> _deviceChangeAnswer(
    String peer,
    Map<String, Object?> m,
  ) async {
    final id = m['approvalId'];
    if (id is! String) return 'no approvalId';
    final wait = _changes[id];
    if (wait == null) return 'no device change $id waits';
    if (!wait.approvers.contains(peer)) return 'not an approver of this change';
    if (m['decision'] == 'never') {
      _changes.remove(id);
      wait.done.completeError(
        TomSecretsDeviceChangeRefused('refused by $peer'),
      );
      _closeChange(id, 'refused');
      service.log.info('devicechange_refused', {});
      return null;
    }
    final signed = (m['change'] as Map?)?.cast<String, Object?>();
    if (signed == null) return 'no change';
    for (final f in const [
      'id',
      'action',
      'device',
      'outerKey',
      'preparedBy',
      'created',
    ]) {
      if (signed[f] != wait.change[f]) return 'not the change asked ($f)';
    }
    if (signed['approver'] != peer ||
        signed['by'] != TomSecretsDeviceChangeBy.device.name) {
      return 'not approved by $peer';
    }
    final problem = await tomSecretsDeviceChangeProblem(
      signed,
      signerKey: service.trust.approver(peer)?.approverKey,
      realm: service.trust.realm,
    );
    if (problem != null) return problem;
    _changes.remove(id);
    wait.done.complete(signed);
    _closeChange(id, 'approved');
    service.log.info('devicechange_approved', {});
    return null;
  }

  /// Closes every approval link.
  Future<void> closeLinks() async {
    for (final l in [..._links]) {
      await l.session.close();
    }
    _links.clear();
  }

  Future<void> _onLinkMessage(_LinkPeer peer, Map<String, Object?> m) async {
    final session = peer.session;
    final id = m['id'];
    Future<void> ok() => session.send({'op': 'ok', 'id': id});
    Future<void> fail(String kind, String message, [String? reason]) =>
        session.send({
          'op': 'error',
          'id': id,
          'kind': kind,
          'message': message,
          if (reason != null) 'details': {'reason': reason},
        });
    try {
      switch (m['op']) {
        // A linked device's heads of the tsm server realms (protocol.md
        // 6.21): compared with this device's.
        case 'storeHeads':
          await service.storeHeadsTake(session.peerDevice, m);
        // How far the approver holds this device's audit chain (protocol.md
        // 7.7): an acknowledgement, and the start of what it is sent next.
        case 'auditHave' when m['seq'] is int:
          final seq = m['seq']! as int;
          await service.auditAcknowledged(session.peerDevice, seq);
          final sent = peer.auditSent;
          peer.auditSent = sent == null || seq > sent ? seq : sent;
          await _sendAudit(peer);
        // The approver's answer to what this host sent it (its new link
        // key): nothing to answer.
        case 'ok' || 'error':
          if (m['id'] == 'host-link-key') {
            service.log.info('link_key_answered', {
              'device': session.peerDevice,
              'op': m['op'],
            });
          }
        case 'approve':
          await approve(
            m['approvalId']! as String,
            TomSecretsApprovalAnswer(
              decision: m['decision']! as String,
              secret: m['secret']! as String,
              folder: m['folder'] as String?,
              pin: m['pin'],
              approver: session.peerDevice,
              pick: m['pick'] as String?,
              store: m['store'] as String?,
            ),
            // A remote approver's lasting decision comes as its own grant.
            lasting: false,
          );
          await ok();
        case 'grant':
          final grant = (m['grant']! as Map).cast<String, Object?>();
          final key = grant['host'] == service.host
              ? await tomSecretsAcceptedBy(
                  TomSecretsSignedLabels.grant,
                  grant,
                  await service.trust.grantKeys(),
                  realm: service.trust.realm,
                )
              : null;
          if (key == null) {
            await fail('denied', 'not accepted', 'refused');
            return;
          }
          // A client token comes with its exe-token grant (protocol.md 7.4,
          // DP-20): the approving device made it, the host keeps its hash.
          final token = m['clientToken'];
          final tokenId = _tokenIdOf((grant['subject'] as String?) ?? '');
          if (token != null) {
            if (token is! String || tokenId == null) {
              await fail(
                'malformed',
                'a token needs an exe-token grant',
                'grant',
              );
              return;
            }
            final List<int> bytes;
            try {
              bytes = base64.decode(token);
            } on FormatException {
              await fail('malformed', 'the token is not base64', 'grant');
              return;
            }
            if (bytes.length != 32 ||
                tomSecretsClientTokenId(tomSecretsClientTokenHash(bytes)) !=
                    tokenId) {
              await fail(
                'denied',
                'the grant does not name this token',
                'refused',
              );
              return;
            }
            await _recordToken(token);
          }
          if (!_revoked.contains(grant['id'])) {
            // A pending local copy until the vault copy arrives.
            _pending
              ..removeWhere((p) => p.id == grant['id'])
              ..add(TomSecretsGrant._(grant, key.keyId));
          }
          // With approvalId, the grant answers that waiting request; its
          // client gets the token.
          final waiting = _waiting[m['approvalId']];
          if (waiting != null) {
            _answer(
              waiting,
              TomSecretsApprovalAnswer(
                decision: grant['decision'] == 'never' ? 'never' : 'always',
                secret: 'ref',
                approver: session.peerDevice,
                clientToken: waiting.wantsToken && token is String
                    ? token
                    : null,
              ),
            );
          }
          await ok();
        case 'revoke':
          final revocation = Map<String, Object?>.from(m)
            ..remove('op')
            ..remove('id');
          final key = revocation['host'] == service.host
              ? await tomSecretsAcceptedBy(
                  TomSecretsSignedLabels.revoke,
                  revocation,
                  await service.trust.grantKeys(),
                  realm: service.trust.realm,
                )
              : null;
          if (key == null) {
            await fail('denied', 'not accepted', 'refused');
            return;
          }
          _applyRevocation(revocation['grantId']! as String);
          await service.rememberRevocations([revocation['grantId']! as String]);
          await service.writeTrust();
          await ok();
        case 'keychange':
          final statement = (m['statement']! as Map).cast<String, Object?>();
          final recorded = service.trust.approver(
            (statement['device'] as String?) ?? '',
          );
          // Taken already (from the vault at a refresh): answered ok, so
          // what follows in the session (the new link key) is taken too.
          if (recorded != null &&
              recorded.device == session.peerDevice &&
              statement['newKeyId'] == recorded.approverKey.keyId) {
            await ok();
            return;
          }
          final newKey = recorded == null
              ? null
              : await tomSecretsAcceptKeyChange(
                  statement,
                  recorded.approverKey,
                  realm: service.trust.realm,
                );
          if (recorded == null || newKey == null) {
            await fail('denied', 'not accepted', 'refused');
            return;
          }
          recorded
            ..approverKey = newKey
            ..approverKeySince = service.now;
          await service.writeTrust();
          await reload();
          await ok();
        // [C] An approver's answer to a device change.
        case 'devicechange.answer':
          final problem = await _deviceChangeAnswer(session.peerDevice, m);
          if (problem != null) {
            await fail('denied', problem, 'refused');
            return;
          }
          await ok();
        // A trusted approver reads and changes this host's device settings
        // (protocol.md 9.7); a change is audited.
        // [D] A confidential VM's escrow (security.md, Measured key
        // release, M2): the slot secret handed to an approver, or taken
        // back, over this authenticated session.
        case 'confidential.escrow' || 'confidential.restore':
          if (service.trust.approver(session.peerDevice) == null) {
            await fail('denied', 'not an approver of this host', 'refused');
            return;
          }
          try {
            if (m['op'] == 'confidential.escrow') {
              final secret = await service.confidentialEscrow(
                '${m['platform']}',
              );
              await session.send({
                'op': 'ok',
                'id': id,
                'slotSecret': base64.encode(secret),
              });
            } else {
              await service.confidentialRestore(
                base64.decode('${m['slotSecret']}'),
              );
              await ok();
            }
          } on TomSecretsConfidentialRefused catch (e) {
            await fail('unsupported', e.message, e.reason);
          }
        case 'settings.get':
          if (service.trust.approver(session.peerDevice) == null) {
            await fail('denied', 'not an approver of this host', 'refused');
            return;
          }
          await session.send({
            'op': 'deviceSettings',
            'id': id,
            ...service.settingsReport(),
          });
        case 'settings.set':
          final approver = session.peerDevice;
          if (service.trust.approver(approver) == null) {
            await fail('denied', 'not an approver of this host', 'refused');
            return;
          }
          final TomSecretsSettingsChange change;
          try {
            change = await service.changeSettings(
              m['device'],
              by: 'link:$approver',
            );
          } on TomSecretsSettingsRefused catch (e) {
            await fail(e.kind, e.message, e.reason);
            return;
          }
          service.audit?.add(
            TomSecretsAuditRecord(
              time: DateTime.now().toUtc(),
              host: service.host,
              identity: {
                'kind': 'approval-link',
                'exe': 'approval link from $approver',
                'device': approver,
              },
              refs: ['settings: ${change.changed.join(', ')}'],
              outcome: 'settings',
              approver: approver,
            ),
          );
          await session.send({
            'op': 'ok',
            'id': id,
            'nextUnlock': change.nextUnlock,
          });
        case 'linkKey':
          final recorded = service.trust.approver(session.peerDevice);
          if (recorded == null || m['device'] != session.peerDevice) {
            await fail('denied', 'not this device', 'refused');
            return;
          }
          recorded
            ..previousLinkKey = recorded.linkKey
            ..linkKey = TomLinkPublicKey(
              base64.decode(m['x25519']! as String),
              base64.decode(m['mlKem768']! as String),
            )
            ..linkKeySince = service.now;
          await service.writeTrust();
          await ok();
        default:
          // Any other message closes the link (protocol.md 9.7).
          await session.close();
      }
    } on StateError catch (e) {
      await fail('not_found', e.message);
    } on Object {
      await fail('malformed', 'the message cannot be read', 'frame');
    }
  }
}

final class _LinkPeer {
  _LinkPeer(this.session);

  final TomSecretsLinkSession session;

  /// Its keepalive (protocol.md 9.7).
  TomSecretsLinkKeepalive? keepalive;

  /// The last entry of this device's audit chain sent to the approver
  /// (null: it has not said how far it holds it yet).
  int? auditSent;

  /// The newest signed head sent to it.
  Map<String, Object?>? auditHeadSent;
}

/// **[C]** A device change that waits for an approval.
final class _DeviceChangeWait {
  _DeviceChangeWait(this.change, this.approvers);

  final Map<String, Object?> change;
  final List<String> approvers;
  final Completer<Map<String, Object?>> done = Completer();

  Map<String, Object?> event(String host) => {
    'op': 'devicechange_needed',
    'approvalId': change['id'],
    'host': host,
    'change': change,
  };
}

/// **[C]** A device change that was not approved: refused by an approver,
/// or cancelled.
final class TomSecretsDeviceChangeRefused implements Exception {
  /// A refusal for [reason].
  const TomSecretsDeviceChangeRefused(this.reason);

  /// Why.
  final String reason;

  @override
  String toString() => 'TomSecretsDeviceChangeRefused: $reason';
}

bool _sameList(List<Object?> a, List<Object?> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

/// **[C]** A device change on a device with no other trusted device to
/// approve it: it takes the master password.
final class TomSecretsDeviceChangeNeedsPassword implements Exception {
  /// The refusal.
  const TomSecretsDeviceChangeNeedsPassword();

  @override
  String toString() =>
      'TomSecretsDeviceChangeNeedsPassword: no other trusted device approves '
      'it; the master password does';
}

/// How long a prompt for development secrets relaxing `prompts` waits at
/// least for an answer (the device's approval timeout when longer).
const Duration tomSecretsDevelopmentApprovalTimeout = Duration(minutes: 10);
