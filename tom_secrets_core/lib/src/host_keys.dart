// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A server's key file (protocol.md 6.10): a server never opens the user's
/// primary vault; it opens `hosts/<host>.tsmx` beside it, which holds
/// exactly what it serves and decides with.
///
/// The file is a format-2 outer file (6.6) sealed to the server's own slot
/// key and to its approvers' slot keys, the path bound in. Inside is one
/// signed object (`tsm-hostkeys-v1`, 9.4) signed by the approver that wrote
/// it, holding:
///
/// - the served vaults' keys as the primary's `.tom-secrets/vaults` keeps
///   them (name, locator, password or key file, outer key, GitHub token and
///   its expiry, next keys of a guided rotation), each with the version it
///   was last written at, or a removal;
/// - the server's grants, revocations and approval records (the signed
///   objects of `tsm.grants/<host>`), each still checked on its own;
/// - its approvers' public approver keys and slot keys;
/// - the shared configuration it needs (`tsm.config` for its vaults);
/// - a version raised by every write (6.8) and the device that wrote it.
///
/// The reader takes it only with a slot for its own key, signed by an
/// approver it trusts (its own record from the pairing, never the file's
/// list), naming its own host, and not older than the version it has seen.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:tom_secrets_age/tom_secrets_age.dart';
import 'package:tom_secrets_attestation/tom_secrets_attestation.dart';
import 'control_location.dart' show TomSecretsServerLayout;
import 'enrollment.dart'
    show tomSecretsGroupKeysPath, tomSecretsGroupOfHost, tomSecretsGroupHost;
import 'grants.dart';
import 'outer.dart';
import 'primary.dart';
import 'server_mail.dart' show tomSecretsSlotMemberKey, tomSecretsSlotRecipient;
import 'security_profile.dart';
import 'state_version.dart';
import 'waiting_requests.dart' show tomSecretsWaitingPath;

/// What [TomSecretsHostKeys._copy] leaves as it is.
const Object _keepMember = Object();

/// The folder beside the primary vault the servers' key files go to.
const String tomSecretsHostKeysFolder = 'hosts';

/// At most this many vaults (and removals) in one key file.
const int tomSecretsHostKeysMaxVaults = 256;

/// At most this many signed objects (grants, revocations, approval records)
/// in one key file.
const int tomSecretsHostKeysMaxGrants = 4096;

/// At most this many approvers in one key file.
const int tomSecretsHostKeysMaxApprovers = 64;

/// At most this many bytes of the shared configuration.
const int tomSecretsHostKeysMaxConfigBytes = 64 * 1024;

/// At most this many bytes of the signed object's JSON (4 MiB: key files
/// are small, grants a few hundred bytes each).
const int tomSecretsHostKeysMaxBytes = 4 * 1024 * 1024;

/// The key file of [host] beside the primary vault. Throws [ArgumentError]
/// for a host name that is no single path segment (as for the waiting
/// requests).
String tomSecretsHostKeysPath(String host) {
  // A group's key file (protocol.md 6.28) for its grant host `group:<g>`.
  final group = tomSecretsGroupOfHost(host);
  if (group != null) return tomSecretsGroupKeysPath(group);
  // The same rules as `waiting/<host>.tsmx`.
  final waiting = tomSecretsWaitingPath(host);
  return '$tomSecretsHostKeysFolder/'
      '${waiting.substring(waiting.indexOf('/') + 1)}';
}

/// Why a server's key file was not taken or not written.
final class TomSecretsHostKeysException implements Exception {
  /// A refusal [reason] and [message].
  const TomSecretsHostKeysException(this.reason, this.message);

  /// `no_slot` (no slot for this device's key, or the file was sealed for
  /// another host's path), `unsigned` (not signed by an approver the reader
  /// trusts), `wrong_host` (it names another host), `rolled_back` (older
  /// than the version seen), `too_large` (beyond the limits), **[D]**
  /// `state_version` (written in a format newer than this code reads,
  /// protocol.md 6.31), `malformed`.
  final String reason;

  /// What is wrong.
  final String message;

  @override
  String toString() => 'TomSecretsHostKeysException($reason): $message';
}

/// One vault of a key file: its [keys] as the primary keeps them, or its
/// removal ([removed], [keys] null), written at [version].
final class TomSecretsHostVault {
  /// The vault [name] with [keys] (null: removed) at [version].
  const TomSecretsHostVault(this.name, this.keys, {required this.version});

  /// Its name (the store name).
  final String name;

  /// Its keys, or null when it was removed from the server.
  final TomSecretsVaultKeys? keys;

  /// The key file's version it was last written at.
  final int version;

  /// Whether it was removed.
  bool get removed => keys == null;

  Map<String, Object?> _toJson() {
    final k = keys;
    String? time(DateTime? t) => t?.toUtc().toIso8601String();
    String? bytes(Uint8List? b) => b == null ? null : base64.encode(b);
    return {
      'name': name,
      'version': version,
      if (k == null) 'removed': true,
      if (k != null) ...{
        'locator': k.locator,
        'password': ?k.password,
        'keyFile': ?bytes(k.keyFile),
        'outerKey': ?k.outerKey,
        'githubToken': ?k.githubToken,
        'githubTokenExpires': ?time(k.githubTokenExpires),
        'expires': ?time(k.expires),
        'nextPassword': ?k.nextPassword,
        'nextKeyFile': ?bytes(k.nextKeyFile),
        'nextOuterKey': ?k.nextOuterKey,
        'previousOuterKey': ?k.previousOuterKey,
        'serverIdentity': ?k.serverIdentity,
        'realmDevice': ?k.realmDevice,
        'realmKey': ?k.realmKey,
      },
    };
  }

  static TomSecretsHostVault _fromJson(Map<String, Object?> j) {
    String? text(String key) => switch (j[key]) {
      null => null,
      final String s => s,
      _ => throw FormatException('$key is no text'),
    };
    DateTime? time(String key) => switch (text(key)) {
      null => null,
      final t => DateTime.tryParse(t)?.toUtc() ?? (throw FormatException(key)),
    };
    Uint8List? bytes(String key) => switch (text(key)) {
      null => null,
      final b => base64.decode(b),
    };
    final name = text('name');
    final version = j['version'];
    if (name == null || name.isEmpty || version is! int || version < 0) {
      throw const FormatException('a vault needs a name and a version');
    }
    if (j['removed'] == true) {
      return TomSecretsHostVault(name, null, version: version);
    }
    final locator = text('locator');
    if (locator == null) throw FormatException('$name has no locator');
    return TomSecretsHostVault(
      name,
      TomSecretsVaultKeys(
        name: name,
        locator: locator,
        password: text('password'),
        keyFile: bytes('keyFile'),
        outerKey: text('outerKey'),
        githubToken: text('githubToken'),
        githubTokenExpires: time('githubTokenExpires'),
        expires: time('expires'),
        nextPassword: text('nextPassword'),
        nextKeyFile: bytes('nextKeyFile'),
        nextOuterKey: text('nextOuterKey'),
        previousOuterKey: text('previousOuterKey'),
        serverIdentity: text('serverIdentity'),
        realmDevice: text('realmDevice'),
        realmKey: text('realmKey'),
      ),
      version: version,
    );
  }

  @override
  String toString() => 'TomSecretsHostVault($name, v$version, ***)';
}

/// One approver of the server as the key file lists it: the device, its
/// public approver key and its slot key (what the file is sealed to).
final class TomSecretsHostApprover {
  /// The approver [device] with [approverKey] and [slotKey].
  const TomSecretsHostApprover(
    this.device, {
    required this.approverKey,
    required this.slotKey,
  });

  /// The device's name.
  final String device;

  /// Its approver public key.
  final TomSecretsApproverPublicKey approverKey;

  /// Its slot public key.
  final TomSecretsSlotPublicKey slotKey;

  Map<String, Object?> _toJson() => {
    'device': device,
    'approverKey': approverKey.toJson(),
    'slotKey': slotKey.toBase64(),
  };

  static TomSecretsHostApprover _fromJson(Map<String, Object?> j) =>
      TomSecretsHostApprover(
        j['device']! as String,
        approverKey: TomSecretsApproverPublicKey.fromJson(
          (j['approverKey']! as Map).cast<String, Object?>(),
        ),
        slotKey: TomSecretsSlotPublicKey.fromBase64(j['slotKey']! as String),
      );
}

/// A relay server a read-only server may put into (protocol.md 6.14): its
/// id (`tsm:<url>`) and the instance token the approver gave for it.
typedef TomSecretsServerRelayGrant = ({String relay, String token});

/// How far an approver device holds a server's audit chain (protocol.md
/// 6.14, `server.auditAcks`).
typedef TomSecretsAuditAck = ({String device, int seq});

/// A server's own GitHub token (protocol.md 6.14, `server.token`): one
/// fine-grained token per server machine, typed and checked on an approving
/// device, reaching its vault repositories and its control location and
/// never the primary's repository.
final class TomSecretsServerToken {
  /// The [token], expiring at [expires], that reached [repositories] when it
  /// was checked; [readOnly] when it could not write; [writes] when it can
  /// write and was taken anyway for a read-only server (a warning).
  const TomSecretsServerToken({
    required this.token,
    this.expires,
    this.readOnly = true,
    this.writes = false,
    this.repositories = const [],
  });

  /// The token.
  final String token;

  /// When it expires, or null.
  final DateTime? expires;

  /// Whether it could not write when it was checked.
  final bool readOnly;

  /// Whether it can write and was taken anyway for a read-only server.
  final bool writes;

  /// The repositories (`owner/name`) it reached when it was checked.
  final List<String> repositories;

  /// The name it has on GitHub for [host] (the guide names it so).
  static String nameFor(String host) => 'tsm-$host';

  /// The token as the section holds it.
  Map<String, Object?> toJson() => {
    'token': token,
    'expires': ?expires?.toUtc().toIso8601String(),
    'readOnly': readOnly,
    if (writes) 'writes': true,
    if (repositories.isNotEmpty) 'repositories': repositories,
  };

  /// Its reach without the token (`status.control.token`, `tokenReach`).
  Map<String, Object?> reach() => {
    'repositories': repositories,
    'readOnly': readOnly,
    'expires': ?expires?.toUtc().toIso8601String(),
  };

  /// The token of [json], or null when it is none.
  static TomSecretsServerToken? fromJson(Object? json) {
    if (json is! Map || json['token'] is! String) return null;
    return TomSecretsServerToken(
      token: json['token']! as String,
      expires: DateTime.tryParse('${json['expires']}')?.toUtc(),
      readOnly: json['readOnly'] != false,
      writes: json['writes'] == true,
      repositories: [
        for (final r in (json['repositories'] as List? ?? const [])) '$r',
      ],
    );
  }

  @override
  String toString() =>
      'TomSecretsServerToken(${repositories.join(', ')}, '
      'readOnly: $readOnly, ***)';
}

/// The key file's server section (protocol.md 6.14): where the server's
/// control files are, how its owner laid them out, whether it writes to
/// any repository, the relays it sends through and the approvers'
/// acknowledgements of its audit. Members this version does not know are
/// kept as they were read, so a writer passes them on.
final class TomSecretsHostKeysServer {
  /// The section with [layout] and [control].
  const TomSecretsHostKeysServer({
    this.layout,
    this.control,
    this.readOnly = false,
    this.relays = const [],
    this.auditAcks = const [],
    this.token,
    this.confidential,
    this.other = const {},
  });

  /// The layout of the control location.
  final TomSecretsServerLayout? layout;

  /// The control location (a folder locator), or null beside the primary.
  final String? control;

  /// Whether the server writes nothing to any repository.
  final bool readOnly;

  /// The relay servers (`tsm:`) whose mailboxes the server may put into,
  /// each with its instance token.
  final List<TomSecretsServerRelayGrant> relays;

  /// Per approver device, how far it holds the server's audit chain.
  final List<TomSecretsAuditAck> auditAcks;

  /// The server's own GitHub token, or null (it takes the tokens its
  /// pairing gave, or its vault entries').
  final TomSecretsServerToken? token;

  /// **[D]** What its approvers expect of it on a confidential VM, with its
  /// escrowed slot secret (security.md, Measured key release, M2); null
  /// for a server that is on none.
  final TomSecretsConfidentialExpectation? confidential;

  /// The members this version does not read.
  final Map<String, Object?> other;

  /// The highest entry an approver acknowledged here, or 0.
  int get auditAcked => auditAcks.fold(0, (m, a) => a.seq > m ? a.seq : m);

  /// This section with [readOnly], [relays], [auditAcks], [layout] or
  /// [control] replaced (a field left out stays).
  TomSecretsHostKeysServer copyWith({
    bool? readOnly,
    List<TomSecretsServerRelayGrant>? relays,
    List<TomSecretsAuditAck>? auditAcks,
    TomSecretsServerLayout? layout,
    String? control,
    TomSecretsServerToken? token,
  }) => TomSecretsHostKeysServer(
    layout: layout ?? this.layout,
    control: control ?? this.control,
    readOnly: readOnly ?? this.readOnly,
    relays: relays ?? this.relays,
    auditAcks: auditAcks ?? this.auditAcks,
    token: token ?? this.token,
    confidential: confidential,
    other: other,
  );

  /// **[D]** This section with [expectation] as its confidential VM's
  /// (null: removed).
  TomSecretsHostKeysServer withConfidential(
    TomSecretsConfidentialExpectation? expectation,
  ) => TomSecretsHostKeysServer(
    layout: layout,
    control: control,
    readOnly: readOnly,
    relays: relays,
    auditAcks: auditAcks,
    token: token,
    confidential: expectation,
    other: other,
  );

  /// This section with [device]'s acknowledgement at [seq] (a lower one
  /// than it gave before is kept as it was).
  TomSecretsHostKeysServer acknowledged(String device, int seq) {
    final had = auditAcks.where((a) => a.device == device).firstOrNull;
    if (had != null && had.seq >= seq) return this;
    return copyWith(
      auditAcks: [
        for (final a in auditAcks)
          if (a.device != device) a,
        (device: device, seq: seq),
      ],
    );
  }

  /// The section as the key file holds it.
  Map<String, Object?> toJson() => {
    ...other,
    'readOnly': readOnly,
    'layout': ?layout?.wireName,
    'control': ?control,
    if (relays.isNotEmpty)
      'relays': [
        for (final r in relays) {'relay': r.relay, 'token': r.token},
      ],
    if (auditAcks.isNotEmpty)
      'auditAcks': [
        for (final a in auditAcks) {'device': a.device, 'seq': a.seq},
      ],
    'token': ?token?.toJson(),
    'confidential': ?confidential?.toJson(),
  };

  static const _known = {
    'confidential',
    'layout',
    'control',
    'readOnly',
    'relays',
    'auditAcks',
    'token',
  };

  /// The section of [json].
  static TomSecretsHostKeysServer fromJson(Map<String, Object?> json) =>
      TomSecretsHostKeysServer(
        layout: TomSecretsServerLayout.of(json['layout'] as String?),
        control: json['control'] as String?,
        readOnly: json['readOnly'] == true,
        relays: [
          for (final r in (json['relays'] as List? ?? const []))
            if (r case {
              'relay': final String relay,
              'token': final String token,
            })
              (relay: relay, token: token),
        ],
        auditAcks: [
          for (final a in (json['auditAcks'] as List? ?? const []))
            if (a case {'device': final String device, 'seq': final int seq})
              (device: device, seq: seq),
        ],
        token: TomSecretsServerToken.fromJson(json['token']),
        confidential: TomSecretsConfidentialExpectation.fromJson(
          json['confidential'],
        ),
        other: {
          for (final MapEntry(:key, :value) in json.entries)
            if (!_known.contains(key)) key: value,
        },
      );

  @override
  String toString() =>
      'TomSecretsHostKeysServer(${layout?.wireName}, $control, '
      'readOnly: $readOnly, ${relays.length} relays, ***)';
}

/// **[D]** A member of a server group as its key file lists it (protocol.md
/// 6.28): the machine's [device] name, its service [identity] (the
/// fingerprint), its approver key (which signs only its own requests,
/// waiting lists and audit heads), its slot key (the file is sealed to it
/// while it is [state] `active`), when and by whom it was added, and the
/// versions it reported.
final class TomSecretsGroupMember {
  /// The member [device].
  const TomSecretsGroupMember({
    required this.device,
    required this.identity,
    required this.approverKey,
    required this.slotKey,
    required this.added,
    required this.addedBy,
    this.state = 'active',
    this.versions = const {},
    this.token,
    this.byPolicy,
  });

  /// Its name.
  final String device;

  /// Its service identity's fingerprint (lower-case hex).
  final String identity;

  /// Its approver public key.
  final TomSecretsApproverPublicKey approverKey;

  /// Its slot public key.
  final TomSecretsSlotPublicKey slotKey;

  /// When it was added.
  final DateTime added;

  /// The approver device that added it.
  final String addedBy;

  /// `active`, `removed` or `compromised`: only an active member has a slot.
  final String state;

  /// The versions it runs (service, protocol, state).
  final Map<String, Object?> versions;

  /// **[D]** Its own GitHub token (`tsm-<device>`, protocol.md 6.28),
  /// sealed to its slot key alone, with its reach; null when it reads with
  /// the token its pairing or bundle gave.
  final TomSecretsGroupMemberToken? token;

  /// **[D]** How a policy admitted it (protocol.md 6.27), or null when a
  /// person did: the policy's id, the proof's kind and the platform
  /// principal it showed. Only such a member is removed when it goes unseen.
  final ({String policy, String proof, String principal})? byPolicy;

  /// Whether the file is sealed to it.
  bool get active => state == 'active';

  /// This member in [state].
  TomSecretsGroupMember withState(String state) =>
      _copy(state: state, token: token);

  /// **[D]** This member with its own [token] (null: none).
  TomSecretsGroupMember withToken(TomSecretsGroupMemberToken? token) =>
      _copy(state: state, token: token);

  /// **[D]** This member reporting [versions] (protocol.md 6.32).
  TomSecretsGroupMember withVersions(Map<String, Object?> versions) =>
      _copy(state: state, token: token, versions: versions);

  TomSecretsGroupMember _copy({
    required String state,
    required TomSecretsGroupMemberToken? token,
    Map<String, Object?>? versions,
  }) => TomSecretsGroupMember(
    device: device,
    identity: identity,
    approverKey: approverKey,
    slotKey: slotKey,
    added: added,
    addedBy: addedBy,
    state: state,
    versions: versions ?? this.versions,
    token: token,
    byPolicy: byPolicy,
  );

  /// The member as the file (and `groupMembers`) holds it.
  Map<String, Object?> toJson() => {
    'device': device,
    'identity': identity,
    'approverKey': approverKey.toJson(),
    'approverKeyId': approverKey.keyId,
    'slotKey': slotKey.toBase64(),
    'slotKeyId': slotKey.keyIdHex,
    'added': added.toUtc().toIso8601String(),
    'addedBy': addedBy,
    'state': state,
    'versions': versions,
    'token': ?token?.toJson(),
    if (byPolicy case final p?)
      'byPolicy': {
        'policy': p.policy,
        'proof': p.proof,
        'principal': p.principal,
      },
  };

  /// The member of [j].
  factory TomSecretsGroupMember.fromJson(Map<String, Object?> j) {
    final state = j['state'] ?? 'active';
    if (state is! String ||
        !const {'active', 'removed', 'compromised'}.contains(state)) {
      throw FormatException('a member\'s state is $state');
    }
    return TomSecretsGroupMember(
      device: j['device']! as String,
      identity: j['identity']! as String,
      approverKey: TomSecretsApproverPublicKey.fromJson(
        (j['approverKey']! as Map).cast<String, Object?>(),
      ),
      slotKey: TomSecretsSlotPublicKey.fromBase64(j['slotKey']! as String),
      added: DateTime.parse(j['added']! as String).toUtc(),
      addedBy: j['addedBy']! as String,
      state: state,
      versions: (j['versions'] as Map? ?? const {}).cast<String, Object?>(),
      token: TomSecretsGroupMemberToken.fromJson(j['token']),
      byPolicy: switch (j['byPolicy']) {
        {
          'policy': final String policy,
          'proof': final String proof,
          'principal': final String principal,
        } =>
          (policy: policy, proof: proof, principal: principal),
        _ => null,
      },
    );
  }

  @override
  String toString() => 'TomSecretsGroupMember($device, $state)';
}

/// **[D]** A group member's own GitHub token as the group key file keeps it
/// (protocol.md 6.28): the token itself in [sealed], an `age` package to
/// the member's slot key alone (the other members and the approvers cannot
/// read it), and its reach in the clear for the reminders, the approvers'
/// screens and the compromise report.
final class TomSecretsGroupMemberToken {
  /// The token sealed in [sealed], expiring at [expires], that reached
  /// [repositories] when it was checked at [set].
  const TomSecretsGroupMemberToken({
    required this.sealed,
    required this.set,
    this.expires,
    this.readOnly = true,
    this.writes = false,
    this.repositories = const [],
  });

  /// The token, sealed to the member's slot key.
  final Uint8List sealed;

  /// When it was set.
  final DateTime set;

  /// When it expires, or null.
  final DateTime? expires;

  /// Whether it could not write when it was checked.
  final bool readOnly;

  /// Whether it can write and was taken anyway for a read-only group.
  final bool writes;

  /// The repositories it reached when it was checked.
  final List<String> repositories;

  /// Its reach without the token, as [TomSecretsServerToken.reach] says it.
  Map<String, Object?> reach() => {
    'repositories': repositories,
    'readOnly': readOnly,
    'expires': ?expires?.toUtc().toIso8601String(),
  };

  /// Its reach as a [TomSecretsServerToken] whose token is empty (for the
  /// approvers' reminders and compromise report).
  TomSecretsServerToken reachToken() => TomSecretsServerToken(
    token: '',
    expires: expires,
    readOnly: readOnly,
    writes: writes,
    repositories: repositories,
  );

  /// The token as the member's record holds it.
  Map<String, Object?> toJson() => {
    'sealed': base64.encode(sealed),
    'set': set.toUtc().toIso8601String(),
    'expires': ?expires?.toUtc().toIso8601String(),
    'readOnly': readOnly,
    if (writes) 'writes': true,
    if (repositories.isNotEmpty) 'repositories': repositories,
  };

  /// The token of [json], or null when it is none.
  static TomSecretsGroupMemberToken? fromJson(Object? json) {
    if (json is! Map || json['sealed'] is! String || json['set'] is! String) {
      return null;
    }
    return TomSecretsGroupMemberToken(
      sealed: base64.decode(json['sealed']! as String),
      set: DateTime.parse(json['set']! as String).toUtc(),
      expires: json['expires'] is String
          ? DateTime.tryParse(json['expires']! as String)?.toUtc()
          : null,
      readOnly: json['readOnly'] != false,
      writes: json['writes'] == true,
      repositories: [
        for (final r in (json['repositories'] as List? ?? const [])) '$r',
      ],
    );
  }

  /// [token] sealed to the member whose slot key is [slotKey].
  static Future<TomSecretsGroupMemberToken> seal(
    TomSecretsServerToken token, {
    required TomSecretsSlotPublicKey slotKey,
    required DateTime set,
  }) async => TomSecretsGroupMemberToken(
    sealed: await tomSecretsAgeEncrypt(utf8.encode(token.token), [
      tomSecretsSlotRecipient(slotKey),
    ]),
    set: set,
    expires: token.expires,
    readOnly: token.readOnly,
    writes: token.writes,
    repositories: token.repositories,
  );

  /// The token, opened with the member's slot key pair [pair]. Throws
  /// [TomSecretsHostKeysException] (`no_slot`) when it is not this
  /// member's.
  Future<TomSecretsServerToken> open(TomSecretsSlotKeyPair pair) async {
    final me = await tomSecretsSlotMemberKey(pair);
    try {
      final plain = await tomSecretsAgeDecrypt(sealed, [
        TomSecretsAgeHybridIdentity(me),
      ]);
      return TomSecretsServerToken(
        token: utf8.decode(plain),
        expires: expires,
        readOnly: readOnly,
        writes: writes,
        repositories: repositories,
      );
    } on Object {
      throw const TomSecretsHostKeysException(
        'no_slot',
        'the member token is sealed to another device',
      );
    } finally {
      me.dispose();
    }
  }
}

/// **[D]** An enrollment token as a group key file records it (protocol.md
/// 6.27): its [id], when it [expires], and the member that [used] it (null
/// while it is open). Its proof key is never in the file.
final class TomSecretsEnrollTokenRecord {
  /// The record of token [id].
  const TomSecretsEnrollTokenRecord({
    required this.id,
    required this.expires,
    this.used,
  });

  /// The token's id.
  final String id;

  /// When it expires.
  final DateTime expires;

  /// The device that used it, or null.
  final String? used;

  /// Whether it may still enroll a machine at [now].
  bool openAt(DateTime now) => used == null && now.toUtc().isBefore(expires);

  /// The record as the file holds it.
  Map<String, Object?> toJson() => {
    'id': id,
    'expires': expires.toUtc().toIso8601String(),
    'used': ?used,
  };

  /// The record of [j].
  factory TomSecretsEnrollTokenRecord.fromJson(Map<String, Object?> j) =>
      TomSecretsEnrollTokenRecord(
        id: j['id']! as String,
        expires: DateTime.parse(j['expires']! as String).toUtc(),
        used: j['used'] as String?,
      );
}

/// What a server's key file holds (protocol.md 6.10), or **[D]** a server
/// group's (protocol.md 6.28): then [host] is the group's grant host
/// `group:<group>` and [group], [members], [tokens], [pins], [versionsSeen],
/// [policy] and [releaseKeys] are its own.
final class TomSecretsHostKeys {
  /// The key file of [host] at [version], written by [writer] at [written].
  TomSecretsHostKeys({
    required this.host,
    this.version = 0,
    this.writer,
    this.written,
    List<TomSecretsHostVault> vaults = const [],
    List<Map<String, Object?>> grants = const [],
    List<TomSecretsHostApprover> approvers = const [],
    this.configYaml,
    this.server,
    this.moved,
    List<TomSecretsGroupMember> members = const [],
    List<TomSecretsEnrollTokenRecord> tokens = const [],
    List<Map<String, Object?>> pins = const [],
    Map<String, int> versionsSeen = const {},
    this.policy,
    List<Map<String, Object?>> releaseKeys = const [],
    this.memberStatement,
  }) : vaults = List.unmodifiable(vaults),
       grants = List.unmodifiable(grants),
       approvers = List.unmodifiable(approvers),
       members = List.unmodifiable(members),
       tokens = List.unmodifiable(tokens),
       pins = List.unmodifiable(pins),
       versionsSeen = Map.unmodifiable(versionsSeen),
       releaseKeys = List.unmodifiable(releaseKeys);

  /// **[D]** An empty key file of the server group [group].
  factory TomSecretsHostKeys.group(String group) =>
      TomSecretsHostKeys(host: tomSecretsGroupHost(group));

  /// **[D]** The format its writers write (protocol.md 6.31): for a group,
  /// the lowest every active member reports reading
  /// (`members[].versions.state.groupKeys`, 1 for a member that reports
  /// none), at most this code's, so a group runs versions n and n-1 side by
  /// side during a rolling update; a single server's file at the format
  /// every server reads.
  int get writeStateVersion => writeStateVersionReading(
    isGroup ? tomSecretsGroupKeysStateVersion : tomSecretsHostKeysStateVersion,
  );

  /// [writeStateVersion] for a writer that reads up to [known].
  int writeStateVersionReading(int known) {
    if (!isGroup) return known;
    var version = known;
    for (final m in members) {
      if (!m.active) continue;
      final reported = tomSecretsReportedStateVersion(m.versions, 'groupKeys');
      if (reported < version) version = reported;
    }
    return version < 1 ? 1 : version;
  }

  /// **[D]** The group's members, every state (a removed one stays listed,
  /// so a merge does not bring it back).
  final List<TomSecretsGroupMember> members;

  /// **[D]** The group's enrollment tokens.
  final List<TomSecretsEnrollTokenRecord> tokens;

  /// **[D]** The group's program pins and signers (protocol.md 6.31).
  final List<Map<String, Object?>> pins;

  /// **[D]** The highest version seen of each vault (6.8): what a fresh
  /// member takes, never its first use.
  final Map<String, int> versionsSeen;

  /// **[D]** The group's enrollment policy (`tsm-enroll-policy-v1`), or
  /// null.
  final Map<String, Object?>? policy;

  /// **[D]** A group's key file: the approvers' signed member statement
  /// `tsm-groupmembers-v1` written with it (protocol.md 6.28), which a
  /// member hands to whoever talks to it (a gateway's function, 6.30), or
  /// null (a host's file, or one written before it was carried).
  final Map<String, Object?>? memberStatement;

  /// **[D]** The group's release keys (protocol.md 6.31).
  final List<Map<String, Object?>> releaseKeys;

  /// **[D]** The group, when this is a group's key file, else null.
  String? get group => tomSecretsGroupOfHost(host);

  /// **[D]** Whether this is a group's key file.
  bool get isGroup => group != null;

  /// **[D]** The members the file is sealed to.
  List<TomSecretsGroupMember> get activeMembers => [
    for (final m in members)
      if (m.active) m,
  ];

  /// **[D]** The member [device], or null.
  TomSecretsGroupMember? member(String device) =>
      members.where((m) => m.device == device).firstOrNull;

  /// The server it is for (a grant's host, a device record's name).
  final String host;

  /// The version it was written at (0: never written); every write raises
  /// it by one.
  final int version;

  /// The device that wrote it, or null (not written yet).
  final String? writer;

  /// When it was written, or null.
  final DateTime? written;

  /// The vaults and removals, by name.
  final List<TomSecretsHostVault> vaults;

  /// The grants, revocations and approval records of the server, as the
  /// signed objects of `tsm.grants/<host>` hold them (each with its own
  /// signatures, checked by the server as from the primary).
  final List<Map<String, Object?>> grants;

  /// The approvers: who may write it, and whose slots it is sealed to.
  final List<TomSecretsHostApprover> approvers;

  /// The shared configuration the server needs (`tsm.config` YAML for its
  /// vaults), or null.
  final String? configYaml;

  /// The server section (protocol.md 6.14), or null for a file written
  /// before it: a writable server on L0.
  final TomSecretsHostKeysServer? server;

  /// The locator of the key file at its new place when this file is the
  /// pointer left at the old one (protocol.md 6.14), else null: a server
  /// that reads it checks the new file and reads from there.
  final String? moved;

  /// The keys of the vaults served (removals left out).
  List<TomSecretsVaultKeys> get served => [for (final v in vaults) ?v.keys];

  /// The vault [name] (or its removal), or null.
  TomSecretsHostVault? vault(String name) =>
      vaults.where((v) => v.name == name).firstOrNull;

  TomSecretsHostKeys _copy({
    List<TomSecretsHostVault>? vaults,
    List<Map<String, Object?>>? grants,
    List<TomSecretsHostApprover>? approvers,
    String? configYaml,
    bool clearConfig = false,
    int? version,
    Object? server = _keepMember,
    Object? moved = _keepMember,
    List<TomSecretsGroupMember>? members,
    List<TomSecretsEnrollTokenRecord>? tokens,
    List<Map<String, Object?>>? pins,
    Map<String, int>? versionsSeen,
    Object? policy = _keepMember,
    List<Map<String, Object?>>? releaseKeys,
  }) => TomSecretsHostKeys(
    host: host,
    version: version ?? this.version,
    writer: writer,
    written: written,
    vaults: vaults ?? this.vaults,
    grants: grants ?? this.grants,
    approvers: approvers ?? this.approvers,
    configYaml: clearConfig ? null : configYaml ?? this.configYaml,
    server: identical(server, _keepMember)
        ? this.server
        : server as TomSecretsHostKeysServer?,
    moved: identical(moved, _keepMember) ? this.moved : moved as String?,
    members: members ?? this.members,
    tokens: tokens ?? this.tokens,
    pins: pins ?? this.pins,
    versionsSeen: versionsSeen ?? this.versionsSeen,
    policy: identical(policy, _keepMember)
        ? this.policy
        : policy as Map<String, Object?>?,
    releaseKeys: releaseKeys ?? this.releaseKeys,
  );

  /// **[D]** This group's content with [member] added (or replaced).
  TomSecretsHostKeys withMember(TomSecretsGroupMember member) => _copy(
    members: [
      for (final m in members)
        if (m.device != member.device) m,
      member,
    ],
  );

  /// **[D]** This group's content with the member [device] in [state]
  /// (`removed`, `compromised`): the next write seals it without its slot.
  TomSecretsHostKeys withMemberState(String device, String state) => _copy(
    members: [
      for (final m in members) m.device == device ? m.withState(state) : m,
    ],
  );

  /// **[D]** This group's content with the member [device]'s own [token]
  /// (null: none).
  TomSecretsHostKeys withMemberToken(
    String device,
    TomSecretsGroupMemberToken? token,
  ) => _copy(
    members: [
      for (final m in members) m.device == device ? m.withToken(token) : m,
    ],
  );

  /// **[D]** This group's content with the token [record] (replacing one of
  /// its id).
  TomSecretsHostKeys withToken(TomSecretsEnrollTokenRecord record) => _copy(
    tokens: [
      for (final t in tokens)
        if (t.id != record.id) t,
      record,
    ],
  );

  /// **[D]** This group's content with the vaults' highest versions seen
  /// raised to [seen] (never lowered).
  TomSecretsHostKeys withVersionsSeen(Map<String, int> seen) {
    final next = {...versionsSeen};
    var changed = false;
    for (final MapEntry(:key, :value) in seen.entries) {
      if ((next[key] ?? 0) < value) {
        next[key] = value;
        changed = true;
      }
    }
    return changed ? _copy(versionsSeen: next) : this;
  }

  /// **[D]** The pinned state the approvers wrote for the group's grant
  /// [grantId] (protocol.md 6.31: `<sha256>[ folder:<sha256>]`), or null
  /// (none written, or removed).
  String? pinOf(String grantId) =>
      tomSecretsGroupPinState(tomSecretsGroupPinEntries(pins)[grantId]);

  /// **[D]** The next version the approvers approved ahead for the grant
  /// [grantId] of this key file (a group's or a server's; protocol.md 7.3,
  /// `grants.prepare`): a pinned state, or an image digest; null for none.
  String? nextPinOf(String grantId) {
    final next = tomSecretsGroupPinEntries(pins)[grantId]?['next'];
    return next is String && next.isNotEmpty ? next : null;
  }

  /// **[D]** This content with the next version of the grant [grantId] set
  /// to [next] (null: none) by [by] at [at]; the grant's pin, if any, kept.
  TomSecretsHostKeys withNextPin(
    String grantId,
    String? next, {
    required String by,
    required DateTime at,
  }) => _copy(
    pins: tomSecretsSetNextPin(pins, grantId, next, by: by, at: at),
  );

  /// **[D]** This group's content with the pin of its grant [grantId] set
  /// to [state] (null: removed) by the approver [by] at [at].
  TomSecretsHostKeys withPin(
    String grantId,
    String? state, {
    required String by,
    required DateTime at,
  }) => _copy(
    pins: tomSecretsSetGroupPin(pins, grantId, state, by: by, at: at),
  );

  /// **[D]** This content with [pins] as its pins (the program pins and
  /// the expected enclave, protocol.md 6.11, 6.31).
  TomSecretsHostKeys withPins(List<Map<String, Object?>> pins) =>
      _copy(pins: pins);

  /// **[D]** This group's content with the enrollment [policy] (null:
  /// none).
  TomSecretsHostKeys withPolicy(Map<String, Object?>? policy) =>
      _copy(policy: policy);

  /// **[D]** This group's content with the release key [entry] added
  /// (replacing one of its `keyId`), or with [removeKeyId] removed
  /// (protocol.md 6.31).
  TomSecretsHostKeys withReleaseKey({
    Map<String, Object?>? entry,
    String? removeKeyId,
  }) {
    final drop = removeKeyId ?? entry?['keyId'];
    return _copy(
      releaseKeys: [
        for (final k in releaseKeys)
          if (k['keyId'] != drop) k,
        ?entry,
      ],
    );
  }

  /// This content with the server section [server].
  TomSecretsHostKeys withServer(TomSecretsHostKeysServer? server) =>
      _copy(server: server);

  /// The pointer to [locator] (the key file at its new place) this content
  /// becomes at the old place: no vault, grant or configuration, so the
  /// old place holds no key any more; the approvers stay, so the file is
  /// sealed to the same slots.
  TomSecretsHostKeys pointerTo(String locator) => TomSecretsHostKeys(
    host: host,
    version: version,
    writer: writer,
    written: written,
    approvers: approvers,
    server: server,
    moved: locator,
    // A group's pointer is sealed to its active members too, without their
    // own tokens (protocol.md 6.28).
    members: [for (final m in members) m.withToken(null)],
  );

  /// This content at [version] (a move writes the file at its new place
  /// one version above the pointer it leaves at the old one).
  TomSecretsHostKeys atVersion(int version) => _copy(version: version);

  /// This content without a `moved` pointer.
  TomSecretsHostKeys withoutPointer() => _copy(moved: null);

  /// This content with [keys] served, at the next write's version.
  TomSecretsHostKeys withVault(TomSecretsVaultKeys keys) => _copy(
    vaults: [
      for (final v in vaults)
        if (v.name != keys.name) v,
      TomSecretsHostVault(keys.name, keys, version: version + 1),
    ],
  );

  /// This content with the vault [name] removed, at the next write's
  /// version (a removal stays, so a merge does not bring it back).
  TomSecretsHostKeys withoutVault(String name) => _copy(
    vaults: [
      for (final v in vaults)
        if (v.name != name) v,
      TomSecretsHostVault(name, null, version: version + 1),
    ],
  );

  /// The security-profile statements in the grants list (protocol.md
  /// 6.12): a server's for itself; in a group's file the group's (its
  /// `device` the group's host, `group:<group>`) and a member's own; each
  /// signed by the approver that set it; the newest that verifies counts
  /// ([tomSecretsVerifySecurityProfile]).
  List<Map<String, Object?>> get securityProfiles => [
    for (final g in grants)
      if (tomSecretsIsSecurityProfileStatement(g)) g,
  ];

  /// This content with the security-profile [statement] in place of the
  /// one it held for the same device (a group's statement beside a
  /// member's own): inside the grants list, so the file's signature and
  /// version cover it.
  TomSecretsHostKeys withSecurityProfile(Map<String, Object?> statement) =>
      _copy(
        grants: [
          for (final g in grants)
            if (!tomSecretsIsSecurityProfileStatement(g) ||
                g['device'] != statement['device'])
              g,
          statement,
        ],
      );

  /// The profile the file's statement for its own host says (a server's
  /// own, or a group's for all its members), verified against the
  /// approvers it lists; null when none verifies (then `production`).
  Future<TomSecretsVerifiedProfile?> hostSecurityProfile({String? realm}) =>
      tomSecretsVerifySecurityProfile(
        host,
        securityProfiles,
        (approver) => approvers
            .where((a) => a.device == approver)
            .firstOrNull
            ?.approverKey,
        realm: realm,
      );

  /// This content with [grants] (signed objects) in place of its own.
  TomSecretsHostKeys withGrants(List<Map<String, Object?>> grants) =>
      _copy(grants: grants);

  /// This content with [approvers] in place of its own.
  TomSecretsHostKeys withApprovers(List<TomSecretsHostApprover> approvers) =>
      _copy(approvers: approvers);

  /// This content with the shared configuration [yaml] (null: none).
  TomSecretsHostKeys withConfig(String? yaml) =>
      _copy(configYaml: yaml, clearConfig: yaml == null);

  /// This content as written at [version] by [writer] at [written].
  TomSecretsHostKeys _written(
    int version,
    String writer,
    DateTime written, [
    Map<String, Object?>? statement,
  ]) => TomSecretsHostKeys(
    host: host,
    version: version,
    writer: writer,
    written: written.toUtc(),
    vaults: vaults,
    grants: grants,
    approvers: approvers,
    configYaml: configYaml,
    server: server,
    moved: moved,
    members: members,
    tokens: tokens,
    pins: pins,
    versionsSeen: versionsSeen,
    policy: policy,
    releaseKeys: releaseKeys,
    memberStatement: statement ?? memberStatement,
  );

  /// Checks the limits; throws [TomSecretsHostKeysException] (`too_large`).
  void _checkLimits() {
    void refuse(String what) =>
        throw TomSecretsHostKeysException('too_large', what);
    if (vaults.length > tomSecretsHostKeysMaxVaults) {
      refuse('more than $tomSecretsHostKeysMaxVaults vaults');
    }
    if (grants.length > tomSecretsHostKeysMaxGrants) {
      refuse('more than $tomSecretsHostKeysMaxGrants grants');
    }
    if (approvers.length > tomSecretsHostKeysMaxApprovers) {
      refuse('more than $tomSecretsHostKeysMaxApprovers approvers');
    }
    if (configYaml != null &&
        utf8.encode(configYaml!).length > tomSecretsHostKeysMaxConfigBytes) {
      refuse(
        'a configuration of more than $tomSecretsHostKeysMaxConfigBytes '
        'bytes',
      );
    }
  }

  @override
  String toString() =>
      'TomSecretsHostKeys($host, v$version, ${vaults.length} vaults, '
      '${grants.length} grants, ${approvers.length} approvers)';
}

/// The key of a signed object of the grants list, for the merge: a grant by
/// its id, a revocation by the grant it revokes, an approval record by its
/// code, a key change by its new key.
String _grantKey(Map<String, Object?> o) {
  // One security-profile statement per server: the merge keeps the later.
  if (tomSecretsIsSecurityProfileStatement(o)) return 'profile ${o['device']}';
  final kind = tomSecretsSignedKindOf(o);
  return kind == null
      ? 'other ${jsonEncode(o)}'
      : tomSecretsSignedObjectKey(kind, o);
}

/// The grants list of a server's key file as a [TomSecretsGrantStore]
/// (protocol.md 6.10): what an approver changes before it seals the file
/// again. Only its own host's objects; [keys] answers the content with the
/// list as changed.
final class TomSecretsHostKeysGrants implements TomSecretsGrantStore {
  /// The store over [content]'s grants.
  TomSecretsHostKeysGrants(TomSecretsHostKeys content)
    : _content = content,
      _objects = [for (final g in content.grants) Map.of(g)],
      _pins = content.pins;

  final TomSecretsHostKeys _content;
  final List<Map<String, Object?>> _objects;
  List<Map<String, Object?>> _pins;

  /// Whether a [write], [remove] or [setPin] changed the file.
  bool changed = false;

  /// The content with the list (and a group's pins) as changed.
  TomSecretsHostKeys get keys => _content._copy(grants: _objects, pins: _pins);

  /// **[D]** A group's or a server's file: the next version of its grant
  /// [grantId] set to [next] (null: none) by [by] at [at] (protocol.md
  /// 7.3, `grants.prepare`).
  void setNextPin(
    String grantId,
    String? next, {
    required String by,
    required DateTime at,
  }) {
    if (_content._copy(pins: _pins).nextPinOf(grantId) == next) return;
    _pins = tomSecretsSetNextPin(_pins, grantId, next, by: by, at: at);
    changed = true;
  }

  /// **[D]** A group's file: the pin of its grant [grantId] set to [state]
  /// (null: removed) by the approver [by] at [at] (protocol.md 6.31).
  /// Throws [StateError] on a server's own file.
  void setPin(
    String grantId,
    String? state, {
    required String by,
    required DateTime at,
  }) {
    if (!_content.isGroup) {
      throw StateError('a pin is written into a group\'s key file');
    }
    if (tomSecretsGroupPinState(tomSecretsGroupPinEntries(_pins)[grantId]) ==
            state &&
        (state != null ||
            !tomSecretsGroupPinEntries(_pins).containsKey(grantId))) {
      return;
    }
    _pins = tomSecretsSetGroupPin(_pins, grantId, state, by: by, at: at);
    changed = true;
  }

  int _indexOf(TomSecretsSignedKind kind, Map<String, Object?> o) {
    final key = tomSecretsSignedObjectKey(kind, o);
    return _objects.indexWhere(
      (x) =>
          tomSecretsSignedKindOf(x) == kind &&
          tomSecretsSignedObjectKey(kind, x) == key,
    );
  }

  /// The hosts whose objects the store keeps: the file's own, and for a
  /// group's file each member's (a grant for one member).
  bool _ours(String host) =>
      host == _content.host || _content.member(host) != null;

  @override
  List<Map<String, Object?>> read(String host, TomSecretsSignedKind kind) => [
    if (_ours(host))
      for (final o in _objects)
        if (tomSecretsSignedKindOf(o) == kind) Map.of(o),
  ];

  @override
  void write(
    String host,
    TomSecretsSignedKind kind,
    Map<String, Object?> object,
  ) {
    if (!_ours(host)) {
      throw ArgumentError.value(host, 'host', 'not ${_content.host}');
    }
    if (tomSecretsSignedKindOf(object) != kind) {
      throw ArgumentError.value(object, 'object', 'not a ${kind.wireName}');
    }
    final at = _indexOf(kind, object);
    if (at < 0) {
      _objects.add(Map.of(object));
    } else {
      _objects[at] = Map.of(object);
    }
    changed = true;
  }

  @override
  bool remove(String host, TomSecretsSignedKind kind, Map<String, Object?> o) {
    if (!_ours(host)) return false;
    final at = _indexOf(kind, o);
    if (at < 0) return false;
    _objects.removeAt(at);
    changed = true;
    return true;
  }
}

/// The file of [content] sealed by the approver [writer] with its approver
/// key [signer]: the version raised by one, sealed to [serverSlot] (the
/// server's slot key) and to every approver's slot key in the content,
/// [written] then, in the format [stateVersion] (default
/// [TomSecretsHostKeys.writeStateVersion]; protocol.md 6.31). Throws
/// [TomSecretsHostKeysException] (`too_large`) for content beyond the
/// limits. Answers the file and the content as written.
Future<({Uint8List file, TomSecretsHostKeys keys})> tomSecretsSealHostKeys(
  TomSecretsHostKeys content, {
  required String writer,
  required TomSecretsApproverKey signer,
  required TomSecretsSlotPublicKey serverSlot,
  required DateTime written,
  int? stateVersion,
  String? realm,
}) async {
  if (content.isGroup) {
    throw ArgumentError.value(
      content.host,
      'content',
      'a group\'s key file is sealed with tomSecretsSealGroupKeys',
    );
  }
  content._checkLimits();
  final version = content.version + 1;
  final object = {
    'host': content.host,
    'version': '$version',
    'stateVersion': '${stateVersion ?? content.writeStateVersion}',
    'writer': writer,
    'written': written.toUtc().toIso8601String(),
    'vaults': jsonEncode([for (final v in content.vaults) v._toJson()]),
    'grants': jsonEncode(content.grants),
    'approvers': jsonEncode([for (final a in content.approvers) a._toJson()]),
    'config': content.configYaml ?? '',
    // [D] Its release keys inside the server section (protocol.md 6.31).
    if (content.server != null || content.releaseKeys.isNotEmpty)
      'server': jsonEncode({
        ...(content.server ?? const TomSecretsHostKeysServer()).toJson(),
        if (content.releaseKeys.isNotEmpty) 'releaseKeys': content.releaseKeys,
      }),
    'moved': ?content.moved,
  };
  final signed = await signer.signObject(
    TomSecretsSignedLabels.hostKeys,
    object,
    realm: realm,
  );
  final bytes = Uint8List.fromList(utf8.encode(jsonEncode(signed)));
  if (bytes.length > tomSecretsHostKeysMaxBytes) {
    throw const TomSecretsHostKeysException(
      'too_large',
      'more than $tomSecretsHostKeysMaxBytes bytes',
    );
  }
  final file = await tomSecretsOuterEncryptDevices(
    bytes,
    path: tomSecretsHostKeysPath(content.host),
    recovery: serverSlot,
    devices: [for (final a in content.approvers) a.slotKey],
  );
  return (file: file, keys: content._written(version, writer, written));
}

/// **[D]** The key file of a server group (protocol.md 6.28) of [content]
/// sealed by the approver [writer] with its approver key [signer]: the
/// version raised by one, the signed object `tsm-groupkeys-v1`, sealed to
/// every active member's slot key and every approver's, the path
/// `hosts/groups/<group>.tsmx` bound in, [written] then, in the format
/// [stateVersion] (default [TomSecretsHostKeys.writeStateVersion], what
/// every member reads; protocol.md 6.31). Throws
/// [TomSecretsHostKeysException] (`too_large`), [ArgumentError] for a file
/// with no slot to seal to.
Future<({Uint8List file, TomSecretsHostKeys keys})> tomSecretsSealGroupKeys(
  TomSecretsHostKeys content, {
  required String writer,
  required TomSecretsApproverKey signer,
  required DateTime written,
  int? stateVersion,
  String? realm,
}) async {
  final group = content.group;
  if (group == null) {
    throw ArgumentError.value(content.host, 'content', 'no group');
  }
  content._checkLimits();
  if (content.members.length > tomSecretsHostKeysMaxApprovers * 4) {
    throw const TomSecretsHostKeysException('too_large', 'too many members');
  }
  final version = content.version + 1;
  final object = <String, Object?>{
    'group': group,
    'version': version,
    'stateVersion': stateVersion ?? content.writeStateVersion,
    'writer': writer,
    'written': written.toUtc().toIso8601String(),
    'members': [for (final m in content.members) m.toJson()],
    'vaults': [for (final v in content.vaults) v._toJson()],
    'grants': content.grants,
    'pins': content.pins,
    'versionsSeen': content.versionsSeen,
    'policy': ?content.policy,
    'releaseKeys': content.releaseKeys,
    'tokens': [for (final t in content.tokens) t.toJson()],
    'approvers': [for (final a in content.approvers) a._toJson()],
    'server': ?content.server?.toJson(),
    'config': content.configYaml ?? '',
    'moved': ?content.moved,
  };
  final signed = await tomSecretsSignWorkload(
    signer,
    TomSecretsWorkloadLabels.groupKeys,
    object,
    realm: realm,
  );
  // The member statement (6.28): the members the approvers vouch for, signed
  // on its own, so a member can show it without the file's secrets.
  final statement = await tomSecretsSignWorkload(
    signer,
    TomSecretsWorkloadLabels.groupMembers,
    tomSecretsGroupMembersObject(
      group: group,
      version: version,
      members: content.members,
      approvers: [for (final a in content.approvers) a.approverKey.keyId],
      written: written,
      writer: writer,
    ),
  );
  final bytes = Uint8List.fromList(
    utf8.encode(jsonEncode({...signed, 'memberStatement': statement})),
  );
  if (bytes.length > tomSecretsHostKeysMaxBytes) {
    throw const TomSecretsHostKeysException(
      'too_large',
      'more than $tomSecretsHostKeysMaxBytes bytes',
    );
  }
  final slots = <String, TomSecretsSlotPublicKey>{
    for (final m in content.activeMembers) m.slotKey.keyIdHex: m.slotKey,
    for (final a in content.approvers) a.slotKey.keyIdHex: a.slotKey,
  }.values.toList();
  if (slots.isEmpty) {
    throw ArgumentError.value(content, 'content', 'no slot to seal to');
  }
  final file = await tomSecretsOuterEncryptDevices(
    bytes,
    path: tomSecretsGroupKeysPath(group),
    recovery: slots.first,
    devices: slots.sublist(1),
  );
  return (
    file: file,
    keys: content._written(version, writer, written, statement),
  );
}

/// **[D]** The unsigned `tsm-groupmembers-v1` object (protocol.md 6.28): the
/// group's [members] as `{device, identity, state}`, the approver key ids
/// that may sign it, its [version] (the key file's), when and by whom it
/// was [written].
Map<String, Object?> tomSecretsGroupMembersObject({
  required String group,
  required int version,
  required List<TomSecretsGroupMember> members,
  required List<String> approvers,
  required DateTime written,
  required String writer,
}) => {
  'group': group,
  'version': version,
  'members': [
    for (final m in members)
      {'device': m.device, 'identity': m.identity, 'state': m.state},
  ],
  'approvers': approvers,
  'written': '${written.toUtc().toIso8601String().split('.').first}Z',
  'writer': writer,
};

/// **[D]** The key file of the server group [group] from its [file], opened
/// with this device's slot [secret] (a member's, or an approver's), taken
/// only when one of [trusted] (the approver keys the reader recorded: a
/// member its enrollment's or pairing's, never the file's own list) signed
/// it, and not older than [versionSeen]. Throws
/// [TomSecretsHostKeysException].
Future<TomSecretsHostKeys> tomSecretsOpenGroupKeys(
  Uint8List file, {
  required String group,
  required TomSecretsSlotKeyPair secret,
  required Iterable<TomSecretsApproverPublicKey> trusted,
  int versionSeen = 0,
  String? realm,
}) async {
  final object = await _openObject(
    file,
    path: tomSecretsGroupKeysPath(group),
    what: 'group $group',
    secret: secret,
  );
  if (object['group'] != group) {
    throw TomSecretsHostKeysException(
      'wrong_host',
      'the key file names ${object['group']}, not the group $group',
    );
  }
  if (await tomSecretsWorkloadSignedBy(
        TomSecretsWorkloadLabels.groupKeys,
        object,
        trusted,
        realm: realm,
      ) ==
      null) {
    throw TomSecretsHostKeysException(
      'unsigned',
      'the key file of the group $group is not signed by an approver it '
          'trusts',
    );
  }
  final stateVersion = object['stateVersion'];
  if (stateVersion is int && stateVersion > tomSecretsGroupKeysStateVersion) {
    throw TomSecretsHostKeysException(
      'state_version',
      'the key file of the group $group is in format $stateVersion, newer '
          'than the $tomSecretsGroupKeysStateVersion this service reads: '
          'update this service',
    );
  }
  final version = object['version'];
  final written = DateTime.tryParse('${object['written']}');
  final writer = object['writer'];
  if (version is! int || version < 1 || written == null || writer is! String) {
    throw const TomSecretsHostKeysException(
      'malformed',
      'no version, time or writer',
    );
  }
  if (version < versionSeen) {
    throw TomSecretsHostKeysException(
      'rolled_back',
      'the key file of the group $group is at version $version, below the '
          '$versionSeen seen',
    );
  }
  try {
    List<Map<String, Object?>> maps(String name) => [
      for (final x in object[name] as List? ?? const [])
        (x as Map).cast<String, Object?>(),
    ];
    final keys = TomSecretsHostKeys(
      host: tomSecretsGroupHost(group),
      version: version,
      writer: writer,
      written: written.toUtc(),
      vaults: [
        for (final v in maps('vaults')) TomSecretsHostVault._fromJson(v),
      ],
      grants: maps('grants'),
      approvers: [
        for (final a in maps('approvers')) TomSecretsHostApprover._fromJson(a),
      ],
      configYaml: switch (object['config']) {
        final String c when c.isNotEmpty => c,
        _ => null,
      },
      server: switch (object['server']) {
        final Map m => TomSecretsHostKeysServer.fromJson(
          m.cast<String, Object?>(),
        ),
        null => null,
        _ => throw const FormatException('server is no object'),
      },
      members: [
        for (final m in maps('members')) TomSecretsGroupMember.fromJson(m),
      ],
      tokens: [
        for (final t in maps('tokens')) TomSecretsEnrollTokenRecord.fromJson(t),
      ],
      pins: maps('pins'),
      versionsSeen: {
        for (final MapEntry(:key, :value)
            in (object['versionsSeen'] as Map? ?? const {}).entries)
          '$key': value as int,
      },
      policy: (object['policy'] as Map?)?.cast<String, Object?>(),
      releaseKeys: maps('releaseKeys'),
      moved: switch (object['moved']) {
        final String locator => locator,
        null => null,
        _ => throw const FormatException('moved is no locator'),
      },
      memberStatement: (object['memberStatement'] as Map?)
          ?.cast<String, Object?>(),
    );
    keys._checkLimits();
    if ({for (final v in keys.vaults) v.name}.length != keys.vaults.length) {
      throw const FormatException('a vault twice');
    }
    if ({for (final m in keys.members) m.device}.length !=
        keys.members.length) {
      throw const FormatException('a member twice');
    }
    return keys;
  } on TomSecretsHostKeysException {
    rethrow;
  } on Object catch (e) {
    throw TomSecretsHostKeysException('malformed', 'the content: $e');
  }
}

/// The signed object of a key file [file] sealed for [path], opened with
/// [secret]. Throws [TomSecretsHostKeysException].
Future<Map<String, Object?>> _openObject(
  Uint8List file, {
  required String path,
  required String what,
  required TomSecretsSlotKeyPair secret,
}) async {
  if (file.length > tomSecretsHostKeysMaxBytes + 64 * 1024) {
    throw const TomSecretsHostKeysException(
      'too_large',
      'the file is too large',
    );
  }
  final Uint8List content;
  try {
    content = await tomSecretsOuterDecrypt(
      file,
      path: path,
      keys: const [],
      slotSecrets: [secret],
    );
  } on FormatException catch (e) {
    throw TomSecretsHostKeysException('malformed', e.message);
  } on Object {
    throw TomSecretsHostKeysException(
      'no_slot',
      'this device has no slot in the key file of $what, or it was sealed '
          'for another path',
    );
  }
  try {
    return (jsonDecode(utf8.decode(content)) as Map).cast<String, Object?>();
  } on Object {
    throw const TomSecretsHostKeysException('malformed', 'no JSON object');
  }
}

/// The key file of [host] from its [file], opened with this device's slot
/// [secret] (the server's, or an approver's), taken only when one of
/// [trusted] (the approver keys the reader recorded itself: a server its
/// approvers' from the pairing, never the file's own list) signed it, and
/// not older than [versionSeen]. Throws [TomSecretsHostKeysException].
Future<TomSecretsHostKeys> tomSecretsOpenHostKeys(
  Uint8List file, {
  required String host,
  required TomSecretsSlotKeyPair secret,
  required Iterable<TomSecretsApproverPublicKey> trusted,
  int versionSeen = 0,
  String? realm,
}) async {
  // A group's grant host (`group:<g>`): its key file is the group's.
  if (tomSecretsGroupOfHost(host) case final group?) {
    return tomSecretsOpenGroupKeys(
      file,
      group: group,
      secret: secret,
      trusted: trusted,
      versionSeen: versionSeen,
      realm: realm,
    );
  }
  if (file.length > tomSecretsHostKeysMaxBytes + 64 * 1024) {
    throw const TomSecretsHostKeysException(
      'too_large',
      'the file is too large',
    );
  }
  final Uint8List content;
  try {
    content = await tomSecretsOuterDecrypt(
      file,
      path: tomSecretsHostKeysPath(host),
      keys: const [],
      slotSecrets: [secret],
    );
  } on FormatException catch (e) {
    throw TomSecretsHostKeysException('malformed', e.message);
  } on Object {
    throw TomSecretsHostKeysException(
      'no_slot',
      'this device has no slot in the key file of $host, or it was sealed '
          'for another host\'s path',
    );
  }
  final Map<String, Object?> object;
  try {
    object = (jsonDecode(utf8.decode(content)) as Map).cast<String, Object?>();
  } on Object {
    throw const TomSecretsHostKeysException('malformed', 'no JSON object');
  }
  if (object['host'] != host) {
    throw TomSecretsHostKeysException(
      'wrong_host',
      'the key file names ${object['host']}, not $host',
    );
  }
  if (await tomSecretsAcceptedBy(
        TomSecretsSignedLabels.hostKeys,
        object,
        trusted,
        realm: realm,
      ) ==
      null) {
    throw TomSecretsHostKeysException(
      'unsigned',
      'the key file of $host is not signed by an approver it trusts',
    );
  }
  final stateVersion = int.tryParse('${object['stateVersion']}');
  if (stateVersion != null && stateVersion > tomSecretsHostKeysStateVersion) {
    throw TomSecretsHostKeysException(
      'state_version',
      'the key file of $host is in format $stateVersion, newer than the '
          '$tomSecretsHostKeysStateVersion this service reads: update this '
          'service',
    );
  }
  final version = int.tryParse('${object['version']}');
  final written = DateTime.tryParse('${object['written']}');
  final writer = object['writer'];
  if (version == null || version < 1 || written == null || writer is! String) {
    throw const TomSecretsHostKeysException(
      'malformed',
      'no version, time or writer',
    );
  }
  if (version < versionSeen) {
    throw TomSecretsHostKeysException(
      'rolled_back',
      'the key file of $host is at version $version, below the $versionSeen '
          'seen',
    );
  }
  try {
    final serverJson = switch (object['server']) {
      final String json => (jsonDecode(json) as Map).cast<String, Object?>(),
      null => null,
      _ => throw const FormatException('server is no JSON text'),
    };
    final releaseKeys = [
      for (final k in (serverJson?['releaseKeys'] as List? ?? const []))
        (k as Map).cast<String, Object?>(),
    ];
    final server = serverJson == null
        ? null
        : TomSecretsHostKeysServer.fromJson({
            for (final e in serverJson.entries)
              if (e.key != 'releaseKeys') e.key: e.value,
          });
    final keys = TomSecretsHostKeys(
      host: host,
      version: version,
      writer: writer,
      written: written.toUtc(),
      vaults: [
        for (final v in jsonDecode('${object['vaults']}') as List)
          TomSecretsHostVault._fromJson((v as Map).cast<String, Object?>()),
      ],
      grants: [
        for (final g in jsonDecode('${object['grants']}') as List)
          (g as Map).cast<String, Object?>(),
      ],
      approvers: [
        for (final a in jsonDecode('${object['approvers']}') as List)
          TomSecretsHostApprover._fromJson((a as Map).cast<String, Object?>()),
      ],
      configYaml: switch (object['config']) {
        final String c when c.isNotEmpty => c,
        _ => null,
      },
      server: server,
      // [D] A single server's release keys ride in its server section
      // (protocol.md 6.31): its signed fields stay as older readers sign
      // them.
      releaseKeys: releaseKeys,
      moved: switch (object['moved']) {
        final String locator => locator,
        null => null,
        _ => throw const FormatException('moved is no locator'),
      },
      memberStatement: (object['memberStatement'] as Map?)
          ?.cast<String, Object?>(),
    );
    keys._checkLimits();
    if ({for (final v in keys.vaults) v.name}.length != keys.vaults.length) {
      throw const FormatException('a vault twice');
    }
    return keys;
  } on TomSecretsHostKeysException {
    rethrow;
  } on Object catch (e) {
    throw TomSecretsHostKeysException('malformed', 'the content: $e');
  }
}

/// The key-change statements (`tsm-keychange-v1`, protocol.md 9.4) a key
/// file of [host] carries, read with this device's slot [secret] WITHOUT
/// checking who signed the file: what a server needs when its approver
/// rotated its approver key and signed the file with the new one, which
/// the server does not know yet. Each statement must be checked on its own
/// (`tomSecretsAcceptKeyChange`, signed by the old key the reader recorded)
/// before anything is taken from it; then the file is opened again with
/// [tomSecretsOpenHostKeys]. Empty when the file does not open or holds
/// none.
Future<List<Map<String, Object?>>> tomSecretsHostKeysKeyChanges(
  Uint8List file, {
  required String host,
  required TomSecretsSlotKeyPair secret,
}) async {
  try {
    final content = await tomSecretsOuterDecrypt(
      file,
      path: tomSecretsHostKeysPath(host),
      keys: const [],
      slotSecrets: [secret],
    );
    final object = (jsonDecode(utf8.decode(content)) as Map)
        .cast<String, Object?>();
    final group = tomSecretsGroupOfHost(host);
    if (group == null ? object['host'] != host : object['group'] != group) {
      return const [];
    }
    final grants = object['grants'];
    return [
      for (final g in (grants is String ? jsonDecode(grants) : grants) as List)
        if (g is Map &&
            tomSecretsSignedKindOf(g.cast<String, Object?>()) ==
                TomSecretsSignedKind.keyChange)
          g.cast<String, Object?>(),
    ];
  } on Object {
    return const [];
  }
}

/// The merge of two writers' key files [a] and [b] of the same host (each
/// written from what the writer had seen): per vault the entry or removal of
/// the higher version; the grants, revocations and approval records
/// together (a revoked grant left out, a grant written twice by its later
/// expiry); the approvers together (the newer file's first); the shared
/// configuration of the newer file. Its version is the higher one, so the
/// next write stands above both. Throws [ArgumentError] for two hosts.
TomSecretsHostKeys tomSecretsMergeHostKeys(
  TomSecretsHostKeys a,
  TomSecretsHostKeys b,
) {
  if (a.host != b.host) {
    throw ArgumentError('key files of ${a.host} and ${b.host}');
  }
  final newer = b.version > a.version ? b : a;
  final older = identical(newer, a) ? b : a;
  final vaults = <String, TomSecretsHostVault>{};
  for (final v in [...older.vaults, ...newer.vaults]) {
    final had = vaults[v.name];
    if (had == null || v.version >= had.version) vaults[v.name] = v;
  }
  final objects = <String, Map<String, Object?>>{};
  for (final o in [...older.grants, ...newer.grants]) {
    final key = _grantKey(o);
    final had = objects[key];
    if (had == null ||
        '${o['expires'] ?? o['created'] ?? o['set'] ?? ''}'.compareTo(
              '${had['expires'] ?? had['created'] ?? had['set'] ?? ''}',
            ) >=
            0) {
      objects[key] = o;
    }
  }
  final revoked = {
    for (final o in objects.values)
      if (o['grantId'] != null) '${o['grantId']}',
  };
  final approvers = <String, TomSecretsHostApprover>{};
  for (final x in [...newer.approvers, ...older.approvers]) {
    approvers.putIfAbsent(x.device, () => x);
  }
  // A group's members: a removal or compromise stays (it is never undone
  // but by a new enrollment under another name); else the newer file's.
  final members = <String, TomSecretsGroupMember>{};
  for (final m in [...older.members, ...newer.members]) {
    final had = members[m.device];
    if (had == null || had.active || !m.active) members[m.device] = m;
  }
  final tokens = <String, TomSecretsEnrollTokenRecord>{};
  for (final t in [...older.tokens, ...newer.tokens]) {
    final had = tokens[t.id];
    tokens[t.id] = had != null && had.used != null ? had : t;
  }
  final seen = {...older.versionsSeen};
  for (final MapEntry(:key, :value) in newer.versionsSeen.entries) {
    if ((seen[key] ?? 0) < value) seen[key] = value;
  }
  // A grant's pin: the newer write wins (a removal is a write too).
  final pins = tomSecretsGroupPinEntries([...older.pins, ...newer.pins]);
  return TomSecretsHostKeys(
    host: a.host,
    version: newer.version,
    writer: newer.writer,
    written: newer.written,
    members: [...members.values],
    tokens: [...tokens.values],
    versionsSeen: seen,
    pins: [
      ...pins.values,
      // Entries of no grant (a signer's), each kept once.
      ...<String, Map<String, Object?>>{
        for (final p in [...older.pins, ...newer.pins])
          if (p['grant'] is! String) jsonEncode(p): p,
      }.values,
    ],
    policy: newer.policy ?? older.policy,
    releaseKeys: newer.releaseKeys.isNotEmpty
        ? newer.releaseKeys
        : older.releaseKeys,
    vaults: [...vaults.values]..sort((x, y) => x.name.compareTo(y.name)),
    grants: [
      for (final value in objects.values)
        if (tomSecretsSignedKindOf(value) != TomSecretsSignedKind.grant ||
            !revoked.contains('${value['id']}'))
          value,
    ],
    approvers: [...approvers.values],
    configYaml: newer.configYaml,
    server: newer.server ?? older.server,
    moved: newer.moved,
  );
}

/// **[D]** A group's pins (protocol.md 6.31) by grant id: of several
/// entries of one grant the newest (`at`) wins. Entries without a grant id
/// (a signer's, kept as they are) are left out.
Map<String, Map<String, Object?>> tomSecretsGroupPinEntries(
  List<Map<String, Object?>> pins,
) {
  final out = <String, Map<String, Object?>>{};
  for (final p in pins) {
    final grant = p['grant'];
    if (grant is! String) continue;
    final had = out[grant];
    final at = DateTime.tryParse('${p['at']}');
    final hadAt = had == null ? null : DateTime.tryParse('${had['at']}');
    if (had == null || (at != null && (hadAt == null || at.isAfter(hadAt)))) {
      out[grant] = p;
    }
  }
  return out;
}

/// **[D]** A pinned state as a group's pin holds it: the file's SHA-256,
/// and the folder's when the folder is pinned too.
final tomSecretsGroupPinPattern = RegExp(
  r'^[0-9a-f]{64}( folder:[0-9a-f]{64})?$',
);

/// **[D]** The state of a group's pin [entry], or null (none, or removed).
String? tomSecretsGroupPinState(Map<String, Object?>? entry) {
  if (entry == null || entry['removed'] == true) return null;
  final state = entry['state'];
  return state is String && state.isNotEmpty ? state : null;
}

/// **[D]** [pins] with the pin of grant [grantId] set to [state] (null:
/// removed, kept as an entry so a merge does not bring it back) by [by] at
/// [at]; one entry per grant.
List<Map<String, Object?>> tomSecretsSetGroupPin(
  List<Map<String, Object?>> pins,
  String grantId,
  String? state, {
  required String by,
  required DateTime at,
}) => [
  for (final p in pins)
    if (p['grant'] != grantId) p,
  {
    'grant': grantId,
    if (state != null) 'state': state else 'removed': true,
    'by': by,
    'at': at.toUtc().toIso8601String(),
  },
];

/// **[D]** [pins] with the next version of grant [grantId] set to [next]
/// (null: none) by [by] at [at]; the grant's pin (or its removal) kept.
List<Map<String, Object?>> tomSecretsSetNextPin(
  List<Map<String, Object?>> pins,
  String grantId,
  String? next, {
  required String by,
  required DateTime at,
}) {
  final had = tomSecretsGroupPinEntries(pins)[grantId];
  return [
    for (final p in pins)
      if (p['grant'] != grantId) p,
    {
      'grant': grantId,
      'state': ?had?['state'],
      if (had?['removed'] == true) 'removed': true,
      'next': ?next,
      'by': by,
      'at': at.toUtc().toIso8601String(),
    },
  ];
}
