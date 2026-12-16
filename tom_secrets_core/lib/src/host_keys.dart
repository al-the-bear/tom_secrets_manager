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
import 'control_location.dart' show TomSecretsServerLayout;
import 'grants.dart';
import 'outer.dart';
import 'primary.dart';
import 'security_profile.dart';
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
  /// than the version seen), `too_large` (beyond the limits), `malformed`.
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
  };

  static const _known = {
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

/// What a server's key file holds (protocol.md 6.10).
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
  }) : vaults = List.unmodifiable(vaults),
       grants = List.unmodifiable(grants),
       approvers = List.unmodifiable(approvers);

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
  );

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

  /// The security-profile statements of the server in its grants list
  /// (protocol.md 6.12), each signed by the approver that set it; the
  /// newest that verifies counts ([tomSecretsVerifySecurityProfile]).
  List<Map<String, Object?>> get securityProfiles => [
    for (final g in grants)
      if (tomSecretsIsSecurityProfileStatement(g)) g,
  ];

  /// This content with the security-profile [statement] in place of the
  /// ones it held: inside the grants list, so the file's signature and
  /// version cover it.
  TomSecretsHostKeys withSecurityProfile(Map<String, Object?> statement) =>
      _copy(
        grants: [
          for (final g in grants)
            if (!tomSecretsIsSecurityProfileStatement(g)) g,
          statement,
        ],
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
      _objects = [for (final g in content.grants) Map.of(g)];

  final TomSecretsHostKeys _content;
  final List<Map<String, Object?>> _objects;

  /// Whether a [write] or [remove] changed the list.
  bool changed = false;

  /// The content with the list as changed.
  TomSecretsHostKeys get keys => _content.withGrants(_objects);

  int _indexOf(TomSecretsSignedKind kind, Map<String, Object?> o) {
    final key = tomSecretsSignedObjectKey(kind, o);
    return _objects.indexWhere(
      (x) =>
          tomSecretsSignedKindOf(x) == kind &&
          tomSecretsSignedObjectKey(kind, x) == key,
    );
  }

  @override
  List<Map<String, Object?>> read(String host, TomSecretsSignedKind kind) => [
    if (host == _content.host)
      for (final o in _objects)
        if (tomSecretsSignedKindOf(o) == kind) Map.of(o),
  ];

  @override
  void write(
    String host,
    TomSecretsSignedKind kind,
    Map<String, Object?> object,
  ) {
    if (host != _content.host) {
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
    if (host != _content.host) return false;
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
/// [written] then. Throws [TomSecretsHostKeysException] (`too_large`) for
/// content beyond the limits. Answers the file and the content as written.
Future<({Uint8List file, TomSecretsHostKeys keys})> tomSecretsSealHostKeys(
  TomSecretsHostKeys content, {
  required String writer,
  required TomSecretsApproverKey signer,
  required TomSecretsSlotPublicKey serverSlot,
  required DateTime written,
}) async {
  content._checkLimits();
  final version = content.version + 1;
  final object = {
    'host': content.host,
    'version': '$version',
    'writer': writer,
    'written': written.toUtc().toIso8601String(),
    'vaults': jsonEncode([for (final v in content.vaults) v._toJson()]),
    'grants': jsonEncode(content.grants),
    'approvers': jsonEncode([for (final a in content.approvers) a._toJson()]),
    'config': content.configYaml ?? '',
    if (content.server != null) 'server': jsonEncode(content.server!.toJson()),
    'moved': ?content.moved,
  };
  final signed = await signer.signObject(
    TomSecretsSignedLabels.hostKeys,
    object,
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
  return (
    file: file,
    keys: TomSecretsHostKeys(
      host: content.host,
      version: version,
      writer: writer,
      written: written.toUtc(),
      vaults: content.vaults,
      grants: content.grants,
      approvers: content.approvers,
      configYaml: content.configYaml,
      server: content.server,
      moved: content.moved,
    ),
  );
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
      ) ==
      null) {
    throw TomSecretsHostKeysException(
      'unsigned',
      'the key file of $host is not signed by an approver it trusts',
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
      server: switch (object['server']) {
        final String json => TomSecretsHostKeysServer.fromJson(
          (jsonDecode(json) as Map).cast<String, Object?>(),
        ),
        null => null,
        _ => throw const FormatException('server is no JSON text'),
      },
      moved: switch (object['moved']) {
        final String locator => locator,
        null => null,
        _ => throw const FormatException('moved is no locator'),
      },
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
    if (object['host'] != host) return const [];
    return [
      for (final g in jsonDecode('${object['grants']}') as List)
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
  return TomSecretsHostKeys(
    host: a.host,
    version: newer.version,
    writer: newer.writer,
    written: newer.written,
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
