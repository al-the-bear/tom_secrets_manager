// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Release keys and release statements (protocol.md 6.31): how a
/// pinned grant follows its program to a new version without a prompt.
///
/// An approver registers a **release key** for a server group in its key
/// file (`releaseKeys`: `{keyId, key, scope {programs, expires?}, added,
/// addedBy}`). The key is an approver-key pair (9.2) kept by the program's
/// release pipeline. It signs **release statements** (`tsm-release-v1`,
/// 9.4): `{id, scope, program, platform, version, previousHash?, hash,
/// released, releaseKey}`, published into the group's control location
/// (`releases/<group>/<id>.json`).
///
/// A member takes a statement only when it verifies under a release key of
/// its group, the key's scope covers the statement's program and has not
/// expired, and the statement is released (not in the future). It then
/// accepts the program file at `hash` for a grant whose recorded pin names
/// `previousHash` (or, without one, any recorded pin of that program):
/// never a new grant, never a wider one, never another program.
library;

import 'dart:convert';
import 'dart:ffi' show Abi;
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:tom_kdbx_store/tom_kdbx_store.dart';
import 'package:tom_secrets_age/tom_secrets_age.dart';
import 'package:tom_secrets_client/admin.dart'
    show
        tomSecretsEnclavePlatform,
        tomSecretsNitroPcrStatePattern,
        tomSecretsNitroPcrsOfState;

import 'package:tom_secrets_attestation/tom_secrets_attestation.dart';
import 'server_groups.dart' show tomSecretsProductChild;

/// **[D]** The release scope of every host of the realm whose release
/// keys and statements live beside the primary (protocol.md 6.31): the
/// primary's `.tom-secrets/release-keys` entry labelled `*`, its statements
/// in `releases/_all/`. For a tool the workspace builds and every device
/// of the fleet runs (a program of `tom_binaries`).
const String tomSecretsAllHostsReleaseScope = '*';

/// The folder of a group's (or a host's) release statements in its control
/// location, or beside the primary; the all-hosts scope's is
/// `releases/_all` (no group or host id starts with `_`).
String tomSecretsReleasesFolder(String group) =>
    group == tomSecretsAllHostsReleaseScope
    ? 'releases/_all'
    : 'releases/$group';

/// **[D]** A new release key (protocol.md 6.31), as `tsm release keygen`
/// writes it and a `release-key` generation keeps it: `{key: {ed25519,
/// mlDsa65}, publicKey, keyId}`, the two seeds in base64.
Future<Map<String, Object?>> tomSecretsNewReleaseKey({Random? random}) async {
  final rng = random ?? Random.secure();
  List<int> seed() => [for (var i = 0; i < 32; i++) rng.nextInt(256)];
  final ed = seed();
  final ml = seed();
  final key = await TomSecretsApproverKey.fromSeeds(ed, ml);
  return {
    'key': {'ed25519': base64.encode(ed), 'mlDsa65': base64.encode(ml)},
    'publicKey': key.publicKey.toJson(),
    'keyId': key.keyId,
  };
}

/// The file of release statement [id] of [group].
String tomSecretsReleaseFilePath(String group, String id) =>
    '${tomSecretsReleasesFolder(group)}/$id.json';

/// The most statements a member takes from a group's folder (the newest
/// by `released`).
const int tomSecretsReleasesKept = 256;

/// The platform names of a release statement: `<os>-<arch>`, e.g.
/// `linux-x64`, `macos-arm64`, `windows-x64`.
String tomSecretsReleasePlatform() {
  final os = Platform.isMacOS
      ? 'macos'
      : Platform.isWindows
      ? 'windows'
      : 'linux';
  final abi = Abi.current().toString();
  final arch = abi.endsWith('arm64')
      ? 'arm64'
      : abi.endsWith('x64')
      ? 'x64'
      : abi.split('_').last;
  return '$os-$arch';
}

/// Why a release key or statement is refused.
final class TomSecretsReleaseException implements Exception {
  /// A refusal: [reason] is `format`, `unknown_key`, `signature`,
  /// `release_scope`, `expired` or `not_yet`.
  const TomSecretsReleaseException(this.reason, this.message);

  /// The reason.
  final String reason;

  /// What happened.
  final String message;

  @override
  String toString() => 'release refused ($reason): $message';
}

/// Whether [path] (a program's absolute path, `/` separated) matches
/// [pattern]: `*` matches within one path segment, `**` across segments,
/// anything else literally. Windows paths are compared with `/` and in
/// lower case.
bool tomSecretsProgramMatches(String pattern, String path) {
  String norm(String s) {
    final slashed = s.replaceAll(r'\', '/');
    return Platform.isWindows ? slashed.toLowerCase() : slashed;
  }

  final p = norm(pattern);
  final regex = StringBuffer('^');
  for (var i = 0; i < p.length; i++) {
    final c = p[i];
    if (c == '*') {
      if (i + 1 < p.length && p[i + 1] == '*') {
        regex.write('.*');
        i++;
      } else {
        regex.write('[^/]*');
      }
    } else {
      regex.write(RegExp.escape(c));
    }
  }
  regex.write(r'$');
  return RegExp(regex.toString()).hasMatch(norm(path));
}

/// A group's release key: what it may speak for.
final class TomSecretsReleaseKey {
  /// A key: its public half, the programs it may speak for, until when.
  TomSecretsReleaseKey({
    required this.key,
    required this.programs,
    this.expires,
    this.added,
    this.addedBy,
  });

  /// The key pair's public half.
  final TomSecretsApproverPublicKey key;

  /// The program path patterns it may speak for
  /// ([tomSecretsProgramMatches]).
  final List<String> programs;

  /// When it stops counting, or null.
  final DateTime? expires;

  /// When an approver registered it, and which device.
  final DateTime? added;

  /// The device that registered it.
  final String? addedBy;

  /// Its key id.
  String get keyId => key.keyId;

  /// Whether it covers the program [path].
  bool covers(String path) =>
      programs.any((p) => tomSecretsProgramMatches(p, path));

  /// Whether it has expired at [now].
  bool expiredAt(DateTime now) => expires != null && !now.isBefore(expires!);

  /// The entry of the group key file's `releaseKeys`.
  Map<String, Object?> toJson() => {
    'keyId': keyId,
    'key': key.toJson(),
    'scope': {
      'programs': programs,
      'expires': ?expires?.toUtc().toIso8601String(),
    },
    'added': ?added?.toUtc().toIso8601String(),
    'addedBy': ?addedBy,
  };

  /// From [toJson]. Throws [TomSecretsReleaseException] (`format`) for an
  /// entry that is no key or whose `keyId` is not its key's.
  factory TomSecretsReleaseKey.fromJson(Map<String, Object?> json) {
    try {
      final key = TomSecretsApproverPublicKey.fromJson(
        (json['key']! as Map).cast(),
      );
      if (json['keyId'] != key.keyId) {
        throw const FormatException('keyId');
      }
      final scope = (json['scope'] as Map? ?? const {}).cast<String, Object?>();
      final programs = [
        for (final p in scope['programs'] as List? ?? const [])
          if (p is String && p.isNotEmpty) p,
      ];
      if (programs.isEmpty) throw const FormatException('programs');
      final expires = scope['expires'];
      final added = json['added'];
      return TomSecretsReleaseKey(
        key: key,
        programs: programs,
        expires: expires == null ? null : DateTime.parse('$expires').toUtc(),
        added: added == null ? null : DateTime.parse('$added').toUtc(),
        addedBy: json['addedBy'] as String?,
      );
    } on TomSecretsReleaseException {
      rethrow;
    } on Object catch (e) {
      throw TomSecretsReleaseException('format', 'not a release key: $e');
    }
  }

  /// The keys of a group key file's `releaseKeys` that read; the others
  /// are left out.
  static List<TomSecretsReleaseKey> listOf(Iterable<Object?> entries) => [
    for (final e in entries)
      if (e is Map) ?_tryKey(e.cast()),
  ];

  static TomSecretsReleaseKey? _tryKey(Map<String, Object?> json) {
    try {
      return TomSecretsReleaseKey.fromJson(json);
    } on TomSecretsReleaseException {
      return null;
    }
  }
}

/// **[D]** The label a release statement [json] is signed under:
/// `tsm-release-v2` when it names further digests (`images`, protocol.md
/// 6.31), else `tsm-release-v1`.
String tomSecretsReleaseLabel(Map<String, Object?> json) =>
    json.containsKey('images')
    ? TomSecretsWorkloadLabels.releaseImages
    : TomSecretsWorkloadLabels.release;

/// A taken release statement (`tsm-release-v1`, or `tsm-release-v2` with
/// further digests).
final class TomSecretsRelease {
  TomSecretsRelease._(this.json, this.key);

  /// The statement as signed.
  final Map<String, Object?> json;

  /// The release key that signed it.
  final TomSecretsReleaseKey key;

  /// Its id.
  String get id => json['id']! as String;

  /// The program it is for: its path (or a pattern the key's scope covers).
  String get program => json['program']! as String;

  /// The platform (`<os>-<arch>`, [tomSecretsReleasePlatform]).
  String get platform => json['platform']! as String;

  /// The version, as the pipeline names it.
  String get version => json['version']! as String;

  /// The pinned state of the version it follows, or null (any).
  String? get previousHash => json['previousHash'] as String?;

  /// The pinned state of the new version: the program file's SHA-256, or
  /// `<sha256> folder:<sha256>` with its folder (protocol.md 7.3).
  String get hash => json['hash']! as String;

  /// When it was released.
  DateTime get released => DateTime.parse(json['released']! as String);

  /// **[D]** An image release (platform `oci`): its program is the image
  /// repository, its hashes image digests (`sha256:<hex>`).
  bool get isImage => platform == tomSecretsImagePlatform;

  /// **[D]** An enclave release (platform `nitro`, security.md, Measured
  /// key release): its program the enclave image's name, its hashes PCR
  /// states (`pcr0:<hex> pcr1:<hex> ...`).
  bool get isEnclave => platform == tomSecretsEnclavePlatform;

  /// **[D]** An enclave release's measurements (index → 48 bytes), the
  /// PCRs a KMS key policy releases its key to; null for another release.
  Map<int, Uint8List>? get enclavePcrs =>
      isEnclave ? tomSecretsNitroPcrsOfState(hash) : null;

  /// **[D]** A confidential VM's release (platform `sev-snp` or `tdx`,
  /// security.md, Measured key release, M2): its program the VM image's
  /// name, its hashes launch measurement states (`measurement:<hex>`,
  /// `mrtd:<hex> rtmr0:<hex> ...`), its version the service version the
  /// image runs.
  bool get isConfidential =>
      TomSecretsConfidentialPlatform.of(platform) != null;

  /// **[D]** An image release's further digests of the same build (the
  /// per-platform manifests of an index), beside [hash].
  List<String> get images => [
    for (final d in json['images'] as List? ?? const []) '$d',
  ];

  /// **[D]** Whether this image release carries a pod grant pinned to the
  /// image digest [recorded] over to [current], for a container of the
  /// image repository [repository] (protocol.md 6.31): the repository its
  /// program (or matched by it) and covered by its key's scope, its
  /// `previousHash` (when named) [recorded], and [current] its `hash` or
  /// one of its `images`.
  bool carriesImage({
    required String repository,
    required String recorded,
    required String current,
  }) {
    if (!isImage) return false;
    if (!key.covers(repository)) return false;
    if (program != repository &&
        !tomSecretsProgramMatches(program, repository)) {
      return false;
    }
    final previous = previousHash;
    if (previous != null && previous != recorded) return false;
    return current == hash || images.contains(current);
  }

  /// Whether it carries a pin recorded as [recorded] over to [current], for
  /// the program at [path] on [platform]: the program and platform its own
  /// and covered by its key's scope, its `previousHash` (when named) the
  /// recorded file's, and its `hash` the current state: the whole state
  /// (`<file> folder:<folder>`) when the current one pins the folder too,
  /// else the file's hash.
  bool carries({
    required String path,
    required String platform,
    required String recorded,
    required String current,
  }) {
    String file(String state) => state.split(' folder:').first;
    if (platform != this.platform) return false;
    if (!key.covers(path)) return false;
    if (program != path && !tomSecretsProgramMatches(program, path)) {
      return false;
    }
    final previous = previousHash;
    if (previous != null &&
        previous != recorded &&
        file(previous) != file(recorded)) {
      return false;
    }
    if (current.contains(' folder:')) return hash == current;
    return file(hash) == current;
  }

  /// The statement [json] checked against a group's [keys] at [now]:
  /// signed by one of them with both algorithms, its program in that key's
  /// scope, the key not expired, the statement released. Throws
  /// [TomSecretsReleaseException].
  static Future<TomSecretsRelease> accept(
    Map<String, Object?> json,
    Iterable<TomSecretsReleaseKey> keys, {
    required DateTime now,
  }) async {
    for (final name in const [
      'id',
      'program',
      'platform',
      'version',
      'hash',
      'released',
      'releaseKey',
    ]) {
      final v = json[name];
      if (v is! String || v.isEmpty) {
        throw TomSecretsReleaseException('format', 'no $name');
      }
    }
    if (json['previousHash'] != null && json['previousHash'] is! String) {
      throw const TomSecretsReleaseException('format', 'previousHash');
    }
    // An image release names image digests, a program release pinned
    // states (protocol.md 7.3).
    final image = json['platform'] == tomSecretsImagePlatform;
    // An enclave release names PCR states (security.md, Measured key
    // release).
    final enclave = json['platform'] == tomSecretsEnclavePlatform;
    // A confidential VM's release names launch measurement states of its
    // platform (security.md, Measured key release, M2).
    final confidential = TomSecretsConfidentialPlatform.of(
      json['platform'] as String?,
    );
    final state = image
        ? tomSecretsImageDigestPattern
        : enclave
        ? tomSecretsNitroPcrStatePattern
        : confidential != null
        ? tomSecretsConfidentialStatePattern
        : RegExp(r'^[0-9a-f]{64}( folder:[0-9a-f]{64})?$');
    if (!state.hasMatch(json['hash']! as String)) {
      throw const TomSecretsReleaseException('format', 'hash');
    }
    if (json['previousHash'] case final String previous
        when !state.hasMatch(previous)) {
      throw const TomSecretsReleaseException('format', 'previousHash');
    }
    if (confidential != null) {
      for (final h in [json['hash'], json['previousHash']]) {
        if (h is String && !tomSecretsConfidentialStateFits(h, confidential)) {
          throw const TomSecretsReleaseException('format', 'hash');
        }
      }
    }
    if (enclave) {
      try {
        tomSecretsNitroPcrsOfState(json['hash']! as String);
        if (json['previousHash'] case final String previous) {
          tomSecretsNitroPcrsOfState(previous);
        }
      } on FormatException {
        throw const TomSecretsReleaseException('format', 'hash');
      }
    }
    final images = json['images'];
    if (images != null &&
        (!image ||
            images is! List ||
            images.any(
              (d) => d is! String || !tomSecretsImageDigestPattern.hasMatch(d),
            ))) {
      throw const TomSecretsReleaseException('format', 'images');
    }
    final released = DateTime.tryParse(json['released']! as String);
    if (released == null) {
      throw const TomSecretsReleaseException('format', 'released');
    }
    final key = keys.where((k) => k.keyId == json['releaseKey']).firstOrNull;
    if (key == null) {
      throw const TomSecretsReleaseException(
        'unknown_key',
        'no release key of the group signed it',
      );
    }
    // A statement naming further digests is signed with them
    // (`tsm-release-v2`) and verified only under that label: a digest added
    // to a signed statement, or one taken away, breaks its signatures.
    if (await tomSecretsWorkloadSignedBy(tomSecretsReleaseLabel(json), json, [
          key.key,
        ]) ==
        null) {
      throw const TomSecretsReleaseException(
        'signature',
        'the release key\'s signatures do not hold',
      );
    }
    if (key.expiredAt(now)) {
      throw const TomSecretsReleaseException(
        'expired',
        'the release key has expired',
      );
    }
    final program = json['program']! as String;
    // The statement's program must lie inside the key's scope: a pattern
    // only when every path it names does (a pattern the scope names, or a
    // path a scope pattern matches).
    if (!key.programs.contains(program) && !key.covers(program)) {
      throw TomSecretsReleaseException(
        'release_scope',
        'the release key may not speak for $program',
      );
    }
    final scope = json['scope'];
    if (scope != null && scope is! String) {
      throw const TomSecretsReleaseException('format', 'scope');
    }
    if (released.isAfter(now.add(const Duration(minutes: 5)))) {
      throw const TomSecretsReleaseException(
        'not_yet',
        'released in the future',
      );
    }
    return TomSecretsRelease._(Map.unmodifiable(json), key);
  }

  /// A statement signed by [releaseKey] (the pipeline's): [program] (a
  /// path, or a pattern its scope covers) on [platform] at [version], the
  /// new [hash] and, optionally, the [previousHash] it follows. [scope] is
  /// the group (`group:<group>`) or host it is meant for, informative.
  static Future<Map<String, Object?>> sign(
    TomSecretsApproverKey releaseKey, {
    required String id,
    required String program,
    required String platform,
    required String version,
    required String hash,
    String? previousHash,
    String? scope,
    List<String> images = const [],
    required DateTime released,
  }) => tomSecretsSignWorkload(
    releaseKey,
    images.isEmpty
        ? TomSecretsWorkloadLabels.release
        : TomSecretsWorkloadLabels.releaseImages,
    {
      'id': id,
      if (images.isNotEmpty) 'images': images,
      'scope': ?scope,
      'program': program,
      'platform': platform,
      'version': version,
      'previousHash': ?previousHash,
      'hash': hash,
      'released': released.toUtc().toIso8601String(),
      'releaseKey': releaseKey.keyId,
    },
  );

  /// The statements of [texts] (the files of a group's release folder)
  /// that [keys] accept at [now], newest first, at most
  /// [tomSecretsReleasesKept]; each refused one is handed to [refused] with
  /// its reason.
  static Future<List<TomSecretsRelease>> acceptAll(
    Iterable<String> texts,
    Iterable<TomSecretsReleaseKey> keys, {
    required DateTime now,
    void Function(String? id, TomSecretsReleaseException e)? refused,
  }) async {
    final taken = <TomSecretsRelease>[];
    for (final text in texts) {
      Map<String, Object?> json;
      try {
        json = (jsonDecode(text) as Map).cast();
      } on Object {
        refused?.call(
          null,
          const TomSecretsReleaseException('format', 'not JSON'),
        );
        continue;
      }
      try {
        taken.add(await accept(json, keys, now: now));
      } on TomSecretsReleaseException catch (e) {
        refused?.call(json['id'] as String?, e);
      }
    }
    taken.sort((a, b) => b.released.compareTo(a.released));
    return taken.length > tomSecretsReleasesKept
        ? taken.sublist(0, tomSecretsReleasesKept)
        : taken;
  }
}

/// **[D]** The platform of an image release (protocol.md 6.31).
const String tomSecretsImagePlatform = 'oci';

/// **[D]** An image digest as an image release names it.
final tomSecretsImageDigestPattern = RegExp(r'^sha256:[0-9a-f]{64}$');

/// **[D]** The repository of the image reference [image]
/// (`ghcr.io/acme/web-api:2.4.1`, `...@sha256:<hex>`): without its digest
/// and tag.
String tomSecretsImageRepository(String image) {
  var repo = image;
  final at = repo.indexOf('@');
  if (at >= 0) repo = repo.substring(0, at);
  final slash = repo.lastIndexOf('/');
  final colon = repo.lastIndexOf(':');
  if (colon > slash) repo = repo.substring(0, colon);
  return repo;
}

/// **[D]** The primary's group of release keys for hosts that are no
/// server group member and no server with a key file (protocol.md 6.31):
/// `.tom-secrets/release-keys`, one entry per host.
const String tomSecretsReleaseKeysGroup = 'release-keys';

const _releaseKeys = KdbxKey('tsm.releaseKeys');

/// **[D]** The release keys of hosts kept in the primary vault [file]
/// (`.tom-secrets/release-keys`): a desktop or a host whose grants live in
/// `tsm.grants/<host>`; its statements lie beside the primary in
/// `releases/<host>/` (protocol.md 6.31).
final class TomSecretsHostReleaseKeys {
  /// The release keys of [file].
  TomSecretsHostReleaseKeys(this.file);

  /// The primary vault.
  final KdbxFile file;

  /// The release keys of [host] (each `{keyId, key, scope, added?,
  /// addedBy?}`, as a group key file's `releaseKeys`).
  List<Map<String, Object?>> of(String host) {
    final entry = tomSecretsProductChild(
      file,
      tomSecretsReleaseKeysGroup,
    )?.entries.where((e) => e.label == host).firstOrNull;
    final text = entry?.getString(_releaseKeys)?.getText();
    if (text == null) return const [];
    try {
      return [
        for (final e in jsonDecode(text) as List)
          (e as Map).cast<String, Object?>(),
      ];
    } on Object {
      return const [];
    }
  }

  /// The hosts with release keys.
  List<String> hosts() => [
    for (final e
        in tomSecretsProductChild(file, tomSecretsReleaseKeysGroup)?.entries ??
            const <KdbxEntry>[])
      ?e.label,
  ];

  /// [host]'s keys with [entry] added (replacing one of its `keyId`), or
  /// with [removeKeyId] removed.
  void set(String host, {Map<String, Object?>? entry, String? removeKeyId}) {
    final keys = [
      for (final k in of(host))
        if (k['keyId'] != (entry?['keyId'] ?? removeKeyId)) k,
      ?entry,
    ];
    final group = tomSecretsProductChild(
      file,
      tomSecretsReleaseKeysGroup,
      create: true,
    )!;
    var found = group.entries.where((e) => e.label == host).firstOrNull;
    if (keys.isEmpty) {
      if (found != null) file.deletePermanently(found);
      return;
    }
    if (found == null) {
      found = KdbxEntry.create(file, group);
      group.addEntry(found);
      found.label = host;
    }
    final target = found;
    target.modify(
      () => target.setString(_releaseKeys, PlainValue(jsonEncode(keys))),
    );
  }
}
