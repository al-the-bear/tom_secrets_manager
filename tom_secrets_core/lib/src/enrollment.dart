// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Enrollment of workload machines into a server group (protocol.md
/// 6.27): the enrollment token of E3, the enrollment request a machine
/// sends (E2 as a file, E3 with the token's proof) and the enrollment
/// bundle a machine is set up from.
///
/// A machine always makes its own keys; the request carries only their
/// public halves, signed by its new approver key, so it proves it holds
/// them. A token is a single-use secret bound to a group: its proof key
/// stays with the approvers (`.tom-secrets/enroll-tokens/<id>` in the
/// primary), the group key file records only its id, expiry and use.
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:tom_crypto/tom_crypto.dart'
    show TomHkdf, tomConstantTimeBytesEquals;
import 'package:tom_secrets_age/tom_secrets_age.dart';

import 'outer.dart';

/// A server group's id (`groupId`, common.json): 3 to 32 of `a-z 0-9 -`,
/// starting with a letter or digit.
final RegExp tomSecretsGroupIdPattern = RegExp(r'^[a-z0-9][a-z0-9-]{2,31}$');

/// The grant host of a group: a grant whose host is it holds on every
/// member (protocol.md 6.28).
String tomSecretsGroupHost(String group) => 'group:$group';

/// The group a grant host names (`group:<group>`), or null.
String? tomSecretsGroupOfHost(String host) =>
    host.startsWith('group:') ? host.substring('group:'.length) : null;

/// The salt of an enrollment token's proof key.
const String tomSecretsEnrollTokenSalt = 'tsm-enroll-token-v1';

/// An enrollment token's longest life (protocol.md 6.27: 1,440 minutes).
const Duration tomSecretsEnrollTokenMaxTtl = Duration(minutes: 1440);

/// Why an enrollment token, request or bundle was not taken.
final class TomSecretsEnrollmentException implements Exception {
  /// A refusal: [reason] and [message].
  const TomSecretsEnrollmentException(this.reason, this.message);

  /// `format` (no token, request or bundle), `signature` (the request does
  /// not carry its own key's signatures), `enroll_token` (an unknown,
  /// used, expired or wrong token), `group` (another group's).
  final String reason;

  /// What is wrong.
  final String message;

  @override
  String toString() => 'TomSecretsEnrollmentException($reason): $message';
}

const String _base32 = 'abcdefghijklmnopqrstuvwxyz234567';

String _lowerBase32(List<int> bytes) {
  final out = StringBuffer();
  var buffer = 0;
  var bits = 0;
  for (final b in bytes) {
    buffer = (buffer << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out.write(_base32[(buffer >> (bits - 5)) & 31]);
      bits -= 5;
    }
  }
  if (bits > 0) out.write(_base32[(buffer << (5 - bits)) & 31]);
  return out.toString();
}

/// An enrollment token `tsmenroll1.<group>.<id>.<secret>` (protocol.md
/// 6.27): `<id>` 10 random bytes in lower-case base32, `<secret>` 32 random
/// bytes in base64url without padding.
final class TomSecretsEnrollToken {
  /// The token of [group] with [id] and [secret] (base64url).
  const TomSecretsEnrollToken({
    required this.group,
    required this.id,
    required this.secret,
  });

  /// A new token of [group].
  factory TomSecretsEnrollToken.generate(String group, {Random? random}) {
    if (!tomSecretsGroupIdPattern.hasMatch(group)) {
      throw ArgumentError.value(group, 'group', 'no group id');
    }
    final r = random ?? Random.secure();
    List<int> bytes(int n) => [for (var i = 0; i < n; i++) r.nextInt(256)];
    return TomSecretsEnrollToken(
      group: group,
      id: _lowerBase32(bytes(10)),
      secret: base64Url.encode(bytes(32)).replaceAll('=', ''),
    );
  }

  static final RegExp _pattern = RegExp(
    r'^tsmenroll1\.([a-z0-9][a-z0-9-]{2,31})\.([a-z2-7]{16})\.'
    r'([A-Za-z0-9_-]{43})$',
  );

  /// The token of [text]. Throws [TomSecretsEnrollmentException]
  /// (`format`).
  factory TomSecretsEnrollToken.parse(String text) {
    final m = _pattern.firstMatch(text.trim());
    if (m == null) {
      throw const TomSecretsEnrollmentException(
        'format',
        'no enrollment token (tsmenroll1.<group>.<id>.<secret>)',
      );
    }
    final secret = m.group(3)!;
    final List<int> bytes;
    try {
      bytes = base64Url.decode('$secret=');
    } on FormatException {
      throw const TomSecretsEnrollmentException(
        'format',
        'the token\'s secret is no base64url',
      );
    }
    if (base64Url.encode(bytes).replaceAll('=', '') != secret) {
      throw const TomSecretsEnrollmentException(
        'format',
        'the token\'s secret is not canonical base64url',
      );
    }
    return TomSecretsEnrollToken(
      group: m.group(1)!,
      id: m.group(2)!,
      secret: secret,
    );
  }

  /// The group it enrolls into.
  final String group;

  /// Its id (what the group key file records).
  final String id;

  /// Its secret, base64url without padding.
  final String secret;

  /// The token's text.
  String get text => 'tsmenroll1.$group.$id.$secret';

  /// Its proof key: HKDF-SHA-256 over the 32 secret bytes, salt
  /// `tsm-enroll-token-v1`, 32 bytes. What the approvers keep.
  Uint8List proofKey() => tomSecretsEnrollProofKey(secret);

  @override
  String toString() => 'TomSecretsEnrollToken($group, $id, ***)';
}

/// The proof key of a token's [secret] (base64url).
Uint8List tomSecretsEnrollProofKey(String secret) => TomHkdf.sha256.derive(
  base64Url.decode('$secret='),
  salt: utf8.encode(tomSecretsEnrollTokenSalt),
  info: const [],
  length: 32,
);

/// An enrollment request (protocol.md 6.27): the machine's public keys,
/// signed by its new approver key, with its proof.
final class TomSecretsEnrollRequest {
  TomSecretsEnrollRequest._(this.json);

  /// The request as it travels (`enrollRequest`, common.json).
  final Map<String, Object?> json;

  /// A request of [device] for [group]: [identity] its service identity
  /// public key, [approver] its new approver key (which signs it),
  /// [slotKey] its slot public key; with [token] the token's proof, with
  /// [platformProof] the platform proof it makes for the request's binding
  /// (E4, `tomSecretsMakePlatformProof`), else a proof of kind `none` (an
  /// approver checks the machine by its words).
  static Future<TomSecretsEnrollRequest> make({
    required String group,
    required String device,
    required List<int> identity,
    required TomSecretsApproverKey approver,
    required TomSecretsSlotPublicKey slotKey,
    required String platform,
    required Map<String, Object?> versions,
    required DateTime created,
    TomSecretsEnrollToken? token,
    Future<Map<String, Object?>> Function(String binding)? platformProof,
    Random? random,
  }) async {
    if (!tomSecretsGroupIdPattern.hasMatch(group)) {
      throw ArgumentError.value(group, 'group', 'no group id');
    }
    if (token != null && token.group != group) {
      throw TomSecretsEnrollmentException(
        'group',
        'the token enrolls into ${token.group}, not $group',
      );
    }
    final r = random ?? Random.secure();
    final object = <String, Object?>{
      'format': 'tsm-enrollment-request',
      'version': 1,
      'group': group,
      'device': device,
      'identity': base64.encode(identity),
      'approverKey': approver.publicKey.toJson(),
      'slotKey': slotKey.toBase64(),
      'platform': platform,
      'versions': versions,
      'created': _time(created),
      'nonce': base64.encode([for (var i = 0; i < 16; i++) r.nextInt(256)]),
    };
    final bytes = tomSecretsWorkloadSignedBytes(
      TomSecretsWorkloadLabels.enrollRequest,
      object,
    );
    final binding = crypto.sha256.convert(bytes).toString();
    return TomSecretsEnrollRequest._({
      ...object,
      'proof': platformProof != null
          ? await platformProof(binding)
          : token == null
          ? {'kind': 'none'}
          : {
              'kind': 'token',
              'token': token.id,
              'mac': base64.encode(
                crypto.Hmac(
                  crypto.sha256,
                  token.proofKey(),
                ).convert(bytes).bytes,
              ),
            },
      'signatures': await approver.sign(
        TomSecretsWorkloadLabels.enrollRequest,
        bytes,
      ),
    });
  }

  /// The request of [json] (its shape checked, not its signatures: see
  /// [selfSigned]). Throws [TomSecretsEnrollmentException] (`format`).
  factory TomSecretsEnrollRequest.fromJson(Map<String, Object?> json) {
    Never bad(String why) =>
        throw TomSecretsEnrollmentException('format', 'no request: $why');
    if (json['format'] != 'tsm-enrollment-request' || json['version'] != 1) {
      bad('not tsm-enrollment-request version 1');
    }
    final group = json['group'];
    if (group is! String || !tomSecretsGroupIdPattern.hasMatch(group)) {
      bad('no group id');
    }
    final device = json['device'];
    if (device is! String ||
        !RegExp(r'^[A-Za-z0-9._-]{1,64}$').hasMatch(device)) {
      bad('no device name');
    }
    for (final name in [
      'identity',
      'slotKey',
      'platform',
      'created',
      'nonce',
    ]) {
      if (json[name] is! String) bad('no $name');
    }
    if (DateTime.tryParse(json['created']! as String) == null) bad('created');
    if (json['versions'] is! Map) bad('no versions');
    if (json['proof'] is! Map) bad('no proof');
    if (json['signatures'] is! List) bad('no signatures');
    final request = TomSecretsEnrollRequest._(Map.of(json));
    try {
      request.approverKey;
      request.slotKey;
      base64.decode(json['identity']! as String);
    } on Object catch (e) {
      bad('a key does not read: $e');
    }
    return request;
  }

  /// The request of the text [text] (a request file).
  factory TomSecretsEnrollRequest.parse(String text) {
    final Object? json;
    try {
      json = jsonDecode(text);
    } on FormatException {
      throw const TomSecretsEnrollmentException('format', 'no JSON');
    }
    if (json is! Map) {
      throw const TomSecretsEnrollmentException('format', 'no JSON object');
    }
    return TomSecretsEnrollRequest.fromJson(json.cast<String, Object?>());
  }

  /// The group it asks to join.
  String get group => json['group']! as String;

  /// The machine's name.
  String get device => json['device']! as String;

  /// The service identity public key.
  Uint8List get identity => base64.decode(json['identity']! as String);

  /// The machine's approver public key.
  TomSecretsApproverPublicKey get approverKey =>
      TomSecretsApproverPublicKey.fromJson(
        (json['approverKey']! as Map).cast<String, Object?>(),
      );

  /// The machine's slot public key.
  TomSecretsSlotPublicKey get slotKey =>
      TomSecretsSlotPublicKey.fromBase64(json['slotKey']! as String);

  /// Its platform (`linux`, ...).
  String get platform => json['platform']! as String;

  /// The versions it runs.
  Map<String, Object?> get versions =>
      (json['versions']! as Map).cast<String, Object?>();

  /// When it was made.
  DateTime get created => DateTime.parse(json['created']! as String).toUtc();

  /// Its proof's kind (`none`, `token`, ...).
  String get proofKind => '${(json['proof']! as Map)['kind']}';

  /// The token id its proof names, or null.
  String? get tokenId => switch (json['proof']) {
    {'kind': 'token', 'token': final String id} => id,
    _ => null,
  };

  /// Its signed bytes (protocol.md 9.4).
  Uint8List get signedBytes => tomSecretsWorkloadSignedBytes(
    TomSecretsWorkloadLabels.enrollRequest,
    json,
  );

  /// The binding a platform proof carries: SHA-256 of the signed bytes,
  /// lower-case hex.
  String get binding => crypto.sha256.convert(signedBytes).toString();

  /// Its id: the first 32 hex digits of the binding (what an approver
  /// answers with `group.enroll.answer`).
  String get id => binding.substring(0, 32);

  /// Whether it carries its own approver key's signatures (both
  /// algorithms): the machine holds the key it names.
  Future<bool> selfSigned() async =>
      await tomSecretsWorkloadSignedBy(
        TomSecretsWorkloadLabels.enrollRequest,
        json,
        [approverKey],
      ) !=
      null;

  /// Whether its token proof is the HMAC under [proofKey].
  bool tokenMacValid(List<int> proofKey) {
    final proof = json['proof'];
    if (proof is! Map || proof['kind'] != 'token' || proof['mac'] is! String) {
      return false;
    }
    final Uint8List mac;
    try {
      mac = base64.decode(proof['mac'] as String);
    } on FormatException {
      return false;
    }
    final want = crypto.Hmac(crypto.sha256, proofKey).convert(signedBytes);
    return tomConstantTimeBytesEquals(mac, Uint8List.fromList(want.bytes));
  }

  /// The request file's text.
  String toText() => const JsonEncoder.withIndent('  ').convert(json);

  @override
  String toString() => 'TomSecretsEnrollRequest($group, $device, $proofKind)';
}

/// One approver of a group as a machine records it from its enrollment
/// bundle: its approver key verifies the group key file, its slot key names
/// its relay mailbox.
typedef TomSecretsEnrollApprover = ({
  String device,
  TomSecretsApproverPublicKey approverKey,
  TomSecretsSlotPublicKey slotKey,
});

/// **[D]** The tsm server an enrollment request may be posted to
/// (`POST /v1/enroll`, protocol.md 6.27): its address, pinned identity
/// key, and the client and realm whose admins answer it.
typedef TomSecretsEnrollStore = ({
  Uri server,
  Uint8List identity,
  String client,
  String realm,
});

/// The path of [device]'s request in a group's control location (a
/// writable group, protocol.md 6.27): `enroll/<group>/<device>.json`.
String tomSecretsEnrollFilePath(String group, String device) =>
    'enroll/$group/$device.json';

/// What a machine needs to join a group by E2 or E3 (protocol.md 6.27):
/// the group, where its key file is read (the control location's locator of
/// `hosts/groups/<group>.tsmx`), its approvers' public keys (the only keys
/// it trusts with the file: a public trust anchor, never a secret), and the
/// relay servers whose mailboxes its request goes to with their instance
/// tokens. `tsm groups bundle` writes it; the deployment gives it with the
/// token (`TSM_ENROLL_BUNDLE`), a person carries it for E2.
final class TomSecretsEnrollmentBundle {
  /// The bundle of [group].
  const TomSecretsEnrollmentBundle({
    required this.group,
    required this.keyFile,
    required this.approvers,
    this.relays = const [],
    this.readToken,
    this.store,
    this.writable = false,
    this.realmUid,
  });

  /// The group.
  final String group;

  /// **[D]** The uid of the realm whose approvers run the group (protocol.md
  /// 6.15), or null for a legacy realm: the machine records it and checks
  /// its group key file in that realm.
  final String? realmUid;

  /// The locator of the group key file.
  final String keyFile;

  /// The group's approvers.
  final List<TomSecretsEnrollApprover> approvers;

  /// The relays (`tsm:<url>`) the request goes through, with their instance
  /// tokens.
  final List<({String relay, String token})> relays;

  /// A read-only GitHub token for the control location, or null (a `file:`
  /// location, or a token the machine gets otherwise).
  final String? readToken;

  /// **[D]** The tsm server a request may be posted to, or null.
  final TomSecretsEnrollStore? store;

  /// **[D]** Whether the group's members may write its control location:
  /// then a request may be written there (`enroll/<group>/<device>.json`).
  final bool writable;

  /// The bundle as its file holds it.
  Map<String, Object?> toJson() => {
    'format': 'tsm-enrollment-bundle',
    'version': 1,
    'group': group,
    'keyFile': keyFile,
    'realmUid': ?realmUid,
    'approvers': [
      for (final a in approvers)
        {
          'device': a.device,
          'approverKey': a.approverKey.toJson(),
          'slotKey': a.slotKey.toBase64(),
        },
    ],
    if (relays.isNotEmpty)
      'relays': [
        for (final r in relays) {'relay': r.relay, 'token': r.token},
      ],
    'readToken': ?readToken,
    if (store case final s?)
      'store': {
        'server': '${s.server}',
        'identity': base64.encode(s.identity),
        'client': s.client,
        'realm': s.realm,
      },
    if (writable) 'writable': true,
  };

  /// The bundle of [json]. Throws [TomSecretsEnrollmentException]
  /// (`format`).
  factory TomSecretsEnrollmentBundle.fromJson(Map<String, Object?> json) {
    Never bad(String why) =>
        throw TomSecretsEnrollmentException('format', 'no bundle: $why');
    if (json['format'] != 'tsm-enrollment-bundle' || json['version'] != 1) {
      bad('not tsm-enrollment-bundle version 1');
    }
    final group = json['group'];
    if (group is! String || !tomSecretsGroupIdPattern.hasMatch(group)) {
      bad('no group id');
    }
    final keyFile = json['keyFile'];
    if (keyFile is! String ||
        !keyFile.endsWith(tomSecretsGroupKeysPath(group))) {
      bad('keyFile does not name ${tomSecretsGroupKeysPath(group)}');
    }
    try {
      final approvers = [
        for (final a in (json['approvers'] as List? ?? const []))
          (
            device: (a as Map)['device']! as String,
            approverKey: TomSecretsApproverPublicKey.fromJson(
              (a['approverKey']! as Map).cast<String, Object?>(),
            ),
            slotKey: TomSecretsSlotPublicKey.fromBase64(
              a['slotKey']! as String,
            ),
          ),
      ];
      if (approvers.isEmpty) bad('no approver');
      return TomSecretsEnrollmentBundle(
        group: group,
        keyFile: keyFile,
        approvers: approvers,
        relays: [
          for (final r in (json['relays'] as List? ?? const []))
            if (r case {'relay': final String relay, 'token': final String t})
              (relay: relay, token: t),
        ],
        readToken: json['readToken'] as String?,
        store: switch (json['store']) {
          null => null,
          {
            'server': final String server,
            'identity': final String identity,
            'client': final String client,
            'realm': final String realm,
          } =>
            (
              server: Uri.parse(server),
              identity: base64.decode(identity),
              client: client,
              realm: realm,
            ),
          _ => bad('store names server, identity, client and realm'),
        },
        writable: json['writable'] == true,
        realmUid: switch (json['realmUid']) {
          null => null,
          final String uid when tomSecretsRealmUidPattern.hasMatch(uid) => uid,
          _ => bad('realmUid is no realm uid'),
        },
      );
    } on TomSecretsEnrollmentException {
      rethrow;
    } on Object catch (e) {
      bad('$e');
    }
  }

  /// The bundle of the text [text].
  factory TomSecretsEnrollmentBundle.parse(String text) {
    final Object? json;
    try {
      json = jsonDecode(text);
    } on FormatException {
      throw const TomSecretsEnrollmentException('format', 'no JSON');
    }
    if (json is! Map) {
      throw const TomSecretsEnrollmentException('format', 'no JSON object');
    }
    return TomSecretsEnrollmentBundle.fromJson(json.cast<String, Object?>());
  }

  @override
  String toString() =>
      'TomSecretsEnrollmentBundle($group, ${approvers.length} approvers, '
      '${relays.length} relays${readToken == null ? '' : ', ***'})';
}

/// The group whose key file [locator] names (`…/hosts/groups/<group>.tsmx`),
/// or null.
String? tomSecretsGroupOfKeyFile(String locator) => RegExp(
  r'/hosts/groups/([a-z0-9][a-z0-9-]{2,31})\.tsmx$',
).firstMatch(locator)?.group(1);

/// The key file of [group] in its control location (protocol.md 6.28).
String tomSecretsGroupKeysPath(String group) {
  if (!tomSecretsGroupIdPattern.hasMatch(group)) {
    throw ArgumentError.value(group, 'group', 'no group id');
  }
  return 'hosts/groups/$group.tsmx';
}

String _time(DateTime t) =>
    t.toUtc().toIso8601String().replaceFirst(RegExp(r'\.\d+'), '');
