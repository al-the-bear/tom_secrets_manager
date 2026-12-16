// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Signed objects (protocol.md 9.1 to 9.4, DP-160): the length-prefixed
/// encoding, approver keys and their ids, the signed bytes of grants,
/// revocations, approval records and key-change statements, and their
/// signature list. A receiver accepts an object only when one recorded
/// approver key signed it with Ed25519 and with ML-DSA-65.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:cryptography/cryptography.dart';
import 'package:tom_pqc/tom_pqc.dart';

/// `lp(x)`: the length of [bytes] as 4 bytes big-endian, then the bytes.
Uint8List tomSecretsLp(List<int> bytes) {
  final out = Uint8List(4 + bytes.length);
  ByteData.sublistView(out).setUint32(0, bytes.length);
  out.setRange(4, out.length, bytes);
  return out;
}

/// `lp` of a text's UTF-8.
Uint8List tomSecretsLps(String text) => tomSecretsLp(utf8.encode(text));

/// A list: its item count as 4 bytes big-endian, then `lps` of each item.
Uint8List tomSecretsLpList(List<String> items) {
  final out = BytesBuilder()
    ..add((ByteData(4)..setUint32(0, items.length)).buffer.asUint8List());
  for (final item in items) {
    out.add(tomSecretsLps(item));
  }
  return out.toBytes();
}

/// The domain labels of the signed objects.
abstract final class TomSecretsSignedLabels {
  /// A grant.
  static const grant = 'tsm-grant-v1';

  /// A grant with an expiry (`expires`): a grant naming one is signed
  /// under this label ([tomSecretsSignedLabelOf]).
  static const grantExpiring = 'tsm-grant-v2';

  /// A grant pinned to the systemd unit its program runs in (`unit`,
  /// protocol.md 7.3): a grant naming one is signed under this label
  /// ([tomSecretsSignedLabelOf]), so no version that does not check the
  /// unit takes it.
  static const grantUnit = 'tsm-grant-v3';

  /// A revocation.
  static const revoke = 'tsm-revoke-v1';

  /// An approval record.
  static const approval = 'tsm-approval-v1';

  /// A key-change statement.
  static const keyChange = 'tsm-keychange-v1';

  /// An approver key's id.
  static const approverKey = 'tsm-approver-key-v1';

  /// **[C]** An approved device change: a revocation, a slot key
  /// set by hand, a pairing forgotten.
  static const deviceChange = 'tsm-devicechange-v1';

  /// The waiting requests a host publishes for its approvers (protocol.md
  /// 7.5): its list, signed by its own approver key.
  static const waiting = 'tsm-waiting-v1';

  /// A server's key file (`hosts/<host>.tsmx`, protocol.md 6.10): its
  /// vaults' keys, grants and approvers, signed by the approver that wrote
  /// it.
  static const hostKeys = 'tsm-hostkeys-v1';

  /// **[C]** A share (`tsm.share` v2), signed by its sender's member
  /// signing key: its body, the JSON document of its entries, sender and
  /// recipients.
  static const share = 'tsm-share-v2';

  /// A device's security profile (protocol.md 6.12), signed by the
  /// approver device that set it.
  static const securityProfile = 'tsm-profile-v1';

  /// The head of a device's audit chain (protocol.md 7.7): its sequence
  /// number and hash, signed by the device's own approver key.
  static const auditHead = 'tsm-audithead-v1';
}

/// The members of each signed object, in the order they are signed (9.4).
const Map<String, List<String>> tomSecretsSignedFields = {
  TomSecretsSignedLabels.grant: [
    'id',
    'host',
    'subject',
    'secret',
    'decision',
    'created',
    'pin',
    'approver',
  ],
  TomSecretsSignedLabels.grantExpiring: [
    'id',
    'host',
    'subject',
    'secret',
    'decision',
    'created',
    'pin',
    'approver',
    'expires',
  ],
  TomSecretsSignedLabels.grantUnit: [
    'id',
    'host',
    'subject',
    'secret',
    'decision',
    'created',
    'pin',
    'approver',
    'expires',
    'unit',
  ],
  TomSecretsSignedLabels.revoke: ['host', 'grantId', 'revoked', 'approver'],
  TomSecretsSignedLabels.approval: [
    'host',
    'code',
    'decision',
    'approver',
    'created',
  ],
  TomSecretsSignedLabels.waiting: ['host', 'published', 'requests'],
  TomSecretsSignedLabels.hostKeys: [
    'host',
    'version',
    'writer',
    'written',
    'vaults',
    'grants',
    'approvers',
    'config',
  ],
  TomSecretsSignedLabels.share: ['body'],
  TomSecretsSignedLabels.auditHead: ['host', 'seq', 'hash', 'time'],
  TomSecretsSignedLabels.securityProfile: [
    'device',
    'profile',
    'approver',
    'set',
  ],
  TomSecretsSignedLabels.keyChange: [
    'device',
    'oldKeyId',
    'newKeyId',
    'newEd25519',
    'newMlDsa65',
    'time',
  ],
  TomSecretsSignedLabels.deviceChange: [
    'id',
    'action',
    'device',
    'outerKey',
    'preparedBy',
    'approver',
    'by',
    'created',
  ],
};

/// The label [object] is signed under as an object of [label]: a grant
/// naming `unit` is a [TomSecretsSignedLabels.grantUnit], one naming
/// `expires` a [TomSecretsSignedLabels.grantExpiring], every other object
/// its [label].
String tomSecretsSignedLabelOf(String label, Map<String, Object?> object) {
  if (label != TomSecretsSignedLabels.grant) return label;
  if (object['unit'] != null) return TomSecretsSignedLabels.grantUnit;
  if (object['expires'] != null) return TomSecretsSignedLabels.grantExpiring;
  return label;
}

/// The systemd unit the grant [object] is pinned to (`unit`, protocol.md
/// 7.3), or null for a grant without one.
String? tomSecretsGrantUnit(Map<String, Object?> object) =>
    switch (object['unit']) {
      final String unit when unit.isNotEmpty => unit,
      _ => null,
    };

/// When the grant [object] expires, or null for a grant without an expiry
/// (one signed before grants had one) or an `expires` that is no time.
DateTime? tomSecretsGrantExpiry(Map<String, Object?> object) {
  final text = object['expires'];
  return text is String ? DateTime.tryParse(text)?.toUtc() : null;
}

/// Whether the grant [object] has expired at [now].
bool tomSecretsGrantExpired(Map<String, Object?> object, DateTime now) {
  final at = tomSecretsGrantExpiry(object);
  return at != null && !now.toUtc().isBefore(at);
}

/// The text a `pin` member is signed as: `hash`, `off`,
/// `relaxed:<relaxedUntil>`, or empty when absent.
String tomSecretsPinText(Object? pin) => switch (pin) {
  null => '',
  final String s => s,
  final Map m => 'relaxed:${m['relaxedUntil']}',
  _ => throw ArgumentError.value(pin, 'pin'),
};

/// The signed bytes of [object] under [label]: `lps(label)`, then `lps` of
/// each member of [tomSecretsSignedFields] (an absent one as empty).
Uint8List tomSecretsSignedBytes(String label, Map<String, Object?> object) {
  final out = BytesBuilder()..add(tomSecretsLps(label));
  for (final name in tomSecretsSignedFields[label]!) {
    final value = object[name];
    out.add(
      tomSecretsLps(
        name == 'pin' ? tomSecretsPinText(value) : (value as String?) ?? '',
      ),
    );
  }
  return out.toBytes();
}

/// An approver key's id (9.2): the first 16 bytes, in lower-case hex, of
/// SHA-256(lps("tsm-approver-key-v1") || lp(Ed25519 public) || lp(ML-DSA-65
/// public)).
String tomSecretsApproverKeyId(List<int> ed25519, List<int> mlDsa65) {
  final digest = crypto.sha256.convert([
    ...tomSecretsLps(TomSecretsSignedLabels.approverKey),
    ...tomSecretsLp(ed25519),
    ...tomSecretsLp(mlDsa65),
  ]);
  return digest.bytes
      .sublist(0, 16)
      .map((b) => b.toRadixString(16).padLeft(2, '0'))
      .join();
}

/// The public half of an approver key, as a host records it at pairing.
final class TomSecretsApproverPublicKey {
  /// The key of [ed25519] (32 bytes) and [mlDsa65] (1,952 bytes).
  TomSecretsApproverPublicKey(this.ed25519, this.mlDsa65)
    : keyId = tomSecretsApproverKeyId(ed25519, mlDsa65);

  /// The Ed25519 public key.
  final Uint8List ed25519;

  /// The ML-DSA-65 public key.
  final Uint8List mlDsa65;

  /// Its key id.
  final String keyId;

  /// `{ed25519, mlDsa65}` in base64.
  Map<String, Object?> toJson() => {
    'ed25519': base64.encode(ed25519),
    'mlDsa65': base64.encode(mlDsa65),
  };

  /// From [toJson].
  factory TomSecretsApproverPublicKey.fromJson(Map<String, Object?> json) =>
      TomSecretsApproverPublicKey(
        base64.decode(json['ed25519']! as String),
        base64.decode(json['mlDsa65']! as String),
      );
}

/// An approver key pair: an Ed25519 and an ML-DSA-65 key used together,
/// made from two 32-byte seeds (which the device settings keep).
final class TomSecretsApproverKey {
  TomSecretsApproverKey._(this._ed25519, this._mlDsa, this.publicKey);

  final SimpleKeyPair _ed25519;
  final MlDsa65KeyPair _mlDsa;

  /// The public half.
  final TomSecretsApproverPublicKey publicKey;

  /// Its key id.
  String get keyId => publicKey.keyId;

  /// The pair from its seeds.
  static Future<TomSecretsApproverKey> fromSeeds(
    List<int> ed25519Seed,
    List<int> mlDsaSeed,
  ) async {
    final ed = await Ed25519().newKeyPairFromSeed(ed25519Seed);
    final edPublic = Uint8List.fromList((await ed.extractPublicKey()).bytes);
    final ml = MlDsa65.keyPairFromSeed(
      SecretBytes.fromBytes(Uint8List.fromList(mlDsaSeed)),
    );
    return TomSecretsApproverKey._(
      ed,
      ml,
      TomSecretsApproverPublicKey(edPublic, ml.publicKey),
    );
  }

  /// The two signature items of [bytes] under [label] (9.3): Ed25519, and
  /// ML-DSA-65 hedged with [label] as its context.
  Future<List<Map<String, Object?>>> sign(String label, Uint8List bytes) async {
    final ed = await Ed25519().sign(bytes, keyPair: _ed25519);
    final ml = MlDsa65.sign(
      bytes,
      _mlDsa.secretKey,
      context: Uint8List.fromList(utf8.encode(label)),
    );
    return [
      {'alg': 'ed25519', 'keyId': keyId, 'sig': base64.encode(ed.bytes)},
      {'alg': 'ml-dsa-65', 'keyId': keyId, 'sig': base64.encode(ml)},
    ];
  }

  /// [object] (of [label]) with its `signatures` made by this key.
  Future<Map<String, Object?>> signObject(
    String label,
    Map<String, Object?> object,
  ) async {
    final signed = tomSecretsSignedLabelOf(label, object);
    return {
      ...object,
      'signatures': await sign(signed, tomSecretsSignedBytes(signed, object)),
    };
  }
}

List<Map<String, Object?>> _signaturesOf(Map<String, Object?> object) {
  final list = object['signatures'];
  if (list is! List) return const [];
  return [
    for (final item in list)
      if (item is Map) item.cast<String, Object?>(),
  ];
}

/// Whether [signatures] carry, for [key], an Ed25519 item and an ML-DSA-65
/// item that both verify over [bytes] under [label] (9.3).
Future<bool> tomSecretsVerifiedBy(
  TomSecretsApproverPublicKey key,
  String label,
  Uint8List bytes,
  List<Map<String, Object?>> signatures,
) async {
  var ed = false;
  var ml = false;
  for (final item in signatures) {
    if (item['keyId'] != key.keyId) continue;
    final Uint8List sig;
    try {
      sig = base64.decode(item['sig']! as String);
    } on Object {
      continue;
    }
    if (item['alg'] == 'ed25519' && !ed) {
      ed = await Ed25519().verify(
        bytes,
        signature: Signature(
          sig,
          publicKey: SimplePublicKey(key.ed25519, type: KeyPairType.ed25519),
        ),
      );
    } else if (item['alg'] == 'ml-dsa-65' && !ml) {
      ml = MlDsa65.verify(
        bytes,
        sig,
        key.mlDsa65,
        context: Uint8List.fromList(utf8.encode(label)),
      );
    }
  }
  return ed && ml;
}

/// The recorded key that signed [object] (a grant, revocation or approval
/// record of [label]) with both algorithms, or null: the object is accepted
/// only then.
Future<TomSecretsApproverPublicKey?> tomSecretsAcceptedBy(
  String label,
  Map<String, Object?> object,
  Iterable<TomSecretsApproverPublicKey> recorded,
) async {
  final signed = tomSecretsSignedLabelOf(label, object);
  final Uint8List bytes;
  try {
    bytes = tomSecretsSignedBytes(signed, object);
  } on Object {
    return null;
  }
  final signatures = _signaturesOf(object);
  for (final key in recorded) {
    if (await tomSecretsVerifiedBy(key, signed, bytes, signatures)) return key;
  }
  return null;
}

/// The new key of a key-change [statement] when it is accepted (9.4): its
/// old key is [oldKey], `newKeyId` is the id of the keys it carries, and the
/// old and the new key both signed it with both algorithms. Null otherwise.
Future<TomSecretsApproverPublicKey?> tomSecretsAcceptKeyChange(
  Map<String, Object?> statement,
  TomSecretsApproverPublicKey oldKey,
) async {
  final TomSecretsApproverPublicKey newKey;
  final Uint8List bytes;
  try {
    newKey = TomSecretsApproverPublicKey(
      base64.decode(statement['newEd25519']! as String),
      base64.decode(statement['newMlDsa65']! as String),
    );
    bytes = tomSecretsSignedBytes(TomSecretsSignedLabels.keyChange, statement);
  } on Object {
    return null;
  }
  if (newKey.keyId != statement['newKeyId'] ||
      oldKey.keyId != statement['oldKeyId']) {
    return null;
  }
  final signatures = _signaturesOf(statement);
  final ok =
      await tomSecretsVerifiedBy(
        oldKey,
        TomSecretsSignedLabels.keyChange,
        bytes,
        signatures,
      ) &&
      await tomSecretsVerifiedBy(
        newKey,
        TomSecretsSignedLabels.keyChange,
        bytes,
        signatures,
      );
  return ok ? newKey : null;
}

/// **[D]** The labels of a tsm server's store objects (protocol.md 6.17,
/// 6.18, 6.21, 9.4).
abstract final class TomSecretsStoreLabels {
  /// A device opening a store session.
  static const auth = 'tsm-store-auth-v1';

  /// A write record.
  static const write = 'tsm-store-write-v1';

  /// A vault's removal.
  static const delete = 'tsm-store-delete-v1';

  /// A device's signed head.
  static const head = 'tsm-store-head-v1';

  /// A vault's device list.
  static const devices = 'tsm-store-devices-v1';

  /// A client's admin list.
  static const admins = 'tsm-store-admins-v1';

  /// A client-admin request.
  static const request = 'tsm-store-request-v1';
}

/// **[D]** The members of each store object, in the order they are signed
/// (protocol.md 9.4).
const Map<String, List<String>> tomSecretsStoreFields = {
  TomSecretsStoreLabels.auth: [
    'server',
    'client',
    'realm',
    'device',
    'keyId',
    'nonce',
    'clientNonce',
    'time',
  ],
  TomSecretsStoreLabels.write: [
    'server',
    'client',
    'realm',
    'vault',
    'version',
    'previousBlob',
    'blob',
    'size',
    'writer',
    'written',
  ],
  TomSecretsStoreLabels.delete: [
    'server',
    'client',
    'realm',
    'vault',
    'version',
    'previousBlob',
    'deleter',
    'deleted',
  ],
  TomSecretsStoreLabels.head: [
    'server',
    'client',
    'realm',
    'vault',
    'version',
    'blob',
    'device',
    'time',
  ],
  TomSecretsStoreLabels.devices: [
    'server',
    'client',
    'realm',
    'vault',
    'version',
    'devices',
    'admin',
    'issued',
  ],
  TomSecretsStoreLabels.admins: [
    'server',
    'client',
    'version',
    'admins',
    'writer',
    'issued',
  ],
  TomSecretsStoreLabels.request: [
    'server',
    'client',
    'device',
    'body',
    'nonce',
    'time',
  ],
};

/// [value] as canonical JSON: object members sorted by name at every
/// depth, no whitespace (protocol.md 6.23).
String tomSecretsCanonicalJson(Object? value) => jsonEncode(_canonical(value));

Object? _canonical(Object? value) => switch (value) {
  final Map m => {
    for (final k in (m.keys.map((k) => '$k').toList()..sort()))
      k: _canonical(m[k]),
  },
  final List l => [for (final e in l) _canonical(e)],
  _ => value,
};

/// The text a member of a document is signed as: a string itself, a number
/// or boolean its decimal text, an object or array its canonical JSON, an
/// absent member empty.
String tomSecretsMemberText(Object? value) => switch (value) {
  null => '',
  final String s => s,
  final num n => '$n',
  final bool b => '$b',
  _ => tomSecretsCanonicalJson(value),
};

/// The signed bytes of the document [object] under [label]: `lps(label)`,
/// then `lps` of each of [fields] as [tomSecretsMemberText] writes it.
Uint8List tomSecretsDocumentSignedBytes(
  String label,
  Map<String, Object?> object,
  List<String> fields,
) {
  final out = BytesBuilder()..add(tomSecretsLps(label));
  for (final name in fields) {
    out.add(tomSecretsLps(tomSecretsMemberText(object[name])));
  }
  return out.toBytes();
}

/// The signed bytes of the store object [object] of [label]
/// ([TomSecretsStoreLabels]).
Uint8List tomSecretsStoreSignedBytes(
  String label,
  Map<String, Object?> object,
) => tomSecretsDocumentSignedBytes(
  label,
  object,
  tomSecretsStoreFields[label] ?? (throw ArgumentError.value(label, 'label')),
);

/// Whether [object] (a store object of [label]) carries the signatures of
/// [key] with both algorithms (9.3).
Future<bool> tomSecretsStoreSignedBy(
  String label,
  Map<String, Object?> object,
  TomSecretsApproverPublicKey key,
) async {
  final Uint8List bytes;
  try {
    bytes = tomSecretsStoreSignedBytes(label, object);
  } on Object {
    return false;
  }
  return tomSecretsVerifiedBy(key, label, bytes, _signaturesOf(object));
}

/// [object] (a store object of [label]) with its `signatures` made by
/// [key].
Future<Map<String, Object?>> tomSecretsSignStoreObject(
  TomSecretsApproverKey key,
  String label,
  Map<String, Object?> object,
) async => {
  ...object,
  'signatures': await key.sign(
    label,
    tomSecretsStoreSignedBytes(label, object),
  ),
};
