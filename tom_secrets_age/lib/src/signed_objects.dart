// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Signed objects (protocol.md 9.1 to 9.4, DP-160): tsm's object types
/// over `tom_secure_link`'s canonical signed objects — the labels and
/// signed members of grants, revocations, approval records, key-change
/// statements and the store's objects, and approver keys (a
/// [TomObjectSigner] whose id is derived under `tsm-approver-key-v1`). A
/// receiver accepts an object only when one recorded approver key signed it
/// with Ed25519 and with ML-DSA-65 ([TomSignaturePolicy.bothItems]).
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:tom_secure_link/tom_secure_link.dart';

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

/// The prefix of the realm member (protocol.md 6.15): in a realm with a
/// uid every realm-bound object is signed over `lps(L) || lps("tsm-realm:"
/// + uid) || members`.
const String tomSecretsRealmMemberPrefix = 'tsm-realm:';

/// A realm uid (protocol.md 6.15): 16 bytes, base32 lower case without
/// padding, 26 characters.
final RegExp tomSecretsRealmUidPattern = RegExp(r'^[a-z2-7]{26}$');

/// A new realm uid: 16 random bytes from a secure source, base32 lower
/// case without padding (protocol.md 6.15).
String tomSecretsNewRealmUid() {
  final random = Random.secure();
  final bytes = [for (var i = 0; i < 16; i++) random.nextInt(256)];
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567';
  final out = StringBuffer();
  var buffer = 0;
  var bits = 0;
  for (final b in bytes) {
    buffer = (buffer << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out.write(alphabet[(buffer >> bits) & 31]);
    }
  }
  if (bits > 0) out.write(alphabet[(buffer << (5 - bits)) & 31]);
  return out.toString();
}

/// The labels whose objects carry the realm member (protocol.md 6.15): the
/// objects a realm's approver keys sign for that realm. The store's objects,
/// shares (signed by a person's member key), enrollment requests (signed by
/// a machine not yet in the realm), group member statements (checked by
/// functions outside any realm against the approvers' keys they pin) and
/// release statements (signed by a pipeline's release key) carry none.
const Set<String> tomSecretsRealmBoundLabels = {
  TomSecretsSignedLabels.grant,
  TomSecretsSignedLabels.grantExpiring,
  TomSecretsSignedLabels.grantUnit,
  TomSecretsSignedLabels.revoke,
  TomSecretsSignedLabels.approval,
  TomSecretsSignedLabels.keyChange,
  TomSecretsSignedLabels.deviceChange,
  TomSecretsSignedLabels.waiting,
  TomSecretsSignedLabels.hostKeys,
  TomSecretsSignedLabels.securityProfile,
  TomSecretsSignedLabels.auditHead,
  'tsm-groupkeys-v1',
  'tsm-enroll-policy-v1',
};

/// [bytes] (an object's signed bytes under [label], beginning with
/// `lps(label)`) in the realm [realm] (a uid, protocol.md 6.15): `lps("tsm-
/// realm:" + uid)` after `lps(label)`. Unchanged for a legacy realm (no
/// uid) and for a label that carries no realm member
/// ([tomSecretsRealmBoundLabels]). Throws [ArgumentError] for a uid that is
/// none.
Uint8List tomSecretsInRealm(String label, Uint8List bytes, String? realm) {
  if (realm == null || !tomSecretsRealmBoundLabels.contains(label)) {
    return bytes;
  }
  if (!tomSecretsRealmUidPattern.hasMatch(realm)) {
    throw ArgumentError.value(realm, 'realm', 'no realm uid');
  }
  final head = tomLps(label);
  return Uint8List.fromList([
    ...head,
    ...tomLps('$tomSecretsRealmMemberPrefix$realm'),
    ...bytes.sublist(head.length),
  ]);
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
    'server',
    'moved',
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

/// The signed member text of tsm's signed objects (9.4): a string itself,
/// the pin as [tomSecretsPinText] writes it, an absent member empty;
/// anything else is no signed object.
String _signedMemberText(String name, Object? value) =>
    name == 'pin' ? tomSecretsPinText(value) : (value as String?) ?? '';

/// The object type of [label] ([TomSecretsSignedLabels]).
TomSignedObjectType tomSecretsSignedType(String label) => TomSignedObjectType(
  label: label,
  fields:
      tomSecretsSignedFields[label] ??
      (throw ArgumentError.value(label, 'label')),
  memberText: _signedMemberText,
);

/// The signed bytes of [object] under [label]: `lps(label)`, then `lps` of
/// each member of [tomSecretsSignedFields] (an absent one as empty); in the
/// realm [realm] (a uid) with its realm member ([tomSecretsInRealm]).
Uint8List tomSecretsSignedBytes(
  String label,
  Map<String, Object?> object, {
  String? realm,
}) => tomSecretsInRealm(
  label,
  tomSecretsSignedType(label).signedBytes(object),
  realm,
);

/// The public half of an approver key, as a host records it at pairing.
final class TomSecretsApproverPublicKey {
  /// The key of [ed25519] (32 bytes) and [mlDsa65] (1,952 bytes).
  TomSecretsApproverPublicKey(List<int> ed25519, List<int> mlDsa65)
    : signer = TomObjectSignerPublicKey(
        ed25519: Uint8List.fromList(ed25519),
        mlDsa65: Uint8List.fromList(mlDsa65),
        keyIdLabel: TomSecretsSignedLabels.approverKey,
      );

  TomSecretsApproverPublicKey._(this.signer);

  /// The key as a signer of `tom_secure_link`'s signed objects.
  final TomObjectSignerPublicKey signer;

  /// The Ed25519 public key.
  Uint8List get ed25519 => signer.ed25519!;

  /// The ML-DSA-65 public key.
  Uint8List get mlDsa65 => signer.mlDsa65!;

  /// Its key id (9.2): the first 16 bytes, in lower-case hex, of
  /// SHA-256(lps("tsm-approver-key-v1") || lp(Ed25519 public) ||
  /// lp(ML-DSA-65 public)).
  String get keyId => signer.keyId;

  /// `{ed25519, mlDsa65}` in base64.
  Map<String, Object?> toJson() => signer.toJson();

  /// From [toJson].
  factory TomSecretsApproverPublicKey.fromJson(Map<String, Object?> json) =>
      TomSecretsApproverPublicKey._(
        TomObjectSignerPublicKey.fromJson({
          'ed25519': json['ed25519']! as String,
          'mlDsa65': json['mlDsa65']! as String,
        }, keyIdLabel: TomSecretsSignedLabels.approverKey),
      );
}

/// An approver key pair: an Ed25519 and an ML-DSA-65 key used together,
/// made from two 32-byte seeds (which the device settings keep).
final class TomSecretsApproverKey {
  TomSecretsApproverKey._(this._signer)
    : publicKey = TomSecretsApproverPublicKey._(_signer.publicKey);

  final TomObjectSigner _signer;

  /// The public half.
  final TomSecretsApproverPublicKey publicKey;

  /// Its key id.
  String get keyId => publicKey.keyId;

  /// The pair from its seeds.
  static Future<TomSecretsApproverKey> fromSeeds(
    List<int> ed25519Seed,
    List<int> mlDsaSeed,
  ) async => TomSecretsApproverKey._(
    await TomObjectSigner.fromSeeds(
      ed25519Seed: ed25519Seed,
      mlDsa65Seed: mlDsaSeed,
      keyIdLabel: TomSecretsSignedLabels.approverKey,
    ),
  );

  /// The two signature items of [bytes] under [label] (9.3): Ed25519, and
  /// ML-DSA-65 hedged with [label] as its context.
  Future<List<Map<String, Object?>>> sign(String label, Uint8List bytes) =>
      _signer.sign(label, bytes);

  /// [object] (of [label]) with its `signatures` made by this key, in the
  /// realm [realm] (a uid; null: a legacy realm, protocol.md 6.15).
  Future<Map<String, Object?>> signObject(
    String label,
    Map<String, Object?> object, {
    String? realm,
  }) async {
    final signed = tomSecretsSignedLabelOf(label, object);
    return {
      ...object,
      'signatures': await sign(
        signed,
        tomSecretsSignedBytes(signed, object, realm: realm),
      ),
    };
  }
}

/// Whether [signatures] carry, for [key], an Ed25519 item and an ML-DSA-65
/// item that both verify over [bytes] under [label] (9.3).
Future<bool> tomSecretsVerifiedBy(
  TomSecretsApproverPublicKey key,
  String label,
  Uint8List bytes,
  List<Map<String, Object?>> signatures,
) => tomSignedBy(
  key.signer,
  label,
  bytes,
  signatures,
  policy: TomSignaturePolicy.bothItems,
);

/// The recorded key that signed [object] (a grant, revocation or approval
/// record of [label]) with both algorithms, or null: the object is accepted
/// only then. [realm] is the uid of the realm it is read in (null: a legacy
/// realm, protocol.md 6.15): an object signed in another realm fails.
Future<TomSecretsApproverPublicKey?> tomSecretsAcceptedBy(
  String label,
  Map<String, Object?> object,
  Iterable<TomSecretsApproverPublicKey> recorded, {
  String? realm,
}) async {
  final signed = tomSecretsSignedLabelOf(label, object);
  final Uint8List bytes;
  try {
    bytes = tomSecretsSignedBytes(signed, object, realm: realm);
  } on Object {
    return null;
  }
  final signatures = tomSignaturesOf(object);
  for (final key in recorded) {
    if (await tomSecretsVerifiedBy(key, signed, bytes, signatures)) return key;
  }
  // An object written before its label signed more fields: accepted in
  // the older form only while it holds none of the fields added since, so
  // nothing unsigned rides along.
  final legacy = _legacySignedFields[signed];
  if (legacy == null) return null;
  final added = tomSecretsSignedFields[signed]!.where(
    (f) => !legacy.contains(f),
  );
  if (added.any((f) => object[f] != null)) return null;
  final Uint8List older;
  try {
    older = tomSecretsInRealm(
      signed,
      TomSignedObjectType(
        label: signed,
        fields: legacy,
        memberText: _signedMemberText,
      ).signedBytes(object),
      realm,
    );
  } on Object {
    return null;
  }
  for (final key in recorded) {
    if (await tomSecretsVerifiedBy(key, signed, older, signatures)) return key;
  }
  return null;
}

/// The fields a label signed before fields were added to it
/// ([tomSecretsAcceptedBy] takes an object in that form while it holds none
/// of the added fields): `tsm-hostkeys-v1` before `server` and `moved`.
const Map<String, List<String>> _legacySignedFields = {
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
};

/// The new key of a key-change [statement] when it is accepted (9.4): its
/// old key is [oldKey], `newKeyId` is the id of the keys it carries, and the
/// old and the new key both signed it with both algorithms. Null otherwise.
///
/// [realm] is the uid of the realm it is read in (protocol.md 6.15).
Future<TomSecretsApproverPublicKey?> tomSecretsAcceptKeyChange(
  Map<String, Object?> statement,
  TomSecretsApproverPublicKey oldKey, {
  String? realm,
}) async {
  final TomSecretsApproverPublicKey newKey;
  final Uint8List bytes;
  try {
    newKey = TomSecretsApproverPublicKey(
      base64.decode(statement['newEd25519']! as String),
      base64.decode(statement['newMlDsa65']! as String),
    );
    bytes = tomSecretsSignedBytes(
      TomSecretsSignedLabels.keyChange,
      statement,
      realm: realm,
    );
  } on Object {
    return null;
  }
  if (newKey.keyId != statement['newKeyId'] ||
      oldKey.keyId != statement['oldKeyId']) {
    return null;
  }
  final signatures = tomSignaturesOf(statement);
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

/// The signed bytes of the document [object] under [label]: `lps(label)`,
/// then `lps` of each of [fields] as [tomSignedMemberText] writes it.
Uint8List tomSecretsDocumentSignedBytes(
  String label,
  Map<String, Object?> object,
  List<String> fields,
) => TomSignedObjectType(label: label, fields: fields).signedBytes(object);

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
  return tomSecretsVerifiedBy(key, label, bytes, tomSignaturesOf(object));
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
