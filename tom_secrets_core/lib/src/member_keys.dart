// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[C]** Member keys (part-sharing, BP-32, DP-63, DP-177): each person's
/// hybrid post-quantum `age` key pair, the public keys received from other
/// people, and how both are kept in the primary vault.
///
/// - A member key is an `age` v1.3 hybrid identity, `AGE-SECRET-KEY-PQ-1…`:
///   a 32-byte seed from which `age`'s `mlkem768x25519` recipient type
///   derives an X25519 + ML-KEM-768 key pair (X-Wing, `tom_pqc`'s
///   [MlKem768X25519]). Its public key is the recipient `age1pq1…`, the
///   1,216-byte encapsulation key in Bech32, about 1,960 characters: passed
///   as a file, a pasted block or a QR code, compared by its fingerprint.
/// - Other people's classical `age1…` (X25519) recipients are accepted, for
///   exports to them only: `age` encrypts no file to hybrid and classical
///   recipients together, so a shared vault's recipients file takes hybrid
///   keys alone.
/// - The fingerprint is the SHA-256 of the recipient string in base32
///   (RFC 4648, lower case, no padding, 52 characters); it is also the
///   member id of the inbox folders and the relay's mailboxes. People
///   compare its first 20 characters, [TomSecretsAgeRecipient.shortFingerprint].
/// - In the primary vault the group `tsm.sharing` (at the root; never
///   resolved into, never exported) holds the `member-key` entry (the
///   identity in `Password`) and one `member` entry per received key (its
///   name, recipient, fingerprint and the date it was checked).
/// - **The member signing key.** An `age` key only decrypts, so a share is
///   signed with a second key pair, Ed25519 and ML-DSA-65 as the approver
///   keys, derived from the member key's seed
///   ([tomSecretsMemberSigningKey]): nothing more to keep. Its public half
///   is committed to by a 52-character SHA-256 ([tomSecretsSigningKeyId])
///   which the published member key carries as a `# signing-key:` line
///   ([tomSecretsMemberCard]). The fingerprint people compare then covers
///   the recipient and the signing key together
///   ([tomSecretsMemberCardFingerprint]); the member id of the inbox
///   folders stays the recipient's fingerprint. A member received without
///   that line (an older key file) has no signing key on record: shares from
///   them cannot be verified until their key is received again.
library;

import 'dart:convert';

import 'package:crypto/crypto.dart' as crypto;
import 'package:tom_crypto/tom_crypto.dart' show TomHkdf;
import 'package:tom_kdbx_store/tom_kdbx_store.dart';
import 'package:tom_secrets_age/tom_secrets_age.dart';

import 'mapping.dart';

/// The fields of the `member-key` and `member` entries.
abstract final class TomSecretsMemberFields {
  /// The `age` recipient string (`age1pq1…`, or a member's `age1…`).
  static const recipient = KdbxKey('tsm.recipient');

  /// The recipient's fingerprint, for display in other KeePass programs.
  static const fingerprint = KdbxKey('tsm.fingerprint');

  /// When the user compared a member's fingerprint with its owner (an
  /// ISO 8601 date), absent until then.
  static const checked = KdbxKey('tsm.checked');

  /// The member's signing key id ([tomSecretsSigningKeyId]), as their
  /// published key named it; on the `member-key` entry the user's own.
  static const signingKey = KdbxKey('tsm.signingKey');
}

/// A received public key in the primary vault (a `member` entry).
final class TomSecretsMember {
  TomSecretsMember._(this.entry, this.recipient);

  /// The entry.
  final KdbxEntry entry;

  /// The member's public key.
  final TomSecretsAgeRecipient recipient;

  /// The name the user gave the member (the entry's title).
  String get name => entry.label ?? '';

  /// When the user compared the fingerprint with the member, or null.
  DateTime? get checked {
    final text = entry.getString(TomSecretsMemberFields.checked)?.getText();
    return text == null ? null : DateTime.tryParse(text);
  }

  /// Whether the key can join shared vaults (hybrid), not only receive
  /// exports (classical).
  bool get canJoinSharedVaults => recipient.isHybrid;

  /// The member's signing key id, or null: received from an older key file,
  /// so shares from them cannot be verified.
  String? get signingKey =>
      entry.getString(TomSecretsMemberFields.signingKey)?.getText();

  /// The fingerprint people compare: over the recipient and the signing
  /// key when one is on record, else the recipient's alone.
  String get shortFingerprint => tomSecretsShortFingerprint(
    signingKey == null
        ? recipient.fingerprint
        : tomSecretsMemberCardFingerprint(recipient, signingKey!),
  );
}

/// The info strings of the member signing key's derivation.
const _signingEd25519Info = 'tsm-member-signing-v1/ed25519';
const _signingMlDsaInfo = 'tsm-member-signing-v1/ml-dsa-65';

/// The signing key pair of the member key [key]: Ed25519 and ML-DSA-65
/// (signed objects, protocol.md 9.2), each seeded by HKDF-SHA-256 of the
/// member key's seed under its own info string.
Future<TomSecretsApproverKey> tomSecretsMemberSigningKey(
  TomSecretsMemberKey key,
) async {
  final seed = key.seed.extractBytes();
  try {
    final ed = TomHkdf.sha256.derive(
      seed,
      salt: const [],
      info: utf8.encode(_signingEd25519Info),
      length: 32,
    );
    final ml = TomHkdf.sha256.derive(
      seed,
      salt: const [],
      info: utf8.encode(_signingMlDsaInfo),
      length: 32,
    );
    try {
      return await TomSecretsApproverKey.fromSeeds(ed, ml);
    } finally {
      ed.fillRange(0, ed.length, 0);
      ml.fillRange(0, ml.length, 0);
    }
  } finally {
    seed.fillRange(0, seed.length, 0);
  }
}

/// The id of a member signing key's public half: SHA-256 of its Ed25519
/// and ML-DSA-65 keys in base32 (lower case, no padding, 52 characters).
String tomSecretsSigningKeyId(TomSecretsApproverPublicKey key) =>
    _base32(crypto.sha256.convert([...key.ed25519, ...key.mlDsa65]).bytes);

/// The fingerprint of a published member key with a signing key: SHA-256
/// of the recipient and the signing key id, in base32 (52 characters).
String tomSecretsMemberCardFingerprint(
  TomSecretsAgeRecipient recipient,
  String signingKeyId,
) => _base32(
  crypto.sha256
      .convert(utf8.encode('${recipient.encoded}\n$signingKeyId'))
      .bytes,
);

/// The first 20 characters of a fingerprint in groups of four: what people
/// compare.
String tomSecretsShortFingerprint(String fingerprint) {
  final f = fingerprint.substring(0, 20);
  return [for (var i = 0; i < 20; i += 4) f.substring(i, i + 4)].join(' ');
}

/// The text of the user's published member key: `age`'s recipients-file
/// format (so `age -R <file>` encrypts to it), the name, the fingerprint to
/// compare (over the key and [signingKeyId]), the date and the signing key
/// id as comments.
String tomSecretsMemberCard(
  TomSecretsAgeRecipient recipient, {
  required String name,
  required String signingKeyId,
  DateTime? created,
}) {
  final day = (created ?? DateTime.now()).toUtc().toIso8601String();
  return [
    '# Tom Secrets Manager member key (age, X25519 + ML-KEM-768)',
    '# name: ${name.replaceAll(RegExp(r'[\r\n]'), ' ').trim()}',
    '# fingerprint: '
        '${tomSecretsShortFingerprint(tomSecretsMemberCardFingerprint(recipient, signingKeyId))}',
    '# created: ${day.substring(0, 10)}',
    '# signing-key: $signingKeyId',
    recipient.encoded,
    '',
  ].join('\n');
}

/// One public key read from a published member key: the recipient, the
/// name and the signing key id its file gave (null for an older file).
typedef TomSecretsReceivedMemberCard = ({
  TomSecretsAgeRecipient recipient,
  String? name,
  String? signingKey,
});

final _signingLine = RegExp(r'^#\s*signing-key:\s*([a-z2-7]{52})\s*$');

/// The public keys in [text] as [tomSecretsReadMemberKeys] reads them, each
/// with the signing key id a `# signing-key:` comment before it names.
List<TomSecretsReceivedMemberCard> tomSecretsReadMemberCards(String text) {
  final keys = tomSecretsReadMemberKeys(text);
  final ids = <String?>[];
  String? pending;
  for (final raw in const LineSplitter().convert(text)) {
    final line = raw.trim();
    if (line.isEmpty) continue;
    if (line.startsWith('#')) {
      final m = _signingLine.firstMatch(line);
      if (m != null) pending = m.group(1);
      continue;
    }
    ids.add(pending);
    pending = null;
  }
  return [
    for (var i = 0; i < keys.length; i++)
      (
        recipient: keys[i].recipient,
        name: keys[i].name,
        signingKey: i < ids.length ? ids[i] : null,
      ),
  ];
}

/// The user's own signing key id kept on the `member-key` [entry], or null
/// until [tomSecretsRecordOwnSigningKey] wrote it.
String? tomSecretsOwnSigningKeyOf(KdbxEntry entry) =>
    entry.getString(TomSecretsMemberFields.signingKey)?.getText();

/// Writes the signing key id of the member key [key] onto its `member-key`
/// [entry] (public: what the published key carries). Answers it.
Future<String> tomSecretsRecordOwnSigningKey(
  KdbxEntry entry,
  TomSecretsMemberKey key,
) async {
  final id = tomSecretsSigningKeyId(
    (await tomSecretsMemberSigningKey(key)).publicKey,
  );
  if (tomSecretsOwnSigningKeyOf(entry) != id) {
    entry.setString(TomSecretsMemberFields.signingKey, PlainValue(id));
  }
  return id;
}

String _base32(List<int> bytes) {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567';
  final out = StringBuffer();
  var acc = 0;
  var bits = 0;
  for (final b in bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out.write(alphabet[(acc >> bits) & 31]);
    }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) out.write(alphabet[(acc << (5 - bits)) & 31]);
  return out.toString();
}

/// The `tsm.sharing` group at the root of [file], made when [create].
KdbxGroup? tomSecretsSharingGroupOf(KdbxFile file, {bool create = false}) {
  final root = file.body.rootGroup;
  final found = root.groups
      .where((g) => g.name.get() == tomSecretsSharingGroup)
      .firstOrNull;
  if (found != null || !create) return found;
  return file.createGroup(parent: root, name: tomSecretsSharingGroup);
}

Iterable<KdbxEntry> _ofType(KdbxFile file, TomSecretsEntryType type) =>
    (tomSecretsSharingGroupOf(file)?.entries ?? const <KdbxEntry>[]).where(
      (e) =>
          TomSecretsEntryType.of(
            e.getString(TomSecretsEntryFields.type)?.getText(),
          ) ==
          type,
    );

/// The `member-key` entries of [file], the newest first (a rotation keeps
/// the old key until it finishes, part-key-rotation).
List<KdbxEntry> tomSecretsMemberKeyEntries(KdbxFile file) =>
    _ofType(file, TomSecretsEntryType.memberKey).toList()..sort(
      (a, b) => (b.times.creationTime.get() ?? DateTime(0)).compareTo(
        a.times.creationTime.get() ?? DateTime(0),
      ),
    );

/// The member key an entry holds (its identity in `Password`).
Future<TomSecretsMemberKey> tomSecretsMemberKeyOf(KdbxEntry entry) {
  final identity = entry.getString(KdbxKeyCommon.PASSWORD)?.getText();
  if (identity == null) throw _malformed('the entry holds no member key');
  return TomSecretsMemberKey.parse(identity);
}

/// The public key a `member-key` entry names, read without its identity.
TomSecretsAgeRecipient? tomSecretsMemberKeyRecipientOf(KdbxEntry entry) {
  final text = entry.getString(TomSecretsMemberFields.recipient)?.getText();
  if (text == null) return null;
  try {
    return TomSecretsAgeRecipient.parse(text);
  } on TomSecretsMemberKeyException {
    return null;
  }
}

/// Writes [key] into [file] as a new `member-key` entry titled [title] in
/// `tsm.sharing`: the identity protected in `Password`, the recipient and
/// fingerprint beside it. Answers the entry.
KdbxEntry tomSecretsAddMemberKey(
  KdbxFile file,
  TomSecretsMemberKey key, {
  String title = 'Member key',
}) {
  final group = tomSecretsSharingGroupOf(file, create: true)!;
  final entry = KdbxEntry.create(file, group)..label = title;
  entry.setString(
    TomSecretsEntryFields.type,
    PlainValue(TomSecretsEntryType.memberKey.wireName),
  );
  entry.setString(
    KdbxKeyCommon.PASSWORD,
    ProtectedValue.fromString(key.revealIdentity()),
  );
  entry.setString(
    TomSecretsMemberFields.recipient,
    PlainValue(key.recipient.encoded),
  );
  entry.setString(
    TomSecretsMemberFields.fingerprint,
    PlainValue(key.recipient.fingerprint),
  );
  group.addEntry(entry);
  return entry;
}

/// The members of [file] whose entry holds a readable recipient, by name.
List<TomSecretsMember> tomSecretsMembers(KdbxFile file) => [
  for (final e in _ofType(file, TomSecretsEntryType.member))
    if (tomSecretsMemberKeyRecipientOf(e) case final r?)
      TomSecretsMember._(e, r),
]..sort((a, b) => a.name.toLowerCase().compareTo(b.name.toLowerCase()));

/// Adds [recipient] to [file]'s directory as a `member` entry named [name]
/// with its [signingKey] id (from the published key; null for an older
/// one), after [TomSecretsAgeRecipient.check]. A recipient the directory
/// holds without a signing key takes [signingKey] (the member's newer key
/// file, compared again: [checked] is set anew). Refused: a recipient the
/// directory holds already with a signing key, or with another one
/// ([TomSecretsMemberKeyFailure.duplicate]), and one of the user's own
/// member keys ([TomSecretsMemberKeyFailure.ownKey]).
Future<TomSecretsMember> tomSecretsAddMember(
  KdbxFile file, {
  required String name,
  required TomSecretsAgeRecipient recipient,
  String? signingKey,
  DateTime? checked,
}) async {
  for (final own in tomSecretsMemberKeyEntries(file)) {
    if (tomSecretsMemberKeyRecipientOf(own) == recipient) {
      throw const TomSecretsMemberKeyException(
        TomSecretsMemberKeyFailure.ownKey,
        'this is your own member key',
      );
    }
  }
  final existing = tomSecretsMembers(
    file,
  ).where((m) => m.recipient == recipient).firstOrNull;
  if (existing != null) {
    final known = existing.signingKey;
    if (known == null && signingKey != null) {
      existing.entry.modify(() {
        existing.entry.setString(
          TomSecretsMemberFields.signingKey,
          PlainValue(signingKey),
        );
        existing.entry.removeString(TomSecretsMemberFields.checked);
      });
      if (checked != null) tomSecretsMarkMemberChecked(existing.entry, checked);
      return existing;
    }
    throw TomSecretsMemberKeyException(
      TomSecretsMemberKeyFailure.duplicate,
      known != null && signingKey != null && known != signingKey
          ? 'the key is in the directory already, as ${existing.name}, '
                'with another signing key: compare it with ${existing.name} '
                'before you trust either'
          : 'the key is in the directory already, as ${existing.name}',
    );
  }
  await recipient.check();
  final group = tomSecretsSharingGroupOf(file, create: true)!;
  final entry = KdbxEntry.create(file, group)..label = name.trim();
  entry.setString(
    TomSecretsEntryFields.type,
    PlainValue(TomSecretsEntryType.member.wireName),
  );
  entry.setString(
    TomSecretsMemberFields.recipient,
    PlainValue(recipient.encoded),
  );
  entry.setString(
    TomSecretsMemberFields.fingerprint,
    PlainValue(recipient.fingerprint),
  );
  if (signingKey != null) {
    entry.setString(TomSecretsMemberFields.signingKey, PlainValue(signingKey));
  }
  group.addEntry(entry);
  if (checked != null) tomSecretsMarkMemberChecked(entry, checked);
  return TomSecretsMember._(entry, recipient);
}

/// Records that the user compared the fingerprint of [entry] with its owner
/// on [when] (its date); the entry as it was goes to its history.
void tomSecretsMarkMemberChecked(KdbxEntry entry, DateTime when) {
  final day = when.toUtc().toIso8601String().substring(0, 10);
  entry.modify(() {
    entry.setString(TomSecretsMemberFields.checked, PlainValue(day));
  });
}

TomSecretsMemberKeyException _malformed(String why) =>
    TomSecretsMemberKeyException(TomSecretsMemberKeyFailure.malformed, why);
