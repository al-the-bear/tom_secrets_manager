// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The outer encryption (part-stores, BP-18, DP-80, DP-84): a vault file
/// stored as `<vault>.kdbx.tsmx`, its content encrypted once under a fresh
/// random file key, the file key wrapped in key slots.
///
/// **Format 1**: one slot per valid repository key (a 32-byte key every
/// device holds). Layout, integers big-endian:
///
/// | Bytes | Content |
/// | --- | --- |
/// | 4 | magic `TSMX` |
/// | 1 | format version, 1 |
/// | 1 | cipher id: 1 AES-256-GCM, 2 XChaCha20-Poly1305 (slots and content) |
/// | 1 | slot count, 1 to 255 |
/// | per slot | key id (8: the first 8 bytes of SHA-256 over the repository key), nonce (12 or 24), wrapped file key (32) and its tag (16) |
/// | nonce | the content's nonce (12 or 24) |
/// | rest | ciphertext and its 16-byte tag |
///
/// **Format 2** (per-device slots): one slot per device that is not
/// revoked, wrapped to the device's own key pair, and one for the vault's
/// recovery key pair, whose secret is only on the emergency sheet. A key
/// pair is MLKEM768-X25519 (X-Wing): a 32-byte secret, a 1,216-byte public
/// key. A writer needs only the public keys, so any device adds a new
/// device's slot; a revoked device holds no key that opens a file written
/// without its slot. The recovery public key is in the header, so every
/// device that opens the file writes it again with the same recovery slot.
///
/// | Bytes | Content |
/// | --- | --- |
/// | 4 | magic `TSMX` |
/// | 1 | format version, 2 |
/// | 1 | cipher id (as format 1) |
/// | 1 | slot count, 1 to 255 (the recovery slot among them) |
/// | 1,216 | the recovery public key |
/// | per slot | key id (8: the first 8 bytes of SHA-256 over the slot's public key), the KEM ciphertext (1,120), nonce (12 or 24), wrapped file key (32) and its tag (16) |
/// | nonce | the content's nonce |
/// | rest | ciphertext and its 16-byte tag |
///
/// A slot's file key is wrapped under the KEM's shared secret.
///
/// Additional authenticated data, so neither a slot nor the content can be
/// moved to another file or position: a slot's is the bytes before the
/// first slot (the first 7, and in format 2 the recovery public key), its
/// key id and the path; the content's is the whole header (everything
/// before the ciphertext) and the path. The path (the file's path in the
/// repository) is written as its UTF-8 length (4 bytes) and the UTF-8.
///
/// The formats are `tom_secure_link`'s key-slot envelope
/// ([TomKeySlotEnvelope]) under the magic `TSMX`: its versions 1 and 2 are
/// formats 1 and 2, the path its context. This library keeps the `.tsmx`
/// names, the repository and slot keys, and the codec.
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:tom_core_storage/tom_core_storage.dart'
    show TomKeyRequiredException;
import 'package:tom_secure_link/tom_secure_link.dart';

import 'vault_sync.dart';

/// The suffix of an outer-encrypted vault file.
const String tomSecretsOuterSuffix = '.tsmx';

/// The `.tsmx` format version with repository-key slots.
const int tomSecretsOuterVersion = 1;

/// **[C]** The `.tsmx` format version with per-device slots and a recovery
/// slot.
const int tomSecretsOuterVersionDevices = 2;

/// The envelope of `.tsmx` files.
final TomKeySlotEnvelope _envelope = TomKeySlotEnvelope(ascii.encode('TSMX'));

/// The content and slot cipher of a repository (DP-8).
enum TomSecretsOuterCipher {
  /// AES-256-GCM, 96-bit random nonce per write; selectable per repository.
  aes256Gcm(TomEnvelopeCipher.aes256Gcm),

  /// XChaCha20-Poly1305, 192-bit random nonce; the default (DP-80).
  xchacha20Poly1305(TomEnvelopeCipher.xchacha20Poly1305);

  const TomSecretsOuterCipher(this._cipher);

  final TomEnvelopeCipher _cipher;

  /// The cipher id in the header.
  int get id => _cipher.id;

  /// The nonce length in bytes.
  int get nonceLength => _cipher.nonceLength;

  /// The cipher of header id [id], or null.
  static TomSecretsOuterCipher? ofId(int id) =>
      values.where((c) => c.id == id).firstOrNull;
}

/// A file that is not a `.tsmx` file, of a format or cipher this library
/// does not read, or that fails its authentication (altered, truncated, or
/// moved to another path).
final class TomSecretsOuterException implements Exception {
  /// A problem described by [message].
  TomSecretsOuterException(this.message);

  /// What is wrong.
  final String message;

  @override
  String toString() => 'TomSecretsOuterException: $message';
}

/// A 256-bit repository key.
final class TomSecretsRepositoryKey {
  TomSecretsRepositoryKey._(this._key);

  /// A new key from [random] (default: the OS's secure generator).
  factory TomSecretsRepositoryKey.generate({Random? random}) =>
      TomSecretsRepositoryKey._(TomSymmetricSlotKey.generate(random: random));

  /// The key of 32 [bytes].
  factory TomSecretsRepositoryKey.fromBytes(List<int> bytes) {
    if (bytes.length != 32) {
      throw ArgumentError.value(bytes.length, 'bytes', 'a key is 32 bytes');
    }
    return TomSecretsRepositoryKey._(TomSymmetricSlotKey(bytes));
  }

  /// The key of its base64 (as the primary vault keeps it,
  /// `tsm.outer-key`).
  factory TomSecretsRepositoryKey.fromBase64(String text) =>
      TomSecretsRepositoryKey.fromBytes(base64.decode(text));

  final TomSymmetricSlotKey _key;

  /// The key's bytes.
  Uint8List get bytes => _key.bytes;

  /// The first 8 bytes of SHA-256 over the key: the slot's key id.
  Uint8List get keyId => _key.keyId;

  /// The key id as hex.
  String get keyIdHex => _key.keyIdHex;

  /// The key as base64.
  String toBase64() => base64.encode(bytes);

  /// Overwrites the key with zeros.
  void dispose() => _key.dispose();

  @override
  String toString() => 'TomSecretsRepositoryKey($keyIdHex, ***)';
}

/// **[C]** A slot key pair of format 2: a device's own pair (its
/// secret in the device's keychain, its public key in its device record),
/// or a vault's recovery pair (its secret only on the emergency sheet).
/// MLKEM768-X25519: a 32-byte secret, a 1,216-byte public key.
final class TomSecretsSlotKeyPair {
  TomSecretsSlotKeyPair._(this._pair)
    : publicKey = TomSecretsSlotPublicKey._(_pair.publicKey.bytes);

  /// A new pair from the OS's secure generator.
  static Future<TomSecretsSlotKeyPair> generate() async =>
      TomSecretsSlotKeyPair._(await TomHybridSlotKeyPair.generate());

  /// The pair of the 32-byte [secret] (its public key derived).
  static Future<TomSecretsSlotKeyPair> fromSecret(List<int> secret) async =>
      TomSecretsSlotKeyPair._(await TomHybridSlotKeyPair.fromSecret(secret));

  /// The pair of its base64 secret.
  static Future<TomSecretsSlotKeyPair> fromBase64(String text) =>
      fromSecret(base64.decode(text));

  final TomHybridSlotKeyPair _pair;

  /// The 32-byte secret.
  Uint8List get secret => _pair.secret;

  /// The public key.
  final TomSecretsSlotPublicKey publicKey;

  /// The slot's key id (of the public key), as hex.
  String get keyIdHex => publicKey.keyIdHex;

  /// The secret as base64.
  String secretBase64() => base64.encode(secret);

  /// Overwrites the secret with zeros.
  void dispose() => _pair.dispose();

  @override
  String toString() => 'TomSecretsSlotKeyPair($keyIdHex, ***)';
}

/// **[C]** The public key of a format-2 slot (1,216 bytes): a device's or
/// a vault's recovery key.
final class TomSecretsSlotPublicKey {
  TomSecretsSlotPublicKey._(List<int> bytes)
    : _key = TomHybridSlotPublicKey(bytes);

  /// The key of [bytes].
  factory TomSecretsSlotPublicKey.fromBytes(List<int> bytes) =>
      TomSecretsSlotPublicKey._(bytes);

  /// The key of its base64.
  factory TomSecretsSlotPublicKey.fromBase64(String text) =>
      TomSecretsSlotPublicKey.fromBytes(base64.decode(text));

  final TomHybridSlotPublicKey _key;

  /// The bytes.
  Uint8List get bytes => _key.bytes;

  /// The first 8 bytes of SHA-256 over the key: the slot's key id.
  Uint8List get keyId => _key.keyId;

  /// The key id as hex.
  String get keyIdHex => _key.keyIdHex;

  /// The key as base64.
  String toBase64() => base64.encode(bytes);

  @override
  bool operator ==(Object other) =>
      other is TomSecretsSlotPublicKey && other.keyIdHex == keyIdHex;

  @override
  int get hashCode => keyIdHex.hashCode;

  @override
  String toString() => 'TomSecretsSlotPublicKey($keyIdHex)';
}

/// **[C]** What a device holds for format-2 files, kept current while it
/// runs: its own slot secret (which opens a file written with its
/// slot) and the slot public keys of the devices a write carries (from the
/// primary's device records). One per service, shared by every codec it
/// makes, so a vault kept open writes the devices of the moment.
final class TomSecretsSlotDirectory {
  /// A directory with [selfSecret], [devices] and [scoped].
  TomSecretsSlotDirectory({
    this.selfSecret,
    List<TomSecretsSlotPublicKey> devices = const [],
    Map<String, List<TomSecretsSlotPublicKey>> scoped = const {},
  }) : devices = List.unmodifiable(devices),
       scoped = Map.unmodifiable(scoped);

  /// This device's slot secret (32 bytes), or null.
  Uint8List? selfSecret;

  /// The devices every format-2 write gets a slot for.
  List<TomSecretsSlotPublicKey> devices;

  /// The devices only some vaults get a slot for, by vault identity
  /// ([TomSecretsVaultLocator.vaultIdentity]): the servers in server mode,
  /// each in the vaults it serves (protocol.md 6.6).
  Map<String, List<TomSecretsSlotPublicKey>> scoped;

  /// The devices a format-2 write of the vault [vault] (its identity; null
  /// when the writer does not know it) gets a slot for: [devices], and the
  /// [scoped] ones of that vault.
  List<TomSecretsSlotPublicKey> devicesFor(String? vault) => [
    ...devices,
    if (vault != null) ...?scoped[vault],
  ];

  /// Forgets the secret and the devices (the service locked).
  void clear() {
    selfSecret?.fillRange(0, selfSecret!.length, 0);
    selfSecret = null;
    devices = const [];
    scoped = const {};
  }
}

/// The envelope's refusal in this library's words.
TomSecretsOuterException _outerError(TomKeySlotEnvelopeException e) =>
    TomSecretsOuterException(
      e.message
          .replaceAll('not an envelope of this magic', 'not a .tsmx file')
          .replaceAll('the envelope', 'the .tsmx file')
          .replaceAll('an envelope', 'a .tsmx file'),
    );

/// The header of [file]: a format this library reads (1 or 2).
TomKeySlotEnvelopeInfo _parse(Uint8List file) {
  if (file.length >= 5 &&
      file[4] != tomSecretsOuterVersion &&
      file[4] != tomSecretsOuterVersionDevices &&
      ascii.decode(file.sublist(0, 4), allowInvalid: true) == 'TSMX') {
    throw TomSecretsOuterException(
      '.tsmx format version ${file[4]}; this library reads '
      '$tomSecretsOuterVersion and $tomSecretsOuterVersionDevices',
    );
  }
  try {
    return _envelope.inspect(file);
  } on TomKeySlotEnvelopeException catch (e) {
    throw _outerError(e);
  }
}

/// **[C]** The format version of the `.tsmx` [file] (1 or 2), from its
/// header.
int tomSecretsOuterFormatOf(Uint8List file) => _parse(file).version;

/// **[C]** The recovery public key of a format-2 `.tsmx` [file], or null
/// for format 1.
TomSecretsSlotPublicKey? tomSecretsOuterRecoveryOf(Uint8List file) {
  final recovery = _parse(file).recovery;
  return recovery == null
      ? null
      : TomSecretsSlotPublicKey.fromBytes(recovery.bytes);
}

/// The cipher of the `.tsmx` [file], read from its header without
/// decrypting anything: a rewrite of the file keeps it (the cipher is the
/// repository's, DP-8).
TomSecretsOuterCipher tomSecretsOuterCipherOf(Uint8List file) =>
    TomSecretsOuterCipher.ofId(_parse(file).cipher.id)!;

/// The key ids of the slots of a `.tsmx` file, without decrypting anything.
List<String> tomSecretsOuterKeyIds(Uint8List file) => _parse(file).keyIds;

/// Encrypts [content] (the KDBX bytes) as a `.tsmx` file for [path], with a
/// fresh random file key wrapped under each of [keys] (phase A and B write
/// one; the guided rotation writes two).
Future<Uint8List> tomSecretsOuterEncrypt(
  Uint8List content, {
  required String path,
  required List<TomSecretsRepositoryKey> keys,
  TomSecretsOuterCipher cipher = TomSecretsOuterCipher.xchacha20Poly1305,
  Random? random,
}) => _envelope.sealSymmetric(
  content,
  context: path,
  keys: [for (final k in keys) k._key],
  cipher: cipher._cipher,
  random: random,
);

/// **[C]** Encrypts [content] as a format-2 `.tsmx` file for [path]: a
/// fresh file key wrapped to [recovery] and to each of [devices] (repeats
/// left out), the recovery public key in the header.
Future<Uint8List> tomSecretsOuterEncryptDevices(
  Uint8List content, {
  required String path,
  required TomSecretsSlotPublicKey recovery,
  required List<TomSecretsSlotPublicKey> devices,
  TomSecretsOuterCipher cipher = TomSecretsOuterCipher.xchacha20Poly1305,
  Random? random,
}) {
  if ({recovery.keyIdHex, for (final d in devices) d.keyIdHex}.length > 255) {
    throw ArgumentError.value(devices.length, 'devices', 'at most 254 devices');
  }
  return _envelope.sealHybrid(
    content,
    context: path,
    recovery: recovery._key,
    recipients: [for (final d in devices) d._key],
    cipher: cipher._cipher,
    random: random,
  );
}

/// Decrypts the `.tsmx` [file] for [path] with whichever of [keys] has a
/// slot: in format 1 a repository key, in format 2 one of [slotSecrets]
/// (this device's own secret) or a 32-byte key of [keys] taken as the
/// recovery secret (the emergency sheet's key). Throws
/// `TomKeyRequiredException` (the storage port's "no configured key opens
/// it", so the sync engine asks for a key) when none of them has a slot,
/// and [TomSecretsOuterException] for a file that is not `.tsmx`, of
/// another version or cipher, or that fails authentication.
Future<Uint8List> tomSecretsOuterDecrypt(
  Uint8List file, {
  required String path,
  required List<TomSecretsRepositoryKey> keys,
  List<TomSecretsSlotKeyPair> slotSecrets = const [],
}) async {
  final info = _parse(file);
  final devices = info.version == tomSecretsOuterVersionDevices;
  // The recovery pairs made of [keys] here are this function's own.
  final recoveries = devices
      ? [for (final k in keys) await TomHybridSlotKeyPair.fromSecret(k.bytes)]
      : const <TomHybridSlotKeyPair>[];
  try {
    return await _envelope.open(
      file,
      context: path,
      openers: [
        if (!devices)
          for (final k in keys) k._key,
        for (final s in slotSecrets) s._pair,
        ...recoveries,
      ],
    );
  } on TomKeySlotEnvelopeException catch (e) {
    throw _outerError(e);
  } on TomKeySlotMissingException {
    throw TomKeyRequiredException(
      path,
      devices
          ? 'this device has no slot in it, and no recovery key is given '
                '(slots ${info.keyIds.join(', ')})'
          : 'no repository key held opens it (slots ${info.keyIds.join(', ')})',
    );
  } finally {
    for (final r in recoveries) {
      r.dispose();
    }
  }
}

/// The outer layer as the GitHub cycle's codec, for the file at [path] in
/// its repository.
///
/// It decrypts with whichever of [keys] (format 1, or a recovery secret in
/// format 2) or [deviceSecrets] (format 2) has a slot. It writes:
/// - format 1 with a slot for each of [keys] when [format1] is set (the
///   move back to the shared key);
/// - format 2 with a slot for [recovery] and each of [devices] when
///   [recovery] is given (the move to per-device keys);
/// - format 2 again, with the recovery key of the file it decoded and a slot
///   for each of [devices], when that file was format 2;
/// - format 1 with a slot for each of [keys] otherwise.
///
/// A format-2 write always gets a slot for this device's own key
/// ([deviceSecrets]), so a writer never locks itself out.
final class TomSecretsOuterCodec implements TomSecretsVaultCodec {
  /// A codec for [path] (the file's path in the repository, e.g.
  /// `vaults/fleet.kdbx.tsmx`).
  TomSecretsOuterCodec({
    required this.path,
    required List<TomSecretsRepositoryKey> keys,
    this.cipher = TomSecretsOuterCipher.xchacha20Poly1305,
    this.recovery,
    List<TomSecretsSlotPublicKey> devices = const [],
    List<Uint8List> deviceSecrets = const [],
    this.format1 = false,
    this.directory,
    this.vault,
    Random? random,
  }) : keys = List.unmodifiable(keys),
       devices = List.unmodifiable(devices),
       _deviceSecrets = List.unmodifiable(deviceSecrets),
       _random = random;

  /// The file's path in its repository (part of the authenticated data).
  final String path;

  /// The repository keys held; every format-1 write gets a slot for each.
  final List<TomSecretsRepositoryKey> keys;

  /// **[C]** The recovery public key a write moves the file to format 2
  /// with, or null.
  final TomSecretsSlotPublicKey? recovery;

  /// **[C]** The devices a format-2 write gets a slot for.
  final List<TomSecretsSlotPublicKey> devices;

  /// **[C]** Whether a write goes back to format 1.
  final bool format1;

  final List<Uint8List> _deviceSecrets;

  /// **[C]** The service's slot directory, read at every decode and encode:
  /// its secret opens, its devices get a slot.
  final TomSecretsSlotDirectory? directory;

  /// **[C]** The identity of the vault ([TomSecretsVaultLocator.vaultIdentity]),
  /// which the [directory]'s scoped devices are named by; null: none of
  /// them gets a slot.
  final String? vault;

  /// The cipher of a new file. Once the codec decoded a file, it writes
  /// with that file's cipher ([written]): a rewrite never switches the
  /// repository's cipher.
  final TomSecretsOuterCipher cipher;
  final Random? _random;
  TomSecretsOuterCipher? _decoded;
  TomSecretsSlotPublicKey? _decodedRecovery;

  /// The cipher [encode] writes with.
  TomSecretsOuterCipher get written => _decoded ?? cipher;

  /// **[C]** The format [encode] writes (1 or 2).
  int get writtenFormat => format1
      ? tomSecretsOuterVersion
      : (recovery ?? _decodedRecovery) != null
      ? tomSecretsOuterVersionDevices
      : tomSecretsOuterVersion;

  /// **[C]** Takes the format and recovery key of [stored] (the file as
  /// kept before) as if it had been decoded: a write that did not decode
  /// first keeps the file's format.
  void like(Uint8List stored) {
    _decoded = tomSecretsOuterCipherOf(stored);
    _decodedRecovery = tomSecretsOuterRecoveryOf(stored);
  }

  Future<List<TomSecretsSlotKeyPair>> _pairs() async => [
    for (final s in [..._deviceSecrets, ?directory?.selfSecret])
      await TomSecretsSlotKeyPair.fromSecret(s),
  ];

  @override
  Future<Uint8List> decode(Uint8List bytes) async {
    final pairs = await _pairs();
    try {
      final content = await tomSecretsOuterDecrypt(
        bytes,
        path: path,
        keys: keys,
        slotSecrets: pairs,
      );
      like(bytes);
      return content;
    } finally {
      for (final p in pairs) {
        p.dispose();
      }
    }
  }

  @override
  Future<Uint8List> encode(Uint8List bytes) async {
    final rec = format1 ? null : recovery ?? _decodedRecovery;
    if (rec == null) {
      return tomSecretsOuterEncrypt(
        bytes,
        path: path,
        keys: keys,
        cipher: written,
        random: _random,
      );
    }
    final pairs = await _pairs();
    try {
      return await tomSecretsOuterEncryptDevices(
        bytes,
        path: path,
        recovery: rec,
        devices: [
          ...devices,
          ...?directory?.devicesFor(vault),
          for (final p in pairs) p.publicKey,
        ],
        cipher: written,
        random: _random,
      );
    } finally {
      for (final p in pairs) {
        p.dispose();
      }
    }
  }
}
