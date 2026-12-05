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
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:cryptography/cryptography.dart';
import 'package:tom_core_storage/tom_core_storage.dart'
    show TomKeyRequiredException;
import 'package:tom_pqc/tom_pqc.dart';

import 'poly1305.dart';
import 'vault_sync.dart';

/// The suffix of an outer-encrypted vault file.
const String tomSecretsOuterSuffix = '.tsmx';

/// The `.tsmx` format version with repository-key slots.
const int tomSecretsOuterVersion = 1;

/// **[C]** The `.tsmx` format version with per-device slots and a recovery
/// slot.
const int tomSecretsOuterVersionDevices = 2;

const List<int> _magic = [0x54, 0x53, 0x4D, 0x58]; // TSMX
const int _tagLength = 16;
const int _fileKeyLength = 32;
const int _keyIdLength = 8;

/// The content and slot cipher of a repository (DP-8).
enum TomSecretsOuterCipher {
  /// AES-256-GCM, 96-bit random nonce per write; selectable per repository.
  aes256Gcm(1, 12),

  /// XChaCha20-Poly1305, 192-bit random nonce; the default (DP-80).
  xchacha20Poly1305(2, 24);

  const TomSecretsOuterCipher(this.id, this.nonceLength);

  /// The cipher id in the header.
  final int id;

  /// The nonce length in bytes.
  final int nonceLength;

  Cipher get _algorithm => switch (this) {
    aes256Gcm => AesGcm.with256bits(),
    xchacha20Poly1305 => Xchacha20.poly1305Aead(),
  };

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
  TomSecretsRepositoryKey._(this.bytes);

  /// A new key from [random] (default: the OS's secure generator).
  factory TomSecretsRepositoryKey.generate({Random? random}) =>
      TomSecretsRepositoryKey._(_randomBytes(32, random ?? Random.secure()));

  /// The key of 32 [bytes].
  factory TomSecretsRepositoryKey.fromBytes(List<int> bytes) {
    if (bytes.length != 32) {
      throw ArgumentError.value(bytes.length, 'bytes', 'a key is 32 bytes');
    }
    return TomSecretsRepositoryKey._(Uint8List.fromList(bytes));
  }

  /// The key of its base64 (as the primary vault keeps it,
  /// `tsm.outer-key`).
  factory TomSecretsRepositoryKey.fromBase64(String text) =>
      TomSecretsRepositoryKey.fromBytes(base64.decode(text));

  /// The key's bytes.
  final Uint8List bytes;

  /// The first 8 bytes of SHA-256 over the key: the slot's key id.
  Uint8List get keyId => Uint8List.fromList(
    crypto.sha256.convert(bytes).bytes.sublist(0, _keyIdLength),
  );

  /// The key id as hex.
  String get keyIdHex =>
      keyId.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

  /// The key as base64.
  String toBase64() => base64.encode(bytes);

  /// Overwrites the key with zeros.
  void dispose() => bytes.fillRange(0, bytes.length, 0);

  @override
  String toString() => 'TomSecretsRepositoryKey($keyIdHex, ***)';
}

Uint8List _randomBytes(int n, Random random) =>
    Uint8List.fromList(List.generate(n, (_) => random.nextInt(256)));

Uint8List _lengthPrefixed(String text) {
  final bytes = utf8.encode(text);
  return Uint8List.fromList([
    (bytes.length >> 24) & 0xff,
    (bytes.length >> 16) & 0xff,
    (bytes.length >> 8) & 0xff,
    bytes.length & 0xff,
    ...bytes,
  ]);
}

/// **[C]** A slot key pair of format 2: a device's own pair (its
/// secret in the device's keychain, its public key in its device record),
/// or a vault's recovery pair (its secret only on the emergency sheet).
/// MLKEM768-X25519: a 32-byte secret, a 1,216-byte public key.
final class TomSecretsSlotKeyPair {
  TomSecretsSlotKeyPair._(this.secret, this.publicKey);

  /// A new pair from the OS's secure generator.
  static Future<TomSecretsSlotKeyPair> generate() async {
    final pair = await MlKem768X25519.generateKeyPair();
    try {
      return TomSecretsSlotKeyPair._(
        pair.secretKey.extractBytes(),
        TomSecretsSlotPublicKey.fromBytes(pair.publicKey),
      );
    } finally {
      pair.dispose();
    }
  }

  /// The pair of the 32-byte [secret] (its public key derived).
  static Future<TomSecretsSlotKeyPair> fromSecret(List<int> secret) async {
    if (secret.length != MlKem768X25519.secretKeyLength) {
      throw ArgumentError.value(
        secret.length,
        'secret',
        'a slot secret is ${MlKem768X25519.secretKeyLength} bytes',
      );
    }
    final bytes = Uint8List.fromList(secret);
    final native = SecretBytes.fromBytes(Uint8List.fromList(bytes));
    try {
      return TomSecretsSlotKeyPair._(
        bytes,
        TomSecretsSlotPublicKey.fromBytes(
          await MlKem768X25519.publicKey(native),
        ),
      );
    } finally {
      native.dispose();
    }
  }

  /// The pair of its base64 secret.
  static Future<TomSecretsSlotKeyPair> fromBase64(String text) =>
      fromSecret(base64.decode(text));

  /// The 32-byte secret.
  final Uint8List secret;

  /// The public key.
  final TomSecretsSlotPublicKey publicKey;

  /// The slot's key id (of the public key), as hex.
  String get keyIdHex => publicKey.keyIdHex;

  /// The secret as base64.
  String secretBase64() => base64.encode(secret);

  /// Overwrites the secret with zeros.
  void dispose() => secret.fillRange(0, secret.length, 0);

  @override
  String toString() => 'TomSecretsSlotKeyPair($keyIdHex, ***)';
}

/// **[C]** The public key of a format-2 slot (1,216 bytes): a device's or
/// a vault's recovery key.
final class TomSecretsSlotPublicKey {
  TomSecretsSlotPublicKey._(this.bytes);

  /// The key of [bytes].
  factory TomSecretsSlotPublicKey.fromBytes(List<int> bytes) {
    if (bytes.length != MlKem768X25519.publicKeyLength) {
      throw ArgumentError.value(
        bytes.length,
        'bytes',
        'a slot public key is ${MlKem768X25519.publicKeyLength} bytes',
      );
    }
    return TomSecretsSlotPublicKey._(Uint8List.fromList(bytes));
  }

  /// The key of its base64.
  factory TomSecretsSlotPublicKey.fromBase64(String text) =>
      TomSecretsSlotPublicKey.fromBytes(base64.decode(text));

  /// The bytes.
  final Uint8List bytes;

  /// The first 8 bytes of SHA-256 over the key: the slot's key id.
  Uint8List get keyId => Uint8List.fromList(
    crypto.sha256.convert(bytes).bytes.sublist(0, _keyIdLength),
  );

  /// The key id as hex.
  String get keyIdHex =>
      keyId.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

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

/// **[C]** The format version of the `.tsmx` [file] (1 or 2), from its
/// header.
int tomSecretsOuterFormatOf(Uint8List file) => _parse(file).version;

/// **[C]** The recovery public key of a format-2 `.tsmx` [file], or null
/// for format 1.
TomSecretsSlotPublicKey? tomSecretsOuterRecoveryOf(Uint8List file) {
  final recovery = _parse(file).recovery;
  return recovery == null ? null : TomSecretsSlotPublicKey.fromBytes(recovery);
}

/// The cipher of the `.tsmx` [file], read from its header without
/// decrypting anything: a rewrite of the file keeps it (the cipher is the
/// repository's, DP-8).
TomSecretsOuterCipher tomSecretsOuterCipherOf(Uint8List file) =>
    _parse(file).cipher;

/// The key ids of the slots of a `.tsmx` file, without decrypting anything.
List<String> tomSecretsOuterKeyIds(Uint8List file) => [
  for (final s in _parse(file).slots) s.keyIdHex,
];

/// Encrypts [content] (the KDBX bytes) as a `.tsmx` file for [path], with a
/// fresh random file key wrapped under each of [keys] (phase A and B write
/// one; the guided rotation writes two).
Future<Uint8List> tomSecretsOuterEncrypt(
  Uint8List content, {
  required String path,
  required List<TomSecretsRepositoryKey> keys,
  TomSecretsOuterCipher cipher = TomSecretsOuterCipher.xchacha20Poly1305,
  Random? random,
}) async {
  if (keys.isEmpty || keys.length > 255) {
    throw ArgumentError.value(keys.length, 'keys', '1 to 255 keys');
  }
  final r = random ?? Random.secure();
  final algorithm = cipher._algorithm;
  final pathBytes = _lengthPrefixed(path);
  final fileKey = _randomBytes(_fileKeyLength, r);
  final start = Uint8List.fromList([
    ..._magic,
    tomSecretsOuterVersion,
    cipher.id,
    keys.length,
  ]);
  final header = BytesBuilder()..add(start);
  try {
    for (final key in keys) {
      final nonce = _randomBytes(cipher.nonceLength, r);
      final box = await algorithm.encrypt(
        fileKey,
        secretKey: SecretKey(key.bytes),
        nonce: nonce,
        aad: [...start, ...key.keyId, ...pathBytes],
      );
      header
        ..add(key.keyId)
        ..add(nonce)
        ..add(box.cipherText)
        ..add(box.mac.bytes);
    }
    final contentNonce = _randomBytes(cipher.nonceLength, r);
    header.add(contentNonce);
    final head = header.toBytes();
    final aad = Uint8List.fromList([...head, ...pathBytes]);
    final sealed = cipher == TomSecretsOuterCipher.xchacha20Poly1305
        ? await tomSecretsXchachaSeal(content, fileKey, contentNonce, aad)
        : await _sealWith(algorithm, content, fileKey, contentNonce, aad);
    // Joined into one typed buffer: spreading a large vault into a list
    // costs a second per 40 MB.
    return (BytesBuilder(copy: false)
          ..add(head)
          ..add(sealed.cipherText)
          ..add(sealed.tag))
        .takeBytes();
  } finally {
    fileKey.fillRange(0, fileKey.length, 0);
  }
}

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
}) async {
  final slots = <String, TomSecretsSlotPublicKey>{recovery.keyIdHex: recovery};
  for (final d in devices) {
    slots.putIfAbsent(d.keyIdHex, () => d);
  }
  if (slots.length > 255) {
    throw ArgumentError.value(slots.length, 'devices', 'at most 254 devices');
  }
  final r = random ?? Random.secure();
  final algorithm = cipher._algorithm;
  final pathBytes = _lengthPrefixed(path);
  final fileKey = _randomBytes(_fileKeyLength, r);
  final prefix = Uint8List.fromList([
    ..._magic,
    tomSecretsOuterVersionDevices,
    cipher.id,
    slots.length,
    ...recovery.bytes,
  ]);
  final header = BytesBuilder()..add(prefix);
  try {
    for (final key in slots.values) {
      final sealed = await MlKem768X25519.encapsulate(key.bytes);
      final shared = sealed.sharedSecret.extractBytes();
      sealed.sharedSecret.dispose();
      try {
        final nonce = _randomBytes(cipher.nonceLength, r);
        final box = await algorithm.encrypt(
          fileKey,
          secretKey: SecretKey(shared),
          nonce: nonce,
          aad: [...prefix, ...key.keyId, ...pathBytes],
        );
        header
          ..add(key.keyId)
          ..add(sealed.ciphertext)
          ..add(nonce)
          ..add(box.cipherText)
          ..add(box.mac.bytes);
      } finally {
        shared.fillRange(0, shared.length, 0);
      }
    }
    final contentNonce = _randomBytes(cipher.nonceLength, r);
    header.add(contentNonce);
    final head = header.toBytes();
    final aad = Uint8List.fromList([...head, ...pathBytes]);
    final sealed = cipher == TomSecretsOuterCipher.xchacha20Poly1305
        ? await tomSecretsXchachaSeal(content, fileKey, contentNonce, aad)
        : await _sealWith(algorithm, content, fileKey, contentNonce, aad);
    return (BytesBuilder(copy: false)
          ..add(head)
          ..add(sealed.cipherText)
          ..add(sealed.tag))
        .takeBytes();
  } finally {
    fileKey.fillRange(0, fileKey.length, 0);
  }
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
  final parsed = _parse(file);
  final algorithm = parsed.cipher._algorithm;
  final pathBytes = _lengthPrefixed(path);
  final prefix = file.sublist(0, parsed.prefixLength);
  Future<Uint8List> openContent(List<int> fileKey) async {
    try {
      final aad = Uint8List.fromList([
        ...file.sublist(0, parsed.headerLength),
        ...pathBytes,
      ]);
      if (parsed.cipher == TomSecretsOuterCipher.xchacha20Poly1305) {
        return await tomSecretsXchachaOpen(
          parsed.ciphertext,
          parsed.tag,
          fileKey,
          parsed.contentNonce,
          aad,
        );
      }
      final opened = await algorithm.decrypt(
        SecretBox(
          parsed.ciphertext,
          nonce: parsed.contentNonce,
          mac: Mac(parsed.tag),
        ),
        secretKey: SecretKey(fileKey),
        aad: aad,
      );
      return opened is Uint8List ? opened : Uint8List.fromList(opened);
    } on SecretBoxAuthenticationError {
      throw TomSecretsOuterException('the content does not open for $path');
    } finally {
      if (fileKey is Uint8List) fileKey.fillRange(0, fileKey.length, 0);
    }
  }

  Future<List<int>> unwrap(_Slot slot, List<int> key) async {
    try {
      return await algorithm.decrypt(
        SecretBox(slot.wrapped, nonce: slot.nonce, mac: Mac(slot.tag)),
        secretKey: SecretKey(key),
        aad: [...prefix, ...slot.keyId, ...pathBytes],
      );
    } on SecretBoxAuthenticationError {
      throw TomSecretsOuterException(
        'the key slot ${slot.keyIdHex} does not open for $path',
      );
    }
  }

  if (parsed.version == tomSecretsOuterVersion) {
    for (final slot in parsed.slots) {
      final key = keys.where((k) => k.keyIdHex == slot.keyIdHex).firstOrNull;
      if (key == null) continue;
      return openContent(await unwrap(slot, key.bytes));
    }
  } else {
    final candidates = [
      ...slotSecrets,
      for (final k in keys) await TomSecretsSlotKeyPair.fromSecret(k.bytes),
    ];
    try {
      for (final slot in parsed.slots) {
        final pair = candidates
            .where((c) => c.keyIdHex == slot.keyIdHex)
            .firstOrNull;
        if (pair == null) continue;
        final native = SecretBytes.fromBytes(Uint8List.fromList(pair.secret));
        final SecretBytes shared;
        try {
          shared = await MlKem768X25519.decapsulate(slot.kem!, native);
        } finally {
          native.dispose();
        }
        final sharedBytes = shared.extractBytes();
        shared.dispose();
        try {
          return await openContent(await unwrap(slot, sharedBytes));
        } finally {
          sharedBytes.fillRange(0, sharedBytes.length, 0);
        }
      }
    } finally {
      // The pairs made of [keys] here are this function's own.
      for (final c in candidates.skip(slotSecrets.length)) {
        c.dispose();
      }
    }
  }
  throw TomKeyRequiredException(
    path,
    parsed.version == tomSecretsOuterVersion
        ? 'no repository key held opens it (slots ${parsed.slots.map((s) => s.keyIdHex).join(', ')})'
        : 'this device has no slot in it, and no recovery key is given '
              '(slots ${parsed.slots.map((s) => s.keyIdHex).join(', ')})',
  );
}

/// [content] sealed by [algorithm] (the general path: AES-256-GCM).
Future<({Uint8List cipherText, List<int> tag})> _sealWith(
  Cipher algorithm,
  Uint8List content,
  List<int> key,
  List<int> nonce,
  Uint8List aad,
) async {
  final box = await algorithm.encrypt(
    content,
    secretKey: SecretKey(key),
    nonce: nonce,
    aad: aad,
  );
  final text = box.cipherText;
  return (
    cipherText: text is Uint8List ? text : Uint8List.fromList(text),
    tag: box.mac.bytes,
  );
}

final class _Slot {
  _Slot(this.keyId, this.nonce, this.wrapped, this.tag, [this.kem]);
  final Uint8List keyId;
  final Uint8List nonce;
  final Uint8List wrapped;
  final Uint8List tag;

  /// The KEM ciphertext (format 2).
  final Uint8List? kem;
  String get keyIdHex =>
      keyId.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
}

final class _Parsed {
  _Parsed(
    this.version,
    this.cipher,
    this.slots,
    this.contentNonce,
    this.prefixLength,
    this.headerLength,
    this.ciphertext,
    this.tag,
    this.recovery,
  );
  final int version;
  final TomSecretsOuterCipher cipher;
  final List<_Slot> slots;
  final Uint8List contentNonce;

  /// The bytes before the first slot (a slot's authenticated data).
  final int prefixLength;
  final int headerLength;
  final Uint8List ciphertext;
  final Uint8List tag;

  /// The recovery public key (format 2).
  final Uint8List? recovery;
}

_Parsed _parse(Uint8List file) {
  if (file.length < 7 ||
      file[0] != _magic[0] ||
      file[1] != _magic[1] ||
      file[2] != _magic[2] ||
      file[3] != _magic[3]) {
    throw TomSecretsOuterException('not a .tsmx file');
  }
  final version = file[4];
  if (version != tomSecretsOuterVersion &&
      version != tomSecretsOuterVersionDevices) {
    throw TomSecretsOuterException(
      '.tsmx format version $version; this library reads '
      '$tomSecretsOuterVersion and $tomSecretsOuterVersionDevices',
    );
  }
  final devices = version == tomSecretsOuterVersionDevices;
  final cipher = TomSecretsOuterCipher.ofId(file[5]);
  if (cipher == null) {
    throw TomSecretsOuterException('unknown cipher id ${file[5]}');
  }
  final count = file[6];
  if (count == 0) throw TomSecretsOuterException('a .tsmx file without a slot');
  final kemLength = devices ? MlKem768X25519.ciphertextLength : 0;
  final slotLength =
      _keyIdLength +
      kemLength +
      cipher.nonceLength +
      _fileKeyLength +
      _tagLength;
  final prefixLength = 7 + (devices ? MlKem768X25519.publicKeyLength : 0);
  final headerLength = prefixLength + count * slotLength + cipher.nonceLength;
  if (file.length < headerLength + _tagLength) {
    throw TomSecretsOuterException('the .tsmx file is truncated');
  }
  final slots = <_Slot>[];
  var at = 7;
  Uint8List take(int n) {
    final out = file.sublist(at, at + n);
    at += n;
    return out;
  }

  final recovery = devices ? take(MlKem768X25519.publicKeyLength) : null;
  for (var i = 0; i < count; i++) {
    final keyId = take(_keyIdLength);
    final kem = devices ? take(kemLength) : null;
    slots.add(
      _Slot(
        keyId,
        take(cipher.nonceLength),
        take(_fileKeyLength),
        take(_tagLength),
        kem,
      ),
    );
  }
  final contentNonce = take(cipher.nonceLength);
  return _Parsed(
    version,
    cipher,
    slots,
    contentNonce,
    prefixLength,
    headerLength,
    file.sublist(headerLength, file.length - _tagLength),
    file.sublist(file.length - _tagLength),
    recovery,
  );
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
    final parsed = _parse(stored);
    _decoded = parsed.cipher;
    final recovery = parsed.recovery;
    _decodedRecovery = recovery == null
        ? null
        : TomSecretsSlotPublicKey.fromBytes(recovery);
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
