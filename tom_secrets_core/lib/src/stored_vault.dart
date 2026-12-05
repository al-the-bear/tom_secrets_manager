// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A vault file as its store keeps it: a plain `.kdbx`, or a `.tsmx` under
/// the repository's outer key (BP-18). The service opens and writes stores
/// with these, and the manager app opens the copy the service hands it for
/// editing and encodes the file it saves (protocol.md 6.4).
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:tom_kdbx_store/tom_kdbx_store.dart';

import 'kdf_policy.dart';
import 'key_file.dart';
import 'locator.dart';
import 'outer.dart';
import 'vault_version.dart';

/// The outer layer of a vault file named [fileName]: a `.tsmx` file opened
/// with [outerKey], written under [cipher] until it decodes a file (then
/// under that file's), or null for a plain `.kdbx`.
///
/// [outerKey] is an outer key text: one or several repository keys
/// (base64), separated by `,` ([tomSecretsJoinOuterKeys]). **[C]** During
/// a guided rotation's migration period it names the new and the old key
/// (part-key-rotation, DP-84): the file opens with whichever has a slot,
/// and every write gets a slot for each, so a device holding only the old
/// key still reads it.
///
/// **[C]** It may also hold the tokens of format 2 (per-device
/// slots), each an item of its own: `rec:<public key>` (the recovery key
/// a write moves the file to format 2 with), `dev:<public key>` (a device
/// a format-2 write gets a slot for), `self:<secret>` (this device's own
/// slot secret, which opens a format-2 file) and `fmt:1` (a write goes back
/// to format 1 with the repository keys).
///
/// **[C]** [slots], the service's slot directory, adds this device's slot
/// secret and the current devices to every decode and encode.
TomSecretsOuterCodec? tomSecretsOuterCodecFor(
  String fileName,
  String? outerKey, {
  TomSecretsOuterCipher cipher = TomSecretsOuterCipher.xchacha20Poly1305,
  TomSecretsSlotDirectory? slots,
  String? vault,
}) {
  if (!fileName.endsWith(tomSecretsOuterSuffix)) return null;
  final text = TomSecretsOuterKeyText.parse(outerKey);
  return TomSecretsOuterCodec(
    path: fileName,
    keys: [
      for (final k in text.repositoryKeys)
        TomSecretsRepositoryKey.fromBase64(k),
    ],
    cipher: cipher,
    recovery: text.recovery == null
        ? null
        : TomSecretsSlotPublicKey.fromBase64(text.recovery!),
    devices: [
      for (final d in text.devices) TomSecretsSlotPublicKey.fromBase64(d),
    ],
    deviceSecrets: [for (final s in text.selfSecrets) base64.decode(s)],
    format1: text.format1,
    directory: slots,
    vault: vault,
  );
}

/// **[C]** The parts of an outer key text ([tomSecretsOuterCodecFor]).
final class TomSecretsOuterKeyText {
  const TomSecretsOuterKeyText._({
    required this.repositoryKeys,
    required this.devices,
    required this.selfSecrets,
    this.recovery,
    this.format1 = false,
  });

  /// The parts of [text] (null or empty: none).
  factory TomSecretsOuterKeyText.parse(String? text) {
    final repository = <String>[];
    final devices = <String>[];
    final self = <String>[];
    String? recovery;
    var format1 = false;
    for (final raw in (text ?? '').split(',')) {
      final item = raw.trim();
      if (item.isEmpty) continue;
      if (item.startsWith(_recovery)) {
        recovery = item.substring(_recovery.length);
      } else if (item.startsWith(_device)) {
        devices.add(item.substring(_device.length));
      } else if (item.startsWith(_self)) {
        self.add(item.substring(_self.length));
      } else if (item == _format1) {
        format1 = true;
      } else {
        repository.add(item);
      }
    }
    return TomSecretsOuterKeyText._(
      repositoryKeys: repository,
      devices: devices,
      selfSecrets: self,
      recovery: recovery,
      format1: format1,
    );
  }

  static const _recovery = 'rec:';
  static const _device = 'dev:';
  static const _self = 'self:';
  static const _format1 = 'fmt:1';

  /// The repository keys (base64), the newest first.
  final List<String> repositoryKeys;

  /// The devices' slot public keys (base64).
  final List<String> devices;

  /// This device's slot secrets (base64).
  final List<String> selfSecrets;

  /// The recovery public key a write moves to format 2 with (base64).
  final String? recovery;

  /// Whether a write goes back to format 1.
  final bool format1;

  /// The item that names [recovery] (a public key, base64).
  static String recoveryItem(String recovery) => '$_recovery$recovery';

  /// The item that names a device's slot public key (base64).
  static String deviceItem(String publicKey) => '$_device$publicKey';

  /// The item of this device's slot secret (base64).
  static String selfItem(String secret) => '$_self$secret';

  /// The item that moves a write back to format 1.
  static const String format1Item = _format1;

  /// [text] without the device items (`dev:` and `self:`): what is kept for
  /// a vault (the device items are added where a codec is made).
  static String? withoutDeviceItems(String? text) {
    final items = [
      for (final raw in (text ?? '').split(','))
        if (raw.trim().isNotEmpty &&
            !raw.trim().startsWith(_device) &&
            !raw.trim().startsWith(_self))
          raw.trim(),
    ];
    return items.isEmpty ? null : items.join(',');
  }
}

/// **[C]** The repository keys (base64) an outer key text names: one, or
/// several separated by `,`, the newest first; none for null or empty. The
/// tokens of format 2 ([TomSecretsOuterKeyText]) are not among them.
List<String> tomSecretsOuterKeyList(String? outerKey) =>
    TomSecretsOuterKeyText.parse(outerKey).repositoryKeys;

/// **[C]** [keys] (outer key texts, the newest first; nulls and repeats
/// left out) as one outer key text for [tomSecretsOuterCodecFor], or null
/// for none. The tokens of format 2 are kept.
String? tomSecretsJoinOuterKeys(Iterable<String?> keys) {
  final out = <String>[];
  for (final k in keys) {
    for (final raw in (k ?? '').split(',')) {
      final one = raw.trim();
      if (one.isNotEmpty && !out.contains(one)) out.add(one);
    }
  }
  return out.isEmpty ? null : out.join(',');
}

/// **[C]** The ids of a vault's keys as device records and rotation records
/// name them (part-sharing, part-key-rotation): the key file's hash
/// (`TomSecretsKeyFile.hash`) and each repository key's id
/// (`TomSecretsRepositoryKey.keyIdHex`).
List<String> tomSecretsVaultKeyIds({List<int>? keyFile, String? outerKey}) => [
  if (keyFile != null)
    TomSecretsKeyFile.parse(Uint8List.fromList(keyFile)).hash,
  for (final k in tomSecretsOuterKeyList(outerKey))
    TomSecretsRepositoryKey.fromBase64(k).keyIdHex,
];

/// The credentials of a vault with [password] and the bytes of a [keyFile],
/// either of them optional; or of its [compositeKey] alone (what the OS
/// unlock keeps, part-os-unlock), which then takes the place of both.
Credentials tomSecretsVaultCredentials({
  String? password,
  Uint8List? keyFile,
  Uint8List? compositeKey,
}) => compositeKey != null
    ? Credentials.fromCompositeKey(compositeKey)
    : Credentials.composite(
        password == null ? null : ProtectedValue.fromString(password),
        keyFile,
      );

/// The composite key of [password] and the bytes of a [keyFile] (32 bytes):
/// what the OS unlock keeps for a vault instead of the password text
/// (part-os-unlock, DP-72). It opens the vault with or without the key file
/// and stays valid across saves; it changes when the vault is re-keyed.
Uint8List tomSecretsCompositeKey({String? password, Uint8List? keyFile}) =>
    tomSecretsVaultCredentials(password: password, keyFile: keyFile).getHash();

/// [stored], the file at [locator] as its store keeps it, opened with
/// [credentials] (and [outerKey] for a `.tsmx` file). Throws
/// [KdbxInvalidKeyException] for wrong credentials, `TomKeyRequiredException`
/// (`tom_core_storage`) when no outer key given opens it, and
/// [TomSecretsOuterException] for a damaged outer layer.
Future<KdbxFile> tomSecretsDecodeStored(
  String locator,
  Uint8List stored,
  Credentials credentials, {
  String? outerKey,
  TomSecretsSlotDirectory? slots,
}) async {
  final at = TomSecretsVaultLocator.parse(locator);
  final codec = tomSecretsOuterCodecFor(
    at.fileName,
    outerKey,
    slots: slots,
    vault: at.vaultIdentity,
  );
  return tomSecretsReadVault(
    codec == null ? stored : await codec.decode(stored),
    credentials,
  );
}

/// [file] saved as the store at [locator] keeps it: its KDBX bytes, under the
/// outer layer with [outerKey] for a `.tsmx` file. The outer layer keeps the
/// cipher of [like] (the file as stored before, so a rewrite never switches
/// the repository's cipher), else uses [cipher].
Future<Uint8List> tomSecretsEncodeStored(
  String locator,
  KdbxFile file, {
  String? outerKey,
  Uint8List? like,
  TomSecretsOuterCipher cipher = TomSecretsOuterCipher.xchacha20Poly1305,
  TomSecretsSlotDirectory? slots,
}) async {
  final at = TomSecretsVaultLocator.parse(locator);
  final codec = tomSecretsOuterCodecFor(
    at.fileName,
    outerKey,
    cipher: cipher,
    slots: slots,
    vault: at.vaultIdentity,
  );
  // The file as kept before decides the cipher (a rewrite never switches
  // the repository's) and, in format 2, the recovery key.
  if (codec != null && like != null) codec.like(like);
  // Every write raises the vault's version (protocol.md 6.8).
  final bytes = await tomSecretsSaveVersioned(file);
  return codec == null ? bytes : codec.encode(bytes);
}
