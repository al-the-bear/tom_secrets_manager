// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Fingerprints of values (protocol.md 5.12; tom_deploy's
/// `dptsm4`): a keyed hash of a field's value within a context, so a
/// program can tell whether a copy it pushed elsewhere still equals the
/// vault's value without holding the value or the key.
///
/// Each vault has a random fingerprint key of its own, kept protected in
/// its metadata entry (`tsm.fingerprintKey`), made at the vault's first
/// fingerprint and written with the vault, so every device serving the
/// vault computes the same fingerprints. A context's key is
/// HKDF-SHA-256 of it (salt `tsm-fingerprint-v1`, info the context); the
/// fingerprint is HMAC-SHA-256 of the value's bytes under that key,
/// written `tsmfp1:<64 lower-case hex>`. The key never leaves the vault
/// (exports leave the metadata entry out), so a fingerprint cannot be
/// checked against guesses offline, and equal values have different
/// fingerprints in different contexts and vaults.
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:tom_crypto/tom_crypto.dart'
    show TomHkdf, tomConstantTimeBytesEquals;
import 'package:tom_kdbx_store/tom_kdbx_store.dart';

import 'metadata.dart';

/// The metadata entry's field holding a vault's fingerprint key (32 random
/// bytes, base64, protected).
const KdbxKey tomSecretsFingerprintKeyField = KdbxKey('tsm.fingerprintKey');

/// The prefix of a fingerprint of this format.
const String tomSecretsFingerprintPrefix = 'tsmfp1:';

/// The most bytes of a context.
const int tomSecretsMaxContextBytes = 256;

const String _salt = 'tsm-fingerprint-v1';

/// Whether [context] is a context as a request names it: one line of
/// printable text, 1 to [tomSecretsMaxContextBytes] bytes.
bool tomSecretsIsFingerprintContext(Object? context) =>
    context is String &&
    context.trim().isNotEmpty &&
    !context.codeUnits.any((c) => c < 0x20 || c == 0x7f) &&
    utf8.encode(context).length <= tomSecretsMaxContextBytes;

/// The fingerprint key of [file], or null when it has none yet (or a
/// malformed one).
Uint8List? tomSecretsFingerprintKeyOf(KdbxFile file) {
  final text = tomSecretsMetadataEntry(
    file,
  )?.getString(tomSecretsFingerprintKeyField)?.getText();
  if (text == null || text.isEmpty) return null;
  try {
    final key = base64.decode(text);
    return key.length == 32 ? key : null;
  } on FormatException {
    return null;
  }
}

/// [file]'s fingerprint key, made now (32 random bytes into its metadata
/// entry, the entry made when the file has none) when it has none.
/// Whether it was made is [TomSecretsFingerprintKey.made]: the caller then
/// writes the file.
TomSecretsFingerprintKey tomSecretsEnsureFingerprintKey(
  KdbxFile file, {
  Random? random,
}) {
  final existing = tomSecretsFingerprintKeyOf(file);
  if (existing != null) return TomSecretsFingerprintKey._(existing, false);
  final rng = random ?? Random.secure();
  final key = Uint8List.fromList([
    for (var i = 0; i < 32; i++) rng.nextInt(256),
  ]);
  if (tomSecretsMetadataEntry(file) == null) {
    TomSecretsMetadata.read(file).writeTo(file);
  }
  final entry = tomSecretsMetadataEntry(file)!;
  entry.modify(
    () => entry.setString(
      tomSecretsFingerprintKeyField,
      ProtectedValue.fromString(base64.encode(key)),
    ),
  );
  return TomSecretsFingerprintKey._(key, true);
}

/// A vault's fingerprint key, and whether [tomSecretsEnsureFingerprintKey]
/// just made it.
final class TomSecretsFingerprintKey {
  const TomSecretsFingerprintKey._(this.key, this.made);

  /// The 32 bytes.
  final Uint8List key;

  /// Whether it was made now (the file needs writing).
  final bool made;
}

/// The fingerprint of [value]'s bytes in [context] under the vault key
/// [vaultKey]: `tsmfp1:<hex>`.
String tomSecretsFingerprint(
  List<int> vaultKey,
  String context,
  List<int> value,
) {
  final key = TomHkdf.sha256.derive(
    vaultKey,
    salt: utf8.encode(_salt),
    info: utf8.encode(context),
    length: 32,
  );
  try {
    final mac = crypto.Hmac(crypto.sha256, key).convert(value);
    return '$tomSecretsFingerprintPrefix$mac';
  } finally {
    key.fillRange(0, key.length, 0);
  }
}

/// Whether two fingerprints are the same, compared in constant time.
bool tomSecretsFingerprintsEqual(String a, String b) =>
    tomConstantTimeBytesEquals(utf8.encode(a), utf8.encode(b));
