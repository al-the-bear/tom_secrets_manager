// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The key derivation a vault may have (security.md, The vault's key
/// derivation): checked on every open, from the file's header and before
/// the key is derived, not only when a vault is created.
///
/// - **The floor** ([tomSecretsKdfFloor]): Argon2id with at least 19 MiB
///   and 2 passes (OWASP's first Argon2id setting). A vault re-saved with
///   AES-KDF, Argon2d or less memory or fewer passes (by a member of a
///   shared vault, or another program) is refused, so no device keeps using
///   a key that is cheap to guess.
/// - **The ceiling** ([tomSecretsKdfCeiling]): at most 1 GiB and 32 passes.
///   A header asking for more (a repository writer without the key can
///   change it) is refused before the derivation would take the device's
///   memory or minutes of its time.
///
/// A KDBX file that is imported, not served as a vault, is checked against
/// the ceiling alone ([tomSecretsReadForeignKdbx]).
library;

import 'dart:typed_data';

import 'package:tom_kdbx_store/tom_kdbx_store.dart';

/// The key derivation a KDBX file's header names.
final class TomSecretsKdf {
  /// A derivation of [kind] with Argon2's [memory] (bytes), [iterations]
  /// and [parallelism] (zero for AES-KDF), or AES-KDF's [rounds].
  const TomSecretsKdf({
    required this.kind,
    this.memory = 0,
    this.iterations = 0,
    this.parallelism = 0,
    this.rounds = 0,
  });

  /// `argon2id`, `argon2d`, `aes` or `unknown`.
  final String kind;

  /// Argon2's memory in bytes.
  final int memory;

  /// Argon2's passes.
  final int iterations;

  /// Argon2's lanes.
  final int parallelism;

  /// AES-KDF's rounds.
  final int rounds;

  @override
  String toString() => kind == 'aes'
      ? 'AES-KDF ($rounds rounds)'
      : kind == 'unknown'
      ? 'an unknown key derivation'
      : '${kind == 'argon2id' ? 'Argon2id' : 'Argon2d'} '
            '(${memory >> 20} MiB, $iterations passes, $parallelism lanes)';
}

/// The weakest derivation a vault may have: Argon2id, 19 MiB, 2 passes.
const TomSecretsKdf tomSecretsKdfFloor = TomSecretsKdf(
  kind: 'argon2id',
  memory: 19 << 20,
  iterations: 2,
  parallelism: 1,
);

/// The most a header may ask for: 1 GiB, 32 passes, 16 lanes.
const TomSecretsKdf tomSecretsKdfCeiling = TomSecretsKdf(
  kind: 'argon2id',
  memory: 1 << 30,
  iterations: 32,
  parallelism: 16,
);

const _argon2d = 'ef636ddf8c29444b91f7a9a403e30a0c';
const _argon2id = '9e298b1956db4773b23dfc3ec6f0a1e6';
// AES-KDF as KDBX 3.1 names it, and as KeePass names it in KDBX 4.
const _aesKdf = 'c9d9f39a628a4460bf740d08c18a4fea';
const _aesKdf4 = '7c02bb8279a74ac0927d114a00648238';

/// The key derivation the header of the KDBX file [kdbx] names. Throws
/// [KdbxFormatException] for bytes that are no KDBX file.
TomSecretsKdf tomSecretsKdfOf(Uint8List kdbx) {
  final r = _Reader(kdbx);
  if (r.uint32() != 0x9AA2D903 || r.uint32() != 0xB54BFB67) {
    throw KdbxFormatException('no KDBX file (its signature is missing)');
  }
  r.uint16(); // minor
  final major = r.uint16();
  if (major < 4) {
    // KDBX 3: AES-KDF, its rounds in field 6.
    while (true) {
      final id = r.byte();
      final size = r.uint16();
      final data = r.bytes(size);
      if (id == 0) return const TomSecretsKdf(kind: 'aes');
      if (id == 6 && size == 8) {
        return TomSecretsKdf(kind: 'aes', rounds: _uint64(data, 0));
      }
    }
  }
  while (true) {
    final id = r.byte();
    final size = r.uint32();
    final data = r.bytes(size);
    if (id == 0) break;
    if (id == 11) return _kdfParameters(data);
  }
  throw KdbxFormatException('the KDBX header names no key derivation');
}

TomSecretsKdf _kdfParameters(Uint8List data) {
  final r = _Reader(data);
  r.uint16(); // the dictionary's version
  final values = <String, Uint8List>{};
  while (true) {
    final type = r.byte();
    if (type == 0) break;
    final key = String.fromCharCodes(r.bytes(r.uint32()));
    values[key] = r.bytes(r.uint32());
  }
  final uuid = values[r'$UUID'];
  final id = uuid == null
      ? ''
      : [for (final b in uuid) b.toRadixString(16).padLeft(2, '0')].join();
  if (id == _aesKdf || id == _aesKdf4) {
    final rounds = values['R'];
    return TomSecretsKdf(
      kind: 'aes',
      rounds: rounds == null || rounds.length < 8 ? 0 : _uint64(rounds, 0),
    );
  }
  if (id != _argon2d && id != _argon2id) {
    return const TomSecretsKdf(kind: 'unknown');
  }
  int number(String key) {
    final v = values[key];
    if (v == null) return 0;
    return v.length >= 8 ? _uint64(v, 0) : _uint32(v, 0);
  }

  return TomSecretsKdf(
    kind: id == _argon2id ? 'argon2id' : 'argon2d',
    memory: number('M'),
    iterations: number('I'),
    parallelism: number('P'),
  );
}

/// Why [kdf] may not be opened as a vault, or null when it may: below the
/// floor (unless [floor] is false: a file imported, not served) or above
/// the ceiling.
String? tomSecretsKdfRefusal(TomSecretsKdf kdf, {bool floor = true}) {
  const c = tomSecretsKdfCeiling;
  if (kdf.kind == 'argon2id' || kdf.kind == 'argon2d') {
    if (kdf.memory > c.memory ||
        kdf.iterations > c.iterations ||
        kdf.parallelism > c.parallelism) {
      return 'its key derivation, $kdf, asks for more than a device gives '
          'one file (at most ${c.memory >> 20} MiB, ${c.iterations} passes, '
          '${c.parallelism} lanes)';
    }
  }
  if (!floor) return null;
  const f = tomSecretsKdfFloor;
  if (kdf.kind != 'argon2id' ||
      kdf.memory < f.memory ||
      kdf.iterations < f.iterations) {
    return 'its key derivation, $kdf, is weaker than a vault may have '
        '(Argon2id, at least ${f.memory >> 20} MiB and ${f.iterations} '
        'passes): open it in KeePassXC and set the key derivation, or ask '
        'whoever wrote it last';
  }
  return null;
}

/// The vault [kdbx] opened with [credentials], once its header's key
/// derivation passed the floor and the ceiling. Throws
/// [KdbxFormatException] for a derivation it refuses (before deriving the
/// key) and whatever `KdbxFormat.read` throws.
Future<KdbxFile> tomSecretsReadVault(
  Uint8List kdbx,
  Credentials credentials,
) async {
  final refusal = tomSecretsKdfRefusal(tomSecretsKdfOf(kdbx));
  if (refusal != null) {
    throw KdbxFormatException('The vault is refused: $refusal.');
  }
  return KdbxFormat().read(kdbx, credentials);
}

/// A KDBX file imported (not served as a vault) opened with [credentials],
/// once its header passed the ceiling (any key derivation below it is
/// read).
Future<KdbxFile> tomSecretsReadForeignKdbx(
  Uint8List kdbx,
  Credentials credentials,
) async {
  final refusal = tomSecretsKdfRefusal(tomSecretsKdfOf(kdbx), floor: false);
  if (refusal != null) {
    throw KdbxFormatException('The file is refused: $refusal.');
  }
  return KdbxFormat().read(kdbx, credentials);
}

int _uint32(Uint8List b, int at) =>
    b[at] | b[at + 1] << 8 | b[at + 2] << 16 | b[at + 3] << 24;

int _uint64(Uint8List b, int at) {
  final high = _uint32(b, at + 4);
  // Why: a 64-bit value past 2^53 does not fit a JS-safe int; anything that
  // large is far above the ceiling anyway.
  if (high >= 1 << 20) return 1 << 52;
  return high * 0x100000000 + _uint32(b, at);
}

final class _Reader {
  _Reader(this._b);

  final Uint8List _b;
  int _at = 0;

  Uint8List bytes(int n) {
    if (n < 0 || _at + n > _b.length) {
      throw KdbxFormatException('the KDBX header is cut short');
    }
    final out = Uint8List.sublistView(_b, _at, _at + n);
    _at += n;
    return out;
  }

  int byte() => bytes(1)[0];
  int uint16() {
    final b = bytes(2);
    return b[0] | b[1] << 8;
  }

  int uint32() => _uint32(bytes(4), 0);
}
