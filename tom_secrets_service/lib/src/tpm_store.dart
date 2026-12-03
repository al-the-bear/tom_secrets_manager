// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The identity key of a Windows system install sealed to the machine's
/// TPM (security.md, Where the identity key is kept): the TPM holds neither
/// ML-DSA-65 nor Ed25519, so it does not sign. Instead a non-exportable
/// RSA-2048 key of the service's own account in the Microsoft Platform
/// Crypto Provider (a user key, `NCRYPT_MACHINE_KEY_FLAG` not set, export
/// policy none) wraps a fresh AES-256 key with RSA-OAEP, and that AES key
/// seals the identity key's secret with AES-GCM. `service-identity.json`
/// then holds only the wrapped key and the sealed secret: copied to
/// another machine it opens nothing, and on this machine only the
/// account's logon opens the TPM key. The signatures stay in the service's
/// process. Without a TPM 2.0 the store refuses to seal and the secret
/// stays in the file, which only the account and SYSTEM read.
library;

import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:ffi/ffi.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'package:tom_secrets_client/admin.dart'
    show tomSecretsServiceIdentityKeychainAccount;

/// A key that wraps and unwraps small secrets on this machine only: the
/// TPM's RSA key ([TomSecretsPlatformTpmKeys]), or a stand-in in tests.
abstract interface class TomSecretsTpmKeys {
  /// Wraps [secret] (32 bytes) with the key [name], made when missing.
  /// Answers the wrapped bytes and the OAEP hash used (`SHA256`, `SHA1`).
  /// Throws [TomSecretsIdentityKeyUnavailable] without a TPM.
  Future<({Uint8List wrapped, String hash})> wrap(
    String name,
    Uint8List secret,
  );

  /// Unwraps [wrapped] with the key [name] and the OAEP [hash]. Throws
  /// [TomSecretsIdentityKeyUnavailable] when the key is not there (another
  /// machine, another account, a cleared TPM) or refuses.
  Future<Uint8List> unwrap(String name, Uint8List wrapped, String hash);
}

/// The identity key's secret sealed under a TPM key of the service's
/// account (`status.identity.kept`: `tpm`).
final class TomSecretsTpmIdentityStore
    implements TomSecretsIdentitySecretStore {
  /// The store over [keys] (default: the Platform Crypto Provider).
  TomSecretsTpmIdentityStore({TomSecretsTpmKeys? keys})
    : _keys = keys ?? const TomSecretsPlatformTpmKeys();

  final TomSecretsTpmKeys _keys;
  static final AesGcm _aes = AesGcm.with256bits();

  @override
  String get name => 'tpm';

  @override
  Future<Map<String, Object?>> seal(Uint8List secret, File file) async {
    final keyName = tomSecretsServiceIdentityKeychainAccount(file);
    final random = Random.secure();
    final key = Uint8List.fromList(
      List.generate(32, (_) => random.nextInt(256)),
    );
    try {
      final wrapped = await _keys.wrap(keyName, key);
      final box = await _aes.encrypt(secret, secretKey: SecretKey(key));
      return {
        'key': keyName,
        'hash': wrapped.hash,
        'wrapped': base64.encode(wrapped.wrapped),
        'nonce': base64.encode(box.nonce),
        'sealed': base64.encode(box.cipherText),
        'mac': base64.encode(box.mac.bytes),
      };
    } finally {
      key.fillRange(0, key.length, 0);
    }
  }

  @override
  Future<Uint8List> open(Map<String, Object?> sealed, File file) async {
    final Uint8List key;
    final SecretBox box;
    final String keyName;
    try {
      keyName = sealed['key']! as String;
      key = await _keys.unwrap(
        keyName,
        base64.decode(sealed['wrapped']! as String),
        sealed['hash']! as String,
      );
      box = SecretBox(
        base64.decode(sealed['sealed']! as String),
        nonce: base64.decode(sealed['nonce']! as String),
        mac: Mac(base64.decode(sealed['mac']! as String)),
      );
    } on TomSecretsIdentityKeyUnavailable {
      rethrow;
    } on Object {
      throw const TomSecretsIdentityKeyUnavailable(
        'the identity key sealed to the TPM is not readable',
      );
    }
    try {
      return Uint8List.fromList(
        await _aes.decrypt(box, secretKey: SecretKey(key)),
      );
    } on SecretBoxAuthenticationError {
      throw const TomSecretsIdentityKeyUnavailable(
        'the identity key sealed to the TPM does not open: it was sealed '
        'on another machine or under another TPM key',
      );
    } finally {
      key.fillRange(0, key.length, 0);
    }
  }

  /// One TPM key seals every identity key of the data directory, the
  /// replaced ones included: nothing to remove.
  @override
  Future<void> forget(Map<String, Object?> sealed, File file) async {}
}

// --------------------------------------------------------- the TPM (CNG)

const String _provider = 'Microsoft Platform Crypto Provider';
const int _nteBadKeyset = 0x80090016; // NTE_BAD_KEYSET: no such key
const int _nteNotSupported = 0x80090029;
const int _nteDeviceNotFound = 0x80090035;
const int _nteDeviceNotReady = 0x80090030;
const int _ncryptPadOaepFlag = 0x4;
const int _ncryptSilentFlag = 0x40;

/// BCRYPT_OAEP_PADDING_INFO.
final class _OaepPadding extends Struct {
  external Pointer<Utf16> pszAlgId;

  external Pointer<Uint8> pbLabel;

  @Uint32()
  external int cbLabel;
}

/// The Microsoft Platform Crypto Provider's keys of this process's account
/// (NCrypt, ncrypt.dll): RSA-2048, non-exportable, made on first use.
final class TomSecretsPlatformTpmKeys implements TomSecretsTpmKeys {
  /// The provider.
  const TomSecretsPlatformTpmKeys();

  static DynamicLibrary get _ncrypt => DynamicLibrary.open('ncrypt.dll');

  static String _hex(int code) =>
      '0x${(code & 0xFFFFFFFF).toRadixString(16).padLeft(8, '0')}';

  static int _openProvider(Pointer<IntPtr> provider) {
    final name = _provider.toNativeUtf16();
    try {
      return _ncrypt.lookupFunction<
        Int32 Function(Pointer<IntPtr>, Pointer<Utf16>, Uint32),
        int Function(Pointer<IntPtr>, Pointer<Utf16>, int)
      >('NCryptOpenStorageProvider')(provider, name, 0);
    } finally {
      calloc.free(name);
    }
  }

  static void _free(int handle) {
    if (handle == 0) return;
    _ncrypt.lookupFunction<Int32 Function(IntPtr), int Function(int)>(
      'NCryptFreeObject',
    )(handle);
  }

  static int _setDword(int key, String property, int value) {
    final name = property.toNativeUtf16();
    final data = calloc<Uint32>()..value = value;
    try {
      return _ncrypt.lookupFunction<
        Int32 Function(IntPtr, Pointer<Utf16>, Pointer<Uint8>, Uint32, Uint32),
        int Function(int, Pointer<Utf16>, Pointer<Uint8>, int, int)
      >('NCryptSetProperty')(key, name, data.cast(), 4, 0);
    } finally {
      calloc
        ..free(name)
        ..free(data);
    }
  }

  /// The key [name] of this account, opened; made when [create] and it is
  /// not there. Answers its handle; throws
  /// [TomSecretsIdentityKeyUnavailable].
  static int _key(String name, {required bool create}) {
    if (!Platform.isWindows) {
      throw const TomSecretsIdentityKeyUnavailable('no TPM: not Windows');
    }
    final provider = calloc<IntPtr>();
    final key = calloc<IntPtr>();
    final keyName = name.toNativeUtf16();
    try {
      final opened = _openProvider(provider);
      if (opened != 0) {
        final code = opened & 0xFFFFFFFF;
        throw TomSecretsIdentityKeyUnavailable(
          code == _nteDeviceNotFound || code == _nteDeviceNotReady
              ? 'no TPM 2.0 is ready on this machine'
              : 'the Platform Crypto Provider did not open (${_hex(code)})',
        );
      }
      var status = _ncrypt
          .lookupFunction<
            Int32 Function(
              IntPtr,
              Pointer<IntPtr>,
              Pointer<Utf16>,
              Uint32,
              Uint32,
            ),
            int Function(int, Pointer<IntPtr>, Pointer<Utf16>, int, int)
          >(
            'NCryptOpenKey',
          )(provider.value, key, keyName, 0, _ncryptSilentFlag);
      if (status != 0 && (status & 0xFFFFFFFF) == _nteBadKeyset && create) {
        final algorithm = 'RSA'.toNativeUtf16();
        try {
          // A user key (no NCRYPT_MACHINE_KEY_FLAG): the account's own.
          status = _ncrypt
              .lookupFunction<
                Int32 Function(
                  IntPtr,
                  Pointer<IntPtr>,
                  Pointer<Utf16>,
                  Pointer<Utf16>,
                  Uint32,
                  Uint32,
                ),
                int Function(
                  int,
                  Pointer<IntPtr>,
                  Pointer<Utf16>,
                  Pointer<Utf16>,
                  int,
                  int,
                )
              >(
                'NCryptCreatePersistedKey',
              )(provider.value, key, algorithm, keyName, 0, 0);
        } finally {
          calloc.free(algorithm);
        }
        if (status == 0) status = _setDword(key.value, 'Length', 2048);
        // Export policy none: the key never leaves the TPM.
        if (status == 0) status = _setDword(key.value, 'Export Policy', 0);
        if (status == 0) {
          status = _ncrypt
              .lookupFunction<
                Int32 Function(IntPtr, Uint32),
                int Function(int, int)
              >('NCryptFinalizeKey')(key.value, _ncryptSilentFlag);
        }
        if (status != 0) _free(key.value);
      }
      if (status != 0) {
        throw TomSecretsIdentityKeyUnavailable(
          (status & 0xFFFFFFFF) == _nteBadKeyset
              ? 'the TPM key that sealed the identity key is not on this '
                    'machine for this account'
              : 'the TPM key did not open (${_hex(status)})',
        );
      }
      return key.value;
    } finally {
      _free(provider.value);
      calloc
        ..free(provider)
        ..free(key)
        ..free(keyName);
    }
  }

  /// [input] through NCryptEncrypt or NCryptDecrypt with OAEP [hash];
  /// answers the bytes, or the status code.
  static (Uint8List?, int) _crypt(
    int key,
    Uint8List input,
    String hash, {
    required bool encrypt,
  }) {
    final function = _ncrypt
        .lookupFunction<
          Int32 Function(
            IntPtr,
            Pointer<Uint8>,
            Uint32,
            Pointer<Void>,
            Pointer<Uint8>,
            Uint32,
            Pointer<Uint32>,
            Uint32,
          ),
          int Function(
            int,
            Pointer<Uint8>,
            int,
            Pointer<Void>,
            Pointer<Uint8>,
            int,
            Pointer<Uint32>,
            int,
          )
        >(encrypt ? 'NCryptEncrypt' : 'NCryptDecrypt');
    final padding = calloc<_OaepPadding>();
    final algorithm = hash.toNativeUtf16();
    final data = calloc<Uint8>(input.length);
    final out = calloc<Uint8>(512);
    final length = calloc<Uint32>();
    try {
      padding.ref
        ..pszAlgId = algorithm
        ..pbLabel = nullptr
        ..cbLabel = 0;
      data.asTypedList(input.length).setAll(0, input);
      final flags = _ncryptPadOaepFlag | (encrypt ? 0 : _ncryptSilentFlag);
      final status = function(
        key,
        data,
        input.length,
        padding.cast(),
        out,
        512,
        length,
        flags,
      );
      if (status != 0) return (null, status);
      final result = Uint8List.fromList(out.asTypedList(length.value));
      out.asTypedList(512).fillRange(0, 512, 0);
      return (result, 0);
    } finally {
      data.asTypedList(input.length).fillRange(0, input.length, 0);
      calloc
        ..free(padding)
        ..free(algorithm)
        ..free(data)
        ..free(out)
        ..free(length);
    }
  }

  @override
  Future<({Uint8List wrapped, String hash})> wrap(
    String name,
    Uint8List secret,
  ) async {
    final key = _key(name, create: true);
    try {
      // OAEP with SHA-256 where the TPM offers it, else SHA-1 (every TPM
      // 2.0 has it).
      for (final hash in const ['SHA256', 'SHA1']) {
        final (wrapped, status) = _crypt(key, secret, hash, encrypt: true);
        if (wrapped != null) return (wrapped: wrapped, hash: hash);
        if ((status & 0xFFFFFFFF) != _nteNotSupported) {
          throw TomSecretsIdentityKeyUnavailable(
            'the TPM did not seal the identity key (${_hex(status)})',
          );
        }
      }
      throw const TomSecretsIdentityKeyUnavailable(
        'the TPM offers no OAEP padding for its RSA key',
      );
    } finally {
      _free(key);
    }
  }

  @override
  Future<Uint8List> unwrap(String name, Uint8List wrapped, String hash) async {
    final key = _key(name, create: false);
    try {
      final (secret, status) = _crypt(key, wrapped, hash, encrypt: false);
      if (secret == null) {
        throw TomSecretsIdentityKeyUnavailable(
          'the TPM did not open the identity key (${_hex(status)})',
        );
      }
      return secret;
    } finally {
      _free(key);
    }
  }

  /// Removes the key [name] of this account (tests).
  static void delete(String name) {
    final int key;
    try {
      key = _key(name, create: false);
    } on TomSecretsIdentityKeyUnavailable {
      return;
    }
    _ncrypt
        .lookupFunction<Int32 Function(IntPtr, Uint32), int Function(int, int)>(
          'NCryptDeleteKey',
        )(key, 0);
  }
}
