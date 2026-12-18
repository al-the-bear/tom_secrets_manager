// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Where the service keeps the secret half of its identity key
/// (protocol.md 6.1), per platform, without an administrator:
///
/// - **macOS:** a generic-password item of the login keychain, made by the
///   service process itself (`SecItemAdd`), so its access list trusts the
///   service's code signature alone: another program asking for it gets the
///   system's prompt. An ad-hoc signed build changes its signature with
///   every build, so an update asks once.
/// - **Windows:** DPAPI (`CryptProtectData`, the user's scope): the file
///   holds the protected blob, which only this user's logon opens. It is per
///   user, not per process.
/// - **Linux:** none: the file itself (0600 in a 0700 folder). A system
///   install (`tsm install --system`) keeps it in a directory only the
///   installed service reaches (system_mode.dart).
///
/// A store that cannot take the key now (a locked keychain in an SSH
/// session, a logon without the user's credentials) leaves it in the file;
/// the service moves it at a later start.
library;

import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';
import 'package:tom_core_storage/io.dart'
    show TomMacKeychain, tomMacErrSecItemNotFound;
import 'package:tom_secrets_client/admin.dart'
    show
        tomSecretsKeychainFileFor,
        tomSecretsServiceIdentityKeychainAccount,
        tomSecretsKeychainService;
import 'package:tom_secrets_core/tom_secrets_core.dart';

/// The identity key's store of this platform, or null where the file is
/// the store (Linux).
TomSecretsIdentitySecretStore? tomSecretsPlatformIdentityStore({
  String? dataDirectory,
}) {
  if (Platform.isMacOS) {
    // A scratch installation's keychain file (TSM_KEYCHAIN), never for the
    // user's default data directory.
    return TomSecretsKeychainIdentityStore(
      keychainPath: dataDirectory == null
          ? null
          : tomSecretsKeychainFileFor(dataDirectory),
    );
  }
  if (Platform.isWindows) return const TomSecretsDpapiIdentityStore();
  return null;
}

// ---------------------------------------------------------------- macOS

const int _errSecInteractionNotAllowed = -25308;
const int _errSecUserCanceled = -128;
const int _errSecAuthFailed = -25293;

/// The macOS keychain: a generic-password item the service makes itself,
/// so its access list trusts the service's code signature alone.
final class TomSecretsKeychainIdentityStore
    implements TomSecretsIdentitySecretStore {
  /// The store; [keychainPath] is a keychain file other than the login
  /// keychain (tests use a scratch keychain).
  TomSecretsKeychainIdentityStore({this.keychainPath});

  /// A keychain file to keep the item in, or null: the default keychain.
  final String? keychainPath;

  @override
  String get name => 'keychain';

  @override
  Future<Map<String, Object?>> seal(Uint8List secret, File file) async {
    final account = tomSecretsServiceIdentityKeychainAccount(file);
    final mac = TomMacKeychain.instance;
    // One item per key file: a rotated key replaces it.
    mac.delete(tomSecretsKeychainService, account, keychainPath);
    final status = mac.add(
      tomSecretsKeychainService,
      account,
      secret,
      'Tom Secrets Manager service identity',
      keychainPath,
    );
    if (status != 0) {
      throw TomSecretsIdentityKeyUnavailable(
        'the keychain did not take the identity key (OSStatus $status)',
      );
    }
    return {'service': tomSecretsKeychainService, 'account': account};
  }

  @override
  Future<Uint8List> open(Map<String, Object?> sealed, File file) async {
    final account = sealed['account'];
    if (account is! String) {
      throw const TomSecretsIdentityKeyUnavailable(
        'the identity key file names no keychain item',
      );
    }
    final (status, bytes) = TomMacKeychain.instance.read(
      tomSecretsKeychainService,
      account,
      keychainPath,
    );
    if (status == 0 && bytes != null) return bytes;
    throw TomSecretsIdentityKeyUnavailable(switch (status) {
      tomMacErrSecItemNotFound =>
        'the keychain item of the identity key is gone ($account)',
      _errSecInteractionNotAllowed =>
        'the keychain is locked, or asks for an approval this session '
            'cannot show (an SSH login): start the service once from the '
            'desktop session, or unlock the keychain',
      _errSecUserCanceled || _errSecAuthFailed =>
        'access to the identity key was refused at the keychain prompt',
      _ => 'the keychain did not give the identity key (OSStatus $status)',
    });
  }

  @override
  Future<void> forget(Map<String, Object?> sealed, File file) async {
    final account = sealed['account'];
    if (account is String) {
      TomMacKeychain.instance.delete(
        tomSecretsKeychainService,
        account,
        keychainPath,
      );
    }
  }
}

// ---------------------------------------------------------------- Windows

const int _cryptProtectUiForbidden = 0x1;

/// The identity's DPAPI entropy: a blob made for anything else does not
/// open as an identity key.
final Uint8List _dpapiEntropy = Uint8List.fromList(
  utf8.encode('tsm-service-identity-v1'),
);

/// DPAPI's data blob.
final class _Blob extends Struct {
  @Uint32()
  external int cbData;

  external Pointer<Uint8> pbData;
}

typedef _ProtectN =
    Int32 Function(
      Pointer<_Blob>,
      Pointer<Utf16>,
      Pointer<_Blob>,
      Pointer<Void>,
      Pointer<Void>,
      Uint32,
      Pointer<_Blob>,
    );
typedef _ProtectD =
    int Function(
      Pointer<_Blob>,
      Pointer<Utf16>,
      Pointer<_Blob>,
      Pointer<Void>,
      Pointer<Void>,
      int,
      Pointer<_Blob>,
    );
typedef _UnprotectN =
    Int32 Function(
      Pointer<_Blob>,
      Pointer<Pointer<Utf16>>,
      Pointer<_Blob>,
      Pointer<Void>,
      Pointer<Void>,
      Uint32,
      Pointer<_Blob>,
    );
typedef _UnprotectD =
    int Function(
      Pointer<_Blob>,
      Pointer<Pointer<Utf16>>,
      Pointer<_Blob>,
      Pointer<Void>,
      Pointer<Void>,
      int,
      Pointer<_Blob>,
    );

/// Windows' DPAPI in the user's scope: the file holds the protected blob.
final class TomSecretsDpapiIdentityStore
    implements TomSecretsIdentitySecretStore {
  /// The store.
  const TomSecretsDpapiIdentityStore();

  @override
  String get name => 'dpapi';

  static DynamicLibrary get _crypt32 => DynamicLibrary.open('crypt32.dll');

  static Pointer<Void> Function(Pointer<Void>) get _localFree =>
      DynamicLibrary.open('kernel32.dll').lookupFunction<
        Pointer<Void> Function(Pointer<Void>),
        Pointer<Void> Function(Pointer<Void>)
      >('LocalFree');

  /// [bytes] through DPAPI: protected with [protect], else opened. Null
  /// when DPAPI refuses.
  static Uint8List? _run(Uint8List bytes, {required bool protect}) {
    final input = calloc<_Blob>();
    final entropy = calloc<_Blob>();
    final output = calloc<_Blob>();
    final data = calloc<Uint8>(bytes.length);
    final salt = calloc<Uint8>(_dpapiEntropy.length);
    try {
      data.asTypedList(bytes.length).setAll(0, bytes);
      salt.asTypedList(_dpapiEntropy.length).setAll(0, _dpapiEntropy);
      input.ref
        ..cbData = bytes.length
        ..pbData = data;
      entropy.ref
        ..cbData = _dpapiEntropy.length
        ..pbData = salt;
      final ok = protect
          ? _crypt32.lookupFunction<_ProtectN, _ProtectD>('CryptProtectData')(
              input,
              nullptr,
              entropy,
              nullptr,
              nullptr,
              _cryptProtectUiForbidden,
              output,
            )
          : _crypt32.lookupFunction<_UnprotectN, _UnprotectD>(
              'CryptUnprotectData',
            )(
              input,
              nullptr,
              entropy,
              nullptr,
              nullptr,
              _cryptProtectUiForbidden,
              output,
            );
      if (ok == 0 || output.ref.pbData == nullptr) return null;
      final result = Uint8List.fromList(
        output.ref.pbData.asTypedList(output.ref.cbData),
      );
      output.ref.pbData
          .asTypedList(output.ref.cbData)
          .fillRange(0, output.ref.cbData, 0);
      _localFree(output.ref.pbData.cast());
      return result;
    } finally {
      data.asTypedList(bytes.length).fillRange(0, bytes.length, 0);
      calloc
        ..free(input)
        ..free(entropy)
        ..free(output)
        ..free(data)
        ..free(salt);
    }
  }

  @override
  Future<Map<String, Object?>> seal(Uint8List secret, File file) async {
    final blob = _run(secret, protect: true);
    if (blob == null) {
      throw const TomSecretsIdentityKeyUnavailable(
        'DPAPI did not protect the identity key (a logon without the '
        'user\'s credentials, such as a key-based SSH session)',
      );
    }
    return {'blob': base64.encode(blob)};
  }

  @override
  Future<Uint8List> open(Map<String, Object?> sealed, File file) async {
    final blob = sealed['blob'];
    final secret = blob is String
        ? _run(base64.decode(blob), protect: false)
        : null;
    if (secret == null) {
      throw const TomSecretsIdentityKeyUnavailable(
        'DPAPI did not open the identity key: another user\'s, or a logon '
        'without the user\'s credentials (a key-based SSH session)',
      );
    }
    return secret;
  }

  @override
  Future<void> forget(Map<String, Object?> sealed, File file) async {}
}
