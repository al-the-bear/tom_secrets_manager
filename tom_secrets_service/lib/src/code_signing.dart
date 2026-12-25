// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Signer grants (protocol.md 6.31, 7.3): a grant's pin
/// `signer:<kind>:<value>` covers every build of its program that the
/// signer signed. The service checks the signature itself:
///
/// - `macos-dr`: a designated requirement (`anchor apple generic and
///   certificate leaf[subject.OU] = "76GL2352WM"`), checked with
///   `SecStaticCodeCheckValidity` (Security.framework, through FFI);
///   the program's own designated requirement is what a prompt offers;
/// - `authenticode`: the publisher's certificate subject and the chain's
///   root thumbprint (`CN=…, O=…;root=<sha1>`), checked on Windows with
///   `WinVerifyTrust` (`WINTRUST_ACTION_GENERIC_VERIFY_V2`, through FFI)
///   and the signer read from its provider data;
/// - `sigstore` (images) is refused here until its check exists: a pin of a
///   kind this service cannot check never holds.
library;

import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';

/// The kinds of signer a pin names.
const tomSecretsSignerKinds = {'macos-dr', 'authenticode', 'sigstore'};

/// A program's signer as a prompt offers it: the pin's [kind] and [value]
/// and a short [label] (the team, the certificate's name).
final class TomSecretsSigner {
  /// The signer [kind] [value], shown as [label].
  const TomSecretsSigner(this.kind, this.value, this.label);

  /// `macos-dr`, `authenticode` or `sigstore`.
  final String kind;

  /// What the pin compares: a designated requirement, a publisher, an
  /// identity and issuer.
  final String value;

  /// For people: the team id, the publisher's name.
  final String label;

  /// The pin's value, `signer:<kind>:<value>`.
  String get pin => 'signer:$kind:$value';

  /// As JSON (an `approval_needed` event's `signer`).
  Map<String, Object?> toJson() => {
    'kind': kind,
    'value': value,
    'label': label,
  };
}

/// The signer pin [pin] (`signer:<kind>:<value>`) as `(kind, value)`, or
/// null when it is none.
(String, String)? tomSecretsParseSignerPin(Object? pin) {
  if (pin is! String || !pin.startsWith('signer:')) return null;
  final rest = pin.substring('signer:'.length);
  final colon = rest.indexOf(':');
  if (colon <= 0 || colon == rest.length - 1) return null;
  final kind = rest.substring(0, colon);
  if (!tomSecretsSignerKinds.contains(kind)) return null;
  return (kind, rest.substring(colon + 1));
}

/// The label of a designated requirement [requirement]: its team
/// (`subject.OU`), else its certificate's common name, else its
/// identifier.
String tomSecretsRequirementLabel(String requirement) {
  for (final pattern in [
    RegExp(r'subject\.OU\]\s*=\s*"?([^"\s)]+)"?'),
    RegExp(r'subject\.CN\]\s*=\s*"([^"]+)"'),
    RegExp(r'identifier\s+"([^"]+)"'),
  ]) {
    final m = pattern.firstMatch(requirement);
    if (m != null) return m.group(1)!;
  }
  return requirement;
}

/// How the service reads and checks code signatures.
abstract interface class TomSecretsCodeSigning {
  /// This platform's: macOS's Security.framework; elsewhere none.
  factory TomSecretsCodeSigning.platform() => Platform.isMacOS
      ? TomSecretsMacCodeSigning()
      : Platform.isWindows
      ? TomSecretsWindowsCodeSigning()
      : const TomSecretsNoCodeSigning();

  /// The signer of [file] a pin may name, or null: unsigned, signed ad hoc
  /// (its requirement names the file's own hash), or not readable.
  TomSecretsSigner? signerOf(String file);

  /// Whether [file]'s signature is valid and satisfies the signer pin
  /// [kind] [value]. False for a kind this platform cannot check.
  bool satisfies(String file, String kind, String value);
}

/// No code signatures read or checked (Linux): no signer is offered and no
/// signer pin holds.
final class TomSecretsNoCodeSigning implements TomSecretsCodeSigning {
  /// The instance.
  const TomSecretsNoCodeSigning();

  @override
  TomSecretsSigner? signerOf(String file) => null;

  @override
  bool satisfies(String file, String kind, String value) => false;
}

typedef _CFStringCreateN =
    Pointer<Void> Function(Pointer<Void>, Pointer<Utf8>, Uint32);
typedef _CFStringCreateD =
    Pointer<Void> Function(Pointer<Void>, Pointer<Utf8>, int);
typedef _CFUrlCreateN =
    Pointer<Void> Function(Pointer<Void>, Pointer<Uint8>, Long, Uint8);
typedef _CFUrlCreateD =
    Pointer<Void> Function(Pointer<Void>, Pointer<Uint8>, int, int);
typedef _CFStringGetCStringN =
    Uint8 Function(Pointer<Void>, Pointer<Utf8>, Long, Uint32);
typedef _CFStringGetCStringD =
    int Function(Pointer<Void>, Pointer<Utf8>, int, int);
typedef _SecCreate2N =
    Int32 Function(Pointer<Void>, Uint32, Pointer<Pointer<Void>>);
typedef _SecCreate2D = int Function(Pointer<Void>, int, Pointer<Pointer<Void>>);
typedef _SecCheckN = Int32 Function(Pointer<Void>, Uint32, Pointer<Void>);
typedef _SecCheckD = int Function(Pointer<Void>, int, Pointer<Void>);

const _utf8 = 0x08000100; // kCFStringEncodingUTF8
// kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate
const _checkFlags = 1 | 8 | 16;

/// macOS: Security.framework through FFI.
final class TomSecretsMacCodeSigning implements TomSecretsCodeSigning {
  /// Opens the frameworks.
  TomSecretsMacCodeSigning()
    : _cf = DynamicLibrary.open(
        '/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation',
      ),
      _sec = DynamicLibrary.open(
        '/System/Library/Frameworks/Security.framework/Security',
      );

  final DynamicLibrary _cf;
  final DynamicLibrary _sec;

  late final _stringCreate = _cf
      .lookupFunction<_CFStringCreateN, _CFStringCreateD>(
        'CFStringCreateWithCString',
      );
  late final _urlCreate = _cf.lookupFunction<_CFUrlCreateN, _CFUrlCreateD>(
    'CFURLCreateFromFileSystemRepresentation',
  );
  late final _getCString = _cf
      .lookupFunction<_CFStringGetCStringN, _CFStringGetCStringD>(
        'CFStringGetCString',
      );
  late final _release = _cf
      .lookupFunction<
        Void Function(Pointer<Void>),
        void Function(Pointer<Void>)
      >('CFRelease');
  late final _codeCreate = _sec.lookupFunction<_SecCreate2N, _SecCreate2D>(
    'SecStaticCodeCreateWithPath',
  );
  late final _requirementCreate = _sec
      .lookupFunction<_SecCreate2N, _SecCreate2D>(
        'SecRequirementCreateWithString',
      );
  late final _check = _sec.lookupFunction<_SecCheckN, _SecCheckD>(
    'SecStaticCodeCheckValidity',
  );
  late final _designated = _sec.lookupFunction<_SecCreate2N, _SecCreate2D>(
    'SecCodeCopyDesignatedRequirement',
  );
  late final _requirementString = _sec
      .lookupFunction<_SecCreate2N, _SecCreate2D>('SecRequirementCopyString');

  /// [file]'s static code object, or null; the caller releases it.
  Pointer<Void>? _code(String file, Arena arena) {
    final bytes = file.toNativeUtf8(allocator: arena);
    final url = _urlCreate(nullptr, bytes.cast(), bytes.length, 0);
    if (url == nullptr) return null;
    final out = arena<Pointer<Void>>();
    final status = _codeCreate(url, 0, out);
    _release(url);
    return status == 0 ? out.value : null;
  }

  @override
  TomSecretsSigner? signerOf(String file) => using((arena) {
    final code = _code(file, arena);
    if (code == null) return null;
    try {
      // Only a valid signature offers its signer.
      if (_check(code, _checkFlags, nullptr) != 0) return null;
      final req = arena<Pointer<Void>>();
      if (_designated(code, 0, req) != 0) return null;
      final text = arena<Pointer<Void>>();
      final status = _requirementString(req.value, 0, text);
      _release(req.value);
      if (status != 0) return null;
      final buffer = arena<Uint8>(8192).cast<Utf8>();
      final ok = _getCString(text.value, buffer, 8192, _utf8);
      _release(text.value);
      if (ok == 0) return null;
      final requirement = buffer.toDartString();
      // Signed ad hoc: the requirement is the file's own hash.
      if (requirement.startsWith('cdhash')) return null;
      return TomSecretsSigner(
        'macos-dr',
        requirement,
        tomSecretsRequirementLabel(requirement),
      );
    } finally {
      _release(code);
    }
  });

  @override
  bool satisfies(String file, String kind, String value) {
    if (kind != 'macos-dr') return false;
    return using((arena) {
      final code = _code(file, arena);
      if (code == null) return false;
      final text = _stringCreate(
        nullptr,
        value.toNativeUtf8(allocator: arena),
        _utf8,
      );
      final req = arena<Pointer<Void>>();
      final made = _requirementCreate(text, 0, req);
      _release(text);
      if (made != 0) {
        _release(code);
        return false;
      }
      final status = _check(code, _checkFlags, req.value);
      _release(req.value);
      _release(code);
      return status == 0;
    });
  }
}

// ── Windows: Authenticode ────────────────────────────────────────────────

/// **[D]** An `authenticode` pin's value: the publisher's certificate
/// [subject] (as `CertGetNameStringW` writes an X.500 name) and the SHA-1
/// thumbprint of the chain's root [rootSha1] (hex, lower case).
String tomSecretsAuthenticodeValue(String subject, String rootSha1) =>
    '$subject;root=${rootSha1.toLowerCase()}';

/// **[D]** The `authenticode` value [value] as `(subject, root)`, or null:
/// a subject, then `;root=` and 40 hex digits.
(String, String)? tomSecretsParseAuthenticode(String value) {
  final at = value.lastIndexOf(';root=');
  if (at <= 0) return null;
  final root = value.substring(at + 6).toLowerCase();
  if (!RegExp(r'^[0-9a-f]{40}$').hasMatch(root)) return null;
  return (value.substring(0, at), root);
}

/// The label of an `authenticode` value: the subject's common name, else
/// the subject.
String tomSecretsAuthenticodeLabel(String subject) {
  final m = RegExp(r'(?:^|,\s*)CN=("([^"]*)"|[^,]*)').firstMatch(subject);
  return m == null ? subject : (m.group(2) ?? m.group(1)!).trim();
}

/// `GUID`.
final class _WinGuid extends Struct {
  @Uint32()
  external int data1;
  @Uint16()
  external int data2;
  @Uint16()
  external int data3;
  @Array(8)
  external Array<Uint8> data4;
}

/// `WINTRUST_FILE_INFO`.
final class _WinTrustFileInfo extends Struct {
  @Uint32()
  external int cbStruct;
  external Pointer<Utf16> pcwszFilePath;
  external Pointer<Void> hFile;
  external Pointer<_WinGuid> pgKnownSubject;
}

/// `WINTRUST_DATA` (the file choice).
final class _WinTrustData extends Struct {
  @Uint32()
  external int cbStruct;
  external Pointer<Void> pPolicyCallbackData;
  external Pointer<Void> pSIPClientData;
  @Uint32()
  external int dwUIChoice;
  @Uint32()
  external int fdwRevocationChecks;
  @Uint32()
  external int dwUnionChoice;
  external Pointer<_WinTrustFileInfo> pFile;
  @Uint32()
  external int dwStateAction;
  external Pointer<Void> hWVTStateData;
  external Pointer<Utf16> pwszURLReference;
  @Uint32()
  external int dwProvFlags;
  @Uint32()
  external int dwUIContext;
  external Pointer<Void> pSignatureSettings;
}

/// The head of `CRYPT_PROVIDER_SGNR`: the signer's certificate chain.
final class _WinProviderSigner extends Struct {
  @Uint32()
  external int cbStruct;
  @Uint32()
  external int verifyAsOfLow;
  @Uint32()
  external int verifyAsOfHigh;
  @Uint32()
  external int csCertChain;
  external Pointer<Uint8> pasCertChain;
}

/// The head of `CRYPT_PROVIDER_CERT` (its elements are `cbStruct` apart).
final class _WinProviderCert extends Struct {
  @Uint32()
  external int cbStruct;
  external Pointer<Void> pCert;
}

typedef _WinVerifyTrustN =
    Int32 Function(IntPtr, Pointer<_WinGuid>, Pointer<_WinTrustData>);
typedef _WinVerifyTrustD =
    int Function(int, Pointer<_WinGuid>, Pointer<_WinTrustData>);
typedef _ProvDataN = Pointer<Void> Function(Pointer<Void>);
typedef _ProvSignerN =
    Pointer<_WinProviderSigner> Function(Pointer<Void>, Uint32, Int32, Uint32);
typedef _ProvSignerD =
    Pointer<_WinProviderSigner> Function(Pointer<Void>, int, int, int);
typedef _NameN =
    Uint32 Function(
      Pointer<Void>,
      Uint32,
      Uint32,
      Pointer<Uint32>,
      Pointer<Utf16>,
      Uint32,
    );
typedef _NameD =
    int Function(Pointer<Void>, int, int, Pointer<Uint32>, Pointer<Utf16>, int);
typedef _PropN =
    Int32 Function(Pointer<Void>, Uint32, Pointer<Uint8>, Pointer<Uint32>);
typedef _PropD =
    int Function(Pointer<Void>, int, Pointer<Uint8>, Pointer<Uint32>);

const _wtdUiNone = 2;
const _wtdRevokeWholeChain = 1;
const _wtdChoiceFile = 1;
const _wtdStateVerify = 1;
const _wtdStateClose = 2;
// WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT: revocation as Windows checks a
// signature by default (the root itself is not looked up).
const _wtdRevocationExcludeRoot = 0x80;
const _certNameRdnType = 2;
const _certX500NameStr = 3;
const _certSha1HashPropId = 3;

/// **[D]** The sizes of the Windows structures as this platform lays them
/// out (`WINTRUST_FILE_INFO`, `WINTRUST_DATA`), which a test compares with
/// the x64 ABI's.
Map<String, int> tomSecretsWindowsStructSizes() => {
  'WINTRUST_FILE_INFO': sizeOf<_WinTrustFileInfo>(),
  'WINTRUST_DATA': sizeOf<_WinTrustData>(),
  'GUID': sizeOf<_WinGuid>(),
};

/// Windows: `WinVerifyTrust` (wintrust.dll) and the signer's certificates
/// (crypt32.dll) through FFI.
final class TomSecretsWindowsCodeSigning implements TomSecretsCodeSigning {
  /// Opens the libraries.
  TomSecretsWindowsCodeSigning()
    : _wintrust = DynamicLibrary.open('wintrust.dll'),
      _crypt32 = DynamicLibrary.open('crypt32.dll');

  final DynamicLibrary _wintrust;
  final DynamicLibrary _crypt32;

  late final _verify = _wintrust
      .lookupFunction<_WinVerifyTrustN, _WinVerifyTrustD>('WinVerifyTrust');
  late final _provData = _wintrust.lookupFunction<_ProvDataN, _ProvDataN>(
    'WTHelperProvDataFromStateData',
  );
  late final _provSigner = _wintrust.lookupFunction<_ProvSignerN, _ProvSignerD>(
    'WTHelperGetProvSignerFromChain',
  );
  late final _name = _crypt32.lookupFunction<_NameN, _NameD>(
    'CertGetNameStringW',
  );
  late final _property = _crypt32.lookupFunction<_PropN, _PropD>(
    'CertGetCertificateContextProperty',
  );

  /// The verified signer's `authenticode` value of [file], or null: not
  /// signed, the signature or its chain not trusted, or not readable.
  String? _verifiedSigner(String file) => using((arena) {
    // WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
    final action = arena<_WinGuid>()
      ..ref.data1 = 0x00AAC56B
      ..ref.data2 = 0xCD44
      ..ref.data3 = 0x11D0;
    const tail = [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE];
    for (var i = 0; i < 8; i++) {
      action.ref.data4[i] = tail[i];
    }
    final info = arena<_WinTrustFileInfo>()
      ..ref.cbStruct = sizeOf<_WinTrustFileInfo>()
      ..ref.pcwszFilePath = file.toNativeUtf16(allocator: arena)
      ..ref.hFile = nullptr
      ..ref.pgKnownSubject = nullptr;
    final data = arena<_WinTrustData>()
      ..ref.cbStruct = sizeOf<_WinTrustData>()
      ..ref.pPolicyCallbackData = nullptr
      ..ref.pSIPClientData = nullptr
      ..ref.dwUIChoice = _wtdUiNone
      ..ref.fdwRevocationChecks = _wtdRevokeWholeChain
      ..ref.dwUnionChoice = _wtdChoiceFile
      ..ref.pFile = info
      ..ref.dwStateAction = _wtdStateVerify
      ..ref.hWVTStateData = nullptr
      ..ref.pwszURLReference = nullptr
      ..ref.dwProvFlags = _wtdRevocationExcludeRoot
      ..ref.dwUIContext = 0
      ..ref.pSignatureSettings = nullptr;
    // INVALID_HANDLE_VALUE: no window, no UI.
    final status = _verify(-1, action, data);
    try {
      if (status != 0) return null;
      final provider = _provData(data.ref.hWVTStateData);
      if (provider == nullptr) return null;
      final signer = _provSigner(provider, 0, 0, 0);
      if (signer == nullptr || signer.ref.csCertChain == 0) return null;
      final chain = signer.ref.pasCertChain;
      final stride = chain.cast<_WinProviderCert>().ref.cbStruct;
      Pointer<Void> cert(int i) =>
          (chain + i * stride).cast<_WinProviderCert>().ref.pCert;
      final subject = _subject(cert(0), arena);
      final root = _sha1(cert(signer.ref.csCertChain - 1), arena);
      if (subject == null || root == null) return null;
      return tomSecretsAuthenticodeValue(subject, root);
    } finally {
      data.ref.dwStateAction = _wtdStateClose;
      _verify(-1, action, data);
    }
  });

  String? _subject(Pointer<Void> cert, Arena arena) {
    final type = arena<Uint32>()..value = _certX500NameStr;
    final size = _name(cert, _certNameRdnType, 0, type, nullptr, 0);
    if (size <= 1) return null;
    final buffer = arena<Uint16>(size).cast<Utf16>();
    _name(cert, _certNameRdnType, 0, type, buffer, size);
    return buffer.toDartString();
  }

  String? _sha1(Pointer<Void> cert, Arena arena) {
    final size = arena<Uint32>()..value = 20;
    final buffer = arena<Uint8>(20);
    if (_property(cert, _certSha1HashPropId, buffer, size) == 0) return null;
    return [
      for (var i = 0; i < size.value; i++)
        buffer[i].toRadixString(16).padLeft(2, '0'),
    ].join();
  }

  @override
  TomSecretsSigner? signerOf(String file) {
    final value = _verifiedSigner(file);
    if (value == null) return null;
    final (subject, _) = tomSecretsParseAuthenticode(value)!;
    return TomSecretsSigner(
      'authenticode',
      value,
      tomSecretsAuthenticodeLabel(subject),
    );
  }

  @override
  bool satisfies(String file, String kind, String value) {
    if (kind != 'authenticode') return false;
    final wanted = tomSecretsParseAuthenticode(value);
    if (wanted == null) return false;
    final found = _verifiedSigner(file);
    if (found == null) return false;
    final (subject, root) = tomSecretsParseAuthenticode(found)!;
    return subject == wanted.$1 && root == wanted.$2;
  }
}
