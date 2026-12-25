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
/// - `authenticode` (Windows) and `sigstore` (images) are refused here
///   until their checks exist: a pin of a kind this service cannot check
///   never holds.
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
      : const TomSecretsNoCodeSigning();

  /// The signer of [file] a pin may name, or null: unsigned, signed ad hoc
  /// (its requirement names the file's own hash), or not readable.
  TomSecretsSigner? signerOf(String file);

  /// Whether [file]'s signature is valid and satisfies the signer pin
  /// [kind] [value]. False for a kind this platform cannot check.
  bool satisfies(String file, String kind, String value);
}

/// No code signatures read or checked (Linux, Windows until Authenticode
/// is checked): no signer is offered and no signer pin holds.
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
typedef _SecCreate2D =
    int Function(Pointer<Void>, int, Pointer<Pointer<Void>>);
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
