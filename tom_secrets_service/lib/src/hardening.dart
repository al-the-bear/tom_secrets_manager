// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The service's process hardening at start (part-service, Memory hygiene),
/// best effort, through FFI; what was achieved is `status.hardening`:
///
/// - `noCoreDumps`: no core file (Linux and macOS: `setrlimit(RLIMIT_CORE,
///   0)`, read back with `getrlimit`); on Windows `SetErrorMode` keeps the
///   crash dialog and its dump from being offered;
/// - `notDumpable` (Linux): `prctl(PR_SET_DUMPABLE, 0)`, read back with
///   `PR_GET_DUMPABLE`; other users' and same-user debuggers cannot attach,
///   and `/proc/<pid>/` belongs to root;
/// - `privateFiles` (Linux and macOS): `umask(077)`, read back by setting it
///   again, so every file the service creates (its log, the offline cache,
///   the audit log, the agent's keys) is 0600 and every folder 0700: only
///   the user reads them, also where the data directory's own mode would
///   not stop it (a file moved elsewhere). On Windows the data directory's
///   ACL, inherited by what is inside, does this;
/// - `memoryAccessDenied` (Windows): the process DACL grants SYSTEM all
///   access and the owner only to wait for, query and end the process, so
///   nobody else reads or writes its memory (`PROCESS_VM_READ` /
///   `PROCESS_VM_WRITE`) or gets there another way.
///
/// The macOS hardened runtime is a signing flag of the build, not a call.
library;

import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';

/// Applies the hardening of this OS to the running process and answers what
/// it achieved, by measure. Never throws: a measure that fails is `false`.
Map<String, bool> tomSecretsHardenProcess() {
  if (Platform.isLinux) {
    return {
      'noCoreDumps': _noCoreDumps(),
      'notDumpable': _notDumpable(),
      'privateFiles': _privateFiles(),
    };
  }
  if (Platform.isMacOS) {
    return {'noCoreDumps': _noCoreDumps(), 'privateFiles': _privateFiles()};
  }
  if (Platform.isWindows) {
    return {
      'noCoreDumps': _windowsErrorMode(),
      'memoryAccessDenied': _windowsDacl(),
    };
  }
  return const {};
}

// ── Linux and macOS ──────────────────────────────────────────────────────

/// `RLIMIT_CORE` on Linux and macOS.
const int _rlimitCore = 4;

/// The file-creation mask that leaves group and others no bit.
const int _privateUmask = 0x3F; // 077

bool _privateFiles() {
  try {
    final umask = DynamicLibrary.process()
        .lookupFunction<Uint32 Function(Uint32), int Function(int)>('umask');
    umask(_privateUmask);
    // umask answers the mask it replaces: setting it again reads it back.
    // Why the mask on the answer: mode_t is 16 bits on macOS, and the
    // upper bits of a narrower return value are not defined.
    return umask(_privateUmask) & 0x1FF == _privateUmask;
  } on Object {
    return false;
  }
}

final class _RLimit extends Struct {
  @Uint64()
  external int current;

  @Uint64()
  external int maximum;
}

bool _noCoreDumps() {
  try {
    final libc = DynamicLibrary.process();
    final setrlimit = libc
        .lookupFunction<
          Int32 Function(Int32, Pointer<_RLimit>),
          int Function(int, Pointer<_RLimit>)
        >('setrlimit');
    final getrlimit = libc
        .lookupFunction<
          Int32 Function(Int32, Pointer<_RLimit>),
          int Function(int, Pointer<_RLimit>)
        >('getrlimit');
    final limit = calloc<_RLimit>();
    try {
      limit.ref
        ..current = 0
        ..maximum = 0;
      if (setrlimit(_rlimitCore, limit) != 0) return false;
      limit.ref
        ..current = -1
        ..maximum = -1;
      if (getrlimit(_rlimitCore, limit) != 0) return false;
      return limit.ref.current == 0 && limit.ref.maximum == 0;
    } finally {
      calloc.free(limit);
    }
  } on Object {
    return false;
  }
}

const int _prGetDumpable = 3;
const int _prSetDumpable = 4;

bool _notDumpable() {
  try {
    final prctl = DynamicLibrary.process()
        .lookupFunction<
          Int32 Function(Int32, VarArgs<(UnsignedLong,)>),
          int Function(int, int)
        >('prctl');
    if (prctl(_prSetDumpable, 0) != 0) return false;
    return prctl(_prGetDumpable, 0) == 0;
  } on Object {
    return false;
  }
}

// ── Windows ──────────────────────────────────────────────────────────────

/// SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX.
const int _errorMode = 0x0001 | 0x0002 | 0x8000;

bool _windowsErrorMode() {
  try {
    final kernel32 = DynamicLibrary.open('kernel32.dll');
    final setErrorMode = kernel32
        .lookupFunction<Uint32 Function(Uint32), int Function(int)>(
          'SetErrorMode',
        );
    final getErrorMode = kernel32
        .lookupFunction<Uint32 Function(), int Function()>('GetErrorMode');
    setErrorMode(_errorMode);
    return getErrorMode() & _errorMode == _errorMode;
  } on Object {
    return false;
  }
}

/// SYSTEM: all access; the owner (`OW`, Owner Rights, which also takes the
/// owner's implicit rights away): only PROCESS_TERMINATE (0x1),
/// PROCESS_QUERY_LIMITED_INFORMATION (0x1000), READ_CONTROL (0x20000) and
/// SYNCHRONIZE (0x100000) — so no PROCESS_VM_READ / PROCESS_VM_WRITE, and
/// none of the rights that lead to them (PROCESS_DUP_HANDLE would duplicate
/// the process's own full-access handle, PROCESS_CREATE_THREAD and
/// PROCESS_VM_OPERATION run code in it, WRITE_DAC would grant them back);
/// nobody else. `P`: not inherited.
const String _processSddl = 'D:P(A;;0x1FFFFF;;;SY)(A;;0x121001;;;OW)';

const int _seKernelObject = 6;
const int _daclSecurityInformation = 0x4;
const int _protectedDaclSecurityInformation = 0x80000000;

bool _windowsDacl() => _setDacl(_processSddl, token: false);

/// Windows system install: lets [userSid], the user the service serves,
/// read who the service's process runs as, which its clients check before
/// they send anything (protocol.md 3.3): the process DACL grants the user
/// PROCESS_QUERY_LIMITED_INFORMATION and SYNCHRONIZE (0x101000) and nothing
/// else, and the process token TOKEN_QUERY (0x8) beside the account
/// [serviceSid] and SYSTEM. Neither reaches the process's memory. Answers
/// whether both took.
bool tomSecretsAllowPeerQuery(String userSid, String serviceSid) {
  if (!Platform.isWindows) return false;
  return _setDacl('$_processSddl(A;;0x101000;;;$userSid)', token: false) &&
      _setDacl(
        'D:P(A;;GA;;;SY)(A;;GA;;;$serviceSid)(A;;0x8;;;$userSid)',
        token: true,
      );
}

/// Windows system install: enables SeDebugPrivilege in the service's token
/// (the install grants it to the service's account), so the service can
/// measure the programs of the user it serves, which run as another
/// account (their executable, arguments and working folder). Answers
/// whether it is enabled.
bool tomSecretsEnableDebugPrivilege() {
  if (!Platform.isWindows) return false;
  try {
    final advapi32 = DynamicLibrary.open('advapi32.dll');
    final kernel32 = DynamicLibrary.open('kernel32.dll');
    final currentProcess = kernel32
        .lookupFunction<IntPtr Function(), int Function()>('GetCurrentProcess');
    final closeHandle = kernel32
        .lookupFunction<Int32 Function(IntPtr), int Function(int)>(
          'CloseHandle',
        );
    final getLastError = kernel32
        .lookupFunction<Uint32 Function(), int Function()>('GetLastError');
    final openToken = advapi32
        .lookupFunction<
          Int32 Function(IntPtr, Uint32, Pointer<IntPtr>),
          int Function(int, int, Pointer<IntPtr>)
        >('OpenProcessToken');
    final lookup = advapi32
        .lookupFunction<
          Int32 Function(Pointer<Utf16>, Pointer<Utf16>, Pointer<Uint32>),
          int Function(Pointer<Utf16>, Pointer<Utf16>, Pointer<Uint32>)
        >('LookupPrivilegeValueW');
    final adjust = advapi32
        .lookupFunction<
          Int32 Function(
            IntPtr,
            Int32,
            Pointer<Uint8>,
            Uint32,
            Pointer<Void>,
            Pointer<Uint32>,
          ),
          int Function(
            int,
            int,
            Pointer<Uint8>,
            int,
            Pointer<Void>,
            Pointer<Uint32>,
          )
        >('AdjustTokenPrivileges');
    final token = calloc<IntPtr>();
    final name = 'SeDebugPrivilege'.toNativeUtf16();
    // TOKEN_PRIVILEGES: PrivilegeCount u32, then LUID_AND_ATTRIBUTES
    // {LUID (u32 low, i32 high), u32 Attributes}.
    final privileges = calloc<Uint8>(16);
    try {
      // TOKEN_ADJUST_PRIVILEGES 0x20 | TOKEN_QUERY 0x8.
      if (openToken(currentProcess(), 0x28, token) == 0) return false;
      try {
        final luid = (privileges + 4).cast<Uint32>();
        if (lookup(nullptr, name, luid) == 0) return false;
        privileges.cast<Uint32>()[0] = 1;
        // SE_PRIVILEGE_ENABLED 0x2.
        privileges.cast<Uint32>()[3] = 2;
        if (adjust(token.value, 0, privileges, 0, nullptr, nullptr) == 0) {
          return false;
        }
        // ERROR_NOT_ALL_ASSIGNED (1300): the account does not hold it.
        return getLastError() == 0;
      } finally {
        closeHandle(token.value);
      }
    } finally {
      calloc
        ..free(token)
        ..free(name)
        ..free(privileges);
    }
  } on Object {
    return false;
  }
}

/// Sets the DACL [sddl] on this process, or with [token] on its token.
bool _setDacl(String sddl, {required bool token}) {
  try {
    final advapi32 = DynamicLibrary.open('advapi32.dll');
    final kernel32 = DynamicLibrary.open('kernel32.dll');
    final convert = advapi32
        .lookupFunction<
          Int32 Function(
            Pointer<Utf16>,
            Uint32,
            Pointer<Pointer<Void>>,
            Pointer<Uint32>,
          ),
          int Function(
            Pointer<Utf16>,
            int,
            Pointer<Pointer<Void>>,
            Pointer<Uint32>,
          )
        >('ConvertStringSecurityDescriptorToSecurityDescriptorW');
    final getDacl = advapi32
        .lookupFunction<
          Int32 Function(
            Pointer<Void>,
            Pointer<Int32>,
            Pointer<Pointer<Void>>,
            Pointer<Int32>,
          ),
          int Function(
            Pointer<Void>,
            Pointer<Int32>,
            Pointer<Pointer<Void>>,
            Pointer<Int32>,
          )
        >('GetSecurityDescriptorDacl');
    final setSecurityInfo = advapi32
        .lookupFunction<
          Uint32 Function(
            IntPtr,
            Int32,
            Uint32,
            Pointer<Void>,
            Pointer<Void>,
            Pointer<Void>,
            Pointer<Void>,
          ),
          int Function(
            int,
            int,
            int,
            Pointer<Void>,
            Pointer<Void>,
            Pointer<Void>,
            Pointer<Void>,
          )
        >('SetSecurityInfo');
    final currentProcess = kernel32
        .lookupFunction<IntPtr Function(), int Function()>('GetCurrentProcess');
    final localFree = kernel32
        .lookupFunction<
          Pointer<Void> Function(Pointer<Void>),
          Pointer<Void> Function(Pointer<Void>)
        >('LocalFree');

    final openToken = advapi32
        .lookupFunction<
          Int32 Function(IntPtr, Uint32, Pointer<IntPtr>),
          int Function(int, int, Pointer<IntPtr>)
        >('OpenProcessToken');
    final closeHandle = kernel32
        .lookupFunction<Int32 Function(IntPtr), int Function(int)>(
          'CloseHandle',
        );
    final text = sddl.toNativeUtf16();
    final descriptor = calloc<Pointer<Void>>();
    final present = calloc<Int32>();
    final dacl = calloc<Pointer<Void>>();
    final defaulted = calloc<Int32>();
    try {
      if (convert(text, 1, descriptor, nullptr) == 0) return false;
      try {
        if (getDacl(descriptor.value, present, dacl, defaulted) == 0 ||
            present.value == 0) {
          return false;
        }
        var handle = currentProcess();
        final tokenHandle = calloc<IntPtr>();
        try {
          if (token) {
            // READ_CONTROL 0x20000 | WRITE_DAC 0x40000.
            if (openToken(handle, 0x60000, tokenHandle) == 0) return false;
            handle = tokenHandle.value;
          }
          return setSecurityInfo(
                handle,
                _seKernelObject,
                _daclSecurityInformation | _protectedDaclSecurityInformation,
                nullptr,
                nullptr,
                dacl.value,
                nullptr,
              ) ==
              0;
        } finally {
          if (token && tokenHandle.value != 0) closeHandle(tokenHandle.value);
          calloc.free(tokenHandle);
        }
      } finally {
        localFree(descriptor.value);
      }
    } finally {
      calloc
        ..free(text)
        ..free(descriptor)
        ..free(present)
        ..free(dacl)
        ..free(defaulted);
    }
  } on Object {
    return false;
  }
}

/// Makes the socket files [paths] the user's alone (mode 0600), whatever
/// the umask they were bound under. Linux and macOS.
void tomSecretsOwnerOnly(List<String> paths) {
  // Why synchronous: `chmod` returns at once, and nothing is accepted
  // before it has.
  final result = Process.runSync('chmod', ['600', ...paths]);
  if (result.exitCode != 0) {
    throw FileSystemException(
      'chmod 600 failed: ${result.stderr}',
      paths.first,
    );
  }
}
