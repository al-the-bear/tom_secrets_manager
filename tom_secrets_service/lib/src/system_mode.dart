// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The system-installed service (`tsm install --system`).
///
/// **Windows** ([TomSecretsWindowsSystemMode]): one Windows service per
/// user, under a virtual account of its own (`NT SERVICE\TomSecrets-<user
/// SID>`), started by the service control manager through the service host
/// (`tom-secrets-service-host.exe`); its setup (bootstrap, key store,
/// identity key, logs) in a data directory only that account and SYSTEM
/// reach, so the user's own programs reach none of its secrets. It serves
/// the user the record names for its account.
///
/// **Linux** ([TomSecretsSystemMode]): the executable is root's and set-group-ID to
/// [tomSecretsSystemGroup], which alone reaches the directory of the
/// identity keys. Started by a user, it runs as that user with the group's
/// rights; the kernel's secure mode then keeps the user's other processes
/// out of its memory (no debugger, no `/proc/<pid>/mem`) and the loader
/// ignores `LD_PRELOAD` and the like.
///
/// The group's rights serve one step: the key of the real user
/// (`<uid>.json`, the path from the real user id alone, never from the
/// environment) is read, or made, and then the group is dropped for good,
/// before anything the environment names is read or started. From then on
/// the service runs as the user alone, with the user's own runtime
/// directory and data directory, taken from the user's account, not from
/// variables the caller could set.
library;

import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';
import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'file_secret_store.dart';
import 'linux_tpm.dart';
import 'peer_identity.dart' show tomSecretsOwnUid;
import 'tpm_store.dart';

/// The ids of this process.
typedef TomSecretsProcessIds = ({
  int uid,
  int gid,
  int egid,
  String? egidName,
  String? home,
});

/// A refusal of the system mode's start (exit code 9).
final class TomSecretsSystemModeException implements Exception {
  /// Why.
  const TomSecretsSystemModeException(this.message);

  /// Why, for the operator.
  final String message;

  @override
  String toString() => 'TomSecretsSystemModeException: $message';
}

/// The system mode of a set-group-ID start.
final class TomSecretsSystemMode {
  /// The mode for the real user [uid] (home [home]) with the identity keys
  /// in [identityDirectory].
  TomSecretsSystemMode({
    required this.uid,
    required this.home,
    this.identityDirectory = tomSecretsSystemIdentityDirectory,
    this.runUserDirectory = '/run/user',
  });

  /// The system mode of this process: set-group-ID to
  /// [tomSecretsSystemGroup] on Linux; else null. Any other set-group-ID
  /// start drops the foreign group at once and runs as usual.
  static TomSecretsSystemMode? detect() {
    if (!Platform.isLinux) return null;
    final ids = tomSecretsProcessIds();
    if (ids.egid == ids.gid) return null;
    if (ids.egidName != tomSecretsSystemGroup || ids.home == null) {
      tomSecretsDropGroup();
      return null;
    }
    return TomSecretsSystemMode(uid: ids.uid, home: ids.home!);
  }

  /// The real user id.
  final int uid;

  /// The user's home, from the account.
  final String home;

  /// Where the identity keys are.
  final String identityDirectory;

  /// The parent of the users' runtime directories (`/run/user`).
  final String runUserDirectory;

  /// The real user's key file.
  File get identityFile => File('$identityDirectory/$uid.json');

  /// The environment the service's directories are taken from: the
  /// account's home, and `/run/user/<uid>` when the system made it.
  Map<String, String> get environment {
    final run = '$runUserDirectory/$uid';
    return {
      'HOME': home,
      if (Directory(run).existsSync()) 'XDG_RUNTIME_DIR': run,
    };
  }

  /// The user's data directory (the default one: the variables that move
  /// it are not taken).
  String get dataDirectory => tomSecretsDataDirectory(
    environment: environment,
    operatingSystem: 'linux',
  );

  /// The user's bootstrap, the only one the service starts with.
  String get bootstrapPath => '$dataDirectory/bootstrap.yaml';

  /// The user's runtime directory.
  TomSecretsRuntime get runtime => TomSecretsRuntime.current(
    environment: environment,
    operatingSystem: 'linux',
  );

  /// Reads (or makes) the user's identity key, with the group's rights,
  /// then drops the group for good. A key the service kept in the data
  /// directory before the install signs the new one, which every admin
  /// that pinned it follows, and is removed. Throws
  /// [TomSecretsSystemModeException] when the key cannot be had or the
  /// group cannot be dropped.
  Future<TomSecretsServiceIdentityKey> takeIdentity({
    void Function()? drop,
    TomSecretsIdentitySecretStore? tpmStore,
  }) async {
    TomSecretsServiceIdentityKey key;
    try {
      key = await TomSecretsServiceIdentityKey.loadOrCreateFile(
        identityFile,
        kept: 'system',
        previous: File('$dataDirectory/$tomSecretsServiceIdentityFile'),
        // Sealed to the TPM where one and tpm2-tools are here (kept
        // `tpm`); a key sealed before is opened only through it.
        secretStore: tpmStore ?? _platformTpmStore(),
      );
    } on FileSystemException catch (e) {
      throw TomSecretsSystemModeException(
        'the identity key in $identityDirectory cannot be read or made '
        '(${e.message}); is the system install complete (tsm install '
        '--system)?',
      );
    } on TomSecretsIdentityKeyUnavailable catch (e) {
      // Sealed to a TPM that does not open it (another machine's, a
      // cleared one, the tools gone): never replaced by a new key.
      throw TomSecretsSystemModeException(
        'the identity key sealed to the TPM does not open (${e.message}); '
        'on another machine or after the TPM was cleared, an administrator '
        'removes ${identityFile.path} and the server is set up again',
      );
    } finally {
      // The group goes on every outcome, before anything else runs.
      (drop ?? tomSecretsDropGroup)();
    }
    return key;
  }
}

extension on TomSecretsSystemMode {
  /// This machine's TPM for the identity keys (security.md, Where the
  /// identity key is kept), or null: no TPM device, no tpm2-tools, or a key
  /// file that is no TPM's (`TomSecretsLinuxTpmKeys.available`). A key
  /// already sealed to the TPM gets the store whatever the tools say, so
  /// it fails loudly rather than being read as a plain file.
  TomSecretsIdentitySecretStore? _platformTpmStore() {
    final keys = TomSecretsLinuxTpmKeys(identityDirectory: identityDirectory);
    if (keys.available || _sealedToTpm(identityFile)) {
      return TomSecretsTpmIdentityStore(keys: keys);
    }
    return null;
  }
}

/// Whether the identity file [file] holds a secret sealed to the TPM.
bool _sealedToTpm(File file) {
  try {
    final json = jsonDecode(file.readAsStringSync());
    return json is Map &&
        json['secret'] is Map &&
        json['secret']['store'] == 'tpm';
  } on Object {
    return false;
  }
}

/// The system mode of a Windows system-installed service: it runs as the
/// virtual account of its Windows service and serves the user the install's
/// record names for that account.
final class TomSecretsWindowsSystemMode {
  /// The mode for [user], the service's account being [serviceSid].
  TomSecretsWindowsSystemMode({required this.user, required this.serviceSid});

  /// The system mode of this process: on Windows, running as a virtual
  /// service account (`S-1-5-80-…`) that the install's record names for a
  /// user; else null. Throws [TomSecretsSystemModeException] for a service
  /// account no trusted record names (the record missing, written by
  /// someone who is not an administrator, or naming another account).
  static TomSecretsWindowsSystemMode? detect({
    Object? Function()? ownUser,
    TomSecretsSystemInstall? Function()? record,
  }) {
    if (!Platform.isWindows && ownUser == null) return null;
    final own = (ownUser ?? tomSecretsOwnUid)();
    if (own is! String || !own.startsWith('S-1-5-80-')) return null;
    final install = (record ?? TomSecretsSystemInstall.read)();
    final user = install?.userOfService(own);
    if (user == null) {
      throw TomSecretsSystemModeException(
        'this service runs as the service account $own, which no system '
        'install record names (${tomSecretsWindowsSystemFolder()}\\'
        '$tomSecretsWindowsSystemRecordName, the administrators\' alone); '
        'run tsm install --system again',
      );
    }
    return TomSecretsWindowsSystemMode(user: user, serviceSid: own);
  }

  /// The user served.
  final TomSecretsSystemUser user;

  /// The SID of the service's account.
  final String serviceSid;

  /// The service's data directory.
  String get dataDirectory => user.dataDirectory;

  /// The bootstrap, the only one the service starts with.
  String get bootstrapPath => user.bootstrapPath;

  /// The key store's file in the data directory.
  String get keyStorePath => user.keyStorePath;

  /// The key store.
  TomSecretsFileSecretStore get keyStore =>
      TomSecretsFileSecretStore(keyStorePath);

  /// The SIDs the data directory may grant: the account and SYSTEM.
  Set<String> get dataGrantees => {serviceSid, tomSecretsWindowsSystemSid};

  /// The user's runtime directory, which the service's account may write:
  /// checked by SID against the user, SYSTEM and the account.
  TomSecretsRuntime get runtime => TomSecretsRuntime(
    user.runtimeDirectory,
    transport: TomSecretsTransport.tcp,
    separator: r'\',
    windowsGrantees: {user.sid, tomSecretsWindowsSystemSid, serviceSid},
  );

  /// The ssh-agent's pipe: one per user (several users' services run on
  /// one machine).
  String get agentPipe => '${TomSecretsRuntime.agentPipe}-${user.sid}';

  /// Checks the data directory: there, owned by the account, granting only
  /// the account and SYSTEM (as the install and `tsm pair --system` leave
  /// it). Throws [TomSecretsSystemModeException] when it is not.
  void checkDataDirectory({
    TomSecretsWindowsAcl? Function(String path)? aclOf,
  }) {
    final acl = (aclOf ?? tomSecretsWindowsAclOf)(dataDirectory);
    if (acl == null) {
      throw TomSecretsSystemModeException(
        'the data directory $dataDirectory cannot be read; is the machine '
        'set up for the service (tsm pair --system)?',
      );
    }
    if (acl.owner != serviceSid ||
        !tomSecretsWindowsOnlyGranted(acl, dataGrantees)) {
      throw TomSecretsSystemModeException(
        'the data directory $dataDirectory is not the service\'s alone '
        '(owner ${acl.owner}; granted '
        '${{for (final e in acl.aces)
          if (e.allow) e.sid}.join(', ')}); '
        'run tsm install --system again',
      );
    }
  }
}

typedef _GetIdN = Uint32 Function();
typedef _GetIdD = int Function();

/// The real and effective ids of this process, the effective group's name
/// and the real user's home (Linux).
TomSecretsProcessIds tomSecretsProcessIds() {
  final libc = DynamicLibrary.process();
  int id(String name) => libc.lookupFunction<_GetIdN, _GetIdD>(name)();
  final uid = id('getuid');
  final gid = id('getgid');
  final egid = id('getegid');
  String? egidName;
  final group = libc
      .lookupFunction<
        Pointer<Pointer<Utf8>> Function(Uint32),
        Pointer<Pointer<Utf8>> Function(int)
      >('getgrgid')(egid);
  // struct group: gr_name first.
  if (group != nullptr && group.value != nullptr) {
    egidName = group.value.toDartString();
  }
  String? home;
  final passwd = libc
      .lookupFunction<
        Pointer<Uint8> Function(Uint32),
        Pointer<Uint8> Function(int)
      >('getpwuid')(uid);
  // struct passwd on 64-bit Linux: pw_name, pw_passwd (pointers), pw_uid,
  // pw_gid (32 bits each), pw_gecos, pw_dir (pointers): pw_dir at 32.
  if (passwd != nullptr) {
    final dir = Pointer<Pointer<Utf8>>.fromAddress(passwd.address + 32).value;
    if (dir != nullptr) home = dir.toDartString();
  }
  return (uid: uid, gid: gid, egid: egid, egidName: egidName, home: home);
}

/// Drops the set-group-ID group for good (real, effective and saved group
/// the real one), and checks it is gone.
void tomSecretsDropGroup() {
  final libc = DynamicLibrary.process();
  final gid = libc.lookupFunction<_GetIdN, _GetIdD>('getgid')();
  final set = libc
      .lookupFunction<
        Int32 Function(Uint32, Uint32, Uint32),
        int Function(int, int, int)
      >('setresgid');
  if (set(gid, gid, gid) != 0) {
    throw const TomSecretsSystemModeException(
      'the service could not drop its group',
    );
  }
  final ids = calloc<Uint32>(3);
  try {
    final get = libc
        .lookupFunction<
          Int32 Function(Pointer<Uint32>, Pointer<Uint32>, Pointer<Uint32>),
          int Function(Pointer<Uint32>, Pointer<Uint32>, Pointer<Uint32>)
        >('getresgid');
    if (get(ids, ids + 1, ids + 2) != 0 ||
        ids[0] != gid ||
        ids[1] != gid ||
        ids[2] != gid) {
      throw const TomSecretsSystemModeException(
        'the service\'s group is still there after it was dropped',
      );
    }
  } finally {
    calloc.free(ids);
  }
}
