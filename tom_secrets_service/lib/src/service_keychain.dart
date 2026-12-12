// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The service's keychain (configuration.md, The keychain).
///
/// On macOS every secret of the service (the primary's key file and
/// repository key and their next keys, the device settings container's key,
/// the slot key, the GitHub tokens and the App session, the relay instance
/// tokens) is in **one** keychain item the service makes itself
/// (`SecItemAdd`), whose access list trusts the service alone: another
/// program of the user gets the system's prompt, and an update of the
/// ad-hoc signed service prompts once. The items an older version made with
/// the `security` command line (which trusted `/usr/bin/security`, so any
/// program of the user read them without a prompt) are moved into it at
/// every start and deleted; the manager app's and `tsm`'s (the admin keys,
/// the remote-admin link key) are left for them.
///
/// Elsewhere it is the OS store as before: the Windows Credential Manager,
/// libsecret.
library;

import 'dart:io';

import 'package:tom_core_storage/io.dart' show TomDesktopSecretStore;
import 'package:tom_core_storage/settings.dart' show TomSecretStore;
import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

/// The label of the service's item, as Keychain Access shows it.
const String tomSecretsServiceKeychainLabel = 'Tom Secrets Manager service';

/// Whether [dataDirectory] is this user's default data directory (the
/// one without `TSM_DATA_DIR`): only a service there moves the legacy items,
/// which are this user's real ones. A service of another data directory (a
/// test's) never touches them.
bool tomSecretsIsDefaultDataDirectory(
  String dataDirectory, {
  Map<String, String>? environment,
}) {
  final env = {...(environment ?? Platform.environment)}
    ..remove('TSM_DATA_DIR');
  try {
    String real(String path) {
      final d = Directory(path);
      return d.existsSync() ? d.resolveSymbolicLinksSync() : d.absolute.path;
    }

    return real(dataDirectory) ==
        real(tomSecretsDataDirectory(environment: env));
  } on StateError {
    return false;
  }
}

/// The service's keychain for the data directory [dataDirectory]. On macOS,
/// in the user's default data directory, the legacy items are moved into it
/// first ([migrated] hears the handles moved). Elsewhere the OS store under
/// [tomSecretsOsKeychainService]: the product's name for the user's own data
/// directory, a name of its own for any other (a test's, the release smoke
/// run's), so those never touch the user's items (tsm_do16b). [macOS]
/// defaults to this system's.
Future<TomSecretStore> tomSecretsServiceKeychain(
  String dataDirectory, {
  void Function(List<String> handles)? migrated,
  bool? macOS,
}) async {
  if (!(macOS ?? Platform.isMacOS)) {
    return TomDesktopSecretStore(
      service: tomSecretsOsKeychainService(dataDirectory: dataDirectory),
    );
  }
  final store = TomSecretsKeychainBundleStore(
    TomSecretsKeychainBundle(
      account: tomSecretsServiceKeychainAccount(dataDirectory),
      label: tomSecretsServiceKeychainLabel,
      // A scratch installation's keychain file (TSM_KEYCHAIN), never for
      // the user's default data directory.
      keychainPath: tomSecretsKeychainFileFor(dataDirectory),
    ),
  );
  if (tomSecretsIsDefaultDataDirectory(dataDirectory)) {
    final moved = await store.migrate(
      (h) => !tomSecretsIsAdminProgramHandle(h),
    );
    if (moved.isNotEmpty) migrated?.call(moved);
  }
  return store;
}

/// Whether [handle] is one a First run makes, which `keychain.take` takes
/// from the manager app (protocol.md 6.3).
bool tomSecretsFirstRunKeychainHandle(String handle) => const [
  'tsm.key-file.',
  'tsm.repository-key.',
  'tsm.device-settings.',
  'tsm.github-token.',
  'tsm.github-token-expiry.',
  'tsm.slot-key.',
].any((p) => handle.startsWith(p) && handle.length > p.length);
