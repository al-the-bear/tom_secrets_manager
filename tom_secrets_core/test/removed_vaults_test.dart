// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A vault taken off the primary's list (part-stores): its keys kept in
/// `.tom-secrets/removed-vaults` for adding it again, or deleted for good.
/// Demo keys only.
library;

import 'package:test/test.dart';
import 'package:tom_kdbx_store/tom_kdbx_store.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

void main() {
  final primaryCredentials = Credentials(
    ProtectedValue.fromString('primary-demo-pw'),
  );
  TomSecretsVaultKeys keysOf(String name) => TomSecretsVaultKeys(
    name: name,
    locator: 'github:demo-org/vaults/$name.kdbx',
    password: '$name-demo-pw',
  );

  test('kept keys leave the list, are found by location, and go when the '
      'vault is removed again or forgotten', () {
    final primary = tomSecretsNewVault(
      primaryCredentials,
      'primary',
      argon2: const KdbxArgon2(
        type: KdbxArgon2Type.argon2id,
        memory: 19 << 20,
        iterations: 2,
      ),
    );
    final list = TomSecretsPrimaryVaults(primary)
      ..put(keysOf('team'))
      ..put(keysOf('fleet'));
    expect(list.retire('team', keepKeys: true), isTrue);
    expect(list.list().map((v) => v.name), ['fleet']);
    final kept = list.removedAt('github:demo-org/vaults/team.kdbx')!;
    expect(kept.name, 'team');
    expect(kept.password, 'team-demo-pw');
    expect(list.retire('nothing', keepKeys: true), isFalse);

    // Added again and removed again: one kept entry per location.
    list.put(keysOf('team'));
    expect(list.retire('team', keepKeys: true), isTrue);
    expect(list.removed(), hasLength(1));

    expect(list.forgetRemoved('github:demo-org/vaults/team.kdbx'), isTrue);
    expect(list.removed(), isEmpty);
  });

  test(
    'without keeping the keys nothing stays, not even in the recycle bin',
    () {
      final primary = tomSecretsNewVault(
        primaryCredentials,
        'primary',
        argon2: const KdbxArgon2(
          type: KdbxArgon2Type.argon2id,
          memory: 19 << 20,
          iterations: 2,
        ),
      );
      final list = TomSecretsPrimaryVaults(primary)..put(keysOf('team'));
      expect(list.retire('team', keepKeys: false), isTrue);
      expect(list.list(), isEmpty);
      expect(list.removed(), isEmpty);
      expect(primary.recycleBin?.entries ?? const [], isEmpty);
    },
  );
}
