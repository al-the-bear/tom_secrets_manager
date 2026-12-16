// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** An adopted realm's record (protocol.md 6.20): kept in the
/// primary, read back, a repository's `github:` locators mapped to the
/// server's `tsm:` ones and nothing else. Demo data only.
library;

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

void main() {
  const record = TomSecretsServerRealm(
    repository: 'acme-demo/vaults',
    address: 'https://tsm.example.org',
    client: 'acme',
    realm: 'home',
    serverIdentity: 'aWRlbnRpdHk=',
    realmDevice: 'tsm-realm-key-0a1b2c3d',
    realmKey: 'c2VlZHM=',
  );

  test('a repository\'s vaults map to the realm on the server; other '
      'repositories, branches and kinds do not', () {
    expect(
      record.tsmLocatorFor('github:acme-demo/vaults/primary.kdbx.tsmx'),
      'tsm:https://tsm.example.org/acme/home/primary.kdbx.tsmx',
    );
    expect(
      record.tsmLocatorFor('github:acme-demo/vaults/team/web.kdbx'),
      'tsm:https://tsm.example.org/acme/home/team/web.kdbx',
    );
    expect(record.tsmLocatorFor('github:acme-demo/other/a.kdbx'), isNull);
    expect(record.tsmLocatorFor('github:acme-demo/vaults@dev/a.kdbx'), isNull);
    expect(record.tsmLocatorFor('file:/demo/a.kdbx'), isNull);
    expect(record.realmLocator, 'tsm:https://tsm.example.org/acme/home');
  });

  test('kept in the primary and read back; server-only recorded', () {
    final file = KdbxFormat().create(
      Credentials(ProtectedValue.fromString('demo password')),
      'demo',
    );
    final realms = TomSecretsServerRealms(file);
    expect(realms.put(record), isTrue);
    expect(realms.put(record), isFalse, reason: 'unchanged');
    final read = realms.of('acme-demo/vaults')!;
    expect(read.toJson(), record.toJson());
    expect(realms.put(read.withServerOnly(true)), isTrue);
    expect(realms.of('acme-demo/vaults')!.serverOnly, isTrue);
    expect(
      TomSecretsServerRealm.fromJson(record.toJson()).realmKey,
      'c2VlZHM=',
    );
    expect(() => TomSecretsServerRealm.fromJson({}), throwsFormatException);
    expect(realms.remove('acme-demo/vaults'), isTrue);
    expect(realms.list(), isEmpty);
  });
}
