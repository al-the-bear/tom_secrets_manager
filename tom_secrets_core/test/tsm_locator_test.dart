// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The `tsm:` locator (protocol.md 6.16): a vault on a tsm server,
/// direct or through the server's tunnel, read and written back as one
/// text; a relay id, a short path, bad ids and paths refused; the realm
/// keys a vault entry of the primary keeps.
library;

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

void main() {
  test('a direct and a tunnel vault read back', () {
    final direct = TomSecretsVaultLocator.parse(
      'tsm:https://TSM.Example.org:443/acme/main/team/web.kdbx.tsmx',
    );
    expect(direct, isA<TomSecretsTsmLocator>());
    direct as TomSecretsTsmLocator;
    expect(
      direct.text,
      'tsm:https://tsm.example.org/acme/main/team/web.kdbx.tsmx',
    );
    expect(direct.serverAddress, 'https://tsm.example.org');
    expect(direct.client, 'acme');
    expect(direct.realm, 'main');
    expect(direct.path, 'team/web.kdbx.tsmx');
    expect(direct.fileName, 'web.kdbx.tsmx');
    expect(direct.repositoryIdentity, 'tsm:https://tsm.example.org/acme/main');
    expect(
      direct.withPath('other.kdbx').text,
      'tsm:https://tsm.example.org/acme/main/other.kdbx',
    );
    final port = TomSecretsTsmLocator.parse(
      'tsm:https://tsm.example.org:8443/acme/main/primary.kdbx',
    );
    expect(port.serverAddress, 'https://tsm.example.org:8443');
    final server = 'a' * 64;
    final tunnel = TomSecretsTsmLocator.parse(
      'tsm:tunnel+https://relay.example.org/$server/acme/main/primary.kdbx',
    );
    expect(tunnel.tunnel, isTrue);
    expect(tunnel.server, server);
    expect(tunnel.serverAddress, 'tunnel+https://relay.example.org/$server');
    expect(TomSecretsVaultLocator.parse(tunnel.text).text, tunnel.text);
    expect(
      TomSecretsTsmLocator.parse(
        'tsm:http://127.0.0.1:47910/acme/main/a.kdbx',
      ).serverAddress,
      'http://127.0.0.1:47910',
    );
  });

  test('a relay id, a short path, bad ids and paths are refused', () {
    for (final bad in [
      'tsm:https://relay.example.org',
      'tsm:https://relay.example.org/',
      'tsm:https://tsm.example.org/acme/main',
      'tsm:https://tsm.example.org/Acme/main/primary.kdbx',
      'tsm:https://tsm.example.org/acme/main/../x.kdbx',
      'tsm:https://tsm.example.org/acme/main/a b.kdbx',
      'tsm:http://tsm.example.org/acme/main/primary.kdbx',
      'tsm:tunnel+https://relay.example.org/notanid/acme/main/primary.kdbx',
      'tsm:https://tsm.example.org/acme/main/primary.kdbx?x=1',
    ]) {
      expect(
        () => TomSecretsVaultLocator.parse(bad),
        throwsA(isA<TomSecretsLocatorException>()),
        reason: bad,
      );
    }
  });

  test('a vault entry keeps the server identity and the realm key', () async {
    final file = KdbxFormat().create(
      Credentials(ProtectedValue.fromString('demo password')),
      'demo',
    );
    final list = TomSecretsPrimaryVaults(file);
    list.put(
      TomSecretsVaultKeys(
        name: 'team',
        locator: 'tsm:https://tsm.example.org/acme/main/team.kdbx',
        password: 'demo vault password',
        serverIdentity: 'aWRlbnRpdHk=',
        realmDevice: 'tsm-realm-key',
        realmKey: 'c2VlZHM=',
      ),
    );
    final read = list.byName('team')!;
    expect(read.serverIdentity, 'aWRlbnRpdHk=');
    expect(read.realmDevice, 'tsm-realm-key');
    expect(read.realmKey, 'c2VlZHM=');
    final moved = read.copyWith(locator: 'file:/demo/team.kdbx');
    expect(moved.locator, 'file:/demo/team.kdbx');
    expect(moved.realmKey, 'c2VlZHM=');
  });

  test('a tsm: vault entry keeps its mirror on GitHub; another vault or '
      'locator is refused (protocol.md 6.17)', () {
    final file = KdbxFormat().create(
      Credentials(ProtectedValue.fromString('demo password')),
      'demo',
    );
    final list = TomSecretsPrimaryVaults(file);
    final keys = TomSecretsVaultKeys(
      name: 'team',
      locator: 'tsm:https://tsm.example.org/acme/main/team.kdbx',
      password: 'demo vault password',
      mirror: 'github:al-the-bear/demo-mirror/team.kdbx',
    );
    list.put(keys);
    expect(
      list.byName('team')!.mirror,
      'github:al-the-bear/demo-mirror/team.kdbx',
    );
    list.put(list.byName('team')!.copyWith(removeMirror: true));
    expect(list.byName('team')!.mirror, isNull);
    expect(
      () => list.put(keys.copyWith(mirror: 'file:/demo/team.kdbx')),
      throwsArgumentError,
    );
    expect(
      () => list.put(
        TomSecretsVaultKeys(
          name: 'web',
          locator: 'github:al-the-bear/demo/web.kdbx',
          password: 'demo vault password',
          mirror: 'github:al-the-bear/demo-mirror/web.kdbx',
        ),
      ),
      throwsArgumentError,
    );
  });

  test('the head book of a realm begins again', () {
    final book = TomSecretsHeadBook()
      ..takeTreeHead({
        'server': 's',
        'client': 'acme',
        'realm': 'main',
        'size': 3,
        'root': '0' * 64,
        'time': '2026-12-21T10:00:00Z',
        'signature': 'x',
      })
      ..takeMine('s/acme/main', 'leaf');
    expect(book.treeHeadOf('s/acme/main'), isNotNull);
    book.restart('s/acme/main');
    expect(book.treeHeadOf('s/acme/main'), isNull);
    expect(book.mineOf('s/acme/main'), isEmpty);
  });
}
