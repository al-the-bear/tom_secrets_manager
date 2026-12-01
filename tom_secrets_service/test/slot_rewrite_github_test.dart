// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The format-2 vaults of one `github:` repository written again in one
/// commit (tsm_d15's rewrite, protocol.md 6.6): two vaults beside the
/// primary in an in-memory GitHub, each with a slot for this device, a
/// `laptop` and its recovery key. The laptop's pairing (`pair.record`) and
/// its revocation each write both vaults in one commit, the revocation
/// without the laptop's slot; a vault another device changed meanwhile is
/// merged into that commit. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:test/test.dart';
import 'package:tom_core_storage/github.dart';
import 'package:tom_core_storage/settings.dart';
import 'package:tom_core_storage/tom_core_storage.dart';
import 'package:tom_github_api/testing.dart';
import 'package:tom_github_api/tom_github_api.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

const _repo = 'al-the-bear/demo-vaults';
const _primary = 'github:$_repo/primary.kdbx';
const _alpha = 'github:$_repo/alpha.kdbx.tsmx';
const _beta = 'github:$_repo/beta.kdbx.tsmx';
const _vaultPassword = 'slot-demo-pw';

/// GitHub as the service reaches it, recording each commit's message.
final class _Commits extends http.BaseClient {
  _Commits(this.inner);

  final http.Client inner;
  final List<String> messages = [];

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    if (request is http.Request &&
        request.method == 'POST' &&
        request.url.path.endsWith('/git/commits')) {
      messages.add((jsonDecode(request.body) as Map)['message'] as String);
    }
    return inner.send(request);
  }
}

Credentials _pw(String password) =>
    Credentials(ProtectedValue.fromString(password));

void main() {
  late FakeGitHubServer server;
  late _Commits commits;
  late Demo demo;
  late TomSecretsService service;
  late TomSecretsAdminClient admin;
  late TomSecretsTrust laptop;
  late TomSecretsSlotKeyPair recovery;
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  TomGitHubStorage seedStorage() => TomGitHubStorage.withClient(
    GitHubApiClient(
      token: 'demo-seed',
      httpClient: server.client,
      baseUrl: FakeGitHubServer.baseUrl,
      minMutativeInterval: Duration.zero,
    ),
    committer: tomSecretsDeviceCommitter('seed'),
  );

  /// Another device writing [bytes] to [locator].
  Future<void> putBytes(String locator, Uint8List bytes) async {
    final storage = seedStorage();
    try {
      String? head;
      try {
        head = await storage.headOf(locator);
      } on TomStorageException {
        head = null;
      }
      await storage.commit(
        locator,
        TomChangeset.singleFile(bytes),
        expectedHead: head,
        message: 'seed',
      );
    } finally {
      storage.close();
    }
  }

  Future<Uint8List> readBytes(String locator) async {
    final storage = seedStorage();
    try {
      return await storage.readBytes(locator);
    } finally {
      storage.close();
    }
  }

  String fileName(String locator) =>
      TomSecretsVaultLocator.parse(locator).fileName;

  /// The vault at [locator] opened with the slot of [device]; null when that
  /// slot is not in the file.
  Future<KdbxFile?> openWith(
    String locator,
    TomSecretsSlotKeyPair device,
  ) async {
    final Uint8List inner;
    try {
      inner = await tomSecretsOuterDecrypt(
        await readBytes(locator),
        path: fileName(locator),
        keys: const [],
        slotSecrets: [device],
      );
    } on Object {
      return null;
    }
    return KdbxFormat().read(inner, _pw(_vaultPassword));
  }

  /// The format-2 outer key text with a slot for each of [devices] and the
  /// recovery key.
  Future<String> slotsFor(List<TomSecretsSlotPublicKey> devices) async => [
    TomSecretsOuterKeyText.recoveryItem(recovery.publicKey.toBase64()),
    for (final d in devices) TomSecretsOuterKeyText.deviceItem(d.toBase64()),
  ].join(',');

  /// The commits that wrote alpha or beta since [from].
  List<String> vaultCommits(int from) => [
    for (final m in commits.messages.skip(from))
      if (m.contains(fileName(_alpha)) || m.contains(fileName(_beta))) m,
  ];

  setUp(() async {
    server = FakeGitHubServer()..repo(_repo);
    commits = _Commits(server.client);
    final keychain = TomInMemorySecretStore();
    await keychain.write(
      tomSecretsGitHubTokenHandle('al-the-bear', 'demo-vaults'),
      'demo-keychain-token',
    );
    demo = await Demo.create();
    demo.bootstrap = TomSecretsBootstrap(
      primary: _primary,
      dataDirectory: '${demo.dir}/data',
      deviceKey: TomSecretsDeviceKeyMode.keyfile,
    );
    recovery = await TomSecretsSlotKeyPair.generate();
    laptop = TomSecretsTrust.create('laptop');

    // The primary first, without the vaults: the first unlock makes this
    // device's slot key.
    final primary = tomSecretsNewVault(
      _pw(primaryPassword),
      'primary',
      argon2: testArgon2,
    );
    await putBytes(_primary, await primary.save());
    service = await demo.start(
      transport: transport,
      keychain: keychain,
      githubClient: commits,
      host: 'mbp',
    );
    admin = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(admin.close);
    await admin.unlock(primaryPassword);
    final own = (await service.trust.slotKey()).publicKey;
    final text = await slotsFor([own, (await laptop.slotKey()).publicKey]);

    // Two format-2 vaults in the repository, with slots for this device,
    // the laptop and the recovery key; listed in the primary.
    for (final (locator, name, token) in [
      (_alpha, 'alpha', 'alpha-token'),
      (_beta, 'beta', 'beta-token'),
    ]) {
      final vault = tomSecretsNewVault(
        _pw(_vaultPassword),
        name,
        argon2: testArgon2,
      );
      addDemoEntry(vault, ['Ci'], 'Deploy', token);
      await putBytes(
        locator,
        await tomSecretsEncodeStored(locator, vault, outerKey: text),
      );
    }
    await admin.request('lock');
    final held = await KdbxFormat().read(
      await readBytes(_primary),
      _pw(primaryPassword),
    );
    final list = TomSecretsPrimaryVaults(held, primaryLocator: _primary);
    for (final (name, locator) in [('alpha', _alpha), ('beta', _beta)]) {
      list.put(
        TomSecretsVaultKeys(
          name: name,
          locator: locator,
          password: _vaultPassword,
          outerKey: TomSecretsOuterKeyText.recoveryItem(
            recovery.publicKey.toBase64(),
          ),
        ),
      );
    }
    await putBytes(_primary, await held.save());
    await admin.unlock(primaryPassword);
    final states = {
      for (final s in (await admin.request('status'))['stores'] as List)
        (s as Map)['name']: s['state'],
    };
    expect(states, {
      'primary': 'current',
      'alpha': 'current',
      'beta': 'current',
    });
  });

  Future<void> pairLaptop() async => admin.request('pair.record', {
    'device': 'laptop',
    'tokenKey': base64.encode(List.filled(32, 7)),
    'approver': {
      'approverKey': (await laptop.approverKey()).publicKey.toJson(),
      'linkKey': (await laptop.linkKey()).publicKey.toJson(),
    },
    'record': {
      'platform': 'linux',
      'keyIds': <String>[],
      'slotKey': (await laptop.slotKey()).publicKey.toBase64(),
    },
  });

  test('the pairing writes both vaults of the repository again in one '
      'commit, with the new device\'s slot', () async {
    final before = commits.messages.length;
    await pairLaptop();
    final written = vaultCommits(before);
    expect(written, hasLength(1), reason: '$written');
    expect(written.single, contains('2 vaults written from mbp'));
    for (final locator in [_alpha, _beta]) {
      expect(await openWith(locator, await laptop.slotKey()), isNotNull);
      expect(await openWith(locator, recovery), isNotNull);
    }
  });

  test('a revocation writes both vaults in one commit without the revoked '
      'device\'s slot; a vault another device changed meanwhile is merged '
      'into that commit', () async {
    await pairLaptop();

    // Another device adds an entry to alpha: the service's copy is behind.
    final own = (await service.trust.slotKey()).publicKey;
    final changed = (await openWith(_alpha, recovery))!;
    addDemoEntry(changed, ['Ci'], 'Release', 'release-token');
    await putBytes(
      _alpha,
      await tomSecretsEncodeStored(
        _alpha,
        changed,
        outerKey: await slotsFor([own, (await laptop.slotKey()).publicKey]),
      ),
    );

    final before = commits.messages.length;
    final started = await service.changeDevice(
      action: TomSecretsDeviceChangeAction.revoke,
      device: 'laptop',
      passwordProven: true,
    );
    expect(started.done, isTrue);
    final written = vaultCommits(before);
    expect(written, hasLength(1), reason: '$written');
    expect(written.single, contains('2 vaults written from mbp'));

    final ownSecret = await service.trust.slotKey();
    for (final locator in [_alpha, _beta]) {
      expect(
        await openWith(locator, await laptop.slotKey()),
        isNull,
        reason: 'the laptop no longer opens ${fileName(locator)}',
      );
      expect(await openWith(locator, ownSecret), isNotNull);
      expect(await openWith(locator, recovery), isNotNull);
    }
    // The other device's entry is kept: alpha was merged, not overwritten.
    final alpha = (await openWith(_alpha, ownSecret))!;
    final titles = [
      for (final e in alpha.body.rootGroup.getAllEntries())
        e.getString(KdbxKeyCommon.TITLE)?.getText(),
    ];
    expect(titles, containsAll(['Deploy', 'Release']));
    final status = {
      for (final s in (await admin.request('status'))['stores'] as List)
        (s as Map)['name']: s['state'],
    };
    expect(status['alpha'], 'current');
    expect(status['beta'], 'current');
  });
}
