// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The receiving side of a pairing on a machine being set up
/// (part-sharing): received from a giving `TomSecretsPairingWindow` on
/// loopback, nothing stored until the setup; the first run from the bundle
/// (the primary opened with its key file, the further vaults' keys and the
/// tokens in the keychain, the trust material with the giver recorded); a
/// bundle without the primary refused on both sides. Demo data under demo
/// keys; the scratch directories are under `.dart_tool/`.
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'support/vaults.dart';

const _password = 'primary-demo-pw';

Directory _scratch() {
  final root = Directory('.dart_tool/pairing_setup_test')
    ..createSync(recursive: true);
  final dir = root.createTempSync('run');
  addTearDown(() => dir.deleteSync(recursive: true));
  return Directory(dir.absolute.path);
}

void main() {
  final loopback = [InternetAddress.loopbackIPv4];
  late Directory dir;
  late TomSecretsKeyFile keyFile;
  late TomSecretsRepositoryKey teamKey;
  late TomSecretsPairingPeerKeys giverKeys;
  late String primaryPath;

  setUp(() async {
    dir = _scratch();
    keyFile = TomSecretsKeyFile.generate();
    teamKey = TomSecretsRepositoryKey.generate();
    final giver = TomSecretsTrust.create('mbp');
    giverKeys = TomSecretsPairingPeerKeys(
      linkKey: (await giver.linkKey()).publicKey,
      approverKey: (await giver.approverKey()).publicKey,
      linkAddress: '10.8.0.7:47731',
    );
    final vault = newTestVault(
      tomSecretsVaultCredentials(
        password: _password,
        keyFile: keyFile.toBytes(),
      ),
      'primary',
    );
    primaryPath = '${dir.path}/primary.kdbx';
    File(primaryPath).writeAsBytesSync(await vault.save());
  });

  TomSecretsPairingBundle bundle({bool withPrimary = true}) =>
      TomSecretsPairingBundle(
        vaults: [
          if (withPrimary)
            TomSecretsPairingVault(
              name: 'primary',
              locator: 'file:$primaryPath',
              primary: true,
              keyFile: keyFile.toBytes(),
            ),
          TomSecretsPairingVault(
            name: 'team',
            locator: 'github:al-the-bear/demo-vaults/team.kdbx.tsmx',
            primary: false,
            repositoryKey: teamKey.toBase64(),
          ),
        ],
        giverKeys: giverKeys,
        configYaml: 'dimensions: []\n',
        tokens: [
          TomSecretsPairingToken(
            repository: 'al-the-bear/demo-vaults',
            token: 'github_pat_demo_for_bigbeast',
            expires: DateTime.utc(2027, 2, 13),
          ),
        ],
        vaultVersions: {
          'file:$primaryPath': 12,
          'github:al-the-bear/demo-vaults/team.kdbx.tsmx': 40,
        },
      );

  Future<(TomSecretsPairingWindow, TomSecretsPairingCode)> window(
    TomSecretsPairingBundle given,
  ) async {
    final code = TomSecretsPairingCode.generate();
    final w = await TomSecretsPairingWindow.open(
      addresses: loopback,
      allowLoopback: true,
      code: code,
      device: 'mbp',
      bundleFor: (_) async => given,
    );
    return (w, code);
  }

  test(
    'received, nothing stored; set up from the bundle: the primary '
    'opened, the keys and tokens in the keychain, the giver recorded',
    () async {
      final (w, code) = await window(bundle());
      final receipt = await tomSecretsReceivePairingForSetup(
        address: '127.0.0.1',
        port: w.port,
        code: code,
        device: 'bigbeast',
        linkAddress: '10.8.0.1:47731',
      );
      final given = await w.result;
      expect(receipt.giver, 'mbp');
      // The giver records where this machine's approval link listens.
      expect(given.receiverKeys.linkAddress, '10.8.0.1:47731');
      expect(receipt.received.tokenKey, given.tokenKey);
      expect(
        given.receiverKeys.approverKey!.keyId,
        (await receipt.trust.approverKey()).publicKey.keyId,
      );
      expect(
        given.receiverKeys.linkKey.toJson(),
        (await receipt.trust.linkKey()).publicKey.toJson(),
      );

      final keychain = TomInMemorySecretStore();
      final run = TomSecretsFirstRun(
        dataDirectory: '${dir.path}/data',
        keychain: keychain,
        argon2: testArgon2,
      );
      expect(Directory(run.dataDirectory).existsSync(), isFalse);
      await expectLater(
        run.runPaired(receipt, masterPassword: 'wrong'),
        throwsA(
          isA<TomSecretsFirstRunException>().having(
            (e) => e.problem,
            'problem',
            TomSecretsFirstRunProblem.wrongPassword,
          ),
        ),
      );
      expect(File(run.bootstrapPath).existsSync(), isFalse);
      expect(await keychain.read('tsm.device-settings.bigbeast'), isNull);

      await run.runPaired(
        receipt,
        masterPassword: _password,
        deviceKey: TomSecretsDeviceKeyMode.keychain,
      );
      final primary = TomSecretsVaultLocator.parse('file:$primaryPath');
      final team =
          TomSecretsVaultLocator.parse(
                'github:al-the-bear/demo-vaults/team.kdbx.tsmx',
              )
              as TomSecretsGitHubLocator;
      expect(
        await keychain.read(primary.keyFileHandle),
        base64.encode(keyFile.toBytes()),
      );
      expect(await keychain.read(team.repositoryKeyHandle), teamKey.toBase64());
      expect(
        await keychain.read(team.tokenHandle),
        'github_pat_demo_for_bigbeast',
      );
      expect(
        await keychain.read(team.tokenExpiryHandle),
        '2027-02-13T00:00:00.000Z',
      );
      final bootstrap = File(run.bootstrapPath).readAsStringSync();
      // A YAML double-quoted string: a Windows path's backslashes escaped.
      expect(
        bootstrap,
        contains('primary: ${jsonEncode('file:$primaryPath')}'),
      );
      expect(bootstrap, contains('host: "bigbeast"'));

      final container = await TomSecretsDeviceContainer.open(
        run.deviceContainerPath,
        (await keychain.read('tsm.device-settings.bigbeast'))!,
      );
      final trust = await container.trust('bigbeast');
      expect(
        (await trust.approverKey()).publicKey.keyId,
        (await receipt.trust.approverKey()).publicKey.keyId,
      );
      final approver = trust.approvers.single;
      expect(approver.device, 'mbp');
      expect(approver.approverKey.keyId, giverKeys.approverKey!.keyId);
      expect(approver.tokenKey, given.tokenKey);
      // The giver's known versions (protocol.md 6.8).
      expect(container.knownVersions.all, {
        'file:$primaryPath': 12,
        'github:al-the-bear/demo-vaults/team.kdbx.tsmx': 40,
      });
      final host = trust.hosts.single;
      expect(host.host, 'mbp');
      expect(host.address, '10.8.0.7:47731');
      expect(host.linkKey.toJson(), giverKeys.linkKey.toJson());
    },
  );

  test('a bundle without the primary is refused on both sides; nothing '
      'is stored', () async {
    final (w, code) = await window(bundle(withPrimary: false));
    final result = expectLater(
      w.result,
      throwsA(
        isA<TomSecretsPairingException>().having(
          (e) => e.failure,
          'failure',
          TomSecretsPairingFailure.refused,
        ),
      ),
    );
    await expectLater(
      tomSecretsReceivePairingForSetup(
        address: '127.0.0.1',
        port: w.port,
        code: code,
        device: 'bigbeast',
      ),
      throwsA(
        isA<TomSecretsPairingException>()
            .having(
              (e) => e.failure,
              'failure',
              TomSecretsPairingFailure.refused,
            )
            .having((e) => e.message, 'message', contains('primary')),
      ),
    );
    await result;
  });

  test('a github: primary without a token for this machine is refused', () {
    final b = TomSecretsPairingBundle(
      vaults: const [
        TomSecretsPairingVault(
          name: 'primary',
          locator: 'github:al-the-bear/demo-vaults/primary.kdbx',
          primary: true,
        ),
      ],
      giverKeys: giverKeys,
    );
    expect(tomSecretsPairingSetupProblem(b), contains('GitHub token'));
    expect(tomSecretsPairingSetupProblem(bundle()), isNull);
  });

  test('a link address that is no approval link is refused before '
      'anything is sent', () async {
    await expectLater(
      tomSecretsReceivePairingForSetup(
        address: '127.0.0.1',
        port: 1,
        code: TomSecretsPairingCode.parse('7-guitar-orbit'),
        device: 'bigbeast',
        linkAddress: '0.0.0.0:47731',
      ),
      throwsArgumentError,
    );
  });

  test('the address as the Pairing screen shows it', () {
    expect(tomSecretsParsePairingAddress('10.8.0.7:47900'), (
      '10.8.0.7',
      47900,
    ));
    expect(tomSecretsParsePairingAddress('[fd00::7]:47900'), (
      'fd00::7',
      47900,
    ));
    expect(tomSecretsParsePairingAddress(' mbp.local:5 '), ('mbp.local', 5));
    for (final bad in ['10.8.0.7', '10.8.0.7:0', ':47900', 'a b:1']) {
      expect(
        () => tomSecretsParsePairingAddress(bad),
        throwsFormatException,
        reason: bad,
      );
    }
  });

  group('a server (protocol.md 9.8)', () {
    TomSecretsPairingBundle serverBundle({String device = 'srv1'}) =>
        TomSecretsPairingBundle(
          vaults: const [],
          giverKeys: giverKeys,
          hostKeys: 'github:al-the-bear/demo-vaults/hosts/$device.tsmx',
          tokens: [
            TomSecretsPairingToken(
              repository: 'al-the-bear/demo-vaults',
              token: 'github_pat_demo_for_srv1',
            ),
          ],
        );

    Future<(TomSecretsPairingWindow, TomSecretsPairingCode)> serverWindow({
      TomSecretsPairingBundle? forServer,
      TomSecretsPairingBundle? forDevice,
      bool takesServers = true,
    }) async {
      final code = TomSecretsPairingCode.generate();
      final w = await TomSecretsPairingWindow.open(
        addresses: loopback,
        allowLoopback: true,
        code: code,
        device: 'mbp',
        bundleFor: (_) async => forDevice ?? bundle(),
        serverBundleFor: takesServers
            ? (_) async => forServer ?? serverBundle()
            : null,
      );
      return (w, code);
    }

    test('a server pairs with its role bound in, gets a bundle without any '
        'vault, and is set up in server mode from it: the giver recorded, '
        'the tokens in the device container, bootstrap.yaml naming the key '
        'file', () async {
      final (w, code) = await serverWindow();
      final receipt = await tomSecretsReceivePairingForSetup(
        address: '127.0.0.1',
        port: w.port,
        code: code,
        device: 'srv1',
        server: true,
      );
      final given = await w.result;
      expect(given.receiver, 'srv1');
      expect(given.receiverServer, isTrue);
      expect(receipt.server, isTrue);
      expect(receipt.bundle.vaults, isEmpty);
      expect(
        receipt.bundle.hostKeys,
        'github:al-the-bear/demo-vaults/hosts/srv1.tsmx',
      );
      // A headless server: no keychain; the tokens go into the container.
      final run = TomSecretsFirstRun(
        dataDirectory: '${dir.path}/srv-data',
        keychain: null,
      );
      final result = await run.runPairedServer(
        receipt,
        containerKey: 'demo-container-key',
      );
      final bootstrap = File(result.bootstrapPath).readAsStringSync();
      expect(
        bootstrap,
        contains('host_keys: "github:al-the-bear/demo-vaults/hosts/srv1.tsmx"'),
      );
      expect(bootstrap, isNot(contains('primary:')));
      final container = await TomSecretsDeviceContainer.open(
        run.deviceContainerPath,
        'demo-container-key',
      );
      final trust = await container.trust('srv1');
      expect(
        trust.approver('mbp')!.approverKey.keyId,
        giverKeys.approverKey!.keyId,
      );
      expect(trust.host('mbp'), isNotNull);
      expect(
        container.serverTokens['al-the-bear/demo-vaults']!.token,
        'github_pat_demo_for_srv1',
      );
    });

    test('a server refuses a device\'s bundle; a device refuses a server\'s; '
        'a giver that takes no servers declines one', () async {
      var (w, code) = await serverWindow(forServer: bundle());
      var giverSide = expectLater(
        w.result,
        throwsA(isA<TomSecretsPairingException>()),
      );
      await expectLater(
        tomSecretsReceivePairingForSetup(
          address: '127.0.0.1',
          port: w.port,
          code: code,
          device: 'srv1',
          server: true,
        ),
        throwsA(isA<TomSecretsPairingException>()),
      );
      await giverSide;

      (w, code) = await serverWindow(forDevice: serverBundle());
      giverSide = expectLater(
        w.result,
        throwsA(isA<TomSecretsPairingException>()),
      );
      await expectLater(
        tomSecretsReceivePairingForSetup(
          address: '127.0.0.1',
          port: w.port,
          code: code,
          device: 'bigbeast',
        ),
        throwsA(isA<TomSecretsPairingException>()),
      );
      await giverSide;

      (w, code) = await serverWindow(takesServers: false);
      giverSide = expectLater(
        w.result,
        throwsA(isA<TomSecretsPairingException>()),
      );
      await expectLater(
        tomSecretsReceivePairingForSetup(
          address: '127.0.0.1',
          port: w.port,
          code: code,
          device: 'srv1',
          server: true,
        ),
        throwsA(
          isA<TomSecretsPairingException>().having(
            (e) => e.failure,
            'failure',
            TomSecretsPairingFailure.declined,
          ),
        ),
      );
      await giverSide;
    });

    test('a server\'s bundle that carries a vault, names another host\'s key '
        'file or lacks the token is refused', () {
      expect(
        tomSecretsServerPairingProblem(serverBundle(), device: 'srv1'),
        isNull,
      );
      final withVault = TomSecretsPairingBundle(
        vaults: bundle().vaults,
        giverKeys: giverKeys,
        hostKeys: 'github:al-the-bear/demo-vaults/hosts/srv1.tsmx',
        tokens: serverBundle().tokens,
      );
      expect(
        tomSecretsServerPairingProblem(withVault, device: 'srv1'),
        contains('carries no vault'),
      );
      expect(
        tomSecretsServerPairingProblem(serverBundle(), device: 'srv2'),
        contains('hosts/srv2.tsmx'),
      );
      final noToken = TomSecretsPairingBundle(
        vaults: const [],
        giverKeys: giverKeys,
        hostKeys: 'github:al-the-bear/demo-vaults/hosts/srv1.tsmx',
      );
      expect(
        tomSecretsServerPairingProblem(noToken, device: 'srv1'),
        contains('token'),
      );
      expect(
        tomSecretsServerPairingProblem(
          noToken,
          device: 'srv1',
          ownTokens: {'al-the-bear/demo-vaults'},
        ),
        isNull,
      );
    });
  });
}
