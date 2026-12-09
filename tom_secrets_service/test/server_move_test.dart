// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A server paired before server mode moved into it (protocol.md 6.11):
/// `srv` unlocks the same primary as `mbp`, its approver. mbp makes it a
/// server (`host.serverMode`): srv's record says so and that it held the
/// primary, its grants move from the primary into its key file, written
/// with the vault chosen. srv switches itself (`server.switch`): its device
/// settings container under the identity key's derived key with its trust
/// material and slot key, `bootstrap.yaml` naming the key file, every key
/// of the primary it kept forgotten, and the service stopped. Started
/// again it unlocks without a password in server mode and serves the
/// vault and the grant. The primary re-keyed afterwards, the mark that srv
/// held it is cleared. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 3))
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

void main() {
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  test('a server paired before server mode is made a server on its approver '
      'and switched: it then holds and serves only its key file', () async {
    final demoA = await Demo.create();
    final demoB = Demo.sameFilesAs(demoA);
    final keychain = TomInMemorySecretStore();
    final primaryVault = TomSecretsVaultLocator.parse(demoA.bootstrap.primary!);
    final mbp = await demoA.start(transport: transport, host: 'mbp');
    final srv = await demoB.start(
      transport: transport,
      host: 'srv',
      policy: null,
      keychain: keychain,
    );
    final adminA = await TomSecretsAdminClient.connect(
      demoA.runtime(transport),
      demoA.adminKey,
    );
    addTearDown(adminA.close);
    final adminB = await TomSecretsAdminClient.connect(
      demoB.runtime(transport),
      demoB.adminKey,
    );
    await adminA.unlock(primaryPassword);
    await adminB.unlock(primaryPassword);
    expect(srv.vaults.primary, isNotNull);
    // Keys of the primary srv kept, as a desktop keeps them (written after
    // the unlock: the demo primary has no key file).
    await keychain.write(primaryVault.keyFileHandle, 'ZGVtby1rZXktZmlsZQ==');
    await keychain.write(primaryVault.repositoryKeyHandle, 'demo-repo-key');
    final tokenKey = Uint8List(32)..[0] = 5;
    srv.trust.approvers.add(
      TomSecretsRecordedApprover(
        device: 'mbp',
        approverKey: (await mbp.trust.approverKey()).publicKey,
        linkKey: (await mbp.trust.linkKey()).publicKey,
        tokenKey: tokenKey,
      ),
    );
    await srv.writeTrust();
    mbp.trust.hosts.add(
      TomSecretsRecordedHost(
        host: 'srv',
        linkKey: (await srv.trust.linkKey()).publicKey,
        tokenKey: tokenKey,
      ),
    );
    await mbp.writeTrust();
    final srvSlot = (await srv.trust.slotKey()).publicKey.toBase64();
    final srvDevice = srv.trust.device;
    await adminA.request('reload');
    expect(
      TomSecretsDeviceRecords(mbp.primary!).byDevice('srv')!.outerKey,
      srvSlot,
    );
    // A grant srv got on the primary.
    final self = tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!);
    await adminA.request('grants.add', {
      'grant': {
        'host': 'srv',
        'subject': self.kind == 'script'
            ? 'script ${self.interpreter} ${self.script}'
            : 'exe ${self.exe}',
        'secret': 'all',
        'decision': 'allow',
        'pin': 'off',
      },
    });
    expect(
      TomSecretsGrantsGroup(
        mbp.primary!,
      ).read('srv', TomSecretsSignedKind.grant),
      hasLength(1),
    );
    // srv's bootstrap file, as its first run wrote it.
    final bootstrapPath = '${demoB.bootstrap.dataDirectory}/bootstrap.yaml';
    File(bootstrapPath).writeAsStringSync(
      '# Written by the first run of Tom Secrets Manager.\n'
      'primary: "${demoA.bootstrap.primary}"\n'
      'device_key: keyfile\n'
      'host: srv\n',
    );
    final containerKeyFile = '${demoB.bootstrap.deviceContainer}.key';
    expect(File(containerKeyFile).existsSync(), isTrue);

    // Not a server yet: srv cannot switch.
    await expectLater(
      adminB.request('server.switch'),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.details['serverMode'],
          'serverMode',
          'not_server',
        ),
      ),
    );

    // mbp makes it a server with the team vault.
    final made = await adminA.request('host.serverMode', {
      'host': 'srv',
      'vaults': ['team'],
    });
    final keyFile = 'file:${demoA.dir}/${tomSecretsHostKeysPath('srv')}';
    expect(made['hostKeys'], keyFile);
    final record = TomSecretsDeviceRecords(mbp.primary!).byDevice('srv')!;
    expect(record.serverMode, isTrue);
    expect(record.heldPrimary, isNotNull);
    final listed = (await adminA.request('pair.list'))['devices']! as List;
    expect(
      listed.cast<Map>().singleWhere((d) => d['device'] == 'srv'),
      containsPair('heldPrimary', isA<String>()),
    );
    // Its grant went into its key file.
    expect(
      TomSecretsGrantsGroup(
        mbp.primary!,
      ).read('srv', TomSecretsSignedKind.grant),
      isEmpty,
    );
    final grants =
        (await adminA.request('grants.list', {'host': 'srv'}))['grants']!
            as List;
    expect(grants, hasLength(1));
    // A second time is refused.
    await expectLater(
      adminA.request('host.serverMode', {
        'host': 'srv',
        'vaults': ['team'],
      }),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.details['reason'],
          'reason',
          'server_mode',
        ),
      ),
    );

    // srv switches itself; the service stops.
    await adminB.request('reload');
    final switched = await adminB.request('server.switch');
    expect(switched['hostKeys'], keyFile);
    await adminB.close();
    await srv.done.timeout(const Duration(seconds: 20));
    final bootstrap = File(bootstrapPath).readAsStringSync();
    // Quoted as YAML (and JSON) quote it: a Windows path's \ doubled.
    expect(bootstrap, contains('host_keys: ${jsonEncode(keyFile)}'));
    expect(bootstrap, isNot(contains('primary:')));
    expect(bootstrap, isNot(contains('device_key:')));
    expect(bootstrap, contains('# Written by the first run'));
    expect(File(containerKeyFile).existsSync(), isFalse);
    for (final handle in [
      primaryVault.keyFileHandle,
      primaryVault.repositoryKeyHandle,
      tomSecretsSlotKeyHandle('srv'),
      'tsm.device-settings.srv',
    ]) {
      expect(await keychain.read(handle), isNull, reason: handle);
    }

    // Started again: server mode, no password, the team vault and the
    // grant, the same device and slot key.
    demoB.bootstrap = await TomSecretsBootstrap.read(bootstrapPath);
    expect(demoB.bootstrap.serverMode, isTrue);
    final srv2 = await demoB.start(
      transport: transport,
      host: 'srv',
      policy: null,
      keychain: keychain,
    );
    final adminB2 = await TomSecretsAdminClient.connect(
      demoB.runtime(transport),
      demoB.adminKey,
    );
    addTearDown(adminB2.close);
    await adminB2.request('unlock');
    final status = await adminB2.request('status');
    expect(status['mode'], 'server');
    expect(status['hostKeys'], containsPair('state', 'current'));
    expect(srv2.vaults.primary, isNull);
    expect(srv2.vaults.openFiles.keys, ['team']);
    expect(srv2.approvals!.grants, hasLength(1));
    expect(srv2.trust.device, srvDevice);
    expect((await srv2.trust.slotKey()).publicKey.toBase64(), srvSlot);
    expect(srv2.trust.approver('mbp'), isNotNull);
    // Nothing of the primary's keys in its data directory.
    for (final f in Directory(
      demoB.bootstrap.dataDirectory,
    ).listSync(recursive: true).whereType<File>()) {
      final text = latin1.decode(f.readAsBytesSync());
      expect(text, isNot(contains(primaryPassword)), reason: f.path);
    }

    // mbp re-keys the primary: srv no longer counts as holding it.
    final read = await adminA.request('vaultFile', {'store': 'primary'});
    final opened = await tomSecretsDecodeStored(
      read['location']! as String,
      base64.decode(read['bytes']! as String),
      tomSecretsVaultCredentials(password: primaryPassword),
    );
    opened.credentials = tomSecretsVaultCredentials(password: 'primary-new-pw');
    await adminA.request('save', {
      'store': 'primary',
      'bytes': base64.encode(
        await tomSecretsEncodeStored(read['location']! as String, opened),
      ),
      'baseRevision': read['revision'],
      'keys': {'password': 'primary-new-pw'},
    });
    expect(
      TomSecretsDeviceRecords(mbp.primary!).byDevice('srv')!.heldPrimary,
      isNull,
    );
  });
}
