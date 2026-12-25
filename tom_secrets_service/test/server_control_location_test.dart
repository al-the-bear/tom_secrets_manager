// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A server's control location (protocol.md 6.14). `srv` is moved into
/// server mode beside the primary (L0) as in server_move_test, then its
/// approver `mbp` moves its control files (`host.control.move`) to a
/// folder of their own laid out per server (L1): the key file is written
/// there first, the old one becomes the pointer `moved`, which srv follows
/// at its next fetch (its `bootstrap.yaml` names the new place, its
/// `status.control` says where it is), serving its vault all the time. Its
/// waiting requests and audit batches go to the new place, where mbp's
/// watch and audit intake read them; once srv reported the new place the
/// old files are deleted and nothing of srv is left beside the primary. A
/// control location that cannot be read is `unavailable`, reason
/// `control`. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 3))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

void main() {
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  Future<void> until(
    FutureOr<bool> Function() done,
    String what, {
    Duration within = const Duration(seconds: 15),
  }) async {
    final end = DateTime.now().add(within);
    while (DateTime.now().isBefore(end)) {
      if (await done()) return;
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    fail('not within $within: $what');
  }

  test('a server made a server with a control location writes its key file '
      'only there; a malformed one is refused', () async {
    final demoA = await Demo.create();
    final demoB = Demo.sameFilesAs(demoA);
    final mbp = await demoA.start(transport: transport, host: 'mbp');
    final srv = await demoB.start(
      transport: transport,
      host: 'srv',
      policy: null,
      keychain: TomInMemorySecretStore(),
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
    addTearDown(adminB.close);
    await adminA.unlock(primaryPassword);
    await adminB.unlock(primaryPassword);
    mbp.trust.hosts.add(
      TomSecretsRecordedHost(
        host: 'srv',
        linkKey: (await srv.trust.linkKey()).publicKey,
        tokenKey: Uint8List(32)..[0] = 5,
      ),
    );
    await mbp.writeTrust();
    await adminA.request('reload');
    await expectLater(
      adminA.request('host.serverMode', {
        'host': 'srv',
        'vaults': ['team'],
        'control': 'https://example.invalid/demo',
      }),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.details['reason'],
          'reason',
          'control',
        ),
      ),
    );
    final controlDir = Directory('${demoA.dir}/type-control')..createSync();
    final control = 'file:${controlDir.path}/web';
    Directory('${controlDir.path}/web').createSync();
    final made = await adminA.request('host.serverMode', {
      'host': 'srv',
      'vaults': ['team'],
      'control': control,
      'layout': 'per_type',
    });
    expect(made['hostKeys'], '$control/${tomSecretsHostKeysPath('srv')}');
    expect(
      File(
        '${controlDir.path}/web/${tomSecretsHostKeysPath('srv')}',
      ).existsSync(),
      isTrue,
    );
    expect(
      File('${demoA.dir}/${tomSecretsHostKeysPath('srv')}').existsSync(),
      isFalse,
    );
    final record = TomSecretsDeviceRecords(mbp.primary!).byDevice('srv')!;
    expect(record.control, control);
    expect(record.layout, TomSecretsServerLayout.perType);
    final listed = (await adminA.request('pair.list'))['devices']! as List;
    expect(
      listed.cast<Map>().singleWhere((d) => d['device'] == 'srv'),
      allOf(
        containsPair('control', control),
        containsPair('layout', 'per_type'),
      ),
    );
    // The key file says so too: the server learns its layout from it.
    final keys = await tomSecretsOpenHostKeys(
      File(
        '${controlDir.path}/web/${tomSecretsHostKeysPath('srv')}',
      ).readAsBytesSync(),
      host: 'srv',
      secret: await srv.trust.slotKey(),
      trusted: [(await mbp.trust.approverKey()).publicKey],
    );
    expect(keys.server!.control, control);
    expect(keys.server!.layout, TomSecretsServerLayout.perType);
  });

  test('a server on L0 moves to a control location of its own without '
      'interruption; its waiting requests and audit go there; nothing is '
      'left beside the primary', () async {
    final demoA = await Demo.create();
    final demoB = Demo.sameFilesAs(demoA);
    final keychain = TomInMemorySecretStore();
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
    await adminA.request('reload');
    final bootstrapPath = '${demoB.bootstrap.dataDirectory}/bootstrap.yaml';
    File(bootstrapPath).writeAsStringSync(
      'primary: "${demoA.bootstrap.primary}"\n'
      'device_key: keyfile\n'
      'host: srv\n',
    );
    // Made a server beside the primary (L0), as servers paired before:
    // writable, so its waiting requests and audit go into its control
    // location.
    await adminA.request('host.serverMode', {
      'host': 'srv',
      'vaults': ['team'],
      'readOnly': false,
    });
    expect(
      TomSecretsDeviceRecords(mbp.primary!).byDevice('srv')!.effectiveLayout,
      TomSecretsServerLayout.besidePrimary,
    );
    await adminB.request('reload');
    await adminB.request('server.switch');
    await adminB.close();
    await srv.done.timeout(const Duration(seconds: 20));
    demoB.bootstrap = await TomSecretsBootstrap.read(bootstrapPath);
    final srv2 = await demoB.start(
      transport: transport,
      host: 'srv',
      policy: null,
      keychain: keychain,
      waitingRefresh: const Duration(milliseconds: 300),
      waitingPublishDelay: const Duration(milliseconds: 100),
    );
    final adminB2 = await TomSecretsAdminClient.connect(
      demoB.runtime(transport),
      demoB.adminKey,
    );
    addTearDown(adminB2.close);
    await adminB2.request('unlock');
    var status = await adminB2.request('status');
    expect(status['control'], {
      'location': 'file:${demoA.dir}',
      'layout': 'beside_primary',
      'readOnly': false,
      'routes': ['control'],
      'warnings': ['control_beside_primary'],
    });
    expect(srv2.vaults.openFiles.keys, ['team']);

    // mbp moves its control files to a folder of their own (L1).
    final controlDir = Directory('${demoA.dir}/srv-control')..createSync();
    final control = 'file:${controlDir.path}';
    await expectLater(
      adminA.request('host.control.move', {
        'host': 'srv',
        'control': 'file:${demoA.dir}',
        'layout': 'per_server',
      }),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.details['reason'],
          'reason',
          'control',
        ),
      ),
      reason: 'the primary\'s own folder is L0',
    );
    final moved = await adminA.request('host.control.move', {
      'host': 'srv',
      'control': control,
      'layout': 'per_server',
    });
    final oldKeyFile = File('${demoA.dir}/${tomSecretsHostKeysPath('srv')}');
    final newKeyFile = File(
      '${controlDir.path}/${tomSecretsHostKeysPath('srv')}',
    );
    expect(newKeyFile.existsSync(), isTrue);
    expect(oldKeyFile.existsSync(), isTrue, reason: 'the pointer');
    final record = TomSecretsDeviceRecords(mbp.primary!).byDevice('srv')!;
    expect(record.control, control);
    expect(record.layout, TomSecretsServerLayout.perServer);
    expect(record.controlMovedFrom, 'file:${oldKeyFile.path}');
    final report = await adminA.request('host.keys.get', {'host': 'srv'});
    expect(report['version'], moved['version']);
    expect(report['server'], containsPair('control', control));
    expect(report['server'], containsPair('layout', 'per_server'));
    // The old file holds no key any more: only the pointer.
    final slot = await mbp.trust.slotKey();
    final pointer = await tomSecretsOpenHostKeys(
      oldKeyFile.readAsBytesSync(),
      host: 'srv',
      secret: slot,
      trusted: [(await mbp.trust.approverKey()).publicKey],
    );
    expect(pointer.moved, 'file:${newKeyFile.path}');
    expect(pointer.vaults, isEmpty);
    expect(pointer.version, lessThan(moved['version']! as int));

    // srv follows the pointer at its next fetch, serving all the time.
    await adminB2.request('reload');
    expect(srv2.vaults.openFiles.keys, ['team']);
    expect(srv2.hostKeysLocator, 'file:${newKeyFile.path}');
    expect(
      File(bootstrapPath).readAsStringSync(),
      contains('host_keys: ${jsonEncode('file:${newKeyFile.path}')}'),
    );
    status = await adminB2.request('status');
    expect(status['control'], {
      'location': control,
      'layout': 'per_server',
      'readOnly': false,
      'routes': ['control'],
    });

    // Its waiting requests go to the new place; mbp's watch reads them.
    final c = await TomSecretsClient.connect(
      clientName: 'demo-client',
      environment: demoB.clientEnvironment(),
    );
    addTearDown(c.close);
    unawaited(c.get('team/Api/Token').then((_) {}, onError: (_) {}));
    final waiting = File('${controlDir.path}/${tomSecretsWaitingPath('srv')}');
    await until(() => waiting.existsSync(), 'srv published');
    expect(
      File('${demoA.dir}/${tomSecretsWaitingPath('srv')}').existsSync(),
      isFalse,
    );
    final watched = await adminA.request('approvals.watch', {'host': 'srv'});
    expect(watched['requests'], hasLength(1));

    // Its audit batches go there too; mbp takes and deletes them.
    await srv2.auditNow();
    final auditDir = Directory(
      '${controlDir.path}/${tomSecretsAuditFolder('srv')}',
    );
    expect(auditDir.listSync(), isNotEmpty);
    await mbp.auditNow();
    expect(auditDir.listSync(), isEmpty);

    // srv reported the new place (its approval link's hostState): the old
    // files go, and nothing of srv is left beside the primary.
    await mbp.serverReportedControl('srv', control);
    expect(oldKeyFile.existsSync(), isFalse);
    expect(
      TomSecretsDeviceRecords(mbp.primary!).byDevice('srv')!.controlMovedFrom,
      isNull,
    );
    expect(
      Directory('${demoA.dir}/$tomSecretsHostKeysFolder')
          .listSync(recursive: true)
          .whereType<File>()
          .where((f) => f.path.contains('srv')),
      isEmpty,
    );
    // The approver writes the key file at the new place from now on.
    await adminA.request('host.keys.set', {
      'host': 'srv',
      'vaults': <String>[],
    });
    await adminB2.request('reload');
    expect(srv2.vaults.openFiles, isEmpty);
    expect(oldKeyFile.existsSync(), isFalse);

    // A control location that cannot be read: `unavailable`, `control`.
    // srv stops first: Windows deletes no file it still holds open.
    await srv2.stop();
    controlDir.deleteSync(recursive: true);
    await expectLater(
      adminA.request('host.keys.get', {'host': 'srv'}),
      throwsA(
        isA<TomSecretsAdminException>()
            .having((e) => e.kind, 'kind', 'unavailable')
            .having((e) => e.details['reason'], 'reason', 'control'),
      ),
    );
  });
}
