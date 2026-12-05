// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Rotation, renewal and revocation with a server's key file (protocol.md
/// 6.10, 6.11): `mbp`, a desktop on the primary, approves for `srv`, a
/// service in server mode. What changes in the primary's vault list (a
/// vault re-keyed by hand, a guided rotation's next keys, a renewed token
/// kept in the list, a vault taken off) is written into srv's key file and
/// srv serves the vault under its new keys; the guided rotation no longer
/// waits for srv once its file holds the next key; srv's own reminders come
/// from its file; mbp's approver key rotated, srv follows the key-change
/// statement in its file; srv revoked, its key file is deleted. Demo data
/// only.
@TestOn('vm')
@Timeout(Duration(minutes: 3))
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

void main() {
  late Demo demoA;
  late Demo demoB;
  late TomSecretsService mbp;
  late TomSecretsService srv;
  late TomSecretsAdminClient adminA;
  late TomSecretsAdminClient adminB;
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  String keyFilePath() => '${demoA.dir}/${tomSecretsHostKeysPath('srv')}';

  setUp(() async {
    demoA = await Demo.create();
    demoB = await Demo.create();
    demoB.bootstrap = TomSecretsBootstrap(
      hostKeys: 'file:${keyFilePath()}',
      dataDirectory: '${demoB.dir}/data',
    );
    mbp = await demoA.start(transport: transport, host: 'mbp');
    srv = await demoB.start(transport: transport, host: 'srv', policy: null);
    adminA = await TomSecretsAdminClient.connect(
      demoA.runtime(transport),
      demoA.adminKey,
    );
    addTearDown(adminA.close);
    adminB = await TomSecretsAdminClient.connect(
      demoB.runtime(transport),
      demoB.adminKey,
    );
    addTearDown(adminB.close);
    await adminA.unlock(primaryPassword);
    await adminB.request('unlock');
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
    final srvApprover = (await srv.trust.approverKey()).publicKey.toJson();
    final srvSlot = (await srv.trust.slotKey()).publicKey.toBase64();
    await editPrimary(demoA, adminA, (primary) {
      TomSecretsDeviceRecords(primary).put(
        TomSecretsDeviceRecord(
          device: 'srv',
          paired: DateTime.utc(2026, 12),
          approverKey: srvApprover,
          outerKey: srvSlot,
          serverMode: true,
        ),
      );
    });
    await adminA.request('host.keys.set', {
      'host': 'srv',
      'vaults': ['team'],
    });
    await adminB.request('reload');
    expect(srv.vaults.openFiles.keys, ['team']);
  });

  /// srv's key file as mbp reads it.
  Future<TomSecretsHostKeys> keyFile() async {
    final slot = await mbp.trust.slotKey();
    try {
      return await tomSecretsOpenHostKeys(
        File(keyFilePath()).readAsBytesSync(),
        host: 'srv',
        secret: slot,
        trusted: [(await mbp.trust.approverKey()).publicKey],
      );
    } finally {
      slot.dispose();
    }
  }

  test('a vault re-keyed by hand (another device): mbp writes the new keys '
      'into srv\'s key file at its next sync, and srv serves the vault under '
      'them', () async {
    // Another device re-keys the team vault and lists the new password.
    final team = await KdbxFormat().read(
      File(demoA.teamPath).readAsBytesSync(),
      Credentials(ProtectedValue.fromString(teamPassword)),
    );
    team.credentials = Credentials(ProtectedValue.fromString('team-new-pw'));
    File(demoA.teamPath).writeAsBytesSync(await team.save());
    await editPrimary(demoA, adminA, (primary) {
      final listed = TomSecretsPrimaryVaults(primary).byName('team')!;
      TomSecretsPrimaryVaults(primary).put(
        TomSecretsVaultKeys(
          name: 'team',
          locator: listed.locator,
          password: 'team-new-pw',
        ),
      );
    }, reloadOnly: true);
    final keys = await keyFile();
    expect(keys.vault('team')!.keys!.password, 'team-new-pw');
    expect(keys.version, 2);
    await adminB.request('reload');
    expect(srv.vaults.statusOf('team')!.state, TomSecretsStoreState.current);
    // The keys srv holds open the re-keyed file.
    expect(srv.vaults.openFiles.keys, ['team']);
  });

  test('a guided rotation: the next keys go into srv\'s key file and the '
      'rotation no longer waits for srv; a renewed token and the key due '
      'date go with them, srv reminds of its own; a vault taken off the '
      'primary is taken off srv', () async {
    final next = TomSecretsKeyFile.generate();
    final due = DateTime.now().toUtc().add(const Duration(days: 10));
    await editPrimary(demoA, adminA, (primary) {
      final listed = TomSecretsPrimaryVaults(primary).byName('team')!;
      TomSecretsPrimaryVaults(primary).put(
        TomSecretsVaultKeys(
          name: 'team',
          locator: listed.locator,
          password: teamPassword,
          nextKeyFile: next.toBytes(),
          githubToken: 'demo-renewed-token',
          githubTokenExpires: DateTime.utc(2027, 6, 1),
          expires: due,
        ),
      );
      TomSecretsRotations(primary).start(
        TomSecretsRotation(
          kind: TomSecretsRotationKind.vaultKeys,
          target: 'team',
          oldKeyId: 'none',
          newKeyId: next.hash,
          started: DateTime.now().toUtc(),
          endsAt: DateTime.now().toUtc().add(const Duration(days: 14)),
          by: 'mbp',
          pending: const ['srv', 'laptop'],
        ),
      );
    }, reloadOnly: true);
    final team = (await keyFile()).vault('team')!.keys!;
    expect(team.nextKeyFile, next.toBytes());
    expect(team.githubToken, 'demo-renewed-token');
    expect(team.expires, isNotNull);
    final rotation = TomSecretsRotations(
      mbp.primary!,
    ).of(TomSecretsRotationKind.vaultKeys, 'team')!;
    expect(rotation.pending, ['laptop']);
    expect(
      TomSecretsDeviceRecords(mbp.primary!).byDevice('srv')!.keyIds,
      contains(next.hash),
    );

    // srv's reminders come from its key file.
    await adminB.request('reload');
    final expiring = (await adminB.request('status'))['expiring']! as List;
    expect(
      expiring.cast<Map>().map((k) => k['key']),
      contains('vault-keys:team'),
    );

    // Taken off the primary's list: taken off srv.
    await editPrimary(demoA, adminA, (primary) {
      TomSecretsPrimaryVaults(primary).remove('team');
    }, reloadOnly: true);
    expect((await keyFile()).vault('team')!.removed, isTrue);
    await adminB.request('reload');
    expect(srv.vaults.openFiles, isEmpty);
  });

  test('mbp rotates its approver key: its grants in srv\'s key file are '
      'signed again and the key-change statement written; srv takes it from '
      'the file and keeps the grants', () async {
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
    await adminB.request('reload');
    expect(srv.approvals!.grants, hasLength(1));
    final before = (await keyFile()).version;

    await adminA.request('keys.rotate', {'approver': true, 'link': false});
    final after = await keyFile();
    expect(after.version, greaterThan(before));
    final newKeyId = (await mbp.trust.approverKey()).keyId;
    expect(
      TomSecretsHostKeysGrants(
        after,
      ).read('srv', TomSecretsSignedKind.keyChange).single['newKeyId'],
      newKeyId,
    );

    await adminB.request('reload');
    expect((await adminB.request('status'))['hostKeys'], {
      'locator': 'file:${keyFilePath()}',
      'state': 'current',
      'version': after.version,
      'writer': 'mbp',
    });
    expect(srv.trust.approver('mbp')!.approverKey.keyId, newKeyId);
    expect(srv.approvals!.grants, hasLength(1));
  });

  test('srv revoked: its key file is deleted', () async {
    expect(File(keyFilePath()).existsSync(), isTrue);
    await adminA.requestSealed(
      'device.change',
      fields: {'action': 'revoke', 'device': 'srv'},
      sealed: {'password': utf8.encode(primaryPassword)},
    );
    expect(File(keyFilePath()).existsSync(), isFalse);
    expect(
      TomSecretsDeviceRecords(mbp.primary!).byDevice('srv')!.isRevoked,
      isTrue,
    );
    await adminB.request('reload');
    expect(
      (await adminB.request('status'))['hostKeys'],
      containsPair('reason', 'missing'),
    );
  });
}

/// Changes the primary as another device would: [change] on the file on
/// the disk while [admin]'s service is locked (unlocked again after), or,
/// with [reloadOnly], while it runs, taken up by `reload`.
Future<void> editPrimary(
  Demo demo,
  TomSecretsAdminClient admin,
  void Function(KdbxFile primary) change, {
  bool reloadOnly = false,
}) async {
  if (!reloadOnly) await admin.request('lock');
  final primary = await KdbxFormat().read(
    File(demo.primaryPath).readAsBytesSync(),
    Credentials(ProtectedValue.fromString(primaryPassword)),
  );
  change(primary);
  File(demo.primaryPath).writeAsBytesSync(await primary.save());
  if (reloadOnly) {
    await admin.request('reload');
  } else {
    await admin.unlock(primaryPassword);
  }
}
