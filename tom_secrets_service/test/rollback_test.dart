// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A vault rolled back by a writer of its store (protocol.md 6.8): an older
/// file than the version this device has seen is never taken as current.
/// The store is `rolled_back`, served from the copy held, its saves refused,
/// until `history.resolve` writes this device's copy back or takes the
/// older file; the known versions survive a restart, so a file found older
/// at the unlock is flagged too. Revocations the device has seen hold
/// whatever the vault says, and a grant ends at its `expires`. Demo keys
/// only.
@TestOn('vm')
@Timeout(Duration(minutes: 3))
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_kdbx_store/tom_kdbx_store.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart'
    show
        TomSecretsGrantsGroup,
        TomSecretsSignedKind,
        tomSecretsDecodeStored,
        tomSecretsEncodeStored,
        tomSecretsGrantLifetime,
        tomSecretsVaultCredentials,
        tomSecretsVaultVersionOf;
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

Future<TomSecretsAdminException> _refused(Future<Object?> request) async {
  try {
    await request;
  } on TomSecretsAdminException catch (e) {
    return e;
  }
  fail('the request was not refused');
}

void main() {
  late Demo demo;
  late TomSecretsService service;
  late TomSecretsAdminClient admin;
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;
  var now = DateTime.utc(2026, 12, 2, 10);

  Future<void> start({Set<String>? adminExecutables}) async {
    service = await demo.start(
      transport: transport,
      clock: () => now,
      adminExecutables: adminExecutables,
      authDelay: (_) => Duration.zero,
    );
    admin = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(admin.close);
    await admin.unlock(primaryPassword);
  }

  Future<String?> get(String ref) async {
    final client = await TomSecretsClient.connect(
      clientName: 'demo-client',
      environment: demo.clientEnvironment(),
    );
    try {
      return (await client.get(ref)).text;
    } finally {
      await client.close();
    }
  }

  /// Saves the team vault with its token set to [token], as the app does.
  Future<void> saveToken(String token) async {
    final answer = await admin.request('vaultFile', {'store': 'team'});
    final location = answer['location']! as String;
    final file = await tomSecretsDecodeStored(
      location,
      base64.decode(answer['bytes']! as String),
      tomSecretsVaultCredentials(password: teamPassword),
    );
    file.body.rootGroup
        .getAllEntries()
        .firstWhere((e) => e.label == 'Token')
        .setString(KdbxKeyCommon.PASSWORD, ProtectedValue.fromString(token));
    await admin.request('save', {
      'store': 'team',
      'bytes': base64.encode(await tomSecretsEncodeStored(location, file)),
      'baseRevision': answer['revision'],
    });
  }

  Map<String, Object?> storeStatus(String name) =>
      ((service.statusReport()['stores']! as List).cast<Map>().firstWhere(
        (s) => s['name'] == name,
      )).cast<String, Object?>();

  Future<int> versionOnDisk(String path, String password) async =>
      tomSecretsVaultVersionOf(
        await KdbxFormat().read(
          File(path).readAsBytesSync(),
          Credentials(ProtectedValue.fromString(password)),
        ),
      );

  setUp(() async {
    demo = await Demo.create();
    now = DateTime.utc(2026, 12, 2, 10);
  });

  test('an older file put back is flagged, served from the copy held and '
      'not written over; "keep this device\'s copy" writes it back above '
      'the version known', () async {
    await start();
    await saveToken('old token');
    final old = File(demo.teamPath).readAsBytesSync();
    final oldVersion = await versionOnDisk(demo.teamPath, teamPassword);
    await saveToken('new token');
    final known = await versionOnDisk(demo.teamPath, teamPassword);
    expect(known, greaterThan(oldVersion));

    // A writer of the store puts the older file back.
    File(demo.teamPath).writeAsBytesSync(old);
    await admin.request('reload');
    final status = storeStatus('team');
    expect(status['state'], 'rolled_back');
    expect(status['rollback'], {'known': known, 'found': oldVersion});
    expect(await get('team/Api/Token'), 'new token');

    final refused = await _refused(saveToken('during the rollback'));
    expect(refused.details['reason'], 'rolled_back');
    expect(File(demo.teamPath).readAsBytesSync(), old);

    await admin.request('history.resolve', {'store': 'team', 'take': 'merge'});
    expect(storeStatus('team')['state'], 'current');
    expect(
      await versionOnDisk(demo.teamPath, teamPassword),
      greaterThan(known),
    );
    expect(await get('team/Api/Token'), 'new token');
  });

  test('"take the older file" makes its version the one known; the next '
      'refresh keeps it', () async {
    await start();
    await saveToken('old token');
    final old = File(demo.teamPath).readAsBytesSync();
    await saveToken('new token');
    File(demo.teamPath).writeAsBytesSync(old);
    await admin.request('reload');
    expect(storeStatus('team')['state'], 'rolled_back');
    await admin.request('history.resolve', {'store': 'team', 'take': 'remote'});
    expect(storeStatus('team')['state'], 'current');
    expect(await get('team/Api/Token'), 'old token');
    await admin.request('reload');
    expect(storeStatus('team')['state'], 'current');
  });

  test('tsm (no app) answers a rolled-back store both ways with the master '
      'password; without it, or with a wrong one, nothing changes', () async {
    // This process administers as tsm does: not the app.
    await start(adminExecutables: {tomSecretsProcessInfo(pid)!.exe});
    Future<Map<String, Object?>> resolve(String take, {String? password}) =>
        password == null
        ? admin.request('history.resolve', {'store': 'team', 'take': take})
        : admin.requestSealed(
            'history.resolve',
            fields: {'store': 'team', 'take': take},
            sealed: {'password': utf8.encode(password)},
          );
    Future<void> rollBack() async {
      await saveToken('old token');
      final old = File(demo.teamPath).readAsBytesSync();
      await saveToken('new token');
      File(demo.teamPath).writeAsBytesSync(old);
      await admin.request('reload');
      expect(storeStatus('team')['state'], 'rolled_back');
    }

    await rollBack();
    expect(
      (await _refused(resolve('merge'))).details['reason'],
      'password_needed',
    );
    expect(
      (await _refused(
        resolve('merge', password: 'not-the-password'),
      )).details['reason'],
      'bad_password',
    );
    expect(storeStatus('team')['state'], 'rolled_back');

    // Keep this machine's copy.
    await resolve('merge', password: primaryPassword);
    expect(storeStatus('team')['state'], 'current');
    expect(await get('team/Api/Token'), 'new token');

    // Take the older file.
    await rollBack();
    await resolve('remote', password: primaryPassword);
    expect(storeStatus('team')['state'], 'current');
    expect(await get('team/Api/Token'), 'old token');
  });

  test('the versions known survive a restart: an older file found at the '
      'unlock is flagged, the primary too', () async {
    await start();
    await saveToken('old token');
    final oldTeam = File(demo.teamPath).readAsBytesSync();
    final oldPrimary = File(demo.primaryPath).readAsBytesSync();
    await saveToken('new token');
    // A change of the primary raises its version.
    await service.approvals!.addGrant({
      'host': 'demo-host',
      'subject': 'exe /demo/tool',
      'secret': 'store team',
      'decision': 'allow',
      'pin': 'off',
    });
    expect(service.knownVaultVersions, isNotEmpty);
    final known = Map.of(service.knownVaultVersions);
    await admin.request('lock');
    await service.stop();

    File(demo.teamPath).writeAsBytesSync(oldTeam);
    File(demo.primaryPath).writeAsBytesSync(oldPrimary);
    await start();
    expect(service.knownVaultVersions, known);
    expect(storeStatus('team')['state'], 'rolled_back');
    expect(storeStatus('primary')['state'], 'rolled_back');
    // No newer copy is held after the restart: only the older file can be
    // taken; the service's own writes of the primary wait for that answer.
    final refused = await _refused(
      admin.request('history.resolve', {'store': 'primary', 'take': 'merge'}),
    );
    expect(refused.details['reason'], 'rolled_back');
    await admin.request('history.resolve', {
      'store': 'primary',
      'take': 'remote',
    });
    expect(storeStatus('primary')['state'], 'current');
  });

  test('a revocation the device has seen holds when the vault loses it; a '
      'grant ends at its expiry', () async {
    await start();
    final approvals = service.approvals!;
    final grant = await approvals.addGrant({
      'host': 'demo-host',
      'subject': 'exe /demo/tool',
      'secret': 'store team',
      'decision': 'allow',
      'pin': 'off',
    });
    expect(
      DateTime.parse(grant['expires']! as String),
      now.add(tomSecretsGrantLifetime),
    );
    final id = grant['id']! as String;
    expect(approvals.grants.map((g) => g.id), contains(id));
    await approvals.revokeGrant('demo-host', id);
    expect(approvals.grants.map((g) => g.id), isNot(contains(id)));

    // The vault loses the revocation and gets the grant back (an older
    // file taken): the device still knows it was revoked.
    final group = TomSecretsGrantsGroup(service.primary!);
    for (final r in group.read('demo-host', TomSecretsSignedKind.revocation)) {
      group.remove('demo-host', TomSecretsSignedKind.revocation, r);
    }
    group.write('demo-host', TomSecretsSignedKind.grant, grant);
    await approvals.reload();
    expect(approvals.grants.map((g) => g.id), isNot(contains(id)));

    final other = await approvals.addGrant({
      'host': 'demo-host',
      'subject': 'exe /demo/other',
      'secret': 'store team',
      'decision': 'allow',
      'pin': 'off',
    });
    expect(approvals.grants.map((g) => g.id), contains(other['id']));
    now = now.add(tomSecretsGrantLifetime);
    await approvals.reload();
    expect(approvals.grants.map((g) => g.id), isNot(contains(other['id'])));
  });
}
