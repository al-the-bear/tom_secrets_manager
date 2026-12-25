// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** State versions (protocol.md 6.31):
///
/// - a data directory from before state versions is migrated forward at the
///   start: the store heads stamped, their old file kept as
///   `store-heads.json.v0.bak`, the manifest naming where it came from; a
///   new data directory starts at this version's versions;
/// - a state newer than the service reads stops its start
///   (`TomSecretsStateVersionException`, the start's `state_version`),
///   nothing changed; `tsm state rollback` ([tomSecretsStateRollback]) puts
///   the backups back and the older service starts again;
/// - the backups stay until a later start unlocked (its good start);
/// - a real service: `status` reports its versions and an unconfirmed
///   migration; a newer service's migration, refused by this version,
///   rolled back, and this version unlocks again.
///
/// Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 3))
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

void main() {
  late Directory dir;
  setUp(() => dir = Directory.systemTemp.createTempSync('tsm-statever-'));
  tearDown(() => dir.deleteSync(recursive: true));

  File file(String name) => File('${dir.path}/$name');

  test('a new data directory starts at this version\'s state versions, '
      'nothing to migrate', () async {
    final done = await tomSecretsMigrateState(
      dir.path,
      service: '0.100.0',
      start: '1',
    );
    expect(done.migrated, isEmpty);
    expect(done.manifest.stateVersion, tomSecretsKnownStateVersions);
    expect(done.manifest.previous, isNull);
    final read = (await TomSecretsStateManifest.read(dir.path))!;
    expect(read.stateVersion, tomSecretsKnownStateVersions);
    expect(read.service, '0.100.0');
  });

  test('a state from before state versions is migrated forward with its '
      'backups; the next good start deletes them; a rollback before it puts '
      'them back', () async {
    final heads = {'version': 1, 'realms': <String, Object?>{}};
    file('store-heads.json').writeAsStringSync(jsonEncode(heads));
    final done = await tomSecretsMigrateState(
      dir.path,
      service: '0.100.0',
      start: '1',
      now: DateTime.utc(2026, 12, 25, 10),
    );
    expect(done.migrated, contains('storeHeads 0→1'));
    expect(done.migrated, hasLength(tomSecretsKnownStateVersions.length));
    // The store heads carry their version now; the old file is kept.
    expect(
      jsonDecode(file('store-heads.json').readAsStringSync())['stateVersion'],
      1,
    );
    expect(
      jsonDecode(file('store-heads.json.v0.bak').readAsStringSync()),
      heads,
    );
    final manifest = done.manifest;
    expect(manifest.previous!.service, '');
    expect(manifest.backups.single.backup, 'store-heads.json.v0.bak');
    expect(manifest.backupsStart, '1');
    // status: where it came from; the services before still read it.
    final status = tomSecretsStateStatus(manifest);
    expect((status['migratedFrom']! as Map)['olderReads'], isTrue);
    expect((status['migratedFrom']! as Map)['rollback'], 'tsm state rollback');

    // The start that migrated keeps its backups at its own unlock.
    expect(await tomSecretsConfirmGoodStart(dir.path, '1'), isFalse);
    expect(file('store-heads.json.v0.bak').existsSync(), isTrue);

    // Rolled back before the next good start: the old file is back.
    final back = await tomSecretsStateRollback(dir.path);
    expect(back.restored, ['store-heads.json']);
    expect(jsonDecode(file('store-heads.json').readAsStringSync()), heads);
    expect(file('store-heads.json.v0.bak').existsSync(), isFalse);
    expect((await TomSecretsStateManifest.read(dir.path))!.stateVersion, {});

    // Migrated again; a later start unlocks: the backups go, and there is
    // nothing to roll back to any more.
    await tomSecretsMigrateState(dir.path, service: '0.100.0', start: '2');
    expect(await tomSecretsConfirmGoodStart(dir.path, '3'), isTrue);
    expect(file('store-heads.json.v0.bak').existsSync(), isFalse);
    final after = (await TomSecretsStateManifest.read(dir.path))!;
    expect(after.previous, isNull);
    expect(after.stateVersion, tomSecretsKnownStateVersions);
    await expectLater(
      tomSecretsStateRollback(dir.path),
      throwsA(isA<StateError>()),
    );
  });

  test(
    'a newer service migrates (its backups kept); this version refuses '
    'the newer state with nothing changed; a rollback lets it start',
    () async {
      file('device-settings.kdbx').writeAsStringSync('the container, v1');
      await tomSecretsMigrateState(dir.path, service: '0.100.0', start: '1');
      expect(await tomSecretsConfirmGoodStart(dir.path, '2'), isTrue);

      // Version n+1 reads container 2: its migration rewrites the file.
      final newer = {...tomSecretsKnownStateVersions, 'container': 2};
      final migrations = [
        ...tomSecretsStateMigrations,
        (
          component: 'container',
          from: 1,
          files: const ['device-settings.kdbx'],
          migrate: (String d) async => File(
            '$d/device-settings.kdbx',
          ).writeAsString('the container, v2'),
        ),
      ];
      final up = await tomSecretsMigrateState(
        dir.path,
        service: '0.101.0',
        start: '3',
        known: newer,
        migrations: migrations,
      );
      expect(up.migrated, ['container 1→2']);
      expect(
        file('device-settings.kdbx.v1.bak').readAsStringSync(),
        'the container, v1',
      );

      // This version (container 1) refuses it, naming the way back.
      final before = file(tomSecretsStateFile).readAsStringSync();
      await expectLater(
        tomSecretsMigrateState(dir.path, service: '0.100.0', start: '4'),
        throwsA(
          isA<TomSecretsStateVersionException>()
              .having((e) => e.component, 'component', 'container')
              .having((e) => e.found, 'found', 2)
              .having((e) => e.known, 'known', 1)
              .having((e) => e.service, 'service', '0.101.0')
              .having(
                (e) => e.message,
                'message',
                contains('tsm state rollback'),
              ),
        ),
      );
      expect(file(tomSecretsStateFile).readAsStringSync(), before);
      expect(
        file('device-settings.kdbx').readAsStringSync(),
        'the container, v2',
      );

      // `tsm state rollback`: the file as version n wrote it, the manifest
      // back at n's versions; n starts.
      final back = await tomSecretsStateRollback(dir.path);
      expect(back.service, '0.100.0');
      expect(back.stateVersion['container'], 1);
      expect(
        file('device-settings.kdbx').readAsStringSync(),
        'the container, v1',
      );
      final again = await tomSecretsMigrateState(
        dir.path,
        service: '0.100.0',
        start: '5',
      );
      expect(again.migrated, isEmpty);
    },
  );

  group('a real service', () {
    final transport = Platform.isWindows
        ? TomSecretsTransport.tcp
        : TomSecretsTransport.unix;

    test('status reports its versions and the migration from before state '
        'versions; a newer service\'s state stops its start until '
        'tsm state rollback; then it unlocks again', () async {
      final demo = await Demo.create();
      final data = demo.bootstrap.dataDirectory;
      final service = await demo.start(transport: transport);
      final admin = await TomSecretsAdminClient.connect(
        demo.runtime(transport),
        demo.adminKey,
      );
      await admin.unlock(primaryPassword);
      final status = await admin.request('status');
      final versions = (status['versions']! as Map).cast<String, Object?>();
      expect(versions['service'], tomSecretsServiceVersion);
      expect(versions['protocol'], 1);
      expect(versions['features'], isA<List>());
      expect(versions['state'], {
        'container': tomSecretsContainerStateVersion,
        'hostKeys': tomSecretsHostKeysStateVersion,
        'groupKeys': tomSecretsGroupKeysStateVersion,
      });
      // A new data directory: at this version's versions, nothing migrated.
      final state = (status['state']! as Map).cast<String, Object?>();
      expect(state['versions'], tomSecretsKnownStateVersions);
      expect(state['migratedFrom'], isNull);
      await admin.close();
      await service.stop();

      // Without its manifest it is a data directory from before state
      // versions (its container is there): migrated at the next start, which
      // says where it came from until its next good start.
      File('$data/$tomSecretsStateFile').deleteSync();
      final legacy = await demo.start(transport: transport);
      final admin1 = await TomSecretsAdminClient.connect(
        demo.runtime(transport),
        demo.adminKey,
      );
      final migrated =
          ((await admin1.request('status'))['state']! as Map)['migratedFrom']!
              as Map;
      expect(migrated['service'], '');
      expect(migrated['olderReads'], isTrue);
      await admin1.close();
      await legacy.stop();

      // A newer service (container 2) starts on it and migrates.
      final newer = {...tomSecretsKnownStateVersions, 'container': 2};
      final migrations = [
        ...tomSecretsStateMigrations,
        (
          component: 'container',
          from: 1,
          files: const ['device-settings.kdbx'],
          migrate: (String d) async {},
        ),
      ];
      final up = await demo.start(
        transport: transport,
        stateVersions: newer,
        stateMigrations: migrations,
      );
      await up.stop();
      expect(File('$data/device-settings.kdbx.v1.bak').existsSync(), isTrue);

      // This version refuses to start: the state is newer.
      await expectLater(
        demo.start(transport: transport),
        throwsA(
          isA<TomSecretsStateVersionException>().having(
            (e) => e.component,
            'component',
            'container',
          ),
        ),
      );
      // Rolled back, it starts and unlocks; its good start removes the
      // backups of the first migration.
      await tomSecretsStateRollback(data);
      final again = await demo.start(transport: transport);
      final admin2 = await TomSecretsAdminClient.connect(
        demo.runtime(transport),
        demo.adminKey,
      );
      await admin2.unlock(primaryPassword);
      expect(again.isLocked, isFalse);
      await admin2.close();
      await again.stop();
    });
  });
}
