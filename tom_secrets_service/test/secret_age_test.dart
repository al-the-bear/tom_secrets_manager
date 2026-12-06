// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Age reminders for the secrets programs use (tsm_vuln28): a system
/// vault's entries in `keys` and `status.expiring` (kind `secret_age`) from
/// 30 days before their maximum age, `key_expiry` once a week, a device
/// setting shortening the age, and a development vault's entries only where
/// the device opts in. A fake clock; demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

void main() {
  late Demo demo;
  late TomSecretsService service;
  late TomSecretsAdminClient admin;
  late List<Map<String, Object?>> events;
  late DateTime now;
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  /// The team vault made [kind], its maximum age [maxAgeDays], every
  /// entry's secret last changed on 2026-09-01.
  Future<void> prepare(TomSecretsVaultKind kind, {int? maxAgeDays}) async {
    final team = await KdbxFormat().read(
      await File(demo.teamPath).readAsBytes(),
      Credentials(ProtectedValue.fromString(teamPassword)),
    );
    TomSecretsMetadata(store: 'team', kind: kind).writeTo(team);
    if (maxAgeDays != null) {
      tomSecretsMetadataEntry(
        team,
      )!.setString(tomSecretsMaxAgeField, PlainValue('$maxAgeDays'));
    }
    for (final e in team.body.rootGroup.getAllEntries()) {
      e.times.lastModificationTime.set(DateTime.utc(2026, 9, 1));
    }
    await File(demo.teamPath).writeAsBytes(await team.save());
  }

  Future<void> start() async {
    service = await demo.start(transport: transport, clock: () => now);
    admin = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(admin.close);
    events = [];
    admin.events.listen(events.add);
    await admin.request('subscribe');
    await admin.unlock(primaryPassword);
  }

  /// The secret-age reminders of `status.expiring`, as (key, daysLeft).
  List<(String, int)> ages() => [
    for (final k in (service.statusReport()['expiring']! as List).cast<Map>())
      if (k['kind'] == 'secret_age')
        (k['key']! as String, k['daysLeft']! as int),
  ];

  List<String> ageEvents() => [
    for (final e in events)
      if (e['op'] == 'key_expiry' && '${e['key']}'.startsWith('secret-age:'))
        '${e['key']} ${e['daysLeft']}',
  ];

  setUp(() async {
    now = DateTime.utc(2026, 11, 13, 9);
    demo = await Demo.create();
  });

  test('a system vault: every entry from 30 days before its maximum age, '
      'in keys and status, its reminder once a week', () async {
    await prepare(TomSecretsVaultKind.system, maxAgeDays: 90);
    await start();
    // 2026-09-01 + 90 days = 2026-11-30: 17 days left.
    expect(ages(), [('secret-age:team/Api/Token', 16)]);
    final keys = (await admin.request('keys'))['keys']! as List;
    final age = keys.cast<Map>().singleWhere((k) => k['kind'] == 'secret_age');
    expect(age['vault'], 'team');
    expect(age['expiresAt'], startsWith('2026-11-30'));
    expect(age['reminding'], isTrue);
    await pumpEventQueue();
    expect(ageEvents(), ['secret-age:team/Api/Token 16']);

    // The same week: no second reminder.
    now = now.add(const Duration(days: 2));
    events.clear();
    await service.refresh();
    await pumpEventQueue();
    expect(ageEvents(), isEmpty);
    // A week on, and past its age: once more each week.
    now = now.add(const Duration(days: 7));
    await service.refresh();
    await pumpEventQueue();
    now = now.add(const Duration(days: 10));
    await service.refresh();
    await pumpEventQueue();
    expect(ageEvents(), [
      'secret-age:team/Api/Token 7',
      'secret-age:team/Api/Token -3',
    ]);
    expect(ages().single.$2, lessThan(0));
  });

  test('not before 30 days ahead; the device setting shortens the age, '
      'never lengthens it', () async {
    await prepare(TomSecretsVaultKind.system);
    await start();
    // 365 days by default: far ahead.
    expect(ages(), isEmpty);
    await admin.request('settings.set', {
      'device': {...service.settings.toJson(), 'secretMaxAgeDays': 80},
    });
    // 2026-09-01 + 80 days = 2026-11-20.
    expect(ages(), [('secret-age:team/Api/Token', 6)]);
    await admin.request('settings.set', {
      'device': {...service.settings.toJson(), 'secretMaxAgeDays': 2000},
    });
    expect(ages(), isEmpty);
  });

  test('a development vault only where the device opts in; a personal '
      'vault never', () async {
    await prepare(TomSecretsVaultKind.development, maxAgeDays: 90);
    await start();
    expect(ages(), isEmpty);
    await admin.request('settings.set', {
      'device': {
        ...service.settings.toJson(),
        'security': {'ageReminders': true},
      },
    });
    expect(ages(), [('secret-age:team/Api/Token', 16)]);
  });

  test('a personal vault gets none', () async {
    await prepare(TomSecretsVaultKind.personal, maxAgeDays: 90);
    await start();
    expect(ages(), isEmpty);
  });
}
