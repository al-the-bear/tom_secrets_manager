// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Grant maintenance (protocol.md 6.5): `grants.list` with a filter (the
/// kind, host, program, store, use, the devices' labels and address
/// ranges), `grants.revokeMany` revoking a selection in one write of the
/// primary (this host's grants applied at once, audited), `grants.update`
/// turning grants into `confirm` and renewing or shortening their expiry
/// (another host's refused where this device does not approve for it),
/// `device.label`, and this device's addresses in its record. Demo data
/// only.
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

  setUp(() async {
    demo = await Demo.create();
    service = await demo.start(policy: null);
    admin = await TomSecretsAdminClient.connect(demo.runtime(), demo.adminKey);
    addTearDown(admin.close);
    await admin.unlock(primaryPassword);
    for (final g in [
      {
        'host': 'demo-host',
        'subject':
            'tsm-get /bin/zsh => /home/demo/bin/backup.sh => '
            '/opt/tsm/bin/tsm',
        'secret': 'team/Api/Token',
        'decision': 'allow',
      },
      {
        'host': 'demo-host',
        'subject': 'exe /usr/local/bin/demo-tool',
        'secret': 'store primary',
        'decision': 'allow',
      },
      {
        'host': 'demo-host',
        'subject': 'exe /usr/bin/ssh',
        'secret': 'primary/Db/Main',
        'decision': 'never',
      },
      {
        'host': 'server1',
        'subject': 'exe /opt/app/bin/server',
        'secret': 'team/Api/Token',
        'decision': 'allow',
      },
    ]) {
      await admin.request('grants.add', {'grant': g});
    }
  });

  Future<List<Map<String, Object?>>> list([
    TomSecretsGrantFilter? filter,
  ]) async =>
      ((await admin.request('grants.list', {
                'filter': ?filter?.toJson(),
              }))['grants']!
              as List)
          .cast<Map<String, Object?>>();

  List<String> subjects(List<Map<String, Object?>> grants) =>
      [for (final g in grants) g['subject']! as String]..sort();

  test('the list names each grant\'s kind; a filter selects by kind, host, '
      'program, store, decision and use', () async {
    final all = await list();
    expect(all, hasLength(4));
    expect({
      for (final g in all) g['subject']: g['kind'],
    }, containsPair('exe /usr/bin/ssh', 'program'));
    expect(
      subjects(
        await list(
          const TomSecretsGrantFilter(kinds: {TomSecretsGrantKind.tsmGet}),
        ),
      ),
      [startsWith('tsm-get ')],
    );
    expect(
      subjects(await list(const TomSecretsGrantFilter(hosts: {'server1'}))),
      ['exe /opt/app/bin/server'],
    );
    expect(
      subjects(await list(const TomSecretsGrantFilter(program: '/usr/'))),
      ['exe /usr/bin/ssh', 'exe /usr/local/bin/demo-tool'],
    );
    expect(subjects(await list(const TomSecretsGrantFilter(store: 'team'))), [
      'exe /opt/app/bin/server',
      startsWith('tsm-get '),
    ]);
    expect(
      subjects(await list(const TomSecretsGrantFilter(decisions: {'never'}))),
      ['exe /usr/bin/ssh'],
    );
    expect(
      await list(const TomSecretsGrantFilter(neverUsed: true)),
      hasLength(4),
    );
    await expectLater(
      admin.request('grants.list', {
        'filter': {
          'kinds': ['nonsense'],
        },
      }),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.kind,
          'kind',
          'malformed',
        ),
      ),
    );
  });

  test('this device\'s record keeps its addresses; labels set with '
      'device.label; both select its grants', () async {
    final addresses = await tomSecretsLocalAddresses();
    final devices = ((await admin.request('pair.list'))['devices']! as List)
        .cast<Map<String, Object?>>();
    final own = devices.where((d) => d['device'] == 'demo-host').firstOrNull;
    if (addresses.isNotEmpty) {
      expect(own?['addresses'], addresses);
      final first = addresses.first;
      final range = first.contains(':') ? '$first/128' : '$first/32';
      expect(
        await list(TomSecretsGrantFilter(hostsIn: [range])),
        hasLength(3),
        reason: 'the grants of demo-host',
      );
    }
    await admin.request('device.label', {
      'device': 'demo-host',
      'labels': ['laptop', ' dev '],
    });
    expect(
      TomSecretsDeviceRecords(service.primary!).byDevice('demo-host')!.labels,
      ['dev', 'laptop'],
    );
    expect(
      await list(const TomSecretsGrantFilter(labels: {'dev'})),
      hasLength(3),
    );
    expect(await list(const TomSecretsGrantFilter(labels: {'prod'})), isEmpty);
    await expectLater(
      admin.request('device.label', {
        'device': 'nobody',
        'labels': ['x'],
      }),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.kind,
          'kind',
          'not_found',
        ),
      ),
    );
  });

  test('revokeMany: the selection revoked in one write, this host\'s at '
      'once, the other\'s left for its next refresh; audited', () async {
    final selected = await list(const TomSecretsGrantFilter(store: 'team'));
    expect(selected, hasLength(2));
    final answer = await admin.request('grants.revokeMany', {
      'grants': [
        for (final g in selected) {'host': g['host'], 'grantId': g['id']},
      ],
    });
    expect(answer['op'], 'grantsRevoked');
    final revoked = (answer['revoked']! as List).cast<Map>();
    expect(
      {for (final r in revoked) r['host']: r['delivered']},
      {'demo-host': true, 'server1': false},
    );
    expect(subjects(await list()), [
      'exe /usr/bin/ssh',
      'exe /usr/local/bin/demo-tool',
    ]);
    // The revocations are in the primary, signed.
    final group = TomSecretsGrantsGroup(service.primary!);
    expect(
      group.read('server1', TomSecretsSignedKind.revocation),
      hasLength(1),
    );
    expect(
      service.approvals!.grants.map((g) => g.subject),
      isNot(contains(startsWith('tsm-get '))),
    );
    final audit =
        (await admin.request('audit.query', {
              'from': DateTime.now()
                  .subtract(const Duration(hours: 1))
                  .toIso8601String(),
              'to': DateTime.now()
                  .add(const Duration(hours: 1))
                  .toIso8601String(),
            }))['records']!
            as List;
    final record = audit.cast<Map>().singleWhere(
      (r) => r['outcome'] == 'grants_revoke',
    );
    expect(record['refs'], hasLength(2));
    await expectLater(
      admin.request('grants.revokeMany', {'grants': <Object>[]}),
      throwsA(isA<TomSecretsAdminException>()),
    );
  });

  test('update: an allow grant turned into confirm, a never grant refused; '
      'the expiry renewed or shortened; another host\'s refused where this '
      'device does not approve for it', () async {
    final all = await list();
    Map<String, Object?> bySubject(String s) =>
        all.singleWhere((g) => g['subject'] == s);
    final tool = bySubject('exe /usr/local/bin/demo-tool');
    final ssh = bySubject('exe /usr/bin/ssh');
    final server = bySubject('exe /opt/app/bin/server');
    var answer = await admin.request('grants.update', {
      'grants': [
        for (final g in [tool, ssh, server])
          {'host': g['host'], 'grantId': g['id']},
      ],
      'decision': 'confirm',
    });
    expect(answer['updated'], [
      {'host': 'demo-host', 'grantId': tool['id'], 'delivered': true},
    ]);
    expect(
      {
        for (final r in (answer['refused']! as List).cast<Map>())
          r['grantId']: r['reason'],
      },
      {ssh['id']: 'never', server['id']: 'not_approver'},
    );
    final changed = (await list()).singleWhere((g) => g['id'] == tool['id']);
    expect(changed['decision'], 'confirm');
    expect(changed['accepted'], isTrue);
    expect(
      service.approvals!.grants.singleWhere((g) => g.id == tool['id']).decision,
      'confirm',
    );

    final soon = DateTime.now().toUtc().add(const Duration(days: 7));
    answer = await admin.request('grants.update', {
      'grants': [
        {'host': 'demo-host', 'grantId': tool['id']},
      ],
      'expires': soon.toIso8601String(),
    });
    expect(answer['updated'], hasLength(1));
    expect(
      await list(
        const TomSecretsGrantFilter(expiringWithin: Duration(days: 8)),
      ),
      [containsPair('id', tool['id'])],
    );
    await expectLater(
      admin.request('grants.update', {
        'grants': [
          {'host': 'demo-host', 'grantId': tool['id']},
        ],
        'expires': DateTime.now()
            .toUtc()
            .add(const Duration(days: 400))
            .toIso8601String(),
      }),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.kind,
          'kind',
          'malformed',
        ),
      ),
    );
    await expectLater(
      admin.request('grants.update', {
        'grants': [
          {'host': 'demo-host', 'grantId': tool['id']},
        ],
        'decision': 'allow',
      }),
      throwsA(isA<TomSecretsAdminException>()),
    );
  });

  test('a pinned grant whose program changed shows pinHolds false and is '
      'selected by pinBroken', () async {
    final dir = Directory.systemTemp.createTempSync('tsmpin');
    addTearDown(() => dir.deleteSync(recursive: true));
    final program = File('${dir.path}/tool')..writeAsStringSync('v1');
    final path = program.resolveSymbolicLinksSync();
    await admin.request('grants.add', {
      'grant': {
        'host': 'demo-host',
        'subject': 'exe $path',
        'secret': 'all',
        'decision': 'allow',
        'pin': 'hash',
      },
    });
    final id =
        (await list(TomSecretsGrantFilter(program: path))).single['id']!
            as String;
    // Not used yet: nothing recorded, nothing to tell.
    expect(
      (await list(
        TomSecretsGrantFilter(program: path),
      )).single.containsKey('pinHolds'),
      isFalse,
    );
    // Its first use recorded the program as it was.
    service.trust.pins[id] = tomSecretsPinnedState(
      path,
      TomSecretsFileHashes(),
      canWrite: tomSecretsUserCanWrite,
    )!;
    expect(
      (await list(TomSecretsGrantFilter(program: path))).single['pinHolds'],
      isTrue,
    );
    expect(await list(const TomSecretsGrantFilter(pinBroken: true)), isEmpty);
    program.writeAsStringSync('v2: changed');
    expect(
      (await list(const TomSecretsGrantFilter(pinBroken: true))).single['id'],
      id,
    );
  });
}
