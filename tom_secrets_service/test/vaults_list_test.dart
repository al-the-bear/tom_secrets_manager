// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The vault listing (protocol.md 5.14, the feature `vaults`,
/// decision 107): a client holding a grant gets the stores this device
/// serves with their kinds, environments and the device's security
/// profile, no entry and no value, with no prompt; audited; a client
/// without a grant is refused; a client without the feature is refused.
/// This test process is the program. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 3))
library;

import 'dart:convert';
import 'dart:io' show pid;

import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/raw_client.dart';
import 'support/setup.dart';

void main() {
  late Demo demo;
  late TomSecretsService service;
  late TomSecretsAdminClient admin;

  setUp(() async {
    demo = await Demo.create(
      team: (file) {
        final db = file.createGroup(parent: file.body.rootGroup, name: 'Db');
        final prod = file.createGroup(parent: db, name: '@env:prod');
        prod.addEntry(
          KdbxEntry.create(file, prod)
            ..setString(KdbxKeyCommon.TITLE, PlainValue('Main'))
            ..setString(
              KdbxKeyCommon.PASSWORD,
              ProtectedValue.fromString('demo-prod-pw'),
            ),
        );
        final stage = file.createGroup(parent: db, name: '@env:integration');
        stage.addEntry(
          KdbxEntry.create(file, stage)
            ..setString(KdbxKeyCommon.TITLE, PlainValue('Main'))
            ..setString(
              KdbxKeyCommon.PASSWORD,
              ProtectedValue.fromString('demo-int-pw'),
            ),
        );
      },
    );
    service = await demo.start(policy: null);
    admin = await TomSecretsAdminClient.connect(demo.runtime(), demo.adminKey);
    addTearDown(admin.close);
    addTearDown(service.stop);
    await admin.unlock(primaryPassword);
    await admin.request('subscribe');
  });

  Future<TomSecretsClient> client() async {
    final c = await TomSecretsClient.connect(
      clientName: 'demo-deploy',
      environment: demo.clientEnvironment(),
    );
    addTearDown(c.close);
    return c;
  }

  Future<void> grant(String secret) async {
    final me = tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!);
    await admin.request('grants.add', {
      'grant': {
        'host': 'demo-host',
        'subject': me.kind == 'script'
            ? 'script ${me.interpreter} ${me.script}'
            : 'exe ${me.exe}',
        'pin': 'off',
        'secret': secret,
        'decision': 'allow',
      },
    });
  }

  test('a client holding a grant gets the stores, kinds, environments and '
      'profile, no entry and no value, no prompt; audited', () async {
    await grant('store team');
    var asked = false;
    final sub = admin.events.listen((e) {
      if (e['op'] == 'approval_needed') asked = true;
    });
    addTearDown(sub.cancel);
    final c = await client();
    final vaults = await c.vaults();
    expect(asked, isFalse);
    expect(vaults.map((v) => v.store), ['primary', 'team']);
    final team = vaults.last;
    expect(team.kind, 'personal');
    expect(team.dimensions, {
      'env': ['integration', 'prod'],
    });
    expect(team.securityProfile, 'production');
    expect(vaults.first.dimensions, isEmpty);

    final raw = await RawClient.open(demo, demoTransport);
    await raw.hello(service, features: ['vaults']);
    final answer = await raw.ask({'op': 'vaults.list', 'id': 1});
    final text = jsonEncode(answer);
    for (final secret in ['demo-prod-pw', 'demo-api-token', 'Main']) {
      expect(text, isNot(contains(secret)));
    }
    final records =
        ((await admin.request('audit.query', {
                  'from': DateTime.utc(2000).toIso8601String(),
                  'to': DateTime.utc(2100).toIso8601String(),
                }))['records']!
                as List)
            .cast<Map>();
    expect(records.where((r) => r['outcome'] == 'vaults'), hasLength(2));
  });

  test('no grant: refused, no prompt; a client without the feature', () async {
    final c = await client();
    await expectLater(
      c.vaults(),
      throwsA(
        isA<TomSecretsClientException>()
            .having((e) => e.kind, 'kind', TomSecretsErrorKind.denied)
            .having((e) => e.reason, 'reason', 'not_granted'),
      ),
    );
    final plain = await RawClient.open(demo, demoTransport);
    await plain.hello(service);
    final a = await plain.ask({'op': 'vaults.list', 'id': 2});
    expect(a['kind'], 'unsupported');
  });
}
