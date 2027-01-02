// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Requested entries (protocol.md 5.11, the feature `requests`): a
/// program the grants allow requests an entry with named empty fields and
/// gets its reference and `tsm-entry:` link; `entry.state` reports each
/// field empty until it is filled (a value, a file field's attachment),
/// then set, never a value; a request again keeps the values; no grant,
/// or a never grant, refuses both with no prompt; the request is audited
/// with its purpose. This test process is the program. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 3))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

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
    demo = await Demo.create();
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

  Future<void> grant(String secret, String decision) async {
    final me = tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!);
    final subject = me.kind == 'script'
        ? 'script ${me.interpreter} ${me.script}'
        : 'exe ${me.exe}';
    await admin.request('grants.add', {
      'grant': {
        'host': 'demo-host',
        'subject': subject,
        'pin': 'off',
        'secret': secret,
        'decision': decision,
      },
    });
  }

  Matcher refused(String reason) => throwsA(
    isA<TomSecretsClientException>()
        .having((e) => e.kind, 'kind', TomSecretsErrorKind.denied)
        .having((e) => e.reason, 'reason', reason),
  );

  KdbxEntry entryAt(String path) => service.vaults.resolver!.stores
      .firstWhere((s) => s.name == 'team')
      .entries
      .firstWhere((e) => e.pathText == path)
      .entry;

  const fields = [
    TomSecretRequestedField(
      'Token',
      label: 'npm token',
      hint: 'npmjs.com > Access Tokens',
    ),
    TomSecretRequestedField(
      'service-account.json',
      kind: TomSecretRequestedFieldKind.file,
    ),
  ];

  test('a granted request: the entry with its fields empty, the link; state '
      'empty until filled, then set; never a value', () async {
    await grant('store team', 'allow');
    final c = await client();
    var asked = false;
    final sub = admin.events.listen((e) {
      if (e['op'] == 'approval_needed') asked = true;
    });
    addTearDown(sub.cancel);
    final r = await c.request(
      'team/Publish/Npm',
      fields: fields,
      purpose: 'demo: publish to npm',
    );
    expect(asked, isFalse, reason: 'no prompt');
    expect(r.ref, 'team/Publish/Npm');
    expect(r.existed, isFalse);
    expect(r.link, 'tsm-entry:team/~${r.uuid}');
    expect(tomSecretsEntryLinkReference(r.link), 'team/~${r.uuid}');
    final entry = entryAt('Publish/Npm');
    expect(TomSecretsEntryRequest.of(entry)!.purpose, 'demo: publish to npm');

    var state = await c.entryState('team/Publish/Npm');
    expect(state.fields, {'Token': false, 'service-account.json': false});
    expect(state.requested!.client, 'demo-deploy');
    expect(state.requested!.purpose, 'demo: publish to npm');

    // The user fills it in the app: the service's own edit stands in here.
    await service.editStore('team', (file) {
      final e = file.body.rootGroup.getAllEntries().firstWhere(
        (e) => tomSecretsUuidHex(e.uuid) == r.uuid,
      );
      e.setString(const KdbxKey('Token'), ProtectedValue.fromString('x'));
    });
    state = await c.entryState('team/Publish/Npm');
    expect(state.fields, {'Token': true, 'service-account.json': false});
    await service.editStore('team', (file) {
      final e = file.body.rootGroup.getAllEntries().firstWhere(
        (e) => tomSecretsUuidHex(e.uuid) == r.uuid,
      );
      e.createBinary(
        isProtected: true,
        name: 'service-account.json',
        bytes: Uint8List.fromList(utf8.encode('{"demo": true}')),
      );
    });
    state = await c.entryState('team/~${r.uuid}');
    expect(state.allSet, isTrue);

    // Requested again: the values kept.
    final again = await c.request(
      'team/Publish/Npm',
      fields: fields,
      purpose: 'demo: publish again',
    );
    expect(again.existed, isTrue);
    expect(again.uuid, r.uuid);
    expect((await c.entryState('team/Publish/Npm')).allSet, isTrue);

    // Audited with its purpose, never a value.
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
    final records = [
      for (final a in audit.cast<Map>())
        if (a['outcome'] == 'requested') a,
    ];
    expect(records, hasLength(2));
    expect(
      (records.first['refs'] as List).single,
      'entry.request team/Publish/Npm: demo: publish to npm',
    );
  });

  test('state names fields of an entry no program requested', () async {
    await grant('store team', 'allow');
    final c = await client();
    final state = await c.entryState(
      'team/Api/Token',
      fields: ['Password', 'UserName'],
    );
    expect(state.fields, {'Password': true, 'UserName': false});
    expect(state.requested, isNull);
  });

  test('no grant, or a never grant, refuses both with no prompt', () async {
    final c = await client();
    var asked = false;
    final sub = admin.events.listen((e) {
      if (e['op'] == 'approval_needed') asked = true;
    });
    addTearDown(sub.cancel);
    await expectLater(
      c.request('team/Publish/Npm', fields: fields, purpose: 'p'),
      refused('not_granted'),
    );
    await expectLater(c.entryState('team/Api/Token'), refused('not_granted'));
    await grant('team/Publish/Pypi', 'never');
    await expectLater(
      c.request('team/Publish/Pypi', fields: fields, purpose: 'p'),
      refused('never'),
    );
    expect(asked, isFalse);
    expect(
      service.vaults.resolver!.stores
          .firstWhere((s) => s.name == 'team')
          .entries
          .where((e) => e.pathText.startsWith('Publish/')),
      isEmpty,
    );
  });

  test(
    'malformed requests and a client that did not name the feature',
    () async {
      await grant('store team', 'allow');
      final raw = await RawClient.open(demo, demoTransport);
      expect(
        (await raw.hello(service, features: ['requests']))['op'],
        'welcome',
      );
      for (final (request, reason) in [
        (
          {
            'ref': 'team/A#Password',
            'fields': [
              {'name': 'T'},
            ],
          },
          'ref',
        ),
        ({'ref': 'team/A', 'fields': <Object>[]}, 'fields'),
        (
          {
            'ref': 'team/A',
            'fields': [
              {'name': 'Title'},
            ],
          },
          'fields',
        ),
        (
          {
            'ref': 'team/A',
            'fields': [
              {'name': 'a/b', 'kind': 'file'},
            ],
          },
          'fields',
        ),
        (
          {
            'ref': 'team/tsm.grants/A',
            'fields': [
              {'name': 'T'},
            ],
          },
          'path',
        ),
      ]) {
        final a = await raw.ask({
          'op': 'entry.request',
          'id': 1,
          'purpose': 'p',
          ...request,
        });
        expect(a['kind'], 'malformed', reason: '$request');
        expect((a['details']! as Map)['reason'], reason, reason: '$request');
      }
      final missing = await raw.ask({
        'op': 'entry.state',
        'id': 2,
        'ref': 'team/Nothing/Here',
      });
      expect(missing['kind'], 'not_found');

      final plain = await RawClient.open(demo, demoTransport);
      await plain.hello(service);
      final a = await plain.ask({
        'op': 'entry.state',
        'id': 1,
        'ref': 'team/Api/Token',
      });
      expect(a['kind'], 'unsupported');
    },
  );
}
