// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Fingerprints of values (protocol.md 5.12, the feature
/// `fingerprints`, decision 105): a program the grants allow gets each
/// value's keyed hash in a context with the entry's version, and whether a
/// copy is the value, compared inside the service; the vault's key is made
/// once and kept in the vault; a changed value changes both; no answer
/// carries a value or the key; no grant prompts as a value request does,
/// the prompt and the audit naming the context; malformed contexts and
/// candidates, derived credentials and a client without the feature are
/// refused. This test process is the program. Demo data only.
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

  TomSecretsStore team() =>
      service.vaults.resolver!.stores.firstWhere((s) => s.name == 'team');

  const context = 'deploy:shop/prod';

  test('fingerprints with versions and a comparison under a grant, no '
      'prompt; the key made once in the vault; a changed value changes '
      'both', () async {
    await grant('store team');
    await grant('store primary');
    var asked = false;
    final sub = admin.events.listen((e) {
      if (e['op'] == 'approval_needed') asked = true;
    });
    addTearDown(sub.cancel);
    final c = await client();
    expect(tomSecretsFingerprintKeyOf(team().file), isNull);

    final got = await c.fingerprints(
      [
        const TomSecretRequest('team/Api/Token'),
        const TomSecretRequest('primary/Db/Main'),
      ],
      context: context,
      purpose: 'demo: drift of the prod copies',
    );
    expect(asked, isFalse);
    final key = tomSecretsFingerprintKeyOf(team().file)!;
    final token = got.first.value!;
    expect(
      token.fingerprint,
      tomSecretsFingerprint(key, context, utf8.encode('demo-api-token')),
    );
    expect(token.store, 'team');
    expect(token.version.revision, isNotEmpty);
    expect(got.last.value!.store, 'primary');
    // The same again: the key was kept.
    final again = await c.fingerprints([
      const TomSecretRequest('team/Api/Token'),
    ], context: context);
    expect(again.single.value!.fingerprint, token.fingerprint);
    expect(tomSecretsFingerprintKeyOf(team().file), key);
    // Another context: an unrelated fingerprint.
    final other = await c.fingerprints([
      const TomSecretRequest('team/Api/Token'),
    ], context: 'deploy:shop/dev');
    expect(other.single.value!.fingerprint, isNot(token.fingerprint));

    // The copy compared inside the service.
    var cmp = await c.compareFingerprint(
      'team/Api/Token',
      context: context,
      candidate: 'demo-api-token',
    );
    expect(cmp.same, isTrue);
    expect(cmp.fingerprint.fingerprint, token.fingerprint);
    cmp = await c.compareFingerprint(
      'team/Api/Token',
      context: context,
      candidate: utf8.encode('changed on the platform'),
    );
    expect(cmp.same, isFalse);

    // The vault's value changes: the fingerprint and the version move, the
    // old copy now differs.
    await service.editStore('team', (file) {
      file.body.rootGroup
          .getAllEntries()
          .firstWhere((e) => e.label == 'Token')
          .setString(
            KdbxKeyCommon.PASSWORD,
            ProtectedValue.fromString('demo-api-token-2'),
          );
    });
    final moved = (await c.fingerprints([
      const TomSecretRequest('team/Api/Token'),
    ], context: context)).single.value!;
    expect(moved.fingerprint, isNot(token.fingerprint));
    expect(moved.version, isNot(token.version));
    cmp = await c.compareFingerprint(
      'team/Api/Token',
      context: context,
      candidate: 'demo-api-token',
    );
    expect(cmp.same, isFalse, reason: 'the copy is stale');

    // Audited as reads with the context; the purpose kept.
    final records =
        ((await admin.request('audit.query', {
                  'from': DateTime.utc(2000).toIso8601String(),
                  'to': DateTime.utc(2100).toIso8601String(),
                }))['records']!
                as List)
            .cast<Map>();
    final fingerprinted = [
      for (final r in records)
        if (r['fingerprint'] is Map) r,
    ];
    expect(fingerprinted, isNotEmpty);
    expect(fingerprinted.first['fingerprint'], {'context': context});
    expect(fingerprinted.first['purpose'], 'demo: drift of the prod copies');
    expect(
      fingerprinted.where((r) => (r['fingerprint'] as Map)['compare'] == true),
      isNotEmpty,
    );
  });

  test('no answer carries a value or the key', () async {
    await grant('store team');
    final raw = await RawClient.open(demo, demoTransport);
    await raw.hello(service, features: ['fingerprints']);
    final a = await raw.ask({
      'op': 'fingerprint',
      'id': 1,
      'refs': [
        {'ref': 'team/Api/Token'},
      ],
      'context': context,
    });
    expect(a['op'], 'fingerprints');
    final b = await raw.ask({
      'op': 'fingerprint.compare',
      'id': 2,
      'ref': 'team/Api/Token',
      'context': context,
      'candidate': 'demo-api-token',
    });
    expect(b['op'], 'fingerprint.compared');
    expect(b['same'], isTrue);
    final key = base64.encode(tomSecretsFingerprintKeyOf(team().file)!);
    for (final answer in [a, b]) {
      final text = jsonEncode(answer);
      expect(text, isNot(contains('demo-api-token')));
      expect(text, isNot(contains(key)));
      expect(answer.keys, isNot(contains('value')));
    }
  });

  test('no grant: refused as a value request is, its prompt naming the '
      'context; malformed contexts and candidates; a client without the '
      'feature', () async {
    final needed = admin.events.firstWhere((e) => e['op'] == 'approval_needed');
    final c = await client();
    final got = await c.fingerprints(
      [const TomSecretRequest('team/Api/Token')],
      context: context,
      wait: false,
    );
    expect(got.single.error!.reason, 'approval_needed');
    final event = await needed;
    expect(event['fingerprint'], {'context': context});
    expect(event['refs'], ['team/Api/Token']);

    await grant('store team');
    final raw = await RawClient.open(demo, demoTransport);
    await raw.hello(service, features: ['fingerprints']);
    for (final (request, reason) in [
      ({'context': ''}, 'context'),
      ({'context': 'a\nb'}, 'context'),
      ({'context': 'x' * 257}, 'context'),
      ({'context': context, 'candidate': 7}, 'candidate'),
      (
        {'context': context, 'candidate': '***', 'encoding': 'base64'},
        'candidate',
      ),
      ({'context': context, 'candidate': 'x', 'encoding': 'hex'}, 'candidate'),
    ]) {
      final a = await raw.ask({
        'op': 'fingerprint.compare',
        'id': 3,
        'ref': 'team/Api/Token',
        'candidate': 'x',
        ...request,
      });
      expect(a['kind'], 'malformed', reason: '$request');
      expect((a['details']! as Map)['reason'], reason, reason: '$request');
    }
    final plain = await RawClient.open(demo, demoTransport);
    await plain.hello(service);
    final a = await plain.ask({
      'op': 'fingerprint',
      'id': 4,
      'refs': [
        {'ref': 'team/Api/Token'},
      ],
      'context': context,
    });
    expect(a['kind'], 'unsupported');
  });

  test('a derived credential has no fingerprint', () async {
    await service.editStore('team', (file) {
      final group = file.createGroup(
        parent: file.body.rootGroup,
        name: 'Cloud',
      );
      final e = KdbxEntry.create(file, group)
        ..setString(KdbxKeyCommon.TITLE, PlainValue('AWS source'))
        ..setString(KdbxKeyCommon.USER_NAME, PlainValue('AKIADEMO'))
        ..setString(
          KdbxKeyCommon.PASSWORD,
          ProtectedValue.fromString('demo-secret'),
        )
        ..setString(TomSecretsDeriveFields.kind, PlainValue('aws'));
      group.addEntry(e);
    });
    await grant('store team');
    final c = await client();
    final got = await c.fingerprints([
      const TomSecretRequest('team/Cloud/AWS source'),
    ], context: context);
    expect(got.single.error!.kind, TomSecretsErrorKind.unsupported);
    expect(got.single.error!.reason, 'derived');
  });
}
