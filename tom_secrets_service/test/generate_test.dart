// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Generated entries (protocol.md 5.10, the feature `generate`):
/// a program has the service make an entry's value and receives only its
/// reference and a key pair's public half. An approver confirms each
/// generation (once or never, no lasting grant), a `never` grant refuses,
/// and in a development vault on a development profile the program's grant
/// decides it without a prompt; an existing entry is refused unless
/// `replace`, which keeps the old value in the history; `get` reads the
/// value afterwards; every generation is audited with its purpose. This test
/// process is the program. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 3))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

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
  });

  /// Starts the service with its own approvals; [development] makes the
  /// team vault a development vault and [profile] sets this device's
  /// security profile.
  Future<void> start({bool development = false, String? profile}) async {
    if (development) {
      final credentials = Credentials(ProtectedValue.fromString(teamPassword));
      final file = await KdbxFormat().read(
        await File(demo.teamPath).readAsBytes(),
        credentials,
      );
      TomSecretsMetadata(
        store: 'team',
        kind: TomSecretsVaultKind.development,
      ).writeTo(file);
      await File(demo.teamPath).writeAsBytes(await file.save());
    }
    service = await demo.start(policy: null);
    admin = await TomSecretsAdminClient.connect(demo.runtime(), demo.adminKey);
    addTearDown(admin.close);
    addTearDown(service.stop);
    await admin.unlock(primaryPassword);
    if (profile != null) {
      await admin.requestSealed(
        'device.profile',
        fields: {'device': service.trust.device, 'profile': profile},
        sealed: {'password': utf8.encode(primaryPassword)},
      );
    }
    await admin.request('subscribe');
  }

  Future<TomSecretsClient> client() async {
    final c = await TomSecretsClient.connect(
      clientName: 'demo-deploy',
      environment: demo.clientEnvironment(),
    );
    addTearDown(c.close);
    return c;
  }

  /// This process's grant of [secret] with [decision].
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

  /// Answers the next prompt with [decision]; answers the event.
  Future<Map<String, Object?>> answerNext(String decision) async {
    final event = await admin.events.firstWhere(
      (e) => e['op'] == 'approval_needed',
    );
    await admin.request('approve', {
      'approvalId': event['approvalId'],
      'decision': decision,
      'secret': 'ref',
    });
    return event;
  }

  KdbxEntry? entryAt(String store, String path, {bool overlay = false}) =>
      service.vaults.resolver!.stores
          .firstWhere((s) => s.name == store)
          .entries
          .where((e) => e.pathText == path && e.isOverlay == overlay)
          .firstOrNull
          ?.entry;

  Matcher refused(TomSecretsErrorKind kind, String reason) => throwsA(
    isA<TomSecretsClientException>()
        .having((e) => e.kind, 'kind', kind)
        .having((e) => e.reason, 'reason', reason),
  );

  test('welcome offers generate; a confirmed key pair answers its public '
      'half only, get reads the private key afterwards', () async {
    await start();
    final c = await client();
    final prompt = answerNext('once');
    final made = c.generate(
      'team/Signing/Release key',
      kind: 'ed25519',
      purpose: 'demo: the release signing key',
    );
    final event = await prompt;
    expect(event['confirmOnly'], isTrue);
    expect(event['generate'], {
      'ref': 'team/Signing/Release key',
      'store': 'team',
      'path': 'Signing/Release key',
      'kind': 'ed25519',
      'purpose': 'demo: the release signing key',
      'replace': false,
    });
    expect(event['refs'], ['team/Signing/Release key']);
    final g = await made;
    expect(c.welcome!.features, contains('generate'));
    expect(g.ref, 'team/Signing/Release key');
    expect(g.store, 'team');
    expect(g.replaced, isFalse);
    expect(g.publicHalf!.format, 'spki-pem');
    expect(g.publicHalf!.value, contains('BEGIN PUBLIC KEY'));
    final entry = entryAt('team', 'Signing/Release key')!;
    expect(tomSecretsUuidHex(entry.uuid), g.uuid);
    expect(
      entry.getString(tomSecretsPublicKeyField)!.getText(),
      g.publicHalf!.value,
    );
    // The file on disk holds it too: the service wrote the vault.
    final onDisk = await KdbxFormat().read(
      await File(demo.teamPath).readAsBytes(),
      Credentials(ProtectedValue.fromString(teamPassword)),
    );
    expect(
      onDisk.body.rootGroup.getAllEntries().map((e) => e.label),
      contains('Release key'),
    );
    // Reading it is a value request, decided as any other.
    final reading = answerNext('once');
    final value = c.get('team/Signing/Release key');
    await reading;
    expect((await value).text, startsWith('-----BEGIN PRIVATE KEY-----'));
    // Audited with its purpose, never the value.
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
    final record = audit.cast<Map>().lastWhere(
      (r) => '${(r['refs'] as List).firstOrNull}'.startsWith('generate'),
    );
    expect(record['outcome'], 'generated');
    expect(
      (record['refs'] as List).single,
      'generate ed25519 team/Signing/Release key: '
      'demo: the release signing key',
    );
    expect(record['entries'], [g.uuid]);
    expect(jsonEncode(record), isNot(contains('PRIVATE')));
  });

  test('never at the prompt writes nothing; a never grant refuses without '
      'asking', () async {
    await start();
    final c = await client();
    final prompt = answerNext('never');
    await expectLater(
      c.generate('team/Db/Password', kind: 'password', purpose: 'demo'),
      refused(TomSecretsErrorKind.denied, 'refused'),
    );
    await prompt;
    expect(entryAt('team', 'Db/Password'), isNull);
    await grant('team/Db/Other', 'never');
    var asked = false;
    final sub = admin.events.listen((e) {
      if (e['op'] == 'approval_needed') asked = true;
    });
    addTearDown(sub.cancel);
    await expectLater(
      c.generate('team/Db/Other', kind: 'password', purpose: 'demo'),
      refused(TomSecretsErrorKind.denied, 'never'),
    );
    expect(asked, isFalse);
  });

  test('an existing entry: exists without replace, no prompt; replace makes '
      'a new value and keeps the old one in the history', () async {
    await start();
    final c = await client();
    await expectLater(
      c.generate('team/Api/Token', kind: 'random', purpose: 'demo'),
      refused(TomSecretsErrorKind.denied, 'exists'),
    );
    final prompt = answerNext('once');
    final made = c.generate(
      'team/Api/Token',
      kind: 'random',
      purpose: 'demo: rotation',
      params: {'encoding': 'hex', 'bytes': 24},
      replace: true,
    );
    expect((await prompt)['generate'], containsPair('replace', true));
    final g = await made;
    expect(g.replaced, isTrue);
    expect(g.publicHalf, isNull);
    final entry = entryAt('team', 'Api/Token')!;
    expect(
      entry.getString(KdbxKeyCommon.PASSWORD)!.getText(),
      matches(r'^[0-9a-f]{48}$'),
    );
    expect(
      entry.history.map((h) => h.getString(KdbxKeyCommon.PASSWORD)?.getText()),
      contains('demo-api-token'),
    );
  });

  test('dimensions make the overlay; its reference names them', () async {
    await start();
    final c = await client();
    final prompt = answerNext('once');
    final made = c.generate(
      'team/App/Db',
      kind: 'password',
      purpose: 'demo',
      dimensions: {'env': 'prod'},
    );
    expect(
      (await prompt)['generate'],
      containsPair('dimensions', {'env': 'prod'}),
    );
    final g = await made;
    expect(g.ref, '[env:prod]team/App/Db');
    expect(entryAt('team', 'App/Db', overlay: true), isNotNull);
  });

  test('a development vault on a development profile: the grant decides, no '
      'prompt; on production the same grant is confirmed', () async {
    await start(development: true, profile: 'dev-workstation');
    await grant('team/Dev/Jwt', 'allow');
    final c = await client();
    var asked = false;
    final sub = admin.events.listen((e) {
      if (e['op'] == 'approval_needed') asked = true;
    });
    addTearDown(sub.cancel);
    final g = await c.generate(
      'team/Dev/Jwt',
      kind: 'ec',
      purpose: 'demo: the JWT key',
      params: {'curve': 'P-384'},
    );
    expect(asked, isFalse);
    expect(g.publicHalf!.format, 'spki-pem');
    // A reference no grant covers is confirmed even there.
    final prompt = answerNext('once');
    final other = c.generate('team/Dev/Other', kind: 'password', purpose: 'p');
    await prompt;
    await other;

    await admin.requestSealed(
      'device.profile',
      fields: {'device': service.trust.device, 'profile': 'production'},
      sealed: {'password': utf8.encode(primaryPassword)},
    );
    await grant('team/Dev/Prod', 'allow');
    final confirmed = answerNext('once');
    final made = c.generate('team/Dev/Prod', kind: 'password', purpose: 'p');
    expect((await confirmed)['generate'], containsPair('kind', 'password'));
    await made;
  });

  test('wait false: approval_needed at once, no prompt', () async {
    await start();
    final c = await client();
    var asked = false;
    final sub = admin.events.listen((e) {
      if (e['op'] == 'approval_needed') asked = true;
    });
    addTearDown(sub.cancel);
    await expectLater(
      c.generate('team/Db/X', kind: 'password', purpose: 'p', wait: false),
      refused(TomSecretsErrorKind.denied, 'approval_needed'),
    );
    expect(asked, isFalse);
    expect(entryAt('team', 'Db/X'), isNull);
  });

  test(
    'malformed requests and a client that did not name the feature',
    () async {
      await start();
      final raw = await RawClient.open(demo, demoTransport);
      expect(
        (await raw.hello(service, features: ['generate']))['op'],
        'welcome',
      );
      Future<Map<String, Object?>> ask(Map<String, Object?> m) async {
        raw.send({'op': 'generate', 'id': 1, 'purpose': 'p', ...m});
        while (true) {
          final a = await raw.next();
          if (a['op'] != 'progress') return a;
        }
      }

      for (final (request, reason) in [
        ({'ref': 'team/A#UserName', 'kind': 'password'}, 'ref'),
        ({'ref': 'db.main', 'kind': 'password'}, 'ref'),
        ({'ref': 'team/A', 'kind': 'dsa'}, 'kind'),
        (
          {
            'ref': 'team/A',
            'kind': 'rsa',
            'params': {'bits': 1024},
          },
          'params',
        ),
        ({'ref': 'team/tsm.grants/A', 'kind': 'password'}, 'path'),
        ({'ref': 'team/A', 'kind': 'password', 'purpose': ''}, 'purpose'),
      ]) {
        final a = await ask(request);
        expect(a['kind'], 'malformed', reason: '$request');
        expect((a['details']! as Map)['reason'], reason, reason: '$request');
      }
      final unknown = await ask({'ref': 'nowhere/A', 'kind': 'password'});
      expect(unknown['kind'], 'not_found');

      final plain = await RawClient.open(demo, demoTransport);
      await plain.hello(service);
      plain.send({
        'op': 'generate',
        'id': 1,
        'ref': 'team/A',
        'kind': 'password',
        'purpose': 'p',
      });
      final a = await plain.next();
      expect(a['kind'], 'unsupported');
    },
  );
}
