// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Configuration entries (protocol.md 5.13, the feature `config`,
/// decision 106): a program the grants allow reads a `config` entry's plain
/// fields and version with no prompt, audited; an entry of another type is
/// refused (`not_config`) even under the grant, one holding a protected
/// value or an attachment too (`secret_field`); no grant or a never grant
/// refuses with no prompt; an edit is seen at the next read. This test
/// process is the program. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 3))
library;

import 'dart:io' show pid;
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
    demo = await Demo.create(
      team: (file) {
        final group = file.createGroup(
          parent: file.body.rootGroup,
          name: 'Publishing',
        );
        group.addEntry(
          KdbxEntry.create(file, group)
            ..setString(KdbxKeyCommon.TITLE, PlainValue('Publisher'))
            ..setString(TomSecretsEntryFields.type, PlainValue('config'))
            ..setString(const KdbxKey('name'), PlainValue('Demo Publisher'))
            ..setString(const KdbxKey('reverseDns'), PlainValue('org.example'))
            ..setString(const KdbxKey('npmScope'), PlainValue('@demo')),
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

  Future<void> grant(String secret, [String decision = 'allow']) async {
    final me = tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!);
    await admin.request('grants.add', {
      'grant': {
        'host': 'demo-host',
        'subject': me.kind == 'script'
            ? 'script ${me.interpreter} ${me.script}'
            : 'exe ${me.exe}',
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

  Future<void> edit(void Function(KdbxEntry e) change) =>
      service.editStore('team', (file) {
        change(
          file.body.rootGroup.getAllEntries().firstWhere(
            (e) => e.label == 'Publisher',
          ),
        );
      });

  test('a granted program reads the plain fields with no prompt, audited; an '
      'edit is seen at the next read', () async {
    await grant('store team');
    var asked = false;
    final sub = admin.events.listen((e) {
      if (e['op'] == 'approval_needed') asked = true;
    });
    addTearDown(sub.cancel);
    final c = await client();
    final got = await c.config(
      'team/Publishing/Publisher',
      purpose: 'demo: the publisher profile',
    );
    expect(asked, isFalse);
    expect(got.fields, {
      'name': 'Demo Publisher',
      'reverseDns': 'org.example',
      'npmScope': '@demo',
    });
    expect(got.store, 'team');
    await edit(
      (e) => e.setString(const KdbxKey('npmScope'), PlainValue('@demo2')),
    );
    final again = await c.config('team/Publishing/Publisher');
    expect(again.fields['npmScope'], '@demo2');
    expect(again.version, isNot(got.version));
    final records =
        ((await admin.request('audit.query', {
                  'from': DateTime.utc(2000).toIso8601String(),
                  'to': DateTime.utc(2100).toIso8601String(),
                }))['records']!
                as List)
            .cast<Map>();
    final reads = [
      for (final r in records)
        if (r['outcome'] == 'config') r,
    ];
    expect(reads, hasLength(2));
    expect(reads.first['refs'], ['team/Publishing/Publisher']);
    expect(reads.first['purpose'], 'demo: the publisher profile');
  });

  test('another type is refused under the grant; a config entry holding a '
      'secret is refused', () async {
    await grant('store team');
    final c = await client();
    await expectLater(c.config('team/Api/Token'), refused('not_config'));
    await edit(
      (e) => e.setString(
        const KdbxKey('token'),
        ProtectedValue.fromString('a secret'),
      ),
    );
    await expectLater(
      c.config('team/Publishing/Publisher'),
      refused('secret_field'),
    );
    await edit((e) {
      e.setString(const KdbxKey('token'), null);
      e.createBinary(
        isProtected: false,
        name: 'key.pem',
        bytes: Uint8List.fromList([1]),
      );
    });
    await expectLater(
      c.config('team/Publishing/Publisher'),
      refused('secret_field'),
    );
  });

  test('no grant or a never grant refuses with no prompt; malformed '
      'requests; a client without the feature', () async {
    var asked = false;
    final sub = admin.events.listen((e) {
      if (e['op'] == 'approval_needed') asked = true;
    });
    addTearDown(sub.cancel);
    final c = await client();
    await expectLater(
      c.config('team/Publishing/Publisher'),
      refused('not_granted'),
    );
    await grant('team/Publishing/Publisher', 'never');
    await expectLater(c.config('team/Publishing/Publisher'), refused('never'));
    expect(asked, isFalse);

    final raw = await RawClient.open(demo, demoTransport);
    await raw.hello(service, features: ['config']);
    for (final request in [
      {'ref': 'team/Publishing/Publisher#name'},
      {'ref': 7},
    ]) {
      final a = await raw.ask({'op': 'config.get', 'id': 1, ...request});
      expect(a['kind'], 'malformed', reason: '$request');
    }
    final plain = await RawClient.open(demo, demoTransport);
    await plain.hello(service);
    final a = await plain.ask({
      'op': 'config.get',
      'id': 2,
      'ref': 'team/Publishing/Publisher',
    });
    expect(a['kind'], 'unsupported');
  });
}
