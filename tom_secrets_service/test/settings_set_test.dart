// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// `settings.set` from an admin other than the app (`tsm`, protocol.md
/// 6.3): taken only with the master password, sealed under the bundle key
/// and compared with the primary's keys (a wrong one counts as an
/// authentication failure), or on a connection that claimed the service;
/// a served store the primary does not list is refused with the reason.
/// The app's executable needs no password. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

void main() {
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;
  late Demo demo;
  late TomSecretsService service;

  setUp(() async {
    demo = await Demo.create();
    // This process is an admin, but not the app: as tsm is.
    service = await demo.start(
      transport: transport,
      adminExecutables: {tomSecretsProcessInfo(pid)!.exe},
      authDelay: (_) => Duration.zero,
    );
  });

  Future<TomSecretsAdminClient> admin() async {
    final client = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(client.close);
    return client;
  }

  Matcher refused(String kind, String reason) => throwsA(
    isA<TomSecretsAdminException>()
        .having((e) => e.kind, 'kind', kind)
        .having((e) => e.details['reason'], 'reason', reason),
  );

  Future<Map<String, Object?>> device(TomSecretsAdminClient a) async =>
      ((await a.request('settings.get'))['device']! as Map)
          .cast<String, Object?>();

  test('without the master password, or with a wrong one, nothing is '
      'written; with it the settings are', () async {
    final a = await admin();
    await a.unlock(primaryPassword);
    final changed = {...await device(a), 'refreshMinutes': 17};

    await expectLater(
      a.request('settings.set', {'device': changed}),
      refused('denied', 'password_needed'),
    );
    await expectLater(
      a.requestSealed(
        'settings.set',
        fields: {'device': changed},
        sealed: {'password': utf8.encode('not-the-password')},
      ),
      refused('denied', 'bad_password'),
    );
    expect(service.settings.refreshMinutes, isNot(17));

    final answer = await a.requestSealed(
      'settings.set',
      fields: {'device': changed},
      sealed: {'password': utf8.encode(primaryPassword)},
    );
    expect(answer['op'], 'ok');
    expect(service.settings.refreshMinutes, 17);
    expect((await device(a))['refreshMinutes'], 17);
  });

  test('a connection that claimed the service proved the password', () async {
    final first = await admin();
    await first.unlock(primaryPassword);
    final settings = {...await device(first), 'refreshMinutes': 23};
    await first.close();
    final (claimed, _) = await TomSecretsAdminClient.claim(
      demo.runtime(transport),
      password: primaryPassword,
    );
    addTearDown(claimed.close);
    await claimed.request('settings.set', {'device': settings});
    expect(service.settings.refreshMinutes, 23);
  });

  test('a served store the primary does not list is refused with the '
      'reason; a wrong value too', () async {
    final a = await admin();
    await a.unlock(primaryPassword);
    final now = await device(a);
    Future<void> set(Map<String, Object?> d) => a.requestSealed(
      'settings.set',
      fields: {'device': d},
      sealed: {'password': utf8.encode(primaryPassword)},
    );
    await expectLater(
      set({
        ...now,
        'servedStores': ['primary', 'nowhere'],
      }),
      refused('not_found', 'store'),
    );
    await expectLater(
      set({...now, 'refreshMinutes': 'often'}),
      refused('malformed', 'settings'),
    );
    await set({
      ...now,
      'servedStores': ['primary'],
    });
    expect(service.settings.servedStores, ['primary']);
  });
}
