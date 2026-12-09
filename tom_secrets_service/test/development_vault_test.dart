// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Development vaults (protocol.md 7.1, 7.3): the `team` vault made a
/// `development` vault, whose secrets are served under the checks its
/// metadata relaxes; the primary stays a personal vault. Each relaxation is
/// tested on and off: injection variables, the folder pin, no pin by
/// default, the `tsm run` command pin, the prompts' limits and wait; a
/// request that also names a primary secret is decided strictly; a server
/// serves a development vault only when `servedStores` names it. Demo data
/// and scratch folders only.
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

/// This process measured as is, then with the fields the test sets: a
/// script run by an interpreter, the service's own `tsm`, injection
/// variables.
final class _As implements TomSecretsPeerMeasurer {
  List<String>? injection;
  String? script;
  String? exe;
  List<String>? args;
  final TomSecretsPeerMeasurer inner = TomSecretsSystemPeerMeasurer();

  @override
  Future<TomSecretsPeerMeasurement> measure(Socket socket) async {
    final m = await inner.measure(socket);
    if (m is! TomSecretsPeerMeasured) return m;
    final i = m.identity.toJson();
    final s = script;
    return TomSecretsPeerMeasured(
      TomSecretsIdentity.fromJson({
        ...i,
        if (s != null) ...{
          'kind': 'script',
          'interpreter': i['exe'],
          'script': s,
        },
        'exe': ?exe,
        'args': ?args,
        'injection': ?injection,
      }),
      binding: m.binding,
    );
  }
}

/// Makes the team vault of [demo] a development vault relaxing
/// [relaxations] (null: the defaults), with three more entries.
Future<void> _makeDevelopment(
  Demo demo, [
  Set<TomSecretsDevelopmentRelaxation>? relaxations,
]) async {
  final credentials = Credentials(ProtectedValue.fromString(teamPassword));
  final file = await KdbxFormat().read(
    await File(demo.teamPath).readAsBytes(),
    credentials,
  );
  TomSecretsMetadata(
    store: 'team',
    kind: TomSecretsVaultKind.development,
    development: relaxations,
  ).writeTo(file);
  for (final n in ['Two', 'Three', 'Four']) {
    addDemoEntry(file, ['Api'], n, 'demo-$n');
  }
  await File(demo.teamPath).writeAsBytes(await file.save());
}

void main() {
  late Demo demo;
  late _As peer;
  late TomSecretsService service;
  late TomSecretsAdminClient admin;

  setUp(() async {
    demo = await Demo.create();
    peer = _As();
  });

  Future<void> start({
    Set<TomSecretsDevelopmentRelaxation>? relaxations,
    bool approvals = true,
    String? profile = 'dev-workstation',
  }) async {
    await _makeDevelopment(demo, relaxations);
    service = await demo.start(
      policy: approvals ? null : const AllowAllPolicy(),
      peerMeasurer: peer,
    );
    admin = await TomSecretsAdminClient.connect(demo.runtime(), demo.adminKey);
    addTearDown(admin.close);
    await admin.unlock(primaryPassword);
    // The relaxations reach a device of a development profile only
    // (protocol.md 6.12).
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
      clientName: 'demo-dev',
      environment: demo.clientEnvironment(),
    );
    addTearDown(c.close);
    return c;
  }

  Future<void> settings(Map<String, Object?> changes) async {
    final container = service.deviceContainer!;
    await container.write(
      TomSecretsDeviceSettings.fromJson({
        ...container.settings.toJson(),
        ...changes,
      }),
    );
  }

  Matcher refused(String reason) => throwsA(
    isA<TomSecretsClientException>().having((e) => e.reason, 'reason', reason),
  );

  /// Answers the next prompt [decision] for [secret], with [pin].
  Future<Map<String, Object?>> answerNext(
    String decision, {
    String secret = 'ref',
    String? pin,
  }) async {
    final event = await admin.events.firstWhere(
      (e) => e['op'] == 'approval_needed',
    );
    await admin.request('approve', {
      'approvalId': event['approvalId'],
      'decision': decision,
      'secret': secret,
      'pin': ?pin,
    });
    return event;
  }

  test('settings.get names the open development vaults, for the alerts an '
      'approver computes (protocol.md 7.8)', () async {
    await start(profile: null);
    final answer = await admin.request('settings.get');
    expect(answer['stores'], ['primary', 'team']);
    expect(answer['development'], ['team']);
  });

  group('injection variables', () {
    test('relaxed by default: a development secret is served to a program '
        'carrying one; a primary secret, or a request mixing both, is '
        'refused', () async {
      peer.injection = ['NODE_OPTIONS'];
      await start(approvals: false);
      final c = await client();
      expect((await c.get('team/Api/Token')).text, 'demo-api-token');
      await expectLater(c.get('primary/Db/Main'), refused('injected'));
      await expectLater(
        c.getMany(const [
          TomSecretRequest('team/Api/Token'),
          TomSecretRequest('primary/Db/Main'),
        ]),
        refused('injected'),
      );
    });

    test('a development vault relaxing none refuses it', () async {
      peer.injection = ['NODE_OPTIONS'];
      await start(approvals: false, relaxations: const {});
      final c = await client();
      await expectLater(c.get('team/Api/Token'), refused('injected'));
    });
  });

  group('the folder pin', () {
    late Directory folder;

    setUp(() {
      folder = Directory.systemTemp.createTempSync('tsmdev');
      addTearDown(() => folder.deleteSync(recursive: true));
      final script = File('${folder.path}/app.py')..writeAsStringSync('x=1');
      peer.script = script.resolveSymbolicLinksSync();
    });

    test('relaxed by default: a file planted beside the program asks again '
        'for a primary secret, not for a development secret', () async {
      await start();
      final c = await client();
      final first = c.get('team/Api/Token');
      await answerNext('always', secret: 'all', pin: 'hash');
      expect((await first).text, 'demo-api-token');
      // The grant covers both vaults while the folder is as it was.
      expect((await c.get('primary/Db/Main')).text, 'demo-db-pw');
      File('${folder.path}/json.py').writeAsStringSync('planted');
      expect((await c.get('team/Api/Token')).text, 'demo-api-token');
      // The expectation is attached before the answer: the refusal may
      // reach the client before the approve request's own answer.
      final strict = expectLater(c.get('primary/Db/Main'), refused('refused'));
      await answerNext('never');
      await strict;
      // The program file itself changed: asked again for both.
      File(peer.script!).writeAsStringSync('x=2');
      final changed = c.get('team/Api/Token');
      await answerNext('once');
      expect((await changed).text, 'demo-api-token');
    });

    test('not relaxed: the planted file asks again for a development secret '
        'too', () async {
      await start(relaxations: const {});
      final c = await client();
      final first = c.get('team/Api/Token');
      await answerNext('always', secret: 'all', pin: 'hash');
      await first;
      File('${folder.path}/json.py').writeAsStringSync('planted');
      final again = c.get('team/Api/Token');
      await answerNext('once');
      expect((await again).text, 'demo-api-token');
    });
  });

  group('pins', () {
    setUp(() {
      final folder = Directory.systemTemp.createTempSync('tsmdev');
      addTearDown(() => folder.deleteSync(recursive: true));
      final script = File('${folder.path}/app.py')..writeAsStringSync('x=1');
      peer.script = script.resolveSymbolicLinksSync();
    });

    Future<Object?> pinOfGrant(String store) async {
      final grants =
          (await admin.request('grants.list'))['grants']! as List<Object?>;
      return grants.cast<Map<Object?, Object?>>().lastWhere(
        (g) => g['secret'] == 'store $store',
      )['pin'];
    }

    test('relaxed: a script\'s lasting grant is written without a pin unless '
        'asked; a primary secret\'s still is', () async {
      await start(relaxations: {TomSecretsDevelopmentRelaxation.pins});
      final c = await client();
      var answer = c.get('team/Api/Token');
      final event = await answerNext('always', secret: 'store');
      await answer;
      expect(event['development'], ['pins']);
      expect(await pinOfGrant('team'), 'off');
      answer = c.get('primary/Db/Main');
      final strict = await answerNext('always', secret: 'store');
      await answer;
      expect(strict.containsKey('development'), isFalse);
      expect(await pinOfGrant('primary'), 'hash');
    });

    test('not relaxed: a script\'s lasting grant is pinned', () async {
      await start();
      final c = await client();
      final answer = c.get('team/Api/Token');
      await answerNext('always', secret: 'store');
      await answer;
      expect(await pinOfGrant('team'), 'hash');
    });
  });

  group('the tsm run command', () {
    const ownTsm = '/opt/tom-secrets-manager/bin/tsm';
    late String command;

    setUp(() {
      final file = File('${demo.dir}/deploy.sh')..writeAsStringSync('v1');
      command = file.resolveSymbolicLinksSync();
    });

    Future<Map<String, Object?>> getMany() async {
      // The client connection only: the admin, the approver, is the app.
      peer
        ..exe = ownTsm
        ..args = ['run', '--map', 'T=team/Api/Token', '--', 'deploy'];
      final raw = await RawClient.open(demo, demoTransport);
      await raw.hello(service);
      var answer = await raw.ask({
        'op': 'getMany',
        'id': 1,
        'refs': [
          {'ref': 'team/Api/Token'},
        ],
        'command': command,
      });
      // Past the progress notices (waiting for the approval).
      while (answer['op'] == 'progress') {
        answer = await raw.next();
      }
      return answer;
    }

    Future<void> grantThenChange() async {
      final first = getMany();
      await answerNext('always', pin: 'hash');
      expect((await first)['op'], 'values');
      File(command).writeAsStringSync('v2: rebuilt');
    }

    test('relaxed: the command rebuilt is still covered', () async {
      await start(relaxations: {TomSecretsDevelopmentRelaxation.tsmRunCommand});
      await grantThenChange();
      expect((await getMany())['op'], 'values');
    });

    test('not relaxed: the command rebuilt asks again', () async {
      await start();
      await grantThenChange();
      final again = getMany();
      await answerNext('once');
      expect((await again)['op'], 'values');
    });
  });

  group('the prompts', () {
    test('relaxed: four prompts of one program at once, and a prompt that '
        'waits past the device\'s approval timeout', () async {
      await start(relaxations: {TomSecretsDevelopmentRelaxation.prompts});
      await settings({'approvalTimeoutSeconds': 1});
      final c = await client();
      final seen = <Map<String, Object?>>[];
      final four = Completer<void>();
      final sub = admin.events.listen((e) {
        if (e['op'] == 'approval_needed') {
          seen.add(e);
          if (seen.length == 4) four.complete();
        }
      });
      addTearDown(sub.cancel);
      final answers = [
        for (final n in ['Token', 'Two', 'Three', 'Four']) c.get('team/Api/$n'),
      ];
      await four.future;
      expect(seen.first['development'], ['prompts']);
      // Past the device's one second the prompts still wait.
      await Future<void>.delayed(const Duration(milliseconds: 2500));
      for (final e in seen) {
        await admin.request('approve', {
          'approvalId': e['approvalId'],
          'decision': 'once',
          'secret': 'ref',
        });
      }
      expect(
        [for (final a in answers) (await a).text],
        ['demo-api-token', 'demo-Two', 'demo-Three', 'demo-Four'],
      );
    });

    test('not relaxed: the fourth prompt of one program is rate limited, '
        'and a prompt ends after the device\'s approval timeout', () async {
      await start(relaxations: const {});
      await settings({'approvalTimeoutSeconds': 1});
      final c = await client();
      final waiting = [
        for (final n in ['Token', 'Two', 'Three'])
          c
              .get('team/Api/$n')
              .then<Object>((v) => v.text, onError: (Object e) => e),
      ];
      await Future<void>.delayed(const Duration(milliseconds: 300));
      await expectLater(
        c.get('team/Api/Four'),
        throwsA(
          isA<TomSecretsClientException>().having(
            (e) => e.kind,
            'kind',
            TomSecretsErrorKind.rateLimited,
          ),
        ),
      );
      for (final w in waiting) {
        expect(
          await w,
          isA<TomSecretsClientException>().having(
            (e) => e.kind,
            'kind',
            TomSecretsErrorKind.timeout,
          ),
        );
      }
    });
  });

  test('a request mixing development and primary secrets is decided '
      'strictly: the prompt names no relaxation', () async {
    await start(
      relaxations: {
        TomSecretsDevelopmentRelaxation.prompts,
        TomSecretsDevelopmentRelaxation.folderDecision,
      },
    );
    final c = await client();
    var answer = c.get('team/Api/Token');
    var event = await answerNext('once');
    await answer;
    expect(event['development'], ['prompts', 'folder-decision']);
    final mixed = c.getMany(const [
      TomSecretRequest('team/Api/Two'),
      TomSecretRequest('primary/Db/Main'),
    ]);
    event = await answerNext('once');
    await mixed;
    expect(event.containsKey('development'), isFalse);
    answer = c.get('primary/Db/Main');
    event = await answerNext('once');
    await answer;
    expect(event.containsKey('development'), isFalse);
  });

  group('a server', () {
    test(
      'serves a development vault only when servedStores names it',
      () async {
        demo.idle.idle = null; // no desktop session
        await start(approvals: false);
        var c = await client();
        await expectLater(
          c.get('team/Api/Token'),
          throwsA(isA<TomSecretsClientException>()),
        );
        expect((await c.get('primary/Db/Main')).text, 'demo-db-pw');
        await admin.request('settings.set', {
          'device': {
            'servedStores': ['team'],
          },
        });
        await admin.request('lock');
        await admin.unlock(primaryPassword);
        c = await client();
        expect((await c.get('team/Api/Token')).text, 'demo-api-token');
      },
    );

    test('a desktop serves it without naming it', () async {
      await start(approvals: false);
      final c = await client();
      expect((await c.get('team/Api/Token')).text, 'demo-api-token');
    });
  });
}
