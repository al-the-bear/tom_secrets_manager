// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The approval watch (protocol.md 7.5) with two services on one primary
/// vault and no link between them: `bigbeast` publishes the requests that
/// wait on it with an approval code beside the primary, sealed to its
/// approvers' slot keys and signed with its approver key; `mbp`, which
/// approves for it, lists them (`approvals.watch`) and answers one
/// (`approvals.watch.answer`): a grant and an approval record in the
/// primary, which bigbeast takes at its fast refresh, releasing the waiting
/// request without anything typed on bigbeast. The file is withdrawn once
/// nothing waits; a file another key signed is not taken. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

void main() {
  late Demo demoA;
  late Demo demoB;
  late TomSecretsService mbp;
  late TomSecretsService bigbeast;
  late TomSecretsAdminClient adminA;
  late TomSecretsAdminClient adminB;
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  Future<TomSecretsAdminClient> admin(Demo demo) async {
    final client = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(client.close);
    await client.unlock(primaryPassword);
    return client;
  }

  Future<void> until(
    FutureOr<bool> Function() done,
    String what, {
    Duration within = const Duration(seconds: 15),
  }) async {
    final end = DateTime.now().add(within);
    while (DateTime.now().isBefore(end)) {
      if (await done()) return;
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    fail('not within $within: $what');
  }

  File waitingFile() => File(
    '${File(demoA.primaryPath).parent.path}/'
    '${tomSecretsWaitingPath('bigbeast')}',
  );

  setUp(() async {
    demoA = await Demo.create();
    demoB = await Demo.create();
    // One primary vault for both machines, as the fleet shares it.
    demoB.bootstrap = TomSecretsBootstrap(
      primary: 'file:${demoA.primaryPath}',
      dataDirectory: '${demoB.dir}/data',
      deviceKey: TomSecretsDeviceKeyMode.keyfile,
    );
    mbp = await demoA.start(transport: transport, host: 'mbp');
    // bigbeast asks its approvers (no grants of the test's own), publishes
    // at once and fetches the primary quickly while a request waits.
    bigbeast = await demoB.start(
      transport: transport,
      host: 'bigbeast',
      policy: null,
      waitingRefresh: const Duration(milliseconds: 300),
      waitingPublishDelay: const Duration(milliseconds: 100),
    );
    adminA = await admin(demoA);
    adminB = await admin(demoB);
    // Paired: mbp approves for bigbeast, without an approval link. Their
    // device records name their approver keys and mbp's slot key.
    final records = [
      TomSecretsDeviceRecord(
        device: 'mbp',
        paired: DateTime.utc(2026, 12),
        approverKey: (await mbp.trust.approverKey()).publicKey.toJson(),
        outerKey: (await mbp.trust.slotKey()).publicKey.toBase64(),
      ),
      TomSecretsDeviceRecord(
        device: 'bigbeast',
        paired: DateTime.utc(2026, 12),
        approverKey: (await bigbeast.trust.approverKey()).publicKey.toJson(),
        outerKey: (await bigbeast.trust.slotKey()).publicKey.toBase64(),
      ),
    ];
    bigbeast.trust.approvers.add(
      TomSecretsRecordedApprover(
        device: 'mbp',
        approverKey: (await mbp.trust.approverKey()).publicKey,
        linkKey: null,
        tokenKey: Uint8List(32)..[0] = 5,
      ),
    );
    await bigbeast.writeTrust();
    mbp.trust.hosts.add(
      TomSecretsRecordedHost(
        host: 'bigbeast',
        linkKey: (await bigbeast.trust.linkKey()).publicKey,
        tokenKey: Uint8List(32)..[0] = 5,
      ),
    );
    await mbp.writeTrust();
    await adminA.request('lock');
    await adminB.request('lock');
    final primary = await KdbxFormat().read(
      File(demoA.primaryPath).readAsBytesSync(),
      Credentials(ProtectedValue.fromString(primaryPassword)),
    );
    final deviceRecords = TomSecretsDeviceRecords(primary);
    records.forEach(deviceRecords.put);
    File(demoA.primaryPath).writeAsBytesSync(await primary.save());
    await adminA.unlock(primaryPassword);
    await adminB.unlock(primaryPassword);
  });

  Future<TomSecretsClient> clientOnB() async {
    final c = await TomSecretsClient.connect(
      clientName: 'demo-client',
      environment: demoB.clientEnvironment(),
    );
    addTearDown(c.close);
    return c;
  }

  Future<List<Map<String, Object?>>> watched() async {
    final answer = await adminA.request('approvals.watch', {
      'host': 'bigbeast',
    });
    return [
      for (final r in answer['requests']! as List)
        (r as Map).cast<String, Object?>(),
    ];
  }

  test('a waiting request is published, listed on mbp, answered always '
      'there and released on bigbeast without a connection; the file is '
      'withdrawn, and the grant answers the next request', () async {
    expect(await watched(), isEmpty, reason: 'nothing published yet');
    final c = await clientOnB();
    final value = c.get('primary/Db/Main');
    await until(() => waitingFile().existsSync(), 'bigbeast published');
    final requests = await watched();
    expect(requests, hasLength(1));
    final request = requests.single;
    expect(request['refs'], ['primary/Db/Main']);
    expect(request['approvalCode'], isA<String>());
    expect((request['identity']! as Map)['exe'], isA<String>());
    expect(request['expires'], isA<String>());
    // Never a value in what is published.
    expect(request.keys, isNot(contains('value')));

    await adminA.request('approvals.watch.answer', {
      'host': 'bigbeast',
      'approvalId': request['approvalId'],
      'decision': 'always',
      'secret': 'ref',
    });
    expect(
      (await value.timeout(const Duration(seconds: 10))).text,
      'demo-db-pw',
    );
    await until(() => !waitingFile().existsSync(), 'the file withdrawn');
    expect(await watched(), isEmpty);
    // The grant mbp signed answers the same program at once.
    final again = await clientOnB();
    expect(
      (await again
              .get('primary/Db/Main', wait: false)
              .timeout(const Duration(seconds: 5)))
          .text,
      'demo-db-pw',
    );
  });

  test('never: the waiting request is refused on bigbeast', () async {
    final c = await clientOnB();
    final value = c.get('primary/Db/Main');
    await until(() async => (await watched()).isNotEmpty, 'listed on mbp');
    final request = (await watched()).single;
    await adminA.request('approvals.watch.answer', {
      'host': 'bigbeast',
      'approvalId': request['approvalId'],
      'decision': 'never',
    });
    await expectLater(
      value.timeout(const Duration(seconds: 10)),
      throwsA(
        isA<TomSecretsClientException>().having(
          (e) => e.kind,
          'kind',
          TomSecretsErrorKind.denied,
        ),
      ),
    );
  });

  test('an unknown request or a host this device does not approve for is '
      'not found', () async {
    await expectLater(
      adminA.request('approvals.watch.answer', {
        'host': 'bigbeast',
        'approvalId': 'a-99',
        'decision': 'once',
      }),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.kind,
          'kind',
          'not_found',
        ),
      ),
    );
    await expectLater(
      adminA.request('approvals.watch', {'host': 'elsewhere'}),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.kind,
          'kind',
          'not_found',
        ),
      ),
    );
  });

  test('a file signed by another key is not taken', () async {
    final r = Random(7);
    List<int> seed() => [for (var i = 0; i < 32; i++) r.nextInt(256)];
    final forged = await tomSecretsSealWaiting(
      host: 'bigbeast',
      requests: [
        {
          'approvalId': 'a-1',
          'approvalCode': 'AAAAAAAAAA',
          'expires': DateTime.utc(2100).toIso8601String(),
          'identity': {
            'kind': 'exe',
            'exe': '/home/demo/.cache/x/evil',
            'args': <String>[],
            'cwd': '/',
            'uid': 0,
          },
          'refs': ['primary/Db/Main'],
        },
      ],
      published: DateTime.now().toUtc(),
      signer: await TomSecretsApproverKey.fromSeeds(seed(), seed()),
      readers: [(await mbp.trust.slotKey()).publicKey],
    );
    waitingFile()
      ..parent.createSync(recursive: true)
      ..writeAsBytesSync(forged);
    await expectLater(
      watched(),
      throwsA(
        isA<TomSecretsAdminException>()
            .having((e) => e.kind, 'kind', 'denied')
            .having((e) => e.details['reason'], 'reason', 'unsigned'),
      ),
    );
  });
}
