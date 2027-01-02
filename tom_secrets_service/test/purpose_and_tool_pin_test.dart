// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A purpose on value requests and the pin of a tool the workspace
/// builds (protocol.md 5.2, 6.31, decision 104; tom_deploy's `dptsm3`):
///
/// - a `getMany` with a purpose that a grant covers is served without a
///   prompt, and the audit records every reference with the purpose;
/// - a request no grant covers prompts with its purpose; a malformed
///   purpose is refused before anything is decided;
/// - a deploy tool's grant pinned by hash follows a rebuild that the
///   workspace's release key signed (a `release-key` entry made inside the
///   vault, registered for every host, `*`, the statement in
///   `releases/_all/`), and a build the key did not sign is asked about.
///
/// The requesting program is a file of the test, measured by a fixed
/// measurer. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 3))
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'approvals_test.dart' show FixedMeasurer;
import 'support/raw_client.dart';
import 'support/setup.dart';

void main() {
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;
  late Directory dir;
  late File program;
  late Demo demo;
  late TomSecretsService service;
  late TomSecretsAdminClient admin;

  setUp(() async {
    dir = Directory.systemTemp.createTempSync('tsm_tool_pin');
    addTearDown(() => dir.deleteSync(recursive: true));
    // The fleet tool as tom_binaries lays it out.
    program = File('${dir.path}/tom_binaries/tom/demo-os/deploykit/deploykit')
      ..createSync(recursive: true)
      ..writeAsStringSync('deploykit build 1');
    demo = await Demo.create();
    service = await demo.start(
      transport: transport,
      policy: null,
      peerMeasurer: FixedMeasurer(
        TomSecretsIdentity(
          kind: 'exe',
          exe: program.path,
          args: const [],
          cwd: '/',
          uid: tomSecretsOwnUid() ?? 0,
        ),
      ),
    );
    admin = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(admin.close);
    addTearDown(service.stop);
    await admin.unlock(primaryPassword);
    await admin.request('subscribe');
  });

  Future<TomSecretsClient> client() async {
    final c = await TomSecretsClient.connect(
      clientName: 'deploykit',
      environment: demo.clientEnvironment(),
    );
    addTearDown(c.close);
    return c;
  }

  Future<List<Map>> audit() async => [
    for (final r
        in ((await admin.request('audit.query', {
                  'from': DateTime.utc(2000).toIso8601String(),
                  'to': DateTime.utc(2100).toIso8601String(),
                }))['records']!
                as List)
            .cast<Map>())
      r,
  ];

  Future<void> grantStores() async {
    for (final store in ['team', 'primary']) {
      await admin.request('grants.add', {
        'grant': {
          'host': 'demo-host',
          'subject': 'exe ${program.path}',
          'pin': 'off',
          'secret': 'store $store',
          'decision': 'allow',
        },
      });
    }
  }

  test('a run under one grant: no prompt, every reference audited with its '
      'purpose', () async {
    await grantStores();
    var asked = false;
    final sub = admin.events.listen((e) {
      if (e['op'] == 'approval_needed') asked = true;
    });
    addTearDown(sub.cancel);
    const purpose = 'deploy demo-app to integration (release 1.2.0)';
    final c = await client();
    final values = await c.getMany([
      const TomSecretRequest('team/Api/Token'),
      const TomSecretRequest('primary/Db/Main'),
    ], purpose: purpose);
    expect(
      [for (final v in values) v.value!.text],
      ['demo-api-token', 'demo-db-pw'],
    );
    expect(
      (await c.get('team/Api/Token', purpose: purpose)).text,
      'demo-api-token',
    );
    expect(asked, isFalse);
    final reads = [
      for (final r in await audit())
        if (r['outcome'] == 'allowed') r,
    ];
    expect(reads, hasLength(3));
    expect(reads.map((r) => (r['refs'] as List).single), [
      'team/Api/Token',
      'primary/Db/Main',
      'team/Api/Token',
    ]);
    expect(reads.map((r) => r['purpose']), everyElement(purpose));
  });

  test('a request no grant covers prompts with its purpose; a malformed '
      'purpose is refused', () async {
    final needed = admin.events.firstWhere((e) => e['op'] == 'approval_needed');
    final c = await client();
    await expectLater(
      c.get(
        'team/Api/Token',
        wait: false,
        purpose: 'release web-api 2.0 to production',
      ),
      throwsA(
        isA<TomSecretsClientException>().having(
          (e) => e.reason,
          'reason',
          'approval_needed',
        ),
      ),
    );
    final event = await needed;
    expect(event['purpose'], 'release web-api 2.0 to production');
    expect(event['refs'], ['team/Api/Token']);
    final denied = [
      for (final r in await audit())
        if (r['outcome'] == 'denied:approval_needed') r,
    ];
    expect(denied.single['purpose'], 'release web-api 2.0 to production');

    final raw = await RawClient.open(demo, demoTransport);
    await raw.hello(service);
    for (final bad in ['', '   ', 'two\nlines', 'x' * 513, 7]) {
      final a = await raw.ask({
        'op': 'get',
        'id': 1,
        'ref': 'team/Api/Token',
        'purpose': bad,
      });
      expect(a['kind'], 'malformed', reason: '$bad');
      expect((a['details']! as Map)['reason'], 'purpose');
    }
  });

  test('a fleet tool\'s grant follows the builds the workspace\'s release '
      'key signed; another build is asked about', () async {
    // The tool's grant as the prompt writes it: pinned by hash.
    final needed = admin.events.firstWhere((e) => e['op'] == 'approval_needed');
    final c = await client();
    final first = c.get('team/Api/Token', purpose: 'deploy demo-app');
    final event = await needed;
    await admin.request('approve', {
      'approvalId': event['approvalId'],
      'decision': 'always',
      'secret': 'ref',
      'pin': 'hash',
    });
    expect((await first).text, 'demo-api-token');

    // The release key made inside the vault: an approver confirms it.
    final confirm = admin.events.firstWhere(
      (e) => e['op'] == 'approval_needed' && e['generate'] != null,
    );
    final made = c.generate(
      'team/Release/Workspace tools',
      kind: 'release-key',
      purpose: 'sign the workspace tools',
    );
    await admin.request('approve', {
      'approvalId': (await confirm)['approvalId'],
      'decision': 'once',
      'secret': 'ref',
    });
    final generated = await made;
    expect(generated.publicHalf!.format, 'tsm-release-key');
    final public = (jsonDecode(generated.publicHalf!.value) as Map)
        .cast<String, Object?>();

    // Registered for every host whose keys live in the primary.
    const pattern = '**/tom_binaries/tom/*/deploykit/deploykit';
    final set = await admin.request('host.releaseKey.set', {
      'host': tomSecretsAllHostsReleaseScope,
      'keyId': public['keyId'],
      'key': public['key'],
      'scope': {
        'programs': [pattern],
      },
    });
    expect(set['where'], 'primary');

    // A rebuild, signed by the pipeline with the key read from the vault
    // (as `tsm release sign --key-ref` reads it, under the pipeline's own
    // grant) and published for all.
    await admin.request('grants.add', {
      'grant': {
        'host': 'demo-host',
        'subject': 'exe ${program.path}',
        'pin': 'off',
        'secret': 'team/Release/Workspace tools',
        'decision': 'allow',
      },
    });
    program.writeAsStringSync('deploykit build 2');
    final build2 = tomSecretsPinnedState(
      program.path,
      TomSecretsFileHashes(),
      canWrite: tomSecretsUserCanWrite,
    )!;
    final secret = (jsonDecode(
      (await c.get(
        'team/Release/Workspace tools',
        purpose: 'sign release deploykit-1.0.1',
      )).text,
    ) as Map).cast<String, Object?>();
    final seeds = (secret['key']! as Map).cast<String, Object?>();
    final key = await TomSecretsApproverKey.fromSeeds(
      base64.decode(seeds['ed25519']! as String),
      base64.decode(seeds['mlDsa65']! as String),
    );
    final published = await admin.request('host.release.publish', {
      'host': tomSecretsAllHostsReleaseScope,
      'release': await TomSecretsRelease.sign(
        key,
        id: 'deploykit-1.0.1',
        program: pattern,
        platform: tomSecretsReleasePlatform(),
        version: '1.0.1',
        hash: build2,
        released: DateTime.now().toUtc().subtract(const Duration(minutes: 1)),
      ),
    });
    expect(published['path'], 'releases/_all/deploykit-1.0.1.json');
    expect(service.releases.map((r) => r.id), ['deploykit-1.0.1']);

    expect(
      (await c.get('team/Api/Token', wait: false, purpose: 'deploy')).text,
      'demo-api-token',
      reason: 'the signed rebuild keeps its grant',
    );
    expect([for (final r in await audit()) r['outcome']], contains('release'));

    // A build nobody signed: its pin does not hold, it is asked about.
    program.writeAsStringSync('deploykit built elsewhere');
    await expectLater(
      c.get('team/Api/Token', wait: false, purpose: 'deploy'),
      throwsA(
        isA<TomSecretsClientException>().having(
          (e) => e.reason,
          'reason',
          'approval_needed',
        ),
      ),
    );
  });
}
