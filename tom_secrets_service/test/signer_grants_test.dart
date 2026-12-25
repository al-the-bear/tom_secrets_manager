// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Updates without a prompt on a host that is no group member
/// (protocol.md 6.31, 7.3):
///
/// - a signer grant (macOS): two throwaway code-signing identities made
///   for the test in a keychain of their own; a program signed by A,
///   approved "Any build signed by …" (`pin` `signer`), is served after a
///   new build signed by A and asks again for a build signed by B; the
///   signature checked by the service itself (Security.framework);
/// - the next version approved ahead (`grants.prepare`): served at its
///   first request without a prompt, recorded as the pin, audited;
/// - a desktop host's release statement: its release key in the primary,
///   the statement beside it, the new build served.
///
/// Demo data only; the identities exist for the test and are deleted.
@TestOn('vm')
@Timeout(Duration(minutes: 3))
library;

import 'dart:async';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart'
    show TomSecretsApproverKey, TomSecretsRelease, tomSecretsReleasePlatform;
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'approvals_test.dart' show FixedMeasurer;
import 'support/setup.dart';

/// Throwaway code-signing identities in a keychain of their own, on the
/// user's search list only while one signs (macOS).
final class _Signers {
  _Signers(this.dir);

  final Directory dir;
  String get keychain => '${dir.path}/signers.keychain';

  static Future<_Signers> create() async {
    final dir = Directory.systemTemp.createTempSync('tsm_signers');
    final s = _Signers(dir);
    await s._run('security', ['create-keychain', '-p', 'demo', s.keychain]);
    await s._run('security', ['unlock-keychain', '-p', 'demo', s.keychain]);
    return s;
  }

  Future<String> _run(String exe, List<String> args) async {
    final r = await Process.run(exe, args, workingDirectory: dir.path);
    if (r.exitCode != 0) {
      throw StateError('$exe ${args.join(' ')}: ${r.stderr}');
    }
    return '${r.stdout}';
  }

  /// Makes the identity [name] (a self-signed code-signing certificate).
  Future<void> identity(String name) async {
    final base = name.replaceAll(' ', '_');
    File('${dir.path}/$base.cnf').writeAsStringSync('''
[req]
distinguished_name=dn
prompt=no
[dn]
CN=$name
[v3]
basicConstraints=critical,CA:false
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,codeSigning
''');
    await _run('openssl', [
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes', //
      '-keyout', '$base.key', '-out', '$base.crt', '-days', '2',
      '-config', '$base.cnf', '-extensions', 'v3',
    ]);
    await _run('openssl', [
      'pkcs12', '-export', '-inkey', '$base.key', '-in', '$base.crt', //
      '-out', '$base.p12', '-passout', 'pass:demo',
    ]);
    await _run('security', [
      'import', '$base.p12', '-k', keychain, '-P', 'demo', //
      '-T', '/usr/bin/codesign',
    ]);
    await _run('security', [
      'set-key-partition-list', '-S', 'apple-tool:,apple:', '-s', //
      '-k', 'demo', keychain,
    ]);
  }

  /// Signs [file] as [name] with the identifier [identifier].
  Future<void> sign(String file, String name, String identifier) async {
    final listed = await _run('security', ['list-keychains', '-d', 'user']);
    final before = [
      for (final l in listed.split('\n'))
        if (l.trim().isNotEmpty) l.trim().replaceAll('"', ''),
    ];
    final hash = RegExp(
      '([0-9A-F]{40}) "$name"',
    ).firstMatch(await _run('security', ['find-identity', keychain]))!;
    await _run('security', [
      'list-keychains', '-d', 'user', '-s', ...before, keychain, //
    ]);
    try {
      await _run('codesign', [
        '-f', '-s', hash.group(1)!, '-i', identifier, file, //
      ]);
    } finally {
      await _run('security', ['list-keychains', '-d', 'user', '-s', ...before]);
    }
  }

  Future<void> dispose() async {
    await Process.run('security', ['delete-keychain', keychain]);
    dir.deleteSync(recursive: true);
  }
}

void main() {
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  Future<({TomSecretsService service, TomSecretsAdminClient admin, Demo demo})>
  start(String program) async {
    final demo = await Demo.create();
    final service = await demo.start(
      transport: transport,
      policy: null,
      peerMeasurer: FixedMeasurer(
        TomSecretsIdentity(
          kind: 'exe',
          exe: program,
          args: const [],
          cwd: '/',
          uid: tomSecretsOwnUid() ?? 0,
        ),
      ),
    );
    final admin = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(admin.close);
    await admin.unlock(primaryPassword);
    await admin.request('subscribe');
    return (service: service, admin: admin, demo: demo);
  }

  Future<String> get(Demo demo, {bool wait = false}) async {
    final c = await TomSecretsClient.connect(
      clientName: 'web-api',
      environment: demo.clientEnvironment(),
    );
    try {
      return (await c.get(
        'team/Api/Token',
        timeout: wait ? null : Duration.zero,
      )).text;
    } on TomSecretsClientException catch (e) {
      return 'refused:${e.details['reason'] ?? e.kind.name}';
    } finally {
      await c.close();
    }
  }

  /// Answers the next prompt with [pin] for every later request.
  Future<Map<String, Object?>> approveNext(
    TomSecretsAdminClient admin,
    Demo demo,
    Object pin,
  ) async {
    final needed = admin.events.firstWhere((e) => e['op'] == 'approval_needed');
    final value = get(demo, wait: true);
    final event = await needed;
    await admin.request('approve', {
      'approvalId': event['approvalId'],
      'decision': 'always',
      'secret': 'ref',
      'pin': pin,
    });
    expect(await value, 'demo-api-token');
    return event;
  }

  test('a signer grant: a new build of the granted signer is served, a '
      'build of another signer asks', () async {
    final signers = await _Signers.create();
    addTearDown(signers.dispose);
    await signers.identity('TSM Test Signer A');
    await signers.identity('TSM Test Signer B');
    final builds = Directory('${signers.dir.path}/builds')..createSync();
    Future<String> build(String name, String from, String signer) async {
      final path = '${builds.path}/$name';
      File(from).copySync(path);
      await signers.sign(path, signer, 'com.example.webapi');
      return path;
    }

    final a1 = await build('a1', '/usr/bin/true', 'TSM Test Signer A');
    final a2 = await build('a2', '/usr/bin/false', 'TSM Test Signer A');
    final b1 = await build('b1', '/usr/bin/true', 'TSM Test Signer B');

    // The checks themselves.
    final signing = TomSecretsMacCodeSigning();
    final signerA = signing.signerOf(a1)!;
    expect(signerA.kind, 'macos-dr');
    expect(signing.signerOf(a2)!.value, signerA.value);
    expect(signing.signerOf(b1)!.value, isNot(signerA.value));
    expect(signing.satisfies(a2, 'macos-dr', signerA.value), isTrue);
    expect(signing.satisfies(b1, 'macos-dr', signerA.value), isFalse);
    expect(signing.satisfies(a2, 'authenticode', signerA.value), isFalse);
    final text = File('${builds.path}/script.sh')
      ..writeAsStringSync('#!/bin/sh\n');
    expect(signing.signerOf(text.path), isNull, reason: 'unsigned');

    // The service: the program at its deployed path.
    final dir = Directory('${signers.dir.path}/opt/web-api')
      ..createSync(recursive: true);
    final program = '${dir.path}/server';
    File(a1).copySync(program);
    final s = await start(program);
    final event = await approveNext(s.admin, s.demo, 'signer');
    final offered = event['signer']! as Map;
    expect(offered['kind'], 'macos-dr');
    expect(offered['value'], signerA.value);
    final grant = ((await s.admin.request('grants.list'))['grants']! as List)
        .cast<Map>()
        .single;
    expect(grant['pin'], 'signer:macos-dr:${signerA.value}');

    // A new build of A: served without a prompt.
    File(a2).copySync(program);
    expect(await get(s.demo), 'demo-api-token');
    // B's build: asks.
    File(b1).copySync(program);
    expect(await get(s.demo), 'refused:approval_needed');
  }, skip: Platform.isMacOS ? false : 'macOS signatures (Security.framework)');

  test('the next version approved ahead is served at its first request and '
      'recorded; a desktop host\'s release statement carries a pin', () async {
    final dir = Directory.systemTemp.createTempSync('tsm_next');
    addTearDown(() => dir.deleteSync(recursive: true));
    final program = File('${dir.path}/server')..writeAsStringSync('build 1');
    String state() => tomSecretsPinnedState(
      program.path,
      TomSecretsFileHashes(),
      canWrite: tomSecretsUserCanWrite,
    )!;
    final build1 = state();
    final s = await start(program.path);
    await approveNext(s.admin, s.demo, 'hash');
    final grantId =
        (((await s.admin.request('grants.list'))['grants']! as List)
                .cast<Map>()
                .single)['id']!
            as String;

    // Build 2, approved ahead by its program's path.
    program.writeAsStringSync('build 2');
    final build2 = state();
    program.writeAsStringSync('build 1');
    final prepared = await s.admin.request('grants.prepare', {
      'program': program.path,
      'hash': build2,
    });
    expect(prepared['grants'], [grantId]);
    expect(s.service.trust.nextPins[grantId], build2);
    program.writeAsStringSync('build 2');
    expect(await get(s.demo), 'demo-api-token');
    expect(s.service.trust.pins[grantId], build2);
    expect(s.service.trust.nextPins, isEmpty, reason: 'used once');
    // Build 3, prepared by no one: asks.
    program.writeAsStringSync('build 3');
    final build3 = state();
    expect(await get(s.demo), 'refused:approval_needed');
    // A malformed hash is refused.
    await expectLater(
      s.admin.request('grants.prepare', {'grantId': grantId, 'hash': 'x'}),
      throwsA(isA<TomSecretsAdminException>()),
    );

    // This desktop's own release key, kept in the primary; a statement
    // beside it carries build 2 to build 3.
    final pipeline = await TomSecretsApproverKey.fromSeeds(
      List.filled(32, 41),
      List.filled(32, 42),
    );
    final set = await s.admin.request('host.releaseKey.set', {
      'host': 'demo-host',
      'keyId': pipeline.keyId,
      'key': pipeline.publicKey.toJson(),
      'scope': {
        'programs': ['${dir.path}/**'],
      },
    });
    expect(set['where'], 'primary');
    final statement = await TomSecretsRelease.sign(
      pipeline,
      id: '3.0.0',
      program: program.path,
      platform: tomSecretsReleasePlatform(),
      version: '3.0.0',
      previousHash: build2,
      hash: build3,
      released: DateTime.now().toUtc().subtract(const Duration(minutes: 1)),
    );
    final published = await s.admin.request('host.release.publish', {
      'host': 'demo-host',
      'release': statement,
    });
    expect(published['path'], 'releases/demo-host/3.0.0.json');
    expect(s.service.releases.map((r) => r.id), ['3.0.0']);
    expect(await get(s.demo), 'demo-api-token');
    expect(s.service.trust.pins[grantId], build3);
    // Out of the key's scope: refused when published.
    await expectLater(
      s.admin.request('host.release.publish', {
        'host': 'demo-host',
        'release': await TomSecretsRelease.sign(
          pipeline,
          id: 'other',
          program: '/usr/sbin/sshd',
          platform: tomSecretsReleasePlatform(),
          version: '1',
          hash: build1,
          released: DateTime.now().toUtc(),
        ),
      }),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.details['reason'],
          'reason',
          'release_scope',
        ),
      ),
    );
    final outcomes = [
      for (final r
          in ((await s.admin.request('audit.query', {
                    'from': DateTime.utc(2000).toIso8601String(),
                    'to': DateTime.utc(2100).toIso8601String(),
                  }))['records']!
                  as List)
              .cast<Map>())
        r['outcome'],
    ];
    expect(outcomes, containsAll(['next_version', 'release']));
    // The release keys and statements as the app's screen lists them.
    final listed = await s.admin.request('releaseKeys.list');
    final keys = (listed['keys']! as List).cast<Map>();
    expect(keys.single['host'], 'demo-host');
    expect(keys.single['keyId'], pipeline.keyId);
    expect(
      [
        for (final p in (listed['published']! as List).cast<Map>())
          p['release'],
      ],
      ['3.0.0'],
    );
    expect(
      [for (final t in (listed['taken']! as List).cast<Map>()) t['release']],
      ['3.0.0'],
    );
  });
}
