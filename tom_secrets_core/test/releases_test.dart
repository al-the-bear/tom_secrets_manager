// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Release keys and statements (protocol.md 6.31): a statement of
/// a group's release key carries a pinned grant to a new program version
/// only inside the key's scope, before it expires, for the version it
/// names; demo keys only.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'support/vaults.dart';

void main() {
  late TomSecretsApproverKey pipeline;
  late TomSecretsApproverKey other;
  final now = DateTime.utc(2026, 12, 25, 10);
  final v1 = 'a' * 64;
  final v2 = 'b' * 64;
  final folder2 = 'c' * 64;

  setUpAll(() async {
    pipeline = await TomSecretsApproverKey.fromSeeds(
      List.filled(32, 11),
      List.filled(32, 12),
    );
    other = await TomSecretsApproverKey.fromSeeds(
      List.filled(32, 13),
      List.filled(32, 14),
    );
  });

  TomSecretsReleaseKey keyOf(
    TomSecretsApproverKey k, {
    List<String> programs = const ['/opt/web-api/**'],
    DateTime? expires,
  }) => TomSecretsReleaseKey(
    key: k.publicKey,
    programs: programs,
    expires: expires,
  );

  Future<Map<String, Object?>> statement({
    TomSecretsApproverKey? by,
    String program = '/opt/web-api/bin/server',
    String? previousHash,
    String? hash,
    DateTime? released,
  }) => TomSecretsRelease.sign(
    by ?? pipeline,
    id: 'rel-2-0-0-linux-x64',
    program: program,
    platform: 'linux-x64',
    version: '2.0.0',
    hash: hash ?? v2,
    previousHash: previousHash ?? v1,
    scope: 'group:web-api',
    released: released ?? now.subtract(const Duration(minutes: 1)),
  );

  test('a confidential VM\'s release names launch measurement states of its '
      'platform; another platform\'s state is refused', () async {
    final snp = tomSecretsConfidentialState({
      'measurement': List.filled(48, 5),
    });
    final tdx = tomSecretsConfidentialState({'mrtd': List.filled(48, 6)});
    Future<Map<String, Object?>> of(String platform, String hash) =>
        TomSecretsRelease.sign(
          pipeline,
          id: 'cvm',
          program: 'tom-secrets-cvm',
          platform: platform,
          version: '0.128.0',
          hash: hash,
          released: now.subtract(const Duration(minutes: 1)),
        );
    final keys = [
      keyOf(pipeline, programs: const ['tom-secrets-cvm']),
    ];
    final r = await TomSecretsRelease.accept(
      await of('sev-snp', snp),
      keys,
      now: now,
    );
    expect(r.isConfidential, isTrue);
    expect(r.hash, snp);
    expect(
      (await TomSecretsRelease.accept(await of('tdx', tdx), keys, now: now))
          .isConfidential,
      isTrue,
    );
    // Azure: the vTPM's PCRs, with or without the paravisor's measurement.
    final pcrs = tomSecretsConfidentialState({
      'pcr4': List.filled(32, 4),
      'pcr7': List.filled(32, 7),
    });
    final snpPcrs = tomSecretsConfidentialState({
      'measurement': List.filled(48, 5),
      'pcr7': List.filled(32, 7),
    });
    for (final (platform, hash) in [
      ('azure-snp', pcrs),
      ('azure-tdx', pcrs),
      ('azure-snp', snpPcrs),
    ]) {
      expect(
        (await TomSecretsRelease.accept(
          await of(platform, hash),
          keys,
          now: now,
        )).isConfidential,
        isTrue,
      );
    }
    for (final (platform, hash) in [
      ('sev-snp', tdx),
      ('tdx', snp),
      ('sev-snp', pcrs),
      ('azure-snp', snp),
      ('azure-tdx', snpPcrs),
    ]) {
      await expectLater(
        TomSecretsRelease.accept(await of(platform, hash), keys, now: now),
        throwsA(
          isA<TomSecretsReleaseException>().having(
            (e) => e.reason,
            'reason',
            'format',
          ),
        ),
      );
    }
  });

  test('the release key\'s entry reads back as written', () {
    final key = keyOf(pipeline, expires: DateTime.utc(2027, 6, 1));
    final back = TomSecretsReleaseKey.fromJson(
      (jsonDecode(jsonEncode(key.toJson())) as Map).cast(),
    );
    expect(back.keyId, key.keyId);
    expect(back.programs, ['/opt/web-api/**']);
    expect(back.expires, DateTime.utc(2027, 6, 1));
    // An entry whose keyId is not its key's, or that names no program.
    expect(
      () => TomSecretsReleaseKey.fromJson({...key.toJson(), 'keyId': '0' * 32}),
      throwsA(isA<TomSecretsReleaseException>()),
    );
    expect(
      TomSecretsReleaseKey.listOf([
        key.toJson(),
        {
          ...key.toJson(),
          'scope': {'programs': <String>[]},
        },
        'nothing',
      ]),
      hasLength(1),
    );
  });

  test('a statement of the group\'s key, in scope: taken, and it carries '
      'the pin of the version it follows to the new one', () async {
    final r = await TomSecretsRelease.accept(await statement(), [
      keyOf(pipeline),
    ], now: now);
    expect(r.version, '2.0.0');
    expect(r.key.keyId, pipeline.keyId);
    bool carries({String recorded = '', String current = '', String? path}) =>
        r.carries(
          path: path ?? '/opt/web-api/bin/server',
          platform: 'linux-x64',
          recorded: recorded,
          current: current,
        );
    expect(carries(recorded: v1, current: v2), isTrue);
    // Another version before it, another new hash, another program,
    // another platform: not carried.
    expect(carries(recorded: 'd' * 64, current: v2), isFalse);
    expect(carries(recorded: v1, current: 'e' * 64), isFalse);
    expect(
      carries(recorded: v1, current: v2, path: '/opt/web-api/bin/other'),
      isFalse,
    );
    expect(
      r.carries(
        path: '/opt/web-api/bin/server',
        platform: 'macos-arm64',
        recorded: v1,
        current: v2,
      ),
      isFalse,
    );
    // A pin of the folder too (a folder the user can write): the file's
    // hash alone does not carry it.
    expect(carries(recorded: v1, current: '$v2 folder:$folder2'), isFalse);
  });

  test('a statement naming the folder carries a pin with the folder', () async {
    final r = await TomSecretsRelease.accept(
      await statement(hash: '$v2 folder:$folder2'),
      [keyOf(pipeline)],
      now: now,
    );
    expect(
      r.carries(
        path: '/opt/web-api/bin/server',
        platform: 'linux-x64',
        recorded: '$v1 folder:${'f' * 64}',
        current: '$v2 folder:$folder2',
      ),
      isTrue,
    );
  });

  test('refused: outside the scope, another key, an expired key, a changed '
      'statement, released in the future', () async {
    Future<String> reason(
      Map<String, Object?> s,
      List<TomSecretsReleaseKey> keys,
    ) async {
      try {
        await TomSecretsRelease.accept(s, keys, now: now);
        return 'taken';
      } on TomSecretsReleaseException catch (e) {
        return e.reason;
      }
    }

    expect(
      await reason(await statement(program: '/usr/bin/sshd'), [
        keyOf(pipeline),
      ]),
      'release_scope',
    );
    expect(
      await reason(await statement(by: other), [keyOf(pipeline)]),
      'unknown_key',
    );
    // Another key claiming to be the registered one.
    final forged = {
      ...await statement(by: other),
      'releaseKey': pipeline.keyId,
    };
    expect(await reason(forged, [keyOf(pipeline)]), 'signature');
    expect(
      await reason(await statement(), [
        keyOf(pipeline, expires: now.subtract(const Duration(days: 1))),
      ]),
      'expired',
    );
    final changed = {...await statement(), 'hash': 'f' * 64};
    expect(await reason(changed, [keyOf(pipeline)]), 'signature');
    expect(
      await reason(
        await statement(released: now.add(const Duration(days: 1))),
        [keyOf(pipeline)],
      ),
      'not_yet',
    );
    expect(await reason({'id': 'x'}, [keyOf(pipeline)]), 'format');
  });

  test(
    'acceptAll: the taken ones newest first, the refused reported',
    () async {
      final refused = <String>[];
      final taken = await TomSecretsRelease.acceptAll(
        [
          jsonEncode(await statement()),
          jsonEncode(await statement(program: '/usr/bin/sshd')),
          'not json',
        ],
        [keyOf(pipeline)],
        now: now,
        refused: (id, e) => refused.add(e.reason),
      );
      expect(taken, hasLength(1));
      expect(refused, ['release_scope', 'format']);
    },
  );

  test('the all-hosts scope: its folder is releases/_all, no host id '
      'collides with it', () {
    expect(
      tomSecretsReleasesFolder(tomSecretsAllHostsReleaseScope),
      'releases/_all',
    );
    expect(tomSecretsReleasesFolder('mbp'), 'releases/mbp');
    expect(
      tomSecretsReleaseFilePath('*', 'deploykit-1.0.0'),
      'releases/_all/deploykit-1.0.0.json',
    );
  });

  test('a new release key signs statements its public half accepts', () async {
    final made = await tomSecretsNewReleaseKey();
    final seeds = (made['key']! as Map).cast<String, Object?>();
    final key = await TomSecretsApproverKey.fromSeeds(
      base64.decode(seeds['ed25519']! as String),
      base64.decode(seeds['mlDsa65']! as String),
    );
    expect(key.keyId, made['keyId']);
    final registered = TomSecretsReleaseKey.listOf([
      {
        'keyId': made['keyId'],
        'key': made['publicKey'],
        'scope': {
          'programs': ['**/tom_binaries/tom/*/deploykit/deploykit'],
        },
      },
    ]);
    expect(registered, hasLength(1));
    final r = await TomSecretsRelease.accept(
      await TomSecretsRelease.sign(
        key,
        id: 'deploykit-1.0.1-macos-arm64',
        program: '**/tom_binaries/tom/*/deploykit/deploykit',
        platform: 'macos-arm64',
        version: '1.0.1',
        hash: v2,
        released: now.subtract(const Duration(minutes: 1)),
      ),
      registered,
      now: now,
    );
    expect(
      r.carries(
        path:
            '/Users/demo/Code/tom_binaries/tom/darwin-arm64/deploykit/deploykit',
        platform: 'macos-arm64',
        recorded: v1,
        current: v2,
      ),
      isTrue,
      reason: 'any recorded build of that program, on every host\'s path',
    );
    expect(
      r.carries(
        path:
            '/Users/demo/Code/tom_binaries/tom/darwin-arm64/deploykit/deploykit',
        platform: 'macos-arm64',
        recorded: v1,
        current: 'f' * 64,
      ),
      isFalse,
      reason: 'a build the pipeline did not sign',
    );
  });

  test('program patterns: * within a segment, ** across', () {
    expect(tomSecretsProgramMatches('/opt/app/*', '/opt/app/server'), isTrue);
    expect(
      tomSecretsProgramMatches('/opt/app/*', '/opt/app/bin/server'),
      isFalse,
    );
    expect(
      tomSecretsProgramMatches('/opt/app/**', '/opt/app/bin/server'),
      isTrue,
    );
    expect(
      tomSecretsProgramMatches('/opt/app/server', '/opt/app/server'),
      isTrue,
    );
    expect(
      tomSecretsProgramMatches('/opt/app.server', '/opt/appXserver'),
      isFalse,
    );
  });

  test('the release key and the group key file', () {
    final content = TomSecretsHostKeys(
      host: 'group:web-api',
      version: 1,
      writer: 'mbp',
      written: now,
    );
    final key = keyOf(pipeline);
    final added = content.withReleaseKey(entry: key.toJson());
    expect(
      TomSecretsReleaseKey.listOf(added.releaseKeys).single.keyId,
      pipeline.keyId,
    );
    expect(
      added.withReleaseKey(removeKeyId: pipeline.keyId).releaseKeys,
      isEmpty,
    );
    expect(
      tomSecretsReleaseFilePath('web-api', 'r1'),
      'releases/web-api/r1.json',
    );
    expect(tomSecretsReleasePlatform(), matches(r'^(linux|macos|windows)-'));
  });

  test('the helper mode makes a release key and signs with it (tsm '
      'release, which links no post-quantum code)', () async {
    final made = await tomSecretsIdentityHelperAnswer({'op': 'release.keygen'});
    final key = TomSecretsReleaseKey(
      key: TomSecretsApproverPublicKey.fromJson(
        (made['publicKey']! as Map).cast(),
      ),
      programs: const ['/opt/web-api/**'],
    );
    expect(key.keyId, made['keyId']);
    final signed = await tomSecretsIdentityHelperAnswer({
      'op': 'release.sign',
      'key': made['key'],
      'statement': {
        'id': 'r9',
        'program': '/opt/web-api/bin/server',
        'platform': 'linux-x64',
        'version': '9.0.0',
        'hash': v2,
        'released': now.toIso8601String(),
      },
    });
    final r = await TomSecretsRelease.accept(
      (signed['statement']! as Map).cast(),
      [key],
      now: now,
    );
    expect(r.previousHash, isNull);
    expect(
      await tomSecretsIdentityHelperAnswer({'op': 'release.sign'}),
      contains('error'),
    );
  });

  test('[D] an image release: digests for hashes, the repository for the '
      'program; it carries a pod\'s digest pin to the new digest', () async {
    final a = 'sha256:${'a1' * 32}';
    final b = 'sha256:${'b2' * 32}';
    final arm = 'sha256:${'c3' * 32}';
    final key = keyOf(pipeline, programs: const ['registry.example/**']);
    final json = await TomSecretsRelease.sign(
      pipeline,
      id: 'web-api-1-5',
      program: 'registry.example/web-api',
      platform: 'oci',
      version: '1.5',
      previousHash: a,
      hash: b,
      images: [arm],
      released: now.subtract(const Duration(minutes: 1)),
    );
    final r = await TomSecretsRelease.accept(json, [key], now: now);
    expect(r.isImage, isTrue);
    expect(r.images, [arm]);
    for (final current in [b, arm]) {
      expect(
        r.carriesImage(
          repository: 'registry.example/web-api',
          recorded: a,
          current: current,
        ),
        isTrue,
      );
    }
    expect(
      r.carriesImage(
        repository: 'registry.example/web-api',
        recorded: b,
        current: arm,
      ),
      isFalse,
      reason: 'another previous digest',
    );
    expect(
      r.carriesImage(
        repository: 'registry.example/other',
        recorded: a,
        current: b,
      ),
      isFalse,
    );
    // A program release never carries an image, nor the reverse.
    expect(
      r.carries(path: '/x', platform: 'oci', recorded: a, current: b),
      isFalse,
    );
    // Signed with its digests (tsm-release-v2): a digest added after
    // signing, one taken away, or the digests signed as tsm-release-v1
    // (before they were signed) break its signatures.
    expect(tomSecretsReleaseLabel(json), 'tsm-release-v2');
    final forged = 'sha256:${'f0' * 32}';
    for (final changed in [
      {
        ...json,
        'images': [arm, forged],
      },
      {...json}..remove('images'),
      await tomSecretsSignWorkload(pipeline, 'tsm-release-v1', {
        ...json,
      }..remove('signatures')),
    ]) {
      await expectLater(
        TomSecretsRelease.accept(changed, [key], now: now),
        throwsA(
          isA<TomSecretsReleaseException>().having(
            (e) => e.reason,
            'reason',
            'signature',
          ),
        ),
      );
    }
    // A statement without further digests is still tsm-release-v1.
    final single = await TomSecretsRelease.sign(
      pipeline,
      id: 'web-api-1-6',
      program: 'registry.example/web-api',
      platform: 'oci',
      version: '1.6',
      previousHash: b,
      hash: arm,
      released: now.subtract(const Duration(minutes: 1)),
    );
    expect(tomSecretsReleaseLabel(single), 'tsm-release-v1');
    expect(
      (await TomSecretsRelease.accept(single, [key], now: now)).images,
      isEmpty,
    );
    // A program's state in an image release, or images on a program's, is
    // malformed.
    for (final bad in [
      {...json, 'hash': 'a' * 64},
      {...json, 'platform': 'linux-x64'},
      {
        ...json,
        'images': ['sha256:short'],
      },
    ]) {
      await expectLater(
        TomSecretsRelease.accept(bad, [key], now: now),
        throwsA(isA<TomSecretsReleaseException>()),
      );
    }
    expect(
      tomSecretsImageRepository('registry.example:5000/acme/web-api:1.5'),
      'registry.example:5000/acme/web-api',
    );
    expect(
      tomSecretsImageRepository('ghcr.io/acme/web-api@$b'),
      'ghcr.io/acme/web-api',
    );
  });

  test('[D] an enclave release: PCR states for hashes; its measurements '
      'taken, and kept as the group key file\'s expected enclave', () async {
    Map<int, List<int>> pcrs(int image) => {
      0: List.filled(48, image),
      1: List.filled(48, 0x21),
      2: List.filled(48, 0x32),
      8: List.filled(48, 0x48),
    };
    final key = keyOf(pipeline, programs: const ['tom-secrets-enclave']);
    final json = await TomSecretsRelease.sign(
      pipeline,
      id: 'tom-secrets-enclave-0-125-0-nitro',
      program: tomSecretsEnclaveProgram,
      platform: tomSecretsEnclavePlatform,
      version: '0.125.0',
      previousHash: tomSecretsNitroPcrState(pcrs(1)),
      hash: tomSecretsNitroPcrState(pcrs(2)),
      released: now.subtract(const Duration(minutes: 1)),
    );
    final r = await TomSecretsRelease.accept(json, [key], now: now);
    expect(r.isEnclave, isTrue);
    expect(r.enclavePcrs, pcrs(2));
    expect(
      r.carries(
        path: tomSecretsEnclaveProgram,
        platform: 'nitro',
        recorded: 'a' * 64,
        current: 'b' * 64,
      ),
      isFalse,
      reason: 'it carries no grant\'s pin',
    );
    for (final bad in [
      // A program's hash, a changed measurement, an index twice.
      {...json, 'hash': 'a' * 64},
      {...json, 'hash': tomSecretsNitroPcrState(pcrs(3))},
      {...json, 'hash': 'pcr0:${'00' * 48} pcr0:${'11' * 48}'},
    ]) {
      await expectLater(
        TomSecretsRelease.accept(bad, [key], now: now),
        throwsA(isA<TomSecretsReleaseException>()),
        reason: '${bad['hash']}',
      );
    }

    // The expected enclave of a group's key file, from release statements.
    var group = TomSecretsHostKeys.group('web-api');
    expect(group.enclave, isNull);
    final at = DateTime.utc(2026, 12, 28, 8);
    var expected = TomSecretsEnclaveExpectation(
      kmsKey: 'arn:aws:kms:eu-central-1:111122223333:key/demo',
      region: 'eu-central-1',
      principal: 'arn:aws:iam::111122223333:role/tsm-parent',
      current: const {},
    ).withNext(r.enclavePcrs!, version: r.version);
    expect(expected.current, pcrs(2), reason: 'the first image is current');
    expect(expected.next, isNull);
    group = group.withEnclave(expected.writtenBy('mbp', at));
    expect(group.enclave!.current, pcrs(2));
    expect(group.enclave!.currentVersion, '0.125.0');
    // An update: the next image beside it, then finished.
    expected = group.enclave!.withNext({
      for (final e in pcrs(3).entries) e.key: Uint8List.fromList(e.value),
    }, version: '0.126.0');
    group = group.withEnclave(
      expected.writtenBy('mbp', at.add(const Duration(hours: 1))),
    );
    expect(group.enclave!.current, pcrs(2));
    expect(group.enclave!.next, pcrs(3));
    expect(group.enclave!.nextVersion, '0.126.0');
    group = group.withEnclave(
      group.enclave!.finished().writtenBy(
        'mbp',
        at.add(const Duration(hours: 2)),
      ),
    );
    expect(group.enclave!.current, pcrs(3));
    expect(group.enclave!.next, isNull);
    expect(group.enclave!.currentVersion, '0.126.0');
    // One entry, beside the program pins, which stay as they are.
    final withPin = group.withPin('g-1', 'a' * 64, by: 'mbp', at: at);
    expect(withPin.pins, hasLength(2));
    expect(withPin.enclave!.current, pcrs(3));
    expect(withPin.pinOf('g-1'), 'a' * 64);
    // A merge keeps both writers' entries; the newest wins.
    final older = TomSecretsEnclaveExpectation.inPins(
      const [],
      expected.writtenBy('bomber', at),
    );
    expect(
      TomSecretsEnclaveExpectation.ofPins([...older, ...withPin.pins])!.current,
      pcrs(3),
    );
    expect(withPin.withEnclave(null).enclave, isNull);
  });

  test('[D] a host\'s release keys in the primary, and a key file\'s next '
      'versions', () {
    final file = DemoVault().file;
    final keys = TomSecretsHostReleaseKeys(file);
    expect(keys.of('demo-host'), isEmpty);
    final entry = keyOf(pipeline).toJson();
    keys.set('demo-host', entry: entry);
    expect(keys.of('demo-host').single['keyId'], pipeline.keyId);
    expect(keys.hosts(), ['demo-host']);
    keys.set('demo-host', removeKeyId: pipeline.keyId);
    expect(keys.of('demo-host'), isEmpty);
    expect(keys.hosts(), isEmpty);

    final at = DateTime.utc(2026, 12, 25);
    var group = TomSecretsHostKeys.group(
      'web-api',
    ).withPin('g-1', v1, by: 'mbp', at: at);
    group = group.withNextPin('g-1', v2, by: 'mbp', at: at);
    expect(group.pinOf('g-1'), v1, reason: 'the pin kept');
    expect(group.nextPinOf('g-1'), v2);
    final server = TomSecretsHostKeysGrants(TomSecretsHostKeys(host: 'srv'))
      ..setNextPin('g-9', v2, by: 'mbp', at: at);
    expect(server.changed, isTrue);
    expect(server.keys.nextPinOf('g-9'), v2);
    expect(server.keys.pinOf('g-9'), isNull);
  });
}
