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
/// - a signer grant (Windows, elevated): two throwaway code-signing
///   certificates, A with the Store's publisher (as
///   `tom_secrets_build/windows/store_admission_check.ps1` makes it) and B,
///   trusted in the machine's root store for the test and removed after;
///   `Set-AuthenticodeSignature` signs copies of a program; one grant
///   (`signer:authenticode:<subject>;root=<sha1>`) serves both of A's
///   builds, B's asks, an unsigned file and one whose signature was cut
///   are refused (`WinVerifyTrust`);
/// - the `authenticode` value read and written, and the Windows structures'
///   layout (every platform);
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

/// Throwaway Authenticode certificates in the machine's stores (Windows,
/// elevated): made in `LocalMachine\My`, trusted in `LocalMachine\Root`
/// for the test, both removed by [dispose].
final class _WindowsSigners {
  _WindowsSigners(this.dir);

  final Directory dir;
  final Map<String, String> _thumbprints = {};

  /// Whether this session is elevated (the machine's stores need it).
  static Future<bool> elevated() async {
    final r = await Process.run('powershell', [
      '-NoProfile',
      '-Command',
      '([Security.Principal.WindowsPrincipal][Security.Principal.'
          'WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.'
          'WindowsBuiltInRole]::Administrator)',
    ]);
    return '${r.stdout}'.trim() == 'True';
  }

  /// Windows PowerShell's environment: this process's without
  /// `PSModulePath`, which a PowerShell 7 session (an SSH login) points at
  /// its own modules, so Windows PowerShell would miss its Security module
  /// and the `Cert:` drive.
  static Map<String, String> get _env => {
    for (final e in Platform.environment.entries)
      if (e.key.toUpperCase() != 'PSMODULEPATH') e.key: e.value,
  };

  Future<String> _ps(String script) async {
    final r = await Process.run(
      'powershell',
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        r"$ErrorActionPreference='Stop'; " + script,
      ],
      environment: _env,
      includeParentEnvironment: false,
    );
    if (r.exitCode != 0) throw StateError('powershell: ${r.stderr}');
    return '${r.stdout}'.trim();
  }

  /// Makes and trusts a certificate of [subject]; answers its thumbprint.
  Future<String> certificate(String subject) async {
    final cer = '${dir.path}\\${_thumbprints.length}.cer';
    final thumb = await _ps(
      "\$c = New-SelfSignedCertificate -Type Custom -Subject '$subject' "
      "-FriendlyName 'Tom Secrets Manager signer grant test (throwaway)' "
      "-KeyUsage DigitalSignature -CertStoreLocation 'Cert:\\LocalMachine\\My' "
      "-TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3', "
      "'2.5.29.19={text}'); "
      "Export-Certificate -Cert \$c -FilePath '$cer' | Out-Null; "
      "Import-Certificate -FilePath '$cer' "
      "-CertStoreLocation 'Cert:\\LocalMachine\\Root' | Out-Null; "
      '\$c.Thumbprint',
    );
    _thumbprints[subject] = thumb;
    return thumb;
  }

  /// Signs [file] with the certificate of [subject].
  Future<void> sign(String file, String subject) => _ps(
    "\$c = Get-Item 'Cert:\\LocalMachine\\My\\${_thumbprints[subject]}'; "
    "\$s = Set-AuthenticodeSignature -FilePath '$file' -Certificate \$c "
    "-HashAlgorithm SHA256; if (\$s.Status -ne 'Valid') "
    "{ throw \$s.StatusMessage }",
  );

  /// Removes the certificates (and their private keys, which Windows
  /// PowerShell's provider keeps when it removes a certificate) from every
  /// store they went into: `My`, `Root`, and the intermediate store, where
  /// `New-SelfSignedCertificate` puts a copy of a self-signed certificate.
  /// Answers how many are left anywhere in the machine's or the user's
  /// stores (0); safe to call again.
  Future<int> dispose() async {
    final thumbs = _thumbprints.values.toList();
    _thumbprints.clear();
    var left = 0;
    if (thumbs.isNotEmpty) {
      final list = thumbs.map((t) => "'$t'").join(',');
      final r = await Process.run(
        'powershell',
        [
          '-NoProfile',
          '-NonInteractive',
          '-Command',
          "foreach (\$t in @($list)) { "
              "\$c = Get-Item \"Cert:\\LocalMachine\\My\\\$t\" "
              '-ErrorAction SilentlyContinue; '
              'if (\$c) { \$k = [Security.Cryptography.X509Certificates.'
              'RSACertificateExtensions]::GetRSAPrivateKey(\$c); '
              'if (\$k -is [Security.Cryptography.RSACng]) '
              '{ \$k.Key.Delete() } }; '
              "foreach (\$s in 'LocalMachine\\My','LocalMachine\\Root',"
              "'LocalMachine\\CA','CurrentUser\\CA','CurrentUser\\My') "
              '{ Remove-Item -Force -ErrorAction SilentlyContinue '
              '"Cert:\\\$s\\\$t" } }; '
              '@(Get-ChildItem -Recurse Cert:\\ | Where-Object '
              '{ @($list) -contains \$_.Thumbprint }).Count',
        ],
        environment: _env,
        includeParentEnvironment: false,
      );
      left = int.tryParse('${r.stdout}'.trim()) ?? thumbs.length;
    }
    if (dir.existsSync()) dir.deleteSync(recursive: true);
    return left;
  }
}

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
    // SHA-1 and 3DES, which `security import` reads: OpenSSL 4's defaults
    // (PBMAC1) fail its MAC check.
    await _run('openssl', [
      'pkcs12', '-export', '-inkey', '$base.key', '-in', '$base.crt', //
      '-out', '$base.p12', '-passout', 'pass:demo', //
      '-certpbe', 'PBE-SHA1-3DES', '-keypbe', 'PBE-SHA1-3DES', //
      '-macalg', 'sha1',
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
  ///
  /// codesign finds the identity only in a keychain on the user's search
  /// list, which every process of the user shares: the throwaway keychain
  /// is added for the signing and taken off again, each change read from
  /// the list as it is then and made under a lock every run of these tests
  /// takes (two runs changing the list at once dropped each other's
  /// keychain from it).
  Future<void> sign(String file, String name, String identifier) async {
    final hash = RegExp('([0-9A-F]{40}) "$name"')
        .firstMatch(await _run('security', ['find-identity', keychain]))!;
    Future<List<String>> searchList() async => [
      for (final l in (await _run('security', [
        'list-keychains',
        '-d',
        'user',
      ])).split('\n'))
        if (l.trim().isNotEmpty) l.trim().replaceAll('"', ''),
    ];
    Future<void> setSearchList(List<String> list) =>
        _run('security', ['list-keychains', '-d', 'user', '-s', ...list]);
    Future<void> underLock(Future<void> Function() body) async {
      final lock = await File(
        '${Directory.systemTemp.path}/tsm_signers_search_list.lock',
      ).open(mode: FileMode.append);
      try {
        await lock.lock(FileLock.blockingExclusive);
        await body();
      } finally {
        await lock.close();
      }
    }

    await underLock(
      () async => setSearchList([...await searchList(), keychain]),
    );
    try {
      await _run('codesign', [
        '-f', '--keychain', keychain, '-s', hash.group(1)!, //
        '-i', identifier, file,
      ]);
    } finally {
      await underLock(
        () async => setSearchList([
          for (final k in await searchList())
            // The list names it by its real path (/private/var/... for
            // /var/... on macOS).
            if (k != keychain && k != _realPath(keychain)) k,
        ]),
      );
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

  test('an Authenticode signer grant: a new build of the granted publisher '
      'is served, another publisher\'s asks; unsigned and cut signatures '
      'refused', () async {
    if (!await _WindowsSigners.elevated()) {
      markTestSkipped('needs an elevated session (the machine\'s stores)');
      return;
    }
    final signers = _WindowsSigners(
      Directory.systemTemp.createTempSync('tsm_authenticode'),
    );
    addTearDown(signers.dispose);
    const store = 'CN=4421D297-1007-4750-8443-0D40DFCB06EF';
    const other = 'CN=TSM Test Publisher B';
    await signers.certificate(store);
    await signers.certificate(other);
    final system32 = '${Platform.environment['SystemRoot']}\\System32';
    Future<String> build(String name, String from, String? subject) async {
      final path = '${signers.dir.path}\\$name.exe';
      File('$system32\\$from').copySync(path);
      if (subject != null) await signers.sign(path, subject);
      return path;
    }

    final a1 = await build('a1', 'whoami.exe', store);
    final a2 = await build('a2', 'hostname.exe', store);
    final b1 = await build('b1', 'whoami.exe', other);
    final signing = TomSecretsWindowsCodeSigning();
    final signerA = signing.signerOf(a1)!;
    expect(signerA.kind, 'authenticode');
    expect(signerA.value, startsWith(store));
    expect(signerA.label, '4421D297-1007-4750-8443-0D40DFCB06EF');
    expect(signing.signerOf(a2)!.value, signerA.value);
    expect(signing.satisfies(a2, 'authenticode', signerA.value), isTrue);
    expect(signing.satisfies(b1, 'authenticode', signerA.value), isFalse);
    expect(signing.satisfies(a2, 'macos-dr', signerA.value), isFalse);
    // Unsigned, and a signature cut off the end of the file.
    final unsigned = File('${signers.dir.path}\\plain.txt')
      ..writeAsStringSync('not a program');
    expect(signing.signerOf(unsigned.path), isNull);
    final cut = File('${signers.dir.path}\\cut.exe');
    final bytes = File(a1).readAsBytesSync();
    cut.writeAsBytesSync(bytes.sublist(0, bytes.length - 64));
    expect(signing.satisfies(cut.path, 'authenticode', signerA.value), isFalse);

    // The service: one grant pinned to A serves A's new build; B's asks.
    final program = '${signers.dir.path}\\server.exe';
    File(a1).copySync(program);
    final s = await start(program);
    final event = await approveNext(s.admin, s.demo, 'signer');
    expect((event['signer']! as Map)['value'], signerA.value);
    File(a2).copySync(program);
    expect(await get(s.demo), 'demo-api-token');
    File(b1).copySync(program);
    expect(await get(s.demo), 'refused:approval_needed');
    await s.admin.close();
    await s.service.stop();

    // Nothing of the test is left in the machine's or the user's stores
    // (the intermediate store's copies and the private keys included).
    expect(await signers.dispose(), 0, reason: 'certificates left');
  }, skip: Platform.isWindows ? false : 'Windows signatures (WinVerifyTrust)');

  test('the authenticode value is read and written; the Windows structures '
      'have the x64 layout; no code signing offers and holds nothing', () {
    final value = tomSecretsAuthenticodeValue(
      'CN=Peter Kyaw, O=Peter Kyaw, C=DE',
      'A1' * 20,
    );
    expect(value, 'CN=Peter Kyaw, O=Peter Kyaw, C=DE;root=${'a1' * 20}');
    expect(tomSecretsParseAuthenticode(value), (
      'CN=Peter Kyaw, O=Peter Kyaw, C=DE',
      'a1' * 20,
    ));
    // A semicolon in the subject: the last `;root=` counts.
    expect(
      tomSecretsParseAuthenticode('CN=a;root=x, O=b;root=${'0f' * 20}')!.$1,
      'CN=a;root=x, O=b',
    );
    for (final bad in ['CN=x', 'CN=x;root=12', ';root=${'0f' * 20}']) {
      expect(tomSecretsParseAuthenticode(bad), isNull, reason: bad);
    }
    expect(tomSecretsAuthenticodeLabel('CN=Peter Kyaw, O=Acme'), 'Peter Kyaw');
    expect(tomSecretsAuthenticodeLabel('CN="Acme, Inc.", C=US'), 'Acme, Inc.');
    expect(tomSecretsAuthenticodeLabel('O=Acme'), 'O=Acme');
    expect(
      TomSecretsPin.parse('signer:authenticode:$value'),
      isA<TomSecretsPinSigner>()
          .having((p) => p.kind, 'kind', 'authenticode')
          .having((p) => p.value, 'value', value),
    );
    // LP64 (macOS, Linux) and Windows x64 lay pointers out alike.
    expect(tomSecretsWindowsStructSizes(), {
      'WINTRUST_FILE_INFO': 32,
      'WINTRUST_DATA': 88,
      'GUID': 16,
    });
    const none = TomSecretsNoCodeSigning();
    expect(none.signerOf('/bin/sh'), isNull);
    expect(none.satisfies('/bin/sh', 'authenticode', value), isFalse);
  });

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

/// [path] with its symbolic links resolved (its folder's, when the file is
/// gone), as the keychain search list names it.
String _realPath(String path) {
  final file = File(path);
  if (file.existsSync()) return file.resolveSymbolicLinksSync();
  return '${file.parent.resolveSymbolicLinksSync()}/${file.uri.pathSegments.last}';
}
