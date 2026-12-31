// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The Linux system install's identity key sealed to the TPM through
/// tpm2-tools (security.md, Where the identity key is kept), against a
/// stand-in for the tools: what they are asked, with what environment, and
/// that a seal opens only on the TPM that made it. The real TPM (swtpm) is
/// `tom_secrets_build/tool/system_install_check.sh` (buildkit :pipeline ci -- :system).
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/src/linux_tpm.dart';
import 'package:tom_secrets_service/src/tpm_store.dart';

/// A stand-in for tpm2-tools over one simulated TPM: `tpm2_create` seals
/// the input file under the TPM's secret, `tpm2_unseal` opens a loaded
/// object only when it was sealed by this TPM.
final class _FakeTpm {
  _FakeTpm() : seed = List.generate(16, (_) => Random.secure().nextInt(256));

  final List<int> seed;
  final calls = <List<String>>[];
  bool fail = false;

  List<int> _mask(List<int> data) => [
    for (var i = 0; i < data.length; i++) data[i] ^ seed[i % seed.length],
  ];

  Future<({int exitCode, Uint8List stdout, String stderr})> run(
    String executable,
    List<String> arguments,
    String workingDirectory,
  ) async {
    calls.add([executable, ...arguments]);
    if (fail) return (exitCode: 1, stdout: Uint8List(0), stderr: 'no TPM');
    File f(String name) => File('$workingDirectory/$name');
    String arg(String flag) => arguments[arguments.indexOf(flag) + 1];
    switch (executable.split('/').last) {
      case 'tpm2_createprimary':
        f(arg('-c')).writeAsStringSync('primary');
      case 'tpm2_create':
        final secret = f(arg('-i')).readAsBytesSync();
        f(arg('-u')).writeAsStringSync('pub');
        f(arg('-r')).writeAsBytesSync([...seed.take(4), ..._mask(secret)]);
      case 'tpm2_load':
        final priv = f(arg('-r')).readAsBytesSync();
        if (!_sameStart(priv, seed)) {
          return (
            exitCode: 1,
            stdout: Uint8List(0),
            stderr: 'integrity check failed',
          );
        }
        f(arg('-c')).writeAsBytesSync(priv.sublist(4));
      case 'tpm2_unseal':
        final data = f(arg('-c')).readAsBytesSync();
        return (
          exitCode: 0,
          stdout: Uint8List.fromList(_mask(data)),
          stderr: '',
        );
    }
    return (exitCode: 0, stdout: Uint8List(0), stderr: '');
  }

  static bool _sameStart(List<int> a, List<int> b) =>
      a.length >= 4 &&
      [for (var i = 0; i < 4; i++) a[i] == b[i]].every((x) => x);
}

void main() {
  late Directory dir;
  late Directory identity;
  setUp(() {
    dir = Directory.systemTemp.createTempSync('tsm_linux_tpm');
    identity = Directory('${dir.path}/identity')..createSync();
  });
  tearDown(() => dir.deleteSync(recursive: true));

  TomSecretsLinuxTpmKeys keys(_FakeTpm tpm) => TomSecretsLinuxTpmKeys(
    identityDirectory: identity.path,
    tools: '${dir.path}/bin',
    device: '${dir.path}/tpmrm0',
    run: tpm.run,
  );

  test(
    'a secret sealed to the TPM opens on it and on no other; the tools '
    'run with the TCTI, and leave nothing in the identity directory',
    () async {
      final tpm = _FakeTpm();
      final secret = Uint8List.fromList(List.generate(32, (i) => i));
      final sealed = await keys(tpm).wrap('demo', secret);
      expect(sealed.hash, tomSecretsLinuxTpmSeal);
      expect(
        utf8.decode(sealed.wrapped),
        isNot(contains(base64.encode(secret))),
      );
      expect(
        await keys(tpm).unwrap('demo', sealed.wrapped, sealed.hash),
        secret,
      );
      for (final call in tpm.calls) {
        expect(call.sublist(1, 3), ['-T', 'device:${dir.path}/tpmrm0']);
        expect(call.first, startsWith('${dir.path}/bin/tpm2_'));
      }
      expect(
        [
          for (final c in tpm.calls)
            if (!c.first.endsWith('tpm2_flushcontext')) c.first.split('/').last,
        ],
        [
          'tpm2_createprimary',
          'tpm2_create',
          'tpm2_createprimary',
          'tpm2_load',
          'tpm2_unseal',
        ],
      );
      // Every step starts with the transient objects flushed (a TPM without
      // a resource manager keeps them), and so does the end.
      for (var i = 0; i < tpm.calls.length; i++) {
        if (!tpm.calls[i].first.endsWith('tpm2_flushcontext')) {
          expect(tpm.calls[i - 1].first, endsWith('tpm2_flushcontext'));
        }
      }
      expect(tpm.calls.last.first, endsWith('tpm2_flushcontext'));
      expect(identity.listSync(), isEmpty);
      // Another machine's TPM.
      await expectLater(
        keys(_FakeTpm()).unwrap('demo', sealed.wrapped, sealed.hash),
        throwsA(isA<TomSecretsIdentityKeyUnavailable>()),
      );
      // A Windows seal (an RSA wrap) is not one of this TPM.
      await expectLater(
        keys(tpm).unwrap('demo', sealed.wrapped, 'SHA256'),
        throwsA(isA<TomSecretsIdentityKeyUnavailable>()),
      );
    },
  );

  test(
    'the identity store over it: the key file holds only the sealed '
    'secret, kept `tpm`, read back the same; a failing TPM is no key',
    () async {
      final tpm = _FakeTpm();
      final store = TomSecretsTpmIdentityStore(keys: keys(tpm));
      final file = File('${identity.path}/4242.json');
      final key = await TomSecretsServiceIdentityKey.loadOrCreateFile(
        file,
        kept: 'system',
        secretStore: store,
      );
      expect(key.keptIn, 'tpm');
      final json = jsonDecode(file.readAsStringSync()) as Map;
      expect(json.containsKey('secretKey'), isFalse);
      expect((json['secret'] as Map)['store'], 'tpm');
      expect((json['secret'] as Map)['hash'], tomSecretsLinuxTpmSeal);
      final again = await TomSecretsServiceIdentityKey.loadOrCreateFile(
        file,
        kept: 'system',
        secretStore: store,
      );
      expect(again.publicKey, key.publicKey);
      tpm.fail = true;
      await expectLater(
        TomSecretsServiceIdentityKey.loadOrCreateFile(
          file,
          kept: 'system',
          secretStore: store,
        ),
        throwsA(isA<TomSecretsIdentityKeyUnavailable>()),
      );
    },
  );

  test('available: the tools and the device; a root TCTI file names another '
      'interface, one others may write is ignored', () {
    final k = keys(_FakeTpm());
    expect(k.available, isFalse);
    Directory('${dir.path}/bin').createSync();
    File('${dir.path}/bin/tpm2_unseal').createSync();
    expect(k.available, isFalse, reason: 'no device');
    File('${dir.path}/tpmrm0').createSync();
    expect(k.available, isTrue);
    expect(k.tcti, 'device:${dir.path}/tpmrm0');
    final tcti = File('${dir.path}/$tomSecretsLinuxTpmTctiFile')
      ..writeAsStringSync('swtpm:host=127.0.0.1,port=2321\n');
    Process.runSync('chmod', ['644', tcti.path]);
    expect(k.tcti, 'swtpm:host=127.0.0.1,port=2321');
    Process.runSync('chmod', ['666', tcti.path]);
    expect(k.tcti, 'device:${dir.path}/tpmrm0');
  });
}
