// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:test/test.dart';
import 'package:tom_github_api/testing.dart' show FakeGitHubServer;
import 'package:tom_kdbx_store/tom_kdbx_store.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'support/vaults.dart';

const _repo = 'al-the-bear/demo-vaults';
const _password = 'phone-demo-pw';

/// A client whose every request fails as without a network.
final class _Offline extends http.BaseClient {
  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) =>
      Future.error(const SocketException('no network'));
}

Matcher _problem(TomSecretsFirstRunProblem problem, String text) => throwsA(
  isA<TomSecretsFirstRunException>()
      .having((e) => e.problem, 'problem', problem)
      .having((e) => e.message, 'message', contains(text)),
);

void main() {
  late FakeGitHubServer server;

  setUp(() => server = FakeGitHubServer()..repo(_repo));

  TomSecretsGitHubPrimaryLocation at(
    String locator, {
    http.Client? client,
  }) {
    final location = TomSecretsGitHubPrimaryLocation(
      TomSecretsVaultLocator.parse(locator) as TomSecretsGitHubLocator,
      token: 'demo-token',
      device: 'iphone',
      httpClient: client ?? server.client,
      baseUrl: FakeGitHubServer.baseUrl,
    );
    addTearDown(location.close);
    return location;
  }

  group('inspect', () {
    test('free: a repository with commits and no file there', () async {
      server.commitFiles(_repo, {'README.md': '# vaults'});
      expect(
        await at('github:$_repo/primary.kdbx').inspect(),
        TomSecretsGitHubLocationState.free,
      );
    });

    test('free: a repository whose branch has no file yet', () async {
      expect(
        await at('github:$_repo/primary.kdbx').inspect(),
        TomSecretsGitHubLocationState.free,
      );
    });

    test('a vault, and a file that is not one', () async {
      server.commitFiles(_repo, {'notes.kdbx': 'not a vault'});
      await at('github:$_repo/primary.kdbx').createPrimary(
        _password,
        argon2: testArgon2,
      );
      expect(
        await at('github:$_repo/primary.kdbx').inspect(),
        TomSecretsGitHubLocationState.vault,
      );
      expect(
        await at('github:$_repo/notes.kdbx').inspect(),
        TomSecretsGitHubLocationState.notAVault,
      );
    });

    test('a repository the token cannot see is repositoryNotFound', () {
      expect(
        at('github:al-the-bear/nothing-here/primary.kdbx').inspect(),
        _problem(
          TomSecretsFirstRunProblem.repositoryNotFound,
          'al-the-bear/nothing-here',
        ),
      );
    });

    test('a refused token is tokenRefused', () {
      server.canned.add(
        http.Response(jsonEncode({'message': 'Bad credentials'}), 401),
      );
      expect(
        at('github:$_repo/primary.kdbx').inspect(),
        _problem(TomSecretsFirstRunProblem.tokenRefused, 'refused the token'),
      );
    });

    test('a repository without a commit is repositoryEmpty', () {
      server.repo(_repo).uninitialized = true;
      expect(
        at('github:$_repo/primary.kdbx').inspect(),
        _problem(TomSecretsFirstRunProblem.repositoryEmpty, 'README'),
      );
    });

    test('no network is unreachable', () {
      expect(
        at('github:$_repo/primary.kdbx', client: _Offline()).inspect(),
        _problem(TomSecretsFirstRunProblem.unreachable, 'network'),
      );
    });
  });

  group('createPrimary', () {
    test('a new primary: one commit by the device, Argon2id, opened with '
        'the master password alone', () async {
      server.commitFiles(_repo, {'README.md': '# vaults'});
      await at('github:$_repo/vaults/primary.kdbx').createPrimary(
        _password,
        argon2: testArgon2,
      );
      final bytes = server.bytesAt(_repo, 'vaults/primary.kdbx')!;
      final file = await KdbxFormat().read(
        bytes,
        Credentials(ProtectedValue.fromString(_password)),
      );
      expect(file.argon2?.type, KdbxArgon2Type.argon2id);
      expect(
        file.body.meta.customData[tomSecretsFormatKey],
        tomSecretsFormatVersion,
      );
      final head = server.commits[server.repo(_repo).refs['heads/main']]!;
      expect(head.message, 'tsm: primary.kdbx from iphone');
      expect(TomSecretsDeviceRecords(file).list(), isEmpty);
    });

    test('with the maker\'s device record in the first commit', () async {
      final slot = await TomSecretsSlotKeyPair.generate();
      await at('github:$_repo/primary.kdbx').createPrimary(
        _password,
        argon2: testArgon2,
        deviceRecord: TomSecretsDeviceRecord(
          device: 'iphone',
          platform: 'ios',
          paired: DateTime.utc(2026, 12, 8),
          githubAuth: TomSecretsGitHubAuth.token,
          outerKey: slot.publicKey.toBase64(),
        ),
      );
      final file = await KdbxFormat().read(
        server.bytesAt(_repo, 'primary.kdbx')!,
        Credentials(ProtectedValue.fromString(_password)),
      );
      final record = TomSecretsDeviceRecords(file).byDevice('iphone')!;
      expect(record.platform, 'ios');
      expect(record.githubAuth, TomSecretsGitHubAuth.token);
      expect(record.outerKey, slot.publicKey.toBase64());
    });

    test('a place that holds a file is primaryExists, the file untouched',
        () async {
      server.commitFiles(_repo, {'primary.kdbx': 'not a vault'});
      await expectLater(
        at('github:$_repo/primary.kdbx').createPrimary(
          _password,
          argon2: testArgon2,
        ),
        _problem(TomSecretsFirstRunProblem.primaryExists, 'primary.kdbx'),
      );
      expect(server.fileAt(_repo, 'primary.kdbx'), 'not a vault');
    });

    test('a .tsmx name is inconsistent: it needs a repository key', () {
      expect(
        at('github:$_repo/primary.kdbx.tsmx').createPrimary(
          _password,
          argon2: testArgon2,
        ),
        _problem(TomSecretsFirstRunProblem.inconsistent, 'repository key'),
      );
    });
  });
}
