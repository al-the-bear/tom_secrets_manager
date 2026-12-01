// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The Windows system-installed service (`tsm install --system`): the mode
/// it takes from its account and the install's record, the checks of its
/// data directory, and its own key store. Measured facts are recorded, so
/// these run on every OS. Demo data only.
library;

import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

const _user = 'S-1-5-21-1-2-3-1001';

TomSecretsSystemInstall _record({String sid = _user}) =>
    TomSecretsSystemInstall(
      prefix: r'C:\Program Files\Tom Secrets Manager',
      version: '0.31.2',
      installed: DateTime.utc(2026, 12, 1),
      windows: true,
      users: [
        TomSecretsSystemUser(
          sid: sid,
          name: 'demo',
          dataDirectory: r'C:\ProgramData\Tom Secrets Manager\' + sid,
          runtimeDirectory:
              r'C:\Users\demo\AppData\Local\TomSecretsManager'
              r'\run',
        ),
      ],
    );

String get _account =>
    tomSecretsWindowsServiceSid(tomSecretsWindowsServiceName(_user));

TomSecretsWindowsAcl _acl(String owner, List<String> granted) => (
  owner: owner,
  aces: [
    for (final sid in granted)
      (allow: true, mask: 0x1F01FF, inherited: false, sid: sid),
  ],
);

void main() {
  group('the mode', () {
    test('the account the record names for a user serves that user', () {
      final mode = TomSecretsWindowsSystemMode.detect(
        ownUser: () => _account,
        record: _record,
      )!;
      expect(mode.user.sid, _user);
      expect(mode.serviceSid, _account);
      expect(mode.bootstrapPath, '${mode.dataDirectory}\\bootstrap.yaml');
      expect(mode.keyStorePath, '${mode.dataDirectory}\\keys.json');
      expect(mode.agentPipe, r'\\.\pipe\tsm-ssh-agent-' + _user);
      expect(mode.dataGrantees, {_account, 'S-1-5-18'});
      final runtime = mode.runtime;
      expect(runtime.transport, TomSecretsTransport.tcp);
      expect(runtime.windowsGrantees, {_user, 'S-1-5-18', _account});
      expect(runtime.clientPortFile, endsWith(r'\run\client.port'));
    });

    test('a user\'s own account is no system mode', () {
      expect(
        TomSecretsWindowsSystemMode.detect(
          ownUser: () => _user,
          record: _record,
        ),
        isNull,
      );
    });

    test('a service account no trusted record names refuses the start', () {
      for (final record in [
        () => null,
        () => _record(sid: 'S-1-5-21-1-2-3-1002'),
      ]) {
        expect(
          () => TomSecretsWindowsSystemMode.detect(
            ownUser: () => _account,
            record: record,
          ),
          throwsA(
            isA<TomSecretsSystemModeException>().having(
              (e) => e.message,
              'message',
              contains('tsm install --system'),
            ),
          ),
        );
      }
    });

    test('the data directory is the account\'s and SYSTEM\'s alone', () {
      final mode = TomSecretsWindowsSystemMode.detect(
        ownUser: () => _account,
        record: _record,
      )!;
      mode.checkDataDirectory(
        aclOf: (_) => _acl(_account, [_account, 'S-1-5-18']),
      );
      for (final (why, acl) in [
        ('unreadable', null),
        ('owned by the user', _acl(_user, [_account, 'S-1-5-18'])),
        ('granting the user', _acl(_account, [_account, 'S-1-5-18', _user])),
        (
          'granting the administrators',
          _acl(_account, [_account, 'S-1-5-32-544']),
        ),
      ]) {
        expect(
          () => mode.checkDataDirectory(aclOf: (_) => acl),
          throwsA(isA<TomSecretsSystemModeException>()),
          reason: why,
        );
      }
    });
  });

  group('the key store', () {
    late Directory dir;

    setUp(() => dir = Directory.systemTemp.createTempSync('tsm_keys'));
    tearDown(() => dir.deleteSync(recursive: true));

    test('reads, writes and deletes, kept in one file', () async {
      final path = '${dir.path}${Platform.pathSeparator}keys.json';
      final store = TomSecretsFileSecretStore(path);
      expect(await store.isAvailable(), isTrue);
      expect(await store.read('tsm.key-file.demo'), isNull);
      await store.write('tsm.key-file.demo', 'ZGVtby1rZXktZmlsZQ==');
      await store.write('tsm.github-token.demo', 'demo-token');
      // Another instance on the same file sees what was written.
      final again = TomSecretsFileSecretStore(path);
      expect(await again.read('tsm.key-file.demo'), 'ZGVtby1rZXktZmlsZQ==');
      await again.delete('tsm.key-file.demo');
      expect(await store.read('tsm.key-file.demo'), isNull);
      expect(await store.read('tsm.github-token.demo'), 'demo-token');
      await store.delete('nothing.there');
      expect(File('$path.new').existsSync(), isFalse);
    });

    test('a file that is no key store is not available', () async {
      final path = '${dir.path}${Platform.pathSeparator}keys.json';
      File(path).writeAsStringSync('[1, 2]');
      final store = TomSecretsFileSecretStore(path);
      expect(await store.isAvailable(), isFalse);
      expect(store.read('x'), throwsA(isA<FormatException>()));
    });
  });
}
