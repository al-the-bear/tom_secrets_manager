// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The waiting requests a host publishes for its approvers (protocol.md
/// 7.5): read only by the slot keys it was written to, taken only when the
/// host's approver key signed it, kept within the limits, never a value.
/// Demo keys and data only.
library;

import 'dart:math';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

Future<TomSecretsApproverKey> _approverKey(int seed) {
  final r = Random(seed);
  List<int> bytes() => [for (var i = 0; i < 32; i++) r.nextInt(256)];
  return TomSecretsApproverKey.fromSeeds(bytes(), bytes());
}

Map<String, Object?> _request(int n, {DateTime? expires}) => {
  'approvalId': 'a-$n',
  'approvalCode': 'K7QX2MBR4$n',
  'since': '2026-12-04T10:00:00.000Z',
  'expires': (expires ?? DateTime.utc(2100)).toIso8601String(),
  'identity': {
    'kind': 'exe',
    'exe': '/opt/demo-app/bin/server',
    'args': ['--port', '8080'],
    'cwd': '/opt/demo-app',
    'uid': 1000,
  },
  'refs': ['team/Api/Token'],
  'resolved': [
    {'store': 'team', 'path': 'Api/Token', 'kind': 'login'},
  ],
};

void main() {
  late TomSecretsApproverKey hostKey;
  late TomSecretsSlotKeyPair host;
  late TomSecretsSlotKeyPair desktop;
  late TomSecretsSlotKeyPair stranger;

  setUpAll(() async {
    hostKey = await _approverKey(1);
    host = await TomSecretsSlotKeyPair.generate();
    desktop = await TomSecretsSlotKeyPair.generate();
    stranger = await TomSecretsSlotKeyPair.generate();
  });

  Future<Uint8List> seal(
    List<Map<String, Object?>> requests, {
    TomSecretsApproverKey? signer,
  }) => tomSecretsSealWaiting(
    host: 'server1',
    requests: requests,
    published: DateTime.utc(2026, 12, 4, 10),
    signer: signer ?? hostKey,
    readers: [host.publicKey, desktop.publicKey],
  );

  test('every reader opens it; the list, its time and its host', () async {
    final file = await seal([_request(1), _request(2)]);
    for (final reader in [host, desktop]) {
      final list = await tomSecretsOpenWaiting(
        file,
        host: 'server1',
        secret: reader,
        hostKey: hostKey.publicKey,
      );
      expect(list.host, 'server1');
      expect(list.published, DateTime.utc(2026, 12, 4, 10));
      expect(list.requests.map((r) => r['approvalId']), ['a-1', 'a-2']);
      expect(list.requests.first['identity'], _request(1)['identity']);
    }
  });

  test('a device it was not written to cannot open it', () async {
    final file = await seal([_request(1)]);
    await expectLater(
      tomSecretsOpenWaiting(
        file,
        host: 'server1',
        secret: stranger,
        hostKey: hostKey.publicKey,
      ),
      throwsA(
        isA<TomSecretsWaitingException>().having(
          (e) => e.reason,
          'reason',
          'no_slot',
        ),
      ),
    );
  });

  test('signed by another key, or opened as another host: not taken', () async {
    final file = await seal([_request(1)], signer: await _approverKey(2));
    await expectLater(
      tomSecretsOpenWaiting(
        file,
        host: 'server1',
        secret: desktop,
        hostKey: hostKey.publicKey,
      ),
      throwsA(
        isA<TomSecretsWaitingException>().having(
          (e) => e.reason,
          'reason',
          'unsigned',
        ),
      ),
    );
    final good = await seal([_request(1)]);
    // The path is bound in: the file of server1 does not open as server2's.
    await expectLater(
      tomSecretsOpenWaiting(
        good,
        host: 'server2',
        secret: desktop,
        hostKey: hostKey.publicKey,
      ),
      throwsA(isA<TomSecretsWaitingException>()),
    );
  });

  test('at most 32 requests, the newest kept; expired ones are not '
      'current', () async {
    final file = await seal([
      for (var i = 0; i < 40; i++)
        _request(i, expires: i == 39 ? DateTime.utc(2000) : null),
    ]);
    final list = await tomSecretsOpenWaiting(
      file,
      host: 'server1',
      secret: desktop,
      hostKey: hostKey.publicKey,
    );
    expect(list.requests, hasLength(tomSecretsWaitingMaxRequests));
    expect(list.requests.first['approvalId'], 'a-8');
    expect(list.current(DateTime.utc(2026, 12, 4)), hasLength(31));
  });

  test('a host name is one path segment', () {
    expect(tomSecretsWaitingPath('server1'), 'waiting/server1.tsmx');
    for (final bad in ['', '..', 'a/b', r'a\b']) {
      expect(() => tomSecretsWaitingPath(bad), throwsArgumentError);
    }
  });
}
