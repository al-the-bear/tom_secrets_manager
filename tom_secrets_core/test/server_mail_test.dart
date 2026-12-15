// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// What a read-only server sends its approvers through their relay
/// mailboxes (protocol.md 6.14): a package to one device's slot key as an
/// `age` recipient, its mailbox the recipient's fingerprint, opened only
/// with that slot's secret; the waiting requests signed with the server's
/// approver key; the key file's relays and audit acknowledgements. Demo
/// keys and data only.
library;

import 'dart:math';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

Future<TomSecretsApproverKey> _approverKey(int seed) {
  final r = Random(seed);
  List<int> bytes() => [for (var i = 0; i < 32; i++) r.nextInt(256)];
  return TomSecretsApproverKey.fromSeeds(bytes(), bytes());
}

void main() {
  late TomSecretsSlotKeyPair mbp;
  late TomSecretsSlotKeyPair other;
  late TomSecretsApproverKey server;

  setUpAll(() async {
    mbp = await TomSecretsSlotKeyPair.generate();
    other = await TomSecretsSlotKeyPair.generate();
    server = await _approverKey(7);
  });

  test(
    'a slot key is a mailbox: its member key has the same fingerprint',
    () async {
      final me = await tomSecretsSlotMemberKey(mbp);
      expect(me.recipient.fingerprint, tomSecretsSlotMailbox(mbp.publicKey));
      expect(
        tomSecretsSlotMailbox(mbp.publicKey),
        isNot(tomSecretsSlotMailbox(other.publicKey)),
      );
      me.dispose();
    },
  );

  test('waiting requests travel signed, opened only with the slot they are '
      'for, verified under the server\'s approver key', () async {
    final signed = await tomSecretsSignWaiting(
      host: 'srv',
      requests: [
        {
          'approvalId': 'a1',
          'approvalCode': 'ABCDEFGHIJ',
          'expires': '2099-01-01T00:00:00.000Z',
        },
      ],
      published: DateTime.utc(2026, 12, 15),
      signer: server,
    );
    final bytes = await tomSecretsSealServerMail(
      TomSecretsServerMail.waiting('srv', signed, sent: DateTime.utc(2026)),
      to: mbp.publicKey,
    );
    final me = await tomSecretsSlotMemberKey(mbp);
    final mail = await tomSecretsOpenServerMail(bytes, me: me);
    expect(mail.kind, TomSecretsServerMailKind.waiting);
    final list = await tomSecretsVerifyWaiting(
      mail.waiting!,
      host: 'srv',
      hostKey: server.publicKey,
    );
    expect(list.requests.single['approvalId'], 'a1');
    // Another server's key does not vouch for it.
    await expectLater(
      tomSecretsVerifyWaiting(
        mail.waiting!,
        host: 'srv',
        hostKey: (await _approverKey(8)).publicKey,
      ),
      throwsA(isA<TomSecretsWaitingException>()),
    );
    final stranger = await tomSecretsSlotMemberKey(other);
    await expectLater(
      tomSecretsOpenServerMail(bytes, me: stranger),
      throwsA(
        isA<TomSecretsServerMailException>().having(
          (e) => e.reason,
          'reason',
          'no_slot',
        ),
      ),
    );
    me.dispose();
    stranger.dispose();
  });

  test('withdrawals and audit batches', () async {
    final me = await tomSecretsSlotMemberKey(mbp);
    final withdrawn = await tomSecretsOpenServerMail(
      await tomSecretsSealServerMail(
        TomSecretsServerMail.withdrawn('srv', ['a1'], sent: DateTime.utc(2026)),
        to: mbp.publicKey,
      ),
      me: me,
    );
    expect(withdrawn.approvalIds, ['a1']);
    final entry = TomSecretsAuditEntry.after(0, tomSecretsAuditGenesis, {
      'outcome': 'served',
    });
    final audit = await tomSecretsOpenServerMail(
      await tomSecretsSealServerMail(
        TomSecretsServerMail.audit(
          'srv',
          [entry],
          [
            {'seq': '1'},
          ],
          sent: DateTime.utc(2026),
        ),
        to: mbp.publicKey,
      ),
      me: me,
    );
    expect(audit.entries.single.seq, entry.seq);
    expect(audit.heads.single['seq'], '1');
    me.dispose();
  });

  test('the key file\'s relays and audit acknowledgements', () {
    var server = const TomSecretsHostKeysServer(
      readOnly: true,
      relays: [(relay: 'tsm:https://relay.example', token: 'demo-token')],
    );
    server = server.acknowledged('mbp', 12).acknowledged('legion', 7);
    expect(server.acknowledged('mbp', 3), same(server));
    expect(server.auditAcked, 12);
    final back = TomSecretsHostKeysServer.fromJson(server.toJson());
    expect(back.readOnly, isTrue);
    expect(back.relays.single.token, 'demo-token');
    expect(back.auditAcks, hasLength(2));
    expect(back.other, isEmpty);
    expect('$back', isNot(contains('demo-token')));
  });

  test('the server\'s own token in the section: its reach without it', () {
    final server = const TomSecretsHostKeysServer().copyWith(
      token: TomSecretsServerToken(
        token: 'github_pat_demo',
        expires: DateTime.utc(2027, 6),
        repositories: const ['demo/srv-vaults'],
      ),
    );
    final back = TomSecretsHostKeysServer.fromJson(server.toJson());
    expect(back.token!.token, 'github_pat_demo');
    expect(back.token!.readOnly, isTrue);
    expect(back.token!.reach(), {
      'repositories': ['demo/srv-vaults'],
      'readOnly': true,
      'expires': '2027-06-01T00:00:00.000Z',
    });
    expect('${back.token}', isNot(contains('github_pat_demo')));
    expect(TomSecretsServerToken.nameFor('srv'), 'tsm-srv');
    expect(back.other, isEmpty);
  });
}
