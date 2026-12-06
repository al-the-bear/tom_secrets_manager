// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The audit chain (protocol.md 7.7): a removed, reordered or changed record
/// breaks the chain where it happened; a signed head that does not verify,
/// or that names another hash, is flagged; the repository batch is sealed to
/// the approvers' slot keys and bound to its path; the approver's state
/// alerts when a host is behind (24 hours, 7 days on a development
/// profile), broken, or unsigned for longer than ten minutes. Demo keys
/// only.
library;

import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

void main() {
  final now = DateTime.utc(2026, 12, 6, 12);
  late TomSecretsTrust srv;
  late TomSecretsTrust rogue;
  late TomSecretsApproverPublicKey srvKey;

  setUpAll(() async {
    srv = TomSecretsTrust.create('srv', now: now);
    rogue = TomSecretsTrust.create('srv', now: now);
    srvKey = (await srv.approverKey()).publicKey;
  });

  /// Entries 1..[n] of a demo chain.
  List<TomSecretsAuditEntry> chain(int n) {
    final out = <TomSecretsAuditEntry>[];
    var prev = tomSecretsAuditGenesis;
    for (var i = 1; i <= n; i++) {
      final e = TomSecretsAuditEntry(
        seq: i,
        prev: prev,
        record: {
          'time': now.add(Duration(seconds: i)).toIso8601String(),
          'refs': ['fleet/Db/main'],
          'outcome': 'allowed',
        },
      );
      out.add(e);
      prev = e.hash;
    }
    return out;
  }

  Future<Map<String, Object?>> head(
    List<TomSecretsAuditEntry> entries, {
    TomSecretsTrust? signer,
    DateTime? at,
  }) async => tomSecretsSignAuditHead(
    host: 'srv',
    seq: entries.last.seq,
    hash: entries.last.hash,
    time: at ?? now,
    key: await (signer ?? srv).approverKey(),
  );

  Future<TomSecretsAuditVerification> verify(
    List<TomSecretsAuditEntry> entries, {
    List<Map<String, Object?>> heads = const [],
    int afterSeq = 0,
    String? afterHash,
  }) => tomSecretsVerifyAuditChain(
    entries,
    host: 'srv',
    afterSeq: afterSeq,
    afterHash: afterHash ?? tomSecretsAuditGenesis,
    heads: heads,
    hostKey: srvKey,
  );

  group('the chain', () {
    test('a whole chain with its signed head verifies; the canonical hash '
        'does not depend on the members\' order', () async {
      final c = chain(5);
      final v = await verify(c, heads: [await head(c)]);
      expect(v.broken, isNull);
      expect(v.seq, 5);
      expect(v.hash, c.last.hash);
      expect(v.signedSeq, 5);
      expect(v.signedTime, now);
      expect(v.accepted, hasLength(5));
      final same = TomSecretsAuditEntry(
        seq: c[0].seq,
        prev: c[0].prev,
        record: {
          'outcome': 'allowed',
          'refs': ['fleet/Db/main'],
          'time': c[0].record['time'],
        },
      );
      expect(same.hash, c[0].hash);
      expect(TomSecretsAuditEntry.fromJson(c[2].toJson()).hash, c[2].hash);
    });

    test('a removed record is a gap', () async {
      final c = chain(5)..removeAt(2);
      final v = await verify(c);
      expect(v.broken, (seq: 3, reason: TomSecretsAuditBreak.gap));
      expect(v.seq, 2);
      expect(v.accepted.map((e) => e.seq), [1, 2]);
    });

    test('a reordered record', () async {
      final c = chain(5);
      final r = [c[0], c[2], c[1], c[3], c[4]];
      final v = await verify(r);
      expect(v.broken, (seq: 2, reason: TomSecretsAuditBreak.reordered));
      expect(v.seq, 1);
    });

    test('a changed record breaks the link after it; a whole rewritten tail '
        'is caught by the signed head', () async {
      final c = chain(5);
      final changed = [
        ...c.take(2),
        TomSecretsAuditEntry(
          seq: 3,
          prev: c[2].prev,
          record: {...c[2].record, 'outcome': 'denied:never'},
        ),
        ...c.skip(3),
      ];
      var v = await verify(changed);
      expect(v.broken, (seq: 4, reason: TomSecretsAuditBreak.changed));
      expect(v.seq, 3);

      // The tail rewritten to link again: the head signed before names the
      // old hash.
      final signed = await head(c);
      final rewritten = <TomSecretsAuditEntry>[...c.take(2)];
      var prev = c[1].hash;
      for (final e in c.skip(2)) {
        final n = TomSecretsAuditEntry(
          seq: e.seq,
          prev: prev,
          record: e.seq == 3 ? changed[2].record : e.record,
        );
        rewritten.add(n);
        prev = n.hash;
      }
      v = await verify(rewritten, heads: [signed]);
      expect(v.broken, (seq: 5, reason: TomSecretsAuditBreak.changed));
      expect(v.seq, 4, reason: 'the entries before the head are taken');
    });

    test('a head that does not verify (another key, a changed member) is '
        'flagged', () async {
      final c = chain(3);
      var v = await verify(c, heads: [await head(c, signer: rogue)]);
      expect(v.broken, (seq: 3, reason: TomSecretsAuditBreak.badHead));
      final h = await head(c);
      v = await verify(
        c,
        heads: [
          {...h, 'time': now.add(const Duration(days: 1)).toIso8601String()},
        ],
      );
      expect(v.broken?.reason, TomSecretsAuditBreak.badHead);
      v = await verify(c, heads: [h]);
      expect(v.broken, isNull);
    });

    test('a continuation after held entries; resent entries are skipped; a '
        'head for later entries is ignored for now', () async {
      final c = chain(6);
      final v = await verify(
        [...c.sublist(1, 6)],
        afterSeq: 2,
        afterHash: c[1].hash,
        heads: [await head(chain(8))],
      );
      expect(v.broken, isNull);
      expect(v.accepted.map((e) => e.seq), [3, 4, 5, 6]);
      expect(v.signedSeq, 0);
    });
  });

  test('the repository batch: sealed to the approvers, bound to its path, '
      'refused without a slot', () async {
    final approver = await TomSecretsSlotKeyPair.generate();
    final other = await TomSecretsSlotKeyPair.generate();
    final self = await TomSecretsSlotKeyPair.generate();
    final c = chain(3);
    final h = await head(c);
    final batch = await tomSecretsSealAuditBatch(
      host: 'srv',
      entries: c,
      heads: [h],
      readers: [self.publicKey, approver.publicKey],
    );
    expect(batch.path, 'hosts/srv.audit/000000000001-000000000003.tsmx');
    expect(tomSecretsAuditBatchRange(batch.path), (from: 1, to: 3));
    expect(tomSecretsAuditBatchRange('hosts/srv.audit/x.tsmx'), isNull);
    final opened = await tomSecretsOpenAuditBatch(
      batch.bytes,
      host: 'srv',
      path: batch.path,
      secret: approver,
    );
    expect(opened.entries.map((e) => e.hash), c.map((e) => e.hash));
    expect(opened.heads.single['hash'], c.last.hash);
    await expectLater(
      tomSecretsOpenAuditBatch(
        batch.bytes,
        host: 'srv',
        path: batch.path,
        secret: other,
      ),
      throwsA(
        isA<TomSecretsAuditException>().having((e) => e.reason, 'r', 'no_slot'),
      ),
    );
    // Moved to another name: the bound path no longer opens it.
    await expectLater(
      tomSecretsOpenAuditBatch(
        batch.bytes,
        host: 'srv',
        path: tomSecretsAuditBatchPath('srv', 4, 6),
        secret: approver,
      ),
      throwsA(isA<TomSecretsAuditException>()),
    );
    expect(() => tomSecretsAuditFolder('../x'), throwsArgumentError);
    expect(Uint8List.fromList(batch.bytes), isNotEmpty);
  });

  group('the approver\'s state and its alerts', () {
    test('behind: 24 hours on production, 7 days on a development profile, '
        'from the newest signed head, else from when it was paired', () async {
      final state = TomSecretsAuditHostState('srv', since: now);
      expect(
        state.alert(
          now.add(const Duration(hours: 23)),
          lagAfter: tomSecretsAuditLagProduction,
        ),
        isNull,
      );
      final late = state.alert(
        now.add(const Duration(hours: 25)),
        lagAfter: tomSecretsAuditLagProduction,
      );
      expect(late?.kind, TomSecretsAuditAlertKind.lag);
      expect(late?.message, startsWith('the audit of srv is 25 hours behind'));
      expect(
        state.alert(
          now.add(const Duration(hours: 25)),
          lagAfter: tomSecretsAuditLagDevelopment,
        ),
        isNull,
      );

      // A signed head an hour later moves it on.
      final c = chain(2);
      state.take(
        await verify(
          c,
          heads: [await head(c, at: now.add(const Duration(hours: 20)))],
        ),
        now.add(const Duration(hours: 20)),
      );
      expect(
        state.alert(
          now.add(const Duration(hours: 25)),
          lagAfter: tomSecretsAuditLagProduction,
        ),
        isNull,
      );
      expect(
        state
            .alert(
              now.add(const Duration(hours: 45)),
              lagAfter: tomSecretsAuditLagProduction,
            )
            ?.kind,
        TomSecretsAuditAlertKind.lag,
      );
    });

    test('unsigned entries alert after ten minutes; a broken chain at once; '
        'the state survives its JSON', () async {
      final state = TomSecretsAuditHostState('srv', since: now);
      final c = chain(3);
      state.take(await verify(c), now);
      expect(state.seq, 3);
      expect(state.unsignedSince, now);
      expect(
        state.alert(
          now.add(const Duration(minutes: 9)),
          lagAfter: tomSecretsAuditLagProduction,
        ),
        isNull,
      );
      final unsigned = state.alert(
        now.add(const Duration(minutes: 11)),
        lagAfter: tomSecretsAuditLagProduction,
      );
      expect(unsigned?.kind, TomSecretsAuditAlertKind.unsigned);
      expect(
        unsigned?.message,
        startsWith('the audit of srv was changed or cut'),
      );

      // Its head comes: signed again.
      state.take(
        await verify(
          const [],
          afterSeq: 3,
          afterHash: c.last.hash,
          heads: [await head(c)],
        ),
        now.add(const Duration(minutes: 1)),
      );
      expect(state.unsignedSince, isNull);
      expect(state.signedSeq, 3);

      // A gap: broken.
      final more = chain(6);
      state.take(
        await verify([more[3], more[5]], afterSeq: 3, afterHash: c.last.hash),
        now.add(const Duration(minutes: 2)),
      );
      final broken = state.alert(
        now.add(const Duration(minutes: 2)),
        lagAfter: tomSecretsAuditLagProduction,
      );
      expect(broken?.kind, TomSecretsAuditAlertKind.broken);
      expect(broken?.message, contains('gap at record 5'));
      final again = TomSecretsAuditHostState.fromJson(state.toJson());
      expect(again.toJson(), state.toJson());
      expect(again.broken, (seq: 5, reason: TomSecretsAuditBreak.gap));
    });
  });
}
