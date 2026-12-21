// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A realm's store audit (protocol.md 6.17): the chain of records
/// and the head the server signs, checked as a device checks a batch — a
/// valid chain continued from what it held, and a gap, a reordered or
/// changed record, and a head of another key, realm or record refused.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:test/test.dart';
import 'package:tom_pqc/tom_pqc.dart';
import 'package:tom_secrets_age/tom_secrets_age.dart';

void main() {
  late MlDsa65Ed25519KeyPair identity;
  late String server;

  setUpAll(() async {
    identity = await MlDsa65Ed25519.generateKeyPair();
    server = crypto.sha256.convert(identity.publicKey).toString();
  });
  tearDownAll(() => identity.dispose());

  List<Map<String, Object?>> chain(int n, {int from = 1, String? prev}) {
    var hash = prev ?? tomSecretsStoreAuditGenesis;
    return [
      for (var seq = from; seq < from + n; seq++)
        () {
          final r = <String, Object?>{
            'seq': seq,
            'prev': hash,
            'at': '2026-12-21T10:00:${seq.toString().padLeft(2, '0')}Z',
            'event': TomSecretsStoreAuditEvents.fetched,
            'device': 'laptop',
            'keyId': 'k1',
            'vault': 'team.kdbx',
            'version': '$seq',
            'address': '192.0.2.7',
          };
          r['hash'] = hash = tomSecretsStoreAuditHash(r);
          return r;
        }(),
    ];
  }

  Future<Map<String, Object?>> head(
    int seq,
    String hash, {
    String realm = 'main',
    MlDsa65Ed25519KeyPair? key,
  }) async {
    const time = '2026-12-21T10:01:00Z';
    final signer = key ?? identity;
    final signature = await MlDsa65Ed25519.sign(
      tomSecretsStoreAuditHeadBytes(
        server: crypto.sha256.convert(signer.publicKey).toString(),
        client: 'acme',
        realm: realm,
        seq: seq,
        hash: hash,
        time: time,
      ),
      signer.secretKey,
      context: Uint8List.fromList(utf8.encode(tomSecretsStoreAuditHeadContext)),
    );
    return {
      'server': crypto.sha256.convert(signer.publicKey).toString(),
      'client': 'acme',
      'realm': realm,
      'seq': seq,
      'hash': hash,
      'time': time,
      'signature': base64.encode(signature),
    };
  }

  Future<TomSecretsStoreAuditCheck> check(
    List<Map<String, Object?>> records,
    Map<String, Object?> h, {
    int afterSeq = 0,
    String afterHash = tomSecretsStoreAuditGenesis,
  }) => tomSecretsCheckStoreAudit(
    records: records,
    head: h,
    identity: identity.publicKey,
    client: 'acme',
    realm: 'main',
    afterSeq: afterSeq,
    afterHash: afterHash,
  );

  test('a chain and its signed head are valid, and a second batch '
      'continues it', () async {
    final first = chain(3);
    expect(
      (await check(first, await head(3, '${first.last['hash']}'))).isValid,
      isTrue,
    );
    final second = chain(2, from: 4, prev: '${first.last['hash']}');
    final result = await check(
      second,
      await head(5, '${second.last['hash']}'),
      afterSeq: 3,
      afterHash: '${first.last['hash']}',
    );
    expect(result.isValid, isTrue, reason: '$result');
    expect(server, hasLength(64));
  });

  test('a missing record is a gap', () async {
    final records = chain(4)..removeAt(1);
    final result = await check(
      records,
      await head(4, '${records.last['hash']}'),
    );
    expect(result.problem, 'gap');
    expect(result.seq, 2);
  });

  test('records out of order are reordered', () async {
    final records = chain(3);
    final swapped = [records[1], records[0], records[2]];
    expect(
      (await check(swapped, await head(3, '${records.last['hash']}'))).problem,
      'gap',
    );
    final again = [records[0], records[0]];
    expect(
      (await check(again, await head(1, '${records[0]['hash']}'))).problem,
      'reordered',
    );
  });

  test('a changed record is changed', () async {
    final records = chain(3);
    records[1] = {...records[1], 'vault': 'other.kdbx'};
    expect(
      (await check(records, await head(3, '${records.last['hash']}'))).problem,
      'changed',
    );
  });

  test('a head of another key, realm or record is refused', () async {
    final records = chain(2);
    final other = await MlDsa65Ed25519.generateKeyPair();
    addTearDown(other.dispose);
    expect(
      (await check(
        records,
        await head(2, '${records.last['hash']}', key: other),
      )).problem,
      'bad_head',
    );
    expect(
      (await check(
        records,
        await head(2, '${records.last['hash']}', realm: 'other'),
      )).problem,
      'bad_head',
    );
    expect(
      (await check(records, await head(2, '${records.first['hash']}'))).problem,
      'bad_head',
    );
    expect(
      (await check(records, await head(1, '${records.first['hash']}'))).problem,
      'bad_head',
    );
  });
}
