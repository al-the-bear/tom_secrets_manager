// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

import 'dart:convert';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_age/tom_secrets_age.dart';
import 'package:tom_secure_link/tom_secure_link.dart'
    show tomCanonicalJson, tomLps;

void main() {
  Future<TomSecretsApproverKey> key(int seed) =>
      TomSecretsApproverKey.fromSeeds(
        List.filled(32, seed),
        List.filled(32, seed + 1),
      );

  test('canonical JSON sorts members at every depth', () {
    expect(
      tomCanonicalJson({
        'b': 1,
        'a': [
          {'z': true, 'y': null},
        ],
      }),
      '{"a":[{"y":null,"z":true}],"b":1}',
    );
  });

  test('a store object signs and verifies under its label only', () async {
    final k = await key(1);
    final other = await key(3);
    final write = {
      'server': 'f' * 64,
      'client': 'acme',
      'realm': 'main',
      'vault': 'primary.kdbx',
      'version': '13',
      'previousBlob': '',
      'blob': 'a' * 64,
      'size': 42,
      'writer': 'mbp',
      'written': '2026-12-16T09:00:00Z',
    };
    final signed = await tomSecretsSignStoreObject(
      k,
      TomSecretsStoreLabels.write,
      write,
    );
    expect(
      await tomSecretsStoreSignedBy(
        TomSecretsStoreLabels.write,
        signed,
        k.publicKey,
      ),
      isTrue,
    );
    expect(
      await tomSecretsStoreSignedBy(
        TomSecretsStoreLabels.write,
        signed,
        other.publicKey,
      ),
      isFalse,
    );
    expect(
      await tomSecretsStoreSignedBy(TomSecretsStoreLabels.write, {
        ...signed,
        'version': '14',
      }, k.publicKey),
      isFalse,
    );
    expect(
      await tomSecretsStoreSignedBy(
        TomSecretsStoreLabels.delete,
        signed,
        k.publicKey,
      ),
      isFalse,
    );
  });

  test('the signed bytes are protocol.md 9.1\'s encoding', () {
    final bytes = tomSecretsStoreSignedBytes(TomSecretsStoreLabels.request, {
      'server': 's',
      'client': 'c',
      'device': 'd',
      'body': '{}',
      'nonce': 'n',
      'time': 't',
    });
    final expected = BytesBuilder()..add(tomLps(TomSecretsStoreLabels.request));
    for (final v in ['s', 'c', 'd', '{}', 'n', 't']) {
      expected.add(tomLps(v));
    }
    expect(bytes, expected.toBytes());
    expect(utf8.decode(bytes.sublist(4, 24)), 'tsm-store-request-v1');
  });

  group('realms (protocol.md 6.15)', () {
    final grant = {
      'id': 'g1',
      'host': 'mbp',
      'subject': 'exe /usr/bin/demo',
      'secret': 'ref primary/Db/Main',
      'decision': 'allow',
      'created': '2026-12-26T08:00:00Z',
      'pin': 'off',
      'approver': 'bomber',
    };
    final realmA = tomSecretsNewRealmUid();
    final realmB = tomSecretsNewRealmUid();

    test('a new realm uid is 26 characters of base32 lower case, random', () {
      expect(realmA, matches(tomSecretsRealmUidPattern));
      expect(realmB, matches(tomSecretsRealmUidPattern));
      expect(realmA, isNot(realmB));
    });

    test('the signed bytes carry lps("tsm-realm:" + uid) after lps(L); a '
        'legacy realm\'s are unchanged', () {
      final legacy = tomSecretsSignedBytes(TomSecretsSignedLabels.grant, grant);
      final inRealm = tomSecretsSignedBytes(
        TomSecretsSignedLabels.grant,
        grant,
        realm: realmA,
      );
      final head = tomLps(TomSecretsSignedLabels.grant);
      expect(
        inRealm,
        Uint8List.fromList([
          ...head,
          ...tomLps('tsm-realm:$realmA'),
          ...legacy.sublist(head.length),
        ]),
      );
      expect(
        tomSecretsSignedBytes(TomSecretsSignedLabels.grant, grant, realm: null),
        legacy,
      );
      expect(
        () => tomSecretsSignedBytes(
          TomSecretsSignedLabels.grant,
          grant,
          realm: 'Not-A-Uid',
        ),
        throwsArgumentError,
      );
    });

    test('the same object signed in two realms by one key verifies only in '
        'its own; a legacy object only in a legacy realm', () async {
      final k = await key(5);
      final inA = await k.signObject(
        TomSecretsSignedLabels.grant,
        grant,
        realm: realmA,
      );
      final inB = await k.signObject(
        TomSecretsSignedLabels.grant,
        grant,
        realm: realmB,
      );
      final legacy = await k.signObject(TomSecretsSignedLabels.grant, grant);
      Future<bool> ok(Map<String, Object?> o, String? realm) async =>
          await tomSecretsAcceptedBy(TomSecretsSignedLabels.grant, o, [
            k.publicKey,
          ], realm: realm) !=
          null;
      expect(await ok(inA, realmA), isTrue);
      expect(await ok(inA, realmB), isFalse);
      expect(await ok(inA, null), isFalse);
      expect(await ok(inB, realmB), isTrue);
      expect(await ok(inB, realmA), isFalse);
      expect(await ok(legacy, null), isTrue);
      expect(await ok(legacy, realmA), isFalse);
    });

    test('a key-change statement and a group key file are realm-bound; a '
        'store object and a release statement are not', () async {
      final old = await key(7);
      final fresh = await key(9);
      final statement = {
        'device': 'mbp',
        'oldKeyId': old.keyId,
        'newKeyId': fresh.keyId,
        'newEd25519': base64.encode(fresh.publicKey.ed25519),
        'newMlDsa65': base64.encode(fresh.publicKey.mlDsa65),
        'time': '2026-12-26T08:00:00Z',
      };
      final bytes = tomSecretsSignedBytes(
        TomSecretsSignedLabels.keyChange,
        statement,
        realm: realmA,
      );
      final signed = {
        ...statement,
        'signatures': [
          ...await old.sign(TomSecretsSignedLabels.keyChange, bytes),
          ...await fresh.sign(TomSecretsSignedLabels.keyChange, bytes),
        ],
      };
      expect(
        await tomSecretsAcceptKeyChange(signed, old.publicKey, realm: realmA),
        isNotNull,
      );
      expect(
        await tomSecretsAcceptKeyChange(signed, old.publicKey, realm: realmB),
        isNull,
      );
      expect(await tomSecretsAcceptKeyChange(signed, old.publicKey), isNull);
      final file = await tomSecretsSignWorkload(
        old,
        TomSecretsWorkloadLabels.groupKeys,
        {'group': 'web', 'version': 3},
        realm: realmA,
      );
      expect(
        await tomSecretsWorkloadSignedBy(
          TomSecretsWorkloadLabels.groupKeys,
          file,
          [old.publicKey],
          realm: realmA,
        ),
        isNotNull,
      );
      expect(
        await tomSecretsWorkloadSignedBy(
          TomSecretsWorkloadLabels.groupKeys,
          file,
          [old.publicKey],
          realm: realmB,
        ),
        isNull,
      );
      expect(
        tomSecretsInRealm(
          TomSecretsStoreLabels.write,
          Uint8List.fromList([1, 2]),
          realmA,
        ),
        [1, 2],
      );
      expect(
        tomSecretsWorkloadSignedBytes(TomSecretsWorkloadLabels.release, {
          'id': 'r',
        }, realm: realmA),
        tomSecretsWorkloadSignedBytes(TomSecretsWorkloadLabels.release, {
          'id': 'r',
        }),
      );
    });
  });
}
