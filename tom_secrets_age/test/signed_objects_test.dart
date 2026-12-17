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
}
