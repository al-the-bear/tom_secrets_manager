// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The head log's Merkle tree (protocol.md 6.21, RFC 6962): roots
/// against a direct reading of the definition, every audit path and
/// consistency proof of trees up to 40 leaves verified, and a changed
/// leaf, path, size or root refused; tree heads signed and checked.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:test/test.dart';
import 'package:tom_pqc/tom_pqc.dart';
import 'package:tom_secrets_age/tom_secrets_age.dart';

Uint8List _leaf(int i) => tomSecretsLeafHash(utf8.encode('head $i'));

void main() {
  test('the root of the empty tree and of small trees, as RFC 6962 defines '
      'them', () {
    expect(
      crypto.sha256.convert(const []).bytes,
      tomSecretsMerkleRoot(const []),
    );
    final a = _leaf(0), b = _leaf(1), c = _leaf(2);
    expect(tomSecretsMerkleRoot([a]), a);
    expect(tomSecretsMerkleRoot([a, b]), tomSecretsNodeHash(a, b));
    expect(
      tomSecretsMerkleRoot([a, b, c]),
      tomSecretsNodeHash(tomSecretsNodeHash(a, b), c),
    );
    expect(tomSecretsLeafHash([1, 2]), crypto.sha256.convert([0, 1, 2]).bytes);
  });

  test('every audit path of trees up to 40 leaves verifies; a changed leaf, '
      'index or root does not', () {
    for (var n = 1; n <= 40; n++) {
      final leaves = [for (var i = 0; i < n; i++) _leaf(i)];
      final root = tomSecretsMerkleRoot(leaves);
      for (var i = 0; i < n; i++) {
        final path = tomSecretsInclusionPath(leaves, i);
        expect(
          tomSecretsVerifyInclusion(leaves[i], i, n, path, root),
          isTrue,
          reason: '$i of $n',
        );
        expect(tomSecretsVerifyInclusion(_leaf(99), i, n, path, root), isFalse);
        if (n > 1) {
          expect(
            tomSecretsVerifyInclusion(leaves[i], (i + 1) % n, n, path, root),
            isFalse,
            reason: 'another index $i of $n',
          );
        }
        expect(
          tomSecretsVerifyInclusion(leaves[i], i, n, path, _leaf(98)),
          isFalse,
        );
      }
    }
  });

  test('every consistency proof of trees up to 40 leaves verifies; a tree '
      'that rewrote a leaf is not consistent', () {
    for (var n = 1; n <= 40; n++) {
      final leaves = [for (var i = 0; i < n; i++) _leaf(i)];
      final root = tomSecretsMerkleRoot(leaves);
      for (var m = 0; m <= n; m++) {
        final old = tomSecretsMerkleRoot(leaves.sublist(0, m));
        final proof = tomSecretsConsistencyProof(leaves, m);
        expect(
          tomSecretsVerifyConsistency(m, n, old, root, proof),
          isTrue,
          reason: '$m to $n',
        );
        if (m > 0 && m < n) {
          // The server rewrote a leaf of the old tree.
          final forged = [...leaves]..[m - 1] = _leaf(500);
          final forgedRoot = tomSecretsMerkleRoot(forged);
          expect(
            tomSecretsVerifyConsistency(
              m,
              n,
              old,
              forgedRoot,
              tomSecretsConsistencyProof(forged, m),
            ),
            isFalse,
            reason: 'rewritten $m to $n',
          );
        }
      }
    }
  });

  test('a tree head signed by the identity key verifies for its realm, not '
      'for another or another key', () async {
    final pair = await MlDsa65Ed25519.generateKeyPair();
    final server = crypto.sha256.convert(pair.publicKey).toString();
    final root = List.filled(64, 'a').join();
    final bytes = tomSecretsTreeHeadBytes(
      server: server,
      client: 'acme',
      realm: 'home',
      size: 3,
      root: root,
      time: '2026-12-16T11:00:00Z',
    );
    final sth = <String, Object?>{
      'server': server,
      'client': 'acme',
      'realm': 'home',
      'size': 3,
      'root': root,
      'time': '2026-12-16T11:00:00Z',
      'signature': base64.encode(
        await MlDsa65Ed25519.sign(
          bytes,
          pair.secretKey,
          context: Uint8List.fromList(utf8.encode(tomSecretsTreeHeadContext)),
        ),
      ),
    };
    expect(
      await tomSecretsTreeHeadSignedBy(sth, pair.publicKey, realm: 'home'),
      isTrue,
    );
    expect(
      await tomSecretsTreeHeadSignedBy(sth, pair.publicKey, realm: 'other'),
      isFalse,
    );
    expect(
      await tomSecretsTreeHeadSignedBy({...sth, 'size': 4}, pair.publicKey),
      isFalse,
    );
    final other = await MlDsa65Ed25519.generateKeyPair();
    expect(await tomSecretsTreeHeadSignedBy(sth, other.publicKey), isFalse);
  });
}
