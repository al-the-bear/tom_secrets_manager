// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The head log of a tsm server's realm (protocol.md 6.21): an
/// append-only Merkle tree as RFC 6962 builds it over the signed heads and
/// write records the server accepted, its audit (inclusion) and
/// consistency paths, their verification as RFC 9162 (2.1.3.2, 2.1.4.2)
/// states it, and the signed tree head `tsm-store-sth-v1`.
///
/// - leaf hash: SHA-256(0x00 || the object's signed bytes, 9.4);
/// - node hash: SHA-256(0x01 || left || right);
/// - the empty tree's root: SHA-256 of nothing.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:tom_pqc/tom_pqc.dart' show MlDsa65Ed25519;
import 'package:tom_secure_link/tom_secure_link.dart' show tomLps;

import 'signed_objects.dart';

/// The context of a tree head's signature.
const String tomSecretsTreeHeadContext = 'tsm-store-sth-v1';

/// SHA-256(0x00 || [entry]): a leaf's hash.
Uint8List tomSecretsLeafHash(List<int> entry) =>
    Uint8List.fromList(crypto.sha256.convert([0, ...entry]).bytes);

/// SHA-256(0x01 || [left] || [right]): an inner node's hash.
Uint8List tomSecretsNodeHash(List<int> left, List<int> right) =>
    Uint8List.fromList(crypto.sha256.convert([1, ...left, ...right]).bytes);

/// The label of a head-log object: a write record (it names its `writer`)
/// or a device's signed head.
String _labelOf(Map<String, Object?> object) => object.containsKey('writer')
    ? TomSecretsStoreLabels.write
    : TomSecretsStoreLabels.head;

/// The leaf hash (hex) of [object], a write record or a signed head, over
/// its signed bytes.
String tomSecretsHeadLeaf(Map<String, Object?> object) => _hex(
  tomSecretsLeafHash(tomSecretsStoreSignedBytes(_labelOf(object), object)),
);

String _hex(List<int> bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

/// [hex] as bytes; throws [FormatException] for anything else.
Uint8List tomSecretsHexBytes(String hex) {
  if (hex.length.isOdd || !RegExp(r'^[0-9a-f]*$').hasMatch(hex)) {
    throw FormatException('no hex: $hex');
  }
  return Uint8List.fromList([
    for (var i = 0; i < hex.length; i += 2)
      int.parse(hex.substring(i, i + 2), radix: 16),
  ]);
}

/// The largest power of two below [n] (n > 1).
int _split(int n) {
  var k = 1;
  while (k << 1 < n) {
    k <<= 1;
  }
  return k;
}

/// The Merkle tree hash of the leaf hashes [leaves] (RFC 6962 2.1).
Uint8List tomSecretsMerkleRoot(List<Uint8List> leaves) {
  if (leaves.isEmpty) {
    return Uint8List.fromList(crypto.sha256.convert(const []).bytes);
  }
  return _mth(leaves, 0, leaves.length);
}

Uint8List _mth(List<Uint8List> leaves, int from, int to) {
  final n = to - from;
  if (n == 1) return leaves[from];
  final k = _split(n);
  return tomSecretsNodeHash(
    _mth(leaves, from, from + k),
    _mth(leaves, from + k, to),
  );
}

/// The audit path of the leaf at [index] in the tree of [leaves] (RFC 6962
/// 2.1.1).
List<Uint8List> tomSecretsInclusionPath(List<Uint8List> leaves, int index) {
  RangeError.checkValidIndex(index, leaves);
  return _path(leaves, index, 0, leaves.length);
}

List<Uint8List> _path(List<Uint8List> leaves, int m, int from, int to) {
  final n = to - from;
  if (n == 1) return [];
  final k = _split(n);
  return m < k
      ? [..._path(leaves, m, from, from + k), _mth(leaves, from + k, to)]
      : [..._path(leaves, m - k, from + k, to), _mth(leaves, from, from + k)];
}

/// The consistency proof between the tree of the first [size] of [leaves]
/// and the tree of all of them (RFC 6962 2.1.2); empty when [size] is 0 or
/// all of them.
List<Uint8List> tomSecretsConsistencyProof(List<Uint8List> leaves, int size) {
  if (size < 0 || size > leaves.length) {
    throw RangeError.range(size, 0, leaves.length, 'size');
  }
  if (size == 0 || size == leaves.length) return [];
  return _subproof(leaves, size, 0, leaves.length, true);
}

List<Uint8List> _subproof(
  List<Uint8List> leaves,
  int m,
  int from,
  int to,
  bool complete,
) {
  final n = to - from;
  if (m == n) return complete ? [] : [_mth(leaves, from, to)];
  final k = _split(n);
  return m <= k
      ? [
          ..._subproof(leaves, m, from, from + k, complete),
          _mth(leaves, from + k, to),
        ]
      : [
          ..._subproof(leaves, m - k, from + k, to, false),
          _mth(leaves, from, from + k),
        ];
}

bool _same(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var d = 0;
  for (var i = 0; i < a.length; i++) {
    d |= a[i] ^ b[i];
  }
  return d == 0;
}

/// Whether [path] proves the leaf [leaf] at [index] in the tree of [size]
/// leaves whose root is [root] (RFC 9162 2.1.3.2).
bool tomSecretsVerifyInclusion(
  List<int> leaf,
  int index,
  int size,
  List<Uint8List> path,
  List<int> root,
) {
  if (index < 0 || index >= size) return false;
  var fn = index;
  var sn = size - 1;
  var r = Uint8List.fromList(leaf);
  for (final p in path) {
    if (sn == 0) return false;
    if (fn & 1 == 1 || fn == sn) {
      r = tomSecretsNodeHash(p, r);
      if (fn & 1 == 0) {
        while (fn & 1 == 0 && fn != 0) {
          fn >>= 1;
          sn >>= 1;
        }
      }
    } else {
      r = tomSecretsNodeHash(r, p);
    }
    fn >>= 1;
    sn >>= 1;
  }
  return sn == 0 && _same(r, root);
}

/// Whether [proof] shows that the tree of [first] leaves with root
/// [firstRoot] is a prefix of the tree of [second] leaves with root
/// [secondRoot] (RFC 9162 2.1.4.2).
bool tomSecretsVerifyConsistency(
  int first,
  int second,
  List<int> firstRoot,
  List<int> secondRoot,
  List<Uint8List> proof,
) {
  if (first < 0 || second < first) return false;
  if (first == second) return proof.isEmpty && _same(firstRoot, secondRoot);
  if (first == 0) return proof.isEmpty;
  if (proof.isEmpty) return false;
  final path = [
    if (first & (first - 1) == 0) Uint8List.fromList(firstRoot),
    ...proof,
  ];
  var fn = first - 1;
  var sn = second - 1;
  while (fn & 1 == 1) {
    fn >>= 1;
    sn >>= 1;
  }
  var fr = path.first;
  var sr = path.first;
  for (final c in path.skip(1)) {
    if (sn == 0) return false;
    if (fn & 1 == 1 || fn == sn) {
      fr = tomSecretsNodeHash(c, fr);
      sr = tomSecretsNodeHash(c, sr);
      if (fn & 1 == 0) {
        while (fn & 1 == 0 && fn != 0) {
          fn >>= 1;
          sn >>= 1;
        }
      }
    } else {
      sr = tomSecretsNodeHash(sr, c);
    }
    fn >>= 1;
    sn >>= 1;
  }
  return _same(fr, firstRoot) && _same(sr, secondRoot) && sn == 0;
}

/// The bytes a tree head is signed over: `lps(server) || lps(client) ||
/// lps(realm) || lps(size) || lps(root) || lps(time)`.
Uint8List tomSecretsTreeHeadBytes({
  required String server,
  required String client,
  required String realm,
  required int size,
  required String root,
  required String time,
}) {
  final out = BytesBuilder()
    ..add(tomLps(server))
    ..add(tomLps(client))
    ..add(tomLps(realm))
    ..add(tomLps('$size'))
    ..add(tomLps(root))
    ..add(tomLps(time));
  return out.toBytes();
}

/// Whether [sth] is a tree head of [client]/[realm] signed by the server
/// whose identity key is [identity] (its fingerprint the head's `server`).
Future<bool> tomSecretsTreeHeadSignedBy(
  Map<String, Object?> sth,
  List<int> identity, {
  String? client,
  String? realm,
}) async {
  final server = sth['server'];
  final size = sth['size'];
  final root = sth['root'];
  final time = sth['time'];
  final signature = sth['signature'];
  if (server is! String ||
      size is! int ||
      root is! String ||
      time is! String ||
      signature is! String ||
      sth['client'] is! String ||
      sth['realm'] is! String) {
    return false;
  }
  if (client != null && sth['client'] != client) return false;
  if (realm != null && sth['realm'] != realm) return false;
  if (crypto.sha256.convert(identity).toString() != server) return false;
  try {
    return await MlDsa65Ed25519.verify(
      tomSecretsTreeHeadBytes(
        server: server,
        client: sth['client']! as String,
        realm: sth['realm']! as String,
        size: size,
        root: root,
        time: time,
      ),
      base64.decode(signature),
      Uint8List.fromList(identity),
      context: Uint8List.fromList(utf8.encode(tomSecretsTreeHeadContext)),
    );
  } on Object {
    return false;
  }
}
