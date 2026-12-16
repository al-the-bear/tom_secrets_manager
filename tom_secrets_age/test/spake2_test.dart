// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// SPAKE2 against RFC 9382's vectors (Appendix B), and its refusal of a
/// message that is no point of the curve.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_age/tom_secrets_age.dart';

Uint8List _hex(String text) => Uint8List.fromList([
  for (var i = 0; i < text.length; i += 2)
    int.parse(text.substring(i, i + 2), radix: 16),
]);

String _toHex(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

void main() {
  group('SPAKE2 (RFC 9382, Appendix B)', () {
    final vectors =
        (jsonDecode(
                  File('test/fixtures/rfc9382_vectors.json').readAsStringSync(),
                )
                as Map)['vectors']!
            as List;
    for (final v in vectors.cast<Map>()) {
      test("A='${v['A']}', B='${v['B']}'", () {
        BigInt big(String key) => BigInt.parse(v[key] as String, radix: 16);
        final a = utf8.encode(v['A'] as String);
        final b = utf8.encode(v['B'] as String);
        final sideA = TomSecretsSpake2.a(
          big('w'),
          a: a,
          b: b,
          aad: '',
          x: big('x'),
        );
        final sideB = TomSecretsSpake2.b(
          big('w'),
          a: a,
          b: b,
          aad: '',
          y: big('y'),
        );
        expect(_toHex(sideA.message), v['pA']);
        expect(_toHex(sideB.message), v['pB']);
        final keysA = sideA.finish(sideB.message);
        final keysB = sideB.finish(sideA.message);
        expect(_toHex(keysA.tt), v['TT']);
        expect(_toHex(keysB.tt), v['TT']);
        expect(_toHex(keysA.ke), v['Ke']);
        expect(_toHex(keysA.confirmA), v['A conf']);
        expect(_toHex(keysA.confirmB), v['B conf']);
        expect(_toHex(keysB.confirmA), v['A conf']);
        expect(_toHex(keysB.confirmB), v['B conf']);
      });
    }

    test('a message that is no point of the curve is refused', () {
      final a = TomSecretsSpake2.a(
        BigInt.two,
        a: const [],
        b: const [],
        aad: 'tsm-pair-v1',
      );
      final valid = TomSecretsSpake2.b(
        BigInt.two,
        a: const [],
        b: const [],
        aad: 'tsm-pair-v1',
      ).message;
      for (final bad in [
        _hex('04${'00' * 64}'),
        [...valid]..[64] ^= 1, // y changed: off the curve
        valid.sublist(0, 33), // not uncompressed
        <int>[],
      ]) {
        expect(() => a.finish(bad), throwsA(isA<FormatException>()));
      }
      expect(() => a.finish(valid), returnsNormally);
    });
  });
}
