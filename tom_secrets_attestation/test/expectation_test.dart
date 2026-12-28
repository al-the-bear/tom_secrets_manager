// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** What a server's approvers expect (protocol.md 6.11): the tsm
/// server that releases its slot key too is kept through every change and
/// read back; the public form never holds the slot key.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_attestation/tom_secrets_attestation.dart';

void main() {
  test('the release server is kept by every change and read back', () {
    const server = {
      'address': 'https://tsm.example',
      'client': 'acme',
      'realm': 'ops',
      'identity': 'QUJD',
    };
    final state = tomSecretsConfidentialState({
      'measurement': List.filled(48, 1),
    });
    var e = TomSecretsConfidentialExpectation(
      platform: TomSecretsConfidentialPlatform.sevSnp,
    ).withReleaseServer(server);
    e = e
        .withNext(state, version: '1')
        .withHostData('ab')
        .withTcb(TomSecretsConfidentialTcbPolicy(requireCollateral: true))
        .withSlotSecret(Uint8List(32))
        .writtenBy('mbp', DateTime.utc(2027))
        .finished();
    expect(e.releaseServer, server);
    final back = TomSecretsConfidentialExpectation.fromJson(
      jsonDecode(jsonEncode(e.toJson())),
    )!;
    expect(back.releaseServer, server);
    expect(back.toPublicJson()['releaseServer'], server);
    expect(back.toPublicJson().containsKey('slotSecret'), isFalse);
    expect(
      back.withReleaseServer(null).toJson().containsKey('releaseServer'),
      isFalse,
    );
  });
}
