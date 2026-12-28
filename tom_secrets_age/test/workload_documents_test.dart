// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The workload documents' signed bytes against the protocol's
/// vectors (`vectors/workloads.json`, copied into `test/fixtures`): the
/// enrollment request, the enrollment policy, the group member statement
/// and the release; a document signed and verified by an approver key.
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_age/tom_secrets_age.dart';

String _hex(List<int> b) =>
    [for (final x in b) x.toRadixString(16).padLeft(2, '0')].join();

void main() {
  final vectors =
      jsonDecode(File('test/fixtures/workloads.json').readAsStringSync())
          as Map<String, Object?>;

  test('the fixture is the protocol\'s', () {
    final protocol = File(
      '../../secrets_clients/protocol/vectors/workloads.json',
    );
    if (!protocol.existsSync()) {
      markTestSkipped('the protocol repository is not beside this one');
      return;
    }
    expect(
      File('test/fixtures/workloads.json').readAsStringSync(),
      protocol.readAsStringSync(),
      reason: 'copy it from the protocol again',
    );
  });

  for (final (label, object, bytes) in [
    (
      TomSecretsWorkloadLabels.enrollRequest,
      'request',
      'requestSignedBytesHex',
    ),
    (TomSecretsWorkloadLabels.enrollPolicy, 'policy', 'policySignedBytesHex'),
    (
      TomSecretsWorkloadLabels.groupMembers,
      'groupMembers',
      'groupMembersSignedBytesHex',
    ),
    (TomSecretsWorkloadLabels.release, 'release', 'releaseSignedBytesHex'),
    (
      TomSecretsWorkloadLabels.releaseImages,
      'releaseImages',
      'releaseImagesSignedBytesHex',
    ),
  ]) {
    test('$label: the signed bytes', () {
      expect(
        _hex(
          tomSecretsWorkloadSignedBytes(
            label,
            (vectors[object]! as Map).cast<String, Object?>(),
          ),
        ),
        vectors[bytes],
      );
    });
  }

  test('a document signed by an approver key verifies under it alone, and '
      'not once a member changed', () async {
    final key = await TomSecretsApproverKey.fromSeeds(
      List.filled(32, 1),
      List.filled(32, 2),
    );
    final other = await TomSecretsApproverKey.fromSeeds(
      List.filled(32, 3),
      List.filled(32, 4),
    );
    final members = (vectors['groupMembers']! as Map).cast<String, Object?>();
    final signed = await tomSecretsSignWorkload(
      key,
      TomSecretsWorkloadLabels.groupMembers,
      members,
    );
    expect(
      (await tomSecretsWorkloadSignedBy(
        TomSecretsWorkloadLabels.groupMembers,
        signed,
        [other.publicKey, key.publicKey],
      ))?.keyId,
      key.keyId,
    );
    expect(
      await tomSecretsWorkloadSignedBy(
        TomSecretsWorkloadLabels.groupMembers,
        signed,
        [other.publicKey],
      ),
      isNull,
    );
    expect(
      await tomSecretsWorkloadSignedBy(
        TomSecretsWorkloadLabels.groupMembers,
        {...signed, 'version': 8},
        [key.publicKey],
      ),
      isNull,
    );
  });
}
