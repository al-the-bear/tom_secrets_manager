// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The signed documents of the workload machines (protocol.md
/// 6.27–6.31): an enrollment request, an enrollment policy, a group's
/// member statement, a group key file and a release. Each is signed over
/// `lps(label)` and `lps` of its members in order (9.4): a text as it is, a
/// number as its decimal text, an object or array as its canonical JSON, an
/// absent member empty; `approverEd25519` / `approverMlDsa65` are the two
/// halves of the member `approverKey`. The signatures are an approver key's
/// list (9.3), both algorithms.
library;

import 'dart:typed_data';

import 'package:tom_secure_link/tom_secure_link.dart'
    show TomAdmission, tomCanonicalJson, tomSignaturesOf;

import 'signed_objects.dart';

/// The labels (and ML-DSA contexts) of the workload documents.
abstract final class TomSecretsWorkloadLabels {
  /// An enrollment request (6.27).
  static const enrollRequest = 'tsm-enroll-request-v1';

  /// An enrollment policy (6.27).
  static const enrollPolicy = 'tsm-enroll-policy-v1';

  /// A group's member statement (6.28).
  static const groupMembers = 'tsm-groupmembers-v1';

  /// A group key file's content (6.28).
  static const groupKeys = 'tsm-groupkeys-v1';

  /// A release statement (6.31).
  static const release = 'tsm-release-v1';

  /// A release statement naming further digests (an image release's
  /// `images`, 6.31): signed with them, so none is added after signing.
  static const releaseImages = 'tsm-release-v2';
}

/// The members each document is signed over, in order (9.4).
const Map<String, List<String>> tomSecretsWorkloadFields = {
  TomSecretsWorkloadLabels.enrollRequest: [
    'group',
    'device',
    'identity',
    'approverEd25519',
    'approverMlDsa65',
    'slotKey',
    'platform',
    'versions',
    'created',
    'nonce',
  ],
  TomSecretsWorkloadLabels.enrollPolicy: [
    'id',
    'group',
    'issuer',
    'created',
    'expires',
    'rules',
    'tokens',
    'agents',
    'maxMembers',
    'confirm',
    'staleAfter',
  ],
  TomSecretsWorkloadLabels.groupMembers: [
    'group',
    'version',
    'members',
    'approvers',
    'written',
    'writer',
  ],
  TomSecretsWorkloadLabels.groupKeys: [
    'group',
    'version',
    'writer',
    'written',
    'members',
    'vaults',
    'grants',
    'pins',
    'versionsSeen',
    'policy',
    'releaseKeys',
    'tokens',
    'approvers',
    'server',
    'config',
    'moved',
  ],
  TomSecretsWorkloadLabels.release: [
    'id',
    'scope',
    'program',
    'platform',
    'version',
    'previousHash',
    'hash',
    'released',
    'releaseKey',
  ],
  TomSecretsWorkloadLabels.releaseImages: [
    'id',
    'scope',
    'program',
    'platform',
    'version',
    'previousHash',
    'hash',
    'released',
    'releaseKey',
    'images',
  ],
};

String _member(Map<String, Object?> object, String name) {
  if (name == 'approverEd25519' || name == 'approverMlDsa65') {
    final key = object['approverKey'];
    final value = key is Map
        ? key[name == 'approverEd25519' ? 'ed25519' : 'mlDsa65']
        : null;
    return value == null ? '' : '$value';
  }
  final value = object[name];
  if (value == null) return '';
  if (value is Map || value is List) return tomCanonicalJson(value);
  return '$value';
}

/// The signed bytes of the document [object] of [label], in the realm
/// [realm] (a uid) for a realm-bound document (protocol.md 6.15: a group
/// key file and an enrollment policy). Throws [ArgumentError] for a label
/// that is no document's.
Uint8List tomSecretsWorkloadSignedBytes(
  String label,
  Map<String, Object?> object, {
  String? realm,
}) {
  final fields =
      tomSecretsWorkloadFields[label] ??
      (throw ArgumentError.value(label, 'label', 'no document'));
  return tomSecretsInRealm(
    label,
    TomAdmission.signedBytes(label, [
      for (final name in fields) _member(object, name),
    ]),
    realm,
  );
}

/// [object] (a document of [label]) with its `signatures` made by [key].
Future<Map<String, Object?>> tomSecretsSignWorkload(
  TomSecretsApproverKey key,
  String label,
  Map<String, Object?> object, {
  String? realm,
}) async {
  final unsigned = {...object}..remove('signatures');
  return {
    ...unsigned,
    'signatures': await key.sign(
      label,
      tomSecretsWorkloadSignedBytes(label, unsigned, realm: realm),
    ),
  };
}

/// The key of [trusted] whose two signatures on [object] (a document of
/// [label]) verify, or null.
Future<TomSecretsApproverPublicKey?> tomSecretsWorkloadSignedBy(
  String label,
  Map<String, Object?> object,
  Iterable<TomSecretsApproverPublicKey> trusted, {
  String? realm,
}) async {
  final Uint8List bytes;
  try {
    bytes = tomSecretsWorkloadSignedBytes(label, object, realm: realm);
  } on Object {
    return null;
  }
  final signatures = tomSignaturesOf(object);
  for (final key in trusted) {
    if (await tomSecretsVerifiedBy(key, label, bytes, signatures)) return key;
  }
  // A group key file written before `moved` was signed: accepted in that
  // form only while it names no pointer.
  if (label == TomSecretsWorkloadLabels.groupKeys && object['moved'] == null) {
    final older = tomSecretsInRealm(
      label,
      TomAdmission.signedBytes(label, [
        for (final name in tomSecretsWorkloadFields[label]!)
          if (name != 'moved') _member(object, name),
      ]),
      realm,
    );
    for (final key in trusted) {
      if (await tomSecretsVerifiedBy(key, label, older, signatures)) {
        return key;
      }
    }
  }
  return null;
}
