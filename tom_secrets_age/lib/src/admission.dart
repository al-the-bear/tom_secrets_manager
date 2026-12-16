// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Offline admission by files (protocol.md 6.23, R5): the proof
/// key K from the link secret and the code, the signed bytes of the
/// admission request and answer, their proofs, and the request's checks.
/// The `age` layer around both files is this package's too (the request to
/// the server link key's recipient, the answer to the device's slot key).
library;

import 'dart:convert';
import 'dart:typed_data';

import 'handshake.dart';
import 'hkdf.dart';
import 'signed_objects.dart';

/// The label (and ML-DSA context) of an admission request.
const String tomSecretsAdmissionRequestLabel = 'tsm-admission-request-v1';

/// The label (and composite signature context) of an admission answer.
const String tomSecretsAdmissionAnswerLabel = 'tsm-admission-answer-v1';

/// The members each admission object is signed over, in order.
const Map<String, List<String>> tomSecretsAdmissionFields = {
  tomSecretsAdmissionRequestLabel: [
    'invitation',
    'server',
    'device',
    'platform',
    'approverEd25519',
    'approverMlDsa65',
    'slotKey',
    'create',
    'created',
    'nonce',
  ],
  tomSecretsAdmissionAnswerLabel: [
    'invitation',
    'server',
    'device',
    'client',
    'clientName',
    'realm',
    'locator',
    'reach',
    'admins',
    'created',
  ],
};

/// The proof key K: HKDF-SHA-256(link secret || the code's normal form,
/// salt `tsm-admission-v1`, info empty, 32 bytes).
Uint8List tomSecretsAdmissionKey(List<int> linkSecret, String normalCode) =>
    tomSecretsHkdf(
      [...linkSecret, ...utf8.encode(normalCode)],
      salt: utf8.encode('tsm-admission-v1'),
      info: const [],
      length: 32,
    );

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
  if (value is Map || value is List) return tomSecretsCanonicalJson(value);
  return '$value';
}

/// The signed bytes of the admission object [object] under [label]:
/// `lps(label)`, then `lps` of each member of [tomSecretsAdmissionFields]
/// (an object or array as its canonical JSON, an absent member empty).
Uint8List tomSecretsAdmissionSignedBytes(
  String label,
  Map<String, Object?> object,
) {
  final out = BytesBuilder()..add(tomSecretsLps(label));
  for (final name in tomSecretsAdmissionFields[label]!) {
    out.add(tomSecretsLps(_member(object, name)));
  }
  return out.toBytes();
}

/// HMAC-SHA-256 under the proof key [key] over the signed bytes.
Uint8List tomSecretsAdmissionMac(
  List<int> key,
  String label,
  Map<String, Object?> object,
) => tomSecretsHmacSha256(key, tomSecretsAdmissionSignedBytes(label, object));

/// Whether [object]'s `mac` is the proof under [key].
bool tomSecretsAdmissionMacValid(
  List<int> key,
  String label,
  Map<String, Object?> object,
) {
  final mac = object['mac'];
  if (mac is! String) return false;
  final Uint8List given;
  try {
    given = base64.decode(mac);
  } on FormatException {
    return false;
  }
  return tomSecretsConstantTimeEqual(
    given,
    tomSecretsAdmissionMac(key, label, object),
  );
}

/// An admission request (its plaintext) for [invitation] at [server]:
/// signed by the device's new [approver] key, its proof under [key].
Future<Map<String, Object?>> tomSecretsAdmissionRequest({
  required String invitation,
  required String server,
  required String device,
  required String platform,
  required TomSecretsApproverKey approver,
  required String slotKey,
  Map<String, Object?>? create,
  required String created,
  required String nonce,
  required List<int> key,
}) async {
  final object = <String, Object?>{
    'format': 'tsm-admission-request',
    'version': 1,
    'invitation': invitation,
    'server': server,
    'device': device,
    'platform': platform,
    'approverKey': approver.publicKey.toJson(),
    'slotKey': slotKey,
    'create': ?create,
    'created': created,
    'nonce': nonce,
  };
  final bytes = tomSecretsAdmissionSignedBytes(
    tomSecretsAdmissionRequestLabel,
    object,
  );
  return {
    ...object,
    'signatures': await approver.sign(tomSecretsAdmissionRequestLabel, bytes),
    'mac': base64.encode(tomSecretsHmacSha256(key, bytes)),
  };
}

/// Whether [request] carries its approver key's signatures (both
/// algorithms) over its signed bytes.
Future<bool> tomSecretsAdmissionRequestSigned(
  Map<String, Object?> request,
) async {
  final TomSecretsApproverPublicKey key;
  try {
    key = TomSecretsApproverPublicKey.fromJson(
      (request['approverKey']! as Map).cast<String, Object?>(),
    );
  } on Object {
    return false;
  }
  final signatures = request['signatures'];
  if (signatures is! List) return false;
  return tomSecretsVerifiedBy(
    key,
    tomSecretsAdmissionRequestLabel,
    tomSecretsAdmissionSignedBytes(tomSecretsAdmissionRequestLabel, request),
    [
      for (final s in signatures)
        if (s is Map) s.cast<String, Object?>(),
    ],
  );
}
