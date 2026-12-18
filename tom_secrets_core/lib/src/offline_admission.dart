// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Offline admission by files, the device's side (protocol.md 6.23,
/// R5): the invitation file checked (its identity key has the link's
/// fingerprint, its link key statement verifies under it); the admission
/// request written (`<invitation>.tsm-admission`, sealed to the server link
/// key, signed by the device's new approver key and proven under the proof
/// key K from the link secret and the code); the answer imported
/// (`<invitation>.tsm-admitted`): opened with the device's slot key,
/// signed by the pinned identity key, proven under K, for this invitation
/// and device.
///
/// Between the two files the device keeps its new keys in a pending file
/// (`<invitation>.tsm-pending` in the data directory's `invitations/`),
/// sealed with AES-256-GCM under a key derived from K: without the code
/// and the link the pending file opens nothing, so the code is typed again
/// at the import.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:tom_crypto/tom_crypto.dart'
    show TomHkdf, tomConstantTimeBytesEquals;
import 'package:tom_pqc/tom_pqc.dart';
import 'package:tom_secrets_age/tom_secrets_age.dart';

import 'invitation_admission.dart';
import 'tunnel_proxy.dart';

/// The folder of pending admissions in a data directory.
String tomSecretsPendingAdmissions(String dataDirectory) =>
    '$dataDirectory${Platform.pathSeparator}invitations';

/// An invitation file (`<invitation>.tsm-invite`) as checked.
final class TomSecretsInvitationFile {
  TomSecretsInvitationFile._(
    this.link,
    this.identity,
    this.serverKey,
    this.statement,
  );

  /// Reads and checks [text]: format and version, the link, the identity
  /// key's fingerprint being the link's, the link key statement verifying
  /// under it. Throws [TomSecretsInvitationException].
  static Future<TomSecretsInvitationFile> parse(String text) async {
    final Map<String, Object?> json;
    try {
      json = (jsonDecode(text) as Map).cast<String, Object?>();
    } on Object {
      throw const TomSecretsInvitationException(
        TomSecretsInvitationFailure.protocol,
        'not an invitation file',
        reason: 'invitation',
      );
    }
    final TomSecretsInvitationLink link;
    final Uint8List identity;
    try {
      if (json['format'] != 'tsm-invite' || json['version'] != 1) {
        throw const FormatException('format');
      }
      link = TomSecretsInvitationLink.parse('${json['link']}');
      identity = base64.decode('${json['identity']}');
    } on Object {
      throw const TomSecretsInvitationException(
        TomSecretsInvitationFailure.protocol,
        'not an invitation file',
        reason: 'invitation',
      );
    }
    final key = tomSecretsInvitationFingerprint(identity) == link.fingerprint
        ? await tomSecretsVerifyServerKey(json['serverKey'], identity)
        : null;
    if (key == null) {
      throw const TomSecretsInvitationException(
        TomSecretsInvitationFailure.impostor,
        'the invitation file\'s keys are not those of the server the link '
        'names',
        reason: 'service_impostor',
      );
    }
    return TomSecretsInvitationFile._(
      link,
      identity,
      key,
      (json['serverKey']! as Map).cast<String, Object?>(),
    );
  }

  /// The link.
  final TomSecretsInvitationLink link;

  /// The server's identity key (its fingerprint the link's).
  final Uint8List identity;

  /// The server link key (verified under [identity]).
  final Uint8List serverKey;

  /// The link key statement as written.
  final Map<String, Object?> statement;
}

String _now() =>
    DateTime.now().toUtc().toIso8601String().replaceFirst(RegExp(r'\.\d+'), '');

String _random(int n) {
  final r = Random.secure();
  return base64.encode([for (var i = 0; i < n; i++) r.nextInt(256)]);
}

final AesGcm _aead = AesGcm.with256bits();

Future<bool> _signedByIdentity(
  Uint8List bytes,
  Uint8List signature,
  Uint8List identity,
) async {
  try {
    return await MlDsa65Ed25519.verify(
      bytes,
      signature,
      identity,
      context: Uint8List.fromList(utf8.encode(tomSecretsAdmissionAnswerLabel)),
    );
  } on Object {
    return false;
  }
}

SecretKey _pendingKey(List<int> proofKey) => SecretKey(
  TomHkdf.sha256.derive(
    proofKey,
    salt: const [],
    info: utf8.encode('tsm-admission-pending-v1'),
    length: 32,
  ),
);

/// An admission request written.
typedef TomSecretsAdmissionRequestFile = ({
  String name,
  String text,
  String pending,
});

/// Writes the admission request of [invitation] (an invitation file) for
/// this [device] ([platform]) with the [code] typed, creating [create]
/// when given: the armoured `age` file to the server link key, named
/// `<invitation>.tsm-admission`; the device's new keys kept in the pending
/// file in [dataDirectory] under a key from K. Throws
/// [TomSecretsInvitationException] for a code that is no code.
Future<TomSecretsAdmissionRequestFile> tomSecretsWriteAdmissionRequest({
  required TomSecretsInvitationFile invitation,
  required String code,
  required String device,
  required String platform,
  TomSecretsInvitationCreate? create,
  required String dataDirectory,
}) async {
  final normal = tomSecretsInvitationNormalCode(code);
  if (normal == null) {
    throw const TomSecretsInvitationException(
      TomSecretsInvitationFailure.protocol,
      'the code is 8 digits or 4 words',
      reason: 'code',
    );
  }
  final link = invitation.link;
  final k = tomSecretsAdmissionKey(link.secretBytes, normal);
  final keys = await TomSecretsRealmDeviceKeys.generate();
  final request = await tomSecretsAdmissionRequest(
    invitation: link.invitation,
    server: link.fingerprint,
    device: device,
    platform: platform,
    approver: keys.approver,
    slotKey: base64.encode(keys.slot.publicKey.bytes),
    create: create?.toJson(),
    created: _now(),
    nonce: _random(16),
    key: k,
  );
  final sealed = await tomSecretsAgeEncrypt(utf8.encode(jsonEncode(request)), [
    TomSecretsAgeRecipient.hybrid(invitation.serverKey),
  ]);
  final box = await _aead.encrypt(
    utf8.encode(jsonEncode(keys.toSecretJson())),
    secretKey: _pendingKey(k),
    aad: utf8.encode(link.invitation),
  );
  k.fillRange(0, k.length, 0);
  final folder = Directory(tomSecretsPendingAdmissions(dataDirectory))
    ..createSync(recursive: true);
  final pending = File(
    '${folder.path}${Platform.pathSeparator}${link.invitation}.tsm-pending',
  );
  pending.writeAsStringSync(
    jsonEncode({
      'format': 'tsm-admission-pending',
      'version': 1,
      'invitation': link.invitation,
      'link': link.text,
      'identity': base64.encode(invitation.identity),
      'serverKey': invitation.statement,
      'device': device,
      'created': request['created'],
      'keys': base64.encode(box.concatenation()),
    }),
    flush: true,
  );
  if (!Platform.isWindows) Process.runSync('chmod', ['600', pending.path]);
  return (
    name: '${link.invitation}.tsm-admission',
    text: tomSecretsAgeArmor(sealed),
    pending: pending.path,
  );
}

/// The pending admission of [invitation] in [dataDirectory]: its link, the
/// pinned identity key and the device; null when there is none.
({TomSecretsInvitationLink link, Uint8List identity, String device})?
tomSecretsPendingAdmission(String dataDirectory, String invitation) {
  final file = File(
    '${tomSecretsPendingAdmissions(dataDirectory)}'
    '${Platform.pathSeparator}$invitation.tsm-pending',
  );
  if (!file.existsSync()) return null;
  final json = (jsonDecode(file.readAsStringSync()) as Map)
      .cast<String, Object?>();
  return (
    link: TomSecretsInvitationLink.parse('${json['link']}'),
    identity: base64.decode('${json['identity']}'),
    device: '${json['device']}',
  );
}

/// The invitation ids of the pending admissions in [dataDirectory].
List<String> tomSecretsPendingInvitations(String dataDirectory) {
  final folder = Directory(tomSecretsPendingAdmissions(dataDirectory));
  if (!folder.existsSync()) return [];
  return [
    for (final f in folder.listSync().whereType<File>())
      if (f.path.endsWith('.tsm-pending'))
        f.uri.pathSegments.last.replaceFirst('.tsm-pending', ''),
  ]..sort();
}

/// An admission answer imported: the admission (its server not reached
/// yet), the first realm's [locator] and how to reach it.
typedef TomSecretsAdmissionImported = ({
  TomSecretsInvitationAdmission admission,
  String locator,
  Map<String, Object?> reach,
});

/// Imports the admission answer [text] for the pending admission of
/// [invitation] in [dataDirectory] with the [code] typed again: the keys
/// opened with K, the answer opened with the slot key and checked (format,
/// invitation, device, the identity key the link's and the pinned one, the
/// identity key's signature, the proof under K); then the server reached
/// by the answer's reach (a tunnel through its relay, or [address] /
/// the answer's address). The caller writes the realm's primary
/// ([tomSecretsWriteInvitedPrimary]), closes the admission's server and
/// removes the pending file ([tomSecretsForgetPendingAdmission]). Throws
/// [TomSecretsInvitationException].
Future<TomSecretsAdmissionImported> tomSecretsImportAdmissionAnswer({
  required String text,
  required String invitation,
  required String code,
  required String dataDirectory,
  String? address,
}) async {
  final file = File(
    '${tomSecretsPendingAdmissions(dataDirectory)}'
    '${Platform.pathSeparator}$invitation.tsm-pending',
  );
  if (!file.existsSync()) {
    throw TomSecretsInvitationException(
      TomSecretsInvitationFailure.protocol,
      'no admission request of invitation $invitation was written here',
      reason: 'pending',
    );
  }
  final pending = (jsonDecode(file.readAsStringSync()) as Map)
      .cast<String, Object?>();
  final link = TomSecretsInvitationLink.parse('${pending['link']}');
  final identity = base64.decode('${pending['identity']}');
  final normal = tomSecretsInvitationNormalCode(code);
  if (normal == null) {
    throw const TomSecretsInvitationException(
      TomSecretsInvitationFailure.protocol,
      'the code is 8 digits or 4 words',
      reason: 'code',
    );
  }
  final k = tomSecretsAdmissionKey(link.secretBytes, normal);
  final TomSecretsRealmDeviceKeys keys;
  try {
    final clear = await _aead.decrypt(
      SecretBox.fromConcatenation(
        base64.decode('${pending['keys']}'),
        nonceLength: 12,
        macLength: 16,
      ),
      secretKey: _pendingKey(k),
      aad: utf8.encode(link.invitation),
    );
    keys = await TomSecretsRealmDeviceKeys.fromSecretJson(
      (jsonDecode(utf8.decode(clear)) as Map).cast<String, Object?>(),
    );
  } on Object {
    throw const TomSecretsInvitationException(
      TomSecretsInvitationFailure.wrongCode,
      'the code is not the one of the request',
      reason: 'wrong_code',
    );
  }
  final Map<String, Object?> answer;
  try {
    final member = await TomSecretsMemberKey.fromSeed(keys.slot.secret);
    try {
      final plain = await tomSecretsAgeDecrypt(
        Uint8List.fromList(utf8.encode(text)),
        [TomSecretsAgeHybridIdentity(member)],
      );
      answer = (jsonDecode(utf8.decode(plain)) as Map).cast<String, Object?>();
    } finally {
      member.dispose();
    }
  } on Object {
    throw const TomSecretsInvitationException(
      TomSecretsInvitationFailure.protocol,
      'the file is no admission answer for this device',
      reason: 'answer',
    );
  }
  final Uint8List answerIdentity;
  try {
    answerIdentity = base64.decode('${answer['identity']}');
  } on FormatException {
    throw const TomSecretsInvitationException(
      TomSecretsInvitationFailure.impostor,
      'the answer names no identity key',
      reason: 'service_impostor',
    );
  }
  final bytes = tomSecretsAdmissionSignedBytes(
    tomSecretsAdmissionAnswerLabel,
    answer,
  );
  final Uint8List signature;
  try {
    signature = base64.decode('${answer['signature']}');
  } on FormatException {
    throw const TomSecretsInvitationException(
      TomSecretsInvitationFailure.impostor,
      'the answer is not signed',
      reason: 'service_impostor',
    );
  }
  if (answer['format'] != 'tsm-admission-answer' ||
      answer['version'] != 1 ||
      answer['invitation'] != link.invitation ||
      answer['device'] != pending['device'] ||
      answer['server'] != link.fingerprint ||
      tomSecretsInvitationFingerprint(answerIdentity) != link.fingerprint ||
      !tomConstantTimeBytesEquals(answerIdentity, identity) ||
      !await _signedByIdentity(bytes, signature, identity)) {
    throw const TomSecretsInvitationException(
      TomSecretsInvitationFailure.impostor,
      'the answer is not signed by the server the link names',
      reason: 'service_impostor',
    );
  }
  if (!tomSecretsAdmissionMacValid(k, tomSecretsAdmissionAnswerLabel, answer)) {
    throw const TomSecretsInvitationException(
      TomSecretsInvitationFailure.impostor,
      'the answer is not proven for this invitation',
      reason: 'service_impostor',
    );
  }
  k.fillRange(0, k.length, 0);
  final reach = (answer['reach'] as Map?)?.cast<String, Object?>() ?? {};
  final TomSecretsInvitationServer server;
  if (reach['via'] == 'tunnel') {
    final relay = '${reach['relay']}';
    if (!relay.startsWith('tsm:')) {
      throw const TomSecretsInvitationException(
        TomSecretsInvitationFailure.protocol,
        'the answer names no relay',
      );
    }
    final TomSecretsTunnelProxy proxy;
    try {
      proxy = await TomSecretsTunnelProxy.open(
        relay: address ?? relay.substring('tsm:'.length),
        server: link.fingerprint,
        identity: identity,
      );
    } on TomSecretsTunnelUnavailable catch (e) {
      throw TomSecretsInvitationException(
        e.impostor
            ? TomSecretsInvitationFailure.impostor
            : TomSecretsInvitationFailure.protocol,
        e.message,
        reason: e.impostor ? 'service_impostor' : 'unreachable',
      );
    }
    server = TomSecretsInvitationServer.reached(
      proxy.address,
      proxy.publicAddress,
      identity,
      proxy,
    );
  } else if (reach['via'] == 'e2e') {
    // R4 (protocol.md 6.22): behind a third-party tunnel, end to end
    // through /v1/e2e at the server's public address.
    final TomSecretsTunnelProxy proxy;
    try {
      proxy = await TomSecretsTunnelProxy.openE2e(
        host: address ?? '${reach['address']}',
        server: link.fingerprint,
        identity: identity,
        knownAs: '${reach['address']}',
      );
    } on TomSecretsTunnelUnavailable catch (e) {
      throw TomSecretsInvitationException(
        e.impostor
            ? TomSecretsInvitationFailure.impostor
            : TomSecretsInvitationFailure.protocol,
        e.message,
        reason: e.impostor ? 'service_impostor' : 'unreachable',
      );
    }
    server = TomSecretsInvitationServer.reached(
      proxy.address,
      proxy.publicAddress,
      identity,
      proxy,
    );
  } else {
    final public = '${reach['address']}';
    server = TomSecretsInvitationServer.reached(
      Uri.parse(address ?? public),
      Uri.parse(public),
      identity,
    );
  }
  return (
    admission: TomSecretsInvitationAdmission.byFile(
      server: server,
      device: '${pending['device']}',
      keys: keys,
      enrolled: {
        'client': answer['client'],
        'clientName': answer['clientName'],
        'realm': answer['realm'],
        'admins': answer['admins'],
      },
    ),
    locator: '${answer['locator']}',
    reach: reach,
  );
}

/// Removes the pending admission of [invitation] (its keys now inside the
/// realm's primary).
void tomSecretsForgetPendingAdmission(String dataDirectory, String invitation) {
  final file = File(
    '${tomSecretsPendingAdmissions(dataDirectory)}'
    '${Platform.pathSeparator}$invitation.tsm-pending',
  );
  if (file.existsSync()) file.deleteSync();
}
