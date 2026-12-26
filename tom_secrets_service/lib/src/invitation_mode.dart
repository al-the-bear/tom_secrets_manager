// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The service executable's invitation mode (protocol.md 6.19):
/// `tsm invite` admits this device to a tsm server through it, so tsm
/// itself links no post-quantum code. The lines are
/// `package:tom_secrets_client/admin.dart`'s `TomSecretsServiceInvitation`:
/// the server's identity key checked against the link and its words
/// reported; with the code the user typed, the redemption (another code
/// after a wrong one while tries are left); with the realm's new master
/// password, its primary written to the server, and the realm recorded in
/// the data directory (`invited-realms.json`: the server, its fingerprint,
/// the client, the realm and its locator, the device and its key id; no
/// secret: the device's realm keys are inside the realm's primary).
///
/// An invitation through a tunnel (protocol.md 6.22, R3) is redeemed through
/// the relay, one behind a third-party tunnel (R4) through `/v1/e2e` at the
/// server's public address, both end to end to the server link key. Offline admission (6.23,
/// R5): with an invitation file the mode writes the admission request; with
/// an answer file it imports the answer (the code typed again) and writes
/// the realm's primary by the answer's reach.
///
/// A device that has a primary already is refused before anything is
/// sent: the running service redeems an invitation into a realm beside its
/// primary (`invite.redeem`, protocol.md 6.15).
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

/// Runs the invitation mode for [handover]: reads tsm's lines from
/// [lines], answers through [answer]. Answers the exit code: 0 admitted
/// and the realm written, 2 the handover cannot be used, 3 tsm stopped,
/// 6 the redemption failed, 7 the device has a primary or the write
/// failed.
Future<int> tomSecretsRunInvitationMode(
  TomSecretsInvitationHandover handover, {
  required StreamIterator<String> lines,
  required void Function(Map<String, Object?> line) answer,
  DateTime Function()? clock,
}) async {
  void error(String code, String message, {String? reason, int? left}) =>
      answer({
        'status': 'error',
        'code': code,
        'message': message,
        'reason': ?reason,
        'left': ?left,
      });

  Future<String?> next(String key) async {
    if (!await lines.moveNext()) return null;
    try {
      final m = jsonDecode(lines.current);
      return m is Map ? m[key] as String? : null;
    } on FormatException {
      return null;
    }
  }

  final bootstrap =
      '${handover.dataDirectory}${Platform.pathSeparator}bootstrap.yaml';
  if (File(bootstrap).existsSync()) {
    error(
      'has_primary',
      'This device has a primary already ($bootstrap): the running '
          'service redeems the invitation into a realm beside it '
          '(invite.redeem).',
    );
    return 7;
  }
  TomSecretsInvitationCreate? create;
  if (handover.create case final c?) {
    create = TomSecretsInvitationCreate(
      realm: c['realm'] as String?,
      storage: c['storage'] as String? ?? 'local',
      repository: c['repository'] as String?,
      token: c['token'] as String?,
    );
  }

  // [D] Offline admission (protocol.md 6.23): the request.
  if (handover.offline case final path?) {
    final TomSecretsInvitationFile file;
    try {
      file = await TomSecretsInvitationFile.parse(
        File(path).readAsStringSync(),
      );
    } on FileSystemException catch (e) {
      error('handover', 'the invitation file cannot be read: ${e.message}');
      return 2;
    } on TomSecretsInvitationException catch (e) {
      error(
        e.failure == TomSecretsInvitationFailure.impostor
            ? 'service_impostor'
            : 'handover',
        e.message,
        reason: e.reason,
      );
      return e.failure == TomSecretsInvitationFailure.impostor ? 6 : 2;
    }
    answer({
      'status': 'server',
      'fingerprint': file.link.fingerprint,
      'words': tomSecretsIdentityWords(file.identity),
      'identity': base64.encode(file.identity),
    });
    while (true) {
      final code = await next('code');
      if (code == null) return 3;
      try {
        final written = await tomSecretsWriteAdmissionRequest(
          invitation: file,
          code: code,
          device: handover.device,
          platform: handover.platform,
          create: create,
          dataDirectory: handover.dataDirectory,
        );
        final out = File(
          '${handover.outDirectory ?? Directory.current.path}'
          '${Platform.pathSeparator}${written.name}',
        )..writeAsStringSync(written.text);
        answer({'status': 'requested', 'file': out.path});
        return 0;
      } on TomSecretsInvitationException catch (e) {
        // Not a code at all: nothing was written, another may be typed.
        error(tomSecretsInvitationWrongCode, e.message, reason: e.reason);
      }
    }
  }

  // [D] Offline admission: the answer imported, the realm written.
  if (handover.answer case final path?) {
    final name = File(path).uri.pathSegments.last;
    final pending = tomSecretsPendingInvitations(handover.dataDirectory);
    final invitation = name.endsWith('.tsm-admitted')
        ? name.substring(0, name.length - '.tsm-admitted'.length)
        : (pending.length == 1 ? pending.single : null);
    final info = invitation == null
        ? null
        : tomSecretsPendingAdmission(handover.dataDirectory, invitation);
    if (info == null) {
      error(
        'handover',
        'no admission request of this answer was written on this device',
      );
      return 2;
    }
    answer({
      'status': 'server',
      'fingerprint': info.link.fingerprint,
      'words': tomSecretsIdentityWords(info.identity),
      'identity': base64.encode(info.identity),
    });
    final String text;
    try {
      text = File(path).readAsStringSync();
    } on FileSystemException catch (e) {
      error('handover', 'the answer file cannot be read: ${e.message}');
      return 2;
    }
    TomSecretsAdmissionImported? imported;
    while (imported == null) {
      final code = await next('code');
      if (code == null) return 3;
      try {
        imported = await tomSecretsImportAdmissionAnswer(
          text: text,
          invitation: invitation!,
          code: code,
          dataDirectory: handover.dataDirectory,
          address: handover.address,
        );
      } on TomSecretsInvitationException catch (e) {
        if (e.failure == TomSecretsInvitationFailure.wrongCode ||
            e.reason == 'code') {
          error(tomSecretsInvitationWrongCode, e.message, reason: e.reason);
          continue;
        }
        error(
          e.failure == TomSecretsInvitationFailure.impostor
              ? 'service_impostor'
              : 'unreachable',
          e.message,
          reason: e.reason,
        );
        return 6;
      }
    }
    final admission = imported.admission;
    try {
      answer({
        'status': 'enrolled',
        'client': admission.client,
        'clientName': admission.enrolled['clientName'],
        'realm': admission.realm,
        'storage': '',
      });
      final password = await next('password');
      if (password == null || password.isEmpty) return 3;
      final TomSecretsInvitedRealm realm;
      try {
        realm = await tomSecretsWriteInvitedPrimary(
          admission,
          password: password,
        );
      } on TomSecretsStoreClientException catch (e) {
        error('write', e.message, reason: e.reason);
        return 7;
      }
      final record = tomSecretsRecordInvitedRealm(
        handover.dataDirectory,
        admission,
        realm,
        clock,
      );
      tomSecretsForgetPendingAdmission(handover.dataDirectory, invitation!);
      answer({'status': 'created', 'locator': realm.locator, 'record': record});
      return 0;
    } finally {
      await admission.server.close();
    }
  }

  final TomSecretsInvitationLink link;
  try {
    link = TomSecretsInvitationLink.parse(handover.link);
  } on TomSecretsInvitationFormatException catch (e) {
    error('handover', 'not an invitation link (${e.part})');
    return 2;
  }

  final TomSecretsInvitationServer server;
  try {
    server = await tomSecretsInvitationServer(link, address: handover.address);
  } on TomSecretsInvitationException catch (e) {
    error(
      e.failure == TomSecretsInvitationFailure.impostor
          ? 'service_impostor'
          : 'unreachable',
      e.message,
      reason: e.reason,
    );
    return 6;
  } on TomSecretsStoreClientException catch (e) {
    error('unreachable', e.message);
    return 6;
  }
  try {
    return await _redeem(
      handover,
      link,
      create,
      server,
      next: next,
      error: error,
      answer: answer,
      clock: clock,
    );
  } finally {
    await server.close();
  }
}

Future<int> _redeem(
  TomSecretsInvitationHandover handover,
  TomSecretsInvitationLink link,
  TomSecretsInvitationCreate? create,
  TomSecretsInvitationServer server, {
  required Future<String?> Function(String key) next,
  required void Function(
    String code,
    String message, {
    String? reason,
    int? left,
  })
  error,
  required void Function(Map<String, Object?> line) answer,
  DateTime Function()? clock,
}) async {
  answer({
    'status': 'server',
    'fingerprint': server.fingerprint,
    'words': tomSecretsIdentityWords(server.identity),
    'identity': base64.encode(server.identity),
  });

  TomSecretsInvitationAdmission? admission;
  while (admission == null) {
    final code = await next('code');
    if (code == null) return 3;
    try {
      admission = await tomSecretsAdmitByInvitation(
        link: link,
        code: code,
        device: handover.device,
        platform: handover.platform,
        create: create,
        address: handover.address,
        server: server,
      );
    } on TomSecretsInvitationException catch (e) {
      switch (e.failure) {
        case TomSecretsInvitationFailure.wrongCode:
          error(
            tomSecretsInvitationWrongCode,
            e.message,
            reason: e.reason,
            left: e.left,
          );
          if ((e.left ?? 0) <= 0) return 6;
        case TomSecretsInvitationFailure.protocol when e.reason == 'code':
          // Not a code at all: nothing was sent, another may be typed.
          error(tomSecretsInvitationWrongCode, e.message, reason: 'code');
        default:
          error(
            switch (e.failure) {
              TomSecretsInvitationFailure.closed => 'closed',
              TomSecretsInvitationFailure.impostor => 'service_impostor',
              TomSecretsInvitationFailure.refused => 'refused',
              _ => 'unreachable',
            },
            e.message,
            reason: e.reason,
          );
          return 6;
      }
    }
  }
  answer({
    'status': 'enrolled',
    'client': admission.client,
    'clientName': admission.enrolled['clientName'],
    'realm': admission.realm,
    'storage': admission.enrolled['storage'],
  });

  final password = await next('password');
  if (password == null || password.isEmpty) return 3;
  final TomSecretsInvitedRealm realm;
  try {
    realm = await tomSecretsWriteInvitedPrimary(admission, password: password);
  } on TomSecretsStoreClientException catch (e) {
    error('write', e.message, reason: e.reason);
    return 7;
  }
  final record = tomSecretsRecordInvitedRealm(
    handover.dataDirectory,
    admission,
    realm,
    clock,
  );
  answer({'status': 'created', 'locator': realm.locator, 'record': record});
  return 0;
}

/// Adds the realm to `invited-realms.json` in [dataDirectory]; answers the
/// file's path.
String tomSecretsRecordInvitedRealm(
  String dataDirectory,
  TomSecretsInvitationAdmission admission,
  TomSecretsInvitedRealm realm,
  DateTime Function()? clock,
) {
  final dir = Directory(dataDirectory)..createSync(recursive: true);
  final file = File(
    '${dir.path}${Platform.pathSeparator}$tomSecretsInvitedRealmsFile',
  );
  final realms = <Object?>[];
  if (file.existsSync()) {
    final json = jsonDecode(file.readAsStringSync());
    if (json is Map && json['realms'] is List) {
      realms.addAll(json['realms'] as List);
    }
  }
  realms.add({
    'server': admission.server.publicAddress.toString(),
    'fingerprint': admission.server.fingerprint,
    'client': admission.client,
    'clientName': admission.enrolled['clientName'],
    'realm': admission.realm,
    'storage': admission.enrolled['storage'],
    'locator': realm.locator,
    'device': admission.device,
    'approverKeyId': admission.keys.approver.keyId,
    'created': (clock ?? DateTime.now)().toUtc().toIso8601String(),
  });
  final temp = File('${file.path}.tmp')
    ..writeAsStringSync(
      '${const JsonEncoder.withIndent('  ').convert({'version': 1, 'realms': realms})}\n',
      flush: true,
    );
  if (!Platform.isWindows) Process.runSync('chmod', ['600', temp.path]);
  temp.renameSync(file.path);
  return file.path;
}
