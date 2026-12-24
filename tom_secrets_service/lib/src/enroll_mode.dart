// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The service executable's enrollment mode (protocol.md 6.27): a
/// workload machine set up to join a server group by E2 (the request
/// answered for tsm to write as a file), E3 (the request, with the
/// enrollment token's proof, put into the group's approvers' mailboxes) or
/// E4 (with a platform proof made from what the machine's platform gives
/// it, `{"proof": "<kind>"}`).
/// The lines are `package:tom_secrets_client/admin.dart`'s
/// `tomSecretsRunEnrollment`: the handover, then `{"token"}` (or `{}`),
/// then one answer.
///
/// The machine makes its own keys: the service identity key, and with the
/// trust material its approver and slot keys; nothing secret leaves it. It
/// is set up in server mode reading the group's key file, which has no
/// slot for it until an approver added it; the request and the bundle's
/// public part stay in `enrollment.json`, sent again until then.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:tom_core_storage/settings.dart' show TomSecretStore;
import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'peer_identity.dart' show tomSecretsRootKeepsIdentityFile;
import 'service.dart'
    show
        tomSecretsServerContainerLabel,
        TomSecretsEnrollmentSent,
        tomSecretsServiceVersion,
        tomSecretsSendEnrollment;

/// Runs the enrollment mode for [handover]: the token line read from
/// [lines], answered through [answer]. [relayFor] builds the relay a
/// bundle names (default a relay server with the bundle's instance token),
/// [storeFor] the client of the tsm server it names.
/// Answers the exit code: 0 set up, 2 the handover or bundle cannot be
/// used, 7 the setup failed.
Future<int> tomSecretsRunEnrollMode(
  TomSecretsEnrollHandover handover, {
  required StreamIterator<String> lines,
  required void Function(Map<String, Object?> line) answer,
  TomSecretStore? keychain,
  TomSecretsServiceIdentityKey? systemIdentityKey,
  bool serverIdentityFile = false,
  TomSecretsRelay Function(String relay, String token)? relayFor,
  TomSecretsStoreClient Function(TomSecretsEnrollStore store)? storeFor,
  DateTime Function()? clock,
  Map<String, String>? environment,
  http.Client? platformClient,
}) async {
  void error(String code, String message) =>
      answer({'status': 'error', 'code': code, 'message': message});
  final now = (clock ?? DateTime.now)().toUtc();

  // Server mode keeps the device settings under a key of the identity key:
  // only where that key lies behind a boundary.
  if (systemIdentityKey == null &&
      !Platform.isMacOS &&
      !Platform.isWindows &&
      !serverIdentityFile &&
      !tomSecretsRootKeepsIdentityFile()) {
    error(
      'setup',
      'a server in server mode keeps its keys under its identity key, which '
          'only the system install protects here: run sudo tsm install '
          '--system first',
    );
    return 7;
  }
  final TomSecretsEnrollmentBundle bundle;
  TomSecretsEnrollToken? token;
  String? proof;
  try {
    bundle = TomSecretsEnrollmentBundle.fromJson(handover.bundle);
    if (!await lines.moveNext()) {
      error('ended', 'no token line came: nothing was set up');
      return 2;
    }
    final line = jsonDecode(lines.current);
    if (line is! Map) throw const FormatException('a token line is JSON');
    if (line['token'] case final String text) {
      token = TomSecretsEnrollToken.parse(text);
      if (token.group != bundle.group) {
        error(
          'token',
          'the token enrolls into ${token.group}, the bundle names '
              '${bundle.group}',
        );
        return 2;
      }
    }
    if (line['proof'] case final String kind) {
      if (TomSecretsPlatformProofKind.platformOf(kind) == null) {
        error(
          'proof',
          'no platform proof $kind '
              '(${TomSecretsPlatformProofKind.all.join(', ')})',
        );
        return 2;
      }
      proof = kind;
    }
  } on TomSecretsEnrollmentException catch (e) {
    error(e.reason == 'format' ? 'bundle' : e.reason, e.message);
    return 2;
  } on FormatException catch (e) {
    error('handover', e.message);
    return 2;
  }
  if (handover.send && token == null && proof == null) {
    error(
      'token',
      'a request sent into the mailboxes needs a token or a platform proof',
    );
    return 2;
  }
  if (handover.send &&
      bundle.relays.isEmpty &&
      bundle.store == null &&
      !bundle.writable) {
    error(
      'bundle',
      'the bundle names no tsm server, no relay and no writable control '
          'location: a request goes as a file (tsm enroll --request)',
    );
    return 2;
  }
  final firstRun = TomSecretsFirstRun(
    dataDirectory: handover.dataDirectory,
    keychain: keychain,
  );
  if (File(firstRun.bootstrapPath).existsSync()) {
    error(
      'set_up',
      'This machine is set up already: ${firstRun.bootstrapPath} is there.',
    );
    return 7;
  }
  final TomSecretsServiceIdentityKey identityKey;
  try {
    identityKey =
        systemIdentityKey ??
        await TomSecretsServiceIdentityKey.loadOrCreate(
          firstRun.dataDirectory,
          write: false,
        );
  } on FileSystemException catch (e) {
    error('setup', e.message);
    return 7;
  }
  final key = identityKey.deriveKey(tomSecretsServerContainerLabel);
  final TomSecretsTrust trust;
  try {
    trust = await firstRun.runEnrolled(
      bundle,
      device: handover.device,
      containerKey: base64Url.encode(key),
    );
  } on TomSecretsFirstRunException catch (e) {
    error('setup', e.message);
    return 7;
  } finally {
    key.fillRange(0, key.length, 0);
  }
  if (systemIdentityKey == null) identityKey.store();
  final slot = await trust.slotKey();
  final TomSecretsEnrollRequest request;
  try {
    request = await TomSecretsEnrollRequest.make(
      group: bundle.group,
      device: handover.device,
      identity: identityKey.publicKey,
      approver: await trust.approverKey(),
      slotKey: slot.publicKey,
      platform: handover.platform,
      versions: {
        'service': tomSecretsServiceVersion,
        'protocol': 1,
        'state': 1,
      },
      created: now,
      token: token,
      platformProof: proof == null
          ? null
          : (binding) => tomSecretsMakePlatformProof(
              proof!,
              binding,
              environment: environment ?? Platform.environment,
              httpClient: platformClient,
              clock: clock,
            ),
    );
  } on TomSecretsEnrollmentException catch (e) {
    error(e.reason, e.message);
    return 7;
  } finally {
    slot.dispose();
  }
  // Sent again by the service until it is a member; the read token is
  // left out (it is in the device settings container).
  final public = TomSecretsEnrollmentBundle(
    group: bundle.group,
    keyFile: bundle.keyFile,
    approvers: bundle.approvers,
    relays: bundle.relays,
    store: bundle.store,
    writable: bundle.writable,
  );
  final file = File(
    '${firstRun.dataDirectory}${Platform.pathSeparator}'
    '$tomSecretsEnrollmentFile',
  );
  Future<void> record({String? storeId}) => file.writeAsString(
    jsonEncode({
      'bundle': public.toJson(),
      if (handover.send) 'request': request.json,
      'proof': ?proof,
      'storeId': ?storeId,
    }),
    flush: true,
  );
  await record();
  // The control location is written by the service once it runs (its
  // repositories' tokens are its own); this mode tries the tsm server and
  // the mailboxes.
  TomSecretsEnrollmentSent sent = (via: 'none', sent: 0, storeId: null);
  if (handover.send) {
    sent = await tomSecretsSendEnrollment(
      request,
      bundle,
      relayFor:
          relayFor ??
          (relay, token) => TomSecretsServerRelay(
            TomSecretsRelayId.parse(relay),
            token: token,
          ),
      storeFor: storeFor ?? (s) => TomSecretsStoreClient(s.server, s.identity),
      now: now,
    );
    if (sent.storeId != null) await record(storeId: sent.storeId);
  }
  answer({
    'status': 'enrolled',
    'request': request.json,
    'identity': base64.encode(identityKey.publicKey),
    'words': identityKey.words,
    'sent': sent.sent,
    'via': sent.via,
  });
  return 0;
}
