// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[C]** Device changes (protocol.md 9.4): revoking a device,
/// setting a device's slot key by hand and forgetting a pairing are
/// prepared on one device and carried out only once another trusted device
/// approved them over the approval link. The approval is a signed object
/// (`tsm-devicechange-v1`, Ed25519 + ML-DSA-65 of the approver key), so
/// someone holding one device cannot lock the others out. Without another
/// trusted device the preparing device itself signs it after the master
/// password was typed (`by: masterPassword`).
///
/// Every writer of a format-2 vault file checks it: a device whose record
/// is revoked loses its slot only when the record carries an accepted
/// revocation ([tomSecretsSlotDevices]).
library;

import 'dart:convert';
import 'dart:math';

import 'package:tom_secrets_age/tom_secrets_age.dart';
import 'device_records.dart';
import 'outer.dart';

/// **[C]** What a device change does.
enum TomSecretsDeviceChangeAction {
  /// The device is revoked: no approvals to or from it, and format-2 files
  /// written afterwards carry no slot for it.
  revoke,

  /// The device's slot key is set by hand (its record's `outerKey`).
  slot,

  /// The device's record and pairing are forgotten.
  forget;

  /// The action named [text], or null.
  static TomSecretsDeviceChangeAction? of(String? text) =>
      values.where((v) => v.name == text).firstOrNull;
}

/// **[C]** Who approved a device change: another trusted device, or the
/// master password on the preparing device when it has no other.
enum TomSecretsDeviceChangeBy {
  /// Another trusted device, over the approval link.
  device,

  /// The master password, typed on the preparing device.
  masterPassword;

  /// The kind named [text], or null.
  static TomSecretsDeviceChangeBy? of(String? text) =>
      values.where((v) => v.name == text).firstOrNull;
}

/// **[C]** A device change prepared on [preparedBy] at [created] (not yet
/// approved): `{id, action, device, outerKey?, preparedBy, created}`.
Map<String, Object?> tomSecretsDeviceChange({
  required TomSecretsDeviceChangeAction action,
  required String device,
  required String preparedBy,
  required DateTime created,
  String? outerKey,
  String? id,
}) {
  if (action == TomSecretsDeviceChangeAction.slot && outerKey == null) {
    throw ArgumentError('a slot change names the slot key');
  }
  return {
    'id': id ?? _newId(),
    'action': action.name,
    'device': device,
    'outerKey': ?outerKey,
    'preparedBy': preparedBy,
    'created': created.toUtc().toIso8601String(),
  };
}

String _newId() {
  final r = Random.secure();
  return 'dc-${base64Url.encode(List.generate(12, (_) => r.nextInt(256))).replaceAll('=', '')}';
}

/// **[C]** [change] approved by [approver] (a device name) with its
/// approver [key], as [by]: the object with `approver`, `by` and its
/// `signatures`.
Future<Map<String, Object?>> tomSecretsApproveDeviceChange(
  Map<String, Object?> change, {
  required String approver,
  required TomSecretsApproverKey key,
  required TomSecretsDeviceChangeBy by,
  String? realm,
}) => key.signObject(TomSecretsSignedLabels.deviceChange, {
  for (final f in tomSecretsSignedFields[TomSecretsSignedLabels.deviceChange]!)
    if (change[f] != null) f: change[f],
  'approver': approver,
  'by': by.name,
}, realm: realm);

/// **[C]** Why [change] (approved) is not accepted, or null when it is:
/// the signer [signerKey] (the approver key the checking side holds for
/// `approver`) signed it with both algorithms, and an approval by another
/// device comes from neither the device it changes nor the one that
/// prepared it, while an approval by the master password comes from the
/// preparing device itself.
Future<String?> tomSecretsDeviceChangeProblem(
  Map<String, Object?> change, {
  required TomSecretsApproverPublicKey? signerKey,
  String? realm,
}) async {
  final action = TomSecretsDeviceChangeAction.of(change['action'] as String?);
  final by = TomSecretsDeviceChangeBy.of(change['by'] as String?);
  final device = change['device'];
  final preparedBy = change['preparedBy'];
  final approver = change['approver'];
  if (action == null || by == null) return 'not a device change';
  if (device is! String || preparedBy is! String || approver is! String) {
    return 'not a device change';
  }
  switch (by) {
    case TomSecretsDeviceChangeBy.device:
      if (approver == device) return 'approved by the device it changes';
      if (approver == preparedBy) return 'approved by the device that asked';
    case TomSecretsDeviceChangeBy.masterPassword:
      if (approver != preparedBy) {
        return 'a master-password approval comes from the device that asked';
      }
  }
  if (signerKey == null) return 'no approver key of $approver';
  final accepted = await tomSecretsAcceptedBy(
    TomSecretsSignedLabels.deviceChange,
    change,
    [signerKey],
    realm: realm,
  );
  return accepted == null ? 'the signatures do not verify' : null;
}

/// **[C]** Why the revocation of [record] (a revoked device record) is not
/// accepted, or null when it is: its approved device change revokes that
/// device and verifies ([tomSecretsDeviceChangeProblem]) under the
/// approver key of its approver's own record in [byDevice] (the primary's
/// records by device). A revocation nobody approved takes nothing away.
Future<String?> tomSecretsRevocationProblem(
  TomSecretsDeviceRecord record,
  Map<String, TomSecretsDeviceRecord> byDevice, {
  String? realm,
}) async {
  final revocation = record.revocation;
  if (revocation == null) return 'no approval';
  if (revocation['device'] != record.device ||
      revocation['action'] != TomSecretsDeviceChangeAction.revoke.name) {
    return 'the approval is for another change';
  }
  final signer = byDevice[revocation['approver']]?.approverKey;
  return tomSecretsDeviceChangeProblem(
    revocation,
    signerKey: signer == null
        ? null
        : TomSecretsApproverPublicKey.fromJson(signer),
    realm: realm,
  );
}

/// **[C]** The slot public keys a format-2 write carries, from the device
/// [records] of the primary ([tomSecretsSlotDeviceSet]): the devices every
/// vault gets a slot for. A server in server mode is not among them; it
/// gets a slot only in the vaults it serves (the set's `scoped`).
Future<List<TomSecretsSlotPublicKey>> tomSecretsSlotDevices(
  List<TomSecretsDeviceRecord> records, {
  List<String>? unapproved,
  String? realm,
}) async => (await tomSecretsSlotDeviceSet(
  records,
  unapproved: unapproved,
  realm: realm,
)).devices;

/// **[C]** Who a format-2 write gives a slot, from the device [records] of
/// the primary (protocol.md 6.6): every device with a slot key whose record
/// is not revoked, and every revoked one whose revocation is not accepted
/// ([tomSecretsDeviceChangeProblem], the signer's approver key read from
/// its own record): a revocation nobody approved does not take a device's
/// slot away. [unapproved] names those devices. `devices` get a slot in
/// every vault; a server in server mode ([TomSecretsDeviceRecord.serverMode])
/// is in `scoped` instead, under each vault identity its record lists as
/// served ([TomSecretsDeviceRecord.servedVaults]), and in no other vault.
Future<
  ({
    List<TomSecretsSlotPublicKey> devices,
    Map<String, List<TomSecretsSlotPublicKey>> scoped,
  })
>
tomSecretsSlotDeviceSet(
  List<TomSecretsDeviceRecord> records, {
  List<String>? unapproved,
  String? realm,
}) async {
  final byDevice = {for (final r in records) r.device: r};
  final devices = <TomSecretsSlotPublicKey>[];
  final scoped = <String, List<TomSecretsSlotPublicKey>>{};
  for (final r in records) {
    final key = r.outerKey;
    if (key == null) continue;
    final TomSecretsSlotPublicKey public;
    try {
      public = TomSecretsSlotPublicKey.fromBase64(key);
    } on Object {
      continue;
    }
    if (r.isRevoked) {
      if (await tomSecretsRevocationProblem(r, byDevice, realm: realm) ==
          null) {
        continue;
      }
      unapproved?.add(r.device);
    }
    if (r.serverMode) {
      for (final vault in r.servedVaults) {
        (scoped[vault] ??= []).add(public);
      }
    } else {
      devices.add(public);
    }
  }
  return (devices: devices, scoped: scoped);
}
