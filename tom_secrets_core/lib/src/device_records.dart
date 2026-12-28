// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The device records of a primary vault (part-sharing, DP-62): every
/// device paired into the user's fleet, with its platform, when it was
/// paired, the ids of the keys it received, its own approver and link key
/// ids and since when they are in use (so every desktop shows the key-pair
/// dates, tsm_a_rem1), and when it was revoked. Kept under `.tom-secrets/
/// devices`, never resolved into; a lost device shows at once what to
/// rotate.
library;

import 'dart:convert';

import 'package:tom_kdbx_store/tom_kdbx_store.dart';

import 'control_location.dart' show TomSecretsServerLayout;
import 'primary.dart';

/// The subgroup of the product group holding the device records.
const String tomSecretsDevicesGroup = 'devices';

const _platform = KdbxKey('tsm.platform');
const _paired = KdbxKey('tsm.paired');
const _pairedBy = KdbxKey('tsm.paired-by');
const _keyIds = KdbxKey('tsm.key-ids');
const _approverKeyId = KdbxKey('tsm.approver-key-id');
const _linkKeySince = KdbxKey('tsm.link-key-since');
const _approverKeySince = KdbxKey('tsm.approver-key-since');
const _revoked = KdbxKey('tsm.revoked');
const _githubAuth = KdbxKey('tsm.github-auth');
const _githubTokenExpires = KdbxKey('tsm.github-token-expires');
const _serviceKey = KdbxKey('tsm.service-key');
const _outerKey = KdbxKey('tsm.slot-key');
const _approverKey = KdbxKey('tsm.approver-key');
const _revocation = KdbxKey('tsm.revocation');
const _addresses = KdbxKey('tsm.addresses');
const _addressesSeen = KdbxKey('tsm.addresses-seen');
const _labels = KdbxKey('tsm.labels');
const _serverMode = KdbxKey('tsm.server-mode');
const _heldPrimary = KdbxKey('tsm.held-primary');
const _compromised = KdbxKey('tsm.compromised');
const _servedVaults = KdbxKey('tsm.served-vaults');
const _securityProfile = KdbxKey('tsm.security-profile');
const _control = KdbxKey('tsm.control');
const _layout = KdbxKey('tsm.layout');
const _controlMovedFrom = KdbxKey('tsm.control-moved-from');
const _serverGroup = KdbxKey('tsm.server-group');
const _viaServer = KdbxKey('tsm.via-server');
const _linkAddress = KdbxKey('tsm.link-address');
const _linkAddressSeen = KdbxKey('tsm.link-address-seen');
const _adminRisk = KdbxKey('tsm.admin-risk');
const _identityProtection = KdbxKey('tsm.identity-protection');

/// What [TomSecretsDeviceRecord.copy] leaves as it is.
const Object _keep = Object();

/// How a device reaches the vault repositories on GitHub (part-key-rotation
/// §3, DP-83): signed in through the user's GitHub App (`app`), or with a
/// fine-grained token pasted on it (`token`). It decides what cuts off a
/// lost device: deleting its token, or revoking the App's authorization
/// (every signed-in device then signs in again).
enum TomSecretsGitHubAuth {
  /// Signed in with the GitHub App (device flow).
  app,

  /// A pasted fine-grained personal access token.
  token;

  /// The kind written as [text], or null.
  static TomSecretsGitHubAuth? of(String? text) =>
      values.where((v) => v.name == text).firstOrNull;
}

/// One paired device.
final class TomSecretsDeviceRecord {
  /// A record of [device].
  const TomSecretsDeviceRecord({
    required this.device,
    required this.paired,
    this.platform,
    this.pairedBy,
    this.keyIds = const [],
    this.approverKeyId,
    this.approverKeySince,
    this.linkKeySince,
    this.revoked,
    this.githubAuth,
    this.githubTokenExpires,
    this.serviceKey,
    this.outerKey,
    this.approverKey,
    this.revocation,
    this.addresses = const [],
    this.addressesSeen,
    this.labels = const [],
    this.serverMode = false,
    this.heldPrimary,
    this.servedVaults = const [],
    this.securityProfile,
    this.compromised,
    this.control,
    this.layout,
    this.controlMovedFrom,
    this.group,
    this.viaServer,
    this.linkAddress,
    this.linkAddressSeen,
    this.adminRisk,
    this.identityProtection,
  });

  /// The device's name.
  final String device;

  /// Its platform (`macos`, `linux`, `windows`, …), when known.
  final String? platform;

  /// When it was paired (last).
  final DateTime paired;

  /// The device that paired it.
  final String? pairedBy;

  /// The ids of the keys it received: the key files' hashes and the
  /// repository keys' ids.
  final List<String> keyIds;

  /// Its approver key's id, when it approves.
  final String? approverKeyId;

  /// Since when its approver key pair is in use.
  final DateTime? approverKeySince;

  /// Since when its approval-link key pair is in use.
  final DateTime? linkKeySince;

  /// When it was revoked, or null.
  final DateTime? revoked;

  /// How it reaches GitHub, when it said so.
  final TomSecretsGitHubAuth? githubAuth;

  /// When its GitHub token expires: a pasted token's expiry, or a signed-in
  /// device's refresh token's (its sign-in lasts that long unused).
  final DateTime? githubTokenExpires;

  /// The public identity key of its secrets service (base64, protocol.md
  /// 6.1), when it runs one and said so: what the other devices show as
  /// words, to compare with what that machine's `tsm status` shows.
  final String? serviceKey;

  /// **[C]** Its slot public key (base64, 1,216 bytes): format-2
  /// vault files get a slot for it while it is not revoked.
  final String? outerKey;

  /// **[C]** Its approver public key (`TomSecretsPublicKey` JSON), which
  /// checks the device-change approvals it signs (`tsm-devicechange-v1`).
  final Map<String, Object?>? approverKey;

  /// **[C]** The approved device change that revoked it (the signed
  /// `tsm-devicechange-v1` object), or null.
  final Map<String, Object?>? revocation;

  /// Its network addresses (LAN and VPN, IPv4 and IPv6), as the device
  /// itself last wrote them: what a grant filter by address range selects
  /// it by.
  final List<String> addresses;

  /// When the device last wrote [addresses], or null.
  final DateTime? addressesSeen;

  /// The labels the user gave it (`prod`, `build-agents`), which a grant
  /// filter selects it by.
  final List<String> labels;

  /// Whether it runs in server mode (protocol.md 6.11): its approvers write
  /// its vaults' keys and its grants into its key file `hosts/<host>.tsmx`
  /// instead of the primary's `tsm.grants/<host>`.
  final bool serverMode;

  /// When it was moved into server mode while it still held the primary's
  /// keys (it was paired before server mode and unlocked the primary), or
  /// null: the primary's keys are to be rotated, as for a revoked device.
  /// Cleared once the primary is re-keyed after that time.
  final DateTime? heldPrimary;

  /// When the user declared the device compromised ("This device was
  /// compromised", protocol.md 6.13): revoked at the same time, its served
  /// and reachable secrets to be rotated. Null: never.
  final DateTime? compromised;

  /// For a server in server mode: the vaults its key file gives it (their
  /// vault identities, [TomSecretsVaultLocator.vaultIdentity]), written by
  /// the approver that writes the key file. A per-device vault gets a slot
  /// for the server only when it is among them ([tomSecretsSlotDeviceSet]).
  final List<String> servedVaults;

  /// Its security profile (protocol.md 6.12): the `tsm-profile-v1`
  /// statement signed by the approver device that set it, or null
  /// (`production`). Read through [tomSecretsRecordedSecurityProfile],
  /// which checks the signature.
  final Map<String, Object?>? securityProfile;

  /// For a server: its control location (protocol.md 6.14), the folder
  /// that holds its key file, waiting requests and audit batches; null
  /// keeps them beside the primary vault (L0).
  final String? control;

  /// For a server: the layout its owner chose for [control].
  final TomSecretsServerLayout? layout;

  /// For a server whose control files were moved: the locator of the key
  /// file at the old place, which still holds the `moved` pointer until
  /// the server reported the new place; then the old files are deleted and
  /// this is cleared.
  final String? controlMovedFrom;

  /// **[D]** For a member of a server group (protocol.md 6.28): the group.
  /// Its key file is the group's, its grants the group's and its own.
  final String? group;

  /// **[D]** The adopted repositories (`owner/repo`) this device reaches
  /// through their tsm server (protocol.md 6.20), as the device last wrote
  /// them; empty when it reaches each directly, null when it never said.
  final List<String>? viaServer;

  /// **[D]** Where the device's approval link listens (`host:port`), as the
  /// device last wrote it ([linkAddressSeen]); null with a [linkAddressSeen]
  /// when its link is off. Its approvers follow it (protocol.md 9.8).
  final String? linkAddress;

  /// **[D]** When the device last wrote [linkAddress]; null when it never
  /// said (the address given at the pairing holds).
  final DateTime? linkAddressSeen;

  /// **[D]** For a server: the acknowledgement of the admin-breach warning
  /// (protocol.md 6.11), `{acknowledged, by, at, level, vaults}`: who
  /// acknowledged that root or an administrator of the machine reads the
  /// vaults it serves, at which identity-key protection level, for which
  /// vaults. Written by the approver that set the server up, or taken from
  /// the server's own audit (`admin_risk`); null when nobody did.
  final Map<String, Object?>? adminRisk;

  /// **[D]** How the device's service protects its identity key
  /// (`status.identity.protection`: `measured`, `system`, `tpm`,
  /// `signature`, `user`, `file`), as it last reported it (a server
  /// through its audit, `identity`); null when it never said.
  final String? identityProtection;

  /// The layout that holds: [layout], else L0 for a server without a
  /// control location, else null.
  TomSecretsServerLayout? get effectiveLayout =>
      layout ??
      (serverMode && control == null
          ? TomSecretsServerLayout.besidePrimary
          : null);

  /// **[C]** This record with the fields given replaced (a field left out
  /// stays; null clears it).
  TomSecretsDeviceRecord copy({
    Object? platform = _keep,
    Object? pairedBy = _keep,
    Object? keyIds = _keep,
    Object? approverKeyId = _keep,
    Object? approverKeySince = _keep,
    Object? linkKeySince = _keep,
    Object? revoked = _keep,
    Object? githubAuth = _keep,
    Object? githubTokenExpires = _keep,
    Object? serviceKey = _keep,
    Object? outerKey = _keep,
    Object? approverKey = _keep,
    Object? revocation = _keep,
    Object? addresses = _keep,
    Object? addressesSeen = _keep,
    Object? labels = _keep,
    Object? viaServer = _keep,
    Object? linkAddress = _keep,
    Object? linkAddressSeen = _keep,
    Object? adminRisk = _keep,
    Object? identityProtection = _keep,
    bool? serverMode,
    Object? heldPrimary = _keep,
    Object? compromised = _keep,
    List<String>? servedVaults,
    Object? securityProfile = _keep,
    Object? control = _keep,
    Object? layout = _keep,
    Object? controlMovedFrom = _keep,
    Object? group = _keep,
    DateTime? paired,
  }) {
    T pick<T>(Object? given, T current) =>
        identical(given, _keep) ? current : given as T;
    return TomSecretsDeviceRecord(
      device: device,
      paired: paired ?? this.paired,
      platform: pick(platform, this.platform),
      pairedBy: pick(pairedBy, this.pairedBy),
      keyIds: pick(keyIds, this.keyIds),
      approverKeyId: pick(approverKeyId, this.approverKeyId),
      approverKeySince: pick(approverKeySince, this.approverKeySince),
      linkKeySince: pick(linkKeySince, this.linkKeySince),
      revoked: pick(revoked, this.revoked),
      githubAuth: pick(githubAuth, this.githubAuth),
      githubTokenExpires: pick(githubTokenExpires, this.githubTokenExpires),
      serviceKey: pick(serviceKey, this.serviceKey),
      outerKey: pick(outerKey, this.outerKey),
      approverKey: pick(approverKey, this.approverKey),
      revocation: pick(revocation, this.revocation),
      addresses: pick(addresses, this.addresses),
      addressesSeen: pick(addressesSeen, this.addressesSeen),
      labels: pick(labels, this.labels),
      serverMode: serverMode ?? this.serverMode,
      heldPrimary: pick(heldPrimary, this.heldPrimary),
      compromised: pick(compromised, this.compromised),
      servedVaults: servedVaults ?? this.servedVaults,
      securityProfile: pick(securityProfile, this.securityProfile),
      control: pick(control, this.control),
      layout: pick(layout, this.layout),
      controlMovedFrom: pick(controlMovedFrom, this.controlMovedFrom),
      group: pick(group, this.group),
      viaServer: pick(viaServer, this.viaServer),
      linkAddress: pick(linkAddress, this.linkAddress),
      linkAddressSeen: pick(linkAddressSeen, this.linkAddressSeen),
      adminRisk: pick(adminRisk, this.adminRisk),
      identityProtection: pick(identityProtection, this.identityProtection),
    );
  }

  /// This record with [serviceKey] replaced.
  TomSecretsDeviceRecord withServiceKey(String? key) => copy(serviceKey: key);

  /// This record with [githubAuth] and [githubTokenExpires] replaced.
  TomSecretsDeviceRecord withGitHub(
    TomSecretsGitHubAuth? auth,
    DateTime? expires,
  ) => copy(githubAuth: auth, githubTokenExpires: expires);

  /// Whether it was revoked.
  bool get isRevoked => revoked != null;

  /// The record as the wire carries it (`pair.list`).
  Map<String, Object?> toJson() => {
    'device': device,
    'platform': ?platform,
    'paired': paired.toUtc().toIso8601String(),
    'pairedBy': ?pairedBy,
    'keyIds': keyIds,
    'approverKeyId': ?approverKeyId,
    'serviceKey': ?serviceKey,
    if (approverKeySince != null)
      'approverKeySince': approverKeySince!.toUtc().toIso8601String(),
    if (linkKeySince != null)
      'linkKeySince': linkKeySince!.toUtc().toIso8601String(),
    if (revoked != null) 'revoked': revoked!.toUtc().toIso8601String(),
    'githubAuth': ?githubAuth?.name,
    if (githubTokenExpires != null)
      'githubTokenExpires': githubTokenExpires!.toUtc().toIso8601String(),
    'outerKey': ?outerKey,
    'approverKey': ?approverKey,
    'revocation': ?revocation,
    if (addresses.isNotEmpty) 'addresses': addresses,
    if (addressesSeen != null)
      'addressesSeen': addressesSeen!.toUtc().toIso8601String(),
    if (labels.isNotEmpty) 'labels': labels,
    if (serverMode) 'serverMode': true,
    if (heldPrimary != null)
      'heldPrimary': heldPrimary!.toUtc().toIso8601String(),
    if (compromised != null)
      'compromised': compromised!.toUtc().toIso8601String(),
    if (servedVaults.isNotEmpty) 'servedVaults': servedVaults,
    'securityProfile': ?securityProfile,
    'control': ?control,
    'layout': ?layout?.wireName,
    'controlMovedFrom': ?controlMovedFrom,
    'group': ?group,
    'viaServer': ?viaServer,
    'linkAddress': ?linkAddress,
    if (linkAddressSeen != null)
      'linkAddressSeen': linkAddressSeen!.toUtc().toIso8601String(),
    'adminRisk': ?adminRisk,
    'identityProtection': ?identityProtection,
  };

  /// **[C]** The record of [json] as [toJson] writes it.
  static TomSecretsDeviceRecord fromJson(Map<String, Object?> json) {
    DateTime? time(String key) => json[key] is String
        ? DateTime.tryParse(json[key]! as String)?.toUtc()
        : null;
    Map<String, Object?>? map(String key) =>
        (json[key] as Map?)?.cast<String, Object?>();
    return TomSecretsDeviceRecord(
      device: json['device']! as String,
      platform: json['platform'] as String?,
      paired: time('paired') ?? DateTime.utc(1970),
      pairedBy: json['pairedBy'] as String?,
      keyIds: [for (final k in (json['keyIds'] as List? ?? const [])) '$k'],
      approverKeyId: json['approverKeyId'] as String?,
      approverKeySince: time('approverKeySince'),
      linkKeySince: time('linkKeySince'),
      revoked: time('revoked'),
      githubAuth: TomSecretsGitHubAuth.of(json['githubAuth'] as String?),
      githubTokenExpires: time('githubTokenExpires'),
      serviceKey: json['serviceKey'] as String?,
      outerKey: json['outerKey'] as String?,
      approverKey: map('approverKey'),
      revocation: map('revocation'),
      addresses: [
        for (final a in (json['addresses'] as List? ?? const [])) '$a',
      ],
      addressesSeen: time('addressesSeen'),
      labels: [for (final l in (json['labels'] as List? ?? const [])) '$l'],
      serverMode: json['serverMode'] == true,
      heldPrimary: time('heldPrimary'),
      compromised: time('compromised'),
      servedVaults: [
        for (final v in (json['servedVaults'] as List? ?? const [])) '$v',
      ],
      securityProfile: map('securityProfile'),
      control: json['control'] as String?,
      layout: TomSecretsServerLayout.of(json['layout'] as String?),
      controlMovedFrom: json['controlMovedFrom'] as String?,
      group: json['group'] as String?,
      viaServer: switch (json['viaServer']) {
        final List l => [for (final r in l) '$r'],
        _ => null,
      },
      linkAddress: json['linkAddress'] as String?,
      linkAddressSeen: time('linkAddressSeen'),
      adminRisk: map('adminRisk'),
      identityProtection: json['identityProtection'] as String?,
    );
  }
}

/// The device records of the primary vault [file].
final class TomSecretsDeviceRecords {
  /// The records of [file].
  TomSecretsDeviceRecords(this.file);

  /// The primary vault.
  final KdbxFile file;

  KdbxGroup? _group({bool create = false}) {
    final root = file.body.rootGroup;
    var product = root.groups
        .where((g) => g.name.get() == tomSecretsProductGroup)
        .firstOrNull;
    if (product == null) {
      if (!create) return null;
      product = file.createGroup(parent: root, name: tomSecretsProductGroup);
    }
    final devices = product.groups
        .where((g) => g.name.get() == tomSecretsDevicesGroup)
        .firstOrNull;
    if (devices != null || !create) return devices;
    return file.createGroup(parent: product, name: tomSecretsDevicesGroup);
  }

  /// Every record, in file order, one per device. Two devices may each
  /// write a record of the same device before their copies of the primary
  /// meet (the giving machine at the pairing, the new machine's service at
  /// its first unlock), and the merge keeps both entries: they are read as
  /// one, the entry changed last deciding each field it holds, the key ids
  /// joined, the earliest pairing kept. The next [put] leaves one entry.
  List<TomSecretsDeviceRecord> list() {
    final entries = [..._group()?.entries ?? const <KdbxEntry>[]];
    final byDevice = <String, List<KdbxEntry>>{};
    for (final e in entries) {
      final device = e.label;
      if (device != null) byDevice.putIfAbsent(device, () => []).add(e);
    }
    return [for (final same in byDevice.values) ?_joined(same)];
  }

  static DateTime _changed(KdbxEntry e) =>
      e.times.lastModificationTime.get() ??
      DateTime.fromMillisecondsSinceEpoch(0, isUtc: true);

  static TomSecretsDeviceRecord? _joined(List<KdbxEntry> same) {
    final records = [
      for (final e in [
        ...same,
      ]..sort((a, b) => _changed(a).compareTo(_changed(b))))
        ?_read(e),
    ];
    if (records.length < 2) return records.firstOrNull;
    var joined = records.first;
    for (final r in records.skip(1)) {
      joined = TomSecretsDeviceRecord(
        device: joined.device,
        platform: r.platform ?? joined.platform,
        paired: r.paired.isBefore(joined.paired) ? r.paired : joined.paired,
        pairedBy: r.pairedBy ?? joined.pairedBy,
        keyIds: {...joined.keyIds, ...r.keyIds}.toList(),
        approverKeyId: r.approverKeyId ?? joined.approverKeyId,
        approverKeySince: r.approverKeySince ?? joined.approverKeySince,
        linkKeySince: r.linkKeySince ?? joined.linkKeySince,
        revoked: r.revoked ?? joined.revoked,
        githubAuth: r.githubAuth ?? joined.githubAuth,
        githubTokenExpires: r.githubTokenExpires ?? joined.githubTokenExpires,
        serviceKey: r.serviceKey ?? joined.serviceKey,
        outerKey: r.outerKey ?? joined.outerKey,
        approverKey: r.approverKey ?? joined.approverKey,
        revocation: r.revocation ?? joined.revocation,
        // The later entry's: each device writes its own addresses, the
        // user the labels.
        addresses: r.addressesSeen != null ? r.addresses : joined.addresses,
        addressesSeen: r.addressesSeen ?? joined.addressesSeen,
        labels: r.labels.isNotEmpty ? r.labels : joined.labels,
        serverMode: r.serverMode || joined.serverMode,
        heldPrimary: r.heldPrimary ?? joined.heldPrimary,
        compromised: r.compromised ?? joined.compromised,
        servedVaults: r.servedVaults.isNotEmpty
            ? r.servedVaults
            : joined.servedVaults,
        securityProfile: r.securityProfile ?? joined.securityProfile,
        // The later entry's: an approver moves the control files as one
        // change (location, layout and the old place together).
        control: r.control ?? joined.control,
        layout: r.layout ?? joined.layout,
        controlMovedFrom: r.control != null
            ? r.controlMovedFrom
            : joined.controlMovedFrom,
        group: r.group ?? joined.group,
        // The later entry's: each device writes its own.
        viaServer: r.viaServer ?? joined.viaServer,
        // The later entry's: the device writes its own link address.
        linkAddress: r.linkAddressSeen != null
            ? r.linkAddress
            : joined.linkAddress,
        linkAddressSeen: r.linkAddressSeen ?? joined.linkAddressSeen,
        adminRisk: r.adminRisk ?? joined.adminRisk,
        identityProtection: r.identityProtection ?? joined.identityProtection,
      );
    }
    return joined;
  }

  /// The record of [device], or null.
  TomSecretsDeviceRecord? byDevice(String device) =>
      list().where((r) => r.device == device).firstOrNull;

  /// Writes [record], replacing the record of the same device (a device
  /// paired again is updated, never duplicated). The entry keeps no history:
  /// a record is the device's state, and an older one's keys (slot,
  /// approver, link) must not stay in the primary (a device paired again
  /// replaces its old record whole).
  void put(TomSecretsDeviceRecord record) {
    final group = _group(create: true)!;
    final same = [
      for (final e in group.entries)
        if (e.label == record.device) e,
    ];
    // Entries two devices each made for it: one stays.
    for (final extra in same.skip(1)) {
      file.deletePermanently(extra);
    }
    var entry = same.firstOrNull;
    if (entry == null) {
      entry = KdbxEntry.create(file, group);
      group.addEntry(entry);
      entry.label = record.device;
    }
    final target = entry;
    void set(KdbxKey key, String? value) =>
        target.setString(key, value == null ? null : PlainValue(value));
    String? time(DateTime? at) => at?.toUtc().toIso8601String();
    target.modify(() {
      set(_platform, record.platform);
      set(_paired, time(record.paired));
      set(_pairedBy, record.pairedBy);
      set(_keyIds, jsonEncode(record.keyIds));
      set(_approverKeyId, record.approverKeyId);
      set(_approverKeySince, time(record.approverKeySince));
      set(_linkKeySince, time(record.linkKeySince));
      set(_revoked, time(record.revoked));
      set(_githubAuth, record.githubAuth?.name);
      set(_serviceKey, record.serviceKey);
      set(_githubTokenExpires, time(record.githubTokenExpires));
      set(_outerKey, record.outerKey);
      set(
        _approverKey,
        record.approverKey == null ? null : jsonEncode(record.approverKey),
      );
      set(
        _revocation,
        record.revocation == null ? null : jsonEncode(record.revocation),
      );
      set(
        _addresses,
        record.addresses.isEmpty ? null : jsonEncode(record.addresses),
      );
      set(_addressesSeen, time(record.addressesSeen));
      set(_labels, record.labels.isEmpty ? null : jsonEncode(record.labels));
      set(_serverMode, record.serverMode ? 'true' : null);
      set(_heldPrimary, time(record.heldPrimary));
      set(_compromised, time(record.compromised));
      set(
        _servedVaults,
        record.servedVaults.isEmpty ? null : jsonEncode(record.servedVaults),
      );
      set(
        _securityProfile,
        record.securityProfile == null
            ? null
            : jsonEncode(record.securityProfile),
      );
      set(_control, record.control);
      set(_layout, record.layout?.wireName);
      set(_controlMovedFrom, record.controlMovedFrom);
      set(_serverGroup, record.group);
      set(
        _viaServer,
        record.viaServer == null ? null : jsonEncode(record.viaServer),
      );
      set(_linkAddress, record.linkAddress);
      set(_linkAddressSeen, time(record.linkAddressSeen));
      set(
        _adminRisk,
        record.adminRisk == null ? null : jsonEncode(record.adminRisk),
      );
      set(_identityProtection, record.identityProtection);
    });
    target.history.clear();
  }

  /// **[D]** Leaves one entry per device and no history (the cleanup of a
  /// primary written before [put] did so): the entries two devices made for
  /// one device are read as one ([list]) and written back as one, and the
  /// older states kept in an entry's history (a device's earlier pairings
  /// with their keys) are dropped. Whether anything changed.
  bool compact() {
    final group = _group();
    if (group == null) return false;
    final counts = <String, int>{};
    var history = false;
    for (final e in group.entries) {
      final device = e.label;
      if (device == null) continue;
      counts[device] = (counts[device] ?? 0) + 1;
      if (e.history.isNotEmpty) history = true;
    }
    if (!history && counts.values.every((n) => n < 2)) return false;
    for (final record in list()) {
      final same = [
        for (final e in group.entries)
          if (e.label == record.device) e,
      ];
      if (same.length < 2 && same.every((e) => e.history.isEmpty)) continue;
      put(record);
    }
    return true;
  }

  /// The primary was re-keyed at [now]: every device moved into server
  /// mode before that ([TomSecretsDeviceRecord.heldPrimary]) holds none of
  /// its keys any more, so the mark is cleared. Whether a record changed.
  bool primaryRekeyed(DateTime now) {
    var changed = false;
    for (final r in list()) {
      final held = r.heldPrimary;
      if (held == null || held.isAfter(now)) continue;
      put(r.copy(heldPrimary: null));
      changed = true;
    }
    return changed;
  }

  /// Records [device]'s own network [addresses] (sorted, without
  /// duplicates) when they changed, seen at [now]; a device without a
  /// record yet (the first one, never paired) gets one, paired at [now].
  /// Whether the record changed.
  bool setAddresses(
    String device,
    Iterable<String> addresses, {
    required DateTime now,
  }) {
    final sorted = ({...addresses}.toList()..sort());
    final record = byDevice(device);
    if (record != null && _sameList(record.addresses, sorted)) return false;
    put(
      (record ?? TomSecretsDeviceRecord(device: device, paired: now)).copy(
        addresses: sorted,
        addressesSeen: now,
      ),
    );
    return true;
  }

  /// **[D]** Records the adopted [repositories] [device] reaches through
  /// their tsm server (sorted, without duplicates) when they changed; a
  /// device without a record yet gets one, paired at [now]. Whether the
  /// record changed.
  bool setViaServer(
    String device,
    Iterable<String> repositories, {
    required DateTime now,
  }) {
    final sorted = ({...repositories}.toList()..sort());
    final record = byDevice(device);
    final held = record?.viaServer;
    if (held != null && _sameList(held, sorted)) return false;
    put(
      (record ?? TomSecretsDeviceRecord(device: device, paired: now)).copy(
        viaServer: sorted,
      ),
    );
    return true;
  }

  /// **[D]** Records [acknowledgement] of the admin-breach warning
  /// ([TomSecretsDeviceRecord.adminRisk]) for the server [device], when it
  /// differs from the one held; a device without a record yet gets one,
  /// paired at [now]. Whether the record changed.
  bool setAdminRisk(
    String device,
    Map<String, Object?> acknowledgement, {
    required DateTime now,
  }) {
    final record = byDevice(device);
    if (record != null &&
        jsonEncode(record.adminRisk) == jsonEncode(acknowledgement)) {
      return false;
    }
    put(
      (record ?? TomSecretsDeviceRecord(device: device, paired: now)).copy(
        adminRisk: acknowledgement,
      ),
    );
    return true;
  }

  /// **[D]** Records how [device]'s service protects its identity key
  /// ([TomSecretsDeviceRecord.identityProtection]) when it changed; a
  /// device without a record yet gets one, paired at [now]. Whether the
  /// record changed.
  bool setIdentityProtection(
    String device,
    String protection, {
    required DateTime now,
  }) {
    final record = byDevice(device);
    if (record != null && record.identityProtection == protection) {
      return false;
    }
    put(
      (record ?? TomSecretsDeviceRecord(device: device, paired: now)).copy(
        identityProtection: protection,
      ),
    );
    return true;
  }

  /// **[D]** Records where [device]'s own approval link listens
  /// ([address]; null: its link is off) when it changed or was never said,
  /// seen at [now]; a device without a record yet gets one. Whether the
  /// record changed.
  bool setLinkAddress(String device, String? address, {required DateTime now}) {
    final record = byDevice(device);
    if (record != null &&
        record.linkAddressSeen != null &&
        record.linkAddress == address) {
      return false;
    }
    put(
      (record ?? TomSecretsDeviceRecord(device: device, paired: now)).copy(
        linkAddress: address,
        linkAddressSeen: now,
      ),
    );
    return true;
  }

  /// Gives [device] the [labels] (trimmed, sorted, without empty ones or
  /// duplicates); whether it has a record.
  bool setLabels(String device, Iterable<String> labels) {
    final record = byDevice(device);
    if (record == null) return false;
    put(
      record.copy(
        labels: ({
          for (final l in labels)
            if (l.trim().isNotEmpty) l.trim(),
        }.toList()..sort()),
      ),
    );
    return true;
  }

  static bool _sameList(List<String> a, List<String> b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }

  /// Records how [device] reaches GitHub ([auth], [expires]); whether it
  /// had a record (a device never paired, the first one, has none) and it
  /// changed.
  bool setGitHub(String device, TomSecretsGitHubAuth? auth, DateTime? expires) {
    final record = byDevice(device);
    if (record == null) return false;
    if (record.githubAuth == auth &&
        record.githubTokenExpires?.toUtc() == expires?.toUtc()) {
      return false;
    }
    put(record.withGitHub(auth, expires));
    return true;
  }

  /// **[C]** Records that [device] holds the keys [ids] (a guided rotation's
  /// next keys it took, part-key-rotation): added to its record's key ids;
  /// a device without a record yet (the first one, never paired) gets one,
  /// paired at [now]. Whether the record changed.
  bool takeKeyIds(
    String device,
    Iterable<String> ids, {
    required DateTime now,
  }) {
    final record = byDevice(device);
    final have = record?.keyIds ?? const <String>[];
    final add = [
      for (final id in ids)
        if (!have.contains(id)) id,
    ];
    if (add.isEmpty && record != null) return false;
    put(
      (record ?? TomSecretsDeviceRecord(device: device, paired: now)).copy(
        keyIds: [...have, ...add],
      ),
    );
    return true;
  }

  /// Records the public identity key [key] (base64) of [device]'s secrets
  /// service; a device without a record yet (the first one, never paired)
  /// gets one, paired at [now]. Whether the record changed.
  bool setServiceKey(String device, String key, {required DateTime now}) {
    final record = byDevice(device);
    if (record?.serviceKey == key) return false;
    put(
      (record ?? TomSecretsDeviceRecord(device: device, paired: now))
          .withServiceKey(key),
    );
    return true;
  }

  /// **[C]** The devices not revoked that do not hold the key [keyId]: those
  /// a guided rotation still waits for.
  List<TomSecretsDeviceRecord> missingKey(String keyId) => [
    for (final r in list())
      if (!r.isRevoked && !r.keyIds.contains(keyId)) r,
  ];

  /// Marks [device] revoked at [at], with the approved device change
  /// [approval] that revoked it (**[C]**), and when [compromised] declared
  /// compromised at that time; whether it had a record.
  bool revoke(
    String device,
    DateTime at, {
    Map<String, Object?>? approval,
    bool compromised = false,
  }) {
    final record = byDevice(device);
    if (record == null) return false;
    put(
      record.copy(
        revoked: at,
        revocation: approval,
        compromised: compromised ? at : record.compromised,
      ),
    );
    return true;
  }

  /// **[C]** Records [device]'s slot public key [outerKey] (base64) and its
  /// approver public key [approverKey]; a device without a record yet (the
  /// first one, never paired) gets one, paired at [now]. Whether the record
  /// changed.
  bool setDeviceKeys(
    String device, {
    String? outerKey,
    Map<String, Object?>? approverKey,
    required DateTime now,
  }) {
    final record = byDevice(device);
    final changed =
        record == null ||
        (outerKey != null && record.outerKey != outerKey) ||
        (approverKey != null &&
            jsonEncode(record.approverKey) != jsonEncode(approverKey));
    if (!changed) return false;
    put(
      (record ?? TomSecretsDeviceRecord(device: device, paired: now)).copy(
        outerKey: outerKey ?? record?.outerKey,
        approverKey: approverKey ?? record?.approverKey,
      ),
    );
    return true;
  }

  /// **[C]** Removes [device]'s record (a pairing forgotten); whether it
  /// had one.
  bool remove(String device) {
    final group = _group();
    if (group == null) return false;
    final same = [
      for (final e in group.entries)
        if (e.label == device) e,
    ];
    for (final e in same) {
      file.deletePermanently(e);
    }
    return same.isNotEmpty;
  }

  static TomSecretsDeviceRecord? _read(KdbxEntry e) {
    String? text(KdbxKey key) => e.getString(key)?.getText();
    DateTime? time(KdbxKey key) {
      final t = text(key);
      return t == null ? null : DateTime.tryParse(t)?.toUtc();
    }

    final device = e.label;
    final paired = time(_paired);
    if (device == null || device.isEmpty || paired == null) return null;
    List<String> ids;
    try {
      ids = [
        for (final id in (jsonDecode(text(_keyIds) ?? '[]') as List)) '$id',
      ];
    } on Object {
      ids = const [];
    }
    return TomSecretsDeviceRecord(
      device: device,
      platform: text(_platform),
      paired: paired,
      pairedBy: text(_pairedBy),
      keyIds: ids,
      approverKeyId: text(_approverKeyId),
      approverKeySince: time(_approverKeySince),
      linkKeySince: time(_linkKeySince),
      revoked: time(_revoked),
      githubAuth: TomSecretsGitHubAuth.of(text(_githubAuth)),
      githubTokenExpires: time(_githubTokenExpires),
      serviceKey: text(_serviceKey),
      outerKey: text(_outerKey),
      approverKey: _json(text(_approverKey)),
      revocation: _json(text(_revocation)),
      addresses: _strings(text(_addresses)),
      addressesSeen: time(_addressesSeen),
      labels: _strings(text(_labels)),
      serverMode: text(_serverMode) == 'true',
      heldPrimary: time(_heldPrimary),
      compromised: time(_compromised),
      servedVaults: _strings(text(_servedVaults)),
      securityProfile: _json(text(_securityProfile)),
      control: text(_control),
      layout: TomSecretsServerLayout.of(text(_layout)),
      controlMovedFrom: text(_controlMovedFrom),
      group: text(_serverGroup),
      viaServer: switch (text(_viaServer)) {
        null || '' => null,
        final t => _strings(t),
      },
      linkAddress: text(_linkAddress),
      linkAddressSeen: time(_linkAddressSeen),
      adminRisk: _json(text(_adminRisk)),
      identityProtection: text(_identityProtection),
    );
  }

  static List<String> _strings(String? text) {
    if (text == null || text.isEmpty) return const [];
    try {
      return [for (final s in jsonDecode(text) as List) '$s'];
    } on Object {
      return const [];
    }
  }

  static Map<String, Object?>? _json(String? text) {
    if (text == null || text.isEmpty) return null;
    try {
      return (jsonDecode(text) as Map).cast<String, Object?>();
    } on Object {
      return null;
    }
  }
}
