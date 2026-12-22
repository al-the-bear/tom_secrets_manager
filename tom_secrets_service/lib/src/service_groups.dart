// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

part of 'service.dart';

/// **[D]** An enrollment request waiting for an approver's answer
/// (protocol.md 6.27): how it came (`mailbox`, `file`) and when.
final class _PendingEnrollment {
  _PendingEnrollment(this.request, {required this.via, required this.at});

  final TomSecretsEnrollRequest request;
  final String via;
  final DateTime at;
}

/// **[D]** Server groups and enrollment (protocol.md 6.27, 6.28), the
/// approver's side: the groups kept in the primary, their key files
/// written as a server's are (the same vault sync, grants and server
/// section), enrollment tokens, the requests found in the mailboxes and
/// their answers; and the member's side: the group key file read in server
/// mode, and an enrollment request sent again until the member is added.
extension TomSecretsServiceGroups on TomSecretsService {
  /// The group whose key file holds the server [host]'s: [host] itself when
  /// it is a group's grant host (`group:<g>`), a member's device record's
  /// group, else null.
  String? _groupOfServer(String host) {
    final named = tomSecretsGroupOfHost(host);
    if (named != null) return named;
    final primary = _vaults.primary;
    if (primary == null) return null;
    return TomSecretsDeviceRecords(primary.file).byDevice(host)?.group;
  }

  /// The groups of the primary.
  TomSecretsServerGroups _groups() {
    final primary = _vaults.primary;
    if (primary == null) {
      throw TomSecretsSaveException('locked', 'unlock the service first');
    }
    return TomSecretsServerGroups(primary.file);
  }

  /// The group [group] as the primary keeps it. Throws
  /// [TomSecretsSaveException] `not_found` (reason `group`).
  TomSecretsServerGroup _groupRecord(String group) =>
      _groups().of(group) ??
      (throw TomSecretsSaveException(
        'not_found',
        'the primary keeps no server group $group',
        reason: 'group',
      ));

  /// The approver keys a key file may be signed by: this device's, and the
  /// user's other devices recorded in the primary, never a server's (a
  /// server or a group member approves nothing, protocol.md 6.28).
  Future<List<TomSecretsApproverPublicKey>> _keyFileSigners() async {
    final primary = _vaults.primary!;
    final trusted = <TomSecretsApproverPublicKey>[
      (await trust.approverKey()).publicKey,
    ];
    for (final r in TomSecretsDeviceRecords(primary.file).list()) {
      final key = r.approverKey;
      if (r.isRevoked || key == null || r.serverMode || r.group != null) {
        continue;
      }
      try {
        trusted.add(TomSecretsApproverPublicKey.fromJson(key));
      } on Object {
        // A record whose key does not read vouches for nothing.
      }
    }
    return trusted;
  }

  /// The locator root of [group]'s control location, or null beside the
  /// primary.
  String? _groupControlRoot(String group) {
    final control = _groupRecord(group).control;
    return control == null
        ? null
        : tomSecretsServerRootLocator(
            tomSecretsControlKeyFileLocator(
              control,
              tomSecretsGroupHost(group),
            ),
          );
  }

  /// The locator of [group]'s key file.
  String _groupKeyFileLocator(String group) {
    final control = _groupRecord(group).control;
    return control == null
        ? _besidePrimaryLocator(tomSecretsGroupKeysPath(group))
        : tomSecretsControlKeyFileLocator(control, tomSecretsGroupHost(group));
  }

  /// [group]'s key file as this approver opens it, with its revision, or
  /// null when there is none yet. Throws [TomSecretsHostKeysException] for
  /// one it refuses.
  Future<({TomSecretsHostKeys keys, String revision})?> _readGroupKeysOf(
    String group,
  ) async {
    final root = _groupControlRoot(group);
    final read = await _vaults.readBesidePrimary(
      tomSecretsGroupKeysPath(group),
      root: root,
    );
    if (read == null) return null;
    final slot = await trust.slotKey();
    try {
      final keys = await tomSecretsOpenGroupKeys(
        read.bytes,
        group: group,
        secret: slot,
        trusted: await _keyFileSigners(),
        versionSeen:
            _device?.knownVersions.of(
              TomSecretsService._hostKeysSeen(tomSecretsGroupHost(group)),
            ) ??
            0,
      );
      await _device?.seeVersions({
        TomSecretsService._hostKeysSeen(tomSecretsGroupHost(group)):
            keys.version,
      });
      _noteMailRelays(tomSecretsGroupHost(group), keys);
      return (keys: keys, revision: read.revision);
    } finally {
      slot.dispose();
    }
  }

  /// Changes [group]'s key file as one of its approvers (protocol.md 6.28):
  /// [change] runs on the file as it is (a new one from the group's record
  /// when there is none yet), the result is sealed to every active member
  /// and every approver, signed by this device and written over the
  /// revision read; another writer's file is read again and [change] runs
  /// again. The members' device records follow (the vaults they hold, their
  /// slots in the per-device vaults).
  Future<TomSecretsHostKeys> updateGroupKeys(
    String group,
    Future<TomSecretsHostKeys> Function(TomSecretsHostKeys keys) change, {
    bool create = true,
  }) async {
    final record = _groupRecord(group);
    for (var attempt = 0; ; attempt++) {
      final held = await _readGroupKeysOf(group);
      if (held == null && !create) return TomSecretsHostKeys.group(group);
      final base =
          held?.keys ??
          TomSecretsHostKeys.group(group).withServer(
            TomSecretsHostKeysServer(
              control: record.control,
              layout: record.layout,
              readOnly: record.readOnly,
            ),
          );
      final changed = await change(base);
      if (held != null && identical(changed, base)) return base;
      final next = changed.withApprovers(
        await _withSelfApprover(changed.approvers),
      );
      final sealed = await tomSecretsSealGroupKeys(
        next,
        writer: trust.device,
        signer: await trust.approverKey(),
        written: now,
      );
      try {
        await _serial(
          () => _vaults.writeBesidePrimaryOver(
            tomSecretsGroupKeysPath(group),
            sealed.file,
            baseRevision: held?.revision,
            root: _groupControlRoot(group),
          ),
        );
      } on TomSecretsSaveException catch (e) {
        if (e.reason != 'stale_base' || attempt >= 3) rethrow;
        continue;
      }
      await _device?.seeVersions({
        TomSecretsService._hostKeysSeen(tomSecretsGroupHost(group)):
            sealed.keys.version,
      });
      _noteMailRelays(tomSecretsGroupHost(group), sealed.keys);
      await _recordGroupKeys(group, sealed.keys);
      log.info('group_keys_written', {
        'group': group,
        'version': sealed.keys.version,
        'members': sealed.keys.activeMembers.length,
      });
      return sealed.keys;
    }
  }

  /// The members' device records after [written]: each active member holds
  /// the group's vaults (their slots in the per-device vaults follow).
  Future<void> _recordGroupKeys(
    String group,
    TomSecretsHostKeys written,
  ) async {
    final primary = _vaults.primary;
    if (primary == null) return;
    final records = TomSecretsDeviceRecords(primary.file);
    final served = <String>{
      for (final k in written.served)
        TomSecretsVaultLocator.parse(k.locator).vaultIdentity,
    }.toList()..sort();
    var changed = false;
    for (final m in written.activeMembers) {
      changed |= tomSecretsTakeServerKeys(
        primary.file,
        server: m.device,
        served: written.served,
        now: now,
      );
      final record = records.byDevice(m.device);
      if (record != null &&
          !record.isRevoked &&
          (record.servedVaults.length != served.length ||
              !record.servedVaults.every(served.contains))) {
        records.put(record.copy(servedVaults: served));
        changed = true;
      }
    }
    if (changed) await savePrimary();
    await _fitServerSlots();
  }

  // ── The admin requests ──────────────────────────────────────────────────

  /// `groups.list`: every group with its member count, control location,
  /// vaults and policy.
  Future<List<Map<String, Object?>>> groupsList() async {
    final out = <Map<String, Object?>>[];
    for (final g in _groups().list()) {
      TomSecretsHostKeys? keys;
      try {
        keys = (await _readGroupKeysOf(g.group))?.keys;
      } on Object catch (e) {
        log.info('group_keys_unreadable', {
          'group': g.group,
          'error': e.runtimeType.toString(),
        });
      }
      out.add({
        'group': g.group,
        'members': keys?.activeMembers.length ?? 0,
        'control': g.control ?? tomSecretsFolderOf(_primaryLocator),
        'vaults': [
          for (final v in keys?.served ?? const <TomSecretsVaultKeys>[]) v.name,
        ],
        'policy': ?keys?.policy?['id'],
      });
    }
    return out;
  }

  /// `group.create` (protocol.md 6.28): a group with its control location
  /// and [layout], its members read-only servers unless [readOnly] is
  /// false, serving [vaults] of the primary's list; [relays] the relay
  /// servers its members send through (with this device's instance token
  /// for each). Writes its record into the primary and its first key file
  /// (no member yet). Answers the key file's version.
  Future<int> createGroup(
    String group, {
    String? control,
    TomSecretsServerLayout? layout,
    List<String> vaults = const [],
    bool readOnly = true,
    List<String> relays = const [],
  }) async {
    if (!tomSecretsGroupIdPattern.hasMatch(group)) {
      throw TomSecretsSaveException(
        'malformed',
        '$group is no group id (3 to 32 of a-z 0-9 -)',
        reason: 'group',
      );
    }
    final groups = _groups();
    if (groups.of(group) != null) {
      throw TomSecretsSaveException(
        'exists',
        'the server group $group exists',
        reason: 'group',
      );
    }
    final primary = _vaults.primary!;
    final listed = {
      for (final k in TomSecretsPrimaryVaults(primary.file).list()) k.name: k,
    };
    for (final name in vaults) {
      if (!listed.containsKey(name)) {
        throw TomSecretsSaveException(
          'not_found',
          'the primary lists no vault $name',
          reason: 'vault',
        );
      }
    }
    final grants = await _relayGrants(relays);
    groups.put(
      TomSecretsServerGroup(
        group: group,
        control: control,
        layout: layout,
        readOnly: readOnly,
        created: now,
        createdBy: trust.device,
      ),
    );
    await savePrimary();
    final configYaml = TomSecretsMetadata.read(primary.file).configYaml;
    final written = await updateGroupKeys(group, (keys) async {
      var next = keys;
      for (final name in vaults) {
        next = next.withVault(
          TomSecretsService._servedFor(next, listed[name]!),
        );
      }
      if (grants.isNotEmpty) {
        next = next.withServer(
          (next.server ?? const TomSecretsHostKeysServer()).copyWith(
            relays: grants,
          ),
        );
      }
      return next.withConfig(configYaml);
    });
    log.info('group_created', {'group': group, 'vaults': vaults.length});
    return written.version;
  }

  /// The relays [relays] (`tsm:<url>`) with this device's instance token for
  /// each. Throws [TomSecretsSaveException].
  Future<List<TomSecretsServerRelayGrant>> _relayGrants(
    List<String> relays,
  ) async {
    final grants = <TomSecretsServerRelayGrant>[];
    for (final relay in relays) {
      if (!tomSecretsIsLinkRelay(relay) || !relay.startsWith('tsm:')) {
        throw TomSecretsSaveException(
          'malformed',
          '$relay is no relay server (tsm:<url>)',
          reason: 'relay',
        );
      }
      final token = await relayToken(relay);
      if (token == null) {
        throw TomSecretsSaveException(
          'not_found',
          'this device keeps no instance token for $relay',
          reason: 'relay_token',
        );
      }
      grants.add((relay: relay, token: token));
    }
    return grants;
  }

  /// `group.members`: the members of [group] with their state.
  Future<List<Map<String, Object?>>> groupMembers(String group) async {
    _groupRecord(group);
    final keys = (await _readGroupKeysOf(group))?.keys;
    return [
      for (final m in keys?.members ?? const <TomSecretsGroupMember>[])
        {
          'device': m.device,
          'identity': m.identity,
          'approverKeyId': m.approverKey.keyId,
          'slotKeyId': m.slotKey.keyIdHex,
          'added': m.added.toIso8601String(),
          'addedBy': m.addedBy,
          'state': m.state,
          'versions': m.versions,
        },
    ];
  }

  /// `group.token.create` (protocol.md 6.27): a token for [group] that
  /// expires after [ttl] (at most a day): its proof key kept in the
  /// primary, its id and expiry in the group key file. Answers the token
  /// (shown once) and its expiry.
  Future<({String token, DateTime expires})> createEnrollToken(
    String group, {
    Duration ttl = const Duration(minutes: 60),
  }) async {
    _groupRecord(group);
    if (ttl <= Duration.zero || ttl > tomSecretsEnrollTokenMaxTtl) {
      throw TomSecretsSaveException(
        'malformed',
        'a token lives 1 to 1,440 minutes',
        reason: 'ttl',
      );
    }
    final token = TomSecretsEnrollToken.generate(group);
    final expires = now.add(ttl);
    TomSecretsEnrollTokenKeys(_vaults.primary!.file)
      ..prune(now)
      ..put(
        token.id,
        group: group,
        proofKey: token.proofKey(),
        expires: expires,
      );
    await savePrimary();
    await updateGroupKeys(
      group,
      (keys) async => keys.withToken(
        TomSecretsEnrollTokenRecord(id: token.id, expires: expires),
      ),
    );
    log.info('enroll_token_created', {
      'group': group,
      'token': token.id,
      'expires': expires.toIso8601String(),
    });
    return (token: token.text, expires: expires);
  }

  /// `group.bundle`: what a machine needs to join [group] by E2 or E3
  /// (`TomSecretsEnrollmentBundle`): the group key file's locator, the
  /// approvers' public keys from the file (this device's at least), the
  /// group's relays with their tokens, and [readToken] when given.
  Future<TomSecretsEnrollmentBundle> groupBundle(
    String group, {
    String? readToken,
  }) async {
    _groupRecord(group);
    final keys = (await _readGroupKeysOf(group))?.keys;
    final approvers = await _withSelfApprover(
      keys?.approvers ?? const <TomSecretsHostApprover>[],
    );
    return TomSecretsEnrollmentBundle(
      group: group,
      keyFile: _groupKeyFileLocator(group),
      approvers: [
        for (final a in approvers)
          (device: a.device, approverKey: a.approverKey, slotKey: a.slotKey),
      ],
      relays: [
        for (final r in keys?.server?.relays ?? const [])
          (relay: r.relay, token: r.token),
      ],
      readToken: readToken,
    );
  }

  /// The enrollment requests waiting for an answer (of [group], or all),
  /// as `group.enrollments` lists them.
  List<Map<String, Object?>> pendingEnrollments([String? group]) => [
    for (final p in _enrollments.values)
      if (group == null || p.request.group == group)
        {
          'id': p.request.id,
          'group': p.request.group,
          'device': p.request.device,
          'proof': p.request.proofKind,
          'covered': false,
          'platform': p.request.platform,
          'created': p.request.created.toIso8601String(),
          'received': p.at.toIso8601String(),
          'via': p.via,
          'words': tomSecretsIdentityWords(p.request.identity),
          'versions': p.request.versions,
        },
  ];

  /// Takes the enrollment request [request] that came [via] a mailbox or a
  /// file: refused (`TomSecretsEnrollmentException`, and alerted) unless it
  /// carries its own key's signatures, names a group the primary keeps and,
  /// with a token proof, an open token of that group whose proof checks;
  /// else kept waiting for an approver (`enrollment_needed`).
  Future<TomSecretsEnrollRequest> noteEnrollment(
    TomSecretsEnrollRequest request, {
    required String via,
  }) async {
    try {
      if (!await request.selfSigned()) {
        throw const TomSecretsEnrollmentException(
          'signature',
          'the request does not carry its own key\'s signatures',
        );
      }
      if (_groups().of(request.group) == null) {
        throw TomSecretsEnrollmentException(
          'group',
          'the primary keeps no server group ${request.group}',
        );
      }
      if (request.proofKind == 'token') {
        await _checkTokenProof(request);
      } else if (request.proofKind != 'none') {
        throw TomSecretsEnrollmentException(
          'enroll_policy',
          'a proof of kind ${request.proofKind} needs the group\'s policy',
        );
      }
    } on TomSecretsEnrollmentException catch (e) {
      _refuseEnrollment(request, e, via: via);
      rethrow;
    }
    final known = _enrollments[request.id];
    _enrollments[request.id] = _PendingEnrollment(
      request,
      via: via,
      at: known?.at ?? now,
    );
    if (known == null) {
      _emit({
        'op': 'enrollment_needed',
        'group': request.group,
        'request': request.id,
        'device': request.device,
        'proof': request.proofKind,
        'covered': false,
      });
      log.info('enrollment_waiting', {
        'group': request.group,
        'device': request.device,
        'proof': request.proofKind,
        'via': via,
      });
    }
    return request;
  }

  /// The token proof of [request] checked: its token known (its proof key
  /// in the primary), of the same group, recorded open in the group key
  /// file, and the HMAC right. Throws [TomSecretsEnrollmentException]
  /// (`enroll_token`).
  Future<void> _checkTokenProof(TomSecretsEnrollRequest request) async {
    final id = request.tokenId;
    final key = id == null
        ? null
        : TomSecretsEnrollTokenKeys(_vaults.primary!.file).of(id);
    if (key == null || key.group != request.group) {
      throw const TomSecretsEnrollmentException(
        'enroll_token',
        'the request names no token of this group (unknown or used)',
      );
    }
    final record = (await _readGroupKeysOf(
      request.group,
    ))?.keys.tokens.where((t) => t.id == id).firstOrNull;
    if (record == null || record.used != null) {
      throw const TomSecretsEnrollmentException(
        'enroll_token',
        'the token was used',
      );
    }
    if (!record.openAt(now) || !now.isBefore(key.expires)) {
      throw const TomSecretsEnrollmentException(
        'enroll_token',
        'the token expired',
      );
    }
    if (!request.tokenMacValid(key.proofKey)) {
      throw const TomSecretsEnrollmentException(
        'enroll_token',
        'the token\'s proof is wrong',
      );
    }
  }

  /// A refused request: logged, audited and told (`enrollment_refused`),
  /// never kept.
  void _refuseEnrollment(
    TomSecretsEnrollRequest request,
    TomSecretsEnrollmentException e, {
    required String via,
  }) {
    _enrollments.remove(request.id);
    log.info('enrollment_refused', {
      'group': request.group,
      'device': request.device,
      'reason': e.reason,
      'via': via,
    });
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: {'kind': 'enrollment', 'exe': via},
        refs: ['enroll: ${request.group}/${request.device}'],
        outcome: 'enrollment_refused:${e.reason}',
      ),
    );
    _emit({
      'op': 'enrollment_refused',
      'group': request.group,
      'device': request.device,
      'reason': e.reason,
      'message': e.message,
    });
  }

  /// `group.enroll.answer` (protocol.md 6.27): [request] (a waiting
  /// request's id, or a request file's text: E2) approved or refused. An
  /// approved one is checked again (its token consumed), the machine added
  /// to the group key file as an active member with its slot and recorded
  /// as a device of the group; a refused one is dropped. Answers the group
  /// key file's version (0 when refused).
  Future<int> answerEnrollment(
    String group,
    String request, {
    required bool approve,
  }) async {
    _groupRecord(group);
    TomSecretsEnrollRequest r;
    final waiting = _enrollments[request];
    if (waiting != null) {
      r = waiting.request;
    } else {
      try {
        r = TomSecretsEnrollRequest.parse(request);
      } on TomSecretsEnrollmentException {
        throw TomSecretsSaveException(
          'not_found',
          'no waiting enrollment request $request',
          reason: 'request',
        );
      }
      try {
        r = await noteEnrollment(r, via: 'file');
      } on TomSecretsEnrollmentException catch (e) {
        throw TomSecretsSaveException(
          'denied',
          e.message,
          reason: e.reason == 'enroll_token' ? 'enroll_token' : 'enroll',
        );
      }
    }
    if (r.group != group) {
      throw TomSecretsSaveException(
        'denied',
        'the request asks to join ${r.group}, not $group',
        reason: 'group',
      );
    }
    if (!approve) {
      _enrollments.remove(r.id);
      log.info('enrollment_answered', {'group': group, 'refused': r.device});
      return 0;
    }
    final primary = _vaults.primary!;
    final records = TomSecretsDeviceRecords(primary.file);
    final existing = records.byDevice(r.device);
    if (existing != null &&
        !existing.isRevoked &&
        (existing.group != group ||
            existing.outerKey != r.slotKey.toBase64())) {
      throw TomSecretsSaveException(
        'exists',
        'a device named ${r.device} is recorded already',
        reason: 'device',
      );
    }
    try {
      if (r.proofKind == 'token') await _checkTokenProof(r);
    } on TomSecretsEnrollmentException catch (e) {
      _refuseEnrollment(r, e, via: 'answer');
      throw TomSecretsSaveException('denied', e.message, reason: e.reason);
    }
    final added = now;
    final written = await updateGroupKeys(group, (keys) async {
      final had = keys.member(r.device);
      if (had != null && !had.active) {
        throw TomSecretsSaveException(
          'denied',
          '${r.device} was ${had.state}: a new machine takes a new name',
          reason: 'device',
        );
      }
      var next = keys.withMember(
        TomSecretsGroupMember(
          device: r.device,
          identity: tomSecretsIdentityFingerprint(r.identity),
          approverKey: r.approverKey,
          slotKey: r.slotKey,
          added: added,
          addedBy: trust.device,
          versions: r.versions,
        ),
      );
      if (r.tokenId case final id?) {
        final record = next.tokens.where((t) => t.id == id).firstOrNull;
        if (record != null) {
          next = next.withToken(
            TomSecretsEnrollTokenRecord(
              id: id,
              expires: record.expires,
              used: r.device,
            ),
          );
        }
      }
      // A fresh member takes the versions this device has seen of the
      // group's vaults, never its first use (protocol.md 6.8, 6.28).
      return next.withVersionsSeen({
        for (final v in next.served)
          if ((_device?.knownVersions.of(v.locator) ?? 0) > 0)
            v.locator: _device!.knownVersions.of(v.locator),
      });
    });
    // The token is consumed: its proof key leaves the primary.
    if (r.tokenId case final id?) {
      TomSecretsEnrollTokenKeys(primary.file).remove(id);
    }
    final control = _groupRecord(group).control;
    records.put(
      (existing ?? TomSecretsDeviceRecord(device: r.device, paired: added))
          .copy(
            platform: r.platform,
            pairedBy: trust.device,
            serverMode: true,
            group: group,
            serviceKey: base64.encode(r.identity),
            outerKey: r.slotKey.toBase64(),
            approverKey: r.approverKey.toJson(),
            approverKeyId: r.approverKey.keyId,
            control: control,
          ),
    );
    await savePrimary();
    await _recordGroupKeys(group, written);
    _enrollments.remove(r.id);
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: const {'kind': 'enrollment'},
        refs: ['enroll: $group/${r.device}'],
        outcome: 'enrollment_approved',
      ),
    );
    log.info('enrollment_answered', {
      'group': group,
      'added': r.device,
      'version': written.version,
    });
    return written.version;
  }

  /// A mailbox item of kind `enroll`: its request taken waiting, or refused
  /// (alerted).
  Future<void> _takeEnrollMail(TomSecretsServerMail mail) async {
    final TomSecretsEnrollRequest request;
    try {
      request = TomSecretsEnrollRequest.fromJson(mail.request!);
    } on TomSecretsEnrollmentException catch (e) {
      log.info('mail_refused', {'reason': 'enroll_${e.reason}'});
      return;
    }
    if (request.device != mail.host) {
      log.info('mail_refused', {'reason': 'enroll_device'});
      return;
    }
    try {
      await noteEnrollment(request, via: 'mailbox');
    } on TomSecretsEnrollmentException {
      // Refused and alerted.
    }
  }

  /// The relays of every group's key file this device read: where enrollment
  /// requests and the members' mail arrive.
  Future<Set<String>> _groupMailRelays() async {
    final relays = <String>{};
    for (final g in _groups().list()) {
      final host = tomSecretsGroupHost(g.group);
      if (!_hostMailRelays.containsKey(host)) {
        try {
          await _readGroupKeysOf(g.group);
        } on Object catch (e) {
          _hostMailRelays[host] = const {};
          log.info('mailbox_relays_unknown', {
            'host': host,
            'error': e.runtimeType.toString(),
          });
        }
      }
      relays.addAll(_hostMailRelays[host] ?? const {});
    }
    return relays;
  }

  /// Writes every group's key file whose vaults' keys or configuration the
  /// primary changed (as [syncServerKeyFiles] does for each server).
  Future<bool> _syncGroupKeyFiles(
    Map<String, TomSecretsVaultKeys> byName,
    String? configYaml,
  ) async {
    var allWritten = true;
    for (final g in _groups().list()) {
      try {
        await updateGroupKeys(g.group, (keys) async {
          var next = keys;
          for (final v in keys.vaults) {
            if (v.removed) continue;
            final listedKeys = byName[v.name];
            if (listedKeys == null) {
              next = next.withoutVault(v.name);
              continue;
            }
            final want = TomSecretsService._servedFor(next, listedKeys);
            if (!TomSecretsService._sameServedKeys(v.keys!, want)) {
              next = next.withVault(want);
            }
          }
          if (next.configYaml != configYaml) next = next.withConfig(configYaml);
          return next;
        }, create: false);
      } on Object catch (e) {
        allWritten = false;
        log.error('group_keys_sync_failed', e);
      }
    }
    return allWritten;
  }

  /// `group.vaults.set`: [group]'s members serve [names] of the primary's
  /// list from now on.
  Future<int> setGroupVaults(String group, List<String> names) async {
    final primary = _vaults.primary!;
    final listed = {
      for (final k in TomSecretsPrimaryVaults(primary.file).list()) k.name: k,
    };
    for (final name in names) {
      final k = listed[name];
      if (k == null) {
        throw TomSecretsSaveException(
          'not_found',
          'the primary lists no vault $name a group may serve',
          reason: 'vault',
        );
      }
    }
    final written = await updateGroupKeys(group, (keys) async {
      var next = keys;
      for (final v in keys.vaults) {
        if (!v.removed && !names.contains(v.name)) {
          next = next.withoutVault(v.name);
        }
      }
      for (final name in names) {
        final want = TomSecretsService._servedFor(next, listed[name]!);
        final had = next.vault(name)?.keys;
        if (had == null || !TomSecretsService._sameServedKeys(had, want)) {
          next = next.withVault(want);
        }
      }
      return next;
    });
    return written.version;
  }

  /// The member [device]'s removal (or compromise) applied to its group's
  /// key file once the revocation was approved: written again without its
  /// slot, its own grants left out; the group's grants stay.
  Future<void> _removeGroupMember(
    String group,
    String device, {
    required bool compromised,
  }) async {
    await updateGroupKeys(group, (keys) async {
      final m = keys.member(device);
      if (m == null) return keys;
      return keys
          .withMemberState(device, compromised ? 'compromised' : 'removed')
          .withGrants([
            for (final g in keys.grants)
              if (g['host'] != device) g,
          ]);
    }, create: false);
    log.info('group_member_removed', {
      'group': group,
      'device': device,
      'compromised': compromised,
    });
  }

  // ── The member's side ───────────────────────────────────────────────────

  /// The enrollment this machine is waiting on (written by the enrollment
  /// mode): `<data directory>/enrollment.json`, its request and the
  /// public part of its bundle.
  File get _enrollmentFile => File(
    '${config.bootstrap.dataDirectory}${Platform.pathSeparator}'
    'enrollment.json',
  );

  /// This machine is a member now: the waiting enrollment is done.
  Future<void> _enrollmentDone() async {
    final file = _enrollmentFile;
    if (!file.existsSync()) return;
    try {
      await file.delete();
      log.info('enrollment_done', {'group': memberGroup});
    } on FileSystemException catch (e) {
      log.error('enrollment_file_delete_failed', e);
    }
  }

  /// A machine set up by enrollment that is no member yet (its key file has
  /// no slot for it): its request goes again into its approvers' mailboxes,
  /// at most once an hour, so an approver whose mailbox missed it sees it.
  Future<void> _resendEnrollment() async {
    final file = _enrollmentFile;
    if (!file.existsSync()) return;
    final at = _enrollmentResent;
    if (at != null && now.difference(at) < const Duration(hours: 1)) return;
    _enrollmentResent = now;
    try {
      final json = (jsonDecode(await file.readAsString()) as Map)
          .cast<String, Object?>();
      // E2: the request went as a file; nothing to send.
      if (json['request'] == null) return;
      final bundle = TomSecretsEnrollmentBundle.fromJson(
        (json['bundle']! as Map).cast<String, Object?>(),
      );
      final request = TomSecretsEnrollRequest.fromJson(
        (json['request']! as Map).cast<String, Object?>(),
      );
      final sent = await tomSecretsSendEnrollment(
        request,
        bundle,
        relayFor: (relay, token) => _mailRelay((relay: relay, token: token)),
        now: now,
      );
      log.info('enrollment_resent', {'group': bundle.group, 'sent': sent});
    } on Object catch (e) {
      log.error('enrollment_resend_failed', e);
    }
  }
}

/// **[D]** Puts the enrollment [request] into the mailbox of every approver
/// of [bundle] on every relay it names (protocol.md 6.27, a `serverMail` of
/// kind `enroll`); how many puts went through.
Future<int> tomSecretsSendEnrollment(
  TomSecretsEnrollRequest request,
  TomSecretsEnrollmentBundle bundle, {
  required TomSecretsRelay Function(String relay, String token) relayFor,
  required DateTime now,
}) async {
  final mail = TomSecretsServerMail.enroll(
    request.device,
    request.json,
    sent: now,
  );
  var sent = 0;
  for (final r in bundle.relays) {
    final relay = relayFor(r.relay, r.token);
    for (final a in bundle.approvers) {
      try {
        await relay.put(
          TomSecretsMailboxItem(
            recipient: tomSecretsSlotMailbox(a.slotKey),
            itemId: tomSecretsNewInboxName(now: now),
            bytes: await tomSecretsSealServerMail(mail, to: a.slotKey),
            expires: now.add(tomSecretsInboxExpiry),
          ),
        );
        sent++;
      } on Object {
        // Another relay or approver may take it.
      }
    }
  }
  return sent;
}

/// **[D]** The group requests of an admin session (protocol.md 6.27,
/// 6.28): `groups.list`, `group.create`, `group.vaults.set`,
/// `group.members`, `group.member.remove`, `group.token.create`,
/// `group.bundle`, `group.enrollments`, `group.enroll.answer`.
extension _AdminSessionGroups on _AdminSession {
  Future<void> _groupRequest(int id, String op, Map<String, Object?> m) async {
    final service = this.service;
    void malformed(String message, [String reason = 'group']) =>
        connection.sendError(id, 'malformed', message, {'reason': reason});
    if (service.isLocked) {
      connection.sendError(id, 'locked', 'unlock the service first');
      return;
    }
    if (service.serverMode) {
      connection.sendError(
        id,
        'denied',
        'a server approves nothing: its approvers keep the groups',
        {'reason': 'server_mode'},
      );
      return;
    }
    final group = m['group'];
    if (op != 'groups.list' && op != 'group.enrollments' && group is! String) {
      return malformed('$op names a group');
    }
    // Changes from tsm: the master password typed again (as `tsm server`);
    // an answer to a machine's request where command-line approvals are on.
    if (!isApp &&
        const {
          'group.create',
          'group.vaults.set',
          'group.token.create',
          'group.member.remove',
        }.contains(op) &&
        !await _passwordProven(id, op, m, typed: op == 'group.member.remove')) {
      return;
    }
    if (op == 'group.enroll.answer' && !isApp && !service.trust.cliApprovals) {
      connection.sendError(
        id,
        'denied',
        'command-line approvals are off on this device',
        {'reason': 'cli_approvals_off'},
      );
      return;
    }
    try {
      switch (op) {
        case 'groups.list':
          connection.send({
            'op': 'groups',
            'id': id,
            'groups': await service.groupsList(),
          });
        case 'group.create':
          final vaults = m['vaults'] ?? const <Object?>[];
          final relays = m['relays'] ?? const <Object?>[];
          final readOnly = m['readOnly'] ?? true;
          final control = m['control'];
          if (vaults is! List ||
              vaults.any((v) => v is! String) ||
              relays is! List ||
              relays.any((r) => r is! String) ||
              readOnly is! bool ||
              (control != null && control is! String)) {
            return malformed('group.create names vaults, relays, readOnly');
          }
          final String? checked;
          try {
            checked = control == null
                ? null
                : tomSecretsCheckControlLocation(control as String);
          } on TomSecretsLocatorException catch (e) {
            return malformed(e.message, 'control');
          }
          final version = await service.createGroup(
            group! as String,
            control: checked,
            layout: m['layout'] == null
                ? null
                : TomSecretsServerLayout.of('${m['layout']}'),
            vaults: [for (final v in vaults) '$v'],
            readOnly: readOnly,
            relays: [for (final r in relays) '$r'],
          );
          connection.send({'op': 'ok', 'id': id, 'version': version});
        case 'group.vaults.set':
          final vaults = m['vaults'];
          if (vaults is! List || vaults.any((v) => v is! String)) {
            return malformed('group.vaults.set names the vaults');
          }
          final version = await service.setGroupVaults(group! as String, [
            for (final v in vaults) '$v',
          ]);
          connection.send({'op': 'ok', 'id': id, 'version': version});
        case 'group.members':
          connection.send({
            'op': 'groupMembers',
            'id': id,
            'group': group,
            'members': await service.groupMembers(group! as String),
          });
        case 'group.member.remove':
          final device = m['device'];
          if (device is! String) {
            return malformed('group.member.remove names a device');
          }
          final members = await service.groupMembers(group! as String);
          if (!members.any((x) => x['device'] == device)) {
            connection.sendError(
              id,
              'not_found',
              '$device is no member of $group',
              {'reason': 'device'},
            );
            return;
          }
          try {
            // A revocation (protocol.md 6.13): approved by another trusted
            // device where one is recorded, else the password just proven.
            final started = await service.changeDevice(
              action: TomSecretsDeviceChangeAction.revoke,
              device: device,
              passwordProven: true,
            );
            connection.send({
              'op': 'deviceChange',
              'id': id,
              'changeId': started.changeId,
              'state': started.done ? 'done' : 'pending',
              'approvers': started.approvers,
            });
          } on ArgumentError catch (e) {
            malformed('${e.message}', 'device_change');
          }
        case 'group.token.create':
          final ttl = m['ttlMinutes'] ?? 60;
          if (ttl is! int || ttl < 1 || ttl > 1440) {
            return malformed('ttlMinutes is 1 to 1440', 'ttl');
          }
          final made = await service.createEnrollToken(
            group! as String,
            ttl: Duration(minutes: ttl),
          );
          connection.send({
            'op': 'enrollToken',
            'id': id,
            'token': made.token,
            'expires': made.expires.toIso8601String(),
          });
        case 'group.bundle':
          final readToken = m['readToken'];
          if (readToken != null && readToken is! String) {
            return malformed('readToken is a token');
          }
          final bundle = await service.groupBundle(
            group! as String,
            readToken: readToken as String?,
          );
          connection.send({
            'op': 'enrollBundle',
            'id': id,
            'bundle': bundle.toJson(),
          });
        case 'group.enrollments':
          // The mailboxes are read now (at most every 5 seconds).
          await service.readMailboxes(throttle: const Duration(seconds: 5));
          connection.send({
            'op': 'groupEnrollments',
            'id': id,
            'requests': service.pendingEnrollments(group as String?),
          });
        case 'group.enroll.answer':
          final request = m['request'];
          final decision = m['decision'];
          if (request is! String ||
              (decision != 'approve' && decision != 'refuse')) {
            return malformed(
              'group.enroll.answer names a request and a '
              'decision (approve, refuse)',
            );
          }
          final version = await service.answerEnrollment(
            group! as String,
            request,
            approve: decision == 'approve',
          );
          connection.send({'op': 'ok', 'id': id, 'version': version});
      }
    } on TomSecretsSaveException catch (e) {
      connection.sendError(id, e.kind, e.message, {'reason': ?e.reason});
    } on TomSecretsHostKeysException catch (e) {
      connection.sendError(id, 'denied', e.message, {
        'reason': 'host_keys',
        'hostKeys': e.reason,
      });
    } on TomSecretsDeviceChangeNeedsPassword {
      connection.sendError(
        id,
        'denied',
        'no other trusted device can approve it: the master password does',
        {'reason': 'password_needed'},
      );
    }
  }
}
