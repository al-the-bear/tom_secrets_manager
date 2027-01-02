// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

part of 'service.dart';

/// **[D]** Where an enrollment request is answered besides the group key
/// file (protocol.md 6.27): its id on the group's tsm server, or its file
/// in the group's control location.
typedef TomSecretsEnrollSource = ({
  String group,
  String? storeId,
  String? path,
});

/// **[D]** An enrollment request waiting for an approver's answer
/// (protocol.md 6.27): how it came (`mailbox`, `file`, `store`,
/// `control`), when, and where it is answered.
final class _PendingEnrollment {
  _PendingEnrollment(
    this.request, {
    required this.via,
    required this.at,
    this.source,
    this.admission,
    this.policy,
  });

  final TomSecretsEnrollRequest request;
  final String via;
  final DateTime at;
  final TomSecretsEnrollSource? source;

  /// **[D]** The platform proof verified and matched (E4), or null.
  final TomSecretsPlatformAdmission? admission;

  /// **[D]** The policy that covers it (E4, or a token under `tokens:
  /// auto`), or null.
  final TomSecretsEnrollPolicy? policy;

  /// Whether a policy covers it.
  bool get covered => policy != null;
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
        realm: realmUid,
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
  ///
  /// [seed] stands in for the file read (a move writes the file at its new
  /// place from the old one's content).
  Future<TomSecretsHostKeys> updateGroupKeys(
    String group,
    Future<TomSecretsHostKeys> Function(TomSecretsHostKeys keys) change, {
    bool create = true,
    TomSecretsHostKeys? seed,
  }) async {
    final record = _groupRecord(group);
    for (var attempt = 0; ; attempt++) {
      final held = await _readGroupKeysOf(group);
      if (held == null && !create) return TomSecretsHostKeys.group(group);
      final base =
          seed ??
          held?.keys ??
          TomSecretsHostKeys.group(group).withServer(
            TomSecretsHostKeysServer(
              control: record.control,
              layout: record.layout,
              readOnly: record.readOnly,
            ),
          );
      var changed = await change(base);
      if (seed == null && held != null && identical(changed, base)) {
        return base;
      }
      changed = _withGroupVaultTokens(changed);
      // [D] Every active member listed by its slot key in the tsm: vaults
      // the group serves, a removed one taken off; the members then hold
      // no realm key of them (protocol.md 6.11, 6.17, 6.28).
      final owned = {
        for (final m in [...?held?.keys.members, ...changed.members]) m.device,
      };
      changed = await _listServersBySlot(changed, {
        for (final m in changed.activeMembers) m.device: m.slotKey,
      }, owned);
      final next = changed.withApprovers(
        await _withSelfApprover(changed.approvers),
      );
      final sealed = await tomSecretsSealGroupKeys(
        next,
        writer: trust.device,
        signer: await trust.approverKey(),
        written: now,
        realm: realmUid,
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
      await _unlistLeftVaults(held?.keys, sealed.keys, owned);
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

  /// [keys] with each vault's GitHub token as the primary lists it, or
  /// without it once every active member reads with its own token
  /// (protocol.md 6.28): a member added without one brings them back.
  TomSecretsHostKeys _withGroupVaultTokens(TomSecretsHostKeys keys) {
    final primary = _vaults.primary;
    if (primary == null) return keys;
    final listed = {
      for (final k in TomSecretsPrimaryVaults(primary.file).list()) k.name: k,
    };
    var next = keys;
    for (final v in keys.vaults) {
      final had = v.keys;
      final entry = listed[v.name];
      if (v.removed || had == null || entry == null) continue;
      final want = TomSecretsService._servedFor(next, entry);
      if (had.githubToken != want.githubToken) next = next.withVault(want);
    }
    return next;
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
  /// vaults, policy and release keys.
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
        // The profile its members take (protocol.md 6.12, 6.28).
        'profile':
            (keys == null
                ? null
                : (await keys.hostSecurityProfile(realm: realmUid))
                      ?.profile
                      .id) ??
            TomSecretsSecurityProfile.production.id,
        // Its members may seal their state (protocol.md 6.31).
        if (keys?.policy?['sealedState'] == true) 'sealedState': true,
        // Its release keys (protocol.md 6.31): id, programs, expiry.
        if (keys != null && keys.releaseKeys.isNotEmpty)
          'releaseKeys': [
            for (final k in TomSecretsReleaseKey.listOf(keys.releaseKeys))
              {
                'keyId': k.keyId,
                'programs': k.programs,
                'expires': ?k.expires?.toIso8601String(),
                'addedBy': ?k.addedBy,
              },
          ],
        // Its grants' pins the approvers wrote (protocol.md 6.31).
        if (keys != null && tomSecretsGroupPinEntries(keys.pins).isNotEmpty)
          'pins': [
            for (final MapEntry(key: grant, value: e)
                in tomSecretsGroupPinEntries(keys.pins).entries)
              if (tomSecretsGroupPinState(e) case final state?)
                {
                  'grantId': grant,
                  'state': state,
                  'by': ?e['by'],
                  'at': ?e['at'],
                },
          ],
        'layout': ?g.layout?.wireName,
        'readOnly': g.readOnly,
        // The tsm server machines post their requests to (6.27).
        if (g.store case final store?)
          'store': {
            'server': '${store.server}',
            'client': store.client,
            'realm': store.realm,
          },
        // What a member's own token must reach (protocol.md 6.28).
        'tokenRepositories': TomSecretsService._serverTokenRepositories(
          keys ?? TomSecretsHostKeys.group(g.group),
          g.control,
        ),
        // A move of its key file in progress (protocol.md 6.28).
        if (g.movedFrom case final from?)
          'move': {'from': from, 'followed': g.followed},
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
    TomSecretsEnrollStore? store,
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
        store: store,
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
          // Its own token's reach, never the token (protocol.md 6.28).
          'token': ?m.token?.reach(),
          // The policy that admitted it (protocol.md 6.27), or none.
          if (m.byPolicy case final p?)
            'byPolicy': {
              'policy': p.policy,
              'proof': p.proof,
              'principal': p.principal,
            },
        },
    ];
  }

  /// `group.member.token.set` (protocol.md 6.28): checks the member
  /// [device]'s own fine-grained [token] (`tsm-<device>`) against the
  /// repositories of [group]'s vaults and control location, as
  /// `host.token.set` checks a server's, then writes it into the group key
  /// file sealed to that member's slot alone (`members[].token`); once every
  /// active member has one, the vault entries carry no token of the
  /// primary's list. A null [token] removes it. With [check] nothing is
  /// written. Answers `{version?, repositories, readOnly, expires?,
  /// beyond?}`. Throws as [TomSecretsService.setServerToken] does;
  /// `not_found` / `device` for no active member, `malformed` / `control`
  /// for a group whose key file is beside the primary.
  Future<Map<String, Object?>> setGroupMemberToken(
    String group,
    String device,
    String? token, {
    bool allowWrite = false,
    bool check = false,
  }) async {
    final record = _groupRecord(group);
    if (record.control == null) {
      throw TomSecretsSaveException(
        'malformed',
        'the group $group keeps its key file beside the primary vault: move '
            'it first, a member\'s own token never reaches the primary',
        reason: 'control',
      );
    }
    final held = await _readGroupKeysOf(group);
    final member = held?.keys.member(device);
    if (held == null || member == null || !member.active) {
      throw TomSecretsSaveException(
        'not_found',
        '$device is no active member of $group',
        reason: 'device',
      );
    }
    if (token == null) {
      final written = await updateGroupKeys(
        group,
        (k) async => k.member(device)?.token == null
            ? k
            : k.withMemberToken(device, null),
        create: false,
      );
      log.info('member_token_removed', {'group': group, 'device': device});
      return {'version': written.version};
    }
    final checked = await _checkOwnToken(
      token,
      expected: TomSecretsService._serverTokenRepositories(
        held.keys,
        record.control,
      ),
      readOnlyServer: record.readOnly,
      allowWrite: allowWrite,
    );
    if (check) return checked.answer;
    final sealed = await TomSecretsGroupMemberToken.seal(
      checked.token,
      slotKey: member.slotKey,
      set: now,
    );
    final written = await updateGroupKeys(group, (k) async {
      final m = k.member(device);
      if (m == null || !m.active) {
        throw TomSecretsSaveException(
          'not_found',
          '$device is no active member of $group',
          reason: 'device',
        );
      }
      return k.withMemberToken(device, sealed);
    }, create: false);
    log.info('member_token_set', {
      'group': group,
      'device': device,
      'repositories': checked.token.repositories.length,
      'readOnly': checked.token.readOnly,
    });
    return {'version': written.version, ...checked.answer};
  }

  /// `group.control.move` (protocol.md 6.28): [group]'s key file moves to
  /// [control] laid out as [layout], as a server's does
  /// ([TomSecretsService.moveControl]): the file is written at the new
  /// place first (one version above the pointer), the group's record names
  /// the new place and the old file (`movedFrom`), and the old file
  /// becomes the pointer `moved`, sealed to every active member, which
  /// each follows at its next fetch. The pointer is deleted once every
  /// active member reported the new place ([memberFollowedGroupControl]).
  /// Refused while a member's own token does not reach the new control
  /// repository (`token_missing_repository`, the members named). Answers
  /// the new file's version.
  Future<int> moveGroupControl(
    String group,
    String control,
    TomSecretsServerLayout layout,
  ) async {
    final record = _groupRecord(group);
    final String target;
    try {
      target = tomSecretsCheckControlLocation(control);
      tomSecretsControlKeyFileLocator(target, tomSecretsGroupHost(group));
    } on Object catch (e) {
      throw TomSecretsSaveException(
        'malformed',
        'no control location: $e',
        reason: 'control',
      );
    }
    if (layout == TomSecretsServerLayout.besidePrimary ||
        _inPrimaryRepository(target)) {
      throw TomSecretsSaveException(
        'malformed',
        'a control location is never in the primary vault\'s repository',
        reason: 'control',
      );
    }
    final held = await _readGroupKeysOf(group);
    if (record.control == target && record.layout == layout) {
      return held?.keys.version ?? 0;
    }
    TomSecretsHostKeys withSection(TomSecretsHostKeys k) => k.withServer(
      (k.server ??
              TomSecretsHostKeysServer(
                control: record.control,
                layout: record.layout,
                readOnly: record.readOnly,
              ))
          .copyWith(control: target, layout: layout),
    );
    final groups = _groups();
    if (held == null || record.control == target) {
      // No file yet, or the same place in another layout: the record and
      // the file's section only.
      groups.put(record.copyWith(control: target, layout: layout));
      await savePrimary();
      if (held == null) return 0;
      return (await updateGroupKeys(
        group,
        (k) async => withSection(k),
      )).version;
    }
    // Every member's own token reaches the new control repository.
    final repository = tomSecretsControlRepository(target);
    if (repository != null) {
      final short = [
        for (final m in held.keys.activeMembers)
          if (m.token case final t? when !t.repositories.contains(repository))
            m.device,
      ];
      if (short.isNotEmpty) {
        throw TomSecretsServerTokenException(
          'token_missing_repository',
          'the own tokens of ${short.join(', ')} do not reach $repository: '
              'set them again with that repository first',
          repositories: [repository],
          members: short,
        );
      }
    }
    final oldLocator = _groupKeyFileLocator(group);
    final oldRoot = _groupControlRoot(group);
    groups.put(
      record.copyWith(
        control: target,
        layout: layout,
        // A move begun before and not finished keeps its first old place.
        movedFrom: record.movedFrom ?? oldLocator,
        followed: const [],
      ),
    );
    await savePrimary();
    final newLocator = _groupKeyFileLocator(group);
    // 1. The file at the new place, one version above the pointer.
    final written = await updateGroupKeys(
      group,
      (k) async => withSection(k),
      seed: held.keys.withoutPointer().atVersion(held.keys.version + 1),
    );
    // 2. The pointer at the old place, sealed to the members.
    final pointer = await tomSecretsSealGroupKeys(
      held.keys
          .pointerTo(newLocator)
          .withApprovers(await _withSelfApprover(held.keys.approvers)),
      writer: trust.device,
      signer: await trust.approverKey(),
      written: now,
      realm: realmUid,
    );
    try {
      await _serial(
        () => _vaults.writeBesidePrimary(
          tomSecretsGroupKeysPath(group),
          pointer.file,
          root: oldRoot,
        ),
      );
    } on TomSecretsSaveException catch (e) {
      throw TomSecretsSaveException(
        'unavailable',
        'the key file is written at $newLocator, the pointer at the old '
            'place not: ${e.message}',
        reason: 'control',
      );
    }
    log.info('group_control_moved', {
      'group': group,
      'layout': layout.wireName,
      'version': written.version,
    });
    return written.version;
  }

  /// **[D]** A member of a group whose entry in the group key file names
  /// other versions than it runs (after an update): it records `versions`
  /// in its audit, which reaches its approvers by the link or the relay
  /// (protocol.md 6.32), once per start.
  void _reportVersions(TomSecretsHostKeys keys) {
    if (_versionsReported) return;
    final self = keys.member(config.host);
    if (self == null || !self.active) return;
    _versionsReported = true;
    final runs = versionsReport;
    if (tomSecretsSameVersions(self.versions, runs)) return;
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: {'kind': 'service', 'versions': runs},
        refs: const [],
        outcome: 'versions',
      ),
    );
    log.info('versions_reported', {
      'service': tomSecretsServiceVersion,
      'group': ?memberGroup,
    });
  }

  /// **[D]** The member [device] reported [versions] (its audit's
  /// `versions`, protocol.md 6.32): written into its entry of the group key
  /// file, so the writers write the formats every member reads
  /// (`members[].versions.state`, 6.31). A member whose protocol this
  /// service does not work beside (more than one version apart) is logged.
  Future<void> memberReportedVersions(
    String device,
    Map<String, Object?> versions,
  ) async {
    if (serverMode) return;
    final group = _groupOfServer(device);
    if (group == null) return;
    final protocol = versions['protocol'];
    if (protocol is int &&
        !tomSecretsProtocolCompatible(tomSecretsProtocolVersion, protocol)) {
      log.info('member_protocol_unsupported', {
        'group': group,
        'device': device,
        'protocol': protocol,
      });
    }
    final keys = (await _readGroupKeysOf(group))?.keys;
    final member = keys?.member(device);
    if (member == null || tomSecretsSameVersions(member.versions, versions)) {
      return;
    }
    await updateGroupKeys(
      group,
      (keys) async => switch (keys.member(device)) {
        final m? => keys.withMember(m.withVersions(versions)),
        null => keys,
      },
      create: false,
    );
    log.info('member_versions', {
      'group': group,
      'device': device,
      'service': '${versions['service'] ?? ''}',
    });
  }

  /// The active members of the groups this device approves for, each with
  /// the root of its group's control location, where it ships its audit
  /// batches (`hosts/<member>.audit/`, protocol.md 6.28, 7.7).
  Future<List<({String host, String root})>> _groupMemberAudits() async {
    final out = <({String host, String root})>[];
    for (final g in _groups().list()) {
      try {
        final keys = (await _readGroupKeysOf(g.group))?.keys;
        if (keys == null) continue;
        final root = tomSecretsServerRootLocator(_groupKeyFileLocator(g.group));
        for (final m in keys.activeMembers) {
          out.add((host: m.device, root: root));
        }
      } on Object catch (e) {
        log.info('group_audit_unread', {
          'group': g.group,
          'error': e.runtimeType.toString(),
        });
      }
    }
    return out;
  }

  /// The member [device] reported that it reads its group's key file at the
  /// control location [location] (its audit's `control_followed`, or
  /// `hostState.control` over the approval link; protocol.md 6.28). When
  /// that is where a move of its group went, the member is noted; once
  /// every active member has, the pointer at the old place is deleted and
  /// the move is finished.
  Future<void> memberFollowedGroupControl(
    String device,
    String location,
  ) async {
    final primary = _vaults.primary;
    if (primary == null || serverMode) return;
    final group = TomSecretsDeviceRecords(primary.file).byDevice(device)?.group;
    if (group == null) return;
    final record = _groups().of(group);
    final from = record?.movedFrom;
    if (record == null || from == null) return;
    if (tomSecretsControlOfKeyFile(_groupKeyFileLocator(group)) != location) {
      return;
    }
    final followed = {...record.followed, device}.toList()..sort();
    final keys = (await _readGroupKeysOf(group))?.keys;
    final waiting = [
      for (final m in keys?.activeMembers ?? const <TomSecretsGroupMember>[])
        if (!followed.contains(m.device)) m.device,
    ];
    if (waiting.isNotEmpty) {
      if (followed.length != record.followed.length) {
        _groups().put(record.copyWith(followed: followed));
        await savePrimary();
      }
      return;
    }
    try {
      await _serial(
        () => _vaults.writeBesidePrimary(
          tomSecretsGroupKeysPath(group),
          null,
          root: tomSecretsServerRootLocator(from),
        ),
      );
    } on TomSecretsSaveException catch (e) {
      log.info('control_old_place_unreachable', {
        'group': group,
        'kind': e.kind,
      });
      _groups().put(record.copyWith(followed: followed));
      await savePrimary();
      return;
    }
    _groups().put(record.copyWith(movedFrom: null, followed: const []));
    await savePrimary();
    log.info('group_control_move_finished', {'group': group});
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
    final record = _groupRecord(group);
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
      store: record.store,
      writable: !record.readOnly,
      // The realm whose approvers run the group (protocol.md 6.15).
      realmUid: realmUid,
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
          'covered': p.covered,
          'identity': ?p.admission?.shows,
          'policy': ?p.policy?.id,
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
    TomSecretsEnrollSource? source,
  }) async {
    final known = _enrollments[request.id];
    var admission = known?.admission;
    TomSecretsEnrollPolicy? policy;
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
      final keys = await _groupKeysForEnrollment(request.group);
      // A machine that is a member already (a request sent again before it
      // read its key file): nothing to do.
      if (keys?.member(request.device) case final m? when m.active) {
        return request;
      }
      final kind = request.proofKind;
      if (kind == 'token') {
        await _checkTokenProof(request);
        final p = await _groupPolicy(request.group, keys);
        if (p != null && p.tokens == 'auto' && !p.expiredAt(now)) policy = p;
      } else if (TomSecretsPlatformProofKind.platformOf(kind) != null) {
        // E4 (protocol.md 6.27): the group's signed policy decides. A
        // request sent again while it waits is not verified again (its
        // proof was spent).
        policy = known?.policy ?? await _groupPolicy(request.group, keys);
        if (policy == null) {
          throw TomSecretsEnrollmentException(
            'enroll_policy',
            'the group ${request.group} has no enrollment policy: a proof of '
                'kind $kind needs one',
          );
        }
        _checkRoom(keys, policy);
        admission ??= await _proofs.verify(request, policy);
        final principal = admission.identity.principal;
        if (kind == TomSecretsPlatformProofKind.awsIid &&
            (keys?.activeMembers.any(
                  (m) => m.byPolicy?.principal == principal,
                ) ??
                false)) {
          throw const TomSecretsEnrollmentException(
            'enroll_policy',
            'the instance is a member already',
          );
        }
      } else if (kind != 'none') {
        throw TomSecretsEnrollmentException(
          'enroll_policy',
          'no proof of kind $kind',
        );
      }
    } on TomSecretsEnrollmentException catch (e) {
      _refuseEnrollment(request, e, via: via);
      rethrow;
    }
    _enrollments[request.id] = _PendingEnrollment(
      request,
      via: via,
      at: known?.at ?? now,
      source: source ?? known?.source,
      admission: admission,
      policy: policy,
    );
    // An enrollment agent of the policy admits it without a person, unless
    // the policy asks for one (`confirm`).
    if (policy != null &&
        !policy.confirm &&
        via != 'file' &&
        await _isAgentOf(policy)) {
      try {
        await answerEnrollment(request.group, request.id, approve: true);
        return request;
      } on TomSecretsSaveException catch (e) {
        log.info('enrollment_policy_admit_failed', {
          'group': request.group,
          'device': request.device,
          'kind': e.kind,
          'reason': ?e.reason,
        });
      }
    }
    if (known == null) {
      _emit({
        'op': 'enrollment_needed',
        'group': request.group,
        'request': request.id,
        'device': request.device,
        'proof': request.proofKind,
        'covered': policy != null,
        'identity': ?admission?.shows,
      });
      log.info('enrollment_waiting', {
        'group': request.group,
        'device': request.device,
        'proof': request.proofKind,
        'via': via,
        'covered': policy != null,
      });
    }
    return request;
  }

  /// The verifier of platform proofs.
  TomSecretsPlatformProofs get _proofs =>
      _platformProofs ??= TomSecretsPlatformProofs(
        httpClient: config.workloadClient,
        clock: () => now,
      );

  /// [group]'s key file for an enrollment check, or null; one this device
  /// cannot open refuses the request (`group`).
  Future<TomSecretsHostKeys?> _groupKeysForEnrollment(String group) async {
    try {
      return (await _readGroupKeysOf(group))?.keys;
    } on TomSecretsHostKeysException catch (e) {
      throw TomSecretsEnrollmentException(
        'group',
        'the group key file of $group cannot be read: ${e.message}',
      );
    }
  }

  /// [group]'s enrollment policy as its key file [keys] (default: read)
  /// holds it, verified under the realm's approvers; null without one.
  /// Throws [TomSecretsEnrollmentException] (`enroll_policy`) for a policy
  /// no approver of the realm signed.
  Future<TomSecretsEnrollPolicy?> _groupPolicy(
    String group, [
    TomSecretsHostKeys? keys,
  ]) async {
    final json = (keys ?? await _groupKeysForEnrollment(group))?.policy;
    if (json == null) return null;
    return TomSecretsEnrollPolicy.verify(
      json,
      trusted: await _keyFileSigners(),
      realm: realmUid,
    );
  }

  /// Whether this device's approver key is one of [policy]'s agents.
  Future<bool> _isAgentOf(TomSecretsEnrollPolicy policy) async =>
      policy.agents.contains((await trust.approverKey()).publicKey.keyId);

  /// Refuses (`enroll_policy`) when [policy]'s group has all its members.
  void _checkRoom(TomSecretsHostKeys? keys, TomSecretsEnrollPolicy policy) {
    final active = keys?.activeMembers.length ?? 0;
    if (active >= policy.maxMembers) {
      throw TomSecretsEnrollmentException(
        'enroll_policy',
        'the group ${policy.group} has its ${policy.maxMembers} members',
      );
    }
  }

  /// `group.policy.set` (protocol.md 6.27): [group]'s enrollment policy
  /// signed by this device from [spec] (`rules`, `maxMembers`, `expires?`,
  /// `tokens?`, `agents?`, `confirm?`, `autoscaling?`, `staleAfter?`
  /// seconds, `sealedState?`: the members may seal their state, protocol.md
  /// 6.31) and written into its key file; null removes it. Answers the
  /// key file's version. Throws [TomSecretsEnrollmentException]
  /// (`enroll_policy`) for a policy that cannot be.
  Future<({int version, String? id})> setGroupPolicy(
    String group,
    Map<String, Object?>? spec,
  ) async {
    _groupRecord(group);
    TomSecretsEnrollPolicy? policy;
    if (spec != null) {
      final maxMembers = spec['maxMembers'];
      final staleAfter = spec['staleAfter'];
      final expires = spec['expires'];
      if (maxMembers is! int ||
          (staleAfter != null && staleAfter is! int) ||
          (expires != null && DateTime.tryParse('$expires') == null)) {
        throw const TomSecretsEnrollmentException(
          'enroll_policy',
          'a policy names its rules and member limit (staleAfter in '
              'seconds, expires a time)',
        );
      }
      policy = await TomSecretsEnrollPolicy.sign(
        group: group,
        issuer: trust.device,
        signer: await trust.approverKey(),
        rules: [
          for (final r in spec['rules'] as List? ?? const [])
            if (r is Map) TomSecretsEnrollRule.fromJson(r.cast()),
        ],
        maxMembers: maxMembers,
        created: now,
        expires: expires == null ? null : DateTime.parse('$expires').toUtc(),
        tokens: '${spec['tokens'] ?? 'approve'}',
        agents: switch (spec['agents']) {
          final List agents => [for (final a in agents) '$a'],
          _ => null,
        },
        confirm: spec['confirm'] as bool?,
        autoscaling: spec['autoscaling'] == true,
        staleAfter: staleAfter is int
            ? Duration(seconds: staleAfter)
            : TomSecretsEnrollPolicy.defaultStaleAfter,
        realm: realmUid,
      );
    }
    // Sealed state for the group's members (protocol.md 6.31): offered
    // only with an enrollment policy, the flag beside it in the key file
    // (which the approver signs as a whole).
    final sealedState = spec?['sealedState'] == true;
    final written = await updateGroupKeys(
      group,
      (k) async => k.withPolicy(
        policy == null
            ? null
            : {...policy.json, if (sealedState) 'sealedState': true},
      ),
    );
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: const {'kind': 'admin'},
        refs: ['group: $group', 'policy: ${policy?.id ?? 'removed'}'],
        outcome: 'group_policy',
      ),
    );
    log.info('group_policy_set', {
      'group': group,
      'policy': policy?.id,
      'rules': policy?.rules.length ?? 0,
    });
    return (version: written.version, id: policy?.id);
  }

  /// **[D]** `group.releaseKey.set` (protocol.md 6.31): the release key
  /// [keyId] ([key], the pipeline's public half) registered for [group]
  /// with the program patterns it may speak for ([programs]) until
  /// [expires], or with [remove] taken out (its statements stop counting at
  /// the members' next refresh). Answers the key file's version. Throws
  /// [TomSecretsReleaseException] (`format`) for a key that cannot be.
  Future<int> setGroupReleaseKey(
    String group, {
    required String keyId,
    Map<String, Object?>? key,
    List<String> programs = const [],
    DateTime? expires,
    bool remove = false,
  }) async {
    _groupRecord(group);
    Map<String, Object?>? entry;
    if (!remove) {
      if (key == null) {
        throw const TomSecretsReleaseException(
          'format',
          'a release key names its public key',
        );
      }
      final release = TomSecretsReleaseKey.fromJson({
        'keyId': keyId,
        'key': key,
        'scope': {
          'programs': programs,
          'expires': ?expires?.toUtc().toIso8601String(),
        },
        'added': now.toUtc().toIso8601String(),
        'addedBy': trust.device,
      });
      entry = release.toJson();
    }
    final written = await updateGroupKeys(
      group,
      (k) async => remove
          ? k.withReleaseKey(removeKeyId: keyId)
          : k.withReleaseKey(entry: entry),
    );
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: const {'kind': 'admin'},
        refs: [
          'group: $group',
          'releaseKey: $keyId',
          for (final p in programs) 'program: $p',
        ],
        outcome: remove ? 'release_key_removed' : 'release_key',
      ),
    );
    log.info('group_release_key', {
      'group': group,
      'keyId': keyId,
      'removed': remove,
    });
    return written.version;
  }

  /// **[D]** `group.enclave.get` (security.md, Measured key release): what
  /// the group's approvers expect its Nitro enclave to be, or null.
  Future<TomSecretsEnclaveExpectation?> groupEnclave(String group) async {
    _groupRecord(group);
    return (await _readGroupKeysOf(group))?.keys.enclave;
  }

  /// **[D]** `group.enclave.set`: the group's expected enclave written into
  /// its key file. [kmsKey], [region] and [principal] (the parent's role)
  /// set or change where the key policy is; [release] (an enclave release
  /// statement, platform `nitro`, of one of the group's release keys) gives
  /// the next image's measurements (the current one's when there is none
  /// yet); [finish] makes the next image the current one, [cancelNext]
  /// drops it, [remove] the whole expectation. Answers the key file's
  /// version and the expectation. Throws [TomSecretsReleaseException]
  /// (`format`, and the refusals of a statement).
  Future<({int version, TomSecretsEnclaveExpectation? enclave})>
  setGroupEnclave(
    String group, {
    String? kmsKey,
    String? region,
    String? principal,
    Map<String, Object?>? release,
    bool finish = false,
    bool cancelNext = false,
    bool remove = false,
  }) async {
    _groupRecord(group);
    final read = await _readGroupKeysOf(group);
    final had = read?.keys.enclave;
    TomSecretsEnclaveExpectation? enclave;
    TomSecretsRelease? taken;
    if (!remove) {
      final key = kmsKey ?? had?.kmsKey;
      final at = region ?? had?.region;
      final role = principal ?? had?.principal;
      if (key == null || at == null || role == null) {
        throw const TomSecretsReleaseException(
          'format',
          'an expected enclave names its KMS key, region and the parent '
              'instance\'s role',
        );
      }
      if (!RegExp(r'^arn:aws[^:]*:kms:').hasMatch(key) ||
          !RegExp(r'^arn:aws[^:]*:iam::\d{12}:').hasMatch(role)) {
        throw const TomSecretsReleaseException(
          'format',
          'the KMS key and the role are ARNs (arn:aws:kms:..., '
              'arn:aws:iam::<account>:...)',
        );
      }
      enclave = TomSecretsEnclaveExpectation(
        kmsKey: key,
        region: at,
        principal: role,
        current: had?.current ?? const {},
        next: had?.next,
        currentVersion: had?.currentVersion,
        nextVersion: had?.nextVersion,
      );
      if (release != null) {
        taken = await TomSecretsRelease.accept(
          release,
          TomSecretsReleaseKey.listOf(read?.keys.releaseKeys ?? const []),
          now: now,
        );
        final pcrs = taken.enclavePcrs;
        if (pcrs == null) {
          throw const TomSecretsReleaseException(
            'format',
            'the statement is no enclave release (platform nitro)',
          );
        }
        enclave = enclave.withNext(pcrs, version: taken.version);
      }
      if (finish) enclave = enclave.finished();
      if (cancelNext) enclave = enclave.withoutNext();
      enclave = enclave.writtenBy(trust.device, now);
    }
    final written = await updateGroupKeys(
      group,
      (k) async => k.withEnclave(enclave),
    );
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: const {'kind': 'admin'},
        refs: [
          'group: $group',
          if (taken != null) ...[
            'release: ${taken.id}',
            'version: ${taken.version}',
          ],
          if (enclave != null) 'enclave: ${enclave.kmsKey}',
        ],
        outcome: remove
            ? 'enclave_removed'
            : finish
            ? 'enclave_finished'
            : 'enclave',
      ),
    );
    log.info('group_enclave', {
      'group': group,
      'release': ?taken?.id,
      'finish': finish,
      'remove': remove,
    });
    return (version: written.version, enclave: enclave);
  }

  /// **[D]** `group.pin.set` (protocol.md 6.31): the pinned state [state]
  /// (`<sha256>[ folder:<sha256>]`) written into [group]'s key file as the
  /// pin of its grant [grantId], or with [remove] taken out (the members
  /// then ask for that grant until a pin is written again). Answers the key
  /// file's version. Throws [ArgumentError] for a grant the group's file
  /// does not hold or a state that is no pinned state.
  Future<int> setGroupPin(
    String group, {
    required String grantId,
    String? state,
    bool remove = false,
  }) async {
    _groupRecord(group);
    if (!remove &&
        (state == null || !tomSecretsGroupPinPattern.hasMatch(state))) {
      throw ArgumentError.value(state, 'state', 'no pinned state');
    }
    final written = await updateGroupKeys(group, (k) async {
      final held = k.grants.any(
        (o) =>
            o['id'] == grantId &&
            tomSecretsSignedKindOf(o) == TomSecretsSignedKind.grant,
      );
      if (!held) {
        throw ArgumentError.value(grantId, 'grantId', 'no grant of $group');
      }
      return k.withPin(
        grantId,
        remove ? null : state,
        by: trust.device,
        at: now,
      );
    });
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: const {'kind': 'admin'},
        refs: ['group: $group', 'grant: $grantId', if (!remove) 'pin: $state'],
        outcome: remove ? 'group_pin_removed' : 'group_pin',
      ),
    );
    log.info('group_pin', {
      'group': group,
      'grantId': grantId,
      'removed': remove,
    });
    return written.version;
  }

  /// **[D]** `group.release.publish` (protocol.md 6.31): the release
  /// statement [statement] checked against [group]'s release keys and
  /// written into its control location (`releases/<group>/<id>.json`),
  /// where the members read it. Answers its path. Throws
  /// [TomSecretsReleaseException] for one the group's keys refuse.
  Future<String> publishGroupRelease(
    String group,
    Map<String, Object?> statement,
  ) async {
    _groupRecord(group);
    final keys = TomSecretsReleaseKey.listOf(
      (await _readGroupKeysOf(group))?.keys.releaseKeys ?? const [],
    );
    final release = await TomSecretsRelease.accept(statement, keys, now: now);
    if (!RegExp(r'^[A-Za-z0-9._-]{1,128}$').hasMatch(release.id)) {
      throw const TomSecretsReleaseException(
        'format',
        'a release id is letters, digits, ".", "_" and "-"',
      );
    }
    final path = tomSecretsReleaseFilePath(group, release.id);
    final root = _groupControlRoot(group);
    final existing = await _vaults.listBesidePrimary(
      tomSecretsReleasesFolder(group),
      root: root,
    );
    await _serial(
      () => _vaults.writeBesidePrimaryOver(
        path,
        Uint8List.fromList(utf8.encode('${jsonEncode(statement)}\n')),
        baseRevision: existing[path],
        root: root,
      ),
    );
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: const {'kind': 'admin'},
        refs: [
          'group: $group',
          'program: ${release.program}',
          'version: ${release.version}',
          'release: ${release.id}',
          'releaseKey: ${release.key.keyId}',
        ],
        outcome: 'release_published',
      ),
    );
    log.info('group_release_published', {
      'group': group,
      'release': release.id,
      'version': release.version,
    });
    return path;
  }

  /// **[D]** `host.releaseKey.set` (protocol.md 6.31): a release key for
  /// a host that is no server group member, kept where the host reads it:
  /// a server's key file (`releaseKeys`), else the primary
  /// (`.tom-secrets/release-keys`). [keyId], [key], [programs], [expires]
  /// and [remove] as for a group. Answers where it was written (`key file`
  /// or `primary`). Throws [TomSecretsReleaseException] for a key that
  /// cannot be, [ArgumentError] for a group member.
  Future<String> setHostReleaseKey(
    String host, {
    required String keyId,
    Map<String, Object?>? key,
    List<String> programs = const [],
    DateTime? expires,
    bool remove = false,
  }) async {
    final primary = _vaults.primary;
    if (primary == null) throw StateError('locked');
    if (_groupOfServer(host) != null) {
      throw ArgumentError.value(
        host,
        'host',
        'a group member takes its group\'s release keys',
      );
    }
    Map<String, Object?>? entry;
    if (!remove) {
      if (key == null) {
        throw const TomSecretsReleaseException(
          'format',
          'a release key names its public key',
        );
      }
      entry = TomSecretsReleaseKey.fromJson({
        'keyId': keyId,
        'key': key,
        'scope': {
          'programs': programs,
          'expires': ?expires?.toUtc().toIso8601String(),
        },
        'added': now.toUtc().toIso8601String(),
        'addedBy': trust.device,
      }).toJson();
    }
    final String where;
    if (isServerHost(host)) {
      await updateServerKeys(
        host,
        (k) async => remove
            ? k.withReleaseKey(removeKeyId: keyId)
            : k.withReleaseKey(entry: entry),
      );
      where = 'key file';
    } else {
      TomSecretsHostReleaseKeys(
        primary.file,
      ).set(host, entry: entry, removeKeyId: remove ? keyId : null);
      await savePrimary();
      if (host == config.host || host == tomSecretsAllHostsReleaseScope) {
      await _loadReleases();
    }
      where = 'primary';
    }
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: const {'kind': 'admin'},
        refs: [
          'host: $host',
          'releaseKey: $keyId',
          for (final p in programs) 'program: $p',
        ],
        outcome: remove ? 'release_key_removed' : 'release_key',
      ),
    );
    log.info('host_release_key', {
      'host': host,
      'keyId': keyId,
      'removed': remove,
      'where': where,
    });
    return where;
  }

  /// **[D]** What the approvers expect of the confidential server [host]
  /// (security.md, Measured key release, M2), or null. Throws
  /// [ArgumentError] for a host that is no single server.
  Future<TomSecretsConfidentialExpectation?> hostConfidential(
    String host,
  ) async {
    _requireSingleServer(host);
    return (await _readHostKeysOf(host))?.keys.server?.confidential;
  }

  void _requireSingleServer(String host) {
    if (!isServerHost(host) || _groupOfServer(host) != null) {
      throw ArgumentError.value(
        host,
        'host',
        'a confidential release is for a server in server mode outside a '
            'group',
      );
    }
  }

  /// **[D]** `host.confidential.set` (protocol.md 6.11): what the
  /// approvers expect of the confidential server [host], written into its
  /// key file. [platform] starts it (`sev-snp`, `tdx`); [release] (a
  /// confidential release statement of one of the host's release keys)
  /// gives the next image, the current one when there is none; [finish]
  /// makes the next one current, [cancelNext] drops it; [hostData] (hex,
  /// empty: not checked) the launcher's host data; [escrow] asks the
  /// server over its approval link for its slot secret, which it keeps
  /// nowhere at rest once it reads its key file; [remove] gives the secret
  /// back first and ends it. Throws [TomSecretsReleaseException] for a
  /// statement that is not taken, [ArgumentError] for a request that cannot
  /// be, [TomSecretsLinkDeliveryException] when the server is not linked.
  Future<TomSecretsConfidentialExpectation?> setHostConfidential(
    String host, {
    String? platform,
    Map<String, Object?>? release,
    bool finish = false,
    bool cancelNext = false,
    String? hostData,
    bool escrow = false,
    bool remove = false,
    Map<String, int>? minimumTcb,
    List<String>? acceptedTcbStatuses,
    bool? requireCollateral,
    Map<String, String>? releaseServer,
    bool removeReleaseServer = false,
  }) async {
    _requireSingleServer(host);
    final current = await hostConfidential(host);
    TomSecretsConfidentialExpectation? next;
    if (remove) {
      if (current?.slotSecret case final secret?) {
        final links = _approverLinks;
        if (links == null) throw StateError('no approval links');
        await links.confidentialRestore(host, secret);
      }
      next = null;
    } else {
      final named = TomSecretsConfidentialPlatform.of(platform);
      if (platform != null && named == null) {
        throw ArgumentError.value(platform, 'platform', 'sev-snp or tdx');
      }
      var e =
          current ??
          (named == null
              ? throw ArgumentError.value(
                  platform,
                  'platform',
                  'name the platform first (sev-snp or tdx)',
                )
              : TomSecretsConfidentialExpectation(platform: named));
      if (named != null && named != e.platform) {
        throw ArgumentError.value(
          platform,
          'platform',
          'it is set up for ${e.platform.id}: remove it first',
        );
      }
      if (release != null) {
        final r = await TomSecretsRelease.accept(
          release,
          await hostReleaseKeys(host),
          now: now,
        );
        if (r.platform != e.platform.id) {
          throw TomSecretsReleaseException(
            'platform',
            'a ${r.platform} release, not a ${e.platform.id} one',
          );
        }
        e = e.withNext(r.hash, version: r.version);
      }
      if (finish) e = e.finished();
      if (cancelNext) e = e.withoutNext();
      if (hostData != null) {
        if (!RegExp(r'^([0-9a-fA-F]{2}){0,48}$').hasMatch(hostData)) {
          throw ArgumentError.value(hostData, 'hostData', 'hex, 48 bytes at most');
        }
        e = e.withHostData(hostData.toLowerCase());
      }
      if (minimumTcb != null ||
          acceptedTcbStatuses != null ||
          requireCollateral != null) {
        e = e.withTcb(
          TomSecretsConfidentialTcbPolicy(
            minimumTcb: minimumTcb ?? e.tcb.minimumTcb,
            acceptedStatuses: acceptedTcbStatuses ?? e.tcb.acceptedStatuses,
            requireCollateral: requireCollateral ?? e.tcb.requireCollateral,
          ),
        );
      }
      if (releaseServer != null) {
        final url = Uri.tryParse(releaseServer['address'] ?? '');
        if (url == null || !url.hasScheme) {
          throw ArgumentError.value(
            releaseServer['address'],
            'releaseServer.address',
            'the tsm server\'s address (https://...)',
          );
        }
        e = e.withReleaseServer({
          'address': releaseServer['address']!,
          'client': releaseServer['client']!,
          'realm': releaseServer['realm']!,
          'identity': releaseServer['serverIdentity']!,
        });
      }
      if (removeReleaseServer) e = e.withReleaseServer(null);
      if (escrow && e.slotSecret == null) {
        final links = _approverLinks;
        if (links == null) throw StateError('no approval links');
        e = e.withSlotSecret(
          await links.confidentialEscrow(host, e.platform.id),
        );
      }
      next = e.writtenBy(trust.device, now);
    }
    // The releasing tsm server keeps the escrow too: written there first
    // (refused there, nothing is written here), dropped where it is no
    // longer named.
    final before = current?.releaseServer;
    final after = next?.releaseServer;
    if (after != null && next?.slotSecret != null) {
      await serverConfidentialRequest(
        address: after['address']!,
        client: after['client']!,
        serverIdentity: after['identity']!,
        request: {
          'op': 'confidential.set',
          'realm': after['realm'],
          'host': host,
          'expectation': next!.toJson(),
        },
      );
    }
    if (before != null &&
        (after == null ||
            after['address'] != before['address'] ||
            after['client'] != before['client'] ||
            after['realm'] != before['realm'])) {
      try {
        await serverConfidentialRequest(
          address: before['address']!,
          client: before['client']!,
          serverIdentity: before['identity']!,
          request: {
            'op': 'confidential.remove',
            'realm': before['realm'],
            'host': host,
          },
        );
      } on Object catch (e) {
        log.info('confidential_server_remove_failed', {
          'host': host,
          'error': e.runtimeType.toString(),
        });
      }
    }
    await updateServerKeys(
      host,
      (k) async => k.withServer(
        (k.server ?? const TomSecretsHostKeysServer()).withConfidential(next),
      ),
    );
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: const {'kind': 'admin'},
        refs: [
          'host: $host',
          if (next != null) 'platform: ${next.platform.id}',
          if (next?.current case final c?) 'current: $c',
          if (next?.next case final n?) 'next: $n',
          if (next?.slotSecret != null) 'escrowed',
          if (next?.releaseServer case final r?)
            'releaseServer: ${r['address']} ${r['client']}/${r['realm']}',
          if (next != null && !next.tcb.isDefault)
            'tcb: ${jsonEncode(next.tcb.toJson())}',
        ],
        outcome: next == null ? 'confidential_removed' : 'confidential_set',
      ),
    );
    log.info('host_confidential', {
      'host': host,
      'removed': next == null,
      'escrowed': next?.slotSecret != null,
    });
    return next;
  }

  /// **[D]** The release keys of [host] (no group member): its key file's
  /// for a server, else the primary's.
  Future<List<TomSecretsReleaseKey>> hostReleaseKeys(String host) async {
    final primary = _vaults.primary;
    if (primary == null) throw StateError('locked');
    return TomSecretsReleaseKey.listOf(
      isServerHost(host)
          ? (await _readHostKeysOf(host))?.keys.releaseKeys ?? const []
          : TomSecretsHostReleaseKeys(primary.file).of(host),
    );
  }

  /// **[D]** `host.release.publish` (protocol.md 6.31): the statement
  /// checked against [host]'s release keys and written to
  /// `releases/<host>/<id>.json`, in a server's control location or beside
  /// the primary. Answers its path.
  Future<String> publishHostRelease(
    String host,
    Map<String, Object?> statement,
  ) async {
    final keys = await hostReleaseKeys(host);
    final release = await TomSecretsRelease.accept(statement, keys, now: now);
    if (!RegExp(r'^[A-Za-z0-9._-]{1,128}$').hasMatch(release.id)) {
      throw const TomSecretsReleaseException(
        'format',
        'a release id is letters, digits, ".", "_" and "-"',
      );
    }
    final path = tomSecretsReleaseFilePath(host, release.id);
    final root = isServerHost(host) ? _controlRootOf(host) : null;
    final existing = await _vaults.listBesidePrimary(
      tomSecretsReleasesFolder(host),
      root: root,
    );
    await _serial(
      () => _vaults.writeBesidePrimaryOver(
        path,
        Uint8List.fromList(utf8.encode('${jsonEncode(statement)}\n')),
        baseRevision: existing[path],
        root: root,
      ),
    );
    if (host == config.host || host == tomSecretsAllHostsReleaseScope) {
      await _loadReleases();
    }
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: const {'kind': 'admin'},
        refs: [
          'host: $host',
          'program: ${release.program}',
          'version: ${release.version}',
          'release: ${release.id}',
          'releaseKey: ${release.key.keyId}',
        ],
        outcome: 'release_published',
      ),
    );
    log.info('host_release_published', {'host': host, 'release': release.id});
    return path;
  }

  /// **[D]** `releaseKeys.list` (protocol.md 6.31): every release key this
  /// device can read — of its server groups (their key files), of servers
  /// (their key files) and of hosts kept in the primary — and the
  /// statements of the last [days] days: those published from this device
  /// (its audit's `release_published`) and those taken (`release` records
  /// of the hosts' audits it holds, and its own).
  Future<Map<String, Object?>> listReleaseKeys({int days = 90}) async {
    final primary = _vaults.primary;
    if (primary == null) throw StateError('locked');
    Map<String, Object?> key(TomSecretsReleaseKey k) => {
      'keyId': k.keyId,
      'programs': k.programs,
      'expires': ?k.expires?.toIso8601String(),
      'addedBy': ?k.addedBy,
      'added': ?k.added?.toIso8601String(),
    };
    final keys = <Map<String, Object?>>[];
    for (final g in _groups().list()) {
      try {
        final held = await _readGroupKeysOf(g.group);
        for (final k in TomSecretsReleaseKey.listOf(
          held?.keys.releaseKeys ?? const [],
        )) {
          keys.add({'group': g.group, ...key(k)});
        }
      } on Object {
        continue;
      }
    }
    final inPrimary = TomSecretsHostReleaseKeys(primary.file);
    final hosts = {
      ...inPrimary.hosts(),
      for (final r in TomSecretsDeviceRecords(primary.file).list())
        if (r.serverMode && r.group == null && !r.isRevoked) r.device,
    };
    for (final host in hosts.toList()..sort()) {
      try {
        for (final k in await hostReleaseKeys(host)) {
          keys.add({'host': host, ...key(k)});
        }
      } on Object {
        continue;
      }
    }
    final from = now.subtract(Duration(days: days));
    Map<String, Object?> statement(
      TomSecretsAuditRecord r, {
      required String host,
    }) {
      String? ref(String name) => [
        for (final x in r.refs)
          if (x.startsWith('$name: ')) x.substring(name.length + 2),
      ].firstOrNull;
      return {
        'host': host,
        'time': r.time.toUtc().toIso8601String(),
        'release': ?ref('release'),
        'version': ?ref('version'),
        'releaseKey': ?ref('releaseKey'),
        'program': ?(ref('program') ?? ref('image')),
        'group': ?ref('group'),
        'target': ?ref('host'),
        'grantId': ?r.grantId,
      };
    }

    final published = <Map<String, Object?>>[];
    final taken = <Map<String, Object?>>[];
    for (final r in await audit?.query(from: from, to: now) ?? const []) {
      if (r.outcome == 'release_published') {
        published.add(statement(r, host: config.host));
      } else if (r.outcome == 'release') {
        taken.add(statement(r, host: config.host));
      }
    }
    final inbox = _auditInbox;
    if (inbox != null) {
      for (final host in await inbox.hosts()) {
        for (final e in await inbox.query(
          host,
          from: from,
          to: now,
          outcome: 'release',
        )) {
          taken.add(statement(e.record, host: host));
        }
      }
    }
    int newest(Map<String, Object?> a, Map<String, Object?> b) =>
        '${b['time']}'.compareTo('${a['time']}');
    return {
      'keys': keys,
      'published': published..sort(newest),
      'taken': taken..sort(newest),
    };
  }

  /// **[D]** `grants.prepare` (protocol.md 7.3): the next version [next]
  /// (a pinned state, or an image digest for a pod's grant) approved ahead
  /// for the pinned grants of [host] the [grantId] names, or (without it)
  /// those whose pinned file is [program]. This host's own: kept in its
  /// trust material (`nextPins`); a server's or a group's: written into
  /// its key file (`pins[].next`), which the member reads. Another host
  /// keeps its own pins: refused (`ArgumentError`). Answers the grants
  /// prepared.
  Future<List<String>> prepareGrants({
    String? host,
    String? grantId,
    String? program,
    required String next,
  }) async {
    final approvals = _approvals;
    if (approvals == null || isLocked) throw StateError('locked');
    final target = host ?? config.host;
    final image = tomSecretsImageDigestPattern.hasMatch(next);
    if (!image && !tomSecretsGroupPinPattern.hasMatch(next)) {
      throw ArgumentError.value(next, 'hash', 'no pinned state or digest');
    }
    bool wanted(Map<String, Object?> g) {
      if (grantId != null) return g['id'] == grantId;
      if (program == null) return false;
      return approvals.grantFileOf('${g['subject']}') == program;
    }

    final ids = <String>[];
    if (target == config.host && !serverMode) {
      for (final g in approvals.grants) {
        if (g.object['host'] != config.host || !wanted(g.object)) continue;
        trust.nextPins[g.id] = next;
        ids.add(g.id);
      }
      if (ids.isNotEmpty) await writeTrust();
    } else if (isServerHost(target) || _groupOfServer(target) != null) {
      await changeServerGrants(target, (store) async {
        final hostKeys = store as TomSecretsHostKeysGrants;
        for (final g in store.read(
          hostKeys.keys.host,
          TomSecretsSignedKind.grant,
        )) {
          if (!wanted(g)) continue;
          hostKeys.setNextPin('${g['id']}', next, by: trust.device, at: now);
          ids.add('${g['id']}');
        }
      });
    } else {
      throw ArgumentError.value(
        target,
        'host',
        'it keeps its own pins: prepare it on that host',
      );
    }
    if (ids.isNotEmpty) {
      auditAdd(
        TomSecretsAuditRecord(
          time: now,
          host: config.host,
          identity: const {'kind': 'admin'},
          refs: [
            'host: $target',
            for (final id in ids) 'grant: $id',
            'next: $next',
          ],
          outcome: 'next_version_prepared',
        ),
      );
    }
    log.info('grants_prepared', {'host': target, 'grants': ids.length});
    return ids;
  }

  /// **[D]** Members as cattle (protocol.md 6.28): of each group whose key
  /// file this device reads, a member a policy admitted (removed, or still
  /// listed but silent) and the active member a policy admitted after its
  /// audit last came, whose own audit reaches this device. `replacedBy`
  /// maps the old member to the first such member, `replaces` the new one
  /// to the old. A member declared compromised is never replaced.
  Future<({Map<String, String> replacedBy, Map<String, String> replaces})>
  memberReplacements() async {
    // Read at most once a minute: `audit.hosts` and the alerts ask often,
    // and each read opens the groups' key files.
    final cached = _replacements;
    if (cached != null &&
        now.difference(cached.at).abs() < const Duration(minutes: 1)) {
      return cached.value;
    }
    final value = await _readMemberReplacements();
    _replacements = (at: now, value: value);
    return value;
  }

  Future<({Map<String, String> replacedBy, Map<String, String> replaces})>
  _readMemberReplacements() async {
    final replacedBy = <String, String>{};
    final replaces = <String, String>{};
    final inbox = _auditInbox;
    if (inbox == null || _vaults.primary == null || serverMode) {
      return (replacedBy: replacedBy, replaces: replaces);
    }
    for (final g in _groups().list()) {
      final TomSecretsHostKeys? keys;
      try {
        keys = (await _readGroupKeysOf(g.group))?.keys;
      } on Object {
        continue;
      }
      if (keys == null) continue;
      final byPolicy = [
        for (final m in keys.members)
          if (m.byPolicy != null && m.state != 'compromised') m,
      ]..sort((a, b) => a.added.compareTo(b.added));
      final received = <String, DateTime?>{
        for (final m in byPolicy)
          m.device: (await inbox.state(m.device, since: now)).received,
      };
      for (final old in byPolicy) {
        final last = received[old.device];
        final seen = last != null && last.isAfter(old.added) ? last : old.added;
        for (final next in byPolicy) {
          if (next.device == old.device ||
              next.state != 'active' ||
              !next.added.isAfter(seen) ||
              received[next.device] == null) {
            continue;
          }
          replacedBy[old.device] = next.device;
          replaces.putIfAbsent(next.device, () => old.device);
          break;
        }
      }
    }
    return (replacedBy: replacedBy, replaces: replaces);
  }

  /// **[D]** Removes the members a policy admitted that have gone unseen
  /// (protocol.md 6.27): on an enrollment agent of each group's policy, an
  /// active member with `byPolicy` whose audit has not reached this device
  /// for the policy's `staleAfter` (counted from its admission while none
  /// came) is removed from the group key file and revoked (a terminated
  /// instance, a deleted pod). Run at every refresh.
  Future<void> cleanStaleMembers() async {
    final primary = _vaults.primary;
    final inbox = _auditInbox;
    if (primary == null || serverMode || inbox == null) return;
    for (final g in _groups().list()) {
      try {
        final keys = (await _readGroupKeysOf(g.group))?.keys;
        final policy = await _groupPolicy(g.group, keys);
        if (keys == null || policy == null || !await _isAgentOf(policy)) {
          continue;
        }
        final stale = <String>[];
        for (final m in keys.activeMembers) {
          if (m.byPolicy == null) continue;
          final received = (await inbox.state(m.device, since: now)).received;
          final seen = received != null && received.isAfter(m.added)
              ? received
              : m.added;
          if (now.difference(seen) > policy.staleAfter) stale.add(m.device);
        }
        for (final device in stale) {
          await _removeGroupMember(g.group, device, compromised: false);
          try {
            await changeDevice(
              action: TomSecretsDeviceChangeAction.revoke,
              device: device,
              passwordProven: true,
            );
          } on Object catch (e) {
            log.info('stale_member_revoke_failed', {
              'device': device,
              'error': e.runtimeType.toString(),
            });
          }
          auditAdd(
            TomSecretsAuditRecord(
              time: now,
              host: config.host,
              identity: const {'kind': 'enrollment'},
              refs: ['group: ${g.group}/$device', 'policy: ${policy.id}'],
              outcome: 'member_stale',
            ),
          );
          _emit({
            'op': 'group_member_stale',
            'group': g.group,
            'device': device,
          });
          log.info('group_member_stale', {'group': g.group, 'device': device});
        }
      } on Object catch (e) {
        log.info('stale_cleanup_failed', {
          'group': g.group,
          'error': e.runtimeType.toString(),
        });
      }
    }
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
  ///
  /// The approval of an enrollment agent under the group's policy (E4, or
  /// a token under `tokens: auto`) is audited as `enrolled:policy` and told
  /// (`enrollment_admitted`); a member a platform proof admitted records
  /// the policy and the principal (`byPolicy`), and the policy's member
  /// limit is checked as the file is written.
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
    // A group tolerates protocol versions n and n-1 (protocol.md 6.31).
    final protocol = r.versions['protocol'];
    if (approve &&
        protocol is int &&
        !tomSecretsProtocolCompatible(tomSecretsProtocolVersion, protocol)) {
      throw TomSecretsSaveException(
        'unsupported',
        'the machine speaks protocol $protocol, this service '
            '$tomSecretsProtocolVersion: a group runs versions next to each '
            'other only',
        reason: 'versions',
      );
    }
    if (!approve) {
      _enrollments.remove(r.id);
      await _answerSource(waiting?.source, approve: false);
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
    final admission = waiting?.admission;
    final policy = waiting?.policy;
    final byAgent =
        policy != null && !policy.confirm && await _isAgentOf(policy);
    final written = await updateGroupKeys(group, (keys) async {
      if (admission != null &&
          policy != null &&
          keys.activeMembers.length >= policy.maxMembers) {
        throw TomSecretsSaveException(
          'denied',
          'the group $group has its ${policy.maxMembers} members',
          reason: 'enroll_policy',
        );
      }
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
          byPolicy: admission == null || policy == null
              ? null
              : (
                  policy: policy.id,
                  proof: r.proofKind,
                  principal: admission.identity.principal,
                ),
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
    // The tsm server tells the machine where its key file is; a request
    // file in the control location is answered by its deletion.
    await _answerSource(waiting?.source, approve: true);
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: const {'kind': 'enrollment'},
        refs: [
          'enroll: $group/${r.device}',
          if (policy != null) 'policy: ${policy.id}',
          if (admission != null) 'identity: ${admission.identity.key}',
        ],
        outcome: byAgent ? 'enrolled:policy' : 'enrollment_approved',
      ),
    );
    if (byAgent) {
      _emit({
        'op': 'enrollment_admitted',
        'group': group,
        'device': r.device,
        'policy': policy.id,
        'proof': r.proofKind,
        'identity': ?admission?.shows,
      });
    }
    log.info('enrollment_answered', {
      'group': group,
      'added': r.device,
      'version': written.version,
    });
    return written.version;
  }

  /// [body] with a session of [store]'s realm as this device, a client
  /// admin of its client.
  Future<T> _asStoreAdmin<T>(
    TomSecretsEnrollStore store,
    Future<T> Function(
      TomSecretsStoreClient client,
      TomSecretsStoreClientSession session,
    )
    body,
  ) => _tsmOpener.asClientAdmin(
    TomSecretsService._realmBase('${store.server}', store.client, store.realm),
    store.identity,
    (c, device, key) async => body(
      c,
      await c.open(
        client: store.client,
        realm: store.realm,
        device: device,
        key: key,
      ),
    ),
  );

  /// Answers [source] (protocol.md 6.27): the request on the group's tsm
  /// server approved with the group key file's locator, or refused; a
  /// request file in the control location deleted. A failure is logged:
  /// the machine asks again, the file is read again.
  Future<void> _answerSource(
    TomSecretsEnrollSource? source, {
    required bool approve,
  }) async {
    if (source == null) return;
    try {
      final record = _groupRecord(source.group);
      if (source.storeId case final id?) {
        final store = record.store;
        if (store == null) return;
        await _asStoreAdmin(
          store,
          (c, session) => c.enrollAnswer(
            session,
            id,
            approve: approve,
            groupKeys: approve ? _groupKeyFileLocator(source.group) : null,
          ),
        );
      }
      if (source.path case final path?) {
        await _vaults.opener.deleteBeside(
          _controlAnchor(_groupKeyFileLocator(source.group)),
          [path],
        );
      }
    } on Object catch (e) {
      log.info('enrollment_source_answer_failed', {
        'group': source.group,
        'error': e.runtimeType.toString(),
      });
    }
  }

  /// The requests posted to the tsm server of each group that names one
  /// (`store.enrollments`, as a client admin): each taken waiting, or
  /// refused there (alerted). A request for another group of the same
  /// client is left to that group.
  Future<void> _readStoreEnrollments() async {
    for (final g in _groups().list()) {
      final store = g.store;
      if (store == null) continue;
      try {
        final listed = await _asStoreAdmin(
          store,
          (c, session) => c.enrollments(session),
        );
        for (final item in listed) {
          final id = '${item['id']}';
          final TomSecretsEnrollRequest r;
          try {
            r = TomSecretsEnrollRequest.fromJson(
              (item['request']! as Map).cast<String, Object?>(),
            );
          } on Object {
            await _answerSource((
              group: g.group,
              storeId: id,
              path: null,
            ), approve: false);
            continue;
          }
          if (r.group != g.group || _enrollments.containsKey(r.id)) continue;
          final source = (group: g.group, storeId: id, path: null);
          try {
            await noteEnrollment(r, via: 'store', source: source);
          } on TomSecretsEnrollmentException {
            await _answerSource(source, approve: false);
          }
        }
      } on Object catch (e) {
        log.info('store_enrollments_unreadable', {
          'group': g.group,
          'error': e.runtimeType.toString(),
        });
      }
    }
  }

  /// The request files machines wrote into each writable group's control
  /// location (`enroll/<group>/<device>.json`): each taken waiting, or
  /// refused (alerted) and deleted. A file whose request names another
  /// group or device than its path is deleted unread.
  Future<void> _readControlEnrollments() async {
    for (final g in _groups().list()) {
      if (g.readOnly) continue;
      final anchor = _controlAnchor(_groupKeyFileLocator(g.group));
      try {
        final files = await _vaults.opener.listBeside(
          anchor,
          'enroll/${g.group}',
        );
        for (final path in files.keys) {
          final got = await _vaults.opener.readBeside(anchor, path);
          if (got == null) continue;
          final source = (group: g.group, storeId: null, path: path);
          TomSecretsEnrollRequest r;
          try {
            r = TomSecretsEnrollRequest.parse(utf8.decode(got.bytes));
          } on Object {
            await _answerSource(source, approve: false);
            continue;
          }
          if (r.group != g.group ||
              path != tomSecretsEnrollFilePath(g.group, r.device)) {
            await _answerSource(source, approve: false);
            continue;
          }
          if (_enrollments.containsKey(r.id)) continue;
          try {
            await noteEnrollment(r, via: 'control', source: source);
          } on TomSecretsEnrollmentException {
            await _answerSource(source, approve: false);
          }
        }
      } on Object catch (e) {
        log.info('control_enrollments_unreadable', {
          'group': g.group,
          'error': e.runtimeType.toString(),
        });
      }
    }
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
        final written = await updateGroupKeys(g.group, (keys) async {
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
        // [D] A tsm: vault whose device list could not be written keeps
        // its realm key: tried again at the next sync (protocol.md 6.10).
        if (TomSecretsService._servedTsm(
          written,
        ).values.any((k) => k.realmKey != null)) {
          allWritten = false;
        }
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
      // The group's profile may not serve every vault (protocol.md 6.12):
      // refused, nothing written.
      final profile =
          (await keys.hostSecurityProfile(realm: realmUid))?.profile ??
          TomSecretsSecurityProfile.production;
      for (final name in names) {
        final kind = _vaults.kindOf(name);
        if (kind == null ? profile.isDevelopment : !profile.serves(kind)) {
          throw TomSecretsSaveException(
            'denied',
            'the group $group runs the ${profile.id} profile and may not '
                'serve $name (${kind?.name ?? 'its kind is not known here'})',
            reason: 'profile',
          );
        }
      }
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

  /// `group.profile` (protocol.md 6.12, 6.28): [group]'s security profile
  /// set to [profile], a statement for the group's host (`group:<group>`)
  /// signed by this device's approver key in the group's key file, which
  /// every member takes that has no statement of its own; the vaults the
  /// profile may not serve leave the file in the same write. Audited and
  /// told (`security_profile`, `device` the group's host). The caller
  /// checked the master password for a development profile. Answers the
  /// key file's version and the vaults taken off.
  Future<({int version, List<String> removed})> setGroupProfile(
    String group,
    TomSecretsSecurityProfile profile, {
    required String by,
  }) async {
    _groupRecord(group);
    final host = tomSecretsGroupHost(group);
    final statement = await tomSecretsSignSecurityProfile(
      device: host,
      profile: profile,
      approver: trust.device,
      key: await trust.approverKey(),
      set: now,
      realm: realmUid,
    );
    final removed = <String>[];
    final written = await updateGroupKeys(group, (keys) async {
      removed.clear();
      var next = keys.withSecurityProfile(statement);
      for (final v in keys.vaults) {
        if (v.removed) continue;
        final kind = _vaults.kindOf(v.name);
        if (kind == null ? profile.isDevelopment : !profile.serves(kind)) {
          next = next.withoutVault(v.name);
          removed.add(v.name);
        }
      }
      return next;
    });
    auditAdd(
      TomSecretsAuditRecord(
        time: now,
        host: config.host,
        identity: {
          'kind': 'security-profile',
          'exe': 'set by $by on ${trust.device}',
        },
        refs: ['profile:$host=${profile.id}'],
        outcome: 'security_profile',
        approver: trust.device,
      ),
    );
    log.info('security_profile_set', {
      'device': host,
      'profile': profile.id,
      'removed': removed.length,
    });
    _emit({'op': 'security_profile', 'device': host, 'profile': profile.id});
    return (version: written.version, removed: List.of(removed));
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
  ///
  /// A member a policy admitted records it in its audit (`enrolled:policy`,
  /// the group, the policy, the proof and the principal), which reaches
  /// its approvers and raises a first-use alert there (protocol.md 6.27,
  /// 7.8).
  Future<void> _enrollmentDone(TomSecretsHostKeys keys) async {
    final file = _enrollmentFile;
    if (!file.existsSync()) return;
    try {
      await file.delete();
      log.info('enrollment_done', {'group': memberGroup});
    } on FileSystemException catch (e) {
      log.error('enrollment_file_delete_failed', e);
    }
    if (keys.member(config.host)?.byPolicy case final p?) {
      auditAdd(
        TomSecretsAuditRecord(
          time: now,
          host: config.host,
          identity: const {'kind': 'service'},
          refs: [
            'group:${keys.group}',
            'policy:${p.policy}',
            p.proof,
            p.principal,
          ],
          outcome: 'enrolled:policy',
        ),
      );
    }
  }

  /// The control location's root of this member's group key file as a
  /// locator a file beside it is written by (`<control>/enroll.tsmx`).
  String _controlAnchor(String keyFile) =>
      '${tomSecretsControlOfKeyFile(keyFile)}/enroll.tsmx';

  /// A machine set up by enrollment that is no member yet (its key file has
  /// no slot for it). A request posted to the tsm server is asked after
  /// (at most once a minute): approved, the key file the server names is
  /// read; refused, nothing is sent again; expired, it is posted again.
  /// Otherwise the request goes again by the first way the bundle gives
  /// (the tsm server, the mailboxes, a writable group's control location),
  /// at most once an hour, so an approver who missed it sees it.
  Future<void> _resendEnrollment() async {
    final file = _enrollmentFile;
    if (!file.existsSync()) return;
    try {
      final json = (jsonDecode(await file.readAsString()) as Map)
          .cast<String, Object?>();
      // E2: the request went as a file; nothing to send.
      if (json['request'] == null || json['refused'] == true) return;
      final bundle = TomSecretsEnrollmentBundle.fromJson(
        (json['bundle']! as Map).cast<String, Object?>(),
      );
      final request = TomSecretsEnrollRequest.fromJson(
        (json['request']! as Map).cast<String, Object?>(),
      );
      Future<void> record(Map<String, Object?> changes) => file.writeAsString(
        jsonEncode({...json, ...changes}..removeWhere((_, v) => v == null)),
        flush: true,
      );
      final storeId = json['storeId'] as String?;
      if (bundle.store case final store? when storeId != null) {
        // Soon after the request, then less often while it waits.
        final polled = _enrollmentPolled;
        final wait = _enrollmentPollWait ?? config.enrollmentRetry;
        if (polled != null && now.difference(polled) < wait) return;
        _enrollmentPolled = now;
        final doubled = wait * 2;
        _enrollmentPollWait = doubled > const Duration(minutes: 1)
            ? const Duration(minutes: 1)
            : doubled;
        final status = await TomSecretsStoreClient(
          store.server,
          store.identity,
        ).enrollStatus(storeId);
        switch (status.state) {
          case 'waiting':
            return;
          case 'approved':
            await _takeEnrolledKeyFile(status.groupKeys, bundle.group);
            return;
          case 'refused':
            await record({'refused': true});
            log.info('enrollment_refused', {'group': bundle.group});
            return;
          default:
            // Expired: posted again below.
            await record({'storeId': null});
            json.remove('storeId');
            _enrollmentResent = null;
        }
      }
      final at = _enrollmentResent;
      if (at != null && now.difference(at) < const Duration(hours: 1)) return;
      _enrollmentResent = now;
      // E4: a fresh platform proof for every sending (the last one was
      // spent, or has ended) of the same request (protocol.md 6.27).
      var sending = request;
      final proof = json['proof'];
      if (proof is String &&
          TomSecretsPlatformProofKind.platformOf(proof) != null) {
        sending = TomSecretsEnrollRequest.fromJson({
          ...request.json,
          'proof': await tomSecretsMakePlatformProof(
            proof,
            request.binding,
            environment: config.workloadEnvironment ?? Platform.environment,
            httpClient: config.workloadClient,
          ),
        });
      }
      final sent = await tomSecretsSendEnrollment(
        sending,
        bundle,
        relayFor: (relay, token) => _mailRelay((relay: relay, token: token)),
        storeFor: (s) => TomSecretsStoreClient(s.server, s.identity),
        controlWrite: (path, bytes) async {
          final anchor = _controlAnchor(bundle.keyFile);
          final there = await _vaults.opener.readBeside(anchor, path);
          await _vaults.opener.writeBeside(
            anchor,
            path,
            bytes,
            baseRevision: there?.revision,
          );
        },
        now: now,
      );
      if (sent.storeId != null) await record({'storeId': sent.storeId});
      log.info('enrollment_resent', {
        'group': bundle.group,
        'via': sent.via,
        'sent': sent.sent,
      });
    } on Object catch (e) {
      log.error('enrollment_resend_failed', e);
    }
  }

  /// The tsm server approved this machine's request and names [groupKeys],
  /// the group key file: read from there (the bootstrap rewritten when it
  /// names another place of [group]'s file) at the next fetch, which is
  /// now.
  Future<void> _takeEnrolledKeyFile(String? groupKeys, String group) async {
    log.info('enrollment_approved', {'group': group});
    if (groupKeys != null &&
        groupKeys != hostKeysLocator &&
        tomSecretsGroupOfKeyFile(groupKeys) == group) {
      _movedHostKeys = groupKeys;
      if (_vaults.serverMode) _vaults.moveServerRoot(groupKeys);
      final bootstrap = File(
        '${config.bootstrap.dataDirectory}${Platform.pathSeparator}'
        'bootstrap.yaml',
      );
      if (bootstrap.existsSync()) {
        await bootstrap.writeAsString(
          tomSecretsBootstrapWithHostKeys(
            await bootstrap.readAsString(),
            groupKeys,
          ),
          flush: true,
        );
      }
    }
    _hostKeysNext = now;
  }
}

/// **[D]** How an enrollment request went (protocol.md 6.27): `via` the
/// way that took it (`store`, `mailbox`, `control`, or `none`), `sent` how
/// many puts or posts went through, `storeId` its id on the tsm server.
typedef TomSecretsEnrollmentSent = ({String via, int sent, String? storeId});

/// **[D]** Sends the enrollment [request] by the first way [bundle] gives
/// that takes it, in the order of protocol.md 6.27:
///
/// 1. the tsm server it names (`POST /v1/enroll`, through [storeFor], its
///    pinned identity key proven first);
/// 2. the mailbox of every approver on every relay it names (a
///    `serverMail` of kind `enroll`, through [relayFor]);
/// 3. a writable group's control location (`enroll/<group>/<device>.json`,
///    through [controlWrite]).
///
/// A way that fails, or that this caller cannot use (a null function),
/// passes to the next.
Future<TomSecretsEnrollmentSent> tomSecretsSendEnrollment(
  TomSecretsEnrollRequest request,
  TomSecretsEnrollmentBundle bundle, {
  required TomSecretsRelay Function(String relay, String token) relayFor,
  required DateTime now,
  TomSecretsStoreClient Function(TomSecretsEnrollStore store)? storeFor,
  Future<void> Function(String path, Uint8List bytes)? controlWrite,
}) async {
  if (bundle.store case final store? when storeFor != null) {
    try {
      final posted = await storeFor(
        store,
      ).enroll(request.json, client: store.client, realm: store.realm);
      return (via: 'store', sent: 1, storeId: posted.id);
    } on Object {
      // The mailboxes or the control location may take it.
    }
  }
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
  if (sent > 0) return (via: 'mailbox', sent: sent, storeId: null);
  if (bundle.writable && controlWrite != null) {
    try {
      await controlWrite(
        tomSecretsEnrollFilePath(bundle.group, request.device),
        Uint8List.fromList(utf8.encode(request.toText())),
      );
      return (via: 'control', sent: 1, storeId: null);
    } on Object {
      // Nothing took it; sent again later.
    }
  }
  return (via: 'none', sent: 0, storeId: null);
}

/// **[D]** The group requests of an admin session (protocol.md 6.27,
/// 6.28): `groups.list`, `group.create`, `group.vaults.set`,
/// `group.members`, `group.member.remove`, `group.token.create`,
/// `group.bundle`, `group.enrollments`, `group.enroll.answer`,
/// `group.member.token.set`, `group.control.move`, `group.policy.set`,
/// `group.releaseKey.set`, `group.release.publish`, `group.pin.set`,
/// `group.profile`.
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
          'group.control.move',
          'group.policy.set',
          'group.releaseKey.set',
          'group.enclave.set',
          'group.release.publish',
          'group.pin.set',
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
          TomSecretsEnrollStore? store;
          if (m['store'] case final Object given) {
            if (given is! Map ||
                given['server'] is! String ||
                given['client'] is! String ||
                given['realm'] is! String ||
                given['serverIdentity'] is! String) {
              return malformed(
                'store names server, client, realm and serverIdentity',
                'store',
              );
            }
            try {
              // Checked as a realm's address is (tsm: locator rules).
              TomSecretsService._realmBase(
                given['server']! as String,
                given['client']! as String,
                given['realm']! as String,
              );
              store = (
                server: Uri.parse(given['server']! as String),
                identity: base64.decode(given['serverIdentity']! as String),
                client: given['client']! as String,
                realm: given['realm']! as String,
              );
            } on TomSecretsSaveException catch (e) {
              return malformed(e.message, 'store');
            } on FormatException {
              return malformed('serverIdentity is base64', 'store');
            }
          }
          final version = await service.createGroup(
            group! as String,
            store: store,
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
        // [D] A member's own token (protocol.md 6.28), sealed under the
        // bundle key; a check alone answers what it found.
        case 'group.member.token.set':
          final device = m['device'];
          if (device is! String ||
              (m['allowWrite'] != null && m['allowWrite'] is! bool) ||
              (m['check'] != null && m['check'] is! bool) ||
              (m['clear'] != null && m['clear'] is! bool)) {
            return malformed(
              'group.member.token.set names a device and a token',
              'device',
            );
          }
          final clear = m['clear'] == true;
          String? token;
          if (!clear) {
            final key = _bundleKey;
            if (key == null) {
              connection.sendError(id, 'denied', 'the token is sealed', {
                'reason': 'not_sealed',
              });
              return;
            }
            final sealed = await _sealedField(id, key, op, 'token', m);
            if (sealed == null) return;
            token = utf8.decode(sealed).trim();
            sealed.fillRange(0, sealed.length, 0);
          }
          final check = m['check'] == true && !clear;
          if (!check && !isApp && !await _passwordProven(id, op, m)) return;
          try {
            final answer = await service.setGroupMemberToken(
              group! as String,
              device,
              token,
              allowWrite: m['allowWrite'] == true,
              check: check,
            );
            connection.send({'op': 'ok', 'id': id, ...answer});
          } on TomSecretsTokenCheckException catch (e) {
            if (e.problem == TomSecretsTokenProblem.unreachable) {
              connection.sendError(id, 'offline', e.message);
            } else {
              connection.sendError(id, 'denied', e.message, {
                'reason': e.reason,
              });
            }
          }
        // The profile the group's members take (protocol.md 6.12, 6.28).
        case 'group.profile':
          final profile = TomSecretsSecurityProfile.of(m['profile'] as String?);
          if (profile == null) {
            return malformed(
              'group.profile names a profile (production, dev-server, '
                  'dev-workstation)',
              'profile',
            );
          }
          if (!isApp && !service.trust.cliApprovals) {
            connection.sendError(
              id,
              'denied',
              'command-line approvals are off on this device',
              {'reason': 'cli_approvals_off'},
            );
            return;
          }
          if (profile.isDevelopment &&
              !await _passwordProven(id, op, m, typed: true)) {
            return;
          }
          final set = await service.setGroupProfile(
            group! as String,
            profile,
            by: isApp ? 'app' : 'tsm',
          );
          connection.send({
            'op': 'ok',
            'id': id,
            'profile': profile.id,
            'version': set.version,
            if (set.removed.isNotEmpty) 'removed': set.removed,
          });
        // [D] The group's enrollment policy (protocol.md 6.27), signed by
        // this device; absent: removed.
        case 'group.policy.set':
          final spec = m['policy'];
          if (spec != null && spec is! Map) {
            return malformed('the policy is an object', 'enroll_policy');
          }
          try {
            final set = await service.setGroupPolicy(
              group! as String,
              (spec as Map?)?.cast<String, Object?>(),
            );
            connection.send({
              'op': 'ok',
              'id': id,
              'version': set.version,
              'policy': ?set.id,
            });
          } on TomSecretsEnrollmentException catch (e) {
            malformed(e.message, 'enroll_policy');
          }
        // [D] The group's expected Nitro enclave (security.md, Measured
        // key release).
        case 'group.enclave.get':
          final e = await service.groupEnclave(group! as String);
          connection.send({
            'op': 'enclave',
            'id': id,
            'enclave': ?(e == null ? null : _enclaveJson(e)),
          });
        case 'group.enclave.set':
          final release = m['release'];
          if (release != null && release is! Map) {
            return malformed('the release is an object', 'release');
          }
          try {
            final set = await service.setGroupEnclave(
              group! as String,
              kmsKey: m['kmsKey'] as String?,
              region: m['region'] as String?,
              principal: m['principal'] as String?,
              release: (release as Map?)?.cast<String, Object?>(),
              finish: m['finish'] == true,
              cancelNext: m['cancelNext'] == true,
              remove: m['remove'] == true,
            );
            connection.send({
              'op': 'ok',
              'id': id,
              'version': set.version,
              'enclave': ?(set.enclave == null
                  ? null
                  : _enclaveJson(set.enclave!)),
            });
          } on TomSecretsReleaseException catch (e) {
            if (e.reason == 'format') return malformed(e.message, 'enclave');
            connection.sendError(id, 'denied', e.message, {
              'reason': 'release_${e.reason}',
            });
          }
        // [D] A release key of the group (protocol.md 6.31).
        case 'group.releaseKey.set':
          final keyId = m['keyId'];
          final key = m['key'];
          final scope = m['scope'];
          if (keyId is! String ||
              (key != null && key is! Map) ||
              (scope != null && scope is! Map)) {
            return malformed('a release key names its keyId', 'release');
          }
          final programs = (scope as Map?)?['programs'];
          final expires = scope?['expires'];
          if ((programs != null && programs is! List) ||
              (expires != null && DateTime.tryParse('$expires') == null)) {
            return malformed('scope {programs, expires}', 'release');
          }
          try {
            final version = await service.setGroupReleaseKey(
              group! as String,
              keyId: keyId,
              key: (key as Map?)?.cast<String, Object?>(),
              programs: [for (final p in programs as List? ?? const []) '$p'],
              expires: expires == null ? null : DateTime.parse('$expires'),
              remove: m['remove'] == true,
            );
            connection.send({'op': 'ok', 'id': id, 'version': version});
          } on TomSecretsReleaseException catch (e) {
            malformed(e.message, 'release');
          }
        // [D] A group grant's pin written by hand (protocol.md 6.31).
        case 'group.pin.set':
          final grantId = m['grantId'];
          final state = m['state'];
          final remove = m['remove'] == true;
          if (grantId is! String ||
              (!remove && state is! String) ||
              (state != null && state is! String)) {
            return malformed('a pin names its grantId and state', 'pin');
          }
          try {
            final version = await service.setGroupPin(
              group! as String,
              grantId: grantId,
              state: state as String?,
              remove: remove,
            );
            connection.send({'op': 'ok', 'id': id, 'version': version});
          } on ArgumentError catch (e) {
            malformed('${e.message}', 'pin');
          }
        // [D] A release statement published for the group (protocol.md
        // 6.31).
        case 'group.release.publish':
          final statement = m['release'];
          if (statement is! Map) {
            return malformed('the release is an object', 'release');
          }
          try {
            final path = await service.publishGroupRelease(
              group! as String,
              statement.cast<String, Object?>(),
            );
            connection.send({'op': 'ok', 'id': id, 'path': path});
          } on TomSecretsReleaseException catch (e) {
            connection.sendError(id, 'denied', e.message, {
              'reason': e.reason == 'release_scope'
                  ? 'release_scope'
                  : 'release_${e.reason}',
            });
          }
        // [D] The group's key file moved (protocol.md 6.28).
        case 'group.control.move':
          final control = m['control'];
          final layout = TomSecretsServerLayout.of(m['layout'] as String?);
          if (control is! String || layout == null) {
            return malformed(
              'group.control.move names a control location and a layout',
              'control',
            );
          }
          final version = await service.moveGroupControl(
            group! as String,
            control,
            layout,
          );
          connection.send({'op': 'ok', 'id': id, 'version': version});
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
    } on TomSecretsServerTokenException catch (e) {
      connection.sendError(id, 'malformed', e.message, {
        'reason': 'token',
        'problem': e.problem,
        if (e.repositories.isNotEmpty) 'repositories': e.repositories,
        if (e.members.isNotEmpty) 'members': e.members,
      });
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

/// The wire form of an expected enclave (`group.enclave.get`).
Map<String, Object?> _enclaveJson(TomSecretsEnclaveExpectation e) => {
  ...(e.toJson()['enclave']! as Map).cast<String, Object?>(),
  'by': ?e.by,
  'at': ?e.at?.toUtc().toIso8601String(),
};
