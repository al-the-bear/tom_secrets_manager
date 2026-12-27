// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

part of 'service.dart';

/// **[D]** A realm request the service refuses (protocol.md 6.15): the
/// error's kind, message and reason.
final class _RealmRefused implements Exception {
  const _RealmRefused(this.kind, this.message, this.reason, [this.details]);

  final String kind;
  final String message;
  final String reason;
  final Map<String, Object?>? details;
}

/// **[D]** The entries of a data directory that are the device's, not a
/// realm's (protocol.md 6.15): they stay where they are when the default
/// realm moves. Matched by name or by name prefix (a trailing `*`).
const List<String> _deviceEntries = [
  'bootstrap.yaml*',
  'realms',
  'cache',
  '$tomSecretsServiceIdentityFile*',
  'install.json*',
  'remote-admin.json*',
  'in-app.lock',
  'service-app.log*',
  '$tomSecretsInvitedRealmsFile*',
  'invitations',
  'realm-default-backup',
  'system.json*',
];

/// **[D]** The entries of a data directory that are its realm's state
/// (protocol.md 6.15): its device settings container, trust material, audit
/// chain, state versions, store heads, sealed state and enrollment, its
/// uid and keychain names, its log. They move with the realm when the
/// default realm moves; an entry that is in neither list stops the move.
const List<String> _realmEntries = [
  'device-settings.kdbx*',
  'audit*',
  'store-audit*',
  'store-heads.json*',
  'sealed-state.json*',
  'enrollment.json*',
  'control*',
  'state.json*',
  '${TomSecretsService.serverReachFile}*',
  'agent_keys.json*',
  'service.log*',
  TomSecretsService.realmUidFile,
  tomSecretsRealmKeychainNamesFile,
];

bool _listed(List<String> patterns, String name) => patterns.any(
  (p) => p.endsWith('*')
      ? name.startsWith(p.substring(0, p.length - 1))
      : name == p,
);

String _childOf(String folder, String name) =>
    '$folder${Platform.pathSeparator}$name';

/// **[D]** The realm requests of the service (protocol.md 6.15): realms
/// added, created, removed, renamed and made the default, and the
/// invitations that end in a further realm.
extension _RealmManagement on TomSecretsService {
  String get _bootstrapFile =>
      _childOf(config.bootstrap.dataDirectory, 'bootstrap.yaml');

  /// The bootstrap file's text as the device holds it now: the file, or
  /// for a bootstrap given without one, the text of the bootstrap with the
  /// realms the service runs.
  Future<String> _bootstrapText() async {
    final file = File(_bootstrapFile);
    if (await file.exists()) return file.readAsString();
    final b = config.bootstrap;
    return tomSecretsBootstrapText(
      TomSecretsBootstrap(
        primary: b.primary,
        hostKeys: b.hostKeys,
        dataDirectory: b.dataDirectory,
        cacheDirectory: b.cacheDirectory,
        deviceContainer: b.deviceContainer,
        runtimeDirectory: b.runtimeDirectory,
        deviceKey: b.deviceKey,
        host: b.host,
        logLevel: b.logLevel,
        adminExecutables: b.adminExecutables,
        identityKeyInFile: b.identityKeyInFile,
        realm: b.realm,
        realms: [
          for (final MapEntry(:key, :value) in _realmEngines.entries)
            TomSecretsRealmEntry(
              name: key,
              primary: value.config.bootstrap.primary,
              hostKeys: value.config.bootstrap.hostKeys,
            ),
        ],
      ),
    );
  }

  /// Checks [text] as a bootstrap of this data directory; throws
  /// [_RealmRefused] when it does not read.
  TomSecretsBootstrap _checkedBootstrap(String text) {
    try {
      return TomSecretsBootstrap.parse(
        text,
        dataDirectory: config.bootstrap.dataDirectory,
      );
    } on FormatException catch (e) {
      throw _RealmRefused(
        'internal',
        'the bootstrap would not read: '
            '${e.message}',
        'bootstrap',
      );
    }
  }

  /// Writes [text] as the bootstrap file (checked first), replacing it in
  /// one step.
  Future<void> _writeBootstrap(String text) async {
    _checkedBootstrap(text);
    final temp = File('$_bootstrapFile.tmp');
    await temp.writeAsString(text, flush: true);
    await temp.rename(_bootstrapFile);
  }

  /// An edit of the bootstrap file that cannot be made: refused.
  String _edited(String Function() edit) {
    try {
      return edit();
    } on FormatException catch (e) {
      throw _RealmRefused('unsupported', e.message, 'bootstrap');
    }
  }

  String _realmFolder(String name) =>
      _childOf(_childOf(config.bootstrap.dataDirectory, 'realms'), name);

  String _realmCache(String name) =>
      _childOf(_childOf(config.bootstrap.cacheDirectory, 'realms'), name);

  /// Refuses [name] as a new realm's local name.
  Future<void> _checkNewName(String name) async {
    if (!tomSecretsRealmNamePattern.hasMatch(name)) {
      throw _RealmRefused(
        'malformed',
        'a realm\'s name is a-z, then a-z, 0-9, _ and -, at most 64',
        'name',
      );
    }
    if (realmService(name) != null) {
      throw _RealmRefused('denied', 'the realm $name exists', 'exists');
    }
    if (await Directory(_realmFolder(name)).exists()) {
      throw _RealmRefused(
        'denied',
        'a folder of a realm $name is still there: ${_realmFolder(name)}',
        'exists',
      );
    }
  }

  /// The further realm [name]'s engine; refuses the default realm and a
  /// realm the device does not hold.
  TomSecretsService _engineOf(String name, {required String doing}) {
    if (name == realmName) {
      throw _RealmRefused(
        'denied',
        'the default realm cannot be $doing: make another realm the '
            'default first',
        'default_realm',
      );
    }
    final engine = _realmEngines[name];
    if (engine == null) {
      throw _RealmRefused('not_found', 'no realm $name', 'realm');
    }
    return engine;
  }

  /// `realm.add` (and the end of `realm.create` and `invite.*`): the
  /// direct-access (or server, [serverRealm]) primary [primary] as the
  /// further realm [name]: its engine started, [token] and [serverRealm]
  /// kept in its keychain, unlocked with [keys]; then written into the
  /// bootstrap. Nothing stays when the unlock fails.
  Future<TomSecretsService> _addRealm({
    required String name,
    required String primary,
    required TomSecretsHeldKeys keys,
    String? keyFile,
    String? outerKey,
    String? token,
    TomSecretsServerRealm? serverRealm,
    Map<String, String>? reach,
  }) async {
    await _checkNewName(name);
    final TomSecretsVaultLocator locator;
    try {
      locator = TomSecretsVaultLocator.parse(primary);
    } on TomSecretsLocatorException catch (e) {
      throw _RealmRefused('malformed', e.message, 'primary');
    }
    if (locator is TomSecretsTsmLocator && serverRealm == null) {
      throw _RealmRefused(
        'unsupported',
        'a realm on a tsm server is added by its invitation (invite.redeem)',
        'primary',
      );
    }
    if (token != null && locator is! TomSecretsGitHubLocator) {
      throw _RealmRefused(
        'malformed',
        'a token is for a github: primary',
        'token',
      );
    }
    if ((token != null || serverRealm != null) && config._keychain == null) {
      throw _RealmRefused(
        'unavailable',
        'this device has no keychain to keep the realm\'s token in',
        'no_keychain',
      );
    }
    for (final service in [this, ..._realmEngines.values]) {
      if (service.config.bootstrap.primary == locator.text) {
        throw _RealmRefused(
          'denied',
          'the realm ${service.realmName} has this primary',
          'primary_taken',
        );
      }
    }
    final current = await _bootstrapText();
    final next = _edited(
      () => tomSecretsBootstrapWithRealm(
        current,
        TomSecretsRealmEntry(name: name, primary: locator.text),
      ),
    );
    _checkedBootstrap(next);
    if (reach != null) {
      final folder = Directory(_realmFolder(name));
      await folder.create(recursive: true);
      await File(
        _childOf(folder.path, TomSecretsService.serverReachFile),
      ).writeAsString(jsonEncode(reach));
    }
    final TomSecretsService engine;
    try {
      engine = await _startRealmEngine(
        TomSecretsRealmEntry(name: name, primary: locator.text),
      );
    } on Object {
      await _deleteFolder(_realmFolder(name));
      rethrow;
    }
    try {
      final keychain = engine.config.keychain;
      if (token != null && locator is TomSecretsGitHubLocator) {
        await keychain!.write(locator.tokenHandle, token);
      }
      if (serverRealm != null) {
        await keychain!.write(
          tomSecretsServerRealmHandle(serverRealm.repository),
          jsonEncode(serverRealm.toJson()),
        );
        await keychain.write(
          TomSecretsService.serverRealmsIndexHandle,
          jsonEncode([serverRealm.repository]),
        );
      }
      await engine.unlockWithPassword(keys);
      await engine._keepGivenPrimaryKeys(keyFile: keyFile, outerKey: outerKey);
      await _writeBootstrap(next);
    } on Object {
      await engine.stop();
      await engine.config.realmKeychain?.deleteAll();
      await _deleteFolder(_realmFolder(name));
      await _deleteFolder(_realmCache(name));
      rethrow;
    }
    _realmEngines[name] = engine;
    log.info('realm_added', {'realm': name, 'kind': engine._realmKind});
    _realmsChanged();
    return engine;
  }

  /// Tells the subscribed admins that the device's realms changed.
  void _realmsChanged() =>
      _emit({'op': 'realms_changed', 'realms': realmsReport()});

  Future<void> _deleteFolder(String path) async {
    final dir = Directory(path);
    if (await dir.exists()) await dir.delete(recursive: true);
  }

  /// `realm.create`: a new empty primary with a new realm uid at the
  /// `file:` or `github:` locator [primary] (refused when the place is
  /// taken), then added as [_addRealm] does.
  /// **[D]** A further realm [name] whose primary is the new realm [realm]
  /// of [client] on the tsm server at [address] (protocol.md 6.15, 6.18):
  /// as the client's admin (this device's approver key, or the realm key of
  /// a realm of that client it holds), the server realm made within the
  /// client's policy (`local`, or `github` in [repository] with [token]),
  /// an empty primary under [password] written with a signed write, its
  /// first device list (a new realm key and the admin, approvers that
  /// write), then the realm added with its record. Answers its uid. A
  /// refusal of the policy is `denied` reason `policy`.
  Future<String> _createRealmOnServer({
    required String name,
    required String address,
    required String client,
    required String? serverIdentity,
    required String realm,
    required String storage,
    required String? repository,
    required String? token,
    required String password,
  }) async {
    await _checkNewName(name);
    final TomSecretsTsmLocator primary;
    try {
      primary = TomSecretsTsmLocator.parse(
        'tsm:$address/$client/$realm/$tomSecretsRealmPrimaryVault',
      );
    } on TomSecretsLocatorException catch (e) {
      throw _RealmRefused('malformed', e.message, 'server');
    }
    final identity =
        serverIdentity ??
        await () async {
          for (final a in await _tsmClientAdmins(primary)) {
            return base64.encode(a.identity);
          }
          throw const _RealmRefused(
            'denied',
            'this device holds no realm of that client on that server',
            'not_client',
          );
        }();
    final tsm = _tsm;
    if (tsm == null) {
      throw const _RealmRefused(
        'unavailable',
        'this service reaches no tsm server',
        'tsm',
      );
    }
    final ({String uid, String primary, TomSecretsServerRealm record}) made;
    try {
      made = await tomSecretsMakeServerRealm(
        tsm,
        address: address,
        client: client,
        identity: identity,
        realm: realm,
        password: password,
        storage: storage,
        repository: repository,
        token: token,
      );
    } on TomTokenRejectedException catch (e) {
      throw _RealmRefused('denied', e.message, 'not_client_admin');
    } on TomSecretsSaveException catch (e) {
      // The client's policy (realms, storage kinds) refused it: said with
      // the server's own words.
      throw _RealmRefused(e.kind, e.message, e.reason ?? 'server');
    } on TomUnreachableException catch (e) {
      throw _RealmRefused('unavailable', e.message, 'server');
    } on TomSecretsStoreClientException catch (e) {
      throw _RealmRefused(
        e.kind == 'denied' ? 'denied' : 'unavailable',
        e.message,
        e.reason ?? 'server',
      );
    }
    final reach = [
      this,
      ..._realmEngines.values,
    ].map((s) => s._ownReach(Uri.parse(address))).nonNulls.firstOrNull;
    await _addRealm(
      name: name,
      primary: made.primary,
      keys: TomSecretsHeldKeys.of(password: password),
      serverRealm: made.record,
      reach: reach == null || primary.tunnel || primary.e2e
          ? null
          : {address: reach.toString().replaceFirst(RegExp(r'/$'), '')},
    );
    log.info('realm_created_on_server', {
      'realm': name,
      'client': client,
      'storage': storage,
    });
    return made.uid;
  }

  Future<({TomSecretsService engine, String uid})> _createRealm({
    required String name,
    required String primary,
    required String password,
    String? token,
  }) async {
    await _checkNewName(name);
    final TomSecretsVaultLocator locator;
    try {
      locator = TomSecretsVaultLocator.parse(primary);
    } on TomSecretsLocatorException catch (e) {
      throw _RealmRefused('malformed', e.message, 'primary');
    }
    if (locator is! TomSecretsFileLocator &&
        locator is! TomSecretsGitHubLocator) {
      throw const _RealmRefused(
        'unsupported',
        'a realm is created at a file: or github: locator; a realm on a '
            'tsm server comes by its invitation',
        'primary',
      );
    }
    if (locator.fileName.endsWith(tomSecretsOuterSuffix)) {
      throw const _RealmRefused(
        'unsupported',
        'a new realm\'s primary is a plain KDBX file: its outer encryption '
            'is added later (vault.move)',
        'primary',
      );
    }
    String uid;
    switch (locator) {
      case TomSecretsFileLocator(:final path):
        final file = File(path);
        if (await file.exists()) {
          throw _RealmRefused('denied', 'a file is at $path', 'exists');
        }
        final vault = tomSecretsNewVault(
          Credentials(ProtectedValue.fromString(password)),
          'primary',
        );
        uid = tomSecretsGiveRealmUid(vault);
        await file.parent.create(recursive: true);
        await file.writeAsBytes(await tomSecretsSaveVersioned(vault));
      case final TomSecretsGitHubLocator github:
        if (token == null) {
          throw const _RealmRefused(
            'malformed',
            'a github: primary needs the repository\'s token',
            'token',
          );
        }
        try {
          await TomSecretsGitHubPrimaryLocation(
            github,
            token: token,
            device: config.host,
            httpClient: config.githubClient,
            baseUrl: config.githubBaseUrl,
          ).createPrimary(password);
        } on TomSecretsFirstRunException catch (e) {
          throw _RealmRefused('denied', e.message, 'primary');
        }
        uid = '';
      default:
        throw StateError('unreachable');
    }
    final keys = TomSecretsHeldKeys.of(password: password);
    final engine = await _addRealm(
      name: name,
      primary: locator.text,
      keys: keys,
      token: token,
    );
    final recorded = engine.realmUid;
    if (recorded != null) uid = recorded;
    return (engine: engine, uid: uid);
  }

  /// `realm.remove`: the further realm [name] forgotten on this device
  /// after its master password [password] proved it: its engine stopped,
  /// its keychain items, data directory and cache deleted, its entry taken
  /// out of the bootstrap. The primary stays where it is.
  Future<void> _removeRealm(String name, String password) async {
    final engine = _engineOf(name, doing: 'removed');
    await _realmPasswordProven(engine, password);
    await _forgetRealm(engine, name);
  }

  /// `realm.leave`: the further realm [name] left after its master password
  /// [password] (protocol.md 6.15): the device's own revocation written
  /// into the realm's primary for its approvers to confirm (and on a server
  /// realm the device taken off the device lists where it may), then the
  /// realm forgotten here as `realm.remove` does.
  Future<void> _leaveRealm(String name, String password) async {
    final engine = _engineOf(name, doing: 'left');
    await _realmPasswordProven(engine, password);
    await engine._requestOwnRevocation();
    await _forgetRealm(engine, name);
  }

  /// Stops [engine] (the further realm [name]) and forgets it on this
  /// device: its keychain items, folder and cache, its bootstrap entry.
  Future<void> _forgetRealm(TomSecretsService engine, String name) async {
    final current = await _bootstrapText();
    final edited = _edited(
      () => tomSecretsBootstrapWithoutRealm(current, name),
    );
    _checkedBootstrap(edited);
    _realmEngines.remove(name);
    await engine.stop();
    await engine.config.realmKeychain?.deleteAll();
    await _deleteFolder(_realmFolder(name));
    await _deleteFolder(_realmCache(name));
    await _writeBootstrap(edited);
    log.info('realm_removed', {'realm': name});
    _realmsChanged();
  }

  /// `realm.pair` (protocol.md 6.15, 9.8): receives a pairing into a
  /// further realm of this device, through the giving device's window at
  /// [address]:[port] or the [relay] (with this device's [relayToken] for a
  /// GitHub relay); the realm named [name], else the giver's name for it
  /// ([TomSecretsPairingPeerKeys.realmName]). Fresh trust material for the
  /// realm, the realm's bundle only; set up in `realms/<name>/` as a First
  /// run sets a device up (its primary opened with [password]; a server's
  /// bundle in server mode, without one); then the engine started and
  /// unlocked (a server realm left locked: its key file is written by the
  /// giver after the pairing), the realm written into the bootstrap. Nothing stays when a
  /// step fails; the other realms are not touched.
  Future<
    ({String name, TomSecretsService engine, TomSecretsPairingReceipt receipt})
  >
  _joinRealm({
    String? name,
    required TomSecretsPairingCode code,
    String? address,
    int? port,
    TomSecretsRelayId? relay,
    String? relayToken,
    String? relayApi,
    String? password,
    String? approvalLink,
    bool server = false,
  }) async {
    if (name != null) await _checkNewName(name);
    final raw = config._keychain;
    final linkRelay = relay?.kind == TomSecretsRelayKind.server
        ? relay!.text
        : null;
    final TomSecretsPairingReceipt receipt;
    try {
      receipt = await tomSecretsReceivePairingForSetup(
        address: relay == null ? address : null,
        port: relay == null ? port : null,
        relay: relay == null
            ? null
            : tomSecretsRelayFor(
                relay,
                token: relayToken,
                device: config.host,
                githubApi: relayApi,
              ),
        ownTokens: relay != null && tomSecretsRelayNeedsToken(relay)
            ? {relay.address: relayToken!}
            : const {},
        code: code,
        device: config.host,
        linkAddress: approvalLink,
        linkRelay: linkRelay,
        serviceKey: base64.encode(identityKey),
        server: server,
      );
    } on TomSecretsPairingException catch (e) {
      throw _RealmRefused('unavailable', e.message, e.failure.name);
    } on TomSecretsRelayException catch (e) {
      throw _RealmRefused(
        'unavailable',
        'the relay ${e.relay} failed: ${e.message}',
        'relay',
      );
    }
    final chosen = name ?? receipt.bundle.giverKeys.realmName;
    if (chosen == null) {
      throw const _RealmRefused(
        'malformed',
        'the giving device names no realm: name it (name)',
        'name',
      );
    }
    if (name == null) await _checkNewName(chosen);
    final folder = _realmFolder(chosen);
    final keychain = raw == null ? null : TomSecretsRealmKeychain(raw, chosen);
    final firstRun = TomSecretsFirstRun(
      dataDirectory: folder,
      keychain: keychain,
      httpClient: config.githubClient,
      githubBaseUrl: config.githubBaseUrl,
      clock: config.clock,
    );
    Future<void> undo() async {
      await keychain?.deleteAll();
      await _deleteFolder(folder);
      await _deleteFolder(_realmCache(chosen));
    }

    try {
      if (receipt.server) {
        final key = _identityKey.deriveKey(tomSecretsServerContainerLabel);
        try {
          await firstRun.runPairedServer(
            receipt,
            containerKey: base64Url.encode(key),
            settings: TomSecretsDeviceSettings(approvalLink: approvalLink),
          );
        } finally {
          key.fillRange(0, key.length, 0);
        }
      } else {
        if (password == null) {
          throw const _RealmRefused(
            'malformed',
            'the realm\'s master password is needed (password)',
            'password',
          );
        }
        await firstRun.runPaired(
          receipt,
          masterPassword: password,
          settings: TomSecretsDeviceSettings(approvalLink: approvalLink),
          deviceKey: config.bootstrap.deviceKey,
        );
      }
      if (linkRelay != null &&
          receipt.link != null &&
          keychain != null &&
          (relayToken ?? '').isNotEmpty) {
        await keychain.write(
          tomSecretsRelayTokenHandle(receipt.link!.relay),
          relayToken!,
        );
      }
    } on TomSecretsFirstRunException catch (e) {
      await undo();
      throw _RealmRefused(
        e.problem == TomSecretsFirstRunProblem.wrongPassword
            ? 'denied'
            : 'unavailable',
        e.message,
        e.problem == TomSecretsFirstRunProblem.wrongPassword
            ? 'bad_password'
            : e.problem.name,
      );
    } on Object {
      await undo();
      rethrow;
    }
    // The realm's own bootstrap the first run wrote names its primary (or
    // key file); the realm's entry lives in this device's bootstrap.
    final written = File(firstRun.bootstrapPath);
    final setUp = TomSecretsBootstrap.parse(
      await written.readAsString(),
      dataDirectory: folder,
    );
    await written.delete();
    final entry = TomSecretsRealmEntry(
      name: chosen,
      primary: setUp.primary,
      hostKeys: setUp.hostKeys,
    );
    final TomSecretsService engine;
    try {
      final current = await _bootstrapText();
      final next = _edited(() => tomSecretsBootstrapWithRealm(current, entry));
      _checkedBootstrap(next);
      engine = await _startRealmEngine(entry);
      try {
        // A server realm stays locked: the giving device writes its key
        // file after the pairing; `unlock {realm}` opens it then.
        if (!receipt.server) {
          await engine.unlockWithPassword(
            TomSecretsHeldKeys.of(password: password!),
          );
        }
        await _writeBootstrap(next);
      } on Object {
        await engine.stop();
        rethrow;
      }
    } on Object {
      await undo();
      rethrow;
    }
    _realmEngines[chosen] = engine;
    log.info('realm_paired', {
      'realm': chosen,
      'giver': receipt.giver,
      'server': receipt.server,
    });
    _realmsChanged();
    return (name: chosen, engine: engine, receipt: receipt);
  }

  /// Refuses [password] unless it is the master password of [engine]'s
  /// realm: compared with the held keys while it is unlocked, else tried.
  Future<void> _realmPasswordProven(
    TomSecretsService engine,
    String password,
  ) async {
    final delay = config.authDelay(_authFailures);
    if (delay > Duration.zero) await Future<void>.delayed(delay);
    var ok = false;
    if (!engine.isLocked) {
      ok = engine.vaults.primaryPasswordMatches(password);
    } else {
      try {
        await engine.unlockWithPassword(
          TomSecretsHeldKeys.of(password: password),
        );
        ok = true;
      } on KdbxInvalidKeyException {
        ok = false;
      }
    }
    if (ok) {
      _authFailures = 0;
      return;
    }
    _authFailures++;
    log.info('password_refused', {
      'op': 'realm.remove',
      'failures': _authFailures,
    });
    throw const _RealmRefused(
      'denied',
      'the realm\'s master password is wrong',
      'bad_password',
    );
  }

  /// `realm.rename`: the further realm [from] named [to]: its engine
  /// stopped, its data directory and cache renamed, the bootstrap's entry
  /// renamed, the engine started again (locked). Its keychain items keep
  /// their names: its uid's, or the old name's as its data directory now
  /// says.
  Future<void> _renameRealm(String from, String to) async {
    final engine = _engineOf(from, doing: 'renamed');
    await _checkNewName(to);
    final current = await _bootstrapText();
    final next = _edited(
      () => tomSecretsBootstrapRenamingRealm(current, from, to),
    );
    _checkedBootstrap(next);
    final entry = TomSecretsRealmEntry(
      name: to,
      primary: engine.config.bootstrap.primary,
      hostKeys: engine.config.bootstrap.hostKeys,
    );
    final keychain = engine.config.realmKeychain;
    _realmEngines.remove(from);
    await engine.stop();
    // A prefix by the old name stays the realm's: its data directory says
    // so from now on (protocol.md 6.15).
    if (keychain != null &&
        keychain.prefix == tomSecretsRealmKeychainPrefix(from)) {
      await tomSecretsWriteRealmKeychainNames(
        _realmFolder(from),
        keychain.prefix,
      );
    }
    final moved = <(String, String)>[];
    try {
      for (final (a, b) in [
        (_realmFolder(from), _realmFolder(to)),
        (_realmCache(from), _realmCache(to)),
      ]) {
        if (await Directory(a).exists()) {
          await Directory(a).rename(b);
          moved.add((a, b));
        }
      }
      await _writeBootstrap(next);
    } on Object {
      for (final (a, b) in moved.reversed) {
        await Directory(b).rename(a);
      }
      _realmEngines[from] = await _startRealmEngine(
        TomSecretsRealmEntry(
          name: from,
          primary: entry.primary,
          hostKeys: entry.hostKeys,
        ),
      );
      rethrow;
    }
    _realmEngines[to] = await _startRealmEngine(entry);
    log.info('realm_renamed', {'from': from, 'to': to});
    _realmsChanged();
  }

  /// `realm.default`: the further realm [name] made the device's default
  /// (protocol.md 6.15, decision (a)): every realm locked; the realm
  /// states of the data directory and of the realm's folder (and their
  /// offline caches) copied to `realm-default-backup/<time>/` and swapped,
  /// each realm's keychain names kept with its state; the bootstrap
  /// rewritten. All or nothing. The service then stops: started again, it
  /// serves the new default as itself.
  Future<String> _moveDefaultRealm(String name) async {
    final engine = _engineOf(name, doing: 'moved');
    final b = config.bootstrap;
    final data = b.dataDirectory;
    if (b.deviceContainer != _childOf(data, 'device-settings.kdbx')) {
      throw const _RealmRefused(
        'unsupported',
        'the device settings container is outside the data directory '
            '(device_container): the default realm cannot move',
        'device_container',
      );
    }
    final current = await _bootstrapText();
    final next = _edited(
      () => tomSecretsBootstrapWithDefaultRealm(
        current,
        name,
        formerName: realmName,
      ),
    );
    if (_checkedBootstrap(next).realm != name) {
      throw const _RealmRefused(
        'internal',
        'the bootstrap would name another default realm',
        'bootstrap',
      );
    }
    // What is whose: an entry in neither list stops the move.
    final rootState = <String>[];
    final unknown = <String>[];
    await for (final e in Directory(data).list()) {
      final n = e.uri.pathSegments.where((s) => s.isNotEmpty).last;
      if (_listed(_deviceEntries, n)) continue;
      if (_listed(_realmEntries, n)) {
        rootState.add(n);
      } else {
        unknown.add(n);
      }
    }
    final folder = _realmFolder(name);
    final realmState = <String>[];
    if (await Directory(folder).exists()) {
      await for (final e in Directory(folder).list()) {
        final n = e.uri.pathSegments.where((s) => s.isNotEmpty).last;
        if (_listed(_deviceEntries, n)) {
          unknown.add('realms/$name/$n');
        } else {
          realmState.add(n);
        }
      }
    }
    if (unknown.isNotEmpty) {
      throw _RealmRefused(
        'unsupported',
        'the data directory holds entries the service does not know as a '
            'realm\'s or the device\'s: ${unknown.join(', ')}',
        'unknown_state',
        {'entries': unknown},
      );
    }
    await lock(reason: 'admin');
    final stamp = config.clock().toUtc().toIso8601String().replaceAll(
      RegExp(r'[^0-9TZ]'),
      '',
    );
    final backup = _childOf(_childOf(data, 'realm-default-backup'), stamp);
    for (final n in rootState) {
      await _copyEntry(
        _childOf(data, n),
        _childOf(_childOf(backup, 'root'), n),
      );
    }
    for (final n in realmState) {
      await _copyEntry(
        _childOf(folder, n),
        _childOf(_childOf(backup, name), n),
      );
    }
    // Each realm keeps its keychain names with its state.
    final hostPrefix = config.realmKeychain?.prefix;
    final enginePrefix = engine.config.realmKeychain?.prefix;
    final engines = {..._realmEngines};
    for (final e in engines.values) {
      await e.stop();
    }
    _realmEngines.clear();
    final moved = <(String, String)>[];
    Future<void> move(String a, String b) async {
      await Directory(File(b).parent.path).create(recursive: true);
      if (await FileSystemEntity.isDirectory(a)) {
        await Directory(a).rename(b);
      } else {
        await File(a).rename(b);
      }
      moved.add((a, b));
    }

    final swap = _childOf(_childOf(data, 'realms'), '.swap-$stamp');
    final cacheSwap = _childOf(
      _childOf(b.cacheDirectory, 'realms'),
      '.swap-$stamp',
    );
    final writtenNames = <String>[];
    try {
      if (hostPrefix != null) {
        await tomSecretsWriteRealmKeychainNames(data, hostPrefix);
        writtenNames.add(data);
        if (!rootState.contains(tomSecretsRealmKeychainNamesFile)) {
          rootState.add(tomSecretsRealmKeychainNamesFile);
        }
      }
      if (enginePrefix != null) {
        await tomSecretsWriteRealmKeychainNames(folder, enginePrefix);
        if (!realmState.contains(tomSecretsRealmKeychainNamesFile)) {
          realmState.add(tomSecretsRealmKeychainNamesFile);
        }
      }
      for (final n in rootState) {
        await move(_childOf(data, n), _childOf(swap, n));
      }
      for (final n in realmState) {
        await move(_childOf(folder, n), _childOf(data, n));
      }
      await move(swap, _realmFolder(realmName));
      // The offline caches: the default realm's is the cache folder's own.
      final cache = b.cacheDirectory;
      if (await Directory(cache).exists()) {
        await for (final e in Directory(cache).list()) {
          final n = e.uri.pathSegments.where((s) => s.isNotEmpty).last;
          if (n == 'realms') continue;
          await move(_childOf(cache, n), _childOf(cacheSwap, n));
        }
      }
      final realmCache = _realmCache(name);
      if (await Directory(realmCache).exists()) {
        await for (final e in Directory(realmCache).list()) {
          final n = e.uri.pathSegments.where((s) => s.isNotEmpty).last;
          await move(_childOf(realmCache, n), _childOf(cache, n));
        }
      }
      if (await Directory(cacheSwap).exists()) {
        await move(cacheSwap, _realmCache(realmName));
      }
      await _writeBootstrap(next);
    } on Object catch (e) {
      log.error('realm_default_failed', e, {'realm': name});
      for (final (a, b) in moved.reversed) {
        try {
          if (await FileSystemEntity.isDirectory(b)) {
            await Directory(b).rename(a);
          } else {
            await File(b).rename(a);
          }
        } on Object catch (u) {
          log.error('realm_default_undo_failed', u, {'entry': a});
        }
      }
      for (final dir in writtenNames) {
        final f = File(_childOf(dir, tomSecretsRealmKeychainNamesFile));
        if (await f.exists()) await f.delete();
      }
      for (final MapEntry(:key, :value) in engines.entries) {
        _realmEngines[key] = await _startRealmEngine(
          TomSecretsRealmEntry(
            name: key,
            primary: value.config.bootstrap.primary,
            hostKeys: value.config.bootstrap.hostKeys,
          ),
        );
      }
      rethrow;
    }
    await _deleteFolder(folder);
    final realmCache = _realmCache(name);
    await _deleteFolder(realmCache);
    log.info('realm_default', {'realm': name, 'backup': backup});
    return backup;
  }

  Future<void> _copyEntry(String from, String to) async {
    if (await FileSystemEntity.isDirectory(from)) {
      await Directory(to).create(recursive: true);
      await for (final e in Directory(from).list()) {
        final n = e.uri.pathSegments.where((s) => s.isNotEmpty).last;
        await _copyEntry(_childOf(from, n), _childOf(to, n));
      }
    } else {
      await Directory(File(to).parent.path).create(recursive: true);
      await File(from).copy(to);
    }
  }
}

/// **[D]** The realm requests on an admin connection (protocol.md 6.15).
extension _RealmRequests on _AdminSession {
  /// The secret [field] of [op] in [m]: sealed under this connection's
  /// bundle key (6.4), or on a connection that claimed the service (no
  /// bundle key) in the clear as `unlock` takes a password. Null when it is
  /// missing (and not [required]); throws [_RealmRefused] when it cannot be
  /// read.
  Future<String?> _secret(
    String op,
    Map<String, Object?> m,
    String field, {
    bool required = false,
  }) async {
    final value = m[field];
    if (value == null) {
      if (!required) return null;
      throw _RealmRefused('malformed', '$op needs $field', field);
    }
    final key = _bundleKey;
    if (value is String && key == null) return value;
    if (key == null || value is! Map) {
      throw _RealmRefused(
        'malformed',
        '$field is sealed under the bundle key',
        field,
      );
    }
    final Uint8List opened;
    try {
      opened = await tomSecretsOpenField(
        bundleKey: key,
        op: op,
        field: field,
        serviceStart: service.startedAt,
        sealed: value,
      );
    } on TomSecretsBundleException {
      service._authFailures++;
      throw _RealmRefused(
        'denied',
        'the sealed $field does not open',
        'bad_bundle',
      );
    }
    try {
      return utf8.decode(opened);
    } on FormatException {
      throw _RealmRefused('malformed', '$field is no text', field);
    } finally {
      opened.fillRange(0, opened.length, 0);
    }
  }

  String _text(Map<String, Object?> m, String field, {bool required = true}) {
    final value = m[field];
    if (value is String && value.isNotEmpty) return value;
    if (value == null && !required) return '';
    throw _RealmRefused('malformed', '$field is a non-empty string', field);
  }

  /// Answers the realm request [op] of [id].
  Future<void> _deviceRealmRequest(
    int id,
    String op,
    Map<String, Object?> m,
  ) async {
    try {
      switch (op) {
        case 'realm.add':
          final name = _text(m, 'name');
          final primary = _text(m, 'primary');
          final password = (await _secret(op, m, 'password', required: true))!;
          final keyFile = await _secret(op, m, 'keyFile');
          final outerKey = await _secret(op, m, 'repositoryKey');
          final token = await _secret(op, m, 'token');
          final List<int>? keyBytes;
          try {
            keyBytes = keyFile == null ? null : base64.decode(keyFile);
          } on FormatException {
            throw const _RealmRefused(
              'malformed',
              'keyFile is base64',
              'keyFile',
            );
          }
          await service._addRealm(
            name: name,
            primary: primary,
            keys: TomSecretsHeldKeys(
              password: TomProtectedValue.of(password),
              keyFile: keyBytes == null
                  ? null
                  : TomProtectedValue.fromBytes(Uint8List.fromList(keyBytes)),
              outerKey: outerKey == null
                  ? null
                  : TomProtectedValue.of(outerKey),
            ),
            keyFile: keyFile,
            outerKey: outerKey,
            token: token,
          );
          connection.send({'op': 'ok', 'id': id, 'realm': name});
        case 'realm.create' when m['server'] != null:
          await _createRealmOnServer(id, op, m);
        case 'realm.create':
          final name = _text(m, 'name');
          final primary = _text(m, 'primary');
          final kind = m['kind'];
          if (kind != null && kind != 'kdbx' && kind != 'tsmx') {
            throw const _RealmRefused(
              'malformed',
              'kind is kdbx or tsmx',
              'kind',
            );
          }
          if (kind == 'tsmx') {
            throw const _RealmRefused(
              'unsupported',
              'a new realm\'s primary is a plain KDBX file: its outer '
                  'encryption is added later (vault.move)',
              'kind',
            );
          }
          final password = (await _secret(op, m, 'password', required: true))!;
          final token = await _secret(op, m, 'token');
          final created = await service._createRealm(
            name: name,
            primary: primary,
            password: password,
            token: token,
          );
          connection.send({
            'op': 'ok',
            'id': id,
            'realm': name,
            'uid': created.uid,
          });
        case 'realm.remove':
          final realm = _text(m, 'realm');
          final password = (await _secret(op, m, 'password', required: true))!;
          await service._removeRealm(realm, password);
          connection.send({'op': 'ok', 'id': id});
        case 'realm.rename':
          await service._renameRealm(_text(m, 'realm'), _text(m, 'to'));
          connection.send({'op': 'ok', 'id': id});
        case 'realm.default':
          final realm = _text(m, 'realm');
          if (realm == service.realmName) {
            connection.send({'op': 'ok', 'id': id, 'restart': false});
            return;
          }
          final backup = await service._moveDefaultRealm(realm);
          connection.send({
            'op': 'ok',
            'id': id,
            'restart': true,
            'backup': backup,
          });
          // Started again, the service serves the new default as itself.
          await connection.close();
          await service.stop();
        case 'realm.pair':
          await _pairRealm(id, op, m);
        case 'realm.leave':
          final realm = _text(m, 'realm');
          final password = (await _secret(op, m, 'password', required: true))!;
          await service._leaveRealm(realm, password);
          connection.send({'op': 'ok', 'id': id});
        case 'invite.server':
          await _invitationServer(id, op, m);
        case 'invite.redeem':
          await _redeemInvitation(id, op, m);
        case 'invite.admission':
          await _writeAdmission(id, op, m);
        case 'invite.import':
          await _importAdmission(id, op, m);
      }
    } on _RealmRefused catch (e) {
      connection.sendError(id, e.kind, e.message, {
        'reason': e.reason,
        ...?e.details,
      });
    } on KdbxInvalidKeyException {
      service._authFailures++;
      connection.sendError(id, 'denied', 'the master password is wrong', {
        'reason': 'bad_password',
      });
    } on TomSecretsInvitationException catch (e) {
      _invitationFailed(id, e);
    } on TomSecretsStoreClientException catch (e) {
      connection.sendError(id, 'unavailable', e.message, {
        'reason': e.reason ?? 'store',
      });
    } on Object catch (e) {
      _unlockFailed(service, connection, id, e);
    }
  }

  void _invitationFailed(int id, TomSecretsInvitationException e) {
    final (kind, reason) = switch (e.failure) {
      TomSecretsInvitationFailure.wrongCode => ('denied', 'code'),
      TomSecretsInvitationFailure.protocol when e.reason == 'code' => (
        'denied',
        'code',
      ),
      TomSecretsInvitationFailure.impostor => ('service_untrusted', 'impostor'),
      TomSecretsInvitationFailure.closed => ('denied', 'closed'),
      TomSecretsInvitationFailure.refused => ('denied', e.reason ?? 'refused'),
      _ => ('unavailable', e.reason ?? 'unreachable'),
    };
    connection.sendError(id, kind, e.message, {
      'reason': reason,
      'left': ?e.left,
    });
  }

  /// The address a server is reached at instead of its public URL
  /// (`address`, protocol.md 6.22 R2), or null.
  String? _reachOf(Map<String, Object?> m) {
    final address = m['address'];
    if (address == null) return null;
    final uri = address is String ? Uri.tryParse(address) : null;
    if (uri == null ||
        !(uri.isScheme('https') ||
            uri.isScheme('http') &&
                (uri.host == '127.0.0.1' ||
                    uri.host == 'localhost' ||
                    uri.host == '::1')) ||
        uri.host.isEmpty) {
      throw const _RealmRefused(
        'malformed',
        'address is an https address (http on loopback only)',
        'address',
      );
    }
    return address as String;
  }

  TomSecretsInvitationCreate? _createOf(Map<String, Object?> m, String? token) {
    final c = m['create'];
    if (c == null) return null;
    if (c is! Map ||
        (c['storage'] != null && c['storage'] is! String) ||
        (c['repository'] != null && c['repository'] is! String) ||
        (c['realm'] != null && c['realm'] is! String)) {
      throw const _RealmRefused(
        'malformed',
        'create is {storage, repository?, realm?}',
        'create',
      );
    }
    return TomSecretsInvitationCreate(
      realm: c['realm'] as String?,
      storage: c['storage'] as String? ?? 'local',
      repository: c['repository'] as String?,
      token: token,
    );
  }

  /// `realm.pair` (protocol.md 6.15, 9.8): the pairing received into a new
  /// realm of this device; answers its name, the giver, the vaults the
  /// bundle carried and, for a realm on a tsm server, its server.
  Future<void> _pairRealm(int id, String op, Map<String, Object?> m) async {
    final name = m['name'];
    if (name != null && name is! String) {
      throw const _RealmRefused('malformed', 'name is a realm name', 'name');
    }
    final TomSecretsPairingCode code;
    try {
      code = TomSecretsPairingCode.parse(
        (await _secret(op, m, 'code', required: true))!,
      );
    } on FormatException catch (e) {
      throw _RealmRefused('malformed', e.message, 'code');
    }
    final address = m['address'];
    final port = m['port'];
    final relayText = m['relay'];
    if ((address != null && address is! String) ||
        (port != null && port is! int) ||
        (relayText != null && relayText is! String) ||
        (relayText == null && (address == null || port == null))) {
      throw const _RealmRefused(
        'malformed',
        'the giving device\'s address and port, or a relay',
        'address',
      );
    }
    TomSecretsRelayId? relay;
    if (relayText != null) {
      try {
        relay = TomSecretsRelayId.parse(relayText as String);
      } on FormatException catch (e) {
        throw _RealmRefused('malformed', e.message, 'relay');
      }
    }
    final relayToken = await _secret(op, m, 'relayToken');
    if (relay != null &&
        tomSecretsRelayNeedsToken(relay) &&
        (relayToken ?? '').isEmpty) {
      throw _RealmRefused(
        'malformed',
        'pairing through ${relay.text} needs this device\'s token for it',
        'relayToken',
      );
    }
    final link = m['approvalLink'];
    if (link != null &&
        (link is! String || tomSecretsApprovalLinkProblem(link) != null)) {
      throw const _RealmRefused(
        'malformed',
        'approvalLink is an address and port this device listens on',
        'approvalLink',
      );
    }
    final joined = await service._joinRealm(
      name: name as String?,
      code: code,
      address: address as String?,
      port: port as int?,
      relay: relay,
      relayToken: relayToken,
      relayApi: m['relayApi'] as String?,
      password: await _secret(op, m, 'password'),
      approvalLink: link as String?,
      server: m['server'] == true,
    );
    final bundle = joined.receipt.bundle;
    connection.send({
      'op': 'ok',
      'id': id,
      'realm': joined.name,
      'giver': joined.receipt.giver,
      'vaults': [for (final v in bundle.vaults) v.name],
      'uid': ?joined.engine.realmUid,
      if (joined.receipt.server) 'serverMode': true,
      if (bundle.giverKeys.serverRealm case final r?)
        'serverRealm': {
          'address': r.address,
          'client': r.client,
          'realm': r.realm,
        },
    });
  }

  /// `invite.redeem` (protocol.md 6.19): the redemption run here, the new
  /// realm's primary written to the server under [password], its access
  /// kept in the realm's keychain, the realm added as `name`.
  /// `realm.create` with `server` (protocol.md 6.15, 6.18): a further realm
  /// of this device whose primary is a new realm `realm` of the client on
  /// that tsm server, made as the client's admin within its policy.
  Future<void> _createRealmOnServer(
    int id,
    String op,
    Map<String, Object?> m,
  ) async {
    final name = _text(m, 'name');
    final server = m['server'];
    final realm = m['realm'];
    final storage = m['storage'] ?? 'local';
    final repository = m['repository'];
    if (server is! Map ||
        server['address'] is! String ||
        server['client'] is! String ||
        (server['serverIdentity'] != null &&
            server['serverIdentity'] is! String)) {
      throw const _RealmRefused(
        'malformed',
        'server is {address, client, serverIdentity?}',
        'server',
      );
    }
    if (realm is! String || !RegExp(r'^[a-z0-9][a-z0-9-]{2,31}$').hasMatch(realm)) {
      throw const _RealmRefused(
        'malformed',
        'realm is a server realm id: [a-z0-9][a-z0-9-]{2,31}',
        'realm',
      );
    }
    if (storage is! String || (storage != 'local' && storage != 'github')) {
      throw const _RealmRefused(
        'malformed',
        'storage is local or github',
        'storage',
      );
    }
    if (storage == 'github' && (repository is! String || !repository.contains('/'))) {
      throw const _RealmRefused(
        'malformed',
        'a github realm names its repository (owner/name)',
        'repository',
      );
    }
    final password = (await _secret(op, m, 'password', required: true))!;
    final token = await _secret(op, m, 'token');
    if (storage == 'github' && (token ?? '').isEmpty) {
      throw const _RealmRefused(
        'malformed',
        'a github realm needs the repository\'s token',
        'token',
      );
    }
    final created = await service._createRealmOnServer(
      name: name,
      address: (server['address']! as String).replaceFirst(RegExp(r'/$'), ''),
      client: server['client']! as String,
      serverIdentity: server['serverIdentity'] as String?,
      realm: realm,
      storage: storage,
      repository: repository as String?,
      token: token,
      password: password,
    );
    connection.send({'op': 'ok', 'id': id, 'realm': name, 'uid': created});
  }

  /// `invite.server` (protocol.md 6.19): the server an invitation link
  /// names, its identity key checked against the link's fingerprint, its
  /// words answered for the user to compare before the code is typed;
  /// nothing is redeemed.
  Future<void> _invitationServer(int id, String op, Map<String, Object?> m) async {
    final link = _invitationLinkOf(
      (await _secret(op, m, 'link', required: true))!,
    );
    final server = await tomSecretsInvitationServer(
      link,
      address: _reachOf(m),
    );
    try {
      connection.send({
        'op': 'ok',
        'id': id,
        'server': server.publicAddress.toString(),
        'words': tomSecretsIdentityWords(server.identity),
      });
    } finally {
      await server.close();
    }
  }

  TomSecretsInvitationLink _invitationLinkOf(String text) {
    try {
      return TomSecretsInvitationLink.parse(text);
    } on TomSecretsInvitationFormatException catch (e) {
      throw _RealmRefused(
        'malformed',
        'not an invitation link (${e.part})',
        'link',
      );
    }
  }

  Future<void> _redeemInvitation(
    int id,
    String op,
    Map<String, Object?> m,
  ) async {
    final name = _text(m, 'name');
    await service._checkNewName(name);
    if (service.config._keychain == null) {
      throw const _RealmRefused(
        'unavailable',
        'this device has no keychain to keep the realm\'s key in',
        'no_keychain',
      );
    }
    final linkText = (await _secret(op, m, 'link', required: true))!;
    final code = (await _secret(op, m, 'code', required: true))!;
    final password = (await _secret(op, m, 'password', required: true))!;
    final token = await _secret(op, m, 'token');
    final create = _createOf(m, token);
    final TomSecretsInvitationLink link;
    try {
      link = TomSecretsInvitationLink.parse(linkText);
    } on TomSecretsInvitationFormatException catch (e) {
      throw _RealmRefused(
        'malformed',
        'not an invitation link (${e.part})',
        'link',
      );
    }
    final address = _reachOf(m);
    final server = await tomSecretsInvitationServer(link, address: address);
    try {
      final admission = await tomSecretsAdmitByInvitation(
        link: link,
        code: code,
        device: service.config.host,
        platform: Platform.operatingSystem,
        create: create,
        address: address,
        server: server,
      );
      final answer = await _addInvitedRealm(
        name,
        admission,
        password,
        address: address,
      );
      connection.send({'op': 'ok', 'id': id, ...answer});
    } finally {
      await server.close();
    }
  }

  /// The invited realm of [admission]: its primary written under
  /// [password], its access record kept, the realm added as [name] and
  /// recorded in `invited-realms.json`; the answer's members.
  Future<Map<String, Object?>> _addInvitedRealm(
    String name,
    TomSecretsInvitationAdmission admission,
    String password, {
    String? address,
  }) async {
    final realm = await tomSecretsWriteInvitedPrimary(
      admission,
      password: password,
    );
    final locator = TomSecretsTsmLocator.parse(realm.locator);
    final identity = locator.repositoryIdentity;
    final origin = identity.substring(
      'tsm:'.length,
      identity.length - '/${admission.client}/${admission.realm}'.length,
    );
    final seeds = admission.keys.toSecretJson();
    final record = TomSecretsServerRealm(
      repository: '${admission.client}/${admission.realm}',
      address: origin,
      client: admission.client,
      realm: admission.realm,
      serverIdentity: base64.encode(admission.server.identity),
      realmDevice: admission.device,
      realmKey: base64.encode([
        ...base64.decode(seeds['ed25519Seed']! as String),
        ...base64.decode(seeds['mlDsaSeed']! as String),
      ]),
    );
    await service._addRealm(
      name: name,
      primary: realm.locator,
      keys: TomSecretsHeldKeys.of(password: password),
      serverRealm: record,
      // Reached at the address the redemption named (protocol.md 6.22 R2).
      reach: address == null || locator.tunnel || locator.e2e
          ? null
          : {origin: address.replaceFirst(RegExp(r'/$'), '')},
    );
    tomSecretsRecordInvitedRealm(
      service.config.bootstrap.dataDirectory,
      admission,
      realm,
      service.config.clock,
    );
    return {
      'realm': name,
      'client': admission.client,
      'server': admission.server.publicAddress.toString(),
      'words': tomSecretsIdentityWords(admission.server.identity),
    };
  }

  /// `invite.admission` (protocol.md 6.23): the admission request of the
  /// invitation file `invitation` (sealed: it holds the link) with the
  /// code, for the realm to be added as `name` at the import.
  Future<void> _writeAdmission(
    int id,
    String op,
    Map<String, Object?> m,
  ) async {
    final name = _text(m, 'name');
    await service._checkNewName(name);
    final text = (await _secret(op, m, 'invitation', required: true))!;
    final code = (await _secret(op, m, 'code', required: true))!;
    final token = await _secret(op, m, 'token');
    final create = _createOf(m, token);
    final file = await TomSecretsInvitationFile.parse(text);
    final data = service.config.bootstrap.dataDirectory;
    final written = await tomSecretsWriteAdmissionRequest(
      invitation: file,
      code: code,
      device: service.config.host,
      platform: Platform.operatingSystem,
      create: create,
      dataDirectory: data,
    );
    // The local name the import adds the realm under.
    await File(
      '${tomSecretsPendingAdmissions(data)}${Platform.pathSeparator}'
      '${file.link.invitation}.realm-name',
    ).writeAsString(name);
    connection.send({
      'op': 'admissionFile',
      'id': id,
      'file': written.text,
      'name': written.name,
      'invitation': file.link.invitation,
      'words': tomSecretsIdentityWords(file.identity),
    });
  }

  /// `invite.import` (protocol.md 6.23): the admission answer `file` with
  /// the code typed again; the realm's primary written under `password`
  /// and added under the name its request gave.
  Future<void> _importAdmission(
    int id,
    String op,
    Map<String, Object?> m,
  ) async {
    final text = _text(m, 'file');
    final code = (await _secret(op, m, 'code', required: true))!;
    final password = (await _secret(op, m, 'password', required: true))!;
    final data = service.config.bootstrap.dataDirectory;
    final pending = tomSecretsPendingInvitations(data);
    final named = m['invitation'];
    if (named != null && named is! String) {
      throw const _RealmRefused(
        'malformed',
        'invitation is the invitation\'s id',
        'invitation',
      );
    }
    final invitation =
        named as String? ?? (pending.length == 1 ? pending.single : null);
    if (invitation == null || !pending.contains(invitation)) {
      throw _RealmRefused(
        'not_found',
        pending.isEmpty
            ? 'no admission request was written on this device'
            : 'name the invitation: ${pending.join(', ')}',
        'invitation',
        {'pending': pending},
      );
    }
    final nameFile = File(
      '${tomSecretsPendingAdmissions(data)}${Platform.pathSeparator}'
      '$invitation.realm-name',
    );
    final name = await nameFile.exists()
        ? (await nameFile.readAsString()).trim()
        : _text(m, 'name');
    await service._checkNewName(name);
    final address = _reachOf(m);
    final imported = await tomSecretsImportAdmissionAnswer(
      text: text,
      invitation: invitation,
      code: code,
      dataDirectory: data,
      address: address,
    );
    try {
      final answer = await _addInvitedRealm(
        name,
        imported.admission,
        password,
        address: address,
      );
      tomSecretsForgetPendingAdmission(data, invitation);
      if (await nameFile.exists()) await nameFile.delete();
      connection.send({'op': 'ok', 'id': id, ...answer});
    } finally {
      await imported.admission.server.close();
    }
  }
}

/// **[D]** Pairing into a realm and leaving one (protocol.md 6.15, 9.8).
extension _RealmPairing on TomSecretsService {
  /// The record of the server realm this realm's primary lives in, or null
  /// for a `github:` or `file:` primary.
  TomSecretsServerRealm? get _primaryServerRealm {
    final TomSecretsVaultLocator at;
    try {
      at = TomSecretsVaultLocator.parse(_primaryLocator);
    } on TomSecretsLocatorException {
      return null;
    }
    if (at is! TomSecretsTsmLocator) return null;
    for (final r in [
      ..._serverRealms.values,
      if (_vaults.primary case final primary?)
        ...TomSecretsServerRealms(primary.file).list(),
    ]) {
      if (r.realmLocator == at.repositoryIdentity) return r;
    }
    return null;
  }

  /// The server realm a pairing names (`pair.identity`): the server's
  /// public address, its pinned identity key, the client and realm, and
  /// where this device reaches it when not at its public address.
  TomSecretsPairingServerRealm? get _pairingServerRealm {
    final r = _primaryServerRealm;
    if (r == null) return null;
    return TomSecretsPairingServerRealm(
      address: r.address,
      identity: r.serverIdentity,
      client: r.client,
      realm: r.realm,
      reach: _tsmReach(Uri.parse(r.address))?.toString(),
    );
  }

  /// Runs [change] on the realm's device lists (and admin list) as a client
  /// admin: under the realm's own key first, else as this device.
  Future<T> _asStoreAdmin<T>(
    Future<T> Function(
      TomSecretsStoreClient client,
      TomSecretsStoreClientSession session,
    )
    change,
  ) async {
    final tsm = _tsm;
    if (tsm == null) throw StateError('this service opens no tsm: vaults');
    try {
      return await tsm.withRealmSession(_primaryLocator, change);
    } on Object catch (first) {
      log.info('store_admin_retry', {'reason': '$first'.split('\n').first});
      return tsm.withRealmSession(_primaryLocator, change, asDevice: true);
    }
  }

  /// Lists [device]'s own store keys [keys] in every device list of the
  /// realm's server realm, and in the client's admin list when [admin]
  /// (protocol.md 9.8): the server then serves it as a device of the same
  /// client. Answers the device lists written; 0 for a realm that is no
  /// server realm.
  Future<int> _listStoreDevice(
    String device,
    TomSecretsPairingStoreKeys keys, {
    required bool admin,
  }) async {
    if (_primaryServerRealm == null) return 0;
    final entry = <String, Object?>{
      'device': device,
      'role': 'approver',
      'access': 'write',
      'approverKey': keys.approverKey.toJson(),
      'approverKeyId': keys.approverKey.keyId,
      'slotKey': keys.slotKey,
      'slotKeyId': TomSecretsSlotPublicKey.fromBase64(keys.slotKey).keyIdHex,
    };
    final written = await _changeStoreLists(
      (devices) => [
        for (final d in devices)
          if (d['device'] != device) d,
        entry,
      ],
      admins: admin
          ? (admins) => [
              for (final a in admins)
                if (a['device'] != device) a,
              {
                'device': device,
                'approverKey': keys.approverKey.toJson(),
                'approverKeyId': keys.approverKey.keyId,
              },
            ]
          : null,
    );
    log.info('store_device_listed', {'lists': written, 'admin': admin});
    return written;
  }

  /// Takes [device] out of every device list of the realm's server realm
  /// and out of the client's admin list (a revocation, protocol.md 9.8):
  /// the server refuses it from then on. Answers the device lists written.
  Future<int> _unlistStoreDevice(String device) async {
    if (_primaryServerRealm == null) return 0;
    final written = await _changeStoreLists(
      (devices) => [
        for (final d in devices)
          if (d['device'] != device) d,
      ],
      admins: (admins) {
        final rest = [
          for (final a in admins)
            if (a['device'] != device) a,
        ];
        // An admin list never becomes empty (protocol.md 6.17).
        return rest.isEmpty ? admins : rest;
      },
    );
    log.info('store_device_unlisted', {'lists': written});
    return written;
  }

  /// Writes every device list of the realm's server realm that [change]
  /// changes (one version up), and the admin list that [admins] changes.
  Future<int> _changeStoreLists(
    List<Map<String, Object?>> Function(List<Map<String, Object?>> devices)
    change, {
    List<Map<String, Object?>> Function(List<Map<String, Object?>> admins)?
    admins,
  }) => _asStoreAdmin((client, session) async {
    final got = await client.deviceLists(session);
    String canonical(Object? v) => jsonEncode(v);
    var written = 0;
    for (final l in (got['lists'] as List? ?? const [])) {
      if (l is! Map) continue;
      final list = l.cast<String, Object?>();
      final vault = list['vault'];
      if (vault is! String) continue;
      final devices = [
        for (final d in (list['devices'] as List? ?? const []))
          if (d is Map) d.cast<String, Object?>(),
      ];
      final next = change(devices);
      if (canonical(next) == canonical(devices)) continue;
      await client.setDevices(
        session,
        vault: vault,
        devices: next,
        version: (int.tryParse('${list['version']}') ?? 0) + 1,
      );
      written++;
    }
    if (admins != null) {
      final held = (got['admins'] as Map?)?.cast<String, Object?>();
      final list = [
        for (final a in (held?['admins'] as List? ?? const []))
          if (a is Map) a.cast<String, Object?>(),
      ];
      final next = admins(list);
      if (canonical(next) != canonical(list)) {
        await client.setAdmins(
          session,
          admins: next,
          version: (int.tryParse('${held?['version']}') ?? 0) + 1,
        );
      }
    }
    return written;
  });

  /// `realm.leave` on this realm's engine (protocol.md 6.15): its own
  /// revocation written into the realm's primary, approved by itself only,
  /// so it is a revocation waiting for another device's approval (the
  /// realm's approvers see it and revoke the record); on a server realm the
  /// device then takes itself off the device lists where it may.
  Future<void> _requestOwnRevocation() async {
    final trust = _trust;
    final primary = _vaults.primary;
    if (trust == null || primary == null) return;
    final self = trust.device;
    // The record another device wrote after the pairing is read first.
    try {
      await refresh(force: true, primaryNow: true);
    } on Object catch (e) {
      log.info('realm_leave_refresh_failed', {
        'reason': '$e'.split('\n').first,
      });
    }
    final records = TomSecretsDeviceRecords((_vaults.primary ?? primary).file);
    if (records.byDevice(self) != null) {
      final approval = await tomSecretsApproveDeviceChange(
        tomSecretsDeviceChange(
          action: TomSecretsDeviceChangeAction.revoke,
          device: self,
          preparedBy: self,
          created: now,
        ),
        approver: self,
        key: await trust.approverKey(),
        by: TomSecretsDeviceChangeBy.device,
        realm: realmUid,
      );
      records.revoke(self, now, approval: approval);
      await savePrimary();
      log.info('realm_leave_requested', {'device': self});
    }
    try {
      await _unlistStoreDevice(self);
    } on Object catch (e) {
      // Not a client admin: the approvers' revocation takes it off.
      log.info('realm_leave_unlist_skipped', {
        'reason': '$e'.split('\n').first,
      });
    }
  }
}
