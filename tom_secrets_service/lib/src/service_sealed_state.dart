// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

part of 'service.dart';

/// **[D]** Sealed state on a server group member (protocol.md 6.31):
/// `state.seal` seals this member's data directory into a store under a
/// cloud KMS key and keeps sealing it after each change, so a replacement
/// instance restores it at start (`tsm start --state-from`, the service
/// executable's restore mode) and continues as the same device.
///
/// Offered only where an approver turned it on for the member's group (the
/// group key file's policy, `sealedState: true`, set with an E4 policy):
/// whoever controls the instance role and the KMS key gets this device's
/// keys, which an E4 policy for that role grants anyway.
extension TomSecretsServiceSealedState on TomSecretsService {
  File get _sealedConfigFile => File(
    '${config.bootstrap.dataDirectory}${Platform.pathSeparator}'
    '$tomSecretsSealedStateConfigFile',
  );

  /// Whether the member's group allows sealed state: an approver's flag in
  /// its key file's policy.
  bool get sealedStateAllowed =>
      serverMode &&
      memberGroup != null &&
      _hostKeys?.policy?['sealedState'] == true;

  /// The sealed state's report for `status` (server mode), null when this
  /// member does not seal its state.
  Map<String, Object?>? get sealedStateStatus {
    final cfg = _readSealedConfig();
    if (cfg == null && _sealedReport.isEmpty) return null;
    return {
      'allowed': sealedStateAllowed,
      if (cfg != null) ...{'to': cfg['to'], 'store': cfg['store']},
      ..._sealedReport,
    };
  }

  Map<String, Object?>? _readSealedConfig() {
    try {
      final f = _sealedConfigFile;
      if (!f.existsSync()) return null;
      return (jsonDecode(f.readAsStringSync()) as Map).cast();
    } on Object {
      return null;
    }
  }

  /// `state.seal`: this member's state sealed into [store] under the KMS
  /// key [to] now, the place kept so the service seals it again after each
  /// change; [remove] stops it (the config deleted, the store left as it
  /// is). Answers the sealed file's size. Throws
  /// [TomSecretsSealedStateException]; refused (`sealed_state_off`) where the
  /// group does not allow it.
  Future<int?> sealStateTo({
    String? to,
    String? store,
    String? endpoint,
    bool remove = false,
  }) async {
    if (remove) {
      if (_sealedConfigFile.existsSync()) await _sealedConfigFile.delete();
      _sealTimer?.cancel();
      _sealTimer = null;
      _sealedReport = {};
      log.info('sealed_state', {'removed': true});
      return null;
    }
    if (!sealedStateAllowed) {
      throw const TomSecretsSealedStateException(
        'sealed_state_off',
        'sealed state is offered only to a member of a server group whose '
            'approvers turned it on (tsm groups policy <group> '
            '--sealed-state, with an enrollment policy)',
      );
    }
    final kms = TomSecretsStateKmsKey.parse(to ?? '');
    // Checked before anything is kept.
    TomSecretsStateStore.parse(store ?? '', environment: _cloudEnvironment);
    final cfg = {
      'to': '$kms',
      'store': store,
      'endpoint': ?endpoint,
      'member': config.host,
    };
    final size = await _sealOnce(cfg);
    await _sealedConfigFile.writeAsString('${jsonEncode(cfg)}\n');
    _startSealing();
    return size;
  }

  Map<String, String> get _cloudEnvironment =>
      config.workloadEnvironment ?? Platform.environment;

  Future<int> _sealOnce(Map<String, Object?> cfg) async {
    final endpoint = cfg['endpoint'] == null
        ? null
        : Uri.parse('${cfg['endpoint']}');
    final dir = config.bootstrap.dataDirectory;
    final digest = tomSecretsStateDigest(dir);
    final sealed = await tomSecretsSealState(
      dataDirectory: dir,
      member: '${cfg['member'] ?? config.host}',
      kms: TomSecretsStateKmsKey.parse('${cfg['to']}'),
      environment: _cloudEnvironment,
      endpoint: endpoint,
      now: now,
    );
    final store = '${cfg['store']}';
    await (config.stateStoreFor?.call(store) ??
            TomSecretsStateStore.parse(store, environment: _cloudEnvironment))
        .write(sealed);
    _sealedDigest = digest;
    _sealedReport = {
      'sealedAt': now.toUtc().toIso8601String(),
      'bytes': sealed.length,
    };
    log.info('sealed_state', {'store': cfg['store'], 'bytes': sealed.length});
    return sealed.length;
  }

  /// Seals again every [TomSecretsServiceConfig.sealedStateInterval] when
  /// the state changed since the last seal (debounced: a change seals at
  /// the next tick, not at every write), while the group allows it.
  void _startSealing() {
    _sealTimer?.cancel();
    if (_readSealedConfig() == null) return;
    _sealTimer = Timer.periodic(
      config.sealedStateInterval,
      (_) => unawaited(sealStateIfChanged()),
    );
  }

  /// One tick of [_startSealing]: sealed again when the state changed.
  /// Where the group no longer allows it, nothing is sealed and `status`
  /// says so.
  Future<void> sealStateIfChanged() async {
    final cfg = _readSealedConfig();
    if (cfg == null || _sealing) return;
    if (!sealedStateAllowed) {
      if (_sealedReport['error'] != 'sealed_state_off') {
        log.info('sealed_state', {'stopped': 'sealed_state_off'});
      }
      _sealedReport = {..._sealedReport, 'error': 'sealed_state_off'};
      return;
    }
    final digest = tomSecretsStateDigest(config.bootstrap.dataDirectory);
    if (digest == _sealedDigest) return;
    _sealing = true;
    try {
      await _sealOnce(cfg);
    } on Object catch (e) {
      final reason = e is TomSecretsSealedStateException ? e.reason : 'store';
      _sealedReport = {..._sealedReport, 'error': reason};
      log.info('sealed_state_failed', {
        'reason': reason,
        'error': e.runtimeType.toString(),
      });
    } finally {
      _sealing = false;
    }
  }
}
