// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A server on a confidential VM (AMD SEV-SNP, Intel TDX;
/// security.md, Measured key release, M2; protocol.md 6.11): its slot key
/// is kept at rest nowhere on the VM; an approver holds it in escrow (in
/// the server's key file) and releases it, at each start, only to an
/// attestation report of the expected launch measurement and service
/// version.
///
/// - **The guest** reads its evidence through configfs-tsm
///   (`/sys/kernel/config/tsm/report`, Linux 6.7 and later, root): the
///   report or quote binding 64 bytes of report data, and on SEV-SNP the
///   certificate table the host may hand over (`auxblob`).
/// - **The server**, before it opens its key file, waits for an approver on
///   its approval link (its address, or the relay its pairing agreed on):
///   per session it makes a report binding the session's handshake hash, a
///   one-time hybrid `age` key and its service version, sends it
///   (`release_needed`) and takes the slot secret sealed to that key
///   (`release_key`); a refusal (`release_refused`) is logged and it waits
///   for another approver until its time is up.
/// - **The approver** checks the evidence against AMD's or Intel's chain
///   (fetching a missing VCEK and chain from AMD's key distribution
///   service) and against what its key file expects, then seals the
///   escrowed slot secret to the guest's key.
library;

// The fetchers, the Azure evidence and the release check moved to
// tom_secrets_attestation (the tsm server releases too); kept in this
// package's API under the same names.
export 'package:tom_secrets_attestation/release.dart'
    show
        TomSecretsAmdKds,
        TomSecretsIntelPcs,
        TomSecretsAzureVtpmEvidence,
        tomSecretsPckFmspc,
        tomSecretsCollateralKeptFor,
        tomSecretsCheckConfidentialRequest,
        tomSecretsConfidentialServerBinding;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:tom_secrets_attestation/release.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secure_link/tom_secure_link.dart' show TomLinkPublicKey;

import 'link_server.dart';
import 'log.dart';
import 'relay_links.dart';

/// The evidence a guest hands an approver.
final class TomSecretsConfidentialEvidence {
  /// Evidence of [platform]: the report or quote, and SEV-SNP certificates
  /// by kind (`vcek`, `vlek`, `ask`, `ark`; DER).
  const TomSecretsConfidentialEvidence(
    this.platform,
    this.evidence, {
    this.certificates = const {},
    this.azure,
  });

  /// The platform.
  final TomSecretsConfidentialPlatform platform;

  /// The report (SEV-SNP) or quote (TDX); on Azure the vTPM's HCL report.
  final Uint8List evidence;

  /// The certificates the host handed over (SEV-SNP).
  final Map<String, Uint8List> certificates;

  /// On Azure: the vTPM quote and its PCRs, and on TDX the quote of the HCL
  /// report's TD report.
  final TomSecretsAzureVtpmEvidence? azure;
}

/// Where a guest's evidence comes from.
abstract interface class TomSecretsConfidentialGuest {
  /// Its platform.
  TomSecretsConfidentialPlatform get platform;

  /// Evidence binding [reportData] (64 bytes).
  Future<TomSecretsConfidentialEvidence> report(Uint8List reportData);
}

/// The configfs-tsm interface of a Linux guest (6.7 and later): one entry
/// under [root] per report, its `inblob` written, `outblob`, `provider`
/// and `auxblob` read, the entry removed.
final class TomSecretsConfigfsTsmGuest implements TomSecretsConfidentialGuest {
  TomSecretsConfigfsTsmGuest._(this.root, this.platform);

  /// The default report directory.
  static const String defaultRoot = '/sys/kernel/config/tsm/report';

  /// The report directory.
  final String root;

  @override
  final TomSecretsConfidentialPlatform platform;

  /// The guest of this machine, or null where configfs-tsm answers no
  /// SEV-SNP or TDX provider (not a confidential VM, or no access: it needs
  /// root).
  static Future<TomSecretsConfigfsTsmGuest?> detect({
    String root = defaultRoot,
  }) async {
    if (!Platform.isLinux || !Directory(root).existsSync()) return null;
    final probe = TomSecretsConfigfsTsmGuest._(
      root,
      TomSecretsConfidentialPlatform.sevSnp,
    );
    try {
      final entry = await probe._entry();
      try {
        final provider = File('${entry.path}/provider').readAsStringSync();
        final platform = _platformOf(provider.trim());
        return platform == null
            ? null
            : TomSecretsConfigfsTsmGuest._(root, platform);
      } finally {
        entry.deleteSync();
      }
    } on FileSystemException {
      return null;
    }
  }

  static TomSecretsConfidentialPlatform? _platformOf(String provider) =>
      switch (provider) {
        'sev_guest' => TomSecretsConfidentialPlatform.sevSnp,
        'tdx_guest' => TomSecretsConfidentialPlatform.tdx,
        _ => null,
      };

  Future<Directory> _entry() async {
    final name = 'tsm-${DateTime.now().microsecondsSinceEpoch}-$pid';
    return Directory('$root/$name').create();
  }

  @override
  Future<TomSecretsConfidentialEvidence> report(Uint8List reportData) async {
    final entry = await _entry();
    try {
      final before = File('${entry.path}/generation').readAsStringSync();
      File('${entry.path}/inblob').writeAsBytesSync(reportData);
      final out = File('${entry.path}/outblob').readAsBytesSync();
      final aux = File('${entry.path}/auxblob');
      final auxBytes = aux.existsSync() ? aux.readAsBytesSync() : Uint8List(0);
      final after = File('${entry.path}/generation').readAsStringSync();
      // Another writer of this entry between our write and read.
      if (int.parse(after.trim()) != int.parse(before.trim()) + 1) {
        throw const FileSystemException('the report entry was written twice');
      }
      return TomSecretsConfidentialEvidence(
        platform,
        out,
        certificates: auxBytes.isEmpty
            ? const {}
            : tomSecretsSevSnpCertificateTable(auxBytes),
      );
    } finally {
      entry.deleteSync();
    }
  }
}

/// Runs [executable] with [arguments] (a test passes its own).
typedef TomSecretsCommandRunner = Future<ProcessResult> Function(
  String executable,
  List<String> arguments,
);

/// A guest under Azure's paravisor (DCasv5/ECasv5 SEV-SNP, DCesv5/ECesv5
/// TDX): its evidence from the vTPM with tpm2-tools (`tpm2_nvread` the HCL
/// report at NV index 0x01400001, `tpm2_quote` of PCRs 0 to 23 under the
/// attestation key 0x81000003 with the binding's SHA-256 as qualifying
/// data) and from Azure's instance metadata service: the VCEK and AMD's
/// chain (SEV-SNP, best effort: an approver fetches them itself
/// otherwise), the quote of the TD report (TDX). Needs the TPM (the system
/// install's group) and the metadata service.
final class TomSecretsAzureVtpmGuest implements TomSecretsConfidentialGuest {
  TomSecretsAzureVtpmGuest._(this.platform, this._run, this.metadata);

  @override
  final TomSecretsConfidentialPlatform platform;

  final TomSecretsCommandRunner _run;

  /// Azure's instance metadata service.
  final Uri metadata;

  /// The PCRs quoted (SHA-256 bank).
  static const List<int> quotedPcrs = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, //
    12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
  ];

  /// The guest of this machine, or null where no vTPM holds an HCL report
  /// (not an Azure confidential VM, tpm2-tools missing, or no access to
  /// the TPM).
  static Future<TomSecretsAzureVtpmGuest?> detect({
    TomSecretsCommandRunner? run,
    Uri? metadata,
    String tpmDevice = '/dev/tpmrm0',
  }) async {
    if (run == null && (!Platform.isLinux || !File(tpmDevice).existsSync())) {
      return null;
    }
    final probe = TomSecretsAzureVtpmGuest._(
      TomSecretsConfidentialPlatform.azureSnp,
      run ?? Process.run,
      metadata ?? Uri.parse('http://169.254.169.254'),
    );
    try {
      final hcl = TomSecretsAzureHclReport.parse(await probe._hcl());
      return TomSecretsAzureVtpmGuest._(
        hcl.hardware == TomSecretsConfidentialPlatform.sevSnp
            ? TomSecretsConfidentialPlatform.azureSnp
            : TomSecretsConfidentialPlatform.azureTdx,
        probe._run,
        probe.metadata,
      );
    } on Object {
      return null;
    }
  }

  Future<Uint8List> _hcl() => _inTemp((dir) async {
    await _tool('tpm2_nvread', [
      '-C', 'o', '-o', '${dir.path}/hcl.bin', //
      '0x${tomSecretsAzureHclReportIndex.toRadixString(16).padLeft(8, '0')}',
    ]);
    return File('${dir.path}/hcl.bin').readAsBytesSync();
  });

  @override
  Future<TomSecretsConfidentialEvidence> report(Uint8List reportData) async {
    final hclBytes = await _hcl();
    final hcl = TomSecretsAzureHclReport.parse(hclBytes);
    final qualifying = crypto.sha256.convert(reportData).bytes;
    final quote = await _inTemp((dir) async {
      await _tool('tpm2_quote', [
        '-c', '0x${tomSecretsAzureAkHandle.toRadixString(16)}', //
        '-l', 'sha256:${quotedPcrs.join(',')}',
        '-q', qualifying.map((b) => b.toRadixString(16).padLeft(2, '0')).join(),
        '-m', '${dir.path}/quote.msg',
        '-s', '${dir.path}/quote.sig',
        '-o', '${dir.path}/quote.pcrs',
        '-F', 'values', '-f', 'plain', '-g', 'sha256',
      ]);
      return (
        message: File('${dir.path}/quote.msg').readAsBytesSync(),
        signature: File('${dir.path}/quote.sig').readAsBytesSync(),
        pcrs: File('${dir.path}/quote.pcrs').readAsBytesSync(),
      );
    });
    final snp = hcl.hardware == TomSecretsConfidentialPlatform.sevSnp;
    return TomSecretsConfidentialEvidence(
      platform,
      hclBytes,
      certificates: snp ? await _thimCertificates() : const {},
      azure: TomSecretsAzureVtpmEvidence(
        tpmQuote: quote.message,
        tpmSignature: quote.signature,
        pcrs: quote.pcrs,
        tdxQuote: snp ? null : await _tdQuote(hcl.hardwareReport),
      ),
    );
  }

  /// The quote Azure's instance metadata service makes of a TD report.
  Future<Uint8List> _tdQuote(Uint8List tdReport) async {
    final answer = await _metadataJson(
      '/acc/tdquote',
      body: {'report': base64Url.encode(tdReport).replaceAll('=', '')},
    );
    final quote = answer['quote'];
    if (quote is! String) {
      throw const FileSystemException('the metadata service made no TD quote');
    }
    return base64Url.decode(base64Url.normalize(quote));
  }

  /// The VCEK and AMD's chain from Azure's THIM, by kind; none when it does
  /// not answer (the approver then fetches them from AMD).
  Future<Map<String, Uint8List>> _thimCertificates() async {
    try {
      final answer = await _metadataJson('/metadata/THIM/amd/certification');
      List<Uint8List> pems(Object? text) => [
        for (final m in RegExp(
          r'-----BEGIN CERTIFICATE-----([^-]+)-----END CERTIFICATE-----',
        ).allMatches('${text ?? ''}'))
          base64.decode(m[1]!.replaceAll(RegExp(r'\s'), '')),
      ];
      final vcek = pems(answer['vcekCert']);
      final chain = pems(answer['certificateChain']);
      if (vcek.isEmpty || chain.length < 2) return const {};
      return {'vcek': vcek.first, 'ask': chain[0], 'ark': chain[1]};
    } on Object {
      return const {};
    }
  }

  Future<Map<String, Object?>> _metadataJson(
    String path, {
    Map<String, Object?>? body,
  }) async {
    final client = HttpClient();
    try {
      final uri = metadata.resolve(path);
      final request = body == null
          ? await client.getUrl(uri)
          : await client.postUrl(uri);
      request.headers
        ..set('Metadata', 'true')
        ..contentType = ContentType.json;
      if (body != null) request.write(jsonEncode(body));
      final response = await request.close().timeout(
        const Duration(seconds: 20),
      );
      final text = await utf8.decodeStream(response);
      if (response.statusCode != 200) {
        throw HttpException('${response.statusCode} for $path');
      }
      return (jsonDecode(text) as Map).cast();
    } finally {
      client.close();
    }
  }

  Future<void> _tool(String executable, List<String> arguments) async {
    final r = await _run(executable, arguments);
    if (r.exitCode != 0) {
      throw ProcessException(executable, arguments, '${r.stderr}', r.exitCode);
    }
  }

  /// [work] in a fresh private folder, removed after it.
  static Future<T> _inTemp<T>(Future<T> Function(Directory dir) work) async {
    final dir = await Directory.systemTemp.createTemp('tsm-vtpm-');
    try {
      return await work(dir);
    } finally {
      dir.deleteSync(recursive: true);
    }
  }
}

/// The confidential guest of this machine: configfs-tsm's (SEV-SNP or TDX
/// directly), else the vTPM's under Azure's paravisor; null on neither.
Future<TomSecretsConfidentialGuest?>
tomSecretsDetectConfidentialGuest() async =>
    await TomSecretsConfigfsTsmGuest.detect() ??
    await TomSecretsAzureVtpmGuest.detect();

/// The evidence as a `release_needed` message carries it.
Map<String, Object?> tomSecretsConfidentialEvidenceToJson(
  TomSecretsConfidentialEvidence e,
) => {
  'platform': e.platform.id,
  'evidence': base64.encode(e.evidence),
  if (e.certificates.isNotEmpty)
    'certificates': {
      for (final MapEntry(:key, :value) in e.certificates.entries)
        key: base64.encode(value),
    },
  if (e.azure case final a?) 'azure': a.toJson(),
};

/// What a server waits for at its start in confidential mode.
final class TomSecretsConfidentialRelease {
  /// The release for this server [host] with [trust], its evidence from
  /// [guest], announcing [version]; approvers come to [address] (the
  /// approval link's) and through their relay links ([relayFor]).
  TomSecretsConfidentialRelease({
    required this.trust,
    required this.host,
    required this.guest,
    required this.version,
    required this.log,
    this.address,
    this.relayFor,
    TomSecretsLinkStates? states,
    this.retry = const Duration(seconds: 5),
    this.server,
    this.serverAfter = const Duration(seconds: 30),
  }) : states = states ?? TomSecretsLinkStates();

  /// The tsm server that releases the slot key too, asked when no approver
  /// released it within [serverAfter] and again after each [serverAfter];
  /// null: approver devices only.
  final TomSecretsConfidentialServerAsk? server;

  /// How long approver devices are waited for before [server] is asked.
  final Duration serverAfter;

  /// The trust material (approvers, link keys).
  final TomSecretsTrust trust;

  /// This server.
  final String host;

  /// Its evidence.
  final TomSecretsConfidentialGuest guest;

  /// Its service version.
  final String version;

  /// The log.
  final TomSecretsLog log;

  /// The approval link's address, or null.
  final String? address;

  /// Builds a relay for the approvers with a relay link, or null.
  final TomSecretsLinkRelayFor? relayFor;

  /// The links' states.
  final TomSecretsLinkStates states;

  /// The relay channels' first pause.
  final Duration retry;

  /// The refusals met while waiting, newest last (`reason: message`).
  final List<String> refusals = [];

  /// The approver that released it.
  String? releasedBy;

  /// Waits up to [timeout] for an approver to release the slot secret.
  /// Throws [TimeoutException] (with the refusals met) when none did.
  Future<Uint8List> receive(Duration timeout) async {
    final released = Completer<Uint8List>();
    final key = await TomSecretsMemberKey.generate();
    final recipient = key.recipient.encoded;
    final sessions = <TomSecretsLinkSession>[];
    Future<void> onSession(TomSecretsLinkSession s, TomLinkPublicKey _) async {
      sessions.add(s);
      try {
        await _serve(s, recipient, key, released);
      } on Object catch (e) {
        log.info('confidential_session_failed', {
          'device': s.peerDevice,
          'error': e.runtimeType.toString(),
        });
        await s.close();
      }
    }

    TomSecretsLinkServer? server;
    TomSecretsRelayLinkHost? relays;
    try {
      if (address case final a?) {
        server = await TomSecretsLinkServer.start(
          address: a,
          trust: trust,
          host: host,
          onSession: (s, k) => unawaited(onSession(s, k)),
          log: log,
        );
      }
      if (relayFor case final build?) {
        relays = TomSecretsRelayLinkHost(
          trust: trust,
          host: host,
          onSession: (s, k) => unawaited(onSession(s, k)),
          relayFor: build,
          states: states,
          log: log,
          retry: retry,
        )..start();
      }
      log.info('confidential_waiting', {
        'platform': guest.platform.id,
        'address': ?server?.address,
        'releaseServer': ?this.server?.address,
      });
      if (this.server case final ask?) {
        unawaited(_askServer(ask, key, recipient, released));
      }
      return await released.future.timeout(timeout);
    } on TimeoutException {
      throw TimeoutException(
        refusals.isEmpty
            ? 'no approver released the slot key'
            : 'no approver released the slot key: ${refusals.last}',
        timeout,
      );
    } finally {
      await server?.close();
      await relays?.stop();
      for (final s in sessions) {
        await s.close();
      }
      key.dispose();
    }
  }

  /// Asks the tsm server [ask] after [serverAfter], and again after each
  /// [serverAfter], until the slot key is released.
  Future<void> _askServer(
    TomSecretsConfidentialServerAsk ask,
    TomSecretsMemberKey key,
    String recipient,
    Completer<Uint8List> released,
  ) async {
    while (!released.isCompleted) {
      await Future<void>.delayed(serverAfter);
      if (released.isCompleted) return;
      try {
        final secret = await ask.release(
          guest: guest,
          key: key,
          recipient: recipient,
          version: version,
        );
        releasedBy = 'tsm server ${ask.address}';
        log.info('confidential_released', {'server': ask.address});
        if (!released.isCompleted) released.complete(secret);
      } on TomSecretsConfidentialRefused catch (e) {
        refusals.add('${e.reason}: ${e.message}');
        log.info('confidential_refused', {
          'server': ask.address,
          'reason': e.reason,
          'message': e.message,
        });
      } on Object catch (e) {
        refusals.add('the tsm server ${ask.address}: $e');
        log.info('confidential_server_failed', {
          'server': ask.address,
          'error': e.runtimeType.toString(),
        });
      }
    }
  }

  Future<void> _serve(
    TomSecretsLinkSession s,
    String recipient,
    TomSecretsMemberKey key,
    Completer<Uint8List> released,
  ) async {
    if (released.isCompleted) {
      await s.close();
      return;
    }
    final evidence = await guest.report(
      tomSecretsConfidentialReportData(
        handshakeHash: s.handshakeHash,
        recipient: recipient,
        version: version,
      ),
    );
    final answer = Completer<Map<String, Object?>>();
    final sub = s.messages.listen(
      (m) {
        if ((m['op'] == 'release_key' || m['op'] == 'release_refused') &&
            !answer.isCompleted) {
          answer.complete(m);
        }
      },
      onDone: () {
        if (!answer.isCompleted) answer.complete({'op': 'closed'});
      },
    );
    try {
      await s.send({
        'op': 'release_needed',
        'host': host,
        ...tomSecretsConfidentialEvidenceToJson(evidence),
        'recipient': recipient,
        'version': version,
      });
      final m = await answer.future;
      switch (m['op']) {
        case 'release_key':
          final sealed = base64.decode('${m['sealed']}');
          final secret = await tomSecretsAgeDecrypt(sealed, [
            TomSecretsAgeHybridIdentity(key),
          ]);
          if (secret.length != 32) {
            throw const FormatException('a slot secret is 32 bytes');
          }
          releasedBy = s.peerDevice;
          log.info('confidential_released', {
            'device': s.peerDevice,
            'state': ?m['state'],
          });
          if (!released.isCompleted) released.complete(secret);
        case 'release_refused':
          final why = '${m['reason']}: ${m['message']}';
          refusals.add(why);
          log.info('confidential_refused', {
            'device': s.peerDevice,
            'reason': m['reason'],
            'message': m['message'],
          });
      }
    } finally {
      await sub.cancel();
    }
  }
}

/// The approver's check of a `release_needed` message [m] over [session]
/// (`tomSecretsCheckConfidentialRequest`, its evidence bound to the
/// session's handshake hash), against [expectation] (null: none written).
/// Answers the slot secret sealed to the guest's key with the state it
/// matched, the report and what the collateral said, or throws
/// [TomSecretsConfidentialRefused].
Future<
  ({
    Uint8List sealed,
    String state,
    TomSecretsConfidentialReport report,
    TomSecretsConfidentialTcb tcb,
  })
>
tomSecretsCheckReleaseRequest(
  Map<String, Object?> m, {
  required TomSecretsLinkSession session,
  required TomSecretsConfidentialExpectation? expectation,
  required DateTime now,
  required TomSecretsAmdKds kds,
  required TomSecretsIntelPcs pcs,
  Map<String, String> trustedArks = tomSecretsAmdArkFingerprints,
  Set<String> trustedTdxRoots = const {tomSecretsIntelSgxRootFingerprint},
}) async {
  final checked = await tomSecretsCheckConfidentialRequest(
    m,
    handshakeHash: session.handshakeHash,
    expectation: expectation,
    now: now,
    kds: kds,
    pcs: pcs,
    trustedArks: trustedArks,
    trustedTdxRoots: trustedTdxRoots,
  );
  final sealed = await tomSecretsAgeEncrypt(expectation!.slotSecret!, [
    checked.recipient,
  ]);
  return (
    sealed: sealed,
    state: checked.state,
    report: checked.report,
    tcb: checked.tcb,
  );
}

/// **[D]** A confidential server's request to the tsm server that releases
/// its slot key too (protocol.md 6.11): a single-use challenge
/// (`POST /v1/confidential/challenge`), evidence binding it with the
/// server's fingerprint ([tomSecretsConfidentialServerBinding]), the release
/// request (`POST /v1/confidential/release`) naming its [client], [realm]
/// and [host]; the answer, the slot key sealed to the one-time key, opened.
final class TomSecretsConfidentialServerAsk {
  /// Asks the server at [address] (its base URL) for [host]'s escrow in
  /// [client]'s [realm].
  TomSecretsConfidentialServerAsk({
    required this.address,
    required this.client,
    required this.realm,
    required this.host,
    HttpClient? httpClient,
  }) : _http = httpClient;

  /// The server's base URL.
  final String address;

  /// The client the escrow is kept for.
  final String client;

  /// Its realm.
  final String realm;

  /// This server.
  final String host;

  final HttpClient? _http;

  /// The ask read from what the key file names (`releaseServer`): null when
  /// it names none.
  static TomSecretsConfidentialServerAsk? of(
    Map<String, Object?>? server, {
    required String host,
  }) {
    final address = server?['address'];
    final client = server?['client'];
    final realm = server?['realm'];
    if (address is! String || client is! String || realm is! String) {
      return null;
    }
    return TomSecretsConfidentialServerAsk(
      address: address,
      client: client,
      realm: realm,
      host: host,
    );
  }

  /// The slot secret the server releases to [guest]'s evidence, sealed to
  /// [key] ([recipient]). Throws [TomSecretsConfidentialRefused] with the
  /// server's reason when it refuses.
  Future<Uint8List> release({
    required TomSecretsConfidentialGuest guest,
    required TomSecretsMemberKey key,
    required String recipient,
    required String version,
  }) async {
    final challenge = await _post('/v1/confidential/challenge', const {
      'op': 'confidential.challenge',
    });
    final server = challenge['server'];
    final nonce = challenge['nonce'];
    if (server is! String || nonce is! String) {
      throw const FormatException('the server answered no challenge');
    }
    final evidence = await guest.report(
      tomSecretsConfidentialReportData(
        handshakeHash: tomSecretsConfidentialServerBinding(
          server: server,
          nonce: base64Url.decode(base64Url.normalize(nonce)),
        ),
        recipient: recipient,
        version: version,
      ),
    );
    final answer = await _post('/v1/confidential/release', {
      'op': 'confidential.release',
      'client': client,
      'realm': realm,
      'host': host,
      'nonce': nonce,
      ...tomSecretsConfidentialEvidenceToJson(evidence),
      'recipient': recipient,
      'version': version,
    });
    final sealed = answer['sealed'];
    if (sealed is! String) {
      throw const FormatException('the server answered no sealed key');
    }
    final secret = await tomSecretsAgeDecrypt(base64.decode(sealed), [
      TomSecretsAgeHybridIdentity(key),
    ]);
    if (secret.length != 32) {
      throw const FormatException('a slot secret is 32 bytes');
    }
    return secret;
  }

  Future<Map<String, Object?>> _post(
    String path,
    Map<String, Object?> body,
  ) async {
    final client = _http ?? HttpClient();
    try {
      final request = await client.postUrl(Uri.parse(address).resolve(path));
      request.headers.contentType = ContentType.json;
      request.write(jsonEncode(body));
      final response = await request.close().timeout(
        const Duration(seconds: 60),
      );
      final text = await utf8.decodeStream(response);
      final json = text.isEmpty
          ? const <String, Object?>{}
          : (jsonDecode(text) as Map).cast<String, Object?>();
      if (response.statusCode == 403 && json['kind'] == 'denied') {
        throw TomSecretsConfidentialRefused(
          '${(json['details'] as Map?)?['reason'] ?? 'denied'}',
          '${json['message'] ?? 'refused'}',
        );
      }
      if (response.statusCode != 200) {
        throw HttpException(
          '${response.statusCode} for $path: ${json['message'] ?? text}',
        );
      }
      return json;
    } finally {
      if (_http == null) client.close();
    }
  }
}
