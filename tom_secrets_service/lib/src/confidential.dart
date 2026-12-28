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

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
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

/// What a guest under Azure's paravisor adds to its HCL report: the vTPM
/// quote under its attestation key ([tpmQuote], [tpmSignature]), the PCR
/// values it covers ([pcrs], 32 bytes each in its order), and on TDX the
/// quote Azure's instance metadata service made of the TD report
/// ([tdxQuote]).
final class TomSecretsAzureVtpmEvidence {
  /// The parts.
  const TomSecretsAzureVtpmEvidence({
    required this.tpmQuote,
    required this.tpmSignature,
    required this.pcrs,
    this.tdxQuote,
  });

  /// The TPMS_ATTEST the attestation key signed.
  final Uint8List tpmQuote;

  /// Its signature.
  final Uint8List tpmSignature;

  /// The PCR values.
  final Uint8List pcrs;

  /// TDX: the quote of the TD report.
  final Uint8List? tdxQuote;

  /// As a `release_needed` message carries it (`azure`).
  Map<String, Object?> toJson() => {
    'tpmQuote': base64.encode(tpmQuote),
    'tpmSignature': base64.encode(tpmSignature),
    'pcrs': base64.encode(pcrs),
    if (tdxQuote case final q?) 'tdxQuote': base64.encode(q),
  };

  /// From [toJson]. Throws [TomSecretsConfidentialRefused] (`format`).
  static TomSecretsAzureVtpmEvidence fromJson(Object? json) {
    try {
      final m = json! as Map;
      return TomSecretsAzureVtpmEvidence(
        tpmQuote: base64.decode(m['tpmQuote'] as String),
        tpmSignature: base64.decode(m['tpmSignature'] as String),
        pcrs: base64.decode(m['pcrs'] as String),
        tdxQuote: m['tdxQuote'] == null
            ? null
            : base64.decode(m['tdxQuote'] as String),
      );
    } on Object {
      throw const TomSecretsConfidentialRefused(
        'format',
        'Azure evidence names its vTPM quote, signature and PCRs',
      );
    }
  }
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
  }) : states = states ?? TomSecretsLinkStates();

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
      });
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

/// The approver's check of a `release_needed` message [m] from [host] over
/// [session], against [expectation] (null: none written): the evidence,
/// the expected measurement and version, then the platform against AMD's
/// ([kds]) or Intel's ([pcs]) collateral under the expectation's TCB
/// policy. Answers the slot secret sealed to the guest's key with the state
/// it matched and what the collateral said, or throws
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
  final secret = expectation?.slotSecret;
  if (expectation == null || secret == null) {
    throw const TomSecretsConfidentialRefused(
      'expectation',
      'its key file holds no escrowed slot key: no confidential release '
          'was set up for it',
    );
  }
  final platform = TomSecretsConfidentialPlatform.of(m['platform'] as String?);
  if (platform != expectation.platform) {
    throw TomSecretsConfidentialRefused(
      'platform',
      'its approvers expect ${expectation.platform.id}, it sent '
          '${m['platform']}',
    );
  }
  final recipient = m['recipient'];
  final version = m['version'];
  final evidenceText = m['evidence'];
  if (recipient is! String || version is! String || evidenceText is! String) {
    throw const TomSecretsConfidentialRefused(
      'format',
      'a release request names evidence, recipient and version',
    );
  }
  final evidence = base64.decode(evidenceText);
  final given = {
    for (final MapEntry(:key, :value)
        in ((m['certificates'] as Map?) ?? const {}).entries)
      '$key': base64.decode('$value'),
  };
  // On Azure the evidence is the vTPM's HCL report: its hardware report is
  // checked as on any SEV-SNP or TDX guest, then the HCL and the vTPM quote.
  final hcl = platform!.isAzure
      ? TomSecretsAzureHclReport.parse(evidence)
      : null;
  final azure = platform.isAzure
      ? TomSecretsAzureVtpmEvidence.fromJson(m['azure'])
      : null;
  final snpReport = hcl?.hardwareReport ?? evidence;
  final TomSecretsConfidentialReport hardware;
  switch (platform.hardware) {
    case TomSecretsConfidentialPlatform.sevSnp:
      hardware = await _verifySnp(
        snpReport,
        given,
        now: now,
        kds: kds,
        trustedArks: trustedArks,
      );
    default:
      final quote = platform.isAzure ? azure!.tdxQuote : evidence;
      if (quote == null) {
        throw const TomSecretsConfidentialRefused(
          'format',
          'Azure TDX evidence names the quote of its TD report',
        );
      }
      hardware = tomSecretsVerifyTdxQuote(
        quote,
        now: now,
        trustedRoots: trustedTdxRoots,
      );
  }
  final report = hcl == null
      ? hardware
      : tomSecretsCheckAzureEvidence(
          hcl: hcl,
          hardware: hardware,
          tpmQuote: azure!.tpmQuote,
          tpmSignature: azure.tpmSignature,
          pcrs: azure.pcrs,
        );
  final state = tomSecretsCheckConfidentialRelease(
    report,
    reportData: tomSecretsConfidentialReportData(
      handshakeHash: session.handshakeHash,
      recipient: recipient,
      version: version,
    ),
    version: version,
    expected: expectation.expected,
    hostData: expectation.hostData,
  );
  final tcb = switch (report.platform.hardware) {
    TomSecretsConfidentialPlatform.sevSnp =>
      tomSecretsCheckConfidentialCollateral(
        report,
        now: now,
        policy: expectation.tcb,
        amdCrl: await _orNull(
          kds.crl(report.product ?? 'Milan', kind: _snpSigningKey(snpReport)),
        ),
      ),
    _ => tomSecretsCheckConfidentialCollateral(
      report,
      now: now,
      policy: expectation.tcb,
      tdx: await pcs.collateral(report),
      trustedTdxRoots: trustedTdxRoots,
    ),
  };
  final TomSecretsAgeRecipient to;
  try {
    to = TomSecretsAgeRecipient.parse(recipient);
  } on Object {
    throw const TomSecretsConfidentialRefused('format', 'the recipient');
  }
  final sealed = await tomSecretsAgeEncrypt(secret, [to]);
  return (sealed: sealed, state: state, report: report, tcb: tcb);
}

/// The kind of key that signed a SEV-SNP [report] (its signer info's
/// bits 2 to 4): `vlek` the cloud's, else `vcek` the chip's.
String _snpSigningKey(Uint8List report) =>
    (ByteData.sublistView(report).getUint32(0x48, Endian.little) >> 2) & 7 == 1
    ? 'vlek'
    : 'vcek';

/// [f]'s value, or null when it fails: collateral that could not be had is
/// named by the check, not thrown.
Future<T?> _orNull<T>(Future<T> f) async {
  try {
    return await f;
  } on Object {
    return null;
  }
}

/// How long fetched collateral is kept before it is asked again.
const Duration tomSecretsCollateralKeptFor = Duration(hours: 1);

/// A GET of [uri] with [client] (or one of its own): the body and the
/// headers; throws [HttpException] for an answer that is not 200.
Future<({Uint8List body, HttpHeaders headers})> _fetch(
  HttpClient? client,
  Uri uri,
) async {
  final c = client ?? HttpClient();
  try {
    final request = await c.getUrl(uri);
    final response = await request.close().timeout(const Duration(seconds: 20));
    final body = BytesBuilder(copy: false);
    await response.forEach(body.add);
    if (response.statusCode != 200) {
      throw HttpException('${response.statusCode} for ${uri.path}');
    }
    return (body: body.takeBytes(), headers: response.headers);
  } finally {
    if (client == null) c.close();
  }
}

Future<TomSecretsConfidentialReport> _verifySnp(
  Uint8List evidence,
  Map<String, Uint8List> given, {
  required DateTime now,
  required TomSecretsAmdKds kds,
  required Map<String, String> trustedArks,
}) async {
  final leaf = given['vlek'] ?? given['vcek'];
  final chain = [?given['ask'], ?given['ark']];
  if (leaf != null && chain.length == 2) {
    return tomSecretsVerifySevSnpReport(
      evidence,
      certificates: [leaf, ...chain],
      now: now,
      trustedArks: trustedArks,
    );
  }
  // What the guest did not hand over, from AMD's key distribution service:
  // the product from the report, else each in turn.
  final named = tomSecretsSevSnpProduct(evidence);
  TomSecretsConfidentialRefused? last;
  for (final product in [
    ?named,
    if (named == null) ...['Milan', 'Genoa', 'Turin'],
  ]) {
    try {
      final vcek = leaf ?? await kds.vcek(evidence, product);
      if (vcek == null) continue;
      final kind = given['vlek'] != null ? 'vlek' : 'vcek';
      return tomSecretsVerifySevSnpReport(
        evidence,
        certificates: [
          vcek,
          ...await kds.chain(product, kind: kind),
        ],
        now: now,
        trustedArks: trustedArks,
      );
    } on TomSecretsConfidentialRefused catch (e) {
      last = e;
    } on Object catch (e) {
      last = TomSecretsConfidentialRefused(
        'chain',
        'AMD\'s key distribution service did not answer: $e',
      );
    }
  }
  throw last ??
      const TomSecretsConfidentialRefused('chain', 'no VCEK for this report');
}

/// AMD's key distribution service (KDS): a VCEK by chip and TCB, and the
/// ASK and ARK of a product, kept per path for the process; a product's
/// revocation list, kept for [tomSecretsCollateralKeptFor].
final class TomSecretsAmdKds {
  /// The service at [base] (default AMD's); a revocation list kept for
  /// [keptFor].
  TomSecretsAmdKds({
    Uri? base,
    HttpClient? client,
    this.keptFor = tomSecretsCollateralKeptFor,
  }) : base = base ?? Uri.parse('https://kdsintf.amd.com'),
       _client = client; // ignore: prefer_initializing_formals

  /// How long a revocation list is kept.
  final Duration keptFor;

  /// Where it is.
  final Uri base;

  final HttpClient? _client;
  final Map<String, Uint8List> _cache = {};
  final Map<String, ({Uint8List body, DateTime at})> _crls = {};

  /// The VCEK (DER) of [report] for [product], or null for a report a VCEK
  /// does not sign.
  Future<Uint8List?> vcek(Uint8List report, String product) async {
    final path = tomSecretsSevSnpVcekPath(report, product);
    return path == null ? null : _get(path);
  }

  /// The ASK (or ASVK for [kind] `vlek`) and ARK (DER) of [product].
  Future<List<Uint8List>> chain(String product, {String kind = 'vcek'}) async {
    final pem = utf8.decode(await _get('/$kind/v1/$product/cert_chain'));
    return [
      for (final m in RegExp(
        r'-----BEGIN CERTIFICATE-----([^-]+)-----END CERTIFICATE-----',
      ).allMatches(pem))
        base64.decode(m[1]!.replaceAll(RegExp(r'\s'), '')),
    ];
  }

  /// AMD's revocation list (DER) of [product]'s ASKs and VCEKs (or, for
  /// [kind] `vlek`, its ASVKs and VLEKs), signed by its ARK.
  Future<Uint8List> crl(String product, {String kind = 'vcek'}) async {
    final key = '$kind/$product';
    final kept = _crls[key];
    final now = DateTime.now();
    if (kept != null && now.difference(kept.at) < keptFor) {
      return kept.body;
    }
    final body = (await _fetch(
      _client,
      base.resolve('/$kind/v1/$product/crl'),
    )).body;
    _crls[key] = (body: body, at: now);
    return body;
  }

  Future<Uint8List> _get(String path) async {
    final kept = _cache[path];
    if (kept != null) return kept;
    return _cache[path] = (await _fetch(_client, base.resolve(path))).body;
  }
}

/// Intel's Provisioning Certification Service (PCS): the collateral of a
/// TDX quote (the TCB info of its FMSPC, the TD QE identity, the PCK CA's
/// revocation list) and the root CA's revocation list; each kept for
/// [tomSecretsCollateralKeptFor].
final class TomSecretsIntelPcs {
  /// The service at [base] (default Intel's), the root CA's list at
  /// [rootCrl]; what it answers kept for [keptFor].
  TomSecretsIntelPcs({
    Uri? base,
    Uri? rootCrl,
    HttpClient? client,
    this.keptFor = tomSecretsCollateralKeptFor,
  }) : base = base ?? Uri.parse('https://api.trustedservices.intel.com'),
       rootCrl =
           rootCrl ??
           Uri.parse(
             'https://certificates.trustedservices.intel.com/IntelSGXRootCA.der',
           ),
       _client = client; // ignore: prefer_initializing_formals

  /// Where it is.
  final Uri base;

  /// Where the root CA's revocation list is.
  final Uri rootCrl;

  /// How long an answer is kept.
  final Duration keptFor;

  final HttpClient? _client;
  final Map<Uri, ({Uint8List body, HttpHeaders headers, DateTime at})> _kept =
      {};

  /// The collateral of [report] (a checked TDX quote); a part that could not
  /// be had is null.
  Future<TomSecretsTdxCollateral> collateral(
    TomSecretsConfidentialReport report,
  ) async {
    final pck = report.chain.isEmpty ? null : report.chain.first;
    final fmspc = pck == null ? null : tomSecretsPckFmspc(pck);
    final ca = pck != null && _contains(pck, ascii.encode('PCK Processor CA'))
        ? 'processor'
        : 'platform';
    final results = await Future.wait([
      fmspc == null
          ? Future.value(null)
          : _orNull(
              _get(base.resolve('/tdx/certification/v4/tcb?fmspc=$fmspc')),
            ),
      _orNull(_get(base.resolve('/tdx/certification/v4/qe/identity'))),
      _orNull(
        _get(base.resolve('/sgx/certification/v4/pckcrl?ca=$ca&encoding=der')),
      ),
      _orNull(_get(rootCrl)),
    ]);
    List<Uint8List> chain(
      ({Uint8List body, HttpHeaders headers})? r,
      String header,
    ) {
      final h = r?.headers.value(header);
      return h == null ? const [] : TomSecretsTdxCollateral.issuerChain(h);
    }

    final (tcb, qe, pckCrl, root) = (
      results[0],
      results[1],
      results[2],
      results[3],
    );
    return TomSecretsTdxCollateral(
      tcbInfo: tcb == null ? null : utf8.decode(tcb.body),
      tcbInfoChain: chain(tcb, 'TCB-Info-Issuer-Chain'),
      qeIdentity: qe == null ? null : utf8.decode(qe.body),
      qeIdentityChain: chain(qe, 'SGX-Enclave-Identity-Issuer-Chain'),
      pckCrl: pckCrl?.body,
      rootCrl: root?.body,
    );
  }

  Future<({Uint8List body, HttpHeaders headers})> _get(Uri uri) async {
    final now = DateTime.now();
    final kept = _kept[uri];
    if (kept != null && now.difference(kept.at) < keptFor) {
      return (body: kept.body, headers: kept.headers);
    }
    final r = await _fetch(_client, uri);
    _kept[uri] = (body: r.body, headers: r.headers, at: now);
    return r;
  }
}

/// The FMSPC (12 hex digits) a PCK certificate (DER) names in its SGX
/// extension (OID 1.2.840.113741.1.13.1.4, an OCTET STRING of 6 bytes), or
/// null.
String? tomSecretsPckFmspc(Uint8List pck) {
  const oid = [
    0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf8, 0x4d, 0x01, 0x0d, 0x01, 0x04, //
    0x04, 0x06,
  ];
  for (var i = 0; i + oid.length + 6 <= pck.length; i++) {
    var hit = true;
    for (var k = 0; k < oid.length && hit; k++) {
      hit = pck[i + k] == oid[k];
    }
    if (hit) {
      return [
        for (final b in pck.sublist(i + oid.length, i + oid.length + 6))
          b.toRadixString(16).padLeft(2, '0'),
      ].join();
    }
  }
  return null;
}

bool _contains(Uint8List haystack, List<int> needle) {
  for (var i = 0; i + needle.length <= haystack.length; i++) {
    var hit = true;
    for (var k = 0; k < needle.length && hit; k++) {
      hit = haystack[i + k] == needle[k];
    }
    if (hit) return true;
  }
  return false;
}
