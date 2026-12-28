// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The evidence of a confidential VM (security.md, Measured key
/// release, M2; protocol.md 6.11): an AMD SEV-SNP attestation report and an
/// Intel TDX quote, checked as an approver checks them before it releases
/// a server's slot key.
///
/// - **SEV-SNP:** the report (1,184 bytes, version 2 or later) signed with
///   ECDSA P-384 by the chip's VCEK (or the cloud's VLEK), whose
///   certificate AMD's ASK (ASVK) signed and its ARK signed that, both with
///   RSASSA-PSS; the ARK pinned per product (Milan, Genoa, Turin). A VCEK
///   names the chip (`hwID`) and the TCB it was issued for, which must be
///   the report's.
/// - **TDX:** a quote of version 4 or 5 (ECDSA P-256 attestation key): the
///   quote signed by the attestation key, the Quoting Enclave's report
///   signed by the PCK certificate and binding the attestation key, the
///   PCK chain up to the pinned Intel SGX Root CA.
///
/// Both refuse a debug guest. What the report measures is answered as a
/// state (`measurement:<hex>`, `mrtd:<hex> rtmr0:<hex> ...`), compared with
/// the approvers' expectation by [tomSecretsCheckConfidentialRelease]; the
/// report data binds the release to the approval link's session, the
/// guest's one-time key and the service version ([tomSecretsConfidentialReportData]).
///
/// The TCB's status against AMD's and Intel's current collateral
/// (revocation lists, TCB info, the QE identity) is checked by
/// `tomSecretsCheckConfidentialCollateral` (`confidential_collateral.dart`)
/// on what these checks answer.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

import 'x509.dart';

/// A confidential VM's platform.
enum TomSecretsConfidentialPlatform {
  /// AMD SEV-SNP.
  sevSnp('sev-snp'),

  /// Intel TDX.
  tdx('tdx'),

  /// AMD SEV-SNP under Azure's paravisor: the report in the vTPM's HCL
  /// report, the guest's state in the vTPM's PCRs (`confidential_azure.dart`).
  azureSnp('azure-snp'),

  /// Intel TDX under Azure's paravisor.
  azureTdx('azure-tdx');

  const TomSecretsConfidentialPlatform(this.id);

  /// The wire name.
  final String id;

  /// Whether the guest runs under Azure's paravisor.
  bool get isAzure => this == azureSnp || this == azureTdx;

  /// The hardware it runs on: SEV-SNP or TDX.
  TomSecretsConfidentialPlatform get hardware => switch (this) {
    sevSnp || azureSnp => sevSnp,
    tdx || azureTdx => tdx,
  };

  /// The platform named [id], or null.
  static TomSecretsConfidentialPlatform? of(String? id) =>
      values.where((p) => p.id == id).firstOrNull;
}

/// Why evidence or a release is refused (`reason`): `format`, `signature`,
/// `chain`, `debug`, `tcb`, `chip`, `binding`, `measurement`, `version`,
/// `host_data`, `platform`, `expectation`, `revoked`, `collateral`.
final class TomSecretsConfidentialRefused implements Exception {
  /// A refusal.
  const TomSecretsConfidentialRefused(this.reason, this.message);

  /// The reason.
  final String reason;

  /// What is wrong.
  final String message;

  @override
  String toString() => 'TomSecretsConfidentialRefused($reason): $message';
}

/// What a checked report or quote says.
final class TomSecretsConfidentialReport {
  /// A report.
  TomSecretsConfidentialReport({
    required this.platform,
    required this.measurements,
    required this.reportData,
    required this.debug,
    this.hostData,
    this.chip,
    this.product,
    this.chain = const [],
    this.reportedTcb,
    this.teeTcbSvn,
    this.mrSignerSeam,
    this.seamAttributes,
    this.qeReport,
  });

  /// Its platform.
  final TomSecretsConfidentialPlatform platform;

  /// What it measures, in order: SEV-SNP `measurement`; TDX `mrtd`,
  /// `rtmr0`, `rtmr1`, `rtmr2`, `rtmr3`.
  final Map<String, Uint8List> measurements;

  /// The 64 bytes the guest bound into it.
  final Uint8List reportData;

  /// Whether the guest may be debugged (refused by the checks).
  final bool debug;

  /// What its launcher set: SEV-SNP `host_data` (32 bytes), TDX
  /// `mrconfigid` (48 bytes).
  final Uint8List? hostData;

  /// SEV-SNP: the chip id (hex), when not masked.
  final String? chip;

  /// SEV-SNP: the product of its chain (`Milan`, `Genoa`, `Turin`).
  final String? product;

  /// The certificates (DER) it was checked with, the signing key's first
  /// and the root last: SEV-SNP the VCEK (or VLEK), ASK (or ASVK) and ARK;
  /// TDX the PCK certificate, its CAs and the root.
  final List<Uint8List> chain;

  /// SEV-SNP: the TCB it reports, by component (`bl`, `tee`, `snp`,
  /// `ucode`, and on Turin `fmc`).
  final Map<String, int>? reportedTcb;

  /// TDX: the TDX module's TEE_TCB_SVN (16 bytes; byte 0 its SVN, byte 1
  /// its major version).
  final Uint8List? teeTcbSvn;

  /// TDX: the signer of the TDX module (48 bytes).
  final Uint8List? mrSignerSeam;

  /// TDX: the TDX module's attributes (8 bytes).
  final Uint8List? seamAttributes;

  /// TDX: the Quoting Enclave's report (384 bytes).
  final Uint8List? qeReport;

  /// Its launch measurement as a state: SEV-SNP `measurement:<hex>`, TDX
  /// `mrtd:<hex> rtmr0:<hex> rtmr1:<hex> rtmr2:<hex>` (RTMR3 is extended at
  /// run time, never expected).
  String get state => tomSecretsConfidentialState({
    for (final MapEntry(:key, :value) in measurements.entries)
      if (key != 'rtmr3') key: value,
  });
}

/// The measurement names of a state, in order.
const List<String> _stateNames = [
  'measurement',
  'mrtd',
  'rtmr0',
  'rtmr1',
  'rtmr2',
  'rtmr3',
];

/// A state's text: `name:<hex>` pairs in [_stateNames]' order, then the
/// vTPM's PCRs (`pcr0` to `pcr23`, SHA-256) by index.
String tomSecretsConfidentialState(Map<String, List<int>> measurements) => [
  for (final n in _stateNames)
    if (measurements[n] case final v?) '$n:${_hex(v)}',
  for (var i = 0; i < 24; i++)
    if (measurements['pcr$i'] case final v?) 'pcr$i:${_hex(v)}',
].join(' ');

const String _pcr = r'pcr([0-9]|1[0-9]|2[0-3]):[0-9a-f]{64}';

/// The pattern of a confidential release's state: SEV-SNP `measurement`,
/// TDX `mrtd` with any of `rtmr0` to `rtmr2`; on Azure the vTPM's PCRs
/// (`pcr<n>:<64 hex>`, SHA-256), after the paravisor's `measurement` or
/// `mrtd` when it names them.
final RegExp tomSecretsConfidentialStatePattern = RegExp(
  '^((measurement:[0-9a-f]{96}|mrtd:[0-9a-f]{96}( rtmr[0-2]:[0-9a-f]{96})*)'
  '( $_pcr)*|$_pcr( $_pcr)*)\$',
);

/// Whether [state] is one of [platform]'s: SEV-SNP a `measurement` and no
/// PCR, TDX an `mrtd` and no PCR, Azure at least one PCR and, if any,
/// the paravisor's measurement of its hardware.
bool tomSecretsConfidentialStateFits(
  String state,
  TomSecretsConfidentialPlatform platform,
) {
  if (!tomSecretsConfidentialStatePattern.hasMatch(state)) return false;
  final pcrs = state.contains('pcr');
  final snp = state.startsWith('measurement:');
  final tdx = state.startsWith('mrtd:');
  return switch (platform) {
    TomSecretsConfidentialPlatform.sevSnp => snp && !pcrs,
    TomSecretsConfidentialPlatform.tdx => tdx && !pcrs,
    TomSecretsConfidentialPlatform.azureSnp => pcrs && !tdx,
    TomSecretsConfidentialPlatform.azureTdx => pcrs && !snp,
  };
}

/// The measurements of [state]. Throws [FormatException].
Map<String, Uint8List> tomSecretsConfidentialMeasurementsOf(String state) {
  if (!tomSecretsConfidentialStatePattern.hasMatch(state)) {
    throw FormatException('not a confidential state: $state');
  }
  final out = <String, Uint8List>{};
  for (final part in state.split(' ')) {
    final at = part.indexOf(':');
    final name = part.substring(0, at);
    if (out.containsKey(name)) throw FormatException('$name twice');
    out[name] = _bytes(part.substring(at + 1));
  }
  return out;
}

/// The platform a state names without PCRs (SEV-SNP or TDX); a state of
/// PCRs fits both Azure platforms ([tomSecretsConfidentialStateFits]).
TomSecretsConfidentialPlatform tomSecretsConfidentialPlatformOf(String state) =>
    state.startsWith('measurement:')
    ? TomSecretsConfidentialPlatform.sevSnp
    : TomSecretsConfidentialPlatform.tdx;

/// The 64 bytes a guest binds into its report for a release: SHA-512 of
/// `lps("tsm-cvm-release-v1")`, the approval link's [handshakeHash], the
/// guest's one-time [recipient] (an `age` recipient) and the service
/// [version], each length-prefixed. A report of another session, key or
/// version does not match.
Uint8List tomSecretsConfidentialReportData({
  required List<int> handshakeHash,
  required String recipient,
  required String version,
}) {
  final out = BytesBuilder();
  void lps(List<int> b) {
    out
      ..add([
        (b.length >> 24) & 0xff,
        (b.length >> 16) & 0xff,
        (b.length >> 8) & 0xff,
        b.length & 0xff,
      ])
      ..add(b);
  }

  lps(utf8.encode('tsm-cvm-release-v1'));
  lps(handshakeHash);
  lps(utf8.encode(recipient));
  lps(utf8.encode(version));
  return Uint8List.fromList(crypto.sha512.convert(out.toBytes()).bytes);
}

// ── SEV-SNP ──────────────────────────────────────────────────────────────

/// The SHA-256 fingerprints (lower-case hex) of AMD's root keys (ARK), by
/// product.
const Map<String, String> tomSecretsAmdArkFingerprints = {
  'Milan': '69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd',
  'Genoa': '4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1',
  'Turin': '1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a',
};

/// The length of a SEV-SNP attestation report.
const int tomSecretsSevSnpReportLength = 1184;

/// The GUIDs of a SEV-SNP certificate table (the extended report's, or
/// configfs-tsm's `auxblob`), as their entries name them.
const Map<String, String> tomSecretsSevSnpCertificateGuids = {
  'vcek': '63da758d-e664-4564-adc5-f4b93be8accd',
  'vlek': 'a8074bc2-a25a-483e-aae6-39c045a0b8a1',
  'ask': '4ab7b379-bbac-4fe4-a02f-05aef327c782',
  'ark': 'c0b406a4-a803-4952-9743-3fb6014cd0ae',
};

/// The certificates (DER) of a SEV-SNP certificate [table], by kind
/// (`vcek`, `vlek`, `ask`, `ark`); unknown entries left out. Throws
/// [TomSecretsConfidentialRefused] (`format`) for a table that is none.
Map<String, Uint8List> tomSecretsSevSnpCertificateTable(Uint8List table) {
  final kinds = {
    for (final MapEntry(:key, :value)
        in tomSecretsSevSnpCertificateGuids.entries)
      value: key,
  };
  final out = <String, Uint8List>{};
  final b = ByteData.sublistView(table);
  for (var i = 0; i + 24 <= table.length; i += 24) {
    final guid = _guid(Uint8List.sublistView(table, i, i + 16));
    if (guid == '00000000-0000-0000-0000-000000000000') return out;
    final offset = b.getUint32(i + 16, Endian.little);
    final length = b.getUint32(i + 20, Endian.little);
    if (offset + length > table.length) {
      throw const TomSecretsConfidentialRefused(
        'format',
        'a certificate table entry past its end',
      );
    }
    if (kinds[guid] case final kind?) {
      out[kind] = Uint8List.fromList(
        Uint8List.sublistView(table, offset, offset + length),
      );
    }
  }
  return out;
}

String _guid(Uint8List g) {
  String le(int from, int n) =>
      _hex([for (var i = from + n - 1; i >= from; i--) g[i]]);
  return '${le(0, 4)}-${le(4, 2)}-${le(6, 2)}-'
      '${_hex(g.sublist(8, 10))}-${_hex(g.sublist(10, 16))}';
}

/// The TCB fields of a SEV-SNP TCB version and the VCEK extension each is
/// named by: Milan and Genoa (`bl`, `tee`, `snp`, `ucode`), Turin with
/// `fmc` first.
Map<String, int> _tcb(int tcb, String product) {
  int byte(int i) => (tcb >> (8 * i)) & 0xff;
  return product == 'Turin'
      ? {
          'fmc': byte(0),
          'bl': byte(1),
          'tee': byte(2),
          'snp': byte(3),
          'ucode': byte(7),
        }
      : {'bl': byte(0), 'tee': byte(1), 'snp': byte(6), 'ucode': byte(7)};
}

const Map<String, String> _tcbOids = {
  'bl': '1.3.6.1.4.1.3704.1.3.1',
  'tee': '1.3.6.1.4.1.3704.1.3.2',
  'snp': '1.3.6.1.4.1.3704.1.3.3',
  'ucode': '1.3.6.1.4.1.3704.1.3.8',
  'fmc': '1.3.6.1.4.1.3704.1.3.9',
};

/// Checks a SEV-SNP attestation [report] with its [certificates] (DER: the
/// VCEK or VLEK, the ASK or ASVK, the ARK; in any order) at [now]: the ARK
/// one of [trustedArks] (product → SHA-256 fingerprint) and self-signed,
/// the chain down to the endorsement key valid and signed with RSASSA-PSS,
/// the report signed by it, a VCEK naming the report's chip and TCB, and
/// no debug policy. Answers what it says. Throws
/// [TomSecretsConfidentialRefused].
TomSecretsConfidentialReport tomSecretsVerifySevSnpReport(
  Uint8List report, {
  required List<Uint8List> certificates,
  required DateTime now,
  Map<String, String> trustedArks = tomSecretsAmdArkFingerprints,
}) {
  if (report.length < tomSecretsSevSnpReportLength) {
    throw const TomSecretsConfidentialRefused('format', 'a short report');
  }
  final b = ByteData.sublistView(report);
  final version = b.getUint32(0, Endian.little);
  if (version < 2) {
    throw TomSecretsConfidentialRefused('format', 'report version $version');
  }
  if (b.getUint32(0x34, Endian.little) != 1) {
    throw const TomSecretsConfidentialRefused(
      'format',
      'not signed with ECDSA P-384 SHA-384',
    );
  }
  final policy = b.getUint64(0x08, Endian.little);
  final signerInfo = b.getUint32(0x48, Endian.little);
  final maskChip = signerInfo & 0x2 != 0;
  final signingKey = (signerInfo >> 2) & 0x7;
  if (signingKey > 1) {
    throw const TomSecretsConfidentialRefused(
      'format',
      'signed by no endorsement key',
    );
  }
  final certs = <TomSecretsCertificate>[];
  for (final der in certificates) {
    try {
      certs.add(TomSecretsCertificate.parse(der));
    } on FormatException catch (e) {
      throw TomSecretsConfidentialRefused('chain', e.message);
    }
  }
  final leaf = certs.where((c) => c.ecKey != null).firstOrNull;
  final rsa = certs.where((c) => c.rsaKey != null).toList();
  if (leaf == null || rsa.length < 2) {
    throw const TomSecretsConfidentialRefused(
      'chain',
      'the endorsement key, its signing key and the ARK are needed',
    );
  }
  // The ARK: self-signed and pinned; the intermediate: signed by it.
  TomSecretsCertificate? ark;
  String? product;
  for (final c in rsa) {
    final fp = _hex(crypto.sha256.convert(c.der).bytes);
    for (final MapEntry(:key, :value) in trustedArks.entries) {
      if (value == fp && c.signedBy(c)) {
        ark = c;
        product = key;
      }
    }
  }
  if (ark == null || product == null) {
    throw const TomSecretsConfidentialRefused(
      'chain',
      'no AMD root key this approver trusts',
    );
  }
  final ask = rsa.where((c) => !identical(c, ark) && c.signedBy(ark!));
  if (ask.isEmpty) {
    throw const TomSecretsConfidentialRefused(
      'chain',
      'no signing key the ARK signed',
    );
  }
  final signer = ask.first;
  if (!leaf.signedBy(signer)) {
    throw const TomSecretsConfidentialRefused(
      'chain',
      'the endorsement key is not signed by AMD',
    );
  }
  for (final c in [ark, signer, leaf]) {
    if (!c.validAt(now)) {
      throw const TomSecretsConfidentialRefused(
        'chain',
        'a certificate of the chain is not valid now',
      );
    }
  }
  if (leaf.key.curve != 'secp384r1') {
    throw const TomSecretsConfidentialRefused(
      'chain',
      'an endorsement key not on P-384',
    );
  }
  // The signature: r and s, 72 bytes each, little-endian.
  BigInt le(int from) {
    var v = BigInt.zero;
    for (var i = from + 71; i >= from; i--) {
      v = (v << 8) | BigInt.from(report[i]);
    }
    return v;
  }

  if (!tomSecretsVerifyEcdsaRs(
    leaf.key,
    Uint8List.sublistView(report, 0, 0x2a0),
    le(0x2a0),
    le(0x2e8),
    sha: 384,
  )) {
    throw const TomSecretsConfidentialRefused(
      'signature',
      'the report\'s signature does not hold',
    );
  }
  final chip = Uint8List.sublistView(report, 0x1a0, 0x1e0);
  // A VCEK is the chip's at one TCB: both must be the report's.
  if (signingKey == 0) {
    final hwid = leaf.extensions['1.3.6.1.4.1.3704.1.4'];
    if (!maskChip && (hwid == null || !_same(_octets(hwid), chip))) {
      throw const TomSecretsConfidentialRefused(
        'chip',
        'the VCEK is another chip\'s',
      );
    }
    final reported = _tcb(b.getUint64(0x180, Endian.little), product);
    for (final MapEntry(:key, :value) in reported.entries) {
      final ext = leaf.extensions[_tcbOids[key]];
      if (ext == null) continue;
      if (_integer(ext) != value) {
        throw TomSecretsConfidentialRefused(
          'tcb',
          'the VCEK was issued for another TCB ($key)',
        );
      }
    }
  }
  return TomSecretsConfidentialReport(
    platform: TomSecretsConfidentialPlatform.sevSnp,
    measurements: {
      'measurement': Uint8List.fromList(
        Uint8List.sublistView(report, 0x90, 0xc0),
      ),
    },
    reportData: Uint8List.fromList(Uint8List.sublistView(report, 0x50, 0x90)),
    debug: policy & (1 << 19) != 0,
    hostData: Uint8List.fromList(Uint8List.sublistView(report, 0xc0, 0xe0)),
    chip: maskChip ? null : _hex(chip),
    product: product,
    chain: [leaf.der, signer.der, ark.der],
    reportedTcb: _tcb(b.getUint64(0x180, Endian.little), product),
  );
}

/// The chip id and reported TCB's query of a SEV-SNP [report], as AMD's
/// key distribution service takes them for its VCEK
/// (`/vcek/v1/<product>/<hwid>?blSPL=..`), for [product]; null for a report
/// signed with a VLEK or with its chip id masked.
String? tomSecretsSevSnpVcekPath(Uint8List report, String product) {
  final b = ByteData.sublistView(report);
  final signerInfo = b.getUint32(0x48, Endian.little);
  if (signerInfo & 0x2 != 0 || (signerInfo >> 2) & 0x7 != 0) return null;
  final chip = Uint8List.sublistView(report, 0x1a0, 0x1e0);
  final tcb = _tcb(b.getUint64(0x180, Endian.little), product);
  final hwid = product == 'Turin' ? _hex(chip.sublist(0, 8)) : _hex(chip);
  final query = [
    if (tcb['fmc'] case final f?) 'fmcSPL=$f',
    'blSPL=${tcb['bl']}',
    'teeSPL=${tcb['tee']}',
    'snpSPL=${tcb['snp']}',
    'ucodeSPL=${tcb['ucode']}',
  ].join('&');
  return '/vcek/v1/$product/$hwid?$query';
}

/// The product a SEV-SNP [report] names (version 3 and later: its CPUID
/// family and model), or null.
String? tomSecretsSevSnpProduct(Uint8List report) {
  if (report.length < tomSecretsSevSnpReportLength) return null;
  final version = ByteData.sublistView(report).getUint32(0, Endian.little);
  if (version < 3) return null;
  final family = report[0x188];
  final model = report[0x189];
  return switch ((family, model)) {
    (0x19, < 0x10) => 'Milan',
    (0x19, >= 0x10 && < 0x20) => 'Genoa',
    (0x19, >= 0xa0 && < 0xb0) => 'Genoa',
    (0x1a, _) => 'Turin',
    _ => null,
  };
}

// ── TDX ─────────────────────────────────────────────────────────────────

/// The SHA-256 fingerprint of the Intel SGX Root CA (lower-case hex).
const String tomSecretsIntelSgxRootFingerprint =
    '44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3';

/// Checks a TDX [quote] (version 4 or 5, ECDSA P-256) at [now]: its PCK
/// chain up to a root of [trustedRoots] (SHA-256 fingerprints), the QE
/// report signed by the PCK key and binding the attestation key, the quote
/// signed by the attestation key, and no debug TD. Answers what it says.
/// Throws [TomSecretsConfidentialRefused].
TomSecretsConfidentialReport tomSecretsVerifyTdxQuote(
  Uint8List quote, {
  required DateTime now,
  Set<String> trustedRoots = const {tomSecretsIntelSgxRootFingerprint},
}) {
  try {
    return _verifyTdx(quote, now, trustedRoots);
  } on TomSecretsConfidentialRefused {
    rethrow;
  } on Object catch (e) {
    throw TomSecretsConfidentialRefused('format', 'a malformed quote: $e');
  }
}

TomSecretsConfidentialReport _verifyTdx(
  Uint8List quote,
  DateTime now,
  Set<String> trustedRoots,
) {
  final b = ByteData.sublistView(quote);
  final version = b.getUint16(0, Endian.little);
  if (b.getUint16(2, Endian.little) != 2 ||
      b.getUint32(4, Endian.little) != 0x81) {
    throw const TomSecretsConfidentialRefused(
      'format',
      'not a TDX quote with an ECDSA P-256 key',
    );
  }
  final int body;
  final int bodyLength;
  switch (version) {
    case 4:
      body = 48;
      bodyLength = 584;
    case 5:
      final type = b.getUint16(48, Endian.little);
      bodyLength = b.getUint32(50, Endian.little);
      if ((type != 2 || bodyLength != 584) &&
          (type != 3 || bodyLength != 648)) {
        throw const TomSecretsConfidentialRefused('format', 'a TD report body');
      }
      body = 54;
    default:
      throw TomSecretsConfidentialRefused('format', 'quote version $version');
  }
  final signed = Uint8List.sublistView(quote, 0, body + bodyLength);
  var i = body + bodyLength;
  final sigLength = b.getUint32(i, Endian.little);
  i += 4;
  if (i + sigLength > quote.length) {
    throw const TomSecretsConfidentialRefused('format', 'a short quote');
  }
  final signature = Uint8List.sublistView(quote, i, i + 64);
  final attestationKey = Uint8List.sublistView(quote, i + 64, i + 128);
  i += 128;
  if (b.getUint16(i, Endian.little) != 6) {
    throw const TomSecretsConfidentialRefused(
      'format',
      'no QE report certification data',
    );
  }
  i += 6;
  final qeReport = Uint8List.sublistView(quote, i, i + 384);
  final qeSignature = Uint8List.sublistView(quote, i + 384, i + 448);
  i += 448;
  final authLength = b.getUint16(i, Endian.little);
  final auth = Uint8List.sublistView(quote, i + 2, i + 2 + authLength);
  i += 2 + authLength;
  if (b.getUint16(i, Endian.little) != 5) {
    throw const TomSecretsConfidentialRefused('format', 'no PCK chain');
  }
  final pemLength = b.getUint32(i + 2, Endian.little);
  final pem = ascii.decode(
    Uint8List.sublistView(quote, i + 6, i + 6 + pemLength),
    allowInvalid: true,
  );
  final chain = [
    for (final m in RegExp(
      r'-----BEGIN CERTIFICATE-----([^-]+)-----END CERTIFICATE-----',
    ).allMatches(pem))
      TomSecretsCertificate.parse(
        base64.decode(m[1]!.replaceAll(RegExp(r'\s'), '')),
      ),
  ];
  if (chain.length < 2) {
    throw const TomSecretsConfidentialRefused('chain', 'no PCK chain');
  }
  final root = chain.last;
  if (!trustedRoots.contains(_hex(crypto.sha256.convert(root.der).bytes)) ||
      !root.signedBy(root)) {
    throw const TomSecretsConfidentialRefused(
      'chain',
      'no Intel root this approver trusts',
    );
  }
  for (var k = 0; k < chain.length; k++) {
    final c = chain[k];
    final issuer = k + 1 < chain.length ? chain[k + 1] : root;
    if (!c.validAt(now) || !c.signedBy(issuer)) {
      throw const TomSecretsConfidentialRefused(
        'chain',
        'the PCK chain does not hold',
      );
    }
  }
  final pck = chain.first;
  if (!tomSecretsVerifyEcdsaRaw(pck.key, qeReport, qeSignature, sha: 256)) {
    throw const TomSecretsConfidentialRefused(
      'signature',
      'the QE report is not signed by the PCK key',
    );
  }
  final binding = crypto.sha256.convert([...attestationKey, ...auth]).bytes;
  final qeData = Uint8List.sublistView(qeReport, 320, 384);
  if (!_same(Uint8List.sublistView(qeData, 0, 32), binding) ||
      qeData.skip(32).any((x) => x != 0)) {
    throw const TomSecretsConfidentialRefused(
      'signature',
      'the QE report does not bind the attestation key',
    );
  }
  final key = TomSecretsEcPublicKey(
    Uint8List.fromList([4, ...attestationKey]),
    'secp256r1',
  );
  if (!tomSecretsVerifyEcdsaRaw(key, signed, signature, sha: 256)) {
    throw const TomSecretsConfidentialRefused(
      'signature',
      'the quote\'s signature does not hold',
    );
  }
  Uint8List at(int from, int n) => Uint8List.fromList(
    Uint8List.sublistView(quote, body + from, body + from + n),
  );
  return TomSecretsConfidentialReport(
    platform: TomSecretsConfidentialPlatform.tdx,
    measurements: {
      'mrtd': at(136, 48),
      'rtmr0': at(328, 48),
      'rtmr1': at(376, 48),
      'rtmr2': at(424, 48),
      'rtmr3': at(472, 48),
    },
    reportData: at(520, 64),
    debug: quote[body + 120] & 0x1 != 0,
    hostData: at(184, 48),
    chain: [for (final c in chain) c.der],
    teeTcbSvn: at(0, 16),
    mrSignerSeam: at(64, 48),
    seamAttributes: at(112, 8),
    qeReport: Uint8List.fromList(qeReport),
  );
}

// ── The release ─────────────────────────────────────────────────────────

/// Checks [report] for a release: no debug guest, its [reportData] the
/// expected one (the session, the guest's key and [version] bound), its
/// state one of [expected] (current or next; every measurement an expected
/// state names must be the report's), [version] the version that state came
/// with when it names one, and [hostData] (hex) the report's when set.
/// Answers the expected state it matched. Throws
/// [TomSecretsConfidentialRefused].
String tomSecretsCheckConfidentialRelease(
  TomSecretsConfidentialReport report, {
  required Uint8List reportData,
  required String version,
  required List<({String state, String? version})> expected,
  String? hostData,
}) {
  if (report.debug) {
    throw const TomSecretsConfidentialRefused(
      'debug',
      'a guest that may be debugged gets no key',
    );
  }
  // On Azure the binding is the vTPM quote's qualifying data: SHA-256 of
  // the 64 bytes (a TPM's qualifying data holds a digest).
  final binding = report.platform.isAzure
      ? Uint8List.fromList(crypto.sha256.convert(reportData).bytes)
      : reportData;
  if (!_same(report.reportData, binding)) {
    throw const TomSecretsConfidentialRefused(
      'binding',
      'the report binds another session, key or version',
    );
  }
  if (hostData != null &&
      (report.hostData == null ||
          _hex(report.hostData!.sublist(0, hostData.length ~/ 2)) !=
              hostData.toLowerCase())) {
    throw const TomSecretsConfidentialRefused(
      'host_data',
      'the launcher set other host data',
    );
  }
  if (expected.isEmpty) {
    throw const TomSecretsConfidentialRefused(
      'expectation',
      'its approvers expect no launch measurement yet',
    );
  }
  var measurementMatched = false;
  for (final e in expected) {
    final want = tomSecretsConfidentialMeasurementsOf(e.state);
    if (!tomSecretsConfidentialStateFits(e.state, report.platform)) continue;
    final holds = want.entries.every(
      (w) =>
          report.measurements[w.key] != null &&
          _same(report.measurements[w.key]!, w.value),
    );
    if (!holds) continue;
    measurementMatched = true;
    if (e.version == null || e.version == version) return e.state;
  }
  throw measurementMatched
      ? TomSecretsConfidentialRefused(
          'version',
          'service version $version is not the one expected with this '
              'measurement',
        )
      : TomSecretsConfidentialRefused(
          'measurement',
          'launch measurement ${report.state} is not an expected one',
        );
}

// ── helpers ─────────────────────────────────────────────────────────────

String _hex(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

Uint8List _bytes(String hex) => Uint8List.fromList([
  for (var i = 0; i < hex.length; i += 2)
    int.parse(hex.substring(i, i + 2), radix: 16),
]);

bool _same(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var d = 0;
  for (var i = 0; i < a.length; i++) {
    d |= a[i] ^ b[i];
  }
  return d == 0;
}

/// An extension's OCTET STRING (or the bytes as they are).
Uint8List _octets(Uint8List ext) {
  try {
    final e = TomSecretsDer.at(ext, 0);
    if (e.tag == 0x04 && e.end == ext.length) return e.value;
  } on FormatException {
    // Raw bytes.
  }
  return ext;
}

/// An extension's INTEGER.
int _integer(Uint8List ext) {
  final e = TomSecretsDer.at(ext, 0);
  return e.value.fold(0, (a, b) => (a << 8) | b);
}
