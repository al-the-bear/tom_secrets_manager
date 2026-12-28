// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A release of a confidential VM's slot key (security.md, A
/// confidential VM (M2); protocol.md 6.11): what a releasing party, an
/// approver device or a tsm server, checks before it seals the escrowed
/// slot key to the guest's one-time key.
///
/// - [tomSecretsCheckConfidentialRequest]: the evidence of a release
///   request (SEV-SNP, TDX, under Azure's paravisor) against the
///   expectation and the platform's collateral.
/// - [TomSecretsAmdKds] and [TomSecretsIntelPcs]: AMD's key distribution
///   service and Intel's provisioning certification service, the VCEKs,
///   chains and collateral fetched and kept.
/// - [TomSecretsAzureVtpmEvidence]: the vTPM quote a guest under Azure's
///   paravisor adds to its HCL report.
///
/// Uses `dart:io` (the fetchers); `package:tom_secrets_attestation/
/// tom_secrets_attestation.dart` holds the checks without it.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:tom_secrets_age/tom_secrets_age.dart'
    show TomSecretsAgeRecipient;

import 'tom_secrets_attestation.dart';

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

/// A releasing party's check of a release request [m] (`release_needed` over
/// the approval link, `confidential.release` at a tsm server: `platform`,
/// `evidence`, `certificates`, `azure`, `recipient`, `version`), its
/// evidence bound to [handshakeHash] (the approval link session's, or the
/// tsm server's challenge, [tomSecretsConfidentialServerBinding]), against
/// [expectation] (null: none written): the evidence, the expected
/// measurement and version, then the platform against AMD's ([kds]) or
/// Intel's ([pcs]) collateral under the expectation's TCB policy. Answers
/// the state it matched, the report, what the collateral said and the
/// guest's one-time recipient the slot secret is to be sealed to, or throws
/// [TomSecretsConfidentialRefused]; evidence that cannot be read at all
/// (too short, of the wrong type) is refused as `format`.
Future<TomSecretsConfidentialCheck> tomSecretsCheckConfidentialRequest(
  Map<String, Object?> m, {
  required List<int> handshakeHash,
  required TomSecretsConfidentialExpectation? expectation,
  required DateTime now,
  required TomSecretsAmdKds kds,
  required TomSecretsIntelPcs pcs,
  Map<String, String> trustedArks = tomSecretsAmdArkFingerprints,
  Set<String> trustedTdxRoots = const {tomSecretsIntelSgxRootFingerprint},
}) async {
  try {
    return await _checkConfidentialRequest(
      m,
      handshakeHash: handshakeHash,
      expectation: expectation,
      now: now,
      kds: kds,
      pcs: pcs,
      trustedArks: trustedArks,
      trustedTdxRoots: trustedTdxRoots,
    );
  } on TomSecretsConfidentialRefused {
    rethrow;
    // Why: a request comes from the network; a parser that reads past what
    // it was given must refuse it, never fail the releasing party.
  } on Object catch (e) {
    if (e is! RangeError && e is! FormatException && e is! TypeError) {
      rethrow;
    }
    throw TomSecretsConfidentialRefused(
      'format',
      'evidence that cannot be read: $e',
    );
  }
}

/// What a release request's check answers: the state its evidence matched,
/// the report, what the collateral said and the guest's one-time recipient.
typedef TomSecretsConfidentialCheck = ({
  String state,
  TomSecretsConfidentialReport report,
  TomSecretsConfidentialTcb tcb,
  TomSecretsAgeRecipient recipient,
});

Future<TomSecretsConfidentialCheck> _checkConfidentialRequest(
  Map<String, Object?> m, {
  required List<int> handshakeHash,
  required TomSecretsConfidentialExpectation? expectation,
  required DateTime now,
  required TomSecretsAmdKds kds,
  required TomSecretsIntelPcs pcs,
  required Map<String, String> trustedArks,
  required Set<String> trustedTdxRoots,
}) async {
  if (expectation == null || expectation.slotSecret == null) {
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
      handshakeHash: handshakeHash,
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
  return (state: state, report: report, tcb: tcb, recipient: to);
}

/// The 32 bytes a guest's evidence binds in place of an approval link's
/// handshake hash when it asks the tsm server [server] (its identity's
/// fingerprint) for its slot key: SHA-256 of `lps("tsm-cvm-server-release-v1")`,
/// the server and the single-use [nonce] it gave.
Uint8List tomSecretsConfidentialServerBinding({
  required String server,
  required List<int> nonce,
}) {
  final out = BytesBuilder();
  void lps(List<int> b) => out
    ..add([
      (b.length >> 24) & 0xff,
      (b.length >> 16) & 0xff,
      (b.length >> 8) & 0xff,
      b.length & 0xff,
    ])
    ..add(b);
  lps(utf8.encode('tsm-cvm-server-release-v1'));
  lps(utf8.encode(server));
  lps(nonce);
  return Uint8List.fromList(crypto.sha256.convert(out.toBytes()).bytes);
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
  // Why: a report that cannot be one is refused before AMD is asked for
  // the chain of the chip it would name.
  if (evidence.length < tomSecretsSevSnpReportLength) {
    throw const TomSecretsConfidentialRefused('format', 'a short report');
  }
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
