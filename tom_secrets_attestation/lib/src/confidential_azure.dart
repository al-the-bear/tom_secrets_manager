// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A confidential VM under Azure's paravisor (security.md, A
/// confidential VM (M2); protocol.md 6.11): Azure's confidential VMs
/// (DCasv5 and ECasv5 with SEV-SNP, DCesv5 and ECesv5 with TDX) run the
/// guest under a paravisor (the HCL), which keeps the hardware report to
/// itself and hands the guest a vTPM.
///
/// - **The HCL report** in the vTPM's NV index 0x01400001
///   ([tomSecretsAzureHclReportIndex]): a header (`HCLA`), the hardware
///   report (SEV-SNP's attestation report, or TDX's TD report, which the
///   guest turns into a quote through Azure's instance metadata service),
///   and the runtime data, a JSON document naming the vTPM's attestation
///   key (`HCLAkPub`). The hardware report's report data begins with the
///   runtime data's hash, so the hardware vouches for the attestation key.
/// - **The vTPM quote** under that key (handle 0x81000003): its
///   qualifying data the release's binding (SHA-256 of the 64 bytes), its
///   PCRs (SHA-256 bank) the guest's boot as the vTPM measured it.
///
/// What an approver expects of such a guest is a state of PCRs (`pcr<n>`),
/// with or without the paravisor's own measurement ([tomSecretsCheckAzureEvidence]).
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

import 'confidential_attestation.dart';
import 'x509.dart';

/// The vTPM NV index of Azure's HCL report.
const int tomSecretsAzureHclReportIndex = 0x01400001;

/// The vTPM handle of Azure's attestation key.
const int tomSecretsAzureAkHandle = 0x81000003;

/// The size of a TD report inside an HCL report.
const int _tdReportSize = 1024;

/// Where an HCL report's request data begins: after the 32-byte header and
/// the room for the largest hardware report (SEV-SNP's 1,184 bytes).
const int _hclDataOffset = 32 + tomSecretsSevSnpReportLength;

/// Azure's HCL report, as the vTPM's NV index holds it.
final class TomSecretsAzureHclReport {
  TomSecretsAzureHclReport._(
    this.bytes,
    this.hardware,
    this.hashType,
    this.runtimeData,
  );

  /// The report as read.
  final Uint8List bytes;

  /// The hardware it runs on: SEV-SNP or TDX.
  final TomSecretsConfidentialPlatform hardware;

  /// The runtime data's hash in the hardware report: 1 SHA-256, 2 SHA-384,
  /// 3 SHA-512.
  final int hashType;

  /// The runtime data (JSON).
  final Uint8List runtimeData;

  /// The hardware report: SEV-SNP's attestation report (1,184 bytes) or
  /// TDX's TD report (1,024 bytes).
  Uint8List get hardwareReport => Uint8List.sublistView(
    bytes,
    32,
    32 +
        (hardware == TomSecretsConfidentialPlatform.sevSnp
            ? tomSecretsSevSnpReportLength
            : _tdReportSize),
  );

  /// The hardware report's report data (64 bytes).
  Uint8List get reportData => hardware == TomSecretsConfidentialPlatform.sevSnp
      ? Uint8List.sublistView(hardwareReport, 0x50, 0x90)
      : Uint8List.sublistView(hardwareReport, 128, 192);

  /// The runtime data's hash, as the hardware report begins with it.
  Uint8List get runtimeDataHash => Uint8List.fromList(
    switch (hashType) {
      1 => crypto.sha256,
      2 => crypto.sha384,
      _ => crypto.sha512,
    }.convert(runtimeData).bytes,
  );

  /// The vTPM's attestation key the runtime data names (`HCLAkPub`).
  /// Throws [TomSecretsConfidentialRefused] (`format`).
  TomSecretsRsaPublicKey attestationKey() {
    try {
      final keys =
          (jsonDecode(utf8.decode(runtimeData)) as Map)['keys'] as List;
      final ak = keys.cast<Map>().firstWhere((k) => k['kid'] == 'HCLAkPub');
      if (ak['kty'] != 'RSA') throw const FormatException('not RSA');
      BigInt big(String b64) =>
          _big(base64Url.decode(base64Url.normalize(b64)));
      return (
        modulus: big(ak['n'] as String),
        exponent: big(ak['e'] as String),
      );
    } on Object {
      throw const TomSecretsConfidentialRefused(
        'format',
        'the HCL report\'s runtime data names no RSA attestation key',
      );
    }
  }

  /// The HCL report of [bytes]. Throws [TomSecretsConfidentialRefused]
  /// (`format`).
  static TomSecretsAzureHclReport parse(Uint8List bytes) {
    if (bytes.length < _hclDataOffset + 20) {
      throw const TomSecretsConfidentialRefused('format', 'a short HCL report');
    }
    final b = ByteData.sublistView(bytes);
    if (b.getUint32(0, Endian.little) != 0x414c4348) {
      throw const TomSecretsConfidentialRefused('format', 'not an HCL report');
    }
    final hardware = switch (b.getUint32(_hclDataOffset + 8, Endian.little)) {
      2 => TomSecretsConfidentialPlatform.sevSnp,
      4 => TomSecretsConfidentialPlatform.tdx,
      final t => throw TomSecretsConfidentialRefused(
        'format',
        'HCL report type $t',
      ),
    };
    final hashType = b.getUint32(_hclDataOffset + 12, Endian.little);
    if (hashType < 1 || hashType > 3) {
      throw TomSecretsConfidentialRefused('format', 'HCL hash type $hashType');
    }
    final size = b.getUint32(_hclDataOffset + 16, Endian.little);
    final from = _hclDataOffset + 20;
    if (from + size > bytes.length) {
      throw const TomSecretsConfidentialRefused(
        'format',
        'the HCL report\'s runtime data past its end',
      );
    }
    return TomSecretsAzureHclReport._(
      Uint8List.fromList(bytes),
      hardware,
      hashType,
      Uint8List.fromList(Uint8List.sublistView(bytes, from, from + size)),
    );
  }
}

/// A TPM 2.0 quote (TPMS_ATTEST of type TPM_ST_ATTEST_QUOTE) with its
/// signature: what it signs ([message]), its qualifying data
/// ([extraData]), the PCRs it selects (SHA-256 bank) and their digest.
final class TomSecretsTpmQuote {
  TomSecretsTpmQuote._(
    this.message,
    this.signature,
    this.extraData,
    this.pcrIndexes,
    this.pcrDigest,
  );

  /// The attestation structure as signed.
  final Uint8List message;

  /// The attestation key's signature (RSASSA-PKCS1-v1_5, SHA-256).
  final Uint8List signature;

  /// The qualifying data.
  final Uint8List extraData;

  /// The PCRs selected, in order.
  final List<int> pcrIndexes;

  /// The digest of their values.
  final Uint8List pcrDigest;

  /// Whether [key] signed it.
  bool signedBy(TomSecretsRsaPublicKey key) =>
      tomSecretsVerifyRsaPkcs1Sha256(key, message, signature);

  /// The PCR values [values] (32 bytes each, in [pcrIndexes]' order) by
  /// name (`pcr<n>`), once their digest is the quote's. Throws
  /// [TomSecretsConfidentialRefused] (`signature`).
  Map<String, Uint8List> pcrs(Uint8List values) {
    if (values.length != 32 * pcrIndexes.length ||
        !_same(crypto.sha256.convert(values).bytes, pcrDigest)) {
      throw const TomSecretsConfidentialRefused(
        'signature',
        'the vTPM quote does not cover these PCR values',
      );
    }
    return {
      for (var i = 0; i < pcrIndexes.length; i++)
        'pcr${pcrIndexes[i]}': Uint8List.fromList(
          Uint8List.sublistView(values, 32 * i, 32 * i + 32),
        ),
    };
  }

  /// The quote of [message] signed with [signature]. Throws
  /// [TomSecretsConfidentialRefused] (`format`).
  static TomSecretsTpmQuote parse(Uint8List message, Uint8List signature) {
    try {
      final b = ByteData.sublistView(message);
      if (b.getUint32(0) != 0xff544347 || b.getUint16(4) != 0x8018) {
        throw const FormatException('not a TPM quote');
      }
      var i = 6;
      i += 2 + b.getUint16(i); // qualifiedSigner
      final extraLength = b.getUint16(i);
      final extra = Uint8List.fromList(
        Uint8List.sublistView(message, i + 2, i + 2 + extraLength),
      );
      i += 2 + extraLength;
      i += 17 + 8; // clockInfo, firmwareVersion
      final count = b.getUint32(i);
      i += 4;
      final indexes = <int>[];
      for (var s = 0; s < count; s++) {
        final hash = b.getUint16(i);
        final size = message[i + 2];
        if (hash != 0x000b) {
          throw const FormatException('a PCR bank other than SHA-256');
        }
        for (var byte = 0; byte < size; byte++) {
          for (var bit = 0; bit < 8; bit++) {
            if (message[i + 3 + byte] & (1 << bit) != 0) {
              indexes.add(8 * byte + bit);
            }
          }
        }
        i += 3 + size;
      }
      final digestLength = b.getUint16(i);
      final digest = Uint8List.fromList(
        Uint8List.sublistView(message, i + 2, i + 2 + digestLength),
      );
      if (i + 2 + digestLength != message.length || digestLength != 32) {
        throw const FormatException('a PCR digest');
      }
      return TomSecretsTpmQuote._(
        Uint8List.fromList(message),
        Uint8List.fromList(signature),
        extra,
        indexes,
        digest,
      );
    } on Object catch (e) {
      throw TomSecretsConfidentialRefused(
        'format',
        'a malformed vTPM quote: $e',
      );
    }
  }
}

/// Checks the evidence of a guest under Azure's paravisor: [hardware] is
/// what the hardware report says, checked already (SEV-SNP: the HCL's own
/// attestation report with its chain; TDX: the quote of the HCL's TD
/// report); its report data must be the HCL report's and begin with the
/// runtime data's hash, followed by zeros; the vTPM quote
/// ([tpmQuote], [tpmSignature]) must be signed by the attestation key the
/// runtime data names and cover the PCR values [pcrs] (32 bytes each, in
/// the quote's order). Answers the report of platform `azure-snp` or
/// `azure-tdx`: the hardware's measurements and the PCRs, its report data
/// the quote's qualifying data (the release's binding, checked by
/// [tomSecretsCheckConfidentialRelease]). Throws
/// [TomSecretsConfidentialRefused].
TomSecretsConfidentialReport tomSecretsCheckAzureEvidence({
  required TomSecretsAzureHclReport hcl,
  required TomSecretsConfidentialReport hardware,
  required Uint8List tpmQuote,
  required Uint8List tpmSignature,
  required Uint8List pcrs,
}) {
  if (hardware.platform != hcl.hardware) {
    throw TomSecretsConfidentialRefused(
      'platform',
      'an HCL report of ${hcl.hardware.id} with ${hardware.platform.id} '
          'evidence',
    );
  }
  if (!_same(hardware.reportData, hcl.reportData)) {
    throw const TomSecretsConfidentialRefused(
      'binding',
      'the hardware evidence is not the HCL report\'s',
    );
  }
  final hash = hcl.runtimeDataHash;
  final data = hardware.reportData;
  if (!_same(Uint8List.sublistView(data, 0, hash.length), hash) ||
      data.skip(hash.length).any((x) => x != 0)) {
    throw const TomSecretsConfidentialRefused(
      'binding',
      'the hardware report does not vouch for the HCL\'s runtime data',
    );
  }
  final quote = TomSecretsTpmQuote.parse(tpmQuote, tpmSignature);
  if (!quote.signedBy(hcl.attestationKey())) {
    throw const TomSecretsConfidentialRefused(
      'signature',
      'the vTPM quote is not signed by the attestation key the HCL names',
    );
  }
  final values = quote.pcrs(pcrs);
  return TomSecretsConfidentialReport(
    platform: hardware.platform == TomSecretsConfidentialPlatform.sevSnp
        ? TomSecretsConfidentialPlatform.azureSnp
        : TomSecretsConfidentialPlatform.azureTdx,
    measurements: {...hardware.measurements, ...values},
    reportData: quote.extraData,
    debug: hardware.debug,
    hostData: hardware.hostData,
    chip: hardware.chip,
    product: hardware.product,
    chain: hardware.chain,
    reportedTcb: hardware.reportedTcb,
    teeTcbSvn: hardware.teeTcbSvn,
    mrSignerSeam: hardware.mrSignerSeam,
    seamAttributes: hardware.seamAttributes,
    qeReport: hardware.qeReport,
  );
}

bool _same(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var d = 0;
  for (var i = 0; i < a.length; i++) {
    d |= a[i] ^ b[i];
  }
  return d == 0;
}

BigInt _big(List<int> v) =>
    v.fold(BigInt.zero, (a, b) => (a << 8) | BigInt.from(b));
