// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A confidential VM under Azure's paravisor (security.md, A
/// confidential VM (M2)): recorded evidence of Azure's confidential VMs (an
/// HCL report of a SEV-SNP VM, its report verified against AMD's chain
/// with the VCEK AMD's KDS gives for its chip; an HCL report of a TDX VM; a
/// vTPM quote of 24 PCRs with its attestation key, from Microsoft's
/// azure-cvm-tooling, MIT), and fake evidence of demo chains: what holds
/// releases, another attestation key, changed runtime data, changed PCRs,
/// another PCR state, another session and another hardware report are
/// refused.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:test/test.dart';
import 'package:tom_secrets_attestation/testing.dart';
import 'package:tom_secrets_attestation/tom_secrets_attestation.dart';

const _dir = 'test/fixtures/confidential';
final _recordedNow = DateTime.utc(2027, 1, 2);
final _now = DateTime.utc(2027, 1, 15);

Uint8List _read(String name) => File('$_dir/$name').readAsBytesSync();

List<Uint8List> _pems(String text) => [
  for (final m in RegExp(
    r'-----BEGIN CERTIFICATE-----([^-]+)-----END CERTIFICATE-----',
  ).allMatches(text))
    base64.decode(m[1]!.replaceAll(RegExp(r'\s'), '')),
];

Matcher _refused(String reason) => throwsA(
  isA<TomSecretsConfidentialRefused>().having(
    (e) => e.reason,
    'reason',
    reason,
  ),
);

Uint8List _fill(int n, int v) => Uint8List.fromList(List.filled(n, v));

/// The recorded vTPM quote (its bincode layout: signature, message, PCRs).
({Uint8List message, Uint8List signature, Uint8List pcrs}) _recordedQuote() {
  final q = _read('azure_vtpm_quote.bin');
  final b = ByteData.sublistView(q);
  var i = 0;
  Uint8List next(int unit) {
    final n = b.getUint64(i, Endian.little) * unit;
    final out = Uint8List.sublistView(q, i + 8, i + 8 + n);
    i += 8 + n;
    return out;
  }

  final signature = next(1);
  final message = next(1);
  final pcrs = next(32);
  return (message: message, signature: signature, pcrs: pcrs);
}

void main() {
  final session = tomSecretsConfidentialReportData(
    handshakeHash: _fill(32, 7),
    recipient: 'age1pq1demo',
    version: '0.130.0',
  );

  group('recorded Azure evidence', () {
    test('a SEV-SNP VM\'s HCL report: its attestation report holds against '
        'AMD\'s chain, begins with the runtime data\'s hash and names the '
        'vTPM\'s attestation key', () {
      final hcl = TomSecretsAzureHclReport.parse(
        _read('azure_hcl_report_snp.bin'),
      );
      expect(hcl.hardware, TomSecretsConfidentialPlatform.sevSnp);
      expect(hcl.hashType, 1);
      final hardware = tomSecretsVerifySevSnpReport(
        hcl.hardwareReport,
        certificates: [
          _read('azure_snp_vcek.der'),
          ..._pems(File('$_dir/snp_milan_chain.pem').readAsStringSync()),
        ],
        now: _recordedNow,
      );
      expect(hardware.debug, isFalse);
      expect(hardware.product, 'Milan');
      expect(hardware.reportData.sublist(0, 32), hcl.runtimeDataHash);
      expect(hcl.attestationKey().modulus.bitLength, 2048);
      // The recorded quote is another VM's: not its attestation key.
      final q = _recordedQuote();
      expect(
        () => tomSecretsCheckAzureEvidence(
          hcl: hcl,
          hardware: hardware,
          tpmQuote: q.message,
          tpmSignature: q.signature,
          pcrs: q.pcrs,
        ),
        _refused('signature'),
      );
    });

    test('a TDX VM\'s HCL report: its TD report begins with the runtime '
        'data\'s hash; its keys name the attestation and endorsement key', () {
      final hcl = TomSecretsAzureHclReport.parse(
        _read('azure_hcl_report_tdx.bin'),
      );
      expect(hcl.hardware, TomSecretsConfidentialPlatform.tdx);
      expect(hcl.reportData.sublist(0, 32), hcl.runtimeDataHash);
      expect(hcl.reportData.skip(32).every((x) => x == 0), isTrue);
      expect(hcl.attestationKey().modulus.bitLength, 2048);
      final keys = (jsonDecode(utf8.decode(hcl.runtimeData)) as Map)['keys'];
      expect(
        [for (final k in keys as List) k['kid']],
        ['HCLAkPub', 'HCLEkPub'],
      );
    });

    test('a vTPM quote of 24 PCRs: signed by its attestation key, the '
        'qualifying data as given, the PCR values its digest names; a '
        'changed signature or value is refused', () {
      final jwk =
          jsonDecode(File('$_dir/azure_akpub.jwk.json').readAsStringSync())
              as Map;
      BigInt big(String s) => base64Url
          .decode(base64Url.normalize(s))
          .fold(BigInt.zero, (a, b) => (a << 8) | BigInt.from(b));
      final ak = (
        modulus: big(jwk['n'] as String),
        exponent: big(jwk['e'] as String),
      );
      final r = _recordedQuote();
      final q = TomSecretsTpmQuote.parse(r.message, r.signature);
      expect(utf8.decode(q.extraData), 'challenge');
      expect(q.pcrIndexes, List.generate(24, (i) => i));
      expect(q.signedBy(ak), isTrue);
      expect(q.pcrs(r.pcrs), hasLength(24));
      expect(
        TomSecretsTpmQuote.parse(
          r.message,
          Uint8List.fromList(r.signature.reversed.toList()),
        ).signedBy(ak),
        isFalse,
      );
      final changed = Uint8List.fromList(r.pcrs)..[40] ^= 1;
      expect(() => q.pcrs(changed), _refused('signature'));
      expect(
        () => TomSecretsTpmQuote.parse(r.message.sublist(0, 40), r.signature),
        _refused('format'),
      );
    });
  });

  group('fake Azure evidence', () {
    TomSecretsConfidentialReport checked(
      TomSecretsConfidentialPlatform platform, {
      Uint8List? binding,
      bool otherKey = false,
      bool tamperRuntime = false,
      bool tamperPcrs = false,
      bool debug = false,
      bool otherTdxQuote = false,
    }) {
      final e = TomSecretsFakeConfidential.azureEvidence(
        platform: platform,
        reportData: binding ?? session,
        otherKey: otherKey,
        tamperRuntime: tamperRuntime,
        tamperPcrs: tamperPcrs,
        debug: debug,
      );
      final hcl = TomSecretsAzureHclReport.parse(e.hcl);
      final hardware = platform == TomSecretsConfidentialPlatform.azureSnp
          ? tomSecretsVerifySevSnpReport(
              hcl.hardwareReport,
              certificates: TomSecretsFakeConfidential.snpCertificates,
              now: _now,
              trustedArks: TomSecretsFakeConfidential.trustedArks,
            )
          : tomSecretsVerifyTdxQuote(
              otherTdxQuote
                  ? TomSecretsFakeConfidential.tdxQuote(
                      mrtd: _fill(48, 0x44),
                      reportData: _fill(64, 9),
                    )
                  : e.tdxQuote!,
              now: _now,
              trustedRoots: TomSecretsFakeConfidential.trustedTdxRoots,
            );
      return tomSecretsCheckAzureEvidence(
        hcl: hcl,
        hardware: hardware,
        tpmQuote: e.tpmQuote,
        tpmSignature: e.tpmSignature,
        pcrs: e.pcrs,
      );
    }

    String pcrState(Map<int, int> fill) => tomSecretsConfidentialState({
      for (final MapEntry(:key, :value) in fill.entries)
        'pcr$key': List.filled(32, value),
    });

    for (final platform in [
      TomSecretsConfidentialPlatform.azureSnp,
      TomSecretsConfidentialPlatform.azureTdx,
    ]) {
      test('${platform.id}: the PCRs the image\'s statement names release '
          'to this session; with the paravisor\'s measurement too', () {
        final r = checked(platform);
        expect(r.platform, platform);
        expect(r.measurements.keys, containsAll(['pcr0', 'pcr4', 'pcr7']));
        expect(r.reportData, crypto.sha256.convert(session).bytes);
        final want = pcrState({4: 0x14, 7: 0x17});
        expect(tomSecretsConfidentialStateFits(want, platform), isTrue);
        expect(
          tomSecretsCheckConfidentialRelease(
            r,
            reportData: session,
            version: '0.130.0',
            expected: [(state: want, version: '0.130.0')],
          ),
          want,
        );
        final paravisor = tomSecretsConfidentialState({
          platform == TomSecretsConfidentialPlatform.azureSnp
              ? 'measurement'
              : 'mrtd': List.filled(
            48,
            0x44,
          ),
          'pcr7': List.filled(32, 0x17),
        });
        expect(
          tomSecretsCheckConfidentialRelease(
            r,
            reportData: session,
            version: '0.130.0',
            expected: [(state: paravisor, version: null)],
          ),
          paravisor,
        );
        // Another image (another PCR 7), another session, a debug guest.
        expect(
          () => tomSecretsCheckConfidentialRelease(
            r,
            reportData: session,
            version: '0.130.0',
            expected: [
              (state: pcrState({7: 0x18}), version: null),
            ],
          ),
          _refused('measurement'),
        );
        expect(
          () => tomSecretsCheckConfidentialRelease(
            checked(platform, binding: _fill(64, 3)),
            reportData: session,
            version: '0.130.0',
            expected: [(state: want, version: null)],
          ),
          _refused('binding'),
        );
        expect(
          () => tomSecretsCheckConfidentialRelease(
            checked(platform, debug: true),
            reportData: session,
            version: '0.130.0',
            expected: [(state: want, version: null)],
          ),
          _refused('debug'),
        );
      });

      test('${platform.id}: another attestation key, changed runtime data '
          'and changed PCRs are refused', () {
        expect(() => checked(platform, otherKey: true), _refused('signature'));
        expect(
          () => checked(platform, tamperRuntime: true),
          _refused('binding'),
        );
        expect(
          () => checked(platform, tamperPcrs: true),
          _refused('signature'),
        );
      });
    }

    test('azure-tdx: a quote of another TD report is refused; an HCL report '
        'of SEV-SNP with TDX evidence is refused', () {
      expect(
        () => checked(
          TomSecretsConfidentialPlatform.azureTdx,
          otherTdxQuote: true,
        ),
        _refused('binding'),
      );
      final snp = TomSecretsFakeConfidential.azureEvidence(
        platform: TomSecretsConfidentialPlatform.azureSnp,
        reportData: session,
      );
      final tdx = TomSecretsFakeConfidential.azureEvidence(
        platform: TomSecretsConfidentialPlatform.azureTdx,
        reportData: session,
      );
      expect(
        () => tomSecretsCheckAzureEvidence(
          hcl: TomSecretsAzureHclReport.parse(snp.hcl),
          hardware: tomSecretsVerifyTdxQuote(
            tdx.tdxQuote!,
            now: _now,
            trustedRoots: TomSecretsFakeConfidential.trustedTdxRoots,
          ),
          tpmQuote: snp.tpmQuote,
          tpmSignature: snp.tpmSignature,
          pcrs: snp.pcrs,
        ),
        _refused('platform'),
      );
    });

    test('the platform\'s collateral is checked as for its hardware', () {
      final snp = checked(TomSecretsConfidentialPlatform.azureSnp);
      expect(
        tomSecretsCheckConfidentialCollateral(
          snp,
          now: _now,
          amdCrl: TomSecretsFakeConfidential.snpCrl(),
        ).unavailable,
        isEmpty,
      );
      expect(
        () => tomSecretsCheckConfidentialCollateral(
          snp,
          now: _now,
          amdCrl: TomSecretsFakeConfidential.snpCrl(revokeVcek: true),
        ),
        _refused('revoked'),
      );
      final tdx = checked(TomSecretsConfidentialPlatform.azureTdx);
      expect(
        tomSecretsCheckConfidentialCollateral(
          tdx,
          now: _now,
          tdx: TomSecretsFakeConfidential.tdxCollateral(),
          trustedTdxRoots: TomSecretsFakeConfidential.trustedTdxRoots,
        ).status,
        'UpToDate',
      );
    });

    test('a malformed HCL report is refused as format', () {
      final e = TomSecretsFakeConfidential.azureEvidence(
        platform: TomSecretsConfidentialPlatform.azureSnp,
        reportData: session,
      );
      for (final bad in [
        e.hcl.sublist(0, 100),
        Uint8List.fromList(e.hcl)..[0] = 0,
        Uint8List.fromList(e.hcl)..[32 + 1184 + 8] = 3,
      ]) {
        expect(() => TomSecretsAzureHclReport.parse(bad), _refused('format'));
      }
    });
  });

  test('states: SEV-SNP and TDX name no PCR, Azure at least one; the '
      'expectation takes only its platform\'s', () {
    final pcrs = tomSecretsConfidentialState({'pcr7': List.filled(32, 7)});
    final snp = tomSecretsConfidentialState({
      'measurement': List.filled(48, 1),
    });
    expect(
      tomSecretsConfidentialStateFits(
        pcrs,
        TomSecretsConfidentialPlatform.azureSnp,
      ),
      isTrue,
    );
    expect(
      tomSecretsConfidentialStateFits(
        pcrs,
        TomSecretsConfidentialPlatform.sevSnp,
      ),
      isFalse,
    );
    expect(
      tomSecretsConfidentialStateFits(
        snp,
        TomSecretsConfidentialPlatform.azureTdx,
      ),
      isFalse,
    );
    expect(tomSecretsConfidentialMeasurementsOf(pcrs).keys, ['pcr7']);
    expect(
      () => tomSecretsConfidentialMeasurementsOf('pcr24:${'0' * 64}'),
      throwsFormatException,
    );
    final e = TomSecretsConfidentialExpectation(
      platform: TomSecretsConfidentialPlatform.azureSnp,
    );
    expect(e.withNext(pcrs, version: '1').current, pcrs);
    expect(() => e.withNext(snp), throwsArgumentError);
    expect(TomSecretsConfidentialPlatform.of('azure-tdx')?.isAzure, isTrue);
    expect(
      TomSecretsConfidentialPlatform.azureTdx.hardware,
      TomSecretsConfidentialPlatform.tdx,
    );
  });
}
