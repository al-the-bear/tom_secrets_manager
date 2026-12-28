// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A confidential VM's platform against its collateral (security.md,
/// A confidential VM (M2)): recorded collateral of AMD's and Intel's
/// services (AMD's Milan revocation list, Intel's TCB info for the
/// recorded quotes' FMSPCs, the TD QE identity, the PCK and root CA
/// revocation lists, fetched on 2026-12-28) with the recorded evidence, and
/// fake collateral for every refusal: revoked keys, a TCB below the
/// minimum, a status not accepted, collateral that does not hold.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_attestation/testing.dart';
import 'package:tom_secrets_attestation/tom_secrets_attestation.dart';

const _dir = 'test/fixtures/confidential';

/// When the recorded collateral is current (AMD's list until 2027-01-09,
/// Intel's PCK list from 2026-12-28).
final _recordedNow = DateTime.utc(2027, 1, 2);
final _now = DateTime.utc(2027, 1, 15);

List<Uint8List> _pems(String text) => [
  for (final m in RegExp(
    r'-----BEGIN CERTIFICATE-----([^-]+)-----END CERTIFICATE-----',
  ).allMatches(text))
    base64.decode(m[1]!.replaceAll(RegExp(r'\s'), '')),
];

Uint8List _read(String name) => File('$_dir/$name').readAsBytesSync();

Matcher _refused(String reason) => throwsA(
  isA<TomSecretsConfidentialRefused>().having(
    (e) => e.reason,
    'reason',
    reason,
  ),
);

Uint8List _fill(int n, int v) => Uint8List.fromList(List.filled(n, v));

void main() {
  group('recorded SEV-SNP collateral (Milan)', () {
    final report = tomSecretsVerifySevSnpReport(
      _read('snp_report.bin'),
      certificates: [
        _read('snp_vcek.der'),
        ..._pems(File('$_dir/snp_milan_chain.pem').readAsStringSync()),
      ],
      now: _recordedNow,
    );

    test('AMD\'s list, signed by the ARK and current, revokes neither the '
        'ASK nor the VCEK; the reported TCB is read', () {
      final t = tomSecretsCheckConfidentialCollateral(
        report,
        now: _recordedNow,
        amdCrl: _read('amd_milan.crl'),
      );
      expect(t.unavailable, isEmpty);
      expect(t.status, isNull);
      expect(report.reportedTcb, containsPair('snp', 5));
    });

    test('a minimum the platform does not reach is refused as tcb; one it '
        'reaches holds; fmc is not checked on Milan', () {
      final tcb = report.reportedTcb!;
      expect(
        () => tomSecretsCheckConfidentialCollateral(
          report,
          now: _recordedNow,
          amdCrl: _read('amd_milan.crl'),
          policy: TomSecretsConfidentialTcbPolicy(
            minimumTcb: {'snp': tcb['snp']! + 1},
          ),
        ),
        _refused('tcb'),
      );
      tomSecretsCheckConfidentialCollateral(
        report,
        now: _recordedNow,
        amdCrl: _read('amd_milan.crl'),
        policy: TomSecretsConfidentialTcbPolicy(
          minimumTcb: {...tcb, 'fmc': 9},
          requireCollateral: true,
        ),
      );
    });

    test('a list past its next update, or another issuer\'s, is not '
        'checked: refused only when required', () {
      for (final (crl, now) in [
        (_read('amd_milan.crl'), _now),
        (_read('intel_root.crl'), _recordedNow),
      ]) {
        final t = tomSecretsCheckConfidentialCollateral(
          report,
          now: now,
          amdCrl: crl,
        );
        expect(t.unavailable, [startsWith('AMD revocation list: not')]);
        expect(
          () => tomSecretsCheckConfidentialCollateral(
            report,
            now: now,
            amdCrl: crl,
            policy: TomSecretsConfidentialTcbPolicy(requireCollateral: true),
          ),
          _refused('collateral'),
        );
      }
    });
  });

  group('recorded TDX collateral', () {
    final chain = _pems(
      File('$_dir/intel_tcb_signing_chain.pem').readAsStringSync(),
    );
    TomSecretsTdxCollateral collateral(String fmspc) => TomSecretsTdxCollateral(
      tcbInfo: File('$_dir/tdx_tcb_info_$fmspc.json').readAsStringSync(),
      tcbInfoChain: chain,
      qeIdentity: File('$_dir/tdx_qe_identity.json').readAsStringSync(),
      qeIdentityChain: chain,
      pckCrl: _read('intel_pck_platform.crl'),
      rootCrl: _read('intel_root.crl'),
    );

    test('the version 5 quote: Intel\'s collateral holds, the PCK '
        'certificate is not revoked, platform, TDX module and QE are up to '
        'date; another platform\'s TCB info is not checked', () {
      final report = tomSecretsVerifyTdxQuote(
        _read('tdx_quote_v5.dat'),
        now: _recordedNow,
      );
      final t = tomSecretsCheckConfidentialCollateral(
        report,
        now: _recordedNow,
        tdx: collateral('90c06f000000'),
        policy: TomSecretsConfidentialTcbPolicy(
          acceptedStatuses: ['UpToDate'],
          requireCollateral: true,
        ),
      );
      expect(t.unavailable, isEmpty);
      expect(t.status, 'UpToDate');
      expect(t.parts, {
        'platform': 'UpToDate',
        'module': 'UpToDate',
        'qe': 'UpToDate',
      });
      expect(t.refs, ['tcb: UpToDate']);
      final wrong = tomSecretsCheckConfidentialCollateral(
        report,
        now: _recordedNow,
        tdx: collateral('50806f000000'),
      );
      expect(wrong.unavailable, ['TCB info: another platform\'s']);
      expect(wrong.parts.keys, ['qe']);
    });

    test('the version 4 quote, a platform of 2023: older than every level '
        'Intel still lists, refused as tcb', () {
      final report = tomSecretsVerifyTdxQuote(
        _read('tdx_quote_v4.dat'),
        now: _recordedNow,
      );
      expect(
        () => tomSecretsCheckConfidentialCollateral(
          report,
          now: _recordedNow,
          tdx: collateral('50806f000000'),
        ),
        _refused('tcb'),
      );
    });
  });

  group('fake SEV-SNP collateral', () {
    final report = tomSecretsVerifySevSnpReport(
      TomSecretsFakeConfidential.snpReport(
        measurement: _fill(48, 1),
        reportData: _fill(64, 2),
      ),
      certificates: TomSecretsFakeConfidential.snpCertificates,
      now: _now,
      trustedArks: TomSecretsFakeConfidential.trustedArks,
    );

    test('a revoked ASK or VCEK is refused as revoked', () {
      expect(
        tomSecretsCheckConfidentialCollateral(
          report,
          now: _now,
          amdCrl: TomSecretsFakeConfidential.snpCrl(),
        ).unavailable,
        isEmpty,
      );
      for (final crl in [
        TomSecretsFakeConfidential.snpCrl(revokeAsk: true),
        TomSecretsFakeConfidential.snpCrl(revokeVcek: true),
      ]) {
        expect(
          () => tomSecretsCheckConfidentialCollateral(
            report,
            now: _now,
            amdCrl: crl,
          ),
          _refused('revoked'),
        );
      }
    });

    test('below the minimum TCB (boot loader, microcode) refused as tcb; '
        'no list fetched: refused only when required', () {
      for (final minimum in [
        {'bl': 4},
        {'ucode': 0x49},
      ]) {
        expect(
          () => tomSecretsCheckConfidentialCollateral(
            report,
            now: _now,
            policy: TomSecretsConfidentialTcbPolicy(minimumTcb: minimum),
          ),
          _refused('tcb'),
        );
      }
      final t = tomSecretsCheckConfidentialCollateral(
        report,
        now: _now,
        policy: TomSecretsConfidentialTcbPolicy(
          minimumTcb: {'bl': 3, 'tee': 0, 'snp': 8, 'ucode': 0x48},
        ),
      );
      expect(t.unavailable, ['AMD revocation list: not fetched']);
      expect(t.refs, ['unchecked: AMD revocation list: not fetched']);
      expect(
        () => tomSecretsCheckConfidentialCollateral(
          report,
          now: _now,
          amdCrl: TomSecretsFakeConfidential.snpCrl(
            nextUpdate: DateTime.utc(2026),
          ),
          policy: TomSecretsConfidentialTcbPolicy(requireCollateral: true),
        ),
        _refused('collateral'),
      );
    });
  });

  group('fake TDX collateral', () {
    TomSecretsConfidentialReport quote({
      List<int>? teeTcbSvn,
      List<int>? mrSignerSeam,
      int qeIsvSvn = 4,
      List<int>? qeMrSigner,
    }) => tomSecretsVerifyTdxQuote(
      TomSecretsFakeConfidential.tdxQuote(
        mrtd: _fill(48, 1),
        reportData: _fill(64, 2),
        teeTcbSvn: teeTcbSvn,
        mrSignerSeam: mrSignerSeam,
        qeIsvSvn: qeIsvSvn,
        qeMrSigner: qeMrSigner,
      ),
      now: _now,
      trustedRoots: TomSecretsFakeConfidential.trustedTdxRoots,
    );
    TomSecretsConfidentialTcb check(
      TomSecretsConfidentialReport r,
      TomSecretsTdxCollateral? c, {
      TomSecretsConfidentialTcbPolicy? policy,
    }) => tomSecretsCheckConfidentialCollateral(
      r,
      now: _now,
      tdx: c,
      policy: policy,
      trustedTdxRoots: TomSecretsFakeConfidential.trustedTdxRoots,
    );

    test('the demo platform is up to date: platform, module and QE', () {
      final t = check(quote(), TomSecretsFakeConfidential.tdxCollateral());
      expect(t.status, 'UpToDate');
      expect(t.parts, {
        'platform': 'UpToDate',
        'module': 'UpToDate',
        'qe': 'UpToDate',
      });
      expect(t.unavailable, isEmpty);
    });

    test('out of date: accepted by default, refused as tcb when the '
        'approvers accept only UpToDate; Revoked refused as revoked', () {
      final behind = TomSecretsFakeConfidential.tdxCollateral(
        tcbLevels: [
          TomSecretsFakeConfidential.tdxTcbLevel(sgx: 3, status: 'UpToDate'),
          TomSecretsFakeConfidential.tdxTcbLevel(
            status: 'OutOfDate',
            advisories: ['INTEL-SA-00001'],
          ),
        ],
      );
      final t = check(quote(), behind);
      expect(t.status, 'OutOfDate');
      expect(t.advisories, ['INTEL-SA-00001']);
      expect(
        () => check(
          quote(),
          behind,
          policy: TomSecretsConfidentialTcbPolicy(
            acceptedStatuses: ['UpToDate'],
          ),
        ),
        _refused('tcb'),
      );
      expect(
        () => check(
          quote(),
          TomSecretsFakeConfidential.tdxCollateral(
            tcbLevels: [
              TomSecretsFakeConfidential.tdxTcbLevel(status: 'Revoked'),
            ],
          ),
        ),
        _refused('revoked'),
      );
      // The TDX module's own level: older than any Intel lists.
      expect(
        () => check(
          quote(teeTcbSvn: [1, 1, 2, ...List.filled(13, 0)]),
          TomSecretsFakeConfidential.tdxCollateral(),
        ),
        _refused('tcb'),
      );
      expect(
        check(
          quote(teeTcbSvn: [1, 1, 2, ...List.filled(13, 0)]),
          TomSecretsFakeConfidential.tdxCollateral(
            moduleLevels: [(3, 'UpToDate'), (1, 'OutOfDate')],
          ),
        ).parts['module'],
        'OutOfDate',
      );
      // A platform below every level Intel lists.
      expect(
        () => check(
          quote(),
          TomSecretsFakeConfidential.tdxCollateral(
            tcbLevels: [
              TomSecretsFakeConfidential.tdxTcbLevel(
                pceSvn: 12,
                status: 'UpToDate',
              ),
            ],
          ),
        ),
        _refused('tcb'),
      );
    });

    test('a revoked PCK certificate or TCB signing key is refused as '
        'revoked', () {
      for (final c in [
        TomSecretsFakeConfidential.tdxCollateral(revokePck: true),
        TomSecretsFakeConfidential.tdxCollateral(revokeSigner: true),
      ]) {
        expect(() => check(quote(), c), _refused('revoked'));
      }
    });

    test('the QE: an older one is out of date, another signer\'s is '
        'refused; the TDX module must be Intel\'s', () {
      expect(
        check(
          quote(qeIsvSvn: 2),
          TomSecretsFakeConfidential.tdxCollateral(),
        ).parts['qe'],
        'OutOfDate',
      );
      expect(
        () => check(
          quote(qeMrSigner: _fill(32, 0x22)),
          TomSecretsFakeConfidential.tdxCollateral(),
        ),
        _refused('tcb'),
      );
      expect(
        () => check(
          quote(mrSignerSeam: _fill(48, 0x33)),
          TomSecretsFakeConfidential.tdxCollateral(),
        ),
        _refused('tcb'),
      );
    });

    test('collateral that does not hold (changed, expired, another '
        'platform\'s, none) is not checked; refused only when required', () {
      final r = quote();
      for (final (c, unavailable) in [
        (
          TomSecretsFakeConfidential.tdxCollateral(tamper: true),
          ['TCB info: its signature does not hold'],
        ),
        (
          TomSecretsFakeConfidential.tdxCollateral(fmspc: 'ffffffffffff'),
          ['TCB info: another platform\'s'],
        ),
        (
          TomSecretsFakeConfidential.tdxCollateral(
            nextUpdate: DateTime.utc(2026),
          ),
          [
            'root CA revocation list: not current',
            'PCK revocation list: not current',
            'TCB info: not current',
            'QE identity: not current',
          ],
        ),
        (
          null,
          [
            'root CA revocation list: not fetched',
            'PCK revocation list: not fetched',
            'TCB info: not fetched',
            'QE identity: not fetched',
          ],
        ),
      ]) {
        expect(check(r, c).unavailable, unavailable);
        expect(
          () => check(
            r,
            c,
            policy: TomSecretsConfidentialTcbPolicy(requireCollateral: true),
          ),
          _refused('collateral'),
        );
      }
      // Collateral signed under a root the approver does not trust.
      expect(
        tomSecretsCheckConfidentialCollateral(
          r,
          now: _now,
          tdx: TomSecretsFakeConfidential.tdxCollateral(),
        ).unavailable,
        containsAll([
          'TCB info: not signed under Intel\'s root',
          'QE identity: not signed under Intel\'s root',
        ]),
      );
    });
  });

  test('a policy is read back from its JSON; an unknown component or '
      'status, or Revoked, is refused; the expectation keeps it', () {
    final p = TomSecretsConfidentialTcbPolicy(
      minimumTcb: {'bl': 3, 'ucode': 72},
      acceptedStatuses: ['UpToDate', 'SWHardeningNeeded'],
      requireCollateral: true,
    );
    expect(p.toJson(), {
      'minimum': {'bl': 3, 'ucode': 72},
      'accepted': ['UpToDate', 'SWHardeningNeeded'],
      'required': true,
    });
    final back = TomSecretsConfidentialTcbPolicy.fromJson(
      jsonDecode(jsonEncode(p.toJson())),
    );
    expect(back.toJson(), p.toJson());
    expect(TomSecretsConfidentialTcbPolicy.fromJson(null).isDefault, isTrue);
    for (final bad in [
      () => TomSecretsConfidentialTcbPolicy(minimumTcb: {'cpu': 1}),
      () => TomSecretsConfidentialTcbPolicy(minimumTcb: {'bl': 256}),
      () => TomSecretsConfidentialTcbPolicy(acceptedStatuses: ['Fine']),
      () => TomSecretsConfidentialTcbPolicy(acceptedStatuses: ['Revoked']),
    ]) {
      expect(bad, throwsArgumentError);
    }
    final e = TomSecretsConfidentialExpectation(
      platform: TomSecretsConfidentialPlatform.sevSnp,
    ).withTcb(p);
    expect(e.toJson()['tcb'], p.toJson());
    expect(
      TomSecretsConfidentialExpectation.fromJson(
        jsonDecode(jsonEncode(e.toJson())),
      )!.tcb.toJson(),
      p.toJson(),
    );
    expect(
      TomSecretsConfidentialExpectation(
        platform: TomSecretsConfidentialPlatform.tdx,
      ).toJson().containsKey('tcb'),
      isFalse,
    );
  });
}
