// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The evidence of a confidential VM (security.md, Measured key
/// release, M2): recorded evidence of real platforms (a SEV-SNP report of
/// a Milan chip with its VCEK and AMD's chain; TDX quotes of version 4 and
/// 5 with their PCK chains, from Google's go-sev-guest and go-tdx-guest,
/// Apache-2.0) and fake evidence of demo chains: what holds is answered,
/// a wrong signature, a wrong chain, another measurement, another version,
/// a stale report, a debug guest, another chip or TCB are refused.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_attestation/testing.dart';
import 'package:tom_secrets_attestation/tom_secrets_attestation.dart';

const _dir = 'test/fixtures/confidential';
final _now = DateTime.utc(2027, 1, 15);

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

void main() {
  final session = tomSecretsConfidentialReportData(
    handshakeHash: _fill(32, 7),
    recipient: 'age1pq1demo',
    version: '0.128.0',
  );

  group('recorded SEV-SNP (Milan)', () {
    final report = File('$_dir/snp_report.bin').readAsBytesSync();
    final certs = [
      File('$_dir/snp_vcek.der').readAsBytesSync(),
      ..._pems(File('$_dir/snp_milan_chain.pem').readAsStringSync()),
    ];

    test('the chain to AMD\'s pinned ARK and the VCEK\'s signature hold; '
        'the VCEK names the report\'s chip and TCB', () {
      final r = tomSecretsVerifySevSnpReport(
        report,
        certificates: certs,
        now: _now,
      );
      expect(r.platform, TomSecretsConfidentialPlatform.sevSnp);
      expect(r.product, 'Milan');
      expect(r.chip, startsWith('3ac3fe21e13fb099'));
      expect(r.state, startsWith('measurement:b07af9620f3b839b'));
      // This guest was launched with the debug policy: no release.
      expect(r.debug, isTrue);
      expect(
        () => tomSecretsCheckConfidentialRelease(
          r,
          reportData: r.reportData,
          version: '1',
          expected: [(state: r.state, version: null)],
        ),
        _refused('debug'),
      );
      expect(
        tomSecretsSevSnpVcekPath(report, 'Milan'),
        allOf(startsWith('/vcek/v1/Milan/3ac3fe21'), contains('snpSPL=5')),
      );
    });

    test('a changed byte, a missing ARK, another ARK and a chain not valid '
        'now are refused', () {
      final changed = Uint8List.fromList(report)..[0x90] ^= 1;
      expect(
        () => tomSecretsVerifySevSnpReport(
          changed,
          certificates: certs,
          now: _now,
        ),
        _refused('signature'),
      );
      expect(
        () => tomSecretsVerifySevSnpReport(
          report,
          certificates: certs.sublist(0, 2),
          now: _now,
        ),
        _refused('chain'),
      );
      expect(
        () => tomSecretsVerifySevSnpReport(
          report,
          certificates: certs,
          now: _now,
          trustedArks: TomSecretsFakeConfidential.trustedArks,
        ),
        _refused('chain'),
      );
      expect(
        () => tomSecretsVerifySevSnpReport(
          report,
          certificates: certs,
          now: DateTime.utc(2031),
        ),
        _refused('chain'),
      );
    });
  });

  group('recorded TDX', () {
    for (final f in ['tdx_quote_v4.dat', 'tdx_quote_v5.dat']) {
      test('$f: the PCK chain to Intel\'s root, the QE report and the quote '
          'hold; its state releases when expected', () {
        final quote = File('$_dir/$f').readAsBytesSync();
        final r = tomSecretsVerifyTdxQuote(quote, now: _now);
        expect(r.debug, isFalse);
        expect(r.state, matches(tomSecretsConfidentialStatePattern));
        expect(
          tomSecretsCheckConfidentialRelease(
            r,
            reportData: r.reportData,
            version: '0.128.0',
            expected: [(state: r.state, version: '0.128.0')],
          ),
          r.state,
        );
        final changed = Uint8List.fromList(quote)
          ..[quote[0] == 4 ? 200 : 206] ^= 1;
        expect(
          () => tomSecretsVerifyTdxQuote(changed, now: _now),
          _refused('signature'),
        );
        expect(
          () => tomSecretsVerifyTdxQuote(
            quote,
            now: _now,
            trustedRoots: TomSecretsFakeConfidential.trustedTdxRoots,
          ),
          _refused('chain'),
        );
      });
    }
  });

  group('fake SEV-SNP', () {
    final measurement = _fill(48, 0x11);
    TomSecretsConfidentialReport verify(Uint8List report) =>
        tomSecretsVerifySevSnpReport(
          report,
          certificates: TomSecretsFakeConfidential.snpCertificates,
          now: _now,
          trustedArks: TomSecretsFakeConfidential.trustedArks,
        );
    final expected = [
      (
        state: tomSecretsConfidentialState({'measurement': measurement}),
        version: '0.128.0',
      ),
    ];

    test('the expected measurement, session and version release', () {
      final r = verify(
        TomSecretsFakeConfidential.snpReport(
          measurement: measurement,
          reportData: session,
        ),
      );
      expect(
        tomSecretsCheckConfidentialRelease(
          r,
          reportData: session,
          version: '0.128.0',
          expected: expected,
        ),
        expected.single.state,
      );
    });

    test('another measurement, another version, a stale report, a debug '
        'guest, other host data are refused', () {
      TomSecretsConfidentialReport report({
        List<int>? m,
        List<int>? data,
        bool debug = false,
        List<int>? host,
      }) => verify(
        TomSecretsFakeConfidential.snpReport(
          measurement: m ?? measurement,
          reportData: data ?? session,
          debug: debug,
          hostData: host,
        ),
      );
      void check(TomSecretsConfidentialReport r, {String? hostData}) =>
          tomSecretsCheckConfidentialRelease(
            r,
            reportData: session,
            version: '0.128.0',
            expected: expected,
            hostData: hostData,
          );
      expect(() => check(report(m: _fill(48, 0x22))), _refused('measurement'));
      expect(
        () => tomSecretsCheckConfidentialRelease(
          report(),
          reportData: session,
          version: '0.127.0',
          expected: expected,
        ),
        _refused('version'),
      );
      // A report of an earlier session (another handshake hash).
      final stale = tomSecretsConfidentialReportData(
        handshakeHash: _fill(32, 8),
        recipient: 'age1pq1demo',
        version: '0.128.0',
      );
      expect(() => check(report(data: stale)), _refused('binding'));
      expect(() => check(report(debug: true)), _refused('debug'));
      expect(
        () => check(report(host: _fill(32, 1)), hostData: '02' * 32),
        _refused('host_data'),
      );
      check(report(host: _fill(32, 2)), hostData: '02' * 32);
      expect(
        () => tomSecretsCheckConfidentialRelease(
          report(),
          reportData: session,
          version: '0.128.0',
          expected: const [],
        ),
        _refused('expectation'),
      );
    });

    test('a wrong signature, another chip and another TCB are refused', () {
      expect(
        () => verify(
          TomSecretsFakeConfidential.snpReport(
            measurement: measurement,
            reportData: session,
            tamper: true,
          ),
        ),
        _refused('signature'),
      );
      expect(
        () => verify(
          TomSecretsFakeConfidential.snpReport(
            measurement: measurement,
            reportData: session,
            chip: _fill(64, 0xcd),
          ),
        ),
        _refused('chip'),
      );
      expect(
        () => verify(
          TomSecretsFakeConfidential.snpReport(
            measurement: measurement,
            reportData: session,
            tcb: TomSecretsFakeConfidential.tcb + 1,
          ),
        ),
        _refused('tcb'),
      );
    });
  });

  group('fake TDX', () {
    final mrtd = _fill(48, 0x31);
    final rtmrs = [_fill(48, 0x40), _fill(48, 0x41), _fill(48, 0x42)];
    TomSecretsConfidentialReport verify(Uint8List quote) =>
        tomSecretsVerifyTdxQuote(
          quote,
          now: _now,
          trustedRoots: TomSecretsFakeConfidential.trustedTdxRoots,
        );
    final state = tomSecretsConfidentialState({
      'mrtd': mrtd,
      'rtmr0': rtmrs[0],
      'rtmr1': rtmrs[1],
      'rtmr2': rtmrs[2],
    });

    test('the expected quote releases; an expectation of MRTD alone holds '
        'for any RTMR', () {
      final r = verify(
        TomSecretsFakeConfidential.tdxQuote(
          mrtd: mrtd,
          rtmrs: rtmrs,
          reportData: session,
        ),
      );
      expect(r.state, state);
      expect(
        tomSecretsCheckConfidentialRelease(
          r,
          reportData: session,
          version: '0.128.0',
          expected: [(state: state, version: '0.128.0')],
        ),
        state,
      );
      final mrtdOnly = tomSecretsConfidentialState({'mrtd': mrtd});
      expect(
        tomSecretsCheckConfidentialRelease(
          r,
          reportData: session,
          version: '0.128.0',
          expected: [(state: mrtdOnly, version: null)],
        ),
        mrtdOnly,
      );
    });

    test('a wrong signature, another RTMR, a debug TD, the next image '
        'during an update', () {
      expect(
        () => verify(
          TomSecretsFakeConfidential.tdxQuote(
            mrtd: mrtd,
            rtmrs: rtmrs,
            reportData: session,
            tamper: true,
          ),
        ),
        _refused('signature'),
      );
      final other = verify(
        TomSecretsFakeConfidential.tdxQuote(
          mrtd: mrtd,
          rtmrs: [rtmrs[0], rtmrs[1], _fill(48, 0x99)],
          reportData: session,
        ),
      );
      expect(
        () => tomSecretsCheckConfidentialRelease(
          other,
          reportData: session,
          version: '0.128.0',
          expected: [(state: state, version: null)],
        ),
        _refused('measurement'),
      );
      // During an update both the current and the next image release.
      expect(
        tomSecretsCheckConfidentialRelease(
          other,
          reportData: session,
          version: '0.129.0',
          expected: [
            (state: state, version: '0.128.0'),
            (state: other.state, version: '0.129.0'),
          ],
        ),
        other.state,
      );
      final debug = verify(
        TomSecretsFakeConfidential.tdxQuote(
          mrtd: mrtd,
          rtmrs: rtmrs,
          reportData: session,
          debug: true,
        ),
      );
      expect(
        () => tomSecretsCheckConfidentialRelease(
          debug,
          reportData: session,
          version: '0.128.0',
          expected: [(state: state, version: null)],
        ),
        _refused('debug'),
      );
    });
  });

  test('a state is read back; a malformed one is refused', () {
    final s = tomSecretsConfidentialState({'measurement': _fill(48, 1)});
    expect(
      tomSecretsConfidentialMeasurementsOf(s)['measurement'],
      _fill(48, 1),
    );
    expect(
      tomSecretsConfidentialPlatformOf(s),
      TomSecretsConfidentialPlatform.sevSnp,
    );
    expect(
      () => tomSecretsConfidentialMeasurementsOf('mrtd:00'),
      throwsFormatException,
    );
  });

  test('a SEV-SNP certificate table is read by its GUIDs', () {
    final vcek = TomSecretsFakeConfidential.snpCertificates.first;
    final table = BytesBuilder();
    // VCEK's GUID 63da758d-e664-4564-adc5-f4b93be8accd, as the table
    // writes it.
    table.add([
      0x8d, 0x75, 0xda, 0x63, 0x64, 0xe6, 0x64, 0x45, //
      0xad, 0xc5, 0xf4, 0xb9, 0x3b, 0xe8, 0xac, 0xcd,
    ]);
    table.add(
      (ByteData(8)
            ..setUint32(0, 48, Endian.little)
            ..setUint32(4, vcek.length, Endian.little))
          .buffer
          .asUint8List(),
    );
    table.add(Uint8List(24));
    table.add(vcek);
    expect(tomSecretsSevSnpCertificateTable(table.toBytes()), {'vcek': vcek});
  });
}
