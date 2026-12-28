// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The release check a releasing party runs (security.md, A
/// confidential VM (M2)): a request of every platform, bound to a tsm
/// server's challenge, against the expectation; no escrow, another platform
/// or another server's challenge refused. Fake evidence, a local KDS and PCS
/// that answer nothing (collateral left unchecked). Demo data only.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_age/tom_secrets_age.dart';
import 'package:tom_secrets_attestation/release.dart';
import 'package:tom_secrets_attestation/testing.dart';
import 'package:tom_secrets_attestation/tom_secrets_attestation.dart';

final _now = DateTime.utc(2027, 1, 15);

Matcher _refused(String reason) => throwsA(
  isA<TomSecretsConfidentialRefused>().having(
    (e) => e.reason,
    'reason',
    reason,
  ),
);

void main() {
  late HttpServer nothing;
  late TomSecretsAmdKds kds;
  late TomSecretsIntelPcs pcs;
  setUpAll(() async {
    nothing = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    nothing.listen((r) async {
      r.response.statusCode = 404;
      await r.response.close();
    });
    final base = Uri.parse('http://127.0.0.1:${nothing.port}');
    kds = TomSecretsAmdKds(base: base);
    pcs = TomSecretsIntelPcs(base: base, rootCrl: base.resolve('/root.crl'));
  });
  tearDownAll(() => nothing.close(force: true));

  final nonce = List.filled(32, 9);
  final binding = tomSecretsConfidentialServerBinding(
    server: 'demo-server',
    nonce: nonce,
  );

  Future<Map<String, Object?>> request(
    TomSecretsConfidentialPlatform platform,
    TomSecretsAgeRecipient to,
    List<int> handshake,
  ) async {
    final data = tomSecretsConfidentialReportData(
      handshakeHash: handshake,
      recipient: to.toString(),
      version: '1.0.0',
    );
    final m = <String, Object?>{
      'platform': platform.id,
      'recipient': to.toString(),
      'version': '1.0.0',
    };
    final certs = TomSecretsFakeConfidential.snpCertificates;
    final snpCerts = {
      'vcek': base64.encode(certs[0]),
      'ask': base64.encode(certs[1]),
      'ark': base64.encode(certs[2]),
    };
    switch (platform) {
      case TomSecretsConfidentialPlatform.sevSnp:
        m['evidence'] = base64.encode(
          TomSecretsFakeConfidential.snpReport(
            measurement: List.filled(48, 0x44),
            reportData: data,
          ),
        );
        m['certificates'] = snpCerts;
      case TomSecretsConfidentialPlatform.tdx:
        m['evidence'] = base64.encode(
          TomSecretsFakeConfidential.tdxQuote(
            mrtd: List.filled(48, 0x44),
            reportData: data,
          ),
        );
      default:
        final e = TomSecretsFakeConfidential.azureEvidence(
          platform: platform,
          reportData: data,
          measurement: List.filled(48, 0x44),
        );
        m['evidence'] = base64.encode(e.hcl);
        m['azure'] = TomSecretsAzureVtpmEvidence(
          tpmQuote: e.tpmQuote,
          tpmSignature: e.tpmSignature,
          pcrs: e.pcrs,
          tdxQuote: e.tdxQuote,
        ).toJson();
        if (platform == TomSecretsConfidentialPlatform.azureSnp) {
          m['certificates'] = snpCerts;
        }
    }
    return m;
  }

  String stateOf(TomSecretsConfidentialPlatform p) => switch (p) {
    TomSecretsConfidentialPlatform.sevSnp => tomSecretsConfidentialState({
      'measurement': List.filled(48, 0x44),
    }),
    TomSecretsConfidentialPlatform.tdx => tomSecretsConfidentialState({
      'mrtd': List.filled(48, 0x44),
    }),
    _ => tomSecretsConfidentialState({
      for (final MapEntry(:key, :value)
          in TomSecretsFakeConfidential.azurePcrs.entries)
        'pcr$key': value,
    }),
  };

  for (final platform in TomSecretsConfidentialPlatform.values) {
    test(
      '${platform.id}: a request bound to the tsm server\'s challenge '
      'passes; another challenge, no escrow, another platform do not',
      () async {
        final guest = await TomSecretsMemberKey.generate();
        final expectation =
            TomSecretsConfidentialExpectation(platform: platform)
                .withNext(stateOf(platform), version: '1.0.0')
                .withSlotSecret(Uint8List(32));
        final m = await request(platform, guest.recipient, binding);
        Future<Object> check(
          TomSecretsConfidentialExpectation? e, {
          List<int>? handshake,
        }) => tomSecretsCheckConfidentialRequest(
          m,
          handshakeHash: handshake ?? binding,
          expectation: e,
          now: _now,
          kds: kds,
          pcs: pcs,
          trustedArks: TomSecretsFakeConfidential.trustedArks,
          trustedTdxRoots: TomSecretsFakeConfidential.trustedTdxRoots,
        );
        final ok =
            await check(expectation)
                as ({
                  String state,
                  TomSecretsConfidentialReport report,
                  TomSecretsConfidentialTcb tcb,
                  TomSecretsAgeRecipient recipient,
                });
        expect(ok.state, stateOf(platform));
        expect(ok.recipient.toString(), guest.recipient.toString());
        expect(ok.tcb.unavailable, isNotEmpty, reason: 'no KDS or PCS answers');
        await expectLater(
          check(
            expectation,
            handshake: tomSecretsConfidentialServerBinding(
              server: 'another-server',
              nonce: nonce,
            ),
          ),
          _refused('binding'),
        );
        await expectLater(
          check(TomSecretsConfidentialExpectation(platform: platform)),
          _refused('expectation'),
        );
        final other = TomSecretsConfidentialPlatform.values.firstWhere(
          (p) => p != platform,
        );
        await expectLater(
          check(
            TomSecretsConfidentialExpectation(
              platform: other,
            ).withSlotSecret(Uint8List(32)),
          ),
          _refused('platform'),
        );
      },
    );
  }

  for (final platform in TomSecretsConfidentialPlatform.values) {
    test('${platform.id}: evidence that cannot be read (too short, not '
        'base64, of the wrong type) is refused as format, with or without '
        'the chain, before a vendor is asked', () async {
      final guest = await TomSecretsMemberKey.generate();
      final expectation = TomSecretsConfidentialExpectation(platform: platform)
          .withNext(stateOf(platform), version: '1.0.0')
          .withSlotSecret(Uint8List(32));
      final good = await request(platform, guest.recipient, binding);
      final bare = {...good}..remove('certificates');
      for (final given in [good, bare]) {
        for (final evidence in <Object?>[
          base64.encode(List.filled(64, 1)),
          base64.encode(List.filled(4, 3)),
          '',
          'not base64 !',
          42,
        ]) {
          await expectLater(
            tomSecretsCheckConfidentialRequest(
              {...given, 'evidence': evidence},
              handshakeHash: binding,
              expectation: expectation,
              now: _now,
              kds: kds,
              pcs: pcs,
              trustedArks: TomSecretsFakeConfidential.trustedArks,
              trustedTdxRoots: TomSecretsFakeConfidential.trustedTdxRoots,
            ),
            _refused('format'),
            reason: '$evidence',
          );
        }
      }
    });
  }

  test('the PCK certificate\'s FMSPC is read from its SGX extension', () {
    final quote = TomSecretsFakeConfidential.tdxQuote(
      mrtd: List.filled(48, 1),
      reportData: List.filled(64, 2),
    );
    final report = tomSecretsVerifyTdxQuote(
      quote,
      now: _now,
      trustedRoots: TomSecretsFakeConfidential.trustedTdxRoots,
    );
    expect(
      tomSecretsPckFmspc(report.chain.first),
      TomSecretsFakeConfidential.fmspc,
    );
  });
}
