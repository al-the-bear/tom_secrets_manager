// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The guest under Azure's paravisor (security.md, A confidential
/// VM (M2)): its evidence from the vTPM through tpm2-tools and from Azure's
/// instance metadata service, against a fake of both: the HCL report read,
/// the quote of PCRs 0 to 23 asked with the binding's SHA-256, the TD
/// report's quote asked of the metadata service on TDX, the VCEK and chain
/// taken from it on SEV-SNP; no vTPM, no guest. Demo data only.
@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:test/test.dart';
import 'package:tom_secrets_core/confidential_testing.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

String _pem(Uint8List der) =>
    '-----BEGIN CERTIFICATE-----\n${base64.encode(der)}\n'
    '-----END CERTIFICATE-----\n';

void main() {
  final binding = Uint8List.fromList(List.filled(64, 5));

  for (final platform in [
    TomSecretsConfidentialPlatform.azureSnp,
    TomSecretsConfidentialPlatform.azureTdx,
  ]) {
    test('${platform.id}: the HCL report, the vTPM quote and the metadata '
        'service\'s part handed over as one piece of evidence', () async {
      final e = TomSecretsFakeConfidential.azureEvidence(
        platform: platform,
        reportData: binding,
      );
      final calls = <List<String>>[];
      Future<ProcessResult> run(String exe, List<String> args) async {
        calls.add([exe, ...args]);
        String after(String flag) => args[args.indexOf(flag) + 1];
        if (exe == 'tpm2_nvread') {
          File(after('-o')).writeAsBytesSync(e.hcl);
        } else if (exe == 'tpm2_quote') {
          File(after('-m')).writeAsBytesSync(e.tpmQuote);
          File(after('-s')).writeAsBytesSync(e.tpmSignature);
          File(after('-o')).writeAsBytesSync(e.pcrs);
        }
        return ProcessResult(0, 0, '', '');
      }

      final asked = <String, Object?>{};
      final imds = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => imds.close(force: true));
      final certs = TomSecretsFakeConfidential.snpCertificates;
      imds.listen((request) async {
        asked[request.uri.path] = request.method == 'POST'
            ? jsonDecode(await utf8.decodeStream(request))
            : request.headers.value('Metadata');
        request.response.write(
          jsonEncode(
            request.uri.path == '/acc/tdquote'
                ? {'quote': base64Url.encode(e.tdxQuote!).replaceAll('=', '')}
                : {
                    'vcekCert': _pem(certs[0]),
                    'certificateChain': _pem(certs[1]) + _pem(certs[2]),
                  },
          ),
        );
        await request.response.close();
      });
      final guest = await TomSecretsAzureVtpmGuest.detect(
        run: run,
        metadata: Uri.parse('http://127.0.0.1:${imds.port}'),
      );
      expect(guest?.platform, platform);
      final evidence = await guest!.report(binding);
      expect(evidence.platform, platform);
      expect(evidence.evidence, e.hcl);
      expect(evidence.azure!.tpmQuote, e.tpmQuote);
      expect(evidence.azure!.pcrs, e.pcrs);
      final quote = calls.firstWhere((c) => c.first == 'tpm2_quote');
      expect(quote, containsAllInOrder(['-c', '0x81000003']));
      expect(
        quote,
        containsAllInOrder([
          '-q',
          [
            for (final b in crypto.sha256.convert(binding).bytes)
              b.toRadixString(16).padLeft(2, '0'),
          ].join(),
        ]),
      );
      expect(
        quote,
        contains('sha256:${List.generate(24, (i) => i).join(',')}'),
      );
      expect(
        calls.firstWhere((c) => c.first == 'tpm2_nvread').last,
        '0x01400001',
      );
      if (platform == TomSecretsConfidentialPlatform.azureTdx) {
        expect(evidence.azure!.tdxQuote, e.tdxQuote);
        final td = TomSecretsAzureHclReport.parse(e.hcl).hardwareReport;
        expect(
          base64Url.decode(
            base64Url.normalize(
              (asked['/acc/tdquote']! as Map)['report'] as String,
            ),
          ),
          td,
        );
        expect(evidence.certificates, isEmpty);
      } else {
        expect(asked['/metadata/THIM/amd/certification'], 'true');
        expect(evidence.certificates['vcek'], certs[0]);
        expect(evidence.certificates['ark'], certs[2]);
      }
      // As the release_needed message carries it, and read back.
      final json = tomSecretsConfidentialEvidenceToJson(evidence);
      expect(json['platform'], platform.id);
      expect(
        TomSecretsAzureVtpmEvidence.fromJson(json['azure']).tpmSignature,
        e.tpmSignature,
      );
    });
  }

  test('no vTPM holding an HCL report: no guest', () async {
    expect(
      await TomSecretsAzureVtpmGuest.detect(
        run: (exe, args) async => ProcessResult(0, 1, '', 'no such index'),
      ),
      isNull,
    );
    expect(
      await TomSecretsAzureVtpmGuest.detect(tpmDevice: '/nonexistent/tpm'),
      isNull,
    );
  });
}
