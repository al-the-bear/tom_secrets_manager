// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

// A fake SEV-SNP report checked against its demo chain and an expectation.
import 'package:tom_secrets_attestation/testing.dart';
import 'package:tom_secrets_attestation/tom_secrets_attestation.dart';

void main() {
  final binding = List.filled(64, 7);
  final report = tomSecretsVerifySevSnpReport(
    TomSecretsFakeConfidential.snpReport(
      measurement: List.filled(48, 0x11),
      reportData: binding,
    ),
    certificates: TomSecretsFakeConfidential.snpCertificates,
    now: DateTime.utc(2027),
    trustedArks: TomSecretsFakeConfidential.trustedArks,
  );
  print(report.state);
}
