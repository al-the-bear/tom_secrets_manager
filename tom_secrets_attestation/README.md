# Tom Secrets Attestation

The evidence of confidential VMs, checked as a releasing party checks it
before it hands a confidential server its slot key: AMD SEV-SNP reports,
Intel TDX quotes, and guests under Azure's paravisor (the vTPM's HCL report
and quote), against their vendors' chains and collateral and against what
the server's approvers expect. Pure Dart, without any vault format:
`tom_secrets_core` re-exports it, and the tsm server (`tom_secrets_relay`),
which releases slot keys too, uses it without reaching KDBX.

## What it holds

| Part | API |
| --- | --- |
| SEV-SNP reports (VCEK or VLEK, ASK or ASVK, the ARK pinned per product) and TDX quotes (version 4 and 5, the PCK chain to the Intel SGX Root CA); a debug guest refused | `tomSecretsVerifySevSnpReport`, `tomSecretsVerifyTdxQuote`, `TomSecretsConfidentialReport` |
| Launch measurement states (`measurement:`, `mrtd:` with `rtmr0` to `rtmr2`, on Azure `pcr<n>:`), the release's binding, the check against the expectation | `tomSecretsConfidentialState`, `tomSecretsConfidentialStateFits`, `tomSecretsConfidentialReportData`, `tomSecretsCheckConfidentialRelease` |
| The platform against AMD's and Intel's collateral: revocation lists, a minimum TCB, Intel's TCB info and QE identity | `tomSecretsCheckConfidentialCollateral`, `TomSecretsConfidentialTcbPolicy`, `TomSecretsTdxCollateral` |
| A guest under Azure's paravisor: the HCL report, the vTPM quote | `TomSecretsAzureHclReport`, `TomSecretsTpmQuote`, `tomSecretsCheckAzureEvidence` |
| What a server's approvers expect, with the escrowed slot key | `TomSecretsConfidentialExpectation` |
| The whole release check and the fetchers of AMD's KDS and Intel's PCS (`release.dart`, `dart:io`) | `tomSecretsCheckConfidentialRequest`, `tomSecretsConfidentialServerBinding`, `TomSecretsAmdKds`, `TomSecretsIntelPcs`, `TomSecretsAzureVtpmEvidence` |
| DER, certificates, revocation lists, ECDSA, RSASSA-PSS and RSASSA-PKCS1-v1_5 (`x509.dart`) | `TomSecretsDer`, `TomSecretsCertificate`, `TomSecretsCrl` |
| Fake platforms for tests (`testing.dart`) | `TomSecretsFakeConfidential` |

## Using it

```dart
import 'package:tom_secrets_attestation/release.dart';
import 'package:tom_secrets_attestation/tom_secrets_attestation.dart';

final checked = await tomSecretsCheckConfidentialRequest(
  request, // platform, evidence, certificates, azure, recipient, version
  handshakeHash: binding,
  expectation: expectation,
  now: DateTime.now().toUtc(),
  kds: TomSecretsAmdKds(),
  pcs: TomSecretsIntelPcs(),
);
// Seal the escrowed slot key to checked.recipient.
```

## Limits

- It checks evidence and collateral; it does not make evidence (the
  service's guests do, through configfs-tsm or Azure's vTPM).
- The collateral is fetched where it is checked; a fetch that fails leaves
  that part unchecked unless the expectation requires collateral.

## More

The design: `tom_secrets_manager/doc/security.md` (A confidential VM (M2))
and protocol.md 6.11 in `tom_secrets_clients`; the API summary:
[doc/api/api_summary_attestation.md](doc/api/api_summary_attestation.md).
