# Changelog

## 0.1.3

- A SEV-SNP report too short to be one is refused as `format` before AMD's
  key distribution service is asked for a chain (a release request without
  certificates no longer leads to a fetch).

## 0.1.2

- Evidence that cannot be read (too short, not base64, of the wrong type)
  is refused as `format` (`TomSecretsConfidentialRefused`) instead of
  failing the releasing party; `tomSecretsSevSnpProduct` answers null for
  a short report. The check's answer is named
  `TomSecretsConfidentialCheck`.

## 0.1.1

- **[D]** `TomSecretsConfidentialExpectation.releaseServer` (`address`,
  `client`, `realm`, `identity`): the tsm server that releases the slot key
  too when no approver device answers, kept through every change and in
  the public form; `withReleaseServer`.

## 0.1.0

- **[D]** The evidence of confidential VMs and the release check, moved
  out of `tom_secrets_core` (0.6.26) so the tsm server can release a
  confidential server's slot key without reaching the vault format:
  SEV-SNP reports and TDX quotes, the platform's collateral, guests under
  Azure's paravisor, the expectation, DER and X.509, the fake platforms.
- **[D]** `release.dart`: `tomSecretsCheckConfidentialRequest` (the whole
  check of a release request, moved from `tom_secrets_service` 0.130.0's
  approver), `tomSecretsConfidentialServerBinding` (a tsm server's
  challenge in place of an approval link's handshake hash),
  `TomSecretsAmdKds`, `TomSecretsIntelPcs`, `TomSecretsAzureVtpmEvidence`,
  `tomSecretsPckFmspc`.
