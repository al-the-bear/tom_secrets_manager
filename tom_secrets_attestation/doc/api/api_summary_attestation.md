# tom_secrets_attestation API Summary

## Table of Contents

- [Overview](#overview)
- [Types](#types)
  - [TomSecretsConfidentialPlatform](#tomsecretsconfidentialplatform)
  - [TomSecretsConfidentialRefused](#tomsecretsconfidentialrefused)
  - [TomSecretsConfidentialReport](#tomsecretsconfidentialreport)
  - [TomSecretsConfidentialExpectation](#tomsecretsconfidentialexpectation)
  - [TomSecretsAzureHclReport](#tomsecretsazurehclreport)
  - [TomSecretsTpmQuote](#tomsecretstpmquote)
  - [TomSecretsConfidentialTcbPolicy](#tomsecretsconfidentialtcbpolicy)
  - [TomSecretsTdxCollateral](#tomsecretstdxcollateral)
  - [TomSecretsConfidentialTcb](#tomsecretsconfidentialtcb)
  - [TomSecretsFakeConfidential](#tomsecretsfakeconfidential)
  - [TomSecretsAmdKds](#tomsecretsamdkds)
  - [TomSecretsIntelPcs](#tomsecretsintelpcs)
  - [TomSecretsAzureVtpmEvidence](#tomsecretsazurevtpmevidence)
- [Global Functions and Constants](#global-functions-and-constants)

## Overview

**[D]** The evidence of a confidential VM (AMD SEV-SNP, Intel TDX, under Azure's paravisor) checked against its vendor's chain and collateral, what a server's approvers expect of it, and the release check a releasing party (an approver device, a tsm server) runs before it seals the escrowed slot key (security.md, A confidential VM (M2); protocol.md 6.11). Without any vault format: `tom_secrets_core` re-exports `package:tom_secrets_attestation/tom_secrets_attestation.dart`; the tsm server uses it directly.

Libraries: `tom_secrets_attestation.dart` (the checks, no `dart:io`), `release.dart` (the fetchers and the whole release check), `x509.dart` (DER, certificates, revocation lists, signatures), `testing.dart` (fake platforms).

## Types

### TomSecretsConfidentialPlatform

**[D]** `sevSnp` (`sev-snp`), `tdx`, and under Azure's paravisor `azureSnp` (`azure-snp`) and `azureTdx` (`azure-tdx`); `id`, `of(id)`, `isAzure`, `hardware` (SEV-SNP or TDX).

### TomSecretsConfidentialRefused

**[D]** Why evidence or a release is refused: `reason` (`format`, `signature`, `chain`, `debug`, `tcb`, `chip`, `binding`, `measurement`, `version`, `host_data`, `platform`, `expectation`, `revoked`, `collateral`) and `message`.

### TomSecretsConfidentialReport

**[D]** What checked evidence says: `platform`, `measurements` (SEV-SNP `measurement`; TDX `mrtd`, `rtmr0` to `rtmr3`), `reportData` (64 bytes), `debug`, `hostData` (SEV-SNP `host_data`, TDX `mrconfigid`), `chip`, `product` and `reportedTcb` (SEV-SNP), `teeTcbSvn`, `mrSignerSeam`, `seamAttributes` and `qeReport` (TDX), `chain` (the certificates it was checked with, the signing key's first); `state` the launch measurement state (RTMR3 left out).

### TomSecretsConfidentialExpectation

**[D]** What a server's approvers expect of its confidential VM, in its key file's server section (`TomSecretsHostKeysServer.confidential`): `platform`, `current` and `next` states with `currentVersion`, `nextVersion`, `hostData`, `tcb` (a `TomSecretsConfidentialTcbPolicy`), `releaseServer` (the tsm server releasing it too: `address`, `client`, `realm`, `identity`), the escrowed `slotSecret`, `by`, `at`; `expected` (the states a release takes), `withNext(state, version:)`, `finished()`, `withoutNext()`, `withHostData(hex)`, `withTcb(policy)`, `withReleaseServer(server)`, `withSlotSecret(secret)`, `writtenBy(by, at)`, `toJson`, `toPublicJson` (never the slot secret, `escrowed`), `fromJson`.

### TomSecretsAzureHclReport

**[D]** Azure's HCL report (vTPM NV index `tomSecretsAzureHclReportIndex`, 0x01400001): `parse(bytes)`, `hardware` (SEV-SNP or TDX), `hardwareReport` (the SEV-SNP attestation report or the TD report), `reportData`, `hashType`, `runtimeData`, `runtimeDataHash`, `attestationKey()` (the vTPM's `HCLAkPub`, RSA). Throws `TomSecretsConfidentialRefused` (`format`).

### TomSecretsTpmQuote

**[D]** A TPM 2.0 quote (TPMS_ATTEST) with its signature: `parse(message, signature)`, `extraData`, `pcrIndexes` (SHA-256 bank), `pcrDigest`, `signedBy(key)` (RSASSA-PKCS1-v1_5, SHA-256), `pcrs(values)` (the values by name once their digest is the quote's).

### TomSecretsConfidentialTcbPolicy

**[D]** What a server's approvers accept of its platform: `minimumTcb` (SEV-SNP, component → least SPL: `bl`, `tee`, `snp`, `ucode`, `fmc`), `acceptedStatuses` (TDX, of `tomSecretsTdxTcbStatuses`; empty: every status but `Revoked`), `requireCollateral` (refuse when the collateral cannot be had or does not hold); `isDefault`, `toJson`, `fromJson`. Throws `ArgumentError` for a component or status that is none, or `Revoked`.

### TomSecretsTdxCollateral

**[D]** Intel's PCS collateral of a TDX quote, each part null when not had: `tcbInfo` and `qeIdentity` (the bodies as PCS answers them) with `tcbInfoChain` / `qeIdentityChain` (DER), `pckCrl`, `rootCrl` (DER); `issuerChain(header)` reads a PCS issuer-chain header.

### TomSecretsConfidentialTcb

**[D]** What the collateral says: `status` (TDX, the worst of `parts`: `platform`, `module`, `qe`), `advisories`, `unavailable` (the collateral not checked, each with why), `refs` (for an audit record).

### TomSecretsFakeConfidential

**[D]** `package:tom_secrets_attestation/testing.dart` (also `package:tom_secrets_core/confidential_testing.dart`), for tests only: SEV-SNP reports (`snpReport`) signed by a demo VCEK under a demo ASK and ARK, TDX quotes (`tdxQuote`) certified by a demo PCK key under a demo root; `snpCertificates`, `chip`, `tcb`, `fmspc`, `teeTcbSvn`, `qeMrSigner`, and `trustedArks` / `trustedTdxRoots` for the checks in place of AMD's and Intel's; the collateral: `snpCrl(revokeAsk:, revokeVcek:, nextUpdate:)` signed by the demo ARK, `tdxCollateral(tcbLevels:, fmspc:, moduleLevels:, qeLevels:, revokePck:, revokeSigner:, nextUpdate:, tamper:)` signed under the demo root, `tdxTcbLevel(...)`; an Azure guest's evidence `azureEvidence(platform:, reportData:, pcrs:, measurement:, debug:, otherKey:, tamperRuntime:, tamperPcrs:)` and `azurePcrs`.
---

### TomSecretsAmdKds

**[D]** `release.dart`: AMD's key distribution service (`base`, default `https://kdsintf.amd.com`): `vcek(report, product)`, `chain(product, kind:)` (kept for the process), `crl(product, kind:)` (`vcek` or `vlek`, kept for `keptFor`, an hour by default).

### TomSecretsIntelPcs

**[D]** `release.dart`: Intel's provisioning certification service (`base`, `rootCrl`, `keptFor`): `collateral(report)` answers a `TomSecretsTdxCollateral` of a checked TDX quote (TCB info of its FMSPC, the TD QE identity, the PCK CA's and the root CA's revocation lists), a part that could not be had null.

### TomSecretsAzureVtpmEvidence

**[D]** `release.dart`: what a guest under Azure's paravisor adds to its HCL report: `tpmQuote`, `tpmSignature`, `pcrs`, `tdxQuote` (TDX); `toJson` / `fromJson` as a release request carries it (`azure`).

## Global Functions and Constants

### Constants

| Name | Type | Description |
| --- | --- | --- |
| `tomSecretsAmdArkFingerprints` | `Map<String, String>` | **[D]** AMD's root keys (ARK) by product (`Milan`, `Genoa`, `Turin`), SHA-256 fingerprints. |
| `tomSecretsIntelSgxRootFingerprint` | `String` | **[D]** The Intel SGX Root CA's SHA-256 fingerprint. |
| `tomSecretsSevSnpReportLength` | `int` | **[D]** 1,184. |
| `tomSecretsSevSnpCertificateGuids` | `Map<String, String>` | **[D]** The GUIDs of a SEV-SNP certificate table (`vcek`, `vlek`, `ask`, `ark`). |
| `tomSecretsConfidentialStatePattern` | `RegExp` | **[D]** A launch measurement state: `measurement:<96 hex>`, or `mrtd:<96 hex>` with any of `rtmr0` to `rtmr2`; on Azure `pcr<n>:<64 hex>` (0 to 23), after either or alone. |
| `tomSecretsTdxTcbStatuses`, `tomSecretsSevSnpTcbComponents` | `List<String>` | **[D]** Intel's TCB statuses (the best first) and the SEV-SNP TCB components. |
| `tomSecretsCollateralKeptFor` | `Duration` | **[D]** `release.dart`: how long fetched collateral is kept (an hour). |

### Functions

| Name | Signature | Description |
| --- | --- | --- |
| `tomSecretsVerifySevSnpReport` | `TomSecretsConfidentialReport tomSecretsVerifySevSnpReport(Uint8List report, {required List<Uint8List> certificates, required DateTime now, Map<String, String> trustedArks})` | **[D]** Checks a SEV-SNP report with its VCEK or VLEK, ASK or ASVK and ARK (DER): the ARK pinned and self-signed, the chain signed with RSASSA-PSS and valid at `now`, the report signed by the endorsement key, a VCEK naming its chip and TCB. Throws `TomSecretsConfidentialRefused`. |
| `tomSecretsVerifyTdxQuote` | `TomSecretsConfidentialReport tomSecretsVerifyTdxQuote(Uint8List quote, {required DateTime now, Set<String> trustedRoots})` | **[D]** Checks a TDX quote (version 4 or 5): the PCK chain to a trusted root, the QE report signed by the PCK key and binding the attestation key, the quote signed by it. |
| `tomSecretsCheckConfidentialRelease` | `String tomSecretsCheckConfidentialRelease(TomSecretsConfidentialReport report, {required Uint8List reportData, required String version, required List<({String state, String? version})> expected, String? hostData})` | **[D]** A release's check: no debug guest, the report data, the state among `expected` with its version, the host data; answers the state matched. |
| `tomSecretsCheckAzureEvidence` | `TomSecretsConfidentialReport tomSecretsCheckAzureEvidence({required TomSecretsAzureHclReport hcl, required TomSecretsConfidentialReport hardware, required Uint8List tpmQuote, required Uint8List tpmSignature, required Uint8List pcrs})` | **[D]** A guest under Azure's paravisor: the checked hardware report (the HCL's SEV-SNP report, or the TDX quote of its TD report) is the HCL's and vouches for its runtime data; the vTPM quote is signed by the attestation key the runtime data names and covers the PCR values. Answers an `azure-snp` / `azure-tdx` report (the hardware's measurements and `pcr<n>`, the quote's qualifying data as report data). |
| `tomSecretsConfidentialStateFits` | `bool tomSecretsConfidentialStateFits(String state, TomSecretsConfidentialPlatform platform)` | **[D]** Whether a state is one of the platform's: SEV-SNP `measurement`, TDX `mrtd`, Azure at least one `pcr<n>`. |
| `tomSecretsCheckConfidentialCollateral` | `TomSecretsConfidentialTcb tomSecretsCheckConfidentialCollateral(TomSecretsConfidentialReport report, {required DateTime now, TomSecretsConfidentialTcbPolicy? policy, Uint8List? amdCrl, TomSecretsTdxCollateral? tdx, Set<String> trustedTdxRoots})` | **[D]** The platform against its collateral: SEV-SNP the minimum TCB and AMD's revocation list (signed by the ARK); TDX the PCK and root revocation lists, the TCB info and QE identity signed under Intel's root, the status as Intel's quote verification computes it. Throws `TomSecretsConfidentialRefused` (`revoked`, `tcb`, `collateral`). |
| `tomSecretsConfidentialReportData` | `Uint8List tomSecretsConfidentialReportData({required List<int> handshakeHash, required String recipient, required String version})` | **[D]** The 64 bytes a guest binds: SHA-512 over the label, the session's handshake hash, its one-time recipient and its version. |
| `tomSecretsConfidentialState`, `tomSecretsConfidentialMeasurementsOf`, `tomSecretsConfidentialPlatformOf` | functions | **[D]** A state from measurements, back, and its platform. |
| `tomSecretsSevSnpCertificateTable`, `tomSecretsSevSnpVcekPath`, `tomSecretsSevSnpProduct` | functions | **[D]** The certificates of a SEV-SNP certificate table; the key distribution service's VCEK path of a report; the product a version-3 report names. |
| `tomSecretsCheckConfidentialRequest` | `Future<({String state, TomSecretsConfidentialReport report, TomSecretsConfidentialTcb tcb, TomSecretsAgeRecipient recipient})> tomSecretsCheckConfidentialRequest(Map<String, Object?> m, {required List<int> handshakeHash, required TomSecretsConfidentialExpectation? expectation, required DateTime now, required TomSecretsAmdKds kds, required TomSecretsIntelPcs pcs, Map<String, String> trustedArks, Set<String> trustedTdxRoots})` | **[D]** `release.dart`: a release request's evidence (every platform) bound to `handshakeHash`, against the expectation and the platform's collateral; answers the state matched, the report, the collateral's verdict and the recipient to seal the slot key to. Throws `TomSecretsConfidentialRefused`. |
| `tomSecretsConfidentialServerBinding` | `Uint8List tomSecretsConfidentialServerBinding({required String server, required List<int> nonce})` | **[D]** `release.dart`: the 32 bytes a guest binds in place of a handshake hash when it asks a tsm server: SHA-256 over the label `tsm-cvm-server-release-v1`, the server's fingerprint and its single-use nonce. |
| `tomSecretsPckFmspc` | `String? tomSecretsPckFmspc(Uint8List pck)` | **[D]** `release.dart`: the FMSPC a PCK certificate names. |
