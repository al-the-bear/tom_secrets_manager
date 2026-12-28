# Tom Secrets Core API Reference: Key Files and Outer Encryption Module

## Table of Contents

- [Overview](#overview)
- [Class Hierarchy](#class-hierarchy)
- [Types](#types)
  - [TomSecretsKeyFileException](#tomsecretskeyfileexception)
  - [TomSecretsKeyFile](#tomsecretskeyfile)
  - [TomSecretsOuterCipher](#tomsecretsoutercipher)
  - [TomSecretsOuterException](#tomsecretsouterexception)
  - [TomSecretsRepositoryKey](#tomsecretsrepositorykey)
  - [TomSecretsOuterCodec](#tomsecretsoutercodec)
  - [TomSecretsSlotKeyPair](#tomsecretsslotkeypair)
  - [TomSecretsSlotPublicKey](#tomsecretsslotpublickey)
  - [TomSecretsSlotDirectory](#tomsecretsslotdirectory)
  - [TomSecretsOuterKeyText](#tomsecretsouterkeytext)
  - [TomSecretsNitroException](#tomsecretsnitroexception)
  - [TomSecretsNitroAttestation](#tomsecretsnitroattestation)
  - [TomSecretsEnclaveExpectation](#tomsecretsenclaveexpectation)
  - [TomSecretsConfidentialPlatform](#tomsecretsconfidentialplatform)
  - [TomSecretsConfidentialRefused](#tomsecretsconfidentialrefused)
  - [TomSecretsConfidentialReport](#tomsecretsconfidentialreport)
  - [TomSecretsConfidentialExpectation](#tomsecretsconfidentialexpectation)
  - [TomSecretsConfidentialTcbPolicy](#tomsecretsconfidentialtcbpolicy)
  - [TomSecretsAzureHclReport](#tomsecretsazurehclreport)
  - [TomSecretsTpmQuote](#tomsecretstpmquote)
  - [TomSecretsTdxCollateral](#tomsecretstdxcollateral)
  - [TomSecretsConfidentialTcb](#tomsecretsconfidentialtcb)
  - [TomSecretsFakeConfidential](#tomsecretsfakeconfidential)
- [Global Functions and Constants](#global-functions-and-constants)

---

## Overview

The protection module holds the layers around a vault's KDBX encryption: KeePass 2.0 XML key files (the composite key KeePass and KeePassXC read), the outer encryption that stores a vault as `<vault>.kdbx.tsmx` under one or more repository keys (format 1) or **[C]** a slot per device and one for a recovery key (format 2, MLKEM768-X25519 key pairs; protocol.md 6.6) (XChaCha20-Poly1305 by default, AES-256-GCM selectable), and the codecs that read and write a vault file as its store keeps it.

**[D]** It also checks AWS Nitro Enclaves attestation documents and opens what AWS KMS releases to an attested enclave, and checks a confidential VM's evidence (AMD SEV-SNP reports, Intel TDX quotes) before an approver releases a server's slot key to it, with the platform's TCB and revocations against AMD's and Intel's collateral (security.md, Measured key release; protocol.md 6.11).

Source files: `lib/src/key_file.dart`, `lib/src/outer.dart`, `lib/src/stored_vault.dart`, `lib/src/nitro_attestation.dart`, `lib/src/confidential_attestation.dart`, `lib/src/confidential_collateral.dart`, `lib/src/confidential_azure.dart`, `lib/src/confidential_expectation.dart`, `lib/confidential_testing.dart`.

---

## Class Hierarchy

```text
Object
├── TomSecretsKeyFileException
├── TomSecretsKeyFile
├── TomSecretsOuterCipher (enum)
├── TomSecretsOuterException
├── TomSecretsRepositoryKey
├── TomSecretsOuterCodec
├── TomSecretsSlotKeyPair
├── TomSecretsSlotPublicKey
├── TomSecretsSlotDirectory
├── TomSecretsOuterKeyText
├── TomSecretsNitroException
├── TomSecretsNitroAttestation
└── TomSecretsEnclaveExpectation
```

---

## Types

### TomSecretsKeyFileException

A key file that is not a KeePass 2.0 key file or whose hash is wrong.

**Kind:** `final class` · **Implements:** `Exception`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsKeyFileException(message)` | — | A key-file problem described by `message`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `message` | `String` | What is wrong. |

---

### TomSecretsKeyFile

A KeePass 2.0 XML key file.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsKeyFile.generate({random})` | factory | A new key file of 32 random bytes from `random` (default: the OS's secure generator). |
| `TomSecretsKeyFile.fromKey(key)` | factory | The key file of the 32 bytes `key`. |
| `TomSecretsKeyFile.parse(bytes)` | factory | Reads a KeePass 2.0 key file's `bytes` and checks its hash. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `key` | `Uint8List` | The 32 bytes the key file contributes to the composite key. |
| `hash` | `String` | The first 4 bytes of the key's SHA-256, upper-case hex, as KeePass writes it in `Hash`. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toBytes()` | `Uint8List` | The file, as KeePass 2.5x writes it: the key in upper-case hex, in groups of 8 digits, two lines. |
| `credentials(password)` | `Credentials` | The credential of `password` plus this key file (`Credentials.composite`, which takes the file's bytes and derives the key itself, as KeePass does); a null `password` is the key file alone. |
| `dispose()` | `void` | Overwrites the key with zeros. |

---

### TomSecretsOuterCipher

The content and slot cipher of a repository.

**Kind:** `enum`

#### Values

| Value | Description |
| --- | --- |
| `aes256Gcm` | AES-256-GCM, 96-bit random nonce per write; selectable per repository. |
| `xchacha20Poly1305` | XChaCha20-Poly1305, 192-bit random nonce; the default. |

#### Static Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `ofId(id)` | `TomSecretsOuterCipher?` | The cipher of header id `id`, or null. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `id` | `int` | The cipher id in the header. |
| `nonceLength` | `int` | The nonce length in bytes. |

---

### TomSecretsOuterException

A file that is not a `.tsmx` file, of a format or cipher this library does not read, or that fails its authentication (altered, truncated, or moved to another path).

**Kind:** `final class` · **Implements:** `Exception`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsOuterException(message)` | — | A problem described by `message`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `message` | `String` | What is wrong. |

---

### TomSecretsRepositoryKey

A 256-bit repository key.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsRepositoryKey.generate({random})` | factory | A new key from `random` (default: the OS's secure generator). |
| `TomSecretsRepositoryKey.fromBytes(bytes)` | factory | The key of 32 `bytes`. |
| `TomSecretsRepositoryKey.fromBase64(text)` | factory | The key of its base64 (as the primary vault keeps it, `tsm.outer-key`). |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `bytes` | `Uint8List` | The key's bytes. |
| `keyId` | `Uint8List` | The first 8 bytes of SHA-256 over the key: the slot's key id. |
| `keyIdHex` | `String` | The key id as hex. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toBase64()` | `String` | The key as base64. |
| `dispose()` | `void` | Overwrites the key with zeros. |

---

### TomSecretsOuterCodec

The outer layer as the GitHub cycle's codec: decrypts with whichever of `keys` has a slot, encrypts with a slot for each of `keys` under `cipher`, for the file at `path` in its repository.

**Kind:** `final class` · **Implements:** `TomSecretsVaultCodec`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsOuterCodec({path, keys, cipher, recovery, devices, deviceSecrets, format1, directory, vault, random})` | — | A codec for `path` (the file's path in the repository, e.g. `vaults/fleet.kdbx.tsmx`). **[C]** It writes format 1 with `format1`, format 2 with `recovery` (or the recovery key of the format-2 file it decoded) and a slot for each of `devices`, the `directory`'s devices for `vault` (the vault's identity) and this device; it opens format 2 with `deviceSecrets` or the `directory`'s secret. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `path` | `String` | The file's path in its repository (part of the authenticated data). |
| `keys` | `List<TomSecretsRepositoryKey>` | The repository keys held; every write gets a slot for each. |
| `cipher` | `TomSecretsOuterCipher` | The cipher of a new file. Once the codec decoded a file, it writes with that file's cipher (`written`): a rewrite never switches the repository's cipher. |
| `written` | `TomSecretsOuterCipher` | The cipher `encode` writes with. |
| `writtenFormat` | `int` | **[C]** The format `encode` writes (1 or 2). |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `decode(bytes)` | `Future<Uint8List>` | The KDBX bytes of the stored `bytes`. |
| `encode(bytes)` | `Future<Uint8List>` | The stored bytes of the KDBX `bytes`. |
| `like(stored)` | `void` | **[C]** Takes the cipher, format and recovery key of `stored` (the file as kept before), as a decode would. |

### TomSecretsSlotKeyPair

**[C]** A format-2 slot key pair (MLKEM768-X25519): a device's own (secret in its keychain and trust material) or a vault's recovery key (secret only on the emergency sheet).

| Member | Type | Description |
| --- | --- | --- |
| `generate()` | `static Future<TomSecretsSlotKeyPair>` | A new pair. |
| `fromSecret(secret)`, `fromBase64(text)` | `static Future<TomSecretsSlotKeyPair>` | The pair of a 32-byte secret, its public key derived. |
| `secret` | `Uint8List` | The 32-byte secret. |
| `publicKey` | `TomSecretsSlotPublicKey` | The public key. |
| `keyIdHex` | `String` | The slot's key id (first 8 bytes of SHA-256 over the public key, hex). |
| `secretBase64()`, `dispose()` | — | The secret as base64; overwrites it. |

### TomSecretsSlotPublicKey

**[C]** A slot's public key (1,216 bytes): `fromBytes`, `fromBase64`, `bytes`, `keyId`, `keyIdHex`, `toBase64()`; equal by key id.

### TomSecretsSlotDirectory

**[C]** What a service holds for format-2 files while it runs: `selfSecret` (this device's slot secret), `devices` (the slot public keys every write carries) and `scoped` (vault identity → the slot public keys only that vault's writes carry: the servers in server mode, each in the vaults it serves); `devicesFor(vault)` (`devices` and the vault's scoped ones; none of them for a null vault); `clear()` at the lock. Every codec made with it reads it at each decode and encode.

### TomSecretsOuterKeyText

**[C]** The parts of an outer key text: `parse(text)`, `repositoryKeys`, `recovery` (`rec:`), `devices` (`dev:`), `selfSecrets` (`self:`), `format1` (`fmt:1`); `recoveryItem`, `deviceItem`, `selfItem`, `format1Item`; `withoutDeviceItems(text)` (what is kept for a vault).

### TomSecretsNitroException

**[D]** Why an attestation document, or a release to it, does not hold: `reason` (`format`, `algorithm`, `root`, `chain`, `expired`, `signature`, `stale`, `nonce`, `debug`, `pcr`, `recipient`) and `message`.

### TomSecretsNitroAttestation

**[D]** A verified attestation document: `moduleId`, `timestamp`, `pcrs` (index → 48 bytes), `certificate` (the leaf's DER), `publicKey`, `userData`, `nonce` (each null when absent), `pcrHex(index)`, and `debugMode` (PCR0 to PCR2 all zero: an enclave started with `--debug-mode`).

### TomSecretsEnclaveExpectation

**[D]** What a group's approvers expect its enclave to be (`lib/src/enclave_expectation.dart`): `kmsKey`, `region`, `principal` (the parent's role), `current` and `next` measurements with `currentVersion`, `nextVersion`, `by`, `at`; `withNext(pcrs, version:)` (the current one when there is none yet), `finished()`, `withoutNext()`, `writtenBy(by, at)`; kept in the key file's `pins` (`toJson`, `fromPin`, `ofPins` the newest, `inPins`), read and written through `TomSecretsHostKeys.enclave` and `withEnclave`.

### TomSecretsConfidentialPlatform

**[D]** `sevSnp` (`sev-snp`), `tdx`, and under Azure's paravisor `azureSnp` (`azure-snp`) and `azureTdx` (`azure-tdx`); `id`, `of(id)`, `isAzure`, `hardware` (SEV-SNP or TDX).

### TomSecretsConfidentialRefused

**[D]** Why evidence or a release is refused: `reason` (`format`, `signature`, `chain`, `debug`, `tcb`, `chip`, `binding`, `measurement`, `version`, `host_data`, `platform`, `expectation`, `revoked`, `collateral`) and `message`.

### TomSecretsConfidentialReport

**[D]** What checked evidence says: `platform`, `measurements` (SEV-SNP `measurement`; TDX `mrtd`, `rtmr0` to `rtmr3`), `reportData` (64 bytes), `debug`, `hostData` (SEV-SNP `host_data`, TDX `mrconfigid`), `chip`, `product` and `reportedTcb` (SEV-SNP), `teeTcbSvn`, `mrSignerSeam`, `seamAttributes` and `qeReport` (TDX), `chain` (the certificates it was checked with, the signing key's first); `state` the launch measurement state (RTMR3 left out).

### TomSecretsConfidentialExpectation

**[D]** What a server's approvers expect of its confidential VM, in its key file's server section (`TomSecretsHostKeysServer.confidential`): `platform`, `current` and `next` states with `currentVersion`, `nextVersion`, `hostData`, `tcb` (a `TomSecretsConfidentialTcbPolicy`), the escrowed `slotSecret`, `by`, `at`; `expected` (the states a release takes), `withNext(state, version:)`, `finished()`, `withoutNext()`, `withHostData(hex)`, `withTcb(policy)`, `withSlotSecret(secret)`, `writtenBy(by, at)`, `toJson`, `toPublicJson` (never the slot secret, `escrowed`), `fromJson`.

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

**[D]** `package:tom_secrets_core/confidential_testing.dart`, for tests only: SEV-SNP reports (`snpReport`) signed by a demo VCEK under a demo ASK and ARK, TDX quotes (`tdxQuote`) certified by a demo PCK key under a demo root; `snpCertificates`, `chip`, `tcb`, `fmspc`, `teeTcbSvn`, `qeMrSigner`, and `trustedArks` / `trustedTdxRoots` for the checks in place of AMD's and Intel's; the collateral: `snpCrl(revokeAsk:, revokeVcek:, nextUpdate:)` signed by the demo ARK, `tdxCollateral(tcbLevels:, fmspc:, moduleLevels:, qeLevels:, revokePck:, revokeSigner:, nextUpdate:, tamper:)` signed under the demo root, `tdxTcbLevel(...)`; an Azure guest's evidence `azureEvidence(platform:, reportData:, pcrs:, measurement:, debug:, otherKey:, tamperRuntime:, tamperPcrs:)` and `azurePcrs`.
---

## Global Functions and Constants

### Constants

| Constant | Type | Description |
| --- | --- | --- |
| `tomSecretsOuterSuffix` | `String` | The suffix of an outer-encrypted vault file. |
| `tomSecretsOuterVersion` | `int` | The `.tsmx` format version with repository-key slots, 1. |
| `tomSecretsOuterVersionDevices` | `int` | **[C]** The format version with per-device slots and a recovery slot, 2. |
| `tomSecretsNitroRootPem` | `String` | **[D]** The AWS Nitro Enclaves root certificate (G1) as AWS publishes it. |
| `tomSecretsNitroRootFingerprint` | `String` | **[D]** Its SHA-256 fingerprint, lower-case hex. |
| `tomSecretsAmdArkFingerprints` | `Map<String, String>` | **[D]** AMD's root keys (ARK) by product (`Milan`, `Genoa`, `Turin`), SHA-256 fingerprints. |
| `tomSecretsIntelSgxRootFingerprint` | `String` | **[D]** The Intel SGX Root CA's SHA-256 fingerprint. |
| `tomSecretsSevSnpReportLength` | `int` | **[D]** 1,184. |
| `tomSecretsSevSnpCertificateGuids` | `Map<String, String>` | **[D]** The GUIDs of a SEV-SNP certificate table (`vcek`, `vlek`, `ask`, `ark`). |
| `tomSecretsConfidentialStatePattern` | `RegExp` | **[D]** A launch measurement state: `measurement:<96 hex>`, or `mrtd:<96 hex>` with any of `rtmr0` to `rtmr2`; on Azure `pcr<n>:<64 hex>` (0 to 23), after either or alone. |

### Functions

| Function | Signature | Description |
| --- | --- | --- |
| `tomSecretsOuterCipherOf` | `TomSecretsOuterCipher tomSecretsOuterCipherOf(Uint8List file)` | The cipher of the `.tsmx` `file`, read from its header without decrypting anything: a rewrite of the file keeps it (the cipher is the repository's). |
| `tomSecretsOuterKeyIds` | `List<String> tomSecretsOuterKeyIds(Uint8List file)` | The key ids of the slots of a `.tsmx` file, without decrypting anything. |
| `tomSecretsOuterEncrypt` | `Future<Uint8List> tomSecretsOuterEncrypt(Uint8List content, {required String path, required List<TomSecretsRepositoryKey> keys, TomSecretsOuterCipher cipher = TomSecretsOuterCipher.xchacha20Poly1305, Random? random})` | Encrypts `content` (the KDBX bytes) as a `.tsmx` file for `path`, with a fresh random file key wrapped under each of `keys` (phase A and B write one; the guided rotation writes two). |
| `tomSecretsOuterDecrypt` | `Future<Uint8List> tomSecretsOuterDecrypt(Uint8List file, {required String path, required List<TomSecretsRepositoryKey> keys, List<TomSecretsSlotKeyPair> slotSecrets = const []})` | Decrypts the `.tsmx` `file` for `path` with whichever of `keys` has a slot; **[C]** a format-2 file with one of `slotSecrets` or a 32-byte key of `keys` taken as the recovery secret. |
| `tomSecretsOuterEncryptDevices` | `Future<Uint8List> tomSecretsOuterEncryptDevices(Uint8List content, {required String path, required TomSecretsSlotPublicKey recovery, required List<TomSecretsSlotPublicKey> devices, TomSecretsOuterCipher cipher, Random? random})` | **[C]** Encrypts `content` as a format-2 file: a slot for `recovery` and each of `devices`. |
| `tomSecretsOuterFormatOf` | `int tomSecretsOuterFormatOf(Uint8List file)` | **[C]** The format version of a `.tsmx` file. |
| `tomSecretsOuterRecoveryOf` | `TomSecretsSlotPublicKey? tomSecretsOuterRecoveryOf(Uint8List file)` | **[C]** The recovery public key of a format-2 file, or null. |
| `tomSecretsOuterCodecFor` | `TomSecretsOuterCodec? tomSecretsOuterCodecFor(String fileName, String? outerKey, {TomSecretsOuterCipher cipher = TomSecretsOuterCipher.xchacha20Poly1305, TomSecretsSlotDirectory? slots, String? vault})` | The outer layer of a vault file named `fileName`: a `.tsmx` file opened with `outerKey` (base64), written under `cipher` until it decodes a file (then under that file's), or null for a plain `.kdbx`. **[C]** `outerKey` may name several repository keys, `,`-separated, the newest first: the file opens with whichever has a slot, and every write gets a slot for each. |
| `tomSecretsOuterKeyList` | `List<String> tomSecretsOuterKeyList(String? outerKey)` | **[C]** The repository keys (base64) an outer key text names: one, or several separated by `,`, the newest first; never a format-2 item. |
| `tomSecretsJoinOuterKeys` | `String? tomSecretsJoinOuterKeys(Iterable<String?> keys)` | **[C]** `keys` (outer key texts, the newest first; nulls and repeats left out) as one outer key text, or null for none; format-2 items are kept. |
| `tomSecretsVaultKeyIds` | `List<String> tomSecretsVaultKeyIds({List<int>? keyFile, String? outerKey})` | **[C]** The ids of a vault's keys as device records and rotation records name them: the key file's hash and each repository key's id. |
| `tomSecretsVaultCredentials` | `Credentials tomSecretsVaultCredentials({String? password, Uint8List? keyFile, Uint8List? compositeKey})` | The credentials of a vault with `password` and the bytes of a `keyFile`, either of them optional; or of its `compositeKey` alone (the OS unlock's), which takes the place of both. |
| `tomSecretsCompositeKey` | `Uint8List tomSecretsCompositeKey({String? password, Uint8List? keyFile})` | The 32-byte composite key of a password and a key file: what the OS unlock keeps instead of the password text; valid across saves, changed by a re-key. |
| `tomSecretsDecodeStored` | `Future<KdbxFile> tomSecretsDecodeStored(String locator, Uint8List stored, Credentials credentials, {String? outerKey})` | `stored`, the file at `locator` as its store keeps it, opened with `credentials` (and `outerKey` for a `.tsmx` file). Throws `KdbxInvalidKeyException` for wrong credentials, `TomKeyRequiredException` (`tom_core_storage`) when no outer key given opens it, and `TomSecretsOuterException` for a damaged outer layer. |
| `tomSecretsEncodeStored` | `Future<Uint8List> tomSecretsEncodeStored(String locator, KdbxFile file, {String? outerKey, Uint8List? like, TomSecretsOuterCipher cipher = TomSecretsOuterCipher.xchacha20Poly1305})` | `file` saved as the store at `locator` keeps it: its KDBX bytes, under the outer layer with `outerKey` for a `.tsmx` file. The outer layer keeps the cipher of `like` (the file as stored before, so a rewrite never switches the repository's cipher), else uses `cipher`. |
| `tomSecretsVerifyNitroAttestation` | `TomSecretsNitroAttestation tomSecretsVerifyNitroAttestation(Uint8List document, {required DateTime at, String root = tomSecretsNitroRootPem, Duration? maxAge, Uint8List? nonce, Map<int, Uint8List> expectedPcrs = const {}, bool allowDebug = false})` | **[D]** Checks an attestation document at `at`: the COSE_Sign1 (ES384) signed by its certificate, the chain from `root` valid then; no older than `maxAge`, carrying `nonce`, each PCR of `expectedPcrs` equal, not a debug-mode enclave unless `allowDebug`. Throws `TomSecretsNitroException`. |
| `tomSecretsNitroAttestationTimestamp` | `DateTime? tomSecretsNitroAttestationTimestamp(Uint8List document)` | **[D]** When the document says it was signed, read without any check; null when it cannot be read. |
| `tomSecretsNitroReleaseRefusal` | `String? tomSecretsNitroReleaseRefusal(TomSecretsNitroAttestation attestation, Map<int, Uint8List> expectedPcrs)` | **[D]** Why a key release to `attestation` is refused under a policy naming `expectedPcrs`, or null. |
| `tomSecretsNitroKeyPolicyCondition` | `Map<String, Object?> tomSecretsNitroKeyPolicyCondition(Map<int, List<int>> expectedPcrs)` | **[D]** The `StringEqualsIgnoreCase` condition of a KMS key policy statement that releases only to an enclave with `expectedPcrs`; from tom_secrets_client, re-exported with `tomSecretsNitroPcrState`, `tomSecretsNitroPcrsOfState`, `tomSecretsNitroPcrsOfJson` and `tomSecretsEnclaveKeyPolicy` (the policy with the enclave statements for the current and the next image). |
| `tomSecretsNitroAttestationPcrState` | `String? tomSecretsNitroAttestationPcrState(Uint8List document)` | **[D]** What a document says its PCRs are, as a PCR state, read without any check; null when it cannot be read. |
| `tomSecretsOpenNitroRecipientCiphertext` | `Uint8List tomSecretsOpenNitroRecipientCiphertext(Uint8List ciphertextForRecipient, RSAPrivateKey privateKey)` | **[D]** Opens KMS's `CiphertextForRecipient`: a CMS EnvelopedData whose content key is wrapped with RSAES-OAEP-SHA-256 to the enclave's key, the content AES-256-CBC. Throws `TomSecretsNitroException` (`recipient`). |
| `tomSecretsCertificateFingerprint` | `String tomSecretsCertificateFingerprint(String pem)` | **[D]** The SHA-256 fingerprint of a PEM certificate, lower-case hex. |
| `tomSecretsVerifySevSnpReport` | `TomSecretsConfidentialReport tomSecretsVerifySevSnpReport(Uint8List report, {required List<Uint8List> certificates, required DateTime now, Map<String, String> trustedArks})` | **[D]** Checks a SEV-SNP report with its VCEK or VLEK, ASK or ASVK and ARK (DER): the ARK pinned and self-signed, the chain signed with RSASSA-PSS and valid at `now`, the report signed by the endorsement key, a VCEK naming its chip and TCB. Throws `TomSecretsConfidentialRefused`. |
| `tomSecretsVerifyTdxQuote` | `TomSecretsConfidentialReport tomSecretsVerifyTdxQuote(Uint8List quote, {required DateTime now, Set<String> trustedRoots})` | **[D]** Checks a TDX quote (version 4 or 5): the PCK chain to a trusted root, the QE report signed by the PCK key and binding the attestation key, the quote signed by it. |
| `tomSecretsCheckConfidentialRelease` | `String tomSecretsCheckConfidentialRelease(TomSecretsConfidentialReport report, {required Uint8List reportData, required String version, required List<({String state, String? version})> expected, String? hostData})` | **[D]** A release's check: no debug guest, the report data, the state among `expected` with its version, the host data; answers the state matched. |
| `tomSecretsCheckAzureEvidence` | `TomSecretsConfidentialReport tomSecretsCheckAzureEvidence({required TomSecretsAzureHclReport hcl, required TomSecretsConfidentialReport hardware, required Uint8List tpmQuote, required Uint8List tpmSignature, required Uint8List pcrs})` | **[D]** A guest under Azure's paravisor: the checked hardware report (the HCL's SEV-SNP report, or the TDX quote of its TD report) is the HCL's and vouches for its runtime data; the vTPM quote is signed by the attestation key the runtime data names and covers the PCR values. Answers an `azure-snp` / `azure-tdx` report (the hardware's measurements and `pcr<n>`, the quote's qualifying data as report data). |
| `tomSecretsConfidentialStateFits` | `bool tomSecretsConfidentialStateFits(String state, TomSecretsConfidentialPlatform platform)` | **[D]** Whether a state is one of the platform's: SEV-SNP `measurement`, TDX `mrtd`, Azure at least one `pcr<n>`. |
| `tomSecretsCheckConfidentialCollateral` | `TomSecretsConfidentialTcb tomSecretsCheckConfidentialCollateral(TomSecretsConfidentialReport report, {required DateTime now, TomSecretsConfidentialTcbPolicy? policy, Uint8List? amdCrl, TomSecretsTdxCollateral? tdx, Set<String> trustedTdxRoots})` | **[D]** The platform against its collateral: SEV-SNP the minimum TCB and AMD's revocation list (signed by the ARK); TDX the PCK and root revocation lists, the TCB info and QE identity signed under Intel's root, the status as Intel's quote verification computes it. Throws `TomSecretsConfidentialRefused` (`revoked`, `tcb`, `collateral`). |
| `tomSecretsTdxTcbStatuses`, `tomSecretsSevSnpTcbComponents` | `List<String>` | **[D]** Intel's TCB statuses (the best first) and the SEV-SNP TCB components. |
| `tomSecretsConfidentialReportData` | `Uint8List tomSecretsConfidentialReportData({required List<int> handshakeHash, required String recipient, required String version})` | **[D]** The 64 bytes a guest binds: SHA-512 over the label, the session's handshake hash, its one-time recipient and its version. |
| `tomSecretsConfidentialState`, `tomSecretsConfidentialMeasurementsOf`, `tomSecretsConfidentialPlatformOf` | functions | **[D]** A state from measurements, back, and its platform. |
| `tomSecretsSevSnpCertificateTable`, `tomSecretsSevSnpVcekPath`, `tomSecretsSevSnpProduct` | functions | **[D]** The certificates of a SEV-SNP certificate table; the key distribution service's VCEK path of a report; the product a version-3 report names. |
