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
  - [TomSecretsReleaseKey](#tomsecretsreleasekey)
  - [TomSecretsRelease](#tomsecretsrelease)
  - [TomSecretsHostReleaseKeys](#tomsecretshostreleasekeys)
  - [TomSecretsReleaseException](#tomsecretsreleaseexception)
  - [TomSecretsFingerprintKey](#tomsecretsfingerprintkey)
  - [TomSecretsSigstoreException](#tomsecretssigstoreexception)
  - [TomSecretsSigstoreTrustRoot](#tomsecretssigstoretrustroot)
  - [TomSecretsCosignSignature](#tomsecretscosignsignature)
  - [TomSecretsSigstoreFixture](#tomsecretssigstorefixture)
  - [TomSecretsHostKeysEnclave](#tomsecretshostkeysenclave)
- [Global Functions and Constants](#global-functions-and-constants)

---

## Overview

The protection module holds the layers around a vault's KDBX encryption: KeePass
2.0 XML key files (the composite key KeePass and KeePassXC read), the outer
encryption that stores a vault as `<vault>.kdbx.tsmx` under one or more
repository keys (format 1) or **[C]** a slot per device and one for a recovery
key (format 2, MLKEM768-X25519 key pairs; protocol.md 6.6) (XChaCha20-Poly1305
by default, AES-256-GCM selectable), and the codecs that read and write a vault
file as its store keeps it.

**[D]** It also checks AWS Nitro Enclaves attestation documents and opens what
AWS KMS releases to an attested enclave. A confidential VM's evidence (AMD
SEV-SNP, Intel TDX, under Azure's paravisor), the platform's collateral and what
its approvers expect are `tom_secrets_attestation`'s, which this package
re-exports (its API summary:
`tom_secrets_attestation/doc/api/api_summary_attestation.md`).

Source files: `lib/src/key_file.dart`, `lib/src/outer.dart`,
`lib/src/stored_vault.dart`, `lib/src/nitro_attestation.dart`,
`lib/confidential_testing.dart` (re-exports `tom_secrets_attestation`'s fakes).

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

A file that is not a `.tsmx` file, of a format or cipher this library does not
read, or that fails its authentication (altered, truncated, or moved to another
path).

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

The outer layer as the GitHub cycle's codec: decrypts with whichever of `keys`
has a slot, encrypts with a slot for each of `keys` under `cipher`, for the file
at `path` in its repository.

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

**[C]** A format-2 slot key pair (MLKEM768-X25519): a device's own (secret in
its keychain and trust material) or a vault's recovery key (secret only on the
emergency sheet).

| Member | Type | Description |
| --- | --- | --- |
| `generate()` | `static Future<TomSecretsSlotKeyPair>` | A new pair. |
| `fromSecret(secret)`, `fromBase64(text)` | `static Future<TomSecretsSlotKeyPair>` | The pair of a 32-byte secret, its public key derived. |
| `secret` | `Uint8List` | The 32-byte secret. |
| `publicKey` | `TomSecretsSlotPublicKey` | The public key. |
| `keyIdHex` | `String` | The slot's key id (first 8 bytes of SHA-256 over the public key, hex). |
| `secretBase64()`, `dispose()` | — | The secret as base64; overwrites it. |

### TomSecretsSlotPublicKey

**[C]** A slot's public key (1,216 bytes): `fromBytes`, `fromBase64`, `bytes`,
`keyId`, `keyIdHex`, `toBase64()`; equal by key id.

### TomSecretsSlotDirectory

**[C]** What a service holds for format-2 files while it runs: `selfSecret`
(this device's slot secret), `devices` (the slot public keys every write
carries) and `scoped` (vault identity → the slot public keys only that vault's
writes carry: the servers in server mode, each in the vaults it serves);
`devicesFor(vault)` (`devices` and the vault's scoped ones; none of them for a
null vault); `clear()` at the lock. Every codec made with it reads it at each
decode and encode.

### TomSecretsOuterKeyText

**[C]** The parts of an outer key text: `parse(text)`, `repositoryKeys`,
`recovery` (`rec:`), `devices` (`dev:`), `selfSecrets` (`self:`), `format1`
(`fmt:1`); `recoveryItem`, `deviceItem`, `selfItem`, `format1Item`;
`withoutDeviceItems(text)` (what is kept for a vault).

### TomSecretsNitroException

**[D]** Why an attestation document, or a release to it, does not hold: `reason`
(`format`, `algorithm`, `root`, `chain`, `expired`, `signature`, `stale`,
`nonce`, `debug`, `pcr`, `recipient`) and `message`.

### TomSecretsNitroAttestation

**[D]** A verified attestation document: `moduleId`, `timestamp`, `pcrs` (index
→ 48 bytes), `certificate` (the leaf's DER), `publicKey`, `userData`, `nonce`
(each null when absent), `pcrHex(index)`, and `debugMode` (PCR0 to PCR2 all
zero: an enclave started with `--debug-mode`).

### TomSecretsEnclaveExpectation

**[D]** What a group's approvers expect its enclave to be
(`lib/src/enclave_expectation.dart`): `kmsKey`, `region`, `principal` (the
parent's role), `current` and `next` measurements with `currentVersion`,
`nextVersion`, `by`, `at`; `withNext(pcrs, version:)` (the current one when
there is none yet), `finished()`, `withoutNext()`, `writtenBy(by, at)`; kept in
the key file's `pins` (`toJson`, `fromPin`, `ofPins` the newest, `inPins`), read
and written through `TomSecretsHostKeys.enclave` and `withEnclave`.

### TomSecretsReleaseKey

A group's release key: what it may speak for.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsReleaseKey({required key, required programs, expires, added, addedBy})` | constructor | A key: its public half, the programs it may speak for, until when. |
| `key` | `TomSecretsApproverPublicKey` | The key pair's public half. |
| `programs` | `List<String>` | The program path patterns it may speak for (`tomSecretsProgramMatches`). |
| `expires` | `DateTime?` | When it stops counting, or null. |
| `added` | `DateTime?` | When an approver registered it, and which device. |
| `addedBy` | `String?` | The device that registered it. |
| `keyId` | `String` | Its key id. |
| `covers(path)` | `bool` | Whether it covers the program `path`. |
| `expiredAt(now)` | `bool` | Whether it has expired at `now`. |
| `toJson()` | `Map<String, Object?>` | The entry of the group key file's `releaseKeys`. |
| `TomSecretsReleaseKey.fromJson(json)` | factory | From `toJson`. |
| `listOf(entries)` | `static List<TomSecretsReleaseKey>` | The keys of a group key file's `releaseKeys` that read; the others are left out. |

---

### TomSecretsRelease

A taken release statement (`tsm-release-v1`, or `tsm-release-v2` with further
digests).

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `json` | `Map<String, Object?>` | The statement as signed. |
| `key` | `TomSecretsReleaseKey` | The release key that signed it. |
| `id` | `String` | Its id. |
| `program` | `String` | The program it is for: its path (or a pattern the key's scope covers). |
| `platform` | `String` | The platform (`<os>-<arch>`, `tomSecretsReleasePlatform`). |
| `version` | `String` | The version, as the pipeline names it. |
| `previousHash` | `String?` | The pinned state of the version it follows, or null (any). |
| `hash` | `String` | The pinned state of the new version: the program file's SHA-256, or `<sha256> folder:<sha256>` with its folder (protocol.md 7.3). |
| `released` | `DateTime` | When it was released. |
| `isImage` | `bool` | **[D]** An image release (platform `oci`): its program is the image repository, its hashes image digests (`sha256:<hex>`). |
| `isEnclave` | `bool` | **[D]** An enclave release (platform `nitro`, security.md, Measured key release): its program the enclave image's name, its hashes PCR states (`pcr0:<hex> pcr1:<hex> ...`). |
| `enclavePcrs` | `Map<int, Uint8List>?` | **[D]** An enclave release's measurements (index → 48 bytes), the PCRs a KMS key policy releases its key to; null for another release. |
| `isConfidential` | `bool` | **[D]** A confidential VM's release (platform `sev-snp` or `tdx`, security.md, Measured key release, M2): its program the VM image's name, its hashes launch measurement states (`measurement:<hex>`, `mrtd:<hex> rtmr0:<hex> ...`), its version the service version the image runs. |
| `images` | `List<String>` | **[D]** An image release's further digests of the same build (the per-platform manifests of an index), beside `hash`. |
| `carriesImage({required repository, required recorded, required current})` | `bool` | **[D]** Whether this image release carries a pod grant pinned to the image digest `recorded` over to `current`, for a container of the image repository `repository` (protocol.md 6.31): the repository its program (or matched by it) and covered by its key's scope, its `previousHash` (when named) `recorded`, and `current` its `hash` or one of its `images`. |
| `carries({required path, required platform, required recorded, required current})` | `bool` | Whether it carries a pin recorded as `recorded` over to `current`, for the program at `path` on `platform`: the program and platform its own and covered by its key's scope, its `previousHash` (when named) the recorded file's, and its `hash` the current state: the whole state (`<file> folder:<folder>`) when the current one pins the folder too, else the file's hash. |
| `accept(json, keys, now)` | `static Future<TomSecretsRelease>` | The statement `json` checked against a group's `keys` at `now`: signed by one of them with both algorithms, its program in that key's scope, the key not expired, the statement released. |
| `sign(releaseKey, {required id, required program, required platform, required version, required hash, previousHash, scope, images, required released})` | `static Future<Map<String, Object?>>` | A statement signed by `releaseKey` (the pipeline's): `program` (a path, or a pattern its scope covers) on `platform` at `version`, the new `hash` and, optionally, the `previousHash` it follows. |
| `acceptAll(texts, keys, {required now, refused})` | `static Future<List<TomSecretsRelease>>` | The statements of `texts` (the files of a group's release folder) that `keys` accept at `now`, newest first, at most `tomSecretsReleasesKept`; each refused one is handed to `refused` with its reason. |

---

### TomSecretsHostReleaseKeys

**[D]** The release keys of hosts kept in the primary vault `file`
(`.tom-secrets/release-keys`): a desktop or a host whose grants live in
`tsm.grants/<host>`; its statements lie beside the primary in `releases/<host>/`
(protocol.md 6.31).

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsHostReleaseKeys(file)` | constructor | The release keys of `file`. |
| `file` | `KdbxFile` | The primary vault. |
| `of(host)` | `List<Map<String, Object?>>` | The release keys of `host` (each `{keyId, key, scope, added?, addedBy?}`, as a group key file's `releaseKeys`). |
| `hosts()` | `List<String>` | The hosts with release keys. |
| `set(host, {entry, removeKeyId})` | `void` | `host`'s keys with `entry` added (replacing one of its `keyId`), or with `removeKeyId` removed. |

---

### TomSecretsReleaseException

Why a release key or statement is refused.

**Kind:** `final class` · **Implements:** `Exception`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsReleaseException(reason, message)` | const | A refusal: `reason` is `format`, `unknown_key`, `signature`, `release_scope`, `expired` or `not_yet`. |
| `reason` | `String` | The reason. |
| `message` | `String` | What happened. |

---

### TomSecretsFingerprintKey

**[D]** A vault's fingerprint key (protocol.md 5.12), and whether
`tomSecretsEnsureFingerprintKey` just made it.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `key` | `Uint8List` | The 32 bytes. |
| `made` | `bool` | Whether it was made now: the caller writes the file. |

---

### TomSecretsSigstoreException

Why a Sigstore signature does not hold.

**Kind:** `final class` · **Implements:** `Exception`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsSigstoreException(reason, message)` | const | Refused for `reason` (`format`, `chain`, `signature`, `digest`, `rekor`, `entry`, `validity`, `trust_root`). |
| `reason` | `String` | The reason. |
| `message` | `String` | In words. |

---

### TomSecretsSigstoreTrustRoot

**[D]** The trust root: Fulcio's certificates and Rekor's public keys, each
usable within its validity window, as a node service is configured with them
(`TSM_SIGSTORE_TRUST_ROOT`): either `{fulcio: [PEM], rekor: [PEM]}`, or
Sigstore's own `trusted_root.json` (media type
`application/vnd.dev.sigstore.trustedroot+json`), whose certificate authorities
and transparency logs are read with their `validFor` windows; keys of another
kind than ECDSA (a log's Ed25519 key) are left out.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsSigstoreTrustRoot({required fulcio, required rekor})` | constructor | The roots `fulcio` (certificates) and `rekor` (public keys), PEM, valid at any time. |
| `TomSecretsSigstoreTrustRoot.fromJson(json)` | factory | From its JSON: `{fulcio: [PEM], rekor: [PEM]}` or Sigstore's `trusted_root.json`. |

---

### TomSecretsCosignSignature

**[D]** A cosign signature of an image, as its `.sig` artifact holds it.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsCosignSignature({required payload, required signature, required certificate, chain, required bundle})` | const | The signature of `payload` (`signature`, DER, base64 in the artifact), `certificate` and `chain` (PEM) and the Rekor `bundle` (JSON). |
| `payload` | `Uint8List` | The simple-signing payload (JSON bytes). |
| `signature` | `String` | The signature (base64, as the annotation holds it). |
| `certificate` | `String` | The leaf certificate (PEM). |
| `chain` | `String` | Its chain up to the root (PEM), or empty. |
| `bundle` | `Map<String, Object?>` | The Rekor bundle: `{SignedEntryTimestamp, Payload {body, integratedTime, logIndex, logID}}`. |

---

### TomSecretsSigstoreFixture

A test Sigstore: its trust root and its signatures.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsSigstoreFixture.create(label)` | factory | A fixture whose keys derive from `label`. |
| `fulcioPem` | `String` | The Fulcio root certificate (PEM). |
| `rekorPem` | `String` | The Rekor public key (PEM). |
| `trustRootJson` | `Map<String, Object?>` | The trust root `{fulcio, rekor}` as a node service reads it. |
| `trustedRootJson({fulcioFrom, fulcioUntil, rekorFrom, rekorUntil})` | `Map<String, Object?>` | The trust root in Sigstore's `trusted_root.json` form: the Fulcio root as a certificate authority valid from `fulcioFrom` (to `fulcioUntil`), the Rekor key as an ECDSA P-256 log key valid from `rekorFrom` (to `rekorUntil`), and an Ed25519 log key beside it, which a reader leaves out. |
| `trustRoot` | `TomSecretsSigstoreTrustRoot` | The trust root. |
| `sign({required digest, required identity, required issuer, reference, notBefore, validity, integrated, tamper})` | `TomSecretsCosignSignature` | A signature of `digest` (`sha256:<hex>`, of the image `reference`) by `identity` with `issuer`: the certificate valid from `notBefore` for `validity` (ten minutes, as Fulcio's), the Rekor entry at `integrated` (default a minute after `notBefore`). |

---

### TomSecretsHostKeysEnclave

**[D]** A key file's expected enclave (protocol.md 6.11).

**Kind:** `extension`

| Member | Type | Description |
| --- | --- | --- |
| `enclave` | `TomSecretsEnclaveExpectation?` | Its expected enclave, or null. |
| `withEnclave(expectation)` | `TomSecretsHostKeys` | This content with `expectation` as its expected enclave (null: removed). |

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
| `tomSecretsAllHostsReleaseScope` | `String` | **[D]** `*`: the release scope of every host whose release keys and statements live beside the primary (its entry in `.tom-secrets/release-keys`, its statements in `releases/_all/`), for a tool the workspace builds for the whole fleet. |
| `tomSecretsFingerprintKeyField` | `KdbxKey` | **[D]** `tsm.fingerprintKey`: the metadata entry's field holding a vault's fingerprint key (32 random bytes, base64, protected). |
| `tomSecretsFingerprintPrefix` | `String` | **[D]** `tsmfp1:`, the prefix of a fingerprint of this format. |
| `tomSecretsMaxContextBytes` | `int` | **[D]** 256, the most bytes of a fingerprint context. |
| `tomSecretsReleasesKept` | `int` | The most statements a member takes from a group's folder (the newest by `released`). |
| `tomSecretsImagePlatform` | `String` | **[D]** The platform of an image release (protocol.md 6.31). |
| `tomSecretsImageDigestPattern` | `RegExp` | **[D]** An image digest as an image release names it. |
| `tomSecretsReleaseKeysGroup` | `String` | **[D]** The primary's group of release keys for hosts that are no server group member and no server with a key file (protocol.md 6.31): `.tom-secrets/release-keys`, one entry per host. |

### Functions

| Function | Signature | Description |
| --- | --- | --- |
| `tomSecretsFingerprintKeyOf` | `Uint8List? tomSecretsFingerprintKeyOf(KdbxFile file)` | **[D]** The fingerprint key of `file`, or null when it has none yet (or a malformed one). |
| `tomSecretsEnsureFingerprintKey` | `TomSecretsFingerprintKey tomSecretsEnsureFingerprintKey(KdbxFile file, {Random? random})` | **[D]** `file`'s fingerprint key, made now (into its metadata entry, the entry made when missing) when it has none. |
| `tomSecretsFingerprint` | `String tomSecretsFingerprint(List<int> vaultKey, String context, List<int> value)` | **[D]** HMAC-SHA-256 of `value` under HKDF-SHA-256 of `vaultKey` (salt `tsm-fingerprint-v1`, info `context`), written `tsmfp1:<64 hex>`. |
| `tomSecretsFingerprintsEqual` | `bool tomSecretsFingerprintsEqual(String a, String b)` | **[D]** Whether two fingerprints are the same, compared in constant time. |
| `tomSecretsIsFingerprintContext` | `bool tomSecretsIsFingerprintContext(Object? context)` | **[D]** Whether `context` is one line of printable text of 1 to 256 bytes. |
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
| `tomSecretsNitroAttestationPcrState` | `String? tomSecretsNitroAttestationPcrState(Uint8List document)` | **[D]** What a document says its PCRs are, as a PCR state, read without any check; null when it cannot be read. |
| `tomSecretsOpenNitroRecipientCiphertext` | `Uint8List tomSecretsOpenNitroRecipientCiphertext(Uint8List ciphertextForRecipient, RSAPrivateKey privateKey)` | **[D]** Opens KMS's `CiphertextForRecipient`: a CMS EnvelopedData whose content key is wrapped with RSAES-OAEP-SHA-256 to the enclave's key, the content AES-256-CBC. Throws `TomSecretsNitroException` (`recipient`). |
| `tomSecretsCertificateFingerprint` | `String tomSecretsCertificateFingerprint(String pem)` | **[D]** The SHA-256 fingerprint of a PEM certificate, lower-case hex. |
| `tomSecretsReleaseLabel` | `String tomSecretsReleaseLabel(Map<String, Object?> json)` | **[D]** The label a release statement `json` is signed under: `tsm-release-v2` when it names further digests (`images`, protocol.md 6.31), else `tsm-release-v1`. |
| `tomSecretsReleasesFolder` | `String tomSecretsReleasesFolder(String group)` | The folder of a group's (or a host's) release statements in its control location, or beside the primary; **[D]** `releases/_all` for the all-hosts scope `*`. |
| `tomSecretsNewReleaseKey` | `Future<Map<String, Object?>> tomSecretsNewReleaseKey({Random? random})` | **[D]** A new release key as `tsm release keygen` writes it and a `release-key` generation keeps it: `{key: {ed25519, mlDsa65}, publicKey, keyId}`, the seeds in base64. |
| `tomSecretsReleaseFilePath` | `String tomSecretsReleaseFilePath(String group, String id)` | The file of release statement `id` of `group`. |
| `tomSecretsReleasePlatform` | `String tomSecretsReleasePlatform()` | The platform names of a release statement: `<os>-<arch>`, e.g. `linux-x64`, `macos-arm64`, `windows-x64`. |
| `tomSecretsImageRepository` | `String tomSecretsImageRepository(String image)` | **[D]** The repository of the image reference `image` (`ghcr.io/acme/web-api:2.4.1`, `...@sha256:<hex>`): without its digest and tag. |
| `tomSecretsProgramMatches` | `bool tomSecretsProgramMatches(String pattern, String path)` | Whether `path` (a program's absolute path, `/` separated) matches `pattern`: `*` matches within one path segment, `**` across segments, anything else literally. Windows paths are compared with `/` and in lower case. |
| `tomSecretsVerifyCosign` | `TomSecretsSigstoreSigner tomSecretsVerifyCosign(TomSecretsCosignSignature signature, {required String digest, required TomSecretsSigstoreTrustRoot root})` | **[D]** Verifies `signature` of the image `digest` (`sha256:<hex>`) against `root`; answers its signer. Throws `TomSecretsSigstoreException`. |

**Re-exported from `tom_secrets_client`**
(`package:tom_secrets_client/admin.dart`, where `tsm`, which links no core, uses
them too): `tomSecretsNitroKeyPolicyCondition(expectedPcrs)` (**[D]** the
`StringEqualsIgnoreCase` condition of a KMS key policy statement that releases
only to an enclave with `expectedPcrs`), `tomSecretsNitroPcrState`,
`tomSecretsNitroPcrsOfState`, `tomSecretsNitroPcrsOfJson`,
`tomSecretsNitroPcrStatePattern`, `tomSecretsEnclaveKeyPolicy` (the policy with
the enclave statements for the current and the next image),
`tomSecretsEnclavePolicyPcrs`, `tomSecretsEnclavePlatform`,
`tomSecretsEnclaveProgram`, `tomSecretsEnclavePolicySid`,
`tomSecretsEnclavePolicyNextSid`. Their summary is `tom_secrets_client`'s.

### Typedefs

| Typedef | Definition | Description |
| --- | --- | --- |
| `TomSecretsSigstoreSigner` | `({String identity, String issuer, String digest, DateTime integratedTime})` | **[D]** What a verified signature says. |
