# Tom Secrets Age API Reference

The public API of `package:tom_secrets_age/tom_secrets_age.dart`: the `age` v1 file format (hybrid `mlkem768x25519`, classical `X25519` and passphrase `scrypt` recipients, the armour), member keys (hybrid `age` identities and their recipients, fingerprints, the published key file), HKDF-SHA-256, the signed objects and the realm binding, the head log, the realm audit, gateway sessions, the workload documents, invitations, tunnels and offline admission. `tom_secrets_core` re-exports it.

## Table of Contents

- [Class Hierarchy](#class-hierarchy)
- [Types](#types)
  - [TomSecretsMemberKeyFailure](#tomsecretsmemberkeyfailure)
  - [TomSecretsMemberKeyException](#tomsecretsmemberkeyexception)
  - [TomSecretsAgeRecipientKind](#tomsecretsagerecipientkind)
  - [TomSecretsAgeRecipient](#tomsecretsagerecipient)
  - [TomSecretsMemberKey](#tomsecretsmemberkey)
  - [TomSecretsReceivedMemberKey](#tomsecretsreceivedmemberkey)
  - [TomSecretsAgeFailure](#tomsecretsagefailure)
  - [TomSecretsAgeException](#tomsecretsageexception)
  - [TomSecretsAgeIdentity](#tomsecretsageidentity)
  - [TomSecretsAgeHybridIdentity](#tomsecretsagehybrididentity)
  - [TomSecretsAgeX25519Identity](#tomsecretsagex25519identity)
  - [TomSecretsAgePassphraseIdentity](#tomsecretsagepassphraseidentity)
- [Constants](#constants)
- [Functions](#functions)
- [Signed objects](#signed-objects)
- [The head log](#the-head-log)
- [The realm audit](#the-realm-audit)
- [Gateway sessions](#gateway-sessions)
- [Workload documents](#workload-documents)
- [Invitations](#invitations)
- [Tunnels and offline admission](#tunnels-and-offline-admission)

---

## Class Hierarchy

```text
Object
├── TomSecretsMemberKeyFailure (enum)
├── TomSecretsMemberKeyException
├── TomSecretsAgeRecipientKind (enum)
├── TomSecretsAgeRecipient
├── TomSecretsMemberKey
├── TomSecretsReceivedMemberKey (typedef)
├── TomSecretsAgeFailure (enum)
├── TomSecretsAgeException
├── TomSecretsAgeIdentity (sealed)
├── TomSecretsAgeHybridIdentity
├── TomSecretsAgeX25519Identity
└── TomSecretsAgePassphraseIdentity
```

---

## Types

### TomSecretsMemberKeyFailure

Why a key or an entry was refused.

**Kind:** `enum`

#### Values

| Value | Description |
| --- | --- |
| `malformed` | Not an `age` key: not Bech32, a bad checksum, mixed case, an unknown prefix, the wrong length. |
| `plugin` | An `age` plugin recipient (`age1<plugin>1…`), which the product does not run. |
| `classicalIdentity` | A classical identity (`AGE-SECRET-KEY-1…`): a member key is hybrid. |
| `invalidKey` | The recipient's ML-KEM-768 half fails FIPS 203's check, or its X25519 half is a low-order point. |
| `duplicate` | The directory holds this recipient already. |
| `ownKey` | The recipient is the user's own member key. |

---

### TomSecretsMemberKeyException

A refused key, with the `reason` the app shows.

**Kind:** `final class`

**Implements:** `Exception`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsMemberKeyException(reason, message)` | const | A refusal for `reason`, told by `message`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `reason` | `TomSecretsMemberKeyFailure` | Why. |
| `message` | `String` | For people; never a private key. |

---

### TomSecretsAgeRecipientKind

The kind of an `age` recipient.

**Kind:** `enum`

#### Values

| Value | Description |
| --- | --- |
| `hybrid` | `age1pq1…`: X25519 + ML-KEM-768 (`mlkem768x25519`), a member key. |
| `classical` | `age1…`: X25519 alone, for exports only. |

---

### TomSecretsAgeRecipient

An `age` public key: a hybrid member key or another person's classical key. Equal by its canonical (lower-case) string.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsAgeRecipient.hybrid(publicKey)` | factory | The hybrid recipient of the 1,216-byte X-Wing `publicKey` (ML-KEM-768, then X25519). |
| `TomSecretsAgeRecipient.parse(text)` | factory | Parses `age1pq1…` or `age1…`, lower case or all upper case (canonicalised to lower case, the only form `age` reads), white space around it ignored; throws `TomSecretsMemberKeyException` otherwise. |

#### Static Properties

| Property | Type | Description |
| --- | --- | --- |
| `hybridPrefix` | `String` | `age1pq`, the Bech32 prefix of a hybrid recipient. |
| `classicalPrefix` | `String` | `age`, the Bech32 prefix of a classical recipient. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `kind` | `TomSecretsAgeRecipientKind` | Hybrid or classical. |
| `publicKey` | `Uint8List` | The public key: 1,216 bytes (ML-KEM-768 then X25519) or 32 (X25519). |
| `encoded` | `String` | The recipient string, lower case: what `age -r` takes (a hybrid one is 1,959 characters). |
| `isHybrid` | `bool` | Whether it is a hybrid (post-quantum) key. |
| `fingerprint` | `String` | The SHA-256 of `encoded` in base32 (RFC 4648, lower case, no padding, 52 characters): the member id of the inbox folders and the relay's mailboxes. |
| `shortFingerprint` | `String` | The first 20 characters of `fingerprint` in groups of four (100 bits): what people compare. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `check()` | `Future<void>` | Checks the key as `age` would on encrypting to it (a hybrid key: an encapsulation to it succeeds); throws `TomSecretsMemberKeyException` (`invalidKey`) otherwise. |

---

### TomSecretsMemberKey

The user's member key: a hybrid `age` identity and its recipient. Holds the 32-byte seed in native memory (`SecretBytes`); `dispose` zeroes it.

**Kind:** `final class`

#### Static Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `generate()` | `Future<TomSecretsMemberKey>` | A new member key from fresh randomness. |
| `parse(identity)` | `Future<TomSecretsMemberKey>` | The member key of an `AGE-SECRET-KEY-PQ-1…` identity (an existing `age-keygen -pq` key, or the `member-key` entry's); a classical identity is refused (`classicalIdentity`). |

#### Static Properties

| Property | Type | Description |
| --- | --- | --- |
| `identityPrefix` | `String` | `age-secret-key-pq-`, the Bech32 prefix of a hybrid identity (written in upper case). |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `recipient` | `TomSecretsAgeRecipient` | The public key, given to other people. |
| `seed` | `SecretBytes` | The seed, for the `age` decryption of a later phase; owned by this key. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `fromSeed(seed)` | `Future<TomSecretsMemberKey>` | The key of a 32-byte X-Wing seed (a device's slot secret, whose relay mailbox it opens); the seed stays the caller's. |
| `revealIdentity()` | `String` | The identity, `AGE-SECRET-KEY-PQ-1…` (what `age -d -i` reads); a `String` the caller writes into the vault and drops. |
| `dispose()` | `void` | Zeroes the seed. |

---

### TomSecretsReceivedMemberKey

One public key read from a key file or a pasted block.

**Kind:** `typedef` = `({TomSecretsAgeRecipient recipient, String? name})`

| Field | Type | Description |
| --- | --- | --- |
| `recipient` | `TomSecretsAgeRecipient` | The key. |
| `name` | `String?` | The name its file gave (`# name: …`), if any. |

---

### TomSecretsAgeFailure

Why an `age` file could not be written or read.

**Kind:** `enum`

#### Values

| Value | Description |
| --- | --- |
| `noMatch` | None of the identities given opens the file. |
| `header` | The header breaks the format, or its MAC does not verify. |
| `payload` | The payload does not authenticate (changed or cut off). |
| `armor` | The armour breaks the format. |
| `recipients` | No recipient, or hybrid and classical recipients together. |

---

### TomSecretsAgeException

A refused `age` file.

**Kind:** `final class`

#### Members

| Constructor / Property | Type | Description |
| --- | --- | --- |
| `TomSecretsAgeException(reason, message)` | const | A refusal for `reason`, told by `message`. |
| `reason` | `TomSecretsAgeFailure` | Why. |
| `message` | `String` | For people; never a key. |

---

### TomSecretsAgeIdentity

An identity that opens `age` files: `TomSecretsAgeHybridIdentity` (a member key) or `TomSecretsAgeX25519Identity` (a classical identity).

**Kind:** `sealed class`

---

### TomSecretsAgeHybridIdentity

A member key as an `age` identity.

**Kind:** `final class`

#### Members

| Constructor / Property | Type | Description |
| --- | --- | --- |
| `TomSecretsAgeHybridIdentity(key)` | const | `key` as an identity; the key stays the caller's to dispose. |
| `key` | `TomSecretsMemberKey` | The member key. |

---

### TomSecretsAgeX25519Identity

A classical `age` identity, `AGE-SECRET-KEY-1…` (X25519): the product makes none, but reads a file written to one.

**Kind:** `final class`

#### Members

| Constructor / Method | Type | Description |
| --- | --- | --- |
| `TomSecretsAgeX25519Identity.parse(identity)` | factory | The identity of an `AGE-SECRET-KEY-1…` string. |
| `dispose()` | `void` | Zeroes the secret. |

---

### TomSecretsAgePassphraseIdentity

A passphrase as an `age` identity: opens a file written with the `scrypt` recipient; a work factor above `maxWorkFactor` is refused (`header`).

**Kind:** `final class`

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsAgePassphraseIdentity(passphrase, {maxWorkFactor = 20})` | const | `passphrase` as an identity. |
| `passphrase` | `String` | The passphrase. |
| `maxWorkFactor` | `int` | The highest work factor (log2 N) it computes. |

---

## Constants

| Constant | Type | Description |
| --- | --- | --- |
| `tomSecretsAgeDefaultWorkFactor` | `int` | The work factor (log2 N) a passphrase file is written with: 18, `age`'s own. |
| `tomSecretsAgeMaxWorkFactor` | `int` | The highest work factor (log2 N) the reader computes and the writer writes: 20, 1 GiB of scrypt memory (`age` allows 22). |

## Functions

| Function | Signature | Description |
| --- | --- | --- |
| `tomSecretsMemberKeyFile` | `String tomSecretsMemberKeyFile(TomSecretsAgeRecipient recipient, {required String name, DateTime? created})` | The text of a published member key: `age`'s recipients-file format (so `age -R <file>` encrypts to it), with the name, short fingerprint and date as `#` comments. |
| `tomSecretsMemberKeyFileName` | `String tomSecretsMemberKeyFileName(String name)` | The file name of `name`'s published member key: `<name>.age-recipient.txt` (lower case, other characters as `_`). |
| `tomSecretsReadMemberKeys` | `List<TomSecretsReceivedMemberKey> tomSecretsReadMemberKeys(String text)` | The public keys in `text` (a key file, a recipients file with several, a pasted recipient, a scanned QR code's text); blank lines and `#` comments skipped, a `# name: …` comment names the key after it; a line that is no `age` recipient is refused, naming its line. |
| `tomSecretsAgeEncrypt` | `Future<Uint8List> tomSecretsAgeEncrypt(List<int> plaintext, List<TomSecretsAgeRecipient> recipients)` | `plaintext` as an `age` v1 file to `recipients`, all hybrid (`mlkem768x25519`) or all classical (`X25519`); throws `TomSecretsAgeException` (`recipients`) for none or a mix. |
| `tomSecretsAgeDecrypt` | `Future<Uint8List> tomSecretsAgeDecrypt(Uint8List file, Iterable<TomSecretsAgeIdentity> identities)` | The plaintext of the `age` file `file` (binary or armoured), opened with the first identity a stanza is for; throws `TomSecretsAgeException` (`noMatch`, `header`, `payload`, `armor`). |
| `tomSecretsIsAgeArmor` | `bool tomSecretsIsAgeArmor(List<int> file)` | Whether `file` begins with the `age` armour (white space before it allowed). |
| `tomSecretsAgeArmor` | `String tomSecretsAgeArmor(List<int> file)` | `file` in the `age` armour (`-----BEGIN AGE ENCRYPTED FILE-----`, base64 in lines of 64), for pasting into a message. |
| `tomSecretsAgeDearmor` | `Uint8List tomSecretsAgeDearmor(List<int> text)` | The binary file inside the armoured `text` (white space around it and CRLF allowed); throws `TomSecretsAgeException` (`armor`). |
| `tomSecretsAgeClassicalSecret` | `Uint8List tomSecretsAgeClassicalSecret(String identity)` | The 32-byte secret of a classical `AGE-SECRET-KEY-1…` identity. |
| `tomSecretsBech32Data` | `Uint8List tomSecretsBech32Data(String hrp, String text, int length)` | The data of the Bech32 string `text` whose prefix must be `hrp` and whose data must be `length` bytes (age's Bech32: no length limit, either case). |
| `tomSecretsAgeEncryptPassphrase` | `Future<Uint8List> tomSecretsAgeEncryptPassphrase(List<int> plaintext, String passphrase, {int workFactor = tomSecretsAgeDefaultWorkFactor})` | `plaintext` as an `age` v1 file under `passphrase`: one `scrypt` stanza, `workFactor` its log2 N (1 to 20, `ArgumentError` otherwise); scrypt runs in another isolate. |
| `tomSecretsAgeIsPassphrase` | `bool tomSecretsAgeIsPassphrase(List<int> file)` | Whether the `age` file `file` (binary or armoured) is written under a passphrase, so a reader asks for one. |

## Signed objects

The signed objects of protocol.md section 9 (approver keys, signature lists, grants, revocations, key changes) and **[D]** the tsm server's store objects (6.17, 9.4).

### TomSecretsSignedLabels

The domain labels of the signed objects.

**Kind:** `abstract final class`

#### Static Properties

| Property | Type | Description |
| --- | --- | --- |
| `grant` | `String` | A grant. |
| `grantExpiring` | `String` | A grant with an expiry (`expires`), `tsm-grant-v2`: a grant naming one is signed and checked under it (`tomSecretsSignedLabelOf`). |
| `grantUnit` | `String` | A grant pinned to the systemd unit its program runs in (`unit`, protocol.md 7.3), `tsm-grant-v3`: a grant naming one is signed under it, so no version that does not check the unit takes it. |
| `revoke` | `String` | A revocation. |
| `approval` | `String` | An approval record. |
| `keyChange` | `String` | A key-change statement. |
| `approverKey` | `String` | An approver key's id. |
| `deviceChange` | `String` | **[C]** An approved device change: a revocation, a slot key set by hand, a pairing forgotten (`tsm-devicechange-v1`). |
| `waiting` | `String` | The waiting requests a host publishes for its approvers, signed by its own approver key (`tsm-waiting-v1`). |
| `hostKeys` | `String` | A server's key file, signed by the approver that wrote it (`tsm-hostkeys-v1`). |
| `share` | `String` | **[C]** A share's body, signed by its sender's member signing key (`tsm-share-v2`). |
| `securityProfile` | `String` | A device's security profile, signed by the approver device that set it (`tsm-profile-v1`). |
| `auditHead` | `String` | The head of a device's audit chain, signed by its own approver key (`tsm-audithead-v1`, protocol.md 7.7). |

---

### TomSecretsApproverPublicKey

The public half of an approver key, as a host records it at pairing.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsApproverPublicKey(ed25519, mlDsa65)` | — | The key of `ed25519` (32 bytes) and `mlDsa65` (1,952 bytes). |
| `TomSecretsApproverPublicKey.fromJson(json)` | factory | From `toJson`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `ed25519` | `Uint8List` | The Ed25519 public key. |
| `mlDsa65` | `Uint8List` | The ML-DSA-65 public key. |
| `keyId` | `String` | Its key id. |
| `signer` | `TomObjectSignerPublicKey` | The key as a signer of `tom_secure_link`'s signed objects (its id derived under `tsm-approver-key-v1`). |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toJson()` | `Map<String, Object?>` | `{ed25519, mlDsa65}` in base64. |

---

### TomSecretsApproverKey

An approver key pair: an Ed25519 and an ML-DSA-65 key used together, made from two 32-byte seeds (which the device settings keep).

**Kind:** `final class`

#### Static Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `fromSeeds(ed25519Seed, mlDsaSeed)` | `Future<TomSecretsApproverKey>` | The pair from its seeds. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `publicKey` | `TomSecretsApproverPublicKey` | The public half. |
| `keyId` | `String` | Its key id. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `sign(label, bytes)` | `Future<List<Map<String, Object?>>>` | The two signature items of `bytes` under `label` (9.3): Ed25519, and ML-DSA-65 hedged with `label` as its context. |
| `signObject(label, object)` | `Future<Map<String, Object?>>` | `object` (of `label`) with its `signatures` made by this key. |

---

### TomSecretsStoreLabels

**[D]** The labels of a tsm server's store objects (protocol.md 6.17, 6.18, 6.21, 9.4).

**Kind:** `abstract final class`

#### Static Properties

| Property | Type | Description |
| --- | --- | --- |
| `auth` | `String` | A device opening a store session. |
| `write` | `String` | A write record. |
| `delete` | `String` | A vault's removal. |
| `head` | `String` | A device's signed head. |
| `devices` | `String` | A vault's device list. |
| `admins` | `String` | A client's admin list. |
| `request` | `String` | A client-admin request. |

---

### Signed object constants

| Constant | Type | Description |
| --- | --- | --- |
| `tomSecretsSignedFields` | `Map<String, List<String>>` | The members of each signed object, in the order they are signed (9.4). |
| `tomSecretsStoreFields` | `Map<String, List<String>>` | **[D]** The members of each store object, in the order they are signed (protocol.md 9.4). |
| `tomSecretsRealmMemberPrefix` | `String` | `tsm-realm:`: in a realm with a uid every realm-bound object is signed over `lps(L) \|\| lps("tsm-realm:" + uid) \|\| members` (protocol.md 6.15). |
| `tomSecretsRealmUidPattern` | `RegExp` | A realm uid: 16 bytes, base32 lower case without padding, 26 characters. |
| `tomSecretsRealmBoundLabels` | `Set<String>` | The labels whose objects carry the realm member: the grants, revocations, approval records, key and device changes, waiting requests, server key files, security profiles and audit heads, the group key files and enrollment policies. Store objects, shares, enrollment requests, group member statements and release statements carry none. |

### Signed object functions

| Function | Signature | Description |
| --- | --- | --- |
| `tomSecretsSignedType` | `TomSignedObjectType tomSecretsSignedType(String label)` | The object type of `label` (`TomSecretsSignedLabels`) in `tom_secure_link`: its signed members of `tomSecretsSignedFields`, each a string, the pin as `tomSecretsPinText` writes it. |
| `tomSecretsPinText` | `String tomSecretsPinText(Object? pin)` | The text a `pin` member is signed as: `hash`, `off`, `relaxed:<relaxedUntil>`, or empty when absent. |
| `tomSecretsSignedBytes` | `Uint8List tomSecretsSignedBytes(String label, Map<String, Object?> object)` | The signed bytes of `object` under `label`: `lps(label)`, then `lps` of each member of `tomSecretsSignedFields` (an absent one as empty). |
| `tomSecretsVerifiedBy` | `Future<bool> tomSecretsVerifiedBy(TomSecretsApproverPublicKey key, String label, Uint8List bytes, List<Map<String, Object?>> signatures)` | Whether `signatures` carry, for `key`, an Ed25519 item and an ML-DSA-65 item that both verify over `bytes` under `label` (9.3). |
| `tomSecretsSignedLabelOf` | `String tomSecretsSignedLabelOf(String label, Map<String, Object?> object)` | The label `object` is signed under as an object of `label`: a grant naming `unit` is a `grantUnit`, one naming `expires` a `grantExpiring`, every other object its `label`. `signObject` and `tomSecretsAcceptedBy` use it. |
| `tomSecretsGrantUnit` | `String? tomSecretsGrantUnit(Map<String, Object?> object)` | The systemd unit the grant `object` is pinned to (`unit`, protocol.md 7.3), or null for a grant without one. |
| `tomSecretsGrantExpiry` | `DateTime? tomSecretsGrantExpiry(Map<String, Object?> object)` | When the grant `object` expires, or null for one without an expiry. |
| `tomSecretsGrantExpired` | `bool tomSecretsGrantExpired(Map<String, Object?> object, DateTime now)` | Whether the grant has expired at `now`. |
| `tomSecretsAcceptedBy` | `Future<TomSecretsApproverPublicKey?> tomSecretsAcceptedBy(String label, Map<String, Object?> object, Iterable<TomSecretsApproverPublicKey> recorded)` | The recorded key that signed `object` (a grant, revocation or approval record of `label`) with both algorithms, or null: the object is accepted only then. |
| `tomSecretsAcceptKeyChange` | `Future<TomSecretsApproverPublicKey?> tomSecretsAcceptKeyChange(Map<String, Object?> statement, TomSecretsApproverPublicKey oldKey)` | The new key of a key-change `statement` when it is accepted (9.4): its old key is `oldKey`, `newKeyId` is the id of the keys it carries, and the old and the new key both signed it with both algorithms. Null otherwise. |
| `tomSecretsDocumentSignedBytes` | `Uint8List tomSecretsDocumentSignedBytes(String label, Map<String, Object?> object, List<String> fields)` | The signed bytes of the document `object` under `label`: `lps(label)`, then `lps` of each of `fields` as `tomSecretsMemberText` writes it. |
| `tomSecretsStoreSignedBytes` | `Uint8List tomSecretsStoreSignedBytes(String label, Map<String, Object?> object)` | The signed bytes of the store object `object` of `label` (`TomSecretsStoreLabels`). |
| `tomSecretsStoreSignedBy` | `Future<bool> tomSecretsStoreSignedBy(String label, Map<String, Object?> object, TomSecretsApproverPublicKey key)` | Whether `object` (a store object of `label`) carries the signatures of `key` with both algorithms (9.3). |
| `tomSecretsSignStoreObject` | `Future<Map<String, Object?>> tomSecretsSignStoreObject(TomSecretsApproverKey key, String label, Map<String, Object?> object)` | `object` (a store object of `label`) with its `signatures` made by `key`. |
| `tomSecretsNewRealmUid` | `String tomSecretsNewRealmUid()` | A new realm uid: 16 random bytes from a secure source, base32 lower case without padding. |
| `tomSecretsInRealm` | `Uint8List tomSecretsInRealm(String label, Uint8List bytes, String? realm)` | `bytes` (an object's signed bytes under `label`) in the realm with the uid `realm`: `lps("tsm-realm:" + uid)` after `lps(label)`; unchanged for a legacy realm (no uid) and for a label not in `tomSecretsRealmBoundLabels`. Throws `ArgumentError` for a uid that is none. |

---

## The head log

**[D]** A tsm server realm's head log (protocol.md 6.21): the RFC 6962 Merkle tree over the signed heads and write records, its audit and consistency paths and their verification (RFC 9162), and the signed tree head.

| Name | Signature | Description |
| --- | --- | --- |
| `tomSecretsTreeHeadContext` | `const String` | The context of a tree head's signature, `tsm-store-sth-v1`. |
| `tomSecretsLeafHash` | `Uint8List tomSecretsLeafHash(List<int> entry)` | SHA-256(0x00 \|\| entry): a leaf's hash. |
| `tomSecretsNodeHash` | `Uint8List tomSecretsNodeHash(List<int> left, List<int> right)` | SHA-256(0x01 \|\| left \|\| right): an inner node's hash. |
| `tomSecretsHeadLeaf` | `String tomSecretsHeadLeaf(Map<String, Object?> object)` | The leaf hash (hex) of a write record or a signed head, over its signed bytes. |
| `tomSecretsHexBytes` | `Uint8List tomSecretsHexBytes(String hex)` | The bytes of lower-case hex; throws `FormatException` for anything else. |
| `tomSecretsMerkleRoot` | `Uint8List tomSecretsMerkleRoot(List<Uint8List> leaves)` | The root of the tree over the leaf hashes (the hash of nothing for none). |
| `tomSecretsInclusionPath` | function | The audit path of a leaf at an index in a tree of a size. |
| `tomSecretsConsistencyProof` | function | The consistency proof between two tree sizes. |
| `tomSecretsVerifyInclusion` | `bool tomSecretsVerifyInclusion(List<int> leaf, int index, int size, List<Uint8List> path, List<int> root)` | Whether `path` proves `leaf` at `index` in the tree of `size` leaves with `root` (RFC 9162 2.1.3.2). |
| `tomSecretsVerifyConsistency` | `bool tomSecretsVerifyConsistency(int first, int second, List<int> firstRoot, List<int> secondRoot, List<Uint8List> proof)` | Whether `proof` shows the tree of `first` leaves is a prefix of the tree of `second` leaves (RFC 9162 2.1.4.2). |
| `tomSecretsTreeHeadBytes` | `Uint8List tomSecretsTreeHeadBytes({required String server, required String client, required String realm, required int size, required String root, required String time})` | The signed bytes of a tree head. |
| `tomSecretsTreeHeadSignedBy` | `Future<bool> tomSecretsTreeHeadSignedBy(Map<String, Object?> sth, List<int> identity, {String? client, String? realm})` | Whether `sth` is a tree head (of `client`/`realm` when given) signed by the server whose identity key is `identity`. |

---

## The realm audit

**[D]** A tsm server realm's audit (protocol.md 6.17): a hash chain of records (each naming the `seq`, the hash of the record before as `prev`, and its own `hash`) whose head the server's identity key signs; a client admin's device checks every batch it receives.

| Name | Signature | Description |
| --- | --- | --- |
| `tomSecretsStoreAuditHeadContext` | `const String` | The context the identity key signs a head under, `tsm-store-audithead-v1`. |
| `tomSecretsStoreAuditGenesis` | `const String` | The hash before the first record (64 zeros). |
| `TomSecretsStoreAuditEvents` | abstract final class | A record's `event`: `head`, `fetched`, `written`, `deleted`, `devicesSet` (`devices_set`), `adminsSet` (`admins_set`), `refused`. |
| `tomSecretsStoreAuditHash` | `String tomSecretsStoreAuditHash(Map<String, Object?> record)` | The SHA-256 (hex) of the record's canonical JSON, every member but `hash`. |
| `tomSecretsStoreAuditHeadBytes` | `Uint8List tomSecretsStoreAuditHeadBytes({required String server, required String client, required String realm, required int seq, required String hash, required String time})` | The signed bytes of a head: `lps` of each. |
| `tomSecretsStoreAuditHeadSignedBy` | `Future<bool> tomSecretsStoreAuditHeadSignedBy(Map<String, Object?> head, List<int> identity, {String? client, String? realm})` | Whether `head` (of `client`/`realm` when given) is signed by the server whose identity key is `identity`. |
| `TomSecretsStoreAuditCheck` | final class | What checking a batch found: `problem` (null when valid; `gap`, `reordered`, `changed`, `bad_head`), the `seq` it was found at, `isValid`, the constant `valid`. |
| `tomSecretsCheckStoreAudit` | `Future<TomSecretsStoreAuditCheck> tomSecretsCheckStoreAudit({required List<Map<String, Object?>> records, required Map<String, Object?> head, required List<int> identity, required String client, required String realm, int afterSeq = 0, String afterHash = tomSecretsStoreAuditGenesis})` | Checks `records` (in `seq` order) against what the device held before (`afterSeq`, `afterHash`) and the signed `head` against the pinned `identity`; a batch may start only at the next record. |

---

## Gateway sessions

**[D]** A function's session with a server group's network gateway (protocol.md 6.30): the gateway member signs the session over the function's nonce, and the function checks it against the approver keys it pins.

| Name | Signature | Description |
| --- | --- | --- |
| `tomSecretsGatewayContext` | `const String` | The context of a session's signature and of its binding, `tsm-gateway-v1`. |
| `tomSecretsGatewaySessionLifetime` | `const Duration` | How long a session lasts (15 minutes). |
| `tomSecretsGatewayBinding` | `String tomSecretsGatewayBinding(String group, List<int> nonce)` | The binding a platform proof for a session with `group` carries: SHA-256 (hex) of `lps("tsm-gateway-v1") \|\| lps(group) \|\| nonce`. |
| `tomSecretsGatewaySessionBytes` | `Uint8List tomSecretsGatewaySessionBytes({required List<int> nonce, required String subject, required String token, required String tls})` | The bytes a gateway member signs: `nonce \|\| lps(subject) \|\| lps(token) \|\| lps(tls)`. |
| `TomSecretsGatewaySession` | final class | A checked session: `token` (`Authorization: Tsm <token>`), `expires`, `subject` (the identity the gateway mapped the function to), `member` (the member that answered). |
| `TomSecretsGatewaySessionException` | final class | A refused session: `reason` (`format`, `group`, `member`, `signature`, `tls`, `expired`) and `message`. |
| `tomSecretsCheckGatewaySession` | `Future<TomSecretsGatewaySession> tomSecretsCheckGatewaySession(Map<String, Object?> session, {required List<int> nonce, required String group, required Iterable<TomSecretsApproverPublicKey> approvers, required String tls, required String Function(List<int>) fingerprint, required Future<bool> Function(Uint8List, Uint8List, Uint8List, Uint8List) verifyIdentity, DateTime? now})` | Checks the gateway's answer: the member statement signed by one of `approvers` for `group` naming the signer as an active member, the session's signature by that member's identity key (`verifyIdentity`, the composite ML-DSA-65 and Ed25519 check), the signed TLS certificate hash equal to `tls`, not expired at `now`. Throws `TomSecretsGatewaySessionException`. |

---

## Workload documents

**[D]** The documents of server groups and enrollment (protocol.md 6.27, 6.28, 6.31, 9.4), signed by approver keys like the signed objects.

| Name | Signature | Description |
| --- | --- | --- |
| `TomSecretsWorkloadLabels` | abstract final class | The labels: `enrollRequest` (`tsm-enroll-request-v1`), `enrollPolicy` (`tsm-enroll-policy-v1`), `groupMembers` (`tsm-groupmembers-v1`), `groupKeys` (`tsm-groupkeys-v1`), `release` (`tsm-release-v1`), `releaseImages` (`tsm-release-v2`, a release naming further digests, signed with them). |
| `tomSecretsWorkloadFields` | `Map<String, List<String>>` | The members each document is signed over, in order. |
| `tomSecretsWorkloadSignedBytes` | `Uint8List tomSecretsWorkloadSignedBytes(String label, Map<String, Object?> object, {String? realm})` | The signed bytes of a document of `label`, in the realm `realm` (a uid) for a realm-bound one (a group key file, an enrollment policy). Throws `ArgumentError` for a label that is no document's. |
| `tomSecretsSignWorkload` | `Future<Map<String, Object?>> tomSecretsSignWorkload(TomSecretsApproverKey key, String label, Map<String, Object?> object, {String? realm})` | `object` with its `signatures` made by `key`. |
| `tomSecretsWorkloadSignedBy` | `Future<TomSecretsApproverPublicKey?> tomSecretsWorkloadSignedBy(String label, Map<String, Object?> object, Iterable<TomSecretsApproverPublicKey> trusted, {String? realm})` | The key of `trusted` whose two signatures on `object` verify, or null. |

---

## Invitations

The invitation's link, code and redemption on both sides (protocol.md 6.19): `tom_secure_link`'s invitation core (SPAKE2 with the ML-KEM-768 exchange inside it) under tsm's labels. The relay server serves a redemption with them; `tom_secrets_core` redeems one.

### TomSecretsInvitationVia

How the device reaches the server (protocol.md 6.22): `direct` (`tsm-invite:https://`), `tunnel` (`tunnel+https://`), `e2e` (`e2e+https://`). `prefix`, `wireName`, and `via` (the way as `tom_secure_link`'s `TomInvitationVia` names it).

**Kind:** `enum`

### TomSecretsInvitationLink

An invitation link, `tsm-invite:[tunnel+|e2e+]https://<host>[:<port>]/<invitation>?k=<fingerprint>#<secret>`.

**Kind:** `final class`

| Member | Kind | Description |
| --- | --- | --- |
| `TomSecretsInvitationLink({via, address, invitation, fingerprint, secret})` | constructor | The link's parts. |
| `TomSecretsInvitationLink.parse(text)` | factory | Parses a link; throws `TomSecretsInvitationFormatException` naming the part. |
| `via`, `address`, `invitation`, `fingerprint`, `secret` | properties | The parts: the address `https://<host>[:<port>]`, the id (16 characters of base32), the server identity key's fingerprint (64 hex digits), the link secret (base64url). |
| `secretBytes` | `Uint8List` | The link secret's 16 bytes. |
| `text` | `String` | The link; `toString()` leaves the secret out. |
| `link` | `TomInvitationLink` | The link as `tom_secure_link` reads it. |
| `socketUri([address])` | `Uri` | The redemption's WebSocket, `wss://<host>[:<port>]/v1/invite/<invitation>`, at `address` when given (`ws:` for an `http:` address). |

### TomSecretsInvitationFormatException

A link or code that is no invitation's; `part` names what is wrong (`scheme`, `parts`, `host`, `port`, `invitation`, `fingerprint`, `secret`, `code`).

**Kind:** `typedef` of `tom_secure_link`'s `TomInvitationFormatException`

### TomSecretsHandshakeChannel

One side's end of a handshake's channel: whole frames, however the transport carries them.

**Kind:** `typedef` of `tom_secure_link`'s `TomHandshakeFrames`

| Method | Return Type | Description |
| --- | --- | --- |
| `send(frame)` | `void` | Sends a frame. |
| `next(timeout)` | `Future<Uint8List?>` | The next frame, or null when the channel ended or `timeout` passed. |

### TomSecretsInvitationFailure / TomSecretsInvitationException

Why a redemption failed: `wrongCode` (with `left`, the tries left), `closed` (burnt, used, revoked, expired, unknown), `impostor` (`service_impostor`: the server did not prove the invitation or the link's identity key), `refused` (the enrolment, `reason` `policy`, `storage`, `token`, `exists`), `protocol`. The exception carries `failure`, `message`, `reason` and `left`; `TomSecretsInvitationException.of(e)` reads `tom_secure_link`'s `TomSecureLinkException` in tsm's words.

### TomSecretsInvitationRedeemed

What the device got: `serverIdentity` (the server's public identity key, proven under the link's fingerprint) and `enrolled` (the server's answer: `client`, `clientName`, `realm`, `storage`, `admins`).

**Kind:** `final class`

### TomSecretsInvitationDecision

The server's decision on an enrolment: `TomSecretsInvitationDecision.enrolled(answer)` or `TomSecretsInvitationDecision.refused(reason, [message])`.

**Kind:** `typedef` of `tom_secure_link`'s `TomInvitationDecision`

### TomSecretsInvitationHolder

What the server side needs from the invitation's holder: `closedReason()` (null while open), `w()`, `wrongCode()` (counts a failure, answers the tries left; 0 burns it), `identity`, `sign(transcriptHash)` and `enrol(enrol)`.

**Kind:** `typedef` of `tom_secure_link`'s `TomInvitationHolder`

### Handshake and invitation constants

| Constant | Type | Description |
| --- | --- | --- |
| `tomSecretsInvitationProtocol` | `TomInvitationProtocol` | tsm's invitation protocol: the labels of `tsm-invite` (SPAKE2's associated data `tsm-invite-v1`, identities `tsm-invite-device` and `tsm-invite-server` with the id, the code salt, the channel, session and confirmation labels) and links of the scheme `tsm-invite`. |
| `tomSecretsInvitationServerContext` | `String` | The context of the server's signature, `tsm-invite-server-v1`. |
| `tomSecretsInvitationTries` | `int` | Wrong codes an invitation takes; the fifth burns it (5). |
| `tomSecretsInvitationMaxDays` | `int` | The longest validity in days (30). |

### Handshake and invitation functions

| Function | Signature | Description |
| --- | --- | --- |
| `tomSecretsInvitationCode` | `String? tomSecretsInvitationCode(String input, Set<String> words)` | The code's normal form (8 digits, or 4 words of the list joined by `-`), spaces, hyphens and case ignored; null when it is no code. |
| `tomSecretsInvitationNewCode` | `String tomSecretsInvitationNewCode({List<String>? words, Random? random})` | A new code: `1234-5678`, or 4 words of `words`. |
| `tomSecretsInvitationNewId` | `String tomSecretsInvitationNewId({Random? random})` | A new invitation id (10 random bytes in base32). |
| `tomSecretsInvitationNewSecret` | `String tomSecretsInvitationNewSecret({Random? random})` | A new link secret (16 random bytes, base64url). |
| `tomSecretsInvitationW` | `BigInt tomSecretsInvitationW(List<int> linkSecret, String normalCode)` | SPAKE2's password scalar: HKDF-SHA-256(link secret \|\| code, salt `tsm-invite-code-v1`, 40 bytes) mod the group order (`tomSecretsInvitationProtocol.w`). |
| `tomSecretsInvitationFingerprint` | `String tomSecretsInvitationFingerprint(List<int> publicKey)` | The SHA-256 fingerprint of a public key in hex. |
| `tomSecretsInvitationRedeem` | `Future<TomSecretsInvitationRedeemed> tomSecretsInvitationRedeem(TomSecretsHandshakeChannel channel, {required TomSecretsInvitationLink link, required String normalCode, required Map<String, Object?> enrol, Duration timeout, BigInt? x, Uint8List? kemSeed})` | The device's side: SPAKE2, the KEM, the server's proof under the link's fingerprint, then the enrolment. Throws `TomSecretsInvitationException`. |
| `tomSecretsInvitationServe` | `Future<TomSecretsInvitationDecision> tomSecretsInvitationServe(TomSecretsHandshakeChannel channel, {required String invitation, required TomSecretsInvitationHolder holder, Duration timeout, BigInt? y})` | The server's side; counts wrong codes through the holder. Throws `TomSecretsInvitationException` when the device did not reach the enrolment. |

---

## Tunnels and offline admission

**[D]** Reaching a server through something that terminates the connection (protocol.md 6.22) and admitting a device by files (6.23).

### TomSecretsServerLinkKey

A server link key: an X-Wing key pair whose X25519 and ML-KEM-768 halves are the static keys of the end-to-end stream and whose whole public key is the `age` recipient admission requests are sealed to.

**Kind:** `final class`

| Member | Description |
| --- | --- |
| `fromSeed(seed)` | static: the key of a 32-byte X-Wing seed (expanded as X-Wing does). |
| `generate()` | static: a new key. |
| `publicKey` | The 1,216-byte X-Wing public key. |
| `seed` | The seed, to keep the key. |
| `dispose()` | Forgets the secret. |

### The tunnel's handshake

The Noise NK hybrid handshake (`tsm-tunnel-v1_NK-hybrid_25519+MLKEM768_ChaChaPoly_SHA256`, `tomSecretsTunnelProtocolName`) is `tom_secure_link`'s: its `TomNkStream` runs `TomNkInitiator` on the device (to the server's link key) and `TomNkResponder` on the server, each ending with the two transport keys. This package does not export them; `TomSecretsTunnelSession.connect` and `accept` (below) run the handshake under tsm's protocol name and carry the stream.

### TomSecretsTunnelSession

An end-to-end stream over a byte duplex: `connect({incoming, send, close, serverKey, server, timeout})` (the device; message 2 must name `server`) or `accept({incoming, send, close, key, server, timeout})` (the server), then `plaintext` (a stream), `write(bytes)` (cut into messages of at most 64 KiB) and `close()`; `server` the fingerprint the handshake named. Failures are `TomSecretsTunnelException(message)`.

### Tunnel and admission constants

| Constant | Type | Description |
| --- | --- | --- |
| `tomSecretsTunnelProtocolName` | `String` | The Noise protocol name of the end-to-end stream. |
| `tomSecretsServerKeyContext` | `String` | `tsm-server-key-v1`. |
| `tomSecretsTunnelRegisterContext` | `String` | `tsm-tunnel-register-v1`. |
| `tomSecretsTunnelMaxFrame` | `int` | The largest frame (1 MiB). |
| `tomSecretsTunnelMaxPlaintext` | `int` | The largest plaintext of one transport message (64 KiB). |
| `tomSecretsTunnelOpen`, `tomSecretsTunnelData`, `tomSecretsTunnelClose` | `int` | The multiplexed message types 1, 2, 3. |
| `tomSecretsAdmissionRequestLabel` | `String` | `tsm-admission-request-v1`. |
| `tomSecretsAdmissionAnswerLabel` | `String` | `tsm-admission-answer-v1`. |
| `tomSecretsAdmissionFields` | `Map<String, List<String>>` | The members each admission object is signed over, in order. |
| `tomSecretsAdmission` | `TomAdmission` | tsm's admission labels in `tom_secure_link`: the proof key's salt `tsm-admission-v1`, the request's and the answer's labels. |

### Tunnel and admission functions

| Function | Signature | Description |
| --- | --- | --- |
| `tomSecretsServerKeyX25519` | `Uint8List tomSecretsServerKeyX25519(List<int> key)` | The X25519 half of an X-Wing public key. |
| `tomSecretsServerKeyMlKem` | `Uint8List tomSecretsServerKeyMlKem(List<int> key)` | The ML-KEM-768 half. |
| `tomSecretsServerKeySignedBytes` | `Uint8List tomSecretsServerKeySignedBytes(String server, List<int> key, String created)` | `lps(server) \|\| lp(key) \|\| lps(created)`. |
| `tomSecretsServerKeyStatement` | `Future<Map<String, Object?>> tomSecretsServerKeyStatement({required String server, required List<int> key, required String created, required Future<Uint8List> Function(Uint8List) sign})` | The statement `{server, key, created, signature}` signed by the identity key. |
| `tomSecretsVerifyServerKey` | `Future<Uint8List?> tomSecretsVerifyServerKey(Object? statement, List<int> identity)` | The link key of a statement that verifies under the pinned identity key, else null. |
| `tomSecretsTunnelRegisterBytes` | `Uint8List tomSecretsTunnelRegisterBytes(String server, String relayAddress, String time)` | What a tunnel registration's signature covers. |
| `tomSecretsTunnelRegistrationValid` | `Future<String?> tomSecretsTunnelRegistrationValid(Map<String, Object?> register, String relayAddress, DateTime now)` | The server id of a registration that is the server's own for this relay, within 5 minutes; else null. |
| `tomSecretsTunnelMux` | `Uint8List tomSecretsTunnelMux(int type, int stream, [List<int>? bytes])` | A multiplexed message of the server's tunnel. |
| `tomSecretsTunnelDemux` | `({int type, int stream, Uint8List bytes})? tomSecretsTunnelDemux(List<int> message)` | Its parts. |
| `tomSecretsAdmissionKey` | `Uint8List tomSecretsAdmissionKey(List<int> linkSecret, String normalCode)` | The proof key K. |
| `tomSecretsAdmissionSignedBytes` | `Uint8List tomSecretsAdmissionSignedBytes(String label, Map<String, Object?> object)` | The signed bytes of an admission request or answer. |
| `tomSecretsAdmissionMac` | `Uint8List tomSecretsAdmissionMac(List<int> key, String label, Map<String, Object?> object)` | Its proof under K. |
| `tomSecretsAdmissionMacValid` | `bool tomSecretsAdmissionMacValid(List<int> key, String label, Map<String, Object?> object)` | Whether its `mac` is the proof. |
| `tomSecretsAdmissionRequest` | `Future<Map<String, Object?>> tomSecretsAdmissionRequest({...})` | A request signed by the device's new approver key, with its proof. |
| `tomSecretsAdmissionRequestSigned` | `Future<bool> tomSecretsAdmissionRequestSigned(Map<String, Object?> request)` | Whether its approver key signed it. |
