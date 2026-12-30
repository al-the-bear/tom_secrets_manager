# Tom Secrets Core API Reference: Trust, Approvals and Pairing Module

## Table of Contents

- [Overview](#overview)
- [Class Hierarchy](#class-hierarchy)
- [Types](#types)
  - [TomSecretsRecordedApprover](#tomsecretsrecordedapprover)
  - [TomSecretsRecordedHost](#tomsecretsrecordedhost)
  - [TomSecretsTrust](#tomsecretstrust)
  - [TomSecretsClientTokenRecord](#tomsecretsclienttokenrecord)
  - [TomSecretsSignedKind](#tomsecretssignedkind)
  - [TomSecretsGrantStore](#tomsecretsgrantstore)
  - [TomSecretsGrantsGroup](#tomsecretsgrantsgroup)
  - [TomSecretsLinkException](#tomsecretslinkexception)
  - [The link's keys, handshake and
    channels](#the-links-keys-handshake-and-channels)
  - [TomSecretsLinkSession](#tomsecretslinksession)
  - [TomSecretsAdminLink](#tomsecretsadminlink)
  - [TomSecretsPairingCode](#tomsecretspairingcode)
  - [TomSecretsPairingVault](#tomsecretspairingvault)
  - [TomSecretsPairingToken](#tomsecretspairingtoken)
  - [TomSecretsPairingPeerKeys](#tomsecretspairingpeerkeys)
  - [TomSecretsPairingBundle](#tomsecretspairingbundle)
  - [TomSecretsPairingFailure](#tomsecretspairingfailure)
  - [TomSecretsPairingRefusal](#tomsecretspairingrefusal)
  - [TomSecretsPairingException](#tomsecretspairingexception)
  - [TomSecretsPairingReceived](#tomsecretspairingreceived)
  - [TomSecretsPairingGiven](#tomsecretspairinggiven)
  - [TomSecretsPairingWindow](#tomsecretspairingwindow)
  - [TomSecretsPairingServerRealm](#tomsecretspairingserverrealm)
  - [TomSecretsPairingStoreKeys](#tomsecretspairingstorekeys)
  - [TomSecretsPairingReceipt](#tomsecretspairingreceipt)
  - [TomSecretsRemoteAdminDevicePaired](#tomsecretsremoteadmindevicepaired)
  - [TomSecretsRemoteAdminServicePaired](#tomsecretsremoteadminservicepaired)
  - [TomSecretsRelayService](#tomsecretsrelayservice)
  - [TomSecretsRelayKind](#tomsecretsrelaykind)
  - [TomSecretsRelayId](#tomsecretsrelayid)
  - [TomSecretsRelayException](#tomsecretsrelayexception)
  - [TomSecretsRelayFailure](#tomsecretsrelayfailure)
  - [TomSecretsPairingChannel](#tomsecretspairingchannel)
  - [TomSecretsMailboxItem](#tomsecretsmailboxitem)
  - [TomSecretsMailboxEntry](#tomsecretsmailboxentry)
  - [TomSecretsRelay](#tomsecretsrelay)
  - [TomSecretsRelayFolder](#tomsecretsrelayfolder)
  - [TomSecretsRelayFileExists](#tomsecretsrelayfileexists)
  - [TomSecretsStorageRelayFolder](#tomsecretsstoragerelayfolder)
  - [TomSecretsGitHubRelay](#tomsecretsgithubrelay)
  - [TomSecretsServerRelay](#tomsecretsserverrelay)
  - [TomSecretsWormholeConnect](#tomsecretswormholeconnect)
  - [TomSecretsWormholeRelay](#tomsecretswormholerelay)
  - [TomSecretsDeviceRecord](#tomsecretsdevicerecord)
  - [TomSecretsDeviceRecords](#tomsecretsdevicerecords)
  - [TomSecretsMemberFields](#tomsecretsmemberfields)
  - [TomSecretsMember](#tomsecretsmember)
  - [TomSecretsSharedVaultMember](#tomsecretssharedvaultmember)
  - [TomSecretsSharedVaultFailure](#tomsecretssharedvaultfailure)
  - [TomSecretsSharedVaultException](#tomsecretssharedvaultexception)
  - [TomSecretsSharedVaultKeys](#tomsecretssharedvaultkeys)
  - [TomSecretsRotationKind](#tomsecretsrotationkind)
  - [TomSecretsRotationException](#tomsecretsrotationexception)
  - [TomSecretsRotation](#tomsecretsrotation)
  - [TomSecretsRotations](#tomsecretsrotations)
  - [TomSecretsServedSecret](#tomsecretsservedsecret)
  - [TomSecretsLiveDerived](#tomsecretslivederived)
  - [TomSecretsCompromiseReport](#tomsecretscompromisereport)
  - [TomSecretsShareFailure](#tomsecretssharefailure)
  - [TomSecretsShareException](#tomsecretsshareexception)
  - [TomSecretsSharedField](#tomsecretssharedfield)
  - [TomSecretsSharedAttachment](#tomsecretssharedattachment)
  - [TomSecretsSharedEntry](#tomsecretssharedentry)
  - [TomSecretsShareSender](#tomsecretssharesender)
  - [TomSecretsReceivedMemberCard](#tomsecretsreceivedmembercard)
  - [TomSecretsShareSignature](#tomsecretssharesignature)
  - [TomSecretsShareTrust](#tomsecretssharetrust)
  - [TomSecretsShare](#tomsecretsshare)
  - [TomSecretsWaitingList](#tomsecretswaitinglist)
  - [TomSecretsWaitingException](#tomsecretswaitingexception)
  - [TomSecretsHostVault](#tomsecretshostvault)
  - [TomSecretsHostApprover](#tomsecretshostapprover)
  - [TomSecretsHostKeys](#tomsecretshostkeys)
  - [TomSecretsHostKeysException](#tomsecretshostkeysexception)
  - [TomSecretsServerRealm](#tomsecretsserverrealm)
  - [TomSecretsServerRealms](#tomsecretsserverrealms)
  - [TomSecretsServerGroup](#tomsecretsservergroup)
  - [TomSecretsServerGroups](#tomsecretsservergroups)
  - [TomSecretsEnrollTokenKeys](#tomsecretsenrolltokenkeys)
  - [TomSecretsGroupMember](#tomsecretsgroupmember)
  - [TomSecretsGroupMemberToken](#tomsecretsgroupmembertoken)
  - [TomSecretsEnrollTokenRecord](#tomsecretsenrolltokenrecord)
  - [TomSecretsEnrollToken](#tomsecretsenrolltoken)
  - [TomSecretsEnrollRequest](#tomsecretsenrollrequest)
  - [TomSecretsEnrollmentBundle](#tomsecretsenrollmentbundle)
  - [TomSecretsEnrollmentException](#tomsecretsenrollmentexception)
  - [TomSecretsPlatformProofKind](#tomsecretsplatformproofkind)
  - [TomSecretsEnrollRule](#tomsecretsenrollrule)
  - [TomSecretsEnrollPolicy](#tomsecretsenrollpolicy)
  - [TomSecretsPlatformProofs](#tomsecretsplatformproofs)
  - [TomSecretsSyncDestination](#tomsecretssyncdestination)
  - [TomSecretsSyncTarget](#tomsecretssynctarget)
  - [TomSecretsSyncItem](#tomsecretssyncitem)
  - [TomSecretsSyncRefusal](#tomsecretssyncrefusal)
  - [TomSecretsSyncPlan](#tomsecretssyncplan)
  - [TomSecretsStoreSubscription](#tomsecretsstoresubscription)
- [Global Functions and Constants](#global-functions-and-constants)

---

## Overview

The sharing module holds everything one device of the user's fleet needs to
trust another: a device's trust material (approver, link and audit-log keys, the
approvers and hosts it recorded) with key rotation; signed objects (grants,
revocations, approval records, key-change statements) signed with Ed25519 and
ML-DSA-65; the grants group of the primary vault; the approval code and its
single-use token; the approval link (Noise KK with ML-KEM-768 paired to every
Diffie-Hellman, ChaCha20-Poly1305 transport); pairing by a short code through
SPAKE2 (RFC 9382) with an ML-KEM-768 exchange inside; the device records of the
primary vault; and, for sharing with people (phase C), the member keys: hybrid
`age` v1.3 identities and recipients (`age1pq1…`, X25519 + ML-KEM-768), other
people's classical recipients for exports, the published key file, and the
`member-key` and `member` entries of the primary vault's `tsm.sharing` group;
the `age` v1 file format (hybrid and classical recipients, a passphrase,
armour); shared vaults with their recipients file; the rotation records of the
guided rotation with a migration period; and single-entry exports (shares) with
the inbox folders that carry them.

Source files: `lib/src/trust.dart`, `lib/src/signed_objects.dart`,
`lib/src/grants.dart`, `lib/src/approval_code.dart`,
`lib/src/approval_link.dart`, `lib/src/admin_link.dart`,
`lib/src/waiting_requests.dart`, `lib/src/host_keys.dart`,
`lib/src/pairing.dart`, `lib/src/pairing_setup.dart`,
`lib/src/pairing_words.dart`, `lib/src/device_records.dart`,
`lib/src/member_keys.dart`, `lib/src/age.dart`, `lib/src/shared_vault.dart`,
`lib/src/rotation.dart`.

---

## Class Hierarchy

```text
Object
├── TomSecretsRecordedApprover
├── TomSecretsRecordedHost
├── TomSecretsTrust
├── TomSecretsClientTokenRecord
├── TomSecretsSignedKind (enum)
├── TomSecretsGrantStore
├── TomSecretsGrantsGroup
├── TomSecretsLinkException
├── TomSecretsLinkSession
├── TomSecretsAdminLink (implements TomSecretsByteChannel)
├── TomSecretsPairingCode (typedef of TomPairingCode)
├── TomSecretsPairingVault
├── TomSecretsPairingToken
├── TomSecretsPairingPeerKeys
├── TomSecretsPairingBundle
├── TomSecretsPairingFailure (enum)
├── TomSecretsPairingRefusal
├── TomSecretsPairingException
├── TomSecretsPairingReceived
├── TomSecretsPairingGiven
├── TomSecretsPairingWindow
├── TomSecretsPairingReceipt
├── TomSecretsRemoteAdminDevicePaired
├── TomSecretsRemoteAdminServicePaired
├── TomSecretsDeviceRecord
├── TomSecretsDeviceRecords
├── TomSecretsMemberFields
├── TomSecretsMember
├── TomSecretsSharedVaultMember (typedef)
├── TomSecretsSharedVaultFailure (enum)
├── TomSecretsSharedVaultException
├── TomSecretsSharedVaultKeys
├── TomSecretsRotationKind (enum)
├── TomSecretsRotationException
├── TomSecretsRotation
├── TomSecretsRotations
├── TomSecretsServedSecret
├── TomSecretsLiveDerived
├── TomSecretsCompromiseReport
├── TomSecretsShareFailure (enum)
├── TomSecretsShareException
├── TomSecretsSharedField (typedef)
├── TomSecretsSharedAttachment (typedef)
├── TomSecretsSharedEntry
├── TomSecretsShareSender (typedef)
├── TomSecretsReceivedMemberCard (typedef)
├── TomSecretsShareSignature (final class)
├── TomSecretsShareTrust (enum)
├── TomSecretsShare
├── TomSecretsWaitingList
├── TomSecretsWaitingException
├── TomSecretsHostVault
├── TomSecretsHostApprover
├── TomSecretsHostKeys
└── TomSecretsHostKeysException
```

---

## Types

### TomSecretsRecordedApprover

An approver device a host recorded at pairing.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsRecordedApprover({device, approverKey, tokenKey, linkKey, previousLinkKey, approverKeySince, linkKeySince, relay, linkId})` | — | The approver `device` with its `approverKey`, its `linkKey` (null when it never connects over the link), the `tokenKey` the two share, a link key it replaced and is still accepted during the migration period (`previousLinkKey`), and since when each key is recorded (`approverKeySince`, `linkKeySince`). |
| `TomSecretsRecordedApprover.fromJson(json)` | factory | From `toJson`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `device` | `String` | The approver's device id. |
| `approverKey` | `TomSecretsApproverPublicKey` | Its approver public key. |
| `linkKey` | `TomLinkPublicKey?` | Its approval-link public key. |
| `previousLinkKey` | `TomLinkPublicKey?` | The link key it replaced, accepted for the migration period. |
| `tokenKey` | `Uint8List` | The approval-token key (32 bytes). |
| `approverKeySince` | `DateTime?` | When `approverKey` was recorded (at pairing, or its key change): the start of its rotation age. |
| `linkKeySince` | `DateTime?` | When `linkKey` was recorded (at pairing, or a new link key). |
| `relay` | `String?` | **[C]** The relay server the approver's link may come through (`tsm:<url>`), or null. |
| `linkId` | `String?` | **[C]** The channel on `relay` this host's link to the approver waits on (`tomSecretsLinkChannelId`). |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toJson()` | `Map<String, Object?>` | The stored JSON. |

---

### TomSecretsRecordedHost

A host this device approves for (recorded at pairing on the approver).

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsRecordedHost({host, linkKey, tokenKey, address, linkKeySince, linkKeyDelivered, relay, linkId})` | — | The `host` with its `linkKey`, the `tokenKey` the two share, the `address` (`host:port`) its link listens on, and since when the link key is recorded (`linkKeySince`). |
| `TomSecretsRecordedHost.fromJson(json)` | factory | From `toJson`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `host` | `String` | The host's name. |
| `linkKey` | `TomLinkPublicKey` | Its approval-link public key. |
| `tokenKey` | `Uint8List` | The approval-token key (32 bytes). |
| `address` | `String?` | Where its link listens (`address:port`), when known. |
| `linkKeySince` | `DateTime?` | When `linkKey` was recorded (at pairing, or a new link key). |
| `relay` | `String?` | **[C]** The relay server the host's link may also be reached through (`tsm:<url>`), or null. |
| `linkId` | `String?` | **[C]** The channel on `relay` the host waits on (`tomSecretsLinkChannelId`). |
| `linkKeyDelivered` | `bool` | Whether this device's current approval-link key reached the host (`linkKey` over the link): until then this device connects to it with its previous link key, during the migration period. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toJson()` | `Map<String, Object?>` | The stored JSON. |

---

### TomSecretsTrust

A device's trust material.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsTrust.create(device, {now})` | factory | New trust material for `device`: fresh key pairs (created `now`, default the current time) and audit-log key, no approver or host recorded, command-line approvals off. |
| `TomSecretsTrust.fromJson(json)` | factory | From the stored JSON. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `device` | `String` | This device's id (its approver identity at pairing). |
| `previousLinkUntil` | `DateTime?` | Until when the previous link key is used (`rotateLinkKey`). |
| `auditKey` | `Uint8List` | The audit-log key (32 bytes, XChaCha20-Poly1305). |
| `approvers` | `List<TomSecretsRecordedApprover>` | The approvers this host recorded at pairing. |
| `hosts` | `List<TomSecretsRecordedHost>` | The hosts this device approves for. |
| `cliApprovals` | `bool` | Whether `tsm` on this device may pre-approve and issue tokens; switched only from the manager app. |
| `approverKeySince` | `DateTime?` | When this device's approver key pair was created: the start of its rotation age; null in trust material written before the date was kept (`stampKeyDates`). |
| `linkKeySince` | `DateTime?` | When this device's approval-link key pair was created. |
| `slotKeySince` | `DateTime?` | **[C]** When this device's slot key pair (its slot in outer format 2) was made. |
| `slotSecretBase64` | `String` | **[C]** This device's slot secret as base64, what the keychain keeps beside the trust material (`tomSecretsSlotKeyHandle`); `ensureSlotKey` first. |
| `pins` | `Map<String, String>` | The SHA-256 recorded for each pinned grant of this host (grant id → hex): a grant's signed members carry no hash, and the host keeps it here, out of the synced vault, so no one who can write the vault can move a pin. |
| `clientTokens` | `Map<String, TomSecretsClientTokenRecord>` | The client tokens of this host's `exe-token` grants (token id → record): only the token's hash, never the token. |
| `linkKeyPending` | `List<TomSecretsRecordedHost>` | The hosts the current link key has not reached yet while the previous one is in use. |
| `realm` | `String?` | **[D]** The uid of the realm this trust material is of (protocol.md 6.15), or null for a legacy realm: recorded once (from the primary's `tsm.realm` at its first unlock, or from the pairing or enrollment that set the device up) and authoritative from then on. |
| `nextPins` | `Map<String, String>` | **[D]** The next version approved ahead for a pinned grant of this host (grant id → pinned state, or an image digest for a pod's grant; protocol.md 7.3, `grants.prepare`): its first request records it as the grant's pin, and the entry goes. |
| `confidential` | `String?` | **[D]** The confidential VM platform whose release gives this server its slot secret (security.md, M2), or null; while set the slot secret is held in memory only, never written with the trust material. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `recordPeer({device, tokenKey, at, approverKey, approverLinkKey, hostLinkKey, hostAddress, link, peerIsGiver})` | `void` | Records what a pairing with the peer `device` gave: it approves for this host with `approverKey` (reached over the approval link with `approverLinkKey`), and this device approves for it as a host with `hostLinkKey` at `hostAddress`; `tokenKey` is the approval-token key both sides derived. **[C]** With `link` (the relay server and link id the pairing agreed on) each record keeps the relay and its channel; `peerIsGiver` tells which side gave the pairing. |
| `recordRealm(uid, {legacyKnown})` | `bool` | **[D]** Records `uid` as this realm's uid when none is recorded yet and `legacyKnown` is false (a realm others knew as legacy stays one); whether it changed anything. A uid other than the recorded one throws `StateError`. |
| `stampKeyDates(now)` | `bool` | Gives every key without a recorded date the date `now`: trust material written before the dates were kept counts its keys' age from then. Whether anything changed (the caller writes the trust back). |
| `takeUp(other)` | `void` | Takes `other`'s state (the same device's material as another service of the user wrote it) into this object, so whoever holds it sees it. |
| `clientTokenIdOf(hash)` | `String?` | The token id whose hash is `hash` (hex), or null. |
| `approverKey()` | `Future<TomSecretsApproverKey>` | This device's approver key pair. |
| `ensureSlotKey(now)` | `bool` | **[C]** Makes this device's slot key pair when it has none, dated `now`; whether it did (the caller writes the trust back). |
| `setSlotSecret(secret, now)` | `bool` | **[C]** Takes `secret` (32 bytes, the keychain's copy) as this device's slot secret, dated `now` when it is new; whether it changed. |
| `slotKey()` | `Future<TomSecretsSlotKeyPair>` | **[C]** This device's slot key pair (`ensureSlotKey` first). |
| `linkKey()` | `Future<TomLinkKey>` | This device's approval-link key pair. |
| `rotateApproverKey({now, realm})` | `Future<Map<String, Object?>>` | Rotates this device's approver key pair: a new hybrid pair (Ed25519 + ML-DSA-65) replaces it from `now` on, and the key-change statement (9.4, `tsm-keychange-v1`) is answered, signed by the old and the new pair with both algorithms (four signatures), in the realm `realm` (a uid; null: a legacy realm, protocol.md 6.15). |
| `rotateLinkKey({now, migration})` | `void` | Rotates this device's approval-link key pair: a new pair from `now` on; the previous one stays in use for every recorded host until the new key reached it (`markLinkKeyDelivered`) or `migration` is over. |
| `linkKeyFor(host, {now})` | `Future<TomLinkKey>` | The link key pair this device connects to `host` with at `now`: the current one, or the previous one while the new one has not reached that host and the migration period lasts. |
| `previousLinkKey({now})` | `Future<TomLinkKey?>` | The previous link key pair while the migration period lasts at `now` (an approver that still holds it is answered under it), else null. |
| `markLinkKeyDelivered(host)` | `void` | Records that the current link key reached `host`; once every host has it, and no approver connects to this device, the previous key is dropped. |
| `expirePreviousLinkKey(now)` | `bool` | Drops the previous link key when every host has the new one or the migration period is over at `now`; whether it dropped it. |
| `grantKeys()` | `Future<List<TomSecretsApproverPublicKey>>` | The approver keys a grant on this host may be signed by: every recorded approver's, and this device's own (the attached app approves through this service, which signs). |
| `approver(device)` | `TomSecretsRecordedApprover?` | The recorded approver of `device`, or null. |
| `host(host)` | `TomSecretsRecordedHost?` | The recorded host `host`, or null. |
| `enterConfidential(platform, {forget})` | `void` | **[D]** Enters the confidential mode of `platform`: the slot secret is left out of what is written (an approver holds it in escrow), and dropped from memory too when `forget` (default true). The caller writes the trust back. |
| `leaveConfidential(secret, now)` | `void` | **[D]** Leaves the confidential mode with `secret` (the escrowed slot secret given back), kept at rest again. |
| `setHostAddress(host, address)` | `bool` | **[D]** Sets the link address of the recorded host `host` to `address` (null: its link is off), as the host reported it after the pairing; its link keys stay those pinned at the pairing. Whether it changed. |
| `toJson()` | `Map<String, Object?>` | The stored JSON. |

---

### TomSecretsClientTokenRecord

What a host keeps of a client token: its `hash`, when it was `created`, and the
identity of the client that first and last brought it in `hello.clientToken` (so
access can later be narrowed to it).

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsClientTokenRecord({hash, created, firstIdentity, lastIdentity, lastSeen})` | — | A record of `hash`. |
| `TomSecretsClientTokenRecord.fromJson(json)` | factory | From the stored JSON. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `hash` | `String` | The token's hash (hex). |
| `created` | `DateTime` | When the host received it. |
| `firstIdentity` | `Map<String, Object?>?` | The measured identity of the first client that brought it. |
| `lastIdentity` | `Map<String, Object?>?` | The measured identity of the last client that brought it. |
| `lastSeen` | `DateTime?` | When a client last brought it. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toJson()` | `Map<String, Object?>` | The stored JSON. |

---

### TomSecretsSignedKind

The kind of a signed object in the grants group.

**Kind:** `enum`

#### Values

| Value | Description |
| --- | --- |
| `grant` | A grant (7.3). |
| `revocation` | A revocation. |
| `approval` | An approval record (an answer to a waiting code). |
| `keyChange` | A key-change statement. |

#### Static Properties

| Property | Type | Description |
| --- | --- | --- |
| `extraFields` | `List` | The members besides the signed ones that the entry keeps. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `wireName` | `String` | The `tsm.kind` field's value. |
| `label` | `String` | The signed object's domain label. |

---

### TomSecretsGrantStore

Where the signed objects of a host's allow list are kept: the primary's
`tsm.grants/<host>` (`TomSecretsGrantsGroup`) or a server's key file
(`TomSecretsHostKeysGrants`).

**Kind:** `abstract interface class`

| Member | Type | Description |
| --- | --- | --- |
| `read(host, kind)` | `List<Map<String, Object?>>` | The objects of `kind` of `host`, as stored. |
| `write(host, kind, object)` | `void` | Writes the signed `object`, replacing the same object (a grant by its id, a revocation by its grant, an approval record by its code, a key change by its new key). |
| `remove(host, kind, o)` | `bool` | Removes the object matched as `write` matches; whether one was there. |

---

### TomSecretsGrantsGroup

The grants group of a primary vault `file`.

**Kind:** `final class` · **Implements:** `TomSecretsGrantStore`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsGrantsGroup(file)` | — | The group of `file`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `file` | `KdbxFile` | The primary vault. |
| `hosts` | `List<String>` | The hosts that have a subgroup. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `read(host, kind)` | `List<Map<String, Object?>>` | The objects of `kind` in `host`'s subgroup, as stored (signatures not yet checked: the reader accepts them against its recorded keys). |
| `write(host, kind, object)` | `void` | Writes `object` (of `kind`, signed) into `host`'s subgroup, replacing an entry for the same object. |
| `setLastUsed(host, grantId, time)` | `bool` | Sets the unsigned `lastUsed` of the grant `grantId` in `host`'s subgroup; whether the grant was there. |
| `remove(host, kind, o)` | `bool` | Removes `kind`'s entry of `title` (as `read` names it) from `host`'s subgroup; whether one was there. |
| `forgetSignedBy(device)` | `int` | **[D]** Removes the grants and approval records `device` signed, of every host (after it was paired again with a new approver key); revocations and key-change statements stay. How many were removed. |

---

### TomSecretsLinkException

The handshake or the transport failed: the link closes.

**Kind:** `final class` · **Implements:** `Exception`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsLinkException(message)` | — | A failure: `message`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `message` | `String` | What failed. |

---

### The link's keys, handshake and channels

The approval link's and the admin link's static keys, Noise KK handshake (X25519
and ML-KEM-768), transport cipher, byte channels and framing are
`tom_secure_link`'s: `TomLinkKey` (`fromSeeds`), `TomLinkPublicKey` (`{x25519,
mlKem768}` in base64, `sameAs`), `TomLinkRandom` / `TomSystemLinkRandom`,
`TomKkInitiator` / `TomKkResponder` under `tomSecretsLinkProtocolName` or
`tomSecretsAdminLinkProtocolName`, `TomLinkCipher` (ChaCha20-Poly1305 with a
counter nonce, `rekey`), `TomLinkChannel`, `TomSocketChannel`
(`package:tom_secure_link/io.dart`), `tomLinkFrame` and `TomLinkFrameReader`
(frames of at most 1 MiB). This library keeps the approval link's JSON session
(`TomSecretsLinkSession`, `rekey` in band) and the admin link
(`TomSecretsAdminLink` over `TomKkLink`).

---

### TomSecretsLinkSession

An established approval link: JSON messages both ways, encrypted per direction,
`rekey` handled, closed on any failure.

**Kind:** `final class`

#### Static Properties

| Property | Type | Description |
| --- | --- | --- |
| `rekeyFrames` | `int` | After how many frames, or how long, a side sends `rekey` (9.7). |
| `rekeyAge` | `Duration` | See `rekeyFrames`. |

#### Static Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `initiate(channel, {me, hostKey, device, random, timeout, realm})` | `Future<TomSecretsLinkSession>` | The approver's side: the handshake with the host recorded as `hostKey`, sending `device` (this approver's device id); then `ready`. Throws `TomSecretsLinkException` when the host is not the recorded one. **[D]** `realm` (a uid) binds the handshake to that realm (`tomSecretsLinkRealmPrologue`, protocol.md 9.7): a host of another realm, or a legacy one, cannot complete it. |
| `respond(channel, {me, approvers, host, previousMe, random, timeout, realm})` | `Future<TomSecretsLinkSession>` | The host's side: reads message 1 from one of the `approvers` (a device id with a recorded link key; a device may appear twice, its previous key during the migration period), answers as `host`, and waits for `ready`. **[D]** `realm` as on `initiate`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `peerDevice` | `String` | The peer: the approver's device id (on the host) or the host's name (on the approver). |
| `underPreviousKey` | `bool` | On the host: whether the approver connected under the host's previous link key (`respond(previousMe:)`) — it does not know the new one yet, and the host passes it (`linkKey`). Always false on the approver. |
| `handshakeHash` | `Uint8List` | The handshake hash. |
| `messages` | `Stream<Map<String, Object?>>` | The messages the peer sends (`rekey` is handled here, not passed on). |
| `isClosed` | `bool` | Whether the link has ended. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `send(message)` | `Future<void>` | Sends `message` (JSON with `op`); after `rekeyFrames` frames or `rekeyAge` it sends `rekey` first and replaces its key. |
| `close()` | `Future<void>` | Ends the link. |

---

### TomSecretsAdminLink

An established remote admin link (protocol.md 6.9) as the byte channel the admin
protocol runs over: each piece of bytes one encrypted frame, `rekey` handled.
Its handshake is the approval link's Noise KK hybrid under
`tomSecretsAdminLinkProtocolName`.

**Kind:** `final class` · **Implements:** `TomSecretsByteChannel`
(`tom_secrets_client`)

#### Static Properties

| Property | Type | Description |
| --- | --- | --- |
| `rekeyFrames` | `int` | After how many frames, or how long, a side rekeys its direction. |
| `rekeyAge` | `Duration` | See `rekeyFrames`. |

#### Static Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `connect(channel, {me, serviceKey, device, random, timeout})` | `Future<TomSecretsAdminLink>` | The app's side: on `channel` (the first frame not sent yet) the handshake with the service recorded as `serviceKey`, sending `device` (this app device's id). Throws `TomSecretsLinkException` when the service does not hold that key or does not know this device. |
| `connectTo(host, port, {me, serviceKey, device, timeout})` | `Future<TomSecretsAdminLink>` | `connect` over a new TCP connection to `host`:`port` (the service's `remoteAdmin` address). A connection that cannot be made, or that the service ends (its limits, an unpaired device), throws `TomSecretsLinkException`. |
| `accept(channel, frames, {me, devices, service, random, timeout})` | `Future<TomSecretsAdminLink>` | The service's side, after the first frame (`tomSecretsRemoteAdminFrame`) was read from `frames`: reads message 1 from one of the `devices` paired with it, answers as `service`, and waits for `ready`. Throws `TomSecretsLinkException` for a device that is not paired, a device id that is not the one paired with the key, or anything that does not decrypt. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `peer` | `String` | The other side: the device id (on the service) or the service's name (on the app). |
| `handshakeHash` | `Uint8List` | The handshake hash. |
| `adminKey` | `Uint8List` | This session's admin key (`tomSecretsAdminLinkKey`). |
| `input` | `Stream<List<int>>` | The admin bytes the peer sends. |
| `isClosed` | `bool` | Whether the link has ended. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `add(bytes)` | `void` | Sends `bytes` as encrypted frames (rekeying its direction after `rekeyFrames` frames or `rekeyAge`). |
| `flush()` | `Future<void>` | Completes once everything added is sent. |
| `destroy()` | `void` | Ends the link. |

---

### TomSecretsPairingCode

A pairing code: `<number>-<word>-<word>` (e.g. `7-guitar-orbit`), the number
1..999 (it finds the giving side, e.g. in its mDNS record), the words from
`tom_secure_link`'s `tomPairingWords`. Through a relay three words, and on a
relay server the relay's join ticket after the number
(`7kqfm-guitar-orbit-maple`).

**Kind:** `typedef` of `tom_secure_link`'s `TomPairingCode` (its `w(labels)` is
SPAKE2's password scalar under `tomSecretsPairingProtocol.labels`)

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsPairingCode(number, words, {ticket})` | — | The code of `number`, `words` (two, or three for a relay) and the relay server's join `ticket`, if any. |
| `TomSecretsPairingCode.generate({wordCount, ticket, wordList, random})` | factory | A fresh random code: two words for a window on the LAN alone. |
| `TomSecretsPairingCode.relayed(nameplate, {wordList, random})` | factory | A fresh random code for a window that also waits on a relay under `nameplate` (the number, and on a relay server the join ticket after it): three words. Throws `FormatException` for a nameplate that is neither. |
| `TomSecretsPairingCode.parse(text)` | factory | The code typed as `text`: spaces and case do not matter; throws `FormatException` for anything else. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `number` | `int` | The number. |
| `words` | `List<String>` | The words: two, or three for a window that also waits on a relay. |
| `ticket` | `String?` | The relay server's join ticket, or null. |
| `relayNameplate` | `String` | The nameplate the relay knows the pairing by: the number, and the join ticket after it. |
| `text` | `String` | `<number>[<ticket>]-<word>-<word>[-<word>]`. |
| `w` | `BigInt` | SPAKE2's w: HKDF-SHA-256 over `text` (salt `tsm-pair-code-v1`), 40 bytes (64 bits more than the group order's), reduced mod the order (RFC 9382 §3.2). The code is one-time and an attacker gets one guess at it, so no memory-hard function is needed. |

---

### TomSecretsPairingVault

One vault the bundle hands over: its locator and the keys a device needs beyond
the master password.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsPairingVault({name, locator, primary, keyFile, repositoryKey})` | const | The vault `name` at `locator`. |
| `TomSecretsPairingVault.fromJson(json)` | factory | From `toJson`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `name` | `String` | Its store name. |
| `locator` | `String` | Its locator. |
| `primary` | `bool` | Whether it is the primary. |
| `keyFile` | `Uint8List?` | Its key file's bytes, or null. |
| `repositoryKey` | `String?` | Its repository key (base64), or null. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toJson()` | `Map<String, Object?>` | The JSON the bundle carries. |

---

### TomSecretsPairingToken

A GitHub token the user pasted on the giving side for the receiving device:
never the giving side's own.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsPairingToken({repository, token, expires})` | const | The `token` for `repository` (`owner/name`), expiring at `expires`. |
| `TomSecretsPairingToken.fromJson(json)` | factory | From `toJson`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `repository` | `String` | The repository. |
| `token` | `String` | The token. |
| `expires` | `DateTime?` | Its expiry, or null. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toJson()` | `Map<String, Object?>` | The JSON the bundle carries. |

---

### TomSecretsPairingPeerKeys

A device's public keys for the approvals: its approver key pair (null when it is
no approver) and its approval-link key, with the address its link listens on
(null when it does not listen).

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsPairingPeerKeys({linkKey, approverKey, linkAddress, linkRelay, linkId, serviceKey, slotKey, realm, realmName, serverRealm, storeKeys})` | const | The keys. |
| `TomSecretsPairingPeerKeys.fromJson(json)` | factory | From `toJson`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `linkKey` | `TomLinkPublicKey` | The approval-link public key. |
| `approverKey` | `TomSecretsApproverPublicKey?` | The approver public key, or null for a device that approves nothing. |
| `linkAddress` | `String?` | Where its approval link listens (`address:port`), or null. |
| `serviceKey` | `String?` | The public identity key of the device's secrets service (base64, protocol.md 6.1), or null for a device that runs none or names none. |
| `linkRelay` | `String?` | **[C]** The relay server its approval link may also go through (`tsm:<url>`), or null; `fromJson` drops a relay or link id that cannot be used (an older peer names none). |
| `linkId` | `String?` | **[C]** The random link id (128 bits, base64url) of that relay link. |
| `slotKey` | `String?` | **[C]** The device's slot public key (base64): format-2 vault files get a slot for it; the giving side records it with the device. |
| `realm` | `String?` | **[D]** The uid of the realm the giving device pairs into (protocol.md 6.15, 9.8), or null for a legacy realm; the receiving device records it in its trust material. |
| `realmName` | `String?` | **[D]** The giving device's local name of the realm it pairs into: the receiving device proposes it as its own. |
| `serverRealm` | `TomSecretsPairingServerRealm?` | **[D]** The tsm server realm the giving device's realm lives in (its public address, identity key, client, realm, the address the giver reaches it at); null for a `github:` or `file:` primary. |
| `storeKeys` | `TomSecretsPairingStoreKeys?` | **[D]** The receiving device's own keys for a server realm (approver key, slot key), which the giver lists in the realm's device lists. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toJson()` | `Map<String, Object?>` | The JSON. |

---

### TomSecretsPairingBundle

What the giving side hands over (the pairing bundle): the vaults chosen with
their keys, the shared configuration, a token pasted for this device, and the
giving device's public keys. Never a private approver or link key, a master
password, the allow list or the audit log.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsPairingBundle({vaults, giverKeys, configYaml, tokens, vaultVersions})` | const | A bundle. |
| `TomSecretsPairingBundle.fromJson(json)` | factory | From `toJson`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `vaults` | `List<TomSecretsPairingVault>` | The vaults, the primary among them when it was chosen. |
| `giverKeys` | `TomSecretsPairingPeerKeys` | The giving device's public keys. |
| `configYaml` | `String?` | The dimension configuration (`tsm.config`), or null. |
| `tokens` | `List<TomSecretsPairingToken>` | Tokens pasted for the receiving device. |
| `vaultVersions` | `Map<String, int>` | The highest version the giving device has seen of each vault, by locator (protocol.md 6.8): the receiving device takes no older file of them. |
| `hostKeys` | `String?` | A server's bundle (protocol.md 9.8): the locator of the key file `hosts/<device>.tsmx` the giving device writes for it, in place of any vault (`vaults` is empty); null for a device's bundle. |
| `forServer` | `bool` | Whether this is a server's bundle. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toJson()` | `Map<String, Object?>` | The JSON sent. |

---

### TomSecretsPairingFailure

Why a pairing ended without a result.

**Kind:** `enum`

#### Values

| Value | Description |
| --- | --- |
| `wrongCode` | The code did not match (the key confirmation failed); the code is burnt. |
| `declined` | The giving side's user declined the device. |
| `version` | The peer speaks another protocol version. |
| `protocol` | The peer sent something the protocol does not expect, or a frame did not open. |
| `closed` | The channel ended or a step timed out. |
| `refused` | The receiving device refused the bundle (it cannot be set up from it, `TomSecretsPairingRefusal`); nothing was stored there. |

---

### TomSecretsPairingRefusal

Thrown by a receiving side's `keysFor` that cannot take the bundle (a new
machine needs the primary, a `github:` primary its token): the giving side is
told `reason` and the pairing ends with `TomSecretsPairingFailure.refused` on
both sides.

**Kind:** `final class` · **Implements:** `Exception`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsPairingRefusal(reason)` | const | A refusal for `reason`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `reason` | `String` | Why, for the user on both sides. |

---

### TomSecretsPairingException

A pairing that ended without a result.

**Kind:** `final class` · **Implements:** `Exception`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsPairingException(failure, message)` | const | A failure of `failure` with `message`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `failure` | `TomSecretsPairingFailure` | Why. |
| `message` | `String` | For the user and the log. |

---

### TomSecretsPairingReceived

What a pairing gave the receiving side.

**Kind:** `final class`

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `giver` | `String` | The giving device's name. |
| `bundle` | `TomSecretsPairingBundle` | The bundle. |
| `tokenKey` | `Uint8List` | The approval-token key both sides derived (32 bytes). |

---

### TomSecretsPairingGiven

What a pairing gave the giving side.

**Kind:** `final class`

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `receiver` | `String` | The receiving device's name. |
| `receiverKeys` | `TomSecretsPairingPeerKeys` | The receiving device's public keys. |
| `receiverServer` | `bool` | Whether the receiving device paired as a server in server mode (it got a server's bundle). |
| `receiverPlatform` | `String?` | The receiving device's platform (`macos`, `linux`, `windows`, `ios`, `android`), as its `done` answer names it; null when it named none (an older device) or none that reads as a platform. |
| `tokenKey` | `Uint8List` | The approval-token key both sides derived (32 bytes). |

---

### TomSecretsPairingWindow

The giving side's pairing window: it listens on the addresses given (the LAN and
VPN ones, `tomSecretsPairingAddresses`) and, when given, waits on a relay
channel hosted under the code's number; it takes the first device that comes and
runs `tomSecretsGivePairing` with it. Anything after is refused (the other way
is closed), and the window closes after that one attempt (the code is burnt,
right or wrong) or when `window` ends.

**Kind:** `final class`

#### Static Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `open({addresses, code, device, bundleFor, port, window, stepTimeout, allowLoopback, relayChannel, relayStepTimeout})` | `Future<TomSecretsPairingWindow>` | Opens a window on `addresses` (at `port`, 0: one the system picks) for `code`, this machine being `device`; `bundleFor` as for `tomSecretsGivePairing`; with `relayChannel` (hosted under the code's number) it also waits there and `addresses` may be empty. Throws `ArgumentError` for an address that is no LAN or VPN address, a relay channel under another number, or no address and no relay; `SocketException` when none can be bound. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `port` | `int` | The port it listens on (the same on every address). |
| `addresses` | `List<InternetAddress>` | The addresses it listens on. |
| `relayChannel` | `TomSecretsPairingChannel?` | The relay channel it also waits on, or null. |
| `relayError` | `Object?` | The error the relay failed with before anyone came (a window on the LAN stays open there; one on the relay alone ends with it), or null. |
| `result` | `Future<TomSecretsPairingGiven>` | What the pairing gave, or the `TomSecretsPairingException` it ended with (`closed` when the window ended without a connection). |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `close()` | `Future<void>` | Closes the window (a pairing already running goes on). |

---

### TomSecretsPairingServerRealm

**[D]** The tsm server realm a giving device's realm lives in (protocol.md 6.15,
9.8).

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsPairingServerRealm({address, identity, client, realm, reach})` | const | The server realm. |
| `tryParse(json)` | `static TomSecretsPairingServerRealm?` | From its JSON, or null when it cannot be read. |
| `address`, `identity`, `client`, `realm`, `reach` | `String` / `String?` | The server's public address, its identity key (base64), the client and its realm, where the giver reaches the server when not at `address`. |
| `realmLocator` | `String` | `tsm:<address>/<client>/<realm>`. |
| `toJson()` | `Map<String, Object?>` | The JSON. |

### TomSecretsPairingStoreKeys

**[D]** A receiving device's public keys for a server realm: `approverKey`
(`TomSecretsApproverPublicKey`) and `slotKey` (base64); `tryParse(json)`,
`toJson()`.

### TomSecretsPairingReceipt

A pairing received by a machine being set up, held in memory until the setup:
the bundle, the approval-token key, and this machine's fresh trust material
(whose public keys the giving side recorded).

**Kind:** `final class`

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `received` | `TomSecretsPairingReceived` | What the pairing gave. |
| `trust` | `TomSecretsTrust` | This machine's trust material, made for the pairing. |
| `giver` | `String` | The giving device's name. |
| `bundle` | `TomSecretsPairingBundle` | The bundle. |
| `primary` | `TomSecretsPairingVault` | The primary vault of the bundle. |
| `ownKeys` | `TomSecretsPairingPeerKeys?` | **[C]** The public keys this machine answered with (its relay link among them). |
| `link` | `({String relay, String linkId})?` | **[C]** The relay link the two sides agreed on (`tomSecretsPairingLink`), or null. |
| `ownTokens` | `Map<String, String>` | The GitHub tokens this machine brought itself, by `owner/name` (a pairing through GitHub). |
| `storeDevice` | `TomSecretsRealmDeviceKeys?` | **[D]** This machine's own keys for the giver's server realm, whose public halves it answered with; null otherwise. |
| `serverRealmRecord` | `TomSecretsServerRealm?` | **[D]** The record this machine reaches the giver's server realm with (the pinned identity key and its own store keys), or null. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `server` | `bool` | Whether the machine pairs as a server in server mode (its bundle names its key file). |
| `tokenFor(repository)` | `TomSecretsPairingToken?` | The token pasted for `repository` (`owner/name`), else the one this machine brought itself, or null. |

---

### TomSecretsRemoteAdminDevicePaired

What the service learns from a remote-admin pairing: the app device's name and
its admin link key.

**Kind:** `final class`

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `device` | `String` | The app device's name. |
| `linkKey` | `TomLinkPublicKey` | Its public admin link key. |

---

### TomSecretsRemoteAdminServicePaired

What the app learns from a remote-admin pairing: the service's name, identity
key (to pin, protocol.md 6.1) and admin link key.

**Kind:** `final class`

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `service` | `String` | The service's name (its host). |
| `identityKey` | `Uint8List` | The service's public identity key. |
| `linkKey` | `TomLinkPublicKey` | The service's public admin link key. |

---

### TomSecretsRelayService

**[C]** What a relay offers (part-relay): `pairing` (a rendezvous of two online
devices), `mailbox` (store and forward of `age` packages), `link` (a standing
channel for the approval link).

**Kind:** `enum`

---

### TomSecretsRelayKind

**[C]** A relay's kind from its id's scheme, with the services it offers:
`server` (`tsm:`, all three), `wormhole` (`wormhole:`, pairing), `github`
(`github:`, pairing and mailbox).

**Kind:** `enum`

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `scheme` | `String` | The id's scheme. |
| `services` | `Set<TomSecretsRelayService>` | The services a relay of this kind offers. |

---

### TomSecretsRelayId

**[C]** A relay's id: `tsm:https://relay.example`, `wormhole:wss://…`,
`github:<owner>/<repo>`; it names the relay in the settings, the pairing QR code
and a shared vault's metadata.

**Kind:** `final class`

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsRelayId.parse(text)` | — | The relay `text` names; throws `FormatException`. |
| `TomSecretsRelayId.github(owner, repository)` | — | A GitHub repository as a relay. |
| `kind` | `TomSecretsRelayKind` | Its kind. |
| `address` | `String` | What follows the scheme: the URL or `owner/repo`. |
| `services` | `Set<TomSecretsRelayService>` | The services it offers. |
| `text` | `String` | The id as text. |

---

### TomSecretsRelayException

**[C]** A relay that failed or refused, naming it (`relay`, the id), so the app
says which relay failed; `unsupported` for a service the relay lacks; `failure`
(a `TomSecretsRelayFailure`) with `params` says why for the app to word in its
language; `message` is the same in English, for developers and logs (and what is
shown where no `failure` is given).

**Kind:** `final class`

---

### TomSecretsRelayFailure

**[C]** Why a relay failed or refused, for the app to word in its own language
(i18n.md § 5), each value with the `params` it names: `timeout` (`seconds`),
`unreachable`, `connectionRefused`, `refused` (the relay's own words), `broke`,
`closed`, `githubFailed`, `packageRefused`, `mailboxFailed`, `proofFailed`,
`refusesClients`, `permissionUnavailable`, `bindingRefused`, `noNameplate`
(`detail`); `notANameplate`, `noPairingWaits`, `pairingFull`, `pairingGone`,
`nameplateOutOfRange` (`nameplate`); `nobodyJoined` (`nameplate`, `minutes`);
`notALinkId` (`link`); `notAMemberId` (`member`); `itemExists`, `itemGone`
(`item`); `rateLimited` (`until`); `noServedVault` (`address`); and without
values `noFreeNameplate`, `pairingReclaimed`, `codeWithoutTicket`,
`itemTooLong`, `proofForeign`, `limitsReached`, `tokenNeeded`,
`addressNotServed`, `githubTokenNeeded`, `githubNoLink`, `wormholeNoLink`,
`wormholeNoMailbox`.

**Kind:** `enum`

---

### TomSecretsPairingChannel

**[C]** A pairing's or the approval link's byte channel through a relay: a
`TomLinkChannel` (so the pairing runs over it unchanged) with its `nameplate`,
and `joined`, completing when the other side's first bytes arrived (failing with
the relay's error).

**Kind:** `abstract interface class`

---

### TomSecretsMailboxItem

**[C]** A mailbox item to put: the `age` package `bytes` for the member
`recipient` (its member id) under `itemId`, kept until `expires`.

**Kind:** `final class`

---

### TomSecretsMailboxEntry

**[C]** A mailbox item waiting: `itemId`, `size` (0 when unknown), `received`
and `expires` when the relay says.

**Kind:** `final class`

---

### TomSecretsRelay

**[C]** A relay (part-relay): one interface, the transports behind it. A service
it lacks throws `TomSecretsRelayException` with `unsupported`.

**Kind:** `abstract interface class`

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `id` | `TomSecretsRelayId` | The relay's id. |
| `services` | `Set<TomSecretsRelayService>` | What it offers. |
| `host()` | `Future<TomSecretsPairingChannel>` | Allocates a nameplate (1–999, the pairing code's number) and opens the hosting side. |
| `join(nameplate)` | `Future<TomSecretsPairingChannel>` | Opens the joining side. |
| `link(linkId)` | `Future<TomSecretsPairingChannel>` | Opens the approval link between two paired devices. |
| `put(item)` | `Future<void>` | Puts an item into its recipient's mailbox. |
| `list(me)` | `Future<List<TomSecretsMailboxEntry>>` | The items waiting for the member key `me`. |
| `fetch(me, itemId)` | `Future<Uint8List>` | One package. |
| `delete(me, itemId)` | `Future<void>` | Deletes one package. |

---

### TomSecretsRelayFolder

**[C]** The files the GitHub relay keeps in a repository: `revisionOf(folder)`
(cheap, null when nothing is there), `list(folder)` (paths relative to it with
revisions), `read(path)`, `create(path, bytes, message:)` (one commit;
`TomSecretsRelayFileExists` when there), `deleteFolder(folder)`,
`deleteFile(path)`. The app reaches it through the service (`relay.*`), a
machine being set up directly.

**Kind:** `abstract interface class`

---

### TomSecretsRelayFileExists

**[C]** A relay file that exists already (`path`).

**Kind:** `final class`

---

### TomSecretsStorageRelayFolder

**[C]** A `TomSecretsRelayFolder` over a `tom_core_storage` backend: the files
under `base`, a container locator such as `github:<owner>/<repo>[@<branch>]`;
through `TomGitHubStorage`, an unchanged branch is answered by a conditional
request.

**Kind:** `final class`

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsStorageRelayFolder(storage, base)` | — | The folder `base` of `storage`. |
| `storage` | `TomStorage` | The backend. |
| `base` | `String` | The base locator. |

---

### TomSecretsGitHubRelay

**[C]** GitHub as the relay (part-relay 3.): pairing at the repository's root
(`relay/pair/<nameplate>/offer`, frames `h-0001`…/`j-0001`… polled every 2
seconds, end markers, the second side to end deletes the folder, folders older
than an hour deleted by the next host), the mailbox on a shared vault's inbox
folders; no link.

**Kind:** `final class`

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsGitHubRelay(id, folder, {mailboxFolder, device, pollInterval, random, clock})` | — | The relay `id` over `folder` (the repository root); the mailbox in `mailboxFolder`. |
| `TomSecretsGitHubRelay.withToken(id, token, {branch, mailboxFolder, device, httpClient, baseUrl, pollInterval})` | — | Reached directly with a token (a machine being set up). |
| `folder` | `TomSecretsRelayFolder` | The repository's root. |
| `mailboxFolder` | `String` | The shared vault's folder ('' the root). |
| `device` | `String` | This side's name in commit messages. |
| `pollInterval` | `Duration` | How often a pairing channel polls. |
| `deleteStale()` | `Future<int>` | Deletes the pairing folders older than an hour; answers how many. |

---

### TomSecretsServerRelay

**[C]** The own relay server as the relay (`tsm:<url>`, part-relay 1.): all
three services over `tom_core_relay_client`'s `TomRelayClient` (the relay's
`/v1` API); this class keeps the relay id, the member key's `age` proof and the
failures in tsm's words. Pairing: `POST /v1/pair` allocates the nameplate, both
sides open the WebSocket `/v1/pair/<nameplate>`. Link: the WebSocket
`/v1/link/<link-id>` with the instance token. Mailbox: `PUT` with the instance
token and `Tsm-Expires`; listing, fetching and deleting with the recipient's
proof (the relay's challenge decrypted with the member key, kept 4 minutes,
asked again once when refused). Credentials travel as `Authorization: Bearer`.
Every request and WebSocket opened waits for its turn on the relay's
`TomRelayPacer`; a `429` with `Retry-After` is waited out and asked again once.

**Kind:** `final class`

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsServerRelay(id, {token, httpClient, connect, pacer, timeout})` | — | The relay `id` with the instance `token` (null: none; pairing needs none); requests through `httpClient`, WebSockets through `connect` (default `tomRelayWebSocket`), each in its turn on `pacer` (default `TomRelayPacer.of(id.address)`). |
| `token` | `String?` | The instance token. |
| `pacer` | `TomRelayPacer` | Where the requests wait for their turn. |
| `timeout` | `Duration` | How long a request may take (30 seconds). |
| `close()` | `void` | Closes the HTTP client. |

---

### TomSecretsWormholeConnect

**[C]** Opens the WebSocket `url`: `Future<WebSocket> Function(Uri url)`.

**Kind:** `typedef`

---

### TomSecretsWormholeRelay

**[C]** A magic-wormhole mailbox server as a relay (`wormhole:<ws(s) url>`,
part-relay, DP-66, DP-180): pairing only, on the existing servers unchanged (the
public one or a self-hosted `magic-wormhole-mailbox-server`), speaking only the
mailbox protocol a client needs (`bind`, `allocate`, `claim`, `open`, `add`,
`release`, `close`, `ping`; the welcome's `error` read, a Hashcash proof of work
answered with `submit-permissions`) with the app's own application id. The
hosting side allocates the nameplate (the code's number), claims it, opens its
mailbox and adds a first message (phase `host`); the joining side claims and
opens it and finds no pairing when that message is missing; each `send` is one
mailbox message (hex, a phase counting up), so the pairing's SPAKE2 with
ML-KEM-768 inside runs in the mailbox unchanged; a side that closes adds a last
message (phase `close`). The nameplate is released once both sides have the
mailbox; the hosting side closes its mailbox (`lonely`) after `lifetime` without
the other side. `link`, `put`, `list`, `fetch` and `delete` throw
`TomSecretsRelayException` with `unsupported`.

**Kind:** `final class` (implements `TomSecretsRelay`)

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsWormholeRelay(id, {appId, connect, timeout, lifetime, random, clock})` | — | The server `id`, bound as `appId` (default `tomSecretsWormholeAppId`); WebSockets through `connect`; a server's answer waited for up to `timeout` (30 seconds); a hosted pairing kept open for `lifetime` (default `tomSecretsWormholeLifetime`). |
| `appId` | `String` | The application id it binds with. |
| `timeout` | `Duration` | How long a server's answer may take. |
| `lifetime` | `Duration` | How long a hosted pairing waits for the other side. |

---

### TomSecretsServiceIdentityKey

The identity key pair of a secrets service (protocol.md 6.1): ML-DSA-65 with
Ed25519 as one composite signature, with the statements of the keys it replaced.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsServiceIdentityKey.generate({now})` | static | A new key pair, kept nowhere. |
| `TomSecretsServiceIdentityKey.loadOrCreate(dataDirectory, {now, write = true, secretStore})` | static | The key of the service whose data directory this is: read from `service-identity.json` (`tomSecretsServiceIdentityFile`), made and written when there is none (`write` false: written by `store()`); a file that cannot be read throws `FileSystemException`. With `secretStore` the secret key is kept there (a key whose secret is in the file moves there); a secret the store does not give throws `TomSecretsIdentityKeyUnavailable`. |
| `TomSecretsServiceIdentityKey.loadOrCreateFile(file, {now, write = true, secretStore, kept, previous})` | static | As `loadOrCreate`, for the key file itself; `kept` names the place for `status` (`system`); a key in `previous` signs a new one kept in `file`, and `previous` is removed. |
| `keptIn` | `String` | Where the secret key is: the store's name, else `kept`, else `file`. |
| `publicKey` | `Uint8List` | The public key. |
| `words` | `String` | The public key's words. |
| `created` | `DateTime` | When this key was made. |
| `changes` | `List<TomSecretsIdentityChange>` | The statements of earlier keys, oldest first (at most `tomSecretsIdentityChangesKept`). |
| `sign(message, context)` | `Future<Uint8List>` | The composite signature. |
| `present({clientNonce, serviceNonce, serviceStart, oneTimeKey})` | `Future<Map<String, Object?>>` | What the service answers an `identify` with. |
| `rotate({now})` | `Future<TomSecretsServiceIdentityKey>` | A new key in this one's place: this key signs it, the file is rewritten, this key's secret is gone. |
| `store()` | `void` | Writes a key made without `write`, its secret in the file (the service moves it into its store at its next start). |
| `deriveKey(label)` | `Uint8List` | A 32-byte key derived from the secret key for `label` (HKDF-SHA-256): what the service seals its own files under that must open before the unlock, behind the same boundary as this key (the remote admin state, protocol.md 6.9). A rotated key derives another. |
| `dispose()` | `void` | Wipes the secret key. |

`TomSecretsIdentitySecretStore` is where a store keeps the secret half (`name`,
`seal(secret, file)`, `open(sealed, file)`, `forget(sealed, file)`; the service
implements the macOS keychain and DPAPI); `TomSecretsIdentityKeyUnavailable` is
the error a store answers when it cannot take or give the key.
`TomSecretsOneTimeKey` is the one-time key of one admin connection (ML-KEM-768
with X25519): `generate()`, `publicKey`, `decapsulate(ciphertext)`, `dispose()`.
`TomSecretsPqcIdentityCrypto` runs an admin's two identity primitives in this
process; `tomSecretsIdentityHelperAnswer(request)` answers one request of the
service executable's identity helper mode.

---

### TomSecretsDeviceRecord

One paired device.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsDeviceRecord({device, paired, platform, pairedBy, keyIds, approverKeyId, approverKeySince, linkKeySince, revoked, githubAuth, githubTokenExpires, serviceKey, outerKey, approverKey, revocation})` | const | A record of `device`. |
| `TomSecretsDeviceRecord.fromJson(json)` | static | **[C]** The record of `toJson`'s JSON. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `device` | `String` | The device's name. |
| `platform` | `String?` | Its platform (`macos`, `linux`, `windows`, …), when known. |
| `paired` | `DateTime` | When it was paired (last). |
| `pairedBy` | `String?` | The device that paired it. |
| `keyIds` | `List<String>` | The ids of the keys it received: the key files' hashes and the repository keys' ids. |
| `approverKeyId` | `String?` | Its approver key's id, when it approves. |
| `approverKeySince` | `DateTime?` | Since when its approver key pair is in use. |
| `linkKeySince` | `DateTime?` | Since when its approval-link key pair is in use. |
| `revoked` | `DateTime?` | When it was revoked, or null. |
| `compromised` | `DateTime?` | **[C]** When it was declared compromised (protocol.md 6.13; `tsm.compromised`), or null. |
| `isRevoked` | `bool` | Whether it was revoked. |
| `githubAuth` | `TomSecretsGitHubAuth?` | How it reaches GitHub: `app` (signed in with the GitHub App) or `token` (a pasted fine-grained token), when it said so. |
| `githubTokenExpires` | `DateTime?` | When its GitHub token expires (a signed-in device: its refresh token). |
| `serviceKey` | `String?` | The public identity key of its secrets service (base64), when it runs one and said so: what the other devices show as words. |
| `outerKey` | `String?` | **[C]** Its slot public key (base64): format-2 vault files get a slot for it while it is not revoked. |
| `approverKey` | `Map<String, Object?>?` | **[C]** Its approver public key, which checks the device changes it approves. |
| `revocation` | `Map<String, Object?>?` | **[C]** The approved device change (`tsm-devicechange-v1`) that revoked it. |
| `addresses` | `List<String>` | Its network addresses (LAN and VPN), as the device itself last wrote them; what a grant filter by address range selects it by. |
| `addressesSeen` | `DateTime?` | When the device last wrote its addresses. |
| `labels` | `List<String>` | The labels the user gave it, which a grant filter selects it by. |
| `serverMode` | `bool` | Whether it runs in server mode (protocol.md 6.11): its approvers write its keys and grants into its key file. |
| `heldPrimary` | `DateTime?` | When it was moved into server mode while it still held the primary's keys: they are to be rotated. Cleared once the primary is re-keyed after that time. |
| `servedVaults` | `List<String>` | A server in server mode: the vault identities its key file gives it, written by the approver that writes the key file; a per-device vault gives it a slot only when listed here. |
| `securityProfile` | `Map<String, Object?>?` | Its security profile statement (`tsm-profile-v1`), signed by the approver that set it, or null (`production`); read through `tomSecretsRecordedSecurityProfile`. |
| `control` | `String?` | A server: its control location (protocol.md 6.14), or null beside the primary (L0). |
| `layout` | `TomSecretsServerLayout?` | A server: the layout its owner chose. |
| `controlMovedFrom` | `String?` | A server whose control files moved: the old key file (the pointer), until the server reported the new place. |
| `effectiveLayout` | `TomSecretsServerLayout?` | `layout`, else L0 for a server without a control location. |
| `group` | `String?` | **[D]** A member of a server group (protocol.md 6.28): the group. |
| `viaServer` | `List<String>?` | **[D]** The adopted repositories the device reaches through their tsm server; null when it never said. |
| `linkAddress`, `linkAddressSeen` | `String?`, `DateTime?` | **[D]** Where its approval link listens, as the device last wrote it, and when (protocol.md 9.8). |
| `adminRisk` | `Map<String, Object?>?` | **[D]** A server: the acknowledgement of the admin-breach warning, `{acknowledged, by, at, level, vaults}` (protocol.md 6.11; `tsm.admin-risk`). |
| `identityProtection` | `String?` | **[D]** How its service protects its identity key (`measured`, `system`, `tpm`, `signature`, `user`, `file`), as it last reported it (`tsm.identity-protection`). |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toJson()` | `Map<String, Object?>` | The record as the wire carries it (`pair.list`). |
| `withServiceKey(key)` | `TomSecretsDeviceRecord` | This record with `serviceKey` replaced. |
| `withGitHub(auth, expires)` | `TomSecretsDeviceRecord` | This record with `githubAuth` and `githubTokenExpires` replaced. |
| `copy({...})` | `TomSecretsDeviceRecord` | **[C]** This record with the fields given replaced (null clears one). |

---

### TomSecretsDeviceRecords

The device records of the primary vault `file`.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsDeviceRecords(file)` | — | The records of `file`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `file` | `KdbxFile` | The primary vault. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `list()` | `List<TomSecretsDeviceRecord>` | Every record, in file order, one per device: entries two devices each made for one device are read as one. |
| `byDevice(device)` | `TomSecretsDeviceRecord?` | The record of `device`, or null. |
| `put(record)` | `void` | Writes `record`, replacing the record of the same device (a device paired again is updated, never duplicated). |
| `setGitHub(device, auth, expires)` | `bool` | Records how `device` reaches GitHub; whether it had a record and it changed. |
| `setServiceKey(device, key, {required now})` | `bool` | Records the public identity key of `device`'s secrets service; a device without a record gets one, paired at `now`. Whether the record changed. |
| `setAddresses(device, addresses, {required now})` | `bool` | Records `device`'s own network addresses (sorted, unique) when they changed, seen at `now`; a device without a record gets one. Whether the record changed. |
| `setLabels(device, labels)` | `bool` | Gives `device` the labels (trimmed, sorted, unique); whether it has a record. |
| `takeKeyIds(device, ids, {required now})` | `bool` | **[C]** Records that `device` holds the keys `ids` (a guided rotation's next keys it took); a device without a record gets one, paired at `now`. Whether the record changed. |
| `missingKey(keyId)` | `List<TomSecretsDeviceRecord>` | **[C]** The devices not revoked that do not hold the key `keyId`: those a guided rotation still waits for. |
| `revoke(device, at, {approval})` | `bool` | Marks `device` revoked at `at`, **[C]** with the approved device change; whether it had a record. |
| `setDeviceKeys(device, {outerKey, approverKey, required now})` | `bool` | **[C]** Records `device`'s slot public key and approver public key; whether the record changed. |
| `remove(device)` | `bool` | **[C]** Removes `device`'s record (a revoked device forgotten). |
| `setAdminRisk(device, acknowledgement, {required now})` | `bool` | **[D]** Records the server `device`'s acknowledgement of the admin-breach warning when it differs; whether the record changed. |
| `setIdentityProtection(device, protection, {required now})` | `bool` | **[D]** Records how `device`'s service protects its identity key when it changed; whether the record changed. |
| `setLinkAddress(device, address, {required now})` | `bool` | **[D]** Records where `device`'s own approval link listens (null: off) when it changed or was never said. |
| `primaryRekeyed(now)` | `bool` | The primary was re-keyed at `now`: the `heldPrimary` mark of every device moved into server mode before then is cleared. Whether a record changed. |
| `setViaServer(device, repositories, {required now})` | `bool` | **[D]** Records the adopted `repositories` `device` reaches through their tsm server (sorted, unique) when they changed; a device without a record gets one, paired at `now`. Whether the record changed. |
| `compact()` | `bool` | **[D]** Leaves one entry per device and no history: the entries two devices made for one device are written back as one, and the older states kept in an entry's history (earlier pairings with their keys) are dropped. Whether anything changed. |

---

### Device changes (`device_change.dart`)

**[C]** `TomSecretsDeviceChangeAction` (`revoke`, `slot`, `forget`),
`TomSecretsDeviceChangeBy` (`device`, `masterPassword`);
`tomSecretsDeviceChange({action, device, preparedBy, created, outerKey, id})` (a
change prepared, unsigned), `tomSecretsApproveDeviceChange(change, {approver,
key, by})` (signed by the approver's key),
`tomSecretsDeviceChangeProblem(change, {signerKey})` (why it is not accepted, or
null: signed with both algorithms by the signer, approved by neither the device
it changes nor the one that asked, or by the master password on the one that
asked), `tomSecretsSlotDeviceSet(records, {unapproved})` (who a format-2 write
gives a slot: `devices` for every vault, a revoked device left out only for an
accepted revocation; a server in server mode in `scoped` instead, under each
vault its record lists as served), `tomSecretsSlotDevices(records,
{unapproved})` (its `devices`), `tomSecretsRevocationProblem(record, byDevice)`
(why a revoked device's revocation is not accepted, or null when it stands).

---

### TomSecretsMemberFields

The fields of the `member-key` and `member` entries.

**Kind:** `abstract final class`

#### Static Properties

| Property | Type | Description |
| --- | --- | --- |
| `recipient` | `KdbxKey` | `tsm.recipient`: the `age` recipient string (`age1pq1…`, or a member's `age1…`). |
| `fingerprint` | `KdbxKey` | `tsm.fingerprint`: the recipient's fingerprint, for display in other KeePass programs. |
| `checked` | `KdbxKey` | `tsm.checked`: when the user compared a member's fingerprint with its owner (an ISO 8601 date), absent until then. |
| `signingKey` | `KdbxKey` | `tsm.signingKey`: the id of the member's signing key (`tomSecretsSigningKeyId`), from the published key they gave; on the user's own `member-key` entry, the id of their own. |

---

### TomSecretsMember

A received public key in the primary vault (a `member` entry).

**Kind:** `final class`

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `entry` | `KdbxEntry` | The entry. |
| `recipient` | `TomSecretsAgeRecipient` | The member's public key. |
| `name` | `String` | The name the user gave the member (the entry's title). |
| `checked` | `DateTime?` | When the user compared the fingerprint with the member, or null. |
| `signingKey` | `String?` | The id of the member's signing key, or null for a member received from a key file without one (their shares cannot be checked). |
| `shortFingerprint` | `String` | The fingerprint the user compares, short: of the published key with its signing key when one is recorded, else of the recipient. |
| `canJoinSharedVaults` | `bool` | Whether the key can join shared vaults (hybrid), not only receive exports (classical). |

---

### TomSecretsSharedVaultMember

One member a shared vault's recipients file is written for: `({String name,
TomSecretsAgeRecipient recipient})`.

**Kind:** `typedef`

---

### TomSecretsSharedVaultFailure

Why a shared vault's keys could not be read or written.

**Kind:** `enum`

#### Values

| Value | Description |
| --- | --- |
| `notAMember` | The recipients file is not for this member key. |
| `malformed` | The recipients file opens but holds no readable keys. |
| `members` | A member without a hybrid key, no member, or one twice. |

---

### TomSecretsSharedVaultException

A refused recipients file or member change.

**Kind:** `final class`

#### Members

| Constructor / Property | Type | Description |
| --- | --- | --- |
| `TomSecretsSharedVaultException(reason, message)` | const | A refusal for `reason`, told by `message`. |
| `reason` | `TomSecretsSharedVaultFailure` | Why. |
| `message` | `String` | For people; never a key. |

---

### TomSecretsSharedVaultKeys

What a shared vault's recipients file holds: the vault's keys (a key file, a
repository key when outer encrypted) and its members.

**Kind:** `final class`

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsSharedVaultKeys.generate(vault, {members, outer = false, server})` | factory | New keys (a fresh KeePass key file of 32 random bytes; a fresh repository key when `outer`) for `members`; `server` for a vault on a tsm server. |
| `TomSecretsSharedVaultKeys.fromJson(json)` | factory | The keys of a recipients file's plaintext; throws `TomSecretsSharedVaultException` (`malformed`). |
| `vault` | `String` | The vault's store name. |
| `keyFile` | `Uint8List` | The KDBX key file's bytes: the vault's only credential. |
| `repositoryKey` | `String?` | The repository's outer key (base64), when outer encrypted. |
| `members` | `List<TomSecretsSharedVaultMember>` | The members it is written for. |
| `server` | `TomSecretsSharedVaultServer?` | **[D]** How a vault on a tsm server is reached: the server's identity key and the vault's own key there (`identity`, `device`, `seeds`), kept by every member change and rotation; null for `file:` and `github:`. |
| `withServer(server)` | `TomSecretsSharedVaultKeys` | **[D]** The same keys reached as `server` says (a move to or off a tsm server). |
| `credentials` | `Credentials` | The credentials that open the vault. |
| `hasMember(recipient)` | `bool` | Whether `recipient` is a member. |
| `withMember(member)` | `TomSecretsSharedVaultKeys` | The same keys for the members and `member` (adding a member). |
| `withoutMember(recipient)` | `TomSecretsSharedVaultKeys` | New keys for the members but `recipient` (removing a member): a new key file and, when outer encrypted, a new repository key. |
| `withoutRecipient(recipient)` | `TomSecretsSharedVaultKeys` | The same keys without `recipient` (a member's old key dropped at the finish of its rotation); the vault is not re-keyed. |
| `rotated()` | `TomSecretsSharedVaultKeys` | New keys for the same members (the vault's key rotated without removing anyone). |
| `keyId` | `String` | The key file's id (`tomSecretsKeyId`), as a rotation record names it. |
| `toJson()` | `Map<String, Object?>` | The plaintext of the recipients file (`tsm-shared-vault-keys/1`). |
| `dispose()` | `void` | Zeroes the key file. |

---

**[D]** `tomSecretsNewSharedVaultServer(identity)` →
`TomSecretsSharedVaultServer` (`({identity, device, seeds})`): a key of the
vault's own on a tsm server, its device `tsm-shared-<8 hex>`
(`tomSecretsSharedRealmDevicePrefix`), never the realm key of the user's other
vaults there.

### TomSecretsRotationKind

The kind of key a rotation replaces.

**Kind:** `enum`

#### Values

| Value | Description |
| --- | --- |
| `memberKey` | `member-key`: the user's member key (target: the old key's fingerprint). |
| `sharedVault` | `shared-vault`: a shared vault's key file and repository key (target: its store). |
| `vaultKeys` | `vault-keys`: a vault's key file or master password (target: its store). |
| `repositoryKey` | `repository-key`: a repository's outer key (target: `owner/repository`). |

`TomSecretsRotationKind.of(name)` answers the kind of a record's name, null for
one this version does not know; `wireName` is that name.

---

### TomSecretsRotationException

A rotation that cannot start or go on.

**Kind:** `final class`

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsRotationException(message, {rotation})` | const | A refusal told by `message`. |
| `message` | `String` | For people. |
| `rotation` | `TomSecretsRotation?` | The rotation of the same target already running, when that is why. |

---

### TomSecretsRotation

One rotation record: its kind and target, the old and new key ids, when it
started and switched, when its migration period ends, who started it, who is
still to take up the new key.

**Kind:** `final class`

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsRotation({kind, target, oldKeyId, newKeyId, started, endsAt, by, switched, pending})` | const | A record. |
| `kind` | `TomSecretsRotationKind` | The kind of key. |
| `target` | `String` | A store, a repository or a member key's fingerprint. |
| `oldKeyId`, `newKeyId` | `String` | The old and the new key's ids. |
| `started` | `DateTime` | When it started. |
| `switched` | `DateTime?` | When the target started to run under the new key. |
| `endsAt` | `DateTime` | When its migration period ends. |
| `by` | `String` | Who started it. |
| `pending` | `List<String>` | The devices, members or vaults still to take up the new key. |
| `isDueAt(now)` | `bool` | Whether the migration period is over at `now`. |
| `copyWith({switched, pending})` | `TomSecretsRotation` | The record with those replaced. |
| `title` | `String` | `<kind> <target>`, the record's title in its group. |

---

### TomSecretsRotations

The rotation records of a vault (the primary, or a shared vault): the group
`.tom-secrets/rotations`; the record is the lock, one rotation per target.

**Kind:** `final class`

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsRotations(file)` | — | The records of `file`. |
| `list()` | `List<TomSecretsRotation>` | Every record this version reads. |
| `of(kind, target)` | `TomSecretsRotation?` | The running rotation of that kind and target. |
| `start(rotation)` | `void` | Starts it; refused (`TomSecretsRotationException`) while one of the same kind and target runs. |
| `update(rotation)` | `void` | Writes it over its record (the switch, who is pending). |
| `end(kind, target)` | `bool` | Removes the record (finished or cancelled); whether there was one. |

---

### TomSecretsServedSecret

**[C]** A secret a device's audit shows it served (protocol.md 6.13): what "This
device was compromised" lists as certain.

**Kind:** `final class`

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsServedSecret({ref, last, count, entry, programs})` | — | A served reference. |
| `TomSecretsServedSecret.fromJson(json)` | — | From `toJson`. |
| `ref` | `String` | The reference as the audit names it. |
| `entry` | `String?` | The entry's UUID (hex), when recorded. |
| `last` | `DateTime` | The last time it was served. |
| `count` | `int` | How often. |
| `programs` | `List<String>` | The programs it was served to, in the order first seen. |
| `toJson()` | `Map<String, Object?>` | Its JSON. |

---

### TomSecretsLiveDerived

**[C]** A derived credential (protocol.md 5.2) a device handed out that is still
within its lifetime.

**Kind:** `final class`

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsLiveDerived({ref, kind, expires, entry})` | — | A live derived credential. |
| `TomSecretsLiveDerived.fromJson(json)` | — | From `toJson`. |
| `ref` | `String` | The source's reference. |
| `kind` | `String` | `aws` or `github`. |
| `expires` | `DateTime` | When it expires. |
| `entry` | `String?` | The source entry's UUID (hex). |
| `toJson()` | `Map<String, Object?>` | Its JSON. |

---

### TomSecretsCompromiseReport

**[C]** The report of "This device was compromised" (protocol.md 6.13): what the
device served (certain), what it could reach (worst case), whether the served
list may be incomplete, and what was done (grants revoked, rotations started,
entries marked, sources named, its GitHub access).

**Kind:** `final class`

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsCompromiseReport({device, at, profile, served, derived, reachable, auditHeld, incomplete, state, approvers, grantsRevoked, rotations, rotationsSkipped, marked, markedSkipped, sources, githubAuth, githubTokenExpires, githubTokenName, repositories})` | — | A report. |
| `TomSecretsCompromiseReport.fromJson(json)` | — | From `toJson`. |
| `device`, `at`, `profile` | `String`, `DateTime`, `String` | The device, when it was declared compromised, its security profile then. |
| `served` | `List<TomSecretsServedSecret>` | What its audit shows it served. |
| `derived` | `List<TomSecretsLiveDerived>` | The derived credentials still live. |
| `reachable` | `List<String>` | The vaults it held keys for. |
| `auditHeld`, `incomplete` | `bool`, `String?` | Whether this device holds its audit; why the served list may be incomplete. |
| `state`, `approvers` | `String`, `List<String>` | `pending` while the revocation waits for one of `approvers`, else `done`. |
| `grantsRevoked` | `int` | Its grants revoked. |
| `rotations`, `rotationsSkipped` | `List<String>`, `Map<String, String>` | The vaults whose guided rotation started; those not, with why. |
| `marked`, `markedSkipped` | `List<String>`, `Map<String, String>` | The served entries marked for rotation; those not, with why. |
| `sources` | `List<String>` | The derivation sources to rotate at their provider. |
| `githubAuth`, `githubTokenExpires`, `repositories` | `String?`, `DateTime?`, `List<String>` | Its GitHub access, to revoke on GitHub. |
| `githubTokenName` | `String?` | A server's own token's name on GitHub (`tsm-<host>`), the one to delete. |
| `copyWith({state, approvers, grantsRevoked, rotations, rotationsSkipped, marked, markedSkipped, sources})` | `TomSecretsCompromiseReport` | This report with what was done since. |
| `toJson()` | `Map<String, Object?>` | Its JSON (the `report` of `deviceCompromised`). |
| `toMarkdown()` | `String` | The report as Markdown, as the user saves it. |

---

### TomSecretsShareFailure

Why a share could not be written or read.

**Kind:** `enum`

#### Values

| Value | Description |
| --- | --- |
| `format` | The decrypted document is not a share this version reads. |
| `protection` | Neither recipients nor a passphrase, or both, or an empty passphrase. |

---

### TomSecretsShareException

A refused share.

**Kind:** `final class`

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsShareException(reason, message)` | const | A refusal for `reason`, told by `message`. |
| `reason` | `TomSecretsShareFailure` | Why. |
| `message` | `String` | For people; never a secret. |

---

### TomSecretsSharedField

One field of a shared entry: `({String value, bool protected})`.

**Kind:** `typedef`

---

### TomSecretsSharedAttachment

One attachment of a shared entry: `({Uint8List bytes, bool protected})`.

**Kind:** `typedef`

---

### TomSecretsSharedEntry

One entry of a share: its fields (the title, `tsm.type` and `tsm.key` among
them), tags, attachments and expiry.

**Kind:** `final class`

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsSharedEntry({required fields, tags, attachments, expires})` | const | An entry. |
| `fields` | `Map<String, TomSecretsSharedField>` | The fields by name. |
| `tags` | `List<String>` | The tags. |
| `attachments` | `Map<String, TomSecretsSharedAttachment>` | The attachments by name. |
| `expires` | `DateTime?` | When it expires, or null. |
| `title` | `String` | The title. |
| `type` | `TomSecretsEntryType` | The entry type (`tsm.type`). |

---

### TomSecretsShareSender

Who sent a share, as the sender says: `({String name, String fingerprint})`, the
fingerprint of their member key.

**Kind:** `typedef`

---

### TomSecretsReceivedMemberCard

One public key read from a published key file, with what its comments say:
`({TomSecretsAgeRecipient recipient, String? name, String? signingKey})`;
`signingKey` is the id on its `# signing-key:` line, null in a file without one.

**Kind:** `typedef`

---

### TomSecretsShareSignature

A share's signature as read: the signing key its body names and whether both
signatures verify.

**Kind:** `final class`

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsShareSignature(signingKey, {required valid})` | const | A signature by `signingKey`. |
| `signingKey` | `TomSecretsApproverPublicKey` | The signing key the body names. |
| `keyId` | `String` | Its id (`tomSecretsSigningKeyId`), compared with a member's record. |
| `valid` | `bool` | Whether the signatures verify (Ed25519 and ML-DSA-65). |

---

### TomSecretsShareTrust

How far a received share can be trusted to come from the member it names
(`tomSecretsShareTrust`).

**Kind:** `enum`

| Value | Description |
| --- | --- |
| `verified` | Signed by the signing key the user's record of the named member holds, and written to the user (or under a passphrase). |
| `forwarded` | Signed by the named member's key, but written to someone else: passed on to the user. |
| `unsigned` | It names a member but is not signed (a version-1 share): anyone with the user's public key could have written it. |
| `noSigningKeyOnRecord` | Signed, naming a member whose record has no signing key yet: it cannot be checked. |
| `wrongSigningKey` | Signed by another key than the named member's: a forgery. Refused. |
| `badSignature` | Its signature does not verify: a forgery or a damaged share. Refused. |
| `unknownSender` | It names someone who is not among the user's members. |
| `anonymous` | It does not say who sent it. |

---

### TomSecretsShare

A share (single-entry export): entries for another person, who sent them, when;
its JSON document `{"format": "tsm.share", "version": 2, "body": "...",
"signatures": [...]}`, the body signed by the sender's member signing key.

**Kind:** `final class`

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsShare({required entries, required created, from, to, signature})` | const | A share. |
| `TomSecretsShare.decode(bytes)` | `static Future<TomSecretsShare>` | The share of the JSON document `bytes` (version 1 or 2), its signature verified; throws `TomSecretsShareException` (`format`) for one this version does not read. |
| `entries` | `List<TomSecretsSharedEntry>` | The entries. |
| `created` | `DateTime` | When it was made. |
| `from` | `TomSecretsShareSender?` | Who sent it, as they say. |
| `to` | `List<String>?` | The member ids it was written to (empty: under a passphrase; null: a version-1 share). |
| `signature` | `TomSecretsShareSignature?` | Its signature as read, or null (unsigned). |
| `encode({signer})` | `Future<Uint8List>` | The JSON document, UTF-8, its body signed by `signer` (a member signing key) when given. |

---

### TomSecretsWaitingList

A host's waiting requests as a watcher read them (protocol.md 7.5, the approval
watch).

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsWaitingList(host, published, requests)` | const | The `requests` of `host`, published at `published`. |
| `host` | `String` | The host that published them. |
| `published` | `DateTime` | When it published them. |
| `requests` | `List<Map<String, Object?>>` | The requests, oldest first: each `approvalId`, `approvalCode`, `since`, `expires`, `identity`, `refs`, `resolved` (and the hints an `approval_needed` event carries). |
| `current(now)` | `List<Map<String, Object?>>` | The requests still waiting at `now`. |

---

### TomSecretsWaitingException

Why a waiting-requests file was not taken.

**Kind:** `final class` · **Implements:** `Exception`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsWaitingException(reason, message)` | const | A refusal. |
| `reason` | `String` | `no_slot` (this device has no slot in it), `unsigned` (not signed by the host's approver key) or `malformed`. |
| `message` | `String` | What is wrong. |

---

### TomSecretsHostVault

One vault of a server's key file (protocol.md 6.10): its keys as the primary
keeps them, or its removal, with the key file's version it was last written at.
`toString` never shows a key.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsHostVault(name, keys, {required version})` | const | The vault `name` with `keys` (null: removed) at `version`. |
| `name` | `String` | Its name (the store name). |
| `keys` | `TomSecretsVaultKeys?` | Its keys (locator, password, key file, outer key, GitHub token and its expiry, the next keys of a guided rotation), or null when it was removed from the server. |
| `version` | `int` | The key file's version it was last written at. |
| `removed` | `bool` | Whether it was removed. |

---

### TomSecretsHostApprover

An approver of the server as its key file lists it: who may write the file, and
whose slot it is sealed to.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsHostApprover(device, {required approverKey, required slotKey})` | const | The approver `device` with its keys. |
| `device` | `String` | The device's name. |
| `approverKey` | `TomSecretsApproverPublicKey` | Its approver public key. |
| `slotKey` | `TomSecretsSlotPublicKey` | Its slot public key. |

---

### TomSecretsHostKeys

What a server's key file `hosts/<host>.tsmx` holds (protocol.md 6.10): exactly
what the server serves and decides with, in place of the primary vault.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsHostKeys({required host, version, writer, written, vaults, grants, approvers, configYaml, server, moved})` | constructor | The key file of `host` at `version` (0: never written). |
| `host` | `String` | The server it is for. |
| `version` | `int` | The version it was written at; every write raises it by one. |
| `writer` | `String?` | The device that wrote it. |
| `written` | `DateTime?` | When it was written. |
| `vaults` | `List<TomSecretsHostVault>` | The vaults and removals. |
| `grants` | `List<Map<String, Object?>>` | The server's grants, revocations and approval records, as the signed objects of `tsm.grants/<host>` (each still checked on its own). |
| `approvers` | `List<TomSecretsHostApprover>` | Its approvers. |
| `configYaml` | `String?` | The shared configuration it needs (`tsm.config` YAML), or null. |
| `server` | `TomSecretsHostKeysServer?` | The server section (protocol.md 6.14): its control location and layout; null for a file written before it (a writable server on L0). |
| `moved` | `String?` | The locator of the key file at its new place when this file is the pointer a move left at the old one, else null. |
| `served` | `List<TomSecretsVaultKeys>` | The keys of the vaults served (removals left out). |
| `vault(name)` | `TomSecretsHostVault?` | The vault `name` or its removal. |
| `withVault(keys)` | `TomSecretsHostKeys` | With `keys` served, at the next write's version. |
| `withoutVault(name)` | `TomSecretsHostKeys` | With the vault removed, at the next write's version (the removal stays, so a merge does not bring it back). |
| `withGrants(grants)` | `TomSecretsHostKeys` | With `grants` in place of its own. |
| `withApprovers(approvers)` | `TomSecretsHostKeys` | With `approvers` in place of its own. |
| `withConfig(yaml)` | `TomSecretsHostKeys` | With the shared configuration `yaml` (null: none). |
| `securityProfiles` | `List<Map<String, Object?>>` | The security profile statements in its grants list: a server's own; in a group's file the group's (`device` `group:<group>`) and a member's own (the newest that verifies counts). |
| `withSecurityProfile(statement)` | `TomSecretsHostKeys` | With `statement` in place of the one it held for the same device, inside the grants list (covered by the file's signature and version). |
| `hostSecurityProfile({realm})` | `Future<TomSecretsVerifiedProfile?>` | The profile its statement for its own host says (a server's own, a group's for its members), verified against the approvers it lists; null: `production`. |
| `withServer(server)` | `TomSecretsHostKeys` | With the server section `server`. |
| `pointerTo(locator)` | `TomSecretsHostKeys` | The pointer a move leaves at the old place: no vault, grant or configuration, the approvers kept, `moved` naming `locator`. |
| `withoutPointer()` | `TomSecretsHostKeys` | Without `moved`. |
| `atVersion(version)` | `TomSecretsHostKeys` | At `version` (the file at its new place is written one above the pointer). |
| `TomSecretsHostKeys.group(group)` | factory | **[D]** An empty key file of the server group `group` (protocol.md 6.28). |
| `group` | `String?` | **[D]** The group, when this is a group's key file, else null. |
| `isGroup` | `bool` | **[D]** Whether this is a group's key file. |
| `members` | `List<TomSecretsGroupMember>` | **[D]** The group's members, every state (a removed one stays listed, so a merge does not bring it back). |
| `activeMembers` | `List<TomSecretsGroupMember>` | **[D]** The members the file is sealed to. |
| `member(device)` | `TomSecretsGroupMember?` | **[D]** The member `device`, or null. |
| `tokens` | `List<TomSecretsEnrollTokenRecord>` | **[D]** The group's enrollment tokens. |
| `pins` | `List<Map<String, Object?>>` | **[D]** The group's program pins and signers (protocol.md 6.31). |
| `versionsSeen` | `Map<String, int>` | **[D]** The highest version seen of each vault (6.8): what a fresh member takes. |
| `policy` | `Map<String, Object?>?` | **[D]** The group's enrollment policy (`tsm-enroll-policy-v1`), or null. |
| `memberStatement` | `Map<String, Object?>?` | **[D]** A group's key file: the approvers' signed member statement `tsm-groupmembers-v1` written with it, which a member hands to whoever talks to it (a gateway's function, 6.30), or null. |
| `releaseKeys` | `List<Map<String, Object?>>` | **[D]** The group's release keys (protocol.md 6.31). |
| `writeStateVersion` | `int` | **[D]** The format its writers write (6.31): for a group the lowest every active member reports reading, at most this code's; a single server's file at the format every server reads. |
| `writeStateVersionReading(known)` | `int` | `writeStateVersion` for a writer that reads up to `known`. |
| `withMember(member)` | `TomSecretsHostKeys` | **[D]** With `member` added (or replaced). |
| `withMemberState(device, state)` | `TomSecretsHostKeys` | **[D]** With the member `device` in `state` (`removed`, `compromised`): the next write seals it without its slot. |
| `withMemberToken(device, token)` | `TomSecretsHostKeys` | **[D]** With the member `device`'s own GitHub `token` (null: none). |
| `withToken(record)` | `TomSecretsHostKeys` | **[D]** With the enrollment token `record` (replacing one of its id). |
| `withVersionsSeen(seen)` | `TomSecretsHostKeys` | **[D]** With the vaults' highest versions seen raised to `seen` (never lowered). |
| `pinOf(grantId)` | `String?` | **[D]** The pinned state the approvers wrote for the group's grant `grantId` (`<sha256>[ folder:<sha256>]`), or null. |
| `withPin(grantId, state, {required by, required at})` | `TomSecretsHostKeys` | **[D]** With the pin of the grant `grantId` set to `state` (null: removed) by the approver `by` at `at`. |
| `nextPinOf(grantId)` | `String?` | **[D]** The next version approved ahead for the grant `grantId` (a group's or a server's; protocol.md 7.3, `grants.prepare`): a pinned state or an image digest, or null. |
| `withNextPin(grantId, next, {required by, required at})` | `TomSecretsHostKeys` | **[D]** With the next version of the grant `grantId` set to `next` (null: none); its pin kept. |
| `withPins(pins)` | `TomSecretsHostKeys` | **[D]** With `pins` as its pins (the program pins and the expected enclave, protocol.md 6.11, 6.31). |
| `withPolicy(policy)` | `TomSecretsHostKeys` | **[D]** With the enrollment `policy` (null: none). |
| `withReleaseKey({entry, removeKeyId})` | `TomSecretsHostKeys` | **[D]** With the release key `entry` added (replacing one of its `keyId`), or with `removeKeyId` removed (protocol.md 6.31). |

---

### TomSecretsHostKeysServer

The key file's server section (protocol.md 6.14); members it does not read are
kept in `other` and written again.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsHostKeysServer({layout, control, readOnly, relays, auditAcks, token, other})` | constructor | A section. |
| `layout` | `TomSecretsServerLayout?` | The layout of the control location. |
| `control` | `String?` | The control location, or null beside the primary. |
| `readOnly` | `bool` | Whether the server writes nothing to any repository. |
| `relays` | `List<TomSecretsServerRelayGrant>` | The relay servers (`tsm:`) whose mailboxes it puts into, each with its instance token. |
| `auditAcks` | `List<TomSecretsAuditAck>` | Per approver device, how far it holds the server's audit chain. |
| `token` | `TomSecretsServerToken?` | The server's own GitHub token, or null. |
| `confidential` | `TomSecretsConfidentialExpectation?` | **[D]** What its approvers expect of it on a confidential VM, with its escrowed slot secret (security.md, M2); null for a server on none. |
| `withConfidential(expectation)` | `TomSecretsHostKeysServer` | **[D]** With `expectation` as its confidential VM's (null: removed). |
| `auditAcked` | `int` | The highest acknowledged entry, or 0. |
| `copyWith({readOnly, relays, auditAcks, layout, control, token})` | `TomSecretsHostKeysServer` | With those replaced. |
| `acknowledged(device, seq)` | `TomSecretsHostKeysServer` | With `device`'s acknowledgement at `seq` (itself when it acknowledged as far already). |
| `other` | `Map<String, Object?>` | The members this version does not read. |
| `toJson()` / `fromJson(json)` | — | As the key file holds it. |

---

### TomSecretsServerToken

A server's own GitHub token (protocol.md 6.14, `server.token`): one fine-grained
token per server machine, checked on an approving device.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsServerToken({required token, expires, readOnly, writes, repositories})` | constructor | The token as checked. |
| `token` | `String` | The token. |
| `expires` | `DateTime?` | Its expiry. |
| `readOnly` | `bool` | Whether it could not write. |
| `writes` | `bool` | Whether it can write and was taken anyway for a read-only server (a warning). |
| `repositories` | `List<String>` | The repositories it reached. |
| `nameFor(host)` | `String` | Its name on GitHub, `tsm-<host>` (static). |
| `toJson()` / `fromJson(json)` | — | As the section holds it (`fromJson` answers null for none). |
| `reach()` | `Map<String, Object?>` | Its reach without the token (`status.control.token`). |

---

### Typedefs of the server section

| Typedef | Definition | Description |
| --- | --- | --- |
| `TomSecretsServerRelayGrant` | `({String relay, String token})` | A relay a read-only server may put into, with its instance token. |
| `TomSecretsAuditAck` | `({String device, int seq})` | How far an approver device holds a server's audit chain. |

---

### Server mail

`lib/src/server_mail.dart`: what a read-only server sends its approvers through
their relay mailboxes (protocol.md 6.14), each package an `age` file to one
approver device's slot key as a recipient.

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsServerMailKind` | enum | `waiting`, `withdrawn`, `audit`; `of(text)`. |
| `TomSecretsServerMail` | final class | `host`, `kind`, `sent`, `waiting` (the signed `tsm-waiting-v1`), `approvalIds`, `entries`, `heads`; factories `waiting(host, object, {sent})`, `withdrawn(host, ids, {sent})`, `audit(host, entries, heads, {sent})`, **[D]** `enroll(device, request, {sent})` (a machine's enrollment request, protocol.md 6.27); `toJson()` / `fromJson(json)` (`serverMail`). |
| `TomSecretsServerMailException` | final class | `reason` (`no_slot`, `malformed`), `message`. |
| `tomSecretsSlotRecipient(slot)` | `TomSecretsAgeRecipient` | A slot public key as a hybrid `age` recipient. |
| `tomSecretsSlotMailbox(slot)` | `String` | The relay mailbox of that device: the recipient's fingerprint. |
| `tomSecretsSlotMemberKey(pair)` | `Future<TomSecretsMemberKey>` | The member key of a slot key pair, which reads and proves its mailbox; the caller disposes it. |
| `tomSecretsSealServerMail(mail, {to})` | `Future<Uint8List>` | The package to one slot key. |
| `tomSecretsOpenServerMail(bytes, {me})` | `Future<TomSecretsServerMail>` | The package opened with a slot's member key; throws `TomSecretsServerMailException`. |

---

### Control locations

`lib/src/control_location.dart` (protocol.md 6.14).

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsServerLayout` | enum | `perServer` (L1, `per_server`), `perType` (L2), `separateControl` (L3), `allServers` (L4), `besidePrimary` (L0); `wireName`, `label`, `of(text)`, `offered` (L1–L4). |
| `tomSecretsCheckControlLocation(control)` | `String` | `control` checked: `github:<owner>/<repository>[@<branch>][/<path>]` or `file:<absolute folder>`, no trailing `/`; throws `TomSecretsLocatorException`. |
| `tomSecretsControlKeyFileLocator(control, host)` | `String` | `<control>/hosts/<host>.tsmx`. |
| `tomSecretsControlOfKeyFile(keyFileLocator)` | `String` | The control location a key file is in. |
| `tomSecretsFolderOf(locator)` | `String` | The folder a vault is in (L0's control location for a primary). |
| `tomSecretsControlRepository(control)` | `String?` | Its GitHub repository (`owner/name`), or null. |
| `tomSecretsControlRepositoriesGroup` | `String` | The product group's subgroup of those tokens: `control-repositories`. |
| `TomSecretsControlToken` | typedef | `({String repository, String token, DateTime? expires})`. |
| `TomSecretsControlRepositories(file)` | final class | The approvers' tokens for control repositories that hold no vault, in the primary's `.tom-secrets/control-repositories`: `list()`, `of(repository)`, `put(repository, token, {expires})` (an empty token removes it), `remove(repository)`. |

---

### TomSecretsHostKeysGrants

The grants list of a server's key file as a `TomSecretsGrantStore` (protocol.md
6.10): what an approver changes before it seals the file again; only its own
host's objects.

**Kind:** `final class` · **Implements:** `TomSecretsGrantStore`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsHostKeysGrants(content)` | constructor | The store over `content`'s grants. |
| `changed` | `bool` | Whether a `write` or `remove` changed the list. |
| `keys` | `TomSecretsHostKeys` | The content with the list as changed. |
| `read(host, kind)` / `write(host, kind, object)` / `remove(host, kind, o)` | — | As `TomSecretsGrantStore`; `write` for another host throws `ArgumentError`. |
| `setPin(grantId, state, {required by, required at})` | `void` | **[D]** A group's file: the pin of its grant `grantId` set to `state` (null: removed) by `by` at `at`; throws `StateError` on a server's own file. |
| `setNextPin(grantId, next, {required by, required at})` | `void` | **[D]** A group's or a server's file: the next version of its grant `grantId` set to `next` (null: none), protocol.md 7.3. |

---

### TomSecretsHostKeysException

Why a server's key file was not taken or not written.

**Kind:** `final class` · **Implements:** `Exception`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsHostKeysException(reason, message)` | const | A refusal. |
| `reason` | `String` | `no_slot` (no slot for this device's key, or sealed for another host's path), `unsigned` (not signed by an approver the reader trusts), `wrong_host`, `rolled_back` (older than the version seen), `too_large` (beyond the limits) or `malformed`. |
| `message` | `String` | What is wrong. |

---

### Security profiles

A device's security profile (protocol.md 6.12) and its rules, as one table in
code.

- `TomSecretsSecurityProfile` (enum: `production`, `devServer` `dev-server`,
  `devWorkstation` `dev-workstation`): `id`; `parse(id)` (`production` for null
  or an unknown id), `of(id)` (null for an unknown one); `isDevelopment`;
  `servedKinds` and `serves(kind)` (the vault kinds a device of the profile
  serves: every kind, `development` only, or `development`, `personal` and
  `shared`); `allowed` (the relaxations it allows: none, every one but
  `keepDevelopmentAuditLocal`, every one).
- `TomSecretsProfileRelaxation` (enum: `injectionVariables`, `folderPin`,
  `pins`, `tsmRunCommand`, `prompts`, `folderDecision`, `serveDerivationSource`,
  `quieterAlerts`, `noAgeReminders`, `keepDevelopmentAuditLocal`): `setting`
  (the device setting `security.<feature>`), `development` (the
  `TomSecretsDevelopmentRelaxation` it is, or null), `relaxedValue`,
  `defaultRelaxed`, `workstationOnly`; `ofSetting(setting)`.
- `tomSecretsEffectiveRelaxations(profile, security, {ignored})` →
  `Set<TomSecretsProfileRelaxation>`: the relaxations in effect with the device
  settings `security` (full setting name → bool); a setting looser than the
  profile is ignored and named in `ignored`.
- `tomSecretsProfileDevelopmentRelaxations(vault, effective)` →
  `Set<TomSecretsDevelopmentRelaxation>`: a request's development relaxations
  that the device's effective ones allow.
- `tomSecretsAllowedInjectionVariables(allowed, {profile, vault})` →
  `Set<String>`: the names of the device setting `allowedInjectionVariables` a
  value request may carry: all of [allowed] when its vaults' common relaxations
  relax the injection check and the profile allows that relaxation, else none
  (protocol.md decision 83).
- `tomSecretsAllowedInjectionVariablesSetting` → `'allowedInjectionVariables'`:
  the setting's name as `status.securityProfile.ignored` names it on
  `production`.
- `tomSecretsSignSecurityProfile({device, profile, approver, key, set})` →
  `Future<Map<String, Object?>>`: the signed statement;
  `tomSecretsIsSecurityProfileStatement(object)` → `bool`.
- `TomSecretsVerifiedProfile` (typedef `({profile, approver, set})`);
  `tomSecretsVerifySecurityProfile(device, statements, keyOf)` →
  `Future<TomSecretsVerifiedProfile?>` (the newest statement for `device`
  verified by the approver key `keyOf` gives; null: `production`);
  `tomSecretsRecordedSecurityProfile(device, records)` →
  `Future<TomSecretsVerifiedProfile?>` (from the primary's device records, the
  approver's key read from its own record, not revoked);
  `tomSecretsServerSecurityProfile(device, statements, keyOf, {groupHost})`
  → `Future<TomSecretsVerifiedProfile?>` (a server's from its key file: its
  own statement, else for a group member the group's, `groupHost`
  `group:<group>`).

### Derived credentials

Short-lived credentials derived from a source entry (protocol.md 5.2, decision
78): the service answers a program with them, never with the source.

- `TomSecretsDeriveFields` (constants): `kind` (`tsm.derive`, the mark `aws` or
  `github`), `prefix`, `awsRoleArn`, `awsExternalId`, `awsDurationSeconds`,
  `awsRegion`, `githubAppId`, `githubInstallationId`, `githubRepositories`,
  `githubPermissions`, `source` (a login's `tsm.derive.source`), `serveSource`
  (`tsm.derive.serveSource`), `githubPem` (the attachment `github-app.pem`).
- `TomSecretsDerivationKind` (enum: `aws`, `github`): `wireName`.
- `TomSecretsDeriveException(message, {config})`: a derivation refused; `config`
  when the source entry's fields are wrong rather than the endpoint.
- `TomSecretsDerivationSource` (sealed): `kind`; `isSource(entry)` (its mark or
  a field of one), `allowsServingSource(entry)`, `of(entry)` → the source or
  null (throws `TomSecretsDeriveException` with `config` for fields that make no
  source).
- `TomSecretsAwsSource({accessKeyId, secretAccessKey, roleArn, externalId,
  durationSeconds, region})`: `defaultDuration` (3600), `minDuration` (900),
  `maxDuration` (43200); without `roleArn` `GetSessionToken`.
- `TomSecretsGitHubAppSource({appId, installationId, privateKey, repositories,
  permissions})`: the App's id, the installation, its private key (PEM) and the
  narrowing.
- `TomSecretsDerivedCredential({kind, value, expires})`: what the program gets
  (AWS: the `credential_process` JSON; GitHub: the token) and when it stops
  working.
- `tomSecretsDerivationSessionName(host, program)` → `String`:
  `tsm-<host>-<program>` in the characters STS takes, at most 64.
- `TomSecretsDeriver({client, stsEndpoint, githubApi, now, timeout})`:
  `derive(source, {sessionName})` → `Future<TomSecretsDerivedCredential>` (STS
  `AssumeRole` / `GetSessionToken` through `tom_core_cloud_credentials`'
  `TomAwsSts`, signed with SigV4; or GitHub's installation token through
  `tom_github_api`'s `GitHubAppClient`, from the App's RS256 JWT); throws
  `TomSecretsDeriveException`.
- `TomSecretsDerivationCache({now})`: `margin` (5 minutes), `key(program, store,
  entry)`, `get(key)` (null within `margin` of the expiry), `put(key,
  credential)`, `clear()`, `length`.

### The audit chain

A device's audit shipped to its approvers (protocol.md 7.7): a hash chain with
signed heads, the repository batch, and the approver's view of a host.

- `tomSecretsAuditGenesis` (64 zeros), `tomSecretsAuditFolderSuffix` (`.audit`),
  `tomSecretsAuditBatchMax` (1,000), `tomSecretsAuditUnsignedAfter` (10
  minutes), `tomSecretsAuditLagProduction` (24 hours),
  `tomSecretsAuditLagDevelopment` (7 days).
- `tomSecretsAuditFolder(host)` → `hosts/<host>.audit`;
  `tomSecretsAuditBatchPath(host, from, to)` →
  `hosts/<host>.audit/<from>-<to>.tsmx` (12 digits);
  `tomSecretsAuditBatchRange(path)` → `({from, to})?`.
- `tomSecretsCanonicalJson(value)` → `String`: members sorted at every depth, no
  white space.
- `TomSecretsAuditEntry({seq, prev, record})`: `hash` (SHA-256 hex of the
  canonical `{seq, prev, record}`), `toJson()`, `fromJson(json)` (throws
  `FormatException`), `after(seq, prev, record)`.
- `TomSecretsAuditHead`: `host`, `seq`, `hash`, `time`, `object`;
  `parse(object)` (no signature check); `tomSecretsSignAuditHead({host, seq,
  hash, time, key})` → the signed `tsm-audithead-v1` object;
  `tomSecretsVerifyAuditHead(object, {host, key})` →
  `Future<TomSecretsAuditHead?>`.
- `TomSecretsAuditBreak` (enum: `gap`, `reordered`, `changed`, `badHead`
  `bad_head`): `wireName`, `of(name)`.
- `tomSecretsVerifyAuditChain(entries, {host, afterSeq, afterHash, heads,
  hostKey, signedSeq, signedTime})` → `Future<TomSecretsAuditVerification>`:
  `accepted`, `seq`, `hash`, `signedSeq`, `signedTime`, `broken` (`({seq,
  reason})?`).
- `tomSecretsSealAuditBatch({host, entries, heads, readers})` → `Future<({path,
  bytes})>`; `tomSecretsOpenAuditBatch(file, {host, path, secret})` →
  `Future<({entries, heads})>`; `TomSecretsAuditException(reason, message)`
  (`no_slot`, `malformed`).
- `TomSecretsAuditAlertKind` (enum: `lag`, `broken`, `unsigned`): `wireName`;
  `TomSecretsAuditAlert` (typedef `({host, kind, message})`).
- `TomSecretsAuditHostState(host, {since})`: `baseSeq`, `seq`, `hash`,
  `signedSeq`, `signedTime`, `received`, `unsignedSince`, `broken`;
  `take(verification, now, {base})`; `alert(now, {lagAfter})` →
  `TomSecretsAuditAlert?`; `toJson()`, `fromJson(json)`.
- `TomSecretsSignedLabels.auditHead` (`tsm-audithead-v1`).

### Invitations and the store client

**[D]** A device admitted to a tsm server by an invitation (protocol.md 6.19),
and its client of the server's store (6.17). The handshake itself is
`tom_secrets_age`'s (`tomSecretsInvitationRedeem`).

- `tomSecretsRealmDeviceTitle` (`realm-device`): the entry under `.tom-secrets`
  of a realm's primary that keeps the device's realm keys;
  `tomSecretsRealmPrimaryVault` (`primary.kdbx`): the primary's vault path on
  the server.
- `tomSecretsInvitationNormalCode(typed)` → `String?`: the code's normal form (8
  digits, or 4 identity words), null when it is no code.
- `tomSecretsInvitationAddress(link, [address])` → `Uri`: where the server is
  reached (`address` another address of it; `http` only on a loopback address);
  throws `TomSecretsInvitationException` for a tunnel link.
- `TomSecretsInvitationServer`: `address` (where it is reached: the server, or a
  tunnel proxy on the loopback address), `publicAddress` (the link's, or
  `tunnel+https://<relay>/<server>`), `identity`, `fingerprint`, `close()` (ends
  a tunnel's proxy); `TomSecretsInvitationServer.reached(address, publicAddress,
  identity, [proxy])` for an admission by files;
  `tomSecretsInvitationServer(link, {address})` →
  `Future<TomSecretsInvitationServer>`: `GET /v1/identity`, its fingerprint
  checked against the link's before anything else is sent (`service_impostor`).
- `TomSecretsRealmDeviceKeys`: `approver` (`TomSecretsApproverKey`), `slot`
  (`TomSecretsSlotKeyPair`); `generate()`, `fromSecretJson(json)`,
  `toSecretJson()` (the seeds and slot secret, kept only in the realm's
  primary), `enrolKeys()` (the public halves an enrolment sends),
  `approverSeeds` (the approver key's two 32-byte seeds, Ed25519 then ML-DSA-65,
  which a server realm's record keeps as `TomSecretsServerRealm.realmKey`).
- `TomSecretsInvitationCreate({realm, storage, repository, token})`: the first
  realm to create (`local`, or `github` with its repository and token);
  `toJson()`.
- `TomSecretsInvitationAdmission`: `server`, `device`, `keys`, `enrolled` (the
  server's answer), `client`, `realm`;
  `TomSecretsInvitationAdmission.byFile({server, device, keys, enrolled})` from
  an admission answer. The caller closes `server` after the realm's first write.
- `tomSecretsAdmitByInvitation({link, code, device, platform, create, address,
  server, timeout})` → `Future<TomSecretsInvitationAdmission>`: the server's key
  checked against the link, then the redemption over
  `wss://…/v1/invite/<invitation>` with new realm keys; throws
  `TomSecretsInvitationException`.
- `TomSecretsInvitedRealm`: `locator` (`tsm:<the link's
  address>/<client>/<realm>/primary.kdbx`), `version`, `blob`;
  `tomSecretsWriteInvitedPrimary(admission, {password, argon2})` →
  `Future<TomSecretsInvitedRealm>`: the realm's empty primary under `password`,
  keeping the device's realm keys, written with a signed write, then its first
  device list signed by the device as a client admin.
- `tomSecretsRealmDeviceKeysOf(file)` → `Future<TomSecretsRealmDeviceKeys?>`:
  the device keys kept in a realm's primary.
- `TomSecretsStoreClientException(kind, message, {reason, status})`: a refused
  store request (`service_impostor` when the server did not prove its key).
- `TomSecretsStoreClientSession`: `token`, `client`, `realm`, `device`, `key`
  (null for a slot key's session), `slotKeyId`, `readOnly` (a slot key's
  session), `signer` (the key that signs its writes; `denied`, reason
  `read_only`, for a slot key's session, before anything is sent).
- `TomSecretsHeadBook` (protocol.md 6.21): `fromJson(json)`, `toJson()`;
  `realmKeyOf(object)` (static, `server/client/realm`); `treeHeadOf(realmKey)`,
  `takeTreeHead(sth)`; `mineOf(realmKey)`, `takeMine(realmKey, leaf)`;
  `takeHead(realmKey, vault, head, {now})` → the split view a fork opens, or
  null; `raise(realmKey, vault, reason, heads, {now})`; `openSplitView(realmKey,
  vault)` (the vault's or the realm's), `openSplitViewOf(realmKey, vault)`
  (exactly that one); `latestHeads(realmKey)` (the device-signed heads of each
  vault's newest version: the gossip); `resolve(realmKey, vault)`; `splitViews`,
  `realmKeys`; **[D]** `restart(realmKey)` (the realm's book started again: its
  tree head, the heads seen and handed over and its split views forgotten, for a
  server restored from a vault's mirror, which begins a new head log).
- `TomSecretsSplitView`: `realmKey`, `vault` (`*` the whole realm), `reason`
  (`fork`, `inconsistent`, `missing`, `rolled_back`), `heads`, `raised`,
  `resolved`; `fromJson`, `toJson`; `toWire({required stores, held, realm})`
  (the split view as the `split_view` event and `status.splitViews` name it, in
  the device realm `realm` (default `default`): `stores` the device's stores of
  its server realm by vault path, `held` the revision of a store's copy).
- `TomSecretsStoreClient(address, identity, {origin, http})`: `origin` (the
  address the server signs challenges for, default `address`), `server` (the
  fingerprint); `getJson(url, {http})` (static); `open({client, realm, device,
  key})` → a session after the server signed a fresh challenge under its pinned
  key; `openWithSlotKey({client, realm, device, slot})` → a read-only session
  of a device listed with its slot key only (protocol.md 6.17 step 2: the
  token comes sealed to the slot key, `sealedToken`, and is opened with it; a
  plain `token` is refused, `malformed`, reason `sealed_token`); `write(session, {vault, bytes, version, previousBlob})` → the blob's
  SHA-256 (uploaded, then the signed write); `setDevices(session, {vault,
  devices, version})` (a device list signed by the session's device as a client
  admin); `lastTreeHead` (the head log's tree head the last `heads` answered);
  `logProof(session, {from, to, leaves})` (`store.log.proof`: the consistency
  path and audit paths); `putHeads(session, heads)` (`store.heads.put`);
  `signHead(session, {vault, version, blob})` (a `tsm-store-head-v1` signed with
  the session's key); `proveIdentity()` (the challenge alone, before an owner's
  first request); `postJson(url, body, {http})` (static).
  - **[D]** The realm's mode the last `heads` answered: `lastMode` (`direct`,
    `serverOnly`, `migrating`, or null before any) and `lastParallel` (whether
    devices may still reach the realm's repository directly, protocol.md 6.20).
  - **[D]** Lists (protocol.md 6.17): `deviceLists(session, {vault})` →
    `{admins, lists[]}`, the client's admin list and one vault's or every
    vault's device list (each `tsm-store-devices-v1` with its `version` and
    `devices`); `setAdmins(session, {required admins, required version})` (the
    client's admin list, signed by the session's device as a current client
    admin, `tsm-store-admins-v1`); `signDeviceList({client, realm, vault,
    device, key, devices, version})` (a vault's device list signed by the client
    admin `device`, for a realm created or adopted with it).
  - **[D]** Client-admin requests (`store.signed`, protocol.md 6.18), the
    server's identity proved once per client before anything is sent:
    `adminRequest({client, device, key, body})` (the signed request, answering
    the server's JSON); `realms({client, device, key})` (the realm names as the
    admin sees them); `realmList({client, device, key})` (each realm with its
    storage, mode, vault count, bytes, repository, and `parallel`, `adopted`,
    `outsideWrites` where they apply); `createRealm({client, realm, device, key,
    storage, repository, token, devices})` (a `local` realm, or a `github` realm
    in `repository` with `token`, checked by the server; answers the realms);
    `adoptRealm({client, realm, device, key, repository, token, devices})` →
    `({realms, heads})` (a direct-access repository adopted as the client's
    `github` realm without copying, protocol.md 6.20); `setServerOnly({client,
    realm, device, key, on})` (parallel access ended, or allowed again);
    `migrateRealm({client, realm, device, key, storage, repository, token,
    dryRun})` → the server's `store.migration` (`from`, `to`, `vaults`, `loss`
    and, after a move, `realms`; with `dryRun` only what is left behind).
  - **[D]** Enrollment (protocol.md 6.27): `enroll(request, {client, realm})` →
    `({id, state})` (`POST /v1/enroll`, after the server proved its key);
    `enrollStatus(id)` → `({state, groupKeys})` (`POST /v1/enroll/status`:
    `waiting`, `approved` with the group key file's locator, `refused`,
    `expired`); `enrollments(session)` (the requests waiting for a client
    admin's client: `{id, realm, request, received}` each);
    `enrollAnswer(session, id, {approve, groupKeys})` (approved with the group
    key file's locator, or refused).
  - **[D]** The realm's audit and pushes (protocol.md 6.17): `auditAck(session,
    upTo)` (this client admin's device holds the realm's audit up to `upTo`);
    `subscribe(session, {timeout})` → `TomSecretsStoreSubscription` (`GET
    /v1/store/subscribe`, a WebSocket of new heads, device lists, the device's
    revocation, alerts and, to a client admin, the audit); throws
    `TomSecretsStoreClientException` when refused or unreachable (the caller
    keeps its normal refresh).

- **An owner's client** (protocol.md 6.18, 6.26): `TomSecretsOwnerSigningKey`
  (`generate()`, `fromKeyFile(text)` — the file `tom_secrets_relay owner keygen`
  writes; a wrapped or mismatched key refused with `FormatException` —,
  `toKeyFile()`, `publicKey`, `fingerprint`, `words`, `sign(message, context)`,
  `dispose()`); `TomSecretsOwnerClient.lookUp(address, {http})` →
  `TomSecretsOwnerServerInfo` (`address`, `identity`, `fingerprint`, `words`,
  `owners`) from `GET /v1/identity`, to compare its words before pinning;
  `TomSecretsOwnerClient(server, key, {http})`: the server proves its pinned key
  over a fresh challenge before the first request; `send(request)` →
  `TomSecretsOwnerResult` (`answer`, `applied`, or the `proposal` it became);
  `clients()`, `realms({client})`, `invitations({client})`, `proposals()` →
  `(owners, proposals)`, `cosign(proposal)`, **[D]** `backups()` (the backup
  exports the server keeps, newest first, `owner.backups`, protocol.md 6.25:
  `{file, size, created, sealed}` each); `signRequest(key, server, request,
  {now})` and `cosignRequest(key, server, proposal)` (static: the envelopes).
  `TomSecretsWaitingOwnerRequest` (`id`, `request`, `op`, `signers`,
  `signerLabels`, `proposedBy`, `needed`, `threshold`, `created`, `expires`,
  `signedBy(fingerprint)`); `TomSecretsServerOwners` (`keys` of
  `TomSecretsServerOwnerKey(label, fingerprint)`, `threshold`,
  `labelOf(fingerprint)`); `tomSecretsOwnerRequestBytes(server, body, nonce,
  time)`, `tomSecretsOwnerRequestContext`, `tomSecretsOwnerReads`.

- **R3, the tunnel** (protocol.md 6.22): `TomSecretsTunnelProxy.open({relay,
  server, identity, timeout})` → a proxy on the loopback address (`address`,
  `publicAddress`, `identity`, `close()`) whose every connection is one stream
  through the relay's `/v1/tunnel/<server>`, the relay's `tunnel.server` checked
  against the server id (and the pinned identity key) before anything is sent,
  then the end-to-end handshake to the server link key;
  `TomSecretsTunnelUnavailable(message, {impostor})` when the relay refuses, the
  server is not connected or another server is named.
- **R4, a third-party tunnel** (protocol.md 6.22):
  `TomSecretsTunnelProxy.openE2e({host, server, identity, knownAs, timeout})` →
  the same proxy (`e2e` true) whose every connection is one WebSocket `/v1/e2e`
  at `host` carrying the end-to-end stream; the server key read from `GET
  /v1/server-key` there and used only when its identity key has the fingerprint
  `server` (and is `identity` when given) and the statement verifies under it
  (else `TomSecretsTunnelUnavailable`, `impostor`); `publicAddress` is
  `e2e+<knownAs or host>`. A `TomSecretsTsmLocator` with `e2e` reads
  `tsm:e2e+https://<host>/<client>/<realm>/<vault>` (`serverAddress`
  `e2e+https://<host>`).
- **R5, offline admission** (6.23): `TomSecretsInvitationFile.parse(text)`
  (`link`, `identity`, `serverKey`, `statement`: an invitation file whose
  identity key has the link's fingerprint and whose link key statement
  verifies); `tomSecretsWriteAdmissionRequest({invitation, code, device,
  platform, create, dataDirectory})` → `TomSecretsAdmissionRequestFile` (`name`
  `<invitation>.tsm-admission`, `text` the armoured `age` file to the link key,
  `pending` the pending file whose keys are sealed under a key from K);
  `tomSecretsPendingAdmissions(dataDirectory)` (the folder),
  `tomSecretsPendingAdmission(dataDirectory, invitation)`,
  `tomSecretsPendingInvitations(dataDirectory)`;
  `tomSecretsImportAdmissionAnswer({text, invitation, code, dataDirectory,
  address})` → `TomSecretsAdmissionImported` (`admission`, `locator`, `reach`):
  the answer opened with the slot key and checked (the pinned identity key's
  signature, the proof under K, the invitation and device), the server reached
  by `reach`; `tomSecretsForgetPendingAdmission(dataDirectory, invitation)`.
- The store client verifies a challenge over the address the server names
  (`address` of `store.challenged`), which must be the one it knows the server
  by (a tunnel's `tunnel+https://<relay>/<server>`, a third-party tunnel's
  `e2e+https://<host>`).

### TomSecretsServerRealm

**[D]** A repository adopted as a server's `github` realm.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsServerRealm({required repository, required address, required client, required realm, required serverIdentity, required realmDevice, required realmKey, serverOnly, adopted})` | const | `repository` (`owner/name`) served as `realm` of `client` by the tsm server at `address` (`https://<host>[:<port>]`, or `tunnel+https://<relay>/<server>`), whose identity key (base64) is `serverIdentity`; every device of the user opens it with the realm key `realmDevice` / `realmKey` (base64 seeds). |
| `TomSecretsServerRealm.fromJson(json)` | factory | From its JSON; throws `FormatException` for a record without its fields. |
| `repository` | `String` | `owner/name`. |
| `address` | `String` | The server's address. |
| `client` | `String` | The client on the server. |
| `realm` | `String` | The realm of `client`. |
| `serverIdentity` | `String` | The server's identity key (base64), pinned. |
| `realmDevice` | `String` | The realm key's device name. |
| `realmKey` | `String` | The realm key's seeds (base64). |
| `serverOnly` | `bool` | Whether only the server reaches the repository now. |
| `adopted` | `DateTime?` | When it was adopted. |
| `realmLocator` | `String` | `tsm:<address>/<client>/<realm>`: the realm's locator without a path. |
| `tsmLocatorFor(locator)` | `String?` | The `tsm:` locator the vault at `locator` is served under, or null when `locator` is no vault of this repository (another repository, another branch than the default, not a `github:` locator). |
| `withServerOnly(serverOnly)` | `TomSecretsServerRealm` | This record with `serverOnly` set. |
| `toJson()` | `Map<String, Object?>` | Its JSON (holding the realm key: kept protected). |

---

### TomSecretsServerRealms

**[D]** The adopted realms' records in the primary vault `file`: one entry per
repository in `.tom-secrets/server-realms`, the record's JSON its password.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsServerRealms(file)` | constructor | The records of `file`. |
| `file` | `KdbxFile` | The primary vault. |
| `list()` | `List<TomSecretsServerRealm>` | Every record; an entry that does not read is left out. |
| `of(repository)` | `TomSecretsServerRealm?` | The record of `repository` (`owner/name`), or null. |
| `put(record)` | `bool` | Keeps `record` (replacing the one of its repository); whether anything changed. |
| `remove(repository)` | `bool` | Removes the record of `repository`; whether there was one. |

---

### TomSecretsServerGroup

**[D]** A server group as the approvers record it: its `control` location (a
folder locator; null beside the primary), `layout`, whether its members are
`readOnly` servers, when and by whom it was created, and a move of its control
location in progress.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsServerGroup({required group, required created, required createdBy, control, layout, readOnly, store, movedFrom, followed})` | const | The group `group`. |
| `group` | `String` | Its id. |
| `control` | `String?` | The control location, or null (beside the primary). |
| `layout` | `TomSecretsServerLayout?` | The layout of the control location. |
| `readOnly` | `bool` | Whether its members write to no repository. |
| `store` | `TomSecretsEnrollStore?` | **[D]** The tsm server whose client admins take its machines' enrollment requests (`POST /v1/enroll`, protocol.md 6.27), or null. |
| `movedFrom` | `String?` | **[D]** While its control location moves (protocol.md 6.28): the group key file's old locator, where a pointer to the new one waits until every active member reported the new place; else null. |
| `followed` | `List<String>` | **[D]** The members that reported the new place of a move in progress. |
| `copyWith({control, layout, movedFrom, followed})` | `TomSecretsServerGroup` | This record with `control`, `layout`, `movedFrom` and `followed`. |
| `created` | `DateTime` | When it was created. |
| `createdBy` | `String` | The device that created it. |

---

### TomSecretsServerGroups

**[D]** The server groups of the primary vault `file`.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsServerGroups(file)` | constructor | The groups of `file`. |
| `file` | `KdbxFile` | The primary vault. |
| `list()` | `List<TomSecretsServerGroup>` | Every group, by id. |
| `of(group)` | `TomSecretsServerGroup?` | The group `group`, or null. |
| `put(record)` | `void` | Keeps `record` (replacing the group's). |
| `remove(group)` | `bool` | Removes the group `group`; whether there was one. |

---

### TomSecretsEnrollTokenKeys

**[D]** The proof keys of the enrollment tokens in the primary vault `file`
(`.tom-secrets/enroll-tokens`).

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsEnrollTokenKeys(file)` | constructor | The proof keys of `file`. |
| `file` | `KdbxFile` | The primary vault. |
| `list()` | `List<TomSecretsEnrollTokenKey>` | Every proof key. |
| `of(id)` | `TomSecretsEnrollTokenKey?` | The proof key of token `id`, or null. |
| `put(id, {required group, required proofKey, required expires})` | `void` | Keeps the proof key of token `id` of `group`, expiring `expires`. |
| `remove(id)` | `bool` | Removes the proof key of token `id` (used, or expired); whether there was one. |
| `prune(now)` | `int` | Removes the proof keys expired at `now`; how many. |

---

### TomSecretsGroupMember

**[D]** A member of a server group as its key file lists it (protocol.md 6.28):
the machine's `device` name, its service `identity` (the fingerprint), its
approver key (which signs only its own requests, waiting lists and audit heads),
its slot key (the file is sealed to it while it is `state` `active`), when and
by whom it was added, and the versions it reported.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsGroupMember({required device, required identity, required approverKey, required slotKey, required added, required addedBy, state, versions, token, byPolicy})` | const | The member `device`. |
| `device` | `String` | Its name. |
| `identity` | `String` | Its service identity's fingerprint (lower-case hex). |
| `approverKey` | `TomSecretsApproverPublicKey` | Its approver public key. |
| `slotKey` | `TomSecretsSlotPublicKey` | Its slot public key. |
| `added` | `DateTime` | When it was added. |
| `addedBy` | `String` | The approver device that added it. |
| `state` | `String` | `active`, `removed` or `compromised`: only an active member has a slot. |
| `versions` | `Map<String, Object?>` | The versions it runs (service, protocol, state). |
| `token` | `TomSecretsGroupMemberToken?` | **[D]** Its own GitHub token (`tsm-<device>`, protocol.md 6.28), sealed to its slot key alone, with its reach; null when it reads with the token its pairing or bundle gave. |
| `byPolicy` | `({String policy, String proof, String principal})?` | **[D]** How a policy admitted it (protocol.md 6.27), or null when a person did: the policy's id, the proof's kind and the platform principal it showed; only such a member is removed when it goes unseen. |
| `active` | `bool` | Whether the file is sealed to it. |
| `withState(state)` | `TomSecretsGroupMember` | This member in `state`. |
| `withToken(token)` | `TomSecretsGroupMember` | **[D]** This member with its own `token` (null: none). |
| `withVersions(versions)` | `TomSecretsGroupMember` | **[D]** This member reporting `versions` (protocol.md 6.32). |
| `toJson()` | `Map<String, Object?>` | The member as the file (and `groupMembers`) holds it. |
| `TomSecretsGroupMember.fromJson(j)` | factory | The member of `j`. |

---

### TomSecretsGroupMemberToken

**[D]** A group member's own GitHub token as the group key file keeps it
(protocol.md 6.28): the token itself in `sealed`, an `age` package to the
member's slot key alone (the other members and the approvers cannot read it),
and its reach in the clear for the reminders, the approvers' screens and the
compromise report.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsGroupMemberToken({required sealed, required set, expires, readOnly, writes, repositories})` | const | The token sealed in `sealed`, expiring at `expires`, that reached `repositories` when it was checked at `set`. |
| `sealed` | `Uint8List` | The token, sealed to the member's slot key. |
| `set` | `DateTime` | When it was set. |
| `expires` | `DateTime?` | When it expires, or null. |
| `readOnly` | `bool` | Whether it could not write when it was checked. |
| `writes` | `bool` | Whether it can write and was taken anyway for a read-only group. |
| `repositories` | `List<String>` | The repositories it reached when it was checked. |
| `reach()` | `Map<String, Object?>` | Its reach without the token, as `TomSecretsServerToken.reach` says it. |
| `reachToken()` | `TomSecretsServerToken` | Its reach as a `TomSecretsServerToken` whose token is empty (for the approvers' reminders and compromise report). |
| `toJson()` | `Map<String, Object?>` | The token as the member's record holds it. |
| `fromJson(json)` | `static TomSecretsGroupMemberToken?` | The token of `json`, or null when it is none. |
| `seal(token, {required slotKey, required set})` | `static Future<TomSecretsGroupMemberToken>` | `token` sealed to the member whose slot key is `slotKey`. |
| `open(pair)` | `Future<TomSecretsServerToken>` | The token, opened with the member's slot key pair `pair`. |

---

### TomSecretsEnrollTokenRecord

**[D]** An enrollment token as a group key file records it (protocol.md 6.27):
its `id`, when it `expires`, and the member that `used` it (null while it is
open). Its proof key is never in the file.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsEnrollTokenRecord({required id, required expires, used})` | const | The record of token `id`. |
| `id` | `String` | The token's id. |
| `expires` | `DateTime` | When it expires. |
| `used` | `String?` | The device that used it, or null. |
| `openAt(now)` | `bool` | Whether it may still enroll a machine at `now`. |
| `toJson()` | `Map<String, Object?>` | The record as the file holds it. |
| `TomSecretsEnrollTokenRecord.fromJson(j)` | factory | The record of `j`. |

---

### TomSecretsEnrollToken

An enrollment token `tsmenroll1.<group>.<id>.<secret>` (protocol.md 6.27):
`<id>` 10 random bytes in lower-case base32, `<secret>` 32 random bytes in
base64url without padding.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsEnrollToken({required group, required id, required secret})` | const | The token of `group` with `id` and `secret` (base64url). |
| `TomSecretsEnrollToken.generate(group, {random})` | factory | A new token of `group`. |
| `TomSecretsEnrollToken.parse(text)` | factory | The token of `text`. |
| `group` | `String` | The group it enrolls into. |
| `id` | `String` | Its id (what the group key file records). |
| `secret` | `String` | Its secret, base64url without padding. |
| `text` | `String` | The token's text. |
| `proofKey()` | `Uint8List` | Its proof key: HKDF-SHA-256 over the 32 secret bytes, salt `tsm-enroll-token-v1`, 32 bytes. |

---

### TomSecretsEnrollRequest

An enrollment request (protocol.md 6.27): the machine's public keys, signed by
its new approver key, with its proof.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `json` | `Map<String, Object?>` | The request as it travels (`enrollRequest`, common.json). |
| `make({required group, required device, required identity, required approver, required slotKey, required platform, required versions, required created, token, platformProof, random})` | `static Future<TomSecretsEnrollRequest>` | A request of `device` for `group`: `identity` its service identity public key, `approver` its new approver key (which signs it), `slotKey` its slot public key; with `token` the token's proof, with `platformProof` the platform proof it makes for the request's binding (E4, `tomSecretsMakePlatformProof`), else a proof of kind `none` (an approver checks the machine by its words). |
| `TomSecretsEnrollRequest.fromJson(json)` | factory | The request of `json` (its shape checked, not its signatures: see `selfSigned`). |
| `TomSecretsEnrollRequest.parse(text)` | factory | The request of the text `text` (a request file). |
| `group` | `String` | The group it asks to join. |
| `device` | `String` | The machine's name. |
| `identity` | `Uint8List` | The service identity public key. |
| `approverKey` | `TomSecretsApproverPublicKey` | The machine's approver public key. |
| `slotKey` | `TomSecretsSlotPublicKey` | The machine's slot public key. |
| `platform` | `String` | Its platform (`linux`, ...). |
| `versions` | `Map<String, Object?>` | The versions it runs. |
| `created` | `DateTime` | When it was made. |
| `proofKind` | `String` | Its proof's kind (`none`, `token`, ...). |
| `tokenId` | `String?` | The token id its proof names, or null. |
| `signedBytes` | `Uint8List` | Its signed bytes (protocol.md 9.4). |
| `binding` | `String` | The binding a platform proof carries: SHA-256 of the signed bytes, lower-case hex. |
| `id` | `String` | Its id: the first 32 hex digits of the binding (what an approver answers with `group.enroll.answer`). |
| `selfSigned()` | `Future<bool>` | Whether it carries its own approver key's signatures (both algorithms): the machine holds the key it names. |
| `tokenMacValid(proofKey)` | `bool` | Whether its token proof is the HMAC under `proofKey`. |
| `toText()` | `String` | The request file's text. |

---

### TomSecretsEnrollmentBundle

What a machine needs to join a group by E2 or E3 (protocol.md 6.27): the group,
where its key file is read (the control location's locator of
`hosts/groups/<group>.tsmx`), its approvers' public keys (the only keys it
trusts with the file: a public trust anchor, never a secret), and the relay
servers whose mailboxes its request goes to with their instance tokens. `tsm
groups bundle` writes it; the deployment gives it with the token
(`TSM_ENROLL_BUNDLE`), a person carries it for E2.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsEnrollmentBundle({required group, required keyFile, required approvers, relays, readToken, store, writable, realmUid})` | const | The bundle of `group`. |
| `group` | `String` | The group. |
| `realmUid` | `String?` | **[D]** The uid of the realm whose approvers run the group (protocol.md 6.15), or null for a legacy realm: the machine records it and checks its group key file in that realm. |
| `keyFile` | `String` | The locator of the group key file. |
| `approvers` | `List<TomSecretsEnrollApprover>` | The group's approvers. |
| `relays` | `List<({String relay, String token})>` | The relays (`tsm:<url>`) the request goes through, with their instance tokens. |
| `readToken` | `String?` | A read-only GitHub token for the control location, or null (a `file:` location, or a token the machine gets otherwise). |
| `store` | `TomSecretsEnrollStore?` | **[D]** The tsm server a request may be posted to, or null. |
| `writable` | `bool` | **[D]** Whether the group's members may write its control location: then a request may be written there (`enroll/<group>/<device>.json`). |
| `toJson()` | `Map<String, Object?>` | The bundle as its file holds it. |
| `TomSecretsEnrollmentBundle.fromJson(json)` | factory | The bundle of `json`. |
| `TomSecretsEnrollmentBundle.parse(text)` | factory | The bundle of the text `text`. |

---

### TomSecretsEnrollmentException

Why an enrollment token, request or bundle was not taken.

**Kind:** `final class` · **Implements:** `Exception`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsEnrollmentException(reason, message)` | const | A refusal: `reason` and `message`. |
| `reason` | `String` | `format` (no token, request or bundle), `signature` (the request does not carry its own key's signatures), `enroll_token` (an unknown, used, expired or wrong token), `group` (another group's). |
| `message` | `String` | What is wrong. |

---

### TomSecretsPlatformProofKind

The platform proof kinds (protocol.md 6.27).

**Kind:** `abstract final class`

| Member | Type | Description |
| --- | --- | --- |
| `awsSts` | const | A signed `sts:GetCallerIdentity` request. |
| `awsIid` | const | An EC2 instance identity document's PKCS#7 signature. |
| `gcp` | const | A Google identity token. |
| `azure` | const | An Azure Entra ID token: the pod's own identity under AKS workload identity, else the managed identity. |
| `kubernetes` | const | A Kubernetes projected service-account token. |
| `all` | const | Every kind. |
| `platformOf(kind)` | `static String?` | The platform of `kind` (`aws`, `gcp`, `azure`, `kubernetes`), or null for a kind that is none. |
| `gcpAudience(binding)` | `static String` | The audience a `gcp` token for `binding` carries. |
| `azureAudience` | const | The resource (audience) an `azure` token is requested for. |
| `kubernetesAudience` | const | The audience of a `kubernetes` token. |

---

### TomSecretsEnrollRule

**[D]** One rule of an enrollment policy: a `platform`, the identity values that
must all be equal (`match`) and the trust material its proofs need.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsEnrollRule({required platform, required match, proofs, regions, certificates, jwks})` | constructor | A rule for `platform` accepting the identities `match` names. |
| `knownValues` | `Map<String, Set<String>>` | The values a rule of each platform may name. |
| `requiredValues` | `Map<String, List<String>>` | The values a rule of each platform must name, so no rule accepts a whole cloud. |
| `platform` | `String` | `aws`, `gcp`, `azure` or `kubernetes`. |
| `match` | `Map<String, String>` | The identity values that must all be equal. |
| `proofs` | `List<String>` | For `aws`: the proofs taken (empty: both). |
| `regions` | `List<String>` | For `aws-sts`: the STS regions asked (empty: `us-east-1`). |
| `certificates` | `List<String>` | For `aws-iid`: AWS's PEM certificates for the accepted regions. |
| `jwks` | `Map<String, Object?>?` | For `kubernetes`: the cluster's key set, for an issuer that cannot be reached; null to discover it from the issuer. |
| `covers(kind)` | `bool` | Whether a proof of `kind` may be matched against this rule. |
| `matches(shows)` | `bool` | Whether every value of `match` is the one `shows` names. |
| `toJson()` | `Map<String, Object?>` | The rule as the policy holds it. |
| `TomSecretsEnrollRule.fromJson(json)` | factory | The rule of `json`. |
| `TomSecretsEnrollRule.parse(text)` | factory | A rule from its command-line form `<platform>:<name>=<value>,...` (e.g. `kubernetes:issuer=https://…,namespace=web`). |

---

### TomSecretsEnrollPolicy

**[D]** A group's enrollment policy, the signed object `tsm-enroll-policy-v1`
(protocol.md 6.27, 9.4).

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `json` | `Map<String, Object?>` | The policy as signed. |
| `rules` | `List<TomSecretsEnrollRule>` | Its rules. |
| `defaultStaleAfter` | `Duration` | How long a member enrolled by a policy may go unseen by default. |
| `minimumStaleAfter` | `Duration` | The shortest `staleAfter` a policy may name. |
| `id` | `String` | Its id. |
| `group` | `String` | The group it admits into. |
| `issuer` | `String` | The approver device that signed it. |
| `created` | `DateTime` | When it was made. |
| `expires` | `DateTime?` | When it ends, or null. |
| `tokens` | `String` | `approve` (a token's request waits for a person) or `auto`. |
| `agents` | `List<String>` | The approver key ids that may admit members under it. |
| `maxMembers` | `int` | The most active members the group may have. |
| `confirm` | `bool` | Whether an approver confirms each enrollment it covers. |
| `staleAfter` | `Duration` | How long a member enrolled by it may go unseen before it is removed. |
| `expiredAt(now)` | `bool` | Whether it has ended at `now`. |
| `defaultConfirm(rules, {autoscaling})` | `static bool` | The default of `confirm`: none for Kubernetes and autoscaling groups (instances come and go without a person), a person otherwise. |
| `sign({required group, required issuer, required signer, required rules, required maxMembers, required created, expires, tokens, agents, confirm, autoscaling, staleAfter, random, realm})` | `static Future<TomSecretsEnrollPolicy>` | A policy for `group` with `rules`, signed by `signer` as the approver device `issuer` at `created`. |
| `verify(json, trusted, {realm})` | `static Future<TomSecretsEnrollPolicy>` | The policy of `json`, signed by one of `trusted` (the approver keys the reader trusts as key file signers). |
| `fromJson(json)` | `static TomSecretsEnrollPolicy` | The policy of `json`, its shape checked, not its signatures. |

---

### TomSecretsPlatformProofs

**[D]** Verifies requests' platform proofs against a group's policy with
tom_core's verifiers. One per approver device: its `replayGuard` remembers the
proofs taken, so a replayed one is refused.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsPlatformProofs({httpClient, clock, replayGuard})` | constructor | The verifier: `httpClient` reaches STS and the key sets, `clock` reads the time. |
| `replayGuard` | `TomWorkloadReplayGuard` | The proofs taken. |
| `kubernetesLifetime` | `Duration` | The longest a `kubernetes` token may live. |
| `instanceWindow` | `Duration` | How long after its launch an instance may enroll by `aws-iid`. |
| `verify(request, policy)` | `Future<TomSecretsPlatformAdmission>` | `request`'s platform proof verified and matched against `policy`. |
| `verifyProof({required kind, required proof, required binding, required group, required policy})` | `Future<TomSecretsPlatformAdmission>` | **[D]** A platform `proof` of `kind` whose binding is `binding` (an enrollment request's, or a gateway session's, protocol.md 6.30) verified and matched against `policy` for `group`. |

---

### TomSecretsSyncDestination

Where a sync writes (`tsm sync --to <id>`).

**Kind:** `enum`

**Values:** `kubernetes`, `awsSecretsManager`, `awsSsm`, `gcpSecretManager`,
`azureKeyVault`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsSyncDestination(id, exceptionKind)` | const | The destination `id`, its exceptions' subjects of `exceptionKind`. |
| `id` | `String` | Its id: `tsm sync --to`, the field's suffix. |
| `exceptionKind` | `String` | The kind of its exceptions' subject. |
| `isCloud` | `bool` | Whether it is a cloud's secret store (no namespaces). |
| `field` | `KdbxKey` | The entry field naming the target. |
| `keysField` | `KdbxKey` | The entry field mapping its keys to the entry's fields. |
| `byId(id)` | `static TomSecretsSyncDestination?` | The destination of `id`, or `null`. |

---

### TomSecretsSyncTarget

Where an entry is synced: a Kubernetes Secret `namespace`/`name`, or a cloud
store's secret `name` (`namespace` empty); each key of `keys` holding the entry
field it names. A `single` target (a cloud store's without `.keys`) holds the
one value, not an object.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsSyncTarget({required namespace, required name, required keys, destination, single})` | const | A target. |
| `namespace` | `String` | The namespace (Kubernetes), else empty. |
| `name` | `String` | The Secret's (or the cloud secret's) name. |
| `keys` | `Map<String, String>` | Secret key to entry field, in order. |
| `destination` | `TomSecretsSyncDestination` | Where it is. |
| `single` | `bool` | Whether it holds the one value of `keys`, not an object of them. |
| `path` | `String` | `<namespace>/<name>`, or a cloud secret's name. |
| `parseFor(destination, target, {keys})` | `static TomSecretsSyncTarget` | The target of `target` at `destination` and `keys` (`key=Field,...`; default `value=Password`, which a cloud store holds as the one value); throws `FormatException` for a name or key the destination does not take. |
| `parse(target, {keys})` | `static TomSecretsSyncTarget` | The target of `target` (`<namespace>/<name>`) and `keys` (`key=Field,...`, default `value=Password`); throws `FormatException` for a namespace, name or key Kubernetes does not take. |

---

### TomSecretsSyncItem

One Secret of a plan: `entry` of a vault of `development` kind (or not) synced
into `target`; `reference` the entry's path reference, `uuidReference` its
`<store>/~<uuid>` reference.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsSyncItem({required entry, required target, required reference, required uuidReference, required development})` | const | An item. |
| `entry` | `TomSecretsIndexedEntry` | The entry. |
| `target` | `TomSecretsSyncTarget` | Its Secret. |
| `reference` | `String` | Its path reference (`<store>/<group>/.../<title>`). |
| `uuidReference` | `String` | Its UUID reference (`<store>/~<uuid>`). |
| `development` | `bool` | Whether it is in a `development` vault (no exception needed). |
| `version` | `String` | Its version: the entry's last modification. |

---

### TomSecretsSyncRefusal

An entry asking to be synced that is not: `reason` `production` (no exception),
`invalid` (its fields cannot be read), `duplicate` (another entry names the same
Secret).

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsSyncRefusal({required reference, required reason, target, message})` | const | A refusal. |
| `reference` | `String` | The entry's reference. |
| `reason` | `String` | Why. |
| `target` | `String?` | The Secret it named, when it could be read. |
| `message` | `String?` | What was wrong, for `invalid`. |
| `toJson()` | `Map<String, Object?>` | As JSON. |

---

### TomSecretsSyncPlan

A sync plan: the Secrets to write (`items`), the entries refused.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsSyncPlan({required items, required refused})` | const | A plan. |
| `items` | `List<TomSecretsSyncItem>` | The Secrets to write, each named once. |
| `refused` | `List<TomSecretsSyncRefusal>` | The entries refused. |

---

### TomSecretsStoreSubscription

**[D]** A device's subscription to its realm (protocol.md 6.17): the server's
messages as `events` (`store.subscribed` first, then `store.push` with `kind`
head, deleted, devices, admins, revoked, session_ended, alert or audit); the
keepalive `ping` is dropped. Ends when the server closes it (`closeCode` 4401:
revoked or the session ended) or the connection is lost.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `session` | `TomSecretsStoreClientSession` | The session it was opened with. |
| `events` | `Stream<Map<String, Object?>>` | The server's messages, until the subscription ends. |
| `closeCode` | `int?` | Why the server closed it (4401: revoked or the session ended), or null. |
| `ack(upTo)` | `void` | Tells the server this client admin's device holds the realm's audit up to `upTo`. |
| `close()` | `Future<void>` | Ends it. |

---

## Global Functions and Constants

### Constants

| Constant | Type | Description |
| --- | --- | --- |
| `tomSecretsRelayPairFolder` | `String` | **[C]** The folder of a repository's pairing rendezvous: `relay/pair`. |
| `tomSecretsRelayStaleAfter` | `Duration` | **[C]** How old a pairing folder may get before the next host deletes it: one hour. |
| `tomSecretsLinkIdPattern` | `RegExp` | **[C]** What a link id (and a channel id) is: 8–128 of `A-Z a-z 0-9 _ -`. |
| `tomSecretsLinkKeyMigration` | `Duration` | How long a device's previous approval-link key stays in use for the hosts its new key has not reached yet. |
| `tomSecretsDecisions` | `List<String>` | The decisions a prompt or a token carries. |
| `tomSecretsPromptDecisions` | `List<String>` | The decisions a prompt is answered with: `tomSecretsDecisions` and `confirm` (a grant that confirms each use). |
| `tomSecretsLinkProtocolName` | `String` | The protocol name hashed into the handshake. |
| `tomSecretsAdminLinkProtocolName` | `String` | The Noise protocol name of the admin link: the approval link's pattern and ciphers, its own name, so neither handshake completes as the other. |
| `tomSecretsRemotePairFrame` | `String` | The first frame of a connection that pairs with the service by code (`tsm-remote-pair-v1`). |
| `tomSecretsRemoteAdminFrame` | `String` | The first frame of a connection that opens the admin link (`tsm-remote-admin-v1`). |
| `tomSecretsRemoteAdminPurpose` | `String` | The purpose a remote-admin pairing names in its `hello` (`remote-admin`). |
| `tomSecretsGrantLifetime` | `Duration` | How long a grant holds from when it is signed (protocol.md 7.3, 365 days): it names its end as `expires`. |
| `tomSecretsGrantRenewWithin` | `Duration` | A grant still used this close to its end (30 days) is signed again for another `tomSecretsGrantLifetime` by the host it applies to. |
| `tomSecretsPairingVersion` | `int` | The pairing protocol's version (each side's first message carries it). |
| `tomSecretsPairingProtocol` | `TomPairingProtocol` | tsm's pairing in `tom_secure_link`: the hybrid labels of `tsm-pair` (SPAKE2's associated data `tsm-pair-v1`, the code salt `tsm-pair-code-v1`, the channel, session and confirmation labels) at version 1. |
| `tomSecretsPairingServerRole` | `String` | The receiving side's role pairing as a server (`server`, its `hello`'s `role`), bound into its SPAKE2 identity. |
| `tomSecretsPairingWindow` | `Duration` | How long the giving side's pairing window stays open. |
| `tomSecretsDevicesGroup` | `String` | The subgroup of the product group holding the device records. |
| `tomSecretsSharedVaultKeysFormat` | `String` | The format of a recipients file's plaintext: `tsm-shared-vault-keys/1`. |
| `tomSecretsRecipientsSuffix` | `String` | The suffix of a recipients file, after the vault's name: `.keys.age`. |
| `tomSecretsRotationsGroup` | `String` | The subgroup of the product group holding the rotation records: `rotations`. |
| `tomSecretsRotationPeriod` | `Duration` | The default migration period of a rotation: 14 days (DP-85). |
| `tomSecretsRotateTag` | `String` | **[C]** The tag of an entry marked for rotation: `rotate`. |
| `tomSecretsShareFormat` | `String` | The `format` of a share's JSON document: `tsm.share`. |
| `tomSecretsShareVersion` | `int` | The version of the share's JSON document this code writes: 2 (it reads 1 and 2). |
| `tomSecretsShareExtension` | `String` | The extension of a share saved as a file: `.tsmshare`. |
| `tomSecretsQrCapacity` | `int` | The most characters a QR code holds (version 40, level L, byte mode): 2953. |
| `tomSecretsInboxFolder` | `String` | The folder beside a shared vault holding the members' inboxes: `inbox`. |
| `tomSecretsInboxExpiry` | `Duration` | How long a package stays in an inbox before any member's sync deletes it: 30 days. |
| `tomSecretsWormholeAppId` | `String` | **[C]** The application id the app binds a magic-wormhole server with: `tomsecrets.app/pair/v1`, its own, so its traffic never meets the `wormhole` tools'. |
| `tomSecretsWormholePublicServer` | `String` | **[C]** The magic-wormhole project's public mailbox server: `wormhole:ws://relay.magic-wormhole.io:4000/v1`. |
| `tomSecretsWormholeLifetime` | `Duration` | **[C]** How long a hosted pairing waits on a magic-wormhole server for the other side: 10 minutes (DP-180). |
| `tomSecretsWormholeHostPhase` | `String` | **[C]** The phase of the hosting side's first message, which tells the joining side a pairing waits: `host`. |
| `tomSecretsWormholeClosePhase` | `String` | **[C]** The phase of the last message a side adds when it closes: `close`. |
| `tomSecretsWaitingFolder` | `String` | `waiting`: the folder beside the primary vault the waiting requests go to. |
| `tomSecretsWaitingMaxRequests` | `int` | At most this many requests are published per host (32; the oldest are left out). |
| `tomSecretsWaitingMaxBytes` | `int` | At most this many bytes of JSON are published per host (64 KiB). |
| `tomSecretsHostKeysFolder` | `String` | `hosts`: the folder beside the primary vault the servers' key files go to. |
| `tomSecretsHostKeysMaxVaults` | `int` | At most this many vaults and removals in one key file (256). |
| `tomSecretsHostKeysMaxGrants` | `int` | At most this many grants, revocations and approval records in one key file (4,096). |
| `tomSecretsHostKeysMaxApprovers` | `int` | At most this many approvers in one key file (64). |
| `tomSecretsHostKeysMaxConfigBytes` | `int` | At most this many bytes of the shared configuration (64 KiB). |
| `tomSecretsHostKeysMaxBytes` | `int` | At most this many bytes of the signed object's JSON (4 MiB). |
| `tomSecretsGroupIdPattern` | `RegExp` | A server group's id (`groupId`, common.json): 3 to 32 of `a-z 0-9 -`, starting with a letter or digit. |
| `tomSecretsEnrollTokenSalt` | `String` | The salt of an enrollment token's proof key. |
| `tomSecretsEnrollTokenMaxTtl` | `Duration` | An enrollment token's longest life (protocol.md 6.27: 1,440 minutes). |
| `tomSecretsGroupPinPattern` | `RegExp` | **[D]** A pinned state as a group's pin holds it: the file's SHA-256, and the folder's when the folder is pinned too. |
| `tomSecretsSyncKubernetesField` | `KdbxKey` | The entry field naming the Secret an entry is synced into. |
| `tomSecretsSyncKubernetesKeysField` | `KdbxKey` | The entry field mapping the Secret's keys to the entry's fields. |
| `tomSecretsSyncExceptionKind` | `String` | The grant subject kind of a sync exception: `k8s-sync <cluster>/<namespace>`. |
| `tomSecretsCloudSyncExceptionKind` | `String` | The grant subject kind of a cloud sync exception: `cloud-sync <store>/<name>`. |
| `tomSecretsServerGroupsGroup` | `String` | The group below the product group the server groups go to. |
| `tomSecretsEnrollTokensGroup` | `String` | The group below the product group the tokens' proof keys go to. |
| `tomSecretsServerRealmsGroup` | `String` | The group below the product group the adopted realms' records go to. |
| `tomSecretsServerRealmsIndexHandle` | `String` | **[D]** The keychain handle of the list of the repositories (or server realms) a device keeps a record of (`tomSecretsServerRealmHandle`), a JSON list. |
| `tomSecretsServerReachFile` | `String` | **[D]** The file in a data directory naming the addresses its tsm servers are reached at when not at their public addresses (protocol.md 6.22 R2): `{<public address>: <address>}`. No secret. |

### Functions

| Function | Signature | Description |
| --- | --- | --- |
| `tomSecretsLinkRealmPrologue` | `Uint8List? tomSecretsLinkRealmPrologue(String? realm)` | **[D]** The bytes the approval link's handshake hashes after the static keys in the realm `realm` (a uid, protocol.md 6.15, 9.7): `lps("tsm-realm:" + uid)`; null for a legacy realm. |
| `tomSecretsClientTokenId` | `String tomSecretsClientTokenId(String hash)` | A client token's id: the first 16 bytes, in lower-case hex, of its `hash`; the approving device derives it from the token, and the host checks the grant's `exe-token <path> <tokenId>` against the token it is sent. |
| `tomSecretsClientTokenHash` | `String tomSecretsClientTokenHash(List<int> token)` | A client token's hash: SHA-256(lps("tsm-client-token-v1") \|\| token), hex. |
| `tomSecretsRequestDigest` | `Uint8List tomSecretsRequestDigest(Map<String, Object?> identity, List<String> refs)` | The request digest (9.5): what the waiting request is, from the identity's `kind`, `exe`, `interpreter`, `script`, `cwd`, `uid` and `args` and the references in canonical form. |
| `tomSecretsApprovalCode` | `String tomSecretsApprovalCode(String host, String approvalId, Map<String, Object?> identity, List<String> refs)` | The approval code (9.5): the first ten base32 characters of SHA-256(lps("tsm-approval-code-v1") \|\| lps(host) \|\| lps(approvalId) \|\| requestDigest). |
| `tomSecretsCodeToken` | `String tomSecretsCodeToken(List<int> tokenKey, String host, String code, String decision)` | The token a trusted device computes for `code` shown on `host` (9.6): base32 of the first 16 bytes of HMAC-SHA256(tokenKey, lps("tsm-code-token-v1") \|\| lps(host) \|\| lps(code) \|\| lps(decision)). |
| `tomSecretsNormalizeCode` | `String tomSecretsNormalizeCode(String text)` | A token or code as typed: upper case, without spaces. |
| `tomSecretsApprovalCodes` | `TomApprovalCodes` | tsm's approval codes in `tom_secure_link`: codes under `tsm-approval-code-v1`, tokens under `tsm-code-token-v1` carrying one of `tomSecretsDecisions`. |
| `tomSecretsRedeemToken` | `TomApprovalMatch? tomSecretsRedeemToken(String token, Iterable<String> codes, Iterable<List<int>> tokenKeys, String host)` | The request `token` answers among the `codes` waiting on `host`, under one of `tokenKeys`; null when it matches nothing or is malformed. Every candidate is compared in constant time. |
| `tomSecretsGivePairing` | `Future<TomSecretsPairingGiven> tomSecretsGivePairing(TomLinkChannel channel, {required TomSecretsPairingCode code, required String device, required Future<TomSecretsPairingBundle?> Function(String receiver) bundleFor, Duration timeout = const Duration(seconds: 30), BigInt? y})` | The giving side of a pairing over `channel`: it showed `code`; `device` is its name. |
| `tomSecretsAdminLinkKey` | `Uint8List tomSecretsAdminLinkKey(List<int> handshakeHash)` | The admin key of a session with `handshakeHash`: what the admin protocol's `auth` proves and its bundle key is derived from. |
| `tomSecretsRemoteSocket` | `Future<Socket> tomSecretsRemoteSocket(String host, int port, Duration timeout)` | A TCP connection to a service's `remoteAdmin` listener at `host`:`port` whose write errors end the channel instead of escaping (a service that refused the connection resets it). Throws `TomSecretsLinkException` when it cannot be made within `timeout`. |
| `tomSecretsGiveRemoteAdminPairing` | `Future<TomSecretsRemoteAdminDevicePaired> tomSecretsGiveRemoteAdminPairing(TomLinkChannel channel, TomLinkFrameReader frames, {required TomSecretsPairingCode code, required String service, required Uint8List identityKey, required TomLinkPublicKey linkKey, Duration timeout = const Duration(seconds: 30)})` | The service's side of a remote-admin pairing over `channel`, whose first frame (`tomSecretsRemotePairFrame`) `frames` has read: the user of `tsm remote pair` holds `code`; `service` is the service's name. After the code and the session key stand, the app device sends its admin link key and gets `identityKey` and `linkKey`. Throws `TomSecretsPairingException`; a wrong code fails at the key confirmation. |
| `tomSecretsReceiveRemoteAdminPairing` | `Future<TomSecretsRemoteAdminServicePaired> tomSecretsReceiveRemoteAdminPairing(TomLinkChannel channel, {required TomSecretsPairingCode code, required String device, required TomLinkPublicKey linkKey, Duration timeout = const Duration(seconds: 30)})` | The app's side of a remote-admin pairing over `channel` (nothing sent yet): the user typed `code`; `device` is this app device's name and `linkKey` its admin link key. Throws `TomSecretsPairingException`. |
| `tomSecretsReceiveRemoteAdminPairingAt` | `Future<TomSecretsRemoteAdminServicePaired> tomSecretsReceiveRemoteAdminPairingAt(String host, int port, {required TomSecretsPairingCode code, required String device, required TomLinkPublicKey linkKey, Duration timeout = const Duration(seconds: 30)})` | `tomSecretsReceiveRemoteAdminPairing` over a new TCP connection to `host`:`port` (the address `tsm remote pair` printed). A connection that cannot be made throws `TomSecretsPairingException` (`closed`). |
| `tomSecretsReceivePairing` | `Future<TomSecretsPairingReceived> tomSecretsReceivePairing(TomLinkChannel channel, {required TomSecretsPairingCode code, required String device, String? platform, required Future<TomSecretsPairingPeerKeys> Function(String giver, TomSecretsPairingBundle bundle) keysFor, Duration timeout = const Duration(minutes: 5), BigInt? x})` | The receiving side of a pairing over `channel`: the user typed `code`; `device` is its name. Its `done` answer names this device's `platform` (default: the one it runs on), which the giving side records in its device record. |
| `tomSecretsIsPairingAddress` | `bool tomSecretsIsPairingAddress(InternetAddress address)` | Whether `address` is a LAN or VPN address a pairing window may listen on: a private IPv4 address (10/8, which the fleet's VPN uses, 172.16/12, 192.168/16) or an IPv6 unique local address (fc00::/7); never a public, loopback or wildcard address. |
| `tomSecretsPairingAddresses` | `Future<List<InternetAddress>> tomSecretsPairingAddresses()` | This machine's LAN and VPN addresses (`tomSecretsIsPairingAddress`). |
| `tomSecretsReceivePairingAt` | `Future<TomSecretsPairingReceived> tomSecretsReceivePairingAt(String address, int port, {required TomSecretsPairingCode code, required String device, required Future<TomSecretsPairingPeerKeys> Function(String giver, TomSecretsPairingBundle bundle) keysFor, Duration connectTimeout = const Duration(seconds: 10)})` | The receiving side connecting to a pairing window at `address`:`port` (`tomSecretsReceivePairing` over TCP). Throws `TomSecretsPairingException` (`closed` when nothing answers there). |
| `tomSecretsReceivePairingVia` | `Future<TomSecretsPairingReceived> tomSecretsReceivePairingVia(TomSecretsRelay relay, {required TomSecretsPairingCode code, required String device, required Future<TomSecretsPairingPeerKeys> Function(String giver, TomSecretsPairingBundle bundle) keysFor, Duration timeout = const Duration(minutes: 5)})` | **[C]** The receiving side through a relay: joins the pairing hosted under the code's number and runs `tomSecretsReceivePairing` over the channel. Throws `TomSecretsRelayException` naming the relay when it fails. |
| `tomSecretsRelayProofVersion` | `const String` | **[C]** The first word of tsm's relay proof texts, `tsm-relay-proof-v1`. |
| `tomSecretsRelayProofToken` | `String? tomSecretsRelayProofToken(String text, {required String relay, required String recipient})` | **[C]** The token of a relay proof's `text` (`tsm-relay-proof-v1 <relay> <recipient> <token>`) when it names the relay reached at the authority `relay` and the mailbox `recipient`, else null. |
| `tomSecretsHashcashStamp` | `String tomSecretsHashcashStamp(int bits, String resource, {DateTime? now, Random? random})` | **[C]** A Hashcash v1 stamp of `bits` for `resource` (the mailbox protocol's `submit-permissions`): `1:<bits>:<YYMMDD>:<resource>::<rand>:<counter>`, whose SHA-1 starts with `bits` zero bits; a resource holding a colon throws `ArgumentError`. |
| `tomSecretsHashcashBits` | `int tomSecretsHashcashBits(String stamp)` | **[C]** How many leading zero bits the SHA-1 of `stamp` has. |
| `tomSecretsRelayFor` | `TomSecretsRelay tomSecretsRelayFor(TomSecretsRelayId id, {String? token, String device = 'tsm', String? githubApi})` | **[C]** The relay `id` names, built for this device: GitHub with this machine's GitHub `token` (required), the relay server with its instance `token` (optional), a magic-wormhole mailbox server as it is (`TomSecretsWormholeRelay`, pairing only). |
| `tomSecretsRelayNeedsToken` | `bool tomSecretsRelayNeedsToken(TomSecretsRelayId id)` | **[C]** Whether pairing through `id` needs a token of this machine's own (GitHub's repository token; a relay server's instance token is not needed to pair). |
| `tomSecretsNewLinkId` | `String tomSecretsNewLinkId()` | **[C]** A new link id: 16 random bytes (128 bits) in base64url without padding. |
| `tomSecretsPairingLink` | `({String relay, String linkId})? tomSecretsPairingLink(TomSecretsPairingPeerKeys giver, TomSecretsPairingPeerKeys receiver)` | **[C]** The relay link two sides of a pairing agree on: the giving side's relay and link id when it names them, else the receiving side's; null when neither names one. |
| `tomSecretsLinkChannelId` | `String tomSecretsLinkChannelId(String linkId, {required bool hostIsGiver})` | **[C]** The channel on the relay of the link whose host is the giving side (`<linkId>-g`) or the receiving side (`<linkId>-r`). |
| `tomSecretsIsLinkRelay` | `bool tomSecretsIsLinkRelay(String relay)` | **[C]** Whether `relay` names a relay server that carries a link (`tsm:<url>`). |
| `tomSecretsServerPairingProblem` | `String? tomSecretsServerPairingProblem(TomSecretsPairingBundle bundle, {required String device, Set<String> ownTokens = const {}})` | Why a server's bundle cannot set up the server `device` in server mode, or null: no vault in it, the key file `hosts/<device>.tsmx`, a token for its repository, the giver's approver key. |
| `tomSecretsPairingSetupProblem` | `String? tomSecretsPairingSetupProblem(TomSecretsPairingBundle bundle, {Set<String> ownTokens = const {}})` | Why a bundle cannot set a machine up, or null when it can: the primary must be in it, with its token when it is in a GitHub repository (in the bundle, or one this machine holds itself for one of `ownTokens`). |
| `tomSecretsReceivePairingForSetup` | `Future<TomSecretsPairingReceipt> tomSecretsReceivePairingForSetup({String? address, int? port, TomSecretsRelay? relay, Map<String, String> ownTokens = const {}, required TomSecretsPairingCode code, required String device, String? linkAddress, String? linkRelay, DateTime? now, Duration connectTimeout = const Duration(seconds: 10)})` | Receives a pairing for a machine being set up as `device`: connects to the giving machine's window at `address`:`port` with `code` — or, with `relay`, joins the pairing hosted there (`ownTokens`: this machine's own GitHub tokens, by `owner/name`) — answers with the public keys of fresh trust material (made `now`) and `linkAddress`, where this machine's approval link will listen (the giver records it and opens the link), and refuses a bundle it cannot be set up from (`tomSecretsPairingSetupProblem`); **[C]** `linkRelay`, a relay server the approval link may also go through, goes with a fresh link id; a `linkAddress` that is no approval link, or a `linkRelay` that is no relay server, throws `ArgumentError`. |
| `tomSecretsParsePairingAddress` | `(String host, int port) tomSecretsParsePairingAddress(String text)` | Splits `host:port` (an IPv6 address in brackets: `[fd00::1]:47900`) as the giving machine's Pairing screen shows it. Throws `FormatException`. |
| `tomSecretsSharingGroupOf` | `KdbxGroup? tomSecretsSharingGroupOf(KdbxFile file, {bool create = false})` | The `tsm.sharing` group at the root of `file`, made when `create`. |
| `tomSecretsMemberKeyEntries` | `List<KdbxEntry> tomSecretsMemberKeyEntries(KdbxFile file)` | The `member-key` entries of `file`, the newest first. |
| `tomSecretsMemberKeyOf` | `Future<TomSecretsMemberKey> tomSecretsMemberKeyOf(KdbxEntry entry)` | The member key an entry holds (its identity in `Password`). |
| `tomSecretsMemberKeyRecipientOf` | `TomSecretsAgeRecipient? tomSecretsMemberKeyRecipientOf(KdbxEntry entry)` | The public key a `member-key` or `member` entry names (`tsm.recipient`), read without the identity; null when absent or unreadable. |
| `tomSecretsAddMemberKey` | `KdbxEntry tomSecretsAddMemberKey(KdbxFile file, TomSecretsMemberKey key, {String title = 'Member key'})` | Writes `key` into `file` as a new `member-key` entry in `tsm.sharing`: the identity protected in `Password`, the recipient and fingerprint beside it. |
| `tomSecretsMembers` | `List<TomSecretsMember> tomSecretsMembers(KdbxFile file)` | The members of `file` whose entry holds a readable recipient, by name. |
| `tomSecretsAddMember` | `Future<TomSecretsMember> tomSecretsAddMember(KdbxFile file, {required String name, required TomSecretsAgeRecipient recipient, String? signingKey, DateTime? checked})` | Adds `recipient` to the directory as a `member` entry named `name` with its `signingKey` id, after `TomSecretsAgeRecipient.check`; a member the directory holds without a signing key takes `signingKey` (its check cleared, then set from `checked`); refuses a recipient the directory holds otherwise (`duplicate`) and the user's own key (`ownKey`). |
| `tomSecretsMarkMemberChecked` | `void tomSecretsMarkMemberChecked(KdbxEntry entry, DateTime when)` | Records that the user compared the fingerprint of `entry` with its owner on `when` (its date, `tsm.checked`); the entry as it was goes to its history. |
| `tomSecretsMemberSigningKey` | `Future<TomSecretsApproverKey> tomSecretsMemberSigningKey(TomSecretsMemberKey key)` | The signing key of a member key (Ed25519 and ML-DSA-65), derived from its seed with HKDF-SHA-256; nothing more is stored. |
| `tomSecretsSigningKeyId` | `String tomSecretsSigningKeyId(TomSecretsApproverPublicKey key)` | A signing key's id: base32 of SHA-256(Ed25519 public \|\| ML-DSA-65 public), 52 characters. |
| `tomSecretsMemberCardFingerprint` | `String tomSecretsMemberCardFingerprint(TomSecretsAgeRecipient recipient, String signingKeyId)` | The fingerprint of a published member key with a signing key: base32 SHA-256 of the recipient, a line feed and the signing key id; comparing it checks both. |
| `tomSecretsShortFingerprint` | `String tomSecretsShortFingerprint(String fingerprint)` | The first 20 characters of `fingerprint` in groups of four, as people compare it. |
| `tomSecretsMemberCard` | `String tomSecretsMemberCard(TomSecretsAgeRecipient recipient, {required String name, required String signingKeyId, DateTime? created})` | The published key file: `age`'s recipients-file format with comments naming the owner, the fingerprint and the signing key (`# signing-key: <id>`). |
| `tomSecretsReadMemberCards` | `List<TomSecretsReceivedMemberCard> tomSecretsReadMemberCards(String text)` | The public keys of a published key file with their names and signing key ids (null in an older file without one). |
| `tomSecretsOwnSigningKeyOf` | `String? tomSecretsOwnSigningKeyOf(KdbxEntry entry)` | The signing key id recorded on the user's own `member-key` entry, or null. |
| `tomSecretsRecordOwnSigningKey` | `Future<String> tomSecretsRecordOwnSigningKey(KdbxEntry entry, TomSecretsMemberKey key)` | Writes the signing key id of `key` onto its `member-key` entry when absent, and answers it. |
| `tomSecretsCheckSharedVaultMembers` | `void tomSecretsCheckSharedVaultMembers(List<TomSecretsSharedVaultMember> members)` | Checks `members` for a recipients file: at least one, each with a hybrid key, none twice. |
| `tomSecretsWriteRecipientsFile` | `Future<Uint8List> tomSecretsWriteRecipientsFile(TomSecretsSharedVaultKeys keys)` | The recipients file of `keys`: its JSON encrypted with `age` to every member's recipient. |
| `tomSecretsReadRecipientsFile` | `Future<TomSecretsSharedVaultKeys> tomSecretsReadRecipientsFile(Uint8List file, TomSecretsMemberKey memberKey)` | The keys of the recipients file `file`, opened with `memberKey`; throws `TomSecretsSharedVaultException` (`notAMember`, `malformed`) or `TomSecretsAgeException` for a broken file. |
| `tomSecretsRecipientsFileName` | `String tomSecretsRecipientsFileName(String fileName)` | The recipients file beside the vault file `fileName` (`team.kdbx`, `team.kdbx.tsmx` → `team.keys.age`). |
| `tomSecretsNewSharedVault` | `KdbxFile tomSecretsNewSharedVault(String name, TomSecretsSharedVaultKeys keys, {String? purpose, KdbxArgon2 argon2 = tomSecretsDefaultArgon2})` | A new shared vault `name` (kind `shared`) opened by `keys`' key file alone. |
| `tomSecretsKeyId` | `String tomSecretsKeyId(List<int> bytes)` | The key id of `bytes` (a key file's, a repository key's): the first 8 bytes of their SHA-256 in hex. |
| `tomSecretsRepositoryOf` | `String tomSecretsRepositoryOf(String locator)` | **[C]** The repository a vault's locator lies in (`github:<owner>/<repo>`, or the folder of a `file:` vault): the target of a repository key's rotation. |
| `tomSecretsPrepareGuidedRotation` | `TomSecretsRotation tomSecretsPrepareGuidedRotation(KdbxFile primary, {required String primaryStore, required String primaryLocation, required String? primaryOuterKey, required String store, required bool newKeyFile, required bool newRepositoryKey, required List<int>? oldKeyFile, required String? oldOuterKey, required String by, required DateTime now, Uint8List? keyFile, String? outerKey})` | **[C]** Prepares the guided rotation of `store` in `primary` (step 1): the record started (the lock), the new key file and/or repository key (`keyFile`, `outerKey`, else generated) written as its next keys (the primary's own into `.tom-secrets/next-keys`). Several vaults of one repository take one repository key: prepare the primary last. The caller saves the primary. |
| `tomSecretsTagsOf` | `List<String> tomSecretsTagsOf(KdbxEntry entry)` | **[C]** An entry's tags. |
| `tomSecretsMarkForRotation` | `void tomSecretsMarkForRotation(KdbxEntry entry, DateTime today)` | **[C]** Marks `entry` for rotation: the tag `rotate` (once) and expiring `today`. |
| `tomSecretsServedFromAudit` | `({List<TomSecretsServedSecret> served, List<TomSecretsLiveDerived> derived}) tomSecretsServedFromAudit(Iterable<Map<String, Object?>> records, {required DateTime now})` | **[C]** What a device's audit records show it served (`allowed`, `allowed:source`; not ssh-agent signatures), newest last time first, and the derived credentials still live at `now`. |
| `tomSecretsTakeNextKeys` | `bool tomSecretsTakeNextKeys(KdbxFile file, {required String device, required DateTime now, Iterable<String> primaryKeyIds = const []})` | **[C]** A device taking the keys of the guided rotations running in the primary `file`: the ids of the new keys it holds (the vaults' next and, while a rotation runs, current keys, and `primaryKeyIds`) go into its device record, and it leaves every rotation's `pending` whose new key it holds. Whether the primary changed. |
| `tomSecretsTakeServerKeys` | `bool tomSecretsTakeServerKeys(KdbxFile file, {required String server, required List<TomSecretsVaultKeys> served, required DateTime now})` | **[C]** What a server in server mode holds, recorded by its approver once it wrote `served` into its key file: the ids of those keys, current and next, added to the server's device record, and the server leaves every running rotation's `pending` whose new key it now holds or which is none of its business (a vault or repository it does not serve, a member key). Whether the primary changed. |
| `tomSecretsShareOf` | `TomSecretsShare tomSecretsShareOf(List<KdbxEntry> entries, {TomSecretsShareSender? from, DateTime? now})` | The share of `entries`: every field but the product's other `tsm.*` fields and overlay fields, the tags, attachments and expiry. |
| `tomSecretsImportShare` | `List<KdbxEntry> tomSecretsImportShare(KdbxFile file, KdbxGroup group, TomSecretsShare share)` | The entries of `share` added to `group` of `file` as new entries (new UUIDs); a field a share does not carry is kept as `(imported) <name>`. |
| `tomSecretsShareCarries` | `bool tomSecretsShareCarries(String name)` | Whether a share carries the field `name`: every field but the product's reserved ones, of which only the entry's type and `tsm.key` travel. |
| `tomSecretsWriteShare` | `Future<Uint8List> tomSecretsWriteShare(TomSecretsShare share, {List<TomSecretsAgeRecipient>? recipients, String? passphrase, int workFactor = tomSecretsAgeDefaultWorkFactor, TomSecretsApproverKey? signer})` | `share` as an `age` file to `recipients` (all hybrid or all classical) or under `passphrase`, exactly one, naming the recipients' member ids in `to` and signed by `signer` when given; throws `TomSecretsShareException` (`protection`) else. |
| `tomSecretsShareRefused` | `bool tomSecretsShareRefused(TomSecretsShareTrust trust)` | Whether a share of `trust` is refused (`wrongSigningKey`, `badSignature`). |
| `tomSecretsShareTrust` | `({TomSecretsShareTrust trust, TomSecretsMember? member}) tomSecretsShareTrust(TomSecretsShare share, {required List<TomSecretsMember> members, required Set<String> ownIds})` | How far `share` can be trusted, given the user's `members` and `ownIds` (their member keys' member ids), with the member it names when one of `members` does. |
| `tomSecretsReadShare` | `Future<TomSecretsShare> tomSecretsReadShare(List<int> bytes, Iterable<TomSecretsAgeIdentity> identities)` | The share in `bytes` (a `.tsmshare` file or the armoured text), opened with the first of `identities` that fits; throws `TomSecretsAgeException` or `TomSecretsShareException`. |
| `tomSecretsLooksLikeShare` | `bool tomSecretsLooksLikeShare(String text)` | Whether `text` (pasted, scanned) holds an armoured `age` file. |
| `tomSecretsShareFitsQr` | `bool tomSecretsShareFitsQr(List<int> file)` | Whether the share `file` fits a QR code as armoured text (`tomSecretsQrCapacity`). |
| `tomSecretsIsInboxMember` | `bool tomSecretsIsInboxMember(String id)` | Whether `id` is a member id an inbox folder may be named by (a member key's fingerprint). |
| `tomSecretsIsInboxName` | `bool tomSecretsIsInboxName(String name)` | Whether `name` is a package name, `<YYYY-MM-DD>-<16 hex>.age`. |
| `tomSecretsInboxPath` | `String tomSecretsInboxPath(String memberId, String name)` | The path of the package `name` in the inbox of `memberId`, relative to the shared vault's folder: `inbox/<member>/<name>`; `ArgumentError` for another member id or name. |
| `tomSecretsNewInboxName` | `String tomSecretsNewInboxName({DateTime? now})` | A new package name: the UTC date at `now` and 16 random hex digits. |
| `tomSecretsInboxDate` | `DateTime? tomSecretsInboxDate(String name)` | The day a package named `name` was put in (UTC), or null for another name. |
| `tomSecretsInboxExpired` | `bool tomSecretsInboxExpired(String name, DateTime now)` | Whether the package `name` was put in more than 30 days before `now`; a file that is no package is never expired. |
| `tomSecretsWaitingPath` | `String tomSecretsWaitingPath(String host)` | The file of a host's waiting requests beside the primary vault, `waiting/<host>.tsmx`; throws `ArgumentError` for a host name that is no single path segment. |
| `tomSecretsSealWaiting` | `Future<Uint8List> tomSecretsSealWaiting({required String host, required List<Map<String, Object?>> requests, required DateTime published, required TomSecretsApproverKey signer, required List<TomSecretsSlotPublicKey> readers})` | The file of a host's waiting requests: signed with its own approver key and encrypted as a format-2 outer file to the readers' slot keys (its approvers' and its own); kept within the limits, oldest left out first. |
| `tomSecretsOpenWaiting` | `Future<TomSecretsWaitingList> tomSecretsOpenWaiting(Uint8List file, {required String host, required TomSecretsSlotKeyPair secret, required TomSecretsApproverPublicKey hostKey})` | A host's waiting requests from its file, opened with this device's slot secret and taken only when the host's approver key signed them; throws `TomSecretsWaitingException`. |
| `tomSecretsSignWaiting` | `Future<Map<String, Object?>> tomSecretsSignWaiting({required String host, required List<Map<String, Object?>> requests, required DateTime published, required TomSecretsApproverKey signer})` | The signed object `tsm-waiting-v1` of a host's waiting requests (within the limits): what the waiting file seals and what a read-only server puts into its approvers' relay mailboxes. |
| `tomSecretsVerifyWaiting` | `Future<TomSecretsWaitingList> tomSecretsVerifyWaiting(Map<String, Object?> object, {required String host, required TomSecretsApproverPublicKey hostKey})` | A host's waiting requests from the signed object, taken only when its approver key signed it; throws `TomSecretsWaitingException`. |
| `tomSecretsSignedObjectKey` | `String tomSecretsSignedObjectKey(TomSecretsSignedKind kind, Map<String, Object?> o)` | The key a grant store keeps `o` under: a grant's id, `revoke <grantId>`, `approval <code>`, `keychange <newKeyId>`. |
| `tomSecretsSignedKindOf` | `TomSecretsSignedKind? tomSecretsSignedKindOf(Map<String, Object?> o)` | The kind of a signed object by its members (`code`, `grantId`, `oldKeyId`, `subject`), or null. |
| `tomSecretsHostKeysPath` | `String tomSecretsHostKeysPath(String host)` | A server's key file beside the primary vault, `hosts/<host>.tsmx`; throws `ArgumentError` for a host name that is no single path segment. |
| `tomSecretsHostKeysKeyChanges` | `Future<List<Map<String, Object?>>> tomSecretsHostKeysKeyChanges(Uint8List file, {required String host, required TomSecretsSlotKeyPair secret})` | The key-change statements a key file of `host` carries, read with the slot `secret` without checking who signed the file (an approver that rotated its key signs with the new one); each is checked on its own before anything is taken. Empty when the file does not open or holds none. |
| `tomSecretsSealHostKeys` | `Future<({Uint8List file, TomSecretsHostKeys keys})> tomSecretsSealHostKeys(TomSecretsHostKeys content, {required String writer, required TomSecretsApproverKey signer, required TomSecretsSlotPublicKey serverSlot, required DateTime written})` | The key file of `content`: its version raised by one, signed by the approver `writer` (`tsm-hostkeys-v1`) and encrypted as a format-2 outer file to the server's slot key and every approver's, the path bound in; throws `TomSecretsHostKeysException` (`too_large`). Answers the file and the content as written. |
| `tomSecretsOpenHostKeys` | `Future<TomSecretsHostKeys> tomSecretsOpenHostKeys(Uint8List file, {required String host, required TomSecretsSlotKeyPair secret, required Iterable<TomSecretsApproverPublicKey> trusted, int versionSeen = 0})` | A server's key file opened with this device's slot secret, taken only when one of the `trusted` approver keys (the reader's own records, never the file's list) signed it, it names `host` and it is not older than `versionSeen`; throws `TomSecretsHostKeysException`. |
| `tomSecretsMergeHostKeys` | `TomSecretsHostKeys tomSecretsMergeHostKeys(TomSecretsHostKeys a, TomSecretsHostKeys b)` | Two writers' key files of one host merged: per vault the entry or removal of the higher version; grants, revocations and approval records together, a revoked grant left out, a grant written twice by its later expiry; approvers together; the newer file's configuration and version. Throws `ArgumentError` for two hosts. |
| `tomSecretsEnrollShows` | `Map<String, String> tomSecretsEnrollShows(String kind, TomWorkloadIdentity identity, {String? issuer})` | **[D]** What a verified platform proof shows, by the names a rule matches (protocol.md 6.27): `aws` `account`, `arn`, `role`, `userId`, `instanceId`, `region`; `gcp` `project`, `serviceAccount`, `instance`, `zone`; `azure` `tenant`, `principal`, `subscription`, `resourceGroup`, `resourceId`; `kubernetes` `issuer`, `namespace`, `serviceAccount`, `pod`, `podUid`. |
| `tomSecretsMakePlatformProof` | `Future<Map<String, Object?>> tomSecretsMakePlatformProof(String kind, String binding, {Map<String, String> environment = const {}, http.Client? httpClient, Future<String> Function(String path)? readFile, DateTime Function()? clock})` | **[D]** The machine's side of E4: the platform proof of `kind` for the request whose binding is `binding`, made from what the machine's platform gives it. `environment` names the platform's endpoints and files (`AWS_*`, `AZURE_CLIENT_ID`, `GCE_METADATA_HOST`, `TSM_ENROLL_AWS_REGION`, `TSM_ENROLL_TOKEN_PATH`); `httpClient` reaches them. Throws `TomSecretsEnrollmentException` (`platform`). |
| `tomSecretsEnrollProofKey` | `Uint8List tomSecretsEnrollProofKey(String secret)` | The proof key of a token's `secret` (base64url). |
| `tomSecretsGroupHost` | `String tomSecretsGroupHost(String group)` | The grant host of a group: a grant whose host is it holds on every member (protocol.md 6.28). |
| `tomSecretsGroupOfHost` | `String? tomSecretsGroupOfHost(String host)` | The group a grant host names (`group:<group>`), or null. |
| `tomSecretsEnrollFilePath` | `String tomSecretsEnrollFilePath(String group, String device)` | The path of `device`'s request in a group's control location (a writable group, protocol.md 6.27): `enroll/<group>/<device>.json`. |
| `tomSecretsGroupOfKeyFile` | `String? tomSecretsGroupOfKeyFile(String locator)` | The group whose key file `locator` names (`…/hosts/groups/<group>.tsmx`), or null. |
| `tomSecretsGroupKeysPath` | `String tomSecretsGroupKeysPath(String group)` | The key file of `group` in its control location (protocol.md 6.28). |
| `tomSecretsSealGroupKeys` | `Future<({Uint8List file, TomSecretsHostKeys keys})> tomSecretsSealGroupKeys(TomSecretsHostKeys content, {required String writer, required TomSecretsApproverKey signer, required DateTime written, int? stateVersion, String? realm})` | **[D]** The key file of a server group (protocol.md 6.28) of `content` sealed by the approver `writer` with its approver key `signer`: the version raised by one, the signed object `tsm-groupkeys-v1`, sealed to every active member's slot key and every approver's, the path `hosts/groups/<group>.tsmx` bound in, `written` then, in the format `stateVersion` (default `TomSecretsHostKeys.writeStateVersion`, what every member reads; protocol.md 6.31). Throws `TomSecretsHostKeysException` (`too_large`), `ArgumentError` for a file with no slot to seal to. |
| `tomSecretsGroupMembersObject` | `Map<String, Object?> tomSecretsGroupMembersObject({required String group, required int version, required List<TomSecretsGroupMember> members, required List<String> approvers, required DateTime written, required String writer})` | **[D]** The unsigned `tsm-groupmembers-v1` object (protocol.md 6.28): the group's `members` as `{device, identity, state}`, the approver key ids that may sign it, its `version` (the key file's), when and by whom it was `written`. |
| `tomSecretsOpenGroupKeys` | `Future<TomSecretsHostKeys> tomSecretsOpenGroupKeys(Uint8List file, {required String group, required TomSecretsSlotKeyPair secret, required Iterable<TomSecretsApproverPublicKey> trusted, int versionSeen = 0, String? realm})` | **[D]** The key file of the server group `group` from its `file`, opened with this device's slot `secret` (a member's, or an approver's), taken only when one of `trusted` (the approver keys the reader recorded: a member its enrollment's or pairing's, never the file's own list) signed it, and not older than `versionSeen`. Throws `TomSecretsHostKeysException`. |
| `tomSecretsGroupPinEntries` | `Map<String, Map<String, Object?>> tomSecretsGroupPinEntries(List<Map<String, Object?>> pins)` | **[D]** A group's pins (protocol.md 6.31) by grant id: of several entries of one grant the newest (`at`) wins. Entries without a grant id (a signer's, kept as they are) are left out. |
| `tomSecretsGroupPinState` | `String? tomSecretsGroupPinState(Map<String, Object?>? entry)` | **[D]** The state of a group's pin `entry`, or null (none, or removed). |
| `tomSecretsSetGroupPin` | `List<Map<String, Object?>> tomSecretsSetGroupPin(List<Map<String, Object?>> pins, String grantId, String? state, {required String by, required DateTime at})` | **[D]** `pins` with the pin of grant `grantId` set to `state` (null: removed, kept as an entry so a merge does not bring it back) by `by` at `at`; one entry per grant. |
| `tomSecretsSetNextPin` | `List<Map<String, Object?>> tomSecretsSetNextPin(List<Map<String, Object?>> pins, String grantId, String? next, {required String by, required DateTime at})` | **[D]** `pins` with the next version of grant `grantId` set to `next` (null: none) by `by` at `at`; the grant's pin (or its removal) kept. |
| `tomSecretsKubernetesSyncPlan` | `TomSecretsSyncPlan tomSecretsKubernetesSyncPlan({required List<TomSecretsStore> stores, required Set<String> namespaces, required bool Function(String namespace, String reference, String uuidReference) exception})` | The plan of a sync into `namespaces` over `stores`: every entry whose `tsm.sync.kubernetes` names a Secret in one of them. An entry outside a `development` vault is planned only when `exception` holds for its reference (path or UUID) and namespace; else refused `production`. Two entries naming the same Secret are both refused (`duplicate`). |
| `tomSecretsSyncPlan` | `TomSecretsSyncPlan tomSecretsSyncPlan({required List<TomSecretsStore> stores, required TomSecretsSyncDestination destination, Set<String> namespaces = const {}, required bool Function(String namespace, String reference, String uuidReference) exception})` | The plan of a sync to `destination` over `stores`: every entry whose `tsm.sync.<destination>` names a target there (for Kubernetes, in one of `namespaces`). An entry outside a `development` vault is planned only when `exception` holds for its reference (path or UUID) and its namespace (empty for a cloud store); else refused `production`. Two entries naming the same target are both refused (`duplicate`). |
| `tomSecretsIsSyncException` | `bool tomSecretsIsSyncException({required String subject, required String secret, required String decision, required DateTime? expires, required String cluster, required String namespace, required String reference, required String uuidReference, required DateTime now})` | Whether a grant (its `subject`, `secret`, `decision` and `expires`) is a sync exception for `reference` / `uuidReference` (canonical) into `namespace` of `cluster` at `now`: subject `k8s-sync <cluster>/<namespace>`, the one secret named exactly (never `all` or a whole store), `allow`, not yet expired. |
| `tomSecretsSyncExceptionSubject` | `String tomSecretsSyncExceptionSubject(TomSecretsSyncDestination destination, String scope, {String namespace = ''})` | The subject a sync exception to `destination` names: for Kubernetes `k8s-sync <scope>/<namespace>` (`scope` the cluster), for a cloud store `cloud-sync <store>/<scope>` (`scope` the store's name). |
| `tomSecretsIsSyncExceptionFor` | `bool tomSecretsIsSyncExceptionFor({required String subject, required String secret, required String decision, required DateTime? expires, required String expectedSubject, required String reference, required String uuidReference, required DateTime now})` | Whether a grant is a sync exception whose subject is `expectedSubject` (as `tomSecretsSyncExceptionSubject` writes it) for `reference` / `uuidReference` at `now`: the one secret named exactly, `allow`, not yet expired. |
| `tomSecretsIsSyncExceptionSubject` | `bool tomSecretsIsSyncExceptionSubject(String subject)` | Whether `subject` is a sync exception's subject: `k8s-sync <cluster>/<namespace>` or `cloud-sync <store>/<name>`. |
| `tomSecretsIsTsmVaultPath` | `bool tomSecretsIsTsmVaultPath(String path)` | **[D]** Whether `path` is a vault path of a tsm server's realm (protocol.md 6.16): segments of `[A-Za-z0-9._-]`, none `.` or `..`, at most 255 bytes in all. |
| `tomSecretsProductChild` | `KdbxGroup? tomSecretsProductChild(KdbxFile file, String name, {bool create = false})` | The group `name` below the primary vault `file`'s `.tom-secrets`, or null; with `create` made when missing. |
| `tomSecretsServerRealmHandle` | `String tomSecretsServerRealmHandle(String repository)` | The keychain handle of the record a device that uses the server keeps for `repository` (`owner/name`). |

### Typedefs

| Typedef | Definition | Description |
| --- | --- | --- |
| `TomSecretsPlatformAdmission` | `({String kind, TomSecretsEnrollRule rule, TomWorkloadIdentity identity, Map<String, String> shows})` | **[D]** A platform proof verified and matched: the `rule` that admits it, the `identity` it established and what it `shows`. |
| `TomSecretsEnrollApprover` | `({String device, TomSecretsApproverPublicKey approverKey, TomSecretsSlotPublicKey slotKey})` | One approver of a group as a machine records it from its enrollment bundle: its approver key verifies the group key file, its slot key names its relay mailbox. |
| `TomSecretsEnrollStore` | `({Uri server, Uint8List identity, String client, String realm})` | **[D]** The tsm server an enrollment request may be posted to (`POST /v1/enroll`, protocol.md 6.27): its address, pinned identity key, and the client and realm whose admins answer it. |
| `TomSecretsEnrollTokenKey` | `({String id, String group, Uint8List proofKey, DateTime expires})` | **[D]** An enrollment token's proof key as the approvers keep it. |
