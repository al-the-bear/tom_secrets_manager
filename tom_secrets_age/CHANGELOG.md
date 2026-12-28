# Changelog

## 0.5.6

- `TomSecretsWorkloadLabels.releaseImages` (`tsm-release-v2`): a release
  statement naming further digests (an image release's `images`, protocol.md
  6.31) is signed with them, so none can be added after signing; its
  signed members are those of `tsm-release-v1`, then `images`.

## 0.5.5

- Realm uids (protocol.md 6.15): `tomSecretsNewRealmUid` (16 random bytes,
  base32 lower case, 26 characters), `tomSecretsRealmUidPattern`, and
  `tomSecretsInRealm`, which puts `lps("tsm-realm:" + uid)` after
  `lps(L)`. The realm-bound objects (`tomSecretsRealmBoundLabels`: grants,
  revocations, approval records, key-change statements, device changes,
  waiting requests, server key files, security profiles, audit heads,
  group key files, enrollment policies) take `realm` when signed
  (`signObject`, `tomSecretsSignWorkload`, `tomSecretsSignedBytes`,
  `tomSecretsWorkloadSignedBytes`) and checked (`tomSecretsAcceptedBy`,
  `tomSecretsAcceptKeyChange`, `tomSecretsWorkloadSignedBy`): an object of
  one realm fails in another and in a legacy realm. Without a realm the
  bytes are as before. The store's objects, shares, enrollment requests,
  group member statements and release statements carry no realm.

## 0.5.4

- **[D]** The network gateway's session (protocol.md 6.30):
  `tomSecretsGatewayBinding` (the binding a function's platform proof
  carries), `tomSecretsGatewaySessionBytes` (what the member signs, the
  served TLS certificate's hash included) and
  `tomSecretsCheckGatewaySession` (a function's check against the group's
  approver keys: the member statement, the member's signature, the
  certificate, the expiry; `TomSecretsGatewaySessionException`).

## 0.5.3

- **[D]** The enrollment policy (`tsm-enroll-policy-v1`, protocol.md 9.4)
  signs `confirm` and `staleAfter` after `maxMembers`.

## 0.5.2

- The group key file (`tsm-groupkeys-v1`) signs `moved` (protocol.md
  9.4). A key file signed before a field was added is accepted in that
  older form only while it holds none of the added fields
  (`tsm-hostkeys-v1` before `server` and `moved`, `tsm-groupkeys-v1`
  before `moved`): 0.5.1 said such a file verified as it was, which was
  not so, since every listed field is signed, an absent one as empty.

## 0.5.1

- **[D]** The workload documents (protocol.md 6.27, 6.28, 9.4):
  `TomSecretsWorkloadLabels` (the enrollment request, the enrollment
  policy, the group member list, the group key file, the release
  statement), `tomSecretsWorkloadSignedBytes`, `tomSecretsSignWorkload`
  and `tomSecretsWorkloadSignedBy`, checked against the protocol's
  `workloads.json` vectors.
- `tsm-hostkeys-v1` signs `server` and `moved` as protocol.md 9.4 lists
  them (absent members sign as empty, so a key file without them still
  verifies).

## 0.5.0

- A realm's store audit (protocol.md 6.17): the record hash
  (`tomSecretsStoreAuditHash`, canonical JSON without `hash`), the head the
  server's identity key signs (`tomSecretsStoreAuditHeadBytes`, context
  `tsm-store-audithead-v1`, `tomSecretsStoreAuditHeadSignedBy`), the events
  (`TomSecretsStoreAuditEvents`) and the check of a batch against what a
  device held (`tomSecretsCheckStoreAudit`: gap, reordered, changed,
  bad head).

## 0.4.0

- Built on the framework's packages, every format unchanged (the protocol's
  invitation, admission, signature and tunnel vectors pass):
  - HKDF and the constant-time compare from `tom_crypto` (`TomHkdf`,
    `tomConstantTimeBytesEquals`); `tomSecretsHkdf` is removed;
  - SPAKE2, the hybrid handshake's sealed frames, the invitation and
    admission cores, the Noise NK tunnel stream and the signed objects
    from `tom_secure_link` under tsm's labels
    (`tomSecretsInvitationProtocol`, `tomSecretsAdmission`,
    `tomSecretsTunnelProtocolName`, `tomSecretsSignedType`);
    `TomSecretsSpake2`, `TomSecretsHandshakeBox`, the `tomSecretsHandshake*`
    helpers, `tomSecretsHmacSha256`, `tomSecretsLp`, `tomSecretsLps`,
    `tomSecretsLpList`, `tomSecretsCanonicalJson` and
    `tomSecretsMemberText` are removed (`tom_secure_link`'s `tomLp`,
    `tomLps`, `tomLpList`, `tomCanonicalJson`, `tomHmacSha256`).
- `TomSecretsHandshakeChannel`, `TomSecretsInvitationDecision` and
  `TomSecretsInvitationHolder` are `tom_secure_link`'s
  `TomHandshakeFrames`, `TomInvitationDecision` and `TomInvitationHolder`.
- A tunnel session that is closed while nobody listens to its plaintext
  ends at once.

## 0.3.2

- The head log (protocol.md 6.21): the RFC 6962 Merkle tree over the
  signed heads and write records (`tomSecretsLeafHash`,
  `tomSecretsNodeHash`, `tomSecretsMerkleRoot`, `tomSecretsHeadLeaf`), its
  audit and consistency paths (`tomSecretsInclusionPath`,
  `tomSecretsConsistencyProof`), their verification as RFC 9162 states it
  (`tomSecretsVerifyInclusion`, `tomSecretsVerifyConsistency`), and the
  tree head `tsm-store-sth-v1` (`tomSecretsTreeHeadBytes`,
  `tomSecretsTreeHeadSignedBy`).

## 0.3.1

- Tunnels (protocol.md 6.22): the server link key
  (`TomSecretsServerLinkKey`, its statement signed by the identity key),
  the end-to-end stream (Noise NK with ML-KEM-768,
  `TomSecretsTunnelSession`), the tunnel's registration and its
  multiplexed messages.
- Offline admission (6.23): the proof key, the signed bytes and proofs of
  the request and the answer, a request signed by the device's new
  approver key.

## 0.3.0

- A new minor version for 0.x: `tom_secrets_core` 0.2.84 and earlier
  define `TomSecretsSpake2` themselves, so they need `^0.2.0`.
- SPAKE2 (RFC 9382, P256-SHA256-HKDF-HMAC) moves here from
  `tom_secrets_core`, its associated data a parameter (`aad`):
  `TomSecretsSpake2`, `TomSecretsSpake2Keys`, `tomSecretsSpake2Order`,
  `tomSecretsBigEndian`.
- The handshake pieces a pairing and an invitation share:
  `TomSecretsHandshakeBox` (sealed frames with role counters),
  `tomSecretsHandshakeKey`, `tomSecretsHandshakeTranscriptHash`,
  `tomSecretsHandshakeSessionKey`, `tomSecretsHmacSha256`,
  `tomSecretsConstantTimeEqual`.
- Invitations (protocol.md 6.19): `TomSecretsInvitationLink` (parsed and
  written), `tomSecretsInvitationCode` (the code's normal form),
  `tomSecretsInvitationNewCode` / `NewId` / `NewSecret`,
  `tomSecretsInvitationW`, and the redemption on both sides over any
  transport: `tomSecretsInvitationRedeem` (the device) and
  `tomSecretsInvitationServe` with a `TomSecretsInvitationHolder` (the
  server).

## 0.2.0

- A new minor version for 0.x: the names below were exported by
  `tom_secrets_core` 0.2.83 and earlier, so those versions cannot take
  this one (they need `^0.1.0`).
- The signed objects of protocol.md section 9 move here from
  `tom_secrets_core` (which re-exports this package, so its users see the
  same names): the length-prefixed encoding, approver keys and their ids,
  signature lists, grants, revocations and key changes. The relay server
  verifies device signatures with them without linking the vault format.
- The tsm server's store objects (protocol.md 6.17, 9.4):
  `TomSecretsStoreLabels`, `tomSecretsStoreFields`,
  `tomSecretsStoreSignedBytes`, `tomSecretsSignStoreObject`,
  `tomSecretsStoreSignedBy`; documents with object members signed as
  canonical JSON (`tomSecretsCanonicalJson`,
  `tomSecretsDocumentSignedBytes`).

## 0.1.2

- `TomSecretsMemberKey.fromSeed`: the key of a 32-byte X-Wing seed, so a
  device's slot key opens its relay mailbox (tom_secrets_manager
  tsm_next0c: read-only servers send their waiting requests and audit
  there).

## 0.1.1

- The scrypt work factor is capped at 20 (1 GiB of memory) for reading and
  writing, not 22 (4 GiB): a passphrase file from a stranger cannot make
  the reader take 4 GiB (tsm_vuln6). The product writes 18, as `age`.

## 0.1.0

- The `age` v1 format (hybrid `mlkem768x25519`, classical `X25519`,
  passphrase `scrypt`, the armour), the member keys and HKDF-SHA-256, taken
  out of `tom_secrets_core` so a program can use them without the vault
  format (the relay server's recipient proof).
