# Changelog

## 0.6.34

- **[D]** The Sigstore check (`tomSecretsVerifyCosign`) reads the
  certificates, walks the chain and verifies ECDSA with tom_crypto 1.17's
  `TomX509Certificate`, `TomX509Chain` and `TomEcdsa` (strict DER; an
  intermediate must be a CA allowed to sign certificates; an unprocessed
  critical extension fails the chain). It keeps what is Sigstore's: the
  trust root's windows, Fulcio's OIDC issuer extensions and the Rekor
  entry.

## 0.6.33

- **[D]** E4's `azure` proof (protocol.md 6.27) is the pod's own identity's
  token under AKS workload identity (`AZURE_FEDERATED_TOKEN_FILE`,
  `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`), else the managed identity's. A
  token without `xms_mirid` (no managed identity's) is admitted only by a
  rule naming its `principal`, never by a rule of the tenant alone.

## 0.6.32

- **[D]** A server group's security profile (protocol.md 6.12, 6.28): a
  group's key file holds a statement for the group's host
  (`group:<group>`) beside a member's own (`withSecurityProfile` replaces
  only the statement of the same device);
  `TomSecretsHostKeys.hostSecurityProfile` verifies the file's statement
  for its own host against the approvers it lists, and
  `tomSecretsServerSecurityProfile` gives a member its own statement, else
  the group's.

## 0.6.31

- **[D]** File keys (protocol.md 5.7): `tomSecretsMatchFileLogins`, the
  logins naming a file by its key (the rule `file`: the key exactly, never
  a page), and `tomSecretsRekeyFileEntry`, a file key moved in an entry's
  URL fields.

## 0.6.30

- **[D]** A shared vault on a tsm server gets a new key of its own there
  when a member is removed (`TomSecretsSharedVaultKeys.withoutMember`) and
  when its keys rotate (`rotated`); the service replaces the old key by it
  in the vault's device list as it saves the re-keyed vault, so a removed
  member's old key is refused for the vault and the files beside it.

## 0.6.29

- **[D]** Slot key sessions of the store client (protocol.md 6.17 step
  2): `TomSecretsStoreClient.openWithSlotKey` opens a read-only session of
  a device listed with its slot key only (a server-mode host): the
  `store.auth` names the slot key's id, the token comes sealed to the slot
  key (`sealedToken`) and is opened with it, and an answer with a plain
  `token` is refused (`malformed`, reason `sealed_token`).
  `TomSecretsStoreClientSession` gains `slotKeyId`, `readOnly` and
  `signer`; its `key` is null for a slot key's session, whose writes are
  refused (`denied`, reason `read_only`) before anything is sent.

## 0.6.28

- **[D]** Environment profiles (protocol.md 5.9): the entry type
  `env-profile` and its definition in `tsm.profile`
  (`TomSecretsEnvProfile`: variables with their delivery `env`, `file` or
  `pipe`, dimensions required, limited or defaulted, includes, a
  description), and `tomSecretsResolveProfile`, which resolves a profile
  into its plan without reading a value: the dimension rules, the
  profile's own overlay, its includes (a cycle refused), each variable
  once, each reference resolving; `tomSecretsProfileDigest`, what a
  `tsm-env` grant names.

## 0.6.27

- **[D]** A confidential VM's evidence, its collateral, what its approvers
  expect and the fake platforms moved into `tom_secrets_attestation`
  0.1.0, which this package re-exports with the same names
  (`package:tom_secrets_core/confidential_testing.dart` re-exports its
  `testing.dart`): the tsm server releases a confidential server's slot
  key with the same checks without reaching the vault format.

## 0.6.26

- **[D]** Confidential VMs under Azure's paravisor (security.md, A
  confidential VM (M2); protocol.md 6.11): the platforms `azure-snp` and
  `azure-tdx`; `TomSecretsAzureHclReport` (the vTPM's HCL report: its
  hardware report, runtime data and attestation key),
  `TomSecretsTpmQuote` (a TPM 2.0 quote, RSASSA-PKCS1-v1_5) and
  `tomSecretsCheckAzureEvidence` (the hardware report vouching for the
  runtime data, the vTPM quote under its attestation key and its PCRs).
  Azure states name the vTPM's PCRs (`pcr<n>`), with or without the
  paravisor's measurement (`tomSecretsConfidentialStateFits`); release
  statements of `azure-snp` and `azure-tdx`; the binding on Azure is the
  quote's qualifying data, SHA-256 of the release's 64 bytes. Collateral
  is checked as for the hardware. Tested with recorded evidence of Azure's
  confidential VMs and fake evidence
  (`TomSecretsFakeConfidential.azureEvidence`).

## 0.6.25

- **[D]** A confidential VM's platform against AMD's and Intel's
  collateral (security.md, A confidential VM (M2); protocol.md 6.11):
  `tomSecretsCheckConfidentialCollateral` checks a SEV-SNP report's TCB
  against a minimum and AMD's revocation list (signed by the ARK; the ASK
  and VCEK not revoked), and a TDX quote against Intel's PCS collateral
  (the PCK and root CA revocation lists; the TCB info and QE identity
  signed under Intel's root; the TCB status of the platform, the TDX module
  and the QE as Intel's quote verification computes it, the worst of them
  the status). Refused: `revoked`, `tcb`, and `collateral` when the
  approvers require collateral that could not be had or does not hold.
  `TomSecretsConfidentialTcbPolicy` (minimum TCB, accepted statuses,
  required collateral) is kept in the expectation (`tcb`).
- **[D]** `TomSecretsConfidentialReport` carries the chain it was checked
  with, the SEV-SNP reported TCB, the TDX module's TEE_TCB_SVN, signer and
  attributes and the QE report.
- `TomSecretsCertificate.serial` and `TomSecretsCrl` (revocation lists
  signed with ECDSA or RSASSA-PSS).
- The fake confidential platforms carry collateral
  (`TomSecretsFakeConfidential.snpCrl`, `tdxCollateral`, `tdxTcbLevel`), a
  PCK certificate with its SGX extension and a Quoting Enclave of its own.
  Tested with recorded collateral of AMD's and Intel's services.

## 0.6.24

- **[D]** A confidential VM's evidence (security.md, Measured key release,
  M2): SEV-SNP reports checked against AMD's chain (the VCEK or VLEK, the
  ASK or ASVK, the ARK pinned per product, RSASSA-PSS), the VCEK naming the
  report's chip and TCB; TDX quotes of version 4 and 5 checked against
  Intel's (the attestation key, the QE report, the PCK chain to the Intel
  SGX Root CA); a debug guest refused; the release's check against the
  expected launch measurement, service version and host data, and the
  binding to the approval link's session (`tomSecretsVerifySevSnpReport`,
  `tomSecretsVerifyTdxQuote`, `tomSecretsCheckConfidentialRelease`,
  `tomSecretsConfidentialReportData`). Tested with recorded evidence of real
  platforms and fake evidence (`package:tom_secrets_core/confidential_testing.dart`).
- **[D]** `TomSecretsConfidentialExpectation` in a server's key file
  (`TomSecretsHostKeysServer.confidential`), with the escrowed slot secret;
  release statements of the platforms `sev-snp` and `tdx`
  (`TomSecretsRelease.isConfidential`); the trust material's confidential
  mode (`TomSecretsTrust.confidential`, `enterConfidential`,
  `leaveConfidential`): the slot secret then written nowhere.
- RSA keys and RSASSA-PSS signatures in the X.509 reader.
- **Fix:** a single server's key file kept no release keys (only a group's
  carried them): they are now kept in its server section.

## 0.6.23

- **Security:** an image release statement's further digests (`images`)
  are signed (protocol.md 6.31, 9.4). A statement naming them is signed as
  `tsm-release-v2` (tom_secrets_age 0.5.6), whose signed members end with
  `images`, and verified only under that label
  (`tomSecretsReleaseLabel`): a digest added to a signed statement, one
  taken away, or digests under a `tsm-release-v1` signature are refused
  (`signature`). Before, `images` was outside the signature, so whoever
  could write the release folder could add a digest and have a pod grant
  carried to an image of their own. Statements without `images` stay
  `tsm-release-v1`.

## 0.6.22

- **[D]** Enclave release statements (protocol.md 6.31, security.md
  Measured key release): platform `nitro`, the program the enclave image's
  name (`tom-secrets-enclave`), `hash` and `previousHash` PCR states
  (`pcr0:<hex> pcr1:<hex> ...`), still signed as `tsm-release-v1`;
  `TomSecretsRelease.isEnclave` and `enclavePcrs`.
- **[D]** A group's expected enclave (`TomSecretsEnclaveExpectation`: the
  KMS key, its region, the parent's role, the current image's measurements
  and, during an update, the next one's, each with its release version),
  kept in the key file's `pins` as an entry marked `enclave`
  (`TomSecretsHostKeys.enclave`, `withEnclave`, `withPins`).
- **[D]** `tomSecretsNitroAttestationPcrState`: what an attestation
  document says its PCRs are, read without a check.
- `tomSecretsNitroKeyPolicyCondition` moved to tom_secrets_client 0.4.11
  (re-exported here with the PCR state and the key policy writer).

## 0.6.21

- **[D]** AWS Nitro Enclaves attestation documents are checked
  (`tomSecretsVerifyNitroAttestation`: the COSE_Sign1 ES384 signature, the
  chain to the pinned AWS Nitro root, validity, age, nonce, PCRs, debug
  mode refused), a KMS key policy's release condition is written from the
  expected PCRs (`tomSecretsNitroKeyPolicyCondition`), and what KMS
  releases to an attested enclave is opened
  (`tomSecretsOpenNitroRecipientCiphertext`: CMS EnvelopedData,
  RSAES-OAEP-SHA-256, AES-256-CBC; security.md, Measured key release).
- The DER and X.509 reading and ECDSA checks the Sigstore signatures use
  are shared with them (`x509.dart`); a Rekor key that is no EC key no
  longer matches instead of failing the check.

## 0.6.20

- **[D]** A server's device record names its acknowledgement of the
  admin-breach warning (`adminRisk`, `tsm.admin-risk`: `{acknowledged, by,
  at, level, vaults}`) and every device's how its service protects its
  identity key (`identityProtection`, `tsm.identity-protection`), written
  with `setAdminRisk` and `setIdentityProtection` (protocol.md 6.11).

## 0.6.19

- **[D]** A device record names where the device's approval link listens
  (`linkAddress`, `linkAddressSeen`; `tsm.link-address`), written by the
  device itself (`setLinkAddress`), so its approvers follow a link set,
  changed or switched off after the pairing (protocol.md 9.8).
- **[D]** `TomSecretsTrust.setHostAddress`: a recorded host's link address
  followed, its link keys kept.

## 0.6.18

- **[D]** A device record keeps no history: a device paired again under
  its name replaces its old record whole, its old slot, approver and link
  keys with it (`TomSecretsDeviceRecords.put`). `compact` leaves a primary
  written before with one entry per device and no history.
- **[D]** `TomSecretsGrantsGroup.forgetSignedBy`: the grants and approval
  records a device signed, removed when it was paired again with a new
  approver key (its revocations kept).

## 0.6.17

- **[D]** A device record names the adopted repositories the device
  reaches through their tsm server (`viaServer`, `tsm.via-server`;
  protocol.md 6.20), written by the device itself
  (`TomSecretsDeviceRecords.setViaServer`); null when it never said.

## 0.6.16

- **[D]** A machine joining a realm on a tsm server by pairing waits (up
  to two minutes) for the giving device to list it in the realm's device
  lists before it reads the primary (protocol.md 9.8): the giver lists it
  once the pairing completed on its side.

## 0.6.15

- **[D]** Pairing into a realm (protocol.md 6.15, 9.8): the giving
  device's keys name its local name of the realm (`realmName`) and, for a
  realm on a tsm server, the server realm (`serverRealm`:
  `TomSecretsPairingServerRealm`, the public address, identity key, client,
  realm and the address the giver reaches it at). The receiving machine
  answers such a realm with keys of its own for the store (`storeKeys`,
  `TomSecretsPairingStoreKeys`; `TomSecretsPairingReceipt.storeDevice` and
  `serverRealmRecord`), and a bundle whose primary is on a tsm server sets
  it up only with the server realm named.
- `TomSecretsFirstRun.runPaired` sets a machine up from a primary on a tsm
  server: the server realm's record kept in the keychain
  (`tomSecretsServerRealmsIndexHandle`), the reach in
  `tomSecretsServerReachFile`, the primary read through the server with the
  machine's own store keys (the device key not in the vault).
- `TomSecretsStoreClient.deviceLists` and `setAdmins` (the client's admin
  list, `tsm-store-admins-v1`); `TomSecretsRealmDeviceKeys.approverSeeds`.

## 0.6.14

- **[D]** Realm uids (protocol.md 6.15): a new primary gets one in its meta
  (`tsm.realm`, `tomSecretsGiveRealmUid`; the First run, the GitHub primary
  location and an invitation's new primary), `tomSecretsRealmUidOf` reads
  it, and a merge never changes or drops it. The trust material records
  the uid once (`TomSecretsTrust.realm`, `recordRealm`). The pairing hands
  the giver's uid to the new device (`TomSecretsPairingPeerKeys.realm`) and
  an enrollment bundle hands it to an enrolling machine (`realmUid`).
- Every realm-bound object core signs or checks takes `realm`: waiting
  requests, server and group key files, enrollment policies, device
  changes and revocations (`tomSecretsSlotDeviceSet`), security profiles,
  audit heads and chains, key-change statements (`rotateApproverKey`).
- The approval link takes `realm` (`TomSecretsLinkSession.initiate` /
  `respond`): `lps("tsm-realm:" + uid)` hashed after the static keys
  (`tomSecretsLinkRealmPrologue`), so a link of one realm never completes
  in another. Takes `tom_secrets_age` 0.5.5 and `tom_secure_link` 0.2.2.

## 0.6.13

- Takes `tom_secrets_client` 0.4.0 and parses references without its
  realm grammar (`realms: false`, protocol.md 4.8): the service does not
  offer the feature `realms` yet, so a realm prefix stays `malformed` and
  a `realm:` binding a dimension, as before.
- **[D]** State versions (protocol.md 6.31, `state_version.dart`): the
  device settings container stamps its `state` fragment (container,
  trust) at each save and refuses one a newer service wrote; the store
  heads write `stateVersion`; the server and group key files carry
  `stateVersion`, written in the format every active member reads
  (`TomSecretsHostKeys.writeStateVersion`, from `members[].versions`) and
  refused when newer (`state_version`); `TomSecretsStateVersionException`,
  `TomSecretsGroupMember.withVersions`, `tomSecretsReportedStateVersion`,
  `tomSecretsSameVersions`, `tomSecretsProtocolCompatible` (n and n-1).

## 0.6.12

- **[D]** `TomSecretsSigstoreTrustRoot.fromJson` also reads Sigstore's
  own `trusted_root.json` (`application/vnd.dev.sigstore.trustedroot+json`):
  its certificate authorities and ECDSA log keys, each used only within
  its `validFor` window (a log key of another kind is left out); the
  fixture's `trustedRootJson` writes one. Checked live against the
  public-good instance.

## 0.6.11

- **[D]** Sigstore image signatures verified offline (protocol.md 6.31,
  `sigstore.dart`): `tomSecretsVerifyCosign` checks a cosign signature
  (the Fulcio chain to a `TomSecretsSigstoreTrustRoot`, the signature over
  the simple-signing payload naming the digest, the Rekor entry's signed
  entry timestamp and its binding to the signature, payload and
  certificate, the certificates valid at the entry's time; ECDSA P-256 and
  P-384) and answers the identity and OIDC issuer.
  `package:tom_secrets_core/sigstore_testing.dart` is a test Sigstore
  (`TomSecretsSigstoreFixture`) for tests and the kind check.

## 0.6.10

- **[D]** Image release statements (protocol.md 6.31): platform `oci`,
  the image repository as program, image digests as hashes, `images` the
  build's further digests; `TomSecretsRelease.isImage`, `images`,
  `carriesImage`, `tomSecretsImageRepository`, `tomSecretsImagePlatform`;
  the helper's `release.sign` passes `images`.
- **[D]** Release keys of hosts outside a group in the primary
  (`TomSecretsHostReleaseKeys`, `.tom-secrets/release-keys`).
- **[D]** The next version approved ahead (protocol.md 7.3):
  `TomSecretsTrust.nextPins`; a key file's `pins[].next`
  (`nextPinOf`, `withNextPin`, `TomSecretsHostKeysGrants.setNextPin`,
  `tomSecretsSetNextPin`).
- `tomSecretsProductChild` (the group below `.tom-secrets`) is public.
- Fixed: the trust's pin maps read from JSON are maps of their own, so an
  absent member never leaves an unmodifiable constant behind.

## 0.6.9

- **[D]** The pins of a server group's grants (protocol.md 6.28, 6.31):
  `TomSecretsHostKeys.pinOf` and `withPin` (one entry per grant `{grant,
  state | removed, by, at}`), `TomSecretsHostKeysGrants.setPin` (a group's
  file only), `tomSecretsGroupPinEntries`, `tomSecretsGroupPinState`,
  `tomSecretsSetGroupPin`, `tomSecretsGroupPinPattern`; a merge keeps the
  newer write of each grant's pin (a removal included) and the signers'
  entries as they are.

## 0.6.8

- **[D]** Release keys and release statements (protocol.md 6.31,
  `releases.dart`): `TomSecretsReleaseKey` (a group key file's
  `releaseKeys` entry, the program patterns it may speak for, its
  expiry), `TomSecretsRelease` (`tsm-release-v1`: `accept` checks the
  signature of a key of the group, its scope and expiry; `carries` says
  whether a statement carries a recorded pin to the program as it is now,
  the folder's digest required where the folder is pinned; `sign`,
  `acceptAll`), `tomSecretsProgramMatches` (`*` within a path segment,
  `**` across), `tomSecretsReleasePlatform`, `tomSecretsReleasesFolder`.
  `TomSecretsHostKeys.withReleaseKey` adds or removes a key. The helper
  mode answers `release.keygen` and `release.sign` (for `tsm release`)
  and passes other ops to its caller (`more`).

## 0.6.7

- **[D]** The approvers' member statement (protocol.md 6.28): every group key
  file `tomSecretsSealGroupKeys` writes carries `memberStatement`, the
  signed `tsm-groupmembers-v1` (`tomSecretsGroupMembersObject`: the
  members by device, identity fingerprint and state, the approver key ids),
  read back as `TomSecretsHostKeys.memberStatement`; a network gateway
  hands it to its functions (6.30).
- `TomSecretsPlatformProofs.verifyProof`: a platform proof verified against a
  policy for a binding of the caller's (a gateway session's), beside
  `verify` for an enrollment request.
- Depends on `tom_secrets_age` 0.5.4.

## 0.6.6

- A Parameter Store sync target (`tsm.sync.aws-ssm`) is named from the
  root: `prod/db` and `/prod/db` are the same parameter, `/prod/db`, as
  the store lists it, so an unchanged parameter is not written again.

## 0.6.5

- **[D]** Sync into a cloud's secret store (L-D, protocol.md 6.30):
  `TomSecretsSyncDestination` (`kubernetes`, `aws-secrets-manager`,
  `aws-ssm`, `gcp-secret-manager`, `azure-key-vault`, each with its field
  `tsm.sync.<id>` and the names its store takes), `tomSecretsSyncPlan` (the
  plan for any of them; `tomSecretsKubernetesSyncPlan` is its Kubernetes
  form), `TomSecretsSyncTarget.parseFor` (a cloud secret's name, the
  Password as its one value or the fields of `.keys` as an object),
  `tomSecretsSyncExceptionSubject` / `tomSecretsIsSyncExceptionFor` (the
  exception `cloud-sync <store>/<name>` beside `k8s-sync`).

## 0.6.4

- **[D]** Sync into Kubernetes Secrets (K-D, protocol.md 6.29):
  `tomSecretsKubernetesSyncPlan` (the entries whose `tsm.sync.kubernetes`
  names a Secret in the namespaces synced, a production secret only under
  an exception, a Secret named twice refused), `TomSecretsSyncTarget`
  (`<namespace>/<name>`, `tsm.sync.kubernetes.keys`) and
  `tomSecretsIsSyncException` (a grant `k8s-sync <cluster>/<namespace>`
  naming the one secret, allowed, not expired).

## 0.6.3

- **[D]** Enrollment by platform identity (E4, protocol.md 6.27):
  `TomSecretsEnrollPolicy` (signed and verified, `confirm`, `staleAfter`,
  agents), `TomSecretsEnrollRule` (per platform: required and known
  values, AWS proofs, STS regions and certificates, a cluster's key set;
  the command-line form), `TomSecretsPlatformProofs` (a request's proof
  verified with tom_core's workload identity verifiers, bound to the
  request, taken once, matched against the rules),
  `tomSecretsEnrollShows`, `tomSecretsMakePlatformProof` (the machine's
  side: STS, IMDSv2, the GCP metadata server, Azure's managed identity, a
  projected token file); `TomSecretsEnrollRequest.make(platformProof:)`;
  a group member's `byPolicy`.

## 0.6.2

- **[D]** A group member's own GitHub token (protocol.md 6.28):
  `TomSecretsGroupMemberToken` (sealed to the member's slot key alone,
  its reach in the clear; `seal`, `open`, `reach`, `reachToken`),
  `TomSecretsGroupMember.token` and `withToken`,
  `TomSecretsHostKeys.withMemberToken`.
- **[D]** A group's key file moves (protocol.md 6.28): the group key file
  seals and reads `moved`; a group's pointer is sealed to its active
  members without their tokens; `TomSecretsServerGroup.movedFrom`,
  `followed` and `copyWith`.

## 0.6.1

- **[D]** Enrollment through the tsm server and the control location
  (protocol.md 6.27): an enrollment bundle may name the group's tsm
  server (`store`, `TomSecretsEnrollStore`) and whether its control
  location is writable (`writable`); a server group keeps its tsm server
  (`TomSecretsServerGroup.store`); `TomSecretsStoreClient.enroll`,
  `enrollStatus`, `enrollments` and `enrollAnswer`;
  `tomSecretsEnrollFilePath`.

## 0.6.0

- A `serverMail` has the kind `enroll` (`TomSecretsServerMailKind.enroll`): a
  switch over the kinds needs a case for it.

- **[D]** Server groups and enrollment (protocol.md 6.27, 6.28):
  - the enrollment token (`TomSecretsEnrollToken`: generated, parsed, its
    proof key), the enrollment request (`TomSecretsEnrollRequest`: made
    and signed with the machine's new approver key, its binding, its id,
    the token's MAC checked) and the enrollment bundle
    (`TomSecretsEnrollmentBundle`, its tokens hidden from `toString`);
  - the group key file: `TomSecretsHostKeys.group` with members
    (`TomSecretsGroupMember`, state active, removed or compromised), the
    tokens' records, pins, the vault versions seen, the policy and the
    release keys, sealed to the active members' and the approvers' slot
    keys (`tomSecretsSealGroupKeys`), opened and checked by
    `tomSecretsOpenGroupKeys` (and `tomSecretsOpenHostKeys` for a
    `group:` host), merged with a removed member staying removed and a
    used token staying used;
  - the primary's `.tom-secrets/server-groups` (`TomSecretsServerGroups`)
    and `.tom-secrets/enroll-tokens` (`TomSecretsEnrollTokenKeys`, the
    proof keys every approver checks with);
  - a device record's `group`; a `serverMail` of kind `enroll`;
  - `TomSecretsFirstRun.runEnrolled`: a machine set up in server mode
    from a bundle, its approvers recorded, the group key file its key
    file; a pairing's server bundle may name a group key file (E1).

## 0.5.6

- **[D]** `TomSecretsOwnerClient.backups()`: the backup exports a tsm
  server keeps, newest first (`owner.backups`, protocol.md 6.25), for the
  app's Servers screen.

## 0.5.5

- **[D]** A server vault's mirror on GitHub (protocol.md 6.17): a vault's
  entry in the primary keeps `tsm.mirror` (`TomSecretsVaultKeys.mirror`, a
  `github:` locator, only on a `tsm:` vault); `TomSecretsHeadBook.restart`
  begins a realm's head-log book again after a restore from the mirror.

## 0.5.4

- **[D]** A device's subscription to its realm on a tsm server
  (`TomSecretsStoreClient.subscribe`, `TomSecretsStoreSubscription`,
  protocol.md 6.17): the server's pushes (new heads, device lists, the
  revocation, alerts, the realm's audit) as events, the keepalive dropped;
  `audit` and `auditAck` read and acknowledge the realm's audit as a client
  admin. Built on `tom_secrets_age` 0.5.0.

## 0.5.3

- Shared vaults on a tsm server: a recipients file may carry `server`
  (the server's identity key and the vault's own key there), kept by every
  member change and rotation; `withServer` sets or drops it on a move;
  `tomSecretsNewSharedVaultServer` makes the vault's key
  (`tsm-shared-<8 hex>`). Files of the earlier format read as before.

## 0.5.2

- An owner's client of a tsm server (protocol.md 6.18, 6.26):
  `TomSecretsOwnerSigningKey` (made, or read from the file
  `tom_secrets_relay owner keygen` writes), `TomSecretsOwnerClient`
  (`lookUp` a server's identity words and owner set, owner requests signed
  and sent after the server proved its pinned key, the clients, realms and
  invitations read, the waiting proposals read and cosigned; a change the
  threshold does not cover answers the proposal it became).
- `TomSecretsStoreClient.proveIdentity()` and `postJson`.

## 0.5.1

- R4, a third-party tunnel in front of a tsm server (protocol.md 6.22):
  `TomSecretsTunnelProxy.openE2e` reads the server key through the tunnel
  (`GET /v1/server-key`), checks it under the identity key (a forged
  statement or another identity is refused, `impostor`) and carries every
  connection end to end to the server link key through the WebSocket
  `/v1/e2e`; its `publicAddress` is `e2e+https://<host>` (`knownAs` when
  the host is another way to the server). `TomSecretsTsmLocator` reads
  `tsm:e2e+https://<host>/<client>/<realm>/<vault>` (`e2e`); the store
  client takes `e2e+` origins as the address the server signs for;
  invitations `tsm-invite:e2e+https://…` are redeemed and an offline
  admission answer's `reach` `e2e` is followed.

## 0.5.0

- **On tom_core's packages, every format unchanged:**
  - derived credentials: STS `AssumeRole` / `GetSessionToken` through
    `tom_core_cloud_credentials`' `TomAwsSts` (SigV4 `TomAwsV4Signer`), the
    GitHub App's installation token through `tom_github_api`'s
    `GitHubAppClient` and `GitHubAppJwt`; the credentials, cache and
    failures in tsm's words as before;
  - compaction: `tomSecretsCompact` runs `tom_git`'s
    `gitCompactRemoteBranch` (tsm keeps its workflow, settings, trailers
    and messages);
  - the service's identity key and one-time keys: `tom_core_pqc`'s server
    identity algorithm (`TomPqcServerIdentity`,
    `TomPqcServerIdentityCrypto`); `TomSecretsOneTimeKey` is a typedef of
    `TomPqcOneTimeKey`;
  - the macOS keychain item: `tom_core_storage`'s `TomMacKeychainItem` and
    `TomMacLegacyKeychain` under the product's names
    (`tomSecretsKeychainItem`, `tomSecretsLegacyKeychain`);
    `TomSecretsKeychainBundleStore` takes a `TomMacKeychainItem`, and
    `tomSecretsDeleteDataDirectoryKeychainItems` moved here from
    `tom_secrets_client`.
- Removed: `TomSecretsSigV4`, `tomSecretsSigV4`, `tomSecretsAmzDate`,
  `tomSecretsJwtRs256`, `tomSecretsGitHubAppJwt`.
- On `tom_secrets_client` 0.3.0.

## 0.4.0

- The relay server's client is `tom_core_relay_client`'s: `TomSecretsServerRelay`
  runs on `TomRelayClient` (tsm keeps the relay id, the member key's `age`
  recipient proof — `tomSecretsRelayProofVersion` — and the failures in its
  words), `TomSecretsTunnelProxy` on `TomRelayTunnelDevice` under tsm's
  tunnel protocol name. Wire unchanged.
- Removed: `TomSecretsRelayPacer`, `TomSecretsRelayBudget`,
  `TomSecretsRelayBudgetSpent`, `tomSecretsRelayClientBudgets`,
  `tomSecretsRelayLongestWait`, `tomSecretsRetryAfter` (`TomRelayPacer`,
  `TomRelayBudget`, `TomRelayBudgetSpent`, `tomRelayClientBudgets`,
  `tomRelayLongestWait`, `tomRelayRetryAfter`), `TomSecretsRelayUpgradeRefused`
  and `tomSecretsRelayWebSocket` (`TomRelayUpgradeRefused`,
  `tomRelayWebSocket`).

## 0.3.0

- Built on the framework's `tom_secure_link` and `tom_crypto`, every format
  unchanged (the `.tsmx` fixtures and seeded bytes, the link-handshake,
  pairing, invitation, admission, signature and approval-code vectors):
  - the outer encryption (`.tsmx`) is `TomKeySlotEnvelope` under `TSMX`;
    `TomSecretsRepositoryKey`, `TomSecretsSlotKeyPair` and
    `TomSecretsSlotPublicKey` wrap its slot keys; the Poly1305 copy
    (`tomSecretsPoly1305`, `tomSecretsAeadTag`, `tomSecretsXchachaSeal`,
    `tomSecretsXchachaOpen`) is removed;
  - the approval link's handshake, keys, cipher, channels and framing are
    `tom_secure_link`'s (`TomKkInitiator` / `TomKkResponder` under
    `tomSecretsLinkProtocolName`, `TomLinkKey`, `TomLinkPublicKey`,
    `TomLinkRandom`, `TomSystemLinkRandom`, `TomLinkCipher`,
    `TomLinkChannel`, `TomSocketChannel`, `tomLinkFrame`,
    `TomLinkFrameReader`); the `TomSecretsLink*` and channel types of the
    same names are removed. `TomSecretsLinkSession` stays (its JSON
    messages and in-band `rekey`);
  - the admin link wraps `TomKkLink`;
  - pairing runs `tomPairingGive` / `tomPairingReceive` under
    `tomSecretsPairingProtocol`; `TomSecretsPairingCode` is
    `TomPairingCode` (`w(labels)`); `tomSecretsPairingWords`,
    `tomSecretsPairingTicketLetters` and `tomSecretsPairingAad` are
    removed (`tomPairingWords`, `tomPairingTicketLetters`);
  - approval codes are `TomApprovalCodes` under tsm's labels
    (`tomSecretsApprovalCodes`); `tomSecretsBase32`, `tomSecretsIsToken`,
    `tomSecretsSameText` and `TomSecretsTokenMatch` are removed
    (`TomApprovalMatch`).
- `tom_secrets_age` 0.4.0.

## 0.2.90

- `TomSecretsHeadBook`, `TomSecretsSplitView` (protocol.md 6.21): what a
  device knows of the tsm server realms' head logs, per realm: the tree
  head it verified, the heads it saw and handed over, the split views
  found (`fork`, `inconsistent`, `missing`, `rolled_back`; a vault's or the
  whole realm's), kept as JSON; `takeHead` finds two heads of one version
  with different blobs, `latestHeads` is what a device gossips, `resolve`
  ends a split view.
- `TomSecretsStoreClient`: `lastTreeHead` (the tree head the last
  `store.head` answered), `logProof` (`store.log.proof`), `putHeads`
  (`store.heads.put`), `signHead` (a `tsm-store-head-v1` signed with the
  session's key).

## 0.2.89

- `TomSecretsServerRealm`, `TomSecretsServerRealms` (protocol.md 6.20): a
  repository adopted by a tsm server, kept in the primary's
  `.tom-secrets/server-realms` (the server, client, realm, its identity key
  and the realm key, server-only), its `github:` locators mapped to the
  server's `tsm:` ones (`tsmLocatorFor`).
- `TomSecretsStoreClient`: the server proves its identity key before any
  client-admin request; `realmList`, `createRealm` (with a `github`
  repository and token), `adoptRealm`, `setServerOnly`, `migrateRealm`
  (`dryRun`), `signDeviceList`; `heads` keeps the realm's `lastMode` and
  `lastParallel`.
- `TomSecretsVaultKeys.copyWith(removeGitHubToken:)`.

## 0.2.88

- The `tsm:` locator (protocol.md 6.16): `TomSecretsTsmLocator`, a vault on
  a tsm server, direct (`tsm:https://<server>/<client>/<realm>/<path>`,
  `http://` on loopback only) or through its tunnel
  (`tsm:tunnel+https://<relay>/<server>/…`), parsed, written back and shown;
  `TomSecretsVaultLocator.parse` reads it.
- A vault entry of the primary keeps a `tsm:` vault's server identity key
  (`tsm.server-identity`) and its realm key (`tsm.realm-device`,
  `tsm.realm-key`), carried by a server's key file too.
- `TomSecretsStoreClient` checks the server's identity against the key
  pinned before any signature (`service_key_changed`), and reads heads,
  fetches blobs (conditional, checked by their hash), reads the history,
  deletes a vault and sends signed client-admin requests (`store.realms`,
  `store.realm.create`).

## 0.2.87

- R3, the outbound tunnel (protocol.md 6.22), the device's side:
  `TomSecretsTunnelProxy` (a loopback proxy whose connections run through
  the relay end to end to the server link key, the relay's announcement
  checked against the server first); an invitation link through a tunnel
  is redeemed through it, and its realm's locator names the tunnel.
- R5, offline admission (6.23): `TomSecretsInvitationFile`,
  `tomSecretsWriteAdmissionRequest`, `tomSecretsImportAdmissionAnswer`,
  the pending admissions kept under a key from the proof key.
- The store client checks the address a server names in its challenge.

## 0.2.86

- `TomSecretsStoreClient` takes the address the server signs its
  challenges for (`origin`, its public URL) apart from the address it is
  reached at; an invited device keeps the link's address
  (`TomSecretsInvitationServer.publicAddress`) for both and for the
  realm's `tsm:` locator, whichever address reached the server.

## 0.2.85

- SPAKE2 (`TomSecretsSpake2`, `TomSecretsSpake2Keys`) lives in
  `tom_secrets_age` 0.3.0, which this package re-exports; its associated
  data is a parameter (`aad`), the pairing's `tsm-pair-v1`. The pairing's
  sealed frames and session keys use the handshake pieces it shares with
  invitations.
- Invitations (protocol.md 6.19), the device's side:
  `tomSecretsAdmitByInvitation` (the server's identity key checked against
  the link before anything is sent, then the redemption with new realm
  keys), `tomSecretsWriteInvitedPrimary` (the realm's empty primary under
  the master password chosen on the device, keeping the device's realm
  keys, with a signed write and the first device list),
  `TomSecretsRealmDeviceKeys`, `TomSecretsInvitationCreate`.
- A client of a tsm server's store (6.17): `TomSecretsStoreClient` (the
  challenge checked under the pinned identity key, the session, uploads,
  signed writes, device lists).

## 0.2.84

- The signed objects of protocol.md section 9 (`signed_objects.dart`) live
  in `tom_secrets_age` 0.2.0, which this package re-exports: the same
  names, from one place the relay server shares.

## 0.2.83

- A server's own GitHub token (protocol.md 6.14): `TomSecretsServerToken`
  in the key file's server section (`token`: the token, its expiry,
  whether it can write, the repositories it reached; `reach()` without the
  token; `nameFor`, `tsm-<host>`); the compromise report names it
  (`githubTokenName`).

## 0.2.82

- Read-only servers (protocol.md 6.14): the key file's server section holds
  the relays a server puts into (`relays`, `TomSecretsServerRelayGrant`)
  and the approvers' acknowledgements of its audit (`auditAcks`,
  `acknowledged`, `auditAcked`); `server_mail.dart`: the packages it puts
  into its approvers' relay mailboxes (`TomSecretsServerMail` waiting /
  withdrawn / audit), sealed with `age` to a slot key as a recipient, the
  mailbox named by its fingerprint (`tomSecretsSlotMailbox`) and read with
  the slot's member key (`tomSecretsSlotMemberKey`, tom_secrets_age
  0.1.2's `fromSeed`); the waiting object signed and verified on its own
  (`tomSecretsSignWaiting`, `tomSecretsVerifyWaiting`).

## 0.2.81

- A server's control location (protocol.md 6.14): `TomSecretsServerLayout`
  (L1–L4, L0), the locators of a control location
  (`tomSecretsCheckControlLocation`, `tomSecretsControlKeyFileLocator`,
  `tomSecretsControlOfKeyFile`, `tomSecretsFolderOf`,
  `tomSecretsControlRepository`), the device record's `control`, `layout`
  and `controlMovedFrom`, the key file's server section
  (`TomSecretsHostKeysServer`) and the pointer a move leaves (`moved`,
  `pointerTo`, `atVersion`), and the approvers' tokens for a control
  repository in the primary (`TomSecretsControlRepositories`).

## 0.2.80

- `TomSecretsRelayException` says why it failed for the app to word in its
  language: `failure` (the new `TomSecretsRelayFailure`) with `params`, set
  by every relay (GitHub, relay server, magic-wormhole); `message` stays the
  English for developers and logs (tom_secrets_manager tsm_i18n14).

## 0.2.79

- The approval timeout's default (`approvalTimeoutSeconds`) is 3 minutes in
  place of 60 seconds: an approver often answers on another machine, which
  takes switching to it, reading the prompt and deciding.

## 0.2.78

- `tomSecretsPasskeyHomeOf`: a new passkey's own vault (the one holding a
  passkey of the site and user, else a login of the site), null when no
  vault holds the site; the apps then ask the user for the vault.
  `tomSecretsPasskeyHome` keeps answering the first vault as the fallback.

## 0.2.77

- A vault save reaches GitHub in about 1.4 s in place of about 8:
  `tom_core_storage` 0.1.5 writes a single-file vault in one contents-API
  request naming the blob it replaces, with no read before or after it; a
  vault that moved meanwhile is refused and merged as before
  (`TomSecretsVaultUnit.push`).

## 0.2.76

- `TomSecretsGitHubPrimaryLocation.createPrimary` takes `deviceRecord`: the
  record of the device making the primary (its platform, how it reaches
  GitHub, its slot public key), written into the new primary's first
  commit, so devices paired later give it slots.

## 0.2.75

- `TomSecretsGitHubPrimaryLocation` (part-mobile, Setting up by hand): what
  a primary's place in a GitHub repository holds as a token sees it
  (`inspect`: `free`, `vault`, `notAVault`) and a new primary made there
  when it is free (`createPrimary`: Argon2id, the master password alone,
  one commit by the device). A repository the token cannot see, a refused
  token, a repository without a commit and no network are told as
  `TomSecretsFirstRunException` (`repositoryNotFound`, `tokenRefused`,
  `repositoryEmpty`, `unreachable`).
- `tomSecretsThrowGitHubFirstRunProblem`: the GitHub failures the First run
  and the phone's setup tell, shared; another GitHub answer is
  `unreachable` with its status.
- `tomSecretsLooksLikeVault`: a KDBX file by its signature, a `.tsmx` file
  by its outer header.

## 0.2.74

- `tomSecretsAllowedInjectionVariables` (protocol.md 7.1, decision 83):
  the device setting `allowedInjectionVariables` counts only for a request
  whose every secret is in a `development` vault relaxing the injection
  check, on a profile allowing that relaxation; none otherwise.
  `tomSecretsAllowedInjectionVariablesSetting` names it in
  `status.securityProfile.ignored`.

## 0.2.73

- The maximum age of system secrets (protocol.md 7.3, decision 82):
  `tomSecretsSecretAges` (an entry's `tsm.maxAgeDays`, else the vault's,
  else 365 days, a device's `secretMaxAgeDays` shortening it),
  `tomSecretsSecretChanged` (the Password's last change, a typed key's
  attachments), the health report's `maxAge` issue (`ages`).
- `TomSecretsDeviceSettings.secretMaxAgeDays`.
- A grant pinned to a systemd unit is signed as `tsm-grant-v3`
  (`TomSecretsSignedLabels.grantUnit`, `tomSecretsGrantUnit`); grants
  keep their `unit`.

## 0.2.72

- The device settings keep the `security.alerts.*` thresholds of the
  unusual-use alerts (protocol.md 7.8) beside the `security.*` switches
  (`TomSecretsDeviceSettings.alerts`, `security: {alerts: {...}}`).

## 0.2.71

- "This device was compromised" (protocol.md 6.13): the device record keeps
  when it was declared compromised (`TomSecretsDeviceRecord.compromised`,
  `revoke(..., compromised: true)`); the report `TomSecretsCompromiseReport`
  (served, derived, reachable, the incomplete note, what was done; JSON and
  `toMarkdown`) with `TomSecretsServedSecret`, `TomSecretsLiveDerived` and
  `tomSecretsServedFromAudit`; `tomSecretsMarkForRotation`,
  `tomSecretsTagsOf` and `tomSecretsRotateTag`.
- The guided rotation's prepare, shared by the app and the service:
  `tomSecretsPrepareGuidedRotation` and `tomSecretsRepositoryOf`.
- `tomSecretsRevocationProblem`: whether a revoked device's revocation
  stands.

## 0.2.70

- The audit chain (protocol.md 7.7): `TomSecretsAuditEntry` (hash-linked
  entries over canonical JSON, `tomSecretsCanonicalJson`), the signed head
  `tsm-audithead-v1` (`tomSecretsSignAuditHead`, `tomSecretsVerifyAuditHead`),
  `tomSecretsVerifyAuditChain` (gap, reordered, changed, bad head), the
  repository batch `hosts/<host>.audit/<from>-<to>.tsmx`
  (`tomSecretsSealAuditBatch`, `tomSecretsOpenAuditBatch`) and the
  approver's `TomSecretsAuditHostState` with its lag, broken and unsigned
  alerts.

## 0.2.69

- Derived credentials (protocol.md 5.2, decision 78): a source entry's
  fields (`TomSecretsDeriveFields`, `TomSecretsDerivationSource`,
  `TomSecretsAwsSource`, `TomSecretsGitHubAppSource`), SigV4
  (`tomSecretsSigV4`, checked against AWS's test suite), the RS256 JWT of a
  GitHub App (`tomSecretsJwtRs256`, `tomSecretsGitHubAppJwt`, checked
  against RFC 7515 A.2), `TomSecretsDeriver` (STS and GitHub) and
  `TomSecretsDerivationCache`.

## 0.2.68

- Device security profiles (protocol.md 6.12): `TomSecretsSecurityProfile`
  (`production`, `dev-server`, `dev-workstation`: the vault kinds served,
  the relaxations allowed) and `TomSecretsProfileRelaxation` (the
  `security.<feature>` settings) as one table; `tomSecretsEffectiveRelaxations`
  (local settings only tighten), `tomSecretsProfileDevelopmentRelaxations`;
  the signed statement `tsm-profile-v1` (`tomSecretsSignSecurityProfile`,
  `tomSecretsVerifySecurityProfile`, `tomSecretsRecordedSecurityProfile`) in
  `TomSecretsDeviceRecord.securityProfile` and a server's key file
  (`TomSecretsHostKeys.withSecurityProfile`, `securityProfiles`; one per
  server, the later kept by a merge); `TomSecretsDeviceSettings.security`.

## 0.2.67

- A server in server mode gets a slot only in the per-device vaults it
  serves (protocol.md 6.6): `TomSecretsDeviceRecord.servedVaults` (the
  vault identities its key file gives it), `tomSecretsSlotDeviceSet`
  (`devices` for every vault, the servers in `scoped` by vault),
  `TomSecretsSlotDirectory.scoped` and `devicesFor(vault)`, and the codec's
  `vault` (`tomSecretsOuterCodecFor(..., vault:)`; `tomSecretsEncodeStored`
  and `tomSecretsDecodeStored` pass the locator's identity).

## 0.2.66

- A server paired before server mode moved into it (protocol.md 6.11):
  `TomSecretsDeviceRecord.heldPrimary` marks a server moved while it held
  the primary's keys, and `TomSecretsDeviceRecords.primaryRekeyed` clears
  the mark once the primary is re-keyed; `TomSecretsDeviceContainer.rekey`
  puts the device settings container under a new key (the identity key's
  derived key), written into a new file that replaces it.

## 0.2.65

- `tomSecretsTakeServerKeys`: an approver records what a server in server
  mode holds once it wrote its vaults' keys into its key file (the key ids
  into its device record) and takes it out of the rotations it now holds
  the new key of or has no part in.
- `tomSecretsHostKeysKeyChanges`: the key-change statements of a key file,
  read without its signature checked, so a server follows an approver that
  rotated its approver key and signed the file with the new one.

## 0.2.64

- Pairing a server (protocol.md 9.8): the receiving side pairs as a
  server (`server: true`; its `hello` names the role `server`, bound into
  its SPAKE2 identity), the giving side answers through `serverBundleFor`
  with a server's bundle (`TomSecretsPairingBundle.hostKeys`: the key file
  `hosts/<device>.tsmx`, no vault at all, the tokens, its keys);
  mismatched bundles are refused on both sides
  (`tomSecretsServerPairingProblem`, `TomSecretsPairingGiven.receiverServer`,
  `TomSecretsPairingReceipt.server`). `TomSecretsFirstRun.runPairedServer`
  sets the server up in server mode without a master password; a server's
  GitHub tokens are kept in its device settings container
  (`serverTokens`, `writeServerTokens`).

## 0.2.63

- `TomSecretsGrantStore`: where a host's signed objects are kept, the
  primary's `TomSecretsGrantsGroup` or a server's key file
  (`TomSecretsHostKeysGrants`, what an approver changes before it seals
  the file again); `tomSecretsSignedObjectKey`, `tomSecretsSignedKindOf`.
- `TomSecretsDeviceRecord.serverMode` (`tsm.server-mode`): the device runs
  in server mode (protocol.md 6.11), its approvers write its key file.

## 0.2.62

- A server's key file `hosts/<host>.tsmx` beside the primary vault
  (protocol.md 6.10): `TomSecretsHostKeys` (the served vaults' keys or
  their removals, each at a version; the server's grants, revocations and
  approval records; its approvers' approver and slot keys; the shared
  configuration; the version and its writer), sealed with
  `tomSecretsSealHostKeys` (signed `tsm-hostkeys-v1` by the writing
  approver, a format-2 outer file to the server's and the approvers' slot
  keys, the path bound in), opened with `tomSecretsOpenHostKeys` (refused
  without a slot, unsigned by a trusted approver, naming another host,
  older than the version seen, beyond the limits) and merged with
  `tomSecretsMergeHostKeys`.

## 0.2.61

- A device record keeps the device's network addresses
  (`TomSecretsDeviceRecord.addresses`, `addressesSeen`), written by the
  device itself (`TomSecretsDeviceRecords.setAddresses`), and the labels
  the user gives it (`labels`, `setLabels`): what grant maintenance
  selects devices by (address ranges, labels). `pair.list` carries both.

## 0.2.60

- The vault kind `development` (`TomSecretsVaultKind.development`): its
  secrets are served under the checks it relaxes
  (`TomSecretsDevelopmentRelaxation`: injection variables, the folder
  pin, no pin by default, the `tsm run` command pin, the prompts' limits
  and wait, "Always for this folder" preselected), switched per vault in
  `tsm.development` (`TomSecretsMetadata.development`); the first two by
  default. `TomSecretsMetadata.relaxations` is empty for every other
  kind. A version before this one refuses to read a vault of this kind.

## 0.2.59

- Signed shares: a member key has a signing key (Ed25519 and ML-DSA-65)
  derived from its seed (`tomSecretsMemberSigningKey`). The published key
  file names its id (`tomSecretsMemberCard`, `# signing-key:`), and its
  fingerprint covers it (`tomSecretsMemberCardFingerprint`), so comparing
  the fingerprint checks the signing key too; `tomSecretsReadMemberCards`
  reads it, `tomSecretsAddMember` records it (`signingKey`, also on a
  member held without one).
- A share is version 2: its body (who sent it, the member ids it was
  written to, the signing key, the entries) is signed under
  `tsm-share-v2` (`tomSecretsWriteShare`'s `signer`). `tomSecretsShareTrust`
  says whether it comes from the member it names (`TomSecretsShareTrust`);
  a share signed by another key or whose signature fails is refused
  (`tomSecretsShareRefused`). Version-1 shares are read as unsigned.
- `TomSecretsShare.decode` and `encode` are asynchronous.

## 0.2.58

- `TomSecretsLockPolicy.shouldLock`: the longest unlocked time holds on a
  headless machine too; only the idle time is ignored where it cannot be
  measured.

## 0.2.57

- The device setting `servePrimary` (`TomSecretsDeviceSettings.servePrimary`,
  on by default): off, a machine serves only the vaults `servedStores`
  names, not the primary's own entries. Settings written before it serve
  the primary.

## 0.2.56

- The waiting requests a host publishes for its approvers (protocol.md 7.5,
  the approval watch): `tomSecretsSealWaiting` signs the list with the
  host's approver key (`TomSecretsSignedLabels.waiting`,
  `tsm-waiting-v1`) and encrypts it as a format-2 outer file to the
  approvers' slot keys; `tomSecretsOpenWaiting` opens it with this
  device's slot key and takes it only when the host's key signed it;
  `tomSecretsWaitingPath`, the limits (32 requests, 64 KiB).

## 0.2.55

- The device setting `allowedInjectionVariables`: the injection variables
  (`LD_PRELOAD`, `PYTHONPATH`, `NODE_OPTIONS`, ...) a requesting process
  may carry on this device; none by default (protocol.md 7.1).

## 0.2.54

- The key derivation every vault open checks (tsm_vuln6,
  `kdf_policy.dart`): `tomSecretsReadVault` reads the header
  (`tomSecretsKdfOf`) and refuses, before deriving the key, anything below
  Argon2id 19 MiB / 2 passes (`tomSecretsKdfFloor`) or above 1 GiB / 32
  passes / 16 lanes (`tomSecretsKdfCeiling`); every vault read site uses
  it, and `tomSecretsNewVault` holds a new vault to the same.
  `tomSecretsReadForeignKdbx` holds an imported KDBX file to the ceiling
  alone.
- `tomSecretsRead1Pux` refuses an export that unpacks to more than 256 MiB
  (`tomSecretsImportMaxUnpacked`, `maxUnpacked`) or to more than it
  declares.
- `tomSecretsImportShare` keeps a field a share does not carry
  (`tomSecretsShareCarries`: a `tsm.*` or overlay field other than the type
  and `tsm.key`) as `(imported) <name>`.
- URL matching counts the port under every rule: an entry and a page on
  different ports do not match.
- `tomSecretsPromptDecisions`: the decisions a prompt is answered with,
  `tomSecretsDecisions` and `confirm`.
- On `tom_secrets_age` 0.1.1 (the scrypt work factor capped at 20).

## 0.2.53

- Relay pairing codes (tsm_vuln5): a window that also waits on a relay
  shows three words (`TomSecretsPairingCode.relayed`), and on a relay server
  the number carries the relay's join ticket, four letters of
  `tomSecretsPairingTicketLetters` (`7kqfm-guitar-orbit-maple`;
  `TomSecretsPairingCode.ticket`, `relayNameplate`). `parse` reads two or
  three words and the ticket; the window checks the relay channel against
  `relayNameplate`, and joining a relay names it. `TomSecretsServerRelay`
  hosts under `<number><ticket>` from the relay's `{nameplate, ticket}` and
  joins only a ticketed nameplate.
- The mailbox proof (tsm_vuln5): `TomSecretsServerRelay` asks a fresh proof
  for every mailbox request and sends its token only when the challenge's
  text `tsm-relay-proof-v1 <relay> <recipient> <token>` names the relay it
  reached and the mailbox it asked (`tomSecretsRelayProofToken`), so a relay
  passing on another relay's challenge gets nothing. The constructor's
  unused `clock` is gone.

## 0.2.52

- `tomSecretsServiceIdentityFile` is `tom_secrets_client`'s
  `tomSecretsServiceIdentityFileName` (0.2.40), which the client's
  `tomSecretsDataDirectoryKeychainAccounts` derives the identity key's
  keychain item from.

## 0.2.51

- The keychain stores (tsm_vuln3): `TomSecretsKeychainBundleStore`, a
  program's one macOS keychain item (made with `SecItemAdd`, trusting that
  program alone) as a `TomSecretStore`, with `migrate` for the items an
  older version made with the `security` command line;
  `TomSecretsStagedSecretStore`, the First run's secrets held in memory for
  the service.

## 0.2.50

- The device setting `browserDevelopmentExtension`
  (`TomSecretsDeviceSettings.browserDevelopmentExtension`, off by default,
  left out of the JSON while off): a development build of the service
  admits the browser extension's development build only when it is on
  (tsm_vuln3, protocol.md 5.5).

## 0.2.49

- `TomSecretsAdminLink.connectTo` and `tomSecretsReceiveRemoteAdminPairingAt`
  open the TCP connection themselves: a service that refuses it (its
  limits, an unpaired device) or cannot be reached throws the link's or the
  pairing's exception, never an unhandled socket error.

## 0.2.48

- Remote admin (protocol.md 6.9): `TomSecretsAdminLink` (`connect`,
  `accept`), the approval link's Noise KK hybrid handshake under its own
  protocol name `tsm-admin-v1_KK-hybrid_25519+MLKEM768_ChaChaPoly_SHA256`
  as the byte channel the admin protocol runs over, with a per-session
  admin key derived from the handshake hash; the first frames
  `tsm-remote-pair-v1` and `tsm-remote-admin-v1`; the code pairing with a
  service (`tomSecretsGiveRemoteAdminPairing`,
  `tomSecretsReceiveRemoteAdminPairing`), sharing device pairing's SPAKE2
  and ML-KEM-768 exchange under its own purpose; the device setting
  `remoteAdmin`; `TomSecretsServiceIdentityKey.deriveKey`.
- `TomSecretsLinkInitiator` and `TomSecretsLinkResponder` take the Noise
  protocol name; `TomSecretsLinkFrameReader.deliver`.

## 0.2.47

- A vault's version against a rollback (protocol.md 6.8): `tsm.version` in
  the KDBX meta data, raised by every write (`tomSecretsSaveVersioned`,
  `tomSecretsEncodeStored`, the cycle's writes); a merge stands above both
  sides. The cycle and `tomSecretsMergeVaults` refuse a remote side older
  than the base (`TomSecretsRolledBackException`).
- A compaction trailer counts only from the head the device knew
  (`TomSecretsBranchCompacted.fromKnown`, `tomSecretsClassifyMove`'s
  `baseHead`), else only when the file is not older than the base.
- `TomSecretsKnownVersions`; the device container keeps the versions seen
  and the revocations seen (`seeVersions`, `acceptVersion`,
  `rememberRevoked`); the pairing bundle hands the giver's versions over
  (`vaultVersions`), which the paired first run keeps.
- Grants with an expiry: `tsm-grant-v2` (`expires`), `tomSecretsSignedLabelOf`,
  `tomSecretsGrantExpired`, `tomSecretsGrantLifetime` (365 days),
  `tomSecretsGrantRenewWithin` (30 days).

## 0.2.46

- The device container shared by two services of one user (the manager
  app's own service beside a standalone one): every write takes the file
  lock `<container>.lock` and reads the file again, so neither writes over
  the other's part; `TomSecretsDeviceContainer.refresh` takes up what the
  other wrote, into the trust object held (`TomSecretsTrust.takeUp`).

## 0.2.45

- `TomSecretsFirstRun.secureDataDirectory`: false leaves the data
  directory's access as it is, for a Windows system install, whose
  installer gives the data folder to the service's own account.

## 0.2.44

- The import report says a passkey is kept in its login (reason
  `passkey kept in its login`): the AutoFill provider, the browser and the
  Windows passkeys use it at once.
- Documentation: the README and the API summaries describe the outer
  format 2, the device changes, the identity key and the quick unlock.

## 0.2.43

- The TCP channel of pairing and the approval link
  (`TomSecretsSocketChannel.close`) sends what was written before it ends:
  it flushed nothing and destroyed the socket, so the last frame (a declined
  pairing, a final answer) could be dropped, on Windows every time.

## 0.2.42

- Per-device key slots (tsm_d15): the outer format 2
  (`tomSecretsOuterEncryptDevices`, `tomSecretsOuterVersionDevices`), one
  MLKEM768-X25519 slot per device and one for the vault's recovery key,
  whose public key is in the header; `tomSecretsOuterDecrypt` opens it with
  this device's slot secret (`slotSecrets`) or the recovery secret given as
  a 32-byte key; format 1 is read and written as before.
  `TomSecretsSlotKeyPair`, `TomSecretsSlotPublicKey`,
  `TomSecretsSlotDirectory` (a service's live slot secret and devices for
  every codec), `tomSecretsOuterFormatOf`, `tomSecretsOuterRecoveryOf`.
- The outer key text names the format-2 items (`TomSecretsOuterKeyText`:
  `rec:`, `dev:`, `self:`, `fmt:1`); `tomSecretsOuterCodecFor`,
  `tomSecretsDecodeStored` and `tomSecretsEncodeStored` take `slots`;
  `tomSecretsOuterKeyList` answers the repository keys only and
  `tomSecretsJoinOuterKeys` keeps the items; `TomSecretsOuterCodec.like`.
- Device changes (`tsm-devicechange-v1`): `tomSecretsDeviceChange`,
  `tomSecretsApproveDeviceChange`, `tomSecretsDeviceChangeProblem`,
  `tomSecretsSlotDevices` (a revoked device loses its slot only for an
  accepted revocation).
- Device records carry the slot key, the approver key and the revocation
  (`TomSecretsDeviceRecord.outerKey`, `approverKey`, `revocation`, `copy`,
  `fromJson`; `TomSecretsDeviceRecords.setDeviceKeys`, `remove`,
  `revoke(approval:)`).
- The trust material makes and keeps the device's slot key
  (`TomSecretsTrust.slotKey`, `ensureSlotKey`, `setSlotSecret`,
  `slotSecretBase64`); the pairing sends its public key
  (`TomSecretsPairingPeerKeys.slotKey`), the First run keeps the secret in
  the keychain (`tomSecretsSlotKeyHandle`).

## 0.2.41

- The keys of a vault removed from the primary's list kept for adding it
  again: `TomSecretsPrimaryVaults.retire` (its entry into
  `.tom-secrets/removed-vaults`, or deleted for good), `removed`,
  `removedAt`, `forgetRemoved`.

## 0.2.40

- The device settings' switch of the quick unlock, `quickUnlockPin`
  (`withQuickUnlockPin`): the only thing kept about a PIN, whose sealed keys
  live in the running service's memory (part-app, Unlocking).

## 0.2.39

- The identity key's secret can be kept outside its file
  (`TomSecretsIdentitySecretStore`, given to `loadOrCreate` as
  `secretStore`): the file then holds what names it (`secret`), and a key
  whose secret is in the file moves into the store when the store takes it.
  A secret the store does not give throws `TomSecretsIdentityKeyUnavailable`,
  never a new key. `TomSecretsServiceIdentityKey.keptIn` says where it is.
- `loadOrCreateFile` takes the key file itself, with `kept` (`system`) and
  `previous`: a key in the previous file signs the new one, which every pin
  of it follows, and the previous file is removed (a system install).

## 0.2.38

- The service's identity key (protocol.md 6.1):
  `TomSecretsServiceIdentityKey` (ML-DSA-65 with Ed25519, `tom_pqc`'s
  composite signature; made in the data directory at the first start,
  `service-identity.json`, rotated with a statement the old key signs),
  `TomSecretsOneTimeKey` (ML-KEM-768 with X25519) a claim is sealed to,
  `TomSecretsPqcIdentityCrypto` (an admin's two primitives in this
  process) and `tomSecretsIdentityHelperAnswer` (the same for the service
  executable's helper mode).
- A device record names its service's identity key
  (`TomSecretsDeviceRecord.serviceKey`, `TomSecretsDeviceRecords.
  setServiceKey`), and so do a pairing's peer keys
  (`TomSecretsPairingPeerKeys.serviceKey`,
  `tomSecretsReceivePairingForSetup(serviceKey:)`).
- Device records made twice for one device, by two devices before their
  copies of the primary met, are read as one (the entry changed last
  decides, the key ids are joined) and written back as one entry.

## 0.2.37

- The outer encryption of a vault's content (`.tsmx`, XChaCha20-Poly1305)
  computes its Poly1305 tag with five 26-bit limbs (`src/poly1305.dart`):
  40 MB are sealed in about 0.5 s instead of 2 s, and opened in about 0.5 s
  instead of 1.5 s. The file is the same, byte for byte: the stream is
  still `package:cryptography`'s, and the tests compare ciphertext and tag
  with that package's AEAD (and the tag with RFC 8439's vectors). The key
  slots and AES-256-GCM files are sealed as before.

## 0.2.36

- `tomSecretsOuterEncrypt` joins the `.tsmx` file in one typed buffer
  instead of spreading the content into a list (a vault with large
  attachments).

## 0.2.35

- The vaults are kept in memory only by default:
  `TomSecretsDeviceSettings.offlineCache` defaults to false. The new
  `memoryOnlyApplied` marks settings that took the default; settings stored
  without it read false, and `withMemoryOnlyApplied()` turns the cache off
  and sets it, every other value kept.
- `TomSecretsOfflineCache.isEmpty`, and `wipe()`: every file overwritten
  with zeros, then deleted, then the folder.

## 0.2.34

- The First run makes the data directory the user's alone on a desktop
  (`tom_secrets_client` 0.2.20's `tomSecretsPrepareDataDirectory`): before
  anything is written (a looser folder tightened) and again once the
  bootstrap is written, so every file it wrote is 0600 (Windows: the
  user-only ACL). A data directory that is no folder or another user's is
  refused with the new problem `TomSecretsFirstRunProblem.dataDirectory`,
  before anything is written.

## 0.2.33

- Pairing: the receiving side names its platform in its `done` answer
  (`tomSecretsReceivePairing`'s `platform`, default the one it runs on),
  and the giving side has it as `TomSecretsPairingGiven.receiverPlatform`
  (null for an older device, or a value that is no lower-case name), so
  the device record of a paired device says what it is.

## 0.2.32

- `TomSecretsTotp.fromEntry` reads KeePass 2.47's other secret fields:
  `TimeOtp-Secret` (UTF-8), `TimeOtp-Secret-Hex` and
  `TimeOtp-Secret-Base64`, in KeePass's order (UTF-8 first). `writeTo`
  removes them, so a stale one never wins in KeePass.
- `TomSecretsTotp.parse`: what a user types or a QR code holds, in one
  place: an `otpauth://` URI, Google Authenticator's
  `otpauth-migration://` export of one TOTP account
  (`TomSecretsTotpMigration`; several accounts or a HOTP one are named,
  not read), a base32 secret, or a hex secret (`hex:` optional; a text
  both base32 and hex is base32). `tomSecretsHexDecode`.
- `TomSecretsTotpFields.all`: every TOTP field.

## 0.2.31

- New vaults are keyed by Argon2id over 64 MiB with 4 iterations (was 3),
  the same on every device: about a third of a second to unlock on the
  fleet's desktops, about a second on a phone. Existing vaults keep the
  parameters they were made with. The doc comment of
  `tomSecretsDefaultArgon2` no longer says the app tunes it per device.

## 0.2.30

- `TomSecretsDeviceSettings.startAtLogin` is gone: nothing read it (the
  app's "Start the app at login" switch is the OS's own login item, Run key
  or autostart entry). Settings written with the key still read; it is
  ignored and not written again.

## 0.2.29

- An Enpass JSON import no longer fails on one passkey it cannot read (a
  private key that is not base64, a JWK without `d`, a PEM or DER that is
  not a key, a credential id that is not base64, a passkey value that is
  not JSON): the item is imported without it, and `notImported` names it
  as a "passkey that could not be read" with the reason, never quoting the
  key. 1PUX and Bitwarden exports were never affected: they convert no
  passkey keys, and the tests now say so.

## 0.2.28

- The Enpass and 1Password imports keep each field's own label: a section
  no longer prefixes it (`Weitere Details · PIN` is now `PIN`); a label
  used twice in one item gets a number (`PIN (2)`). A field named like a
  reserved or passkey field (`tsm.*`, `KPEX_PASSKEY_*`) is written as
  `(imported) <name>`, so it never keeps the reserved prefix.

## 0.2.27

- `tomSecretsRpIdValidFor`: whether a page may use a relying party's
  passkeys, by WebAuthn's rule (https or `http://localhost`, the page's host
  or a domain above it, never a public suffix or an IP address), for the
  service's passkey requests (protocol.md 5.8).

## 0.2.26

- Passkeys for the OS providers (part-password-manager,
  part-os-integration, DP-120): the package as a WebAuthn authenticator.
  - `tomSecretsCreatePasskey` makes ES256 or Ed25519, by the site's order,
    with the `none` attestation.
  - `tomSecretsPasskeyAssertion` signs a sign-in.
  - Both set the flags present, verified, backup eligible and backed up,
    and the counter 0.
  - `tomSecretsPasskeyRegistrationJson` and `tomSecretsPasskeyAssertionJson`
    write the `PublicKeyCredential` JSON; `tomSecretsPasskeyClientDataJson`
    makes an app's client data.
  - `tomSecretsPasskeyKeyOf` reads a passkey's key, `tomSecretsPasskeysIn`
    lists a vault's passkeys.
  - `tomSecretsKeepPasskey` keeps a new passkey in the site's login entry,
    else in a new entry; `tomSecretsPasskeyHome` picks the vault.
  - Checked against py_webauthn 3.0.1 as a relying party.

## 0.2.25

- A magic-wormhole mailbox server as a relay (part-relay, DP-66, DP-180):
  `TomSecretsWormholeRelay` (`wormhole:ws(s)://…`, pairing only) on the
  existing servers unchanged, speaking the mailbox protocol a client needs
  (`bind`, `allocate`, `claim`, `open`, `add`, `release`, `close`, `ping`)
  with the app's own application id (`tomSecretsWormholeAppId`). The
  server allocates the nameplate (the code's number); each frame is one
  mailbox message, so the pairing's SPAKE2 with ML-KEM-768 inside runs
  unchanged; the hosting side's first message (phase `host`) tells the
  joining side that a pairing waits (a claim opens any nameplate, a server
  may refuse its list); the nameplate is released once both sides have the
  mailbox; the hosting side closes after the app's own 10 minutes
  (`tomSecretsWormholeLifetime`); a welcome's `error` is said and a Hashcash
  proof of work answered (`submit-permissions`, `tomSecretsHashcashStamp`).
  `tomSecretsRelayFor` builds it; `tomSecretsWormholePublicServer` names the
  public server. Tested against a fake in the test's process and, by hand,
  against the real `magic-wormhole-mailbox-server` 0.8.0.

## 0.2.24

- The relay client paces its requests (part-relay, DP-65):
  `TomSecretsServerRelay` waits for each HTTP request's and WebSocket
  opening's turn on the relay's `TomSecretsRelayPacer` (one per relay
  address in the process, shared by every client of that relay), within
  `tomSecretsRelayClientBudgets` (5 a second, 60 a minute, 1,000 a day,
  about half of the relay's per-address limits), so a mailbox read of many
  items or a share to many members never gets the address blocked. A turn
  further away than `tomSecretsRelayLongestWait` is refused, naming when
  the next request goes (`TomSecretsRelayBudgetSpent`). A `429` with
  `Retry-After` is waited out and asked again once
  (`tomSecretsRetryAfter`, `TomSecretsRelayUpgradeRefused.retryAfter`).

## 0.2.23

- The approval link through a relay server (part-relay): the pairing's
  public keys may name a relay server and a random link id
  (`TomSecretsPairingPeerKeys.linkRelay` / `linkId`, `tomSecretsNewLinkId`);
  `tomSecretsPairingLink` takes the giving side's, else the receiving
  side's; `TomSecretsTrust.recordPeer(link:, peerIsGiver:)` keeps the relay
  and one channel per direction (`tomSecretsLinkChannelId`) with the host
  and the approver (`relay`, `linkId`). `tomSecretsReceivePairingForSetup`
  takes a `linkRelay`; the receipt keeps the keys it answered with
  (`ownKeys`, `link`), and `TomSecretsFirstRun.runPaired` records the link.

## 0.2.22

- The relay server as a relay (`tsm:<url>`): `TomSecretsServerRelay`, the
  client of `tom_secrets_relay`'s `/v1` API (pairing over its WebSocket
  rendezvous, the approval link with the instance token, the mailbox with
  the recipient's proof); `tomSecretsRelayWebSocket` keeps a refused
  upgrade's status and message (`TomSecretsRelayUpgradeRefused`).
- `tomSecretsRelayFor` builds the relay an id names (GitHub with this
  machine's token, the relay server with its instance token), and
  `tomSecretsRelayNeedsToken` tells whether pairing through it needs a token.
- The `age` format, the member keys and HKDF moved to the new package
  `tom_secrets_age` (no vault format in it, so the relay server can use
  them); this library re-exports it, so nothing changes for its users.

## 0.2.21

- The relay interface (part-relay, phase C): `TomSecretsRelay` (pairing
  `host` / `join`, the approval link `link`, the mailbox `put` / `list` /
  `fetch` / `delete`), `TomSecretsRelayId` (`tsm:`, `wormhole:`, `github:`)
  with each kind's services, `TomSecretsPairingChannel` (an approval-link
  channel with its nameplate), `TomSecretsRelayException` naming the relay.
- GitHub as the relay: `TomSecretsGitHubRelay` over a `TomSecretsRelayFolder`
  (`TomSecretsStorageRelayFolder` on `TomGitHubStorage`, or the app's through
  the service): pairing frames as files under `relay/pair/<nameplate>/`,
  polled every 2 seconds, end markers, the folder deleted by the side that
  ends second and by the next host after an hour; the mailbox on the inbox
  folders; no link.
- `TomSecretsPairingWindow.open` takes a `relayChannel` beside the LAN (or
  alone): the first device that comes takes the code, the other way is
  closed; `relayError` when the relay failed before anyone came.
  `tomSecretsReceivePairingVia` receives through a relay; a relay that
  fails while pairing is thrown as its `TomSecretsRelayException`.
- `tomSecretsReceivePairingForSetup` takes a `relay` and the machine's own
  GitHub tokens (`ownTokens`), which also open a primary whose token the
  bundle does not carry.
- `TomSecretsMetadata.mailboxRelay` (`tsm.mailbox-relay`): the relay whose
  mailbox a shared vault's members use.

## 0.2.20

- A PGP key `dart_pg` refuses (an RSA key below 2048 bits, a v3 key) is read
  by a minimal reader of the package's own (packet framing with partial
  lengths, v3 and v4 key packets, user ids, self-signature subpackets), by
  the same rules: it shows its fingerprint, user ids and expiry, gets
  Expires, and the health report flags it short. Its public key is derived
  from the secret key as GnuPG exports it.

## 0.2.19

- PGP keys checked against GnuPG 2.5: a generated RSA key's primes are
  written p < q, which GnuPG requires (it refused `dart_pg`'s keys as "Bad
  secret key"); the expiry counts from the key's creation (RFC 9580
  5.2.3.13), as GnuPG shows it; key information is read from the packets
  (the primary user id, else the latest self-signature), so a GnuPG Ed25519
  key whose signature has a short `r` reads instead of being refused.
  `tomSecretsPgpPublicOf` derives the public key block without the
  passphrase. Ed25519 is no longer flagged short; DSA and ElGamal keys are
  measured against 3072 bits. `dart_pg` is held below 2.2.0. A live test
  runs the round trip where `gpg` is on the PATH.

## 0.2.18

- Typed certificates and PGP keys (part-structure, part-sharing, BP-33,
  DP-179): `tomSecretsGenerateCertificate` (ECDSA P-384, RSA 4096 where a
  tool needs RSA; self-signed with a CSR), `TomSecretsCertificateInfo`
  (validity, key length, fingerprint, SANs), `tomSecretsWriteCertificate` /
  `tomSecretsCertificateOf` (`certificate.pem`, `private-key.pem` or a
  PKCS#12 bundle; Expires from `notAfter`); `tomSecretsGeneratePgpKey`
  (ECDSA P-384 with an ECDH subkey, RSA 4096; locked with a generated
  passphrase), `TomSecretsPgpKeyInfo`, `tomSecretsWritePgpKey` /
  `tomSecretsPgpKeyOf` (Expires the key's expiry); `tomSecretsTypedFileField`
  (what `getFile` serves without a field). Through `basic_utils` (MIT) and
  `dart_pg` (BSD-3).
- The health report flags short certificate and PGP keys (RSA below 3072
  bits, curves below 256), never refusing them.

## 0.2.17

- The guided rotation of the own vaults (part-key-rotation, DP-84): a
  vault entry's next keys (`TomSecretsVaultKeys.nextPassword`,
  `nextKeyFile`, `nextOuterKey`, `hasNext`) and the old repository key a
  two-slot file keeps (`previousOuterKey`, `writtenOuterKeys`), `copyWith`;
  the primary's own next keys (`TomSecretsPrimaryNextKeys` in
  `.tom-secrets/next-keys`); `tomSecretsTakeNextKeys` (a device's record
  gets the new key ids, it leaves the rotations' pending);
  `TomSecretsDeviceRecords.takeKeyIds`, `missingKey`.
- An outer key text may name several repository keys, the newest first
  (`tomSecretsOuterKeyList`, `tomSecretsJoinOuterKeys`):
  `tomSecretsOuterCodecFor` writes a slot for each. `tomSecretsVaultKeyIds`
  (the key ids as pairing records them).

## 0.2.16

- The `age` passphrase recipient (part-sharing): `scrypt` stanzas,
  `tomSecretsAgeEncryptPassphrase` (work factor 18 by default, scrypt in
  another isolate), `TomSecretsAgePassphraseIdentity` (work factors above
  22 refused), `tomSecretsAgeIsPassphrase`; an `scrypt` stanza beside
  another is refused, as `age` does. Checked against the age testkit's
  scrypt vectors and `filippo.io/age` v1.3.2 both ways.
- Single-entry exports (part-sharing, BP-34): `TomSecretsShare` (the JSON
  document `tsm.share` v1: entries with fields, tags, attachments, expiry,
  type and `tsm.key`; the sender), `tomSecretsShareOf`,
  `tomSecretsWriteShare` (to members' keys, under a passphrase or to
  classical keys), `tomSecretsReadShare`, `tomSecretsImportShare` (new
  entries), `tomSecretsShareFitsQr`, `tomSecretsLooksLikeShare`.
- The inbox folders: `tomSecretsInboxPath`, `tomSecretsNewInboxName`,
  `tomSecretsInboxDate`, `tomSecretsInboxExpired` (30 days),
  `tomSecretsIsInboxMember`, `tomSecretsIsInboxName`.

## 0.2.15

- The rotation record (part-key-rotation, DP-85): `TomSecretsRotations`
  over `.tom-secrets/rotations` (start refused while a rotation of the same
  target runs: the record is the lock; update; end), `TomSecretsRotation`
  (kind, target, old and new key ids, started, switched, migration end,
  pending), `TomSecretsRotationKind`, `tomSecretsRotationPeriod` (14 days),
  `tomSecretsKeyId`.
- `TomSecretsSharedVaultKeys.withoutRecipient` (a member's old key dropped
  at the finish of its rotation, the vault's keys kept), `rotated()` (new
  keys, the same members), `keyId`.
- `TomSecretsDeviceSettings.memberKeyAgeMonths` (DP-85: 24).

## 0.2.14

- The `age` v1 file format (part-sharing, DP-63, DP-177):
  `tomSecretsAgeEncrypt` to hybrid (`mlkem768x25519`: HPKE base mode with
  X-Wing, HKDF-SHA256, ChaCha20-Poly1305) or classical (`X25519`)
  recipients, never both; `tomSecretsAgeDecrypt` with member keys
  (`TomSecretsAgeHybridIdentity`) or classical identities
  (`TomSecretsAgeX25519Identity`); the armour (`tomSecretsAgeArmor`,
  `tomSecretsAgeDearmor`). The reader passes every hybrid vector of the age
  testkit (`test/fixtures/age/`); files go both ways with
  `filippo.io/age` v1.3.2 (hybrid with two recipients, empty, one and
  several 64 KiB chunks, armoured, X25519).
- Shared vaults (part-sharing, part-stores): `TomSecretsSharedVaultKeys`
  (a KeePass key file and, when outer encrypted, a repository key, and the
  members), the recipients file `<vault>.keys.age` written to every
  member's hybrid key and read with a member key
  (`tomSecretsWriteRecipientsFile`, `tomSecretsReadRecipientsFile`,
  plaintext `tsm-shared-vault-keys/1`), adding a member (keys kept) and
  removing one (new keys), `tomSecretsNewSharedVault` (kind `shared`, a key
  file alone), `tomSecretsRecipientsFileName`; `tomSecretsBech32Data`.

## 0.2.13

- Member keys (part-sharing, DP-63, DP-177): `TomSecretsMemberKey`, a
  hybrid `age` v1.3 identity (`AGE-SECRET-KEY-PQ-1…`) generated or parsed,
  its recipient `age1pq1…` (X25519 + ML-KEM-768, `tom_pqc`'s X-Wing);
  `TomSecretsAgeRecipient` reads hybrid and classical `age1…` recipients
  (Bech32 without a length limit; plugin keys, classical identities, bad
  checksums and invalid ML-KEM keys refused), with the fingerprint (base32
  SHA-256 of the recipient) and its short form. The published key file in
  `age`'s recipients-file format (`tomSecretsMemberKeyFile`,
  `tomSecretsReadMemberKeys`). The entry types `member-key` and `member`
  in the primary vault's `tsm.sharing` group, which resolution skips
  (`tomSecretsAddMemberKey`, `tomSecretsAddMember`, `tomSecretsMembers`,
  `tomSecretsMarkMemberChecked`). Checked against `filippo.io/age` v1.3.2.

## 0.2.12

- Auto-type's OS-independent half (part-password-manager, DP-41):
  KeePass's sequence syntax parsed into actions (`tomSecretsParseAutoType`:
  placeholders, special keys with repeat counts, `+ ^ % @` modifiers on a
  key or a group, `~`, `{DELAY n}`, `{DELAY=n}`, escaped characters;
  `tomSecretsAutoTypeValues`), window title patterns
  (`tomSecretsAutoTypeWindowMatches`: wildcards or `//regex//`), the
  sequence an entry types into a window (`tomSecretsAutoTypeSequenceFor`:
  an association's, the entry's, the group's, the default), the entries
  fitting a window (`tomSecretsAutoTypeCandidates`). The merge and
  `tomSecretsCopyEntry` carry an entry's auto-type settings; the library
  re-exports `KdbxAutoTypeSettings` and `KdbxAutoTypeAssociation`. Needs
  `tom_kdbx_store` 0.2.6.

## 0.2.11

- `TomSecretsBrowser` (0.2.10) is `TomSecretsCsvBrowser`: the name clashed
  with `tom_secrets_client`'s browser hosts, which the apps import beside
  this library.

## 0.2.10

- The other imports and the exports (part-password-manager, DP-40):
  Bitwarden's JSON export, plain or password-protected (PBKDF2 or
  Argon2id, HKDF, AES-256-CBC with HMAC; a wrong password and the
  account-restricted export refused), folders as groups, cards and
  identities as 1Password's, SSH keys typed (`tomSecretsReadBitwardenJson`);
  the browsers' CSV exports with the CSV hash identity
  (`tomSecretsReadBrowserCsv`, `TomSecretsBrowser`); another KDBX file as a
  group or merged (`tomSecretsImportKdbxAsGroup`,
  `tomSecretsImportKdbxMerged`, `tomSecretsCopyEntry`); exports to KDBX
  under new credentials, CSV and Bitwarden JSON (`tomSecretsExportKdbx`,
  `tomSecretsExportCsv`, `tomSecretsExportBitwardenJson`,
  `TomSecretsExport`).

## 0.2.9

- The health report (part-password-manager, DP-39, DP-179):
  `tomSecretsHealthReport` lists weak passwords (`tomSecretsPasswordStrength`,
  zxcvbn with the entry's own words), reused ones across the vaults given,
  old ones (`tomSecretsPasswordChanged`, from the history; one year by
  default, `TomSecretsHealthPolicy`), entries expiring within 30 days or
  expired, short SSH keys (`TomSecretsKeyStrength`: RSA below 3072 bits,
  curves below 256, DSA) and breached passwords. `TomSecretsBreachCheck`
  asks the Have I Been Pwned range API with the SHA-1 prefix only and
  `Add-Padding: true`, caching counts per hash in memory; `tsm.breachCheck`
  `off` keeps an entry out (`tomSecretsSetBreachCheckExcluded`). New
  dependency: `zxcvbn` (MIT).

## 0.2.8

- The OS unlock (part-os-unlock, DP-72): lock mode (c)
  `TomSecretsLockMode.osUnlock` (relock on idle or at the screen lock,
  unlock with Touch ID or Windows Hello through the app; on idle it locks
  like (b)); `tomSecretsCompositeKey` (the 32 bytes the OS unlock keeps
  instead of the password text) and `tomSecretsVaultCredentials(compositeKey:)`
  opening a vault with it. Needs `tom_kdbx_store` 0.2.5.

## 0.2.7

- The GitHub App sign-in's records (part-key-rotation §3, DP-83, DP-155):
  the primary's metadata keeps the App's client id
  (`TomSecretsMetadata.githubAppClientId`, `tsm.github-app-client-id`;
  `copyWith(githubAppClientId:, clearGithubAppClientId:)`); a device record
  names how the device reaches GitHub (`TomSecretsGitHubAuth` `app` or
  `token`) and when its token expires (`githubAuth`,
  `githubTokenExpires`, `withGitHub`, `TomSecretsDeviceRecords.setGitHub`).

## 0.2.6

- The agent's side of SSH (part-os-integration, DP-48, DP-49):
  `TomSecretsSshPrivateKey.decode` reads a private key file with its
  passphrase (OpenSSH `openssh-key-v1` unencrypted or under `bcrypt_pbkdf`
  with AES-CTR, -CBC or -GCM; PEM PKCS#1 and SEC1, also `DEK-Info`-encrypted
  with AES-CBC or DES-EDE3-CBC; PKCS#8, also PBES2-encrypted) and signs as
  SSH does (Ed25519; ECDSA P-256/P-384/P-521 with RFC 6979 nonces;
  `rsa-sha2-256` / `rsa-sha2-512`, never SHA-1); `tomSecretsSshVerify`
  checks a signature; `tomSecretsBcryptPbkdf` is OpenBSD's KDF.
- The agent protocol (draft-miller-ssh-agent): `TomSecretsSshAgentFramer`,
  `TomSecretsSshAgentConnection` over a `TomSecretsSshAgentBackend`
  (identities, signatures, `session-bind@openssh.com` checked and recorded,
  a user authentication on a bound connection checked against its session,
  everything else refused), `TomSecretsSshSignRequest` with its destination,
  forwarding and purpose (`userauth`, `sshsig` with its namespace).
- `TomSecretsSshGrantSecret`: an agent grant's secret, `ssh-key [host
  <fingerprints>] [forward] <target>`; `tomSecretsSshAgentStateOf`: whether
  the agent serves an entry's key and why not, and whether each use is
  confirmed; `tomSecretsKnownHostNames`; `tomSecretsSshFingerprint`.
- `TomSecretsKeeAgentSettings.copyWith`, `tomSecretsKeeAgentSettingsOf`,
  `tomSecretsWriteKeeAgentSettings`.
- The vault setting `tsm.ssh-confirm` (`TomSecretsMetadata.sshConfirm`,
  `copyWith`): every agent signature with a key of the vault is confirmed.
- PKCS#8 EC keys with explicit curve parameters (LibreSSL's `ssh-keygen -m
  PKCS8`) are read.

## 0.2.5

- The typed SSH key (part-structure, DP-5): `tomSecretsWriteSshKey` makes an
  entry `ssh-key` with the private key as a protected attachment and
  `KeeAgent.settings` naming it (`TomSecretsKeeAgentSettings`, written as
  KeePassXC writes it, UTF-16); `tomSecretsSshKeyOf` finds an entry's key.
- `TomSecretsSshKeyInfo.parse` reads a private key file without its
  passphrase: OpenSSH (encrypted or not), PKCS#1, SEC1 (named or explicit
  curves), PKCS#8; the type, the public key as `authorized_keys` writes it,
  the fingerprint, the size.
- `tomSecretsGenerateSshKey` (DP-179): Ed25519, or RSA 4096 for a tool that
  needs RSA, written in OpenSSH's format.
- `tomSecretsMigrateSshKeys`: phase A's notes holding a key (and KeePassXC's
  entries) become typed SSH keys, their old state in the history.
- The 1Password import types an SSH key whose key the export carries.

## 0.2.4

- URL matching of login entries (part-browser, protocol.md 5.7):
  `tomSecretsMatchLogins` (the entries of a page, exact host before domain,
  then the last used, then by title; a frame only when it is the same site),
  `TomSecretsSiteUrl` (normalised: https without a scheme, punycode hosts,
  default ports dropped), `tomSecretsMatchSiteUrl` with the
  `tsm.urlMatch` rules `domain`, `host`, `exact`, `never`
  (`TomSecretsEntryFields.urlMatch`), `tomSecretsRegistrableDomain` after
  the Public Suffix List, which the package carries as data
  (`tool/update_public_suffix_list.py`; MPL-2.0, see THIRD_PARTY.md).

## 0.2.3

- `tomSecretsReceivePairingForSetup` takes `linkAddress`: where the new
  machine's approval link will listen, sent to the giving machine with its
  keys so the giver records it and opens the link; checked with
  `tom_secrets_client`'s `tomSecretsApprovalLinkProblem`. Needs
  `tom_secrets_client` 0.2.4.

## 0.2.2

- The README rewritten as the package's manual; API summaries of every area in `doc/api/`.

## 0.2.1

- Setting a machine up by pairing (part-sharing):
  `tomSecretsReceivePairingForSetup` receives with fresh trust material and
  refuses a bundle a new machine cannot be set up from
  (`tomSecretsPairingSetupProblem`: the primary missing, a `github:`
  primary without its token); `TomSecretsFirstRun.runPaired` sets the
  machine up from the receipt; `tomSecretsParsePairingAddress` reads the
  `host:port` the giving side shows.
- The pairing: a receiving side may refuse the bundle
  (`TomSecretsPairingRefusal`, `{"op":"refused","reason"}`), which ends it
  with `TomSecretsPairingFailure.refused` on both sides.
- `TomSecretsTrust.recordPeer`: what a pairing gave, recorded in the trust
  material.

## 0.2.0

- Pairing (part-sharing, DP-60–DP-64, DP-177):
  - `TomSecretsSpake2`: SPAKE2 as RFC 9382 specifies it (P256-SHA256-HKDF-HMAC,
    the RFC's M and N, key confirmation), checked with the RFC's test vectors,
    refusing a point off the curve.
  - `tomSecretsGivePairing` / `tomSecretsReceivePairing`: the pairing over a
    channel. The code (`TomSecretsPairingCode`, `<number>-<word>-<word>`)
    proved by SPAKE2, an ML-KEM-768 exchange inside, the session key mixing
    both secrets with the transcript; then the giving side's bundle
    (`TomSecretsPairingBundle`: vaults with their key files and repository
    keys, the shared configuration, tokens pasted for the device, its public
    keys), the receiving side's public keys, and the approval-token key both
    derive.
  - `TomSecretsPairingWindow`: the giving side's window on the LAN and VPN
    addresses only, the first connection only, five minutes.
  - `tomSecretsReceivePairingAt`: the receiving side over TCP.
- `TomSecretsDeviceRecords`: the device records of the primary
  (`.tom-secrets/devices`, DP-62).
- `TomSecretsLinkFrameReader`: the approval link's framing, for pairing.

## 0.1.6

- `TomSecretsLinkSession.underPreviousKey`: on the host, whether the
  approver connected under the host's previous link key, so the host passes
  it the new one.

## 0.1.5

- A device rotates its own key pairs (part-key-rotation):
  `TomSecretsTrust.rotateApproverKey` makes a new hybrid approver pair and
  answers the key-change statement signed by the old and the new pair;
  `rotateLinkKey` makes a new approval-link pair and keeps the previous one
  for the hosts the new key has not reached (`linkKeyFor`,
  `markLinkKeyDelivered`, `linkKeyPending`) during the migration period
  (`tomSecretsLinkKeyMigration`, 14 days; `expirePreviousLinkKey`;
  `previousLinkKey`, kept to the end of the period while approvers are
  recorded).
- `TomSecretsLinkSession.respond(previousMe:)` also answers an approver that
  still holds the host's previous link key.

## 0.1.4

- `TomSecretsVaultUnit.rekey`: commits a re-keyed file as it is in one commit
  on top of the base's head (never merged; a moved branch is refused with
  `TomCasConflictException`), after which the unit reads and writes with the
  new credentials and outer layer.

## 0.1.3

- `TomSecretsVaultUnit.mergeOverRemote` merges a working copy handed in
  with `replaceWorking(stored:)` over the rewritten remote instead of
  pushing the bytes it was given, and `takeRemote` drops those bytes.

## 0.1.2

- The device settings carry the rotation ages and the reminder start of
  DP-85: `otherKeyWarningDays` (30), `keyPairAgeMonths` (24),
  `primaryKeyAgeMonths` (24), `vaultKeyAgeMonths` (12).

## 0.1.1

- `TomSecretsResolver.explain`: a request explained step by step (the
  request's values, every candidate kept with its rank vector or dropped by
  the binding that drops it, the outcome with its winner or tied candidates),
  ranked through the same code as `resolve`.

## 0.1.0

- Stores over KDBX files with their index (logical paths, bindings, keys),
  overlays in both placements, the metadata entry and `tsm.config`, dimensions
  with priority, configured defaults and `fallback_to_default`, resolution
  with its rank vectors, ambiguity and fields (string fields, attachments,
  `totp`, refused passkey fields), the KDBX mapping and TOTP (RFC 6238, the
  three conventions).
- Vault locators, the GitHub cycle as a `tom_core_sync` sync unit over
  `tom_core_storage` (`TomGitHubStorage`, no clone), the three-way vault merge
  with conflict records, and the primary vault's `.tom-secrets/vaults`.
- `tomSecretsDeviceCommitter`: the device as author and committer of the
  cycle's commits (`<device>@tsm.invalid`), for `TomGitHubStorage.committer`
  (tom_core_storage 0.1.1).
- Signed objects, approval codes and tokens, the approval link (both roles),
  the grants group `tsm.grants/<host>` and the device's trust material
  (protocol.md 9; `tom_pqc` for ML-DSA-65 and ML-KEM-768).
- `TomSecretsFieldValue` held as a `TomProtectedValue` (tom_crypto 1.5.0):
  `withBytes` hands out bytes zeroed after use, `dispose` zeroes it without
  touching the vault's attachment.
- Key files (`TomSecretsKeyFile`, KeePass 2.0 XML) in the composite key, the
  key derived once from the file's bytes as KeePass derives it, and
  the `.tsmx` outer format with key slots under XChaCha20-Poly1305 (default)
  or AES-256-GCM (`tomSecretsOuterEncrypt` / `Decrypt`,
  `TomSecretsOuterCodec`, `TomSecretsRepositoryKey`).
- New vaults (`tomSecretsNewVault`): KDBX 4.1 keyed through Argon2id,
  `tomSecretsDefaultArgon2` (64 MiB, 3 iterations); `TomSecretsVaultUnit.create`
  refuses a file keyed otherwise.
- The offline cache (`TomSecretsOfflineCache`) in the vault cycle: kept on
  every read and write, opened from when the remote is unreachable or refuses
  the token; telling a compaction from a force push (`tomSecretsClassifyMove`,
  `TomSecretsCommitReader`, `TomSecretsHistoryRewritten`, `mergeOverRemote`);
  the app's compaction with `tom_git` (`tomSecretsCompact`) and the
  compaction workflow, script and configuration for the vault repositories
  (`tomSecretsCompactionFiles`).
- Imports (`tomSecretsImport`, `TomSecretsImportSource`, the report) and the
  1Password importer for 1PUX and CSV (`tomSecretsRead1Pux`,
  `tomSecretsRead1PasswordCsv`).
- The Enpass importer for JSON and CSV (`tomSecretsReadEnpassJson`,
  `tomSecretsReadEnpassCsv`) with passkeys into `KPEX_PASSKEY_*`
  (`TomSecretsPasskey`, `tomSecretsPasskeyPem`), and the Enpass JSON export
  (`tomSecretsExportEnpassJson`). Imports know folders, trashed items and
  kept passkeys.
- The device settings and their container with the key modes
  (`TomSecretsDeviceSettings`, `TomSecretsDeviceContainer`,
  `TomSecretsDeviceKeys`, `TomSecretsLockPolicy`); the KDBX types the other
  packages handle are re-exported (DP-29). A `.tom-secrets` group is never
  indexed, at any depth.
- The first run (`TomSecretsFirstRun`): a primary created or opened, local
  or on GitHub, its key file and repository key kept in the device keychain
  (`tsm.key-file.<id>`, `tsm.repository-key.<id>`), `tsm.keys-due` 24 months on,
  the device settings and `bootstrap.yaml`; a `.tsmx` rewrite keeps its
  cipher; a `.kdbx.tsmx` file's store name drops both suffixes.
