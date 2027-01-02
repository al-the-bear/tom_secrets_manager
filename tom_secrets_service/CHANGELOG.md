# Changelog

## 0.144.0

- **[D]** Containers on a Docker host (D-A, protocol.md 6.34, decision 108;
  tom_deploy's `dptsm7`): with `TSM_DOCKER_HOST` the service binds a
  second client socket for the host's containers (`TSM_NODE_SOCKET`,
  default `/run/tsm/client.sock`, folder 0755, socket 0666) and names each
  caller by its container: its id from the cgroup, its Compose project and
  service, name and image id from the Docker Engine
  (`GET /containers/<id>/json` on `TSM_DOCKER_SOCKET`), as
  `identity.container`. Grants `docker <host>/<project>/<service>[ image
  <id>][ exe <path>[ sha256:<hex>]]` name it, and nothing else does; a
  container no grant of its Compose service names is refused at connect
  and at every request (`denied` `container`), one whose image a pinned
  grant does not name (`image`), one the Engine does not know or outside
  Compose (`unidentifiable`); a lasting answer names the Compose service
  and its image unless untick. The connection is followed by the process
  that connected, as a pod's.
- `test/docker_host_test.dart`: the delivery end to end on a
  Docker-in-Docker test host (tom_secrets_build's `:docker-host`).

## 0.143.0

- **[D]** The vault listing (protocol.md 5.14, the feature `vaults`,
  decision 107; tom_deploy's `dptsm6`): `vaults.list` answers the stores
  this device serves in a realm with their kinds, environments (dimension
  values of the binding, the overlay groups and the environment profiles)
  and the realm's security profile, to a client holding at least one
  `allow` grant, with no prompt (`denied` `not_granted` otherwise); no
  entry and no value; audited (`vaults`).
- On tom_secrets_core 0.6.40 and tom_secrets_client 0.4.23.

## 0.142.0

- **[D]** Configuration entries (protocol.md 5.13, the feature `config`,
  decision 106; tom_deploy's `dptsm5`): `config.get` answers a `config`
  entry's plain fields and version, decided by the program's grant of the
  reference with no prompt (as a requested entry); an entry of another type
  is `denied` `not_config`, a configuration entry holding a protected value
  or an attachment `denied` `secret_field`, so it never answers a secret;
  audited (`config`, with the purpose).
- On tom_secrets_core 0.6.39 and tom_secrets_client 0.4.22.

## 0.141.0

- **[D]** Fingerprints of values (protocol.md 5.12, the feature
  `fingerprints`, decision 105; tom_deploy's `dptsm4`): `fingerprint`
  answers a keyed hash of each reference's value in a context with the
  entry's version, `fingerprint.compare` whether a candidate copy is the
  value, compared here; both decided as a value request of the same
  references (the prompt and the audit name `fingerprint` `{context,
  compare?}`), neither answering a value or the key. The vault's
  fingerprint key is made and written at its first fingerprint
  (`unavailable` reason `fingerprint_key` where the vault cannot be
  written); a derived credential has none (`unsupported` reason
  `derived`).
- On tom_secrets_core 0.6.38 and tom_secrets_client 0.4.21.

## 0.140.0

- **[D]** A purpose on value requests (protocol.md 5.2, decision 104;
  tom_deploy's `dptsm3`): `get`, `getMany` and `getFile` take `purpose`
  (one line, at most 512 bytes; else `malformed` reason `purpose`), shown
  in `approval_needed.purpose` (also on a published waiting request and
  over the approval link) and written to every audit record of the request
  (`audit.query` `purpose`), including a picked login's and a derived
  credential's; it never decides anything.
- **[D]** The all-hosts release scope (protocol.md 6.31):
  `host.releaseKey.set` and `host.release.publish` take `host` `*`, kept in
  the primary's `.tom-secrets/release-keys` entry `*` and written to
  `releases/_all/`; every host whose keys live in the primary takes them
  beside its own, so one statement of the workspace's release key carries
  a fleet tool's hash-pinned grant on every device.
- **[D]** `generate` makes a `release-key` (the key pair a release
  pipeline signs with, kept in the entry).
- On tom_secrets_core 0.6.37 and tom_secrets_client 0.4.20.

## 0.139.0

- On tom_secrets_core 0.6.36 and tom_secrets_client 0.4.19.
- **[D]** Requested entries (protocol.md 5.11), offered as the feature
  `requests` (tom_deploy's `dptsm2`): `entry.request {ref, fields,
  dimensions?, purpose}` makes the entry with the fields named and empty
  (text, secret, file) and the marker `tsm.requested` (the program as
  measured, its name, the purpose, the fields), or adds the fields an
  existing entry lacks with its values kept, and answers
  `entry.requested` with the `tsm-entry:` link; `entry.state` answers
  `entry.fields`, set or empty per field (the named ones, else the
  requested ones) and who requested it, never a value.
  `TomSecretsEntryRequestPolicy` decides both by the grant of the
  reference, with no prompt (none: `denied`, `not_granted`). Audited
  (`requested`). Not for the browser host or the passkey plugin.

## 0.138.0

- On tom_secrets_core 0.6.35 and tom_secrets_client 0.4.18.
- **[D]** Generated entries (protocol.md 5.10), offered as the feature
  `generate` (tom_deploy's `dptsm1`): `generate {ref, kind, params?,
  dimensions?, purpose, replace?}` makes an entry's value inside the
  service (password, random bytes, Ed25519, RSA and EC key pairs, SSH,
  PGP, Android keystore, self-signed certificate), writes it as the
  service's own edit (an overlay of the dimensions asked for) and answers
  `generated` with the reference, the UUID and a key pair's public half,
  never the value. A `never` grant of the reference refuses it; in a
  development vault on a device whose profile is not `production` an
  `allow` grant decides it; everywhere else an approver confirms it once
  (`approval_needed` with `generate` and `confirmOnly`, an approval code
  without an approver connected); `wait` false or `timeoutMs` 0 answers
  `approval_needed` at once. An existing entry is `denied` (`exists`)
  unless `replace`, which keeps the old value in the history. Audited
  (`generated` / `replaced`, the purpose in `refs`). Not for the browser
  host or the passkey plugin.

## 0.137.0

- On tom_secrets_core 0.6.32.
- **[D]** A server group's security profile (protocol.md 6.12, 6.28):
  `group.profile {group, profile, password?}` writes a statement for the
  group's host into its key file (a development profile with the master
  password typed again, tsm only where command-line approvals are on),
  takes the vaults the profile may not serve off in the same write,
  audits it and tells `security_profile`; a member without a statement of
  its own takes the group's; `group.vaults.set` naming a vault the group's
  profile may not serve is refused (`denied`, reason `profile`);
  `groups.list` names each group's `profile`.

## 0.136.0

- On tom_secrets_core 0.6.31 and tom_secrets_client 0.4.17.
- **[D]** File keys (protocol.md 5.5, 5.7), offered as the feature
  `fileKeys`: a helper's `match` and `propose` take `fileKey` in place of
  `url` (the logins naming the file, a pick at the approvers' prompt; a
  file's password proposed with its name and `toModify`, a known one
  answered `known`); `rekeyFile` moves a file key on the logins the
  helper's `allow` grants cover, never a system vault's, writing each vault
  itself without a prompt, audited. The browser host keeps web URLs: a
  `fileKey` or `rekeyFile` from it is `denied` (`not_allowed_op`).
- `office-credential-tsm` is a helper name, its `get`, `store`, `update`
  and `erase` helper calls.

## 0.135.0

- On tom_secrets_core 0.6.30.
- **[D]** A re-keyed save of a shared vault on a tsm server whose primary
  entry names a new key of its own there (a member removed, its keys
  rotated) writes the vault and its recipients file with the key it was
  read with, then, as a client admin, replaces that key by the new one in
  the vault's device list: the removed member's old key is refused for the
  vault and the files beside it from its next request. A member whose old
  key the server refuses reads the recipients file as a client admin, so
  the new key is taken up from it.

## 0.134.0

- **[D]** Approvers list a server by its slot key in the device list of
  every `tsm:` vault its key file serves (role `server`, access `read`,
  protocol.md 6.10, 6.17), signed as the client's admin, and write the
  vault into the key file without its realm key; the server reads it
  through its slot key's session (6.11). A group's active members are
  listed the same way, a removed member taken off. A vault taken out of a
  key file, a revoked or compromised server lose their listing, so the
  server's session ends at its next request. A vault whose list cannot be
  written keeps its realm key for now and the next sync tries again; a key
  file written before is written again at the approver's next unlock. A
  server whose key file still holds a `tsm:` vault's realm key names it in
  `status.control` (`realmKeyVaults`, warning `realm_key`).

## 0.133.0

- On tom_secrets_core 0.6.29.
- **[D]** A server-mode host reads a `tsm:` vault through a slot key's
  session (protocol.md 6.11, 6.17 step 2): a vault its key file names with
  the server's identity key and no realm key is opened, refreshed and
  subscribed to with a session from the host's slot key, under its host
  name (`TomSecretsTsmAccess.slot`). Such a vault is read-only: a save,
  re-key or file beside it is refused (`denied`, reason `read_only`)
  before anything is sent, and no head is signed for it (the head log is
  still checked). A host the vault's list no longer names loses it at its
  next request.

## 0.132.0

- **[D]** Environment profiles (protocol.md 5.9, 7.3): `profile.resolve`
  answers a profile's plan without a value and without a grant; a
  `getMany` of the service's own `tsm` naming its `profile` is checked
  against the plan now (a changed digest `profile_changed`, a reference
  that is no variable of it `profile`) and decided for the identity
  carrying the profile, so the prompt and the audit name it; its lasting
  grant is `tsm-env <digest> <tsm> => <folder> => <command> =>
  <arguments>`, and a profile changed in any variable, reference,
  delivery or dimension asks again; a `tsm-run` grant never covers a run
  with a profile. On a `production` device a variable of a `system` vault
  that names no delivery is delivered by pipe (Linux, macOS). The feature
  `profiles` in `welcome`.

## 0.131.0

- **[D]** A confidential server's slot key released by the tsm server
  when no approver answers (protocol.md 6.11): `host.confidential.set`
  takes `releaseServer {address, client, realm, serverIdentity}` (or
  `false`); the approver, a client admin there, writes the expectation
  with the escrowed slot key into that realm (`confidential.set`) before
  it writes the key file, and removes it from a tsm server it replaces.
  The server keeps the address its key file names in
  `confidential-server.json` and, when no approver has released its key
  30 seconds into its start (`confidentialServerAfter`), asks the tsm
  server every 30 seconds (`TomSecretsConfidentialServerAsk`): a
  challenge, then evidence binding it and the server's identity;
  `releasedBy` then names `tsm server <address>`.
- The evidence checks live in `tom_secrets_attestation` 0.1.3, which the
  tsm server shares: `tomSecretsCheckConfidentialRequest` (the checks
  without the sealing; `tomSecretsCheckReleaseRequest` seals what it
  answers), `tomSecretsConfidentialServerBinding`, `TomSecretsAmdKds`,
  `TomSecretsIntelPcs`, `TomSecretsAzureVtpmEvidence`, re-exported from
  here. Core 0.6.27.

## 0.130.0

- **[D]** A server on an Azure confidential VM (security.md, A
  confidential VM (M2); protocol.md 6.11): where configfs-tsm gives no
  report, `TomSecretsAzureVtpmGuest` takes its evidence from the vTPM of
  Azure's paravisor (tpm2-tools: the HCL report at NV index 0x01400001, a
  quote of PCRs 0 to 23 under the attestation key 0x81000003 with the
  binding's SHA-256 as qualifying data) and Azure's instance metadata
  service (the TD report's quote on TDX, the VCEK and AMD's chain on
  SEV-SNP); `release_needed` carries it as `azure`
  (`TomSecretsAzureVtpmEvidence`). The approver checks the hardware report
  as before, then the HCL and the vTPM quote (`tom_secrets_core` 0.6.26),
  against an expectation of PCRs (`azure-snp`, `azure-tdx`).
  `tomSecretsDetectConfidentialGuest`.

## 0.129.1

- **[D]** A SEV-SNP report the cloud's VLEK signed (AWS) is checked
  against AMD's VLEK revocation list (`/vlek/v1/<product>/crl`,
  `TomSecretsAmdKds.crl(kind:)`), not the VCEK's.

## 0.129.0

- **[D]** A confidential VM's release also checks the platform's TCB and
  revocations (security.md, A confidential VM (M2); protocol.md 6.11): the
  approver fetches AMD's revocation list of the product from AMD's KDS
  (`TomSecretsAmdKds.crl`) and Intel's PCS collateral of a TDX quote (TCB
  info of its FMSPC, the TD QE identity, the PCK and root CA revocation
  lists; `TomSecretsIntelPcs`), each kept for an hour, and checks them with
  `tom_secrets_core` 0.6.25: a revoked key or a `Revoked` status is refused
  (`revoked`), a TCB below the server's minimum or a status its approvers
  do not accept (`tcb`), collateral that could not be had or does not hold
  only when they require it (`collateral`). The release's audit record
  names the TCB status and what was not checked.
- **[D]** `host.confidential.set` takes `minimumTcb` (SEV-SNP: `bl`,
  `tee`, `snp`, `ucode`, `fmc`), `acceptedTcbStatuses` (TDX) and
  `requireCollateral`, kept in the expectation (`tcb`); the configuration's
  `intelPcs`.
- Remote admin's listener is bound again a few times when its port is
  still held right after a restart, instead of the service going on
  without it.

## 0.128.0

- **[D]** A server on a confidential VM (AMD SEV-SNP, Intel TDX;
  security.md, Measured key release, M2; protocol.md 6.11): its slot key
  is escrowed in its key file (`host.confidential.set {escrow}`, asked of
  it over the approval link, `confidential.escrow`) and written nowhere on
  the VM from then on; at each start it waits on its approval link for an
  approver and, per session, sends evidence from configfs-tsm binding the
  session's handshake hash, a one-time hybrid key and its version
  (`release_needed`); the approver checks it against AMD's or Intel's
  chain (fetching a missing VCEK and chain from AMD's key distribution
  service) and the expected launch measurement and version, then releases
  the key sealed to the one-time key (`release_key`) or says why not
  (`release_refused`), audited either way. It reports the protection level
  `confidential` and `status.identity.confidential`.
- **[D]** `host.confidential.get` / `host.confidential.set` on an approver:
  the platform, the image's confidential release statement (the next one
  during an update, `finish`, `cancelNext`), the host data its launcher
  sets, the escrow, and its removal (the slot key given back first).
- The approval link's listener and relay channels hand their sessions to a
  callback, so a confidential server's start takes them before it unlocks.
- On tom_secrets_core 0.6.24: a single server's release keys are kept in
  its key file (they were dropped when it was written).

## 0.127.0

- **[D]** A server in a Nitro enclave reports its identity key kept and
  protected `measured` (`status.identity`, protocol.md 6.11): the key comes
  out of the state KMS released to the measured image alone. The enclave
  no longer runs with the plain-file allowance of the tests' services.
- **[D]** The enclave's status for its parent: a `status` stream on the
  enclave's channel answers `statusReport` without vault or repository
  names, keys, links or stores (the served vaults counted), and the parent
  answers `tsm status` with it on `enclave-status.sock` (0600, the peer
  measured), with its own facts (`{parent, enclave?, error?}`).
- **[D]** The parent mode logs to the file `TSM_ENCLAVE_PARENT_LOG` names
  (set by `tsm enclave parent`), and the enclave mode tries its parent for
  a minute (`tomSecretsConnectToParent`), so one unit starts both.

## 0.126.0

- **Security:** on tom_secrets_core 0.6.23, a member takes an image
  release's further digests (`images`) only when the release key signed
  them (`tsm-release-v2`); a statement with a digest added after signing is
  refused and audited (`release_refused:signature`). The helper mode
  (`tsm release sign --digest ...`) signs such statements as
  `tsm-release-v2`.

## 0.125.0

- **A group's expected Nitro enclave** (security.md, Measured key release;
  protocol.md 6.11): `group.enclave.get` and `group.enclave.set` (the KMS
  key, its region, the parent's role; an enclave release statement of the
  group's release keys as the next image, the current one when there is
  none; `finish`, `cancelNext`, `remove`), kept in the group key file's
  pins; the master password typed again from tsm, audited.
- **An enclave names what it runs**: `status.identity.enclave` (its PCRs
  from its own attestation, the current and next images its key file
  expects, whether it is one of them); a start KMS refuses stops with
  `TomSecretsEnclaveRefused` naming its PCRs and those the parent expects
  (the parent's configuration `expectedPcrs`; the executable exits 3,
  `enclave_refused`).

## 0.124.0

- **A server split into a Nitro enclave and its parent instance**
  (security.md, Measured key release; protocol.md 6.11): the executable's
  `--enclave` mode holds the identity key, the slot key, the key file, the
  vaults, the grants and the audit chain and runs no endpoint; it takes its
  sealed state (protocol.md 6.31) through KMS's attested release
  (`TomSecretsNitroRecipientKek`: an RSA-2048 key pair attested by the
  Nitro Secure Module, `/dev/nsm` through FFI; KMS's answer opened inside,
  one in the clear refused), restores it in its own memory, unlocks in
  server mode and serves the clients its parent forwards, sealing its state
  again through the parent. `--enclave-parent <file>` runs the client
  endpoint, measures each client and forwards it with its identity,
  answers the enclave's binding re-checks before each request, makes the
  enclave's outgoing connections as opaque bytes (TLS ends in the enclave)
  and forwards inbound ones. The channel is vsock through FFI
  (`TomSecretsVsock`, the socket handed to dart:io as `SCM_RIGHTS`) or a
  Unix socket as its stand-in, with framed streams
  (`TomSecretsEnclaveMux`).
- `TomSecretsServiceConfig.enclave` (no runtime directory, no endpoint)
  and `stateStoreFor` (where the sealed state is written);
  `TomSecretsService.attachEnclaveClient`; an identity read from JSON keeps
  its `pid`, `complete` and `gateway`.

## 0.123.0

- **The Linux system install seals the identity key to the TPM**
  (security.md, Where the identity key is kept; Measured key release):
  with a TPM 2.0 and tpm2-tools the secret is sealed to the TPM's storage
  hierarchy (`identity.kept` `tpm`, protection `tpm`), as the Windows
  system install does; a key in the file moves in at the next start; a
  sealed key that its TPM does not open stops the start (exit code 9) and
  is never replaced. The group is dropped on every outcome of taking the
  key.

## 0.122.0

- **What root on a server reads (protocol.md 6.11):** a production server
  whose identity key only the user's account protects refuses to unlock
  (`identity_store`, now also Windows DPAPI in the user's scope, with
  `fix`); a development profile runs with the warning `identity_store`;
  an ad-hoc signed macOS service warns `identity_signature`.
  `status.identity.protection` (`measured`, `system`, `tpm`, `signature`,
  `user`, `file`), `status.host`, and in server mode `status.adminRisk`
  (the acknowledgement of the admin-breach warning kept in
  `admin-risk.json`, due again when the vaults grow or the level drops).
  The server audits its level (`identity`) and acknowledgement
  (`admin_risk`) at every unlock; its approvers write them into its device
  record. `host.adminRisk` records an approver's acknowledgement. Every
  desktop writes its own level into its record.

## 0.121.0

- **The runtime directory by protocol.md 3.1's candidates**
  (`tom_secrets_client` 0.4.8, `tom_local_service` 0.2.0): on Linux without
  `XDG_RUNTIME_DIR` the service binds in `/run/user/<uid>/tsm` when logind
  made that folder for the user (mode 0700), where it bound in
  `/tmp/tsm-<uid>` before; clients take the first candidate holding the
  service's socket, so a system-installed service and `tsm` in an SSH
  session without `XDG_RUNTIME_DIR` meet.
- **A removed runtime directory is made again:** every
  `TomSecretsServiceConfig.runtimeCheck` (30 seconds) a service with Unix
  sockets checks that its runtime directory still holds them; gone, it makes
  the directory, its lock, the client and admin endpoints, the agent's socket
  and `service.json` again where they were (`runtime_restored`). One that
  cannot be made (logind removed `/run/user/<uid>` with the last session,
  without lingering) is logged once (`runtime_directory_gone`, with the
  advice) and tried again at each check.
- The operator guide's transcripts name this version.

## 0.120.0

- An approver's link to a host that was stopped while it was connecting
  (its address moved or went, the service locked) no longer writes its
  failed connect's `unreachable` state afterwards: the line stayed in
  `status.links` for good, and a link opened for the host since had its
  state overwritten.
- `TomSecretsService.holdPushedRefreshes()`: the refresh a tsm server's
  push asks for waits until the answered function is called, then runs
  (a push meanwhile, and one whose refresh was due, included). For tests
  that write a server vault from another device and save over the
  revision held before it; the normal refresh is not held.

## 0.119.0

- **[D]** The approval link's keepalive (protocol.md 9.7): the host pings
  every 30 seconds (`ping`), the approver answers (`pong`), and each side
  ends a session it has heard nothing on for 66 seconds once the peer has
  shown it speaks the keepalive (`approver_link_silent`,
  `link_peer_silent`); the approver opens the link again as after any end.
  A half-open connection (a laptop that slept, a changed network) no
  longer leaves the link "open" for hours with the host's prompts falling
  back to approval codes. The silence is measured on the wall clock, so a
  device that wakes ends its stale sessions at its first check. A peer of
  an earlier version is never cut off, and an approver never pings
  (`TomSecretsLinkKeepalive`, `TomSecretsServiceConfig.linkKeepalive`).

## 0.118.0

- **[D]** A service in server mode uses no OS keychain: every keychain read
  and write (the GitHub tokens, the relay tokens, the slot key's copy, the
  primary's keys, the GitHub App session, the adopted realms' records) is
  skipped there, its keys and tokens coming from its key file and its
  device settings container (protocol.md 6.11). A headless server without
  a keyring logged `keychain_failed` at every refresh, audit tick and link
  event. On a desktop a failing keychain is still logged.

## 0.117.0

- **[D]** A value request with `wait: false` (`get`, `getMany`, `getFile`;
  `tsm get --no-wait`) that no grant covers is answered at once, `denied`
  reason `approval_needed`, while its prompt still goes to the approvers
  (a repeat joins it; "always" there writes the grant the next request
  finds). Before, it waited for the approval like any request. A grant
  confirmed at each use answers such a request `approval_needed` at once,
  without a prompt (protocol.md 5.6).

## 0.116.0

- **[D]** One service writes a device's audit chain at a time, the one
  holding the chain lock (`<data>/audit.lock`, protocol.md 6.7, 7.7): an
  in-app service that unlocked alone hands the chain to a standalone
  service that starts (a head signed over what it wrote, its own records
  kept apart in `audit-app/` from then on) and takes it back once that one
  ended; a standalone service whose in-app service still holds the chain
  keeps its records until it can take it. Two services no longer write one
  chain, which left entries no head covered (`unsigned` on the approvers).
- **[D]** An approver skips a host's audit batches sealed before it became
  an approver (no slot for it) without reading them again, and logs them
  once (`audit_batches_not_for_this_device`, the count) instead of a
  refusal per batch at every collection.

## 0.115.0

- A system install's service refuses a handover for other folders (a
  `tsm start` whose `TSM_DATA_DIR` names a scratch installation, a pairing,
  enrollment or invitation for another data directory) with a message that
  says why and what to do (unset `TSM_DATA_DIR`, or name another service
  with `TSM_SERVICE` or `--service`). Before, only the exception's type
  (`FormatException`) was answered. A handover that cannot be read still
  answers only its type, since its message may quote the handover.

## 0.114.0

- **[D]** The pairing mode refuses a pairing without `--server` when this
  machine has no keychain that answers (a headless machine over SSH),
  before anything is sent: the giver records nothing and its code stays
  good. The answer's code is `keychain`; its message names server mode
  (`tsm pair --server`, on Linux after `sudo tsm install --system`) and the
  desktop session.

## 0.113.0

- **[D]** An approval link switched on, moved or off after the pairing
  reaches the approvers (protocol.md 9.8): the device names its link's
  address in its own device record at the unlock that applies the setting
  (a server in server mode: `link_address` in its audit), and each approver
  follows it at its unlock, at each refresh that reopened the primary and
  as it takes in a server's audit (`link_address_followed` in the log),
  opening, moving or closing the link under the keys pinned at pairing.
  The app's own service never writes it.

## 0.112.0

- **[D]** A device paired again under its name replaces its old record
  whole (core 0.6.18: no history with the old keys); with a new approver
  key, the grants and approval records it signed with the old one are
  removed (`paired_again` in the log). Every write of the primary leaves
  one record per device and no history of earlier pairings (no write of
  its own).

## 0.111.0

- **[D]** `tomSecretsInvitedRealmRecord` and `tomSecretsInvitationRefusal`
  (`invitation_redeem.dart`): the record an invited realm's primary is
  opened with and the refusal an invitation failure is answered as, shared
  with the phone's engine, which redeems invitations itself.

## 0.110.0

- **[D]** `serverRealm.adopted` (protocol.md 6.20): the repositories of
  the realm's primary adopted by a tsm server, each with its server,
  client and server realm, whether it is server-only, whether this device
  reaches it through the server, `parallelAccess` while a device may
  still write it directly, and each device's state (`server`, `direct`,
  `unknown`); and the repositories not adopted yet (`candidates`).
- **[D]** Each device writes the adopted repositories it reaches through
  the server into its own device record (`viaServer`, core 0.6.17), at
  the unlock, the adoption and `serverRealm.useServer`.
- **[D]** `serverRealm.adopt`, `serverRealm.migrate` and
  `serverRealm.create` act in the realm `deviceRealm` names (its primary
  adopted); `serverIdentity` is optional for adopt and migrate (a realm of
  that client this device holds names it).
- **[D]** A further realm's engine finds the client-admin keys and the
  server addresses of every realm of the device (a realm adopted in it
  signs with the key of a realm of that client joined by invitation).
- **[D]** A store of an adopted repository saved through the server stays
  `via: server` in status (it named no route after a save).

## 0.109.0

- **[D]** `realm.create` with `server {address, client, serverIdentity?}`,
  `realm`, `storage` (`local`, or `github` with `repository` and a sealed
  `token`): a further realm whose primary is a new realm of the client on
  that tsm server, made as the client's admin within its policy (a refusal
  `denied` reason `policy` with the server's message), its first device
  list a new realm key and the admin, added with its record.
- **[D]** A realm joined by invitation is its client's admin: where this
  device's approver key is none, the realm key of a realm of that client
  it holds signs the client-admin requests (`serverRealm.*`, tenant keys).
- **[D]** `serverRealm.list` takes the server's identity from a realm of
  that client this device holds when it is not named; a realm reaches a
  server at the address another of this device's realms reaches it at.
- **[D]** `tomSecretsMakeServerRealm` and `tomSecretsServerRealmListing`:
  the server steps of `realm.create` on a server and of `serverRealm.list`,
  shared with the phone's engine; `TomSecretsTsmOpener.clientAdmins`, the
  keys tried as the client's admin after (or without) the device's own.

## 0.108.0

- **[D]** `invite.server` (protocol.md 6.19): the server an invitation link
  names, its identity key checked against the link, its words answered for
  the user to compare before typing the code; nothing redeemed.
- **[D]** `serverRealm.list` answers the client's `policy` beside its realms,
  so the app shows its limits ("1 of 3 realms used") before it asks.

## 0.107.0

- **[D]** Fills across realms (protocol.md 5.5, 5.8, 6.15): to a client
  that named `realms`, `match` (without `pick`) and `passkeys` are answered
  by the default realm and every unlocked further realm, each realm's
  grants, approvals and system vaults deciding its part; each candidate
  names its `realm`, a further realm's `entryId` prefixed `<realm>:`;
  `passkeyGet` of such an entry id signs in its realm, the fill's
  `getMany` already goes there.

## 0.106.0

- **[D]** Pairing into a realm (protocol.md 6.15, 9.8): `realm.pair`
  receives a pairing into a further realm of a device set up already
  (fresh trust material for the realm, set up in `realms/<name>/` as a
  First run sets a device up, the realm added to `bootstrap.yaml`; named
  as asked, else as the giver names it; a server's bundle makes a realm in
  server mode, left locked until the giver wrote its key file); the
  device's other realms are not touched. `pair.identity` names the realm's
  local name and, for a realm on a tsm server, its server realm.
- A realm on a tsm server: `pair.record`'s `store` writes the new device's
  own store keys into every device list of the realm (and into the
  client's admin list when the giver chose it); a revocation (also "This
  device was compromised") takes them out, so the server refuses the device
  at once (`device_change` `storeLists`).
- `realm.leave`: the device's own revocation written into the realm for its
  approvers to confirm, the device taken off a server realm's lists where
  it may, then the realm forgotten here.
- `TomSecretsTsmOpener.withRealmSession`. Takes `tom_secrets_core` 0.6.16
  and `tom_secrets_client` 0.4.2.

## 0.105.0

- **[D]** The realm requests (protocol.md 6.15): `realm.add` (an existing
  `file:` or `github:` primary as a further realm, served at once),
  `realm.create` (a new primary with a new realm uid), `realm.remove` (its
  keychain items, folder and cache deleted after its master password, the
  primary kept), `realm.rename`, `realm.default` (every realm locked, the
  states copied to `realm-default-backup/<time>/` and swapped, each realm
  keeping its keychain names; the service stops to be started again) and
  `invite.redeem`, `invite.admission`, `invite.import` (an invitation of a
  tsm server into a further realm). Their secrets are sealed under the
  bundle key; `bootstrap.yaml` is edited line by line, its comments kept
  (`tomSecretsBootstrapWithRealm`, `...WithoutRealm`, `...RenamingRealm`,
  `...WithDefaultRealm`, `tomSecretsBootstrapText`). The event
  `realms_changed`.
- Each realm's keychain view (`TomSecretsRealmKeychain`, the default
  realm's too: `TomSecretsServiceConfig.realmKeychain`) keeps an index of
  its handles (`tsm.realm-index`), lists and deletes them all
  (`handles`, `deleteAll`), and moves every item kept under a further
  realm's name to its uid's as soon as the uid is known (`moveFallback`);
  a realm's folder may name its prefix (`keychain-names`).
- An invited realm reached at an address other than its server's public
  URL keeps it (`server-reach.json`): the tsm opener connects there and
  checks the challenge for the public URL (`TomSecretsTsmOpener.reachFor`).
- `tomSecretsRecordInvitedRealm` (the invitation mode's record of a realm).
- Takes `tom_secrets_client` 0.4.1.

## 0.104.0

- **[D]** Realm uids (protocol.md 6.15): the service records its realm's
  uid in its trust material once, from the primary's `tsm.realm` at the
  first unlock (or from the pairing or enrollment that set it up), and
  `realmUid` is authoritative from then on. Every realm-bound object it
  signs or checks is bound to it: grants, revocations, approval records,
  key-change statements, device changes, waiting requests, server and
  group key files, enrollment policies, security profiles, audit heads and
  chains; and so is the approval link's handshake (address link, relay
  link, deliveries). A legacy realm is unchanged.
- `pair.identity` names the realm uid (`giverKeys.realm`), a group's
  enrollment bundle `realmUid`.
- A further realm's keychain items are named by its uid
  (`tsm.realm.<uid>.<handle>`, the uid kept in `realms/<name>/realm-uid`),
  an item still under its local name moved the first time it is read.
- Takes `tom_secrets_core` 0.6.14 and `tom_secure_link` 0.2.2.

## 0.103.0

- **[D]** Realms on a device (protocol.md 6.15): `bootstrap.yaml` names
  further realms (`realms:` `{name, primary | host_keys, default?}`,
  `primaries:` `{name, locator}`, `host_keys:` as such a list,
  `default_realm:`); the realm of `primary:` is `default`. Each further
  realm runs as an engine of its own (`TomSecretsServiceConfig.forRealm`):
  its own data directory `<data>/realms/<name>/`, device settings, trust
  material, grants, approvals, audit chain, security profile and keychain
  names (`TomSecretsRealmKeychain`), the device's identity key; it binds
  nothing.
- A client that names the feature `realms` (now offered) reaches a realm
  by a reference's prefix or `realm:` binding; a value names its realm
  (`entry.realm`); a realm the device does not hold is `not_found`, reason
  `realm`; a `getMany` across realms is decided per realm and answered as
  one. Each realm is unlocked on its own (`unlock {realm, ...}`); a lock
  locks every realm.
- Admin requests take `realm` (the device's ones and `serverRealm.create`,
  `.adopt`, `.migrate` excepted); `realm.list`; `status.realm` and, from
  the default realm, `status.realms`; a further realm's events, prompts
  and approver checks reach the default realm's subscribers with `realm`;
  `unlock_needed` names its realm.

## 0.102.0

- Takes `tom_secrets_client` 0.4.0 and `tom_secrets_core` 0.6.13 from
  pub.dev and parses references without the realm grammar (`realms:
  false`): the service does not offer the feature `realms` yet (protocol.md
  4.8), so a realm prefix is answered `malformed` and a `realm:` binding is
  a dimension, as before.
- **[D]** Operations (protocol.md 6.32): `GET /health`, `/ready` and
  `/v1/version` on the gateway's HTTPS listener (HTTP/1.1 and HTTP/2), and
  with `/metrics` on the operations listener `TSM_METRICS_LISTEN`
  (`host:port`, a bare port on loopback; off when unset; open through a
  drain). `/ready` answers by `status.notReady` (new): `draining`,
  `locked`, in server mode `key_file:<state>` or `no_route`. The metrics
  (`TomSecretsServiceMetrics` over `tom_core_kernel`'s registry and
  Prometheus text): requests by op and outcome, approvals by outcome,
  reason and what decided, enrollments, the key file's age, unlocked, the
  build; no secret, reference or program.

## 0.101.0

- **[D]** The drain (protocol.md 6.31): on `SIGTERM` the service stops
  taking connections (every endpoint closes) and lets the requests open on
  its connections finish for up to 10 seconds (`drain`,
  `tomSecretsDrainTime`), then stops; a second `SIGTERM` stops it at once.
  `SIGINT` and `SIGHUP` stop it at once as before.

## 0.100.0

- The store heads' book (`store-heads.json`) is saved one write after
  another: two at once shared the temporary file, which Windows refused
  (a restore from the mirror answered `internal`).
- The gateway's and the CSI provider's client sessions inside the service
  greet the client endpoint with its client token where it runs on TCP
  (Windows), which refused them before (`bad_token`).

- **[D]** Service upgrades (protocol.md 6.31, 6.32): the data directory's
  `state.json` (`state_versions.dart`): a newer state stops the start
  (`state_version`, exit 10), an older one is migrated forward with its
  files kept as `<file>.v<n>.bak` until the next good start; the
  executable's `stateVersions` and `stateRollback` modes (`tsm state
  versions|rollback`); `status.versions` and `status.state`; the audit
  chain's `stateVersion`; a member reports changed versions through its
  audit and its approvers write them into the group key file; an
  enrollment more than one protocol version apart is refused
  (`versions`).
- **[D]** An approver collects the audit batches of the members of its
  groups from each group's control location (`hosts/<member>.audit/`): a
  writable group's members ship them there, and only relay mailboxes and
  the approval link reached the approver before.

## 0.99.1

- **[D]** The Sigstore trust root (`TSM_SIGSTORE_TRUST_ROOT`) may be
  Sigstore's `trusted_root.json`; `test/sigstore_live_test.dart` verifies
  a published image's signature against the public-good instance
  (`TSM_LIVE_SIGSTORE=1`); the kind check signs and pushes cosign
  signatures into a registry beside the cluster (`test/support/oci_signatures.dart`).

## 0.99.0

- **[D]** Pods granted by image signature (protocol.md 6.29, 6.31, 7.3):
  `k8s ... signer <identity>|<issuer>` (or the pin
  `signer:sigstore:<identity>|<issuer>`) holds for any image that signer
  signed; the node service fetches the cosign signature from the registry
  (`TomSecretsCosignFetcher`) and verifies it against
  `TSM_SIGSTORE_TRUST_ROOT` (`TomSecretsImageSignatures`, cached);
  another signer, an unsigned or unverifiable image is refused `image`
  without a prompt; a pod's prompt names `podSigner` and `approve`
  `imageSigner` writes the signer subject.

## 0.98.1

- **[D]** Authenticode signer grants on Windows (protocol.md 6.31, 7.3):
  `TomSecretsWindowsCodeSigning` checks a signature with `WinVerifyTrust`
  (`WINTRUST_ACTION_GENERIC_VERIFY_V2`, revocation along the chain but the
  root) and reads the signer from its provider data; the pin's value is
  `<subject>;root=<sha1 of the chain's root>`
  (`tomSecretsAuthenticodeValue`, `tomSecretsParseAuthenticode`).
  `TomSecretsCodeSigning.platform()` takes it on Windows.

## 0.98.0

- **[D]** Signer grants (protocol.md 6.31, 7.3): `pin`
  `signer:<kind>:<value>`, checked by the service itself
  (`TomSecretsCodeSigning`; on macOS `macos-dr` through Security.framework,
  `SecStaticCodeCheckValidity`); a prompt names a validly signed program's
  `signer`, an answer with `pin` `signer` writes it (also for a group,
  from a member's published request). `authenticode` and `sigstore` never
  hold yet.
- **[D]** Image release statements carry a pod's grant pinned to an image
  digest to the new digest (audited `release`).
- **[D]** Release statements for hosts outside a group: a server's key
  file and control location, else the primary and `releases/<host>/`
  beside it; `host.releaseKey.set`, `host.release.publish`,
  `releaseKeys.list`.
- **[D]** `grants.prepare`: the next version approved ahead (this host's
  trust, or a server's or group's key file), taken at its first request
  and audited `next_version`; for a pod's grant, its next image digest.

## 0.97.0

- **[D]** Members as cattle (protocol.md 6.28, 6.31): a group grant's pin
  is the one its approvers wrote into the group key file; on the
  `production` profile a member records none at a group grant's first use
  and asks, publishing the program's measured state (`pinned`) with its
  request, which an answer "for every member" writes as the pin (a twin
  grant gets the pin instead). `group.pin.set` writes or removes one by
  hand; `groups.list` names the pins. A member raises the versions its
  vault set checks with to the group file's `versionsSeen` each time it
  reads it, so a fresh member refuses an older vault from its first open
  (the versions went only into the device container before). `audit.hosts`
  names a member replaced as cattle (`replacedBy`, its lag alert
  withheld) and the member that replaced it (`replaces`), and
  `audit_alert` raises no lag for it. The cleanup of members a policy
  admitted runs after the mailboxes are read, so an audit batch waiting in
  a mailbox keeps its member.

## 0.96.0

- **[D]** Sealed state (protocol.md 6.31, `sealed_state.dart`): a server
  group member's data directory sealed under a data key a cloud KMS wraps
  (AWS KMS, Google Cloud KMS, Azure Key Vault), bound to
  `tsm-sealed-state:<member>`, into a store (`file:`, `s3://`, `ssm:`,
  `k8s-secret:`). `state.seal` (refused `sealed_state_off` unless the
  group key file's policy says `sealedState: true`) seals it now, keeps
  the place in `sealed-state.json` and seals it again whenever it changed
  (every `sealedStateInterval`, and at the lock after the audit's last
  records); `status.sealedState`. The executable's restore mode
  (`stateRestore`, for `tsm start --state-from`) restores it into an empty
  data directory with the instance's identity, never over a state.
  `group.policy.set` takes `sealedState`, `groups.list` names it.

## 0.95.0

- **[D]** Release statements (protocol.md 6.31): a group member reads its
  group's `releases/<group>/` at each refresh of its key file and takes
  the statements its release keys accept (a refused one logged and
  audited, `release_refused:<reason>`). When a pinned grant's program
  changed, a statement naming the recorded build and the program as it is
  now carries the grant: the new state is recorded, the value served, and
  the change audited (`release`). `group.releaseKey.set` registers or
  removes a release key in the group key file; `group.release.publish`
  checks a statement against the group's keys and writes it into the
  control location; `groups.list` names each group's release keys. The
  helper mode answers `release.hash` (the pinned state of a build, its
  folder too with `withFolder`).

## 0.94.0

- **[D]** The network gateway (L-B, protocol.md 6.30): a member in server
  mode with `TSM_GATEWAY_LISTEN` (and `TSM_GATEWAY_TRUST`, optionally
  `TSM_GATEWAY_CERT` / `TSM_GATEWAY_KEY`) listens on HTTPS (HTTP/2 and
  HTTP/1.1): `POST /v1/session` verifies a function's platform proof with
  tom_core's verifiers against the trust rules, maps it to a subject and
  answers a 15-minute session signed by the member's identity key for the
  served certificate, with the approvers' member statement; `POST
  /v1/client` runs one `get` / `getMany` as the function over a client
  session inside the service (`TomSecretsGateway`, `TomSecretsGatewayServer`,
  `TomSecretsGatewayConfig`). Grants name the function as
  `gateway <subject>` (`tomSecretsIsGatewaySubject`); sessions and failed
  proofs are audited, failed proofs block an address (10 a minute for an
  hour), sessions are limited per subject (100 a minute).
- A request with `timeoutMs` 0 that no grant covers is refused at once
  (`denied`, reason `approval_needed`), no prompt.
- The CSI provider and the gateway share one internal client round trip.
- Depends on `tom_secrets_core` 0.6.7.

## 0.93.0

- **[D]** Sync into a cloud's secret store (L-D, protocol.md 6.30):
  `sync.plan {to: aws-secrets-manager | aws-ssm | gcp-secret-manager |
  azure-key-vault, name, have}` answers the secrets the served entries ask
  for (`tsm.sync.<store>`), each with `single` (the Password as the one
  value), with the same guard as Kubernetes: a production secret only under
  a sync exception `cloud-sync <store>/<name>`. Refusals are audited once
  per controller (`<store> <name>`), written values `synced` with the
  target `cloud-sync <store>/<name>/<secret>`.
- Depends on `tom_secrets_core` 0.6.5.

## 0.92.0

- **[D]** Sync into Kubernetes Secrets (K-D, protocol.md 6.29): the admin
  request `sync.plan {to: kubernetes, cluster, namespaces, have}` answers
  the Secrets the served entries ask for (`tsm.sync.kubernetes`), the
  guard the service's: an entry outside a development vault only under a
  sync exception (a grant `k8s-sync <cluster>/<namespace>` naming it,
  allowed, not expired), else refused `production`; a Secret the cluster
  holds at its version comes without values; written values audited
  `synced`, a refusal `denied:<reason>` once while it stays refused;
  answered in server mode. `grants.add` takes a sync exception (one
  reference, allow) and an `expires` within a year.

## 0.91.0

- **[D]** The sidecar per pod (K-C, protocol.md 6.29): with
  `TSM_KUBERNETES_SIDECAR=1` (and `TSM_KUBERNETES_CLUSTER`) the service
  runs beside an application in its pod, its pod named from the downward
  API (`TSM_POD_NAME`, `TSM_POD_NAMESPACE`, `TSM_POD_UID`,
  `TSM_POD_SERVICE_ACCOUNT`), no kubelet. Its pods' endpoint
  (`TSM_NODE_SOCKET`, a folder of root's in an `emptyDir`) names every peer
  as that pod, whatever user it runs as (`TomSecretsSidecarPeerMeasurer`,
  identity kind `pod`, no program): the `k8s` grants of its service account
  decide, a grant pinned to an image or limited to a program never names
  it. A lasting answer for such a peer names the account alone. The
  sidecar enrolls per pod by E4 with the pod's own token; `TSM_CSI_SOCKET`
  is refused beside it.
- **[D]** A machine in server mode that holds no key file yet (still
  enrolling) fetches it again every `enrollmentRetry` (5 s) and refreshes,
  so it serves within seconds of its admission, not at the next refresh;
  it asks the group's tsm server after its request from that interval on,
  doubling up to a minute, and at once on `reload`.

## 0.90.0

- **[D]** The Secrets Store CSI provider (K-B, protocol.md 6.29): with
  `TSM_CSI_SOCKET` a node service also serves the Secrets Store CSI
  driver's provider interface (`v1alpha1.CSIDriverProvider`, `Version`
  and `Mount`, gRPC over HTTP/2 on a Unix socket only root reaches). A
  `SecretProviderClass` of provider `tsm` names the values in its
  parameter `objects` (`[{ref, field?, path, mode?}]`); the pod's
  service-account token for `TSM_CSI_AUDIENCE` (default `tsm-csi`) is
  checked by TokenReview or against `TSM_CSI_ISSUER`'s keys, the pod named
  through the kubelet (its image digest the one every container pins),
  and the values read as that pod through a client session inside the
  service, so its `k8s` grants, the `pod` and `image` refusals, the rate
  limits and the audit are those of a client of the pods' endpoint. A
  mount is all or nothing; the driver's rotation calls it again.

## 0.89.0

- **[D]** The node service (K-A) in a cluster: a service running as root on
  Linux keeps its identity key in root's 0600 file and takes server mode
  with it (a Kubernetes DaemonSet has no system install); the kubelet's
  pod list is asked again for up to 6 s for a container that has just
  started; a pod's identity carries its program's SHA-256 (`exeHash`, read
  through `/proc/<pid>/root`) and a `k8s ... exe <path> sha256:<hex>` grant
  pins it ("Only for this program" writes it). Built and checked in kind
  as the image `ghcr.io/al-the-bear/tom-secrets-node` (tom_secrets_build
  `:node-image`, `:node-kind`).

## 0.88.0

- **[D]** `serverRealm.keys {server, client, serverIdentity, request}`
  (protocol.md 6.33): a client-admin request of a tsm server's tenant key
  service (`key.list`, `key.create`, `key.disable`, `key.enable`,
  `key.delete`, `key.rotate`, `key.trust.set`, `key.trust.remove`,
  `key.grant.set`, `key.grant.revoke`), signed as this device;
  answered `ok {keyService}`. What `tsm tenant-keys` sends.

## 0.87.0

- **[D]** The node service (K-A, protocol.md 6.29, Linux): with
  `TSM_KUBERNETES_CLUSTER` (and `TSM_NODE_IP` or `TSM_KUBELET_URL`,
  `TSM_KUBELET_TOKEN_PATH`, `TSM_KUBELET_CA`, `TSM_KUBELET_INSECURE_TLS`,
  `TSM_NODE_SOCKET`) the service binds a second client socket for the
  node's pods (`/run/tsm/client.sock`, folder 0755, socket 0666) and names
  each caller by its pod: the pod UID and container from its cgroup
  (`tomSecretsPodOfCgroup`), namespace, service account, name and image
  digest from the node's kubelet (`TomSecretsPodResolver`,
  `TomSecretsKubeletClient`), as `identity.pod`. Grants name pods as
  `k8s <cluster>/<namespace>/<serviceAccount>[ image <digest>][ exe
  <path>]` (`TomSecretsPodSubject`); a pod is named by such a grant alone
  and such a grant names nothing else. A pod whose service account no
  grant names is refused when it connects and at every request (`denied`,
  `pod`); a pod whose image only a grant pinned to another digest covers
  is refused (`image`); a pod the kubelet does not know is
  `unidentifiable`. `approve` / `approvals.watch.answer` take `image`
  (default true) and `program`; `grants.add` takes `k8s` subjects. A
  pod's paths are its container's: it is never the browser host, a
  helper, the passkey plugin or the service's own `tsm`, and its grants
  are never pinned to a file.
- `grants.add` for a server group's grant host (`group:<group>`) writes
  the pre-approval into the group key file, where every member reads it.

## 0.86.0

- **[D]** Enrollment by platform identity (E4, protocol.md 6.27):
  `group.policy.set` signs the group's enrollment policy into its key
  file; a request with an AWS, GCP, Azure or Kubernetes proof is verified
  against it (member limit, expiry, once), admitted by an enrollment agent
  without a person unless the policy says `confirm` (`enrolled:policy`,
  `enrollment_admitted`), else listed as covered with what the proof
  showed; the member records `byPolicy`, and `enrolled:policy` in its own
  audit; members a policy admitted and unseen for `staleAfter` are removed
  and revoked at every refresh (`group_member_stale`). The enrollment
  mode makes the proof from the platform (`{"proof": "<kind>"}`), and the
  service a fresh one for every sending. `workloadClient` and
  `workloadEnvironment` in the configuration.

## 0.85.0

- **[D]** `groups.list` names a group's tsm server (`store {server,
  client, realm}`, protocol.md 6.27), which the app shows on the group's
  line.

## 0.84.0

- **[D]** A group member's own token (protocol.md 6.28):
  `group.member.token.set` checks it as `host.token.set` checks a
  server's and seals it to that member in the group key file; the member
  reads with it first and shows its reach in `status.control`; the vault
  entries carry no token of the primary's list once every active member
  has one. `group.members` names each member's token reach; the
  reminders (`server_token`) and the compromise report name the member's
  token.
- **[D]** `group.control.move` moves a group's key file to another control
  location: the file at the new place, a pointer at the old one sealed to
  the members, who follow it at their next fetch and report the new place
  in their audit (`control_followed`) or over the link; the pointer is
  deleted once every active member did. Refused while a member's own
  token does not reach the new control repository. `groups.list` names
  the layout, `readOnly`, `tokenRepositories` and a move in progress.
- A server that follows its moved key file records `control_followed` in
  its audit.

## 0.83.0

- **[D]** An enrollment request goes by the first way the bundle gives
  (protocol.md 6.27): the group's tsm server (`POST /v1/enroll`), the
  approvers' relay mailboxes, or a writable group's control location
  (`enroll/<group>/<device>.json`). A member asks the server after its
  request and reads the key file where an approval names it; the approver
  reads the server (as the client's admin) and the control location at
  every sync, answers the server and deletes the file. `group.create`
  takes `store`; `group.bundle` names it and `writable`.

## 0.82.0

- On `tom_secrets_core` 0.6.0.

- **[D]** Server groups (protocol.md 6.28): `groups.list`, `group.create`
  (control location, vaults, read-only, relays), `group.vaults.set`,
  `group.members`, `group.member.remove` (a device change), `group.bundle`;
  the group key file `hosts/groups/<group>.tsmx` written by the approvers,
  kept current with the primary's vault list like a server's key file; a
  member in server mode opens it as its key file and takes the vault
  versions seen from it; a grant `forGroup` from the approval watch holds
  for every member (pinned by hash); removing a member, or declaring it
  compromised, writes the file again without its slot. Only an approver
  that is no server and no group member is trusted as a key file's
  signer.
- **[D]** Enrollment (protocol.md 6.27): E1 (`pair.record` with
  `record.group`), E2 (a request file answered with
  `group.enroll.answer`), E3 (`group.token.create`: a token whose proof
  key stays in the primary; requests read from the relay mailboxes,
  refused and audited when the token is used, expired or unknown,
  `enrollment_refused`; waiting ones listed by `group.enrollments` and
  announced by `enrollment_needed`). The executable's enrollment mode
  sets a machine up from a bundle, keeps `enrollment.json` and sends the
  request; the service sends it again every hour until it is a member.
- A `tsm:` vault's session made before its realm moved to another storage
  (a migration, protocol.md 6.20) is opened again once instead of the
  vault being taken for gone (`no such realm`).

## 0.81.0

- **[D]** A mirrored server vault survives the loss of its server and its
  keys (protocol.md 6.17): `vault.restoreFromMirror {store, location,
  serverIdentity}` restores the mirror's newest file onto a realm of
  another server, its key compared by the user, created there as the
  client's admin; the entry's locator, server key and realm key are
  replaced, the mirror kept, in the same save of the primary; the old
  realm's head-log book is dropped. Refused: a mirror older than the
  version seen (`denied`, `rolled_back`), a shared vault, a location that
  is no `tsm:` realm or holds a vault. Every other device takes the new
  entry at its next sync.
- `relocate` and the restore share the write at the new place and the
  settling of the store.

## 0.80.0

- **[D]** A server vault's mirror on GitHub (protocol.md 6.17, the vault
  entry's `tsm.mirror`): the device that writes a version to the tsm
  server pushes the same file to the mirror as one orphan commit
  force-moved onto the branch; a push GitHub refuses is kept and tried
  again at the next refresh, never failing the server write
  (`status.stores[].mirror`).
- **[D]** While the server cannot be reached and the mirror holds a newer
  version than the head verified last, the vault is served from it
  read-only (`source` `mirror`); saves are refused (`unavailable`,
  `mirror_read_only`) and a mirror older than the version seen is refused
  (6.8). The server answering again ends it.
- **[D]** `vault.mirror` sets or removes a vault's mirror and pushes the
  version held; `vault.restoreFromMirror` writes the mirror's newest
  version to a new or emptied server as a signed write and starts the
  vault realm's head log again (core 0.5.5's `TomSecretsHeadBook.restart`).

## 0.79.0

- **[D]** Subscriptions to the tsm server realms (protocol.md 6.17): while
  unlocked the service subscribes to the realm of every `tsm:` vault it
  serves (and of every adopted repository it reaches through a server), as
  the client admin where this device is one; a pushed change refreshes at
  once, a lost subscription is opened again after 1 to 60 seconds while the
  normal refresh goes on (`status.push`).
- **[D]** The realm's audit: a client admin's service checks every batch
  (gap, reordered, changed, the head signed by the pinned key), keeps it in
  `store-audit/` and acknowledges it; `audit.stores` and
  `audit.store.query` read it for the apps' alerts.
- **[D]** `store_alert` with `outside_write` (an adopted repository written
  directly while server-only), `revoked` and `audit_broken`, named by the
  server's realm; `status.storeAlerts` keeps them since the unlock.

## 0.78.0

- Shared vaults on a tsm server (tsm_next3b, protocol.md 6.4, 6.17): the
  tsm opener reads, lists, writes and deletes the files beside a vault
  (`<vault>.beside/<name>`, signed writes under the vault's device list),
  and a re-keyed save writes the recipients file with the vault.
  `vault.create` takes a shared vault on a `tsm:` locator with its own key
  there (`sharedKey`, never the realm key of the user's other vaults);
  `vault.recipients` reads another member's vault at a `tsm:` location as a
  client admin of the server (`serverIdentity`); `vault.add` takes a
  shared vault's own key; `vault.relocate` moves a shared vault with its
  recipients file (`recipients`) and inbox packages, in either direction
  between `file:`, `github:` and `tsm:`. The inbox requests work beside a
  `tsm:` shared vault.

## 0.77.1

- `tsm:e2e+https://…` vaults (R4, protocol.md 6.22) are opened end to end
  through the third-party tunnel's `/v1/e2e`; the invitation mode redeems
  `tsm-invite:e2e+https://…` links (`tom_secrets_core` 0.5.1).

## 0.77.0

- On `tom_secrets_core` 0.5.0 and `tom_secrets_client` 0.3.0: the process
  hardening, the runtime directory and the checks of who answers are
  `tom_local_service`'s, the keychain item `tom_core_storage`'s, the
  identity key's algorithm `tom_core_pqc`'s.
- The GitHub token checks (`tomSecretsCheckGitHubToken`,
  `tomSecretsCheckServerToken`) run `tom_github_api`'s `GitHubTokenCheck`;
  the `token_*` codes and messages are unchanged
  (`TomSecretsTokenProblem` is a typedef of `GitHubTokenProblem`).
- The identity key in the macOS keychain through `tom_core_storage`'s
  `TomMacKeychain`.

## 0.76.0

- On `tom_secrets_core` 0.4.0: the relay server's client and the tunnel
  proxy run on `tom_core_relay_client`; every format unchanged.

## 0.75.1

- The version in the `welcome` and `status` answers is the package's again
  (0.75.0 named 0.74.0).

## 0.75.0

- On `tom_secrets_core` 0.3.0: the approval link, the admin link and
  pairing run over `tom_secure_link`'s Noise KK, link keys and channels
  (`TomLinkKey`, `TomLinkPublicKey`, `TomLinkChannel`, `TomSocketChannel`,
  `TomLinkFrameReader`) under tsm's protocol names; every format unchanged.

## 0.74.0

- A control repository created through the GitHub App sign-in (protocol.md
  6.14): `github.repository.targets` lists the accounts the App is
  installed on for the signed-in user (`canCreate` with Administration:
  write, `allRepositories`, `settingsUrl`); `github.repository.create
  {owner?, name}` creates it with the App's user token, private, with a
  first commit and GitHub Actions off, adds it to an installation of
  selected repositories, and keeps no token (`denied` `not_installed`,
  `no_permission` with the settings page, `target_exists`). The manager
  app only. `TomSecretsGitHubApp.installations`, `createRepository`,
  `TomSecretsGitHubInstallation`.

## 0.73.0

- Split-view protection for `tsm:` vaults (protocol.md 6.21): every head
  taken or written is signed by the device and handed to the server's head
  log; at every head the tree head is checked against the pinned key and
  the one verified before, and the consistency and inclusion proofs
  (`store.log.proof`) are verified. Devices gossip their tree heads and
  heads over the approval link (`storeHeads`, both ways, at each session's
  start and when a head changes). A fork, an inconsistent or rewritten log
  or a missing head raises `split_view` (event, `status.splitViews`, the
  audit, the linked devices through the gossip): writes to the vault (the
  realm for `*`) are refused `denied` `split_view`, reads go on from the
  copy verified last. `splitView.resolve {store, keep?}` keeps one head (or
  this device's copy) and writes it over every other as a new version. The
  book is `store-heads.json` in the data directory.

## 0.72.0

- Adopted repositories (protocol.md 6.20): `serverRealm.adopt` registers a
  repository the primary knows vaults in (default the primary's) as a
  `github` realm of a tsm server, nothing copied, the device lists naming
  a new realm key kept in the primary; `serverRealm.useServer` reaches it
  through the server on this device (the record in the keychain, read
  before the primary is opened, which may itself be fetched through the
  server: `TomSecretsLocatorOpener.route`); `serverRealm.serverOnly` ends
  parallel access (every device routed, the repository's tokens dropped,
  the devices to revoke named); `serverRealm.list`, `serverRealm.create`
  (a `github` realm with a checked token) and `serverRealm.migrate`.
- A store reached through the server says `via: server` in `status`, and
  `parallelAccess` while devices may still write its repository directly.

## 0.71.0

- `tsm:` vaults (protocol.md 6.4, 6.16): `TomSecretsTsmOpener` opens,
  refreshes (conditional head and blob requests) and saves a vault on a tsm
  server with the realm key the primary keeps, under the same rules as a
  `github:` vault (the version check, a merge on a moved head, memory only
  unless the offline cache is on); a changed server key stops with
  `service_key_changed`. `vault.create` creates one (its realm too, with
  this device's approver key as the client admin) with the server key the
  user compared (`serverIdentity`).
- `vault.relocate` moves a further vault between `file:`, `github:` and
  `tsm:` in either direction: written at the new place first, the
  primary's entry updated, the old copy kept until `vault.dropCopy`; from
  the manager app, or `tsm` with the master password. The answer names
  the old place (`previous`).
- A store's status and its `store_state` event name its `backend`.

## 0.70.0

- The process hardening moved to `tom_secrets_client` 0.2.62
  (`package:tom_secrets_client/hardening.dart`), which the tsm server shares;
  this package re-exports it unchanged, and its tests moved with it.

## 0.69.0

- The invitation mode reaches a server through its tunnel (protocol.md
  6.22, R3) and admits by files (6.23, R5): with an invitation file it
  writes the admission request; with the answer file it imports it, the
  code typed again, and writes the realm's primary by the answer's reach.
- Builds on `tom_secrets_core` 0.2.87 and `tom_secrets_client` 0.2.61.

## 0.68.0

- The invitation mode (protocol.md 6.19), `tsm invite`'s side in the
  service executable (`tomSecretsRunInvitationMode`): the server's
  identity key checked against the link before anything is sent, the
  redemption with the code tsm sends (another after a wrong one while
  tries are left), the realm's primary written with the new master
  password, and the realm recorded in `invited-realms.json` (no secret).
  A device that has a primary already is refused.
- Builds on `tom_secrets_core` 0.2.86 (SPAKE2 from `tom_secrets_age`
  0.3.0) and `tom_secrets_client` 0.2.60.

## 0.67.1

- `host.keys.get` names a server's own token's reach (`server.token`,
  never the token), for the app's server line and its renewal.

## 0.67.0

- A server's own GitHub token (protocol.md 6.14): `host.token.set` checks
  it (`tomSecretsCheckServerToken`: the repositories of the server's
  vaults and control location reached, the primary's not, no write for a
  read-only server unless `allowWrite`, a write for a writable one, the
  repositories GitHub lists beyond as a warning) and writes it into the key
  file's `server.token`, the vault entries then carrying no token of the
  primary's list; `check` checks only (a server being paired). Refusals:
  `malformed` reason `token`, `problem` `token_missing_repository`,
  `token_reaches_primary`, `token_writes`, `token_cannot_write`; reason
  `control` for a server beside the primary.
- The server uses its own token for every repository; `status.control`
  shows its reach (`token`) and the warning `token_writes`.
- The key-expiry reminders name a server's token (`server_token`, key
  `server-token:<server>`), on its approvers and on the server; the
  compromise report names it (`tsm-<server>`).

## 0.66.0

- Read-only servers (protocol.md 6.14): a server whose key file says
  `readOnly` writes to no repository (every write of the vault set refused
  `denied`, reason `read_only`). Its waiting requests go over the approval
  link, else into each approver device's relay mailbox on the relays the
  key file names (signed, one package per new request, withdrawn once
  ended), else nowhere (`no_route` in `approvals.list`, `status.control`
  and the audit); its audit over the link, else into the mailboxes every
  five minutes, acknowledged through the key file (`server.auditAcks`).
- Approvers read their mailboxes at each sync, while `approvals.watch`
  asks and every 20 seconds while a request from one waits: waiting lists
  into the watch, withdrawals out of it, audit batches into the intake
  with the acknowledgement written into the server's key file.
- A key file written for the first time is read-only;
  `host.keys.set {readOnly, relays}` changes it (relays with this device's
  instance tokens), also from `tsm` with the master password (without
  `vaults`); `host.serverMode` takes `readOnly` (default true);
  `host.keys.get` names the relays.

## 0.65.0

- Control locations (protocol.md 6.14): a server's key file, waiting
  requests and audit batches go to the control location its device record
  names (`host.serverMode` and `pair.record` take `control` and `layout`;
  never in the primary's repository), and every approver path uses it: the
  key file written and read (`host.keys.set`, grants, `syncServerKeyFiles`),
  deleted with a revocation, `approvals.watch` and the audit intake. A
  server without one keeps L0 beside the primary.
- `host.control.move`: the key file written at the new place one version
  above the pointer left at the old one (`moved`); the server follows the
  pointer at its next fetch (checks the new file, rewrites
  `bootstrap.yaml`'s `host_keys:`, reads and writes its control files
  there) and reports the new place in `hostState.control`, after which the
  approver takes the audit batches left at the old place and deletes the
  old files (`controlMovedFrom` cleared).
- `status.control` on a server (location, layout, read-only, routes,
  warnings); a control location that cannot be read is `unavailable`,
  reason `control`; `host.keys.get` answers the server section.
- `token.set` with `control: true` keeps a control repository's token in
  the primary (`.tom-secrets/control-repositories`), which every approver
  then uses for it.

## 0.64.0

- A host tells its approvers its key file's state (server mode) and its
  stores' states over the approval link (`hostState`, protocol.md 9.7):
  when an approver connects and whenever they change (`Approvals.
  sendHostState`, from the store-state events and every key-file fetch).
  The approver keeps the last per host, tells its apps (`host_state`) and
  answers `hosts.state` (when it came, whether the link is open, the key
  file and the stores), so the app shows a headless server offline with
  its cached copy's age.

## 0.63.1

- A lasting answer to a paired host's prompt (`always`, `confirm`,
  `never`, a helper's pick) is signed, sent over the approval link (the
  grants, then `approve`) and only then kept: before, the grants were
  written first, and a server's key file takes seconds on GitHub, so a
  request answered late in its wait timed out on the host although its
  grant was written. `Approvals.signGrant` and `storeGrants` split
  `addGrant`; a server's grants of one answer are one key-file write.
- The approval timeout's default is 3 minutes (tom_secrets_core 0.2.79).

## 0.63.0

- `passkeyCreate` (protocol.md 5.8): the prompt names the vaults that may
  take the new passkey (`passkeyCreate.vaults`) and the one holding the
  site (`home`), if any. Without a home among several vaults the approver
  picks the vault: `approve` carries `store` (also over the approval link),
  and an answer without it, or naming another vault, is refused. The key
  pair is made before the prompt; a refused prompt keeps nothing of it.

## 0.62.8

- On Windows and Linux the OS keychain of a data directory other than the
  user's own (a test's, the release smoke run's demo installation) is a
  service name of its own (`tom-secrets-manager.<16 hex>`), so such a
  service never reads, writes or deletes the user's own items.
- An unlock of a `.tsmx` primary no held key opens answers `denied` reason
  `needs_key` with `key: repositoryKey` (before: `internal`), and
  `unlock {outerKey}` takes the emergency sheet's repository key (or a
  format-2 recovery key); a refused password where no key file was held or
  given says so (`keyFileHeld: false`). A key file and a format-1
  repository key that opened the primary are kept in the keychain; a
  recovery key never is.
- Every keychain write and delete is in the operational log
  (`keychain_write` / `keychain_delete`, the item's kind and a 12-hex
  reference, never a value or the handle), and the `start` line names the
  OS keychain it uses (`TomSecretsLoggedKeychain`).

## 0.62.7

- `token.set` while locked, for the primary's own repository only: the
  token is checked and kept in the keychain for the next unlock, so an
  unlock that waits on a refused token (`token_expired`, reason `no_copy`,
  now naming the `repository`) can be given a new one. Before, the token
  could only be renewed after an unlock that could not happen.

## 0.62.6

- A server whose key file is held while the remote cannot be reached
  reports `status.hostKeys` `state` `offline` (with `fetchedAt` when it
  came from the offline cache), as its vaults are, also after a refresh;
  `unavailable` only when it holds none.

## 0.62.5

- A server keeps its key file in the offline cache with its vaults' copies
  while the device setting `offlineCache` is on (also when an approver
  switches it on over the link), and an unlock that cannot reach GitHub
  takes the cached key file, checked in full, and serves the cached copies
  read-only: `status.hostKeys` `state` `offline` with `fetchedAt`
  (protocol.md 6.11). Before, such a server unlocked serving nothing.

## 0.62.4

- An interpreter started with `-c` (or `-e`) inside a cluster of short
  options, as `ssh host 'bash -lc "…"'` starts a shell, is measured as the
  interpreter alone: its inline command was taken for a script path, so a
  `tsm get` grant named that text as its caller and, pinned, never matched
  again.

## 0.62.3

- A claim (the app's "Take over", `tsm`'s own claim) opens a `.tsmx`
  primary with the keys the unlock takes: the keychain's key file and
  repository key and this device's slot secret. It opened with the master
  password alone, and a primary it could not open without them ended the
  whole service with an unhandled `TomKeyRequiredException`; a primary no
  held key opens is now answered `denied`, reason `needs_key`, and the
  service keeps running.

## 0.62.2

- The Safari Web Extension is admitted again: the service takes
  `tom_secrets_client` 0.2.54, whose `tomSecretsSafariExtensionId` is the
  extension's bundle id since the rename (`de.kyaw.tomSecretsApp.safari`);
  0.2.52 still named `com.althebear.tomSecretsApp.safari`, so every
  request from Safari was refused (`denied`, `extension`).

## 0.62.1

- A `github:` vault's save reaches GitHub in about 1.4 s in place of
  about 8 (`tom_core_storage` 0.1.5: one contents-API request per save);
  conflicts are found and merged as before.

## 0.62.0

- The device setting `allowedInjectionVariables` no longer loosens the
  injection check for every secret (protocol.md 7.1, decision 83): it lets
  the named variables through only for a `get`, `getMany` or `getFile` of
  development secrets relaxing the check on a `dev-server` or
  `dev-workstation` device, also where `security.injectionVariables:
  false` turned the broad relaxation off. On `production`, for a personal,
  shared or system secret, for `match`, `propose`, the passkey requests and
  the ssh-agent it counts for nothing; on `production` status names it in
  `securityProfile.ignored`. A production program that needs such a
  variable is started without it.

## 0.61.0

- Server mode on `production` refuses to unlock, and stops, while core
  dumps are on or another process of the user could attach
  (`unavailable`, reason `hardening`, naming the fix); its memory is
  locked where the memory-lock limit is unlimited and swap is checked
  (`status.hardeningWarnings`, the audit's `hardening` record,
  `audit.hosts` `hardening`); macOS denies attaching (`notAttachable`).
  `tomSecretsHardenServer`, `tomSecretsHardeningGaps` (protocol.md 6.11).
- Grants pinned to the systemd unit: the identity's `unit` (Linux, from
  the cgroup, `tomSecretsSystemdUnitOf`), `approve` / `approvals.watch.
  answer` `unit`, `grants.add` `unit`; the same program outside it is
  `denied`, reason `unit` (protocol.md 7.3).
- The maximum age of system secrets in `keys` and `status.expiring`
  (`secret_age`), `key_expiry` once a week; `settings.set` checks
  `secretMaxAgeDays` (decision 82).

## 0.60.1

- The unusual-use alerts (protocol.md 7.8) are computed by the approvers
  (the app, `tsm alerts`); the service only keeps their settings and
  answers what they read: `settings.get` names the open development vaults
  (`development`), and the device settings keep `security.alerts`
  (`firstUse`, `volumeLimit`, `volumeFactor`, `volumeFloor`,
  `developmentFactor`, `refusals`), each refused above its default
  (`malformed`), over `tom_secrets_core` 0.2.72.

## 0.60.0

- "This device was compromised" (protocol.md 6.13, decision 80):
  `device.compromised {device, rotate?, mark?, password}` (the master
  password typed again; the app, or `tsm` where command-line approvals are
  on) and `TomSecretsService.declareCompromised`. At once the device's
  approval links and waiting requests go and it is revoked as a device
  change (another trusted device approves where one exists), its record
  marked compromised and its grants revoked in the same write of the
  primary; the report (served from its audit, the derived credentials still
  live, the vaults it could reach, the incomplete note, its GitHub access);
  then the guided rotation of every reachable vault in one write of the
  primary and the served entries tagged `rotate`. Audited
  (`device_compromised`), answered as `deviceCompromised {report,
  markdown}` or, after an approval, the event `device_compromised`.
- A device whose revocation stands is dropped from this device's approvers
  and hosts when the primary is read, so its approval-link keys go
  everywhere.

## 0.59.1

- The audit's new entries go to the approvers connected over the link
  within seconds (`TomSecretsServiceConfig.auditPushDelay`, 3 seconds),
  their signed head at the next minute.

## 0.59.0

- The audit a device cannot erase (protocol.md 7.7): the audit log is a
  hash chain (`TomSecretsAuditLog`: entries, `chain.state`, signed heads
  in `heads.log`, signed with the approver key every 100 entries, every
  minute and at least every hour); shipped to the approvers over the
  approval link (`auditHave` / `audit`) and, with none connected, into
  `hosts/<host>.audit/<from>-<to>.tsmx` beside the primary sealed to their
  slot keys; acknowledged by `auditHave` or the batch's deletion; a day
  file past the retention kept until acknowledged. An approver verifies,
  holds (`TomSecretsAuditInbox`, `audit-hosts/`), collects and deletes the
  batches, and alerts (`audit_alert`: lag after 24 hours, 7 days on a
  development profile; broken; unsigned). `audit.hosts`,
  `audit.host.query`, `audit.verify`; `status.audit`. Unlock, lock, failed
  unlock (kept while locked) and every admin request that changes
  something are recorded; on a `dev-workstation` keeping development
  records local they stay outside the chain. `TomSecretsServiceConfig`
  `auditTick`, `auditRepoInterval`.

## 0.58.0

- Derived credentials (protocol.md 5.2, decision 78): a program allowed to
  read a source entry (AWS keys, a GitHub App) gets only a short-lived
  credential derived from it (STS `AssumeRole` / `GetSessionToken` signed
  with SigV4, a GitHub App installation token from an RS256 JWT), with
  `derived` and its `expires` in the value frame; a login naming
  `tsm.derive.source` in its own vault answers its password from it. Kept
  per program and source until 5 minutes before the expiry, forgotten at
  the lock; a failure is `unavailable` with reason `derive`, never the
  source. A development vault's source is served directly only on a
  development profile allowing `serveDerivationSource`, when the entry
  says `tsm.derive.serveSource: allowed` and a field is named. Audited
  (`derived`, `unavailable:derive`; `TomSecretsAuditRecord.derived`), never
  the value. `derive.test` (the app only) makes one now and answers its
  kind and expiry. `TomSecretsServiceConfig.stsEndpoint` and
  `deriveClient`.

## 0.57.0

- Device security profiles (protocol.md 6.12): the service reads its
  profile from its device record (in server mode from its key file), signed
  by an approver, and is `production` without one that verifies. The vault
  kinds the profile does not serve are closed to programs at once; a
  development vault's relaxed checks apply only where the profile allows
  them, tightened by the `security.*` device settings (a looser value is
  ignored and named in `status.securityProfile`). `device.profile` sets a
  device's profile (a development profile with the master password typed
  again; `tsm` only with command-line approvals on), audited and told as
  `security_profile`; for a server the statement goes into its key file
  with the vaults it may not serve taken off. An approver refuses giving a
  server a vault its profile may not serve, a server refuses a key file
  that names one, a `dev-server` a `servedStores` of another kind. The
  approval prompt names the asking device's profile, `pair.list` each
  device's verified profile.

## 0.56.0

- A server in server mode gets a slot only in the per-device vaults it
  serves (protocol.md 6.6, 6.10): the slot directory scopes it by vault
  (`tomSecretsSlotDeviceSet`), the GitHub opener's codecs name their
  vault, `vaultKeys` answers `slots.scoped`; writing a server's key file
  lists its vaults in its device record (`servedVaults`) and writes again
  every per-device vault whose slot for a server is not what the records
  say, also at the unlock, after a refresh that reopened a vault and when
  a device is made a server (`host.serverMode`).

## 0.55.0

- A server paired before server mode moved into it (protocol.md 6.11):
  `host.serverMode` (the app, or `tsm` with the master password) on a
  desktop that approves for it marks its device record as a server that
  held the primary (`heldPrimary`), moves its grants, revocations and
  approval records from the primary into its key file and writes the
  vaults named (`TomSecretsService.makeServer`); `server.switch` on the
  server (`switchToServerMode`) checks its key file opens, puts its device
  settings container under the identity key's derived key, names the key
  file in `bootstrap.yaml` in place of the primary
  (`tomSecretsBootstrapInServerMode`), forgets the container's old key and
  the primary's keys kept in the keychain, locks and stops.
- A re-keyed save of the primary clears the `heldPrimary` marks of the
  servers moved before it.

## 0.54.0

- The servers' key files stay current (protocol.md 6.10):
  `TomSecretsService.syncServerKeyFiles` writes every changed vault entry
  of the primary's list (a rotation by hand or guided, a token kept in the
  list, a shared vault re-keyed, a moved vault) into each server file that
  lists the vault and takes off a vault the primary no longer lists; run at
  the unlock, after a save of the primary, after a refresh that reopened
  it, after `token.set` and the vault requests. What a server holds is
  recorded (`tomSecretsTakeServerKeys`): its key ids, and a guided
  rotation no longer waits for it once its file holds the new key.
- `keys.rotate` re-signs this device's grants in the servers' key files and
  writes its key-change statement there; a server that cannot verify a key
  file takes the statements signed by an old key it recorded and opens it
  again.
- A revoked server's key file is deleted.
- In server mode the GitHub token of the key file comes before the
  pairing's, and the token expiries (key reminders) come from the key file
  and the pairing.
- Needs `tom_secrets_core` 0.2.65.

## 0.53.0

- Pairing a server (protocol.md 9.8): the pairing mode takes a handover
  with `server` (`tsm pair --server`), receives a server's bundle (no
  vault, the key file's location) and sets the machine up in server mode
  with no master password (`TomSecretsFirstRun.runPairedServer`: the device
  settings under the identity key's derived key, the tokens in it,
  `bootstrap.yaml` naming the key file); refused before anything is
  received where the identity key would lie in a plain file (Linux without
  the system install). `pair.record`'s `record.serverMode` keeps the
  device as a server, whose approvers write its key file. In server mode
  the GitHub tokens the pairing gave come from the device settings
  container.
- Needs `tom_secrets_core` 0.2.64 and `tom_secrets_client` 0.2.48.

## 0.52.0

- A server's key file written by its approvers (protocol.md 6.10): for a
  host whose device record says it runs in server mode, every grant path
  writes into `hosts/<host>.tsmx` instead of the primary's
  `tsm.grants/<host>` (`grants.add`, `grants.update`, `grants.revoke`,
  `grants.revokeMany`, an `always` over the approval link,
  `approvals.watch.answer`, `approval.issue` with a lasting decision, which
  answers the published request and says so in `written`);
  `grants.list` reads a server's grants from its file
  (`TomSecretsService.updateServerKeys`, `changeServerGrants`,
  `readServerGrants`). `host.keys.get` and `host.keys.set` read and
  change a server's vaults. A server in server mode sends its own lasting
  answers (`held`) and the grants it used that end soon (`renew`) to its
  approvers over the approval link, which write them.
- Needs `tom_secrets_core` 0.2.63.

## 0.51.0

- Server mode (protocol.md 6.11): a bootstrap naming `host_keys:` (this
  server's key file `hosts/<host>.tsmx`) in place of `primary:`. The
  service never opens the primary; `unlock {}` takes no master password
  (`TomSecretsService.unlockServer`): the device settings container opens
  under a key derived from the identity key (an identity key in a plain
  file is refused, `identity_store`), the key file is opened with the slot
  key against the approvers recorded at pairing, and its vaults are served
  (`TomSecretsVaultSet.openServerStores`) and its grants, revocations and
  approval records are the allow list (`tomSecretsHostKeysGrantReader`).
  The refresh fetches the key file first; the waiting requests go beside
  the primary. `status` names `mode` and `hostKeys`. The admin requests
  that need the primary or the master password, and a claim, answer
  `unavailable` reason `server_mode`.
- `TomSecretsBootstrap.primary` is null in server mode; `hostKeys`,
  `serverMode`.
- Needs `tom_secrets_core` 0.2.62.

## 0.50.0

- Grant maintenance (protocol.md 7.3): `grants.list` takes a `filter`
  (`TomSecretsGrantFilter`: hosts, their address ranges and labels,
  kinds, program, secret, store, decision, approver, age and use, pins)
  and names each grant's `kind` and, for this host's pinned grants,
  `pinHolds`; `grants.revokeMany` revokes a selection in one write of the
  primary, `grants.update` turns grants into `confirm` and renews or
  shortens their expiry (this host's and those of hosts this device
  approves for); both audited, and sent to the hosts over the approval
  link where it is open. `device.label` sets a device's labels. Each
  device writes its addresses into its record at the unlock and every
  refresh (`TomSecretsServiceConfig.localAddresses`). `tsm` lists,
  revokes and changes grants only where command-line approvals are on.
- Needs `tom_secrets_client` 0.2.46 and `tom_secrets_core` 0.2.61.

## 0.49.0

- Development vaults (protocol.md 7.1, 7.3): a request whose every
  secret is in a `development` vault is decided with the checks those
  vaults relax (`TomSecretsAccessBatch.relaxations`,
  `tomSecretsRequestRelaxations`): injection variables allowed, the
  folder beside a pinned program not compared, a lasting grant written
  without a pin by default, a `tsm run` grant's command not compared,
  prompts not rate limited and waiting at least 10 minutes
  (`tomSecretsDevelopmentApprovalTimeout`). A request that also names
  another secret is decided strictly. `approval_needed` names the
  relaxations (`development`). A server (no desktop session) serves a
  development vault only when `servedStores` names it.
- Needs `tom_secrets_core` 0.2.60.

## 0.48.1

- A device key set by hand (`device.change` of kind `slot`) is audited
  with the key's id (`slot: laptop (device key <id>)`), the id the
  device's own status shows.

## 0.48.0

- A service without a desktop session (a server) locks after
  `serviceLock.maxUnlockedSeconds` when it is set; it still never locks on
  idle, and the setting stays unset by default.
- Needs `tom_secrets_core` 0.2.58.

## 0.47.0

- The device setting `servePrimary` (on by default): off, the primary's
  own entries are not served to clients (values, browser lookups,
  passkeys, the ssh-agent) from the next unlock; the primary is still
  opened for its keys, grants and records, and the app still edits it.
  `servedStores` keeps naming the vaults beside the primary.
- Needs `tom_secrets_core` 0.2.57.

## 0.46.0

- The approval watch (protocol.md 7.5, decision 69): while requests wait
  with an approval code, the service publishes them beside the primary
  vault as `waiting/<host>.tsmx` (the signed object `tsm-waiting-v1`,
  signed with its approver key, sealed to the slot keys of its approvers
  and its own; no value; at most 32 requests and 64 KiB) and deletes the
  file once none waits. A choice of logins, a passkey, a confirmation and
  a browser's request are not published.
- While a code waits, the primary is fetched every 20 seconds
  (`TomSecretsServiceConfig.waitingRefresh`), so an approval record
  another device wrote answers the request without anything typed here.
- Admin messages `approvals.watch {host}` (the requests a paired host
  published, taken only under the approver key of its device record) and
  `approvals.watch.answer` (a grant for a lasting decision, pinned by
  default, and an approval record, signed by this device; records older
  than two hours are removed); `tsm` answers only where command-line
  approvals are on.
- `grants.add` takes the `tsm-run` and `tsm-get` subjects.
- Needs `tom_secrets_core` 0.2.56.

## 0.45.0

- The injection variables (protocol.md 7.1, decision 68): the service reads
  the environment each requesting process was started with (Linux
  `/proc/<pid>/environ`, macOS `KERN_PROCARGS2`, Windows the process
  parameters block) and keeps the names of the injection variables set in
  it (`LD_PRELOAD`, `DYLD_*`, `PYTHONPATH`, `NODE_OPTIONS`, ...). A request,
  `match`, `propose`, passkey or ssh-agent request from a process carrying
  one the device setting `allowedInjectionVariables` does not name is
  refused (`denied`, reason `injected`) and audited; for the service's own
  `tsm get` the caller's count too.
- A pin covers the program's folder where the user can write it: every
  entry by name, each file by its SHA-256 (`tomSecretsPinnedState`); a pin
  recorded before takes the folder at its next use.
- Needs `tom_secrets_core` 0.2.55 and `tom_secrets_client` 0.2.44.

## 0.44.0

- A grant of the service's own `tsm` names the program it hands the values
  to (protocol.md 7.3, decision 67): `tsm run` its working directory, the
  command it starts (the request's `command`, believed only from the
  service's own `tsm`) and its arguments (`tsm-run`), pinned to the
  command's file; `tsm get` its caller (its script for an interpreter) and
  who started the caller (`tsm-get`). Another program named `tsm`, the real
  `tsm` with the same arguments in another folder, and another caller of
  `tsm get` ask on their own. Grants written before (`tsm-command`, `exe`
  of `tsm`, its folder or its parent) cover the service's own `tsm` no
  more: the next use asks once.
- The identity carries `tsm` and `command`, and its parent the script it
  runs (`parent.script`).

## 0.43.1

- macOS: with `TSM_KEYCHAIN`, a service of a data directory other than the
  user's default one keeps its item and its identity key's item in that
  keychain file, not the login keychain (the release's smoke test).

## 0.43.0

- Helpers' grants (tsm_vuln6): `tsm aws-credentials` and `tsm
  kube-credential` are helper calls; the service measures the tool's
  launcher (`parent.parent`), and a helper's lasting grant names it
  (`exe-from-chain <launcher> => <tool> => tsm`); an `exe-from` grant no
  longer covers a helper call whose launcher was read. `approval_needed`
  marks a helper's call (`helper`).
- Confirm each use: a prompt answered `confirm` writes a grant with
  decision `confirm`; a value it decides is confirmed at each use
  (`approval_needed` with `confirmOnly`, answered `once` or `never`); a pick
  answered `confirm` and an approver's answer over the link likewise;
  `grants.add` takes it.
- Every vault read checks the key derivation (`tomSecretsReadVault`,
  tom_secrets_core 0.2.54).

## 0.42.1

- The identity key's keychain account is `tom_secrets_client`'s
  `tomSecretsServiceIdentityKeychainAccount` (0.2.40); the service's own
  `tomSecretsIdentityKeychainAccount` is gone.
- The tests remove the keychain items of their scratch data directories:
  the `Demo` installations call `tomSecretsDeleteDataDirectoryKeychainItems`
  when they end, so a test that starts the real service leaves nothing in
  the login keychain (tsm_test).

## 0.42.0

- The browser itself (tsm_vuln3b, protocol.md 5.5, decision 64): the
  browser host is refused (`denied`, reason `browser_automation`) at
  `hello` and on each request when its browser, the measured parent, runs
  under remote control or with an option that runs another program in its
  place (Firefox `-marionette`, `--remote-debugging-port`,
  `-start-debugger-server`, `--remote-allow-hosts`,
  `--remote-allow-origins`; Chromium `--remote-debugging-port`,
  `--remote-debugging-pipe`, `--enable-automation`, the command prefixes
  and launchers), or when its command line could not be read; audited.
  The list is `tomSecretsBrowserAutomationOptions`, matched by
  `tomSecretsBrowserAutomationOption`.

## 0.41.0

- macOS: every secret of the service (the primary's key file and repository
  key and their next keys, the device settings container's key, the slot
  key, the GitHub tokens and App session, the relay instance tokens) is in
  one keychain item the service makes itself (`tsm.keys.service.<id>`,
  `SecItemAdd`), whose access list trusts the service alone
  (`tomSecretsServiceKeychain`, its pairing mode too). The items an older
  version made with the `security` command line, which trusted
  `/usr/bin/security`, are moved into it at the start and deleted, only on
  the user's own data directory (tsm_vuln3).
- `keychain.take` (protocol.md 6.3): the manager app hands the secrets its
  First run made to the service before the unlock; app only, only while
  locked, only the First run's handles.
- One claimed admin key per admin program (protocol.md 6.2, decision 65):
  a claim replaces the claiming program's earlier key and drops its
  admins; the starter's key and the other program's stay.
- The identity store uses `tom_secrets_client`'s `TomSecretsMacKeychain`.

## 0.40.0

- The browser extensions admitted (tsm_vuln3, protocol.md 5.5, decision
  64): the service reads the extension that started the browser host from
  the arguments it measured of the host's process and admits only the
  published Chromium extension, the Firefox extension and the Safari
  extension. The development build's id, whose key is public, is admitted
  only by a development build (`TomSecretsServiceConfig.developmentBuild`,
  default `-Dtsm.development=true`) while the device setting
  `browserDevelopmentExtension` is on; a release build refuses to turn it
  on (`release_build`). Any other extension is refused at `hello` and on
  each request (`denied`, reason `extension`), audited.
- Browser grants name the extension: `exe-from-extension <family>:<id>
  <browser> => <host>`. The browser host is named by such a grant of its
  own extension only, never by a grant of its browser or its executable
  (so the `exe-from` browser grants written before are asked again once).
  `grants.add` takes the new subject; the identity carries
  `browserExtension`.
- `status.browser` (a development build): whether it admits the
  development extension now.

## 0.39.1

- The connection's peer check remembers the holders between requests: while
  every holder still holds the connection, is still the program measured
  and has started no process (Linux `/proc/<pid>/task/<tid>/children`,
  macOS `proc_listchildpids`), the next check looks at the holders alone
  (about 0.4 ms in place of 4 ms on a desktop); a new child, a changed
  holder or none left brings the look at every process back.
- Linux: listing `/proc` fails now and then when a process ends while it
  is read; it is listed again (five times at most). A peer check never
  throws: what it cannot read is refused (`unidentifiable`), so a request
  and the ssh-agent's queue never break on it.
- Tests: the claim test waits for the old admin's connection to close, the
  remote admin test asks the service whether it listens (a parallel test
  may bind the freed port), the approval links' waits allow 15 s.

## 0.39.0

- A connection's measured peer is pinned to the connection
  (`TomSecretsPeerBinding`, protocol.md 7.1, decision 63) and checked at
  accept and before every request on the client endpoint and the
  ssh-agent, and at the admin endpoint's executable check: every process
  holding the client's end must be the program measured (Linux: the socket
  found by its cookie through `sock_diag`, its holders in `/proc`; macOS:
  `proc_pidinfo` / `proc_pidfdinfo`), the connector's pid version from its
  audit token must stand (macOS), the owning process must stay (Windows).
  A process can no longer connect, exec into a program that holds a grant,
  and have a sibling holding the socket served under it: refused with
  `denied`, reason `unidentifiable`.

## 0.38.1

- `history.resolve` (protocol.md 6.4, 6.8) is taken from `tsm` too, behind
  the master password as `settings.set` from `tsm` (sealed under the bundle
  key, or the claim of its connection; `denied` with `password_needed` or
  `bad_password` otherwise): a machine without the manager app answers a
  rolled-back store or a rewritten branch.

## 0.38.0

- Remote admin (protocol.md 6.9): a standalone service listens on the
  device setting `remoteAdmin` for the manager apps paired with it, locked
  or not; the in-app service never does. `remote.pair` opens a pairing
  window (one code, 5 minutes, one attempt); a paired device administers the
  service over the admin link (Noise KK hybrid, its own protocol name), the
  admin protocol unchanged inside with the session's own admin key, as the
  manager app; a `claim` there is refused. `remote.list`, `remote.revoke`
  (the device's sessions end), `status.remoteAdmin`. The admin link key, the
  devices and the address are kept in `remote-admin.json`, sealed under a
  key derived from the identity key, sealed again when it rotates. Limits per
  source address (10 a minute, 60 an hour; 5 failed handshakes in 10 minutes
  block the address for an hour, doubling up to a week); refusals logged and
  audited.

## 0.37.1

- A primary opened `rolled_back` at the unlock names its `rollback`
  (`known`, `found`) in `status` from the first report (the phone's
  engine, which runs no second check).

## 0.37.0

- Rollback protection (protocol.md 6.8): every store opened is checked
  against the highest version this device has seen (kept in the device
  container, handed to paired devices through `pair.identity`'s
  `vaultVersions`); an older file is `rolled_back` (`rollback: {known,
  found}` in `status` and `store_state`), served from the copy held,
  saves and the service's own primary writes refused (`denied`,
  `rolled_back`) until `history.resolve` takes the older file or writes the
  copy held back (`TomSecretsVaultSet.resolveRollback`).
- Grants end (`expires`, 365 days) and are signed again when used in their
  last 30 days; the revocations the device has seen hold whatever the vault
  says.

## 0.36.0

- The in-app service (protocol.md 6.7): a handover naming `inApp` runs the
  service as the manager app's child process with no endpoint, the admin
  protocol over its standard input and output
  (`TomSecretsServiceConfig.inApp`, `TomSecretsService.attachInApp`), the
  runtime directory's `in-app.lock`, its own log `service-app.log`;
  `status` names `inApp`. It keeps the approval links only while no
  standalone service runs, handing them over and taking them back.
- Two services of one user on one data directory: the device container is
  written under its lock and each takes up the other's writes before its
  admin requests and on a timer (`tom_secrets_core` 0.2.46).

## 0.35.0

- A Windows system install seals its identity key to the TPM
  (`TomSecretsTpmIdentityStore`, `status.identity.kept` `tpm`): a
  non-exportable RSA-2048 user key of the service's account in the
  Microsoft Platform Crypto Provider wraps an AES-256 key with RSA-OAEP,
  which seals the secret with AES-GCM; a copy of `service-identity.json`
  opens nowhere else. Without a TPM 2.0 the secret stays in the account's
  data folder (`kept` `system`) and a later start with one seals it.

## 0.34.0

- `status` names this device's key: `slotKey` (its slot public key in
  base64, protocol.md 6.6) and `slotKeyId`, made at the first unlock and
  kept across a lock; another device sets it by hand (`device.change`
  `slot`) when its record has none.

## 0.33.0

- A revocation and a pairing write the format-2 vaults of one `github:`
  repository in one commit (`rewriteSlotVaults` through
  `TomSecretsVaultSet.rewrite`), so no other device writes between them; a
  vault another device changed meanwhile is merged into that commit. The
  GitHub opener is a `TomSecretsBatchCommitter` (`batchKey`,
  `commitBatch`, `TomSecretsBatchWrite`); `file:` vaults stay one write
  each.

## 0.32.0

- The Windows system install (protocol.md decision 59): started by
  `tom-secrets-service-host.exe` as the Windows service
  `TomSecrets-<user SID>` under the account `NT SERVICE\TomSecrets-<user
  SID>`, the service runs in system mode (`TomSecretsWindowsSystemMode`):
  its data folder is the install's (refused unless only its account and
  SYSTEM are granted), its keys are in a key store file there
  (`TomSecretsFileSecretStore`, `keys.json`) in place of the Credential
  Manager, its identity key in that folder (`kept` `system`), its ssh-agent
  pipe `\\.\pipe\tsm-ssh-agent-<user SID>`; it serves the user the record
  names (`tomSecretsServedUser`), measures the user's programs with the debug
  privilege (the process object's owner where their token cannot be
  opened), lets the user read its own token, and stops when the host closes
  its standard input. It logs its hardening to standard error, which the
  host keeps in the service's log.
- The pairing mode writes a system install's key store and leaves its data
  folder's access to the installer.
- A service in session 0 measures no idle time: its idle lock does not
  apply, as on a headless server.
- `tom_secrets_client` 0.2.32, `tom_secrets_core` 0.2.45.

## 0.31.1

- `vault.candidates` compares a file found in a listed vault's folder with
  the listed vaults by location (`tomSecretsLocatorKey`: separators, `.`
  segments, case on Windows), so a listed vault is no candidate however its
  path was written (on Windows `C:\vaults/team.kdbx` and
  `C:\vaults\team.kdbx`).
- `tom_secrets_core` 0.2.43.

## 0.31.0

- Per-device key slots (tsm_d15): the service keeps its slot key (trust
  material and keychain `tsm.slot-key.<device>`, read before the primary
  opens), records it and its approver key in its device record, and every
  codec writes format-2 files with a slot for each device of the moment
  (`TomSecretsSlotDirectory`, shared by the vault set and the openers);
  `vaultKeySet.slots` hands the app what opens and writes them;
  `pair.record`'s `record.slotKey` records a new device and writes the
  format-2 vaults again with its slot (`rewriteSlotVaults`).
- Device changes approved by another trusted device: `device.change`
  (revoke, slot, forget), `device.change.cancel`, `device.changes`;
  `devicechange_needed` / `devicechange.answer` / `devicechange_closed` on
  the approval link, `devicechange.approve` for the approving app, the
  `device_change` event; the master password where no other approver
  exists. A revocation writes every format-2 vault again without the
  device's slot and audits it. `pair.revoke` is gone (a revocation is a
  device change). `TomSecretsApprovals.requestDeviceChange`,
  `TomSecretsApproverLinks.answerDeviceChange`,
  `TomSecretsService.changeDevice`, `TomSecretsDeviceChangeRefused`,
  `TomSecretsDeviceChangeNeedsPassword`, `TomSecretsVaultSet.slots`,
  `heldStored`, `TomSecretsFileOpener(slots:)`,
  `TomSecretsGitHubOpener(slots:)`.
- A format-2 file is never taken for a key change (`keyChanged`).

## 0.30.0

- `settings.set` from an admin other than the app (`tsm settings set`,
  protocol.md 6.3): taken with the master password, sealed under the bundle
  key and compared with the primary's held keys (`password_needed`,
  `bad_password`; a wrong one counts as a failed authentication), or on a
  connection that claimed the service. A served store the primary does not
  list is refused (`not_found`, reason `store`), from every admin.
- The device settings over the approval link (protocol.md 9.7): a host
  answers `settings.get` and takes `settings.set` from an approver it
  records, refuses what it cannot take with the reason and audits the
  change (outcome `settings`); the app reaches a paired host's settings
  with `link.settings.get` / `link.settings.set`.
  `TomSecretsApproverLinks.hostSettings` / `setHostSettings`,
  `TomSecretsService.changeSettings`,
  `TomSecretsSettingsRefused`, `TomSecretsSettingsChange`;
  `TomSecretsApprovalHost` gains `settingsReport` and `changeSettings`;
  `TomSecretsLinkDeliveryException` carries the host's `reason` and
  `hostMessage`; `TomSecretsVaultSet.primaryPasswordMatches`.

## 0.29.0

- Removing a vault and adding an existing one (protocol.md 6.4):
  `vault.remove` (its file deleted on request, a `github:` repository's
  history cut with `cutHistory`, its keys kept for adding it again or
  forgotten), `vault.add` (an existing file, with keys given or kept) and
  `vault.candidates` (the vaults removed with their keys, the vault files
  beside the listed vaults).

## 0.28.0

- The quick unlock (protocol.md 6.4, part-app Unlocking): after an unlock
  with the master password the primary's keys are kept sealed in the
  service's memory under a PIN (`quickUnlock.set`, Argon2id 64 MiB) and a
  token for the biometric (`quickUnlock.token`), salted with a secret that
  exists only in memory. `unlock {pin}` and `unlock {quick}` (sealed under
  the bundle key, from the manager app only) undo a lock; 5 wrong PINs,
  `lock {completely}`, a re-keyed primary, the end of the process and 7
  days after the last master-password unlock end them
  (`TomSecretsQuickUnlock`). Only the device settings' switch
  `quickUnlockPin` is written; `status` reports `quickUnlock`.

## 0.27.2

- A service installed on its own on macOS offers its client endpoint in
  the App Group container of the app bundle its `install.json` names, as
  the service in the app's tools folder does (the Safari extension's
  socket).

## 0.27.1

- A service installed on its own for one user (`tsm install`, tsm_d12)
  admits as admins the manager apps its `install.json` names, and an app
  of the same Windows package in another version, so an app update while
  it runs stays admitted. It takes the browser host, the helpers and the
  Windows passkey plugin from those apps' tools folders too (Windows
  starts the plugin from the app's package).

## 0.27.0

- The identity key's secret is kept behind the platform's boundary
  (tsm_d11): on macOS a login-keychain item the service makes itself, whose
  access list trusts its code signature alone
  (`TomSecretsKeychainIdentityStore`); on Windows DPAPI in the user's scope
  (`TomSecretsDpapiIdentityStore`); on Linux the file. A key from before
  moves into the store at the next start; a store that cannot take it now
  leaves it in the file; one that does not give it stops the start (exit
  code 9). `identity_key: file` in the bootstrap keeps it in the file.
  `status` names where it is (`identity.kept`).
- The system install on Linux (`tsm install --system`): started
  set-group-ID to `tsm-identity`, the service reads the real user's key from
  `/var/lib/tom-secrets-manager/identity/<uid>.json` (or makes it; a key
  from the data directory signs the new one) and drops the group for good
  before it reads the handover or the environment (`TomSecretsSystemMode`).
  It then uses the user's default data and runtime directories, whatever
  the variables say, and starts only with that bootstrap.
  `keys.rotate {identity}` answers `unsupported` (reason
  `system_install`).
- `tool/demo_installation.dart`: a demo installation in a user's data
  directory (the system install's container check).

## 0.26.2

- The service writes its identity key into this device's record before it
  announces the unlock, so an app that reads the primary on `unlocked`
  holds the copy that write made and its next save is not merged.

## 0.26.1

- `pair.list` is answered to `tsm` too: the device records hold no secret,
  and `tsm` reads the other devices' service identity keys from them
  (protocol.md 6.1). `pair.identity`, `pair.record` and `pair.revoke` stay
  the manager app's.

## 0.26.0

- The service has an identity key (protocol.md 6.1), made at its first
  start and kept in the data directory (`service-identity.json`, 0600): the
  same across restarts and updates; a file that cannot be read stops the
  start (exit code 9). The `ready` line names it for the starter, `status`
  its fingerprint and words (`identity`).
- The identity exchange: `challenge` offers `identity`; `identify
  {clientNonce}` is answered `identity {publicKey, oneTimeKey, signature,
  changes?}`, the signature over both nonces, the start and a one-time key
  made for the connection.
- **A claim must be sealed** (protocol.md 6.2): `claim {sealed}` carries the
  master password encrypted to the connection's one-time key. A claim in
  the clear is refused (`malformed`, reason `unsealed`), one that does not
  open `denied` (`bad_seal`). An admin older than `tom_secrets_client`
  0.2.25 can no longer claim; update `tsm` and the app with the service.
- `keys.rotate {identity}` makes a new identity key; the old key signs it,
  and the statement is presented from then on (the last 8 are kept).
- This device's record in the primary names the service's key, and
  `pair.identity` / `pair.record` carry it (`serviceKey`).
- The identity helper mode: started with `{"identityHelper": 1}` on its
  standard input, the executable runs an admin's signature check and
  encapsulation, one JSON line each (`tsm` links no post-quantum code).
- The pairing mode names the new machine's service key in the pairing and
  writes it once the machine is set up.

## 0.25.10

- Large vaults: a `save` answers `ok` with the `revision` the file has now
  and `merged` when the app's copy was merged, so the app reads nothing
  back after a save written as it was sent (protocol.md 6.4). A held file's
  revision is hashed once, and a `file:` vault's save compares the file
  there with its base as bytes instead of hashing both. With
  `tom_secrets_client` 0.2.24's frame reader a 40 MB vault's `save` and
  `vaultFile` take about 5 s and 2 s on the test VM (before: 6 to 7 s and
  5.5 s, plus the read-back after every save).

## 0.25.9

- The sockets (`client.sock`, `admin.sock`, `agent.sock`, the App Group's
  client socket) are made the user's alone (mode 0600) when they are bound,
  whatever the umask (`tomSecretsOwnerOnly`): an admin checks the admin
  socket's owner and mode before it sends anything (protocol.md 6.0,
  `tom_secrets_client` 0.2.22).
- The runtime directory is judged itself at the start, never what a link
  there points to: a directory or link another user left in `/tmp` is
  refused, never used or changed (`tom_secrets_client` 0.2.22's
  `TomSecretsRuntime.check`).

## 0.25.8

- The vaults are kept in memory only by default (`offlineCache` off): the
  offline cache is used only while the setting is on. Turning it off
  overwrites and deletes the files (`offline_cache_removed`), turning it on
  fills it with the copies held (`offline_cache_filled`). Device settings
  stored before the default take it once at the next unlock, the cache
  deleted, `statusReport.offlineCacheRemoved` telling the app.
- Without the cache a save GitHub cannot take waits in memory
  (`TomSecretsVaultSet.keepUnwrittenSaves`): answered `ok` with `pending`,
  counted in the store's `notPushed`, answered by `vaultFile`, merged onto
  the branch and written by the next refresh that reaches GitHub, dropped by
  the lock. `statusReport.keepsUnwritten` says so; the phone's engine uses
  the same.
- An `unavailable` store says what it waits for (`reason` `offline` /
  `token_expired`, in `status` and `store_state`); an unlock whose primary
  cannot be fetched without a copy is `offline` / `token_expired` with
  reason `no_copy`.

## 0.25.7

- The data directory is the user's alone at every start: made 0700
  (Windows: the inheritance cut, the user and SYSTEM only), a looser one and
  everything in it tightened and logged (`data_directory_tightened`), one
  another user owns refused (exit code 8, `data_directory`); a cache
  directory outside it the same.
- The process hardening sets the umask to 077 on Linux and macOS
  (`status.hardening.privateFiles`), so every file the service writes is
  0600.

## 0.25.6

- Chunked members on the admin endpoint (protocol.md 2.7): the challenge
  offers the feature `chunked`; once an admin that announced it in `auth`
  or `claim` has authenticated, a request whose large members follow as
  binary frames is read (a `save` of any vault size), and an answer over
  1 MiB is sent the same way (`vaultFileData` of a large vault). An admin
  without the feature is still refused a large file (`too_large`), and a
  chunked message on a connection that did not agree on them closes it.
  Takes `tom_secrets_client` 0.2.19.

## 0.25.5

- The client endpoint in the macOS app's App Group container (protocol.md
  3.1, part-browser): when the service runs from the manager app's tools
  folder and the app names its App Group (`TSMAppGroup`), it also listens
  on `~/Library/Group Containers/<group>/tsm/client.sock`, which the
  sandboxed Safari Web Extension's host reaches. `tomSecretsAppGroupOf`,
  `tomSecretsAppGroupClientSocketFor`, the configuration's
  `groupClientSocket`.

## 0.25.4

- The Windows passkey plugin `tsm-passkey-plugin.exe` beside the service is
  a passkey client (protocol.md 5.8, DP-120): told by its measured
  executable, it may send `passkeys`, `passkeyGet` and `passkeyCreate`, as
  the browser host does, and nothing else (`get`, `getMany`, `getFile`,
  `match` and `propose` are `denied`, reason `not_allowed_op`).
  `tomSecretsLookupExecutables` finds it (`passkeyPlugins`), and the
  configuration takes it as `passkeyPluginExecutables`.

## 0.25.3

- Passkeys for the browser host (protocol.md 5.8, feature `passkey`,
  DP-120): `passkeys` (a page's passkeys by name and credential id, never a
  system vault's, the browser prompt with `passkey` when no grant covers
  them), `passkeyGet` (the service signs; the key never leaves it) and
  `passkeyCreate` (the app confirms it, `approval_needed` with
  `passkeyCreate`; the passkey kept in the site's login and the vault
  written before the answer); `TomSecretsService.editStore` and the vault
  set's `edit` for the service's own edit of a further vault.

## 0.25.2

- The pairing mode receives through a magic-wormhole mailbox server too
  (`relay: wormhole:ws(s)://…`, `tom_secrets_core` 0.2.25's
  `TomSecretsWormholeRelay`), as through a relay server: no token, and a
  server that fails ends the pairing with code 6 naming it. The handover no
  longer refuses it (`tom_secrets_client` 0.2.15 reads it).

## 0.25.1

- On `tom_secrets_core` 0.2.24: the relay server client paces its requests
  under the relay's per-address limits, so the service's approval links
  and `relay.put`s to many members never get its address blocked.
- `linkRelay` keeps one relay server client per relay and instance token
  while the service runs (it built a new one, with an HTTP client never
  closed, at every link channel and every put); a new token closes the old
  client; `stop` closes them all.

## 0.25.0

- `relay.put {relay, members, bytes}`: a share put into the mailbox of each
  member on a relay server, under one new package name kept 30 days, with
  the instance token the keychain keeps for the relay (a shared vault whose
  mailbox relay is a relay server, part-relay); a refusal (no token, the
  relay's limits) is `unavailable` with reason `relay` and the relay's
  message. The app reads, fetches and deletes the items itself with the
  member key's proof.

## 0.24.0

- The approval link through a relay server (part-relay): a host keeps the
  relay channel of each approver whose pairing agreed on a relay link open
  while unlocked (`TomSecretsRelayLinkHost`), an approver falls back to the
  relay when the host's address does not answer (`TomSecretsApproverLinks`),
  the handshake unchanged over the channel; the relay's instance token from
  the keychain (`relay.token.set`, `relay.token.list`); `status` reports
  every link (`links`: state, way, reason); `pair.identity` takes a relay
  server, `pair.record` a `link`; the pairing mode offers its relay server
  for the link and keeps the handover's instance token. Needs
  `tom_secrets_core` 0.2.23.

## 0.23.2

- `tomSecretsServiceVersion` (in the welcome and `status`) is the package's
  version again; 0.23.0 and 0.23.1 named 0.23.0. A test holds the two
  together.

## 0.23.1

- The pairing mode receives through a relay server too (`tsm pair --relay
  tsm:<url>`), with no token; the relay is built by `tom_secrets_core`'s
  `tomSecretsRelayFor`. Needs `tom_secrets_client` 0.2.13.

## 0.23.0

- The pairing mode receives through a GitHub relay (part-relay, `tsm pair
  --relay … --token-env …`): the handover's `relay` and `relayToken` (and
  `relayApi`), after the address when one is given, else alone; the
  machine's own token for the repository kept for the primary and reported;
  a relay failure ends with code 6 naming the relay. Needs
  `tom_secrets_client` 0.2.12.

## 0.22.0

- The relay requests (part-relay, protocol.md 6.4): `relay.revision`,
  `relay.list`, `relay.read`, `relay.create`, `relay.deleteFolder`,
  `relay.deleteFile` on the `relay/` folder of a `github:` store's
  repository, for the app's pairing through GitHub (manager app only,
  unlocked); through the repository's `TomGitHubStorage`, whose branch
  snapshot answers an unchanged branch with a conditional request. Needs
  `tom_secrets_core` 0.2.21.

## 0.21.0

- Typed certificates and PGP keys (part-sharing, part-protocol, BP-33):
  `getFile` of such an entry without a field (neither the request's nor the
  reference's) answers its private key: a certificate's `private-key.pem`
  (or PKCS#12 bundle), a PGP key's secret key (else its public key). Their
  expiry is a key reminder (`keys`, `status.expiring`, kinds `certificate`
  and `pgp_key`, `certificate:<store>/<title>`), from 30 days before.
- `TomSecretsVaultSet.openFiles`: the files of the stores served.

## 0.20.1

- The guided rotation (part-key-rotation): the primary's keys taken up with
  its next keys (`TomSecretsVaultSet.primaryKeysWith`, the keychain
  fallback) kept a key file and an OS unlock's composite key as zeros (a
  copy made after `withRevealed` wiped the bytes), so a primary with a key
  file did not open once its repository key was taken up; copied inside
  the callback now.

## 0.20.0

- The guided rotation of the own vaults (part-key-rotation, protocol.md
  6.4, decision 43): every device's service takes the next keys from the
  primary at each unlock, refresh and save of it (`tomSecretsTakeNextKeys`:
  its device record, the rotation's pending); the primary's own next keys
  go into the keychain (`<handle>.next`), and after another device switched
  the refresh and the unlock open the primary with them and keep them as
  its keys; a repository key rotated alone is taken up once the file has a
  slot for it and dropped after the finish.
- Two-slot `.tsmx` files: the held keys of a vault in a migration period
  name the new and the old repository key, every write keeps both slots;
  `vaultKeys` answers `previousOuterKey`, `save`'s `keys` takes it; a
  device whose file is under a newer key than it holds reads it with
  `keyChanged` and its saves are refused (`needs_unlock`, `key_changed`).
- `token.set` keeps a vault entry's next and previous keys.

## 0.19.0

- The inbox folders of shared vaults (part-sharing, protocol.md 6.4,
  decision 42): the admin requests `inbox.list`, `inbox.read`, `inbox.put`
  and `inbox.delete` (manager app only) over `inbox/<member>/` beside a
  shared vault; the packages are opaque `age` files the app writes and
  reads.
- `TomSecretsVaultOpener` gains `listBeside` and `deleteBeside`, and
  `readBeside` / `writeBeside` take a path below the vault's folder
  (`tomSecretsBesidePath` checks it): an implementer adds the two methods.

## 0.18.0

- The migration period of a rotation (part-key-rotation, protocol.md 6.4,
  decision 41): a vault whose current file no longer opens with the keys
  held, because another device re-keyed it, stays served from the copy
  held, or after a new unlock from the offline copy the held keys still
  open (`TomSecretsKeyChangedException`), read-only: `needs_unlock`,
  `source` `cache`, `keyChanged` in the store state; clients read it, a
  save is refused (`needs_unlock`, reason `key_changed`); once the primary
  lists the new keys it is current and writable again.
- The member key's rotation age (DP-85): `keys` / `status.expiring` list
  `member_key` (`member-key:<fingerprint>`, from the `member-key` entry's
  creation plus `memberKeyAgeMonths`, default 24); the device setting is
  checked (1..120). Takes `tom_secrets_core` 0.2.15.

## 0.17.0

- Shared vaults (part-sharing, protocol.md 6.4): `vault.recipients` reads
  a shared vault's recipients file `<vault>.keys.age` beside it, by store
  or, for a vault not listed yet, by location with the GitHub token the
  request brings (used for that read only); `vault.recipients.set` writes
  it alone over the revision read (`stale_base` otherwise); `vault.create`
  takes `recipients` for a shared vault (keys with a key file alone),
  written after the vault is listed; a re-keyed `save` takes `recipients`
  and writes the re-keyed vault and the file in one commit, without force
  (`stale_base` when the branch moved), and refuses it with a save that is
  not re-keyed. `TomSecretsVaultOpener` gains `readBeside`, `writeBeside`
  and `rekey`'s `beside`; the GitHub opener commits trees through one
  helper (`vault.move` too). Takes `tom_secrets_core` 0.2.14.

## 0.16.1

- Takes `tom_secrets_core` 0.2.13: the primary vault's `tsm.sharing`
  group (the member key and the directory of members, part-sharing) is
  never resolved into, so no client reads a member key.

## 0.16.0

- The browser prompt (protocol.md 5.5, decision 39, DP-44): the browser
  host's `match` that no grant covers asks the approvers once for the
  page's logins in the personal and shared vaults (`approval_needed` with
  `browser` and `url`; `askBrowser`); `always` / `never` write grants for
  the host as started by its browser (`exe-from`, also from a remote
  approver), `once` holds for that browser's host for 10 minutes across
  connections, `folder` is refused. No approver connected: no prompt.
- The browser host never gets a system vault's value: `get`, `getMany` and
  `getFile` of one are `denied` (reason `system_vault`), audited.
- `tomSecretsGrantSubject` takes `browser`; `tomSecretsLauncherOf` measures
  the browser above `cmd.exe` on Windows.

## 0.15.1

- After an OS unlock the app edits with the primary's composite key: the
  primary's `keys` of `save` and `vault.move` take `compositeKey` (base64, 32
  bytes) in place of `password` and `keyFile` (`keyFile` may come beside it
  for the keychain); a further vault's keys still need the password. The
  service keeps the keychain's key file beside the composite key, so
  `vaultKeys` still names it (pairing, the emergency sheet, a new vault
  sharing it), while the composite key opens the vault.

## 0.15.0

- The OS unlock (part-os-unlock, protocol.md 6.4, decision 38):
  `unlock {vault, bundle}` opens the sealed key bundle with the admin
  connection's bundle key (HKDF of the admin key and both nonces): while
  locked it unlocks the service with the primary's composite key (a primary
  of another name locks again, `not_found`), unlocked it opens the store it
  names; a bundle that does not open is `denied` `bad_bundle` and counts as
  a failed authentication, a composite key that no longer opens the vault
  (re-keyed) `bad_password`; a connection that claimed the service sends
  none (`unsupported`). The service then holds the composite key in place
  of the password (`TomSecretsHeldKeys.compositeKey`, `ofBundle`) and the
  editing path's `vaultKeySet` carries it as `keys.compositeKey`; the
  keychain adds no key file to it.
- Lock mode (c) (`osUnlock`): accepted by `settings.set`, `status` says
  `c`; it relocks on idle like (b), and the app sends `lock` at the screen
  lock.
- Needs `tom_secrets_client` 0.2.9, `tom_secrets_core` 0.2.8,
  `tom_kdbx_store` 0.2.5.

## 0.14.0

- "Sign in with GitHub" (part-key-rotation §3, DP-6, DP-83, DP-155,
  protocol.md 6.3): `github.app` (where the sign-in stands, never a
  token), `github.app.configure` (the App's client id into the primary's
  metadata, the manager app only), `github.signIn` (the device flow: the
  code to enter, then the event `github_sign_in`), `github.signOut`. The
  service is the single owner of the device's user tokens
  (`TomSecretsGitHubApp`, keychain item `tsm.github-app.session`): a
  signed-in device uses them for every `github:` vault, renewed before the
  8 hours run out and once at GitHub's first 401; a refused refresh token
  leaves `sign_in_again`. No client secret or App private key anywhere.
- `statusReport.github`; the key `github-app:<device>` (the refresh
  token's expiry) in `keys` and the reminders; the device's record names
  how it reaches GitHub (`githubAuth`, `githubTokenExpires`), also after
  `token.set`.
- A keychain that says it is not available is not read at start.
- `TomSecretsServiceConfig.githubWebUrl`. On `tom_secrets_core` 0.2.7.

## 0.13.0

- The git credential helper's side (part-os-integration, DP-52, DP-53):
  `match` takes `userName` and, for the helpers, `pick`: one login of the
  host by the host rule — the one the client's grants cover, of several the
  one an allow grant names by its reference, else the user picks one of the
  host's logins at the app's prompt (`approval_needed.pick` and `url`,
  answered by `approve` with `pick`): `always` writes a grant for that
  login's reference (the helper's subject names the tool that started it,
  `exe-from git => tsm`), `once` lets the connection read it once; refused,
  unanswered or with no approver connected, none. Over the approval link
  too.
- `propose` is open to the helpers holding an allow grant; a credential the
  vaults hold already is ignored (`accepted` with `known`).
- `TomSecretsCoverage.named`; `tomSecretsIsHelperCall`.

## 0.12.0

- The ssh-agent (part-os-integration, DP-48, DP-49, protocol.md 7.6): a
  third endpoint, `agent.sock` on Linux and macOS and the named pipe
  `\\.\pipe\tsm-ssh-agent` on Windows (FFI, overlapped I/O, the
  client's process from `GetNamedPipeClientProcessId`), named in
  `service.json` and `status` as `agent`. It lists and signs with the
  vaults' `ssh-key` entries; its peers are measured as clients are.
- Agent grants: the secret `ssh-key [host <fingerprints>] [forward]
  <target>`, matched per destination host (`session-bind`) and forwarding;
  a forwarded request without a forwarding grant is refused without a
  prompt; a forwarded one with it, and a key or vault marked to confirm, is
  confirmed each time (`approval_needed.confirmOnly`, answered `once` or
  `never`). `approval_needed.ssh` names the key, the destination (with its
  `known_hosts` names) and the purpose.
- `approve` takes `sshHost` (a lasting agent grant only for the
  destination) and `withParent` (the subject `exe-from <parent> =>
  <exe>`, e.g. ssh started by git); `grants.add` takes both forms.
- Locked, the agent lists the keys kept with their grants
  (`agent_keys.json`) and a signature waits for an unlock.
- The audit record has `ssh`.
- `TomSecretsSystemPeerMeasurer.measureProcess` measures a process by its
  id.
- On `tom_secrets_client` ^0.2.6.

## 0.11.8

- The phase-B client messages as features under protocol 1 (protocol.md
  5.5, section 8): `welcome.features` offers `binary`, `getFile`, `match`
  and `propose`, and the service keeps the ones the client's `hello` names.
- `getFile`: an attachment or a field as bytes, `file`, binary chunks of
  256 KiB (`TomSecretsConnection.sendChunk`), `end` with its SHA-256; only
  for a client that named `binary` and `getFile`.
- `match`: the login entries of a page (`tomSecretsMatchLogins`) that an
  `allow` grant of the client covers (`TomSecretsLookupPolicy.coverage`,
  `TomSecretsCoverage`), never a value; only for the browser host and the
  helpers (`TomSecretsServiceConfig.browserHostExecutables`,
  `helperExecutables`, `tomSecretsLookupExecutables`), no system vault for
  the browser host, audited.
- `propose`: a login of the browser host holding an `allow` grant, passed
  to the attached manager app as the event `proposal`; `unavailable`
  (`no_app`) with no app attached.
- The rate limits count `getFile`, `match` and `propose` with `get`.

## 0.11.7

- The approval link's listener survives a connection that drops before or
  during the handshake (a port scan, a peer that went away): the peer's
  address is read when the connection is accepted, and a failed write ends
  that session only. Before, reading the address of a closed socket for the
  log stopped the service.

## 0.11.6

- The pairing mode takes the handover's `approvalLink`: it goes into the
  device settings the machine is set up with and, as this machine's link
  address, to the giving machine, whose service then opens the approval
  link at once (`tsm pair --link`). A link that is no approval link ends
  the pairing mode with `handover` before anything is sent.
- `settings.set` and the link server check an approval link with
  `tomSecretsApprovalLinkProblem` (`tom_secrets_client` 0.2.4): `settings.set`
  now refuses every interface (`0.0.0.0`, `::`) as the link server did.

## 0.11.5

- `vault.create` (protocol.md 6.4, manager app only): a further vault
  created beside the primary. The app's new file is written where it lives
  (`TomSecretsVaultOpener.create`: a `file:` vault at its path, its folder
  made; a `github:` vault in one commit through `TomSecretsVaultUnit.create`),
  refused when a file is there (`target_exists`); only then is it listed in
  the primary with its keys, the token of a repository outside the primary's
  and its due date (`keysDue`), the primary written, and the vault served
  (`TomSecretsVaultSet.create`, `TomSecretsService.createVault`).

## 0.11.4

- The client endpoint's rate limits (protocol.md 11), per measured identity
  (`TomSecretsRateLimits`, `TomSecretsServiceConfig.rateLimits`): a token
  bucket of 20 `get`/`getMany` a second with bursts of 50 (`rate_limited`,
  `reason` `requests`, `retryAfterMs`); a 10 s wait per request for ten
  minutes after ten refusals in a minute; 16 open connections per identity
  and 256 in all (a connection over them is answered `rate_limited`,
  `reason` `connections`, at its `hello`).

## 0.11.3

- The README rewritten: installing and starting, configuration (`bootstrap.yaml`, device settings, environment), what the service does, limits, key types.

## 0.11.2

- The approver's links (`TomSecretsApproverLinks`): the service keeps a
  session to every paired host it approves for, passes the host's prompts to
  the attached app (ids qualified `<host>/<approvalId>`) and carries the
  app's answers over the link (grants signed by this device; the client
  token with its `exe-token` grant); a host's new link key is recorded.
- `TomSecretsIdentity.fromJson`, `tomSecretsGrantSubject`,
  `tomSecretsTakeHostLinkKey` public.

## 0.11.1

- The pairing mode (`tsm pair`, part-sharing): started with a
  `TomSecretsPairingHandover`, the executable receives a pairing, reports
  it, sets the machine up with the master password tsm sends
  (`TomSecretsFirstRun.runPaired`) and ends (`tomSecretsRunPairingMode`).
- `pair.record` records through `TomSecretsTrust.recordPeer`.

## 0.11.0

- Pairing (manager app only, protocol.md 6.3, 9.8):
  - `pair.identity`: this device's public keys and link address.
  - `pair.record`: a paired device recorded as an approver of this host
    and/or a host this device approves for, with the approval-token key,
    every key dated now, a device paired again replaced, and with `record`
    its device record in the primary.
  - `pair.revoke`: what was recorded of the device goes and its record is
    marked revoked.
  - `pair.list`: the device records.

## 0.10.0

- A host that rotated its own link key passes the new one to an approver
  that connects under its previous key, first in that session (`linkKey`,
  protocol.md 9.7); the host takes the approver's answer. The approver's
  side (`tomSecretsDeliverOverLink(onHostLinkKey:)`) records it for that
  host and answers `ok`, and the service writes it into its trust material,
  so the approver connects under the new key from then on.

## 0.9.0

- `vault.move` (manager app only, protocol.md 6.4): a store's outer
  encryption added or removed, which moves it to its locator with
  `.kdbx.tsmx` or `.kdbx`. The opener's new `move` writes the new file and
  then removes the old one (a `file:` store), or does both in one commit
  put on the branch without force (a `github:` store); a stale copy, a file
  at the new place or a branch that moved refuses it and the old file
  stays. A further vault's entry in the primary takes the new locator and
  keys; for the primary, the bootstrap file's `primary:` and the keychain's
  key file and repository key under the new locator's handles follow.
- `tomSecretsBootstrapWithPrimary`: a bootstrap file with another primary,
  every other line kept.

## 0.8.0

- `keys.rotate {approver?, link?}` (manager app only, protocol.md 6.3): this
  device rotates its own key pairs. A new approver pair: every grant and
  revocation it signed is signed again, and its key-change statement is
  written into the group of every host it approves for. A new link pair:
  the previous one stays in use for 14 days, for the hosts the new key has
  not reached and the approvers that connect here (the link server answers
  under it). Both go to every recorded host over the approval link at once
  (`tomSecretsDeliverOverLink`, the approver's side of the link); hosts not
  reached get the new link key at a later refresh.
- A host takes key-change statements from its group of the vault at every
  allow-list read (a host the link did not reach), and answers a statement
  it took already `ok` over the link.
- `keyList.keys[].own` marks this device's own key pairs.

## 0.7.0

- `token.set {repository, token}` (manager app only, protocol.md 6.3):
  renews a vault repository's GitHub token. The token is checked first
  (`tomSecretsCheckGitHubToken`: it sees the repository, a short-lived
  `tsm-token-check-…` branch is created and deleted to prove it may write,
  the expiry GitHub reports is taken), then it replaces the old one where
  that lives (the device keychain with its expiry, else the primary's
  vault entries for that repository) and every store is fetched again.

## 0.6.0

- Re-keyed saves (part-key-rotation, protocol.md 6.4): a further vault's
  file that opens only with the keys the primary lists for it now is taken
  as re-keyed; the primary's carries its new keys in `save`'s `keys`, which
  then replace its key file and repository key in the device keychain. A
  re-keyed file is written as it is through the opener's new `rekey` (never
  merged; `stale_base` when the file moved), and the store's keys are the
  new ones from then on. A vault whose listed keys do not open it yet stays
  served with the keys held, and a vault not served keeps its copy while
  its file has not moved.
- `compact` takes `retentionDays`, replacing the repository's retention
  (0 after a key change).

## 0.5.0

- A `github:` store whose branch was rewritten without a compaction:
  after the refused save it reports the state (`rewritten: {head}` in
  `statusReport.stores[]` and `store_state`), holds the refused edit and is
  not refreshed until the manager app answers with `history.resolve`
  (`take: remote` follows the rewritten branch, `take: merge` merges the
  held copy over it and commits on top; protocol.md 6.3, 6.4).

## 0.4.0

- The key reminders take the rotation age of the key pairs and the reminder
  start of the other keys from the device settings (`keyPairAgeMonths`,
  `otherKeyWarningDays`, DP-85) instead of constants; `settings.set` checks
  the new settings' ranges.

## 0.3.0

- `settings.get` and `settings.set` (protocol.md 6.3): the device settings,
  the command-line approval switch and the stores the primary names; a
  write is accepted only from the manager app, checked
  (`tomSecretsSettingsProblem`), applied at once for the lock policy, the
  refresh, the timeouts, the cache and the reminder period, and answers
  which settings apply at the next unlock.

## 0.2.0

- A vault the primary lists that this machine does not serve can be edited
  through the editing path (BP-15, protocol.md 6.4): `vaultKeySet.unserved`
  lists such vaults, `vaultKeys` naming one answers its keys with `served`
  false, `vaultFile` naming one reads it from its location and holds it for
  editing until the lock, and `save` writes it there (a `github:` vault as
  a commit by this device). It is never served to clients.

## 0.1.0

- The service: the runtime directory with its owner and mode check, the
  single-instance lock and `service.json`; the client endpoint (Unix socket, or
  localhost TCP with the client token) with `hello`, `get`, `getMany` and the
  access policy; the admin endpoint with the mutual HMAC challenge, `claim`,
  the growing delay after failures, `unlock`, `unlockStore`, `lock`, `status`,
  `subscribe` and `shutdown`; lock modes (a) and (b) with the maximum unlocked
  time and the idle time per OS; the device settings container with its key
  modes; the starter, the handover and the admin client.
- The unlock takes the primary's key file (when the request carries none)
  and a `.tsmx` primary's repository key from the device keychain; the
  primary is opened, refreshed and written with its outer key.
- The service admits the manager app of the distribution it is part of
  (`tomSecretsDistributionApp`: the app carries `tsm` and the service in its
  `tsm/bin` folder) besides `tsm` and the app beside it.
