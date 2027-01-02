# Architecture

How Tom Secrets Manager is built: its repositories and packages, how they
depend on each other, and the main types inside each component. It is
written for a developer who will change the code. The
[overview](overview.md) explains what the product does; this document
starts where the overview's component table ends.

Every class, function and file named here exists in the code. A name is
given as declared; a file path is relative to its package's root.

## The component map

| Component | Package | Repository |
| --- | --- | --- |
| Core library | `tom_secrets_core`, `tom_secrets_age` | `tom_secrets_manager` |
| Confidential VM evidence checks | `tom_secrets_attestation` | `tom_secrets_manager` |
| Import test data | `tom_secrets_import_cleaner` | `tom_secrets_manager` |
| Secrets service | `tom_secrets_service` | `tom_secrets_manager` |
| Windows service host | `tom_secrets_service_host` | `tom_secrets_manager` |
| Dart client and admin library | `tom_secrets_client` | `tom_secrets_clients` |
| Command line | `tom_secrets_tsm` (`tsm`) | `tom_secrets_clients` |
| Tom server secrets provider, a function's Dart client | `tom_secrets_provider` | `tom_secrets_clients` |
| Other language clients | `clients/typescript`, `python`, `go`, `rust`, `java`, `c`, `cpp` | `tom_secrets_clients` |
| Serverless clients | `clients/go/serverless`, `typescript/serverless`, `python/serverless`, `java/serverless` | `tom_secrets_clients` |
| Protocol and conformance | `protocol/`, `conformance/` | `tom_secrets_clients` |
| App screens | `tom_secrets_ui` | `tom_app_secrets_manager` |
| Desktop platform code | `tom_secrets_desktop` | `tom_app_secrets_manager` |
| Desktop app | `tom_secrets_app` | `tom_app_secrets_manager` |
| Mobile app | `tom_secrets_mobile` | `tom_app_secrets_manager` |
| Browser host and extension | `tom_secrets_browser` | `tom_app_secrets_manager` |
| Windows passkey plugin | `tom_secrets_passkey_plugin` | `tom_app_secrets_manager` |
| tsm server and relay | `tom_secrets_relay`, `tom_secrets_relay_api` | `tom_app_secrets_manager` |
| Manual CI and release | `tom_secrets_build`, `tom_secrets_testkit` | `tom_app_secrets_manager` |
| Post-quantum primitives | `tom_pqc` | `tom_basics` |

## The repositories and packages

The product lives in three public repositories, each BSD-3:

- **`tom_secrets_manager`** holds the core, the `age` format, the
  attestation checks, the service with its Windows service host, these
  documents with the scenario catalogue (`doc/scenarios/catalogue.yaml`),
  and `tsm_import_cleaner`, a maintainers' tool that cleans a password
  manager's export for testing the import.
- **`tom_secrets_clients`** holds the protocol document with its schemas
  and test vectors, the conformance suite, and every client library,
  `tsm` and the serverless packages included.
- **`tom_app_secrets_manager`** holds the apps, the browser host and
  extension, the passkey plugin, the tsm server (the relay server with its
  store) with its API package, and the manual CI.

| Package | Kind | Language | Published as |
| --- | --- | --- | --- |
| `tom_secrets_core` | library | Dart | pub.dev `tom_secrets_core` |
| `tom_secrets_age` | library | Dart | pub.dev `tom_secrets_age` |
| `tom_secrets_attestation` | library | Dart | pub.dev `tom_secrets_attestation` |
| `tom_secrets_import_cleaner` | tool | Dart | not published |
| `tom_secrets_service` | service | Dart | pub.dev `tom_secrets_service` |
| `tom_secrets_service_host` | Windows service | C | inside the Windows release archives |
| `tom_secrets_client` | library | Dart | pub.dev `tom_secrets_client` |
| `tom_secrets_provider` | library | Dart | pub.dev `tom_secrets_provider` |
| `tsm` | tool | Dart | pub.dev `tom_secrets_tsm` |
| `clients/typescript` | library | TypeScript | npm `@al-the-bear/tom-secrets-client` |
| `clients/python` | library | Python | PyPI `tom-secrets-client` |
| `clients/go` | library | Go | Go module `github.com/al-the-bear/tom_secrets_clients/clients/go` |
| `clients/rust` | library | Rust | crate `tom-secrets-client` |
| `clients/java` | library | Java | Maven `net.kyaw.tom:tom-secrets-client` |
| `clients/c` | library | C | source, by tag (CMake) |
| `clients/cpp` | library | C++ | source, by tag (CMake) |
| `clients/go/serverless` | library and Lambda extension | Go | Go module `github.com/al-the-bear/tom_secrets_clients/clients/go/serverless` |
| `clients/typescript/serverless` | library | TypeScript | npm `@al-the-bear/tom-secrets-serverless` |
| `clients/python/serverless` | library | Python | PyPI `tom-secrets-serverless` |
| `clients/java/serverless` | library | Java | Maven `net.kyaw.tom:tom-secrets-serverless` |
| `conformance/fake_service` | test tool | Dart | not published |
| `conformance/fake_gateway` | test tool | Dart | not published |
| `tom_secrets_ui` | library | Dart, Flutter | not published |
| `tom_secrets_desktop` | library (plugin) | Dart, Swift, C++ | not published |
| `tom_secrets_app` | app | Dart, Flutter, Swift | release archives, the Windows MSIX package |
| `tom_secrets_mobile` | app | Dart, Flutter, Kotlin | release APK |
| `tom_secrets_browser` | tool and extension | Dart, TypeScript | release archives, browser stores |
| `tom_secrets_passkey_plugin` | tool | C++ | inside the Windows package |
| `tom_secrets_relay` | service | Dart | container image |
| `tom_secrets_relay_api` | library | Dart | not published |
| `tom_secrets_build` | tool | Dart, Node.js | not published |
| `tom_secrets_testkit` | test library | Dart | not published |
| `tom_pqc` | library | Dart, C | pub.dev `tom_pqc` |

Every package takes the packages of the other repositories as published
versions; within a repository, siblings are taken by path. No package
reaches into another repository by path.

This diagram shows how the Dart packages depend on each other (runtime
dependencies only).

![The Dart packages and their dependencies](images/diagrams/architecture/1-dart-packages.svg)

<!-- diagram 1-dart-packages
```mermaid
flowchart BT
  pqc["tom_pqc"]:::library
  age["tom_secrets_age"]:::library
  att["tom_secrets_attestation"]:::library
  client["tom_secrets_client"]:::library
  core["tom_secrets_core"]:::library
  service("tom_secrets_service"):::program
  tsm("tsm"):::program
  provider["tom_secrets_provider"]:::library
  ui["tom_secrets_ui"]:::library
  desktop["tom_secrets_desktop"]:::library
  app("tom_secrets_app"):::program
  mobile("tom_secrets_mobile"):::program
  browser("tom_secrets_browser"):::program
  relay("tom_secrets_relay"):::program
  rapi["tom_secrets_relay_api"]:::library
  age --&gt; pqc
  att --&gt; age
  core --&gt; age
  core --&gt; att
  core --&gt; client
  core --&gt; pqc
  service --&gt; core
  service --&gt; client
  tsm --&gt; client
  tsm --&gt; provider
  provider --&gt; client
  provider --&gt; age
  ui --&gt; core
  desktop --&gt; ui
  app --&gt; desktop
  mobile --&gt; ui
  mobile --&gt; service
  browser --&gt; client
  relay --&gt; age
  relay --&gt; att
  relay --&gt; rapi
  relay --&gt; client
```
-->

An arrow points from a package to one it depends on. Six things stand
out:

- `tom_secrets_client` depends on no other package of the product: every
  program that only asks the service (`tsm`, the browser host, any
  program) links neither the core nor KDBX.
- `tsm` takes the core and the service only as test dependencies; its
  pairing, invitations, enrollment and the post-quantum steps of its
  identity check run in the service's executable beside it. It takes
  `tom_secrets_provider` for the format of the bundles `tsm bundle` seals.
- `tom_secrets_provider` is the secrets provider for Tom servers
  (`secret:local:`): it implements `tom_core_server`'s contract over the
  client. The product depends on tom_core, never the reverse: no tom_core
  package depends on a package of the product, and a Tom server takes the
  client only when it adds this package and registers the provider. Its
  other libraries are a serverless function's Dart side (`bundle.dart`
  opens a KMS-sealed bundle, `gateway.dart` is the network gateway's
  client) and the tenant key service's key-encryption-key kind
  (`tenant_keys.dart`).
- `tom_secrets_relay`, the tsm server, takes `tom_secrets_age` and
  `tom_secrets_attestation` but never the core: it checks signatures,
  proofs and a confidential VM's evidence without the vault format, and
  holds no vault key. Its annotated service interface, configuration and
  tables are the package `tom_secrets_relay_api`.
- `tom_secrets_attestation` checks confidential VMs' evidence (AMD
  SEV-SNP, Intel TDX, guests under Azure's paravisor) in pure Dart; the
  core re-exports it.
- The mobile app links the service's library, because a phone runs the
  service's vault code inside the app.

Beside these, the packages build on the Tom framework: `tom_kdbx_store`
(KDBX, only in the core), `tom_core_storage` (the storage port, the
GitHub backend and the macOS per-program keychain item), `tom_core_sync`,
`tom_git` (with its branch compaction), `tom_github_api` (with the GitHub
App tokens and the token check), `tom_core_cloud_credentials` (SigV4 and
STS for derived AWS credentials), `tom_local_service` (process hardening,
the checks of who answers, the runtime and data directories, the Windows
ACLs; also in the client), `tom_core_pqc` (the server identity algorithm
of the service's and the relay's identity keys),
`tom_crypto` (HKDF, the AEADs, Poly1305, the constant-time compare),
`tom_secure_link` (SPAKE2 with ML-KEM-768, the Noise KK and NK hybrid
channels, the pairing, invitation and admission cores, approval codes,
the word lists, the key-slot envelope of `.tsmx` and the signed objects;
in `tom_secrets_age`, the core, the service and the relay), `tom_basics`,
the Tom UI modules for the apps, `tom_core_server` for the tsm server
(its tenancy, blob stores, audit trail, rate limits and health checks) and
`tom_secrets_provider`, and `tom_build_base` for the tools. tsm keeps its
labels, payloads, object types and file names on top of them; the formats
are tsm's, byte for byte (the protocol's vectors are tests of both).
`tom_secrets_client` takes only `tom_local_service`: the client's
identity words, constant-time compare, pins and identity check are its
own (the same lists and formats as the framework's), so a program that
reads secrets links no framework. `tsm` adds `tom_core_storage` for its
keychain item, and tom_core's secrets providers and cloud credentials for
`tsm sync` and `tsm bundle`; it calls no post-quantum code itself.

This diagram shows the other languages' clients and the native parts, and
what each talks to.

![The other clients and the native parts](images/diagrams/architecture/2-other-parts.svg)

<!-- diagram 2-other-parts
```mermaid
flowchart LR
  libs["TypeScript, Python, Go,<br/&gt;Rust and Java clients"]:::library
  cpp["C++ client"]:::library --&gt; c["C client"]:::library
  plugin("Windows passkey plugin"):::program --&gt; c
  safari("Safari extension"):::program --&gt; skit["TomSecretsSafariKit"]:::library
  skit --&gt; host("tsm-browser-host"):::program
  libs -- protocol --&gt; svc("Secrets service"):::program
  c -- protocol --&gt; svc
  host -- protocol --&gt; svc
  af("macOS AutoFill extension"):::program --&gt; afkit["TomSecretsAutofillKit"]:::library
  afkit -- reads --&gt; snap["Sealed snapshot"]:::file
```
-->

Every client speaks the same protocol to the service. The C++ client is a
header-only layer over the C client, and the Windows passkey plugin is
built on the C client too. The macOS AutoFill extension never talks to
the service: it reads a sealed snapshot the desktop app writes. The Safari
extension's native handler starts the same browser host the other browsers
use.

## Layering

This diagram shows the layers and the direction every dependency must
point.

![The layers](images/diagrams/architecture/3-layers.svg)

<!-- diagram 3-layers
```mermaid
flowchart TB
  apps("Apps: tom_secrets_app, tom_secrets_mobile"):::program
  plat["Platform: tom_secrets_desktop"]:::library
  ui["Screens and state: tom_secrets_ui"]:::library
  svc("Service: tom_secrets_service"):::program
  relay("tsm server: tom_secrets_relay"):::program
  core["Core: tom_secrets_core"]:::library
  fmt["Formats: tom_secrets_age,<br/&gt;tom_secrets_attestation"]:::library
  client["Protocol: tom_secrets_client"]:::library
  apps --&gt; plat
  apps --&gt; ui
  plat --&gt; ui
  ui --&gt; core
  svc --&gt; core
  core --&gt; fmt
  core --&gt; client
  ui --&gt; client
  relay --&gt; fmt
  relay --&gt; client
```
-->

The rules:

- **The core** knows vaults, keys and formats, and nothing about sockets,
  processes or screens. It decides what an operation does; the service and
  the apps decide where files live and when to sync.
- **The service** adds the endpoints, the processes it measures, the
  approvals and the timers. It never draws anything.
- **The client library** is the protocol: frames, references, values, the
  runtime directory, the admin requests. It depends on nothing of the
  product, so the lightest program can use it.
- **`tom_secrets_ui`** holds every screen and its state, and reaches the
  platform only through ports (abstract classes) that the host fills in.
- **`tom_secrets_desktop`** implements those ports for macOS, Windows and
  Linux; **the apps** only wire things together.
- **The tsm server** stands beside the service, not on the core: it takes
  the signed formats (`tom_secrets_age`), the evidence checks
  (`tom_secrets_attestation`) and the client's hardening, never KDBX or a
  vault key.

**The licence boundary.** KDBX is reached only through
`tom_secrets_core`, which reaches it only through `tom_kdbx_store`. No
other package imports a KDBX library. No package's dependency closure may
hold a GPL-licensed package. `tom_secrets_build`'s `:licences` stage
checks both for every package, in every language
(`lib/src/licence_boundary.dart`: `secretsBoundaryProblems`,
`secretsKdbxProblems`).

## Inside the components

### `tom_secrets_core`

One library, `lib/tom_secrets_core.dart`, exports every file of
`lib/src/` except four private helpers, and re-exports
`tom_secrets_age` and the KDBX types a caller handles. The core is pure
Dart: no Flutter, no sockets. Its tests are flat files in `test/`
(`<area>_test.dart`), with shared vaults in `test/support/vaults.dart` and
fixtures in `test/fixtures/`.

This diagram shows the core's vault model: from a stored file to a
resolved value.

![The core's vault model](images/diagrams/architecture/4-core-vaults.svg)

<!-- diagram 4-core-vaults
```mermaid
flowchart LR
  loc["TomSecretsVaultLocator"]:::library
  codec["tomSecretsDecodeStored<br/&gt;(outer.dart, stored_vault.dart)"]:::library
  kdbx[("KdbxFile")]:::vault
  meta["TomSecretsMetadata"]:::library
  store["TomSecretsStore"]:::library
  res["TomSecretsResolver"]:::library
  val{{"TomSecretsFieldValue"}}:::key
  loc --&gt; codec
  codec --&gt; kdbx
  kdbx --&gt; meta
  kdbx --&gt; store
  store --&gt; res
  res --&gt; val
```
-->

- **The vault model.** `TomSecretsVaultLocator` (`lib/src/locator.dart`)
  names where a vault lives: `TomSecretsFileLocator`,
  `TomSecretsGitHubLocator`, `TomSecretsGitLocator`. `tomSecretsNewVault`
  (`lib/src/new_vault.dart`) makes a KDBX 4.1 file keyed by Argon2id.
  `TomSecretsMetadata` and `TomSecretsVaultKind` (`lib/src/metadata.dart`)
  are the metadata entry; `TomSecretsConfig` (`lib/src/config.dart`) the
  shared configuration with its `TomSecretsDimension`s.
  `TomSecretsPrimaryVaults` and `TomSecretsVaultKeys`
  (`lib/src/primary.dart`) are the primary's list of further vaults with
  their keys. `TomSecretsEntryType` and `TomSecretsFieldValue`
  (`lib/src/mapping.dart`) map the product's entry types and fields onto
  KDBX.
- **Resolution.** `TomSecretsStore` (`lib/src/store.dart`) indexes one
  file: every `TomSecretsIndexedEntry` with its logical path, its overlay
  bindings and its flat key. `TomSecretsResolver`
  (`lib/src/resolution.dart`) ranks the candidates of a reference for a
  `TomSecretsMachine` and answers a `TomSecretsResolution` with its
  `TomSecretsRankedCandidate`s, or throws `TomSecretsResolveException`;
  `explain` answers a `TomSecretsExplanation` without reading a value.
  Tests: `resolution_test.dart`, `protection_test.dart`.
- **The stored-vault codec.** `tomSecretsEncodeStored` and
  `tomSecretsDecodeStored` (`lib/src/stored_vault.dart`) turn a `KdbxFile`
  into the bytes its store keeps and back. A `.kdbx.tsmx` file is written
  by `tomSecretsOuterEncrypt` (format 1, a slot per
  `TomSecretsRepositoryKey`) or `tomSecretsOuterEncryptDevices` (format 2,
  a slot per device's `TomSecretsSlotPublicKey` and one for the recovery
  key) and read by `tomSecretsOuterDecrypt` (`lib/src/outer.dart`), both
  `tom_secure_link`'s key-slot envelope (`TomKeySlotEnvelope`) under the
  magic `TSMX`; a device's own key pair is a `TomSecretsSlotKeyPair`, and
  both formats are read and written. `TomSecretsKeyFile`
  (`lib/src/key_file.dart`) is a KeePass 2.0 XML key file. Tests:
  `stored_vault_test.dart`, with files every later version must open in
  `test/fixtures/outer/`.

This diagram shows how a vault in a GitHub repository stays in step with
it.

![The core's GitHub cycle](images/diagrams/architecture/5-core-sync.svg)

<!-- diagram 5-core-sync
```mermaid
flowchart LR
  unit["TomSecretsVaultUnit"]:::library
  storage["TomStorage<br/&gt;(tom_core_storage)"]:::external
  merge["tomSecretsMergeVaults"]:::library
  cache["TomSecretsOfflineCache"]:::library
  hist["tomSecretsClassifyMove"]:::library
  compact["tomSecretsCompact"]:::library
  unit -- read, commit --&gt; storage
  unit -- branch moved --&gt; merge
  unit -- keep the file,<br/&gt;if the cache is on --&gt; cache
  unit -- how it moved --&gt; hist
  compact -- rewrite history --&gt; storage
```
-->

- **The GitHub cycle.** `TomSecretsVaultUnit` (`lib/src/vault_sync.dart`)
  keeps one vault converged with its remote over a `TomStorage`. It commits
  on top of its base, and when the branch moved it merges three-way with
  `tomSecretsMergeVaults` (`lib/src/vault_merge.dart`) and commits again.
  A real conflict is a `TomSecretsEntryConflict`, settled by
  `tomSecretsSettleConflicts`. `TomSecretsOfflineCache`
  (`lib/src/offline_cache.dart`) keeps the last file fetched on the disk;
  the service uses it only while the device setting `offlineCache` is on
  (off by default).
- **History.** `tomSecretsClassifyMove` (`lib/src/history.dart`) tells how
  a branch moved, as a `TomSecretsBranchMove`: ahead, compacted or
  rewritten, read through a `TomSecretsCommitReader`.
  `tomSecretsCompact` (`lib/src/compaction.dart`) writes a compaction over
  the git protocol with `tom_git`, by `TomSecretsCompactionSettings`.
  Tests: `vault_sync_test.dart`, `vault_merge_test.dart`,
  `offline_cache_test.dart`, `compaction_test.dart`.

This diagram shows the core's trust material and what is built on it.

![The core's trust, pairing and link](images/diagrams/architecture/6-core-trust.svg)

<!-- diagram 6-core-trust
```mermaid
flowchart LR
  trust["TomSecretsTrust"]:::library
  appr{{"TomSecretsApproverKey<br/&gt;Ed25519 + ML-DSA-65"}}:::key
  grants["TomSecretsGrantsGroup"]:::library
  codes["tomSecretsApprovalCode"]:::library
  pair["TomSecretsPairingWindow<br/&gt;TomSecretsSpake2"]:::library
  link["TomSecretsLinkSession<br/&gt;Noise KK + ML-KEM-768"]:::library
  rec["TomSecretsDeviceRecords"]:::library
  trust --&gt; appr
  appr -. signs .-&gt; grants
  trust --&gt; codes
  pair -- records --&gt; trust
  pair -- giver writes --&gt; rec
  trust --&gt; link
```
-->

- **Signed objects and grants.** `TomSecretsApproverKey` and
  `tomSecretsAcceptedBy` (`lib/src/signed_objects.dart`) sign and accept
  grants, revocations, key changes and device changes with Ed25519 and
  ML-DSA-65. `tomSecretsDeviceChange` and `tomSecretsApproveDeviceChange`
  (`lib/src/device_change.dart`) are a device change (revoke a device, set
  its slot key, forget its pairing), approved by another trusted device
  over the approval link or by the master password when there is none;
  `tomSecretsSlotDevices` names the devices a format-2 file has slots for.
  `TomSecretsGrantsGroup` (`lib/src/grants.dart`) is the grants group of
  the primary vault. `TomSecretsTrust` (`lib/src/trust.dart`) is a
  device's trust material: its key pairs and the approvers and hosts it
  recorded. `tomSecretsApprovalCode`, `tomSecretsCodeToken` and
  `tomSecretsRedeemToken` (`lib/src/approval_code.dart`) are the approval
  codes. Tests: `approval_test.dart`, `trust_rotation_test.dart`,
  `device_change_test.dart`, `outer_devices_test.dart`.
- **Pairing.** `tomSecretsGivePairing` and `tomSecretsReceivePairing`
  (`lib/src/pairing.dart`) run `tom_secure_link`'s pairing core — SPAKE2
  per RFC 9382 with an ML-KEM-768 exchange inside — under
  `tomSecretsPairingProtocol` (the `tsm-pair` labels), then exchange
  `TomSecretsPairingBundle` and the peers' keys over its sealed frames;
  `TomSecretsPairingCode` (`TomPairingCode`) and `TomSecretsPairingWindow`
  give and find the code. `tomSecretsReceivePairingForSetup`
  (`lib/src/pairing_setup.dart`) and `TomSecretsFirstRun`
  (`lib/src/first_run.dart`) set a new machine up from it;
  `TomSecretsDeviceRecords` (`lib/src/device_records.dart`) is what the
  primary records of each device: its platform, its public keys (its
  service's identity key among them), its slot public key and its
  revocation. Tests: `pairing_test.dart`, `pairing_setup_test.dart`,
  `first_run_test.dart`.
- **The approval link.** `TomSecretsLinkSession`
  (`lib/src/approval_link.dart`) runs `tom_secure_link`'s Noise KK
  handshake (`TomKkInitiator`, `TomKkResponder` under
  `tomSecretsLinkProtocolName`) over a `TomLinkChannel` and carries the
  link's JSON messages; the admin link (`lib/src/admin_link.dart`) is a
  `TomKkLink` under its own name; `lib/src/relay_link.dart` names a link's
  channels on a relay server. Tests: `approval_test.dart`,
  `relay_link_test.dart`.
- **The relays.** `TomSecretsRelay` (`lib/src/relay.dart`) is one
  interface for pairing, the link and the mailbox, with
  `TomSecretsRelayId` naming one. `TomSecretsGitHubRelay`
  (`lib/src/github_relay.dart`), `TomSecretsServerRelay`
  (`lib/src/server_relay.dart`, over `tom_core_relay_client`'s
  `TomRelayClient` with its `TomRelayPacer`) and
  `TomSecretsWormholeRelay` (`lib/src/wormhole_relay.dart`) implement it;
  `tomSecretsRelayFor` builds the one an id names. Tests:
  `relay_test.dart`, `server_relay_test.dart`,
  `wormhole_relay_test.dart`.

The core also holds what servers and the tsm server's devices share with
the apps:

- **Servers and groups.** `TomSecretsHostKeys` (`lib/src/host_keys.dart`)
  is a server's key file, and a server group's (with its
  `TomSecretsGroupMember`s); `TomSecretsServerGroup` and
  `TomSecretsServerGroups` (`lib/src/server_groups.dart`) are the groups
  the primary lists; `TomSecretsServerLayout` and
  `tomSecretsCheckControlLocation` (`lib/src/control_location.dart`) a
  server's control location; `TomSecretsWaitingList`
  (`lib/src/waiting_requests.dart`) its published waiting requests.
  Enrollment is `TomSecretsEnrollRequest`, `TomSecretsEnrollToken` and
  `TomSecretsEnrollmentBundle` (`lib/src/enrollment.dart`), decided by a
  `TomSecretsEnrollPolicy` with its platform proofs
  (`lib/src/enroll_policy.dart`); `TomSecretsRelease` and
  `TomSecretsReleaseKey` (`lib/src/releases.dart`) are release statements
  and their keys. Tests: `host_keys_test.dart`, `server_groups_test.dart`,
  `control_location_test.dart`, `enroll_policy_test.dart`,
  `releases_test.dart`.
- **The tsm server's client.** `TomSecretsTsmLocator`
  (`lib/src/locator.dart`) names a `tsm:` vault. `TomSecretsStoreClient`
  (`lib/src/store_client.dart`) signs in with the server's challenge,
  reads heads and blobs, writes signed fast-forwards and subscribes to
  pushes (`TomSecretsStoreSubscription`); `TomSecretsTunnelProxy`
  (`lib/src/tunnel_proxy.dart`) reaches a server through a relay's tunnel
  (R3) or a third-party tunnel (R4). `TomSecretsHeadBook`
  (`lib/src/head_book.dart`) is a device's book of the realms' signed heads
  and verified tree heads, which finds a `TomSecretsSplitView`;
  `TomSecretsServerRealms` (`lib/src/server_realms.dart`) the adopted
  repositories the primary records. `TomSecretsInvitationAdmission`
  (`lib/src/invitation_admission.dart`) redeems an invitation, and
  `lib/src/offline_admission.dart` does it by files (R5);
  `TomSecretsOwnerClient` (`lib/src/owner_client.dart`) sends an owner's
  signed requests. Tests: `tsm_locator_test.dart`, `head_book_test.dart`,
  `server_realms_test.dart`, `invitation_admission_test.dart`,
  `offline_admission_test.dart`, `owner_client_test.dart`,
  `tunnel_proxy_e2e_test.dart`.

This diagram shows sharing: member keys, shared vaults and shares.

![The core's sharing](images/diagrams/architecture/7-core-sharing.svg)

<!-- diagram 7-core-sharing
```mermaid
flowchart LR
  ident{{"TomSecretsMemberKey<br/&gt;(tom_secrets_age)"}}:::key
  agefmt["tomSecretsAgeEncrypt<br/&gt;(tom_secrets_age)"]:::library
  members["tomSecretsAddMember"]:::library
  shared["TomSecretsSharedVaultKeys<br/&gt;tomSecretsWriteRecipientsFile"]:::library
  share["TomSecretsShare<br/&gt;tomSecretsWriteShare"]:::library
  rot["TomSecretsRotations"]:::library
  ident --&gt; members
  members --&gt; shared
  shared --&gt; agefmt
  share --&gt; agefmt
  rot -- re-keys --&gt; shared
```
-->

- **The `age` format** is its own package, `tom_secrets_age`, so the relay
  server can check a member's proof without linking the vault code:
  `tomSecretsAgeEncrypt` and `tomSecretsAgeDecrypt`
  (`lib/src/age.dart`) with the `TomSecretsAgeIdentity` subclasses, and
  `TomSecretsAgeRecipient` and `TomSecretsMemberKey`
  (`lib/src/recipient.dart`). Tests: `test/age_test.dart`.
- **Members and shared vaults.** `tomSecretsAddMember` and
  `tomSecretsMembers` (`lib/src/member_keys.dart`) keep the member key and
  the members in the primary. `TomSecretsSharedVaultKeys`,
  `tomSecretsWriteRecipientsFile` and `tomSecretsReadRecipientsFile`
  (`lib/src/shared_vault.dart`) are a shared vault's recipients file.
- **Shares.** `TomSecretsShare`, `tomSecretsWriteShare`,
  `tomSecretsReadShare` and the inbox helpers `tomSecretsInboxPath` and
  `tomSecretsInboxExpired` (`lib/src/share.dart`).
- **Rotations.** `TomSecretsRotations` and `TomSecretsRotation`
  (`lib/src/rotation.dart`) are the rotation records that also lock a key
  against a second rotation; `tomSecretsTakeNextKeys` takes the next keys
  a device finds in the primary (`TomSecretsPrimaryNextKeys`). Tests:
  `member_keys_test.dart`, `shared_vault_test.dart`, `share_test.dart`,
  `rotation_test.dart`.

The rest of the core is a set of independent modules, each a file or two
with its own test:

| Area | Main names | Files | Tests |
| --- | --- | --- | --- |
| SSH keys and the agent's side | `tomSecretsGenerateSshKey`, `TomSecretsSshKeyInfo`, `TomSecretsSshPrivateKey`, `TomSecretsSshAgentConnection`, `TomSecretsSshAgentBackend` | `ssh_key.dart`, `ssh_private_key.dart`, `ssh_agent.dart` | `ssh_key_test.dart`, `ssh_agent_test.dart` |
| Certificates and PGP keys | `tomSecretsGenerateCertificate`, `TomSecretsCertificateInfo`, `tomSecretsGeneratePgpKey`, `TomSecretsPgpKeyInfo` | `certificate.dart`, `pgp_key.dart`, `pgp_raw.dart` | `typed_keys_test.dart` |
| Passkeys | `TomSecretsPasskey`, `tomSecretsKeepPasskey`, `tomSecretsCreatePasskey`, `tomSecretsPasskeyAssertion`, `tomSecretsRpIdValidFor` | `passkey.dart`, `webauthn.dart` | `webauthn_test.dart` |
| Imports | `tomSecretsImport`, `tomSecretsRead1Pux`, `tomSecretsReadEnpassJson`, `tomSecretsReadBitwardenJson`, `tomSecretsReadBrowserCsv`, `tomSecretsImportKdbxMerged` | `import*.dart` | `import_1password_test.dart`, `import_enpass_test.dart`, `import_export_more_test.dart` |
| Exports | `tomSecretsExportKdbx`, `tomSecretsExportCsv`, `tomSecretsExportBitwardenJson`, `tomSecretsExportEnpassJson` | `export.dart`, `export_enpass.dart` | `import_export_more_test.dart` |
| Health | `tomSecretsHealthReport`, `TomSecretsBreachCheck` | `health.dart` | `health_test.dart` |
| Device settings | `TomSecretsDeviceSettings`, `TomSecretsDeviceContainer`, `TomSecretsDeviceKeys`, `TomSecretsLockPolicy` | `device_settings.dart` | `device_settings_test.dart` |
| The service's identity key (on `tom_core_pqc`) | `TomSecretsServiceIdentityKey`, `TomSecretsOneTimeKey`, `TomSecretsPqcIdentityCrypto` | `service_identity.dart` | `service_identity_test.dart` |
| The keychain items (on `tom_core_storage`) | `TomSecretsKeychainBundleStore`, `tomSecretsKeychainItem`, `tomSecretsLegacyKeychain`, `tomSecretsDeleteDataDirectoryKeychainItems` | `keychain_stores.dart` | `keychain_stores_test.dart`, `mac_keychain_items_test.dart` |
| GitHub tokens | `tomSecretsParseTokenExpiration` | `github_token.dart` | — |
| Environment profiles | `TomSecretsEnvProfile`, `tomSecretsResolveProfile`, `tomSecretsProfileDigest` | `env_profile.dart` | `env_profile_test.dart` |
| Sync plans for Kubernetes Secrets and cloud stores | `tomSecretsKubernetesSyncPlan`, `tomSecretsSyncPlan` | `kubernetes_sync.dart` | `kubernetes_sync_test.dart` |
| Derived credentials | `TomSecretsDeriver`, `TomSecretsAwsSource`, `TomSecretsGitHubAppSource` | `derived_credentials.dart` | `derived_credentials_test.dart` |
| Security profiles | `TomSecretsSecurityProfile`, `tomSecretsSignSecurityProfile` | `security_profile.dart` | `security_profile_test.dart` |
| Realm uids | `tomSecretsGiveRealmUid`, `tomSecretsRealmUidOf` | `realm_uid.dart` | `realm_uid_test.dart` |
| Logins and typing | `tomSecretsMatchLogins`, `TomSecretsTotp`, `TomSecretsPasswordGenerator`, `tomSecretsParseAutoType` | `url_match.dart`, `totp.dart`, `password_generator.dart`, `auto_type.dart` | `url_match_test.dart`, `totp_setup_test.dart`, `password_generator_test.dart`, `auto_type_test.dart` |

All files are in `lib/src/`, all tests in `test/`.

### `tom_secrets_service`

The executable is `bin/tom_secrets_service.dart`. It hardens the process
(`tomSecretsHardenProcess`, `tom_secrets_client`'s
`package:tom_secrets_client/hardening.dart` over `tom_local_service`, which
the tsm server shares).
Installed for the
system on Linux (`TomSecretsSystemMode`, `lib/src/system_mode.dart`), it
takes the user's identity key with the group `tsm-identity`'s rights and
drops the group for good. Started with `--enclave` or `--enclave-parent`
it runs one half of a server split around a Nitro enclave (below).
Otherwise it reads one line from its standard input: an identity-helper
request (it answers `tsm`'s identity checks until the input ends), a
pairing handover, for which it runs the pairing mode
(`tomSecretsRunPairingMode`, `lib/src/pairing_mode.dart`), an enrollment
(`tomSecretsRunEnrollMode`, `lib/src/enroll_mode.dart`), an invitation
(`tomSecretsRunInvitationMode`, `lib/src/invitation_mode.dart`), a
restore of sealed state for `tsm start --state-from`, or the service
handover. For the last, `TomSecretsBootstrap` (`lib/src/bootstrap.dart`)
reads `bootstrap.yaml` and `TomSecretsService.launch`
(`lib/src/service.dart`) starts the service with a
`TomSecretsServiceConfig`: it makes the data directory the user's alone
(`tomSecretsPrepareDataDirectory`; a looser one is tightened, another
user's refuses the start), prepares the runtime directory
(`TomSecretsRuntime`) and loads or makes the service's identity key
(`TomSecretsServiceIdentityKey`, the core's `lib/src/service_identity.dart`).
`lib/src/identity_store.dart` keeps its secret half: an item of the login
keychain that trusts the service's code signature on macOS
(`TomSecretsKeychainIdentityStore`), DPAPI in the user's scope on Windows
(`TomSecretsDpapiIdentityStore`), the 0600 file itself on Linux.

This diagram shows a client's request through the service.

![A request through the service](images/diagrams/architecture/8-service-request.svg)

<!-- diagram 8-service-request
```mermaid
flowchart LR
  sock["client.sock,<br/&gt;App Group socket"]:::file
  sess["Client session<br/&gt;(service.dart)"]:::library
  peer["TomSecretsSystemPeerMeasurer"]:::library
  rate["TomSecretsRateLimits"]:::library
  vs["TomSecretsVaultSet"]:::library
  pol["TomSecretsApprovals"]:::library
  audit["TomSecretsAuditLog"]:::library
  sock --&gt; sess
  sess -- who is it --&gt; peer
  sess -- too many --&gt; rate
  sess -- resolve --&gt; vs
  sess -- may it --&gt; pol
  sess -- record --&gt; audit
```
-->

- **Endpoints and sessions.** `TomSecretsService` binds the client and
  admin endpoints in the runtime directory and gives each accepted
  connection a private client or admin session in `lib/src/service.dart`;
  frames are read and written by `TomSecretsConnection`
  (`lib/src/connection.dart`), and a secret is written straight from
  bytes by `TomSecretsSecretSlot` (`lib/src/secret_frame.dart`). On macOS,
  `tomSecretsAppGroupClientSocketFor` (`lib/src/app_group.dart`) adds the
  client socket in the App Group container for Safari. The ssh-agent is
  `TomSecretsSshAgent` (`lib/src/agent.dart`), on Windows over
  `TomSecretsAgentPipeServer` (`lib/src/agent_pipe.dart`).
- **Peer measurement.** `TomSecretsSystemPeerMeasurer`
  (`lib/src/peer_identity.dart`) answers a `TomSecretsPeerMeasurement` per
  connection: `SO_PEERCRED` and `/proc` on Linux, `LOCAL_PEERPID` and
  libproc on macOS, the TCP table and the process snapshot on Windows.
  `TomSecretsIdentity` and `TomSecretsInterpreters`
  (`lib/src/identity.dart`) turn the process into an identity, an
  interpreted script included. Tests: `identity_test.dart`,
  `peer_service_test.dart`, `windows_test.dart`.
- **Access policy, approvals and grants.** `TomSecretsAccessPolicy`
  (`lib/src/access.dart`) decides every value; its default implementation
  is `TomSecretsApprovals` (`lib/src/approvals.dart`), which reads
  `TomSecretsGrant`s, sends prompts, issues and redeems approval codes and
  checks client tokens. Tests: `approvals_test.dart`,
  `client_token_test.dart`, `lookup_test.dart`.
- **Rate limits.** `TomSecretsRateLimits` with
  `TomSecretsRateLimitSettings` (`lib/src/rate_limits.dart`). Tests:
  `rate_limits_test.dart`.

The order of the messages of a request, granted or approved, is drawn in
the [flows](flows.md#a-clients-get).

This diagram shows the service's parts that run beside the requests.

![The service's background parts](images/diagrams/architecture/9-service-background.svg)

<!-- diagram 9-service-background
```mermaid
flowchart LR
  svc("TomSecretsService"):::program
  vs["TomSecretsVaultSet"]:::library
  gh["TomSecretsGitHubOpener"]:::library
  tsm["TomSecretsTsmOpener"]:::library
  dev["TomSecretsDeviceContainer<br/&gt;(core)"]:::library
  lock["TomSecretsLockTimer"]:::library
  links["TomSecretsApproverLinks<br/&gt;TomSecretsLinkServer"]:::library
  relay["TomSecretsRelayLinkHost"]:::library
  log["TomSecretsLog"]:::library
  svc --&gt; vs
  vs --&gt; gh
  vs --&gt; tsm
  svc --&gt; dev
  svc --&gt; lock
  svc --&gt; links
  links --&gt; relay
  svc --&gt; log
```
-->

- **The vault set.** `TomSecretsVaultSet` (`lib/src/vault_set.dart`) holds
  every opened store with its keys (`TomSecretsHeldKeys`) and status
  (`TomSecretsStoreStatus`), refreshes them and saves edits.
  `TomSecretsGitHubOpener` (`lib/src/github_opener.dart`) opens, commits,
  re-keys, moves, creates and compacts `github:` vaults with the core's
  vault unit and keeps the offline cache while it is on; without it the
  vault set keeps a save GitHub cannot take in memory, and an unlock whose
  primary cannot be fetched is answered `offline` with the reason
  `no_copy`. `TomSecretsTsmOpener` (`lib/src/tsm_opener.dart`) opens,
  refreshes, saves, creates and moves `tsm:` vaults through a tsm server's
  store API (core's `TomSecretsStoreClient`), signed in with the realm key
  the primary keeps for the vault and the server's identity key pinned
  there, merged three-way when another device wrote meanwhile; the vault
  set's `relocate` and `dropCopy` move a further vault between `file:`,
  `github:` and `tsm:`. `TomSecretsLocatorOpener.route` serves a
  repository adopted by a tsm server through it: the service keeps the
  adopted realms this device uses (`TomSecretsServerRealm`, from its
  keychain) and the server-only ones the primary records, and a `github:`
  locator of theirs is opened, refreshed and saved as its `tsm:` one.
  `TomSecretsGitHubApp` (`lib/src/github_app.dart`) is the
  GitHub App sign-in; `tomSecretsCheckGitHubToken`
  (`lib/src/token_check.dart`) checks a new token before it replaces the
  old one. `TomSecretsExpiringKey` (`lib/src/key_expiry.dart`) computes the key
  reminders. Tests: `github_test.dart`, `editing_test.dart`,
  `vault_create_test.dart`, `tsm_store_test.dart` (against the real tsm
  server, `TSM_RELAY_DIR`).
- **The device container and its key modes.** The device settings
  container and its key (`TomSecretsDeviceContainer`,
  `TomSecretsDeviceKeys` with a `TomSecretsDeviceKeyMode`) are the core's;
  the service opens it at the unlock with the mode `bootstrap.yaml` names.
  `TomSecretsLockTimer` (`lib/src/lock_policy.dart`) relocks by the lock
  policy, reading the idle time from a `TomSecretsIdleSource` per OS.
  `TomSecretsSettingsChange` (`lib/src/settings_change.dart`) is a
  `settings.set` taken, from the admin endpoint or over the approval link.
  Tests: `settings_set_test.dart`.
- **The quick unlock.** `TomSecretsQuickUnlock`
  (`lib/src/quick_unlock.dart`) keeps the primary's keys sealed in memory
  after an unlock with the master password: under a key from a PIN of six
  characters or more (Argon2id over 64 MiB, `TomSecretsPinKdf`) or from a
  token the app keeps behind the biometric. Five wrong PINs, "Lock
  completely", a re-keyed primary, seven days or the end of the process end
  it; the device setting `quickUnlockPin` says whether a PIN is set up.
  Tests: `quick_unlock_test.dart`.
- **Links.** `TomSecretsLinkServer` (`lib/src/link_server.dart`) is the
  host's side of the approval link; `TomSecretsApproverLinks`
  (`lib/src/approver_links.dart`) the approver's sessions to its hosts,
  over which the app reads and changes a host's device settings (the admin
  requests `link.settings.get` and `link.settings.set`) and device changes
  (`device.change`) are approved;
  `TomSecretsRelayLinkHost` (`lib/src/relay_links.dart`) the link through a
  relay server; `tomSecretsDeliverOverLink` (`lib/src/link_client.dart`)
  sends a host this device's key-change statement and new link key. Tests:
  `approver_links_test.dart`, `relay_link_test.dart`.
- **The identity key and the system install.** `lib/src/identity_store.dart`
  and `TomSecretsSystemMode` (`lib/src/system_mode.dart`), described above.
  Tests: `identity_key_test.dart`, `identity_store_test.dart`,
  `system_mode_test.dart`.
- **The pairing mode.** `tomSecretsRunPairingMode` receives a pairing for
  `tsm pair`, which hands it a `TomSecretsPairingHandover`, so `tsm` links
  no core. Tests: `pairing_mode_test.dart`, `pairing_service_test.dart`.
- **Realms.** A further realm of `bootstrap.yaml` (`realms:`,
  `primaries:`, protocol.md 6.15) runs as an engine: a `TomSecretsService`
  launched by the default realm's with `TomSecretsServiceConfig.forRealm`
  (`realmEngine`, its own `TomSecretsBootstrap.forRealm` data directory,
  `TomSecretsRealmKeychain` names, log, and the device's identity key),
  which binds nothing. The default realm's client session routes a request
  by its references' realm (`tomSecretsRealmOf`, `lib/src/realms.dart`) to
  this client's relay session in the engine, whose frames are queued into
  the client's connection (`TomSecretsConnection.sendFrame`); a `getMany`
  across realms is collected per realm and merged. An admin request naming
  a further realm goes to an admin session in the engine authenticated as
  the admin is. An engine's events, prompts and approver checks go to the
  default realm's subscribers with `realm` added; its lock follows the
  default realm's. The realm requests (`realm.add`, `realm.create`,
  `realm.pair`, `invite.redeem`, ...) are answered by the default realm's
  service, which edits `bootstrap.yaml` and starts or stops the engines
  (`lib/src/service_realms.dart`). Tests: `realms_test.dart`,
  `realm_requests_test.dart`, `realm_pairing_test.dart`,
  `realm_fills_test.dart`.
- **tsm server vaults.** Beside `TomSecretsTsmOpener`,
  `TomSecretsStorePushes` (`lib/src/store_push.dart`) keeps a subscription
  to every served realm while unlocked and refreshes a store at once on a
  push; a client admin's service checks and acknowledges the realm's
  audit. `tomSecretsResolveSplitView` (`lib/src/split_views.dart`) settles
  a split view the core's head book found. Tests: `tsm_push_test.dart`,
  `tsm_split_view_test.dart`, `tsm_mirror_test.dart`,
  `tsm_adoption_test.dart`, `tsm_shared_vault_test.dart`.
- **Server mode and groups.** A `bootstrap.yaml` naming `host_keys:` runs
  the service in server mode over the core's `TomSecretsHostKeys`: it never
  opens the primary, and its grants and vaults come from its key file or
  its group's key file (`lib/src/service_groups.dart`, with the enrollment
  routes and the release folders). `lib/src/sealed_state.dart` seals the
  data directory under a cloud KMS key for an instance replaced as a
  whole; `lib/src/state_versions.dart` migrates the state forward at the
  start and back for `tsm state rollback` (`tomSecretsMigrateState`,
  `tomSecretsStateRollback`). Tests: `server_mode_test.dart`,
  `server_groups_test.dart`, `platform_enrollment_test.dart`,
  `release_statements_test.dart`, `sealed_state_test.dart`,
  `state_versions_test.dart`, `group_rolling_update_test.dart`.
- **Kubernetes and functions.** `lib/src/kubernetes.dart` names a pod's
  connection (`TomSecretsPodResolver` over the node's
  `TomSecretsKubeletClient`; `TomSecretsSidecarPeerMeasurer` in a
  sidecar); `TomSecretsCsiServer` (`lib/src/csi_provider.dart`) serves the
  Secrets Store CSI driver's provider interface; `TomSecretsGatewayServer`
  (`lib/src/gateway.dart`) is the network gateway's HTTPS listener for
  functions; `TomSecretsOperationsServer` (`lib/src/operations.dart`)
  answers `/health`, `/ready` and `/metrics` (`TomSecretsServiceMetrics`).
  Each runs a caller's requests through a client session inside the
  service, so grants, limits and audit are the client endpoint's. Tests:
  `kubernetes_test.dart`, `csi_provider_test.dart`, `gateway_test.dart`,
  `operations_test.dart`; in kind `node_kind_test.dart`,
  `sidecar_kind_test.dart`, `sync_kind_test.dart`.
- **Confidential servers.** `lib/src/confidential.dart` reads a
  confidential VM's evidence (`TomSecretsConfigfsTsmGuest`,
  `TomSecretsAzureVtpmGuest`) for the release of its slot key; the checks
  are `tom_secrets_attestation`'s. `TomSecretsEnclave` and
  `TomSecretsEnclaveParent` (`lib/src/enclave.dart`,
  `lib/src/enclave_modes.dart`) split a server between a Nitro enclave
  that holds the keys and its parent instance, over vsock. Tests:
  `confidential_release_test.dart`, `enclave_test.dart`.
- **Logs.** `TomSecretsLog` (`lib/src/log.dart`) is the operational log;
  `TomSecretsAuditLog` (`lib/src/audit.dart`) the encrypted audit log.
- **Hardening.** `tomSecretsHardenProcess`, from `tom_secrets_client`'s
  `hardening.dart` over `tom_local_service` (re-exported). Test: the
  client's `hardening_test.dart`.

Tests live in `test/`, with a running service built by
`test/support/setup.dart` and raw frames by `test/support/raw_client.dart`.

### `tom_secrets_client` and `tsm`

This diagram shows the Dart client library's two halves and the programs
built on them.

![The Dart client and tsm](images/diagrams/architecture/10-dart-client.svg)

<!-- diagram 10-dart-client
```mermaid
flowchart LR
  subgraph lib["tom_secrets_client"]
    client["TomSecretsClient<br/&gt;discoverTomSecrets"]:::library
    admin["TomSecretsAdminClient<br/&gt;TomSecretsRuntime<br/&gt;tomSecretsStartService"]:::library
  end
  tsm("tsm"):::program --&gt; client
  tsm --&gt; admin
  host("tsm-browser-host"):::program --&gt; client
  ui["tom_secrets_ui"]:::library --&gt; admin
  svc("tom_secrets_service"):::program --&gt; admin
```
-->

- **The client** (`lib/tom_secrets_client.dart`): `TomSecretsClient`
  (`lib/src/client.dart`) asks for values; `discoverTomSecrets`
  (`lib/src/discovery.dart`) finds the service; `TomSecretReference`
  (`lib/src/reference.dart`) is the reference grammar; `TomSecretValue`
  and `TomSecretFile` (`lib/src/value.dart`) are masked values;
  `TomSecretsErrorKind` and `TomSecretsClientException`
  (`lib/src/errors.dart`) the errors; `TomSecretsFrameReader`
  (`lib/src/frames.dart`) the framing.
- **The admin library** (`lib/admin.dart`): `TomSecretsAdminClient`
  (`lib/src/admin/admin_client.dart`), `TomSecretsRuntime` (the runtime
  directory, `lib/src/admin/runtime.dart`, which the service uses too),
  `tomSecretsStartService` (`lib/src/admin/starter.dart`),
  `TomSecretsPairingHandover` (`lib/src/admin/pairing_mode.dart`),
  `TomSecretsIntegrations` (`lib/src/admin/integrations.dart`, the ssh,
  git, AWS and Docker configuration blocks) and `TomSecretsBrowserHosts`
  (`lib/src/admin/browser_hosts.dart`, the browsers' native-messaging
  manifests). Before an `auth` or a `claim`, `TomSecretsServiceTrust`
  (`lib/src/admin/service_trust.dart`) checks who answers: the owner and
  mode of the runtime directory and the socket, the user of the process at
  the other end, and its executable (`tomSecretsJudgeService`).
  `lib/src/admin/service_identity.dart` then checks the service's identity
  key against the pins (`TomSecretsPinFile`, `~/.config/tsm/services` or
  `$TSM_CONFIG_DIR/services`; `tomSecretsJudgeIdentity`) and seals a
  claim's master password to the service's one-time key
  (`tomSecretsSealClaim`); `lib/src/admin/identity_words.dart` says a
  fingerprint in eight words. `tomSecretsPrepareDataDirectory`
  (`lib/src/admin/data_directory.dart`) makes the data directory the
  user's alone. `TomSecretsUserInstall` (`lib/src/admin/user_install.dart`)
  and `TomSecretsSystemInstall` (`lib/src/admin/system_install.dart`) are
  the records of `tsm install` and `tsm install --system`.
  `tomSecretsChunkedFrames` (`lib/src/admin/chunked.dart`) carries the
  large members of an admin message as binary frames, so a large vault is
  saved with progress; `lib/src/admin/distribution.dart` is the layout of
  the app's tools folder.
- **`tsm`** is a `tom_build_base` tool: `tsmTool` and `tsmMain`
  (`lib/src/tsm_tool.dart`) map each command to a function such as
  `tsmGet` or `tsmRun` (`lib/src/commands.dart`, `lib/src/helpers.dart`),
  run with a `TsmContext` (`lib/src/tsm_context.dart`). One executable has
  four names: `bin/tsm.dart` checks the name it was started under
  (`tsmInvokedName`) and runs `tsmGitCredential` as `git-credential-tsm`,
  `tsmDockerCredential` as `docker-credential-tsm`, `tsmOfficeCredential`
  as `office-credential-tsm`, else `tsmMain`, with a
  `TsmIo` (`lib/src/tsm_io.dart`) for its input and output. `tsm install`
  and `tsm uninstall` (`lib/src/user_install.dart`,
  `lib/src/system_install.dart`) install the service for the user or, with
  `--system`, for every user. A service that is not trusted ends `tsm`
  with exit code 12, one with a changed identity key with 13. Tests
  run `tsm` in process against a service (`test/support/demo.dart`); the
  integration suite (`dart test --tags integration`) starts the real
  service binary.

### The other language clients

This diagram shows how the conformance suite holds every client to the
same behaviour.

![The conformance suite](images/diagrams/architecture/11-conformance.svg)

<!-- diagram 11-conformance
```mermaid
flowchart LR
  cases["Case tables<br/&gt;conformance/cases/*.json"]:::file
  driver("tool/conformance.py"):::program
  runner["A runner per language<br/&gt;conformance/runners/"]:::library
  lib["The client library"]:::library
  fake("fake_service"):::program
  cases --&gt; driver
  driver --&gt; runner
  runner --&gt; lib
  lib -- protocol --&gt; fake
  driver -- expectations --&gt; fake
```
-->

Every client has the same shape: discovery of the runtime directory,
framing with the protocol's limits and strict JSON, `get`, `getMany` and
`getFile`, progress, rate limits waited out on request, the reference
grammar, an error carrying the protocol's kind, and a value that is masked
when printed and overwritten when closed.

| Folder | Main source | Client type |
| --- | --- | --- |
| `clients/typescript` | `src/client.ts` | `SecretsClient` |
| `clients/python` | `src/tsm/client.py`, `src/tsm/aio.py` | `Client` |
| `clients/go` | `client.go` | `Client` |
| `clients/rust` | `src/client.rs`, `src/tokio.rs` | `Client` |
| `clients/java` | `src/main/java/net/kyaw/tom/secrets/SecretsClient.java` | `SecretsClient` |
| `clients/c` | `include/tsm/tsm.h`, `src/client.c` | `tsm_client` |
| `clients/cpp` | `include/tsm/tsm.hpp` | `tsm::Client` |

The serverless packages (`clients/go/serverless`,
`clients/typescript/serverless`, `clients/python/serverless`,
`clients/java/serverless`, and in Dart `tom_secrets_provider`) are a
function's side of protocol.md 6.30: the network gateway's client and the
KMS-sealed bundle's opener; the Go module also builds
`tsm-lambda-extension` (`cmd/`). They check ML-DSA-65 signatures with a
vetted permissive library (circl in Go, `@noble/post-quantum` in Node.js,
pyca `cryptography` in Python, Bouncy Castle in Java), so the base
clients stay without dependencies; `protocol/vectors/serverless.json` is
what each is tested against.

The suite (`conformance/`) keeps its case tables in `cases/` and one
runner per language in `runners/<language>/`: nine for the clients (Dart,
TypeScript, JavaScript, Python, Go, Rust, Java, C, C++) and five for the
serverless packages (`dart_serverless`, `go_serverless`,
`typescript_serverless`, `python_serverless`, `java_serverless`).
`tool/conformance.py` runs every runner against every table, with
`fake_service/` playing the service and `fake_gateway/` the network
gateway and the KMS; `tool/parity_gate.sh` breaks one expectation and then one
input, and requires every runner to fail each time, so no runner passes by
ignoring a table. The protocol folder (`protocol/`) holds `protocol.md`, a JSON
schema per message in `schema/` and test vectors in `vectors/`.

### `tom_secrets_ui`

This diagram shows the app's shell, its state and the ports it reaches the
platform through.

![The app's screens, state and ports](images/diagrams/architecture/12-ui.svg)

<!-- diagram 12-ui
```mermaid
flowchart LR
  app("TomSecretsApp"):::program
  host["TomSecretsHost"]:::library
  conn["TomSecretsServiceConnection"]:::library
  sess["TomSecretsSession"]:::library
  shell["TomSecretsMainShell"]:::library
  screens["Screens:<br/&gt;vault browser, entry editor,<br/&gt;clients, keys, sharing, ..."]:::library
  ports["Ports:<br/&gt;TomSecretsServiceHost,<br/&gt;TomSecretsTray, TomSecretsNotifier, ..."]:::library
  app --&gt; host
  app --&gt; conn
  conn --&gt; sess
  app --&gt; shell
  shell --&gt; screens
  screens --&gt; sess
  host --&gt; ports
```
-->

- **The shell.** `TomSecretsApp` (`lib/src/app.dart`) runs the gates
  (connect, claim, unlock, or the First run) and then
  `TomSecretsMainShell` (`lib/src/screens/main_shell.dart`).
- **The state** (`lib/src/state/`): `TomSecretsServiceConnection`
  (`service_connection.dart`, the admin connection, store states and
  approval prompts), `TomSecretsSession` (`session_state.dart`, the open
  vaults and their entries), `TomSecretsAutofill` (`autofill.dart`),
  `TomSecretsHealth` (`health.dart`), `TomSecretsClientsApi`
  (`clients.dart`), `TomSecretsOsUnlock` (`os_unlock.dart`),
  `TomSecretsAutoTyper` and `TomSecretsQuickAccess` (`auto_type.dart`),
  `TomSecretsPairingModel` (`pairing_model.dart`), `TomSecretsReminders`
  (`reminders.dart`), `TomSecretsEmergencySheet`
  (`emergency_sheet.dart`) and the QR reader for one-time codes
  (`qr_reader.dart`, an image file, a clipboard picture or a screen
  capture). `TomSecretsQuickUnlockState` (`service_connection.dart`) is
  the PIN and biometric quick unlock as the app sees it.
- **The ports.** `TomSecretsHost` (`lib/src/ports/desktop_ports.dart`)
  bundles every port the composition root fills in: `TomSecretsTray`,
  `TomSecretsWindowHost`, `TomSecretsNotifier`, `TomSecretsLoginItem`,
  `TomSecretsCaptureGuard`, `TomSecretsPreferences`, `TomSecretsFiles`,
  `TomSecretsPrinter`, `TomSecretsCodeScanner`, `TomSecretsQrSources`,
  and `TomSecretsServiceHost` with its `TomSecretsAdminChannel` and the
  `TomSecretsServiceInstaller` behind "Run the service on its own"
  (`lib/src/ports/service_host.dart`). State classes declare their own
  ports, such as `TomSecretsAutofillPort`, `TomSecretsKeyboard` and
  `TomSecretsHotkeys`.
- **The screens** (`lib/src/screens/`): `TomSecretsVaultBrowser`,
  `TomSecretsEntryEditor`, `TomSecretsOverlayEditor`,
  `TomSecretsEnvironmentsView`, `TomSecretsClientsView`,
  `TomSecretsKeysView`, `TomSecretsSharingView`, `TomSecretsPairingView`,
  `TomSecretsImportView`, `TomSecretsConflictsView`,
  `TomSecretsProposalsView`, `TomSecretsHealthView`,
  `TomSecretsSettingsView`, `TomSecretsStatusView`, the
  `TomSecretsFirstRunWizard`, the gate screens (`TomSecretsClaimScreen`,
  `TomSecretsUnlockScreen`, `TomSecretsPinStepScreen`), the
  `TomSecretsQuickAccessDialog`, the `TomSecretsApprovalPromptDialog`, the
  `TomSecretsDeviceChangePromptDialog` and the attachment viewer
  (`showTomSecretsAttachment`, `attachment_viewer.dart`). The vault browser
  hides the app's own groups (`.tom-secrets`, `tsm.grants`, `tsm.sharing`
  and each vault's metadata entry) unless "Show the app's own groups" shows
  them read-only.
- **Realms.** `TomSecretsRealmSwitcher`, `TomSecretsAddRealmDialog` and
  `TomSecretsAllRealmsView` (`screens/realms_view.dart`), with the All
  realms tabs of Keys, Clients and Pairing (`all_realms_tabs.dart`) over
  `TomSecretsAllRealms` (`state/all_realms.dart`); the connection names
  the realm worked in on every request.
- **Servers.** `TomSecretsOwnerView` (`screens/owner_view.dart`) is the
  Servers screen of a tsm server's owner, over `TomSecretsOwnerConsole`
  (`state/owner_console.dart`); `TomSecretsServerGroupsSection` and
  `TomSecretsTenantKeysSection` are server groups on the Pairing screen
  and a client's tenant keys.
- **The setup assistant.** `TomSecretsSetupAssistant`
  (`screens/setup_assistant.dart`) walks the scenario catalogue as
  `TomSecretsScenario`s (`state/scenario_catalogue.dart`), read from the
  bundled `state/scenario_catalogue.g.dart`, which `tom_secrets_build`'s
  `bin/scenario_bundle.dart` writes from `doc/scenarios/catalogue.yaml`.
  `TomSecretsSetupHandoff` (`state/setup_handoff.dart`) hands a step's
  values to the screen that does it, and `TomSecretsSetupStore`
  (`state/setup_progress.dart`) keeps the setups on the device, refusing a
  value that looks like a secret.

Tests (`test/`) run the screens against `test/support/fake_service.dart`:
`FakeService` implements `TomSecretsAdminChannel` over real demo vaults,
and `FakeHost` implements `TomSecretsServiceHost`. The screenshots are made
by `test/screenshots/`.

### `tom_secrets_desktop` and `tom_secrets_app`

This diagram shows the desktop composition root.

![The desktop composition root](images/diagrams/architecture/13-desktop.svg)

<!-- diagram 13-desktop
```mermaid
flowchart LR
  main("tom_secrets_app<br/&gt;lib/main.dart"):::program
  host["TomSecretsHost"]:::library
  sh["TomSecretsDesktopServiceHost"]:::library
  shell["TomSecretsPluginTray,<br/&gt;TomSecretsPluginWindow,<br/&gt;TomSecretsPluginNotifier"]:::library
  chan["Platform channels:<br/&gt;autofill, capture, clipboard,<br/&gt;hotkeys, login, qr, session"]:::library
  kb["TomSecretsMacKeyboard,<br/&gt;TomSecretsWindowsKeyboard,<br/&gt;TomSecretsX11Keyboard"]:::library
  main --&gt; host
  host --&gt; sh
  host --&gt; shell
  host --&gt; chan
  host --&gt; kb
  main -- runApp --&gt; app("TomSecretsApp"):::program
```
-->

`tom_secrets_app` has one Dart file, `lib/main.dart`, the composition
root: it claims `TomSecretsSingleInstance`, builds a `TomSecretsHost` from
`tom_secrets_desktop`'s implementations and runs `TomSecretsApp`. The
macOS runner (`macos/Runner/`) declares no channels of its own; the
AutoFill and Safari extensions are its other targets (below).

`tom_secrets_desktop` (`lib/src/`) implements the ports:

- `TomSecretsDesktopServiceHost` (`service_host.dart`) finds the service
  installed for the user, else the one in the app's tools folder, and
  `tsm` beside it, starts the service and attaches over
  `TomSecretsAdminClientChannel`, with the admin key in the keychain;
  `TomSecretsInAppServiceHost` starts the app's own service as its child
  process and talks to it over its standard input and output
  (`tomSecretsStartInAppService`); `TomSecretsDesktopServiceHosts` offers
  the two to the start-up choice (`TomSecretsServiceChoice` in
  `tom_secrets_ui`);
  `TomSecretsDesktopServiceInstaller` runs `tsm install` and
  `tsm uninstall` for "Run the service on its own";
- `TomSecretsPluginTray`, `TomSecretsPluginWindow` and
  `TomSecretsPluginNotifier` (`shell.dart`) over `tray_manager`,
  `window_manager` and `flutter_local_notifications`;
- `TomSecretsDesktopSessionEvents`, `TomSecretsPlatformCaptureGuard` and
  `TomSecretsDesktopLoginItem` (`platform_channels.dart`) over its own
  platform channels `tom_secrets_desktop/session`, `/capture` and
  `/login` (also `/autofill`, `/clipboard`, `/hotkeys` and `/qr`), in Swift
  (`macos/tom_secrets_desktop/Sources/tom_secrets_desktop/`) and C++
  (`windows/tom_secrets_desktop_plugin.cpp`); on Windows `/clipboard`
  keeps a copied value out of the clipboard history and the cloud
  clipboard (`native/clipboard_windows.cpp`);
- `TomSecretsDesktopQrSources` (`qr_sources.dart`) takes the picture on
  the clipboard or a capture of the screen, through the platform channel
  `/qr` on macOS and Windows; `TomSecretsDesktopFiles` and
  `TomSecretsFilePreferences` (`device_files.dart`) and
  `TomSecretsDesktopPrinter` (`printer.dart`) are the files, preferences
  and printer; `TomSecretsSingleInstance` (`single_instance.dart`) keeps
  one app per user;
- auto-type through FFI into the OS: `TomSecretsMacKeyboard`
  (`keyboard_macos.dart`), `TomSecretsWindowsKeyboard`
  (`keyboard_windows.dart`), `TomSecretsX11Keyboard` (`keyboard_x11.dart`),
  and the hotkeys `TomSecretsChannelHotkeys` and `TomSecretsX11Hotkeys`
  (`auto_type.dart`);
- `TomSecretsMacAutofill` (`autofill.dart`) writes the AutoFill snapshot;
  `TomSecretsPluginPasskeys` (`windows_passkeys.dart`) registers the
  Windows passkey plugin.

### `tom_secrets_mobile`

This diagram shows the mobile app's engine in place of a service, and the
Android providers.

![The mobile app](images/diagrams/architecture/14-mobile.svg)

<!-- diagram 14-mobile
```mermaid
flowchart LR
  app("TomSecretsMobileApp"):::program
  ui["tom_secrets_ui screens"]:::library
  engine["TomSecretsMobileEngine<br/&gt;implements TomSecretsAdminChannel"]:::library
  vs["TomSecretsVaultSet<br/&gt;(tom_secrets_service)"]:::library
  af("TomSecretsAutofillService"):::program
  cred("TomSecretsCredentialService"):::program
  app --&gt; ui
  ui --&gt; engine
  engine --&gt; vs
  af -- autofillMain --&gt; engine
  cred -- passkeyMain --&gt; engine
```
-->

`TomSecretsMobileEngine` (`lib/src/mobile_engine.dart`) implements the
same `TomSecretsAdminChannel` the desktop reaches the service through, so
`tom_secrets_ui`'s screens run unchanged. It answers the admin requests
itself over the service library's `TomSecretsVaultSet`, without an offline
cache. `TomSecretsMobileApp` (`lib/src/mobile_app.dart`) is the root;
`TomSecretsMobileServiceHost` (`lib/src/mobile_host.dart`) hands the
engine to the screens. `TomSecretsMobileRealms`
(`lib/src/mobile_realms.dart`) answers the same channel for several
realms, an engine per realm under its own preferences and keychain names.

On Android, `TomSecretsAutofillService.kt` and
`TomSecretsCredentialService.kt` (in
`android/app/src/main/kotlin/de/kyaw/tomSecretsApp/`)
answer the system. When the app is not running, `AutofillUnlockActivity`
and `PasskeyUnlockActivity` start an engine of their own at the Dart entry
points `autofillMain` and `passkeyMain` (`lib/main.dart`). On the Dart
side, `TomSecretsAutofillResponder` (`lib/src/mobile_autofill.dart`) and
`TomSecretsPasskeyAnswerer` (`lib/src/mobile_passkeys.dart`) answer them.
Tests (`test/`) run the app over a fake GitHub with demo vaults
(`test/support/demo_vaults.dart`).

### The native parts

This diagram shows the native parts and where each runs.

![The native parts](images/diagrams/architecture/15-native.svg)

<!-- diagram 15-native
```mermaid
flowchart LR
  subgraph mac["The macOS app"]
    af("TomSecretsAutofill"):::program
    afkit["TomSecretsAutofillKit"]:::library
    saf("TomSecretsSafari"):::program
    skit["TomSecretsSafariKit"]:::library
  end
  snap["AutoFill snapshot"]:::file
  host("tsm-browser-host"):::program
  plugin("tsm-passkey-plugin.exe"):::program
  svc("Secrets service"):::program
  af --&gt; afkit
  afkit --&gt; snap
  saf --&gt; skit
  skit --&gt; host
  host --&gt; svc
  plugin --&gt; svc
  class mac zoneSandbox
```
-->

- **The macOS AutoFill provider** (`tom_secrets_app/macos/`): the
  extension `TomSecretsAutofill/` (`CredentialProviderViewController`, its
  SwiftUI list) over the Swift package `TomSecretsAutofillKit/`:
  `TomSecretsAutofillSnapshot` (`Snapshot.swift`) opens the sealed
  snapshot, `TomSecretsServiceIdentifier` (`Matching.swift`) matches a
  site, `TomSecretsWebAuthn` (`Passkey.swift`) answers passkeys. Its tests
  (`swift test`) read vectors the Dart code seals.
- **The Safari extension** (`tom_secrets_app/macos/`):
  `TomSecretsSafari/` with its `SafariWebExtensionHandler`, over the Swift
  package `TomSecretsSafariKit/`: `SafariBridge` (`SafariBridge.swift`)
  and `HostSession` (`HostSession.swift`), which runs one browser host per
  session.
- **The Windows passkey plugin** (`tom_secrets_passkey_plugin/`, C++,
  CMake): `Authenticator` (`src/windows/authenticator.cpp`) is the COM
  server Windows' passkey dialog asks; `WebAuthnApi`
  (`src/windows/webauthn_api.cpp`) decodes and encodes CTAP2 with
  `webauthn.dll`; `ClientService` (`src/client_service.cpp`) implements
  the platform-free `PasskeyService` (`src/core.h`) over the C client.
  Tests: `tests/core_tests.cpp`, `tests/windows_tests.cpp`.
- **`tom_pqc`** (in the `tom_basics` repository): the vendored C code in
  `native/mlkem-native/` and `native/mldsa-native/`, compiled for the
  target by the build hook `hook/build.dart`, behind the Dart types
  `MlKem768`, `MlDsa65`, `MlKem768X25519` and `MlDsa65Ed25519`
  (`lib/src/`).

### The browser extension and host

This diagram shows the extension's scripts and the host.

![The browser extension and host](images/diagrams/architecture/16-extension.svg)

<!-- diagram 16-extension
```mermaid
flowchart LR
  subgraph page["The page"]
    content["ContentScript<br/&gt;content.ts"]:::library
    webauthn["installPasskeys<br/&gt;webauthn-page.ts"]:::library
  end
  bg["Background<br/&gt;background.ts"]:::library
  pages["popup.ts, list.ts, bar.ts"]:::library
  hs["HostSession<br/&gt;host.ts"]:::library
  host("TomSecretsBrowserHost<br/&gt;tsm-browser-host"):::program
  content --&gt; bg
  webauthn --&gt; content
  pages --&gt; bg
  bg --&gt; hs
  hs -- native messaging --&gt; host
  class page zoneSandbox
```
-->

The extension (`tom_secrets_browser/extension/src/`) is TypeScript with
no runtime dependency:

- `Background` (`background.ts`) is the only part that talks to the host,
  through `HostSession` (`host.ts`); it checks every message's sender and
  sends a fill to one frame.
- `ContentScript` (`content.ts`) finds the login fields (`detect.ts`),
  puts the icons in them (`icons.ts`) and fills (`fill.ts`).
- `installPasskeys` (`webauthn-page.ts`) runs in the page's own world and
  takes over `navigator.credentials`.
- The extension's pages: the popup (`popup.ts`), the list (`list.ts`) and
  the save bar (`bar.ts`), drawn by `view.ts`.
- `extensionApi` (`api.ts`) is the shim over `browser` and `chrome`.

`tool/build.mjs` bundles the Chromium, Firefox and Safari builds with
esbuild; the tests are `test/*.test.ts` (`npm test`).

The host (`tom_secrets_browser/`, Dart) is `bin/tsm_browser_host.dart`:
`TomSecretsBrowserHost` (`lib/src/host.dart`) reads native messaging's
frames (`lib/src/framing.dart`), checks the caller
(`TomSecretsBrowserCaller`, `lib/src/caller.dart`) and asks the service
through `TomSecretsClientBrowserService`, a `TomSecretsClient`.

### `tom_secrets_relay`, the tsm server

This diagram shows the parts of the relay server and of the tsm server it
becomes with its store switched on.

![The relay and tsm server](images/diagrams/architecture/17-relay.svg)

<!-- diagram 17-relay
```mermaid
flowchart LR
  req["Devices, owners,<br/&gt;relayed peers"]:::client
  core["tom_core_server:<br/&gt;authenticators,<br/&gt;address filters, blocks"]:::library
  relay["TomRelayServer<br/&gt;(tom_core_relay)"]:::library
  store["TomSecretsStoreService"]:::library
  db[("Store database:<br/&gt;tenancy, head logs,<br/&gt;audits")]:::vault
  blobs[("Realm storage:<br/&gt;disk, bucket, GitHub")]:::vault
  req --&gt; core
  core -- "pairing, links,<br/&gt;mailbox, tunnels" --&gt; relay
  core -- "store, owner,<br/&gt;invitations" --&gt; store
  store --&gt; db
  store --&gt; blobs
```
-->

A `tom_core_server` application started by `bin/tom_secrets_relay.dart`:
the relay server, and with `store.enabled` the tsm server. Its annotated
service interface, configuration and tables are the package
`tom_secrets_relay_api` (`TomSecretsRelayService`,
`TomSecretsRelayServerConfiguration`, the rows of `lib/src/store_tables.dart`),
with a reflection segment of its own. `TomSecretsRelayConfig`
(`lib/src/config.dart`) reads the YAML configuration;
`TomSecretsRelayApp` (`lib/src/relay_app.dart`) starts and stops it, with
the expiry job, and hardens the process with the client's
`hardening.dart`; `TomSecretsRelayState` (`lib/src/relay_state.dart`) is
what a running relay holds.

- **The relay.** The routes — pairing nameplates, the pairing and link
  WebSockets, the mailbox with its challenge, the tunnels — are
  `tom_core_relay`'s `TomRelayServer` over a `TomRelayState`
  (`TomRelayRendezvous` joins two sides of a channel, `TomRelayMailbox`
  stores items with their expiry, `TomRelayProofs` checks a recipient's
  proof, `TomRelayTunnels` carries a server's tunnel). On those WebSockets
  it sends the text frame `ping` every `link.pingSeconds` (30 s by
  default, 0 never), which clients ignore, so proxies keep the connection
  open. tsm gives it its recipient proof (`TomSecretsAgeRecipientProof`:
  the proof text encrypted with `age` to the member key) and its tunnel
  registrar (`TomSecretsTunnelRegistrar`: the server's signed
  `tunnel.register`), in `lib/src/relay_proofs.dart`.
- **Admission.** Every credential is a tom_core request authenticator
  (`lib/src/relay_authenticators.dart`: `TomSecretsStoreAuthenticator`
  for device sessions, `TomSecretsOwnerAuthenticator` for signed owner
  requests, `TomSecretsInstanceTokenAuthenticator`,
  `TomSecretsRecipientProofAuthenticator`) that resolves the principal and
  its client before the handler. The address filters and the escalating
  blocks are tom_core's (`TomAddressFilters`, `TomAddressBlocks`), set up
  in `lib/src/address_guard.dart`; `TomSecretsRelayReadiness`
  (`lib/src/relay_health.dart`) adds the store's checks to `/ready`.
- **The store** (`lib/src/store/`). `TomSecretsStoreService`
  (`store_service.dart`, behind `TomSecretsRelayServer` in
  `lib/src/relay_api.dart`) answers the store API, the client admins' and
  the owner's requests and the invitations. `tenancy.dart` holds the
  clients, realms and invitations (`TomSecretsClientRecord`,
  `TomSecretsRealmRecord`, `TomSecretsInvitationRecord`) as tenants of
  tom_core's `TomTenancy`, in `TomSecretsStoreDatabase`
  (`store_database.dart`: SQLite, MariaDB or PostgreSQL, the migrations in
  `migrations/`). `TomSecretsRealmStorage` (`realm_storage.dart`) keeps a
  realm's blobs and index, as `TomSecretsDirectoryRealmStorage`,
  `TomSecretsGitHubRealmStorage` or `TomSecretsObjectRealmStorage`
  (`object_storage.dart`, over tom_core's `TomS3BlobStore` and
  `TomGcsBlobStore`). `TomSecretsRealmHeadLog` (`head_log.dart`) is a
  realm's head log, `TomSecretsStorePush` and `TomSecretsRealmAudit`
  (`store_push.dart`) the devices' subscriptions and the realm's audit,
  `TomSecretsStoreAudit` (`store_audit.dart`) the store's own audit trail
  with anchors signed by the identity key.
- **Keys and owners.** `TomSecretsServerKeys` (`server_keys.dart`) are the
  identity and link keys, `TomSecretsOwnerSet` and
  `TomSecretsOwnerProposals` (`owner_set.dart`) the owner keys with their
  threshold and waiting proposals, `TomSecretsKeyWrapper` (`key_wrap.dart`)
  their wrapping by a cloud KMS, `TomSecretsServerSecretStore`
  (`secret_store.dart`) the secrets the server keeps sealed;
  `owner_cli.dart` is the owner's command line on the host.
- **Backups and the rest.** `TomSecretsBackupExport` (`store_backup.dart`)
  writes and restores the export, to the path, object and git targets of
  `backup_targets.dart`; `TomSecretsStoreEnrollments`
  (`store_enrollments.dart`) keeps server groups' enrollment requests,
  `TomSecretsConfidentialReleases` (`confidential_releases.dart`) releases
  confidential VMs' slot keys, `TomSecretsKeyService` (`key_service.dart`)
  is the tenant key service with its test harness `TomSecretsKeyHarness`
  (`key_harness.dart`), and `tunnel_host.dart` keeps the server's own
  outbound tunnel (`tom_core_relay_client`'s `TomRelayTunnelHost`).

The package's `Dockerfile` builds the image; `deploy/` holds the Docker
Compose, Helm, Kubernetes and cloud kits.

### `tom_secrets_build`

This diagram shows the manual CI's stages in the order `:all` runs them.

![The CI stages](images/diagrams/architecture/18-ci.svg)

<!-- diagram 18-ci
```mermaid
flowchart TB
  a["analyze: every package, every language"]:::step
  t["test: the unit tests"]:::step
  i["integration: against the real service"]:::step
  k["keychain: no test item left"]:::step
  l["licences: the licence boundary"]:::step
  c["conformance: every runner, every table"]:::step
  s["standalone: no path into another repository"]:::step
  res["resources: the apps' assembled files"]:::step
  d["docs: diagrams, links, line lengths"]:::step
  r["run on their own: releases, stores,<br/&gt;the server and node images, kind,<br/&gt;object storage, cloud fakes, enclave"]:::step
  a --&gt; t
  t --&gt; i
  i --&gt; k
  k --&gt; l
  l --&gt; c
  c --&gt; s
  s --&gt; res
  res --&gt; d
```
-->

The project's buildkit pipeline `ci` (`buildkit :pipeline ci -- <stages>`, on
every platform) runs `bin/tom_secrets_build.dart`, whose
stages are defined in `lib/src/ci_stages.dart` (`secretsCiStages`).
`SecretsCiWorkspace` (`lib/src/ci_workspace.dart`) finds the three
repositories; `lib/src/licence_boundary.dart` is the licence check;
`SecretsRelease` (`lib/src/release.dart`) and `secretsMsixManifest`
(`lib/src/msix.dart`) build a platform's release; the Windows release has
the signed MSIX package with `tom_secrets_manager-<version>-signing.cer`
beside it. The `system` stage checks `tsm install --system` in a Docker
container (`tool/system_install_check.sh`). The stages `:all` leaves
out need Docker or a release: `relay`, `compose` and `helm` build and
install the tsm server's image and kits, `object`, `gcs` and `localstack`
check object storage and the clouds' stores against local stand-ins,
`node-image` and `node-kind` build the node image and check Kubernetes in
kind, `lambda` the Lambda extension and `enclave` the Nitro enclave's
image. `bin/scenario_bundle.dart` writes the scenario catalogue the setup
assistant bundles, and `test/scenario_catalogue_test.dart` checks the
catalogue, renders its templates and fails while the bundled copy is not
current. The documentation tools are `tool/check_docs.mjs`,
`tool/render_diagrams.mjs` and `tool/export_article.mjs`.
`tom_secrets_testkit` gives every package's tests a scratch directory
(`secretsScratchDir`).

## Runtime views

How the processes talk to each other, message by message, is in the
[flows](flows.md).

### A desktop

This diagram shows the processes on a desktop and how they connect.

![The processes on a desktop](images/diagrams/architecture/19-run-desktop.svg)

<!-- diagram 19-run-desktop
```mermaid
flowchart LR
  subgraph user["One OS user"]
    app("Desktop app"):::program
    svc("tom_secrets_service"):::program
    tsm("tsm"):::program
    host("tsm-browser-host"):::program
    prog["Programs, ssh, git"]:::client
    browser["Browser"]:::client
  end
  gh["GitHub"]:::external
  peer["Paired devices"]:::external
  app -- admin.sock --&gt; svc
  tsm -- client.sock, admin.sock --&gt; svc
  prog -- client.sock, agent.sock --&gt; svc
  browser -- native messaging --&gt; host
  host -- client.sock --&gt; svc
  svc -- HTTPS --&gt; gh
  svc -- approval link --&gt; peer
  class user zoneDevice
```
-->

By default the app runs its own service: the one in its `tsm/bin`
folder, as its child process, with no endpoint (protocol.md 6.7); it holds
`in-app.lock` in the runtime directory and ends with the app. Programs are
served by a service running on its own beside it, the one installed for
the user (`tsm install`, started at login: a LaunchAgent running from
`~/Library/Application Support/TomSecretsManagerService` on macOS, a
systemd user unit running from `~/.local/lib/tom-secrets-manager` on
Linux, a Run value for `%LOCALAPPDATA%\Programs\TomSecretsManager` on
Windows; the folder's `install.json` names the apps it admits as admins)
or one `tsm start` started. The app uses that one instead when it is
chosen at the start, and attaches once it has checked who answers and the
service's identity key; `tsm` and every client find it through the
runtime directory.
The only network listener is the approval link, and only when it is on.
Each further realm of `bootstrap.yaml` runs as an engine inside the same
service process, with no endpoint of its own; a `tsm:` vault is reached
over HTTPS, and a subscription keeps a WebSocket to its server while the
realm is unlocked.

### A headless server

This diagram shows a server without a screen.

![The processes on a server](images/diagrams/architecture/20-run-server.svg)

<!-- diagram 20-run-server
```mermaid
flowchart LR
  subgraph server["The server"]
    tsm("tsm start, tsm unlock"):::program
    svc("tom_secrets_service"):::program
    prog["Programs"]:::client
  end
  desk("The user's desktop service"):::program
  gh["GitHub"]:::external
  tsm -- admin.sock --&gt; svc
  prog -- client.sock --&gt; svc
  svc -- HTTPS --&gt; gh
  desk -- approval link --&gt; svc
  class server zoneDevice
```
-->

On a server, `tsm` starts and unlocks the service; there is no app. The
prompts go over the approval link to the desktop that approves for this
host. A server takes the release's tools archive (`tsm` and the service
alone). On a shared Linux server `sudo tsm install --system` installs the
service for every user, set-group-ID to `tsm-identity`, which alone
reaches the users' identity keys in `/var/lib/tom-secrets-manager/identity`;
`sudo tsm uninstall --system` removes it and keeps the keys, and with
`--purge` removes the keys and the group too.

### A phone

This diagram shows the phone, where the app is the only process.

![The processes on a phone](images/diagrams/architecture/21-run-phone.svg)

<!-- diagram 21-run-phone
```mermaid
flowchart LR
  subgraph phone["The phone"]
    app("Mobile app<br/&gt;with its engine"):::program
    prov["Autofill and passkey<br/&gt;services (Android)"]:::client
  end
  gh["GitHub"]:::external
  prov --&gt; app
  app -- HTTPS --&gt; gh
  class phone zoneDevice
```
-->

No service runs on a phone and no program asks it for secrets: the app
holds the vaults in memory while it is unlocked, and the Android providers
reach it or start their own engine.

### A tsm server

This diagram shows a tsm server and what it talks to.

![The processes of a tsm server](images/diagrams/architecture/22-run-tsm-server.svg)

<!-- diagram 22-run-tsm-server
```mermaid
flowchart LR
  subgraph host["The server's host"]
    srv("tom_secrets_relay,<br/&gt;store enabled"):::program
    db[("Store database")]:::vault
  end
  dev("Devices' services<br/&gt;and apps"):::program
  own("The owner's app or<br/&gt;command line"):::program
  ext["Object storage,<br/&gt;GitHub"]:::external
  rel["A relay, for R3"]:::external
  dev -- "HTTPS, WebSocket" --&gt; srv
  own -- signed owner requests --&gt; srv
  srv --&gt; db
  srv --&gt; ext
  srv -- outbound tunnel --&gt; rel
  class host zoneDevice
```
-->

The tsm server is one process; several instances may share one database
(MariaDB or PostgreSQL) and one bucket, and then share every realm's head
log and audit. Devices reach it over HTTPS and keep a WebSocket for the
pushes. Through R3 the server keeps a WebSocket to a relay and the devices
come through it; through R3 and R4 their streams are encrypted end to end
to the server's link key. The owner's requests are signed one by one, by
the app's Servers screen or the server's command line on its host. On a
device, a `tsm:` vault is opened by the service's `TomSecretsTsmOpener`
in the realm that lists it.

### A machine that runs unattended

This diagram shows a member of a server group, the shape every
unattended machine takes.

![A member of a server group](images/diagrams/architecture/23-run-member.svg)

<!-- diagram 23-run-member
```mermaid
flowchart LR
  subgraph member["A group member: an instance, a node"]
    svc("tom_secrets_service<br/&gt;in server mode"):::program
    prog["Programs, pods"]:::client
  end
  ctl[("Control location:<br/&gt;group key file,<br/&gt;requests, releases")]:::vault
  appr("An approver's<br/&gt;desktop"):::program
  vaults["Vault stores"]:::external
  prog -- client.sock --&gt; svc
  svc -- reads --&gt; ctl
  appr -- writes --&gt; ctl
  svc --&gt; vaults
  class member zoneDevice
```
-->

A member runs the service in server mode with its group's key file, which
the approvers write into the group's control location. It enrolled at its
first start (E1 to E4) and needs no person afterwards: release statements,
signer grants and approvals ahead carry its grants to new builds, and its
state survives a new image on a volume, sealed to a KMS key, or not at all
when it enrolls again. A Kubernetes node service is such a member that
names pods (K-A, with the CSI provider for K-B), a Docker host's service
one that names containers by their Compose service (D-A), a sidecar is one
per pod (K-C), a sync controller writes Secrets or a cloud store (K-D, L-D), and a
gateway listens on HTTPS for functions (L-B). Its readiness and metrics
are `/ready` and `/metrics` on the operations listener.

## Cross-cutting concerns

What these protect, and against whom, is the
[security model](security.md): the keys, the approvals and grants, the
hardening and the memory hygiene in depth.

**Errors.** The protocol defines the error kinds once (`locked`,
`denied`, `not_found`, `ambiguous`, `needs_unlock`, `unavailable`,
`offline`, `token_expired`, `malformed`, `timeout`, `rate_limited`,
`unsupported`, `internal`), each with a `reason` in its details. The core
throws `TomSecretsResolveException` with the same kinds; the service
answers them as `error` frames; every client library maps them to its own
error type (`TomSecretsErrorKind` in Dart) and adds `not_running` and
`service_untrusted` (reasons `owner`, `mode`, `peer_user`: the runtime
directory, its socket or the process answering is not the user's own,
checked before anything is sent). An admin library's `service_untrusted`
adds `peer_executable`, `unpinned` and `no_identity`, and it adds
`service_key_changed` and `service_impostor`, which no one sends: the
admin decides them before it sends anything. A receiver treats a kind it
does not know as `internal`, so a new kind never breaks an older client. A
message is for people and never holds a value, a token or a key.

**Logging.** The service's `TomSecretsLog` never writes a value,
password, key or token; an exception is logged by its type and code, not
its message; references and identities only at the debug level. The audit
log holds the reference and the decision, never the value, encrypted
per record. The client libraries do not log.

**Memory hygiene.** A secret stays in bytes, never a string, wherever the
language allows: the core's `TomSecretsFieldValue` is zeroed after use;
the service writes a secret into its frame from bytes
(`TomSecretsSecretSlot`) and zeroes the frame once flushed; held keys are
`tom_crypto`'s protected values, zeroed at the lock (the quick unlock
keeps the primary's keys only sealed, in memory); every client's value
type is overwritten when closed and masked when printed.

**Formats and their versions.** The fixed formats are the KDBX mapping (a
vault carries `tsm.format` `1.0`), the outer file (`TSMX`, format 1 with
repository-key slots and format 2 with a slot per device, both read and
written), the reference grammar, the grant format and the protocol
(`protocol` 1). A change to any of them is a migration. The protocol grows
without a new version: an additive change is a **feature** named in
`welcome.features` (`binary`, `getFile`, `match`, `propose`, `passkey`,
`realms`, `profiles`, `fileKeys`, `generate`, `requests`, `fingerprints`,
`config`, `vaults`), or on
the admin endpoint in
`challenge.features` (`identity`, `chunked`); a receiver ignores members
it does not know, and the integer `protocol` is raised only for an
incompatible change. The service's state files carry a format version: a
newer service migrates them forward at its start and keeps backups, and
an older one refuses a newer state until `tsm state rollback` puts the
backups back.

## Extending it

- **A new client language:** a folder under `clients/`, written from
  `protocol.md` and the vectors; a runner under `conformance/runners/`
  with its `runner.json`; then every case table and the parity gate must
  pass, and `tom_secrets_build` learns its build and licence check.
- **A new client request:** the message in `protocol.md` with its schema
  in `protocol/schema/`; a feature name in `welcome.features` when it is
  new; the client session in `lib/src/service.dart`, decided by the
  access policy; the request in `TomSecretsClient` and the other clients;
  conformance cases.
- **A new admin request:** `protocol.md` section 6, the admin session in
  `lib/src/service.dart`, `TomSecretsAdminClient`, and in the app the
  `TomSecretsAdminChannel`, which the mobile engine implements too.
- **A new vault kind or entry type:** `TomSecretsVaultKind`
  (`lib/src/metadata.dart`) or `TomSecretsEntryType`
  (`lib/src/mapping.dart`), the places that treat kinds differently (the
  browser and autofill refuse system vaults), the merge, and the entry
  editor in `tom_secrets_ui`.
- **A new integration:** a tool that asks for credentials gets a `tsm`
  command or name (`lib/src/tsm_tool.dart`, `bin/tsm.dart`) and its
  configuration block in `TomSecretsIntegrations`; an OS dialog gets a
  port in `tom_secrets_ui` and its implementation in
  `tom_secrets_desktop` or the mobile app.
- **A new relay:** a `TomSecretsRelay` implementation, a relay id kind in
  `TomSecretsRelayId`, and `tomSecretsRelayFor`.
- **A new storage kind of the tsm server:** a `TomSecretsRealmStorage`
  in `tom_secrets_relay`'s `lib/src/store/`, its kind in
  `TomSecretsStorageKind`, protocol.md 6.24, and the client policies that
  allow it.
- **A new scenario:** an entry in `doc/scenarios/catalogue.yaml` (its
  schema beside it), its update procedure in
  `doc/scenarios/operations.md`; `tom_secrets_build`'s catalogue test
  checks it, and `bin/scenario_bundle.dart` writes the copy the setup
  assistant bundles.
