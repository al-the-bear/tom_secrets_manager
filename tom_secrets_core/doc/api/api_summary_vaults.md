# Tom Secrets Core API Reference: Vaults and Resolution Module

## Table of Contents

- [Overview](#overview)
- [Class Hierarchy](#class-hierarchy)
- [Types](#types)
  - [TomSecretsConfigException](#tomsecretsconfigexception)
  - [TomSecretsDimension](#tomsecretsdimension)
  - [TomSecretsStoreLocation](#tomsecretsstorelocation)
  - [TomSecretsLocalLocation](#tomsecretslocallocation)
  - [TomSecretsGitHubLocation](#tomsecretsgithublocation)
  - [TomSecretsStoreSpec](#tomsecretsstorespec)
  - [TomSecretsConfig](#tomsecretsconfig)
  - [TomSecretsLocatorException](#tomsecretslocatorexception)
  - [TomSecretsVaultLocator](#tomsecretsvaultlocator)
  - [TomSecretsFileLocator](#tomsecretsfilelocator)
  - [TomSecretsGitHubLocator](#tomsecretsgithublocator)
  - [TomSecretsGitLocator](#tomsecretsgitlocator)
  - [TomSecretsTsmLocator](#tomsecretstsmlocator)
  - [TomSecretsMetadataFields](#tomsecretsmetadatafields)
  - [TomSecretsVaultKind](#tomsecretsvaultkind)
  - [TomSecretsDevelopmentRelaxation](#tomsecretsdevelopmentrelaxation)
  - [TomSecretsMetadataException](#tomsecretsmetadataexception)
  - [TomSecretsMetadata](#tomsecretsmetadata)
  - [TomSecretsEntryFields](#tomsecretsentryfields)
  - [TomSecretsEntryType](#tomsecretsentrytype)
  - [TomSecretsFieldValue](#tomsecretsfieldvalue)
  - [TomSecretsIndexedEntry](#tomsecretsindexedentry)
  - [TomSecretsStore](#tomsecretsstore)
  - [TomSecretsResolveException](#tomsecretsresolveexception)
  - [TomSecretsMachine](#tomsecretsmachine)
  - [TomSecretsRankedCandidate](#tomsecretsrankedcandidate)
  - [TomSecretsResolution](#tomsecretsresolution)
  - [TomSecretsExplainedCandidate](#tomsecretsexplainedcandidate)
  - [TomSecretsExplainOutcome](#tomsecretsexplainoutcome)
  - [TomSecretsExplanation](#tomsecretsexplanation)
  - [TomSecretsResolver](#tomsecretsresolver)
  - [TomSecretsTotpFields](#tomsecretstotpfields)
  - [TomSecretsTotpAlgorithm](#tomsecretstotpalgorithm)
  - [TomSecretsTotp](#tomsecretstotp)
  - [TomSecretsTotpMigration](#tomsecretstotpmigration)
  - [TomSecretsUrlMatchRule](#tomsecretsurlmatchrule)
  - [TomSecretsUrlMatchLevel](#tomsecretsurlmatchlevel)
  - [TomSecretsSiteUrl](#tomsecretssiteurl)
  - [TomSecretsLoginMatch](#tomsecretsloginmatch)
  - [TomSecretsSshKeyFormat](#tomsecretssshkeyformat)
  - [TomSecretsSshKeyInfo](#tomsecretssshkeyinfo)
  - [TomSecretsSshKeyAlgorithm](#tomsecretssshkeyalgorithm)
  - [TomSecretsGeneratedSshKey](#tomsecretsgeneratedsshkey)
  - [TomSecretsCertificateKeyType](#tomsecretscertificatekeytype)
  - [TomSecretsCertificateException](#tomsecretscertificateexception)
  - [TomSecretsCertificateInfo](#tomsecretscertificateinfo)
  - [TomSecretsCertificateAlgorithm](#tomsecretscertificatealgorithm)
  - [TomSecretsGeneratedCertificate](#tomsecretsgeneratedcertificate)
  - [TomSecretsPgpKeyException](#tomsecretspgpkeyexception)
  - [TomSecretsPgpKeyInfo](#tomsecretspgpkeyinfo)
  - [TomSecretsPgpKeyAlgorithm](#tomsecretspgpkeyalgorithm)
  - [TomSecretsGeneratedPgpKey](#tomsecretsgeneratedpgpkey)
  - [TomSecretsGenerationKind](#tomsecretsgenerationkind)
  - [TomSecretsGenerationException](#tomsecretsgenerationexception)
  - [TomSecretsGenerationSpec](#tomsecretsgenerationspec)
  - [TomSecretsPublicPart](#tomsecretspublicpart)
  - [TomSecretsGeneratedMaterial](#tomsecretsgeneratedmaterial)
  - [TomSecretsGenerationTarget](#tomsecretsgenerationtarget)
  - [TomSecretsGenerationWrite](#tomsecretsgenerationwrite)
  - [TomSecretsRequestedFieldKind](#tomsecretsrequestedfieldkind)
  - [TomSecretsRequestedField](#tomsecretsrequestedfield)
  - [TomSecretsEntryRequest](#tomsecretsentryrequest)
  - [TomSecretsRequestWrite](#tomsecretsrequestwrite)
  - [TomSecretsPendingEntry](#tomsecretspendingentry)
  - [TomSecretsKeeAgentSettings](#tomsecretskeeagentsettings)
  - [TomSecretsSshAgentServing](#tomsecretssshagentserving)
  - [TomSecretsSshPrivateKey](#tomsecretssshprivatekey)
  - [TomSecretsSshKeyException](#tomsecretssshkeyexception)
  - [TomSecretsSshAgentConnection](#tomsecretssshagentconnection)
  - [TomSecretsSshAgentMessage](#tomsecretssshagentmessage)
  - [TomSecretsSshGrantSecret](#tomsecretssshgrantsecret)
  - [TomSecretsCharacterClass](#tomsecretscharacterclass)
  - [TomSecretsPasswordPolicy](#tomsecretspasswordpolicy)
  - [TomSecretsPasswordGenerator](#tomsecretspasswordgenerator)
  - [TomSecretsVaultFields](#tomsecretsvaultfields)
  - [TomSecretsVaultKeys](#tomsecretsvaultkeys)
  - [TomSecretsPrimaryVaults](#tomsecretsprimaryvaults)
  - [TomSecretsPrimaryNextKeys](#tomsecretsprimarynextkeys)
  - [TomSecretsHealthIssue](#tomsecretshealthissue)
  - [TomSecretsHealthPolicy](#tomsecretshealthpolicy)
  - [TomSecretsPasswordStrength](#tomsecretspasswordstrength)
  - [TomSecretsKeyStrength](#tomsecretskeystrength)
  - [TomSecretsHealthEntry](#tomsecretshealthentry)
  - [TomSecretsHealthFinding](#tomsecretshealthfinding)
  - [TomSecretsHealthReport](#tomsecretshealthreport)
  - [TomSecretsBreachCheck](#tomsecretsbreachcheck)
  - [TomSecretsBreachCheckException](#tomsecretsbreachcheckexception)
  - [TomSecretsAutoTypeKey](#tomsecretsautotypekey)
  - [TomSecretsAutoTypeModifier](#tomsecretsautotypemodifier)
  - [TomSecretsAutoTypeAction](#tomsecretsautotypeaction)
  - [TomSecretsAutoTypeText](#tomsecretsautotypetext)
  - [TomSecretsAutoTypeKeyPress](#tomsecretsautotypekeypress)
  - [TomSecretsAutoTypeDelay](#tomsecretsautotypedelay)
  - [TomSecretsAutoTypeKeyDelay](#tomsecretsautotypekeydelay)
  - [TomSecretsAutoTypeException](#tomsecretsautotypeexception)
  - [TomSecretsAutoTypeCandidate](#tomsecretsautotypecandidate)
  - [TomSecretsKdf](#tomsecretskdf)
  - [TomSecretsSecretAge](#tomsecretssecretage)
  - [TomSecretsProfileDelivery](#tomsecretsprofiledelivery)
  - [TomSecretsProfileVariable](#tomsecretsprofilevariable)
  - [TomSecretsProfileDimension](#tomsecretsprofiledimension)
  - [TomSecretsEnvProfile](#tomsecretsenvprofile)
  - [TomSecretsPlannedVariable](#tomsecretsplannedvariable)
  - [TomSecretsProfilePlan](#tomsecretsprofileplan)
- [Global Functions and Constants](#global-functions-and-constants)

---

## Overview

The vaults and resolution module covers what a vault is to the product and how a
secret reference resolves: the shared configuration `tsm.config` with its
dimensions and stores, vault locators (`file:`, `github:`, `git:`), the metadata
entry `.tom-secrets`, the product's conventions on standard KDBX fields (flat
key, entry type, attachments, passkey fields), new vaults keyed through
Argon2id, stores indexed with their overlays, the resolver with its rank vectors
and its explanation, TOTP codes in the three KDBX conventions, the password
generator, the health report with its breach check, the maximum age of system
secrets, auto-type's sequences and window matching, and the primary vault's list
of further vaults.

Source files: `lib/src/config.dart`, `lib/src/locator.dart`,
`lib/src/metadata.dart`, `lib/src/mapping.dart`, `lib/src/new_vault.dart`,
`lib/src/store.dart`, `lib/src/resolution.dart`, `lib/src/totp.dart`,
`lib/src/password_generator.dart`, `lib/src/primary.dart`,
`lib/src/url_match.dart`, `lib/src/ssh_key.dart`,
`lib/src/ssh_private_key.dart`, `lib/src/ssh_agent.dart`,
`lib/src/bcrypt_pbkdf.dart`, `lib/src/health.dart`, `lib/src/auto_type.dart`,
`lib/src/kdf_policy.dart`, `lib/src/secret_age.dart`.

---

## Class Hierarchy

```text
Object
├── TomSecretsConfigException
├── TomSecretsDimension
├── TomSecretsStoreLocation
│   ├── TomSecretsLocalLocation
│   ├── TomSecretsGitHubLocation
├── TomSecretsStoreSpec
├── TomSecretsConfig
├── TomSecretsLocatorException
├── TomSecretsVaultLocator
│   ├── TomSecretsFileLocator
│   ├── TomSecretsGitHubLocator
│   ├── TomSecretsGitLocator
├── TomSecretsMetadataFields
├── TomSecretsVaultKind (enum)
├── TomSecretsDevelopmentRelaxation (enum)
├── TomSecretsMetadataException
├── TomSecretsMetadata
├── TomSecretsEntryFields
├── TomSecretsEntryType (enum)
├── TomSecretsFieldValue
├── TomSecretsIndexedEntry
├── TomSecretsStore
├── TomSecretsResolveException
├── TomSecretsMachine
├── TomSecretsRankedCandidate
├── TomSecretsResolution
├── TomSecretsExplainedCandidate
├── TomSecretsExplainOutcome (enum)
├── TomSecretsExplanation
├── TomSecretsResolver
├── TomSecretsTotpFields
├── TomSecretsTotpAlgorithm (enum)
├── TomSecretsTotp
├── TomSecretsTotpMigration
├── TomSecretsCharacterClass (enum)
├── TomSecretsPasswordPolicy
├── TomSecretsPasswordGenerator
├── TomSecretsVaultFields
├── TomSecretsVaultKeys
├── TomSecretsPrimaryVaults
├── TomSecretsPrimaryNextKeys
├── TomSecretsHealthIssue (enum)
├── TomSecretsHealthPolicy
├── TomSecretsPasswordStrength
├── TomSecretsKeyStrength
├── TomSecretsHealthEntry
├── TomSecretsHealthFinding
├── TomSecretsHealthReport
├── TomSecretsBreachCheck
├── TomSecretsBreachCheckException
├── TomSecretsAutoTypeKey (enum)
├── TomSecretsAutoTypeModifier (enum)
├── TomSecretsAutoTypeAction
│   ├── TomSecretsAutoTypeText
│   ├── TomSecretsAutoTypeKeyPress
│   ├── TomSecretsAutoTypeDelay
│   └── TomSecretsAutoTypeKeyDelay
├── TomSecretsAutoTypeException
├── TomSecretsAutoTypeCandidate
├── TomSecretsKdf
├── TomSecretsSecretAge
├── TomSecretsProfileDelivery (enum)
├── TomSecretsProfileVariable
├── TomSecretsProfileDimension
├── TomSecretsEnvProfile
├── TomSecretsPlannedVariable
└── TomSecretsProfilePlan
```

---

## Types

### TomSecretsConfigException

A configuration that cannot be read.

**Kind:** `final class` · **Implements:** `Exception`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsConfigException(message)` | — | A configuration problem described by `message`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `message` | `String` | What is wrong. |

---

### TomSecretsDimension

One dimension of the configuration.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsDimension(name, {defaultValue, fallbackToDefault})` | const | A dimension `name`, with an optional configured `defaultValue` and the `fallbackToDefault` switch (off unless set). |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `name` | `String` | The dimension's name. |
| `defaultValue` | `String?` | The configured default, used on a machine that sets no value; null when there is none. |
| `fallbackToDefault` | `bool` | Whether an entry bound `<name>:default` also serves a request naming another value, ranked below an entry bound to that value. |
| `isBuiltIn` | `bool` | Whether this is `host`, `platform` or `env`. |

---

### TomSecretsStoreLocation

Where a store's file is kept.

**Kind:** `sealed class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsStoreLocation()` | const | Creates the base of the subtypes. |

---

### TomSecretsLocalLocation

A file on the local disk.

**Kind:** `final class` · **Extends:** `TomSecretsStoreLocation`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsLocalLocation(path)` | const | The file at `path`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `path` | `String` | The file's path. |

---

### TomSecretsGitHubLocation

A file in a GitHub repository.

**Kind:** `final class` · **Extends:** `TomSecretsStoreLocation`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsGitHubLocation(repository, path)` | const | The file `path` in `repository` (`owner/name`). |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `repository` | `String` | `owner/name`. |
| `path` | `String` | The file's path in the repository. |

---

### TomSecretsStoreSpec

One store of an environment: its name and where its file is.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsStoreSpec(name, location)` | const | The store `name` at `location`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `name` | `String` | The store name. |
| `location` | `TomSecretsStoreLocation` | Where its file is. |

---

### TomSecretsConfig

The shared configuration. `dimensions` lists the dimensions in priority order.
The built-in dimensions the list leaves out come first, in the default order
`host`, `platform`, `env`, then the listed ones: a list that only sets `env`'s
default or fallback keeps the default order, and a declared `region` ranks below
the built-ins. Without a list the order is `host`, `platform`, `env`.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsConfig({dimensions, stores})` | — | A configuration of `dimensions` (priority order) and `stores` (by environment). |
| `TomSecretsConfig.builtIn()` | factory | The configuration of a vault without `tsm.config`: the built-ins in their default order, no defaults, no fallback, no stores. |
| `TomSecretsConfig.parse(yaml)` | factory | Reads the YAML of `tsm.config`: |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `dimensions` | `List<TomSecretsDimension>` | The dimensions in priority order (built-ins included). |
| `stores` | `Map<String, List<TomSecretsStoreSpec>>` | The stores of each environment. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `dimension(name)` | `TomSecretsDimension?` | The dimension `name`, or null when it is not declared. |
| `toYaml()` | `String` | This configuration as `tsm.config` YAML (what `TomSecretsConfig.parse` reads back). |

---

### TomSecretsLocatorException

A locator that cannot be read.

**Kind:** `final class` · **Implements:** `Exception`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsLocatorException(message)` | — | A locator problem described by `message`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `message` | `String` | What is wrong. |

---

### TomSecretsVaultLocator

Where a vault is.

**Kind:** `sealed class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsVaultLocator()` | const | Creates the base of the subtypes. |
| `TomSecretsVaultLocator.parse(text)` | factory | Reads `text`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `text` | `String` | The locator as written. |
| `fileName` | `String` | The vault file's name (`fleet.kdbx`). |
| `vaultIdentity` | `String` | The vault's identity: the locator without a branch, so a key kept for the vault holds whichever branch is read. |
| `repositoryIdentity` | `String` | The identity of the repository the vault is in: its GitHub repository, or for a `file:` vault its folder. The outer layer's repository key belongs to it. |
| `keyFileHandle` | `String` | The device keychain's handle of the vault's key file. |
| `repositoryKeyHandle` | `String` | The device keychain's handle of the repository key of the vault's repository. |

---

### TomSecretsFileLocator

A KDBX file on this device.

**Kind:** `final class` · **Extends:** `TomSecretsVaultLocator`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsFileLocator(path)` | const | The file at `path`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `path` | `String` | The absolute path. |
| `text` | `String` | The locator as written. |
| `fileName` | `String` | The vault file's name (`fleet.kdbx`). |
| `repositoryIdentity` | `String` | The identity of the repository the vault is in: its GitHub repository, or for a `file:` vault its folder. The outer layer's repository key belongs to it. |

---

### TomSecretsGitHubLocator

A KDBX file in a private GitHub repository, read and written through the REST
API.

**Kind:** `final class` · **Extends:** `TomSecretsVaultLocator`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsGitHubLocator({owner, repository, path, branch})` | const | The file `path` in `owner`/`repository` on `branch` (null: the default branch). |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `owner` | `String` | The repository's owner. |
| `repository` | `String` | The repository's name. |
| `branch` | `String?` | The branch, or null for the default branch. |
| `path` | `String` | The file's path in the repository. |
| `text` | `String` | The locator as written. |
| `fileName` | `String` | The vault file's name (`fleet.kdbx`). |
| `vaultIdentity` | `String` | The vault's identity: the locator without a branch, so a key kept for the vault holds whichever branch is read. |
| `repositoryIdentity` | `String` | The identity of the repository the vault is in: its GitHub repository, or for a `file:` vault its folder. The outer layer's repository key belongs to it. |
| `repositorySlug` | `String` | `owner/repository`. |
| `tokenHandle` | `String` | The handle of the repository's GitHub token in the device keychain (`TomSecretStore`): one token per repository. |
| `tokenExpiryHandle` | `String` | The keychain handle of the expiry recorded with that token. |

---

### TomSecretsGitLocator

A KDBX file on another git server over smart HTTP; recognised, not advertised in
phase A.

**Kind:** `final class` · **Extends:** `TomSecretsVaultLocator`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsGitLocator(text)` | const | The locator `text`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `text` | `String` | The locator as written. |
| `fileName` | `String` | The vault file's name (`fleet.kdbx`). |
| `repositoryIdentity` | `String` | The identity of the repository the vault is in: its GitHub repository, or for a `file:` vault its folder. The outer layer's repository key belongs to it. |

---

### TomSecretsTsmLocator

**[D]** A vault on a tsm server (protocol.md 6.16, 6.17): its blobs and write
records kept by the server, read and written through the store API by a device
listed for it.

**Kind:** `final class` · **Extends:** `TomSecretsVaultLocator`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsTsmLocator({required address, required client, required realm, required path, tunnel, e2e, server})` | const | The vault `path` of `client`'s realm `realm` on the server at `address` (its origin); through a tunnel (`tunnel`) `address` is the relay and `server` the server's id; behind a third-party tunnel (`e2e`) `address` is the server's public address, reached end to end through `/v1/e2e` there. |
| `TomSecretsTsmLocator.parse(text)` | factory | Reads `tsm:https://<host>[:<port>]/<client>/<realm>/<vault-path>`, `tsm:tunnel+https://<relay>/<server>/<client>/<realm>/<vault-path>` or `tsm:e2e+https://<host>[:<port>]/<client>/<realm>/<vault-path>`. |
| `address` | `Uri` | The server's origin (`https://<host>[:<port>]`), or through a tunnel the relay's. |
| `tunnel` | `bool` | Whether the server is reached through its tunnel at `address`. |
| `e2e` | `bool` | Whether the server is behind a third-party tunnel at `address` and reached end to end through `/v1/e2e` there (R4). |
| `server` | `String?` | Through a tunnel, the server's id (its identity key's fingerprint). |
| `client` | `String` | The client's id. |
| `realm` | `String` | The realm's id. |
| `path` | `String` | The vault's path in the realm (`primary.kdbx`, `team/web.kdbx.tsmx`). |
| `serverAddress` | `String` | The server's address as the store and the pins name it: the origin, `tunnel+https://<relay>/<server>`, or `e2e+https://<host>`. |
| `withPath(path)` | `TomSecretsTsmLocator` | The same vault at another `path` of the realm. |
| `text` / `fileName` / `repositoryIdentity` | `String` | As `TomSecretsVaultLocator`: `tsm:<serverAddress>/<client>/<realm>/<path>`, the path's last segment, and `tsm:<serverAddress>/<client>/<realm>` (the realm). |

---

### TomSecretsMetadataFields

The field names of the metadata entry.

**Kind:** `abstract final class`

#### Static Properties

| Property | Type | Description |
| --- | --- | --- |
| `format` | `KdbxKey` | The metadata format. |
| `store` | `KdbxKey` | The suggested store name. |
| `kind` | `KdbxKey` | `personal`, `shared`, `system` or `development`. |
| `development` | `KdbxKey` | `tsm.development`: the checks a development vault relaxes, by id, comma-separated; absent: the defaults; `none`: none. |
| `purpose` | `KdbxKey` | Free text shown in the app. |
| `dimensions` | `KdbxKey` | The file binding, `env=prod;region=eu`. |
| `config` | `KdbxKey` | The shared configuration (primary vault only). |
| `keysDue` | `KdbxKey` | When this vault's own key file and repository key are due for rotation (ISO 8601). Read for the primary; a further vault's date is the Expires of its entry in the primary. |
| `sshConfirm` | `KdbxKey` | `tsm.ssh-confirm`: `true` when every ssh-agent signature with a key of this vault is confirmed. |
| `githubAppClientId` | `KdbxKey` | `tsm.github-app-client-id`: the client id of the user's GitHub App (primary only); every device signs in with it. |
| `mailboxRelay` | `KdbxKey` | **[C]** `tsm.mailbox-relay`: the relay whose mailbox the shared vault's members use; absent: the vault's own repository's inbox folders. |

---

### TomSecretsVaultKind

What a vault is for.

**Kind:** `enum`

#### Values

| Value | Description |
| --- | --- |
| `personal` | A person's own secrets (the default). |
| `shared` | Shared between people. |
| `system` | System secrets for processes. |
| `development` | Secrets of a development setup, served under the relaxed checks its metadata names (`TomSecretsMetadata.relaxations`); a request that also names a secret of another kind is decided strictly. |

---

### TomSecretsDevelopmentRelaxation

A check a `development` vault relaxes for its secrets (protocol.md 7.1, 7.3),
switched on or off per vault.

**Kind:** `enum`

#### Values

| Value | Description |
| --- | --- |
| `injectionVariables` | `injection-variables`: a program started with an injection variable is served (default). |
| `folderPin` | `folder-pin`: a pinned grant pins the program file only, not its folder (default). |
| `pins` | `pins`: a lasting grant is written without a pin unless the answer asks for one. |
| `tsmRunCommand` | `tsm-run-command`: a `tsm run` grant does not pin the command it starts. |
| `prompts` | `prompts`: prompts wait at least 10 minutes and are not rate limited. |
| `folderDecision` | `folder-decision`: the prompt preselects "Always for this folder". |

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `id` | `String` | The id written in `tsm.development` and on the wire. |
| `defaults` | `Set<TomSecretsDevelopmentRelaxation>` | static const: `injectionVariables` and `folderPin`. |
| `of(id)` | `TomSecretsDevelopmentRelaxation?` | static: the relaxation of `id`, or null for an unknown id (never relaxed). |
| `parse(text)` | `Set<TomSecretsDevelopmentRelaxation>` | static: the relaxations of `tsm.development` (absent: the defaults; `none`: none). |
| `write(relaxations)` | `String` | static: as `tsm.development` is written (`none` for none). |

---

### TomSecretsMetadataException

Metadata that cannot be read.

**Kind:** `final class` · **Implements:** `Exception`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsMetadataException(message)` | — | A metadata problem described by `message`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `message` | `String` | What is wrong. |

---

### TomSecretsMetadata

The content of a metadata entry.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsMetadata({format, store, kind, purpose, binding, configYaml, keysDue, sshConfirm = false, githubAppClientId, mailboxRelay, development})` | — | Metadata with these members. |
| `TomSecretsMetadata.absent()` | factory | The metadata of a file without a metadata entry: no binding, kind `personal`, the store name from the file name. |
| `TomSecretsMetadata.read(file)` | factory | The metadata entry of `file` (`.tom-secrets` in the root group), or `TomSecretsMetadata.absent` when it has none. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `format` | `int` | The metadata format. |
| `store` | `String?` | The suggested store name, or null. |
| `kind` | `TomSecretsVaultKind` | What the vault is for. |
| `purpose` | `String?` | Free text, or null. |
| `binding` | `Map<String, String>` | The file binding: every entry of the file carries these bindings. |
| `configYaml` | `String?` | `tsm.config` as written, or null (only the primary vault has one). |
| `keysDue` | `DateTime?` | When the vault's own key file and repository key are due for rotation (`tsm.keys-due`), or null. The primary's is reminded of; a further vault's date is the Expires of its entry in the primary. |
| `sshConfirm` | `bool` | Whether the ssh-agent confirms every signature with a key of this vault (`tsm.ssh-confirm`). |
| `githubAppClientId` | `String?` | The client id of the user's GitHub App (`tsm.github-app-client-id`), or null. |
| `mailboxRelay` | `TomSecretsRelayId?` | **[C]** The relay whose mailbox the shared vault's members use (`tsm.mailbox-relay`), or null for the vault's own repository. |
| `development` | `Set<TomSecretsDevelopmentRelaxation>?` | The relaxations `tsm.development` names, or null when absent. |
| `relaxations` | `Set<TomSecretsDevelopmentRelaxation>` | The checks relaxed for this vault's secrets: a development vault's (the defaults when absent), none for any other kind. |
| `config` | `TomSecretsConfig?` | The shared configuration of `tsm.config`, or null when absent. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `writeTo(file)` | `void` | Writes this metadata into `file`'s metadata entry, creating it when the file has none. |
| `copyWith({store, kind, purpose, binding, configYaml, keysDue, sshConfirm, githubAppClientId, clearGithubAppClientId, mailboxRelay, clearMailboxRelay, development})` | `TomSecretsMetadata` | This metadata with the members given replaced. |

---

### TomSecretsEntryFields

The field names the product reserves (`tsm.` prefix) and the foreign conventions
it reads.

**Kind:** `abstract final class`

#### Static Properties

| Property | Type | Description |
| --- | --- | --- |
| `key` | `KdbxKey` | The flat key, a dotted name (`telegram.bot_token`). |
| `type` | `KdbxKey` | The entry type. |
| `reservedPrefix` | `String` | The prefix of the product's reserved names. |
| `importPrefix` | `String` | The prefix of an import origin, `tsm.import.<source>.id`. |
| `passkeyPrefix` | `String` | The passkey fields KeePassXC writes; never served on the client endpoint. |
| `extraUrlPrefix` | `String` | The extra URL fields for autofill. |
| `urlMatch` | `KdbxKey` | How the entry's URLs match a web page: `domain` (the default), `host`, `exact` or `never`. |
| `totp` | `String` | The virtual field: the current TOTP code. |
| `attachmentPrefix` | `String` | The prefix of an attachment field, `attachment:<name>`. |

#### Static Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `importId(source)` | `KdbxKey` | The import origin field of `source` (`tsm.import.1password.id`). |

---

### TomSecretsEntryType

What kind of secret an entry holds (`tsm.type`).

**Kind:** `enum`

#### Values

| Value | Description |
| --- | --- |
| `login` | A login (the default). |
| `apiToken` | An API token in `Password`, with Expires and the service in `URL`. |
| `note` | A note. |
| `sshKey` | An SSH key (phase B). |
| `certificate` | A certificate (phase C). |
| `pgpKey` | A PGP key (phase C). |
| `memberKey` | `member-key`: the user's member key, a hybrid `age` identity, in the primary vault's `tsm.sharing` group (phase C). |
| `member` | `member`: another person's public `age` key in the directory of members (phase C). |
| `envProfile` | **[D]** `env-profile`: an environment profile (protocol.md 5.9). |
| `config` | **[D]** `config`: configuration shared like a secret but not secret (a publisher profile), plain fields only; `config.get` reads it without a prompt (protocol.md 5.13). |

#### Static Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `of(value)` | `TomSecretsEntryType` | The type of a `tsm.type` value; absent or unknown is `login`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `wireName` | `String` | The value of `tsm.type`. |

---

### TomSecretsFieldValue

The value of one field of an entry: text (a string field, the TOTP code) or
bytes (an attachment), held as a `TomProtectedValue` (masked, read through
`withBytes`). `dispose` zeroes it.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsFieldValue.text(text, {isProtected})` | — | A text value. The `String` handed in is the caller's to drop. |
| `TomSecretsFieldValue.utf8Bytes(bytes, {isProtected})` | — | A text value from its UTF-8 `bytes`, which are consumed (zeroed). |
| `TomSecretsFieldValue.bytes(bytes, {isProtected})` | — | A binary value; `bytes` are consumed (zeroed): pass a copy of bytes that must stay. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `isText` | `bool` | Whether the value is text (sent as `utf8`); otherwise bytes (`base64`). |
| `isProtected` | `bool` | Whether the file keeps it protected (in-memory protection). |
| `length` | `int` | The number of bytes (a text's UTF-8). |
| `bytes` | `Uint8List` | A copy of the value's bytes (a text's UTF-8); the caller zeroes it. |
| `text` | `String` | The text of a text value, as a `String` that cannot be wiped: prefer `withBytes` where bytes do. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `withBytes<T>(use)` | `T` | Calls `use` with the value's bytes (a text's UTF-8) and zeroes them when it returns: the way to read a value without leaving a copy behind. |
| `dispose()` | `void` | Zeroes the value; reading it afterwards throws a `StateError`. |

---

### TomSecretsIndexedEntry

One entry of a store as resolution sees it.

**Kind:** `final class`

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `store` | `String` | The store's name. |
| `entry` | `KdbxEntry` | The KDBX entry. |
| `path` | `List<String>` | The logical path: the groups below the root group without the overlay groups, then the title. |
| `bindings` | `Map<String, String>` | Every binding the entry carries: the file binding and its overlays. |
| `overlayBindings` | `Map<String, String>` | The bindings of its overlay groups alone. |
| `key` | `String?` | Its flat key (`tsm.key`), or null. |
| `isOverlay` | `bool` | Whether it sits in overlay groups. |
| `uuid` | `String` | The entry's UUID as 32 lower-case hex digits. |
| `pathText` | `String` | The logical path as one text, segments joined with `/` (unescaped). |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `hasPath(other)` | `bool` | Whether this entry's logical path is `other`. |

---

### TomSecretsStore

A store: a KDBX file under its store name, with its metadata and index.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsStore.fromFile(file, {name, fileName})` | factory | The store `file` under `name` (the machine's configuration), else its metadata's `tsm.store`, else `fileName` without `.kdbx` (and without the outer layer's `.kdbx.tsmx`). |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `name` | `String` | The store name. |
| `file` | `KdbxFile` | The open file. |
| `metadata` | `TomSecretsMetadata` | Its metadata entry. |
| `entries` | `List<TomSecretsIndexedEntry>` | Every entry resolution may reach (not the recycle bin, the metadata entry, the grants group, nor an invalid overlay). |
| `warnings` | `List<String>` | What the index skipped and why, for the service's log. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `reindex()` | `void` | Builds the index again (after the file changed). |

---

### TomSecretsResolveException

A reference that does not resolve: `not_found`, `ambiguous`, `malformed` or
`denied`, with the protocol's `details` (never a value).

**Kind:** `final class` · **Implements:** `Exception`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsResolveException(kind, message, {details})` | — | A failure of `kind` with `message` and `details`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `kind` | `TomSecretsErrorKind` | The protocol's error kind. |
| `message` | `String` | For people. |
| `details` | `Map<String, Object?>` | `reason`, `dimensions`, `candidates`, `entry`, `field`. |
| `reason` | `String?` | `details['reason']`, when there is one. |

---

### TomSecretsMachine

The machine a request is resolved for: its current value per dimension.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsMachine({host, platform, values})` | const | A machine `host` on `platform` with the `values` of `env` and the other declared dimensions (unset ones absent). |
| `TomSecretsMachine.current({host, values})` | factory | This machine: its short host name in lower case (unless `host` overrides it), its OS as `platform`, and `values`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `host` | `String` | The `host` dimension's value. |
| `platform` | `String` | The `platform` dimension's value. |
| `values` | `Map<String, String>` | The values of `env` and the declared dimensions. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `valueOf(dimension)` | `String?` | The machine's value of `dimension`, or null when unset. |

---

### TomSecretsRankedCandidate

One kept candidate with its rank vector (one rank per dimension, in priority
order: 2 bound to the request's value, 1 bound to `default` and kept by the
fallback, 0 unbound).

**Kind:** `final class`

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `entry` | `TomSecretsIndexedEntry` | The candidate. |
| `vector` | `List<int>` | Its ranks, in priority order. |

---

### TomSecretsResolution

A resolved reference: the winning entry and the field's value.

**Kind:** `final class`

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `entry` | `TomSecretsIndexedEntry` | The winner. |
| `field` | `String` | The field read. |
| `value` | `TomSecretsFieldValue` | The field's value. |
| `requestValues` | `Map<String, String>` | The request's value per dimension. |
| `ranked` | `List<TomSecretsRankedCandidate>` | Every kept candidate, best first. |
| `bound` | `Map<String, String>` | The winner's bindings (`value.bound`). |
| `modified` | `DateTime?` | When the winner last changed. |
| `expires` | `DateTime?` | When the winner expires, when its Expires flag is set. |
| `type` | `TomSecretsEntryType` | The winner's type. |

---

### TomSecretsExplainedCandidate

One candidate of an explained request (step 1) and what step 2 did with it: kept
with its rank vector, or dropped by one of its bindings.

**Kind:** `final class`

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `entry` | `TomSecretsIndexedEntry` | The candidate. |
| `vector` | `List<int>?` | Its ranks in priority order (2 bound to the request's value, 1 bound to `default` and kept by the fallback, 0 unbound), or null when it was dropped. |
| `dropDimension` | `String?` | The dimension whose binding dropped it, or null when kept. |
| `dropBound` | `String?` | The value it is bound to on `dropDimension`, or null when kept. |
| `kept` | `bool` | Whether it was kept. |

---

### TomSecretsExplainOutcome

How an explained request ends (step 3).

**Kind:** `enum`

#### Values

| Value | Description |
| --- | --- |
| `resolved` | One candidate ranks best: it serves the request. |
| `ambiguous` | Several candidates rank equal: the request is refused. |
| `notFound` | No candidate is kept: the request finds nothing. |

---

### TomSecretsExplanation

A request explained step by step (`TomSecretsResolver.explain`): the request's
values, every candidate kept (best first) or dropped (in the order found), and
the outcome with its winner or the tied candidates.

**Kind:** `final class`

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `requestValues` | `Map<String, String>` | The request's value per dimension, in priority order. |
| `candidates` | `List<TomSecretsExplainedCandidate>` | Every candidate: the kept ones best first, then the dropped ones. |
| `outcome` | `TomSecretsExplainOutcome` | How the request ends. |
| `kept` | `List<TomSecretsExplainedCandidate>` | The kept candidates, best first. |
| `dropped` | `List<TomSecretsExplainedCandidate>` | The dropped candidates. |
| `winner` | `TomSecretsIndexedEntry?` | The winner when `outcome` is resolved, else null. |
| `tied` | `List<TomSecretsIndexedEntry>` | The candidates ranking equal best when `outcome` is ambiguous. |

---

### TomSecretsResolver

Resolves references over `stores` under `config` for `machine`.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsResolver({stores, config, machine})` | — | A resolver. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `stores` | `List<TomSecretsStore>` | The stores served. |
| `config` | `TomSecretsConfig` | The shared configuration. |
| `machine` | `TomSecretsMachine` | The machine. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `resolve(reference, {dimensions, field, now})` | `TomSecretsResolution` | Resolves `reference` with the call's `dimensions` and `field` (the field when the reference names none); `now` is the time of a `totp` code. |
| `explain(reference, {dimensions})` | `TomSecretsExplanation` | Explains `reference` with the call's `dimensions` the way `resolve` ranks it, without reading a field: the request's values, every candidate (step 1) kept with its rank vector or dropped by the binding that drops it (step 2), and the outcome (step 3). |
| `requestValues(parsed, call)` | `Map<String, String>` | The request's value of every declared dimension: a binding in the brackets, else one passed beside the reference (`call`), else the machine's value, else the configured default, else `default`. |

---

### TomSecretsTotpFields

The TOTP field names.

**Kind:** `abstract final class`

#### Static Properties

| Property | Type | Description |
| --- | --- | --- |
| `otp` | `KdbxKey` | KeePassXC's `otpauth://` URI. |
| `otpAuth` | `KdbxKey` | AuthPass's `otpauth://` URI. |
| `secretBase32` | `KdbxKey` | KeePass's base32 secret. |
| `secretText` | `KdbxKey` | KeePass's secret as UTF-8 text (`TimeOtp-Secret`). |
| `secretHex` | `KdbxKey` | KeePass's hex secret (`TimeOtp-Secret-Hex`). |
| `secretBase64` | `KdbxKey` | KeePass's base64 secret (`TimeOtp-Secret-Base64`). |
| `length` | `KdbxKey` | KeePass's code length. |
| `period` | `KdbxKey` | KeePass's period in seconds. |
| `algorithm` | `KdbxKey` | KeePass's algorithm: `HMAC-SHA-1`, `HMAC-SHA-256`, `HMAC-SHA-512`. |
| `all` | `List<KdbxKey>` | Every TOTP field: what `TomSecretsTotp.writeTo` replaces and an editor leaves to the TOTP section. |

---

### TomSecretsTotpAlgorithm

The hash a TOTP code is made with.

**Kind:** `enum`

#### Values

| Value | Description |
| --- | --- |
| `sha1` | HMAC-SHA-1 (the default). |
| `sha256` | HMAC-SHA-256. |
| `sha512` | HMAC-SHA-512. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `uriName` | `String` | The name in an `otpauth://` URI. |
| `keepassName` | `String` | The name in `TimeOtp-Algorithm`. |

---

### TomSecretsTotp

A TOTP secret with its parameters.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsTotp(secret, {digits, period, algorithm, issuer, account})` | — | A TOTP of `secret` (raw bytes). |

#### Static Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `fromEntry(entry)` | `TomSecretsTotp?` | The TOTP of `entry`, read in the order `otp`, `OTPAuth`, `TimeOtp-*`; null when it has none that reads. KeePass's secret is read as KeePass 2.47 reads it: the first of `TimeOtp-Secret` (UTF-8), `-Hex`, `-Base32` and `-Base64` the entry holds. |
| `parse(text)` | `TomSecretsTotp?` | The TOTP a user set up from `text`: an `otpauth://totp/` URI, an `otpauth-migration://` export holding one TOTP account, a secret marked `hex:`, a base32 secret, or a hex secret. Null for empty text; a text both base32 and hex is base32. Throws a `FormatException` saying what the text is otherwise. |
| `tryParseUri(text)` | `TomSecretsTotp?` | The TOTP of an `otpauth://totp/...` URI, or null. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `secret` | `Uint8List` | The secret's bytes. |
| `digits` | `int` | The code length. |
| `period` | `int` | The period in seconds. |
| `algorithm` | `TomSecretsTotpAlgorithm` | The hash. |
| `issuer` | `String?` | The issuer and the account label (from the URI), or null. |
| `account` | `String?` | The account label, or null. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `code(time)` | `String` | The code at `time` (RFC 6238). |
| `toUri()` | `String` | The `otpauth://` URI of this TOTP. |
| `writeTo(entry)` | `void` | Writes the three conventions together, so KeePassXC, KeePass, AuthPass and the product show the same code. The secret is protected. KeePass's other secret fields (UTF-8, hex, base64) are removed. |

---

### TomSecretsTotpMigration

Google Authenticator's export (`otpauth-migration://offline?data=…`): a protobuf
`MigrationPayload` of accounts. Only its TOTP accounts are read; counter-based
(HOTP) ones and MD5 are counted in `skipped`.

**Kind:** `final class`

#### Static Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `tryParse(text)` | `TomSecretsTotpMigration?` | The export `text` reads as, or null when it is no `otpauth-migration://` URI with a readable payload. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `totps` | `List<TomSecretsTotp>` | The TOTP accounts, in the export's order. |
| `skipped` | `int` | The accounts it holds that are not read (HOTP, MD5, unreadable). |
| `single` | `TomSecretsTotp` | The one TOTP account of the export, which an editor takes; a `FormatException` names what it holds otherwise. |

---

### TomSecretsUrlMatchRule

How an entry's URLs match a page: the entry field `tsm.urlMatch` (part-browser).

| Value | Meaning |
| --- | --- |
| `domain` | The registrable domain (the default, also for an unknown value) |
| `host` | The exact host, any path |
| `exact` | Scheme, host, port and a path prefix |
| `never` | Never offered |

| Static Method | Return Type | Description |
| --- | --- | --- |
| `of(String? value)` | `TomSecretsUrlMatchRule` | The rule a `tsm.urlMatch` value names; absent or unknown is `domain` |

---

### TomSecretsUrlMatchLevel

How closely an entry matches: `exactHost` before `domain`.

---

### TomSecretsSiteUrl

A web URL as matching reads it: `http` or `https`, the host lower-case with
non-ASCII labels as punycode, the port (null when the scheme's default) and the
path (`/` at least); a text without a scheme is read as `https`.

| Member | Type | Description |
| --- | --- | --- |
| `parse(String text)` (static) | `TomSecretsSiteUrl?` | The URL normalised, or null when it is not a web URL (`androidapp://`, `mailto:`, no host) |
| `scheme`, `host`, `port`, `path` | `String`, `String`, `int?`, `String` | The parts |
| `isAddressOrLocalhost` | `bool` | An IP address or `localhost`: matches by host and port exactly |
| `registrableDomain` | `String?` | The registrable domain after the Public Suffix List, or null |

---

### TomSecretsLoginMatch

A login entry matching a page: `entry` (`TomSecretsIndexedEntry`), `matchedUrl`
(the entry URL that matched, as written), `level`, and `title`, `userName`,
`hasTotp`, `lastUsed` (its last access, else its last change).

---

### TomSecretsSshKeyFormat

How a private key file is written: `openssh` (`openssh-key-v1`), `pkcs1` (`RSA
PRIVATE KEY`), `sec1` (`EC PRIVATE KEY`), `pkcs8`, `pkcs8Encrypted`, `dsa`.

---

### TomSecretsSshKeyInfo

What a private key file says about its key, read without its passphrase.

| Member | Type | Description |
| --- | --- | --- |
| `parse(List<int> bytes)` (static) | `TomSecretsSshKeyInfo?` | The key in a private key file, or null when it holds none |
| `format` | `TomSecretsSshKeyFormat` | How the file is written |
| `encrypted` | `bool` | Whether the key is encrypted under a passphrase (the entry's `Password`) |
| `keyType` | `String?` | `ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256`, ...; null when the file does not say it without its passphrase |
| `publicKeyBlob` | `Uint8List?` | The public key in SSH's wire form: from an OpenSSH file (encrypted or not), an unencrypted PKCS#1, SEC1 or PKCS#8 RSA/ECDSA key; null otherwise |
| `bits` | `int?` | RSA's modulus size, the curve's size, 256 for Ed25519 |
| `comment` | `String?` | The key's comment, when the file carries it unencrypted |
| `publicKey` | `String?` | The public key as `authorized_keys` writes it |
| `fingerprint` | `String?` | `SHA256:<base64>`, as `ssh-keygen -l` prints it |

---

### TomSecretsSshKeyAlgorithm

The algorithm of a generated key (DP-179): `ed25519` (the default) or `rsa`
(4096 bits, for a tool that needs RSA).

---

### TomSecretsGeneratedSshKey

A generated key: `privateKey` (the OpenSSH private key file, without a
passphrase: the vault protects it) and `info`.

---

### TomSecretsCertificateKeyType

A certificate's key algorithm: `ec`, `rsa`, `other`.

---

### TomSecretsCertificateException

A certificate refused as unreadable: `message`.

---

### TomSecretsCertificateInfo

**[C]** What an X.509 certificate says (part-structure, DP-179).

**Kind:** `final class`

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsCertificateInfo.parse(pem)` | factory | The information of the PEM `pem` (its first certificate; a private key block beside it noted, never read); throws `TomSecretsCertificateException`. |
| `subject`, `issuer` | `String` | The common names (else the whole names). |
| `serialNumber` | `String` | The serial number, in hex. |
| `notBefore`, `notAfter` | `DateTime` | The validity; `notAfter` is the entry's Expires. |
| `keyType` | `TomSecretsCertificateKeyType` | The key's algorithm. |
| `keyBits` | `int?` | The key's length (the curve's for EC). |
| `curve` | `String?` | An EC key's curve, e.g. `secp384r1`. |
| `sha256Fingerprint` | `String` | Upper-case hex with colons. |
| `subjectAlternativeNames` | `List<String>` | The subject alternative names. |
| `hasPrivateKey` | `bool` | Whether the PEM held a private key too. |
| `chainLength` | `int` | How many certificates the PEM held. |
| `selfSigned` | `bool` | Whether it is its own issuer. |
| `keyDescription` | `String` | E.g. `ECDSA P-384`, `RSA 4096`. |
| `shortness` | `String?` | Why its key is short (RSA below 3072 bits, a curve below 256), or null. |

---

### TomSecretsCertificateAlgorithm

The key a certificate is generated with (DP-179): `ecdsaP384` (the default) or
`rsa` (4096 bits, for a tool that needs RSA).

---

### TomSecretsGeneratedCertificate

A generated certificate: `certificatePem` (self-signed), `privateKeyPem`
(unencrypted: the vault protects it), `csrPem` (a PKCS#10 request for a CA) and
`info`.

---

### TomSecretsPgpKeyException

A PGP key refused as unreadable: `message`.

---

### TomSecretsPgpKeyInfo

**[C]** What an OpenPGP key says (part-structure, DP-179), read from its packets
as GnuPG reads it (signatures are not verified: the information describes the
key, it vouches for nothing).

**Kind:** `final class`

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsPgpKeyInfo.parse(armored)` | factory | The information of an armoured secret or public key block; a key `dart_pg` refuses (an RSA key below 2048 bits, a v3 key) is read by the package's own minimal reader by the same rules; throws `TomSecretsPgpKeyException` for text that is no key block. |
| `fingerprint`, `keyId` | `String` | The primary key's fingerprint and id, upper-case hex. |
| `userIds` | `List<String>` | Its user ids, the primary one first (flagged primary, else the one with the latest self-signature). |
| `algorithm` | `String` | The primary key's algorithm, e.g. `ecdsa`, `rsaEncryptSign`. |
| `bits` | `int` | Its length in bits (the curve's for ECC). |
| `created` | `DateTime` | When it was made. |
| `expires` | `DateTime?` | When it expires (the latest self-signature's key expiration, counted from `created`), or null. |
| `isPrivate` | `bool` | Whether it was read from a secret key block. |
| `version` | `int` | The key version (4 or 6). |
| `isRsa` | `bool` | Whether it is RSA. |
| `isFiniteField` | `bool` | Whether it is RSA, DSA or ElGamal (measured against 3072 bits). |
| `keyDescription` | `String` | E.g. `ECDSA 384`, `RSA 4096`, `Ed25519`, `DSA 2048`. |
| `shortness` | `String?` | Why its key is short (RSA, DSA or ElGamal below 3072 bits, a curve below 256; Curve25519 counts as 256), or null. |

---

### TomSecretsPgpKeyAlgorithm

The key a PGP key is generated with (DP-179): `ecdsaP384` (with an ECDH subkey,
the default) or `rsa` (4096 bits).

---

### TomSecretsGeneratedPgpKey

A generated PGP key: `privateArmored` (locked with `passphrase`),
`publicArmored`, the generated `passphrase` and `info`.

---

### TomSecretsGenerationKind

**[D]** What kind of secret `generate` makes (protocol.md 5.10), `wireName` on
the wire: `password` (`length`, `alphabet`, `excludeAmbiguous`), `random`
(`bytes`, `encoding`), `ed25519`, `rsa` (`bits`), `ec` (`curve`), `ssh`
(`algorithm`, `bits`, `comment`), `pgp` (`userId`, `algorithm`, `expiresDays`),
`androidKeystore` (`android-keystore`: `alias`, `validityYears`, `dname`,
`bits`), `x509SelfSigned` (`x509-self-signed`: `subject`, `sans`,
`validityDays`, `algorithm`), `releaseKey` (`release-key`: a release
pipeline's key pair, no parameters). `TomSecretsGenerationKind.of(name)` the kind of a
wire name, or null.

---

### TomSecretsGenerationException

**[D]** A generation that cannot be made: `reason` as the wire names it
(`kind`, `params`, `path`, `dimensions`, `conflict`) and `message`.

---

### TomSecretsGenerationSpec

**[D]** A checked generation request.

**Kind:** `final class`

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsGenerationSpec.parse(kind, params, {required title})` | factory | The kind and its parameters checked, the defaults filled in (`title` fills those naming the entry); throws `TomSecretsGenerationException` (`kind`, `params`). |
| `kind` | `TomSecretsGenerationKind` | The kind. |
| `params` | `Map<String, Object?>` | The parameters with the defaults, what `tsm.generated` records. |

---

### TomSecretsPublicPart

**[D]** The public half of a generated key pair: `format` (`spki-pem`,
`openssh`, `pgp`, `x509-pem`), `value`, `toJson()` as the wire writes it.

---

### TomSecretsGeneratedMaterial

**[D]** A generated value before it is written.

**Kind:** `final class`

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `spec` | `TomSecretsGenerationSpec` | What was asked for. |
| `public` | `TomSecretsPublicPart?` | The public half of a key pair; null for a password or random bytes. |
| `write(entry, {required purpose, now})` | `void` | Writes the value into `entry` as one change (its previous state to its history): the fields a generation owns cleared, the value written, `tsm.generated` recorded. |

---

### TomSecretsGenerationTarget

**[D]** Where a generation goes: `store`, `path` (the groups, then the title),
`dimensions` (the overlay's values; empty: the shared entry), `title`.

---

### TomSecretsGenerationWrite

**[D]** What a generation wrote: `uuid` (32 lower-case hex digits) and
`replaced` (an existing entry's value replaced, the old one in its history).

---

### TomSecretsRequestedFieldKind

**[D]** What a requested field holds (protocol.md 5.11): `text` (a plain
field), `secret` (a protected field), `file` (an attachment of the field's
name). `TomSecretsRequestedFieldKind.of(name)` the kind of a wire name, or
null.

---

### TomSecretsRequestedField

**[D]** A field a request names: `name` (the field or attachment name), `kind`,
`label`, `hint`; `TomSecretsRequestedField.fromJson` reads the wire's
`{name, kind, label?, hint?}` (kind `secret` by default; throws
`TomSecretsGenerationException` `fields`), `toJson()`.

---

### TomSecretsEntryRequest

**[D]** A requested entry's marker (`tsm.requested`): `program` (as measured),
`client` (its `hello` name), `purpose`, `at`, `fields`;
`TomSecretsEntryRequest.of(entry)` the marker of an entry, or null;
`toJson()`.

---

### TomSecretsRequestWrite

**[D]** What a request wrote: `uuid` and `existed` (the entry was there, its
values kept).

---

### TomSecretsPendingEntry

**[D]** A requested entry with a field still empty: `entry` (the indexed
entry), `request` (its marker), `states` (which fields are set, by name).

---

### TomSecretsKeeAgentSettings

KeePassXC's (and KeeAgent's) per-entry SSH agent settings, the
`KeeAgent.settings` attachment: `allowUseOfSshKey`, `addAtDatabaseOpen`,
`removeAtDatabaseClose`, `useConfirmConstraintWhenAdding`,
`useLifetimeConstraintWhenAdding`, `lifetimeConstraintDuration`, `selectedType`
(`attachment` or `file`), `attachmentName`, `saveAttachmentToTempFile`,
`fileName`.

| Member | Return Type | Description |
| --- | --- | --- |
| `parse(List<int> bytes)` (static) | `TomSecretsKeeAgentSettings?` | The settings from UTF-8 or UTF-16 XML, or null |
| `toXml()` | `String` | The XML as KeePassXC writes it |
| `toBytes()` | `Uint8List` | The attachment: UTF-16 little-endian with a byte order mark, as KeeAgent reads it |
| `copyWith({allowUseOfSshKey, addAtDatabaseOpen, useConfirmConstraintWhenAdding})` | `TomSecretsKeeAgentSettings` | These settings with the flags given replaced |

---

### TomSecretsSshAgentServing

Whether the ssh-agent serves an entry's key: `served`, `notSshKey`, `noKey`,
`notAllowed` (KeeAgent's "allow" off), `notAdded` (KeeAgent's "add when the
vault opens" off), `keyFileOutside` (the key is a file outside the vault),
`unsupported` (DSA, security keys), `passphraseMissing` (an encrypted key
without a `Password`).

---

### TomSecretsSshPrivateKey

A decoded private key as the agent signs with it.

| Member | Type | Description |
| --- | --- | --- |
| `decode(List<int> file, {String? passphrase})` (static) | `Future<TomSecretsSshPrivateKey>` | The key of a private key file: OpenSSH (unencrypted, or `bcrypt_pbkdf` with `aes{128,192,256}-ctr`, `aes{128,192,256}-cbc`, `aes{128,256}-gcm@openssh.com`), PEM PKCS#1 / SEC1 (also `DEK-Info` AES-CBC or DES-EDE3-CBC), PKCS#8 (also PBES2 with PBKDF2 and AES-CBC). Throws `TomSecretsSshKeyException` |
| `keyType` | `String` | `ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256` / `384` / `521` |
| `publicKeyBlob` | `Uint8List` | The public key in SSH's wire form |
| `comment` | `String` | The comment the file carries, or empty |
| `sign(List<int> data, {int flags = 0})` | `Future<Uint8List>` | SSH's signature blob: Ed25519; ECDSA with the curve's SHA-2 and RFC 6979 nonces; RSA with `TomSecretsSshSignFlags.rsaSha256` or `rsaSha512` only (SHA-1 throws `StateError`) |
| `dispose()` | `void` | Forgets the key (the Ed25519 seed zeroed) |

---

### TomSecretsSshKeyException

A key file that cannot be used: `problem` (`TomSecretsSshKeyProblem`:
`malformed`, `passphraseNeeded`, `wrongPassphrase`, `unsupported`) and `detail`
(the type, cipher or OID; never key material).

---

### TomSecretsSshAgentConnection

One connection of the SSH agent protocol (draft-miller-ssh-agent) over a
`TomSecretsSshAgentBackend` (`identities(bindings)`, `sign(request)`):
`REQUEST_IDENTITIES`, `SIGN_REQUEST`, `session-bind@openssh.com` (the host key's
signature of the session id checked; no binding after one for authentication; at
most 16); everything else `FAILURE`. A user authentication on a bound connection
must name the last binding's session (and, host-bound, its host key).
`TomSecretsSshAgentFramer` splits a byte stream into messages (at most 256 KiB)
and frames answers.

| Member | Type | Description |
| --- | --- | --- |
| `handle(Uint8List message)` | `Future<Uint8List>` | The answer to one message (without its length) |
| `bindings` | `List<TomSecretsSshBinding>` | The connection's `session-bind`s: `hostKey`, `sessionId`, `forwarded`, `hostKeyFingerprint` |
| `backend` | `TomSecretsSshAgentBackend` | The backend |

`TomSecretsSshAgentIdentity(publicKeyBlob, comment)` is a key the agent offers:
its public key in SSH's wire form and its comment (shown by `ssh-add -l`).

`TomSecretsSshSignRequest` carries `publicKeyBlob`, `data`, `flags`, `bindings`,
`purpose` (`TomSecretsSshSignPurpose`: `userAuth`, `sshSig`, `other`),
`namespace` (an `SSHSIG`'s), `destination` (the last binding), `forwarded` (an
earlier binding was) and `keyFingerprint`.

---

### TomSecretsSshAgentMessage

The agent protocol's message numbers.

**Kind:** `abstract final class`

#### Static Properties

| Property | Type | Description |
| --- | --- | --- |
| `failure` | `int` | `SSH_AGENT_FAILURE` (5). |
| `success` | `int` | `SSH_AGENT_SUCCESS` (6). |
| `requestIdentities` | `int` | `SSH_AGENTC_REQUEST_IDENTITIES` (11). |
| `identitiesAnswer` | `int` | `SSH_AGENT_IDENTITIES_ANSWER` (12). |
| `signRequest` | `int` | `SSH_AGENTC_SIGN_REQUEST` (13). |
| `signResponse` | `int` | `SSH_AGENT_SIGN_RESPONSE` (14). |
| `extension` | `int` | `SSH_AGENTC_EXTENSION` (27). |

---

### TomSecretsSshGrantSecret

An agent grant's `secret` (protocol.md 7.6): `ssh-key [host <fingerprint>[,…]]
[forward] <target>`.

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsSshGrantSecret(target, {hosts, forward})` | constructor | Keys of `target` (a canonical reference, `store <name>` or `all`), for `hosts` (empty: any) and with `forward` |
| `parse(String secret)` (static) | `TomSecretsSshGrantSecret?` | The agent secret, or null when `secret` is none |
| `text` | `String` | As written into the grant |
| `valid` | `bool` | Forwarding only for one key and named hosts |
| `prefix` (static) | `String` | `ssh-key` followed by a space, the prefix of an agent grant's secret |

---

### TomSecretsCharacterClass

The character classes a generated password draws from.

**Kind:** `enum`

#### Values

| Value | Description |
| --- | --- |
| `lower` | `a`–`z`. |
| `upper` | `A`–`Z`. |
| `digits` | `0`–`9`. |
| `symbols` | The printable ASCII symbols. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `characters` | `String` | Its characters. |

---

### TomSecretsPasswordPolicy

What a generated password is made of.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsPasswordPolicy({length, classes, excludeAmbiguous})` | — | A password of `length` characters from `classes`, each class present at least once; `excludeAmbiguous` leaves out `tomSecretsAmbiguousCharacters`. Throws `ArgumentError` for no class or a length shorter than the number of classes or longer than 1024. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `length` | `int` | The number of characters. |
| `classes` | `Set<TomSecretsCharacterClass>` | The classes drawn from, each at least once. |
| `excludeAmbiguous` | `bool` | Whether `tomSecretsAmbiguousCharacters` are left out. |
| `alphabet` | `String` | Every character a password may hold, in class order. |
| `entropyBits` | `double` | The password's strength in bits, as if every character were drawn from `alphabet` alone (the guarantee of one per class takes off a fraction of a bit, which this leaves out). |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `charactersOf(cls)` | `String` | The characters of `cls` under this policy. |
| `copyWith({length, classes, excludeAmbiguous})` | `TomSecretsPasswordPolicy` | The policy with the given parts changed. |

---

### TomSecretsPasswordGenerator

Generates passwords under a `TomSecretsPasswordPolicy`.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsPasswordGenerator({random})` | — | A generator drawing from `random`, by default `Random.secure` (a test passes a seeded one). |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `generate([policy])` | `String` | A new password: one character of every class of `policy`, the rest from its whole alphabet, the order shuffled. |

---

### TomSecretsVaultFields

The fields of a vault entry.

**Kind:** `abstract final class`

#### Static Properties

| Property | Type | Description |
| --- | --- | --- |
| `locator` | `KdbxKey` | The vault's locator. |
| `outerKey` | `KdbxKey` | The repository's outer key (base64), when it has one. |
| `githubToken` | `KdbxKey` | A GitHub token for the vault's repository, when it differs from the primary's. |
| `githubTokenExpires` | `KdbxKey` | When `githubToken` expires (ISO 8601), as recorded when it was entered. |
| `keyFile` | `KdbxKey` | The attachment holding the key file. |
| `nextPassword` | `KdbxKey` | **[C]** The next master password of a guided rotation, until its switch. |
| `nextOuterKey` | `KdbxKey` | **[C]** The next repository key (base64) of a guided rotation. |
| `nextKeyFile` | `KdbxKey` | **[C]** The attachment holding the next key file of a guided rotation. |
| `previousOuterKey` | `KdbxKey` | **[C]** The repository key (base64) the vault's file keeps a second slot for after a guided rotation's switch, until its finish. |
| `serverIdentity` | `KdbxKey` | **[D]** A `tsm:` vault's server identity key (base64), `tsm.server-identity`: the key the user's devices pin for its server (protocol.md 6.1, 6.17). |
| `realmDevice` | `KdbxKey` | **[D]** The device name a `tsm:` vault's realm key is listed under (`tsm.realm-device`). |
| `realmKey` | `KdbxKey` | **[D]** The realm key of a `tsm:` vault (`tsm.realm-key`, base64 of its two 32-byte seeds, Ed25519 then ML-DSA-65): the approver key the user's devices authenticate to the realm with, listed in the vault's device list. |
| `mirror` | `KdbxKey` | **[D]** A `tsm:` vault's mirror (`tsm.mirror`): a `github:` locator the device that writes a version to the server also pushes it to, for disaster recovery and a read-only fallback while the server is down (protocol.md 6.17). |

---

### TomSecretsVaultKeys

What the primary keeps about one further vault.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsVaultKeys({name, locator, password, keyFile, outerKey, githubToken, githubTokenExpires, expires, nextPassword, nextKeyFile, nextOuterKey, previousOuterKey})` | — | A vault `name` at `locator` opened with `password` (and `keyFile`). |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `name` | `String` | The entry's title: the vault's name. |
| `locator` | `String` | Where the vault is. |
| `password` | `String?` | Its master password, or null. |
| `keyFile` | `Uint8List?` | Its key file, or null. |
| `outerKey` | `String?` | The repository's outer key (base64), or null. |
| `githubToken` | `String?` | A GitHub token for its repository, or null (the primary's applies). |
| `githubTokenExpires` | `DateTime?` | When `githubToken` expires, as recorded when it was entered, or null. |
| `expires` | `DateTime?` | When its key file and repository key are due for rotation: the entry's KDBX Expires, or null when the entry does not expire. |
| `nextPassword` | `String?` | **[C]** The next master password of a guided rotation (prepared, not switched yet), or null. |
| `nextKeyFile` | `Uint8List?` | **[C]** The next key file of a guided rotation, or null. |
| `nextOuterKey` | `String?` | **[C]** The next repository key (base64) of a guided rotation, or null. |
| `previousOuterKey` | `String?` | **[C]** The old repository key whose slot the file keeps during a guided rotation's migration period, or null. |
| `hasNext` | `bool` | **[C]** Whether a guided rotation prepared next keys for it. |
| `writtenOuterKeys` | `String?` | **[C]** The repository keys its file is written with: `outerKey`, and `previousOuterKey` during a migration period (`,`-separated, the newest first). |
| `credentials` | `Credentials` | The credentials that open the vault (`Credentials.composite` takes the key file's bytes and derives the key itself). |
| `serverIdentity` | `String?` | **[D]** A `tsm:` vault's server identity key (base64), or null. |
| `realmDevice` | `String?` | **[D]** The device name its realm key is listed under, or null. |
| `realmKey` | `String?` | **[D]** Its realm key's seeds (base64, 64 bytes), or null. |
| `mirror` | `String?` | **[D]** A `tsm:` vault's mirror (a `github:` locator), or null. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `copyWith({githubToken, githubTokenExpires, removeGitHubToken, password, keyFile, removeKeyFile, outerKey, nextPassword, nextKeyFile, nextOuterKey, clearNext, previousOuterKey, clearPrevious, expires, locator, serverIdentity, realmDevice, realmKey, mirror, removeMirror})` | `TomSecretsVaultKeys` | **[C]** The same keys with the changes given; `clearNext` drops the next keys, `clearPrevious` the previous repository key, `removeGitHubToken` the token, **[D]** `removeMirror` the mirror. |

---

### TomSecretsPrimaryVaults

A primary vault's further vaults.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsPrimaryVaults(file, {primaryLocator})` | — | The further vaults of the primary vault `file` at `primaryLocator`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `file` | `KdbxFile` | The primary vault. |
| `primaryLocator` | `String?` | The primary's own locator, which its list may not hold. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `list()` | `List<TomSecretsVaultKeys>` | Every further vault, in file order. An entry without a readable locator, or naming the primary itself, is left out. |
| `byName(name)` | `TomSecretsVaultKeys?` | The vault `name`, or null. |
| `put(keys)` | `void` | Writes `keys` (a new entry, or the entry of the same name): adding a vault, or changing its password in the same save as the vault itself. |
| `remove(name)` | `bool` | Removes the vault `name`; answers whether it was there. |
| `retire(name, {required keepKeys})` | `bool` | Takes the vault `name` off the list: with `keepKeys` its entry moves to `.tom-secrets/removed-vaults`, else it is deleted for good. Answers whether it was listed. |
| `removed()` | `List<TomSecretsVaultKeys>` | The vaults removed with their keys kept. |
| `removedAt(locator)` | `TomSecretsVaultKeys?` | The keys kept for the vault removed from `locator`, or null. |
| `forgetRemoved(locator)` | `bool` | Deletes the keys kept for `locator` for good. |

---

### TomSecretsPrimaryNextKeys

**[C]** The primary vault's own keys during a guided rotation: the new key file
and repository key every device takes into its keychain before the switch, and
after the switch the old repository key its file keeps a slot for until the
finish; the entry `primary` of `.tom-secrets/next-keys`.

**Kind:** `final class`

#### Members

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsPrimaryNextKeys({keyFile, outerKey, previousOuterKey})` | const | The primary's next keys. |
| `TomSecretsPrimaryNextKeys.of(file)` | static | The primary `file`'s next keys, or null when no rotation of them runs. |
| `TomSecretsPrimaryNextKeys.clear(file)` | static `bool` | Removes them for good; whether there were any. |
| `keyFile` | `Uint8List?` | The new key file, or null. |
| `outerKey` | `String?` | The new repository key (base64), or null. |
| `previousOuterKey` | `String?` | After the switch: the old repository key the file keeps a slot for. |
| `writeTo(file)` | `void` | Writes them into the primary `file` (over earlier ones). |

---

### TomSecretsHealthIssue

What the health report flags.

**Kind:** `enum`

#### Values

| Value | Description |
| --- | --- |
| `weak` | A password an attacker guesses quickly. |
| `reused` | A password two or more entries share. |
| `old` | A password unchanged for longer than the policy's age. |
| `expiring` | An entry that expires soon, or has expired. |
| `shortKey` | A key shorter than today's guidance (DP-179). |
| `breached` | A password found in known breaches. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `label` | `String` | The heading the Health screen shows. |

---

### TomSecretsHealthPolicy

The report's thresholds.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsHealthPolicy({oldAfter, expiringWithin})` | `const` | Passwords count as old after `oldAfter` (one year); entries as expiring within `expiringWithin` (30 days) of their Expires time. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `oldAfter` | `Duration` | The age after which a password counts as old. |
| `expiringWithin` | `Duration` | How long before its Expires time an entry counts as expiring. |

---

### TomSecretsPasswordStrength

How guessable a password is (zxcvbn).

**Kind:** `final class`

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `score` | `int` | zxcvbn's score, 0 (guessed at once) to 4. |
| `guessesLog10` | `double` | The estimated guesses, as a power of ten. |
| `warning` | `String?` | What makes it guessable, when zxcvbn names it. |
| `weak` | `bool` | Whether the report flags it: a score below 3. |

---

### TomSecretsKeyStrength

Today's minimum key lengths (DP-179).

**Kind:** `abstract final class`

#### Static Properties

| Property | Type | Description |
| --- | --- | --- |
| `rsaMinimumBits` | `int` | 3072: RSA below it is flagged. |
| `ecMinimumBits` | `int` | 256: an elliptic curve below it is flagged. |

#### Static Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `shortness(keyType, bits)` | `String?` | Why a key of an SSH key type and size is short (DSA always), or null when it passes or its length cannot be read. |

---

### TomSecretsHealthEntry

An entry the health report reads.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsHealthEntry(store, entry)` | `const` | `entry` of the vault `store`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `store` | `String` | The store. |
| `entry` | `KdbxEntry` | The entry. |
| `type` | `TomSecretsEntryType` | Its type. |
| `password` | `String?` | Its password when it is a login with one, else null. |

---

### TomSecretsHealthFinding

One flag of the health report.

**Kind:** `final class`

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `issue` | `TomSecretsHealthIssue` | What is flagged. |
| `store` | `String` | The entry's store. |
| `entry` | `KdbxEntry` | The entry. |
| `detail` | `String` | Why, for the user; never a value. |

---

### TomSecretsHealthReport

The health report: its findings by issue, then by store and title.

**Kind:** `final class`

#### Static Properties

| Property | Type | Description |
| --- | --- | --- |
| `empty` | `TomSecretsHealthReport` | The empty report. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `findings` | `List<TomSecretsHealthFinding>` | Every finding. |
| `checkedPasswords` | `int` | How many login passwords were checked. |
| `healthy` | `bool` | Whether nothing is flagged. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `of(issue)` | `List<TomSecretsHealthFinding>` | The findings of `issue`. |

---

### TomSecretsBreachCheck

The breach check over the Have I Been Pwned range API: only a password's
five-character SHA-1 prefix leaves the device, with `Add-Padding: true`; counts
cached per hash in memory.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsBreachCheck({client, endpoint, parallel = 4, userAgent})` | — | A check over `client` (default a new one) against `endpoint` (default `defaultEndpoint`), at most `parallel` requests at a time. |

#### Static Properties

| Property | Type | Description |
| --- | --- | --- |
| `defaultEndpoint` | `Uri` | `https://api.pwnedpasswords.com/range/`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `endpoint` | `Uri` | Where the prefixes are sent (`<endpoint><prefix>`). |
| `parallel` | `int` | How many requests run at once. |
| `userAgent` | `String` | The `User-Agent` the API asks for. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `cached(password)` | `int?` | How often `password` was seen, when asked already; else null. |
| `count(password)` | `Future<int>` | How often `password` was seen in breaches. |
| `countAll(passwords)` | `Future<Map<String, int>>` | How often each was seen, one request per prefix not asked before; a failed request throws `TomSecretsBreachCheckException`. |
| `close()` | `void` | Closes the client it made. |

#### Static Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `parseRange(body)` | `Map<String, int>` | The suffixes of a range answer with their counts, the padding lines (count 0) left out. |

---

### TomSecretsBreachCheckException

The breach check could not ask.

**Kind:** `final class`

**Implements:** `Exception`

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `message` | `String` | What went wrong. |

---

### TomSecretsAutoTypeKey

A key auto-type presses that is no character.

**Kind:** `enum`

#### Values

| Value | Description |
| --- | --- |
| `tab` | Tab. |
| `enter` | Enter. |
| `space` | Space. |
| `backspace` | Backspace. |
| `delete` | Delete (forward). |
| `escape` | Escape. |
| `up` | Arrow up. |
| `down` | Arrow down. |
| `left` | Arrow left. |
| `right` | Arrow right. |
| `home` | Home. |
| `end` | End. |
| `pageUp` | Page up. |
| `pageDown` | Page down. |
| `insert` | Insert. |
| `function` | F1 … F16 (the key press names which). |

---

### TomSecretsAutoTypeModifier

A modifier held while a key is pressed.

**Kind:** `enum`

#### Values

| Value | Description |
| --- | --- |
| `shift` | Shift (`+`). |
| `control` | Control (`^`). |
| `alt` | Alt or Option (`%`). |
| `meta` | The Windows key, or Command on macOS (`@`). |

---

### TomSecretsAutoTypeAction

One step of a parsed auto-type sequence.

**Kind:** `sealed class`

Subclasses: `TomSecretsAutoTypeText`, `TomSecretsAutoTypeKeyPress`,
`TomSecretsAutoTypeDelay`, `TomSecretsAutoTypeKeyDelay`.

---

### TomSecretsAutoTypeText

Text typed as characters, each as Unicode where the OS allows.

**Kind:** `final class`

**Extends:** `TomSecretsAutoTypeAction`

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `text` | `String` | The characters. |

---

### TomSecretsAutoTypeKeyPress

A special key or a character pressed with modifiers.

**Kind:** `final class`

**Extends:** `TomSecretsAutoTypeAction`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsAutoTypeKeyPress({key, character, function = 0, modifiers})` | `const` | A special key or a character, with the modifiers held. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `key` | `TomSecretsAutoTypeKey?` | The special key, or null for a character. |
| `character` | `String?` | The character, or null for a special key. |
| `function` | `int` | For a function key, its number. |
| `modifiers` | `Set<TomSecretsAutoTypeModifier>` | The modifiers held. |

---

### TomSecretsAutoTypeDelay

A pause (`{DELAY n}`).

**Kind:** `final class`

**Extends:** `TomSecretsAutoTypeAction`

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `duration` | `Duration` | How long. |

---

### TomSecretsAutoTypeKeyDelay

The pause between keys from here on (`{DELAY=n}`).

**Kind:** `final class`

**Extends:** `TomSecretsAutoTypeAction`

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `duration` | `Duration` | How long. |

---

### TomSecretsAutoTypeException

A sequence that cannot be typed.

**Kind:** `final class`

**Implements:** `Exception`

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `message` | `String` | What is wrong (never a value). |

---

### TomSecretsAutoTypeCandidate

An entry auto-type may type into a window, and why.

**Kind:** `final class`

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `store` | `String` | The entry's store. |
| `entry` | `KdbxEntry` | The entry. |
| `byAssociation` | `bool` | Whether a window association matched (else its title). |
| `sequence` | `String` | The sequence it types there. |

---

### TomSecretsKdf

The key derivation a KDBX file's header names, read before the key is derived
(`tomSecretsKdfOf`); checked against the floor and the ceiling every vault open
holds (`tomSecretsReadVault`).

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsKdf({kind, memory = 0, iterations = 0, parallelism = 0, rounds = 0})` | const | A derivation of `kind` with Argon2's `memory` (bytes), `iterations` and `parallelism` (zero for AES-KDF), or AES-KDF's `rounds`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `kind` | `String` | `argon2id`, `argon2d`, `aes` or `unknown`. |
| `memory` | `int` | Argon2's memory in bytes. |
| `iterations` | `int` | Argon2's passes. |
| `parallelism` | `int` | Argon2's lanes. |
| `rounds` | `int` | AES-KDF's rounds. |

---

### TomSecretsSecretAge

One entry's age against its maximum (configuration.md, The maximum age of system
secrets): every entry of a `system` vault has one, its own `tsm.maxAgeDays`,
else the vault's, else 365 days; a device's `secretMaxAgeDays` only shortens it.
The age counts from the last change of the entry's secret material
(`tomSecretsSecretChanged`).

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsSecretAge({required store, required entry, required changed, required maxAgeDays, path = const []})` | const | `entry` of `store`, its material changed at `changed`, allowed `maxAgeDays`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `store` | `String` | The store. |
| `path` | `List<String>` | The groups above the entry, below the root. |
| `entry` | `KdbxEntry` | The entry. |
| `changed` | `DateTime` | When its secret material was last changed (UTC). |
| `maxAgeDays` | `int` | Its maximum age in days, the device setting applied. |
| `due` | `DateTime` | When it reaches its maximum age (UTC). |
| `title` | `String` | The entry's title. |
| `reference` | `String` | `<store>/<group path>/<title>`. |
| `key` | `String` | The key the reminders name it by: `secret-age:<reference>`. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `remindedAt(DateTime now)` | `bool` | Whether it is reminded of at `now`: from `tomSecretsSecretAgeWarningDays` (30) before `due` on. |

---

### TomSecretsProfileDelivery

**[D]** How a variable of an environment profile reaches the command
(protocol.md 5.9).

**Kind:** `enum`

| Value | Description |
| --- | --- |
| `env` | In the command's environment. |
| `file` | As the path of a temporary file only the user reads. |
| `pipe` | As the path of a named pipe served once (Linux, macOS). |

#### Properties and Methods

| Member | Type | Description |
| --- | --- | --- |
| `wireName` | `String` | The name in a definition and on the wire. |
| `of(name)` | `TomSecretsProfileDelivery?` | The delivery named `name`, or null. |

---

### TomSecretsProfileVariable

**[D]** One variable of a profile's definition: its name, its reference and
the delivery it names (null: the device decides).

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsProfileVariable({name, reference, delivery})` | constructor | A variable. |
| `name` | `String` | The environment variable's name. |
| `reference` | `String` | The reference its value is read from. |
| `delivery` | `TomSecretsProfileDelivery?` | Its delivery, or null. |
| `toJson()` | `Map<String, Object?>` | As the definition writes it. |

---

### TomSecretsProfileDimension

**[D]** A dimension a profile takes: required or not, its allowed values,
its default.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsProfileDimension({name, required, values, defaultValue})` | constructor | A dimension. |
| `name` | `String` | The dimension. |
| `required` | `bool` | Whether a run must give it (a default counts). |
| `values` | `List<String>` | The values allowed; empty: any. |
| `defaultValue` | `String?` | The value taken when none is given. |
| `toJson()` | `Map<String, Object?>` | As the definition writes it. |

---

### TomSecretsEnvProfile

**[D]** An environment profile's definition, the JSON of an `env-profile`
entry's `tsm.profile` field (version 1).

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsEnvProfile({description, variables, dimensions, includes})` | constructor | A definition. |
| `TomSecretsEnvProfile.parse(text)` | factory | Reads a definition; throws `TomSecretsResolveException` `malformed` (reason `profile`, `duplicate_variable`). |
| `ofEntry(entry)` | `TomSecretsEnvProfile?` (static) | The definition of an `env-profile` entry, or null for another type. |
| `description` | `String` | What it is for. |
| `variables` | `List<TomSecretsProfileVariable>` | Its own variables. |
| `dimensions` | `List<TomSecretsProfileDimension>` | The dimensions it takes. |
| `includes` | `List<String>` | The profiles it includes, by reference. |
| `toJson()` / `toText()` | `Map<String, Object?>` / `String` | The definition as JSON and as the field's text. |

---

### TomSecretsPlannedVariable

**[D]** A variable of a resolved plan: never a value.

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `name` | `String` | The environment variable. |
| `reference` | `String` | The reference it is read from. |
| `delivery` | `TomSecretsProfileDelivery` | Its delivery, decided. |
| `profile` | `String` | The profile (or include) naming it. |
| `entry` | `Map<String, Object?>` | The entry its reference resolves to: `store`, `path`, `uuid`. |
| `bound` | `Map<String, String>` | The overlay bindings that won. |
| `toJson()` | `Map<String, Object?>` | As `profile.plan` carries it. |

---

### TomSecretsProfilePlan

**[D]** A profile resolved under its dimensions (protocol.md 5.9).

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `profile` | `String` | The profile's reference. |
| `dimensions` | `Map<String, String>` | The dimensions every variable is read under (given and defaults). |
| `description` | `String` | The profile's description. |
| `variables` | `List<TomSecretsPlannedVariable>` | The variables, the includes' first. |
| `entry` | `Map<String, Object?>` | The profile entry chosen (its overlay). |
| `digest` | `String` | `tomSecretsProfileDigest` of the plan. |
| `toJson()` | `Map<String, Object?>` | The `profile.plan` members, the digest included. |

---

## Global Functions and Constants

### Constants

| Constant | Type | Description |
| --- | --- | --- |
| `tomSecretsDefaultValue` | `String` | The reserved value every dimension has. |
| `tomSecretsBuiltInDimensions` | `List<String>` | The dimensions every configuration has, in their default priority order. |
| `tomSecretsPlatforms` | `Set<String>` | The values of the built-in `platform` dimension. |
| `tomSecretsMetadataTitle` | `String` | The title of the metadata entry. |
| `tomSecretsMetadataFormat` | `int` | The metadata format this library reads and writes. |
| `tomSecretsGrantsGroup` | `String` | The group holding the grants of every host (primary vault only); never a place references resolve into. |
| `tomSecretsSharingGroup` | `String` | The group of the primary vault holding the member key and the directory of members (part-sharing); never a place references resolve into, never exported. |
| `tomSecretsOverlayPrefix` | `String` | The first character of an overlay group's name. |
| `tomSecretsFavoriteTag` | `String` | The tag that marks a favourite. |
| `tomSecretsKdfFloor` | `TomSecretsKdf` | The weakest derivation a vault may have: Argon2id, 19 MiB, 2 passes (OWASP's first Argon2id setting). |
| `tomSecretsKdfCeiling` | `TomSecretsKdf` | The most a header may ask for: 1 GiB, 32 passes, 16 lanes. |
| `tomSecretsDefaultArgon2` | `KdbxArgon2` | The key derivation of a new vault: Argon2id over 64 MiB, 4 iterations, 1 lane, the same on every device (about a second to unlock on a phone, a third of one on a desktop); a vault keeps the parameters it was made with. |
| `tomSecretsAmbiguousCharacters` | `String` | The characters `TomSecretsPasswordPolicy.excludeAmbiguous` leaves out, because they are easily confused when read or typed. |
| `tomSecretsProductGroup` | `String` | The root group holding the product's own groups (never resolved into). |
| `tomSecretsVaultsGroup` | `String` | The subgroup holding the further vaults. |
| `tomSecretsRemovedVaultsGroup` | `String` | The subgroup keeping the keys of vaults removed from the list (`removed-vaults`), so a vault is added again without its keys; never served. |
| `tomSecretsNextKeysGroup` | `String` | **[C]** The subgroup holding the primary's own next keys during a guided rotation of them: `next-keys`. |
| `tomSecretsPublicSuffixListVersion` | `String` | The version of the Public Suffix List the URL matching carries (regenerated with `tool/update_public_suffix_list.py`). |
| `tomSecretsKeeAgentSettingsName` | `String` | `KeeAgent.settings`, the attachment KeePassXC's SSH agent reads an entry's settings from. |
| `tomSecretsStrengthMaxLength` | `int` | The longest prefix of a password the strength estimator reads (100). |
| `tomSecretsBreachCheckField` | `KdbxKey` | `tsm.breachCheck`, the field that keeps an entry out of the breach check (`off`). |
| `tomSecretsSshAgentMaxMessage` | `int` | The largest message the agent reads, 256 KiB (OpenSSH's `AGENT_MAX_LEN`). |
| `tomSecretsSshAgentMaxBindings` | `int` | At most this many `session-bind`s per connection, 16 (OpenSSH's `AGENT_MAX_SESSION_IDS`). |
| `tomSecretsSshAgentKeyTypes` | `Set<String>` | The key types the agent signs with. |
| `tomSecretsDefaultAutoTypeSequence` | `String` | `{USERNAME}{TAB}{PASSWORD}{ENTER}`, typed when neither the entry nor its groups name a sequence. |
| `tomSecretsCertificateAttachment` | `String` | The attachment holding a certificate entry's certificate (and chain): `certificate.pem`. |
| `tomSecretsCertificateKeyAttachment` | `String` | The attachment holding a certificate entry's private key: `private-key.pem`. |
| `tomSecretsPkcs12Attachment` | `String` | The attachment holding a certificate entry's PKCS#12 bundle: `certificate.p12`. |
| `tomSecretsPgpPrivateAttachment` | `String` | The attachment holding a PGP key entry's armoured secret key: `private-key.asc`. |
| `tomSecretsPgpPublicAttachment` | `String` | The attachment holding a PGP key entry's armoured public key: `public-key.asc`. |
| `tomSecretsGeneratedField` | `KdbxKey` | **[D]** `tsm.generated`: what made a generated entry's value (plain JSON `{kind, params, purpose, at}`, never a value). |
| `tomSecretsPublicKeyField` | `KdbxKey` | **[D]** `PublicKey`: a generated key pair's public key (SPKI PEM). |
| `tomSecretsKeyAliasField` | `KdbxKey` | **[D]** `KeyAlias`: a generated Android keystore's key alias. |
| `tomSecretsMaxPurposeBytes` | `int` | **[D]** The longest purpose a generation names: 512 bytes. |
| `tomSecretsRequestedMarkerField` | `KdbxKey` | **[D]** `tsm.requested`: a requested entry's marker (plain JSON, never a value). |
| `tomSecretsMaxRequestedFields` | `int` | **[D]** The most fields one request names: 32. |
| `tomSecretsRequestableStandardFields` | `Set<String>` | **[D]** The standard fields a request may name: `UserName`, `Password`, `URL`, `Notes`. |
| `tomSecretsMaxAgeField` | `KdbxKey` | `tsm.maxAgeDays`, a maximum age in days: on a vault's metadata entry (every entry of the vault) and on an entry (that entry alone). |
| `tomSecretsDefaultMaxAgeDays` | `int` | The maximum age of a system secret when neither its vault nor the entry names one: 365 days. |
| `tomSecretsSecretAgeWarningDays` | `int` | How many days before its maximum age a secret is reminded of: 30. |
| `tomSecretsProfileField` | `KdbxKey` | **[D]** `tsm.profile`, an environment profile's definition. |
| `tomSecretsMaxProfileVariables` | `int` | **[D]** The most variables a plan holds: 256. |
| `tomSecretsMaxProfileDepth` | `int` | **[D]** How deep includes go: 8. |

### Functions

| Function | Signature | Description |
| --- | --- | --- |
| `tomSecretsGitHubTokenHandle` | `String tomSecretsGitHubTokenHandle(String owner, String repository)` | The device keychain's handle of the GitHub token for `owner`/`repository`. |
| `tomSecretsSlotKeyHandle` | `String tomSecretsSlotKeyHandle(String device)` | **[C]** The device keychain's handle of `device`'s slot secret (base64), `tsm.slot-key.<device>`: it opens a format-2 primary before the device settings container is read. |
| `tomSecretsGitHubTokenExpiryHandle` | `String tomSecretsGitHubTokenExpiryHandle(String owner, String repository)` | The device keychain's handle of the expiry (ISO 8601) recorded with the GitHub token for `owner`/`repository` when it was entered. |
| `tomSecretsKeyFileHandle` | `String tomSecretsKeyFileHandle(TomSecretsVaultLocator locator)` | The device keychain's handle of the key file of the vault at `locator`: `tsm.key-file.<id>`, the id the first 16 hex digits of SHA-256 over the vault's identity (an OS keychain refuses `/` in an item's name). |
| `tomSecretsRepositoryKeyHandle` | `String tomSecretsRepositoryKeyHandle(TomSecretsVaultLocator locator)` | The device keychain's handle of the repository key (base64) of the repository the vault at `locator` is in: `tsm.repository-key.<id>`, the id as for `tomSecretsKeyFileHandle` over the repository's identity. |
| `tomSecretsParseFileBinding` | `Map<String, String> tomSecretsParseFileBinding(String text)` | Reads a file binding (`env=prod;region=eu`); an empty text binds nothing. |
| `tomSecretsMetadataEntry` | `KdbxEntry? tomSecretsMetadataEntry(KdbxFile file)` | The metadata entry of `file`, or null. |
| `tomSecretsIsPasskeyField` | `bool tomSecretsIsPasskeyField(String field)` | Whether `field` is a passkey field the client endpoint never serves. |
| `tomSecretsIsReservedName` | `bool tomSecretsIsReservedName(String name)` | Whether `name` is reserved for the product (`tsm.` names, `@` groups). |
| `tomSecretsUuidHex` | `String tomSecretsUuidHex(KdbxUuid uuid)` | The 32 lower-case hex digits of `uuid`, as `~uuid` references write it. |
| `tomSecretsUuidFromHex` | `KdbxUuid tomSecretsUuidFromHex(String hex)` | The `KdbxUuid` of 32 hex digits. |
| `tomSecretsNewVault` | `KdbxFile tomSecretsNewVault(Credentials credentials, String name, {KdbxArgon2 argon2 = tomSecretsDefaultArgon2})` | A new, empty vault named `name`, opened with `credentials` (a password, a key file or both): KDBX 4.1, its key derived through `argon2`, which must be Argon2id within the floor and the ceiling every open checks, and the product's format version in its custom data. A primary vault is such a vault holding `.tom-secrets/vaults` (`TomSecretsPrimaryVaults`). |
| `tomSecretsKdfOf` | `TomSecretsKdf tomSecretsKdfOf(Uint8List kdbx)` | The key derivation the header of the KDBX file `kdbx` names. Throws `KdbxFormatException` for bytes that are no KDBX file. |
| `tomSecretsKdfRefusal` | `String? tomSecretsKdfRefusal(TomSecretsKdf kdf, {bool floor = true})` | Why `kdf` may not be opened as a vault, or null when it may: below the floor (unless `floor` is false: a file imported, not served) or above the ceiling. |
| `tomSecretsReadVault` | `Future<KdbxFile> tomSecretsReadVault(Uint8List kdbx, Credentials credentials)` | The vault `kdbx` opened with `credentials`, once its header's key derivation passed the floor and the ceiling. Throws `KdbxFormatException` for a derivation it refuses (before deriving the key) and whatever `KdbxFormat.read` throws. |
| `tomSecretsReadForeignKdbx` | `Future<KdbxFile> tomSecretsReadForeignKdbx(Uint8List kdbx, Credentials credentials)` | A KDBX file imported (not served as a vault) opened with `credentials`, once its header passed the ceiling. |
| `tomSecretsOverlayBinding` | `(String, String)? tomSecretsOverlayBinding(String name)` | The binding an overlay group's `name` stands for (`@host:build-01`), or null when the name is not one. |
| `tomSecretsBase32Encode` | `String tomSecretsBase32Encode(List<int> bytes)` | RFC 4648 base32 without padding. |
| `tomSecretsBase32Decode` | `Uint8List? tomSecretsBase32Decode(String text)` | RFC 4648 base32, any case, spaces, dashes and padding ignored; null when it is not base32. |
| `tomSecretsHexDecode` | `Uint8List? tomSecretsHexDecode(String text)` | The bytes of a hex secret: 0-9 and a-f in either case, an even number of them, spaces ignored; null when it is not hex. |
| `tomSecretsGenerateSshKey` | `Future<TomSecretsGeneratedSshKey> tomSecretsGenerateSshKey({TomSecretsSshKeyAlgorithm algorithm = TomSecretsSshKeyAlgorithm.ed25519, String comment = '', int rsaBits = 4096, Random? random})` | A new SSH key (DP-179): Ed25519, or RSA 4096; the private key in OpenSSH's format without a passphrase. |
| `tomSecretsGenerateCertificate` | `TomSecretsGeneratedCertificate tomSecretsGenerateCertificate({required String commonName, List<String> subjectAlternativeNames = const [], int days = 365, TomSecretsCertificateAlgorithm algorithm = TomSecretsCertificateAlgorithm.ecdsaP384, int rsaBits = 4096, Map<String, String>? distinguishedName, DateTime? now})` | A new certificate (DP-179): its key on ECDSA P-384, or RSA 4096; self-signed with SHA-384 (SHA-256 for RSA), with a CSR beside it; `distinguishedName` (`CN`, `OU`, `O`, `L`, `ST`, `C`) the whole subject, naming only the alternative names given. |
| `tomSecretsWriteCertificate` | `TomSecretsCertificateInfo? tomSecretsWriteCertificate(KdbxEntry entry, {String? certificatePem, String? privateKeyPem, Uint8List? pkcs12, String? passphrase})` | Makes `entry` a `certificate` entry: the PEM certificate and private key, or a PKCS#12 bundle, as attachments, the passphrase in `Password`, Expires from `notAfter` (a bundle's by hand). Answers what the certificate says, or null for a bundle. |
| `tomSecretsCertificateOf` | `TomSecretsCertificateInfo? tomSecretsCertificateOf(KdbxEntry entry)` | What the certificate of a `certificate` entry says, or null (a PKCS#12 bundle, a broken PEM). |
| `tomSecretsIsPkcs12` | `bool tomSecretsIsPkcs12(List<int> bytes)` | Whether `bytes` look like a PKCS#12 bundle (DER, not PEM text). |
| `tomSecretsGeneratePgpKey` | `TomSecretsGeneratedPgpKey tomSecretsGeneratePgpKey({required String userId, TomSecretsPgpKeyAlgorithm algorithm = TomSecretsPgpKeyAlgorithm.ecdsaP384, Duration? expiresAfter, String? passphrase, DateTime? now})` | A new OpenPGP key (DP-179): ECDSA P-384 with an ECDH subkey, or RSA 4096; its secret key locked with `passphrase` (default 32 random characters); an RSA key's primes written p < q, so it imports into GnuPG. |
| `tomSecretsGenerateMaterial` | `Future<TomSecretsGeneratedMaterial> tomSecretsGenerateMaterial(TomSecretsGenerationSpec spec, {DateTime? now, Random? random})` | **[D]** Makes the value a spec asks for, not yet in a vault. |
| `tomSecretsWriteGenerated` | `TomSecretsGenerationWrite tomSecretsWriteGenerated(KdbxFile file, TomSecretsGenerationTarget target, TomSecretsGeneratedMaterial material, {required String purpose, bool replace = false, DateTime? now})` | **[D]** Writes it at the target: into the entry there with `replace`, else a new entry at the root placement (`@<dimension>:<value>` groups, then the groups, then the title); an entry there without `replace` is `conflict`. |
| `tomSecretsGenerationEntryOf` | `KdbxEntry? tomSecretsGenerationEntryOf(KdbxFile file, TomSecretsGenerationTarget target)` | **[D]** The entry a target names (its path, overlay bindings exactly its dimensions less the file's binding), or null. |
| `tomSecretsCheckGenerationPath` | `void tomSecretsCheckGenerationPath(TomSecretsGenerationTarget target)` | **[D]** Refuses a path a generation may not write (no title, an empty or reserved segment, the product's groups): `path`. |
| `tomSecretsSshAttachmentOf` | `String tomSecretsSshAttachmentOf(TomSecretsSshKeyAlgorithm algorithm)` | **[D]** The attachment of a generated SSH key: `id_ed25519` or `id_rsa`. |
| `tomSecretsCreateEntryAt` | `KdbxEntry tomSecretsCreateEntryAt(KdbxFile file, TomSecretsGenerationTarget target)` | **[D]** A new entry titled as the target at its root placement (`@<dimension>:<value>` groups, then the groups). |
| `tomSecretsIsRequestableFieldName` | `bool tomSecretsIsRequestableFieldName(String name, [TomSecretsRequestedFieldKind? kind])` | **[D]** Whether a request may name the field: not `Title`, a reserved or passkey name; a file field's name no path and no standard field. |
| `tomSecretsCheckRequestedFields` | `void tomSecretsCheckRequestedFields(List<TomSecretsRequestedField> fields)` | **[D]** 1 to 32 fields, each name once (`fields`). |
| `tomSecretsVaultDimensions` | `Map<String, List<String>> tomSecretsVaultDimensions(TomSecretsStore store)` | **[D]** The dimension values `store` uses, by dimension, sorted: its binding, its overlay groups' and the values its environment profiles allow (protocol.md 5.14 `vaults.list`). |
| `tomSecretsIsConfigEntry` | `bool tomSecretsIsConfigEntry(KdbxEntry entry)` | **[D]** Whether `entry` is of type `config` (protocol.md 5.13). |
| `tomSecretsConfigSecretField` | `String? tomSecretsConfigSecretField(KdbxEntry entry)` | **[D]** The first field of `entry` that would hold a secret (a protected value with text, else `attachment:<name>`), or null: a configuration entry answers null. |
| `tomSecretsConfigFieldsOf` | `Map<String, String> tomSecretsConfigFieldsOf(KdbxEntry entry)` | **[D]** The plain fields with text a configuration answers, but its `Title` and the product's own fields. |
| `tomSecretsWriteRequest` | `TomSecretsRequestWrite tomSecretsWriteRequest(KdbxFile file, TomSecretsGenerationTarget target, TomSecretsEntryRequest request)` | **[D]** A new entry with its fields empty, or the entry there with the fields it lacks added empty; the marker lists the fields of both requests; values never changed. |
| `tomSecretsRequestedFieldSet` | `bool tomSecretsRequestedFieldSet(KdbxEntry entry, TomSecretsRequestedField field)` | **[D]** Whether a field is set: a non-empty value, a file field's attachment not empty. |
| `tomSecretsRequestedFieldStates` | `Map<String, bool> tomSecretsRequestedFieldStates(KdbxEntry entry, List<TomSecretsRequestedField> fields)` | **[D]** Which fields are set, by name. |
| `tomSecretsPendingEntries` | `List<TomSecretsPendingEntry> tomSecretsPendingEntries(TomSecretsStore store)` | **[D]** The requested entries of a store with a field still empty. |
| `tomSecretsWritePgpKey` | `TomSecretsPgpKeyInfo? tomSecretsWritePgpKey(KdbxEntry entry, {String? privateArmored, String? publicArmored, String? passphrase})` | Makes `entry` a `pgp-key` entry: the secret and public key as attachments (the public key read from the secret one when not given), the passphrase in `Password`, Expires the key's expiry. Answers what the key says, or null for one the library does not read. |
| `tomSecretsPgpKeyOf` | `TomSecretsPgpKeyInfo? tomSecretsPgpKeyOf(KdbxEntry entry)` | What the key of a `pgp-key` entry says (read from its public key), or null. |
| `tomSecretsPgpPublicOf` | `String tomSecretsPgpPublicOf(String privateArmored)` | The public key block of a secret key block, as `gpg --export` writes it: every secret key packet replaced by its public key packet; needs no passphrase. |
| `tomSecretsTypedFileField` | `String? tomSecretsTypedFileField(KdbxEntry entry)` | The field `getFile` serves for a typed key entry asked without a field: a certificate's private key (or PKCS#12 bundle, else its certificate), a PGP key's secret key (else its public key); null for other entries. |
| `tomSecretsSshKeyOf` | `({String name, Uint8List bytes, TomSecretsSshKeyInfo info})? tomSecretsSshKeyOf(KdbxEntry entry)` | An entry's SSH key: the attachment its `KeeAgent.settings` names, else the first attachment holding a private key. |
| `tomSecretsWriteSshKey` | `void tomSecretsWriteSshKey(KdbxEntry entry, {required String attachmentName, required Uint8List privateKey, String? passphrase})` | Makes an entry an SSH key entry: `tsm.type` `ssh-key`, the key as a protected attachment, `KeeAgent.settings` naming it, the passphrase in `Password`. |
| `tomSecretsSshKeyCandidates` | `List<KdbxEntry> tomSecretsSshKeyCandidates(KdbxFile file)` | The entries holding an SSH private key that are not typed `ssh-key`: phase A's notes and KeePassXC's entries. |
| `tomSecretsMigrateSshKeys` | `List<KdbxEntry> tomSecretsMigrateSshKeys(KdbxFile file)` | Retypes them as SSH key entries (DP-5), each one's old state in its history. |
| `tomSecretsKeeAgentSettingsOf` | `TomSecretsKeeAgentSettings? tomSecretsKeeAgentSettingsOf(KdbxEntry entry)` | An entry's `KeeAgent.settings`, or null. |
| `tomSecretsWriteKeeAgentSettings` | `void tomSecretsWriteKeeAgentSettings(KdbxEntry entry, TomSecretsKeeAgentSettings settings)` | Writes an entry's `KeeAgent.settings`, its old state in its history. |
| `tomSecretsSshAgentStateOf` | `({TomSecretsSshAgentServing state, ({String name, Uint8List bytes, TomSecretsSshKeyInfo info})? key, bool confirm}) tomSecretsSshAgentStateOf(KdbxEntry entry)` | Whether the agent serves the entry's key, the key, and whether KeeAgent asks to confirm each use. |
| `tomSecretsSshVerify` | `Future<bool> tomSecretsSshVerify(List<int> publicKeyBlob, List<int> signature, List<int> data)` | Whether an SSH signature blob verifies (Ed25519, ECDSA, `rsa-sha2-256` / `-512`); used for `session-bind`. |
| `tomSecretsSshFingerprint` | `String tomSecretsSshFingerprint(List<int> blob)` | `SHA256:<base64>` of a public key. |
| `tomSecretsKnownHostNames` | `List<String> tomSecretsKnownHostNames(String text, List<int> hostKey)` | The plain names `known_hosts` lists for a host key (hashed, revoked and wildcard lines left out). |
| `tomSecretsBcryptPbkdf` | `Uint8List tomSecretsBcryptPbkdf(List<int> passphrase, List<int> salt, int length, int rounds)` | OpenBSD's `bcrypt_pbkdf`, the KDF of encrypted OpenSSH keys. |
| `tomSecretsMatchLogins` | `List<TomSecretsLoginMatch> tomSecretsMatchLogins(Iterable<TomSecretsIndexedEntry> entries, String url, {String? frameUrl})` | The login entries (type `login`, no overlays) whose URLs match the page by their `tsm.urlMatch` rule; with `frameUrl` the frame is matched, only when it is the same site as the page. Ordered: the exact host first, then the last used, then by title (protocol.md 5.7). |
| `tomSecretsMatchFileLogins` | `List<TomSecretsLoginMatch> tomSecretsMatchFileLogins(Iterable<TomSecretsIndexedEntry> entries, String fileKey)` | **[D]** The login entries (no overlays, rule not `never`) one of whose URLs is the file key exactly (the rule `file`, protocol.md 5.7); a file key never matches a page. Ordered the last used first, then by title. |
| `tomSecretsRekeyFileEntry` | `bool tomSecretsRekeyFileEntry(KdbxEntry entry, String fromKey, String toKey)` | **[D]** Moves a file key in the entry's URL fields (`rekeyFile`, protocol.md 5.5), keeping the field's protection; a field already holding `toKey` stays and `fromKey`'s goes. Answers whether the entry changed; `ArgumentError` for a text that is no file key. |
| `tomSecretsMatchSiteUrl` | `TomSecretsUrlMatchLevel? tomSecretsMatchSiteUrl(TomSecretsSiteUrl entry, TomSecretsSiteUrl page, {TomSecretsUrlMatchRule rule = TomSecretsUrlMatchRule.domain})` | How an entry URL matches a page under a rule, or null; `https` never on `http`, addresses and `localhost` by host and port. |
| `tomSecretsEntryUrls` | `List<String> tomSecretsEntryUrls(KdbxEntry entry)` | The entry's `URL`, then its `KP2A_URL*` fields in name order; empty ones left out. |
| `tomSecretsRegistrableDomain` | `String? tomSecretsRegistrableDomain(String host)` | The registrable domain of an ASCII host after the Public Suffix List (both sections), or null for a public suffix. |
| `tomSecretsAsciiHost` | `String tomSecretsAsciiHost(String host)` | The host lower-case, a trailing dot dropped, non-ASCII labels as punycode (RFC 3492), an IPv6 address without brackets. |
| `tomSecretsPasswordStrength` | `TomSecretsPasswordStrength tomSecretsPasswordStrength(String password, {List<String> userInputs = const []})` | The strength of `password` (zxcvbn, its first 100 characters); `userInputs` are words it should not be built from (the entry's title, user name, site). |
| `tomSecretsBreachCheckExcluded` | `bool tomSecretsBreachCheckExcluded(KdbxEntry entry)` | Whether an entry is kept out of the breach check (`tsm.breachCheck` `off`). |
| `tomSecretsSetBreachCheckExcluded` | `void tomSecretsSetBreachCheckExcluded(KdbxEntry entry, bool excluded)` | Keeps an entry out of the breach check, or lets it in again; its old state in its history. |
| `tomSecretsPasswordOf` | `String? tomSecretsPasswordOf(KdbxEntry entry)` | An entry's password, or null when it has none. |
| `tomSecretsPasswordChanged` | `DateTime? tomSecretsPasswordChanged(KdbxEntry entry)` | When an entry's current password was set, read from its history. |
| `tomSecretsPasswordHash` | `String tomSecretsPasswordHash(String password)` | The SHA-1 of a password in upper-case hex, as the range API compares it; kept in memory only. |
| `tomSecretsHealthReport` | `TomSecretsHealthReport tomSecretsHealthReport(Iterable<TomSecretsHealthEntry> entries, {required DateTime now, TomSecretsHealthPolicy policy = const TomSecretsHealthPolicy(), int? Function(TomSecretsHealthEntry entry, String password)? breachCount})` | The health report: weak, reused, old and breached login passwords, expiring entries, short SSH keys. |
| `tomSecretsAutoTypeValues` | `String? Function(String name) tomSecretsAutoTypeValues(KdbxEntry entry, {DateTime? now})` | An entry's placeholder values: `{USERNAME}`, `{PASSWORD}`, `{TITLE}`, `{URL}`, `{NOTES}`, `{TOTP}`, `{S:<field>}`. |
| `tomSecretsParseAutoType` | `List<TomSecretsAutoTypeAction> tomSecretsParseAutoType(String sequence, {required String? Function(String name) values})` | Parses a sequence in KeePass's syntax: placeholders as text, special keys with repeat counts, `+ ^ % @` modifiers on a key or a group, `~`, `{DELAY n}`, `{DELAY=n}`, escaped characters. |
| `tomSecretsAutoTypeWindowMatches` | `bool tomSecretsAutoTypeWindowMatches(String pattern, String title)` | Whether a window title matches an association pattern: `*`/`?` wildcards over the whole title or `//regex//`, any case. |
| `tomSecretsAutoTypeEnabled` | `bool tomSecretsAutoTypeEnabled(KdbxEntry entry)` | Whether auto-type is on for an entry (its own setting and the nearest group's). |
| `tomSecretsAutoTypeSequenceFor` | `String? tomSecretsAutoTypeSequenceFor(KdbxEntry entry, {String? windowTitle})` | The sequence typed for an entry into a window: a matching association's, else the entry's, the group's, the default; null when off. |
| `tomSecretsAutoTypeCandidates` | `List<TomSecretsAutoTypeCandidate> tomSecretsAutoTypeCandidates(Iterable<(String, KdbxEntry)> entries, String windowTitle)` | The logins and API tokens fitting a window: a matching association first, then titles the window title holds. |
| `tomSecretsMaxAgeDaysOf` | `int? tomSecretsMaxAgeDaysOf(String? text)` | A maximum age in days read from `text`: a positive whole number, else null (the next level's age holds). |
| `tomSecretsAgeRemindersApply` | `bool tomSecretsAgeRemindersApply(TomSecretsVaultKind kind, {bool development = false})` | Whether a vault of `kind` gets age reminders: a `system` vault always, a `development` vault only where the device opts in (`security.ageReminders: true`), the others never. |
| `tomSecretsSecretChanged` | `DateTime? tomSecretsSecretChanged(KdbxEntry entry)` | When the entry's secret material was last changed: its Password, or for a typed key or a password-less entry its attachments; the save time of the oldest version back from the current one that still holds it. Null without times. |
| `tomSecretsSecretAges` | `List<TomSecretsSecretAge> tomSecretsSecretAges(KdbxFile file, {required String store, int? deviceMaxAgeDays, bool development = false})` | The ages of a vault's entries, each with its maximum (the entry's, the vault's, 365 days; `deviceMaxAgeDays` only shortens); empty for a kind without reminders. The recycle bin, the product's groups, the metadata entry and entries without secret material are left out. |
| `tomSecretsProfileDigest` | `String tomSecretsProfileDigest({required String profile, required Map<String, String> dimensions, required List<({String name, String reference, String delivery})> variables})` | **[D]** SHA-256 (hex) of the canonical JSON of a plan's profile, dimensions and variables: what a `tsm-env` grant names. |
| `tomSecretsResolveProfile` | `TomSecretsProfilePlan tomSecretsResolveProfile(TomSecretsResolver resolver, String reference, {Map<String, String> dimensions, TomSecretsProfileDelivery Function(TomSecretsIndexedEntry)? deliveryOf})` | **[D]** Resolves a profile into its plan without reading a value: its dimension rules, its overlay, its includes (a cycle refused), each variable once, each reference resolving; `deliveryOf` decides a variable naming no delivery (default `env`). |
| `tomSecretsIsSystemStore` | `bool tomSecretsIsSystemStore(TomSecretsStore store)` | **[D]** Whether `store` is a `system` vault. |
