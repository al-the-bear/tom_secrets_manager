# Tom Secrets Core API Reference: First Run and Device Settings Module

## Table of Contents

- [Overview](#overview)
- [Class Hierarchy](#class-hierarchy)
- [Types](#types)
  - [TomSecretsFirstRunProblem](#tomsecretsfirstrunproblem)
  - [TomSecretsFirstRunException](#tomsecretsfirstrunexception)
  - [TomSecretsGitHubRepositoryCheck](#tomsecretsgithubrepositorycheck)
  - [TomSecretsFirstRunSetup](#tomsecretsfirstrunsetup)
  - [TomSecretsFirstRunResult](#tomsecretsfirstrunresult)
  - [TomSecretsFirstRun](#tomsecretsfirstrun)
  - [TomSecretsDeviceKeyMode](#tomsecretsdevicekeymode)
  - [TomSecretsLockMode](#tomsecretslockmode)
  - [TomSecretsLockPolicy](#tomsecretslockpolicy)
  - [TomSecretsDeviceKeyException](#tomsecretsdevicekeyexception)
  - [TomSecretsDeviceSettings](#tomsecretsdevicesettings)
  - [TomSecretsDeviceKeys](#tomsecretsdevicekeys)
  - [TomSecretsDeviceContainer](#tomsecretsdevicecontainer)
  - [TomSecretsKeychainBundleStore](#tomsecretskeychainbundlestore)
  - [TomSecretsStagedSecretStore](#tomsecretsstagedsecretstore)
  - [TomSecretsStateVersionException](#tomsecretsstateversionexception)
- [Global Functions and Constants](#global-functions-and-constants)

---

## Overview

The device module sets a machine up and keeps its local settings: the first run
(the primary vault created or opened, its protection layers, the machine's
settings, the keys in the device keychain, or everything taken from a pairing
bundle) and the device settings container with its lock policies and the place
its key is kept (OS keychain, primary vault or key file).

Source files: `lib/src/first_run.dart`, `lib/src/github_primary_location.dart`,
`lib/src/device_settings.dart`.

---

## Class Hierarchy

```text
Object
├── TomSecretsFirstRunProblem (enum)
├── TomSecretsFirstRunException
├── TomSecretsGitHubRepositoryCheck
├── TomSecretsFirstRunSetup
├── TomSecretsFirstRunResult
├── TomSecretsFirstRun
├── TomSecretsDeviceKeyMode (enum)
├── TomSecretsLockMode (enum)
├── TomSecretsLockPolicy
├── TomSecretsDeviceKeyException
├── TomSecretsDeviceSettings
├── TomSecretsDeviceKeys
└── TomSecretsDeviceContainer
```

---

## Types

### TomSecretsFirstRunProblem

Why the first run cannot go on.

**Kind:** `enum`

#### Values

| Value | Description |
| --- | --- |
| `tokenRefused` | GitHub refused the token (401, or 403 without a rate limit). |
| `repositoryNotFound` | The repository does not exist, or the token cannot see it. |
| `repositoryEmpty` | The repository has no commit yet: GitHub cannot take a file into it through the REST API. Create it with a README. |
| `unreachable` | GitHub (or the disk) could not be reached. |
| `primaryExists` | A new primary would replace a file that is already there. |
| `primaryNotFound` | The primary to open is not there. |
| `wrongPassword` | The master password (with the key file) does not open the primary. |
| `repositoryKeyNeeded` | The primary is outer encrypted and no repository key was given. |
| `repositoryKeyWrong` | The repository key given has no slot in the primary, or the file is damaged. |
| `notAVault` | The file is not a vault this product reads. |
| `inconsistent` | The locator, the protection layers and the file name do not agree (a `.tsmx` name without a repository key, or the other way round). |
| `keychainNeeded` | Keys are to be kept and there is no keychain. |
| `alreadySetUp` | The machine is set up already: `bootstrap.yaml` is there. |
| `dataDirectory` | The data directory is no folder, another user's, or cannot be made this user's alone. |

---

### TomSecretsFirstRunException

The first run cannot go on, for `problem`.

**Kind:** `final class` · **Implements:** `Exception`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsFirstRunException(problem, message)` | — | A `problem` described by `message`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `problem` | `TomSecretsFirstRunProblem` | What is wrong. |
| `message` | `String` | What it means, for the user. |

---

### TomSecretsGitHubRepositoryCheck

A GitHub repository as a token sees it.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsGitHubRepositoryCheck({defaultBranch, expires})` | const | The repository's `defaultBranch`; the token `expires` then (null: no expiry reported). |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `defaultBranch` | `String` | The repository's default branch. |
| `expires` | `DateTime?` | When the token expires, as GitHub reports it, or null. |

---

### TomSecretsFirstRunSetup

What the first run sets up.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsFirstRunSetup({primary, create, masterPassword, keyFile, repositoryKey, cipher, githubToken, githubTokenExpires, settings, deviceKey, host})` | — | A setup of the primary at `primary`, `create`d or opened, with `masterPassword` and the optional layers; `settings` and `deviceKey` for this machine. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `primary` | `TomSecretsVaultLocator` | Where the primary is. |
| `create` | `bool` | Whether a new primary is created (else an existing one is opened). |
| `masterPassword` | `String` | The master password. |
| `keyFile` | `Uint8List?` | The key file's bytes (a new one from `TomSecretsKeyFile.toBytes`, or one chosen), or null for none. |
| `repositoryKey` | `TomSecretsRepositoryKey?` | The repository's outer key, or null for none. |
| `cipher` | `TomSecretsOuterCipher` | The outer cipher of a new primary (an existing one keeps its own). |
| `githubToken` | `String?` | The GitHub token for the primary's repository (a `github:` primary). |
| `githubTokenExpires` | `DateTime?` | The token's expiry as entered, or null (then GitHub's report is kept). |
| `settings` | `TomSecretsDeviceSettings` | The machine's settings: its default environment, the files it serves, the lock modes. |
| `deviceKey` | `TomSecretsDeviceKeyMode` | Where the device settings container's key is kept. |
| `host` | `String?` | The host name, when it is to differ from `tomSecretsDefaultHost`. |

---

### TomSecretsFirstRunResult

What the first run did.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsFirstRunResult({bootstrapPath, created, deviceKey, keysDue, githubTokenExpires})` | const | The result. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `bootstrapPath` | `String` | The `bootstrap.yaml` written. |
| `created` | `bool` | Whether a new primary was written. |
| `deviceKey` | `TomSecretsDeviceKeyMode` | Where the device settings container's key went (`auto` decided). |
| `keysDue` | `DateTime?` | The primary's `tsm.keys-due`, when one was set. |
| `githubTokenExpires` | `DateTime?` | The GitHub token's expiry kept, or null. |

---

### TomSecretsFirstRun

The first run of a machine, writing into `dataDirectory` and `keychain`.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsFirstRun({dataDirectory, keychain, secureDataDirectory = true, httpClient, githubBaseUrl, argon2, clock})` | — | A first run for the data directory `dataDirectory` (where `bootstrap.yaml` goes), keeping keys in `keychain` (null: none on this machine), reaching GitHub at `githubBaseUrl` through `httpClient`; new vaults keyed with `argon2`. `secureDataDirectory` false leaves the data directory's access as it is: a system install's installer gives it to the service's own account. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `dataDirectory` | `String` | The data directory. |
| `secureDataDirectory` | `bool` | Whether the first run makes the data directory the user's alone. |
| `keychain` | `TomSecretStore?` | The device keychain, or null. |
| `githubBaseUrl` | `String` | GitHub's API. |
| `argon2` | `KdbxArgon2` | The key derivation of a new vault. |
| `bootstrapPath` | `String` | The bootstrap file the first run writes. |
| `deviceContainerPath` | `String` | The device settings container's file (the bootstrap's default). |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `checkGitHub({owner, repository, token})` | `Future<TomSecretsGitHubRepositoryCheck>` | Checks that `token` sees `owner`/`repository`: answers its default branch and the token's expiry GitHub reports. Throws `TomSecretsFirstRunException` (`tokenRefused`, `repositoryNotFound`, `unreachable`). |
| `run(setup)` | `Future<TomSecretsFirstRunResult>` | Sets the machine up as `setup` says; see the library comment for the order. Throws `TomSecretsFirstRunException`; nothing is written to the keychain, the container or the bootstrap before the primary opened (or was written), and the bootstrap only when everything else succeeded. |
| `runPaired(receipt, {masterPassword, settings, deviceKey})` | `Future<TomSecretsFirstRunResult>` | Sets the machine up from a pairing `receipt`: the bundle's primary opened with `masterPassword` and its keys and token from the bundle, `settings` and `deviceKey` as for `run`; then the keys of every further vault of the bundle and its tokens kept in the keychain, and this machine's trust material written into the device settings container with the giving device recorded: it approves for this machine, and this machine approves for it (its link key and address, the approval-token key the pairing derived). |
| `runPairedServer(receipt, {containerKey, settings})` | `Future<TomSecretsFirstRunResult>` | Sets a server up in server mode from a server's pairing `receipt` (protocol.md 9.8), without a master password: the device settings container opened with `containerKey` (the identity key's derived key), holding `settings`, the trust material with the giving device recorded, the GitHub tokens (the container's server tokens) and the giver's versions; `bootstrap.yaml` naming the key file (`host_keys:`). |
| `runEnrolled(bundle, {required device, required containerKey, settings})` | `Future<TomSecretsTrust>` | **[D]** Sets a machine up to join the server group of `bundle` by enrollment (protocol.md 6.27, E2 and E3), in server mode without a master password: fresh trust material for `device` (its own approver and slot keys), the bundle's approvers recorded as the only approvers it trusts, the bundle's read token for the control location kept as a server token, `settings` in the device settings container opened with `containerKey`; answers the trust material, whose keys the enrollment request names. |

---

### TomSecretsDeviceKeyMode

Where the device settings container's key is kept.

**Kind:** `enum`

#### Values

| Value | Description |
| --- | --- |
| `auto` | The keychain where one is available, else `vault` (the default). |
| `keychain` | The OS keychain; the service refuses to start without an unlocked one. |
| `vault` | The primary vault, overlay entry `@host:<host>/.tom-secrets/device`. |
| `keyfile` | A key file (mode 0600; on Windows an ACL of the user) beside the container. |

#### Static Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `parse(name)` | `TomSecretsDeviceKeyMode` | The mode named `name`. |

---

### TomSecretsLockMode

How a lock policy relocks.

**Kind:** `enum`

#### Values

| Value | Description |
| --- | --- |
| `never` | (a) Automatic locking is off. |
| `idle` | (b) Relock after an idle period; unlock again with the master password. |
| `osUnlock` | (c) Relock after an idle period or at the screen lock; unlock again with the OS unlock (Touch ID, Windows Hello) through the attached app. Without an app, and on Linux, it behaves like `idle`. |

---

### TomSecretsLockPolicy

A lock policy.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsLockPolicy({mode, idle, maxUnlocked, lockOnSleep})` | const | A policy of `mode` relocking after `idle` input idle time; `maxUnlocked` caps the unlocked time whatever the input (null: off); `lockOnSleep` asks the app to lock the service on system sleep. |
| `TomSecretsLockPolicy.fromJson(json)` | factory | From the stored JSON. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `mode` | `TomSecretsLockMode` | The mode. |
| `idle` | `Duration` | The idle period of modes (b) and (c). |
| `maxUnlocked` | `Duration?` | The longest unlocked time, or null. |
| `lockOnSleep` | `bool` | Whether the app locks the service on system sleep. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `toJson()` | `Map<String, Object?>` | The JSON kept in the device settings. |
| `shouldLock({idle, unlockedFor})` | `bool` | Whether to lock now, the input having been idle `idle` (null: cannot be measured, headless) and the service unlocked for `unlockedFor`; the longest unlocked time holds everywhere, a headless service never locks on idle. |

---

### TomSecretsDeviceKeyException

The device settings container's key could not be had.

**Kind:** `final class` · **Implements:** `Exception`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsDeviceKeyException(message)` | — | A problem described by `message`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `message` | `String` | What is wrong. |

---

### TomSecretsDeviceSettings

What the device settings hold. The keys of later parts (approver and
approval-link keys, the audit-log key) are added by their parts.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsDeviceSettings({serviceLock, appLock, defaultEnvironment, servedStores, servePrimary, refreshMinutes, offlineCache, keyExpiryWarningDays, approvalTimeout, codeTimeout, approvalLink, remoteAdmin, otherKeyWarningDays, keyPairAgeMonths, primaryKeyAgeMonths, vaultKeyAgeMonths, memberKeyAgeMonths, memoryOnlyApplied, quickUnlockPin, browserDevelopmentExtension, allowedInjectionVariables, security, alerts, secretMaxAgeDays})` | const | Settings with the defaults for every value not given. |
| `TomSecretsDeviceSettings.fromJson(json)` | factory | From the stored JSON; a value missing takes its default. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `serviceLock` | `TomSecretsLockPolicy` | The service's lock mode. |
| `appLock` | `TomSecretsLockPolicy` | The app's lock mode, kept here for the app. |
| `defaultEnvironment` | `String?` | The machine's default environment (`env`), or null. |
| `servedStores` | `List<String>?` | The vaults beside the primary this machine serves, or null for every one; the primary itself follows `servePrimary`. |
| `servePrimary` | `bool` | Whether this machine serves the primary vault's own entries to its clients (on by default); a server turns it off. |
| `refreshMinutes` | `int` | The refresh interval in minutes; 0 switches it off. |
| `offlineCache` | `bool` | Whether the offline cache is kept (default false: the vaults are kept in memory only). |
| `keyExpiryWarningDays` | `int` | How many days before a key expires the reminders start. |
| `approvalTimeout` | `Duration` | How long a request waits for an unlock or an approval. |
| `codeTimeout` | `Duration` | How long an approval code is valid. |
| `approvalLink` | `String?` | Where this host's approval link listens (`address:port`, its VPN or LAN address, never all interfaces); null: no link. |
| `remoteAdmin` | `String?` | Where a standalone service listens for the manager apps paired with it for remote admin (`address:port`); null: it does not (protocol.md 6.9). An in-app service never listens. |
| `otherKeyWarningDays` | `int` | How many days before its due date the reminders of a key other than the GitHub token start (Reminders, default 30). |
| `keyPairAgeMonths` | `int` | The rotation age of the approver and approval-link key pairs, in months (default 24). |
| `primaryKeyAgeMonths` | `int` | The rotation age a new key file or repository key of the primary vault gets, in months (default 24; rotating them means pairing again). |
| `vaultKeyAgeMonths` | `int` | The rotation age a new key file or repository key of every other vault gets, in months (default 12). |
| `memberKeyAgeMonths` | `int` | **[C]** The rotation age of the user's member key, in months (default 24), counted from its entry's creation. |
| `quickUnlockPin` | `bool` | Whether quick unlock with a PIN is on (default off): the only thing kept about the PIN; the PIN and the keys it seals live in the running service's memory. |
| `browserDevelopmentExtension` | `bool` | Whether the browser extension's development build, whose key is public, is admitted (default off); only a development build of the service and the browser host (`-Dtsm.development=true`) honours it. |
| `security` | `Map<String, bool>` | The `security.<feature>` switches by their full setting name (protocol.md 6.12): each turns a relaxation of the device's security profile off, or on where the profile allows it (a looser value is ignored, `tomSecretsEffectiveRelaxations`). |
| `alerts` | `Map<String, Object>` | The `security.alerts.*` settings (protocol.md 7.8) by their full setting name, a switch (`bool`) or a threshold (`int`): what makes the unusual-use alerts an approver computes from this host's shipped audit stricter than the profile; the service keeps them, the approvers read them. |
| `secretMaxAgeDays` | `int?` | The longest a system secret may go unchanged on this device, in days: shortens every vault's and entry's `tsm.maxAgeDays`, never lengthens one; null: the vaults' own ages hold. |
| `allowedInjectionVariables` | `List<String>` | The injection variables (`LD_PRELOAD`, `PYTHONPATH`, `NODE_OPTIONS`, ...) a requesting process may carry on this device (protocol.md 7.1): by default none, so a request from a process started with one is refused (`denied`, reason `injected`); a name listed here is allowed, whatever its value, only for a request of development secrets on a development profile (`tomSecretsAllowedInjectionVariables`, decision 83). |
| `memoryOnlyApplied` | `bool` | Whether these settings took the in-memory default (true for settings made now; false for settings stored without the marker, which the service turns to the default once). |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `withMemoryOnlyApplied()` | `TomSecretsDeviceSettings` | These settings with the offline cache off and the marker set; every other value kept. |
| `withQuickUnlockPin(bool on)` | `TomSecretsDeviceSettings` | These settings with `quickUnlockPin` set; every other value kept. |
| `toJson()` | `Map<String, Object?>` | The JSON kept in the container. |

---

### TomSecretsDeviceKeys

The container's key, by the mode `bootstrap.yaml` names.

**Kind:** `final class`

#### Constructors

| Constructor | Kind | Description |
| --- | --- | --- |
| `TomSecretsDeviceKeys({mode, host, containerPath, keychain})` | — | Keys for the container at `containerPath` of `host`; `keychain` the OS keychain, null where none is available. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `mode` | `TomSecretsDeviceKeyMode` | The configured mode. |
| `host` | `String` | This machine's host name. |
| `containerPath` | `String` | The container's file. |
| `keychain` | `TomSecretStore?` | The OS keychain, or null. |
| `keychainHandle` | `String` | The keychain handle of this machine's container key. |
| `keyFilePath` | `String` | The key file beside the container. |
| `vaultPath` | `List<String>` | The overlay path of the vault entry holding the key. |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `keychainAvailable()` | `Future<bool>` | Whether a keychain answers (a read that fails means none is available, or it is locked). |
| `effectiveMode()` | `Future<TomSecretsDeviceKeyMode>` | The mode in effect: `mode`, with `auto` decided (keychain where one is available, else vault). Throws `TomSecretsDeviceKeyException` for `keychain` without an available keychain: the service refuses to start. |
| `keyFor({primary, savePrimary})` | `Future<String>` | The container's key, minted on first use. `primary` is the unlocked primary vault; with the `vault` mode a new key is written into it and `savePrimary` saves it. |

---

### TomSecretsDeviceContainer

The device settings container, opened with its key. Two services of one
user may hold it at once (the manager app's own service beside a standalone
one): every write takes the file lock `<container>.lock`, reads the file
again and changes only its own part; `refresh` takes up what the other
wrote.

**Kind:** `final class`

#### Static Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `open(path, key)` | `Future<TomSecretsDeviceContainer>` | Opens (or creates in memory) the container at `path` with `key`. |

#### Properties

| Property | Type | Description |
| --- | --- | --- |
| `path` | `String` | The container's file. |
| `knownVersions` | `TomSecretsKnownVersions` | The highest version this device has seen of each vault (group `vault-versions`). |
| `revokedGrants` | `Set<String>` | The ids of the grants this device has seen revoked (group `revocations`). |
| `serverTokens` | `Map<String, ({String token, DateTime? expires})>` | A server's GitHub tokens by repository (server mode, group `server-tokens`). |
| `writeServerTokens(tokens)` | `Future<void>` | Replaces the server's GitHub tokens and commits the container. |
| `settings` | `TomSecretsDeviceSettings` | The settings as read (defaults for what is not stored). |

#### Methods

| Method | Return Type | Description |
| --- | --- | --- |
| `trust(device, {now})` | `Future<TomSecretsTrust>` | The device's trust material (its keys, the approvers and hosts it recorded), created for `device` (its key pairs dated `now`) and committed when the container holds none yet. |
| `writeTrust(value)` | `Future<void>` | Replaces the trust material and commits the container. |
| `write(value)` | `Future<void>` | Replaces the settings and commits the container. |
| `rekey(key)` | `Future<void>` | Puts the container under `key` (a server moved into server mode): everything it holds written again into a new file beside it that replaces it, its mode kept. |
| `seeVersions(versions)` | `Future<bool>` | Records the versions seen (locator → version); each one higher than the version known is kept and written (protocol.md 6.8); whether anything was. |
| `acceptVersion(locator, version)` | `Future<void>` | Takes `version` as known even when it is lower: the user chose the older file. |
| `rememberRevoked(ids)` | `Future<bool>` | Keeps the revoked grant ids; whether any was new. |
| `refresh()` | `Future<bool>` | Takes up what another service of this user wrote since this one last read or wrote the file (the trust into the object held, unless it is unchanged there); whether anything changed. |

---

### TomSecretsKeychainBundleStore

`TomSecretStore` (with `TomSecretStoreAvailability`) over a program's one
macOS keychain item, `tom_core_storage`'s `TomMacKeychainItem`, whose
access list trusts that program alone (configuration.md, The keychain): the
service's and the manager app's stores on macOS.

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsKeychainBundleStore(TomMacKeychainItem bundle)` | constructor | The store over [bundle] |
| `read` / `write` / `delete` / `isAvailable` | | As `TomSecretStore`; a failing call throws `TomSecretStoreException` |
| `migrate(bool Function(String handle) owns, {TomMacLegacyKeychain? legacy})` | `Future<List<String>>` | Moves the legacy `security`-made items [owns] picks into the item and deletes them (default: [tomSecretsLegacyKeychain]); nothing when the keychain cannot be read now |

The product's names over `tom_core_storage`'s keychain:
`tomSecretsKeychainItem({account, label, keychainPath})` (its item under
the service `tom-secrets-manager`), `tomSecretsLegacyKeychain({keychainPath})`
(the `security`-made items, the product's own items left out) and
`tomSecretsDeleteDataDirectoryKeychainItems(dataDirectory, {keychainPath})`,
which deletes a data directory's identity key item and service item
without reading them and answers how many were there (for a test that
started the service in a scratch data directory; an item another program
made is deleted with the `security` command).

### TomSecretsStagedSecretStore

The secrets a First run makes in the manager app, held in memory and handed
to the service over the admin connection (`keychain.take`, protocol.md 6.3),
which keeps them in its own item: `entries`, `isEmpty`, `clear()`; reads and
writes as `TomSecretStore`; `isAvailable` answers what the `available`
callback says about the keychain the service will use.

### TomSecretsGitHubLocationState

What a primary's place in a repository holds (the First run).

**Kind:** `enum` · **Values:** `free` (reachable, nothing there: a new primary
can be created), `vault` (a KDBX or `.tsmx` vault is there), `notAVault` (a file
that is no vault)

---

### TomSecretsGitHubPrimaryLocation

The place a `github:` locator names, seen with a token (the First run's check
and its new primary).

**Kind:** `final class`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsGitHubPrimaryLocation(locator, {required token, required device, httpClient, baseUrl})` | constructor | The place of `locator`; commits made in `device`'s name. |
| `locator` | `TomSecretsGitHubLocator` | Where the primary is to be. |
| `device` | `String` | The device the commits are made for. |
| `inspect()` | `Future<TomSecretsGitHubLocationState>` | What the place holds; throws `TomSecretsFirstRunException` (`tokenRefused`, `repositoryNotFound`, `repositoryEmpty`, `unreachable`). |
| `createPrimary(...)` | `Future<void>` | A new, empty primary there in one commit; `primaryExists` when the place is not free. |
| `close()` | `void` | Ends the connections. |

---

### TomSecretsStateVersionException

A state file written by a newer version than this code reads.

**Kind:** `final class` · **Implements:** `Exception`

| Member | Type | Description |
| --- | --- | --- |
| `TomSecretsStateVersionException(component, found, known, {service})` | const | `component`'s state is at `found`, this code reads up to `known`; `service`, when known, the service version that wrote it. |
| `component` | `String` | The state component (`container`, `trust`, `hostKeys`, `groupKeys`, `audit`, `storeHeads`). |
| `found` | `int` | Its state version. |
| `known` | `int` | The highest this code reads. |
| `service` | `String?` | The service version that wrote it, when known. |
| `message` | `String` | What to do, in words. |

---

## Global Functions and Constants

### Constants

| Constant | Type | Description |
| --- | --- | --- |
| `tomSecretsPrimaryKeyMonths` | `int` | How long a new primary's key file and repository key are good for before they are due for rotation. |
| `tomSecretsDeviceNamespace` | `String` | The settings namespace of the product. |
| `tomSecretsDeviceGroup` | `String` | The settings group the device settings are kept in, as one fragment. |
| `tomSecretsTrustGroup` | `String` | The container's group of the device's trust material (keys, recorded approvers and hosts). |
| `tomSecretsVersionsGroup` | `String` | The container's group of the highest version this device has seen of each vault (protocol.md 6.8). |
| `tomSecretsServerTokensGroup` | `String` | The container's group of a server's GitHub tokens (server mode, protocol.md 6.11): `server-tokens`. |
| `tomSecretsRevocationsGroup` | `String` | The container's group of the grant revocations this device has seen (protocol.md 7.3): kept, so a rolled-back vault cannot bring a revoked grant back. |
| `tomSecretsStateGroup` | `String` | **[D]** The container's group holding its state versions (protocol.md 6.31): `{"stateVersion": {"container": n, "trust": n}}`, written with every save, read before anything else. |
| `tomSecretsContainerStateVersion` | `int` | The device settings container's format (its `state` fragment). |
| `tomSecretsTrustStateVersion` | `int` | The trust material's format (the container's `trust` fragment). |
| `tomSecretsHostKeysStateVersion` | `int` | The server key file's format (`tsm-hostkeys-v1`, its `stateVersion`). |
| `tomSecretsGroupKeysStateVersion` | `int` | The server group key file's format (`tsm-groupkeys-v1`, its `stateVersion`). |
| `tomSecretsStoreHeadsStateVersion` | `int` | The store heads' format (`store-heads.json`, its `stateVersion`). |

### Functions

| Function | Signature | Description |
| --- | --- | --- |
| `tomSecretsThrowGitHubFirstRunProblem` | `Never tomSecretsThrowGitHubFirstRunProblem(Object error, StackTrace stack, String slug)` | The error a GitHub write or read of `slug` failed with, as the `TomSecretsFirstRunException` the user is told; any other error thrown again. |
| `tomSecretsLooksLikeVault` | `bool tomSecretsLooksLikeVault(String fileName, Uint8List bytes)` | Whether the file is a vault this product reads: KDBX by its signature, `.tsmx` by its outer header. |
| `tomSecretsDefaultHost` | `String tomSecretsDefaultHost()` | The host name the service goes by when `bootstrap.yaml` names none: the machine's name up to its first dot, in lower case. |
| `tomSecretsKeysDue` | `DateTime tomSecretsKeysDue(DateTime created, {int months = 24})` | The due date of keys created at `created`: `months` later, the day kept (the last of the month where that month is shorter). |
| `tomSecretsReportedStateVersion` | `int tomSecretsReportedStateVersion(Map<String, Object?> versions, String component, {int fallback = 1})` | The state version `versions` (a member's or a service's reported `versions`, protocol.md 6.32) names for `component`: `state` as a map of components, or (an enrollment from before) one integer for all; `fallback` when it names none. |
| `tomSecretsProtocolCompatible` | `bool tomSecretsProtocolCompatible(int ours, int theirs)` | Whether a member speaking protocol `theirs` works beside one speaking `ours`: a group tolerates versions n and n-1 (protocol.md 6.31). |
| `tomSecretsSameVersions` | `bool tomSecretsSameVersions(Map<String, Object?> a, Map<String, Object?> b)` | Whether two reported `versions` (protocol.md 6.32) name the same service, protocol, features and state versions. |
