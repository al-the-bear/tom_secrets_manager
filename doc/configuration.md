# The configuration reference

Everything that configures Tom Secrets Manager, in one place: where its
files are, every key of every configuration file, every setting, every
field the vaults carry, every environment variable, the files the
integrations write, and the build's settings. Each entry names its type,
its default, where it is set and which component reads it.

The reference is complete by construction: `buildkit :pipeline ci -- :docs` runs
`tom_secrets_build/tool/check_configuration.mjs`, which collects every
environment variable, setting key, preference key and `tsm.*` field name the
code reads and fails when one is missing here.

## Where things are

This diagram shows a desktop's folders and what each holds.

![The folders of a desktop](images/diagrams/configuration/1-folders.svg)

<!-- diagram 1-folders
```mermaid
flowchart LR
  data["Data directory<br/&gt;bootstrap.yaml<br/&gt;device-settings.kdbx<br/&gt;cache/, audit/<br/&gt;service.log<br/&gt;app-preferences.json"]:::file
  run["Runtime directory<br/&gt;client.sock, admin.sock,<br/&gt;agent.sock<br/&gt;service.lock, service.json"]:::file
  group["App Group container<br/&gt;(macOS)<br/&gt;tsm/client.sock<br/&gt;TomSecretsAutofill/"]:::file
  kc{{"OS keychain:<br/&gt;keys and tokens"}}:::key
  data ~~~ run
  run ~~~ group
  group ~~~ kc
```
-->

The data directory holds what lasts; the runtime directory exists only
while the service runs and is the user's alone; the App Group container is
where the sandboxed macOS extensions reach the service; the keychain holds
every key and token.

### The data directory

| OS | Path |
| --- | --- |
| macOS | `$HOME/Library/Application Support/TomSecretsManager` |
| Windows | `%LOCALAPPDATA%\TomSecretsManager` |
| Linux | `$XDG_DATA_HOME/tom-secrets-manager`, else `$HOME/.local/share/tom-secrets-manager` |

`TSM_DATA_DIR` overrides it. A Windows system install's service has its
own (below). The service takes the folder of the
`bootstrap.yaml` it starts with as its data directory. Read by
`tomSecretsDataDirectory` (`tom_secrets_client`'s admin library), used by the
app and `tsm`.

It is the user's alone: the First run, `tsm pair`, the app and every start
of the service make it mode 0700 (on Windows, the inheritance cut and only
the user and SYSTEM), the service's files are written 0600 (umask 077), and
a start tightens a looser folder and everything in it (logged as
`data_directory_tightened`). A data directory another user owns stops the
start (exit code 8). A cache directory set outside it is treated the same
way.

| File | Holds | Written by |
| --- | --- | --- |
| `bootstrap.yaml` | the service's start configuration (below) | the First run, `tsm pair`, the service |
| `device-settings.kdbx` | the device settings and trust material, the highest version seen of each vault and the grant revocations seen (KDBX) | the service |
| `device-settings.kdbx.key` | the container's key in key-file mode (mode 0600) | the service |
| `device-settings.kdbx.lock` | held while the container is written, so the app's own service and a service of its own never write it at once | the service |
| `service-identity.json` | the service's identity key (mode 0600): the public key, when it was made, the statements of the keys it replaced, and where the secret key is (`secret`: the macOS keychain item, the DPAPI blob on Windows, the TPM seal of a system install) or the secret key itself (`secretKey`, on Linux, or where no store took it) | the service, at its first start; the First run and `tsm pair` when the machine is set up by pairing (with the secret key in it, which the service moves into its store at its next start) |
| `admin-risk.json` | a server's acknowledgement of the admin-breach warning given on the machine itself (`{acknowledged, by, at, level, vaults[], warning?}`, protocol.md 6.11): what `status.adminRisk` compares with the vaults served and the protection level, audited at every unlock | `tsm pair --server`, `tsm server switch`, `tsm server acknowledge-risk` |
| `cache/` | the offline cache, while `offlineCache` is on: `<owner>/<repository>/<path>` and `<path>.tsm-cache.json` beside each file (locator, head, blob id, fetch time) | the service |
| `audit/<yyyy-mm-dd>.log` | the audit log, one encrypted record per line (an entry of the shipped chain, or a record kept local), kept 90 days and, on a device with approvers, until an approver acknowledged every entry in it (protocol.md 7.7) | the service |
| `audit/chain.state`, `audit/heads.log` | the audit chain's state (its last entry and hash, the acknowledged entry, the last signed head, the repository batches written) and the signed heads, encrypted under the audit-log key | the service |
| `audit-app/` | the audit log of the manager app's own service while a service of its own runs beside it (protocol.md 6.7): kept apart, never shipped | the app's own service |
| `sealed-state.json` | where a server group member seals its state (`{to, store, endpoint?, member}`, protocol.md 6.31), so it seals it again after each change and a restored instance goes on doing so | the service (`tsm state seal`) |
| `audit-hosts/<host>/` | on an approver, the audit chain each host it approves for shipped: `entries.log`, `heads.log` and `state`, encrypted under this device's audit-log key (protocol.md 7.7) | the service |
| `service.log`, `service.log.1` to `.3` | the operational log, rotated at 1 MiB | the service |
| `service-app.log`, `.1` to `.3` | the operational log of the manager app's own service (protocol.md 6.7) | the app's own service |
| `agent_keys.json` | the public keys the ssh-agent lists while locked | the service |
| `enrollment.json` | a machine enrolling into a server group (protocol.md 6.27): the bundle's public part (group, key file, approvers, relays, the group's tsm server, whether it is writable) and, for E3, its request and its id on the tsm server (`storeId`), sent again every hour (or asked after on the server) until the group key file opens for it; deleted then | the enrollment mode, the service |
| `control/hosts/groups/<group>.tsmx` | a group key file carried in by hand (`tsm enroll --import`, E2) where the machine cannot read the control location | `tsm` |
| `state.json` | the state versions (protocol.md 6.31): each state component's format version (`container`, `trust`, `hostKeys`, `groupKeys`, `audit`, `storeHeads`), the service version that wrote it, and after a migration the versions before and the backups kept (`<file>.v<n>.bak`, beside their files until the next start that unlocks); no secret | the service, at its start (before anything else reads the data directory); `tsm state rollback` |
| `store-heads.json` | what the device knows of the tsm server realms' head logs (protocol.md 6.21): per realm the tree head it verified, the heads it saw and handed over, the split views found; no secret (vault paths, versions, blobs, signatures), mode 0600 | the service, at every head of a `tsm:` vault it takes and at a split view |
| `remote-admin.json` | remote admin (protocol.md 6.9): the service's admin link key, the devices paired with it and the `remoteAdmin` address, encrypted under a key derived from the identity key, so it opens before the unlock and only for this service | a standalone service, at its first start and when a device is paired or revoked |
| `realms/<name>/` | a further realm's own state (protocol.md 6.15): its device settings container, trust material, audit log, state manifest, store heads and `service.log`, laid out as the data directory itself; `realm-uid`, its realm uid once an unlock read it; `keychain-names`, the prefix of its keychain items when it is not the one its place gives (written when the default realm moves and before a realm without a uid is renamed; empty when its items carry the names of its place); `server-reach.json`, the address its tsm server is reached at when not at its public URL (an invitation redeemed with an address); no `bootstrap.yaml`, identity key or endpoint of its own; no secret in these files | the service's engine of that realm; `realm.add`, `realm.create`, `realm.rename`, `realm.default`, `invite.*` |
| `realm-default-backup/<time>/` | the realm states copied before the default realm moved (`realm.default`, protocol.md 6.15): `root/` the data directory's, `<name>/` the new default's folder; kept until removed by hand | the service, at `realm.default` |
| `app-preferences.json` | the desktop app's preferences (below) | the app |
| `app.port` | the desktop app's one-instance channel while it runs: the localhost port and a token made at this start (mode 0600); a later launch proves the token to the running app, and the running app proves it back, without sending it (security.md, The one-instance channel) | the app |

`remote-admin.json` goes with `service-identity.json`: it opens only under
the key derived from that identity key, so a service that made a new
identity key starts its remote admin anew (the apps pair again).

`service-identity.json` is what the app and `tsm` know the service by
(protocol.md 6.1). Keep it with the data directory when you move or restore
one; a service that starts without it makes a new key, and every program
that pinned the old one then refuses it (`service_key_changed`).

### The pins

The app and `tsm` keep the identity keys of the services they know in one
file, `services`, in the product's configuration directory:

| OS | Path |
| --- | --- |
| Linux, macOS | `$XDG_CONFIG_HOME/tsm/services` (when it is an absolute path), else `~/.config/tsm/services` |
| Windows | `%APPDATA%\tsm\services`, else `%USERPROFILE%\AppData\Roaming\tsm\services` |

`TSM_CONFIG_DIR` overrides the directory. The file is JSON, the user's
alone (mode 0600 in a 0700 directory): `{"version": 1, "services":
[{"host", "runtime"?, "key", "source", "at"}]}`. `host` is the machine's
name, `runtime` the runtime directory the service answers in (none: that
host's service wherever it answers, a pin from a device record), `key` the
public key in base64, `source` how the pin came to be (`start`, `pairing`,
`trust`, `rotation`). `tsm trust --list` shows it; `tsm trust --remove`
removes the pin of this machine's service in this runtime directory, and
`tsm trust --remove --host <name>` every pin of that host.

Beside it, `alerts.json` holds what an approver keeps about the alerts on
unusual use (protocol.md 7.8), shared by the app and `tsm alerts`, 0600:
`{"version": 1, "since": {<host>: <seq>}, "told": {<alert id>: <time>},
"decisions": {<alert id>: {"decision", "at"}}}`. `since` is the record
watching began after (the records before it are learnt from, never
alerted), `told` the alerts already notified (kept 30 days), `decision`
`expected`, `revoked` or `compromised`. An alert id is
`<host>:<kind>:<seq>`; the file names no program and no secret, which are
read again from the held audit at every start. Deleting it starts
watching anew, from the records held then.

With several realms (protocol.md 6.15) the app watches every
unlocked realm on its own: `alerts.json` is the default realm's (the one
`tsm alerts` reads), a further realm's state is `alerts.<realm>.json`
beside it, in the same form.

### The runtime directory

The runtime directory is the first of an ordered list of candidates
(protocol.md 3.1). A service binds in the first; a client takes the first
that holds the service's socket, else the first.

| OS | Candidates, in order |
| --- | --- |
| macOS | `$TMPDIR/tsm`, then `/tmp/tsm-<uid>` |
| Linux | `$XDG_RUNTIME_DIR/tsm`, then `/run/user/<uid>/tsm` when logind made that folder for the user (mode 0700), then `/tmp/tsm-<uid>` |
| Windows | `%LOCALAPPDATA%\TomSecretsManager\run`, else `%USERPROFILE%\AppData\Local\TomSecretsManager\run` |

So a program started without `XDG_RUNTIME_DIR` (an SSH session) finds a
service that runs in `/run/user/<uid>/tsm` (a system-installed service, a
systemd unit). The service makes its runtime directory again when it is
removed while it runs (protocol.md 3.1).

`TSM_RUNTIME_DIR` overrides it for the service and every client, and may
list several directories (`:`, `;` on Windows); the
service's `runtime_dir` in `bootstrap.yaml` overrides it for the service. It
is made mode 0700 (on Windows, the user and SYSTEM only), and the service
refuses to start in one that another user owns or others can read; every
admin and every client refuses to use one (protocol.md 3.3, 6.0).

| File | Holds |
| --- | --- |
| `service.lock` | the single-instance lock, released when the service ends |
| `in-app.lock` | held by the manager app's own service while it runs (protocol.md 6.7), which writes no `service.json` and no endpoint |
| `service.json` | `pid`, `start`, `protocol`, and the endpoints `client`, `admin`, `agent` (each `{socket}`, `{port}` or `{pipe}`) |
| `client.sock`, `admin.sock`, `agent.sock` | the endpoints on macOS and Linux |
| `client.port`, `client.token`, `admin.port` | the endpoints on Windows: localhost ports and the per-start client token |

On Windows the ssh-agent is the named pipe `\\.\pipe\tsm-ssh-agent`.

### The App Group container (macOS)

When the service runs from the team-signed app's `tsm/bin` folder (or is
installed on its own for an app its `install.json` names) and the app's
`Info.plist` names a group (`TSMAppGroup`), the service also offers its
client endpoint at `~/Library/Group Containers/<group>/tsm/client.sock`. The
AutoFill provider's files are there too:
`TomSecretsAutofill/snapshot.tsmaf` and
`TomSecretsAutofill/pending-passkeys.tsmaf`. The group's name comes from the
build (`TSM_APP_GROUP`, below); a group starting with `.` (no team) counts as
none.

### The keychain

The desktop keychain items use the service name `tom-secrets-manager` (the
macOS login keychain, the Secret Service on Linux, the Windows Credential
Manager). On Linux and Windows that name is the user's own data
directory's only: the service, `tsm` and the app with any other data
directory (`TSM_DATA_DIR`: a test, the release smoke run's demo
installation) use `tom-secrets-manager.<16 hex>`, the first 16 hex digits
of SHA-256 over that directory's path (`tomSecretsOsKeychainService`), so
they never read, write or delete the user's own items. The service logs
every keychain write and delete (`keychain_write`, `keychain_delete`: the
item's kind and a 12-hex reference, never a value or the handle), and its
`start` line names the keychain it uses.

On macOS each program keeps its secrets in **one** item it makes itself
(`SecItemAdd`; the accounts beginning `tsm.keys.`, never migrated), whose
access list trusts that program alone: another
program of the user gets the system's prompt, never a silent read, and an
update of the ad-hoc signed program prompts once.

| macOS item | Holds | Made and read by |
| --- | --- | --- |
| `tsm.keys.service.<id>` | every secret of the service below; `<id>` the first 16 hex digits of SHA-256 over its data directory's path | the service (its pairing mode too) |
| `tsm.keys.app` | the app's admin keys and its remote-admin link key | the desktop app |
| `tsm.keys.tsm` | `tsm`'s admin keys | `tsm` |
| `tsm.service-identity.<id>` | the service's identity key; `<id>` the first 16 hex digits of SHA-256 over the key file's path | the service |

The secrets, by handle (on Linux and Windows each is an item of its own):

| Handle | Holds | Kept by |
| --- | --- | --- |
| `tsm.key-file.<id>` | a vault's key file; `<id>` is the first 16 hex digits of SHA-256 over the vault's identity | the service (a First run hands it over, `keychain.take`) |
| `tsm.repository-key.<id>` | a repository key (a vault's outer encryption) | the service (from the First run too) |
| `tsm.key-file.<id>.next`, `tsm.repository-key.<id>.next` | the next keys of a rotation | the service |
| `tsm.device-settings.<host>` | the device settings container's key (keychain mode) | the service (from the First run too) |
| `tsm.slot-key.<device>` | the device's slot secret (base64), which opens a format-2 vault file | the service (from the First run and the pairing too) |
| `tsm.github-token.<owner>:<repo>`, `tsm.github-token-expiry.<owner>:<repo>` | a pasted GitHub token and its expiry (ISO 8601) | the service (from the First run too) |
| `tsm.github-app.session` | the GitHub App's access and refresh tokens | the service |
| `tsm.relay-token.<relay>` | a relay server's instance token (`<relay>` base64url, unpadded) | the service |
| `tsm.server-realms`, `tsm.server-realm.<owner>/<repo>` | the adopted repositories this device reaches through a tsm server (a JSON list), and each one's record: the server, client, realm, the server's identity key and the realm key (protocol.md 6.20); read before the primary is opened, which may be fetched through the server | the service (`serverRealm.useServer`) |
| `tsm.own-server-realms`, `tsm.own-server-realm.<client>/<realm>` | the phone's own records of server realms (a JSON list, then each record: the server, client, realm, the server's identity key and the phone's own store keys), kept by a pairing into a server realm and by a realm made on a server; its primary opens with them, and a client-admin key among them makes further realms there (protocol.md 6.15, 9.8) | the phone (`realm.pair`, `realm.create` with `server`) |
| `tsm.admin.<serviceStart>`, `tsm.admin.index` | the admin key of each service start, and the list of starts | the app and `tsm`, each its own (on macOS neither reads the other's: the one without a key claims its own, protocol.md 6.2) |
| `tsm.remote-admin.link-key` | this app device's admin link key for remote services (protocol.md 6.9): its X25519 and ML-KEM-768 seeds, made at its first pairing with one | the desktop app |
| `tsm.owner-key` | this device's owner key of tsm servers (protocol.md 6.26): the key file `tom_secrets_relay owner keygen` writes (public and secret key), made or imported on the Servers screen | the desktop app |

The First run makes the service's secrets in the app: it holds them in
memory, starts the service and hands them over (`keychain.take`) before the
unlock; the app keeps none of them.

A service in server mode (a bootstrap with `host_keys:`) uses no OS
keychain: its vaults' keys and tokens are in its key file, its own token,
the pairing's tokens and its slot key in its device settings container,
sealed under a key derived from its identity key (protocol.md 6.11). It
never reads or writes the items above, so a headless server without a
keyring logs no `keychain_failed`; on a desktop a keychain that fails is
logged as `keychain_failed`.

Items in the form the `security` command line writes (each handle its own
item, trusting `/usr/bin/security`, so any program of the user reads it
without a prompt) are moved once into the items above and deleted: the
service's at its start, the admin keys and the link key by the app or `tsm`
(whichever runs first). Only a program on the user's own data directory
moves them (not with `TSM_DATA_DIR`), so a test's service never takes the
user's items.

A Windows system install's service keeps the same items in a key store file
of its data folder, `keys.json`, which only its account and SYSTEM read.

The OS unlock keeps `tom_secrets.os_unlock.<store>` in the store Touch ID or
Windows Hello guards. The macOS AutoFill provider's keys are the items
`snapshot-key` and `pending-key` of the service `tom.secrets.autofill`, in the
AutoFill keychain group. On a phone each handle is kept as `tsm_<base64url of
the handle>` in the iOS keychain or an Android Keystore-encrypted file.

## `bootstrap.yaml`

Plain text, no secret: the only configuration the service reads before it
is unlocked. Read by `TomSecretsBootstrap` (`tom_secrets_service`). Every
value is a non-empty string, except `admin_executables`.

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `primary` | locator | required unless `host_keys` | the primary vault: `file:<path>` or `github:<owner>/<repository>/<path>` |
| `host_keys` | locator | none | server mode, in place of `primary`: this server's key file `hosts/<host>.tsmx` in its control location (protocol.md 6.11, 6.14), or its group's `hosts/groups/<group>.tsmx` (a member of a server group, 6.28); a move of its control files rewrites it |
| `cache_dir` | path | `<data>/cache` | the offline cache (used while `offlineCache` is on) |
| `runtime_dir` | path | the OS's runtime directory | where the endpoints are |
| `device_key` | `auto`, `keychain`, `vault`, `keyfile` | `auto` | where the device settings container's key is kept |
| `device_container` | path | `<data>/device-settings.kdbx` | the device settings container |
| `host` | string | the OS host name | this machine's name (grants, overlays) |
| `log_level` | `info`, `debug` | `info` | the operational log's level |
| `admin_executables` | list of paths | none | further executables that may administer the service |
| `identity_key` | `store`, `file` | `store` | where the identity key's secret is kept: this platform's store (the macOS keychain, DPAPI on Windows; Linux has none) or the key file itself |
| `realms` | list of `{name, primary \| host_keys, default?}` | none | further realms (protocol.md 6.15) |
| `primaries` | list of `{name, locator}` | none | further realms by their primaries |
| `default_realm` | realm name | `default` | the device's default realm |

The device key modes: `keychain` refuses to start without a keychain;
`vault` keeps the key in the primary's entry `@host:<host>/.tom-secrets/device`;
`keyfile` keeps it in `<container>.key` (mode 0600); `auto` takes the
keychain where one answers, else the vault.

```yaml
primary: github:example-org/vaults/primary.kdbx.tsmx
device_key: auto
host: workstation1
log_level: info
```

**Server mode.** A bootstrap names `primary` or `host_keys`, never both.
With `host_keys` the service never opens the primary: it unlocks without
a master password and serves the vaults its key file lists. The key file
must be this host's, `<folder of the primary>/hosts/<host>.tsmx`.
`device_key` does not apply: the device settings container opens under a
key derived from the identity key, so server mode needs the identity key
in this platform's store or a system install (on Linux, `sudo tsm install
--system`; `identity_key: file` is refused).

```yaml
host_keys: github:example-org/vaults/hosts/server1.tsmx
host: server1
```

`tsm server switch` moves a server paired before server mode: it replaces
`primary` with `host_keys` and removes `device_key`, keeping the other
lines and the comments.

**Realms.** A device may hold several primaries, each a realm with its own
master password, stores, grants, approvals, audit and security profile
(protocol.md 6.15). The realm of `primary:` is `default`. Further realms
are listed under `realms:` or `primaries:` (in server mode `host_keys:`
may be such a list of key files). A realm name is a lower-case letter,
then lower-case letters, digits, `_` and `-`, at most 64 bytes, each named
once. The realm of `primary:` stays the default while it is named, since
its state is the data directory's own; without `primary:` the realm marked
`default: true`, the one `default_realm:` names, or else the first is the
default and its state is the data directory's.

```yaml
primary: github:example-org/vaults/primary.kdbx.tsmx
realms:
  - name: work
    primary: github:acme/vault/primary.kdbx
primaries:
  - name: family
    locator: file:/Users/me/vaults/family.kdbx
```

Every further realm keeps its state in `<data>/realms/<name>/`: its own
device settings container (its `servedStores`, `servePrimary` and lock
settings among them), trust material, audit log, state manifest and
`service.log`, and its offline cache in `<cache_dir>/realms/<name>/`; its
uid, once an unlock read it from the primary, in `realm-uid` (no secret).
Its keychain items are named `tsm.realm.<uid>.<handle>`, by its local
name (`tsm.realm.<name>.<handle>`) until its uid is known; every item under
the name moves to the uid's name as soon as the uid is known. The default
realm's items carry the names above, without a realm prefix. Each
realm's items are listed in an index item of its own (`tsm.realm-index`
under its prefix), so a removed realm's items go with it. The device's
identity key is the default realm's, one per device. Unlock a realm with
the admin request `unlock {realm, password}`; references name it with a
prefix (`work:team/Api/Token`, `tsm --realm work`).

The service edits `bootstrap.yaml` itself for the realm requests
(protocol.md 6.15), line by line, every other line and comment kept:
`realm.add` and `realm.create` add an item to `realms:` (making the list
at the end when there is none), `realm.remove` takes it out,
`realm.rename` renames it, and `realm.default` lists every realm under
`realms:` with the new default marked `default: true` (the
`primary:` becomes the item of its realm). A list written in flow style
(`realms: [...]`) is not edited: the request is refused.

## Vault locators

A locator names where a vault lives (`TomSecretsVaultLocator.parse` in
`tom_secrets_core`). The primary's `.tom-secrets/vaults` entries name every
further vault by one; `bootstrap.yaml` names the primary by one.

| Locator | Where | Notes |
| --- | --- | --- |
| `file:<absolute path>` | the local disk | |
| `github:<owner>/<repository>[@<branch>]/<path>` | a file in a GitHub repository, through the REST API | the repository's token from the keychain, the entry or the GitHub App sign-in |
| `tsm:https://<server>[:<port>]/<client>/<realm>/<path>` | a vault in a realm of a tsm server (protocol.md 6.16) | `<client>` and `<realm>` 3 to 32 characters of `a-z`, `0-9` and `-`; `<path>` a relative path of `A-Za-z0-9._-` segments; `tsm:http://` only on loopback (tests) |
| `tsm:tunnel+https://<relay>/<server>/<client>/<realm>/<path>` | the same, reached through the server's outbound tunnel (protocol.md 6.22) | `<server>` the server's identity fingerprint (64 hex digits) |
| `git:` | recognised, not opened | |

A `tsm:` vault's entry in the primary also keeps the server's identity
key, pinned when the vault was created or moved there after the user
compared its words (`tsm.server-identity`), and the realm key every
device of the user opens the realm with (`tsm.realm-device`, the name the
server lists it under, and `tsm.realm-key`, its approver key's seeds):
the device that created the vault on the server, as the realm's client
admin, listed the realm key in the vault's device list. A server key that
no longer matches the pin stops every request with `service_key_changed`
before anything is sent.

**The mirror on GitHub** (`tsm.mirror`, protocol.md 6.17): a `tsm:`
vault's entry may name a `github:` locator, set in the app (Keys, "Mirror
on GitHub…") or with `vault.mirror`. The device that writes a version to
the server pushes the same encrypted file there, as one commit without a
parent force-moved onto the branch, so the repository keeps one version
of each file and needs no compaction workflow (`.tsm/compaction.yaml` is
not needed there). A push GitHub refuses waits and goes at the next
refresh (the store's `mirror` in `status`, state `pending`). While the
server cannot be reached and the mirror holds a newer version than the
head this device verified last, the vault is served from it read-only
(`source` `mirror`): saves are refused until the server is back, and a
mirror older than the version this device has seen is refused. The
mirror's repository is reached with its token as any `github:` vault's
(the keychain, the primary's entry, the GitHub App sign-in).

```yaml
primary: github:example-org/vaults/primary.kdbx.tsmx
# a further vault, as the primary lists it:
#   tsm:https://tsm.example.org/acme/main/team.kdbx.tsmx
```

## The device settings

Kept per machine, never synced, in the device settings container. They are
read and written with the admin requests `settings.get` and `settings.set`
(protocol.md 6.3) from three places: the app's Settings screen;
`tsm settings` on the machine, which proves the master password (asked on
the terminal, or read with `--password-stdin`); and a paired desktop's app
over the approval link (`link.settings.get` / `.set`, protocol.md 9.7),
which the host accepts from an approver it trusts and audits. A served
store the primary does not list is refused. A value applies at once,
except `servedStores`, `servePrimary`, `defaultEnvironment` and
`approvalLink`, which apply at the next unlock; `tsm settings set` names
them. `tsm`, the app and the service refuse a value outside its range. Read by
`TomSecretsDeviceSettings` (`tom_secrets_core`); `tsm` and the app name
them by the dotted keys of `tomSecretsSettingKeys` (`tom_secrets_client`),
e.g. `serviceLock.idleSeconds`.

Beside the settings the container holds its own `state` fragment,
`{"stateVersion": {"container": n, "trust": n}}` (protocol.md 6.31),
written with every save; a service never reads a container whose
`stateVersion` is newer than it knows.

| Setting | Type | Default | Meaning |
| --- | --- | --- | --- |
| `serviceLock` | lock policy | `idle`, 30 minutes | when the service locks itself |
| `appLock` | lock policy | `idle`, 10 minutes | when the app locks its window |
| `defaultEnvironment` | string, may be cleared (`key=`) | none | this machine's default `env` value (next unlock) |
| `servedStores` | list of store names (`tsm`: comma-separated), may be cleared | every store; on a machine without a desktop session every store but the development vaults | the vaults beside the primary this machine serves (next unlock); a server serves a development vault only when this names it |
| `servePrimary` | bool | `true` | whether this machine serves the primary vault's own entries; `false` on a server, which still unlocks the primary for its keys and grants (next unlock) |
| `refreshMinutes` | int, 0..1440 | 5 | the refresh interval; 0 switches the timer off |
| `offlineCache` | bool | `false` | whether fetched files are also kept on the disk, so the service starts without GitHub; off, the vaults are in memory only and a save GitHub cannot take waits in memory; turning it off overwrites and deletes the files |
| `keyExpiryWarningDays` | int, 1..365 | 14 | days before a GitHub token's expiry the reminders start |
| `approvalTimeoutSeconds` | int, 5..3600 | 180 | how long a request waits for an unlock while the app is attached, or for the answer of an attached or linked approver |
| `codeTimeoutSeconds` | int, 60..3600 | 300 | how long an approval code is valid, and how long a request waits for one when no approver is connected |
| `approvalLink` | `address:port`, may be cleared | no link | where this host's approval link listens (a VPN or LAN address, never all interfaces; next unlock) |
| `remoteAdmin` | `address:port`, may be cleared | off | where a standalone service listens for the manager apps paired with it (protocol.md 6.9), locked or not, at once; every interface (`0.0.0.0`) only when written so; the in-app service never listens. `tsm remote enable` / `disable` write it |
| `otherKeyWarningDays` | int, 1..365 | 30 | days before its due date the reminders of every other key start |
| `keyPairAgeMonths` | int, 1..120 | 24 | rotation age of the approver and approval-link key pairs |
| `primaryKeyAgeMonths` | int, 1..120 | 24 | rotation age a new key file or repository key of the primary gets |
| `vaultKeyAgeMonths` | int, 1..120 | 12 | rotation age a new key file or repository key of every other vault gets |
| `memberKeyAgeMonths` | int, 1..120 | 24 | rotation age of the member key |
| `secretMaxAgeDays` | int, 1..3650, may be cleared | not set | the longest a system secret may go unchanged on this machine: shortens every vault's and entry's `tsm.maxAgeDays` (below), never lengthens one |
| `browserDevelopmentExtension` | bool | `false` | a development build (`-Dtsm.development=true`) admits the browser extension's development build, whose key is public; a release build refuses to turn it on (`release_build`) |
| `allowedInjectionVariables` | list of names (`tsm`: comma-separated), may be cleared | none | the injection variables (protocol.md 7.1) a requesting process may carry on this device, whatever their values, for development secrets on a development profile only: a request whose every secret is in a `development` vault relaxing the injection check, on `dev-server` or `dev-workstation` (also with `security.injectionVariables: false`, which it narrows to these names); on `production`, for any other secret and for the ssh-agent it counts for nothing, and on `production` `status` names it ignored (protocol.md decision 83); a request carrying another is refused (`injected`) |
| `security.<feature>` | bool, may be cleared | the profile's | turns a relaxation of the device's security profile (protocol.md 6.12) off, or on where the profile allows it; never looser than the profile (a looser value is ignored and named in `status`). The features: `injectionVariables`, `folderPin`, `pins`, `tsmRunCommand`, `prompts`, `folderDecision` (a development vault's relaxed checks), `serveDerivationSource`, `quieterAlerts`, `ageReminders` (`false` relaxes), `auditShipDevelopment` (`false` relaxes, `dev-workstation` only) |
| `security.alerts.firstUse` | bool, may be cleared | `false` | on an approver: a first use of a development secret on a host of a development profile alerts too (protocol.md 7.8) |
| `security.alerts.volumeLimit` | int, 1..20, may be cleared | 20 | on an approver: distinct secrets a program may read in 10 minutes before it alerts |
| `security.alerts.volumeFactor` | int, 1..3, may be cleared | 3 | on an approver: times its 7-day hourly median a program may read in an hour before it alerts |
| `security.alerts.volumeFloor` | int, 1..10, may be cleared | 10 | on an approver: the hourly limit is at least this |
| `security.alerts.developmentFactor` | int, 1..5, may be cleared | 5 | on an approver: how many times higher development secrets' volume limits are on a host of a development profile |
| `security.alerts.refusals` | int, 1..5, may be cleared | 5 | on an approver: refusals of one program in 10 minutes that alert |
| `quickUnlockPin` | bool | `false` | quick unlock with a PIN is on; set by `quickUnlock.set` and `.remove`, never by `settings.set`, and not listed by `tsm settings`. The PIN (6 characters or more, letters allowed) and the keys it seals live in the service's memory only |

A lock policy holds:

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `mode` | `never`, `idle`, `osUnlock` | `idle` | (a) never relock; (b) relock after the idle time; (c) relock when idle or at the screen lock, unlock with Touch ID or Windows Hello |
| `idleSeconds` | int, 60..604800 | 1800 (service), 600 (app) | the input idle time |
| `maxUnlockedSeconds` | int, 60..604800, may be cleared | not set | the longest unlocked time, whatever the input; on a server too |
| `lockOnSleep` | bool | `false` | the app locks the service (`serviceLock`) or itself (`appLock`) when the system sleeps |

The `security.alerts.*` settings are the thresholds of the alerts on
unusual use an approver computes for its hosts from their shipped audit
(protocol.md 7.8; the app's Clients › Alerts, `tsm alerts`): set on the
approver, they apply to every host it watches, each only stricter than
its default (the range ends at the default). `security.quieterAlerts`
`false` on an approver takes the production rules for development secrets
too. They are kept in the container as `security: {alerts: {...}}`.

The container also holds `memoryOnlyApplied`, a marker the service keeps
itself: settings stored without it have the offline cache turned off and
deleted once, at the next unlock.

The command-line approvals switch (`cliApprovals`, off by default) is kept
with the device's trust material in the same container. `settings.get`
reports it and `tsm settings --json` shows it; only the manager app changes
it (`approvers.cliSwitch`). While it is off, `tsm` neither pre-approves
requests nor issues tokens.

```json
{
  "serviceLock": {"mode": "osUnlock", "idleSeconds": 900, "lockOnSleep": true},
  "refreshMinutes": 5,
  "approvalLink": "10.8.0.2:47901"
}
```

## The shared configuration `tsm.config`

YAML in the primary vault's metadata entry (`tsm.config`), the same on every
device. Read by `TomSecretsConfig` (`tom_secrets_core`).

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `dimensions` | list | `host`, `platform`, `env` | the dimensions a value may depend on, in priority order |
| `dimensions[].name` | `[a-z][a-z0-9_-]*` | required | the dimension's name; the built-ins not listed come first |
| `dimensions[].default` | string | none | its default value (`platform` takes `macos`, `linux`, `windows`, `ios`, `android` or `default`) |
| `dimensions[].fallback_to_default` | bool | `false` | an entry bound to the default value still serves when no value matches |
| `stores` | map of environment to list | none | the vaults each environment uses |
| `stores.<env>[].name` | `[a-z0-9][a-z0-9_-]*` | required | the store's name |
| `stores.<env>[].path` | path | — | a local file |
| `stores.<env>[].github` | `{repository, path}` | — | a file in a GitHub repository (one of `path` and `github`) |

The value `default` is reserved.

```yaml
dimensions:
  - name: env
    default: dev
    fallback_to_default: true
  - name: region
stores:
  prod:
    - name: fleet
      github: {repository: example-org/vault, path: fleet.kdbx.tsmx}
  dev:
    - name: dev
      path: /srv/tsm/dev.kdbx
```

## Entry and vault metadata

### A new vault

Every vault the product makes, the primary and every further one, is KDBX
4.1 with its key derived through Argon2id over 64 MiB, 4 iterations, 1
lane: the same on every device, nothing tunes it per device. A vault keeps
the parameters it was made with. Made by `tomSecretsNewVault`
(`tom_secrets_core`).

**The key derivation every open checks** (`tomSecretsReadVault`; nothing
sets it): Argon2id with at least 19 MiB and 2 passes (the floor,
`tomSecretsKdfFloor`) and at most 1 GiB, 32 passes and 16 lanes (the
ceiling, `tomSecretsKdfCeiling`). A vault outside them is refused, read
from the header before the key is derived; a KDBX file imported is held to
the ceiling alone. A new vault is held to both.

### Fields the user sets on an entry

| Field | Values | Default | Read by |
| --- | --- | --- | --- |
| `tsm.key` | a dotted flat key, `telegram.bot_token` | none | the resolver: a reference may name the entry by it |
| `tsm.type` | `login`, `api-token`, `note`, `ssh-key`, `certificate`, `pgp-key`, `member-key`, `member`, `env-profile` | `login` | the app, the ssh-agent, `getFile`, `tsm env` |
| `tsm.urlMatch` | `domain`, `host`, `exact`, `never` | `domain` | login matching (browser, autofill, helpers) |
| `tsm.breachCheck` | `off` | checked | the health report's breach check |
| `KP2A_URL`, `KP2A_URL_1`, ... | URLs | none | login matching: further addresses of the login |
| `KeeAgent.settings` | an attachment | none | the ssh-agent: which attachment is the key, whether each use is confirmed |
| `otp`, `OTPAuth`, `TimeOtp-Secret-Base32`, `TimeOtp-Length`, `TimeOtp-Period`, `TimeOtp-Algorithm` | TOTP | none | the one-time code, in KeePassXC's, AuthPass's or KeePass's form |
| `KPEX_PASSKEY_RELYING_PARTY`, `_CREDENTIAL_ID`, `_PRIVATE_KEY_PEM`, `_USER_HANDLE`, `_USERNAME` | a passkey | none | the passkey providers; never served to a client |
| `tsm.sync.kubernetes` | `<namespace>/<name>` | none: not synced | a sync controller (K-D, protocol.md 6.29): the Kubernetes Secret the entry is written into; an entry outside a development vault only under the approvers' sync exception (`k8s-sync <cluster>/<namespace>`) |
| `tsm.sync.kubernetes.keys` | `key=Field,...` | `value=Password` | a sync controller: the Secret's keys and the entry fields they hold |
| `tsm.sync.aws-secrets-manager`, `tsm.sync.aws-ssm`, `tsm.sync.gcp-secret-manager`, `tsm.sync.azure-key-vault` | the secret's name in that store (Secrets Manager `prod/db`, a parameter path `/prod/db`, Secret Manager `prod-db`, Key Vault `prod-db`) | none: not synced | a sync controller into a cloud's secret store (L-D, protocol.md 6.30): the secret the entry is written into; an entry outside a development vault only under the approvers' exception (`cloud-sync <store>/<name>`) ([serverless guide](serverless.md)) |
| `tsm.sync.<store>.keys` | `key=Field,...` | none: the Password alone | a cloud sync: without it the secret is the Password as its one value; with it a JSON object of the named fields |
| `tsm.derive` | `aws`, `github` | none | the service: the entry is a source of derived credentials (protocol.md 5.2); a field under the prefix `tsm.derive.` naming `aws.` or `github.` makes it one too |
| `tsm.derive.aws.roleArn` | the role to assume | none: `GetSessionToken` | the service, for an AWS source (UserName the access key id, Password the secret) |
| `tsm.derive.aws.externalId` | the external id the role's trust policy asks for | none | the service, for an AWS source |
| `tsm.derive.aws.durationSeconds` | 900–43200 | 3600 | the service: the credential's lifetime |
| `tsm.derive.aws.region` | an AWS region | the global endpoint | the service: the STS endpoint asked |
| `tsm.derive.github.appId` | the App's id | none | the service, for a GitHub App source (its private key the attachment `github-app.pem`) |
| `tsm.derive.github.installationId` | the installation's id | none | the service, for a GitHub App source |
| `tsm.derive.github.repositories` | repository names, comma-separated | the installation's own | the service: the token narrowed to them |
| `tsm.derive.github.permissions` | `name:level` pairs, comma-separated | the installation's own | the service: the token narrowed to them |
| `tsm.derive.source` | a reference to a source in the same vault | none | the service: a login whose password is the source's credential (git's GitHub App token) |
| `tsm.derive.serveSource` | `allowed` | not served | the service: on a development profile, a development vault's source served as stored when a field is named |
| `tsm.ownerKey` | the owner key's fingerprint | none | a personal vault's entry keeps the owner key of tsm servers (its Password the key file); the app's Servers screen, "Keep it in a vault…" and "From a vault" |
| `tsm.profile` | an environment profile's definition, JSON: `variables` (`name`, `reference`, `delivery` `env` / `file` / `pipe`), `dimensions` (`required`, `values`, `default`), `includes`, `description` | none | an `env-profile` entry: `tsm env`, `tsm run --profile`, a client library's `loadProfile` (protocol.md 5.9); its overlays are the profile's per dimension |
| `tsm.maxAgeDays` | days, a positive whole number | the vault's | a system vault's entry: the longest its secret may go unchanged (protocol.md 7.3); the app's entry editor, "Maximum age" |

Tags: `favorite`, and `rotate` (with Expires today), which the app sets on a
shared vault's entries after a member left. Expires carries an API token's
or a typed key's expiry.

### The vault's metadata entry

Every vault has a metadata entry, `.tom-secrets`, in its root group.

| Field | Values | Meaning |
| --- | --- | --- |
| `tsm.format` | `1` | the metadata's format |
| `tsm.store` | `[a-z0-9][a-z0-9_-]*` | the store's name |
| `tsm.kind` | `personal`, `shared`, `system`, `development` | the vault's kind (default `personal`) |
| `tsm.development` | `injection-variables,folder-pin,pins,tsm-run-command,prompts,folder-decision`, or `none` | the checks a development vault relaxes (protocol.md 7.3); absent: `injection-variables,folder-pin` |
| `tsm.purpose` | text | what the vault is for |
| `tsm.dimensions` | `env=prod;region=eu` | a binding for the whole file |
| `tsm.config` | YAML | the shared configuration (primary only) |
| `tsm.keys-due` | ISO 8601 date | when the primary's keys are due |
| `tsm.ssh-confirm` | `true` | every use of this vault's SSH keys is confirmed |
| `tsm.github-app-client-id` | the App's client id | GitHub sign-in (primary only) |
| `tsm.mailbox-relay` | `github:<owner>/<repo>` or `tsm:<url>` | where a shared vault's shares go |
| `tsm.maxAgeDays` | days, a positive whole number | a system vault's maximum age of its secrets (default 365; an entry's own wins); the vault menu's "Maximum age of its secrets…" |

**The maximum age of system secrets** (protocol.md 7.3). Every entry of a
`system` vault is reminded of from 30 days before it reaches its maximum
age: its own `tsm.maxAgeDays`, else the vault's, else 365 days, shortened
by the device setting `secretMaxAgeDays`. The age counts from the last
change of the Password, or of the attachments of a typed key and of an
entry without a Password (a GitHub App source's `github-app.pem`), as far
as the entry's history reaches; a derivation source counts, its derived
credentials are no entries. The reminders are the health report's "Past
their age", the Keys screen and `tsm keys` (kind `secret_age`, key
`secret-age:<reference>`), `tsm status` on every service serving the vault,
and a notification once a week. A development vault's entries get them
only where `security.ageReminders` is `true`; personal and shared vaults
never.

### What the product writes itself

| Where | Fields | Meaning |
| --- | --- | --- |
| The file's custom data | `tsm.format` (`1.0`) | the product's format version |
| The file's custom data | `tsm.version` | the vault's version, raised by every write; a device takes no file below the highest it has seen (protocol.md 6.8) |
| An entry's custom data | `tsm.conflict` | an unsettled merge conflict |
| An imported entry | `tsm.import.<source>.id` (also `.updated`, `.imported`, `.category`) | matching on a later import |
| `.tom-secrets/vaults` (primary) | `tsm.locator`, `tsm.outer-key`, `tsm.github-token`, `tsm.github-token-expires`, `tsm.server-identity`, `tsm.realm-device`, `tsm.realm-key`, `tsm.mirror` (a `tsm:` vault, above), `tsm.next-password`, `tsm.next-outer-key`, `tsm.previous-outer-key`; attachments `keyfile`, `next-keyfile` | every further vault and its keys, with a rotation's next and previous keys; `tsm.outer-key` is an outer key text (protocol.md 6.6): the repository key, and for a vault with per-device keys also `rec:<recovery public key>` |
| `.tom-secrets/removed-vaults` (primary) | as `.tom-secrets/vaults` | the keys of vaults removed with "Forget its keys" off (`vault.remove`), for adding them again (`vault.add`); never served |
| `.tom-secrets/next-keys` (primary) | the primary's own next keys | a guided rotation of the primary |
| `.tom-secrets/devices` (primary) | `tsm.platform`, `tsm.paired`, `tsm.paired-by`, `tsm.key-ids`, `tsm.approver-key-id`, `tsm.link-key-since`, `tsm.approver-key-since`, `tsm.revoked`, `tsm.compromised` (when it was declared compromised, protocol.md 6.13), `tsm.github-auth` (`app`, `token`), `tsm.github-token-expires`, `tsm.service-key` (the public identity key of the device's secrets service, base64), `tsm.slot-key` (its slot public key, base64), `tsm.approver-key` (its approver public key, JSON), `tsm.revocation` (the approved device change that revoked it, JSON), `tsm.addresses` (its network addresses, JSON, written by the device itself) and `tsm.addresses-seen`, `tsm.labels` (the user's labels, JSON), `tsm.via-server` (the adopted repositories it reaches through their tsm server, JSON, written by the device itself; protocol.md 6.20), `tsm.link-address` and `tsm.link-address-seen` (where its approval link listens and when it said so, written by the device itself; seen without an address: its link is off; protocol.md 9.8), `tsm.server-mode`, `tsm.held-primary`, `tsm.served-vaults` (a server's served vault identities, JSON), `tsm.security-profile` (the device's security profile statement `tsm-profile-v1`, signed by the approver that set it, JSON; absent: `production`, protocol.md 6.12), `tsm.control` and `tsm.layout` (a server's control location and its layout, protocol.md 6.14; absent: beside the primary, L0), `tsm.server-group` (the server group it is a member of, protocol.md 6.28), `tsm.control-moved-from` (the old key file of a move not finished), `tsm.admin-risk` (a server's acknowledgement of the admin-breach warning `{acknowledged, by, at, level, vaults}`, JSON, protocol.md 6.11), `tsm.identity-protection` (how the device's service protects its identity key: `measured`, `system`, `tpm`, `signature`, `user`, `file`; written by the device itself, a server's by its approvers from its audit) | the device records |
| `.tom-secrets/realm-device` (a realm's primary on a tsm server) | `Password` (the device's realm keys: its approver key's seeds and its slot secret, JSON), `tsm.realm.server`, `tsm.realm.fingerprint`, `tsm.realm.client`, `tsm.realm.realm`, `tsm.realm.device`, `tsm.realm.keyId` | this device's keys for a realm it was admitted to by an invitation (protocol.md 6.19), kept only there |
| `.tom-secrets/server-realms` (primary) | title the repository (`owner/name`), Password the record (JSON: `repository`, `address`, `client`, `realm`, `serverIdentity`, `realmDevice`, `realmKey`, `serverOnly`, `adopted`) | the repositories adopted by a tsm server (protocol.md 6.20): every device reaches their vaults through the server once it uses it, every device once the realm is server-only |
| `.tom-secrets/server-groups` (primary) | title the group, `tsm.group` the record (JSON: `group`, `control`, `layout`, `readOnly`, `store`, `created`, `createdBy`; while its key file moves `movedFrom`, the old file's locator, and `followed`, the members that reported the new place) | the server groups this realm keeps (protocol.md 6.28); their key files are `hosts/groups/<group>.tsmx` in each group's control location |
| `.tom-secrets/release-keys` (primary) | title the host, `tsm.releaseKeys` the host's release keys (JSON list, each `keyId`, `key`, `scope` {`programs`, `expires`}, `added`, `addedBy`) | the release keys of hosts outside a server group that read the primary (protocol.md 6.31): their statements lie in `releases/<host>/` beside the primary |
| `.tom-secrets/enroll-tokens` (primary) | title the token id, Password the proof key (base64), `tsm.enroll.group`, `tsm.enroll.expires` | the enrollment tokens still open (protocol.md 6.27): only the key their proofs are checked with, never the token; removed when a token is used or expired |
| `.tom-secrets/control-repositories` (primary) | title the repository (`owner/name`), Password the token, `tsm.expires` | the approvers' GitHub tokens for control repositories that hold no vault (protocol.md 6.14, `token.set` with `control`) |
| `.tom-secrets/rotations` | `tsm.rotation.kind`, `tsm.rotation.target`, `tsm.rotation.old-key-id`, `tsm.rotation.new-key-id`, `tsm.rotation.started`, `tsm.rotation.switched`, `tsm.rotation.ends`, `tsm.rotation.by`, `tsm.rotation.pending` | the rotation records (kinds `member-key`, `shared-vault`, `vault-keys`, `repository-key`) |
| `tsm.grants/<host>` (primary) | `tsm.kind`, the signatures, `lastUsed`, `expires`, `unit` (Linux: the systemd unit the program must run in, `<name>.service`; a grant naming one is signed as `tsm-grant-v3`, protocol.md 7.3) | the grants of each host |
| `tsm.sharing` (primary) | the `member-key` entry (with `tsm.signingKey`, its own signing key's id); `member` entries with `tsm.recipient`, `tsm.fingerprint`, `tsm.signingKey`, `tsm.checked` | the member key and the members |
| `@host:<host>/.tom-secrets/device` | the device key (vault mode) | the device settings container's key |

A server's key file (`hosts/<host>.tsmx`, protocol.md 6.10) carries the
server's security profile statement in its grants list, so the server
reads it from there.

Beside the primary vault, in its repository or folder, a device whose
approvers are not connected writes its audit as
`hosts/<host>.audit/<from>-<to>.tsmx` (protocol.md 7.7): the entries
`from` to `to` (twelve digits each) and their signed heads, sealed to the
slot keys of its approvers and its own, at most every five minutes. An
approver deletes a file once it holds it; the history compaction removes
the old commits.

A vault with per-device keys holds one slot per paired device, at most 254;
each device opens it with its slot secret (`tsm.slot-key.<device>` in the
keychain).

A share is a JSON document of the format `tsm.share`, version 2: its
`body` (a JSON text: `created`, `from`, `to`, `signingKey`, `entries`) and
the `signatures` over it (protocol.md 9.4). Version 1 (the members beside
`format` and `version`, no signature) is read too.

## The system install (Linux)

`tsm install --system` (as root) installs the service for every user of a
Linux machine. It writes:

| Path | Holds | Owner, mode |
| --- | --- | --- |
| `/opt/tom-secrets-manager/bin/` | the service, `tsm` and the browser host | root's; the service `root:tsm-identity`, mode 2755 (set-group-ID) |
| `/opt/tom-secrets-manager/lib/` | the native libraries | root's |
| `/var/lib/tom-secrets-manager/identity/` | each user's identity key, `<uid>.json` (with a TPM 2.0 and tpm2-tools the secret sealed to the TPM, `secret.store` `tpm`, else in it) | `root:tsm-identity`, mode 2770: no user reaches it; its parent `/var/lib/tom-secrets-manager` root's, 755 |
| `/var/lib/tom-secrets-manager/tpm-tcti` | optional: the TPM interface tpm2-tools use (a TCTI, e.g. `swtpm:host=127.0.0.1,port=2321` for a software TPM in a test); without it `device:/dev/tpmrm0`; ignored when others may write it | root's, 644 |
| `/etc/udev/rules.d/70-tom-secrets-manager-tpm.rules` | gives the group `tsm-identity` the TPM device `/dev/tpmrm0` (an ACL entry) at every boot | root's; written by `tsm install --system`, removed by `tsm uninstall --system` |
| `/etc/tom-secrets-manager/system.json` | the record: `version`, `prefix`, `group`, `identityDirectory`, `installed` | root's, 0644; a record root does not own, or that others may write, is ignored |
| `/usr/local/bin/tsm` | a link to the installed `tsm` | made only where no other file is |

The group is `tsm-identity` (made by the install when missing). A
system-installed service takes the user's home folder from the account, and
from it the data directory and runtime directory:
`~/.local/share/tom-secrets-manager` and `/run/user/<uid>/tsm` (else
`/tmp/tsm-<uid>`). It ignores `HOME`, `TSM_DATA_DIR`, `TSM_RUNTIME_DIR`,
`XDG_DATA_HOME`, `XDG_RUNTIME_DIR` and the bootstrap's `runtime_dir`; it
starts only with that data directory's `bootstrap.yaml`, and `tsm pair`
sets up only that data directory.

`tsm` and the app start the system install's service and expect it beside
their own. `tsm uninstall --system` removes all of it but the identity keys
(`--purge`: those, with `/var/lib/tom-secrets-manager`, and the group too).
`--plan` lists the steps of either command and changes nothing.

## The system install (Windows)

`tsm install --system --user <name>` (as an administrator) installs the
service for one user of a Windows machine as a Windows service of its own;
run once per user. The user must have signed in once (a profile). It
writes:

| Path | Holds | Access |
| --- | --- | --- |
| `%ProgramFiles%\Tom Secrets Manager\bin\` | the service, `tsm`, the browser host and the service host `tom-secrets-service-host.exe` | the administrators write, everyone reads |
| `%ProgramFiles%\Tom Secrets Manager\lib\` | the native libraries | as `bin` |
| `%ProgramFiles%\Tom Secrets Manager\install.json` | `apps`: the manager apps the services admit (`--app`), with their tools folder's browser host and passkey plugin | as `bin` |
| `%ProgramData%\Tom Secrets Manager\` | the record and the users' folders | owned by the administrators, inheritance cut: administrators and SYSTEM full, users read |
| `%ProgramData%\Tom Secrets Manager\system.json` | the record: `version`, `prefix`, `installed`, `windows`, `users` (each `sid`, `name`, `service`, `serviceSid`, `dataDirectory`, `runtimeDirectory`) | as its folder; a record or folder others may write is ignored |
| `%ProgramData%\Tom Secrets Manager\<user SID>\` | the service's data directory: `bootstrap.yaml`, `device-settings.kdbx`, `service-identity.json` (the secret key sealed to the TPM where a TPM 2.0 is ready, else in it), `keys.json` (the key store), the audit and operational logs | owned by the service's account, inheritance cut: only it and SYSTEM |
| `%ProgramData%\Tom Secrets Manager\logs\TomSecrets-<user SID>.log` | the service host's log and the service's standard error | administrators and SYSTEM full, the service's account writes, the user reads |
| the user's runtime directory | the endpoints, as for every service | owned by the user; the user and SYSTEM full, the service's account reads and writes |

The Windows service is `TomSecrets-<user SID>`, started automatically at
boot under the virtual account `NT SERVICE\TomSecrets-<user SID>` (restarted
by the service control manager when it fails); its access list lets the
user start, stop and query it. The account holds the right
`SeDebugPrivilege`, with which the service measures the user's programs.
The service host's command line is

```text
tom-secrets-service-host.exe <service name> <bootstrap path> [<log path>]
```

`tsm pair --system [--user <name>] <address> <code>` sets the service up
(the user's own `tsm` cannot write its data folder); the user then claims
it with the master password (`tsm unlock`, the app). `tsm` and the app
start it through the service control manager (`tsm start`) and expect it.
`tsm uninstall --system --user <name>` removes the service, its rights and
the account's profile (Windows keeps that profile loaded until it restarts;
it holds no secret); `--purge` also the data folder and the log; with the
last user the programs and the record go too, and the install's folder when
nothing is left in it. `--plan` lists the steps of
either command and changes nothing.

## The service installed on its own

`tsm install` (or the app's Settings › This machine › "Run the service on
its own") copies the command-line tools (`bin/`, `lib/`) into a folder of
the user's and starts the service from there at every login, so it keeps
running when the app quits, is ended or is updated.

| Platform | Folder | Started at login by |
| --- | --- | --- |
| macOS | `~/Library/Application Support/TomSecretsManagerService` | `~/Library/LaunchAgents/com.althebear.tomsecrets.service.plist`: runs `tsm start` at load and leaves the service running (`AbandonProcessGroup`); its output in `launchd.log` in the folder |
| Linux | `~/.local/lib/tom-secrets-manager` | `~/.config/systemd/user/tom-secrets-manager.service` (`XDG_CONFIG_HOME`): a oneshot running `tsm start`, enabled for `default.target`; `~/.local/bin/tsm` links the installed `tsm` where that folder exists and no other file is |
| Windows | `%LOCALAPPDATA%\Programs\TomSecretsManager` | the value `TomSecretsManagerService` of `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`: `conhost.exe --headless "<folder>\bin\tsm.exe" start` |

`TSM_INSTALL_DIR` names another folder. The folder's `install.json`
records the install:

```json
{
  "version": "0.2.18",
  "installed": "2026-11-26T10:00:00.000Z",
  "apps": ["/Applications/Tom Secrets Manager.app/Contents/MacOS/tom_secrets_app"]
}
```

`apps` are the programs the installed service admits as admins: the
manager apps (the app adds itself when missing) and the `tsm` that
installed it; on Windows an app of the same package in
another version is admitted too, so an update of the app's MSIX stays
admitted. The service takes the browser host, the helpers and the Windows
passkey plugin from those apps' tools folders as well.

The app and `tsm` start the installed service first (after `TSM_SERVICE`)
and expect it on the admin endpoint. `tsm uninstall` removes the folder
and the start at login; a service started from it runs until `tsm stop`.

`tsm install` takes `--service <path>`, the service executable to copy
(default `TSM_SERVICE`, else the one beside `tsm`); `--app <path>`, a
further manager app to admit, written into `apps`; `--no-login`, no start
at login; and `--plan`, which lists the steps and changes nothing (also
for `tsm uninstall`).

## A Nitro enclave's parent instance

The service executable started with `--enclave-parent <file>` runs the
parent of a server whose keys live in a Nitro enclave (security.md,
Measured key release); the file is JSON:

| Key | Meaning | Default |
| --- | --- | --- |
| `channel` | where it listens for the enclave: `vsock:<cid>:<port>` (the port, any CID) or `unix:<path>` | `vsock:3:5005` |
| `runtimeDirectory` | the client endpoint's runtime directory | the user's |
| `dataDirectory` | where the state was sealed from; the enclave restores it at that path | required |
| `sealedState` | the sealed state's store (`file:`, `s3://`, `ssm:`, `k8s-secret:`), read at the start and written when the enclave seals again | required |
| `kms` | `{region, endpoint?}` of the KMS key the state is sealed under | required |
| `inbound` | `[{listen: "<address>:<port>", port}]`: connections the parent takes and forwards to the enclave's own `port` (the approval link) | none |
| `expectedPcrs` | the measurements file of the enclave image it starts (the release's `enclave.pcrs.json`); named when KMS refuses the enclave | none |

The parent answers the enclave's start with the sealed state, the KMS
key's region and its own programs' paths (the helpers, the browser host,
the passkey plugin), gives it the instance's AWS credentials (the
environment's, else the instance role's), makes its outgoing connections
and writes what it seals again into `sealedState`. It holds no key. It
answers `tsm status` on `enclave-status.sock` in the runtime directory
with the status the enclave gives it (no vault, repository, key or link).

`tsm enclave parent <file>` starts it and waits until it is ready; in the
background its log goes to `enclave-parent.log` in the runtime directory
(`--log` another file), with `--foreground` to standard error (a systemd
unit). The enclave itself is started with `nitro-cli run-enclave`.

**What the enclave keeps beyond this file.** Everything else is the
member's own state, sealed into `sealedState` and restored in the enclave:
its bootstrap (`host_keys:`, the group's key file), its device settings,
its trust material and its identity key, which it reports kept and
protected `measured`. Its device settings are changed as any server's, by
its approvers (`tsm groups`, `tsm server`); a changed state is sealed again
through the parent. On the instance outside the enclave:

| Setting | Where | Meaning |
| --- | --- | --- |
| `/etc/nitro_enclaves/allocator.yaml` | the instance | `cpu_count`, `memory_mib` set aside for the enclave: at least 2 and 2048 |
| `nitro-cli run-enclave --cpu-count N --memory M --eif-path <EIF>` | the instance | starts the enclave image within the allocator's share; `--debug-mode` gives zeroed PCRs, which no key policy names and the attestation check refuses |
| The KMS key policy | AWS KMS | one statement per expected image, written by `tsm server enclave-policy` from the group's key file |

## A server on a confidential VM

A server in server mode on a confidential VM (AMD SEV-SNP, Intel TDX;
security.md, Measured key release, M2) needs no file of its own. What it
takes:

| Setting | Where | Meaning |
| --- | --- | --- |
| `/sys/kernel/config/tsm/report` | the VM (Linux 6.7 and later) | configfs-tsm, where the service makes its report (`inblob`, `outblob`, `auxblob`, `provider` `sev_guest` or `tdx_guest`); it needs root |
| `/dev/tpmrm0`, `tpm2_nvread`, `tpm2_quote` | an Azure confidential VM (tpm2-tools) | where configfs-tsm gives no report: the vTPM's HCL report (NV index 0x01400001) and a quote of PCRs 0 to 23 under the attestation key 0x81000003; the TPM through the system install's group |
| `http://169.254.169.254` | an Azure confidential VM | Azure's instance metadata service: the TD report's quote (`/acc/tdquote`, TDX), the VCEK and AMD's chain (`/metadata/THIM/amd/certification`, SEV-SNP; an approver fetches them from AMD otherwise) |
| `approvalLink` | its device settings (`tsm pair --link`) | where it listens for its approvers at its start; or the relay its pairing agreed on |
| `server.confidential` | its key file, written by `tsm server confidential` | `{platform, current, currentVersion, next?, nextVersion?, hostData?, tcb?, slotSecret, by, at}`: what its approvers expect, and its escrowed slot key |
| `server.confidential.tcb` | its key file (`--minimum-tcb`, `--accept-tcb-status`, `--require-collateral`) | `{minimum?, accepted?, required?}`: the least SEV-SNP TCB per component (`bl`, `tee`, `snp`, `ucode`, `fmc`), the TDX statuses accepted (none named: every status but `Revoked`), and whether collateral that cannot be had refuses the release |
| `server.confidential.releaseServer` | its key file (`--release-server`, `--release-client`, `--release-realm`) | `{address, client, realm, identity}`: the tsm server that releases its slot key too when no approver answers; the escrow is kept there |
| `confidential` | its trust material | the platform once its key file holds the escrow: its slot key is then written nowhere |
| `confidential-server.json` | its data directory | `{address, client, realm}`: the release server its key file named, read at its start before the key file opens |

It waits up to 10 minutes at each start for an approver to release its
slot key. An approver fetches a VCEK and AMD's chain the VM did not hand
over from AMD's key distribution service (`https://kdsintf.amd.com`), and
the platform's collateral, kept for an hour:

| What | From |
| --- | --- |
| AMD's revocation list of the product | `https://kdsintf.amd.com/vcek/v1/<product>/crl` (a report signed by the cloud's VLEK: `/vlek/v1/<product>/crl`) |
| Intel's TCB info of the FMSPC, the TD QE identity, the PCK CA's revocation list | `https://api.trustedservices.intel.com` (`/tdx/certification/v4/tcb`, `/tdx/certification/v4/qe/identity`, `/sgx/certification/v4/pckcrl`) |
| Intel's root CA revocation list | `https://certificates.trustedservices.intel.com/IntelSGXRootCA.der` |

An approver that cannot reach them releases anyway, naming what was not
checked in its audit, unless the server's expectation requires collateral.

With a release server, the server asks it 30 seconds into its start when
no approver has released its key, and every 30 seconds after. The tsm
server fetches the same collateral, from the services its
`store.confidential` names (the relay's operator guide, "Releasing a
confidential VM's slot key").

## Environment variables

### Read by the product

| Variable | Read by | Meaning | Default |
| --- | --- | --- | --- |
| `TSM_RUNTIME_DIR` | the service, every client, the app | the runtime directory; a list of several (`:`, `;` on Windows): the service binds in the first, a client takes the first holding the service | the OS's candidates (above) |
| `TSM_DATA_DIR` | the app, `tsm` | the data directory | the OS's (above) |
| `TSM_CONFIG_DIR` | the app, `tsm` | the directory of the pin file | the OS's (above) |
| `TSM_STATE_DIR` | `tsm` | the one folder all state lies below (protocol.md 6.31, the state volume): `TSM_DATA_DIR` defaults to it and `TSM_CONFIG_DIR` to its `config`; either set on its own wins | — (`/var/lib/tsm` in the node image) |
| `TSM_STATE_FROM` | `tsm start` | a store (`file:`, `s3://`, `ssm:`, `k8s-secret:`) whose sealed state an instance with an empty data directory restores first (`--state-from`) | — |
| `TSM_STATE_KMS_ENDPOINT` | `tsm start` | another KMS endpoint for that restore (`--kms-endpoint`) | the provider's |
| `TSM_STATE_EPHEMERAL` | the node image's entrypoint | `1`: a state that goes with the pod is meant (members as cattle, sealed state); `tsm doctor --state --ephemeral` | — (set by the chart for the sidecar, the gateway and the sync controller) |
| `TSM_STATE_SEAL_TO`, `TSM_STATE_STORE` | the node image's entrypoint | seal the state under that KMS key into that store once started (`tsm state seal`), where the group allows it | — |
| `TSM_INSTALL_DIR` | the app, `tsm`, the service's admin check | another folder for the service installed on its own (tests) | the OS's (above) |
| `TSM_REALM` | `tsm` | the realm every reference of a call is read in (protocol.md 4.8), as `--realm` gives it; `--realm` wins | — (each reference as written) |
| `TSM_SERVICE` | `tsm`, the app | the service executable to start, and one an admin expects to answer on the admin endpoint (protocol.md 6.0) | `tom_secrets_service` beside `tsm` or in the app's `tsm/bin` |
| `TSM_LOGIN_ITEM` | the desktop app | `off`: a development run; no login item is registered, an old one is removed | on |
| `TSM_RELAY_CONFIG` | the relay server | its configuration file | `config=` argument, else `./relay.yaml` |
| `TSM_OBJECT_ACCESS_KEY_ID`, `TSM_OBJECT_SECRET_ACCESS_KEY` | `tom_secrets_relay storage object-keys` | the realms' bucket's access keys it seals into the secret store (`--access-key-id-env`, `--secret-env` name others) | — |
| `TSM_BACKUP_ACCESS_KEY_ID`, `TSM_BACKUP_SECRET_ACCESS_KEY` | `tom_secrets_relay storage backup-keys`, `restore object:…` | the backup bucket's access keys: sealed into the secret store, or read by a restore on a new host | — |
| `TSM_BACKUP_GIT_TOKEN` | `tom_secrets_relay storage backup-git-token`, `restore git:https://…` | the token of a `git:` backup target's remote | — |
| `TSM_NOW` | the compaction script in each vault repository | the clock in epoch seconds, for tests | the current time |
| `TSM_ENROLL_TOKEN`, `TSM_ENROLL_TOKEN_FILE` | `tsm start` | an enrollment token (E3, protocol.md 6.27), or the file holding it: on a machine not set up yet, `tsm start` joins the group first; removed from the environment the service inherits; ignored on a machine set up already | — |
| `TSM_ENROLL_BUNDLE_FILE` | `tsm start`, `tsm enroll` | the group's enrollment bundle (`tsm groups bundle`) | `--bundle` |
| `TSM_ENROLL_PROOF` | `tsm start` | the platform proof a machine joins with (E4, protocol.md 6.27): `aws-sts`, `aws-iid`, `gcp`, `azure` or `kubernetes`; no secret, the enrollment mode makes the proof from the platform | — |
| `TSM_ENROLL_AWS_REGION` | the enrollment mode, the service (`aws-sts`) | the STS region the proof is signed for; the group's policy rule must name it (`stsRegion`) | `us-east-1` |
| `TSM_ENROLL_TOKEN_PATH` | the enrollment mode, the service (`kubernetes`) | the projected service-account token with the audience `tsm` | `/var/run/secrets/tokens/tsm` |
| `AWS_EC2_METADATA_SERVICE_ENDPOINT` | the enrollment mode, the service (`aws-iid`) | another instance metadata service than `http://169.254.169.254` | `http://169.254.169.254` |
| `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_FEDERATED_TOKEN_FILE`, `AZURE_AUTHORITY_HOST` | the enrollment mode, the service (`azure`) | AKS workload identity when the first three are set: the pod's own identity (the webhook sets them); else `AZURE_CLIENT_ID` alone names the user-assigned managed identity a machine with several proves itself as | the managed identity, the system-assigned one |
| `TSM_KUBERNETES_CLUSTER` | the service | a node service (K-A, protocol.md 6.29, Linux): the cluster's name in its pods' grants (`k8s <cluster>/…`); set, the service binds the pods' socket and names its callers by their pods ([Kubernetes guide](kubernetes.md)) | — (no node service) |
| `TSM_NODE_IP` | the service | the node's address, the kubelet's host | — |
| `TSM_KUBELET_URL` | the service | the kubelet's address | `https://$TSM_NODE_IP:10250` |
| `TSM_KUBELET_TOKEN_PATH` | the service | the token the kubelet is asked with (`nodes/proxy` `get`) | `/var/run/secrets/kubernetes.io/serviceaccount/token` |
| `TSM_KUBELET_CA` | the service | the CA (PEM) the kubelet's certificate is checked against | the system's roots |
| `TSM_KUBELET_INSECURE_TLS` | the service | `true`: the kubelet's certificate is not checked (a self-signed kubelet certificate, on the node's own address) | `false` |
| `TSM_NODE_SOCKET` | the service | the pods' client socket (its folder 0755, the socket 0666) | `/run/tsm/client.sock` |
| `TSM_SYNC` | the node image's entrypoint | the arguments of `tsm sync` (K-D, L-D) run beside the service, e.g. `--to kubernetes --cluster prod-eu --namespace web` or `--to aws-secrets-manager --name prod`; set, its ending ends the container | — (no sync) |
| `TSM_GATEWAY_LISTEN` | the service | the network gateway (L-B, protocol.md 6.30): `host:port` it listens on with HTTPS (HTTP/2 and HTTP/1.1), beside its local sockets; it serves once its group key file is read ([serverless guide](serverless.md)) | — (no gateway) |
| `TSM_GATEWAY_TRUST` | the service | with `TSM_GATEWAY_LISTEN`, required: a JSON file `{rules, clusters?}`, the platform identities the gateway takes in the enrollment rules' form (protocol.md 6.27), `clusters` a Kubernetes issuer's cluster name in subjects | — |
| `TSM_GATEWAY_CERT`, `TSM_GATEWAY_KEY` | the service | the gateway's TLS certificate chain and private key (PEM files, both or neither), which several members behind one load balancer share | a self-signed certificate made at each start |
| `TSM_METRICS_LISTEN` | the service | the operations listener (protocol.md 6.32): `host:port` (a bare port: loopback) where it serves `/health`, `/ready`, `/v1/version` and `/metrics` (Prometheus text) over plain HTTP, open through a drain; an in-app service never listens | — (no listener) |
| `TSM_ENCLAVE_CHANNEL` | the service's `--enclave` mode | where an enclave reaches its parent instance: `vsock:<cid>:<port>` (the parent is CID 3) or `unix:<path>`, the stand-in for vsock (security.md, Measured key release) | `vsock:3:5005` |
| `TSM_ENCLAVE_SCRATCH` | the service's `--enclave` mode | a folder of the enclave's own for its handover sockets (the connections it makes through the parent) | `<temp>/tsm-enclave` |
| `TSM_ENCLAVE_PARENT_LOG` | the service's `--enclave-parent` mode | the file its log is appended to; `tsm enclave parent` sets it when it starts the parent in the background | — (standard error) |
| `TSM_NITRO_ENCLAVES_DEVICE` | `tsm doctor` | the device whose presence says the instance has Nitro Enclaves enabled (another path, for tests) | `/dev/nitro_enclaves` |
| `TSM_GATEWAY`, `TSM_GATEWAY_GROUP`, `TSM_GROUP_APPROVERS` | `tom_secrets_provider`'s `TomSecretsGatewayClient.fromEnvironment`, the Go serverless module's `GatewayClientFromEnvironment`, `@al-the-bear/tom-secrets-serverless`'s `GatewayClient.fromEnvironment`, `tsm_serverless.GatewayClient.from_environment`, Java's `GatewayClient.fromEnvironment`, `tsm-lambda-extension` | a function's gateway (`https://…`), its group, and the group's approver public keys (a JSON array of `{ed25519, mlDsa65}` or `{device, approverKey}`, as `tsm groups bundle` prints them); no secret | — |
| `TSM_GATEWAY_PROOF`, `TSM_GATEWAY_AWS_REGION`, `TSM_GATEWAY_TOKEN_PATH` | `tom_secrets_provider`'s `TomSecretsGatewayProofs`, the Go serverless module's `ProofFromEnvironment`, `@al-the-bear/tom-secrets-serverless`'s `proofFromEnvironment`, `tsm_serverless.proof_from_environment`, Java's `Identity.proofFromEnvironment` | the proof a function makes (`aws-sts`, `gcp`, `azure`, `kubernetes`), the STS region it signs for, the Kubernetes projected token's file | guessed from the environment (below); `us-east-1`; `/var/run/secrets/tokens/tsm` |
| `AWS_LAMBDA_FUNCTION_NAME`, `AWS_ROLE_ARN` | `tom_secrets_provider`'s `TomSecretsGatewayProofs`, the Go, Node.js, Python and Java serverless packages | without `TSM_GATEWAY_PROOF`: a Lambda function, or a role to assume by web identity (EKS), makes an `aws-sts` proof (so do `AWS_ACCESS_KEY_ID`; else the Kubernetes token's file, else `gcp`) | — |
| `TSM_BUNDLE` | `tom_secrets_provider`'s `TomBundleSecretsProvider.file`, the Go serverless module's `OpenBundleFile`, `@al-the-bear/tom-secrets-serverless`'s `TomSecretsBundle.openFile`, `tsm_serverless.Bundle.open_file`, Java's `TomSecretsBundle.openFile`, `tsm-lambda-extension` | the deployed bundle a Tom server's `secret:bundle:` values are read from (L-C, protocol.md 6.30); for the Lambda extension, relative to the function's code (`LAMBDA_TASK_ROOT`), and unset it reads from the gateway | `secrets.tsmb` in the working directory |
| `TSM_LAMBDA_REFERENCES` | `tsm-lambda-extension` | the references the extension reads at INIT and serves, `<ref>[#<field>]`, comma-separated or a JSON array; only these are served | — (required) |
| `TSM_LAMBDA_PORT` | `tsm-lambda-extension` | the port on `127.0.0.1` it serves the function on | `2774` |
| `TSM_LAMBDA_TOKEN` | `tsm-lambda-extension` | the token a function sends in `X-Tsm-Token`; a request without it is refused | `AWS_SESSION_TOKEN` (which Lambda gives the function and its extensions) |
| `AWS_LAMBDA_RUNTIME_API`, `LAMBDA_TASK_ROOT` | `tsm-lambda-extension` (set by Lambda) | the Extensions API it registers with and follows; the function's code folder a relative `TSM_BUNDLE` is in | —; `/var/task` |
| `TSM_SIGSTORE_TRUST_ROOT` | the service | a node service: a JSON file, Sigstore's `trusted_root.json` or `{fulcio: [PEM], rekor: [PEM]}`, the Sigstore trust root pods' image signatures are verified against (`k8s ... signer` grants, protocol.md 6.31); the chart's `nodeService.sigstore.trustRoot` | — (no `signer` grant holds) |
| `TSM_SIGSTORE_INSECURE_REGISTRIES` | the service | comma-separated `host[:port]`: registries the image signatures are fetched from over plain HTTP (a cluster's own registry) | — (HTTPS only) |
| `TSM_KUBERNETES_SIDECAR` | the service | `1`: with `TSM_KUBERNETES_CLUSTER`, a sidecar beside one pod's application (K-C, protocol.md 6.29): no kubelet, every peer of `TSM_NODE_SOCKET` is its own pod | — (a node service) |
| `TSM_POD_NAME`, `TSM_POD_NAMESPACE`, `TSM_POD_UID`, `TSM_POD_SERVICE_ACCOUNT` | the service | a sidecar's pod, from the downward API (`metadata.name`, `metadata.namespace`, `metadata.uid`, `spec.serviceAccountName`); required with `TSM_KUBERNETES_SIDECAR` | — |
| `TSM_CSI_SOCKET` | the service | with `TSM_KUBERNETES_CLUSTER`: the Secrets Store CSI driver's provider socket (K-B, protocol.md 6.29; mode 0600), `<the driver's provider folder>/tsm.sock` | — (no CSI provider) |
| `TSM_CSI_AUDIENCE` | the service | the audience of the pods' tokens the CSI driver passes (its `tokenRequests`) | `tsm-csi` |
| `TSM_CSI_ISSUER` | the service | the cluster's service-account issuer: the pods' tokens are checked against its key set, without API access | — (TokenReview) |
| `TSM_CSI_API_URL` | the service | the API server the pods' tokens are reviewed at (TokenReview) | `https://$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT` |
| `KUBERNETES_SERVICE_HOST`, `KUBERNETES_SERVICE_PORT` | the service | the API server's address, as Kubernetes sets it in every pod (TokenReview, above) | port `443` |
| `TSM_CSI_API_TOKEN_PATH` | the service | the node service's token for the TokenReview API (`tokenreviews` `create`) | `/var/run/secrets/kubernetes.io/serviceaccount/token` |
| `TSM_CSI_API_CA` | the service | the CA (PEM) the API server's certificate is checked against | `/var/run/secrets/kubernetes.io/serviceaccount/ca.crt` |
| `TSM_NODE_SERVICE` | every client library, `tsm` | `1`: the service in `TSM_RUNTIME_DIR` is a node service, its folder, socket and process root's (protocol.md 3.3) | — |
| `TSM_IDENTITY_TOKEN_FILE` | `tom_secrets_provider`'s key-encryption key of kind `tsm` | the file of the installation's identity token (a projected service-account token the tenant trusts), read for every request to the tenant key service when no credential is registered | — |
| a name given to `--token-env` | `tsm pair` | the relay's instance token or the GitHub token, by convention `TSM_PAIR_TOKEN` | — |
| `KUBERNETES_EXEC_INFO` | `tsm kube-credential` | the `apiVersion` kubectl asks for | `v1` |

`tsm` run from its source (`dart run bin/tsm.dart`) has no folder of its
own: it expects no service beside itself (only `TSM_SERVICE`, `--service`
and the installs), and makes no helper links; run the built `tsm` for
those.

### System variables the product reads

| Variable | Read by | For |
| --- | --- | --- |
| `HOME`, `USERPROFILE` | `tsm`, the app, the service | the home folder: integrations, `~/.ssh/known_hosts`, the data directory (a system-installed service takes it from the account); `USERPROFILE` also the fallback for the runtime directory and the pin file on Windows |
| `LOCALAPPDATA` | the clients, the app | the runtime and data directories, the install folder, the browser manifests on Windows |
| `APPDATA` | the app, `tsm` | the pin file on Windows |
| `ProgramData`, `ProgramFiles` | `tsm`, the app, the service | Windows: the system install's record and data folders, and its programs' folder (default `C:\ProgramData`, `C:\Program Files`) |
| `SystemRoot`, `windir` | the TypeScript and Java clients | Windows: the folder whose `System32` holds `netstat`, `tasklist` and `whoami`, which check who answers (protocol.md 3.3); where `SystemRoot` is not set, TypeScript takes `windir`, else `C:\Windows`, and Java the tool on the `PATH` |
| `USERNAME` | the service, the core | the user-only permissions on Windows |
| `SUDO_USER`, `USER`, `USERNAME` | `tsm`'s server setups | who acknowledges the admin-breach warning (`<user>@<machine>`, protocol.md 6.11) |
| `USER`, `SSH_CONNECTION` | `tsm doctor --update` (macOS) | whether nobody of this user is at the screen: the console belongs to another user, or `tsm` runs over SSH (an ad-hoc signed service's update then waits for a keychain prompt nobody answers) |
| `TMPDIR` | the clients, the service | the runtime directory on macOS |
| `XDG_RUNTIME_DIR` | the clients, the service | the first candidate runtime directory on Linux (then `/run/user/<uid>/tsm`, then `/tmp/tsm-<uid>`) |
| `XDG_DATA_HOME` | the app, `tsm` | the data directory on Linux |
| `XDG_CONFIG_HOME` | the app, `tsm` | on Linux the autostart entry (`$XDG_CONFIG_HOME/autostart`) and the systemd user unit of the service installed on its own; on Linux and macOS the pin file |
| `XDG_SESSION_ID`, `DISPLAY`, `WAYLAND_DISPLAY` | the service | whether a desktop session exists to measure idle time in |
| `XDG_SESSION_TYPE`, `DISPLAY`, `WAYLAND_DISPLAY` | the desktop app | whether auto-type is possible (X11 only) |
| `PATH` | `tsm integrations` | finding git for the credential helper |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_REGION`, `AWS_DEFAULT_REGION` | the relay server (a tsm server with `keys.kms: aws:…`) | static AWS credentials for KMS where set (else the role it runs under: `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` / `AWS_CONTAINER_CREDENTIALS_FULL_URI` / `AWS_CONTAINER_AUTHORIZATION_TOKEN` in a task, else the instance metadata service), and the KMS key's region when its ARN names none |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_REGION`, `AWS_DEFAULT_REGION` | the gateway clients' AWS proof (Dart and Go), `tsm bundle`, the bundle openers (`TomSecretsBundle.open`, Go's `OpenBundle`), `tsm sync --to aws-secrets-manager` / `aws-ssm` | the same: static AWS credentials where set (a Lambda function's role arrives so), else the role it runs under; the KMS key's or the store's region (`--region` and `--kms-region` win) |
| `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_ROLE_SESSION_NAME`, `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`, `AWS_CONTAINER_CREDENTIALS_FULL_URI`, `AWS_CONTAINER_AUTHORIZATION_TOKEN`, `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE` | the Go, Node.js, Python and Java serverless packages (their proof and their AWS KMS unwrap) | without static keys: a web identity (with `AWS_ROLE_ARN`; EKS IRSA) exchanged at STS under the session name (default `tsm-serverless`), else the container credentials endpoint (ECS, EKS Pod Identity), else the instance metadata service (IMDSv2) |
| `AWS_ENDPOINT_URL_KMS`, `AWS_ENDPOINT_URL` | the Go, Node.js, Python and Java serverless packages' AWS KMS unwrap | another KMS endpoint than `https://kms.<region>.amazonaws.com/` (a VPC endpoint, an emulator) |
| `AWS_ENDPOINT_URL_S3`, `AWS_ENDPOINT_URL_SSM` | the service's sealed state (its `s3://` and `ssm:` stores, protocol.md 6.31) | another S3 endpoint (path-style requests; MinIO, a VPC endpoint) or Parameter Store endpoint; the cloud identity variables above (AWS, Google Cloud, Azure) reach the sealed state's KMS key the same way |
| `GCE_METADATA_HOST` | the relay server (`keys.kms: gcp:…`), bundles, `tsm sync --to gcp-secret-manager`, the gateway clients' `gcp` proof | another Google metadata server than `metadata.google.internal` (an emulator) |
| `GOOGLE_CLOUD_PROJECT`, `GOOGLE_APPLICATION_CREDENTIALS` | `tsm sync --to gcp-secret-manager` | the project (`--project` wins) and a service-account key file; without the key file the metadata server's service account |
| `IDENTITY_ENDPOINT`, `IDENTITY_HEADER` | the relay server (`keys.kms: azure:…`), bundles, `tsm sync --to azure-key-vault`, the gateway clients' `azure` proof | the App Service / Container Apps managed-identity endpoint; else the instance metadata endpoint of a VM |
| `AZURE_KEYVAULT_URL`, `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, `AZURE_FEDERATED_TOKEN_FILE` | `tsm sync --to azure-key-vault`, bundles (`azure:` keys) | the vault (`--vault` wins); a service principal when tenant, client and secret are all set, else AKS workload identity (the federated token file) or the managed identity; the Go, Node.js, Python and Java serverless packages take workload identity or the managed identity (`AZURE_CLIENT_ID` a user-assigned one), no client secret |
| `AZURE_AUTHORITY_HOST` | the Go, Node.js, Python and Java serverless packages | where a workload identity's token is exchanged (default `https://login.microsoftonline.com`) |

### For the build and the tests only

| Variable | Read by | Meaning |
| --- | --- | --- |
| `TSM_KEYCHAIN` | `tsm`, the service (macOS) | a keychain file the programs keep their keychain items in instead of the login keychain; honoured only together with a `TSM_DATA_DIR` other than the user's default data directory, so it never moves the items of the user's own installation; `buildkit :pipeline ci -- :release`'s smoke test sets it to a scratch keychain it deletes afterwards |
| `TSM_VSOCK` | the service's `test/enclave_test.dart` | `1`: the enclave channel is also tested over real vsock (Linux with `vsock_loopback`, the loopback CID 1); unset: that test is skipped |
| `TSM_ENCLAVE_SIGNING` | `buildkit :pipeline ci -- :enclave`, `:enclave-key` | the folder of the enclave signing key (`key.pem`, `cert.pem`; default `~/.tom/enclave`, outside every repository); PCR8 is its certificate's hash |
| `TSM_ANDROID_SIGNING` | the Android build, `buildkit :pipeline ci -- :mobile` | the Android signing properties (below) |
| `TSM_SMOKE_URL`, `TSM_SMOKE_KEYS`, `TSM_SMOKE_STORAGE` | the relay's `test/deploy_smoke_test.dart` (`buildkit :pipeline ci -- :compose`, `:helm` set them) | a deployed tsm server's address, a folder holding its owner key, and the realm's storage kind; unset: the test is skipped |
| `GHCR_TOKEN`, `COSIGN_KEY`, `COSIGN_PASSWORD`, `COSIGN_IMAGE` | the pipeline `publish-images` of tom_secrets_build (`tool/steps/publish_images.dart`) | the registry token (`write:packages`), the cosign signing key (default `~/.tom/cosign/cosign.key`), its password, and cosign's image (default `ghcr.io/sigstore/cosign/cosign:v2.4.1`); the token is never an argument |
| `TSM_WINDOWS_SIGNING` | `buildkit :pipeline ci -- :release`, `buildkit :pipeline ci -- :signing` | the Windows signing properties (below) |
| `TSM_DEMO_VAULT_TOKEN` | `tom_secrets_desktop/tool/demo_vault.dart` | the GitHub token the public demo vault carries, written into it when it is created or reset: a fine-grained token for `al-the-bear/tom_tsm_demo_vault` alone (contents read and write), kept outside every repository |
| `TSM_DEB_REVISION` | `buildkit :pipeline ci -- :deb`, `:deb-container` | the Debian revision of the packages (default `1`): version `<app version>-<revision>` |
| `TSM_DEB_ARCH` | `buildkit :pipeline ci -- :deb-container` | the architecture the container builds for, `amd64` or `arm64` (default this machine's) |
| `TSM_RESOURCES_CHECKED` | `buildkit :pipeline ci -- :release`, `:deb`, `:store`, `:mobile`, `:ios-store`; set by `:deb-container` in its container | `1`: the apps' resource files were checked as current before the run (`buildkit :tom-resources --check`), so the release stages leave them as committed and skip their `resources` step |
| `TSM_APT_GNUPGHOME` | `buildkit :release --kind apt` (the APT publish of the agent container's `buildkit_master.yaml`) | the folder holding the APT repository's secret key (default `~/.tom/apt/gnupg`, outside every repository); the entry names the key by its fingerprint |
| `TSM_TEAM_ID` | `buildkit :pipeline ci -- :release`, `buildkit :pipeline ci -- :macos-dist`, `buildkit :pipeline ci -- :signing` | the Apple team whose Developer ID identities sign the macOS release (`:release`: the Application identity, ad hoc with a warning without it) and distribution (default `76GL2352WM`); also a build setting of the app's Xcode project (below) |
| `TSM_MACOS_SIGNING_IDENTITY`, `TSM_MACOS_INSTALLER_IDENTITY` | `buildkit :pipeline ci -- :release` (the first), `buildkit :pipeline ci -- :macos-dist`, `buildkit :pipeline ci -- :signing` | the Developer ID Application and Installer identities by their full keychain names, instead of the team's found in the keychain |
| `TSM_MACOS_APP_PROFILE`, `TSM_MACOS_AUTOFILL_PROFILE`, `TSM_MACOS_SAFARI_PROFILE` | `buildkit :pipeline ci -- :macos-dist` | the Developer ID provisioning profiles, by name, embedded with the app's extensions (default `TSM macOS App DevID`, `TSM macOS AutoFill DevID`, `TSM macOS Safari DevID`); an extension without its profile (or the app's) is left out |
| `TSM_NOTARY_PROFILE` | `buildkit :pipeline ci -- :macos-dist`, `buildkit :pipeline ci -- :signing` | the `notarytool` keychain profile (default `tsm-notary`) |
| `ANDROID_HOME`, `ANDROID_SDK_ROOT` | `buildkit :pipeline ci -- :mobile` | the Android SDK whose `apksigner` reads the APK's certificate, when `tom_secrets_mobile/android/local.properties` (Flutter writes it) names none |
| `TSM_ASC_KEY_ID`, `TSM_ASC_ISSUER_ID`, `TSM_ASC_KEY_PATH` | `buildkit :pipeline ci -- :ios-store` | the App Store Connect API key the iOS store build is uploaded with: its id, its issuer id and its `AuthKey_<key id>.p8` file (outside every repository) |
| `TSM_SIGNING_PFX`, `TSM_SIGNING_PASSWORD`, `TSM_SIGNING_CER` | the PowerShell step `buildkit :pipeline ci -- :release` starts | set by the release itself, for exporting the public signing certificate; never set by hand |
| `TSM_CHECK_PFX`, `TSM_CHECK_PFX_PASSWORD` | the PowerShell step `buildkit :pipeline ci -- :signing` starts | set by the signing check itself, for opening the `.pfx` in memory; never set by hand |
| `DBUS_SESSION_BUS_ADDRESS` | `buildkit :pipeline ci -- :keychain` (Linux) | the D-Bus session: without it the check of the user's own keychain items (through `secret-tool`) is skipped, as on a host with no Secret Service |
| `FLUTTER_ROOT` | the CI (`buildkit :pipeline ci`), the screenshot tests | the Flutter SDK; else the SDK of the running Dart, else `flutter` on `PATH`; the Flutter SDK's `dart` sets it to its own SDK, so the CI runs on the Flutter SDK whose `dart` the shell finds first |
| `TSM_CI_SDK_DART` | the CI's `bin/tom_secrets_build.dart` | `1`: set by the CI in the run it hands over to the Flutter SDK's Dart, so that run never hands over again; never set by hand |
| `TSM_PLUGIN_BUILD_TESTS`, `FETCHCONTENT_SOURCE_DIR_TSM_C` | CMake, set by the CI when it builds the Windows passkey plugin | CMake options, not environment variables: the plugin's tests off, and the C client taken from the checked-out `tom_secrets_clients` |
| `tsm.development` | the compiler: `dart compile exe -D…`, `dart run -D…`, `flutter … --dart-define=…` (`tomSecretsDevelopmentBuild`) | not an environment variable: `true` makes a development build, which may admit the browser extension's development build (protocol.md 5.5); a release (`buildkit :pipeline ci -- :release`) never sets it, and `dart build cli`, which builds the service, takes no defines |
| `TSM_MANAGER_REPO`, `TSM_CLIENTS_REPO`, `TSM_TPM2_KEEP` | the TPM2 sealed-credential check, `buildkit -p SECBUILD :pipeline tpm2-check` (`tom_secrets_build/tool/steps/sealed_credential_tpm2_check.dart`) | the `tom_secrets_manager` and `tom_secrets_clients` clones it builds from (else the ones the CI's default layout puts beside `tom_secrets_build`'s repository), and, set to anything, the check's virtual machines left running after a failed run |
| `QEMU_FIRMWARE_DIR` | the TPM2 sealed-credential check, `buildkit -p SECBUILD :pipeline tpm2-check` | the folder of QEMU's UEFI firmware (`edk2-aarch64-code.fd`, `edk2-x86_64-code.fd` and their variable stores); default `share/qemu` beside the QEMU binary |
| `TSM_SELENIUM`, `TSM_FIREFOX`, `TSM_GECKODRIVER` | the browser extension's clickjacking check in Firefox (`npm run clickjack -- --firefox`) | the `selenium-webdriver` package folder, the Firefox binary (128 or later) and the geckodriver binary; none of them is a dependency of the extension |
| `TSM_RELAY_DIR` | the service's `tsm:` vault tests (`buildkit :pipeline ci -- :test` sets it) | the `tom_secrets_relay` package folder the tests start a tsm server from, on loopback; unset: those tests are skipped |
| `TSM_KEY_HARNESS_PORT` | `tom_secrets_provider/tool/run_key_harness_tests.sh` | the port of the key service's test harness the provider's tests run against (default `47940`; the control port is the next) |
| `TSM_NODE_KIND_IMAGE`, `TSM_NODE_KIND_OTHER_IMAGE`, `TSM_NODE_KIND_SHARE`, `TSM_NODE_KIND_CHART`, `HELM_IMAGE`, `TSM_NODE_KIND_REGISTRY`, `TSM_NODE_KIND_CLUSTER_REGISTRY` | the service's `test/node_kind_test.dart` (`buildkit :pipeline ci -- :node-kind` sets them; `HELM_IMAGE` is also `:helm`'s Helm image) | the node image and its variant loaded into kind, the folder shared with the cluster's node, the chart, the Helm image, the registry beside the cluster as this machine and as the cluster reach it; unset: the test is skipped |
| `TSM_HELM_WRITE` | `buildkit :pipeline ci -- :helm` | `1`: the plain manifests (`tom_secrets_relay/deploy/kubernetes/tom-secrets-server.yaml`) are written from the chart's rendering instead of compared with it |
| `TSM_NODE_KIND_KEEP` | `buildkit :pipeline ci -- :node-kind` | `1`: a red run's kind cluster is kept for a look |
| `TSM_NODE_KIND_PREVIOUS` | `buildkit :pipeline ci -- :node-kind` | the previous node image the rolling update starts from (default `ghcr.io/al-the-bear/tom-secrets-node:0.96.0`; not on this machine: that check is skipped) |
| `TSM_NODE_UPDATE_KIND_PREVIOUS`, `TSM_NODE_UPDATE_KIND_IMAGE` | the service's `test/group_update_kind_test.dart` (`:node-kind` sets them) | the previous node image and the one being checked; unset: the test is skipped |
| `SKOPEO_IMAGE`, `SOCAT_IMAGE` | `buildkit :pipeline ci -- :node-kind` | the skopeo image that copies the test images into the registry beside the kind cluster (default `quay.io/skopeo/stable:v1.25.1`), and the socat image that forwards this machine's loopback to it (default `alpine/socat:1.8.0.3`) |
| `TSM_MANAGER_ROOT`, `TSM_CLIENTS_ROOT` | the pipeline `publish-images` of tom_secrets_build (its node context by `bin/node_image_context.dart`) | the secrets manager's and the clients' repository folders the node image is built from (default: where the CI finds them, `bin/repository_roots.dart`: `repositories.yaml`, the workspace layout or side-by-side clones) |
| `TSM_MINIO_ENDPOINT`, `TSM_MINIO_ACCESS_KEY`, `TSM_MINIO_SECRET_KEY` | the relay's object storage tests (`buildkit :pipeline ci -- :object` sets them) | the throwaway MinIO the tests run against; unset: those tests are skipped |
| `TSM_LOCALSTACK_ENDPOINT` | tsm's cloud sync tests (`buildkit :pipeline ci -- :localstack` sets it) | the throwaway LocalStack the `aws-secrets-manager` and `aws-ssm` sync tests write into; unset: those tests are skipped |
| `TSM_LAMBDA_RIE`, `TSM_LAMBDA_RIE_RUNS` | the Go serverless module's `internal/extension/rie_test.go` (`buildkit :pipeline ci -- :lambda` sets the first) | `1`: run the Lambda extension in the AWS Lambda Runtime Interface Emulator (Docker); the cold starts per source (default 3); unset: the test is skipped |
| `TSM_GCS_EMULATOR` | the relay's object storage tests (`buildkit :pipeline ci -- :gcs` sets it) | the throwaway GCS emulator (fake-gcs-server) the `credentials: gcp` tests run against; unset: those tests are skipped |
| `TSM_POSTGRES_HOST`, `TSM_POSTGRES_PORT`, `TSM_POSTGRES_USER`, `TSM_POSTGRES_PASSWORD` | the relay's store tests (`buildkit :pipeline ci -- :object` sets them) | the throwaway PostgreSQL the store's tests run on, each harness in a database of its own; unset: SQLite, and the two-instance test is skipped |
| `TSM_LIVE_SIGSTORE`, `TSM_LIVE_SIGSTORE_TRUST_ROOT`, `TSM_LIVE_SIGSTORE_IMAGE`, `TSM_LIVE_SIGSTORE_SIGNER` | the service's `test/sigstore_live_test.dart` | `1`: a published image's cosign signature verified against the public-good Sigstore (its `trusted_root.json` file, the image, its expected signer `<identity>\|<issuer>`) |
| `TSM_UPDATE_TRANSCRIPTS`, `TSM_UPDATE_VECTORS`, `TSM_PASSKEY_VECTOR_OUT`, `TSM_LIVE_GITHUB_TOKEN`, `TSM_LIVE_GITHUB_REPO`, `TSM_WORMHOLE_SERVER`, `TSM_WORMHOLE_TWIST`, `TSM_LIVE_DEMO_VAULT`, `TSM_STORE_SCREENSHOTS` | tests | writing transcripts and vectors, the live checks against GitHub, a wormhole server and the demo vault, and the folder the store screenshots are written into |
| `TSM_BASELINE_DIR`, `TSM_BASELINE_OUT` | the golden baseline (`tom_secrets_build`'s `test/golden/`, the `baseline` groups of the desktop and phone screenshot tests; `tom_secrets_mobile/test_driver/integration_test.dart`) | the folder the widget tests' baseline images are written into (default `tom_secrets_build/golden_baseline`, set by a compare to a folder under `ztmp/`), and the folder the simulator run's driver writes its screenshots into (set by the simulator tests) |
| `TSM_GOLDEN_MODE`, `TSM_GOLDEN_SETS`, `TSM_GOLDEN_SIMULATORS`, `TSM_GOLDEN_THEMES`, `TSM_GOLDEN_IOS_DEVICES`, `TSM_GOLDEN_AVD`, `TSM_GOLDEN_DRIVE_MINUTES`, `TSM_GOLDEN_THRESHOLD`, `TSM_GOLDEN_OUT` | `tom_secrets_build`'s golden tests (`test/golden/`, the test profiles `golden-baseline`, `golden-compare`, `simulator-baseline`, `simulator-compare`) | the mode (`baseline` or `compare`, set by the profile; unset, the tests skip), the widget-test sets, the simulator platforms and themes, the iOS simulators (`slug=name;...`) and the emulator, how long one device's `flutter drive` may take in minutes (default 30), the threshold in percent of the pixels (default 0.5), and the compare's folder (default `ztmp/compare_baseline_<date>_<time>`) |

## The integrations' files

`tsm integrations [install | uninstall] <ssh | git | aws | docker>` and the
app's Settings › Integrations write these. In every file but Docker's, the
product's lines stand between `# >>> tom secrets >>>` and
`# <<< tom secrets <<<`; nothing outside the block changes.

| Integration | File | Block |
| --- | --- | --- |
| ssh | `~/.ssh/config` (at the top) | `Host <patterns>` (default `*`, `--hosts`) and `IdentityAgent <agent endpoint>`; on Windows every backslash doubled |
| git | `~/.gitconfig` (at the end) | `[credential]` with `helper = tsm`; `git-credential-tsm` placed beside `tsm` |
| aws | `~/.aws/config` (at the end) | per profile (`--profile`, `--ref`) `[profile <name>]` (or `[default]`) and `credential_process = <tsm> aws-credentials <reference>` |
| docker | `~/.docker/config.json` | `credHelpers` entries `"<registry>": "tsm"` (`--registry`), or `"credsStore": "tsm"` (`--every-registry`); `docker-credential-tsm` beside `tsm` |
| office | none | `office-credential-tsm` beside `tsm`, which the office applications find on `PATH` |

```text
# >>> tom secrets >>>
Host *
  IdentityAgent /run/user/1000/tsm/agent.sock
# <<< tom secrets <<<
```

**The browsers.** The app writes the native-messaging manifest
`net.tom.secrets.json` (`name` `net.tom.secrets`, `type` `stdio`, `path` the
`tsm-browser-host` beside the service; `allowed_origins` for the Chromium
browsers, `allowed_extensions` `tom-secrets@enterprise-flutter.dev` for
Firefox) into each browser's folder:

| OS | Folder |
| --- | --- |
| macOS | `~/Library/Application Support/<browser>/NativeMessagingHosts/` (`Google/Chrome`, `Chromium`, `Microsoft Edge`, `BraveSoftware/Brave-Browser`, `Mozilla`) |
| Linux | `~/.config/<browser>/NativeMessagingHosts/`; Firefox `~/.mozilla/native-messaging-hosts/` |
| Windows | `%LOCALAPPDATA%\TomSecretsManager\NativeMessagingHosts\<browser>\`, named by the registry key `HKCU\Software\<browser>\NativeMessagingHosts\net.tom.secrets` |

**kubectl.** `tsm` writes nothing; the user adds:

```yaml
users:
- name: prod-admin
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: tsm
      args: [kube-credential, team/Kube/prod-admin]
      interactiveMode: Never
```

## A Tom server's `secrets.local`

A Tom server that registers `tom_secrets_provider`'s
`TomLocalSecretsProvider.fromConfiguration()` reads its configuration
values written as `secret:local:<reference>#<field>` from the secrets
service, and takes its settings from the `secrets.local` key of the
server's configuration; every one is optional:

| Setting | Meaning | Default |
| --- | --- | --- |
| `clientName` | the name shown in the approval prompt (shown, never trusted) | the executable's name |
| `dimensions` | dimension values sent with every request, for example `{env: prod}` | none |
| `timeoutSeconds` | how long a request may wait for an unlock or an approval; the service caps it | the service's |
| `waitForUnlock` | `false`: a locked service is answered at once (kind `locked`) | `true` |

The service is found as every client finds it (`TSM_RUNTIME_DIR`, else the
OS's runtime directory).

## The relay server's `relay.yaml`

Read by `TomSecretsRelayConfig` (`tom_secrets_relay`) from `config=<path>`,
`TSM_RELAY_CONFIG` or `./relay.yaml`. The top level holds
`tom_core_server`'s keys (`port`, default `47910`; `host`; `logLevel`; the
metrics below); the relay's own keys are under `relay:`. The relay makes
its `deny`, `allow`, `trustedProxies` and `dos.*` settings into
`tom_core_server`'s rate limiting (address filters, three `address` rules,
escalating blocks), so the framework's own `rateLimits` key is not read.

| Key (top level) | Type | Default | Meaning |
| --- | --- | --- | --- |
| `metricsEndpoint` | bool | `false` | serve `tom_core_server`'s metrics (Prometheus text) at `metricsPath` |
| `metricsPath` | path | `/metrics` | where |
| `metricsToken` | text | none | the bearer token a scrape sends; empty: none asked |
| `otlpEndpoint` | URL | none | push the metrics to an OpenTelemetry collector (OTLP/HTTP); empty: off |
| `otlpHeaders` | text | none | headers of that push (`name=value,...`) |
| `otlpMetricsIntervalSeconds` | int | 60 | how often |

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `mode` | `token`, `open` | `token` | whether puts and links need an instance token |
| `tokens` | map of name to token | none | the instance tokens, each 16 characters or more |
| `deny`, `allow` | CIDR lists | empty | addresses refused; with `allow` set, only those admitted |
| `trustedProxies` | list | `127.0.0.1`, `::1` | proxies whose `X-Forwarded-For` is believed |
| `storage` | path | `relay-data` | the mailbox and, without the store, `relay.sqlite` with the block list (with the store the block list is in its database) |
| `publicUrl` | URL | none | the address devices reach the relay at, named in every proof challenge; unset: the trusted proxy's `X-Forwarded-Host`, else `Host` |
| `dos.perSecond`, `dos.perMinute`, `dos.perDay` | int | 10, 120, 2000 | requests to `/v1` per address (`address` rules of `tom_core_server`'s rate limiting) |
| `dos.blockHours` | list of hours | `[24, 48, 168]` | the blocks; each further one doubles, at most a year |
| `dos.rememberDays` | int | 90 | how long a block is remembered |
| `pairing.nameplatesPerHour` | int | 10 | nameplates per address |
| `pairing.joinsPerHour` | int | 20 | pairing connections per address per hour, refused or not |
| `pairing.minutes` | int | 10 | a nameplate's lifetime |
| `pairing.frameBytes`, `pairing.channelBytes` | int | 65536, 1048576 | frame and channel limits |
| `link.perToken` | int | 10 | links per instance token |
| `link.opensPerHour` | int | 120 | link connections per address per hour, refused or not |
| `tunnels.opensPerHour` | int | 600 | tunnel connections (`/v1/tunnel/…`, devices' and servers') per address per hour, refused or not |
| `tunnels.streamsPerServer` | int | 64 | device streams one registered server may have open at once |
| `link.frameBytes` | int | 65536 | the link's frame limit |
| `link.aloneHours` | int | 24 | how long one side waits alone |
| `link.pingSeconds` | int | 30 | how often the relay sends a keepalive frame (the text `ping`, which clients ignore) on every pairing channel and approval link, so a reverse proxy's idle timeout does not close it; 0: never |
| `mailbox.putsPerHour` | int | 30 | puts per instance token (in open mode per address) |
| `mailbox.itemBytes` | int | 1048576 | an item's size limit |
| `mailbox.itemsPerRecipient`, `mailbox.bytesPerRecipient` | int | 200, 52428800 | a recipient's limits |
| `mailbox.itemsPerSender`, `mailbox.bytesPerSender` | int | 50, 10485760 | what one sender (an instance token; open mode: an address) leaves for one recipient |
| `mailbox.maxExpiryDays` | int | 30 | an item's longest life |
| `proof.challengesPerHour` | int | 120 | proof challenges per caller address (each mailbox request takes one) |
| `proof.minutes` | int | 5 | a proof's lifetime; it is good for one request |
| `expiryMinutes` | int | 10 | how often expired items are removed |

**The store** (`TomSecretsStoreConfig`): the relay grown into a tsm server
keeps vaults for clients (protocol.md 6.16 to 6.18). Its keys are in six
further top-level sections: `store:`, `owner:`, `storage:`, `tunnel:`,
`keys:` and `database:`.

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `store.enabled` | bool | `false` | whether the server keeps vaults at all: without it the server is the relay alone (pairing, approval links, mailboxes, tunnels), answers no store path and makes no key |
| `store.keepVersions` | int | 20 | versions kept per vault in `local` and `path` realms (a client's policy may say fewer) |
| `store.maxBlobBytes` | int | 67108864 | the largest vault file (64 MiB; a policy may say less) |
| `store.challengeSeconds` | int | 60 | a store challenge's lifetime; it is single use |
| `store.sessionMinutes` | int | 15 | a store session's lifetime |
| `store.challengesPerMinute` | int | 60 | store challenges per address |
| `store.requestsPerMinute` | int | 1200 | store requests per device key: its sessions' operations and blobs and its signed client-admin requests |
| `store.invitationOpensPerHour` | int | 10 | invitation redemptions (`/v1/invite/<invitation>`) per address, refused or not |
| `store.githubApi` | URL | `https://api.github.com` | the GitHub API the `github` realms are reached through: GitHub Enterprise Server's `https://<host>/api/v3` (`http://` only on the loopback address, for tests) |
| `store.watchSeconds` | int | 60 | how often a `github` realm's repository with subscribed devices is asked for its head (a conditional request; protocol.md 6.17): a commit the server did not make reaches the devices by push within this |
| `store.awsStsRegions` | list | `[us-east-1]` | the STS regions a tenant key service's AWS identity proof (`TSM-AWS`, protocol.md 6.33) may be signed for |
| `store.awsStsEndpoints` | list | the regions' own | the STS endpoints such a proof may name and is sent to (a VPC endpoint; `http://` only on the loopback address, for tests); a proof naming another is refused before anything is sent |
| `store.backupDirectory` | path | `backups` beside the store's folder | where `owner.backup.run` (`tom_secrets_relay backup`) writes its exports (protocol.md 6.25): a folder the server makes gets mode 0750 with the exports 0640, outside the store's owner-only folder, so a backup account of the host reads them through the folder's group; a folder that exists (a volume's root) keeps its mode |
| `store.backupKeep` | int | 7 | how many exports the backup folder keeps; the oldest go after each backup |
| `store.backupRecipients` | list of `age1pq1…` | none | the owner's backup recipients a sealed backup (B3, `backup --sealed`) is sealed to: hybrid recipients only (`tom_secrets_relay backup keygen` makes an identity and prints its recipient) |
| `store.backupObject` | map | none | the bucket service `backup --to object:<bucket>/<prefix>` writes to and `restore object:…` reads from: `endpoint`, `region`, `pathStyle`, `credentials` (`keys`: sealed with `tom_secrets_relay storage backup-keys`, or `TSM_BACKUP_ACCESS_KEY_ID` / `TSM_BACKUP_SECRET_ACCESS_KEY` for a restore; `role`; `gcp`); the bucket comes from the target |
| `store.confidential.kds` | URL | `https://kdsintf.amd.com` | AMD's key distribution service, where the server fetches a confidential server's VCEK, AMD's chain and revocation list before it releases its slot key (protocol.md 6.11); another address for a private collateral cache or tests |
| `store.confidential.pcs`, `store.confidential.pcsRootCrl` | URL | Intel's | Intel's provisioning certification service (`https://api.trustedservices.intel.com`) and its root CA's revocation list, for a TDX server's collateral |
| `store.confidential.amdArks` | map of product to SHA-256 (64 hex) | AMD's | the AMD root keys trusted, per product |
| `store.confidential.tdxRoots` | list of SHA-256 (64 hex) | Intel's | the Intel root certificates trusted |
| `tunnel.relay` | `tsm:https://<relay>` | none | the relay this server keeps its outbound tunnel to (protocol.md 6.22, R3); unset: no tunnel |
| `tunnel.token` | text | none | an instance token of that relay, which the tunnel registers with |
| `tunnel.maxBackoffSeconds` | int | 60 | the longest wait before the tunnel connects again (1, 2, 4 … seconds up to it) |
| `owner.publicKey` | base64 | none | the owner's composite public key when the owner key is kept elsewhere; unset: the server makes it in `keys/owner-key.json` |
| `owner.loopbackOnly` | bool | `false` | owner requests only from the loopback address |
| `owner.keys` | list of `{label, publicKey}` | none | several owner keys (K3, protocol.md 6.26), at most 8: taken at the first start into `keys/owner-set.json`, which wins afterwards (changed only by `owner.keys.set`) |
| `owner.threshold` | int | 1 | the signatures of different owner keys a change needs, with `owner.keys` |
| `keys.kms` | `aws:<key>`, `gcp:<key name>` or `azure:<key URL>` | none | the cloud KMS the server's key files are wrapped by (K4): AWS KMS (a key id, ARN or alias), Google Cloud KMS (`projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>`), Azure Key Vault (`https://<vault>.vault.azure.net/keys/<name>[/<version>]`); unset: the key files are kept in the clear (`tom_secrets_relay keys wrap` converts them) |
| `keys.kmsRegion` | text | the ARN's, else `AWS_REGION` | AWS: the region of the KMS key |
| `keys.kmsEndpoint` | URL | the provider's | AWS and Google: a private endpoint or an emulator in place of the public one |
| `keys.kmsAlgorithm` | `RSA-OAEP-256`, `RSA-OAEP`, `A256KW` | `RSA-OAEP-256` | Azure: the wrapping algorithm (`A256KW` on a Managed HSM) |
| `storage.keysDirectory` | path | `<storage.directory>/keys` | the server's key files (identity, owner, link key): several instances of one store take the same set read-only from here (a Kubernetes Secret), made beforehand by `tom_secrets_relay owner show` |
| `storage.directory` | path | `<relay.storage>/store` | the store's keys (`keys/`, unless `storage.keysDirectory`), its default database (`store.sqlite`, also the audit trail and the block list) with its migration tree (`migrations/`), the audit's anchors (`audit-anchors/`), realms (`clients/<client>/realms/<realm>/`) and uploads |
| `database.type` | `sqlite`, `mariadb`, `postgresql` | `sqlite` | the store's database (protocol.md 6.24): the clients as tenants, the realms, device lists, invitations, used nonces and the secret store; `sqlite` for one instance, `mariadb` or `postgresql` shared by several |
| `database.databaseName` | text | `store.sqlite` | SQLite: the file (relative: in `storage.directory`; `:memory:` for none); MariaDB, PostgreSQL: the database |
| `database.host`, `database.port`, `database.username`, `database.password` | text, int | none, the engine's port | MariaDB, PostgreSQL: where the database is and who the server is there |
| `database.sslMode` | `disable`, `require`, `verifyFull` | `require` | PostgreSQL: TLS to the database |
| `database.busyTimeoutMs`, `database.journalMode`, `database.foreignKeys` | int, text, bool | the driver's (`wal`) | SQLite: how long a writer waits for the file's lock, its journal mode, foreign keys |
| `storage.object.endpoint` | URL | none | the service of the server's bucket for `object` realms (protocol.md 6.24): Amazon S3, MinIO, Google Cloud Storage (`https://storage.googleapis.com`: its JSON API with `credentials: gcp`, its XML API with HMAC keys); with `credentials: gcp` it defaults to `https://storage.googleapis.com`; unset (no `storage.object`): no `object` realm |
| `storage.object.bucket` | text | none | the server's own bucket; each realm under `clients/<client>/realms/<realm>/` |
| `storage.object.region` | text | `us-east-1` | the region the signatures name (`auto` for Google Cloud Storage's XML API); not used with `gcp` |
| `storage.object.pathStyle` | bool | `true` | `<endpoint>/<bucket>/<key>` (MinIO); `false`: `<bucket>.<host>/<key>`; not used with `gcp` |
| `storage.object.credentials` | `keys`, `role` or `gcp` | `keys` | `keys`: the access keys kept in the secret store (`tom_secrets_relay storage object-keys`, from `TSM_OBJECT_ACCESS_KEY_ID` and `TSM_OBJECT_SECRET_ACCESS_KEY`); `role`: the AWS role the server runs under (an ECS task, EKS Pod Identity or an EC2 instance; not IRSA's web identity token); `gcp`: the Google Cloud service account the server runs as (Compute Engine, GKE workload identity, Cloud Run), its OAuth token from the metadata server (`GCE_METADATA_HOST` names another), no key kept |

```yaml
port: 47910
relay:
  mode: token
  tokens:
    team-a: replace-with-a-long-random-token
  storage: relay-data
  publicUrl: https://tsm.example.org
  dos:
    perSecond: 10
    perMinute: 120
    perDay: 2000
```

A tsm server with its store on PostgreSQL and object storage, its keys
wrapped by a cloud KMS and sealed backups:

```yaml
store:
  enabled: true
  backupRecipients:
    - age1pq1examplerecipient
owner:
  keys:
    - label: owner-a
      publicKey: <base64>
    - label: owner-b
      publicKey: <base64>
  threshold: 2
storage:
  object:
    endpoint: https://s3.eu-central-1.amazonaws.com
    bucket: tsm-example-store
    region: eu-central-1
    pathStyle: false
    credentials: role
keys:
  kms: aws:alias/tsm-example
database:
  type: postgresql
  host: db.example.internal
  databaseName: tsm
  username: tsm
```

## The build

**`repositories.yaml`.** Optional, beside `tom_secrets_build`: where the
other two repositories are.

| Key | Type | Meaning |
| --- | --- | --- |
| `secrets_manager` | path | the `tom_secrets_manager` clone |
| `secrets_clients` | path | the `tom_secrets_clients` clone |

Without it, the CI looks in the maintainers' workspace layout, then for
side-by-side clones
(`../tom_secrets_manager`, `../tom_secrets_clients`).

**The macOS build settings**, in the app's
`macos/Runner/Configs/Autofill.xcconfig`:

| Setting | Default | Used for |
| --- | --- | --- |
| `TSM_TEAM_ID` | empty | the Apple team; `DEVELOPMENT_TEAM` of every target |
| `TSM_APP_GROUP` | `$(TSM_TEAM_ID).tom.secrets` | the App Group (`TSMAppGroup` in the app's and Safari's `Info.plist`) |
| `TSM_AUTOFILL_APP_GROUP` | `$(TSM_APP_GROUP)` | the AutoFill provider's group |
| `TSM_AUTOFILL_KEYCHAIN_GROUP` | `$(TSM_TEAM_ID).tom.secrets.autofill` | the AutoFill keychain group |

While `TSM_TEAM_ID` is empty the groups start with `.` and count as none.

**Signing.** `TSM_ANDROID_SIGNING` names a properties file with `storeFile`,
`storePassword`, `keyAlias` and `keyPassword`; without it a release build is
signed with the debug key and `buildkit :pipeline ci -- :mobile` refuses to run.
`TSM_WINDOWS_SIGNING` names a properties file with `certificateFile` (a PKCS#12
file), `certificatePassword`, `publisher` and optionally `timestampServer` (the
RFC 3161 server the signature is timestamped by, default
`http://timestamp.digicert.com`, `none` for none);
`tom_secrets_build/windows/new_signing_certificate.ps1` makes one. The release
writes that certificate's public half beside the MSIX package, as
`tom_secrets_manager-<version>-signing.cer`. On Windows the tools are `tsm.exe`
and `tom_secrets_service.exe`. On macOS `buildkit :pipeline ci -- :macos-dist`
signs with the team's Developer ID identities from the login keychain and
notarises with a `notarytool` keychain profile (`TSM_TEAM_ID`,
`TSM_MACOS_SIGNING_IDENTITY`, `TSM_MACOS_INSTALLER_IDENTITY`,
`TSM_NOTARY_PROFILE`); `buildkit :pipeline ci -- :release` signs the app and its
tools with the Developer ID Application identity, or ad hoc with a warning on a
Mac without it. `buildkit :pipeline ci -- :signing` (on Windows too) checks the
identities without signing; no key is in a repository.

## The apps' own settings

### The mobile app

Kept by the mobile app in its preferences.

| Key | Default | Range | Meaning |
| --- | --- | --- | --- |
| `mobile.language` | the phone's language when it is `en`, `de`, `fr` or `es`, else `en` | `en`, `de`, `fr`, `es` | the app's language, chosen on the setup screen or in Settings (This app); applied at once |
| `mobile.refreshMinutes` | 15 | 5 or more (5, 15, 30, 60 offered) | the refresh interval in the background (until the lock); while open the app checks every `refresh.whileOpenSeconds` |
| `refresh.whileOpenSeconds` | 30 | 0 (off) or more (0, 15, 30, 60, 120, 300 offered) | while the app is open and in front, the vaults are checked (the engine's `reload`) this often |
| `mobile.lockSeconds` | 30 | 0 or more (0, 30, 60, 300 offered) | the lock after going to the background |
| `mobile.clipboardSeconds` | 30 | 15, 30, 60, 120 offered | when a copied value is cleared |
| `mobile.biometric` | on | `off` | the biometric unlock |
| `mobile.quickUnlockPin` | — | `on` | quick unlock with a PIN is on (the PIN lives in the app's memory only) |
| `mobile.primary` | set at setup | — | the primary vault's location |
| `mobile.device` | set at setup | — | this device's name |
| `mobile.tokenExpires` | — | JSON of `owner/repo` to date | the GitHub tokens' expiry, for the reminder two weeks ahead |
| `mobile.vaultVersions` | — | JSON of locator to version | the highest version seen of each vault (protocol.md 6.8): no older file is taken as current |
| `mobile.realms` | — | JSON `[{name}]` | the phone's further realms (protocol.md 6.15), in the order they were added; each keeps its own preferences under `mobile.realm.<name>.` and its keychain items under `tsm.realm.<name>.` |
| `mobile.headBook` | — | JSON | what the phone knows of the tsm server realms' head logs (protocol.md 6.21): the tree heads verified, the heads seen, the split views found; no secret |
| `mobile.serverReach` | — | JSON | the addresses the tsm servers of a realm are reached at instead of their public URLs (`{origin: address}`, a VPN, protocol.md 6.22 R2), named when an invitation was redeemed with one; no secret |

A vault whose Argon2 asks for more memory than the phone can spare (256 MiB
when the device's limit is not known) is refused at the unlock, not opened.

### The desktop app's preferences

Kept in `app-preferences.json` in the data directory.

| Key | Default | Meaning |
| --- | --- | --- |
| `app.language` | the system's language when it is `en`, `de`, `fr` or `es`, else `en` | the app's language (`en`, `de`, `fr`, `es`), chosen on the First run's first page or in Settings › This app; applied at once |
| `window.captureExcluded` | on | the window is excluded from screen capture |
| `loginItem.initialised` | — | the login item was set up once |
| `loginItems.keptOthers` | — | JSON list of the other builds' login items (their paths) the user chose to keep: not offered for removal again |
| `view.layout` | `list` | the vault browser's `list` or `tree` |
| `view.vaults` | `aware` | vault-aware or `uniform` views |
| `refresh.whileOpenSeconds` | 30 | while the app is open and in front, the vaults are checked (the service's `reload`) this often; 0: off (the service's `refreshMinutes` timer only) |
| `autofill.enabled`, `autofill.quickType` | on | the macOS AutoFill snapshot and its QuickType identities |
| `health.breachCheck` | on | the breach check |
| `health.oldAfterDays` | 365 | when a password counts as old |
| `health.breachRecord` | — | when each password was checked |
| `quickAccess.hotkey`, `autoType.hotkey` | the defaults | the global hotkeys (`off` disables) |
| `osUnlock.items` | — | which vaults the OS unlock keeps |
| `osUnlock.quick` | on | `off`: Touch ID or Windows Hello does not undo a lock (the quick unlock's token is not kept) |
| `relays.list`, `relays.pairing` | — | the relays and the one used for pairing |
| `service.remembered`, `service.history` | — | the service chosen at the start (`inApp`, `local`, `remote:<id>`) and the ones used before |
| `service.remotes` | — | the services on other machines paired for remote admin (protocol.md 6.9): id, name, address, when paired, this device's name there, the service's public identity and link keys |
| `owner.servers` | — | the tsm servers this device owns (the Servers screen, protocol.md 6.26): id, name, address and the pinned identity key |
| `owner.declined` | — | the proposals this owner declined (`<server id>/<proposal id>`), not told again while they wait |
| `tenantKeys.clients` | — | the tsm server clients added on the Servers screen's Tenant keys (protocol.md 6.33): address, client, the server's identity key and its words |
| `reminders.snoozed`, `reminders.notifiedOn`, `reminders.ageNotifiedOn` | — | the key reminders' state; `ageNotifiedOn` the day the weekly notification of the system secrets' ages was last shown |
| `approvalWatch.on` | off | `true`: Clients › "Waiting on a server" polls the paired servers' published requests every 15 seconds (protocol.md 7.5) |
