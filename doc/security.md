# The security model

How Tom Secrets Manager protects secrets: the layers around a stored vault,
every key with its lifecycle, how a program and a machine come to be
trusted, what is post-quantum and what is not, and what the product does
not protect against. The [overview](overview.md) gives the short version;
the [architecture](architecture.md) names the code. Each section names the
files that implement what it says, relative to their package's root:

- `core/` is `tom_secrets_core/lib/src/`;
- `service/` is `tom_secrets_service/lib/src/`;
- `client/` is `tom_secrets_client/lib/src/`;
- `tsm/` is `tsm/lib/src/` (the `tsm` package);
- `ui/` is `tom_secrets_ui/lib/src/`;
- `desktop/` is `tom_secrets_desktop/`.

`protocol.md` is the
[protocol document](https://github.com/al-the-bear/tom_secrets_clients/blob/main/protocol/protocol.md).

## The encryption layers of a stored vault

This diagram shows what surrounds the entries of a vault on GitHub.

![The layers of a stored vault](images/diagrams/security/1-layers.svg)

<!-- diagram 1-layers
```mermaid
flowchart LR
  e["Entries"]:::file
  kdbx[("KDBX 4.1<br/&gt;AES-256, inner stream ChaCha20,<br/&gt;key: Argon2id over the<br/&gt;master password and key file")]:::vault
  outer["Outer file .kdbx.tsmx<br/&gt;XChaCha20-Poly1305 (default)<br/&gt;or AES-256-GCM;<br/&gt;format 1: a slot per repository key,<br/&gt;format 2: a slot per device<br/&gt;and a recovery slot"]:::file
  gh["GitHub sees: the path,<br/&gt;the size, the commits"]:::external
  e --&gt; kdbx
  kdbx --&gt; outer
  outer --&gt; gh
```
-->

**KDBX 4.1.** Every vault is a KDBX 4.1 file, the format of KeePass, so
KeePass and KeePassXC open it. A new vault's data cipher is AES-256, its
inner stream (for protected fields) ChaCha20, and its key derivation
Argon2id with 64 MiB of memory, 4 iterations and 1 lane, the same on
every device (about a second to unlock on a phone, a third of one on a
desktop); a vault keeps the parameters it was made with, and one keyed by
anything but Argon2id is refused at creation. The key is the KeePass
composite key: SHA-256 over the password's hash and the key file's hash.
(`core/new_vault.dart`; the defaults of `tom_kdbx_store` and its KDBX
library.)

**The outer file.** A vault in a repository can be stored as
`<vault>.kdbx.tsmx`. Its content is encrypted once under a fresh random
32-byte file key, and the file key is wrapped under each valid repository
key in a slot of its own. The default cipher is XChaCha20-Poly1305;
AES-256-GCM can be chosen, and a rewrite keeps the file's cipher. The
authenticated data binds every slot and the content to the header and to
the file's path in the repository, so neither a slot nor the content can be
moved to another file. (`core/outer.dart`, `core/stored_vault.dart`.)

This diagram shows the outer file's structure in format 1.

![The outer file's structure](images/diagrams/security/2-tsmx.svg)

<!-- diagram 2-tsmx
```mermaid
flowchart TB
  h["Header: magic TSMX, format 1,<br/&gt;cipher id (1 AES-256-GCM, 2 XChaCha20-Poly1305),<br/&gt;slot count (1 to 255)"]:::file
  s["Per slot: key id (8 bytes of SHA-256 of the repository key),<br/&gt;nonce, the file key wrapped (32 bytes), tag"]:::file
  c["Content: nonce, then the KDBX file encrypted<br/&gt;under the file key, tag"]:::file
  h --&gt; s
  s --&gt; c
```
-->

A file has one slot normally, and two while a repository key is rotated
(below): a device holding either key opens it.

**Format 2: per-device slots.** A vault moved to per-device keys (the Keys
screen, "Use per-device keys") is written in format 2: one slot for each
device that is not revoked, and one for the vault's recovery key. Each is
a hybrid key pair, MLKEM768-X25519 (X-Wing), and a slot holds the file key
wrapped under the KEM's shared secret (about 1.2 KB per slot). A device's
secret is 32 bytes in its keychain and trust material, its public key in its
device record; the recovery key's secret is only on the emergency sheet,
its public key in the file's header. A writer needs only public keys, so any
device writes a new device's slot, and every device that opens the file
writes it again with the same recovery key and the devices of the moment.
After a revocation the file is written without the revoked device's slot,
under a new file key: the revoked device holds no key that opens it, and the
others keep theirs. A server in server mode gets a slot only in the vaults
its key file gives it (its device record lists them, `servedVaults`): its
approver writes a vault again when it gives the server the vault or takes
it off, and fits every per-device file it holds at its unlock and after a
refresh, so a server's slot is in no vault it does not serve. The move
back ("Back to the shared key") writes format 1 under the repository key
again and cuts the history. (`core/outer.dart`, `core/device_change.dart`,
protocol.md 6.6.)

This diagram shows the outer file's structure in format 2.

![The outer file's structure in format 2](images/diagrams/security/10-tsmx-devices.svg)

<!-- diagram 10-tsmx-devices
```mermaid
flowchart TB
  h["Header: magic TSMX, format 2, cipher id,<br/&gt;slot count (1 to 255, the recovery slot among them),<br/&gt;the recovery public key (1,216 bytes)"]:::file
  s["Per slot: key id (8 bytes of SHA-256 of the slot's public key),<br/&gt;KEM ciphertext (1,120 bytes), nonce,<br/&gt;the file key wrapped (32 bytes), tag"]:::file
  c["Content: nonce, then the KDBX file encrypted<br/&gt;under the file key, tag"]:::file
  h --&gt; s
  s --&gt; c
```
-->

A slot's authenticated data is the header before the first slot (in
format 2 with the recovery public key), its key id and the file's path;
the content's is the whole header and the path.

**What GitHub sees.** The repository holds the outer files (or plain KDBX
files when no repository key is set), the recipients files of shared vaults, the
inbox folders and the compaction workflow. GitHub, and anyone who can read
the repository, sees the file names and sizes, when each commit was made
and by which device, and the history up to the last compaction; never an
entry, a field or a key. Old commits hold the vault under old keys until a
compaction cuts them, which happens at once after every key change.

## The keys

| Key | Protects | Made | Kept |
| --- | --- | --- | --- |
| Master password | the primary vault | by the user | in the user's head |
| Key file | a vault, beside the password | 32 random bytes in a KeePass XML file | each device's keychain, the primary, the emergency sheet |
| Repository key | a vault's outer file (format 1) | 32 random bytes | each device's keychain, the primary, the emergency sheet |
| Slot key | this device's slot in a format-2 outer file | MLKEM768-X25519, a 32-byte secret | the trust material and the keychain (`tsm.slot-key.<device>`); its public key in the device record |
| Recovery key | a format-2 outer file | MLKEM768-X25519, one per vault | the emergency sheet only; its public key in the file's header |
| Composite key | the primary, for the OS unlock | from password and key file | behind Touch ID or Windows Hello when "Remember the master password" is on, never the password |
| Quick-unlock secret and token | the primary's keys sealed after a lock | 32 random bytes each | the secret in the service's memory only; the token in the app's session item behind the biometric |
| Device key | the device settings container | 32 random bytes | the keychain, the vault, or a key file |
| Admin key | the admin endpoint | 32 random bytes per service start | the keychain of the app and `tsm`; where no keychain answers (`tsm` over SSH, a server), `admin-key` in the runtime directory (0600, the directory 0700, tmpfs on Linux; removed when the service stops); alone it administers nothing, the service also checks the program |
| Bundle key | sealed fields on an admin connection | HKDF-SHA-256 over the admin key and both nonces | nowhere: made again for every connection |
| Service identity key | who answers on the admin endpoint | ML-DSA-65 + Ed25519, at the service's first start | the login keychain (macOS), DPAPI (Windows), a 0600 file (Linux), or the system install's directory (Linux, Windows); its public key in `service-identity.json` and the admins' pin file |
| One-time key | a claim's master password | ML-KEM-768 + X25519, per admin connection | the service's memory |
| Windows client token | the client endpoint on Windows | 32 random bytes per start | the user-only runtime directory |
| Approval client token | one program's grant | 32 random bytes | the program; the host keeps its hash |
| Approver key pair | grants and other signed objects | Ed25519 + ML-DSA-65 | the device settings container |
| Approval-link key pair | the approval link | X25519 + ML-KEM-768 | the device settings container |
| Audit-log key | the audit log | 32 random bytes | the device settings container |
| Approval-token key | approval codes between two devices | derived at pairing | the device settings container |
| Member key | shared vaults and shares | `age` hybrid identity | the primary's `tsm.sharing` group |
| Shared vault keys | a shared vault | key file and repository key | the recipients file, for each member |
| GitHub token | the vault repositories | pasted, or the App's device flow | the keychain |
| Passkey private key | a site's passkey | ES256 or Ed25519 | the site's login entry |
| AutoFill snapshot key | the macOS AutoFill snapshot | 32 random bytes per unlock | the keychain, behind Touch ID |
| Relay instance token | the relay server | by the relay's operator | `relay.yaml` there; the keychain here |

The keychain is the OS's: the macOS login keychain, the Secret Service
(libsecret) on Linux, the Windows Credential Manager, under the service
name `tom-secrets-manager` (`client/admin/keychain_names.dart`).

**What the keychain stops on macOS.** Each program keeps its secrets in one
login-keychain item it makes itself (`SecItemAdd`), so the item's access list
trusts that program alone: the service's item (the primary's key file and
repository key and their next keys, the container key, the slot key, the GitHub
tokens and App session, the relay tokens), the app's (its admin keys, its
remote-admin link key) and `tsm`'s (its admin keys). Another program of the user
asking for an item gets the system's prompt, never a silent read; another user
and a copied disk get nothing (the login keychain is encrypted with the user's
password). It does not stop a user who answers the prompt with "Allow", nor code
running inside the trusted program. The ad-hoc signature changes with every
build, so each update prompts once per program; a team-signed build keeps it
stable. No item of the product trusts `/usr/bin/security`: an item that trusts
it is moved into an item of the product's own and deleted. The First run hands
the secrets it makes to the service (`keychain.take`); the app keeps none of the
service's. On Linux and Windows the keychain is per user, not per program: the
user's own programs read it. (`tom_core_storage`'s `io/mac_keychain.dart` under
`client/admin/keychain_names.dart`'s names, `core/keychain_stores.dart`,
`service/service_keychain.dart`, configuration.md, The keychain.)

This diagram shows which key opens which.

![Which key opens which](images/diagrams/security/3-key-graph.svg)

<!-- diagram 3-key-graph
```mermaid
flowchart LR
  mp{{"Master password"}}:::key
  kf{{"Key file"}}:::key
  rk{{"Repository key<br/&gt;(format 1)"}}:::key
  sk{{"Slot key or<br/&gt;recovery key<br/&gt;(format 2)"}}:::key
  prim[("Primary vault")]:::vault
  others[("Further vaults")]:::vault
  dk{{"Device key"}}:::key
  dev["Device settings:<br/&gt;approver, link and<br/&gt;audit-log keys"]:::file
  mk{{"Member key"}}:::key
  rf["Recipients file"]:::file
  shared[("Shared vault")]:::vault
  mp -.-&gt; prim
  kf -.-&gt; prim
  rk -.-&gt; prim
  sk -.-&gt; prim
  prim -- holds their keys --&gt; others
  prim -- holds --&gt; mk
  mk -.-&gt; rf
  rf -- holds its keys --&gt; shared
  dk -.-&gt; dev
```
-->

### The master password

It opens the primary vault, together with the primary's key file. It is
never stored: not in the keychain, not in the OS unlock, not on the
emergency sheet. It is changed by a guided rotation (below), which keeps
the next password in the primary until the switch; it has no rotation age
of its own. A lost master password cannot be recovered; the vaults are lost
with it. (`core/primary.dart`, `core/rotation.dart`,
`core/device_settings.dart`.)

### The vault's key derivation

Every vault's key is derived from its password and key file through
Argon2id. Every open checks the derivation the file's header names, before
the key is derived, not only when a vault is made:

- **The floor:** Argon2id with at least 19 MiB and 2 passes (OWASP's first
  Argon2id setting). A vault someone re-saved with AES-KDF, Argon2d, less
  memory or fewer passes (a member of a shared vault, another program) is
  refused with the reason. No device keeps using a key that is cheap to
  guess. Open it in KeePassXC, set the key derivation and save it again.
- **The ceiling:** at most 1 GiB and 32 passes. A header asking for more,
  which a repository writer without the key can change, is refused before
  the derivation would take the device's memory or minutes of its time. A
  KDBX file imported (not served as a vault) is held to the ceiling alone.

The product's own vaults are made at 64 MiB and 4 passes, well above the
floor. (`core/kdf_policy.dart`, `tomSecretsReadVault`.)

### The key file

A KeePass 2.0 XML key file holding 32 random bytes, which adds to the
password, so a guessed password alone opens nothing. Each desktop keeps it
in the keychain under `tsm.key-file.<id>`, the id the first 16 hex digits
of SHA-256 over the vault's identity; the primary keeps the further
vaults' key files, so one unlock opens them all. It is printed on the
emergency sheet as a QR code with its key id. A rotation writes the next
key file into the primary, each device takes it as `<handle>.next`, and the
switch makes it the key file. (`core/key_file.dart`, `core/locator.dart`,
`core/primary.dart`.)

### The repository key

32 random bytes that wrap a vault's outer file key. Kept like the key
file (`tsm.repository-key.<id>`, the primary's field `tsm.outer-key`, the
emergency sheet). A rotation writes `tsm.next-outer-key`; at the switch the
files get two slots and the old key moves to `tsm.previous-outer-key` until
the finish removes it and the history is cut. (`core/outer.dart`,
`core/primary.dart`.)

### The slot key and the recovery key

Per-device slots (format 2) use two kinds of MLKEM768-X25519 key pair, each a
32-byte secret and a 1,216-byte public key. A device's **slot key** is made with
its trust material (at the pairing, the First run, or the first unlock of a
device whose trust material has none); its secret is in the trust material and,
so the primary opens before the device settings container, in the keychain
(`tsm.slot-key.<device>`); its public key is in the device record (`outerKey`).
A vault's **recovery key** is made when the vault moves to format 2; its secret
is printed on the emergency sheet and kept nowhere else, its public key is in
the file's header and the vault's keys (`rec:<public key>`). Given where a
repository key is asked for, the recovery secret opens the vault.
(`core/outer.dart`, `core/trust.dart`.)

### The composite key and the OS unlock

The app keeps an item in a store gated by Touch ID or Windows Hello
(`tom_biometric_storage`, under `tom_secrets.os_unlock.<store>`). A
**session item** holds only the quick unlock's token (below), never a key:
it is forgotten at a service stop, at "Lock completely", at a new start and
when the service no longer holds the token. A **saved item**, when the user
chose "Remember the master password", holds the primary's **composite
key** and repository key (never the password) and unlocks after restarts
too. Linux has no gated store, so there the quick unlock is the PIN
alone. On its way
to the service the bundle is sealed with AES-256-GCM under a key derived by
HKDF-SHA-256 from the admin key and both nonces of the admin connection
(info `tsm-bundle-v1`), the vault name and the service start in the
authenticated data. A bundle that no longer opens (a re-keyed vault, a
changed enrolment) is forgotten, and the master password is asked again.
On macOS without the team-signed build the gate is Touch ID's prompt, not
a key bound to the biometric; Windows Hello's key is bound.
(`client/admin/unlock_bundle.dart`, `ui/state/os_unlock.dart`.)

### The quick unlock: the PIN and the biometric

After an unlock with the master password the service can keep the
primary's keys **sealed in its own memory**, so a PIN or the biometric
undoes a later idle or screen lock. The keys are sealed with AES-256-GCM
under a key from Argon2id (64 MiB) over the PIN, and under a key from
HKDF over a 32-byte random token the app keeps behind the biometric; both
use a 32-byte random secret that exists only in the service's memory as the
salt. A PIN has at least 6 characters (letters allowed); Argon2id runs
with 64 MiB, 2 passes and 1 lane, and the token's key is HKDF-SHA-256 with
the info `tsm-quick-token-v1`. The PIN and the token reach the service
sealed under the admin connection's bundle key, and only from the manager
app: `tsm` takes the master password alone. Only the switch
`quickUnlockPin` ("quick unlock with a PIN is on") is written, in the
device settings (on the phone, the app's preference
`mobile.quickUnlockPin`). (`service/quick_unlock.dart`,
`ui/state/os_unlock.dart`, protocol.md 6.4.)

**What a PIN protects against.**

- Someone at the unlocked-then-locked machine: they get 5 tries, then the
  sealed keys are wiped and only the master password unlocks.
- A copy of the disk, a backup or a stolen powered-off machine: nothing
  about the PIN is on the disk (no PIN, no verifier, no sealed keys), so
  there is nothing to try PINs against offline.
- A program on the machine that is not the manager app: the service takes
  quick-unlock messages from the app alone.
- A forgotten master password: a restart (reboot, update), "Lock
  completely" and a re-keyed primary (the sealed keys no longer match) end
  the quick unlock, and so do 7 days after the last unlock with the master
  password; the master password is then typed once, which keeps it in
  memory.

**What it does not protect against.**

- A PIN is short. Its strength is the attempt limit of the running service,
  not its length: someone who can read the service's memory (root, or on
  macOS and Windows a program running as the user that gets past the
  process hardening) has the secret and the sealed keys and can try every
  PIN offline. Such a program can read the unlocked keys anyway while the
  service is unlocked.
- Someone who watches the PIN being typed gets the same as with the master
  password until the next restart.
- The biometric is as strong as the platform's: on the ad-hoc signed Mac the
  Touch ID item is the gate-only form (a program running as the user reads
  the token from the keychain); the token alone opens only what the running
  service holds, and only until it stops.

### The device key and the device settings container

Each machine keeps its own settings and trust material in a local KDBX
file, `<data>/device-settings.kdbx`, never synced. Its key is 32 random
bytes, kept by the mode `bootstrap.yaml` names: `keychain` (handle
`tsm.device-settings.<host>`), `vault` (the primary's entry
`@host:<host>/.tom-secrets/device`), `keyfile` (`<container>.key`, readable
by the user only), or `auto`, the keychain where there is one. Since the key
is random, the container's own key derivation adds no protection. Losing it
loses this machine's trust material: the machine is paired again.
The app's own service and a service of its own may hold it at once (below):
each writes it under the file lock `<container>.lock`, reading the file
again first, and takes up what the other wrote, so neither writes over
the other's settings or trust material. (`core/device_settings.dart`,
`service/bootstrap.dart`.)

### The admin key and the admin challenge

Whoever starts the service (the app or `tsm start`) makes 32 random bytes
and hands them over on the service's standard input; they never touch a
file. The app and `tsm` keep the key in the keychain under
`tsm.admin.<serviceStart>`, each in its own item on macOS. Each admin
connection runs a challenge: the
service sends a 32-byte nonce and its start time, the admin answers
HMAC-SHA-256 over `tsm-admin-v1`, both nonces and the start, and the
service proves itself back under `tsm-service-v1`. A wrong answer is
delayed 1, 2, 4 seconds and up to a minute. An admin program without the
key (`tsm`, which on macOS cannot read the app's item, or an app that lost
it) claims one of its own with the master password (`claim`): the service
keeps one claimed key per admin program, by its measured executable; a
claim replaces that program's earlier key and drops its admins, and leaves
the starter's key and the other program's. Locking keeps the admin keys.
(`client/admin/admin_auth.dart`, `client/admin/starter.dart`,
`protocol.md` 6.1, 6.2.)

**Sealed fields.** A secret an admin sends on a connection that proved the
admin key (the PIN, the biometric's token, a master password `tsm` types)
travels sealed under the connection's bundle key, AES-256-GCM with the
label `tsm-field:<op>.<field>` and the service start as authenticated
data, so it cannot be moved into another message. A connection that
claimed the service has no bundle key and sends no sealed fields.
(`client/admin/unlock_bundle.dart`.)

### The app's own service and its channel

By default the manager app runs a service of its own as its child process
(`protocol.md` 6.7). It opens no endpoint and no port: its admin channel is
its standard input and output, which only the app that started it holds,
so no other program on the machine reaches it and there is no socket whose
owner, mode or peer has to be checked. The protocol on the channel is the
endpoint's: the service proves the identity key its status line named
(the app refuses another, `service_key_changed`), both sides prove the
admin key of the handover, and the service measures its parent process as
the admin. A child that is not the one the app started is refused before
anything is sent. The service ends when the channel ends. Programs are
served only by a service of its own (`tsm install`), which may run beside
it; both are this device, with one identity key and one device record. A
local service the app did not start is pinned by comparing its words.
(`client/admin/starter.dart`, `client/admin/byte_channel.dart`,
`service/service.dart`.)

### The one-instance channel

A second launch of the desktop app (or the browser host's "open the app at
this entry") tells the running app to come to the front over a localhost
port. The port and a token made at each start are in `app.port` in the
data directory, which is the user's alone, and the two sides prove the
token without sending it:

1. the launch sends a nonce;
2. the running app answers an HMAC-SHA256 of it under the token and a nonce
   of its own;
3. the launch asks which build it is (an HMAC of that nonce and `who`);
4. the running app answers its build, its executable's path, its version
   and its process id, under an HMAC of its nonce and the build;
5. a launch of the same build answers an HMAC of that nonce and the entry
   it names, and the running app comes to the front; a launch of another
   build hands nothing over and names the running one, and on the user's
   "Quit it and start this one" sends an HMAC of the nonce and `quit`, and
   the running app ends.

A build from before step 3 closes the connection there, which names it
"another build" too; it is ended through the process listening on its port
(the token proved it is this user's app). A launch of such a build still
sends step 5 at once, which a newer running app takes.

Another user's process reaches the port but not the token: it can neither
raise the window, nor send it to an entry, nor learn the build, nor end it.
Whatever answers on a stale port cannot prove the token either, so the
launch starts as the app instead of ending.
(`desktop/single_instance.dart`.)

### Remote admin: the admin link and its keys

A standalone service on another machine (a headless server) is
administered by a manager app paired with it, over the network
(`protocol.md` 6.9). It listens only where the device setting `remoteAdmin`
names, every interface only when written so; the in-app service never
listens. The pairing is device pairing's, under its own purpose: SPAKE2
with the one-time code `tsm remote pair` prints and ML-KEM-768 inside, one
attempt per window of 5 minutes. It gives the app the service's identity
key (pinned as 6.1) and admin link key, and the service the app device's
admin link key. Every session is the approval link's Noise KK hybrid
handshake under its own protocol name
(`tsm-admin-v1_KK-hybrid_25519+MLKEM768_ChaChaPoly_SHA256`): only a paired
device completes it, only the paired service answers it, and it never
completes as the approval link or the other way. Inside, the admin
protocol runs unchanged with an admin key derived from the handshake hash,
one per session: nothing secret per device is stored but the link keys.
The master password crosses the network only inside the link's
encryption; the client endpoint stays local, so no secret is served over
the network. A remote device administers as the app does and cannot claim
the service.

The service keeps its admin link key and the devices in
`remote-admin.json`, encrypted and authenticated under a key derived from
its identity key: it opens before the unlock behind the identity key's
boundary on each platform, and a program that writes the data directory
cannot add a device. Each source address is limited (10 connections a
minute, 60 an hour); 5 failed handshakes in 10 minutes block it for an
hour, doubling up to a week. `tsm remote revoke` (or the app's Forget)
ends a device's sessions and refuses it from then on. The firewall rule for
the port is the user's. (`core/admin_link.dart`, `core/pairing.dart`,
`service/remote_admin.dart`, `protocol.md` 6.9.)

### A vault's version and the versions a device knows

Every write of a vault raises its version, a counter in the KDBX meta data
(`tsm.version`): inside the encrypted file, so only a holder of the vault's
keys can raise it. Each device keeps the highest version it has seen of
each vault in its device settings container (the phone in its
preferences), and a pairing hands the giver's to the new device. A file
found below it is a rollback: the store is `rolled_back`, its copy held
served read-only (an older file found first, flagged), its saves and the
service's own writes of the primary refused, until the user takes the
older file or writes the copy held back (`history.resolve`). A three-way
merge never takes a remote side older than its base. The device also keeps
the grant revocations it has seen, and grants end after 365 days unless
used. (`core/vault_version.dart`, `core/vault_merge.dart`,
`core/device_settings.dart`, `service/vault_set.dart`, `protocol.md` 6.8.)

### Device settings from `tsm` and over the approval link

`tsm settings` reads and changes this machine's device settings
(`settings.get`, `settings.set`). The app changes them as it is; `tsm`
proves the master password for every change, sealed under the bundle key,
or by the claim its connection made. A wrong password counts as a failed
authentication and waits as `auth` does. Some settings apply at the next
unlock (`nextUnlock`).

The app also reads and changes a paired host's device settings over the
approval link (`link.settings.get`, `link.settings.set`, the app only).
The host answers only an approver it recorded at pairing and writes every
change to its audit log with that approver. Whoever holds a trusted,
unlocked approver device can therefore change a host's settings, the
offline cache included. (`service/service.dart`, `service/approvals.dart`,
`service/settings_change.dart`, `protocol.md` 6.3, 9.7.)

### Who answers on the admin endpoint

A claim sends the master password, and a claimant shares no admin key with
the service. This is every `tsm unlock` in an SSH session on a server
without a keychain. So before the app or `tsm` sends anything on the admin
endpoint, the key proof of the challenge included, and before it asks for
the master password, it checks two things: whose process answers (this
section), and which service it is (the next).

| Check | Linux, macOS | Windows |
| --- | --- | --- |
| The runtime directory is the user's alone | a directory itself (no link to one), the user's, mode 0700 | its access list grants only the user and SYSTEM (and the account of the user's system service) |
| The admin socket is the user's alone | a socket, the user's, mode 0600 | a localhost port: no file to check, the next two rows carry it |
| The process answering runs as the user | `SO_PEERCRED`; `LOCAL_PEERPID` and `LOCAL_PEERCRED` | the process owning the other end of the connection (`GetExtendedTcpTable`), its token's SID: the user's, or that of the user's system service |
| It is the service expected | `/proc/<pid>/exe`; `proc_pidpath` | `QueryFullProcessImageNameW` |

The service expected is `tom_secrets_service` beside the app or `tsm`, the
one in the app's `tsm/bin`, the one installed on its own for the user
(`tsm install`), the system install's (`/opt/tom-secrets-manager`, named
by `/etc/tom-secrets-manager/system.json`; on Windows
`%ProgramFiles%\Tom Secrets Manager`, named by
`%ProgramData%\Tom Secrets Manager\system.json`), or the one `TSM_SERVICE` (or
`tsm start --service`) names: the mirror of the service admitting only the
`tsm` and app beside it (an installed service: and the programs its
`install.json` names). A `tsm` run from its source expects no service
beside the Dart VM, only `TSM_SERVICE` and the installs, and makes no
helper links there. A check
that fails ends the connection with `service_untrusted` and its reason
(`owner`, `mode`, `peer_user`, `peer_executable`); nothing was sent, and
the app and `tsm` say what is wrong and what to do.

The service installed on its own lives in a folder of the user's, like an
app the user installed in their home folder: a program of the user can
replace it, or add itself to `install.json`. Neither gains anything by
itself. The admin key or a claim with the master password is still needed
to administer the service, and a replaced service has no identity key the
app and `tsm` pinned, so they send it nothing (on macOS the keychain item
holding the key trusts the original service's signature alone; on Linux
the system install keeps the key from the user's programs, the per-user
install does not).

Two traps this closes:

- On a shared Linux host without `XDG_RUNTIME_DIR` and without
  `/run/user/<uid>` the runtime directory is `/tmp/tsm-<uid>`, a name another
  user can take first. A client that finds the service's socket in no earlier
  candidate looks there too. A directory another
  user owns is refused, by the service and by the client, and is never used
  or changed.
- On Windows the admin endpoint is a localhost port. A port file a dead
  service left can name a port another process has taken since. The owner
  and the executable of that process are checked.

On Linux the service makes itself not dumpable at its start, so that no
process of the user reads its memory, and Linux then hides its executable
(`/proc/<pid>/exe`) from its own user too. For such a peer the directory,
socket and user checks hold and the executable cannot be compared; a peer
whose executable can be read must match. What tells the service apart from
any other process of the user there is its identity key.
(`client/admin/service_trust.dart` over `tom_local_service`'s
`service_trust.dart` and `peer_check.dart`, `protocol.md` 6.0.)

### Who answers a client

A program reading a secret sends none, but it uses what it is answered as
the secret: a database password, an API endpoint's token. A process of
another user in the service's place could hand it a value of that user's
choosing. So every client library, in all nine languages, checks before it
sends anything, `hello` included (`protocol.md` 3.3):

| Check | Linux, macOS | Windows |
| --- | --- | --- |
| The runtime directory is the user's alone | `lstat`: a directory itself (no link to one), the user's, mode 0700 | a localhost port: no file to check, the next row carries it |
| `client.sock` is the user's alone | `lstat`: a socket itself, the user's, mode 0600 | — |
| The process answering runs as the user | `SO_PEERCRED`; `LOCAL_PEERCRED` or `getpeereid` | the process owning the other end of the connection (`GetExtendedTcpTable`), its token's SID: the user's, or that of the user's system service |

The account of the user's system service (Windows, below) is
`NT SERVICE\TomSecrets-<the user's SID>`; its SID follows from its name,
so every library computes the one account it accepts from its own user's
SID, and only an administrator can create a service of that name.

A check that fails ends the connection with `service_untrusted` (`owner`,
`mode`, `peer_user`), which a program tells from a stopped service
(`not_running`); `tsm get` and `tsm run` exit 12 and say what to do. The
executable is not compared: a client does not know which service its user
runs, and a process of the user's own reads the user's secrets anyway.
Where a language has no call for the peer's user, its library asks the
OS's own tools: Node.js `ss` (Linux) and `lsof` (macOS), Node.js and Java
`netstat` and `tasklist` (Windows); each library's README says how.

### The service's identity key

Every service has a signing key pair of its own, made at its first start:
ML-DSA-65 with Ed25519 as one composite signature (RFC 10073). Its public
half is in the data directory (`service-identity.json`); the secret half is
kept as the next section says. The key stays the same across restarts and
updates, and a key that cannot be read stops the start (exit code 9). The
key's fingerprint is shown as eight words: the first 8 bytes of the
SHA-256 of the public key, one word of a list of 256 per byte. A service
presents its last 8 key-change statements, so a pin up to 8 rotations old
follows to the current key.

The app and `tsm` **pin** the public key of each service they know, in one
file they share: `$TSM_CONFIG_DIR/services` when that is set, on Windows
`%APPDATA%\tsm\services`, else `$XDG_CONFIG_HOME/tsm/services` (by default
`~/.config/tsm/services`). A key is pinned:

| When | How the admin knows the key is the service's |
| --- | --- |
| The app or `tsm start` started the service | the service says it on its standard output, the pipe of the process just started |
| The machine was set up by pairing, or another device was paired | each side names its service's key in the pairing, and the primary vault's device records carry every device's key |
| The user compared the words | `tsm trust <words>`, or the app's "The words are the same: trust it", against the words another device shows for this machine |
| The service's key was rotated | the old key signed the new one, and the service presents that statement |

On every admin connection, before `auth` or `claim`, the admin sends a
nonce, and the service signs the nonce, its own nonce and start time, and a
**one-time key** (ML-KEM-768 with X25519) it made for that connection. The
admin checks the signature and compares the key with its pin:

- the pinned key, or one the pinned key signed its way to: it goes on;
- no pin: `service_untrusted` (`unpinned`). Nothing is sent; the words are
  shown for the user to compare;
- another key: `service_key_changed`. Nothing is sent, and neither the app
  nor `tsm` offers a way to enter the password anyway. The pin is removed
  by hand (`tsm trust --remove`, or the app's "I set this service up
  anew"), and the new key is compared like a first one.

**The claim's password is sealed.** The master password (and key file) of a
claim is encrypted to the one-time key the service signed: HKDF-SHA-256 of
the X-Wing shared secret, salted with the SHA-256 of the signed bytes, the
info `tsm-claim-v1`, then AES-256-GCM. A claim in the clear is refused
(`malformed`, reason `unsealed`) and the connection closed. Only the
process that holds the one-time secret key reads it, and the signature says
that process holds the pinned identity key. A process that only passes the
connection on reads nothing; one that swaps the one-time key breaks the
signature.

There is no phrase of the user's that the service shows before the
password is typed: whatever a service shows, a process in its place could
show too. The words, compared once, are the one check a person makes.

`tsm` links no post-quantum code. The signature check and the encapsulation
are run for it by the service executable beside it (its helper mode); the
password never passes the helper. (`client/admin/service_identity.dart`,
`core/service_identity.dart` over `tom_core_pqc`'s server identity
algorithm, `protocol.md` 6.1, 6.2.)

### Where the identity key is kept

Whoever holds the identity key can answer as the service, so it is kept
behind the strongest boundary each platform offers without a team
signature. Every OS separates processes by user id; macOS also by code
signature.

| Form | Where the secret key is | What it stops | What it does not stop |
| --- | --- | --- | --- |
| macOS (default) | a login-keychain item the service makes itself (`SecItemAdd`), so its access list trusts the service's code signature alone | other users; a copied disk; other programs of the user (they get the system's prompt) | a user who answers that prompt with "Allow"; the ad-hoc signature changes with every build, so each update prompts once; a team-signed build keeps it stable |
| Windows (default) | DPAPI in the user's scope (`CryptProtectData`): the file holds the protected blob | other users; a copied disk | the user's own programs: DPAPI is per user, not per process |
| Linux (default) | the file, mode 0600 in a 0700 folder | other users | the user's own programs |
| Linux, a service running as root (a Kubernetes node service's DaemonSet) | the file, mode 0600 in root's 0700 folder (the node's `dataDir`) | every other user, and every process not running as root | root on the machine, which can also pose as any pod on it |
| Linux system install (`tsm install --system`) | `/var/lib/tom-secrets-manager/identity/<uid>.json`, a directory only the group `tsm-identity` reaches; the service, under `/opt/tom-secrets-manager`, is root's and set-group-ID to it. With a TPM 2.0 and tpm2-tools the file holds the secret only sealed to the TPM's storage hierarchy, else the secret itself | other users; the user's own programs: they cannot reach the directory, attach a debugger, read the service's memory or environment, or slip a library in with `LD_PRELOAD` (the kernel's secure mode for a set-group-ID start); with a TPM, a copy of the file (a backup, a snapshot, the disk) taken to another machine | root (it unseals on this machine as the service does); a user who replaces the installed service (only root can); without a TPM, a copy of the file |
| Windows system install (`tsm install --system`) | `%ProgramData%\Tom Secrets Manager\<user SID>\service-identity.json`, in a folder that grants only the service's own account `NT SERVICE\TomSecrets-<user SID>` and SYSTEM; the service runs as a Windows service under that account. With a TPM 2.0 the file holds the secret only sealed to the TPM (a non-exportable key of that account wraps it), else the secret itself | other users; the user's own programs: they cannot read the folder (the identity key, the key store, the bootstrap), open the service's process for its memory, or replace its programs under `%ProgramFiles%`; with a TPM, a copy of the file taken to another machine | administrators on this machine (they can take the folder over, and use the account's TPM key there); SYSTEM; without a TPM, a copy of the file |

On Linux the system install works like this:

1. The executable is root's and set-group-ID to `tsm-identity`. Started by
   a user, it runs as that user with the group's rights.
2. It reads that user's key, the file named by the real user id alone, or
   makes it.
3. It drops the group for good (real, effective and saved group), before it
   reads the handover or the environment or starts any program.
4. From then on it runs as the user alone, with the user's own data and
   runtime directories, taken from the account, never from `TSM_DATA_DIR`,
   `TSM_RUNTIME_DIR` or `XDG_*`.

Its process stays not dumpable, so the user's other processes cannot read
its memory.

With a TPM 2.0 (`/dev/tpmrm0`) and tpm2-tools in `/usr/bin`, the service
seals the key's secret to the TPM while it still holds the group
(`status.identity.kept`: `tpm`). As on Windows, a fresh AES-256 key seals
the secret with AES-GCM; that AES key is a sealed data object under the
TPM's storage primary key (the same ECC P-256 template every time, so
nothing is kept in the TPM), made and opened with `tpm2_create`,
`tpm2_load` and `tpm2_unseal`. The tools run from `/usr/bin` with an
empty environment, in the kernel's secure mode the group's start brings,
and their scratch files live in the identity directory. `tsm install
--system` gives the group the TPM device with an ACL entry and a udev rule
(`/etc/udev/rules.d/70-tom-secrets-manager-tpm.rules`), both with `setfacl`
(the acl package; without it the install says so and the group gets no
TPM, so the keys stay in the file). The seal is bound
to the TPM alone, no PCR (see "Measured key release" for why). A key in
the file moves into the TPM at the next start; a sealed key whose TPM does
not open it (another machine, a cleared TPM, the tools removed) stops the
start (exit code 9) and is never replaced: an administrator removes the
file and the server is set up again. A root-owned file beside the
directory, `tpm-tcti`, may name another TPM interface (a software TPM in
a test).

A key the user's service had in its data directory before the install
signs the new one, so every pin follows, and the old file is removed. The
service cannot replace a system-installed key itself (`keys.rotate` answers
`unsupported`, reason `system_install`); an administrator removes the file,
and the user's programs trust the new key by its words.

On Windows a group cannot hide a file from the user's own programs, so the
system install runs the whole service under an account of its own:

1. An administrator runs `tsm install --system --user <name>`. It copies
   the tools to `%ProgramFiles%\Tom Secrets Manager\bin` (writable by
   administrators only) and registers the Windows service
   `TomSecrets-<user SID>`, started at boot by the service control
   manager under the virtual account `NT SERVICE\TomSecrets-<user SID>`.
   The user may start and stop that service and nothing else.
2. Its data folder, `%ProgramData%\Tom Secrets Manager\<user SID>`, is
   owned by that account and grants only it and SYSTEM. It holds the
   identity key, the bootstrap, the device settings and a key store file
   in place of the Credential Manager (the account has no user's
   credentials). The user's runtime directory additionally grants the
   account (to write its endpoints there), owned by the user.
   With a TPM 2.0, the identity key's secret in that folder is sealed to
   it (`status.identity.kept`: `tpm`). The TPM holds neither ML-DSA-65 nor
   Ed25519, so it does not sign. Instead, a non-exportable RSA-2048 key of
   the account in the Microsoft Platform Crypto Provider (a user key,
   export policy none) wraps a fresh AES-256 key with RSA-OAEP, and that
   key seals the secret with AES-GCM. A copy of the file opens nothing on
   another machine; on this one only the account's logon reaches the TPM
   key. The signatures stay in the service's process. Without a TPM the
   secret stays in the file (`kept`: `system`), and a later start with a
   TPM seals it. A TPM that is cleared (or a motherboard replaced) loses
   the key: the service then stops at its start (exit code 9) rather than
   make a new key; an administrator removes `service-identity.json`, the
   next start makes a new key, and the user's programs trust it by its
   words.
3. The administrator sets it up with `tsm pair --system`: the pairing
   writes into that folder while the administrators hold it for the time
   of the pairing, and gives it back to the account.
4. The Windows service is a small native host,
   `tom-secrets-service-host.exe`, which runs the service as its child.
   The admin key it hands over is random and kept by nobody: the user's
   app and `tsm` claim the service with the master password.
5. The service has the debug privilege (granted to its account) to
   measure the user's programs, whose tokens it may not open: it reads
   the owner of the process object, which a process of another user who
   is no administrator cannot set to the user's SID. It grants the user
   the right to read its own token, so the user's programs check it in
   turn. Its idle lock does not apply (a service in session 0 sees no
   user's input), as on a server; the app's screen-lock lock does.
6. `tsm uninstall --system --user <name>` removes the service and the
   account's rights, and the data folder only with `--purge`; with the
   last user the programs and the record go too.

The record `%ProgramData%\Tom Secrets Manager\system.json` names the
users and their services; the app and `tsm` read it only when it and its
folder are writable by administrators, SYSTEM or TrustedInstaller alone.
The live check is `tom_secrets_build/windows/system_install_check.ps1`.

A store that cannot take the key at the first start (a locked keychain in
an SSH session) leaves it in the file; the service moves it at a later
start. The bootstrap's `identity_key: file` keeps it in the file on
purpose.

**Never a signing helper.** No small privileged program signs for the
service: any process of the user could ask it to sign and pose as the
service. The process that holds the key is the one that runs the session
with the client. (`service/identity_store.dart`, `service/system_mode.dart`,
`client/admin/system_install.dart`, `tsm/system_install.dart`.)

### Client tokens

Two different things:

- **The Windows client token.** On Windows the client endpoint is a
  localhost TCP port, which any user's process could reach, so each start
  writes 32 random bytes to `client.token` in the user-only runtime
  directory; a client sends it in `hello`.
- **An approval's client token.** An approver can give a program a token
  of its own (32 random bytes) with a grant whose subject names the
  token's id (`exe-token <path> <tokenId>`). The host keeps only the
  token's hash; revoking the grant invalidates it. (`protocol.md` 7.4.)

### Approver keys and approval-link keys

Each device has an **approver key pair**, Ed25519 and ML-DSA-65 made from
64 random bytes, which signs grants and the other signed objects, and an
**approval-link key pair**, X25519 and ML-KEM-768 made from 96 random
bytes, which authenticates the approval link. Both live in the device
settings container with the **audit-log key** (32 random bytes). The public
halves are exchanged at pairing. `keys.rotate` replaces them: a new
approver key writes a key-change statement signed by the old and the new
pair and signs the grants again; the previous link key stays usable for 14
days. The rotation age is 24 months. (`core/trust.dart`,
`core/signed_objects.dart`.)

### Member keys

A person's member key is an `age` v1.3 hybrid identity
(`AGE-SECRET-KEY-PQ-1…`, a 32-byte seed) whose public key is the recipient
`age1pq1…`: X25519 and ML-KEM-768 combined as X-Wing. It is kept in the
primary's `tsm.sharing` group as the `member-key` entry. Its **fingerprint**
is the base32 SHA-256 of the recipient; people compare its first 20
characters (100 bits) before they add each other. Its rotation age is 24
months. (`core/member_keys.dart`, `tom_secrets_age/lib/src/recipient.dart`.)

### Shared vault keys and the recipients file

A shared vault is opened by a key file alone, plus a repository key when it
is outer encrypted. Both are in its recipients file `<vault>.keys.age`, an
`age` file encrypted to every member's hybrid recipient: JSON
(`tsm-shared-vault-keys/1`) with the vault's name, its keys and the
members. Anyone holding a member key can open it, the standard `age` tool
included. (`core/shared_vault.dart`.)

### GitHub tokens and the App session

A device reaches its vault repositories with a pasted fine-grained token
(keychain `tsm.github-token.<owner>:<repo>`) or, by default, the product's
GitHub App by the device flow. The App's access token lasts 8 hours and is
renewed 5 minutes ahead by the service alone; its refresh token lasts 6
months unused. Both are in the keychain under `tsm.github-app.session`.
There is no App private key or client secret anywhere. A refused refresh
asks the user to sign in again; revoking the App's authorization on GitHub
signs out every device, a pasted token cuts off one.
(`service/github_app.dart`, `core/locator.dart`.)

### Passkeys

A passkey's private key (ES256 or Ed25519, PKCS#8 PEM) is a protected field
of its site's login entry, in the fields KeePassXC uses
(`KPEX_PASSKEY_*`). The client endpoint never serves a passkey field: the
service signs with it, for the browser host and the Windows passkey plugin
only. (`core/passkey.dart`, `core/webauthn.dart`.)

### Sources of derived credentials

A long-lived cloud key belongs in a **source** entry (protocol.md 5.2). A
program allowed to read it never gets the key itself: the service derives
a short-lived credential from it and answers with that, so what a program
leaks, logs or hands on expires by itself.

| Source | What the service holds | What a program gets |
| --- | --- | --- |
| AWS (`tsm.derive: aws`) | the access key id and secret | STS `AssumeRole` (or `GetSessionToken`) credentials, signed by the service with SigV4; 15 minutes to 12 hours, one hour by default |
| GitHub App (`tsm.derive: github`) | the App's private key (`github-app.pem`) | an installation access token (one hour), asked for with a JWT the service signs (RS256), narrowed to repositories and permissions when the entry says so |

- **Never the source.** Every request for a source is answered with a
  derived credential, whatever field it names; when STS or GitHub cannot be
  reached or refuses, the answer is `unavailable` (reason `derive`), never
  a fallback to the key.
- **Kept per program.** A credential is kept in the service's memory for
  the program and source it was made for until 5 minutes before it
  expires; the lock forgets them all.
- **A login reaches a source only in its own vault** (`tsm.derive.source`
  for git's GitHub App token), so whoever can write one vault cannot draw
  on another vault's keys.
- **Revocation.** Revoking a grant or a device stops new derivations at
  once. A credential already handed out keeps working until it expires
  (one hour by default): revoke it at AWS or GitHub when that is too long.
- **Audited.** Each derivation is in the audit log with its kind, expiry
  and whether it came from the cache; never the credential.
- **The app edits the source** (it is an admin, as for every entry); its
  test button makes a credential and shows only its kind and expiry.

On a development profile (below), a development vault's source whose entry
says `tsm.derive.serveSource: allowed` is served as stored when a request
names a field (the relaxation `serveDerivationSource`); on `production`, and
for any other vault, never. (`core/derived_credentials.dart`,
`service/service.dart` `_deriveFor`.)

### The AutoFill snapshot key

On macOS the app writes the logins for the AutoFill provider into a
snapshot file in the App Group container, sealed with AES-256-GCM under a
32-byte key made at each unlock. The key is a data-protection keychain item
in the shared access group, readable only while the Mac is unlocked, on
this device only, and only after Touch ID (`biometryCurrentSet`; user
presence, the Mac's login password, on a Mac without Touch ID). A new
fingerprint removes it, and the app writes a new one.

The lock deletes the snapshot file, its keychain item and the QuickType
identities, and so does an app that starts locked (a snapshot an earlier
run left when it quit unlocked). AutoFill then offers nothing until the
next unlock, as on the phone: Touch ID or the login password alone never
opens the logins, TOTP secrets or passkey keys without the master
password. Passkeys the provider creates wait in a pending file under a
separate key until the next unlock saves them into a vault.
(`ui/state/autofill.dart`, `tom_secrets_desktop`'s
`TomSecretsAutofillChannel.swift`, `TomSecretsAutofillKit`.)

### Filling only the target it was matched for

**Auto-type** matches an entry on the active window's title, which any page
or program sets. So it binds to the window's identity at the match: the
window's id on the desktop (macOS its window number, Windows its handle,
X11 its window id) and the process that owns it, shown in the quick-access
popup with its program. Before every key it checks that this very window
is still the active one; another window, or the same title in another
window or process, stops it, and a window whose identity cannot be read
gets nothing. (`ui/state/auto_type.dart`, `tom_secrets_desktop`'s
`keyboard_*.dart`.)

**Android autofill** takes a page's domain only from a browser on the
privileged-browser allow-list (its package and signing certificate, the
list the passkey provider uses): any other app can put any `webDomain`
into its views, and its request is for the app itself. An app gets a login
only when the Digital Asset Links of the entry's site list it with its
signing certificate; an app they do not verify gets nothing. The domain
is the focused field's frame, and only that frame's login fields are
filled, so a frame of another site does not receive the top page's login.
(`tom_secrets_mobile`'s `AutofillTarget.kt`, `AutofillFields.kt`,
`mobile_autofill.dart`.)

### The relay instance token

A relay server in token mode admits a mailbox put or an approval link only
with an instance token (at least 16 characters, in its `relay.yaml`). The
app keeps the token in the keychain through the service
(`tsm.relay-token.<the relay id in base64url>`), and it never leaves the
service.
(`tom_secrets_relay/lib/src/config.dart`, `service/relay_links.dart`.)

### The emergency sheet

The app prints, or saves as a PDF, an emergency sheet: the vaults and
their repositories, a blank line to write the master password on by hand,
each key file and repository key as a QR code with its key id, and the
format and cipher of each outer file. The sheet offered when a vault moves
to per-device keys also holds that vault's recovery key, which exists
nowhere else: lost with the sheet, the vault opens only through the
devices. The sheet and the master password
are everything needed to open the vaults without any device: a plain KDBX
vault opens in KeePass with its key file, and an outer file is decrypted
by the format the sheet names. (`ui/state/emergency_sheet.dart`.)

## Unlocking

This diagram shows an unlock from the app.

![Unlocking the service](images/diagrams/security/4-unlock.svg)

<!-- diagram 4-unlock
```mermaid
sequenceDiagram
  participant U as User
  participant A as Desktop app
  participant S as Secrets service
  participant K as OS keychain
  participant G as GitHub
  U-&gt;&gt;A: master password, PIN, or Touch ID / Windows Hello
  A-&gt;&gt;S: unlock (password, PIN, token or composite key, sealed)
  S-&gt;&gt;K: read the primary's key file and repository key or slot key
  S-&gt;&gt;G: fetch a github: primary (or the offline cache, when on)
  S-&gt;&gt;S: open the primary
  S-&gt;&gt;K: read the device key
  S-&gt;&gt;S: open the device settings container
  S-&gt;&gt;S: open every further vault with the keys the primary holds
  S--&gt;&gt;A: unlocked
```
-->

The service opens the primary first (fetching it when it is on GitHub),
completing the keys from the keychain and trying the next keys of a
rotation when the current ones fail; without GitHub and without the offline
cache the unlock is refused (`no_copy`). Then it opens the device settings
container, then every vault the primary lists; a vault whose key does not
open is `needs_unlock` and the others are still served. Then it starts the
trust material, the audit log, the approvals and the links.
(`service/service.dart`.)

**The lock modes** (`core/device_settings.dart`,
`service/lock_policy.dart`):

- **(a) never:** the service stays unlocked until it is locked by hand.
- **(b) idle:** it relocks when the user's input has been idle for a while
  (30 minutes by default); the master password, the PIN or the biometric
  (the quick unlock, above) unlocks it again.
- **(c) OS unlock:** it also relocks when the screen locks (the app senses
  the screen lock). On Linux, or without the app, it behaves as (b).

In any mode a hard maximum unlocked time can be set, and the app can lock
at sleep. The idle time comes from CoreGraphics on macOS,
`GetLastInputInfo` on Windows and logind on Linux; where there is no
desktop session (a server), the service never locks on idle, only after
the maximum unlocked time when one is set (none by default: a server stays
unlocked for months).

**An unattended start.** A server in server mode unlocks without a
password (its device settings under its identity key, below), so its
start keeps nothing secret. A machine that unlocks the primary reads the
master password with `tsm --password-stdin`; that password opens the
primary, and with it every vault, from any machine that reaches GitHub.
On Linux the documented way (the `tsm` guide, `tsm start`) keeps it as a
systemd credential sealed to the TPM or the host key (`systemd-creds
encrypt`, `LoadCredentialEncrypted=` in a `oneshot` system unit running
as the user): systemd decrypts it only for the unit, into memory that is
never swapped and that only root and the unit's user read (systemd 255
keeps it there while the unit is active, 257 no longer shows it once the
start has finished). A copied disk, a backup or another user does not
open it, nor, sealed to the TPM, another machine; root and the service's
user do, as they read the unlocked service's memory anyway. The guide
seals it to the TPM alone (`--tpm2-pcrs=`) or to a signed PCR policy
(`--tpm2-public-key`), never to raw PCR values: systemd's default binds
PCR 7 (the Secure Boot state), so a firmware or Secure Boot update would
stop the unattended start until a person seals it again. Sealed to the
TPM alone, whatever runs as root on that machine opens it, a system
booted with Secure Boot off included; a signed policy keeps it opening
only for a boot chain its key signed. `tsm doctor` reads each sealed
credential's header and reports one bound to PCR values.
The recipe is run on a real systemd by `tom_secrets_build`'s
`:credential` stage (the host key) and, with a TPM 2.0, by its
pipeline `tpm2-check` (`buildkit -p SECBUILD :pipeline tpm2-check`).
**Locking**
forgets the vaults, the index, the device settings and every key held in
memory; only the admin key and the quick unlock's sealed keys stay ("Lock
completely" ends those too). The app forgets the AutoFill key.

**On a phone** the vaults are fetched at the unlock and held in memory
only. The key files, repository keys and tokens a pairing delivered are in
the iOS keychain or an Android Keystore-encrypted file, excluded from
backups; the biometric check guards the composite key. A PIN works as on
the desktop, its sealed keys in the app's own memory. The app locks 30
seconds after it goes to the background by default.
(`tom_secrets_mobile/lib/src/mobile_keychain.dart`,
`tom_secrets_mobile/lib/src/mobile_engine.dart`.)

## Trust between programs

This diagram shows how the service decides a program's request.

![How a request is decided](images/diagrams/security/5-decide.svg)

<!-- diagram 5-decide
```mermaid
flowchart TB
  req["A request on the client endpoint"]:::client
  m{"Measured?<br/&gt;Same OS user?"}:::decision
  g{"A grant signed by<br/&gt;a recorded approver?"}:::decision
  p["Prompt the approvers:<br/&gt;the app, the approval link"]:::program
  c["Approval code,<br/&gt;a single-use token"]:::key
  ok["The value"]:::step
  no["Refused"]:::step
  req --&gt; m
  m -- no --&gt; no
  m -- yes --&gt; g
  g -- allow --&gt; ok
  g -- never --&gt; no
  g -- none --&gt; p
  p -- allow --&gt; ok
  p -- refuse or timeout --&gt; no
  p -- no approver --&gt; c
  c -- token --&gt; ok
  c -- timeout --&gt; no
```
-->

**Peer measurement.** The service never trusts what a client says about
itself. It reads the peer's process from the OS: on Linux the PID and user
from `SO_PEERCRED` and the rest from `/proc`; on macOS from
`LOCAL_PEERPID` and `LOCAL_PEERCRED`, `proc_pidpath` and
`sysctl(KERN_PROCARGS2)`; on Windows the owner of the localhost TCP
connection from `GetExtendedTcpTable`, then the process's image, command
line and start time. It reads the start time before and after, so a reused
PID is refused. A process of another OS user is refused (`other_user`), one
it cannot measure too (`unidentifiable`). For an interpreter (Python,
Node.js, Bun, Deno, Dart, Java, Ruby, Perl, the shells, PowerShell) the
identity is the script with its SHA-256. (`service/peer_identity.dart`,
`service/identity.dart`.)

**Injection variables.** Another program of the user could start a granted
program with an environment that makes it run other code: `LD_PRELOAD`,
`DYLD_INSERT_LIBRARIES` (any program without macOS's hardened runtime),
`PYTHONPATH`, `PYTHONHOME`, `NODE_OPTIONS`, `PERL5OPT`, `RUBYOPT`,
`JAVA_TOOL_OPTIONS`, `BASH_ENV`, `ZDOTDIR` and the others protocol.md 7.1
lists. The measured program and its hash would be the granted ones while the
attacker's code ran inside it; each was reproduced on macOS, Linux and
Windows. So the service reads the environment each process was started
with (Linux `/proc/<pid>/environ`, macOS `KERN_PROCARGS2`, Windows the
process parameters block) and keeps the names of the injection variables
set in it, never their values. A request from a process carrying one is
refused (`denied`, reason `injected`, the variables named) and audited. No
local setting loosens this for a personal, shared or system secret, nor on a
`production` device (protocol.md decision 83): the device setting
`allowedInjectionVariables` (`tsm settings set
allowedInjectionVariables=PYTHONPATH`) lets a named variable through,
whatever its value, only for a request whose every secret is in a
`development` vault relaxing the check, on a `dev-server` or
`dev-workstation` device; there it narrows the development relaxation when
`security.injectionVariables: false` turns it off. On `production` it is
ignored and `tsm status` / the profile's `ignored` names it, and the
ssh-agent never reads it. A production program that needs such a variable
is started without it: a wrapper that unsets it before starting the
program, or the same setting in the program's own configuration (a `.pth`
file or `sys.path` for Python, the program's own options for Node.js). For
the service's own `tsm get` the caller's variables count too. macOS hides
the environment of Apple's own programs (`/bin/bash`, `/bin/zsh`,
`/usr/bin/perl`): such a process is served as before, and `BASH_ENV` or
`ZDOTDIR` given to a script running under them is not seen. A library the
program loads itself later is its own behaviour and is not compared.
(`service/peer_identity.dart`, `service/service.dart`, `service/agent.dart`,
`client/admin/injection_variables.dart`.)

**The program's folder.** Python imports modules from the script's own
folder first, and a Windows program loads libraries from its own folder
first; a `json.py` planted beside a script ran inside it. A pinned grant
therefore pins the program's folder too when the user can write it: every
entry by name, each file by its SHA-256 (a folder of more than 2,000
entries by names and sizes). A planted, edited or removed file there asks
again. A folder only an administrator writes (`/usr/bin`, `%ProgramFiles%`)
pins the program file alone. A pin recorded before takes the folder as it
is at its next use. (`service/identity.dart` `tomSecretsPinnedState`.)

**Development vaults.** A vault of kind `development` holds the secrets of a
development setup (a local database, a test account's token), where these
checks are heavy: every edit in a project folder asks again, and a test
runner starts programs with `PYTHONPATH` or `NODE_OPTIONS`. Its metadata
names the checks it relaxes for its secrets (`tsm.development`; by default
injection variables and the folder pin), each switched on or off in the
app (the New vault dialog, the vault's "Development checks…"): injection
variables, the folder beside a pinned program, the default pin (a lasting
answer without a pin unless asked), a `tsm run` grant's command pin, the
prompts' limits and wait (no hold-back, no cap on prompts per program, at
least 10 minutes), and "Always for this folder" preselected. A value
request is decided with the checks every vault it reads relaxes, so a
request that also names a personal, shared or system secret is decided as
strictly as that one; the browser host, the helpers' `match`, the passkeys
and the ssh-agent are never relaxed. The prompt says which checks are
relaxed. The metadata is part of the vault: whoever can write the vault
decides its checks, as they decide its secrets. A machine without a
desktop session serves a development vault only when `servedStores` names
it. (`core/metadata.dart` `TomSecretsDevelopmentRelaxation`,
`service/access.dart` `tomSecretsRequestRelaxations`, `service/approvals.dart`.)

**The measurement stays pinned to its connection.** A process could connect,
then `exec` into a program that holds a grant (the PID stays), while a
forked sibling holding the same socket sends the requests and reads the
answers. So the service checks, when it measures a connection and again
before every request it serves (on the client endpoint, the ssh-agent, and
at the admin endpoint's executable check), that the connection is still the
program it measured; otherwise the request is refused (`denied`, reason
`unidentifiable`) and the connection ends:

- **Linux:** the client's end of the connection is found by the socket's
  cookie (`SO_COOKIE`, netlink `sock_diag`), and every process holding it
  (`/proc/<pid>/fd`) must be the program measured: a connector that exec'd
  into another program, or a sibling of another program holding the socket,
  is refused. A fork of the same program passes.
- **Linux, a program in a pod (a node service, K-A):** the kernel keeps the
  service's end of the connection in the pod's network namespace, where
  the node service's `sock_diag` cannot see it. The process that connected
  is followed instead: it must still run, with the start time, program file
  (`/proc/<pid>/exe`) and pod (its cgroup) it was measured with. Another
  process of the same pod could keep the connection after the connector
  exec'd; a grant of the pod (its service account and image) covers every
  process of the pod anyway, but a grant of one program of the pod (`exe
  <path>`) is the weaker for it: run such a program in a pod of its own.
- **Linux, a program in a Docker container (a Docker host's service,
  D-A):** the same, the process followed by its start time, program file
  and container (its cgroup).
- **macOS:** the same rule over `proc_pidinfo` / `proc_pidfdinfo` (the
  service finds its own end of the connection by a send-buffer size it gives
  the socket), and the connector's pid version (`LOCAL_PEERTOKEN`, which
  `exec` raises) must not have changed. `LOCAL_PEERPID` names the socket's
  last user, so a sibling that spoke first is measured as itself.
- **Windows:** there is no `exec`, so a new program is a new process: the
  connection's owning process (`GetExtendedTcpTable`) and its start time
  must stay the same and it must still run, so a socket handed to another
  process whose owner has left is refused. A same-user process that copies
  another's socket handle (`DuplicateHandle`) could also write into that
  process's memory: that is the compromised session below. The clients'
  sockets are not inherited by the processes a program starts (and are
  closed on exec on Linux and macOS), so a program that runs others keeps
  its connection to itself.

A holder of another program is looked at again for up to about 1.3 s before the
request is refused: a process the client is starting holds its descriptors
between `fork` and `exec`, and on Linux its `/proc/<pid>/exe` names the new
program a moment before close-on-exec runs; such a holder lets go at once, a
sibling that holds the connection stays. Between requests the service remembers
the holders it found: another process can only come to hold the connection as a
child of a holder, so while every holder still holds it, is still the program
and has started no process, the next check looks at the holders alone; otherwise
every process is looked at again. A grant by path alone trusts whatever file is
at that path: an executable the user can replace is better granted pinned (its
hash), which no longer matches a replaced file.
(`service/peer_identity.dart`, `service/service.dart`, `service/agent.dart`.)

**Grants.** The allow list of each host is in the primary vault, in
`tsm.grants/<host>`. A grant counts only when an approver key this device
recorded at pairing (or its own) signed it with **both** Ed25519 and
ML-DSA-65; anything else in the vault is ignored. The most specific grant
decides (the executable started by a given parent, then an executable,
script or token, then a folder, then an interpreter; a reference before a
store before everything), and `never` beats `allow` at the same rank. A
pinned grant holds only while the file's hash is the one recorded.
(`service/approvals.dart`, `core/grants.dart`, `protocol.md` 7.3.)

**The helpers' grants.** A credential helper hands the secret to whatever
runs its tool: git's `credential fill`, `docker-credential-tsm get`,
`office-credential-tsm get`, AWS's `credential_process` (`tsm
aws-credentials`) and kubectl's exec plugin (`tsm kube-credential`) answer
the program that started git, Docker, the office application, the AWS CLI
or kubectl, as every OS credential helper does. So a helper's grant
is scoped to the tool *and* to who started it:
`exe-from-chain <launcher> => <tool> => tsm`.

- git run from your terminal (`zsh => git`) is covered.
- git run by an editor, a build script or a package's install script is
  another chain and asks on its own.
- A grant of the tool alone, from before, covers no helper call whose
  launcher could be read.
- A program the terminal runs (`zsh => git` again) is still covered: the
  chain narrows who rides a grant, it does not tell scripts apart.

For a secret that should never go out silently, the prompt offers "Always,
confirm each use" (the grant's decision `confirm`): the grant decides which
login a helper gets, and every use asks for a one-click confirmation in the
app, as a forwarded ssh-agent signature does. An older service, which knows
only `allow` and `never`, refuses such a grant rather than serving it.
(`service/approvals.dart`, `protocol.md` 7.3.)

**`tsm`'s grants.** `tsm` hands the values on: `tsm run` to the command it
starts, `tsm get` to the program that called it. So a grant of the
service's own `tsm` (named `tsm` and one of the admin executables the
service admits) names who receives them:

- `tsm run`: `tsm-run <tsm> => <working directory> => <command> =>
  <arguments>`. `tsm` finds the command as the OS would, names its real
  path in the request, and starts that very file; the service believes the
  path only from its own `tsm`, and a pinned grant pins the command's file.
- `tsm get`: `tsm-get <launcher> => <caller> => <tsm>`, the caller being
  its script for an interpreter (`bash deploy.sh`), else its executable,
  and the launcher who started it.

No grant of `tsm` itself, its folder or its parent covers its own `tsm`,
so another program named `tsm`, the real `tsm` run with the same arguments
in another folder, or another program calling `tsm get` asks on its own. A
`tsm run` that names no command, or a `tsm get` whose caller could not be
read, is answered this time only. (`service/approvals.dart`,
`tsm/command_path.dart`, `protocol.md` 7.3, decision 67.)

**Approvals.** A request no grant answers goes to the approvers: the app on
this machine and the paired approvers over the approval link; the first
answer wins. A lasting answer becomes a grant signed by the approving
device. Prompts are rate-limited: one per identity and reference, at most
three per identity, and three refusals in ten minutes hold the identity
back ten minutes. The approval timeout is 3 minutes by default.

**Generated entries.** A program may have the service make an entry's value
(`generate`, protocol.md 5.10) so the value is never in the program's
memory while it is made: it receives the reference and a key pair's public
half, and reads the value later under its grants like any other. Making or
replacing a value is a write that can break what uses the old one, so a
read grant does not allow it: an approver confirms each generation once
(the prompt names the program, store, path, kind and purpose), never as a
lasting grant, and a `never` grant of the reference refuses it. Only a
development vault on a device whose security profile is not `production`
lets the program's `allow` grant decide it, so a development setup runs
unattended. An existing entry is refused unless the request asks to
replace it, and the old value stays in the entry's history; the audit
records the generation with its purpose, never the value.
(`service/service.dart` `_generate`, `core/generate.dart`.)

**Requested entries.** A program may ask the user for a secret only the
user has (`entry.request`, protocol.md 5.11): the service makes the entry
with the fields empty and marked, and the program later learns only
whether each field is set (`entry.state`). Neither request carries or
reveals a value, so no approver is asked; the grant that would let the
program read the entry decides both, so a program learns nothing about an
entry it could not read and cannot plant a request in a vault it has no
grant for. The user fills the fields in the app, where the vault's rules
apply. (`service/service.dart` `_entryRequest`, `core/requested.dart`.)

**The purpose a request names.** A value request may say why it reads
(`purpose`, protocol.md 5.2: `deploy web-api to integration`). The prompt
shows it and the audit records it with each reference, so an approver
sees why a deployment reads a production value and the audit says why
each value was read. It is the program's own word: it never decides
anything, and a prompt is answered by the program, command and secrets it
names, not by its purpose. (`service/service.dart` `_request`,
`service/approvals.dart`.)

**Fingerprints of values.** A program that copied a value to a platform
learns whether the copy still equals the vault's value by a fingerprint
(`fingerprint`, protocol.md 5.12): HMAC-SHA-256 of the value under a key
derived per context from a random key the vault keeps in its metadata
entry. The key never leaves the service (a comparison takes the copy in),
so a fingerprint cannot be checked against guesses offline, and it
matches nothing in another context or vault. A fingerprint is decided as a
read of the value would be: only a program that may read the value learns
whether a copy equals it. A value a program may read it can of course also
hash itself; the fingerprint gives it no more. (`service/service.dart`
`_fingerprintAnswer`, `core/fingerprint.dart`.)

**Configuration entries.** Configuration that is not secret but belongs
with the credentials (a publisher profile) is an entry of type `config`,
read with `config.get` (protocol.md 5.13) under the program's grant and
with no prompt. The type decides it is not secret, never the caller:
`config.get` refuses any other type (`not_config`) and a configuration
entry that holds a protected value or an attachment (`secret_field`), and
the apps keep such fields out of it, so no secret is reachable through it.
Who may write a vault may of course make any entry a configuration entry;
it then answers only its plain fields. (`service/service.dart`
`_configGet`, `core/config_entry.dart`.)

**The vault listing.** A program holding a grant may list the vaults the
device serves with their kinds and environments (`vaults.list`, protocol.md
5.14), so a setup maps its environments to vaults and a tool refuses to put
a production environment's secrets into a development vault. It names
stores, kinds and dimension values only, which such a program learns from
its own references and errors anyway; a program with no grant gets
nothing. (`service/service.dart` `_vaultsList`,
`core/vault_listing.dart`.)

**A tool the workspace builds.** A workspace-built program (a
`tom_binaries` tool such as `deploykit`) changes its hash at every build,
so a hash pin would ask again each time, and an unpinned grant would serve
any file at its path. The recommended pin keeps the hash pin and carries
it by release statements (protocol.md 6.31) of one release key for every
host of the realm (`*`): the key is made inside the vault (`generate`
kind `release-key`), read for each signing under the pipeline's grant and
audited, and never written to a file. A build the key signed keeps the
grant; a build anyone else made has no statement and is asked about. The
trade-off: whoever can read the key entry (the pipeline's grant) can
carry a grant to a program of its scope, as with any release key, so the
key's scope names the tools and the entry's grant names the pipeline.
(`service/service.dart` `_loadReleases`, `core/releases.dart`.)

**Approval codes.** With no approver within reach, the request shows a
10-character base32 code derived from the host, the request and its id. A
trusted device answers it with a 26-character token: HMAC-SHA-256 under the
approval-token key the two devices derived at pairing, over the code and
the decision, cut to 128 bits. The token is compared in constant time,
used once and expires with the code (5 minutes by default); three bad
tokens end the request. (`core/approval_code.dart`, `protocol.md` 7.5,
9.5, 9.6.)

**The approval watch.** A host whose approvers cannot reach it writes the
requests waiting with a code beside the primary vault
(`waiting/<host>.tsmx`), and a trusted device lists and answers them there.
Why this opens nothing new:

- The list is the signed object `tsm-waiting-v1`, signed with the host's
  approver key (Ed25519 and ML-DSA-65); a watcher takes it only under the
  key in the host's device record. Someone who can write the repository
  but is not the host cannot make a device show a request.
- It is a format-2 outer file sealed to the slot keys of the host's
  approvers and its own (ML-KEM-768 with X25519), the file's path bound
  in: the repository's other readers learn neither the programs nor the
  references, and one host's file does not open as another's.
- It carries no value, at most 32 requests and 64 KiB.
- The answer is the grant and approval record an approver already writes,
  signed with its approver key; the host verifies them against the key it
  recorded at pairing, exactly as before, and acts on nothing in the
  list. An approval record answers one code once, and records older than
  two hours are removed.
- The host fetches the primary every 20 seconds only while a code waits.
- What remains: a host can misstate its own requests, as it could in a
  prompt over the approval link. The approver trusts the host it paired
  with, and a grant is pinned to the program's file by default.

(`core/waiting_requests.dart`, `service/approvals.dart`, `protocol.md`
7.5, 9.4.)

**The admin endpoint** answers only the app and `tsm`: the measured
executable must be one of those beside the service (or one
`bootstrap.yaml` adds), and then the admin key's challenge must pass.
(`service/service.dart`, `tomSecretsAdminExecutables`.)

**The browser host and the passkey plugin** are recognised by their real path
beside the service, in the app's `tsm/bin` folder. Only the browser host and
the helpers (git's and Docker's credential helpers, `tsm`) may ask which
logins match a page or propose a login; only the browser host and the passkey
plugin may use passkeys, and the passkey plugin nothing else. A system vault's
value never reaches the browser host. (`service/service.dart`, `protocol.md`
5.5, 5.8.)

**The browser extensions admitted.** The browser names the extension that
started the browser host in the host's command line, and the service reads
it from the arguments it measured of the host's process. A release build
admits only the published extensions: the Chromium extension by its store
ids (each fixed by a key only the store holds), the Firefox extension and
the Safari extension signed with the app. The Chromium development
build's key is in the repository, so anyone can load an unpacked extension
with its id into the user's own browser; only a development build of the
service (`-Dtsm.development=true`) admits it, and only while the device
setting `browserDevelopmentExtension` is on (Settings › Integrations ›
Browsers says so). Any other extension is refused at `hello` (`denied`,
`extension`) and audited. A browser grant names the browser and the
extension (`exe-from-extension`), so a grant given to the published
extension never covers a side-loaded one in the same browser.

**The browser itself.** The service also reads the browser's command line,
the measured parent of the browser host (on Windows the process above
`cmd.exe`), and refuses a browser under remote control or with an option
that runs another program in its place (`denied`, `browser_automation`):
Firefox with `-marionette`, `--remote-debugging-port`,
`-start-debugger-server`, `--remote-allow-hosts` or
`--remote-allow-origins` (which `web-ext run` and Marionette load a
temporary add-on through, with any id, the product's included); a Chromium
browser with `--remote-debugging-port`, `--remote-debugging-pipe`,
`--enable-automation`, or a command prefix or launcher
(`--renderer-cmd-prefix`, `--utility-cmd-prefix`, `--gpu-launcher`,
`--plugin-launcher`, `--ppapi-plugin-launcher`, `--zygote-cmd-prefix`,
`--browser-subprocess-path`). A browser whose command line cannot be read
is refused as well. (`service/browser_automation.dart`.)

What this does not cover: a user who loads a temporary add-on with the
product's id by hand (about:debugging, "Load Temporary Add-on"), in a
Firefox started normally, is the Firefox extension as far as the id
tells; it needs the user's own clicks. A browser binary replaced on disk
starts as the browser: that needs write access to it. (`service/service.dart`,
`service/approvals.dart`, `protocol.md` 5.5, decision 64.)

**Clickjacking of the extension's page elements.** A page of a site whose
logins the vaults hold (a cross-site scripting hole, a taken-over subdomain)
can restyle, cover or move the hosts of the extension's closed shadow
roots, and so steer the user's clicks onto the shield, the list or the save
bar: a click on its own decoy button fills the login, and the page reads
it. Before it acts on a click there, the content script checks that the
element:

- is drawn normally (its own and its ancestors' opacity multiplied at least
  0.95; no filter that hides, no clip, mask, blend, shrinking or turning);
- is where the extension put it, at its size and mostly in the window;
- takes its own clicks (`elementsFromPoint`) and has nothing painted over
  it that lets them through (an element in the top layer, or one at the
  highest z-index after it);
- was not shown, resized or moved, nor the page scrolled, in the last
  500 ms.

In Chromium the list's and the bar's own frames also ask the browser
whether they are seen (IntersectionObserver v2, which sees every cover and
fading). A login is filled only into fields the user can see: drawn
normally, at least 60 × 16 px, in the window, the topmost element at their
centre. A refused click does nothing and says why. The extension's
`npm run clickjack` plays the attacks (hidden, faint, filtered, covered and
moving lists, a hidden shield, hidden fields, a hidden bar, a hidden
suggested password) in Chromium and Firefox, with the visible elements
clicked on purpose as controls.
(`tom_secrets_browser/extension/src/visibility.ts`, `src/seen.ts`.)

**Tom servers** read their configuration's `secret:local:` references through
`tom_secrets_provider`, a client like any other: the service measures the
server's process and answers by its grants, and the first request of a new
server goes to approval. The provider holds no key; it asks for one field
per request. (`tom_secrets_provider`, `protocol.md` 5.)

**The App Group socket.** Safari's extension and its host run sandboxed.
When the service runs from the team-signed macOS app (or is installed on
its own for it), it also offers its client endpoint at
`~/Library/Group Containers/<group>/tsm/client.sock`, with the same
measurement and grants. (`service/app_group.dart`.)

## Trust between machines and people

### Pairing

This diagram shows the pairing exchange.

![The pairing exchange](images/diagrams/security/6-pairing.svg)

<!-- diagram 6-pairing
```mermaid
sequenceDiagram
  participant N as New device (A)
  participant G as Giving device (B)
  Note over G: shows the code, window open 5 minutes
  N-&gt;&gt;G: SPAKE2 share (P-256, password from the code)
  G-&gt;&gt;N: SPAKE2 share
  N-&gt;&gt;G: key confirmation
  G-&gt;&gt;N: key confirmation
  N-&gt;&gt;G: ML-KEM-768 encapsulation key
  G-&gt;&gt;N: ciphertext
  Note over N,G: session key from SPAKE2 and ML-KEM together
  G-&gt;&gt;N: the bundle, sealed under the session key
```
-->

The code (`7-guitar-orbit`: a number from 1 to 999 and two words from a
list of 256) is the password of SPAKE2 as RFC 9382 defines it, on P-256
with SHA-256 and HKDF, the protocol's name `tsm-pair-v1` as associated
data. An eavesdropper learns nothing about the code, and an active
attacker gets one guess: the window takes the first connection only and
burns the code whether it was right or wrong.

A window that also waits on a relay is reachable from the internet, so its
code is longer. It has three words (a guess is 1 in 16.7 million), and on
a relay server the number carries the relay's join ticket
(`7kqfm-guitar-orbit-maple`). The ticket is four letters the relay made
with the nameplate, and the relay lets no connection onto the nameplate
without it:

- a stranger cannot take the window, so cannot burn it or guess at it;
- a connection to an unknown, expired, taken or wrongly ticketed nameplate
  gets one and the same answer, so no one learns which pairings are open;
- every pairing connection counts against its address's 20 an hour.

A magic-wormhole server checks no ticket; there the three words stand
alone. (`core/pairing.dart` `TomSecretsPairingCode.relayed`,
`tom_secrets_relay/lib/src/rendezvous.dart`.) A wrong code fails the key
confirmation. Inside the channel the two run an ML-KEM-768 exchange, and
the session key is derived from both secrets, so breaking either one alone
does not open the bundle. The frames are XChaCha20-Poly1305. The window
closes after 5 minutes and listens on private addresses only.

The bundle carries the chosen vaults with their key files and repository keys,
the shared configuration, the GitHub tokens and the giver's public keys
(approver, link, its service's identity key, its slot key), and the new device
answers with its own; never a private key, the master password, the allow list
or the audit log. Both sides also derive the approval-token key for approval
codes. (`core/pairing.dart`, `protocol.md` 9.8.)

### The approval link

This diagram shows the approval link's handshake.

![The approval link's handshake](images/diagrams/security/7-link.svg)

<!-- diagram 7-link
```mermaid
sequenceDiagram
  participant I as Approver (initiator)
  participant R as Host (responder)
  Note over I,R: both know each other's static X25519 and ML-KEM-768 keys from pairing
  I-&gt;&gt;R: e, ek, ML-KEM to R's static key, DH(e, rs), DH(is, rs)
  R-&gt;&gt;I: e, ML-KEM to ek and to I's static key, DH(e, ie), DH(e, is)
  I-&gt;&gt;R: ready
  Note over I,R: two transport keys, ChaCha20-Poly1305, rekey every 2^20 frames or hour
```
-->

The link is Noise KK, `tsm-link-v1_KK-hybrid_25519+MLKEM768_ChaChaPoly_SHA256`:
both sides know each other's static keys from pairing, which are the only
trust anchor. Beside the four X25519 exchanges, three ML-KEM-768
encapsulations are mixed into the key, one to the responder's static key,
one to the initiator's ephemeral key and one to its static key. The host
sends nothing until it has read the approver's `ready`, which proves the
approver holds its static ML-KEM key. Through a relay server the same
handshake runs over two relay channels named by a random 128-bit link id.
(`core/approval_link.dart`, `protocol.md` 9.7.)

Beside the approvals, the link carries the approver's grants, grant
revocations and key changes, its answers to device changes
(`devicechange.answer`), and its reads and changes of the host's device
settings (`settings.get`, `settings.set`; see above). Each is accepted only
from an approver the host recorded at pairing.

### Device records and revocation

The primary keeps a record per device (`.tom-secrets/devices`): its platform,
when and by whom it was paired, the key ids it holds, its approver key, its
service's identity key, its slot key, and how it reaches GitHub.

**A revocation needs a second device.** Revoking a device, setting its slot
key by hand and forgetting a revoked device are device changes: prepared on
one device (`device.change`, from the app only) and carried out only after
another trusted device approved them over the approval link. The approval
is a signed object (`tsm-devicechange-v1`, Ed25519 and ML-DSA-65 of the
approver key), from neither the device it changes nor the one that asked;
the preparing host checks it against the approver key it recorded at
pairing. A device does not change itself, and only a revoked device is
forgotten. So whoever holds one unlocked device cannot lock the others out.
A device key set by hand is shown by its id (8 bytes of SHA-256 of the slot
public key, in hex) to the device that approves it, and in the master
password's dialog, to be compared with the id the device's own status
shows; the audit records the change with that id. So whoever holds one
device cannot slot a key of their own for another device unnoticed.
A host with no other approver (a single device, or one whose only approver is
the device revoked) takes the master password instead, no weaker than the
master password itself.

Carried out, a revocation removes the device from this machine's approvers
and hosts, marks its record revoked with the signed approval, and writes
every format-2 vault this machine holds again without its slot, the
vaults of one GitHub repository in one commit, so no other device writes
between them; a vault another device changed meanwhile is merged into that
commit. A pairing adds the new device's slot the same way. Every other
writer reads the records and leaves the slot out only for an accepted
revocation: a revocation nobody approved does not take a slot away. A
format-2 vault the revoking machine does not serve loses the slot at its
next write by another device.

What the revoked device already read, the key files and repository keys it
received, and its offline copies stay with it (the master password still
protects those copies), so after losing a device the user rotates the keys
it held and withdraws its GitHub access on GitHub (the record says whether
it used a pasted token or the App); "This device was compromised" (below)
does this in one step. The approvals guard the program: a
device whose own code is changed holds the keys it holds.
(`core/device_records.dart`, `core/device_change.dart`,
`service/service.dart`, `service/approvals.dart`.)

### Grant maintenance

Grants accumulate: every program approved once keeps its grant until it is
revoked or ends after a year unused. They are reviewed by selection: in
the app (Clients › Grants, a device's page under Pairing) and with `tsm
grants`, one filter model selects them by device, address range, device
label, kind, program, secret or store, decision, approver, age, use and
pin, and the selection is revoked, turned into "confirm each use", or its
expiry renewed or shortened as one action. Each action is written in one
change of the primary, every revocation and rewritten grant signed by this
device, and recorded once in the audit log; the hosts take it over the
approval link at once where it is open, else at their next refresh. A
grant can be rewritten only for this host and the hosts this device
approves for, whose services accept its signature. A device's addresses
are written by the device itself into its record, so a range selects
devices by where they are now (a moved laptop selects by its new
addresses after its next sync), never by a claim of another device. The
app reminds of grants unused for six months. `tsm` reads and changes
grants and labels only where command-line approvals are on, since a program
running `tsm` could otherwise read which programs to impersonate or revoke
what the user relies on; it shows a selection of more than one grant and
changes it only with `--yes`. (`client/admin/grant_filter.dart`,
`service/approvals.dart` `revokeGrants`, `updateGrants`.)

### Grants pinned to the systemd unit

A program's measured identity (path and hash, or interpreter and script)
is the same wherever it is started from, so a grant made for a daemon
also serves the same program run by hand, or by another program of the
user that starts it. On Linux the service also reads the systemd system
unit a process runs in, from `/proc/<pid>/cgroup`: the first `.service`
of its cgroup path (a unit's delegated sub-cgroups cannot name another
one), none under a user manager (`user@<uid>.service`, whose units a user
names as he likes) or in a login session. A grant may name that unit
(`unit`, signed as `tsm-grant-v3`, so a version that does not check it
refuses the grant): the app preselects "Only when started by `<unit>`" at
the approval of a program a unit started (the user may untick it), the
watch of a server's requests and `tsm approvals --answer` pin it by
default, and `tsm allow --unit` names it. The same program started outside
that unit, or in another, is refused (`denied`, reason `unit`) without a
prompt and audited. What it does not stop: root, or a unit with
`Delegate=` for the same user moving one of its own processes, can place
a process in the unit's cgroup; a process of the user cannot, since
cgroup v2 asks for write access to the common ancestor's `cgroup.procs`,
which is root's. (`service/identity.dart` `tomSecretsSystemdUnitOf`,
`service/approvals.dart`.)

### The service on a Docker host

A Docker or Compose host runs one service for its containers (D-A,
protocol.md 6.34; [Secrets for containers on a Docker host](docker_host.md)).
As for a pod, a container is no OS user and its paths are its own, so the
service names a caller by its container: the peer's cgroup gives the
container's id, and the host's Docker Engine (`GET /containers/<id>/json`,
read-only) gives its Compose project and service and its image's id. A
`docker <host>/<project>/<service>` grant names them, optionally pinned to
the image and the program; a container is named by such a grant alone, and
such a grant names nothing else. A container whose Compose service no grant
names is refused when it connects and at every request (`container`),
without a prompt; one whose image a pinned grant does not name is refused
(`image`); one the Engine does not know, or one outside Compose, is refused
(`unidentifiable`). The containers reach a second client socket in a
folder of root's (`/run/tsm`), which the clients check is root's and
answered by root.

What it does not stop:

- **Root on the host, and every member of its `docker` group,** can pose
  as any container: start one with any Compose labels, or join the host's
  PID namespace. The service separates the containers from each other,
  never from the host's administrators.
- **The Docker Engine is trusted** for who a container is; the service
  reads it on its local socket only.
- **Whoever may deploy a Compose service** of a granted name gets its
  secrets: pin images in production grants.
- **The service's identity key** is a file of root's on its state volume:
  root on the host reads it, as it reads the service's memory.

(`service/docker.dart`, `service/approvals.dart`
`TomSecretsApprovals.containerAdmitted`.)

### The node service on Kubernetes

A Kubernetes node runs one service for its pods (K-A, protocol.md 6.29;
the [Kubernetes guide](kubernetes.md)). A pod is no OS user and its
programs' paths are its container's, so the service names a caller by its
pod: the peer's cgroup gives the pod's UID and the container (the first
path segment naming a pod, so a container's own sub-cgroups cannot name
another), and the node's own kubelet (`GET /pods`, read-only) gives the
namespace, the service account and the container's image digest. A `k8s
<cluster>/<namespace>/<serviceAccount>` grant names them, optionally
pinned to the image digest (the app's default) and to the program, by its
path in the container and its file's SHA-256 as the node reads it there
(`exe <path> sha256:<hex>`), so a program replaced in a writable layer is
not covered; a pod is named by such a grant alone, and such a grant names
nothing else. A pod whose service account no grant names is refused when
it connects and at every request (`pod`), without a prompt, so a new
workload is served only after an approver pre-approved it; a pod whose
image a grant of its account does not pin is refused (`image`); a pod the
kubelet does not know is refused (`unidentifiable`). The pods reach a
second client socket in a folder of root's (`/run/tsm`); the clients check
it is root's and that root answers, so a pod cannot put its own service in
the node service's place.

What it does not stop:

- **Root on the node** can pose as any pod on it: move a process into a
  pod's cgroup, read a pod's memory, or answer for the kubelet. The node
  service separates pods from each other, never from the node; keep
  secrets of different sensitivity on different node pools
  (`nodeSelector`, taints), so a node never runs pods of both.
- **The kubelet is trusted** for who a pod is. The node service reads it on
  the node's own address with the service account's token; a kubelet
  serving a self-signed certificate is checked only when its CA is given
  (`TSM_KUBELET_CA`), else reached with `TSM_KUBELET_INSECURE_TLS` on the
  node's own address.
- **Whoever may create a pod** with an allowed service account and image
  gets its secrets: pin images by digest, and give the service accounts
  that hold grants to the workloads that need them alone.
- **The node service's identity key** is a file of root's on the node
  (its `dataDir`): root on the node reads it, as it reads the service's
  memory. Nothing in the image is secret: the bundle and the token come
  from the pod, the state from the node.
- **`nodes/proxy` `get`**, which the kubelet asks for `/pods`, also reaches
  the kubelet's other read endpoints on every node; the chart gives it to
  the node service's account alone.

(`service/kubernetes.dart`, `service/approvals.dart`
`TomSecretsApprovals.podAdmitted`.)

The same node service can serve the Secrets Store CSI driver (K-B). The
driver, which runs as root on the node, dials the provider socket (mode
0600) and passes the pod's name, namespace, UID, service account and its
service-account token for the provider's audience; the node service
checks the token (TokenReview, or the issuer's key set), refuses a token
that names another pod or service account, asks the kubelet for the pod
and reads the values as that pod through the same grants. What changes:

- **The values are files in the pod.** The driver writes them into the
  pod's tmpfs mount, where every process of the pod that can read the
  mount reads them, as long as the pod runs; a file's mode limits that
  only as far as the pod's processes run as different users. A program
  that reads its secret through a client library gets it on request and
  keeps it as long as it chooses.
- **No program is named.** The driver mounts for the whole pod, so a grant
  limited to a program (`exe <path>`) never covers a mount; a grant pinned
  to an image names the pod only when every container's image pins that
  digest in the pod's spec (or, at a later mount, every container runs it).
- **The driver is trusted** like the kubelet, as root on the node; the
  token check keeps a driver from naming a pod whose token it does not
  hold. Each mount is audited with the pod, never a value.

A pod can also run its own service as a sidecar (K-C): a native sidecar
container beside the application, a member of a server group of its own
enrolled by the pod's service-account token (E4), its state in the pod's
memory. It serves its pod through a socket in an `emptyDir` only that
pod's containers mount, so it names every peer as its own pod, from the
downward API, without a kubelet; the same `k8s` grants of the pod's
service account decide. What differs from the node service:

- **The sidecar runs as root, the application as another user.** Root in
  the container keeps the identity key, the device settings and the admin
  endpoint out of the application's reach (a process of the same user
  could open the sidecar container's files through its `tsm` processes),
  and every capability is dropped. The application checks that the folder
  and socket are root's and that root answers (`TSM_NODE_SERVICE=1`). An
  application that runs as root too reaches everything the sidecar holds.
- **Separation per pod, not per program.** Every process of the pod is the
  pod: the pod's containers need not share a PID namespace, so no program
  is named, and a grant limited to a program or pinned to an image never
  names a sidecar's peer.
- **Who joins is the policy's decision.** Whoever can create a pod with the
  service account the group's policy trusts gets a member and its secrets,
  without a person; narrow the rule to the namespace and service account
  and keep `maxMembers` near the replicas. A pod that is gone stays a
  member until its audit has stopped for the policy's `staleAfter` (at
  least an hour), then an enrollment agent removes and revokes it.
- **No node-wide service to trust**: root on the node still reads any
  pod's memory, the sidecar's included.

A sync controller (K-D) writes values into Kubernetes `Secret` objects for
programs that can read nothing else: the secrets service in server mode and
`tsm sync --to kubernetes` beside it in one pod, a member of a server group
of its own. Once written, a value is no longer tsm's to protect:

- **Kubernetes protects it.** etcd holds it (in the clear unless Secrets
  are encrypted at rest), so do etcd's backups, every account that may
  `get`, `list` or `watch` Secrets in the namespace, and everyone who may
  create a pod there. tsm's audit ends at the write (`synced`): who reads
  the Secret later is the cluster's audit log's to record.
- **Nothing is synced unless an entry asks** (`tsm.sync.kubernetes`), and
  the service decides, not `tsm`: an entry outside a `development` vault (a
  production secret) is refused unless the approvers signed a sync
  exception for that one reference and namespace (a grant
  `k8s-sync <cluster>/<namespace>`, `allow`, with an expiry); a refusal is
  audited (`denied:production`).
- **The controller writes only what it labelled.** It removes the Secrets
  carrying its label that no entry asks for any more and never touches a
  Secret of the same name it did not write; its service account may touch
  Secrets of its namespaces alone.

### Serverless functions

A serverless function gets its secrets without a secrets service of its
own ([serverless guide](serverless.md)):

- **The network gateway (L-B)** exposes one HTTPS port inside the VPC. Its
  only credential is the function's platform identity: a signed AWS
  `GetCallerIdentity` (bound to the session's nonce and group, refused when
  replayed), a GCP or Azure identity token, or a Kubernetes service-account
  token, checked against the gateway's trust rules; no password, key or
  token of tsm's reaches the function. A session (15 minutes) is served as
  the grants naming its subject (`gateway aws:<account>:<role>`, ...) allow,
  every call audited with the subject. The function checks the gateway
  against the group's approver keys (public, in its configuration): the
  approvers' member statement must name the member, and the member must
  sign the session for the TLS certificate the connection shows, so a man
  in the middle, a load balancer ending TLS or a stolen certificate alone
  gets no token. Whoever can run code under a granted role (the cloud
  account's administrators included) gets its secrets; a compromised
  gateway hands out every secret its grants give any function from then on,
  until its member is removed. Ten failed proofs a minute block an address
  for an hour.

- **A sealed bundle (L-C)** holds the values of the deploy, encrypted under a
  data key a cloud KMS key wraps (bound to the bundle's id). Whoever may
  decrypt with that key reads the bundle: give only the function's role
  decrypt, the pipeline encrypt. A stolen bundle opens nowhere else; a
  rotated value stays in the bundle until the next deploy, and an expired
  bundle is refused. The pipeline that seals it reads the values with its
  grant like any program, audited.
- **A synced cloud store (L-D)** holds the chosen values in AWS Secrets
  Manager, Parameter Store, Google Secret Manager or Azure Key Vault. The
  cloud store's access control is then the guard: every identity its IAM
  lets read a secret reads it, the account's administrators included, and
  tsm's audit ends at the write (`synced`). As for K-D, nothing is synced
  unless an entry asks (`tsm.sync.<store>`), a production secret only under
  the approvers' exception for that one reference and store
  (`cloud-sync <store>/<name>`, `allow`, with an expiry), and the controller
  deletes only the secrets it tagged as its own.

### The maximum age of system secrets

The secrets programs use (API keys, tokens, database passwords) tend to
live for years. Every entry of a `system` vault has a maximum age: its own
`tsm.maxAgeDays`, else its vault's, else 365 days; a device setting
(`secretMaxAgeDays`) shortens it, never lengthens it. It counts from the
last change of the entry's secret (its Password, or the attachments of a
typed key and of an entry without a Password), as far as the entry's
history reaches: a history cut by a compaction makes a secret look as old
as its oldest kept version, never older. From 30 days before it, the
entry is in the health report, the Keys screen and `tsm keys`, in `tsm
status` on every service serving it, and in a notification once a week. A
derivation source counts; its derived credentials are short-lived already.
A development vault's entries get none unless the device asks
(`security.ageReminders: true`), on every profile; personal and shared
vaults get none. A reminder changes nothing by itself: the secret is
changed where it is issued and then in its entry. (`core/secret_age.dart`,
`service/key_expiry.dart`.)

### A server's key file

A server that unlocks the primary vault holds every vault's keys (the
threat model, Not protected against). The format that gives a server
only its own is its key file `hosts/<host>.tsmx` beside the primary
(protocol.md 6.10; in a control location of its own once those are built,
below). It holds:

- the keys of the vaults the server serves (locator, password or key
  file, outer key, the GitHub token and its expiry, the next keys of a
  rotation), and the vaults taken off it;
- the server's grants, revocations and approval records, each signed on
  its own as in the primary;
- its approvers' public approver keys and slot keys;
- the shared configuration of its vaults.

It holds no master password, no other vault's keys and no other host's
grants. It is a format-2 outer file sealed to the server's slot key and
its approvers' slot keys, so only those devices read it and a writer needs
no secret key of the server; its path is bound in, so one server's file
does not open as another's. It is signed (`tsm-hostkeys-v1`) by the
approver that wrote it, and the server takes it only under an approver key
it recorded at pairing, never one the file lists, so a writer of the
repository who is not an approver cannot give a server keys or grants. A
version raised by every write lets the server refuse an older file put
back, as for the vaults (rollback protection). Its size and counts are
limited (256 vaults, 4,096 signed objects, 64 approvers, 4 MiB). The
format, its checks and the merge of two approvers' writes are in
`tom_secrets_core` (`core/host_keys.dart`).

**Server mode** (protocol.md 6.11) is the service reading it: a bootstrap
naming `host_keys:` in place of `primary:`. The service then never fetches,
opens or holds the primary, and unlocks without a master password:

- its device settings container (the trust material with the approvers it
  recorded at pairing, and its slot key) opens under a key derived from
  its identity key, so it lies behind the identity key's boundary: the
  macOS keychain item that trusts the service alone, the TPM or the
  service account of the Windows system install, the Linux system
  install's directory. On the `production` profile an identity key that
  only the user's account protects (a plain file, Linux without the system
  install; Windows DPAPI in the user's scope) refuses server mode, since
  any process of the user could read or unseal it (a development profile
  runs with a warning); a service running as root (a Kubernetes node
  service) keeps it in a 0600 file of root's, since root on the machine
  reads whatever the service holds anyway;
- the slot key is not copied into the keychain;
- the key file is taken only as above; a refused or missing one leaves the
  server serving what it took last;
- every admin request that needs the primary or the master password is
  refused (`server_mode`), a claim and `tsm settings set` included.

Taking a server in server mode over while it is unlocked reaches its own
vaults and tokens, not the others'. (`service/service.dart`
`unlockServer`, `service/vault_set.dart` `openServerStores`.)

Its approvers write the file: every grant path of a desktop writes a
server's grants there for a device record that says it runs in server
mode, and `host.keys.set` its vaults. A desktop opens the file only when a
device of the primary's records other than the server signed it, so a
server cannot plant grants in its own file; the grants the server signed
itself (a lasting answer given on it) are written only after the approver
checked the server's signature, and renewals only for grants still in the
file and ending within 30 days. A server is paired into server mode with
`tsm pair --server` and never receives the primary's or any vault's keys in
the pairing.

A server holds only its vaults' keys. One paired before server mode, which
unlocks the primary, is moved in two steps. An approver makes it a server
(`host.serverMode`, the app or `tsm` with the master password): its device
record says it runs in server mode and held the primary (`heldPrimary`),
its signed grants, revocations and approval records move from the
primary's `tsm.grants/<host>` into its key file, which is written with the
vaults chosen. The server switches itself (`server.switch`, with the master
password): it first checks that its key file opens with its slot key under
the approvers it recorded, then writes its device settings container again
under the identity key's derived key into a new file that replaces the old
one (a failure before leaves everything as it was), names the key file in
`bootstrap.yaml`, deletes the container's old key wherever it was (the
keychain item, the key file beside the container, the primary's entry for
the host), the primary's key file and repository key with their next keys
and the slot key's keychain copy, locks completely and stops. Whoever
copied its keys before the move could still open the primary, so the
primary's keys are rotated after it: the approver's
Pairing screen offers it on the server's line, and a re-keyed save of the
primary clears the mark. (`service/service.dart` `makeServer`,
`switchToServerMode`.)

The file stays current: when a vault's keys change in the primary's list (a
rotation, guided or by hand, a token renewed into the list, a shared vault
re-keyed), each approver writes the new keys into every server file that
lists the vault and takes a vault the primary no longer lists off it. An
approver that rotates its own approver key signs its grants in the file
again and writes its key-change statement there; the server takes the
statement only when the old key it recorded at pairing signed it, then
trusts the file under the new key. A revoked server's key file is deleted,
and its record names the vault keys it held, which the app offers to
rotate: a copy taken before the revocation still opens those vaults until
they are.

### A server's control location and read-only servers

A server's key file, waiting requests and audit batches live in a **control
location** of its own (protocol.md 6.14), so a server needs no access to the
primary vault's repository. A server paired or made a server gets one (L1–L4
below, never in the primary's repository), a server beside the primary (L0)
moves off without a stop (`host.control.move`, the Pairing screen's "Control
location…"), and `tsm doctor` flags a server on L0 and a control location shared
with a writable server. Each server machine has one fine-grained token of its
own, `tsm-<host>` on GitHub, typed on an approving device and kept in its key
file; the approver's service checks it before it keeps it:

- it reaches every repository the server's layout gives it (its vaults'
  and its control location's), else `token_missing_repository` names the
  ones it misses;
- it does not reach the primary vault's repository
  (`token_reaches_primary`, refused: the primary's ciphertext stays out of
  an offline attack on the master password from a stolen server token);
- for a read-only server it cannot write (a short-lived branch is
  refused), else `token_writes`, taken only when the user chooses "Use it
  anyway", which leaves a warning in the server's status and `tsm doctor`;
  for a writable server it can (`token_cannot_write` otherwise);
- repositories GitHub lists for it beyond these are named as a warning.

With its own token the server's key file carries none of the primary's
list's tokens, which reach the primary. One token per machine means one
machine is cut off on GitHub alone: the compromise report and the
revocation name the token to delete, and the key-expiry reminders name it
before it runs out. A server still beside the primary (L0) gets no token
of its own: move its control files first.

A new server is **read-only** by default: its token only reads, it refuses
saves and writes nothing to any repository, and
it sends its waiting requests and audit over the approval link or into its
approvers' relay mailboxes, sealed to their slot keys. Every server machine
has one fine-grained token of its own, typed and checked on an approving
device: it reaches the server's vault repositories and its control location,
never the primary's repository (`token_reaches_primary` is refused).

What a server's token opens is only ever ciphertext: a vault needs its
composite key (and its repository key when outer encrypted), a control file
needs a slot secret of the server or one of its approvers. The layouts
differ in how much ciphertext a token reaches, and in what a token that can
write may delete or put back (a key file put back older is refused by its
version, one not signed by a recorded approver is refused, so a writer can
deny service, not hand a server keys or grants).

| Layout | A stolen read-only server token | A stolen writable server token | A compromised server | A reader of the control repository |
| --- | --- | --- | --- | --- |
| L1 `per_server` | that server's encrypted vaults and its sealed control files, with their history | the same, and it can delete or overwrite them: that server stops being served or answered | its own vaults' keys and grants, as with any layout | that server's encrypted vaults and sealed files, and when its requests and batches came |
| L2 `per_type` | the type's encrypted vaults and every instance's sealed control files (each sealed to its own instance) | the same, and it can delete any instance's files: the whole type stops | the type's vault keys (its instances serve the same vaults) and its own grants, never another instance's file | the type's encrypted vaults, the instances' names, sizes and timing |
| L3 `separate_control` | its vault repositories' encrypted vaults and the shared control repository's sealed files of every server in it | the same, and it can delete every server's control files in the shared repository; `tsm doctor` flags a control location shared with a writable server | its own vaults' keys and grants | every server's sealed files, names, sizes and timing, no vault |
| L4 `all_servers` | every server's encrypted vaults and sealed files | the same, and it can delete all of them: every server stops | its own vaults' keys and grants; its token reaches the other servers' encrypted vaults, which their keys alone open | every server's encrypted vaults and sealed files |
| L0 `beside_primary` | the encrypted primary vault with its history and every server's sealed files | the same, and it can delete or overwrite the primary and every server's files | its own vaults' keys, and its token reads the primary's ciphertext for an offline attack on the master password | the primary and every server's files |

**Read-only against writable.** A read-only token cannot delete or overwrite
anything, so a stolen one costs confidentiality of ciphertext only; its
server sends what it must over the link or the relay. A writable server
(set by an approver, or a token taken with `allowWrite`, which `status` and
`tsm doctor` then name) keeps writing its waiting requests and audit into
its control location, so its token can also remove its own audit batches
before an approver took them: the chain's gap and the approvers' lag alert
show that, as when a compromised device stops shipping (protocol.md 7.7).

**What the relay sees.** A server's packages go to relay servers the key
file names (`tsm:` only: GitHub relays would need write access, magic
wormhole has no mailbox):

- sealed `age` packages to one approver's slot key each (the hybrid X-Wing
  type of a member key): the relay reads none of them;
- the approvers' mailbox names, which are their slot keys as recipients: a
  relay serving several servers learns which servers share an approver
  device;
- timing and size: when a request waits on a server (when its programs
  start), how often its audit ships, the server's address;
- it can drop or delay a package: an approver then answers nothing (the
  request waits, its approval code still works) and the audit lag alert
  fires; it cannot forge one, since a waiting list is signed with the
  server's approver key and the audit chain's heads are signed too.

The server puts with the relay's instance token, which its key file
carries; a stolen token lets its holder put packages on that relay, within
its limits, and nothing more.

### Server groups and enrolling isolated machines

A **server group** (protocol.md 6.28) is the set of machines that run one
service. Its members share one key file, `hosts/groups/<group>.tsmx` in
the group's control location: a format-2 outer file sealed to every
active member's own slot key and the approvers' slot keys, its path bound
in, holding the signed object `tsm-groupkeys-v1` (the vaults, the grants,
the vault versions seen, the members with their key ids, the tokens'
records). What it protects and what it does not:

- **A member opens only its own slot.** Removing a member, or declaring it
  compromised, writes the file again without its slot (a device change,
  approved by another trusted device where one exists): its next fetch is
  `no_slot`, and the other members serve on. A compromised member's report
  offers the guided rotation of the vaults it held, which are the group's.
- **Members are not trusted as signers.** A member's approver key signs
  only its own requests, waiting lists and audit heads. A key file (a
  server's or a group's) verifies only under an approver that is neither a
  server nor a group member, so a member taken over cannot write a key file
  the others accept.
- **A fresh member takes the vault versions seen from the file**, never
  from its first fetch, so a new instance cannot be handed an older vault
  (6.8).
- **Grants for the group.** A lasting answer "for every member of
  `<group>`" holds on every member and is always pinned by the program's
  hash; without it, a grant holds for the member that asked.
- **A member's own token** is sealed to that member's slot alone (an
  `age` package inside the signed file), so the other members and the
  approvers read only its reach. It is checked as a server's is: it reaches
  the group's repositories and never the primary's, and for a read-only
  group it cannot write unless taken anyway. Once every member has one, the
  file carries none of the primary list's tokens, so a member taken over
  holds only its own token, which its report names for deletion.
- **A moved key file** leaves at the old place a pointer: the new locator,
  signed with the file, sealed to the members and the approvers, holding
  no vault and no member token. A member follows it only to a file of its
  own group that opens with its slot under the approvers it trusts, one
  step only; a forged pointer cannot be signed, and a pointer to another
  place gives a member nothing it would accept.
- **Key files of an earlier format.** A key file signed over fewer fields
  is accepted in that form only while it holds none of the fields its
  signature does not cover, so a field (a pointer, a server section)
  cannot be slipped under a signature that does not name it.

**Enrollment** (protocol.md 6.27) is how a machine joins. It makes its own
identity, approver and slot keys; its request is signed with its new
approver key, so it proves it holds the key it names.

- **E1** pairs over SSH (`tsm pair --server --group`): the code is the
  proof.
- **E2** carries files over SSH: the request is public keys and
  signatures; the approver compares the machine's words (from its identity
  key) with the ones the machine printed before admitting it. Carrying the
  files admits nobody.
- **E3** uses an **enrollment token** (`tsmenroll1.<group>.<id>.<secret>`).
  Only the HMAC key derived from its secret (HKDF-SHA-256, salt
  `tsm-enroll-token-v1`) is kept, in the primary vault, which the members
  cannot read; the group file records only its id, expiry and whether it
  was used. The request's proof is an HMAC over its signed bytes, so a
  token cannot be moved to another request. A token is single use, lives
  at most a day, and a request with a used, expired or unknown token is
  refused, audited (`enrollment_refused:enroll_token`) and shown to the
  approvers. The token reaches the service only on its standard input in
  the enrollment mode: `tsm start` removes `TSM_ENROLL_TOKEN` and
  `TSM_ENROLL_TOKEN_FILE` from the environment the service inherits, so a
  later look at the service's environment (`/proc/<pid>/environ`) finds
  none. A token still in the deployment after the machine is set up is
  ignored. Whoever reads the deployment's secrets before the machine used
  the token can enroll one machine in its place; the approver then sees
  two requests and approves one.
- **The ways a request travels** (the group's tsm server, the relay
  mailboxes, a writable group's control location) are carriers only: the
  approver checks the request's signatures, group and token whichever way
  it came. The tsm server keeps a request sealed for the client's admins
  and checks only its signatures, client and realm; it never decides. A
  server could withhold a request (the machine then waits) or tell the
  machine `approved` with a false locator: the machine reads a key file
  there only when it is the same group's, and takes it only when the
  approvers it trusts signed it and it holds a slot for the machine.
- **E4 uses the machine's platform identity** under an **enrollment
  policy** the approvers sign into the group key file: no token or key is
  in the deployment at all. The proof (a signed STS request, an instance
  identity document, a Google, Azure or Kubernetes token) is checked with
  tom_core's verifiers against AWS, Google's and Entra ID's keys or the
  cluster's issuer; it is bound to the request (the STS request signs the
  request's binding, the Google token carries it as its audience) or
  taken only once and only while it lives (an instance within 10 minutes
  of its launch and never while it is a member; the Azure and Kubernetes
  tokens once, a Kubernetes token living at most 10 minutes). A policy
  rule must name its boundary (the AWS account, the Google project, the
  Azure tenant, the cluster's issuer and namespace), so no rule admits a
  whole cloud. The policy limits the members (`maxMembers`), may end
  (`expires`), and names the agents (approver devices) that admit under
  it; with `confirm` a person still confirms each machine.

  **What an account or cluster admin can do under a policy.** Whoever
  controls what the rule names can make a machine the rule accepts: an AWS
  account's admin can start an instance under the role, or assume the role
  elsewhere (an `aws-sts` proof comes from any process holding the role's
  credentials, not only an instance); a Google project's admin can mint a
  token for the service account; an Azure subscription's owner can attach
  the managed identity to another resource; a cluster admin can create a
  pod under the service account in the namespace, or mint a token for it.
  Such a machine joins the group, up to `maxMembers`, and is served the
  group's vaults. So a policy trusts these admins with the group's vaults:
  name the narrowest identity (a role, a service account, the namespace
  and service account), keep `maxMembers` near the group's real size, set
  `confirm` where machines do not come and go by themselves, and keep the
  group's vaults to what its program needs. Every admission is audited on
  the agent (`enrolled:policy`) and in the new member's own audit, which
  raises a first-use alert on every approver; a member a policy admitted
  that sends no audit for `staleAfter` (default a day) is removed and
  revoked. The policy cannot be changed by a platform admin: it is signed
  by the realm's approvers and checked under their keys before it is used.
- **The enrollment bundle** a machine is set up from names the group key
  file, the approvers' public keys and the relays (with their instance
  tokens) and optionally a read token for the control location. The
  approvers it names are the ones whose signatures the machine trusts, so
  the bundle is a deployment secret: give it at the start like the token,
  never in an image.

**Images.** No key, key file, token or bundle is baked into an image: a
machine built from it would share its identity with every copy.
`tsm doctor --image <folder | image>` looks for a set-up data directory
(the device settings container, a bootstrap naming a primary or a key
file, the identity key, `enrollment.json`), a server's or a group's key
file, a tsm server's keys, and, in text files, a token, a bundle, an `age`
secret key or a GitHub token; the deployment kits' build steps run it.

### Security profiles

Every device runs one of three security profiles (protocol.md 6.12). They
let development servers and developer machines skip checks that cost
convenience, without weakening anything else:

| Profile | For | Vaults it serves | Relaxed checks |
| --- | --- | --- | --- |
| `production` (the default; a missing or unknown value too) | servers and desktops with real secrets | every kind | none |
| `dev-server` | development and test servers | `development` vaults only | a development vault's relaxed checks |
| `dev-workstation` | a developer's desktop or laptop | `development` vaults (relaxed), `personal` and `shared` vaults (full checks), no `system` vault | a development vault's relaxed checks; the development audit may stay on the device |

What keeps a profile from opening a hole:

- **A relaxation reaches only the secrets of `development` vaults.** A
  development vault names the checks it relaxes (injection variables, the
  folder pin, no pin by default, the `tsm run` command pin, the prompts'
  limits, the folder preselected); they apply only where the device's
  profile allows them, so on `production` a development vault gets every
  check. A request that also names a secret of another kind is decided
  strictly.
- **The profile is not a local setting.** It is a statement
  (`tsm-profile-v1`) signed by the approver device that set it, kept in the
  device's record in the primary and, for a server in server mode, in its
  key file. A device reads it from there only, checks the signature
  against the approver's key in its own record (in server mode, against
  the approvers it recorded at pairing) and is `production` without one
  that verifies. A device setting (`security.<feature>`) can turn a
  relaxation off, never on beyond what the profile allows: a looser value
  is ignored and named in `status`.
- **A development profile needs the master password, typed again**, on a
  trusted device (the app's Pairing screen, `tsm devices profile` with
  command-line approvals on); back to `production` needs nothing. Every
  change is in the audit log and told to the devices that see it.
- **What a profile may not serve is closed at once.** A device made
  `dev-workstation` stops serving its system vaults; a server's approver
  takes the vaults its new profile may not serve off its key file in the
  same write, refuses to give them back (`profile`), and a server whose key
  file names one anyway refuses the whole file and serves nothing.
- **A server group takes the group's profile.** The group key file holds a
  statement for the group's host `group:<group>` (`group.profile`, the
  app's Server groups › "Security profile…", `tsm groups profile`), signed
  by the approver that set it and covered by the file's signature. A
  member reads its own statement first, else the group's, else it is
  `production`. Setting it takes the vaults the profile may not serve off
  the group's key file in the same write, and `group.vaults.set` refuses
  them (`profile`).

A development profile also lets a development vault's source of derived
credentials be served directly when its entry allows it (above); every
other source is derived on every profile.

**Never relaxed on any profile:** the peer measurement, grants and
approvals for every program, the identity-key pinning, the rollback check,
the data folder's permissions, and the signatures on grants and key files.

**What a profile does not protect.** A `dev-workstation` holds the primary
and with it every vault's keys, as any desktop does: its profile limits
what programs are served, not what an attacker with the user's session
reads from the unlocked service. A development vault is for secrets whose
loss is acceptable: its relaxed checks let a program carrying an injection
variable, or a changed file beside a granted program, read it. Whoever
holds the master password can set any profile, as they can do anything
else. (`core/security_profile.dart`, `service/service.dart`
`_applyProfile`, `setSecurityProfile`.)

### The audit chain

The audit log on a device is only as good as the device: root there can
delete or rewrite it. So every service ships its audit to the devices that
approve for it (protocol.md 7.7), where it is kept out of the device's
reach.

- **Chained and signed.** Each record is an entry with a sequence number
  and the SHA-256 of the entry before it; the device signs the chain head
  with its approver key (Ed25519 and ML-DSA-65) every 100 entries, every
  minute and at least every hour. A missing, reordered or changed record
  breaks the chain where it happened; a head that does not verify, or
  names another hash, breaks it too.
- **Shipped off the device.** Over the approval link within seconds;
  with no approver connected, every five minutes as a file beside the
  primary vault sealed to the approvers' slot keys
  (`hosts/<host>.audit/<from>-<to>.tsmx`). The approver verifies what
  comes, keeps it in its own data directory under its own audit-log key,
  acknowledges it (or deletes the file), and the device keeps its own
  records until then, past the retention if need be.
- **Watched.** An approver shows a host red, with a notification, when its
  chain broke ("the audit of `<host>` was changed or cut"), when records
  wait more than ten minutes without a signature, or when nothing signed
  came for 24 hours (7 days for a host on a development profile).
- **What is recorded:** every value request (allowed, refused, derived),
  lookup, approval, grant and grant change, unlock, lock and failed
  unlock, and every admin request that changes something; never a value.
  Only a development workstation whose setting asks for it keeps the
  records of development secrets to itself.

**What it proves, and what not.** What a device shipped before it was
taken over stays as it was: its approvers hold it and would see a change.
An attacker in control of the device can stop the shipping (it shows as
lag after a day) and can record lies from that moment on; the audit shows
when the device fell silent, not what happened after.
(`core/audit_chain.dart`, `service/audit.dart`, `service/audit_inbox.dart`.)

### Alerts on unusual use

A broad grant (a folder, a store, every secret) serves new combinations
without asking, and a program reading many secrets in a short time is
refused nothing. The approvers watch for both in the audit their hosts
ship to them (protocol.md 7.8): computed in the manager app and in `tsm
alerts --watch`, never on the host, so a host under an attacker's control
can suppress an alert only by stopping its audit, which shows as lag.

- **First use.** A host served a secret to a program (its measured
  identity: path and hash, or interpreter and script) that never received
  it before under the same grant, with no person answering a prompt for
  it: "bigbeast served `fleet/Db/main` to `/usr/bin/python3 deploy.py` for
  the first time (store grant)." The first uses of one host within a
  minute make one alert, so a starting batch is one notification.
- **Volume.** A program read more than 20 distinct secrets in 10 minutes,
  or in an hour more than 3 times its own 7-day hourly median (at least
  10).
- **Refusals.** A program was refused 5 times in 10 minutes.

Each alert is a notification and an entry in Clients › Alerts with the
audit records behind it and three answers: "Revoke this grant", "This
device was compromised…" and "Expected", which teaches the approver: the
program's volume limit rises to the peak of that burst for 7 days (a first
use is never alerted twice). On a host of a development profile, the
secrets of a development vault the approver has open raise no first-use
alert and have 5 times the volume limits; every other secret keeps the
production rules on every profile, and a key reference, which names no
vault, does too. The approver's `security.alerts.*` settings make each
kind stricter, never looser. The approver keeps only alert ids,
decisions and times on its disk (`alerts.json` beside the pins); the
programs and secrets are read again from the audit it holds.

**What they cannot see.** What a host never recorded: after a takeover
it may record lies (the audit chain above). A program that reads a
secret it has read before, at its usual pace, under a grant that covers
it: a stolen program or token used the way the real one is used looks
the same. The reads of the approver's own service, whose audit it does
not ship to itself. Alerts come when the records reach the approver:
within seconds over the approval link, within minutes through the files
beside the primary, not at all while no approver runs. A new approver
learns from the records it receives at first and alerts only what comes
after. (`client/admin/usage_alerts.dart`, the app's
`state/usage_alerts.dart`, `tsm`'s `usage_alerts.dart`.)

### The response to a compromised device

A device that was stolen, broken into or lost to an attacker (a desktop, a
phone or a server) is answered from another device with "This device was
compromised…" (the app's Pairing screen, a device's menu; `tsm devices
compromised <device>` where command-line approvals are on; protocol.md
6.13). It needs the master password typed again, and where another trusted
device approves for this one, that device's approval of the revocation too,
so whoever holds one unlocked device cannot use it to throw out the others.

1. **At once.** The device's approval-link keys leave this device (its link
   and prompts end) and its waiting requests are removed. The revocation
   then marks its record revoked and compromised, with the time, and
   revokes every one of its grants in the same write of the primary (a
   server's grants are in its key file, which is deleted); every format-2
   vault is written again without its slot, those of one GitHub repository
   in one commit. Every other device drops its approval-link keys once it
   reads the revocation.
2. **The report.** *Served (certain)*: what the device's audit, as this
   device holds it as its approver, shows it handed out, per secret with
   the last time and the programs, and the derived credentials it handed
   out that are still valid. *Reachable (worst case)*: every vault it held
   keys for (a server's key file, or the primary and every vault it lists).
   When this device holds no audit of it, or the audit is behind, broken or
   unsigned, the report says that the served list may be incomplete. It
   names the device's GitHub access to revoke on GitHub.
3. **The rotation**, both preselected on every profile: a guided rotation
   of every reachable vault, started at once in one write of the primary (a
   new key file each, a new repository key for a vault under a shared one;
   a per-device vault already lost the slot), to be finished after the
   migration period or with "Finish now"; and every served secret tagged
   `rotate`, expiring today, the derivation sources named for rotation at
   their provider. A shared vault is re-keyed by its members on the
   Sharing screen.

The report is audited and saved as a Markdown file where the user chooses.
What it cannot undo: what the device read before, and what it handed out
outside the service's view (copied by hand, read from a program's memory).
The served list is as good as the audit that reached the approvers; an
attacker in control of the device since before its audit's last shipment
may have taken more than it shows, which is why the reachable vaults are
rotated whole.
(`core/compromise.dart`, `core/rotation.dart`, `service/service.dart`.)

### A rebuilt or modified service

The service is open source: anyone can build a version of it that ignores
the grants. That changes nothing about what protects the secrets.

**Grants versus keys.** A grant is a rule the running service enforces
(protocol.md 7.3): which program, run by which user, may read which secret. It
protects the secrets from the other programs on a machine. It is no
protection against whoever controls the machine, who can run another
service, or none. What protects the secrets are the keys: a vault opens
only with its keys, and a server's keys open only with its identity key
and slot key. Whether the code is open changes nothing about who holds
them.

**What each attacker gets:**

- **The GitHub token (or a tsm server's storage) alone:** ciphertext. The vault
  files are KDBX encrypted under their composite keys, a format-2 file also
  under its slots, and a server's key file is sealed to its slot key and its
  approvers' slot keys (protocol.md 6.10). A read-only server's own token
  (protocol.md 6.14) cannot write either: it changes nothing in the repository.
- **An ordinary user of a server, running a rebuilt binary:** nothing where the
  identity key lies behind a boundary only the installed service passes. In
  server mode the device settings container, which holds the slot key and the
  trust material, opens only under a key derived from the identity key
  (protocol.md 6.11), and the slot key opens the key file. So without the
  identity key the user's program opens nothing:
  - the Linux system install: only the installed set-group-ID service reaches
    the identity directory;
  - the Windows system install: the data folder grants only the service's own
    account and SYSTEM, and with a TPM the key is sealed to that account's TPM
    key;
  - macOS: the keychain item trusts the service's signature alone, so a rebuilt
    binary gets the system's prompt.

  Where the boundary is the user's account, the user's program takes the key:
  Windows DPAPI in the user's scope, a plain file, or a macOS prompt a person
  answers with Allow. A production server refuses the first two (protocol.md
  6.11); a development profile runs with a warning.
- **Root or an administrator:** every vault the server serves. It reads the
  running service's memory, reads the identity folder (an administrator on
  Windows takes the data folder over and uses the account's TPM key on the same
  machine), or replaces the installed binary with one that hands the keys out.
  Nothing a program does on the machine stops it.
- **A measured key release** releases the key only to the measured service
  on a measured platform. Only an enclave narrows root, and only to the values
  a grant gives: see "Measured key release" below. The level is `measured`
  (protocol.md 6.11): a server in a Nitro enclave reports it. A server on a
  confidential VM whose slot key an approver (or the tsm server of its realm)
  releases to its attested launch measurement reports `confidential`: the
  cloud's hypervisor and a copy of its disk get nothing, root inside the VM
  still reads every served vault.

**Per form of the identity key** (`status.identity.protection`, as `tsm
status` and the app's server line show it):

| Form | Level | A rebuilt binary as the user | Root or an administrator | Production server |
| --- | --- | --- | --- | --- |
| Linux system install with a TPM | `tpm` | nothing: the identity directory is the group's, the key sealed to the TPM | every served vault (on this machine; a copied file opens nothing elsewhere) | yes |
| Linux system install without a TPM | `system` | nothing: the identity directory is the group's | every served vault, also from a copied file | yes |
| A confidential VM (SEV-SNP, TDX) whose slot key an approver releases to its attested launch measurement, its identity key at `system` or `tpm` | `confidential` | nothing: the identity directory is the group's, and the slot key is nowhere at rest | root inside the VM: every served vault, from its memory; the cloud's hypervisor and its operators, and a copy of the disk started elsewhere: nothing | yes, with its warning |
| Linux, a service running as root (a node service, a sidecar, a gateway or sync controller in a pod) | `system` | nothing: the file is root's | every served vault, and on a node every pod's | yes |
| Windows system install with a TPM | `tpm` | nothing: the folder is the service account's, the key sealed to its TPM key | every served vault (on this machine; a copied file opens nothing elsewhere) | yes |
| Windows system install without a TPM | `system` | nothing: the folder is the service account's | every served vault, also from a copied file | yes |
| macOS keychain item | `signature` | the system's prompt; Allow hands it the key, and nobody answers on a headless Mac | every served vault | yes, with the warning `identity_signature` while the service is ad-hoc signed |
| Windows DPAPI in the user's scope | `user` | the key: DPAPI is per user, not per program | every served vault | no (`identity_store`); a development profile with a warning |
| Linux, a plain file | `file` | the key: the file is the user's | every served vault | no (`identity_store`); a development profile with a warning |
| A Nitro enclave whose state KMS releases only to the measured image | `measured` | nothing: the keys and the vaults are inside the enclave; a rebuilt service on the parent gets no key from KMS | only the values a grant gives a program, as it receives them, each one audited inside the enclave; never a key or a vault whole | yes, with the reduced admin-breach warning |

A desktop is not a server: its primary opens only with the master password (or
the quick unlock, protocol.md 6.4), which a rebuilt binary does not have.

**What limits the damage:**

- **Only the server's own vaults:** its key file holds the keys of the vaults it
  serves and nothing else (protocol.md 6.10); the primary vault, other servers'
  vaults and the approver keys are never on it.
- **Per-server vaults:** a server gets a slot only in the per-device vaults its
  key file names (protocol.md 6.6), so a vault made for one server is not
  readable with another's keys.
- **Short-lived derived credentials** (protocol.md 5.2): a program given a
  derived credential holds it until it expires (15 minutes to 12 hours). The
  source stays in the vault of the service that derives it: keep sources on a
  server that serves nothing else.
- **The audit and its alerts:** a rebuilt service can lie in its audit or stop
  shipping it, not change what it shipped before (protocol.md 7.7). Its
  approvers raise the lag alert once nothing signed arrives for 24 hours (7 days
  on a development profile) and the unusual-use alerts on what it shipped
  (protocol.md 7.8).
- **"This device was compromised"** (protocol.md 6.13): its links and grants go
  at once, its slots leave every format-2 vault, and the guided rotation re-keys
  every vault it could reach and marks the secrets it served for rotation.
- **Read-only tokens:** a read-only server's own token cannot write, so a root
  who takes it can read but not change a vault or another server's key file.

**The admin-breach warning.** Every server setup shows this before it goes on:
`tsm pair --server`, `tsm server make`, `tsm server switch`, `tsm install
--system`, and in the app "This is a server", "Make it a server…", "Security
profile…" and "Change…" when vaults are added. The warning names the vaults,
what stays safe and what limits the damage. It is stronger when the setup
weakens it further: the key behind the user's account only, an ad-hoc signed
macOS service, core dumps, attaching, or unencrypted swap. It goes on only once
acknowledged: `--accept-admin-risk` or a typed `yes` in `tsm`, a checkbox in the
app. The acknowledgement (`{acknowledged, by, at, level, vaults}`) is kept in
the server's device record and the audit, and is asked again when the server is
given more vaults or its protection drops (protocol.md 6.11). A tsm server
(protocol.md 6.16) holds no vault's contents: root on it reads ciphertext, the
storage tokens and the tenant keys it keeps for its clients (protocol.md 6.33).
It can hold back a version, which the head log shows (protocol.md 6.21).

(`service/service.dart`: `_checkIdentityStore`, `adminRiskStatus`;
`client/admin/admin_risk.dart`; `tsm/admin_risk.dart`;
`ui/widgets/admin_risk_dialog.dart`.)

### Measured key release

**The question.** Root or an administrator of a server reaches its
secrets three ways: the identity key at rest, a replaced service binary,
and the running service's memory. A measured key release binds the
server's keys to measurements of the platform and the service, so that a
changed binary or boot does not receive them. The table says what each
form stops and which forms the product offers.

**Whatever form is used, root keeps one way.** The programs a server serves
run under root's control: the service learns who asks from the kernel root
commands (protocol.md 7.1), so root can pose as any granted program and
receive every value a grant gives it. No release of keys changes that.
What a release can change is whether root also gets the keys (and so the
vaults whole, offline, and the values no grant gives), and whether every
value it takes is recorded where it cannot erase the record.

| Form | What it stops | What it does not stop | In the product |
| --- | --- | --- | --- |
| M1a: the identity key sealed to the TPM alone | a copy of the identity file (a backup, a snapshot, a disk) used on another machine | root on this machine: it unseals as the service does, or reads the memory | **Offered**: the Linux system install (`tpm`), as the Windows system install |
| M1b: M1a bound to the boot measurements (PCR 7, or a signed policy over a signed kernel image's PCR 11) | the disk booted into another system, or another boot chain on this machine | root on the running machine: it unseals while the PCRs hold, and reads the memory | Not offered: on a server that runs, the boot PCRs always hold, so it adds little to M1a and breaks the start at every firmware or kernel update unless the policy is signed and re-sealed |
| M1c: M1b bound to the service binary's measurement | a replaced binary after a reboot, only if the measured kernel itself refuses an unsigned binary (Secure Boot with a signed kernel image, and IMA appraisal or dm-verity) and the PCR is extended once the service unsealed | root before the reboot: it reads the running service's memory | Not offered: Linux IMA's PCR 10 is a log of every program run, which no seal can name; a PCR the service extends itself is extended by root with the expected value; Windows' TPM cannot check an Authenticode signature. The protection holds only on a locked-down boot the product does not control, and never against the memory |
| M2: a confidential VM (AMD SEV-SNP, Intel TDX) whose attestation report a releasing party checks against the expected launch measurement and service version | the cloud's hypervisor and its operators, and a copy of the VM's disk started elsewhere | root inside the VM: it reads the memory | **Offered; recommended** for a single server, with an approver or the tsm server of its realm releasing (not checked live on a cloud account): the approver checks the report (SEV-SNP signed by the VCEK or VLEK of AMD's chain, TDX a DCAP quote of Intel's chain); the level `confidential` |
| M3: an enclave (AWS Nitro Enclaves) holding the keys and the vaults; the parent instance reaches it over vsock; KMS releases the key only to the enclave's attested image (PCR0 to PCR8) | the keys and the vaults whole: root on the parent never holds them; values no grant gives | root on the parent asking for every value a grant gives (it controls who seems to ask); each such read is recorded in the enclave's signed audit, which root can only stop sending (the lag alert) | **Offered; recommended** (not checked live on an EC2 instance): the only form that earns `measured`; the admin-breach warning then shrinks to the values grants give |

**The enclave and its parent (M3).** What the release rests on is
tested: an attestation document is checked against the pinned AWS
Nitro root, its certificate chain and validity, its ES384 signature, its
age, its nonce and the PCRs a key policy names, and a debug-mode enclave is
refused; the key policy's condition is written from the expected PCRs.
Recorded documents of real enclaves verify, and a changed byte, another
root, another PCR or another key gets nothing.

The server runs split in two (the service executable's `--enclave` and
`--enclave-parent` modes):

- **The enclave** holds the identity key, the slot key, the key file, the
  served vaults, the grants and the audit chain, and runs no endpoint. At
  its start it makes an RSA-2048 key pair, has the Nitro Secure Module
  attest it with a fresh nonce, and asks KMS to `Decrypt` the sealed
  state's data key for that recipient (protocol.md 6.31, 6.11). KMS answers
  it wrapped to the enclave's key pair; an answer in the clear is refused.
  It restores the state in its own memory, unlocks in server mode, decides
  every request, records the audit, and seals its state again after each
  change.
- **The parent** runs the client endpoint, measures each client as the
  service does (protocol.md 7.1), forwards the connection with that
  identity and re-checks the connection's binding whenever the enclave
  asks, before each request. It makes the enclave's outgoing connections
  (KMS, GitHub, a relay) as opaque bytes, TLS ending inside the enclave,
  forwards the approval link's inbound connections and writes the sealed
  state into its store. It never holds a key.
- **The channel** is vsock (through FFI) with one framed stream per
  connection or request; a Unix socket stands in for it in tests.

Tested against a fake Nitro Secure Module and a fake KMS whose key policy
names the image's PCRs: the expected image gets the state, another image
nothing, and a client of the parent is served, refused and audited inside.

**Which image gets the key (M3).**

- **The image** is built reproducibly (`tom_secrets_build`'s `:enclave`:
  twice without a cache, the same PCR0 to PCR2 and PCR8 both times), and
  its measurements are written beside the release (`enclave.pcrs.json`).
  PCR8 is the hash of the enclave signing key's certificate.
- **The pipeline** signs an enclave release statement for it with its
  release key (platform `nitro`, the PCRs as the statement's hash).
- **An approver** takes that statement into the group's key file as the
  next image, the current one when there is none. Only a release key the
  group's approvers registered counts, and a statement of another key is
  refused. Every approver then reads the same expected images.
- **The key policy** is written from the key file with the approver's own
  AWS identity, shown first and written only once confirmed: one
  statement per expected image, each naming all its PCRs. A statement
  that lets the parent's role (or the account's IAM policies) decrypt
  without an attestation is named, since it would undo the release to the
  enclave alone.
- **An update** adds the next image beside the current one. The members
  are replaced, then the update is finished and the old image dropped
  from the policy.

An image no statement names gets no key. The enclave stops naming the
PCRs it runs and those its parent expected, and a running enclave reports
both (`status.identity.enclave`).

**What the user sees (M3).**

- **The level.** The enclave's identity key comes out of the state KMS
  released to the measured image: it reports it kept and protected
  `measured` (`status.identity.protection`), and its approvers write that
  level into its device record from its audit.
- **The parent and its status.** `tsm enclave parent <file>` starts the
  parent (`--foreground` under a systemd unit). The enclave has no admin
  endpoint; the parent answers `tsm status` on its status socket
  (`enclave-status.sock`, the user's alone) with the status the enclave
  gives it, which names no vault, repository, key or link (the served
  vaults are counted). The parent relays it and could alter it: the status
  shows what runs, the key policy decides.
- **The reduced warning.** The admin-breach warning of a `measured` server
  names the values its grants give the programs there, not the vaults as
  wholly exposed. It is acknowledged at the level `measured` and asked
  again once the server's keys are protected less.
- **`tsm doctor`** names an instance with Nitro Enclaves enabled that runs
  no enclave (no parent, or no enclave connected) and an enclave whose
  image the group's key file does not expect, which no key policy written
  by `tsm server enclave-policy` names.

It is not checked live on a Nitro instance.

**Who releases the key.**

- **The cloud's KMS** (M3): its key policy names the enclave image's
  measurements; nothing of the product holds the key outside the enclave.
- **An approver over the approval link** (M2): it checks the
  report against the expected measurements its approvers wrote into the
  server's key file, then sends the slot key sealed to the report's key.
- **The tsm server** (M2, for a realm on it): the same check,
  against the expected measurements a client admin wrote there, when no
  approver releases the key in time (below).

**A confidential VM (M2).**

- **What is checked.** A SEV-SNP report signed by its chip's VCEK (or the
  cloud's VLEK), the chain through the ASK (ASVK) to AMD's ARK, pinned per
  product, the VCEK naming the report's chip and TCB; a TDX quote signed by
  its attestation key, which the Quoting Enclave's report, signed by the
  PCK key, binds, the PCK chain to the Intel SGX Root CA. A guest that may
  be debugged is refused. Then the launch measurement (SEV-SNP's
  `measurement`; TDX's MRTD and RTMR0 to RTMR2, as many as the
  expectation names) against the current image and, during an update, the
  next one, each with the service version it runs, and the host data its
  launcher sets where the expectation requires it. Tested with recorded
  evidence of real platforms (a Milan report with AMD's chain, TDX quotes
  of version 4 and 5 with Intel's) and fake evidence of demo chains.
- **The platform's TCB and revocations.** The approver then fetches the
  collateral AMD and Intel publish, kept for an hour: AMD's revocation
  list of the product, signed by the ARK, which must revoke neither the
  ASK nor the VCEK; Intel's PCK and root CA revocation lists, the TCB info
  of the platform's FMSPC and the TD Quoting Enclave's identity, signed
  under the Intel SGX Root CA. A SEV-SNP platform must report at least
  the TCB its approvers set as the minimum (boot loader, TEE, SNP
  firmware, microcode). A TDX platform's status is computed as Intel's
  quote verification computes it, from the platform's TCB level, the TDX
  module's and the Quoting Enclave's, the worst of them: `Revoked` is
  refused, and the approvers may accept fewer statuses (only `UpToDate`,
  say). A revoked key is refused. Collateral that cannot be had or does
  not hold is named in the release's audit record and refuses the release
  only when the approvers require it (`--require-collateral yes`): an
  approver that cannot reach AMD or Intel does not stop every restart
  unless asked to. Tested with recorded collateral of AMD's and Intel's
  services and fake collateral for every refusal.
- **Freshness.** The report data binds the approval link session's
  handshake hash, the guest's one-time hybrid `age` key and its service
  version: a report recorded in one session releases nothing in another.
- **The escrow.** The server's slot key, which opens its key file and
  through it its vaults' keys, is handed to its approvers over the link
  once (`tsm server confidential <host> --escrow`) and kept in its key
  file; from then on the server writes it nowhere. At each start it waits
  for an approver, makes a report for that session and gets the key sealed
  to its one-time key, held in memory only.
- **The tsm server as the releasing party.** An approver may name a tsm
  server for the release (`tsm server confidential <host> --release-server
  <url> --release-client <client> --release-realm <realm>`, the server's
  words compared): it writes the expectation with the escrowed slot key
  into that realm as the client's admin, and the confidential server, which
  learns the address from its key file, asks the tsm server when no
  approver has released the key 30 seconds into its start. The tsm server
  runs the same check, the challenge it gave and its own identity bound
  into the report in place of a link's handshake hash, and answers the key
  sealed to the guest's one-time key. Every release and refusal goes into
  the realm's audit, which its client admins hold. So a confidential server
  restarts unattended with no approver device on line.
- **What the tsm server then holds.** The escrowed slot key, sealed in its
  secret store under its identity key (with K4, a key the cloud's KMS
  wraps), never answered back to anyone. Whoever controls the tsm server
  can release it to a VM of the expected image, as an approver device can:
  its owner, root on its host, whoever reads its secret store's key (with
  K4, the KMS key's administrators and the server's cloud identity). It
  does not get the key to a copy of the disk elsewhere, nor to an image the
  expectation does not name, since the evidence is checked the same way.
  Name a tsm server only where it is protected at least as well as the
  approver devices, ideally run by the client itself or on a confidential
  VM of its own; without one, a restart waits for an approver.
- **What it stops.** The cloud's hypervisor and its operators read nothing
  of the VM's memory; a copy of its disk holds no slot key and, started
  anywhere but in a confidential VM of the expected image, gets none. A
  copy started in a confidential VM of the same image gets the key unless
  the expectation requires host data its launcher cannot set the same way
  (`--host-data`): set it where the cloud lets the launcher choose it.
- **What it does not.** Root inside the VM reads its memory: every vault
  it serves, as on any server. By default an out-of-date TCB still
  releases (only `Revoked` and a revoked key do not): set the minimum or
  the accepted statuses for a server that should get its key only on a
  current platform.
- **Where.** AWS (SEV-SNP), Google Cloud (SEV-SNP, TDX) through Linux's
  configfs-tsm; Azure (SEV-SNP on DCasv5/ECasv5, TDX on DCesv5/ECesv5)
  through the vTPM of its paravisor.
- **Under Azure's paravisor** (`azure-snp`, `azure-tdx`) the hardware
  report is the paravisor's (the HCL, in the vTPM's NV index
  0x01400001): it vouches, through its report data, for the HCL's runtime
  data, which names the vTPM's attestation key. The guest's own boot is in
  the vTPM's PCRs, quoted under that key with the release's binding as
  qualifying data. So the expectation names PCRs (`pcr4`, `pcr7`, ... as
  the image's boot measures them), with or without the paravisor's
  measurement, and the approver checks the hardware report as on any
  SEV-SNP or TDX guest, the runtime data's hash in it, the quote's
  signature and PCRs. Azure's paravisor is part of what is trusted: it
  runs beside the guest inside the VM's protection, and it measures what
  the vTPM reports. Tested with recorded evidence of Azure's confidential
  VMs (a SEV-SNP report checked against AMD's chain, a TDX HCL report, a
  vTPM quote) and fake evidence.

**Updates.** A new service version has new measurements. Its release
statement (protocol.md 6.31), signed by the release key, carries them, so
the releasing party takes the new version without a person; an unknown
version gets no key and says so.

**For the user.** The protection level `measured` is given only by M3. M1a
gives `tpm` and leaves the admin-breach warning as it is, since root still
reads every served vault on the machine. The scenario catalogue offers M3
for a group of servers on AWS instances with Nitro Enclaves ("A group of
servers with keys in a Nitro enclave"), with its trade-off and risk, which
the setup assistant shows, and M2 for a server on a confidential VM ("A
server on a confidential VM"). M2 gives `confidential`, between `system`
and `measured`: its admin-breach warning names every vault it serves as
read by root inside the VM, and adds that the cloud's hypervisor, its
operators and a copy of its disk get no key.

(`service/linux_tpm.dart`, `service/tpm_store.dart`,
`service/system_mode.dart`, `tsm/system_install.dart`,
`core/nitro_attestation.dart`, `core/enclave_expectation.dart`,
`client/enclave_policy.dart`, `service/enclave.dart`,
`core/confidential_attestation.dart`, `core/confidential_expectation.dart`,
`service/confidential.dart`, `tsm/confidential.dart`,
`service/nitro_kek.dart`, `service/vsock.dart`,
`tsm/enclave_policy.dart`, `tsm/enclave_parent.dart`,
`client/enclave_status.dart`, `client/admin_risk.dart`,
`build/lib/src/images.dart`.)

### Signed objects

Grants, revocations, approval records and key-change statements are
encoded with length-prefixed fields (no JSON is signed) under a label each
(`tsm-grant-v1`, `tsm-revoke-v1`, `tsm-approval-v1`, `tsm-keychange-v1`,
`tsm-devicechange-v1`); the waiting requests (`tsm-waiting-v1`) and a
server's key file (`tsm-hostkeys-v1`) are signed the same way.
Each carries a signature list with one Ed25519 and one ML-DSA-65
signature. An object is accepted only when one recorded approver key
verified **both**; unknown keys and algorithms are ignored. A key change is
accepted only when the old and the new key both signed with both
algorithms. (`core/signed_objects.dart`, `protocol.md` 9.1–9.4.)

### Member key fingerprints

Before adding a member, the two people compare the first 20 characters of
the fingerprint, by any channel they trust. The app refuses a malformed
key, a plugin recipient, a classical identity, an ML-KEM key that fails
FIPS 203's check, a duplicate and the user's own key; classical `age1…`
keys are taken for exports only, never mixed with hybrid ones in one
file. (`tom_secrets_age/lib/src/recipient.dart`.)

## Post-quantum protection

Data recorded today must stay secret when a quantum computer can break
X25519 and P-256: "harvest now, decrypt later". Everything the product
sends between devices that a recording could later open is therefore
hybrid, a classical and a post-quantum algorithm together, so it holds as
long as either holds.

| Operation | Classical | Post-quantum |
| --- | --- | --- |
| Pairing | SPAKE2 on P-256 | ML-KEM-768 inside |
| The approval link | X25519 (Noise KK) | ML-KEM-768 mixed into the key |
| Grants, revocations, approvals, key changes, device changes | Ed25519 | ML-DSA-65 |
| The service's identity | Ed25519 | ML-DSA-65 (composite, RFC 10073) |
| A claim's master password | X25519 | ML-KEM-768 (X-Wing one-time key) |
| Per-device slots (format 2) | X25519 | ML-KEM-768 (X-Wing) |
| Member keys, recipients files, shares | X25519 | ML-KEM-768 (X-Wing, `age`'s `mlkem768x25519`) |

The vaults, outer files and the audit log are encrypted with symmetric
256-bit keys (AES-256, ChaCha20, XChaCha20), which a quantum computer does
not break in practice. The post-quantum algorithms come from `tom_pqc`:
ML-KEM-768 and ML-DSA-65 from the vendored mlkem-native and mldsa-native C
code, X-Wing, and the composite ML-DSA-65 + Ed25519.

What the product cannot make post-quantum, because others choose the
algorithm:

- GitHub's TLS, which carries the already encrypted files;
- SSH keys (the servers verify Ed25519, ECDSA or RSA), passkeys (the sites
  verify ES256 or Ed25519), certificates and PGP keys;
- a share to classical `age1…` keys, which the share dialog says is not
  protected against a future quantum computer.

## Sharing and rotation

This diagram shows a shared vault's recipients file before and after a
member is removed.

![Removing a member](images/diagrams/security/8-remove-member.svg)

<!-- diagram 8-remove-member
```mermaid
flowchart LR
  before["team.keys.age<br/&gt;to Alice, Bob, Carol"]:::file
  rekey["New key file and<br/&gt;repository key"]:::key
  after["team.keys.age<br/&gt;to Alice, Bob"]:::file
  vault[("team.kdbx.tsmx<br/&gt;re-keyed")]:::vault
  mark["Entries marked<br/&gt;rotate, due today"]:::file
  before -- remove Carol --&gt; rekey
  rekey --&gt; after
  rekey --&gt; vault
  vault -. offered .-&gt; mark
```
-->

**Adding a member** writes the recipients file for one more recipient; the
vault and its keys stay. **Removing a member** makes a new key file (and a
new repository key when outer encrypted), re-keys the vault and writes the
recipients file in the same commit. What the removed member saw stays
with them, and old recipients files in the history still open old
versions until the history is cut, so the app offers to mark the vault's
entries for rotation: the tag `rotate`, expiring today, which the health
report lists. (`core/shared_vault.dart`, `ui/state/session_state.dart`.)

**Shares** are `tsm.share` documents in an `age` file: to members' hybrid keys,
to a passphrase (`age`'s scrypt, work factor 18), or to classical keys alone.
Encryption to a member's public key says nothing of who wrote a share: anyone
holding that public key could write one naming any sender. So a share is signed
by its sender's member signing key (Ed25519 and ML-DSA-65, derived from the
member key's seed, `tsm-share-v2` over its body: the sender, the member ids it
is written to, the signing key and the entries). The published key file names
the signing key's id, and the fingerprint people compare covers the public key
and that id, so the comparison binds both. The receiving app checks the
signature against the signing key it recorded for the member the share names:
verified; passed on (signed by the member, written to someone else); not signed
(a QR code, which a signature does not fit, or a share of format version 1),
said as such; a member recorded without a signing key, said as such; signed by
another key or not verifying, refused and not imported, also by the session. The
`to` list makes a share passed on visible; it does not stop a member from
passing one on. An inbox package expires after 30 days; a relay server gives a
mailbox's items only to a client that answers a challenge encrypted to the
member key. The challenge's text names the relay as the client reached it
(`tsm-relay-proof-v1 <relay> <recipient> <token>`). The client sends the token
back only to that relay, so a relay that passes on another relay's challenge
gets nothing it could use there. A token opens the mailbox for one request
within 5 minutes. The relay counts challenges per asking address, so a stranger
who knows a member's key cannot use up the member's. One sender (an instance
token, in open mode an address) leaves at most 50 items or 10 MB in a mailbox,
so it cannot fill it for the others. An imported share sets none of the
product's own fields: a `tsm.*` or overlay field a sender put in (other than the
entry's type and `tsm.key`, which shares carry) is kept as `(imported) <name>`,
as every importer keeps it. A passphrase share's scrypt work factor is at most
20 (1 GiB) on reading. (`core/share.dart`, `core/server_relay.dart`,
`tom_secrets_relay/lib/src/mailbox.dart`.)

**Rotation with a migration period.** A rotation of a vault's keys, a
repository key, a member key or a shared vault's keys is recorded in
`.tom-secrets/rotations` (the primary's, or the shared vault's): kind,
target, old and new key id, start, switch, end, who started it and which
devices are still pending. The record is also a lock: a second rotation of
the same key is refused, naming the first.

This diagram shows a guided rotation's timeline.

![A guided rotation](images/diagrams/security/9-rotation.svg)

<!-- diagram 9-rotation
```mermaid
flowchart LR
  prep["Prepare:<br/&gt;next keys in the primary"]:::step
  take["Each device takes them<br/&gt;at its next sync"]:::step
  sw["Switch:<br/&gt;vaults re-keyed<br/&gt;(two slots for a repository key)"]:::step
  mig["Migration period<br/&gt;(14 days)"]:::step
  fin["Finish:<br/&gt;old key dropped,<br/&gt;history cut"]:::step
  prep --&gt; take
  take --&gt; sw
  sw --&gt; mig
  mig --&gt; fin
  cancel["Cancelled:<br/&gt;next keys cleared"]:::step
  prep -. cancel before the switch .-&gt; cancel
```
-->

Prepare writes the next keys beside the current ones; every device takes
them at its next sync and records their ids, so the app lists the devices
still without them. The switch re-keys; a repository key rotated alone
leaves the files with two slots, so a device holding only the old key can
still read (but not write). A device that lacks a vault's new key serves
its last copy read-only (`keyChanged`) until the key arrives. After 14 days
(or "Finish now"), the finish drops the old key, rewrites the files with
one slot, cuts the history and offers the new emergency sheet.
(`core/rotation.dart`, `core/primary.dart`, `service/vault_set.dart`.)

**Key ages.** The app reminds the user from 30 days before a vault's key is
due (24 months for the primary's key file and repository key, 12 for the
other vaults'), and of the approver, link and member key pairs after 24
months, from 14 days before a GitHub token expires, then 7 days and 1 day
before, and daily once due. (`core/device_settings.dart`,
`service/key_expiry.dart`.)

## Memory and process hygiene

- **Secrets stay in bytes.** A resolved value is a `TomSecretsFieldValue`
  over `tom_crypto`'s protected value, zeroed after use; keys held while
  unlocked are protected values, zeroed at the lock. A value sent to a
  client is written into its frame straight from those bytes, never
  through a string, and the frame is zeroed once the socket has flushed it.
  (`core/mapping.dart`, `service/secret_frame.dart`,
  `service/connection.dart`.)
- **No core dumps, no reading of the service's memory.** At start the
  service sets `RLIMIT_CORE` to 0 on Linux and macOS and makes itself not
  dumpable on Linux; on Windows it sets the error mode and a process DACL
  that refuses memory read and write to all but SYSTEM; on macOS it calls
  `ptrace(PT_DENY_ATTACH)`. The macOS app is built with the hardened
  runtime. (`tom_local_service`'s `hardening.dart`, through
  `client/hardening.dart`.)
- **A server requires it.** A server (server mode) on the `production`
  profile refuses to unlock, and stops, while core dumps are on or another
  process of the user could attach (Linux: not dumpable failed and the
  Yama `ptrace_scope` is below 2; macOS: `PT_DENY_ATTACH` failed; Windows:
  the DACL could not be set), naming the fix; a server made production
  later serves nothing from then on. Its memory is locked (`mlockall` of
  the current and future pages as they are touched, since the Dart heap
  moves objects and no single page holds a key) only where the
  memory-lock limit is unlimited (`LimitMEMLOCK=infinity`): a finite limit
  would make a later allocation fail, so it then warns. Swap that is
  neither zram nor on dm-crypt (Windows: the page file unencrypted) is a
  warning: what is written there, a hibernation image included, outlives
  the service, the locked pages included. On the development profiles all
  are warnings. The warnings reach its approvers through its audit and are
  shown beside it on the Pairing screen. What it cannot do: root, or a
  kernel debugger, still reads the memory of any process; a desktop's
  service is held to none of it, since a user's session cannot always
  give it. (`tom_local_service`'s `hardening.dart`, through
  `client/hardening.dart`; `service/service.dart` `hardeningGaps`.)
- **The data directory is the user's alone** (a Windows system install's:
  its service account's, above). It holds the device
  settings container, the service's identity key (`service-identity.json`;
  on Linux without the system install its secret half too), the offline
  cache when it is on, the audit log, the operational log and the agent's
  public keys. It is made mode 0700 (on Windows: the inheritance cut, only
  the user and SYSTEM) by the First run, `tsm pair`, the app and every
  start of the service; at each start the service tightens a looser one
  (group and others lose every bit on the folder and everything in it) and
  logs `data_directory_tightened`, and refuses one another user owns or
  one it cannot tighten (exit code 8, `data_directory`). On Linux and
  macOS it also sets its umask to 077, so every file it writes is 0600.
  (`client/admin/data_directory.dart` over `tom_local_service`'s
  `data_directory.dart`, `client/hardening.dart`,
  `core/first_run.dart`.)
- **Logs without values.** The operational log never holds a value,
  password, key or token; an exception is logged by its type and code,
  never its message; references and identities appear only at the debug
  level. The audit log records each decision with the reference and the
  identity, never the value, each line XChaCha20-Poly1305 under the
  audit-log key, one file per day, kept 90 days (until acknowledged, see
  the audit chain below). (`service/log.dart`, `service/audit.dart`.)
- **The clipboard.** A copied value is cleared after 30 seconds, and only
  while the clipboard still holds it. On macOS it is marked concealed and
  transient, so clipboard managers skip it; on Android it is marked
  sensitive; on iOS it stays on the device. On Windows it is placed with
  the formats `ExcludeClipboardContentFromMonitorProcessing`,
  `CanIncludeInClipboardHistory` (0) and `CanUploadToCloudClipboard` (0),
  so it stays out of the clipboard history (Win+V) and the cloud clipboard,
  and is cleared by the clipboard's sequence number. On Linux it is plain
  text: there is no concealed flag every desktop honours, and a clipboard
  manager may record it. (`desktop/native/clipboard_windows.cpp`,
  `tom_host_ui`'s `TomDesktopClipboardPort`.)
- **Screens.** The desktop app's window is excluded from screen capture on
  macOS and Windows (not possible on Linux); the Android app sets
  `FLAG_SECURE`, and the iOS app covers its screen when it leaves the
  foreground.
- **Client libraries.** Every client's value type prints as
  `SecretValue(<ref>: ***)` and is overwritten when closed (the C client
  wipes its buffers when a value is freed).

## Copies on the disk

The vaults are kept in memory only by default: the device setting
`offlineCache` is off. A service fetches every vault at its unlock and
holds the files (encrypted as stored) while it stays unlocked; through an
outage it serves the copies held, and an edit then waits in memory and is
written when GitHub answers. A lock or a stop drops them, with any edit
still waiting. The next unlock, with the master password, the PIN or the
biometric, fetches the primary again: without GitHub it is refused with
`offline` (or `token_expired`), reason `no_copy`, and the app asks to
unlock again once GitHub answers. Nothing of a vault is then on the disk to
be copied, stolen with the laptop, or kept past a rotation: an old copy
opens with the old keys, so a copy that outlives a rotation undoes part of
it. Device settings without the marker `memoryOnlyApplied` are brought to
this default once, at an unlock: the service turns the cache off,
overwrites and deletes its files, reports `offlineCacheRemoved` in its
status, and the app says so. (`core/offline_cache.dart`,
`service/service.dart`, `service/vault_set.dart`.)

Turning the offline cache on (Settings) keeps the last fetched file of
each `github:` vault in the data directory, encrypted as stored, so the
service starts without GitHub. With the disk and the master password (and
the key file, which the keychain holds) such a copy opens anywhere.
Turning it off overwrites every file with zeros, flushes and deletes it;
where the file system keeps old blocks elsewhere (copy-on-write, an SSD)
the overwrite cannot reach them, and those blocks stay encrypted as
stored.

The other places a vault's content reaches the disk, each needed for what
it does:

| Copy | Why | Protection |
| --- | --- | --- |
| `file:` vaults | the user keeps the vault as a file | encrypted as stored; written through a `.tmp` file renamed over it |
| the macOS AutoFill snapshot | AutoFill fills while the app is closed | AES-256-GCM under a key made for each unlock, the key behind Touch ID; deleted when AutoFill is turned off |
| the passkey pending file | a passkey made in the AutoFill provider waits for the app | sealed under the pending key; cleared at the app's next sync |
| `tsm run --map` | a command reads its secrets from its environment | nothing reaches the disk; the value is in the command's environment, which every process of the same user reads while it runs and every child inherits (the threat model's residual risks) |
| `tsm run --pipe` | a command reads a value once by name (Linux, macOS) | a named pipe, mode 600 in the 700 directory of `--file`; removed as soon as the command opens it, then the value is written into the pipe: nobody opens it a second time, and a program that opened it first leaves the command without it, so it fails visibly; removed with the directory when the command ends unread |
| `tsm run --file` | a command reads a key file | mode 600 in a 700 directory (on Linux in `/dev/shm`, memory), overwritten and deleted when the command ends; SIGINT, SIGTERM and SIGHUP are passed to the command, so `tsm` outlives it and cleans up; a folder a `tsm` killed with SIGKILL left is removed by the next `tsm run`, which finds its owner gone. The file has a path because the command opens it by name. |
| an attachment sent to the share sheet (phone) | the system shares a file | the app's temporary folder, deleted after |
| exports, and import files the user chose | the user asked for the file | the export warns that CSV and JSON are plain text; the Import screen offers to delete the file |

The app's editing copies (`vaultFile`) and a vault opened for editing only
are held in memory.

## A tsm server and realms

protocol.md 4.8 and 6.15 to 6.33 describe them. A tsm server keeps the
vaults of its clients' realms (its store, its owner's administration,
invitations, the reach modes R1 to R5, `local`, `object`, `github` and
`path` storage, GitHub realms adopted with parallel access, the head log,
the realm's audit and the devices' subscriptions, mirrors and backups),
and a device holds several primaries as realms, each bound by its realm
uid. This part says what each protects against and what it does not, so
the code is held to it.

### Realms on one device

Each further realm runs as an engine of its own inside the service
(protocol.md 6.15): its own data directory `<data>/realms/<name>/`, device
settings container, trust material (approver key, slot key, approval-link
keys), audit chain, security profile and keychain names
(`tsm.realm.<uid>.<handle>`, by its local name until its uid is known).
The realms share the process, the endpoints and the device's identity
key, nothing else.

- **Nothing crosses realms.** A reference is resolved only in the stores
  of the realm it names, and decided only by that realm's grants. A grant,
  approval record or key file signed in one realm is checked against that
  realm's approvers: copied into another realm's primary it is signed by
  keys that realm never recorded and does not count. Two realms holding
  the same store and key names answer each its own.
- **The realm uid binds what is signed.** A primary made by a First run,
  `realm.create` or an invitation carries a uid in its meta (`tsm.realm`), which
  a merge never changes or drops; each device records it once in its trust
  material (from the primary, or from the pairing or enrollment that set it up,
  so a server that never opens the primary has it too). Every realm-bound object
  (grants, revocations, approval records, key changes, device changes, waiting
  requests, key files, profiles, audit heads, group key files, enrollment
  policies) is signed over its realm's uid, and the approval link's handshake
  hashes it: an object or a link of one realm fails in another even under the
  same key. A primary without a uid is signed without one, and an object signed
  so fails in a realm with a uid. Shares, enrollment requests, group member
  statements, release statements and the store's objects carry no uid: they are
  checked against keys outside the realm (a person's member key, a machine not
  in the realm yet, the approvers a function pins, a release key the realm-bound
  group key file lists, a tsm server that never learns the uid).
- **Unlocked one by one, locked together.** Each realm has its own master
  password, its own unlock and its own quick unlock; a realm left locked
  is not served while another is. The default realm's lock timer and every
  lock (`lock`, the screen lock, "Lock completely", a stop) lock every
  realm.
- **The profile is per realm.** A development profile set by one realm's
  approvers relaxes nothing in another realm.
- **What crosses the process.** A request naming one realm is answered by
  that realm's engine, its frames written from bytes into the client's
  connection as for the default realm. A `getMany` naming several realms
  is the exception: each realm's part is answered inside the service and
  the values pass through the default realm's session decoded, as
  strings the process cannot wipe, before the merged answer is written.
  A program that wants each value wiped asks one realm per request.

### A server-mode host's read-only access

A server in server mode holds no approver key of a realm whose vaults it
serves: before an approver writes a `tsm:` vault into the server's key file
it lists the server in that vault's device list by its slot key (role
`server`, access `read`), signed as the client's admin, and the key file
names the vault with the server's identity key and no realm key
(protocol.md 6.10, 6.11, 6.17 step 2). A group's active members are listed
the same way. It authenticates by naming its slot key's
id; the server signs nothing for it and answers the session token sealed to
that slot key, so only the host holding the key's secret gets a session. The
session reads the vaults whose lists name the host, whatever their access
says, and writes none: the service refuses a save of such a vault before
anything is sent. A token answered in the clear to a slot key's request is
refused, as it shows the server did not check who asked. Taking the host
out of a vault's list ends its session at its next request: its approvers do
so when the vault leaves its key file, when it is revoked or found
compromised, and for a group member when it is removed. A key file
that still holds the realm keys of its `tsm:` vaults keeps them until an
approver writes it again; the server's status names them (`realm_key`).

What it does not give: the host still holds every value of those vaults
once read, as any server does (root on the host reads them, protocol.md
6.11); the slot key only keeps a compromised host from writing the vaults
or reading the realm's others.

### What the head log proves

The head log turns a fork into evidence. What it proves and what it does
not:

- **It proves** that every head a device verified is in one append-only
  log the server signed: a tree head is signed by the server's pinned
  identity key, and its consistency proof shows that the tree a device
  verified before is a prefix of the new one. A server that showed two
  devices different heads must either keep two logs, whose tree heads
  disagree once the devices compare them (same size and another root, or
  no consistency proof between them), or put both heads into one log,
  where two signed heads of one version with different blobs meet. A
  server that rewrote its log cannot prove consistency with a tree head a
  device verified before; one that shrank it shows a smaller tree.
- **The signatures make it evidence**: the tree heads are signed by the
  server, the heads by the devices' realm keys, so the conflicting pair
  shows that the server, not a device, told two stories.
- **It does not prove** that a device saw every write: a server can still
  withhold a write from everyone, or stop answering. A fork is found only
  when the devices meet: over the approval link, or when one device hands
  its heads to the server and another fetches the log. Devices that never
  link and never share the server's log cannot find it; the window is as
  long as they stay apart.
- **What a device does then:** it stops writing the vault (every vault of
  the realm when the tree heads disagree), keeps serving the copy it
  verified last, tells its app and its linked devices, and records it in
  its audit. Only its user ends it, by keeping one head, which is written
  over every other as a new version.
- **What it keeps:** the last tree head verified, the heads seen and the
  split views, per realm, in `store-heads.json` in its data directory. It
  holds no secret (vault paths, versions, blobs and signatures).

### What the realm's audit and the subscriptions give

A server of one's own knows who read a vault and tells the devices of a
change at once (protocol.md 6.17):

- **Who read what:** every head read, blob fetch, write, removal, list
  change and refusal of a realm is recorded with the device and its key
  id, the vault, the version, the time and the source address, never a
  blob. The records are a hash chain whose head the server signs with
  its identity key; the client admins' devices receive them on their
  subscriptions, check the chain and the signature, keep them in
  `store-audit/` in their data directory and acknowledge them. The server
  keeps a record until every client admin acknowledged it.
- **What the client admin is told:** its apps compute alerts from it, as
  for a host's shipped audit (protocol.md 7.8): a device that was listed
  and is now refused (a revoked or compromised device trying again), a
  device fetching a vault it never fetched before, more distinct vaults
  fetched in 10 minutes than the limit, and a burst of refusals. A batch
  that does not check (a gap, a reordered or changed record, a head not
  signed by the pinned key) is refused and raises `audit_broken`.
- **What it does not prove:** the server writes the records. A server
  that lies from the start, or omits a fetch, is not caught by the chain;
  the chain proves that what a device received was not changed later and
  that nothing it received went missing, and the head log (above) proves
  what was written. A device that never reaches the server's audit (no
  client admin online) only lags.
- **A revocation reaches every online device at once:** when a device
  list drops a device, the server closes that device's subscriptions
  (code 4401) and refuses its sessions; its later tries are refused and
  recorded, and its approvers are alerted.
- **Outside writes to an adopted repository** in server-only mode reach
  every client admin's device as `store_alert` `outside_write` within the
  watch interval (`store.watchSeconds`), named in `tsm status`: a device
  still holding a GitHub token writes past the server, and its token is
  what the user revokes.
- **A subscription carries no secret:** it pushes heads, list changes and
  alerts; the device fetches as before, with every check. Losing it costs
  only time: the device refreshes as before.

### The tenant key service

A tsm server also keeps a client's own key-encryption keys for programs of
other products (protocol.md 6.33): Tom UAM wraps a tenant's token-signing
keys a second time with a key the tenant holds there.

- **Held by the server, not end to end.** Unlike a realm's vaults, which
  the server cannot open, these keys are held by the server as a key
  service holds keys: sealed in its secret store under a key derived from
  its identity key (with K4, wrapped by a KMS), used in its memory for each
  request. Whoever controls the running server can use them; a copy of its
  database without the identity key opens none. A tenant that runs its own
  server (setups S3, S4) holds them itself.
- **Who may use a key:** a principal proving a workload identity the tenant
  trusts, an OIDC identity token checked against the issuer's discovery
  document and key set (issuer, subject and audience as the tenant
  configured them) or an AWS identity proof naming the server; no stored
  credential. Then only the operations a grant on that key names
  (`encrypt`, `decrypt`, `read`, `rotate`, `import`); never deletion, the
  key material or a list of keys. Trusts and grants are changed only by
  the tenant's admin devices as signed requests; a revoked grant or a
  disabled key holds from the next request.
- **A key cannot be lost, only revoked:** disabling is the tenant's undo;
  deletion needs the path named again and leaves a tombstone, so a caller
  is told `key_deleted` rather than "not found".
- **Import without the key in clear:** a key a program brings travels
  wrapped for the vault's RSA-3072 import key (CKM_RSA_AES_KEY_WRAP); it
  is pending until its importer confirms it, and gone after an hour
  without.
- **Every use is told:** each request and refusal is in the realm's audit
  with the principal, the key, the version and the caller's request id, so
  the tenant matches it to the caller's own log; never key material.
- **What it does not stop:** an issuer the tenant trusts can mint tokens
  for its subject; the trust names the subject and audience exactly. A
  compromised server (or its operator, in S1 and S2) can use the keys it
  serves.

(`relay/store/key_service.dart`.)

### What a server vault's mirror exposes

A vault on a server may be mirrored to a GitHub repository (protocol.md
6.17) so it survives the server:

- **On GitHub:** the same encrypted file a `github:` vault keeps there,
  its size and when it changed (one commit per version, without history),
  and the repository's name, which may say what it holds. GitHub's and
  the repository's access control decide who reads it; nobody without the
  vault's keys opens it.
- **Not on GitHub:** the server's head log, its device lists and its
  audit; the mirror is no part of the split-view protection.
- **A mirror cannot roll a device back:** it is served only while the
  server cannot be reached, only when newer than the head the device
  verified last, and never older than the version the device has seen
  (protocol.md 6.8); it is read-only, so nothing a forged mirror holds is
  written back. Whoever can write the repository can still show a device
  a newer, forged file only with the vault's keys, which a mirror does not
  give.
- **A restore** writes the mirror's version to the server as a new
  version and begins the head log again: the history the old log proved
  is not carried over. A restore onto another server (the old one and
  its keys lost) trusts the new server only by the words the user
  compared, as for any new server vault, and never takes a mirror older
  than the version the device has seen.

### Realms on a device

A device may hold several primaries, each a **realm** with its own master
password, keys, grants, approvals, approval links, audit and security
profile: a person's own vaults, a family's, an employer's. The isolation
between them:

- **Separate keys.** In each realm the device makes its own approver,
  slot and link keys. An approver of one realm is nobody in another: its
  grants, revocations and device changes do not verify there.
- **Separate signatures.** A realm with a uid writes it into the signed
  bytes of every grant, revocation, approval record,
  key file and statement of that realm. An object copied from one realm
  into another's primary does not verify, even when one device signed
  both.
- **Separate decisions.** A request is decided only by the grants of the
  realm its reference names; a key reference is looked up only in that
  realm. A program granted a secret of `acme` gets nothing of `family`.
- **Separate unlocks.** Each realm opens with its own master password;
  one owner's password opens nothing of another's.
- **Separate devices.** A device joins each realm by its own pairing:
  each realm's owners decide about it on their own, its record is in that
  realm's primary alone, and a revocation or "This device was compromised"
  in one realm takes it out of that realm only. A realm's approvers reach
  only that realm's engine: they cannot read or change another realm's
  device settings, grants or vaults on the device. Leaving a realm deletes
  its keys here and asks its approvers to revoke the record.
- **Separate clients.** A device paired (or invited) into realms of
  different clients of one tsm server has a key of its own in each realm:
  the server sees unrelated device keys and links each to its own client
  only. A revocation in a server realm takes the device's keys out of the
  realm's device lists at once.
- **What is shared:** the device itself (its service, its identity key,
  the user's account). Whoever controls the device while it is unlocked
  controls every realm open on it, as for one primary; a realm's owner
  who must not trust the other owners' devices does not join realms on
  them. The settings that are not per realm (the identity key, the remote
  admin, the bootstrap, the app's preferences) are changed only by the
  device's own user.

### A tsm server

A **tsm server** keeps the vaults of its **clients** (a person, a family,
a team, a company), each client's **realms** in storage of their own: a
directory the server makes, or a GitHub repository the server reaches
with a token of its own. Its **owner** runs it and administers the
clients with an **owner key**.

**What the server sees:** ciphertext (the vault files, encrypted as
stored), and its own metadata per client: ids and names, sizes, times,
which device fetched and wrote what, the device lists' public keys.

**What the server can do:**

- **withhold** a write or a vault, or **delay** it: devices serve the
  copy they hold, and a device that writes finds it cannot;
- **fork**: show two devices different heads of one vault. This is
  detected, not prevented: every device signs the heads it takes, the
  server logs every head in an append-only Merkle log whose tree heads it
  signs, devices check the log's consistency and their heads' inclusion
  at every fetch and exchange heads over the approval link. A conflict
  raises the `split_view` alert, and the device writes nothing more to
  that vault until its user chose a head;
- **refuse** service, or lose the files: the devices keep their copies,
  and the realm moves to another storage.

**What the server cannot do:**

- **read** a vault: it never holds a realm's keys or master password;
- **forge** a write: every write is signed by a listed device's approver
  key in that realm, and its devices verify it against the device lists
  their own admins signed;
- **roll back** a vault: a write must be a fast-forward with a version
  above the head's, the version sits inside the encrypted file, and a
  device compares the two and keeps the highest it has seen;
- **show one client's data to another:** every request names its
  client, the signer or session is checked against that client before
  anything is read, storage paths are made by the server from checked ids,
  and a request for another client's realm is the same `not_found` as for
  none. Separate storage per realm means a mistake in one path cannot
  reach another client's files.

**Client admins and device lists.** A client's admins are devices,
listed with their approver keys in the client's admin list
(`tsm-store-admins-v1`); the first is admitted by an invitation, and only a
current admin changes the list, which never becomes empty. They sign each
vault's device list (`tsm-store-devices-v1`): the devices that may read
or write it, each by its keys. A device opens a session by signing the
server's single-use challenge (60 seconds) with a key a list names; a
server-mode host listed by its slot key alone gets a read-only session
whose token is sealed to that key (above). The server enforces the lists
on every request, and a device verifies them at every head it takes:
signed by an admin of the admin list, never older than the list it saw
last, naming the writer of the head. Revoking a device is a new list
without it: its sessions and subscriptions end at once.

**A shared vault on a tsm server** is shared within one client: its
members are devices of that client. The vault has a key of its own on the
server, listed in its device list alone and carried to the members in its
recipients file (encrypted to their member keys); a member never receives
the realm key of the creator's other vaults. Its recipients file and inbox
packages lie beside it (`<vault>.beside/`) under the same device list, so
whoever may write the vault may write them, and nobody else. A client
admin reads every vault of its client (it fetches the recipients file of a
vault shared with it that way), but only a member key opens what it holds.
A member removed is re-keyed out: the vault and its recipients file are
written under a new key file the removed member cannot open, and the vault
gets a new key of its own on the server. The member removing someone writes
the vault and its recipients file with the old key, then, as a client
admin, replaces the old key by the new one in the vault's device list, so
the removed member's old key is refused for the vault and the files beside
it from its next request; a rotation of the vault's keys does the same.
The other members' devices, whose old key the server now refuses, read the
new recipients file as client admins and take the new key up from it.

**The owner's power.** The owner key admits, changes, suspends and
removes clients, sets their policies, and makes and revokes invitations;
it sees sizes and times per client. It cannot read a vault, sign a device
list or a write, or admit a device into a realm's lists: only the
client's own admins sign those. A stolen owner key can therefore deny
service (suspend or remove a client, refuse its realms) and admit a new
client, but not reach an existing client's secrets. Suspending and
removing are logged and shown to the client's admins.

**Invitations.** A client's first device is admitted by an invitation
the owner makes: a **link** with a 128-bit secret and the server's
identity key fingerprint, and a separate **verification code** (8 digits
or 4 words) sent another way. The device runs SPAKE2 with ML-KEM-768
over both, as pairing does, and the server proves its identity key
inside the channel:

- the link alone gives nothing: the code is missing, five wrong codes
  burn the invitation, and an 8-digit code leaves five guesses in about
  100 million;
- the code alone gives nothing: the link secret's 128 bits are missing;
- a server that is not the one in the link cannot sign under its
  fingerprint, and the device stops;
- a link and code both stolen and used first admit the thief's device:
  the owner sees which device used the invitation (its name, platform,
  time and address) and the client's admins see it in their admin list,
  so it is revoked; the thief holds an empty client, and no secret the
  client's own devices did not put there.

What each part protects, and what the server keeps:

| Part | Travels | Protects against | Kept by the server |
| --- | --- | --- | --- |
| The link secret (128 bits) | in the link, e.g. by e-mail | someone who learns the code (overheard, guessed): without the secret the code opens nothing | nothing |
| The verification code (26 bits, 8 digits or 4 words) | by another channel: a call, a text message, in person | someone who reads the e-mail or the link: five wrong codes burn the invitation, and nothing on the wire lets a guess be checked offline | nothing |
| The fingerprint in the link | in the link | a server that is not the owner's (a DNS or TLS failure, an impostor): the device stops before it sends anything, and again if the server cannot sign the handshake under that key | its identity key, as always |
| SPAKE2's `w` (from secret and code) | never | lets the server check a code without holding it | sealed under a key derived from its identity key until the invitation ends, then deleted |

The server never learns anything that lets it act as the device: the
device's approver and slot keys are made on the device after the
handshake and only their public halves are sent; their secret halves stay
inside the realm's primary, under the master password chosen on the
device. Every invitation made, used, burnt, revoked or expired, and every
wrong code with the address it came from, is written to the server's
audit log, and an address may open at most ten redemptions an hour.

**Parallel access.** A realm adopted from GitHub stays reachable directly
until it is made **server-only**. While devices still write the
repository with their own tokens, the server cannot enforce its device
lists, audit their fetches, sign or log their writes or keep their
tokens out of a stolen device: on that path the protection is the
GitHub one described above. Both paths keep the version and fast-forward
rules, so neither rolls the other back: a write through the server goes
only on the file that is its previous blob (GitHub refuses the commit
otherwise), and a device's own write is checked by the version it finds.
The service marks a store served through such a realm `parallelAccess`
and `tsm status` says "parallel access", so the user knows the server's
guarantees cover only its own path. Server-only mode removes the
repository's tokens from the primary and the client admin's keychain,
names the devices whose own GitHub access the user revokes on GitHub (the
server cannot revoke another's fine-grained token), routes every device
through the server, and marks any commit the server did not make after
it was switched on (`outside_write`), keeping the outside writes it saw
for the client's admins; the push of that alert to their devices comes
with the subscription (protocol.md 6.17). An adopted realm's record in the
primary holds its realm key: whoever opens the primary opens the realm on
the server, as whoever opens it opens the vaults it lists.

**What remains:**

- the server's metadata, as for GitHub and a relay: who has how many
  vaults of what size, and when which device wrote;
- a server that withholds forever: the devices keep working on their
  copies, but writes do not reach the others until the realm moves;
- a device of the realm that is compromised while unlocked: it signs
  writes and heads as that device until its admins revoke it.

### Deployment setups compared

A tsm server runs where its owner chooses (protocol.md 6.22 to 6.26),
and every choice keeps the same trust: devices pin the server's identity
key and are admitted by an invitation's link and code, vaults stay
encrypted with keys only the client's devices hold. What the choice
changes is who sees metadata, who holds ciphertext, and who can stop the
service. No option below gives anyone a vault's content.

**Where the server runs:**

| Setup | Exposes what, to whom | Who can deny service |
| --- | --- | --- |
| S1 operator-run, internet-facing | the operator: every client's metadata (ids, names, sizes, times, which device wrote) and ciphertext; the hosting provider: the machine's disk and traffic volumes; anyone on the internet: that the server exists | the operator, the hosting provider, the network (and a denial-of-service attack the relay's blocks limit) |
| S2 operator-run in a public cloud | as S1, and the cloud provider: the disks, buckets and logs of the account | the operator, the cloud provider, the network |
| S3 client-run in the client's cloud | the client's own administrators and its cloud provider; no operator | the client's administrators, the cloud provider |
| S4 client-run on premises, not reachable | the client's administrators only | the client's administrators and network |
| S5 operator's server at the client | the operator (remote management: metadata, what the server logs) and the client's administrators (the machine, its disks and network) | the operator, the client's administrators |

**How devices reach it:**

| Reach | Exposes what, to whom | Who can deny service |
| --- | --- | --- |
| R1 direct HTTPS | the network path: the server's address, connection times and volumes (TLS hides the rest); the CA system issues the certificate, but a forged certificate fails at the identity key | the network path, the server's host |
| R2 VPN or LAN | the VPN or LAN operator: addresses, times, volumes | the VPN's or LAN's operator |
| R3 tunnel through a relay | the relay operator: which server id, when, how much, the devices' addresses; never a client, a realm or content (end to end to the server link key); run the relay yourself to keep an operator out | the relay operator, the server's outbound access |
| R4 third-party tunnel | the tunnel provider (Cloudflare, Tailscale): the server's address, the devices' addresses, times, volumes; content is end to end encrypted to the server link key, though the provider terminates TLS | the tunnel provider |
| R5 offline admission by files | whoever carries the files: that a device was admitted to a server; the files are sealed and the proof needs the code, so they admit nothing | whoever carries (or loses) the files; the device reaches the server later by R1 to R4 |

Through R3 and R4 the server carries each stream's plaintext to its own
listener on the loopback address. Such a request is never taken as one
from this host: `owner.loopbackOnly` refuses an owner request that came
through a stream, since a device outside sent it (the relay records each
stream's connection, `relay_state.dart` `carryStream`). Behind a tunnel
provider every device arrives from the provider's connector: name it in
`relay.trustedProxies`, so that the count of `/v1/e2e` connections per
address and the blocks take the device its `X-Forwarded-For` names, not
the connector. The requests inside the streams all reach the listener
from the loopback address and share its per-address limits, as R3's do.
Under R4
the device takes the server link key from `GET /v1/server-key` through
the provider and uses it only when it verifies under the identity key the
link or its pin names (`tunnel_proxy.dart`, `openE2e`), so a provider
that answers another key opens nothing.

**Where the vaults are stored:**

| Storage | Exposes what, to whom | Who can deny service |
| --- | --- | --- |
| `local` | the server's administrators and its disk's provider: ciphertext, records, sizes, times | the server's administrators |
| `object` | the cloud provider and anyone the bucket policy lets in (it should name the server's identity alone): ciphertext and records | the cloud provider, the account's administrators |
| `github` | GitHub and the repository's collaborators: ciphertext, commits with times and sizes; while parallel access is on, also the devices' own tokens | GitHub, the repository's administrators, the server's token expiring |
| `path` (a NAS) | the NAS's administrators and anyone with the share: ciphertext and records | the NAS's administrators |

**What the cloud provider sees in `object` storage.** The bucket holds, per
realm under `clients/<client>/realms/<realm>/`, the vault files as the
devices encrypted them (`blobs/<sha256>`) and each vault's index
(`index/<vault>.json`): its kept versions' write records, which name the
blob hashes, sizes, version numbers, the writing device's id, the times
and the devices' signatures. So the provider, and anyone the bucket policy
or the account lets in, sees the client and realm ids and vault paths (in
the keys), how many vaults there are, how large they are, when and by
which device each was written, and the request log (the server's address,
times, volumes). It sees no secret, no key and no entry name: nothing in
the bucket opens a vault. It can deny service (delete or withhold
objects) and roll a vault back to a version it kept; the devices notice a
rollback by the version they last saw (rollback protection) and the
server's own write records, and versioning lets the owner bring an
overwritten object back. The server's own state (its keys, realm table,
device lists and secret store with the bucket's access keys) never goes
into the bucket: its keys stay in its storage directory, the rest in its
database. Whoever runs a database several instances share (MariaDB or
PostgreSQL, protocol.md 6.24) sees the client ids, names, policies and
admin lists, the realm records, device lists and invitations (ids, keys'
public halves, times), never a secret: the secret store's entries are
sealed under a key derived from the identity key. A writer to that
database can deny service or change the tenancy (a client's policy, its
admin list, a vault's device list) as the server itself could: give the
server's instances alone access to it, as to its storage directory.
With `credentials: role` no access key is kept at all, and neither with
`credentials: gcp`: the server asks the metadata server for a short-lived
OAuth token of the service account it runs as (cached until a minute before
it expires), so whoever reads its storage directory, database or memory
dump finds no lasting credential of the bucket, only a token that ends
within the hour. The bucket policy (on Google Cloud the bucket's IAM
binding, uniform bucket-level access) should name the server's identity
alone; any process on the same instance or pod that reaches the metadata
server gets the same token, so the server's instance runs nothing else.

**Backups:**

| Backup | Exposes what, to whom | Who can deny a restore |
| --- | --- | --- |
| B1 pull over the VPN into a private repository | the pulling machine, the repository's host (GitHub) and collaborators: the export, client names included | the repository's host, whoever can delete it |
| B2 snapshots and bucket versioning, a copy elsewhere | the cloud provider (both accounts or regions): the export, client names included | the cloud provider; a copy in another account survives the first account's loss |
| B3 sealed to the owner's backup keys | nothing but a size and a time, wherever it lies; the backup key on the owner's emergency sheet opens it | the place it lies (keep two), and losing the emergency sheet |
| B4 the per-realm GitHub mirror | GitHub: one realm's ciphertext and commits | GitHub |
| B5 into the client's storage only (S5) | the client's administrators; with an optional B3 copy the operator holds only a sealed file | the client's administrators |

**Who holds the owner key:**

| Owner key | Exposes what, to whom | Who can deny service |
| --- | --- | --- |
| K1 the operator | the operator administers clients and sees metadata; never content | the operator (suspends or removes clients) |
| K2 the client | the client administers its own server | the client |
| K3 both, M of N | no single holder can admit or remove a client or change the policies; each sees the proposals | any group of holders reaching the threshold; a holder refusing to sign blocks changes, not service |
| K4 wrapped by a cloud KMS | the cloud provider and whoever administers the KMS key or the server's cloud identity can use the keys; a copied server cannot start elsewhere | the cloud provider, the KMS key's administrators |

**What K3 protects against.** With the owner as several owner keys and a
threshold (2 of {operator, client} in S5), one stolen owner key, or one
holder acting alone, can read the owner's views but changes nothing: every
change (admitting, changing, suspending or removing a client, an
invitation, a path mapping, the owner set itself) waits as a proposal
every holder reads (what it does, who proposed it, who signed) until the
threshold signs it, and is dropped after 7 days. The proposal is kept on
the server; a signature covers the server's identity, the request and its
nonce and time, so it cannot be replayed or carried to another server. It
does not protect against the threshold of holders agreeing, against
someone who controls the server's host (it holds the tenancy files), or
against a holder who refuses to sign (changes stop, service goes on).
Changing the set needs the old threshold, and drops every waiting
proposal.

**What K4 protects against.** With `keys.kms`, the identity key's, the
owner key's and the server link key's secrets lie on disk only sealed
under data keys the cloud's KMS wraps (AWS KMS, Google Cloud KMS, Azure
Key Vault), bound to each file's purpose. A copy of the server's storage
(a stolen disk or snapshot, a backup, the volume attached to another
account) holds no usable key: it cannot start, impersonate the server to
devices, or sign as the owner, because the KMS refuses any identity but
the one its key policy names, and the refusal and every unwrap are in the
cloud's audit log. While it runs the secrets are in the server's memory,
protected by the service's process hardening (no core dumps, no debugger,
memory locked where allowed); someone with root on the running host, the
cloud identity, or the KMS key's administration can still use them, and
the cloud provider is trusted with the KMS key.

**What the relay of a tunnel sees (R3).** The relay joins devices to
the server's registered WebSocket and carries bytes. It learns the server
id (the identity key's fingerprint, public anyway), when each device
connects and from which address, and how many bytes pass each way. It
does not learn the client, the realm, the vault or any content: every
stream is end to end encrypted to the server link key, a key the server's
identity key signed, which the device checks before it sends anything.
What the relay could try and what stops it:

- **Read or change the traffic:** the Noise handshake (NK, every
  Diffie-Hellman paired with ML-KEM-768) gives keys only the device and
  the server hold; a changed byte fails the stream.
- **Pose as the server:** it would need a link key statement the server's
  identity key signed, and the server's answer in the handshake names the
  server; the device compares both with the fingerprint it pinned from
  the invitation link.
- **Register as the server:** a registration is signed by the identity
  key for this relay's address within 5 minutes, and needs one of the
  relay's instance tokens.
- **Stop the service:** it can refuse or drop the tunnel, as any network
  path can. Running the relay package yourself keeps the operator out.

**Offline admission (R5).** The request file is sealed to the server
link key, so only the server opens it; its proof is an HMAC under a key
from the link secret and the code, so a carrier who copies it cannot
change it, and a request with a wrong code counts toward the five tries.
The device's new keys wait on the device sealed under a key only the link
and the code give, until the answer comes back. The answer is sealed to
the device's slot key and signed by the server's identity key, which the
device checks against the key the invitation file named under the link's
fingerprint; a forged or changed answer is refused. Files expire with the
invitation, and a used invitation refuses a second import.

No backup holds a vault key, a master password, a GitHub realm's token or
the server's or owner's secret key, so a stolen backup is ciphertext with
(except B3) its metadata. The owner key, whoever holds it, admits and
removes clients and sees metadata; it never reads a vault, signs a device
list or writes into a realm.

### Workload machines compared

The machines that use secrets (protocol.md 6.27 to 6.32) are enrolled,
grouped, fed and updated in several ways. Each row says what an attacker
in one of five positions gets: **root** on a node or machine of the
workload, the **cloud admin** of the account it runs in, a **reader of
the deploy configuration** (the CI variables, the manifests, the
template), a **compromised gateway** (a gateway member taken over) and a
**stolen release key**. "Its secrets" means the secrets the grants give
that machine or workload; no row gives a vault key or another group's
secrets.

**Enrollment:**

| Mode | Root on the machine | Cloud admin | Reader of the deploy configuration | Notes |
| --- | --- | --- | --- | --- |
| E1 pairing over SSH | its secrets, from then on | nothing by enrollment | nothing: no secret in it | a person is there each time |
| E2 files over SSH | its secrets, from then on | nothing by enrollment | nothing | the files are sealed; carrying them admits nobody |
| E3 enrollment token | its secrets | nothing by enrollment | one enrollment within the token's hour, if used first; the approver sees the second request and the token is spent | never for replaced images |
| E4 platform identity | its secrets | can start a machine with a matching identity and enroll it into the group (the policy trusts the account) | nothing: identity is not configuration | narrow the policy to roles, namespaces and clusters; members stay visible to the approvers |

**Kubernetes:**

| Delivery | Root on a node | Cluster or cloud admin | Reader of the manifests | Notes |
| --- | --- | --- | --- | --- |
| K-A node service | the secrets of every pod scheduled on that node, as they are asked for | can schedule a pod with an allowed service account and image, so pin images by digest or signer | nothing | the kubelet is trusted for pod identity |
| K-B CSI provider | the files mounted into the node's pods | as K-A | nothing | values sit as files in the pod |
| K-C sidecar per pod | that node's pods' secrets | can create a pod with the service account the group's policy trusts, which then enrolls and is served | nothing | separation per pod, one member per pod; no image pin, the policy decides who joins |
| K-D Kubernetes Secrets | every synced Secret on the node's pods, and etcd's copy | every synced Secret, cluster-wide, and its backups | nothing directly; anyone with `get secrets` reads them | tsm's audit ends at the sync |

**Serverless:**

| Delivery | Root on the gateway host | Cloud admin | Reader of the deploy configuration | Compromised gateway | Notes |
| --- | --- | --- | --- | --- | --- |
| L-A derived credentials | — | can assume the function's role | nothing | — | short-lived credentials only |
| L-B network gateway | the gateway's secrets (the union of its functions') | can run code under an allowed function role and call the gateway | nothing: the approver keys it pins are public | every secret its grants give any function, from then on; it cannot forge another group's member statement | per-call audit; revoke the member |
| L-C sealed bundle | — | can decrypt with the KMS key (or grant itself) and read the bundle | the bundle, which only the role's KMS use opens | — | values fixed until the next deploy |
| L-D cloud secret store | — | every synced value | depends on the store's IAM | — | tsm's audit ends at the sync |

**Updates:**

| Option | Root on a member | Cloud admin | Stolen release key | Notes |
| --- | --- | --- | --- | --- |
| state volume | the state, as before | can read the volume (the state is sealed to the device key where the platform offers one) | — | the default |
| sealed state (KMS) | the state | can unwrap it with the instance role | — | only with an E4 policy |
| cattle re-enrolled by policy | its secrets | as E4 | — | old records removed after `staleAfter`; pins and versions from the group file, none at first use |
| release statements | — | — | can bring a program of its scope onto the group's grants, until the key is removed or expires | scope narrowly; every statement taken is audited |
| signer grants | — | — | the signer's key works as a release key for everything it signs | Sigstore entries are public and checked |
| approving by hand | — | — | — | a person per new version, so only where a person answers |
| approving ahead (`tsm grants prepare`) | — | — | — | a person approves the next build's hash before the deploy; only that build is carried |
| grants by identity (a service account, a platform role) | — | can run code under the identity | — | every build under that identity gets the grant; pin an image or a signer to narrow it |
| state migrated with backups (`tsm state rollback`) | the backups too, as the state | as the state volume | — | the backups (`<file>.v<n>.bak`) go at the next start that unlocks |
| TPM seal to a signed PCR policy | — | — | the PCR policy's signing key lets a changed boot chain unseal | the TPM alone protects only against copying the disk |

Which of these each scenario uses, and the steps of its update, are in
[the scenarios' operations](scenarios/operations.md#updating).

**Release keys.** A release key is a secret of the program's pipeline,
not of a person. Whoever holds it can sign a statement that a new build
is the next version of a program its scope names. A member takes it only
for a grant that already exists, pinned to the build before, on its own
platform. The new build then gets what that grant gave, and nothing
else: no new grant, no wider one, no other program. Without the key, a
changed program file asks as before. With it, an attacker who can also
put a file at the program's path (root on the member, or write access to
the program's folder) gets that grant's secrets. Where the user can write
the program's folder, the statement must name the folder's digest as
well, so a library planted beside a signed build is not carried. Keep
the scope as narrow as the deployed paths. Every statement a member
takes is audited as `release`, and the approvers' alerts see the new
hash as a first use. Removing the key from the group stops all its
statements at the members' next refresh. Builds already carried keep
their pins.

**Members as cattle.** A member a policy admitted may be replaced by a
new instance at any time, and nobody pins a member: clients pin the
group's approver keys, grants name the group, and the new instance takes
the pins of the group's grants and the vault versions seen from the group
key file. It never trusts a program at its first use: on the `production`
profile a group grant whose pin no approver wrote asks, and the answer
"for every member" writes the program's measured state (as the member
published it with its request) into the group key file. So a fresh
instance that is handed a changed program, or an older vault, refuses it
like the member it replaced would have. What an attacker who can start a
machine under the policy gets is what E4 already gives it: the group's
secrets, from then on. The approvers show the old member replaced by the
new one rather than an audit that stopped (no lag alert), and the new
member's audit starts at its enrollment record, which the alerts report;
a first use of a program the group's grants served on the old member is
not alerted again on the new one. A member declared compromised is never
treated as replaced.

**Signer grants.** A grant pinned to a signer (`signer:macos-dr:<designated
requirement>`) covers every build that signer signs, so an update needs no
prompt. The service checks the signature itself at every request
(`SecStaticCodeCheckValidity` with the requirement); nothing is recorded,
and a build signed by anyone else asks again. What it trusts is the
signer's key: whoever can sign as that team (a stolen Developer ID key, a
compromised build pipeline) gets the grant's secrets on any machine that
holds it, from then on. The prompt offers it only for a valid signature,
never for one signed ad hoc (whose requirement is the file's own hash).
Prefer a requirement that names an anchor (`anchor apple generic and
certificate leaf[subject.OU] = "<team>"`); a self-signed certificate's
requirement pins that certificate. On Windows the pin names the
publisher's certificate subject and the chain's root
(`signer:authenticode:<subject>;root=<sha1>`), checked with
`WinVerifyTrust`: a certificate of the same subject under another root is
not the signer, and whoever can add a root to the machine's store can
already sign as anyone there. A pod's grant may name a Sigstore signer
(`k8s ... signer <identity>|<issuer>`): any image that identity signed
through the trust root the node service is given is served, checked
offline (the Fulcio chain, the signature over the image's digest, the
Rekor entry and the certificate valid at the entry's time). It trusts the
build pipeline the identity names (a workflow, an e-mail) and the trust
root: whoever controls that workflow, or a Fulcio or Rekor key of the
trust root, gets the grant's secrets for every pod of the account. The
registry is not trusted: a signature it serves holds only when it
verifies, and a registry that hides it makes the pod refused, never
served. Without a trust root such a grant never holds. For the public-good
instance the trust root is Sigstore's `trusted_root.json` as a TUF client
verified it against Sigstore's root of trust; the node service never
fetches it itself and carries no TUF client, so it trusts what the
operator placed in its ConfigMap, and whoever can change that ConfigMap
can name a Fulcio of their own (as whoever can change the DaemonSet can
already run another image). Each key and certificate counts only within
its `validFor` window, so a retired Rekor key signs no entry after its end.
A root taken before a rotation keeps verifying old signatures and refuses
new ones until it is taken again: the failure is a refusal, never a
signature accepted.

**A version approved ahead.** `grants.prepare` records the next version's
pinned state before the deploy; its first request is served without a
prompt and becomes the pin. It is an approval like a prompt's: on the
host itself it needs the app or command-line approvals, and for a server
or a group it is written into the key file only by an approver. A server
never prepares its own grants, so whoever controls a server cannot
pre-approve a build of their choosing there.

**Release keys outside a group.** A desktop's or a single server's release
keys work as a group's. A desktop's live in the primary vault, where
anyone who can write the primary can add one; that is no more than they
can do already by writing grants there. An image release carries a pod's
grant only from the image digest it names to the new one, never a grant
of another repository or service account. Every digest it names is signed:
the build's further digests (`images`) are signed with the rest
(`tsm-release-v2`), so whoever can write the release folder cannot add
the digest of an image of their own to a signed statement.

**State that survives an image.** A state volume keeps the device's keys
where they were, so it adds nothing to protect: the volume is as sensitive
as the machine's disk. `tsm doctor --state` refuses a state on a
container's own layer or in memory, because such a machine comes back as a
new device that must pair or enroll again. Sealed state is different: the
member's whole data directory (its identity key, slot key, approver and
link keys, device container, pins and audit chain) is sealed under a data
key the cloud KMS wraps, in a store of that cloud. Whoever controls the
instance role and the KMS key can open it and is this device: an attacker
with the cloud account's administration gets the member's keys, and
through them the secrets its group's grants give it. An E4 enrollment
policy for the same role already lets that attacker start a machine that
joins the group, so sealed state is offered only together with one, and
only where an approver turned it on for the group (`tsm groups policy
<group> --sealed-state`). The data key is bound to the member, so one
member's sealed state never opens as another's. A changed file does not
open, and a sealed copy never overwrites a data directory that holds a
state. Restrict the KMS key's decrypt permission to the instance role, and
the store's write permission to it alone. A copy taken from the store and
kept is the device as it was then: revoke the member when instances of
its group are retired for good.

## The threat model

**Protected against:**

| Threat | Why it fails |
| --- | --- |
| A stolen laptop, switched off or locked | No vault is on the disk unless the offline cache or a `file:` vault keeps one, encrypted as stored; the keychain items need the user's login; without the master password the key files open nothing |
| A stolen or read GitHub account | The repository holds only encrypted files, so it reads nothing and can change no secret. It can put an older file back (the repository's own history) or rewrite the history: each vault's version lies inside the encrypted file, each device knows the highest it has seen (and a paired device the giver's), and an older file is never taken as current but flagged `rolled_back` for the user, served from the copy held; a compaction trailer counts only from the head the device knew or with a file that is not older; revocations are remembered by each device and grants end. What remains is below |
| A malicious program of the same user | It is measured and gets nothing from the service without a signed grant or an approval; it cannot forge a grant without an approver's private keys. Through a credential helper it reaches only what a grant of its own chain covers (`exe-from-chain`), and a grant that confirms each use asks every time. Through `tsm` it reaches only what a grant of its own command (`tsm run`) or of itself as the caller (`tsm get`) covers; a program of its own named `tsm` is not the service's `tsm`. What a granted program was handed is outside this: a value `tsm run --map` put into a command's environment, or a `--file`, it reads while the command runs (residual risks below) |
| A page of a site whose logins the vaults hold hiding, fading, covering or moving the extension's shield, list or save bar to steer the user's clicks onto them (DOM-based clickjacking), or hiding the fields it fills | The extension acts on a click only when the element is drawn normally, in its place, uncovered and not just moved (in Chromium also as the browser sees the frame), and fills only fields the user can see |
| A program of the same user starting a granted program with an environment that runs its own code inside it (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `PYTHONPATH`, `NODE_OPTIONS`, ...) | The service reads the start environment and refuses a request carrying an injection variable the device does not allow (except for Apple's own programs, whose environment macOS hides) |
| A module or library planted beside a granted program | A pinned grant pins every file of the program's folder where the user can write it |
| A member of a shared vault, or a repository writer, weakening a vault's key derivation or making it exhausting | Every open checks the header's derivation before deriving the key: below Argon2id 19 MiB, 2 passes, or above 1 GiB, 32 passes, it is refused |
| Another user's process at the desktop app's one-instance port | It cannot prove `app.port`'s token, so the app ignores it; a launch that finds no proof starts the app instead of ending |
| A program that changed after it was granted | A pinned grant no longer matches its hash |
| A process that connects, then execs into a granted program while a sibling drives the socket | Every process holding the connection must be the program measured (Linux, macOS), the connector's pid version must not have moved (macOS), and the owning process must stay (Windows), checked before every request |
| A process of another OS user | The endpoints are the user's alone; another user's peer is refused |
| An ordinary user of a server running a rebuilt service that ignores the grants | The keys protect the secrets, not the grants: on a production server the identity key lies behind the system install or the macOS keychain item, and without it the rebuilt binary opens neither the device settings nor the key file ([A rebuilt or modified service](#a-rebuilt-or-modified-service)) |
| Another user's, or another program's, process in the service's place | Before an admin sends its key proof or a master password it checks the runtime directory, the socket, the user and executable of the process answering, and the service's signature with the identity key it pinned; a failure sends nothing, and a claim's password is sealed to the service's one-time key |
| Another user's process in the service's place, for a program reading a secret | Every client library checks the runtime directory, `client.sock` and the user of the process answering before it sends anything; a failure is `service_untrusted`, and no value is taken |
| A malicious relay | It carries only encrypted frames; pairing is authenticated by the code, the link by keys from pairing, mailbox items are `age` files, and a mailbox opens only to its member key's proof, sent back only to the relay the proof's challenge names |
| A stranger on the internet at a relay server | A pairing nameplate admits only a connection with the code's join ticket, and every unknown, taken or wrongly ticketed one answers alike; pairing and link connections are limited per address; proof challenges are counted per asking address; one sender fills no mailbox |
| A lost phone | Its vaults are in memory only while unlocked; the unlock needs the master password, the PIN or the biometric; another trusted device approves its revocation (or the master password does), the format-2 vaults are written without its slot, and its GitHub access is withdrawn |
| An eavesdropper recording today for a quantum computer | Every exchange between devices is hybrid |
| A guessed pairing code | One guess per window, then the code is burnt |
| A stranger on the network at the remote admin port | Only a device paired with the service by its one-time code completes the admin link's handshake, under the name it was paired with; failed handshakes block the address; the app talks only to the service whose link and identity keys it paired with; a revoked device is refused |

**Not protected against:**

- **A development secret under its relaxed checks:** a program of the
  user that starts a granted program with an injection variable, plants a
  module beside it, or rebuilds a `tsm run` command reaches the development
  secrets the vault relaxes those checks for, never a secret of another
  kind. Keep in a development vault only what a development machine may
  lose.
- **A compromised session while unlocked:** code running as the user with
  the OS's debugging rights, administrator or root access, or malware inside
  a program the user approved, can reach what that session can.
- **Root or an administrator of a server:** reads every vault it serves
  (its memory, its identity folder, or a replaced binary); what limits the
  damage is in [A rebuilt or modified service](#a-rebuilt-or-modified-service).
- **A keylogger** that catches the master password, and the key files from
  the same machine's keychain.
- **A weak master password** together with the key file: Argon2id makes each
  guess cost, but does not stop a short password.
- **Losing both** the master password and every copy of the keys (devices
  and emergency sheet): there is no recovery.
- **What GitHub and a relay see around the data:** names, sizes, times,
  which devices talk.
- **A repository writer who deletes or withholds:** a stolen GitHub
  account can delete a vault file or keep the branch where it is; devices
  then serve the copy they hold, and a device that has never seen a vault
  (and was not paired by one that has) cannot tell an older file from the
  current one. It cannot make a device take an older file as current
  where the version was seen, nor raise a version without the keys.
- **What a removed member already saw:** removal protects what comes after;
  the rotation offer covers the rest.

**Residual risks the code names:**

- a value `tsm run --map` puts into a command's environment: every
  process of the same user reads it while the command runs (Linux
  `/proc/<pid>/environ`, macOS `ps eww` and `KERN_PROCARGS2`, Windows the
  process's memory), and every program the command starts inherits it; a
  `tsm run --file` is readable by the user's programs too, though not
  inherited. `tsm run --pipe` (Linux, macOS) serves a value once through
  a named pipe removed as the command opens it, after which it lives in
  the command's memory, which another program of the user cannot read on
  Linux (`ptrace_scope` 1) and macOS; a client library keeps it there from
  the start. On Windows the user's programs read any of the user's
  processes' memory;

- the plain clipboard on Linux, and on Windows a clipboard manager that
  ignores the exclusion formats;
- a server moved into server mode held the primary's keys until then:
  whoever copied them before can open the primary until its keys are
  rotated (offered on the approver's Pairing screen);
- without the system install (Linux, Windows), a process of the
  same user can read the service's identity key and answer in its place;
  that is a compromised session (above), which reads the app's memory as
  well;
- on macOS a user who allows another program at the keychain prompt hands
  it the identity key;
- no screen-capture exclusion on Linux;
- the gate-only Touch ID item on a Mac without the team-signed build;
- a shared vault's old recipients files in the history until it is cut.

## Verifying it

| Check | Where | What it shows |
| --- | --- | --- |
| RFC 9382 vectors | `tom_secrets_core/test/pairing_test.dart` | SPAKE2 matches the RFC |
| The identity key | `tom_secrets_service/test/identity_key_test.dart` | an unpinned or changed key gets neither `auth` nor `claim`; a relay between the admin and the service reads nothing of a claim |
| Protocol vectors | `tom_secrets_clients/protocol/vectors/` | frames, references, HMACs, signatures, approval codes and the link handshake; recomputed independently with Go's standard library |
| The `age` testkit | `tom_secrets_age/test/age_test.dart` | the hybrid and scrypt vectors of the C2SP test kit |
| `filippo.io/age` | `tom_secrets_core/test/member_keys_test.dart` | member keys made by `age` v1.3.2 read back |
| ML-KEM, ML-DSA, X-Wing | `tom_pqc/test/` | ACVP and Wycheproof vectors, the X-Wing draft, RFC 10073, and a cross-check against Go's crypto |
| GnuPG | `tom_secrets_core/test/typed_keys_test.dart` | PGP keys round trip with GnuPG 2.5 |
| OpenSSL | `tom_secrets_core/test/ssh_agent_test.dart` | OpenSSL-encrypted SSH keys, where `openssl` is installed |
| KeePassXC | `tom_secrets_core/test/new_vault_test.dart` | new vaults open in `keepassxc-cli`, where installed |
| KeePass files | `tom_kdbx_store`'s compatibility corpus | files written by KeePass 2.62, KeePassXC and the libraries |
| Outer-format fixtures | `tom_secrets_core/test/fixtures/outer/` | format-1 files (one per cipher) every later version must still open |
| Per-device slots | `tom_secrets_core/test/outer_devices_test.dart` | every device and the recovery secret open a format-2 file, a device left out of a write does not, format 1 is still read and written, the move to format 2 and back keeps the content |
| Device changes | `tom_secrets_core/test/device_change_test.dart` | a change counts only when another device approved it, and a writer keeps the slot of a device revoked without an accepted approval |
| The quick unlock | `tom_secrets_service/test/quick_unlock_test.dart` | 5 wrong PINs, the 7-day limit and a re-keyed vault end it, a PIN under 6 characters is refused, nothing but the switch is on the disk, and `tsm` cannot use it |
| Settings from `tsm` | `tom_secrets_service/test/settings_set_test.dart` | without the master password, or with a wrong one, nothing changes |
| The system install | `tom_secrets_service/test/system_mode_test.dart` | the directories come from the account, the group is dropped after the key is read |
| The Windows system install | `tom_secrets_service/test/windows_system_mode_test.dart`, `tsm/test/windows_system_install_test.dart`, `tom_secrets_client/test/windows_system_test.dart`, `tom_secrets_service_host`'s tests, `tom_secrets_build/windows/system_install_check.ps1` (elevated, by hand) | the account's SID from the user's, the access lists by SID, the steps; live: the install, a start by the service control manager, a claim from the user's `tsm`, the identity key and key store unreadable by the user's processes, the uninstall |
| The data directory | `tom_secrets_client/test/data_directory_private_test.dart` | a new one is the user's alone, a looser one is tightened (POSIX and Windows) |
| The outer content's tag | `tom_secrets_core/test/poly1305_test.dart` | the Poly1305 of a `.tsmx` file's content gives RFC 8439's vectors, and ciphertext and tag are those of `package:cryptography`'s XChaCha20-Poly1305, each opening the other's |
| Passkeys | `tom_secrets_core/test/webauthn_test.dart` | ES256 and Ed25519 assertions verify |
| The conformance suite | `tom_secrets_clients/conformance/` | every client library behaves the same, with the parity gate |
| Who answers on the admin endpoint | `tom_secrets_client/test/service_trust_test.dart`, `tom_secrets_service/test/process_test.dart` | a directory or socket of another owner or mode, a link, a peer of another user and another process in the service's place are refused and nothing is sent; the built service passes when it is the one expected; run on macOS, Linux and Windows |
| Who answers a client | each client library's tests (Dart `peer_check_test.dart`, and the others' own), the conformance table `trust.json` (`tom_secrets_clients/conformance`), `buildkit :pipeline ci -- :conformance-root` | a directory or socket open to others, a link, no socket, another owner and a peer of another user are refused before `hello`; a missing directory is `not_running`; the cases of another user run as root in a Linux container; every runner on macOS and Linux, on Windows every runner whose toolchain the host has |

Some checks were made by hand and are not repeated by the tests: the
certificates against OpenSSL, the passkeys against `py_webauthn` as a
relying party, and `age` files both ways with `filippo.io/age`.
