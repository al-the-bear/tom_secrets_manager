# The flows

Each of Tom Secrets Manager's flows, step by step: who takes part, which
messages pass in which order, and how it fails. Why a step is safe is the
[security model](security.md)'s subject, and where each part lives is the
[architecture](architecture.md)'s. The order is the code's; the message
names are those of the protocol document:

- [The protocol document](https://github.com/al-the-bear/tom_secrets_clients/blob/main/protocol/protocol.md)

The participants: the **app** (the desktop manager app, or the mobile app),
the **service** (the secrets service of a machine), a **client** (any
program asking through a client library), `tsm`, **GitHub**, and the other
devices.

## First run

The First run wizard sets a machine up. It writes the primary vault itself,
before any service runs, then starts the service and unlocks it.

### A new primary on this disk

This diagram shows a new primary stored as a local file.

![A new local primary](images/diagrams/flows/1-first-run-local.svg)

<!-- diagram 1-first-run-local
```mermaid
sequenceDiagram
  participant U as User
  participant A as App (First run)
  participant K as Keychain
  participant D as Disk
  participant S as Service
  U-&gt;&gt;A: name, master password, key file and repository key (optional)
  A-&gt;&gt;D: the new primary vault
  A-&gt;&gt;K: key file, repository key (when chosen)
  A-&gt;&gt;D: device settings container
  A-&gt;&gt;D: bootstrap.yaml (written last)
  A-&gt;&gt;S: start, then unlock with the password
```
-->

The order matters: `bootstrap.yaml` is written last, so a machine whose
first run broke off is not taken for set up. The keys the first run makes
(the key file, the repository key, the container key, the GitHub tokens,
the slot key) stay in the app's memory: once the service runs, the app
hands them over (`keychain.take`) before the unlock, and the service keeps
them in its own keychain item, where it takes them at every unlock.

Fails with: `alreadySetUp` (a `bootstrap.yaml` exists), `primaryExists`,
`inconsistent` (a repository key and a plain file name, or the reverse),
`keychainNeeded` (keys to keep but no keychain). The wizard goes back to
the step concerned.

### A new primary on GitHub

This diagram shows a new primary in a GitHub repository.

![A new primary on GitHub](images/diagrams/flows/2-first-run-github.svg)

<!-- diagram 2-first-run-github
```mermaid
sequenceDiagram
  participant A as App (First run)
  participant G as GitHub
  participant K as Keychain
  participant S as Service
  A-&gt;&gt;G: read the repository with the token
  G--&gt;&gt;A: default branch, the token's expiry
  A-&gt;&gt;G: commit the new primary
  A-&gt;&gt;K: GitHub token and its expiry, key file, repository key
  Note over A: device settings container, bootstrap.yaml
  A-&gt;&gt;S: start, then unlock with the password
```
-->

The repository check runs before anything is written. Fails with:
`tokenRefused`, `repositoryNotFound`, `unreachable`, and the failures of
the local case.

### Opening an existing primary

This diagram shows a machine set up on a primary that exists already.

![Opening an existing primary](images/diagrams/flows/3-first-run-open.svg)

<!-- diagram 3-first-run-open
```mermaid
sequenceDiagram
  participant A as App (First run)
  participant V as The primary (file or GitHub)
  participant K as Keychain
  participant S as Service
  A-&gt;&gt;V: open with the master password and keys
  A-&gt;&gt;K: key file, repository key, token
  Note over A: device settings container, bootstrap.yaml
  A-&gt;&gt;S: start, then unlock
```
-->

Fails with: `primaryNotFound`, `wrongPassword`, `repositoryKeyWrong`
(`repositoryKeyNeeded` when the file is outer encrypted and no key was
given), `notAVault`. A machine can also be set up by pairing (below).

## Installing the service

This diagram shows `tsm install`, the service installed on its own for one
user.

![Installing the service](images/diagrams/flows/4-install.svg)

<!-- diagram 4-install
```mermaid
sequenceDiagram
  participant U as User
  participant T as tsm install
  participant F as Install folder
  participant L as Login start
  U-&gt;&gt;T: tsm install (--plan lists the steps)
  T-&gt;&gt;F: copy bin/ and lib/, write install.json
  T-&gt;&gt;L: LaunchAgent, systemd user unit, or the Run key
  Note over L: at every login: tsm start from the install folder
```
-->

The folder is `~/Library/Application Support/TomSecretsManagerService` on
macOS, `%LOCALAPPDATA%\Programs\TomSecretsManager` on Windows (outside the
app's MSIX package) and `~/.local/lib/tom-secrets-manager` on Linux;
`install.json` names the manager apps the installed service admits
(`--app`). The service keeps running when the app quits or is updated.
`--no-login` leaves out the start at login; `tsm uninstall` removes both.

On a shared Linux server, `sudo tsm install --system` installs the service
under `/opt/tom-secrets-manager` for every user, root's and set-group-ID to
`tsm-identity`, records it in `/etc/tom-secrets-manager/system.json` and
links `tsm` at `/usr/local/bin/tsm`. Started by a user, it reads or makes
that user's identity key in `/var/lib/tom-secrets-manager/identity` and
drops the group before it reads anything the caller controls.
`sudo tsm uninstall --system` removes it; the identity keys stay unless
`--purge`.

## Unlock and lock

### Starting the service and attaching

This diagram shows the app starting the service and attaching to it.

![Starting and attaching](images/diagrams/flows/5-start-attach.svg)

<!-- diagram 5-start-attach
```mermaid
sequenceDiagram
  participant A as App or tsm
  participant S as Service
  A-&gt;&gt;S: start, one line on stdin: admin key, bootstrap
  S--&gt;&gt;A: one line on stdout: ready, identity key
  Note over A: pin the identity key
  S-&gt;&gt;A: challenge (service nonce, start)
  A-&gt;&gt;S: identify (admin nonce)
  S--&gt;&gt;A: identity (key, one-time key, signature)
  Note over A: check the signature and the pin
  A-&gt;&gt;S: auth (admin nonce, MAC)
  S-&gt;&gt;A: authed (MAC back)
  A-&gt;&gt;S: subscribe
  A-&gt;&gt;S: status
  S--&gt;&gt;A: statusReport
```
-->

The starter makes a fresh admin key, hands it over on standard input and
keeps it in its own keychain item (on macOS the other admin program cannot
read it, and claims a key of its own). The service says its identity key on its
standard output, and the starter pins it. On every connection the service
then proves it holds that key before the admin sends its MAC; a claim's
master password is encrypted to the one-time key the service signed. The
service checks the admin's executable before the MAC.

Fails with: `already_running` (exit 3: attach to the running service, or
`claim` it with the master password), `denied` with `wrong_executable` or
`bad_mac` (failures are delayed 1, 2, 4 seconds up to a minute), and on the
admin's side, with nothing sent, `service_untrusted` (the endpoint is not
the user's service, or no key is pinned for it: `unpinned`),
`service_key_changed` (another key than the pinned one) and
`service_impostor` (a signature or `authed` that does not check out). The
service refuses a claim not sealed to the one-time key (`malformed`
`unsealed`, the connection closed) and one that does not open (`denied`
`bad_seal`).

### Claiming the service

This diagram shows `tsm unlock` claiming a service whose admin key it does
not hold, as on a server reached over SSH.

![Claiming the service](images/diagrams/flows/6-claim.svg)

<!-- diagram 6-claim
```mermaid
sequenceDiagram
  participant T as tsm
  participant S as Service
  participant H as Service executable (helper)
  Note over T: check the runtime directory, the socket, the peer's user and executable
  S-&gt;&gt;T: challenge (service nonce, start)
  T-&gt;&gt;S: identify (admin nonce)
  S--&gt;&gt;T: identity (key, one-time key, signature)
  T-&gt;&gt;H: verify the signature, encapsulate to the one-time key
  Note over T: compare the key with the pin
  T-&gt;&gt;S: claim (sealed: master password, key file)
  Note over S: open the seal, check the password against the primary
  S--&gt;&gt;T: claimed (a new admin key)
```
-->

`tsm` links no post-quantum code: the service executable beside it checks
the signature and encapsulates for it (its helper mode), and the password
never passes the helper. The claim's secrets are sealed to the one-time
key (HKDF-SHA-256, info `tsm-claim-v1`, AES-256-GCM). The claim makes a new
admin key and closes every other admin connection that used the old one.
A claimed connection has no bundle key: it sends no sealed fields, so the
OS unlock and the quick unlock are not offered on it.

With no pin for the service, `tsm` shows its identity key's eight words and
stops (`service_untrusted`, `unpinned`). The user compares them with the
words another device shows for this machine and runs `tsm trust <words>`
(the app: "The words are the same: trust it"), which pins the key. After
`service_key_changed` the pin is removed by hand (`tsm trust --remove`, the
app's "I set this service up anew") and the new key compared like a first
one.

Fails with: `denied` `bad_password` and `bad_seal` (counted, delayed as
`auth`), `malformed` `unsealed`, and the admin-side failures above.

### Unlocking with the master password

This diagram shows an unlock with the master password.

![Unlocking with the password](images/diagrams/flows/7-unlock-password.svg)

<!-- diagram 7-unlock-password
```mermaid
sequenceDiagram
  participant A as App
  participant S as Service
  participant K as Keychain
  A-&gt;&gt;S: unlock (password)
  S-&gt;&gt;K: the primary's key file and repository key
  Note over S: open the primary, the device container, every vault
  Note over S: start approvals, links, the lock timer
  S-&gt;&gt;A: event unlocked
  S--&gt;&gt;A: ok
```
-->

A vault whose key does not open is `needs_unlock`; the others are served.
Fails with: `denied` `bad_password` (counted as a failed authentication),
`malformed` `password`.

### Unlocking with Touch ID or Windows Hello

This diagram shows the OS unlock.

![Unlocking with the OS unlock](images/diagrams/flows/8-unlock-os.svg)

<!-- diagram 8-unlock-os
```mermaid
sequenceDiagram
  participant U as User
  participant A as App
  participant B as Gated store
  participant S as Service
  U-&gt;&gt;A: Touch ID or Windows Hello
  A-&gt;&gt;B: read the composite key bundle
  A-&gt;&gt;S: unlock (vault, bundle sealed for this connection)
  Note over S: open the bundle, then unlock as with the password
  S--&gt;&gt;A: ok
```
-->

Fails with: `denied` `bad_bundle` (counted as a failed authentication);
`denied` `bad_password` when the vault was re-keyed, after which the app
forgets the item and asks for the password; `not_found` when the bundle
names another vault; `unsupported` on a connection that claimed the
service.

### Unlocking with the PIN or the biometric after a lock

This diagram shows the quick unlock: set up at an unlock with the master
password, used after an idle or screen lock.

![The quick unlock](images/diagrams/flows/9-unlock-quick.svg)

<!-- diagram 9-unlock-quick
```mermaid
sequenceDiagram
  participant U as User
  participant A as App
  participant S as Service
  Note over A,S: after an unlock with the master password
  A-&gt;&gt;S: quickUnlock.set (the PIN, sealed)
  A-&gt;&gt;S: quickUnlock.token
  S--&gt;&gt;A: quickToken (sealed), kept behind the biometric
  Note over S: the primary's keys sealed in memory
  Note over S: idle or screen lock
  U-&gt;&gt;A: PIN, or Touch ID / Windows Hello
  A-&gt;&gt;S: unlock {pin} or {quick} (sealed under the bundle key)
  Note over S: open the sealed keys, then unlock as with the password
  S--&gt;&gt;A: ok
```
-->

Only the manager app sends these messages, each sealed under the
connection's bundle key; `tsm` takes the master password alone. A PIN has
at least 6 characters. `quickUnlock.remove` forgets the PIN (the switch
`quickUnlockPin` off) or the token. A restart, "Lock completely", 5 wrong
PINs, a re-keyed primary and 7 days after the last unlock with the master
password end the quick unlock. Fails with: `denied` `bad_pin` (with
`attemptsLeft`), `pin_wiped` (the fifth wrong PIN), `quick_expired`,
`no_quick_unlock`, `bad_token`, `rekeyed`, `wrong_executable` (not the
app), `password_first` (setting a PIN or a token with no recent unlock
by the master password), `malformed` `pin` (shorter than 6 characters),
`unsupported` on a claimed
connection, and `offline` or `token_expired` `no_copy` (GitHub cannot be
reached, the offline cache off).

### Locking

This diagram shows what locks the service and what locking does.

![Locking](images/diagrams/flows/10-lock.svg)

<!-- diagram 10-lock
```mermaid
sequenceDiagram
  participant A as App
  participant S as Service
  participant C as Waiting clients
  Note over S: idle time or maximum unlocked time (checked every 15 s)
  A-&gt;&gt;S: lock (screen locked in mode c, sleep, or by hand)
  S-&gt;&gt;C: waiting prompts closed (abandoned), error locked
  Note over S: drop vaults, keys, device settings
  S-&gt;&gt;A: event locked
```
-->

The service locks itself after the idle time (mode b) or the maximum
unlocked time; the app sends `lock` when the screen locks in mode (c), at
sleep when "lock at sleep" is on, and for "Lock completely"
(`lock {completely}`), which also ends the quick unlock: the service wipes
the keys sealed for the PIN and the biometric, and the app forgets its
session item. A lock drops the vault files the service held; with the
offline cache off the next unlock fetches them again. A server without a
desktop session never locks itself.

**A client while the service is locked.** With `wait` set and an admin
subscribed to events, the service sends the admins `unlock_needed`, the
client `progress` (`unlock`), and answers once unlocked, or `locked` after
the approval timeout (3 minutes by default). With no subscribed admin, or
`wait` false, the client gets `locked` at once.

## A client's `get`

### Granted at once

This diagram shows a request a grant answers.

![A request a grant answers](images/diagrams/flows/11-get-granted.svg)

<!-- diagram 11-get-granted
```mermaid
sequenceDiagram
  participant C as Client
  participant S as Service
  C-&gt;&gt;S: hello
  Note over S: measure the peer process
  S--&gt;&gt;C: welcome (features)
  C-&gt;&gt;S: get (reference)
  Note over S: resolve, find a signed grant
  S--&gt;&gt;C: value
```
-->

The service checks in this order: the frame, the rate limit, the lock, the
resolution, the allow list. Fails with: `unsupported` (a protocol it does
not speak), `denied` (`bad_token` on Windows, `other_user`,
`unidentifiable`, `never`), `rate_limited`, `not_found`, `ambiguous`,
`unavailable`, `denied` `reserved_field` (a passkey field).

### Asking the approver

This diagram shows a request no grant answers, approved in the app.

![A request the app approves](images/diagrams/flows/12-get-approver.svg)

<!-- diagram 12-get-approver
```mermaid
sequenceDiagram
  participant C as Client
  participant S as Service
  participant A as App
  C-&gt;&gt;S: get
  S-&gt;&gt;A: event approval_needed (identity, references)
  S-&gt;&gt;C: progress (pending approval)
  A-&gt;&gt;S: approve (decision, secret)
  Note over S: lasting decision: sign the grant, save the primary
  S-&gt;&gt;A: event approval_closed (approved)
  S--&gt;&gt;A: ok
  S--&gt;&gt;C: value
```
-->

`once` answers this request only; `always` and `folder` write a grant;
`never` refuses. The first approver to answer wins. Fails with: `denied`
`refused` (three refusals in ten minutes hold the identity back),
`timeout` (3 minutes by default), `locked` when the service locks
meanwhile, `rate_limited` `too_many_prompts`.

### An approval code

This diagram shows a request answered by an approval code, when no
approver is within reach.

![A request answered by an approval code](images/diagrams/flows/13-get-code.svg)

<!-- diagram 13-get-code
```mermaid
sequenceDiagram
  participant C as Client
  participant H as Service (this host)
  participant T as tsm (this host)
  participant P as Trusted device
  C-&gt;&gt;H: get
  H-&gt;&gt;C: progress (pending approval, approval code)
  Note over P: the user reads the code and asks the trusted device
  Note over P: approval.issue (host, code, decision)
  Note over T: the user types the token
  T-&gt;&gt;H: approval.redeem (token)
  H--&gt;&gt;T: ok
  H--&gt;&gt;C: value
```
-->

A code is shown only when no app is attached and no approval link is
connected. The trusted device's service answers `approval.issue` with an
`approvalToken`. Fails with: `denied` `bad_token` (a wrong or reused
token; the third ends the request), `denied` `no_approver` when the code
times out (5 minutes by default). A code never issues a client token.

### A server's prompt on the user's desktop

This diagram shows a request on a server approved on the user's desktop
over the approval link.

![A server's prompt approved on the desktop](images/diagrams/flows/14-get-headless.svg)

<!-- diagram 14-get-headless
```mermaid
sequenceDiagram
  participant C as Client (server)
  participant H as Service (server)
  participant D as Service (desktop)
  participant A as App (desktop)
  C-&gt;&gt;H: get
  H-&gt;&gt;C: progress (pending approval)
  H-&gt;&gt;D: approval_needed (over the link)
  D-&gt;&gt;A: event approval_needed (host/id)
  A-&gt;&gt;D: approve
  D-&gt;&gt;H: grant (signed by the desktop), then approve
  H-&gt;&gt;D: approval_closed
  H--&gt;&gt;C: value
```
-->

The desktop's service holds the link open to every host it approves for
and passes the host's prompts to its app with the id qualified as
`<host>/<id>`. A lasting decision is signed on the desktop, written into
the host's grants group and sent as `grant`; the host checks the signature
against the approver keys it recorded. `once` goes as `approve` only.
Fails with: `unavailable` (the host cannot be reached), `approval_closed`
`unreachable` when the link drops, `abandoned` when the desktop locks.

### A server's requests watched from the desktop

This diagram shows a request on a server that no approver reaches,
published beside the primary vault and answered on a trusted device.

![A server's request answered through the vault](images/diagrams/flows/15-get-watch.svg)

<!-- diagram 15-get-watch
```mermaid
sequenceDiagram
  participant C as Client (server)
  participant H as Service (server)
  participant G as Vault repository
  participant D as Service (desktop)
  participant W as tsm or app (desktop)
  C-&gt;&gt;H: get
  H-&gt;&gt;C: progress (pending approval, approval code)
  H-&gt;&gt;G: waiting/server.tsmx (signed, sealed to the approvers)
  W-&gt;&gt;D: approvals.watch (host), every 15 seconds
  D-&gt;&gt;G: read the file
  D--&gt;&gt;W: watchedApprovals (the requests)
  W-&gt;&gt;D: approvals.watch.answer (always)
  D-&gt;&gt;G: grant and approval record in the host's group
  H-&gt;&gt;G: fetch the primary (every 20 seconds while a code waits)
  H--&gt;&gt;C: value
  H-&gt;&gt;G: delete waiting/server.tsmx
```
-->

The server publishes its waiting requests about two seconds after they
change and withdraws the file once none waits. The desktop takes the list
only when the server's approver key signed it, and opens it only with its
own slot key. The answer is a grant (for a lasting decision) and an
approval record, both signed by the desktop; the server checks them
against the approver key it recorded at pairing. Fails with: `not_found`
(no such host or request), `denied` `unsigned` (a file the server did not
sign), `denied` `no_slot` (written before this device was its approver),
`denied` `no_approver` on the server when its code expires first.

### A device in two realms

A device that holds a further realm (here `work`, beside its default
realm) answers every client for both (protocol.md 4.8, 6.15). Each realm
runs as an engine of its own inside the service, with its own primary,
grants, approvals, audit and security profile; the client socket is the
service's one.

![A request across two realms](images/diagrams/flows/16-get-realms.svg)

<!-- diagram 16-get-realms
```mermaid
sequenceDiagram
  participant C as Client
  participant S as Service (default realm)
  participant W as Engine of the realm work
  participant A as App
  C-&gt;&gt;S: hello (features: realms)
  S--&gt;&gt;C: welcome (features: realms)
  C-&gt;&gt;S: getMany (team/Db/Main, work:ci/Deploy/Token)
  Note over S: split by the realm each reference names
  S-&gt;&gt;W: get (ci/Deploy/Token), on this client's session
  Note over W: its own grants decide, its own approvers answer
  W-&gt;&gt;A: event approval_needed (realm work)
  A-&gt;&gt;W: approve (in the realm work)
  W--&gt;&gt;S: value (entry.realm work)
  Note over S: team/Db/Main decided in the default realm
  S--&gt;&gt;C: values, merged
```
-->

An unqualified reference means the device's default realm; a `<realm>:`
prefix or a `[realm:<name>]` binding names another, and `tsm --realm
NAME` (or `TSM_REALM`) reads every reference of one call there. A client
library refuses a reference naming a realm as `unsupported` before it
reaches a service that does not offer the feature `realms`, so it is
never read in that service's default realm. Each realm is unlocked on its
own (its master password, PIN or OS unlock); a lock locks every realm,
and a request for a locked realm makes the apps ask with `unlock_needed`
naming it. A grant signed in one realm is refused in another: its signed
bytes carry the realm's uid. Fails with: `not_found` reason `realm` (no
realm of that name), `bad_realm`, `duplicate_realm`, and each realm's own
refusals.

## Pairing a new device

Every route runs the same exchange; only the way the two devices reach
each other differs.

This diagram shows the exchange every route runs.

![The pairing exchange](images/diagrams/flows/17-pair-exchange.svg)

<!-- diagram 17-pair-exchange
```mermaid
sequenceDiagram
  participant N as New device (A)
  participant G as Giving device (B)
  N-&gt;&gt;G: hello (version, device)
  G-&gt;&gt;N: hello (device, SPAKE2 message)
  N-&gt;&gt;G: message (SPAKE2)
  N-&gt;&gt;G: confirm
  G-&gt;&gt;N: confirm, or error wrong_code
  Note over N,G: every frame from here on is sealed
  N-&gt;&gt;G: kem (encapsulation key)
  G-&gt;&gt;N: kem (ciphertext)
  N-&gt;&gt;G: confirm (session)
  G-&gt;&gt;N: confirm (session)
  Note over G: the user confirms the new device's name
  G-&gt;&gt;N: bundle
  N-&gt;&gt;G: done (its keys, its platform), or refused
```
-->

The window accepts the first connection only and burns the code, right or
wrong. Fails with: `wrongCode`, `declined` (the user said no on the giving
side), `version`, `protocol`, `closed` (the window closed, after 5 minutes,
or a step timed out), `refused` (the new device cannot use the bundle).

### On the same network

This diagram shows pairing on the LAN, where the code finds the window.

![Pairing on the LAN](images/diagrams/flows/18-pair-lan.svg)

<!-- diagram 18-pair-lan
```mermaid
sequenceDiagram
  participant N as New desktop (First run)
  participant M as mDNS
  participant G as Giving app
  participant S as Giving service
  G-&gt;&gt;S: pair.identity, vaultKeys
  G-&gt;&gt;M: announce _tsm-pair._tcp (n = the code's number, addresses)
  Note over G: shows the code
  N-&gt;&gt;M: browse for 4 seconds
  M--&gt;&gt;N: the window whose number matches
  N-&gt;&gt;G: the exchange over TCP
  G-&gt;&gt;S: pair.record, then pair.list
```
-->

The new desktop picks the one announcement whose number equals the typed
code's. None, or more than one: the user types the address instead.

### Over a VPN

This diagram shows pairing over a VPN, which mDNS does not cross.

![Pairing over a VPN](images/diagrams/flows/19-pair-vpn.svg)

<!-- diagram 19-pair-vpn
```mermaid
sequenceDiagram
  participant N as New device
  participant G as Giving app
  Note over G: shows the code and its addresses
  N-&gt;&gt;G: the exchange over TCP (address and port typed)
```
-->

Fails, besides the exchange's failures, with `closed` "cannot reach …"
when the address does not answer; a relay named too is tried next.

### A phone scanning the QR code

This diagram shows a phone set up from the desktop's QR code.

![Pairing a phone by QR code](images/diagrams/flows/20-pair-qr.svg)

<!-- diagram 20-pair-qr
```mermaid
sequenceDiagram
  participant P as Phone
  participant G as Giving app
  Note over G: QR code: tsm-pair addresses, port, code, relay
  P-&gt;&gt;G: scan
  Note over P: pick the address in its own subnet
  P-&gt;&gt;G: the exchange over TCP, or through the relay
```
-->

The QR code holds one line: `tsm-pair:<addresses>:<port>?code=<code>`,
with `&relay=<relay id>` when the window also waits on a relay. When the
address does not answer and a relay is named, the phone uses the relay.

### `tsm pair` on a server

This diagram shows a server set up with `tsm pair`, which links no core:
the service's executable does the pairing.

![Pairing a server with tsm pair](images/diagrams/flows/21-pair-tsm.svg)

<!-- diagram 21-pair-tsm
```mermaid
sequenceDiagram
  participant T as tsm pair
  participant S as Service executable (pairing mode)
  participant G as Giving app
  T-&gt;&gt;S: handover on stdin (mode pair, code, address, relay, token)
  S-&gt;&gt;G: the exchange (address first, then the relay)
  S-&gt;&gt;T: status received (giver, vaults)
  T-&gt;&gt;S: password
  Note over S: set up from the bundle
  S-&gt;&gt;T: status setUp (the service's identity key), exit 0
  Note over T: pin the identity key, start the service, unlock
```
-->

`--relay` names a relay (`github:` needs `--token-env`, the variable holding
this machine's own token), `--link` switches this machine's approval link
on. Fails with: exit 2 (a bad handover), exit 6 (`pairing`, with the
exchange's failure), exit 7 (setup; `keychain`, before anything is sent,
when a pairing without `--server` finds no keychain that answers to keep
the primary's keys in), `wrong_password` (three tries), and `denied` when
the machine is set up already.

### Pairing a server

`tsm pair --server` pairs the machine as a server in server mode: it
never receives the primary vault, its master password or any vault's keys
in the pairing.

1. The handover names `server`; the pairing mode refuses at once where the
   identity key would lie in a plain file (Linux without `sudo tsm install
   --system`).
2. The exchange runs as above with the role `server` in the first message,
   bound into the code's proof.
3. The giving app's Pairing screen says "This is a server", offers every
   vault but the primary and sends a server's bundle: the key file's
   location `hosts/<device>.tsmx` beside the primary, the tokens pasted, its
   public keys.
4. The pairing mode sets the server up without a password (the device
   settings under the identity key's derived key, the giver recorded, the
   tokens, `bootstrap.yaml` with `host_keys:`) and answers `setUp` with
   the identity key.
5. The giving app keeps the device as a server (`pair.record`,
   `serverMode`) and writes its key file with the vaults ticked
   (`host.keys.set`).
6. `tsm` starts the service, unlocks it without a password and fetches the
   key file for half a minute: `keyfile … current version 1`.

Fails as `tsm pair` does; exit 7 with `setup` for the missing system
install, exit 6 with `refused` when a bundle of the wrong kind came.

### Pairing into a realm

A device that is set up already joins a further realm by pairing (protocol.md
6.15, 9.8). Its other realms are not touched.

1. On a device of that realm, the Pairing screen gives from the realm chosen:
   every request of the pairing names it (`pair.identity`, `vaultKeys`,
   `pair.record`), so the bundle carries that realm's vaults and keys only.
   Its keys name the realm's uid and its local name there (`realmName`).
2. The receiving device's service receives it (`realm.pair`, `tsm pair
   <host:port> <code> --realm <name>`): the name given, else the giver's.
   A name that is taken is refused before anything is received.
3. It makes fresh trust material for the realm and sets the realm up in
   `realms/<name>/` as a First run sets a device up: the primary opened
   with the realm's master password, the keys in the keychain under the
   realm's names, the giver recorded as approver and host.
4. It starts the realm's engine, unlocks it and writes the realm into
   `bootstrap.yaml` (`realms:`). A server's bundle (`--server`) makes a
   realm in server mode instead, left locked until the giver wrote its key
   file (`host.keys.set`); `tsm` fetches it for half a minute.
5. The giving device keeps the new device in that realm (`pair.record`
   naming the realm): its record goes into that realm's primary alone.

Fails with `exists` (the name taken), `bad_password`, the exchange's
failure, and a bundle this device cannot be set up from; nothing stays.

### Pairing into a client's realm on a tsm server

When the giver's realm lives on a tsm server, the pairing joins the new
device to that client of the server (protocol.md 9.8).

1. The giver's keys name the server realm: the server's public address, its
   identity key, the client, the realm, and where the giver reaches the
   server.
2. The receiving device makes keys of its own for the store and answers
   with them (`storeKeys`); it pins the server's identity key from the
   bundle (the code proved it), keeps the server realm's record in the
   keychain and reads the primary through the server, waiting up to two
   minutes for the giver.
3. The giving device, a client admin, writes the new device's keys into
   every device list of the realm (`pair.record`'s `store`), into the
   client's admin list too when it chose so (off by default). The server
   then serves the new device as a device of that client. The owner is not
   involved.
4. Revoking the device in that realm takes its keys out of the device lists
   and the admin list: the server refuses it at once.

A device paired into realms of two clients has a key of its own in each:
neither server learns of the other.

### Leaving a realm

`realm.leave` (the master password of the realm) writes the device's own
revocation into the realm's primary, approved by the device alone: a
revocation waiting for another device, which the realm's approvers see and
confirm with a device change. On a server realm the device takes itself off
the device lists where it may. Then the realm is forgotten here: its
engine stopped, its keychain items, folder and cache deleted, its entry
taken out of `bootstrap.yaml`.

### Moving a server into server mode

A server paired without server mode unlocks the primary. It is moved by
an approver and then by itself.

1. On a desktop that approves for it, the Pairing screen's "Make it a
   server…" (or `tsm server make <host> --vault NAME ...`, with the master
   password) sends `host.serverMode`: its device record says it runs in
   server mode and held the primary (`heldPrimary`), its grants,
   revocations and approval records move from the primary's
   `tsm.grants/<host>` into its key file `hosts/<host>.tsmx`, which is
   written with the vaults chosen. Refused for a device revoked or in
   server mode already, without its device key, or when this device does
   not approve for it.
2. On the server, `tsm server switch` (master password) sends
   `server.switch`. The service checks that its record says server mode
   and that its key file opens with its slot key under the approvers it
   recorded; refused otherwise (`not_server`, `host_keys`), and on Linux
   without the system install (`identity_store`).
3. It writes its device settings container again under the identity key's
   derived key (trust material, slot key and approvers kept) and replaces
   `primary:` in `bootstrap.yaml` with `host_keys:`.
4. It deletes the container's old key, the primary's key file and
   repository key and the slot key's copy in the keychain, locks
   completely and stops.
5. `tsm` starts it again and unlocks it without a password: `keyfile …
   current`.
6. The server held the primary's keys: the desktop's Pairing screen offers
   "Rotate the primary's keys…" on its line until the primary is re-keyed,
   which clears the mark.

### Through a GitHub repository

This diagram shows pairing through a repository both devices can reach.

![Pairing through a GitHub repository](images/diagrams/flows/22-pair-github.svg)

<!-- diagram 22-pair-github
```mermaid
sequenceDiagram
  participant G as Giving app
  participant R as GitHub (relay/pair)
  participant N as New device
  G-&gt;&gt;R: delete folders older than an hour
  G-&gt;&gt;R: relay/pair/n/offer (a free nameplate n)
  N-&gt;&gt;R: read the offer (under an hour old)
  G-&gt;&gt;R: frame h-0001, h-0002, ...
  N-&gt;&gt;R: frame j-0001, j-0002, ...
  Note over G,N: each side polls every 2 seconds
  G-&gt;&gt;R: end marker, the side that ends second deletes the folder
```
-->

Each frame is one file and one commit; the code's number is the nameplate.
The new device needs a token of its own for the repository. Fails with:
"no pairing waits under n", "no free nameplate", "the pairing n is gone",
polling or writing failures.

### Through a relay server

This diagram shows pairing through the product's relay server.

![Pairing through a relay server](images/diagrams/flows/23-pair-relay.svg)

<!-- diagram 23-pair-relay
```mermaid
sequenceDiagram
  participant G as Giving app
  participant R as Relay server
  participant N as New device
  G-&gt;&gt;R: POST /v1/pair
  R--&gt;&gt;G: nameplate (the code's number)
  G-&gt;&gt;R: WebSocket /v1/pair/nameplate
  N-&gt;&gt;R: WebSocket /v1/pair/nameplate
  N-&gt;&gt;G: the exchange, frame by frame through the relay
```
-->

The app builds the code from the nameplate the relay gave. Fails with: 401
(an instance token is needed), 404 (no pairing under that number), 409
(two devices are there already), 429 (retried once after `Retry-After`),
no answer within 30 seconds. A quiet channel gets the relay's `ping` every
30 seconds (below).

### Through a magic-wormhole server

This diagram shows pairing through a magic-wormhole mailbox server.

![Pairing through magic-wormhole](images/diagrams/flows/24-pair-wormhole.svg)

<!-- diagram 24-pair-wormhole
```mermaid
sequenceDiagram
  participant G as Giving app
  participant W as Wormhole server
  participant N as New device
  G-&gt;&gt;W: bind (app id tomsecrets.app/pair/v1)
  G-&gt;&gt;W: allocate, claim, open, add (phase host)
  N-&gt;&gt;W: bind, claim, open
  W--&gt;&gt;N: the host phase: a pairing waits
  N-&gt;&gt;W: release
  N-&gt;&gt;G: the exchange, one add per frame
  G-&gt;&gt;W: add (close), close
```
-->

The server's own `welcome` may ask for a proof of work, which is answered.
Fails with: "no pairing is open under n", the server's welcome error, and
the host's ten-minute limit.

### What the bundle carries and what the giver records

The bundle carries the chosen vaults (name, location, whether primary, key
file, repository key), the shared configuration, the GitHub tokens with
their expiry, and the giver's public keys (approver, link, its service's
identity key, its slot key) with its link address and, when agreed, the
relay and link id of the approval link. Never a private key, the master
password, the allow list or the audit log. The new device answers `done`
with the same public keys of its own and its platform (`macos`,
`windows`, `linux`, `ios`, `android`), which the giver keeps in the new
device's record.

This diagram shows what the giving side records.

![What the giver records](images/diagrams/flows/25-pair-record.svg)

<!-- diagram 25-pair-record
```mermaid
sequenceDiagram
  participant G as Giving app
  participant S as Giving service
  participant P as The primary
  G-&gt;&gt;S: pair.record (device, token key, host, approver, record, link)
  Note over S: record the peer in the trust material
  S-&gt;&gt;P: device record in .tom-secrets/devices
  Note over S: reload approvals and links
  G-&gt;&gt;S: pair.list
```
-->

A revocation ends a pairing (see [Device changes](#device-changes)).

## A tsm server

### An invitation redeemed

The server's owner invites a client; the client's first device redeems
the link with the code the owner sent by another channel (protocol.md
6.19). `tsm invite` runs the device's side in the service executable's
invitation mode, which links the post-quantum code tsm does not.

![An invitation redeemed](images/diagrams/flows/26-invite.svg)

<!-- diagram 26-invite
```mermaid
sequenceDiagram
  participant O as Owner (tom_secrets_relay invitations)
  participant V as tsm server
  participant U as User
  participant T as tsm invite
  participant S as Service executable (invitation mode)
  O-&gt;&gt;V: owner.invite.create (signed with the owner key)
  V-&gt;&gt;O: link, code (shown once), the server's words
  Note over V: keeps w sealed, never the link secret or the code
  O-&gt;&gt;U: the link (e-mail) and the code and words (another channel)
  U-&gt;&gt;T: tsm invite link
  T-&gt;&gt;S: handover on stdin (mode invite, link, device, create)
  S-&gt;&gt;V: GET /v1/identity
  Note over S: the key's fingerprint must be the link's
  S-&gt;&gt;T: status server (words)
  U-&gt;&gt;T: the words are the same, then the code
  T-&gt;&gt;S: code
  S-&gt;&gt;V: WebSocket /v1/invite: hello, SPAKE2 over link secret and code
  V-&gt;&gt;S: confirm, or error wrong_code (the fifth burns it)
  S-&gt;&gt;V: ML-KEM-768 inside, session key confirmed
  V-&gt;&gt;S: server (identity key and its signature over the transcript)
  S-&gt;&gt;V: enrol (approver key, slot key, create)
  Note over V: first admin recorded, realm created, invitation used, audited
  V-&gt;&gt;S: enrolled (client, realm, admin list)
  S-&gt;&gt;T: status enrolled
  U-&gt;&gt;T: the realm's new master password
  T-&gt;&gt;S: password
  S-&gt;&gt;V: challenge, session, signed write of the empty primary, device list
  S-&gt;&gt;T: status created (the tsm: locator), exit 0
  Note over T: pin the server's key (source invitation)
```
-->

The device stops before anything is sent when the server's key is not the
link's (`service_impostor`). A wrong code fails both sides alike, without
saying whether the link or the code was wrong, and counts one of five
tries; the fifth burns the invitation. A burnt, used, revoked or expired
invitation is answered with its reason after the device's `hello`. A
refused enrolment (`policy`, `storage`, `token`, `exists`) keeps the
invitation open. On a device that has a primary already, `tsm invite
--name <realm>` has the running service redeem the invitation into a
further realm of that local name (`invite.redeem`), as the app's "Add a
realm" does.

### A device through the server's tunnel

A server with no inbound access keeps an outbound tunnel to a relay
(protocol.md 6.22, R3). The device's every connection is one stream
through the relay, end to end encrypted to the server link key.

![A device through the server's tunnel](images/diagrams/flows/27-tunnel.svg)

<!-- diagram 27-tunnel
```mermaid
sequenceDiagram
  participant D as Device (tunnel proxy)
  participant R as Relay
  participant V as tsm server
  V-&gt;&gt;R: WebSocket /v1/tunnel/[server]/serve (instance token)
  V-&gt;&gt;R: tunnel.register (signed by the identity key)
  Note over R: checks the signature, the link key statement, the time
  D-&gt;&gt;R: WebSocket /v1/tunnel/[server]
  R-&gt;&gt;D: tunnel.server (identity key, link key statement)
  Note over D: fingerprint and statement checked against the link, before anything is sent
  R-&gt;&gt;V: open stream
  D-&gt;&gt;V: Noise NK message 1 (e, ek, c0), through the relay
  V-&gt;&gt;D: message 2 (e, c1), names the server
  D-&gt;&gt;V: the store API (HTTP), encrypted
  V-&gt;&gt;D: answers, encrypted
  Note over R: carries bytes: which server, when, how much
```
-->

A relay that changes a byte breaks the stream. A server not registered
is reported to the device (`unavailable`, reason `tunnel`); the tunnel
connects again after 1, 2, 4 … at most 60 seconds when the relay restarts.

### An admission by files

A device that cannot reach the server at all is admitted by two files
carried by a person (protocol.md 6.23, R5).

![An admission by files](images/diagrams/flows/28-offline-admission.svg)

<!-- diagram 28-offline-admission
```mermaid
sequenceDiagram
  participant O as Owner (tom_secrets_relay invitations)
  participant V as tsm server
  participant U as User
  participant T as tsm invite
  O-&gt;&gt;V: invitations create --file
  V-&gt;&gt;O: link, code, the invitation file (identity, link key)
  O-&gt;&gt;U: the invitation file, and the code another way
  U-&gt;&gt;T: tsm invite --offline file, the code
  Note over T: keys made, kept pending under a key from link and code
  T-&gt;&gt;U: the request file (sealed to the link key, proven with the code)
  U-&gt;&gt;O: the request file
  O-&gt;&gt;V: invitations import
  Note over V: proof (a wrong one counts), signature, invitation open, device admitted, realm created, invitation used
  V-&gt;&gt;O: the answer file (signed by the identity key, sealed to the device)
  O-&gt;&gt;U: the answer file
  U-&gt;&gt;T: tsm invite --import file, the code again
  Note over T: answer checked against the pinned identity key and the proof
  T-&gt;&gt;V: the realm's primary written once the server is reached
```
-->

### Opening a server vault

A further vault can live on a tsm server (protocol.md 6.4, 6.16): the
primary lists it as `tsm:https://<server>/<client>/<realm>/<path>` with the
server's identity key and the realm key. The device that created it there
was the realm's client admin and listed the realm key in the vault's
device list, so every device of the user opens it with that key. The
service fetches it at the unlock and refreshes it like a `github:` vault:
in memory only unless the offline cache is on, the version checked, a save
merged when another device wrote meanwhile.

![Opening a server vault](images/diagrams/flows/29-tsm-vault.svg)

<!-- diagram 29-tsm-vault
```mermaid
sequenceDiagram
  participant S as Service
  participant V as tsm server
  Note over S: the primary's entry: the locator, the pinned server key, the realm key
  S-&gt;&gt;V: POST /v1/store/challenge (client nonce)
  V-&gt;&gt;S: identity key, nonce, signature
  Note over S: the identity key against the pin first (else service_key_changed, nothing sent), then the signature
  S-&gt;&gt;V: store.auth (signed by the realm key)
  V-&gt;&gt;S: session
  S-&gt;&gt;V: store.head (the vault)
  V-&gt;&gt;S: blob and version
  S-&gt;&gt;V: GET the blob (If-None-Match: the blob held)
  V-&gt;&gt;S: the file, or 304 when unchanged
  Note over S: the hash checked, the file's version against the head's and the highest seen, then served
  S-&gt;&gt;V: a save: PUT the new blob, store.write (signed, previous blob, version + 1)
  V-&gt;&gt;S: written, or stale_base
  Note over S: stale_base: fetched, merged three-way, written again
```
-->

The app's New vault dialog creates one ("On a tsm server": the address,
the server's words compared, the client and realm); the realm is created
when the client has none of that name. "Move to another backend…" (or
`tsm vaults move`) moves a further vault between `file:`, `github:` and
`tsm:`: the file as held is written at the new place first, then the
primary's entry names it, and the old copy is removed only once the user
confirmed (`vault.dropCopy`).

### Adopting a direct-access realm

A realm whose vaults are in a GitHub repository is served by a tsm
server without copying anything (protocol.md 6.20). A client admin's
device registers the repository; each device switches when it is ready;
until the realm is server-only, a device that has not switched still
writes the repository directly, and both paths keep to the version counter
and the non-fast-forward rule.

![Adopting a direct-access realm](images/diagrams/flows/30-adoption.svg)

<!-- diagram 30-adoption
```mermaid
sequenceDiagram
  participant A as Service (client admin)
  participant V as tsm server
  participant G as GitHub
  participant D as Another device (direct)
  A-&gt;&gt;V: store.realm.adopt (repository, token, signed device lists)
  V-&gt;&gt;G: token checked by a short-lived branch, heads read
  V-&gt;&gt;A: realms, heads (nothing copied)
  Note over A: the realm's record and realm key into the primary
  A-&gt;&gt;A: serverRealm.useServer: the record into the keychain
  A-&gt;&gt;V: fetch through the server (github: served as tsm:)
  D-&gt;&gt;G: a direct save (parallel access)
  A-&gt;&gt;V: store.write on the old head
  V-&gt;&gt;G: the file moved: refused
  V-&gt;&gt;A: stale_base
  Note over A: the outside head fetched, merged three-way
  A-&gt;&gt;V: store.write on the outside head
  V-&gt;&gt;G: the vault file, then its write records
  A-&gt;&gt;V: store.realm.serverOnly (on)
  Note over A: tokens removed from the primary, the devices to revoke named
```
-->

`tsm realms adopt`, `tsm realms use-server`, `tsm realms server-only` and
`tsm realms migrate` drive it from the command line. A migration between
`github` and `local` first states what is left behind (the repository's
history, or the older versions kept on the server) and copies only each
vault's newest version.

### A fetch with proofs

Every head a device takes of a server vault is checked against the realm's
head log (protocol.md 6.21): the server logs every write record and every
head a device signed, and signs the log's tree head. The device checks
that the log only grew since the tree head it verified, that its heads are
in it, and tells its other devices over the approval link what it saw. A
server that showed two devices different heads cannot keep both stories
in one log, and the devices' gossip brings the two together.

![A fetch with proofs](images/diagrams/flows/31-head-log.svg)

<!-- diagram 31-head-log
```mermaid
sequenceDiagram
  participant S as Service
  participant V as tsm server
  participant P as Another device
  S-&gt;&gt;V: store.head (the vault)
  V-&gt;&gt;S: the head with its write record, the signed tree head
  Note over S: the tree head signed by the pinned key, not smaller than the one verified
  S-&gt;&gt;V: store.log.proof (from the size verified, the leaves not proven yet)
  V-&gt;&gt;S: the consistency path, the audit paths
  Note over S: the log only grew, the head is in it: the tree head kept
  S-&gt;&gt;V: store.heads.put (the head signed by this device)
  V-&gt;&gt;S: logged, the new tree head
  S-&gt;&gt;P: storeHeads over the approval link (tree head, heads)
  P-&gt;&gt;S: storeHeads (its tree head, its heads)
  Note over S: two heads of one version with different blobs, or tree heads without consistency: split_view
  Note over S: writes to the vault stop, reads go on from the copy held, the apps told, audited
```
-->

A split view shows in the app with the conflicting heads: which device saw
which version and blob. The user keeps one (`splitView.resolve`): it is
fetched and written over every other as a new version, and writes go on.

### A change pushed to the devices

While unlocked, every device subscribes to the realms of the server vaults
it serves (protocol.md 6.17): `GET /v1/store/subscribe`, a WebSocket
opened with its session token, as the client admin where it is one.

1. The server answers `store.subscribed`; a client admin's subscription
   then carries the realm's audit records it has not acknowledged.
2. A device writes a vault. The server records the write in the realm's
   audit and pushes the new head (`store.push` `head`) to every
   subscription whose device may read the vault, and the audit record to
   the client admins'; another instance of the server hears of it over the
   cluster bus and pushes it to its own subscriptions.
3. The receiving service refreshes at once: it asks the head, checks it
   against the head log and fetches the blob (A fetch with proofs).
4. A client admin's service checks the audit records against what it held
   and the server's signature, keeps them and acknowledges them; its apps
   compute the alerts (a revoked device trying again, a vault fetched for
   the first time, the fetch volume, refusals in a burst).
5. A device-list change that drops a device ends its subscription with
   `revoked` (code 4401) and its sessions at once; its next try is refused
   and recorded, and the client admins are alerted.
6. In a `github` realm with subscribers the server watches the repository
   (`store.watchSeconds`); a commit it did not make is pushed as a head,
   and while the realm is server-only it is `outside_write`: an `alert`
   push to the client admins, `store_alert` in their apps and in `tsm
   status`.

Every `pingSeconds` the server sends `ping` so a proxy keeps the socket
open. A lost subscription is opened again after 1, 2, 4 ... 60 seconds;
meanwhile the normal refresh goes on.

## Server groups and workloads

A server group is the set of machines that run one service, every
instance of an application server, a node of a cluster or a gateway
(protocol.md 6.27, 6.28). Its members share one key file,
`hosts/groups/<group>.tsmx` in the group's control location, sealed to
each active member's own slot and the approvers'. Each machine makes its
own keys; no key, key file or token is baked into an image.

### Enrollment into a group

A machine joins a group by one of four ways of enrollment:

| Way | How | The request travels |
| --- | --- | --- |
| E1 | pairing over SSH: `tsm pair --server --group <group>`, the app's pairing choice "Joins *group*" | the pairing itself (`pair.record` with the group) |
| E2 | files: `tsm enroll --request` writes the request, an approver admits it (`tsm groups admit`), `tsm enroll --import` reads the answer | a person carries the files |
| E3 | a single-use token (`tsm groups token`, 60 minutes by default) and the group's bundle in the deployment: `TSM_ENROLL_TOKEN` (or `TSM_ENROLL_TOKEN_FILE`) and `TSM_ENROLL_BUNDLE_FILE` at the first `tsm start` | the group's tsm server, the approvers' relay mailboxes, or a writable group's control location |
| E4 | the machine's platform identity under the group's signed enrollment policy: `TSM_ENROLL_PROOF` (`aws-sts`, `aws-iid`, `gcp`, `azure`, `kubernetes`) and the bundle | as E3 |

This diagram shows E3 and E4 through the group's tsm server.

![A machine enrolled into a group](images/diagrams/flows/32-enroll.svg)

<!-- diagram 32-enroll
```mermaid
sequenceDiagram
  participant M as Machine (service, enrollment mode)
  participant V as Group's tsm server
  participant A as Approver or enrollment agent
  Note over M: keys made (identity, approver, slot), the bundle read
  Note over M: the proof made: the token's HMAC, or the platform's evidence
  M-&gt;&gt;V: POST /v1/enroll: enroll.request (signed request, proof)
  Note over V: the pinned identity key proved first, then kept sealed for the client's admins
  V--&gt;&gt;M: enroll.accepted (id, waiting)
  A-&gt;&gt;V: store.enrollments (at every sync)
  Note over A: signatures, group, proof checked: token unused and unexpired, or the policy's rules matched
  A-&gt;&gt;A: the group key file written with the member's slot
  A-&gt;&gt;V: store.enroll.answer (approve)
  M-&gt;&gt;V: POST /v1/enroll/status (at most once a minute)
  V--&gt;&gt;M: enroll.state (approved, where the key file is)
  Note over M: reads the key file, takes the pins and versions seen, serves
```
-->

The token is passed to the service executable's enrollment mode on stdin,
never in the service's environment; the request travels by the first way
the bundle gives that takes it and goes again every hour while the
machine is no member (a machine still enrolling fetches its key file
every 5 seconds). An approver takes a request only when its signatures
verify and it names a group the realm keeps. A token request waits for a
person unless the policy says `tokens: auto`.

Under E4 the policy decides (`tsm groups policy`, the app's "Enrollment
policy…"): its rules name per platform at least the account, project,
tenant or the cluster's issuer and namespace, with `maxMembers`,
`expires`, `confirm` and `staleAfter`. An enrollment agent, an approver
key the policy names, admits a request it covers at once unless
`confirm` is set (audited `enrolled:policy`, told as
`enrollment_admitted`); otherwise the request waits in the app with what
the proof showed. The new member records `enrolled:policy` in its own
audit, which raises a first-use alert on the approvers. A member the
policy admitted whose audit stops for `staleAfter` (24 hours by default)
is removed and revoked at the agent's next refresh.

Fails with: `denied` reason `enroll_token` (a used, expired or wrong
token), `denied` reason `enroll_policy` (a proof that does not verify,
was presented before, or matches no rule; the group full; the policy
expired), `unavailable` reason `platform` (the platform cannot be asked),
and a machine more than one protocol version apart (reason `versions`).
A refused request is audited and told as `enrollment_refused`.

### A server group's security profile

The members of a group take the group's security profile (protocol.md
6.12, 6.28), set by an approver.

![A group's security profile set](images/diagrams/flows/33-group-profile.svg)

<!-- diagram 33-group-profile
```mermaid
sequenceDiagram
  participant A as App or tsm (approver)
  participant S as Service (approver)
  participant F as Group key file
  participant M as Member
  A-&gt;&gt;S: group.profile (group, dev-server, master password)
  Note over S: statement tsm-profile-v1 for group:[group], signed by this approver
  S-&gt;&gt;F: written: the statement, the vaults it may not serve taken off
  S--&gt;&gt;A: ok (profile, version, removed)
  Note over S: audited security_profile, event security_profile
  M-&gt;&gt;F: next fetch
  Note over M: its own statement first, else the group's, checked against the approvers
  Note over M: serves only the vaults the profile allows
```
-->

`tsm groups profile <group> <profile>` and the app's Server groups ›
"Security profile…" send it; a development profile needs the master
password typed again, `production` none. A member whose own statement
verifies keeps its own; one without a statement that verifies runs
`production`. `group.vaults.set` naming a vault the group's profile may
not serve is refused (`denied`, reason `profile`); a member whose key file
names one anyway refuses the whole file and serves nothing.

### A function's gateway session

A function reaches a group member in server mode over HTTPS inside its
network (L-B, protocol.md 6.30). It trusts the group's approver keys, never
a member or a certificate authority.

![A function's gateway session](images/diagrams/flows/34-gateway.svg)

<!-- diagram 34-gateway
```mermaid
sequenceDiagram
  participant F as Function (serverless library)
  participant P as Platform (STS, metadata, issuer)
  participant G as Gateway (group member)
  participant S as Its service
  F-&gt;&gt;P: platform proof bound to the nonce and the group
  F-&gt;&gt;G: POST /v1/session: gateway.auth (proof, nonce)
  Note over G: proof verified against TSM_GATEWAY_TRUST, mapped to a subject
  G--&gt;&gt;F: gateway.session (token, subject, identity, member statement, tls, signature)
  Note over F: statement under the configured approver keys, signer an active member, signature, TLS certificate hash
  F-&gt;&gt;G: POST /v1/client: get or getMany (Authorization: Tsm token)
  G-&gt;&gt;S: the request, on a client session named gateway [subject]
  Note over S: grants, profile, rate limits and audit of the client endpoint
  S--&gt;&gt;G: values
  G--&gt;&gt;F: values
```
-->

The session lasts 15 minutes; a warm function answers from its session,
and the function talks to the gateway over no other certificate than the
one the session names, so a load balancer must pass TCP through. A call no
grant covers waits for an approval when the function asks to wait;
otherwise it is refused at once with `denied` reason `approval_needed`.
The subject is `aws:<account>:<role>`, `gcp:<project>:<email>`,
`azure:<tenant>:<objectId>` or `k8s:<cluster>/<namespace>/<sa>`, and a
grant names it as `gateway <subject>`. Fails with: 400 `malformed`, 401
`denied` reason `session`, 403 `denied` reason `identity`, 429
`rate_limited` (10 failed proofs a minute block an address for an hour,
100 sessions a minute per subject), 503 `unavailable`; the function's
check refuses a session for its reason (`format`, `group`, `member`,
`signature`, `tls`, `expired`). The libraries in Dart, Go, Node.js, Python
and Java retry a refused or dropped connection within their retry window;
the [serverless guide](serverless.md) has them.

## The approval link

### Opened directly

This diagram shows an approver opening the link to a host's address.

![The approval link, opened directly](images/diagrams/flows/35-link-direct.svg)

<!-- diagram 35-link-direct
```mermaid
sequenceDiagram
  participant D as Approver's service
  participant H as Host's service
  D-&gt;&gt;H: TCP to the host's approval-link address
  D-&gt;&gt;H: Noise KK message 1 (device)
  H-&gt;&gt;D: Noise KK message 2 (host)
  D-&gt;&gt;H: ready
  H-&gt;&gt;D: linkKey (when the approver came under the old key)
  H-&gt;&gt;D: approval_needed (every waiting prompt)
```
-->

Afterwards the host sends `approval_needed`, `approval_closed`,
`devicechange_needed`, `devicechange_closed` and `linkKey`; the approver
sends `approve`, `grant`, `revoke`, `keychange`, `devicechange.answer`,
`settings.get` (answered `deviceSettings`), `settings.set` and `linkKey`,
each answered `ok` or `error`; either side sends `rekey` after 2^20 frames
or an hour. The host listens only on its configured
approval-link address and only while unlocked. A link that ends is opened
again after 5 seconds, doubling up to 5 minutes.

### The link through a relay server

This diagram shows the link through a relay server, when the host's
address does not answer.

![The approval link through a relay server](images/diagrams/flows/36-link-relay.svg)

<!-- diagram 36-link-relay
```mermaid
sequenceDiagram
  participant H as Host's service
  participant R as Relay server
  participant D as Approver's service
  H-&gt;&gt;R: WebSocket /v1/link/id (waits, while unlocked)
  Note over D: the host's address does not answer
  D-&gt;&gt;R: WebSocket /v1/link/id
  D-&gt;&gt;H: Noise KK messages 1 and 2, ready, through the relay
```
-->

The pairing agreed on the relay and a random link id; the channels are
`<id>-g` (the giving device as host) and `<id>-r`. In token mode both sides
send the relay's instance token. A relay that refuses is shown as
`unreachable` with the relay's reason. The relay ends a channel after 24
hours alone; the host opens it again. The relay sends a text frame `ping`
every 30 seconds on every pairing channel and approval link
(`link.pingSeconds`; 0 switches it off), so a reverse proxy's idle timeout
does not close a quiet link; both sides ignore it, since everything they
send is binary.

## Device changes

This diagram shows a device revoked on one device and approved on another.

![A device change](images/diagrams/flows/37-device-change.svg)

<!-- diagram 37-device-change
```mermaid
sequenceDiagram
  participant A as App (device 1)
  participant S as Service (device 1)
  participant D as Service (device 2)
  participant B as App (device 2)
  A-&gt;&gt;S: device.change (the device: revoke, slot or forget)
  S--&gt;&gt;A: deviceChange (pending, the approvers)
  S-&gt;&gt;D: devicechange_needed (over the link)
  D-&gt;&gt;B: event devicechange_needed (host/id)
  B-&gt;&gt;D: devicechange.approve (approve or never)
  Note over D: sign the change (tsm-devicechange-v1)
  D-&gt;&gt;S: devicechange.answer (the signed change)
  S-&gt;&gt;D: devicechange_closed
  Note over S: record it, revoke, write the format-2 vaults without the slot
  S-&gt;&gt;A: event device_change (done, the vaults rewritten)
```
-->

A device change revokes a device, sets its slot key by hand or forgets a
revoked device; the app alone sends it. The approvers are the devices
recorded at pairing other than the one changed; the answer counts only from
one of them, signed with the approver key the host recorded. With no such
approver, `device.change` carries the master password, sealed under the
bundle key, and the device signs the change itself (`by: masterPassword`).
A revocation writes every format-2 vault this machine holds again without
the revoked device's slot. `device.changes` lists the changes waiting,
`device.change.cancel` drops one. Fails with: `denied` `password_needed`
(no other approver and no master password), `denied` `bad_password`
(counted), `not_found` (no paired device), `malformed` (this device
itself, a device not revoked for `forget`, a slot key that cannot be read),
`locked`, `denied` `wrong_executable` (not the app); a refusal by the
approver comes as the event `device_change` with the state `refused`, and
a change that cannot be carried out with `failed`.

A server in server mode revoked: its key file `hosts/<host>.tsmx` is
deleted with the revocation. Its record names the keys of the vaults its
key file gave it, which the app offers to rotate as for any revoked device.

## Device settings

This diagram shows a paired host's device settings changed from the app
over the approval link.

![A host's settings over the approval link](images/diagrams/flows/38-link-settings.svg)

<!-- diagram 38-link-settings
```mermaid
sequenceDiagram
  participant A as App (approver)
  participant D as Service (approver)
  participant H as Service (host)
  A-&gt;&gt;D: link.settings.get (host)
  D-&gt;&gt;H: settings.get (over the link)
  H--&gt;&gt;D: deviceSettings
  D--&gt;&gt;A: deviceSettings (host)
  A-&gt;&gt;D: link.settings.set (host, device)
  D-&gt;&gt;H: settings.set
  Note over H: change the settings, write the audit log
  H--&gt;&gt;D: ok (nextUnlock)
  D--&gt;&gt;A: ok (nextUnlock)
```
-->

On its own machine the app sends `settings.get` and `settings.set` to its
service; `tsm settings` does the same, with the master password sealed
under the bundle key for every change (or on a connection that claimed the
service). The host takes a link's settings only from an approver it
recorded at pairing. Settings in `nextUnlock` apply at the next unlock.
Fails with: `denied` `password_needed` or a wrong password (`tsm`),
`locked`, `malformed` `settings`, `not_found` `store`, `unavailable`
`link` (the host not reached), and the host's own refusal with its kind
and reason.

## Sync

### The refresh of a vault on GitHub

This diagram shows the service's refresh of a `github:` vault.

![The refresh](images/diagrams/flows/39-sync-refresh.svg)

<!-- diagram 39-sync-refresh
```mermaid
sequenceDiagram
  participant S as Service
  participant G as GitHub
  participant A as App
  Note over S: the refresh is due (every refreshMinutes)
  S-&gt;&gt;G: conditional request for the branch (ETag)
  G--&gt;&gt;S: 304 not modified (nothing more)
  S-&gt;&gt;G: when it moved: read head, file, head again
  Note over S: reopen with the held keys (into the offline cache when on)
  S-&gt;&gt;A: event store_changed (store, revision)
  A-&gt;&gt;S: vaultKeys, vaultFile (reopen)
```
-->

A branch that did not move costs one conditional request and no API quota.
A vault the primary lists anew, or with new keys, is opened; one it no
longer lists is dropped. Every change of a store's state is sent as
`store_state`. The refresh never runs during a save.

### A save while another device moved the branch

A save of a vault file (up to 4 MiB) is one request to GitHub: the file
written over the blob it replaces, which GitHub refuses when the file moved
(about 1.4 s). A larger file goes as a blob, tree and commit with a ref
update that is not forced. This diagram shows a save that meets another
device's commit.

![A save merged with another device's commit](images/diagrams/flows/40-sync-save.svg)

<!-- diagram 40-sync-save
```mermaid
sequenceDiagram
  participant A as App
  participant S as Service
  participant G as GitHub
  A-&gt;&gt;S: save (store, bytes, baseRevision)
  S-&gt;&gt;G: write the file over the blob it replaces (one request)
  G--&gt;&gt;S: refused (the file moved)
  S-&gt;&gt;G: read the new head and file
  Note over S: merge three-way (base, ours, theirs)
  S-&gt;&gt;G: commit again (up to 3 attempts)
  S-&gt;&gt;A: event store_changed
  S--&gt;&gt;A: ok (conflicts, if any)
```
-->

Fails with: `denied` `stale_base` (the app saved over a revision the file
has moved past: it reopens and the user saves again), `branch_moving` (the
branch kept moving through every attempt), `history_rewritten` (below),
`needs_unlock` (the vault's key changed), `offline` and `token_expired`
(the store is on the copy held, with the offline cache on).

### Offline

This diagram shows a vault through an outage, with the vaults in memory
only (the default).

![An outage](images/diagrams/flows/41-sync-offline.svg)

<!-- diagram 41-sync-offline
```mermaid
sequenceDiagram
  participant S as Service
  participant G as GitHub
  participant A as App
  S-&gt;&gt;G: read the vault
  G--&gt;&gt;S: no network, or the token refused
  Note over S: keeps serving the copy it holds
  S-&gt;&gt;A: event store_state (offline or token_expired, source cache)
  A-&gt;&gt;S: save (an edit)
  S--&gt;&gt;A: ok, pending (notPushed 1)
  Note over S: retried after 1, 2, 4 minutes, up to 30
  S-&gt;&gt;G: read again once reachable
  S-&gt;&gt;G: the waiting edit, merged onto the branch, committed
  S-&gt;&gt;A: event store_state (current)
```
-->

A refused token is not tried again until `reload` or the next unlock. The
waiting edit lives in memory only: the lock or a stop drops it, and the app says
so. A locked or restarted service holds no copy: an unlock without GitHub is
refused with `offline` (or `token_expired`), reason `no_copy`, and the app says
to unlock again once GitHub answers; a vault never fetched is `unavailable`.
With the offline cache on, the service opens a vault from its last file on the
disk after a restart too, but refuses a `save` while the store is on that copy
(`offline`, `token_expired`); only the service's own writes to the primary wait
and are written at the next refresh. The phone keeps no cache and holds an
unwritten save in memory like the default (below).

### A conflict

This diagram shows a conflict from the merge to its settling.

![A conflict](images/diagrams/flows/42-sync-conflict.svg)

<!-- diagram 42-sync-conflict
```mermaid
sequenceDiagram
  participant S as Service
  participant A as App
  participant U as User
  Note over S: merge: both sides changed one field
  Note over S: keep the newer value, the other into history, record tsm.conflict
  S--&gt;&gt;A: save answered with its conflicts
  A-&gt;&gt;U: Conflicts screen
  U-&gt;&gt;A: settle the field
  A-&gt;&gt;S: save
```
-->

A field only one side changed takes that side; only a real conflict is
recorded, in the entry's custom data, until it is settled.

### History compaction

This diagram shows a compaction and how other devices follow it.

![History compaction](images/diagrams/flows/43-sync-compaction.svg)

<!-- diagram 43-sync-compaction
```mermaid
sequenceDiagram
  participant A as App
  participant S as Service
  participant G as GitHub
  participant O as Other device
  A-&gt;&gt;S: compact (repository, retentionDays 0)
  S-&gt;&gt;G: git push: a new root commit, Tsm-Compacted-From (expecting the old head)
  S--&gt;&gt;A: compacted (old head, new head)
  O-&gt;&gt;G: refresh: the branch moved
  Note over O: the root names the old head: follow silently
```
-->

The app compacts with retention 0 after every key change; `tsm compact`
and "Compact now" use the repository's retention. Each vault repository's
workflow runs the same cut daily by its `.tsm/compaction.yaml` (90 days
kept by default). Fails with `denied` `branch_moving` when saves kept
landing (three attempts).

### The force-push question

This diagram shows a branch rewritten without a compaction.

![The force-push question](images/diagrams/flows/44-sync-force-push.svg)

<!-- diagram 44-sync-force-push
```mermaid
sequenceDiagram
  participant A as App
  participant S as Service
  participant G as GitHub
  A-&gt;&gt;S: save
  S-&gt;&gt;G: the branch moved: no base, no compaction trailer
  S--&gt;&gt;A: denied history_rewritten
  S-&gt;&gt;A: event store_state (rewritten)
  Note over A: ask: take the file on GitHub, or merge this copy over it
  A-&gt;&gt;S: history.resolve (take remote or merge)
  S-&gt;&gt;G: merge without a base, push (or read the remote)
```
-->

Until the user answers, the store is not refreshed. "Merge" keeps
everything of both sides, since without a base nothing counts as deleted.

### The phone's refresh

This diagram shows the phone's refresh in the foreground and the
background.

![The phone's refresh](images/diagrams/flows/45-sync-phone.svg)

<!-- diagram 45-sync-phone
```mermaid
sequenceDiagram
  participant U as User
  participant P as Mobile app
  participant G as GitHub
  Note over P: foreground, every 15 minutes (5 at least)
  P-&gt;&gt;G: conditional request per vault
  P-&gt;&gt;G: write a save not written yet (merged)
  U-&gt;&gt;P: pull to refresh
  P-&gt;&gt;G: refresh now
  Note over P: background: read-only refresh until the background lock (30 s)
  Note over P: back in the foreground: lock, or refresh now
```
-->

In the background the copies in memory follow other devices, but nothing is
written to GitHub or the device, and next keys and pending saves wait for
the foreground.

## Sharing

### A member key made and exchanged

This diagram shows two people exchanging member keys.

![Exchanging member keys](images/diagrams/flows/46-share-member-key.svg)

<!-- diagram 46-share-member-key
```mermaid
sequenceDiagram
  participant A as Alice's app
  participant B as Bob's app
  Note over A: Sharing opened the first time: make the member key, save the primary
  A-&gt;&gt;B: public key as text, file or QR code
  Note over B: compare the fingerprint's first 20 characters with Alice
  Note over B: add a member entry, save the primary
```
-->

The member key lives in the primary's `tsm.sharing` group; the check marks
the member entry as compared. The public key travels with the id of the
key Alice's shares are signed with, and the fingerprint covers both, so
Bob's member entry records the signing key he compared.

### A shared vault created and opened

This diagram shows a shared vault created by one member and opened by
another.

![Creating and joining a shared vault](images/diagrams/flows/47-share-vault.svg)

<!-- diagram 47-share-vault
```mermaid
sequenceDiagram
  participant A as Alice's app
  participant S as Alice's service
  participant G as GitHub
  participant B as Bob's app
  A-&gt;&gt;S: vault.create (file, recipients file)
  S-&gt;&gt;G: the vault file
  S-&gt;&gt;G: the primary, listing it
  S-&gt;&gt;G: the recipients file (a second commit)
  B-&gt;&gt;G: vault.recipients (location, Bob's token)
  Note over B: open the recipients file with his member key
  Note over B: list the vault and its keys in his primary, reload
```
-->

The primary is written after the vault file, so it never lists a vault
that does not exist. Fails with: `target_exists` (a file is there already),
`notAMember` (the recipients file is not encrypted to Bob's key).

### A member added and removed

This diagram shows a member added and another removed.

![Adding and removing a member](images/diagrams/flows/48-share-members.svg)

<!-- diagram 48-share-members
```mermaid
sequenceDiagram
  participant A as App
  participant S as Service
  participant G as GitHub
  A-&gt;&gt;S: vault.recipients.set (one more member, baseRevision)
  S-&gt;&gt;G: the recipients file
  A-&gt;&gt;S: remove: new keys listed in the primary, save
  A-&gt;&gt;S: save (re-keyed vault, recipients file)
  S-&gt;&gt;G: both files in one commit, without force
  Note over A: offer to mark the entries for rotation
```
-->

Fails with `denied` `stale_base` when the recipients file or the vault
moved meanwhile. The other members take the new keys when their app reads
the recipients file again.

### A single entry shared

This diagram shows an entry shared through a shared vault's inbox folder.

![A share through the inbox folder](images/diagrams/flows/49-share-inbox.svg)

<!-- diagram 49-share-inbox
```mermaid
sequenceDiagram
  participant A as Alice's app
  participant G as GitHub (shared vault)
  participant B as Bob's app
  Note over A: write the share to Bob's member key
  A-&gt;&gt;G: inbox.put (inbox/fingerprint/date-random.age)
  B-&gt;&gt;G: inbox.list at each sync
  B-&gt;&gt;G: inbox.read
  Note over B: import into a group
  B-&gt;&gt;G: inbox.delete
```
-->

Alice's app signs the share with her member signing key; Bob's app checks
the signature against the signing key recorded for Alice before it offers
the import, and refuses a share signed by another key. A share can also go
as armoured text or a `.tsmshare` file, signed too, or as a QR code (while
it fits, 2,953 characters), which carries it unsigned and is said to be,
imported from a paste, a file or a scan.
A package older than 30 days is deleted by whichever member syncs next.

This diagram shows an entry shared through a relay server's mailbox.

![A share through a relay mailbox](images/diagrams/flows/50-share-mailbox.svg)

<!-- diagram 50-share-mailbox
```mermaid
sequenceDiagram
  participant A as Alice's app
  participant S as Alice's service
  participant R as Relay server
  participant B as Bob's app
  A-&gt;&gt;S: relay.put (relay, members, package)
  S-&gt;&gt;R: PUT into Bob's mailbox (instance token)
  B-&gt;&gt;R: challenge, answered with his member key
  B-&gt;&gt;R: list, fetch
  Note over B: import
  B-&gt;&gt;R: delete
```
-->

Fails with `unavailable` `relay` (no instance token, or the relay's
limits).

## Rotation

### A vault's keys by hand

This diagram shows the Keys screen rotating a vault's keys at once.

![Rotating a vault's keys](images/diagrams/flows/51-rotate-hand.svg)

<!-- diagram 51-rotate-hand
```mermaid
sequenceDiagram
  participant A as App (Keys)
  participant S as Service
  Note over A: make the new keys
  A-&gt;&gt;S: save the primary with the new keys
  A-&gt;&gt;S: save each vault re-keyed
  A-&gt;&gt;S: compact (retention 0)
  Note over A: offer copies of the new keys and the emergency sheet
```
-->

A re-keyed save is never merged: a moved file is `stale_base`. An
interrupted run is finished at the next start.

### The servers' key files follow

Whatever changes a vault's entry in the primary's list (a rotation by hand
or guided: prepare, switch, finish, cancel; a token renewed into the list;
a shared vault re-keyed for its members; a vault moved, removed or added)
reaches every server in server mode that serves the vault: each approver's
service compares the list with what it last wrote into the servers' key
files (at its unlock, after each save of the primary, after a refresh that
brought another device's change, after `token.set` and the vault requests)
and writes the changed entries into each server's file, a removed vault
taken off. The server takes the new keys at its next refresh; while the
re-keyed file is not written yet, its old keys still open it. The
approver records what the server now holds: the key ids in its device
record and its part in the running rotations, so a guided rotation no
longer waits for a server once its file holds the new key, and never for
one that does not serve the vault.

### The guided rotation across devices

This diagram shows a guided rotation across two devices.

![The guided rotation](images/diagrams/flows/52-rotate-guided.svg)

<!-- diagram 52-rotate-guided
```mermaid
sequenceDiagram
  participant A as App (device 1)
  participant P as The primary
  participant D as Service (device 2)
  A-&gt;&gt;P: prepare: next keys, rotation record (14 days)
  D-&gt;&gt;P: at its next sync: take the next keys, record their ids
  A-&gt;&gt;P: switch: the next keys become the keys, vaults re-keyed
  Note over D: with the next keys it opens the new files
  A-&gt;&gt;P: finish: old keys dropped, one slot, history cut
```
-->

The app lists the devices still pending. A device holding only the old key
serves its last copy read-only and refuses saves until the key arrives.
Cancel is possible before the switch only. A second rotation of the same key
is refused while the first runs.

### A member key

This diagram shows a member key rotated.

![Rotating a member key](images/diagrams/flows/53-rotate-member.svg)

<!-- diagram 53-rotate-member
```mermaid
sequenceDiagram
  participant A as App
  participant S as Service
  Note over A: new member key beside the old one, rotation record
  A-&gt;&gt;S: vault.recipients.set for every shared vault (both keys)
  Note over A: 14 days, or finish now
  A-&gt;&gt;S: vault.recipients.set (the old key dropped)
  Note over A: old key and record removed
```
-->

### A shared vault's keys

This diagram shows a shared vault's keys rotated.

![Rotating a shared vault's keys](images/diagrams/flows/54-rotate-shared.svg)

<!-- diagram 54-rotate-shared
```mermaid
sequenceDiagram
  participant A as App
  participant S as Service
  Note over A: rotation record in the shared vault
  A-&gt;&gt;S: new keys listed in the primary, save
  A-&gt;&gt;S: save the vault re-keyed with its recipients file
  Note over A: at the finish
  A-&gt;&gt;S: compact
```
-->

### The device's own key pairs

This diagram shows a device rotating its approver and link key pairs and
its service's identity key.

![Rotating the device's key pairs](images/diagrams/flows/55-rotate-device.svg)

<!-- diagram 55-rotate-device
```mermaid
sequenceDiagram
  participant A as App (Keys)
  participant S as Service
  participant H as Paired hosts
  A-&gt;&gt;S: keys.rotate (approver, link, identity)
  Note over S: key-change statement, grants signed again, save
  Note over S: identity: the old key signs the new one
  S-&gt;&gt;H: keychange, linkKey (over the link)
  S--&gt;&gt;A: keysRotated (delivered, pending)
```
-->

Hosts not reached get the new keys at later refreshes, at most every 15
minutes; the previous link key stays usable for 14 days. A server in server
mode finds the key-change statement in its key file, which the approver
writes with its grants signed again and signs with the new key: the server
takes the statement (signed by the old key it recorded) and then the
file. The admins follow
a new identity key at their next connection by the statement the old key
signed. A system-installed service's identity key is not rotated
(`unsupported`, reason `system_install`).

## GitHub access

### Signing in with the GitHub App

This diagram shows the device flow sign-in.

![Signing in with GitHub](images/diagrams/flows/56-github-sign-in.svg)

<!-- diagram 56-github-sign-in
```mermaid
sequenceDiagram
  participant A as App or tsm login
  participant S as Service
  participant G as GitHub
  participant U as User
  A-&gt;&gt;S: github.signIn
  S-&gt;&gt;G: POST /login/device/code
  S--&gt;&gt;A: deviceCode (user code, address)
  U-&gt;&gt;G: enter the code on github.com
  S-&gt;&gt;G: poll for the access token
  Note over S: keep the session in the keychain
  S-&gt;&gt;A: event github_sign_in (signed_in, login)
```
-->

The service renews the access token 5 minutes before its 8 hours end, and
after a refused request (at most once a minute). Fails with: `expired`,
`denied`, `bad_client_id` while polling; `not_found` `no_github_app`,
`unsupported` `no_keychain`, `offline` for the request; a refused refresh
token leaves the state `sign_in_again`. `github.signOut` (`tsm logout`)
returns to the pasted tokens.

### A pasted token and its renewal

This diagram shows a pasted token checked and kept.

![A pasted token](images/diagrams/flows/57-github-token.svg)

<!-- diagram 57-github-token
```mermaid
sequenceDiagram
  participant A as App (Keys)
  participant S as Service
  participant G as GitHub
  A-&gt;&gt;G: open the new-token page, filled in
  A-&gt;&gt;S: token.set (repository, token)
  S-&gt;&gt;G: read the repository and its branch
  S-&gt;&gt;G: create and delete a short-lived branch
  Note over S: keep it in the keychain with its expiry
  S--&gt;&gt;A: tokenSet (where, expires)
```
-->

The expiry starts the reminders (`key_expiry`, from 14 days before). Fails
with `denied` `token_refused`, `token_no_access` or `token_read_only`.

## The browser

### The list at a field

This diagram shows the page's logins listed at a field.

![The list at a field](images/diagrams/flows/58-browser-list.svg)

<!-- diagram 58-browser-list
```mermaid
sequenceDiagram
  participant P as Content script
  participant B as Background
  participant H as tsm-browser-host
  participant S as Service
  P-&gt;&gt;B: tsm.openList (icon, shortcut or menu)
  B--&gt;&gt;P: a token, the list page
  P-&gt;&gt;B: tsm.list (from the list page)
  B-&gt;&gt;H: status, then match (url, frameUrl)
  H-&gt;&gt;S: match
  S--&gt;&gt;H: matches (entry ids, titles, user names)
  H--&gt;&gt;B: candidates
  B--&gt;&gt;P: the list
```
-->

The background takes the frame and its address from the browser, never
from the page. Each host request is a short-lived host process. No values
travel in this step. Fails with: no host (`unreachable`), `not_running`,
`locked`, `malformed` `url`.

### The fill

This diagram shows a login filled.

![The fill](images/diagrams/flows/59-browser-fill.svg)

<!-- diagram 59-browser-fill
```mermaid
sequenceDiagram
  participant L as List page
  participant B as Background
  participant H as tsm-browser-host
  participant S as Service
  participant P as That frame
  L-&gt;&gt;B: tsm.fill (token, entry)
  B-&gt;&gt;H: fill (entry, url)
  H-&gt;&gt;S: match (the entry still matches?)
  H-&gt;&gt;S: getMany (UserName, Password, totp)
  S--&gt;&gt;H: values
  H--&gt;&gt;B: user name, password, code
  B-&gt;&gt;P: tsm.doFill to that one frame
```
-->

Fails with `denied` `not_matched` when the entry no longer matches the
page.

### The browser approval

This diagram shows a browser's first lookup approved.

![The browser approval](images/diagrams/flows/60-browser-approval.svg)

<!-- diagram 60-browser-approval
```mermaid
sequenceDiagram
  participant H as tsm-browser-host
  participant S as Service
  participant A as App
  H-&gt;&gt;S: match (no grant covers these logins)
  S-&gt;&gt;A: event approval_needed (browser, url, logins)
  S-&gt;&gt;H: progress (pending approval)
  A-&gt;&gt;S: approve (once, always or never)
  S--&gt;&gt;H: matches
```
-->

"Always in this browser" ("Always" on Windows) writes grants for the host as
started by that browser; "This time" lets the logins be read for ten minutes,
across the list's and the fill's host processes; the lock forgets it. With no
approver connected, or refused, the list is empty.

### A proposal saved

This diagram shows a new login offered and saved.

![A proposal saved](images/diagrams/flows/61-browser-proposal.svg)

<!-- diagram 61-browser-proposal
```mermaid
sequenceDiagram
  participant P as Content script
  participant B as Background
  participant H as tsm-browser-host
  participant S as Service
  participant A as App
  P-&gt;&gt;B: tsm.captured (at submit)
  B-&gt;&gt;H: check (url, user name, password)
  H--&gt;&gt;B: new, changed or known
  B-&gt;&gt;P: tsm.showBar (top frame)
  P-&gt;&gt;B: Save
  B-&gt;&gt;H: propose
  H-&gt;&gt;S: propose
  S-&gt;&gt;A: event proposal
  S--&gt;&gt;H: accepted
  H--&gt;&gt;B: accepted, the bar closes
```
-->

A known login brings no bar; a site in the never-list neither. The bar
also appears on the page the form led to; the password stays in the
background for two minutes at most. In the app the proposal updates a
login, becomes a new one, or is dropped. Fails with `unavailable`
`no_app` (no app attached) and `denied` `not_allowed_op`.

### Safari

This diagram shows a request from Safari.

![A request from Safari](images/diagrams/flows/62-browser-safari.svg)

<!-- diagram 62-browser-safari
```mermaid
sequenceDiagram
  participant E as Safari extension
  participant N as Native handler (app)
  participant H as tsm-browser-host
  participant S as Service (App Group socket)
  E-&gt;&gt;N: sendNativeMessage (session, request)
  N-&gt;&gt;H: start one host per session, framed request
  H-&gt;&gt;S: the same requests as in the other browsers
  S--&gt;&gt;H: answer
  N--&gt;&gt;E: answer
```
-->

## Passkeys

### In the browser: signing in

This diagram shows a sign-in with a passkey in the browser.

![Signing in with a passkey in the browser](images/diagrams/flows/63-passkey-get.svg)

<!-- diagram 63-passkey-get
```mermaid
sequenceDiagram
  participant W as Page script
  participant B as Background
  participant H as tsm-browser-host
  participant S as Service
  W-&gt;&gt;B: navigator.credentials.get (through the content script)
  B-&gt;&gt;H: status, passkeys (url, rpId)
  H-&gt;&gt;S: passkeys
  S--&gt;&gt;H: passkeyCandidates
  Note over B: the user picks one in the extension's list
  B-&gt;&gt;H: passkeyGet (entry, hash of the client data)
  H-&gt;&gt;S: passkeyGet
  S--&gt;&gt;H: passkeyAssertion (signed by the service)
  H--&gt;&gt;B: the assertion
  B-&gt;&gt;W: the credential
```
-->

The background builds the client data with the frame's origin from the
browser. None, or the service not running: the browser's own WebAuthn
takes over. Fails with `denied` `rp_id`, `not_matched`, `unavailable`
`key`.

### In the browser: creating a passkey

This diagram shows a passkey created in the browser.

![Creating a passkey in the browser](images/diagrams/flows/64-passkey-create.svg)

<!-- diagram 64-passkey-create
```mermaid
sequenceDiagram
  participant B as Background
  participant H as tsm-browser-host
  participant S as Service
  participant A as App
  B-&gt;&gt;H: status, passkeyCreate (rpId, user, algorithms)
  H-&gt;&gt;S: passkeyCreate
  S-&gt;&gt;A: event approval_needed (save a passkey for this site)
  A-&gt;&gt;S: approve (once)
  Note over S: make the key, keep it in the site's login
  S--&gt;&gt;H: passkeyCreated
  H--&gt;&gt;B: the new credential
  Note over B: client data, the answer to the page
```
-->

The service checks the algorithm first, then the excluded credentials,
then asks. Fails with: `unsupported` `algorithm`, `denied` `excluded` (the
page gets `InvalidStateError`), `no_approver`, `refused`, `timeout`,
`unavailable` `no_vault` or `offline`.

### On macOS through AutoFill

This diagram shows the AutoFill provider signing in and creating a passkey.

![Passkeys through macOS AutoFill](images/diagrams/flows/65-passkey-macos.svg)

<!-- diagram 65-passkey-macos
```mermaid
sequenceDiagram
  participant M as macOS
  participant X as AutoFill extension
  participant A as App
  A-&gt;&gt;X: sealed snapshot with the passkeys (after each unlock)
  M-&gt;&gt;X: passkey request
  Note over X: Touch ID, open the snapshot, sign
  X--&gt;&gt;M: assertion
  M-&gt;&gt;X: passkey registration
  Note over X: make the key, add it to the pending file
  Note over A: next sync: save the pending passkeys into a vault
```
-->

The extension signs itself; the service is not involved. A pending passkey
works at once, before the app saves it.

### On Android

This diagram shows a passkey request on Android.

![Passkeys on Android](images/diagrams/flows/66-passkey-android.svg)

<!-- diagram 66-passkey-android
```mermaid
sequenceDiagram
  participant M as Credential Manager
  participant C as TomSecretsCredentialService
  participant P as Passkey activity
  participant E as App engine
  M-&gt;&gt;C: begin get or create
  C--&gt;&gt;M: the site's passkeys (from the identities the app handed over)
  M-&gt;&gt;P: the user picks one
  Note over P: caller check, BiometricPrompt
  P-&gt;&gt;E: passkey request (running app, or passkeyMain)
  E--&gt;&gt;P: assertion, or a new passkey saved first
  P--&gt;&gt;M: the response
```
-->

The caller check: a browser on the privileged-browser list names the
origin; an app must be named by the site's Digital Asset Links. A new
passkey is saved (written to GitHub, or kept as a change not yet written)
before the site gets its answer.

### On Windows through the plugin

This diagram shows Windows' passkey dialog asking the plugin.

![Passkeys on Windows](images/diagrams/flows/67-passkey-windows.svg)

<!-- diagram 67-passkey-windows
```mermaid
sequenceDiagram
  participant W as Windows passkey dialog
  participant P as Passkey plugin
  participant S as Service
  participant A as App
  W-&gt;&gt;P: GetAssertion or MakeCredential (signed request)
  Note over P: verify the request's signature, decode CTAP2
  P-&gt;&gt;S: passkeys, then passkeyGet (or passkeyCreate)
  S-&gt;&gt;A: approval prompt when no grant covers it
  S--&gt;&gt;P: passkeyAssertion or passkeyCreated
  P--&gt;&gt;W: the CTAP2 response
```
-->

Fails with: `NTE_BAD_SIGNATURE` (a request not signed by Windows), and the
service's refusals mapped to cancelled or excluded.

## Tools

### The ssh-agent

This diagram shows ssh signing with a key from the vaults.

![The ssh-agent](images/diagrams/flows/68-ssh-agent.svg)

<!-- diagram 68-ssh-agent
```mermaid
sequenceDiagram
  participant H as ssh
  participant S as Service (agent.sock)
  participant A as App
  H-&gt;&gt;S: session-bind (the server's host key)
  H-&gt;&gt;S: REQUEST_IDENTITIES
  S--&gt;&gt;H: IDENTITIES_ANSWER (the keys its grants allow)
  H-&gt;&gt;S: SIGN_REQUEST
  S-&gt;&gt;A: prompt (no grant for this host, or a key that asks to confirm)
  A-&gt;&gt;S: approve (this signature, or always for this host)
  S--&gt;&gt;H: SIGN_RESPONSE
```
-->

A forwarded agent (a later `session-bind` with forwarding) is offered only
keys with a forwarding grant, and every signature through it is confirmed
in the app. Locked, the agent waits for an unlock. Refusals are an agent
`FAILURE`; SHA-1 RSA signatures are refused.

### git's credential helper

This diagram shows git asking `git-credential-tsm` for a login.

![git's credential helper](images/diagrams/flows/69-git-helper.svg)

<!-- diagram 69-git-helper
```mermaid
sequenceDiagram
  participant G as git
  participant T as git-credential-tsm
  participant S as Service
  participant A as App
  G-&gt;&gt;T: get (host, user)
  T-&gt;&gt;S: match (pick)
  S-&gt;&gt;A: pick a login (when no grant decides)
  T-&gt;&gt;S: get (the picked entry)
  T--&gt;&gt;G: username, password
  G-&gt;&gt;T: store (a new credential)
  T-&gt;&gt;S: propose
```
-->

"Always this login" writes a grant for the helper as started by git.
`erase` is ignored; a known credential is not proposed.

### `tsm run --file`

This diagram shows a command run with a key file from the vaults.

![tsm run with a file](images/diagrams/flows/70-tsm-run-file.svg)

<!-- diagram 70-tsm-run-file
```mermaid
sequenceDiagram
  participant T as tsm run
  participant S as Service
  participant C as The command
  T-&gt;&gt;S: getMany (the --map references)
  T-&gt;&gt;S: getFile (each --file reference)
  S--&gt;&gt;T: file, chunks, end (SHA-256)
  Note over T: write to a temporary file (600 in a 700 folder)
  T-&gt;&gt;C: run with the variables
  Note over T: overwrite and delete the files
```
-->

### AWS, Docker and kubectl

This diagram shows the three tools' helpers.

![The AWS, Docker and kubectl helpers](images/diagrams/flows/71-tool-helpers.svg)

<!-- diagram 71-tool-helpers
```mermaid
sequenceDiagram
  participant W as aws, docker, kubectl
  participant T as tsm (helper)
  participant S as Service
  W-&gt;&gt;T: aws-credentials, docker get, kube-credential
  T-&gt;&gt;S: getMany (or match and get for Docker)
  S--&gt;&gt;T: values
  T--&gt;&gt;W: credential_process JSON, Docker JSON, ExecCredential
```
-->

- **AWS** reads `UserName`, `Password` and `SessionToken` and answers
  `{"Version":1, "AccessKeyId", "SecretAccessKey", ...}`.
- **Docker** picks the registry's login as git does; `list` answers without
  secrets, `store` proposes, `erase` is ignored; an unknown registry is
  Docker's "credentials not found".
- **kubectl** gets an `ExecCredential` with the certificate and key, or the
  password as a token, and the expiry.

## Import and export

This diagram shows an import.

![An import](images/diagrams/flows/72-import.svg)

<!-- diagram 72-import
```mermaid
sequenceDiagram
  participant U as User
  participant A as App (Import)
  participant S as Service
  U-&gt;&gt;A: the export file (format detected)
  Note over A: read it (Bitwarden's password when needed)
  U-&gt;&gt;A: map its vaults to vaults or groups
  Note over A: preview (a dry run)
  A-&gt;&gt;S: save each changed vault
  A-&gt;&gt;U: report (added, updated, unchanged, not imported)
  U-&gt;&gt;A: delete the export
```
-->

The import reads the export with the core, matches entries imported before
by their source id, and writes only through `save`. The report names
entries, never values.

This diagram shows an export.

![An export](images/diagrams/flows/73-export.svg)

<!-- diagram 73-export
```mermaid
sequenceDiagram
  participant U as User
  participant A as App
  U-&gt;&gt;A: Export (a vault or a group)
  A-&gt;&gt;U: KDBX needs a new password, CSV and JSON warn that they are plain text
  Note over A: write the file with the core
  A-&gt;&gt;U: save it where the user chooses
```
-->

An export runs in the app; nothing goes through the service.
