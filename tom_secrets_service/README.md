# tom_secrets_service

> Part of the **Tom Secrets Manager** by al-the-bear.
> © 2026 Peter Nicolai Alexis Kyaw — BSD-3-Clause, see [LICENSE](LICENSE).

The secrets service of the Tom Secrets Manager: a background process that
holds one user's unlocked vaults and answers local clients, the manager app
and `tsm`.

## Overview

One service runs per OS user. It opens the user's vaults (KDBX files, local
or in a GitHub repository) when the master password unlocks it, and answers
the user's programs over a local socket: a program asks for a secret by its
reference (`[env:prod]db.main`), the service resolves the reference, checks
who is asking and whether that program may have the value, and answers. It
has no UI: the manager app and `tsm` start, unlock and administer it over a
second, authenticated endpoint.

Who is asking is measured, never taken from what the client says: the peer
process's executable (or, for an interpreter, the script it runs) is read
from the operating system. Whether it may have the value is decided by
signed grants in the primary vault, and for a request no grant answers, by
an approver — the attached manager app, or a paired device reached over the
approval link. Every resolved item is written to an encrypted audit log.

Running and operating it — starting it, its folders, the lock modes, the
vaults' states, the endpoints, approvals, the logs, upgrading and
troubleshooting — is the [operator's guide](doc/user_guide.md).

The wire format of both endpoints is the
[protocol document](https://github.com/al-the-bear/tom_secrets_clients/blob/main/protocol/protocol.md);
the section numbers below refer to it. The service reaches KDBX only through
[`tom_secrets_core`](../tom_secrets_core/README.md).

## Installation

### The executable

The service ships inside the manager app's distribution, beside `tsm`
(`tsm/bin/` of the app folder; on macOS in the app bundle's
`Contents/Resources/tsm/bin/`). To build it from source:

```sh
dart build cli --target bin/tom_secrets_service.dart -o build/service
```

The bundle (`build/service/bundle/`) holds the executable in `bin/` and the
native library of `tom_pqc` (ML-DSA-65, ML-KEM-768) in `lib/`; the two ship
together. `dart compile exe` does not run `tom_pqc`'s build hook and gives an
executable without its library.

### The library

The package is also a library: the starter, the admin client, the runtime
and data directories and the keychain names (re-exported from
`package:tom_secrets_client/admin.dart`), and the service's own types for
tests and embedding.

```yaml
dependencies:
  tom_secrets_service: ^0.31.1
```

```sh
dart pub add tom_secrets_service
```

Dart SDK 3.10 or later. A program that only starts or administers the
service depends on `tom_secrets_client` and imports its `admin.dart`, which
does not link the service, the core or KDBX.

## Starting it

The service is started by the manager app or by `tsm start`, not by hand. The
starter (`tomSecretsStartService`) makes a fresh admin key, starts the
executable detached, writes one handover line to its standard input
(`TomSecretsHandover`: the admin key, the path of `bootstrap.yaml`, the
starter's PID) and closes it; the key never touches a file. The service
answers one JSON line on its standard output — `{"status":"ready",
"identity":…}`, `{"status":"already_running"}` or
`{"status":"error","code":…}` — and runs until `shutdown`, SIGTERM or
SIGHUP (the user logs out). On SIGTERM it drains first (protocol.md 6.31):
it stops taking connections and lets the requests open on its connections
finish for up to 10 seconds; a second SIGTERM stops it at once. A client
finds it not running meanwhile and tries its call again for its retry
window, so a restart fails no request. `identity` is the service's public
identity key (below), which the starter pins.

```text
tsm start --unlock
tsm status
```

| Exit code | Meaning |
| --- | --- |
| 0 | stopped |
| 2 | the handover or the bootstrap file cannot be read |
| 3 | already running |
| 4 | the runtime directory is refused (wrong owner or mode) |
| 5 | the keychain holding the device key is not available |
| 8 | the data directory is refused (no folder, another user's, or it cannot be made the user's alone) |
| 9 | the identity key cannot be read: its file (`service-identity.json`), its store (the macOS keychain, DPAPI), or a system install's; or, under a Windows service account, the install's record does not name it (`system`) |

Started with `{"identityHelper": 1}` as its first input line instead, the
executable is an admin's **identity helper**: it answers one JSON line per
request, `{"op":"verify", …}` with `{"valid"}` and `{"op":"encapsulate",
…}` with `{"ciphertext","sharedSecret"}` (base64), until its input ends.
`tsm` uses it for the two post-quantum operations of the identity exchange,
so `tsm` links none; no secret of a vault passes it.

### The in-app service

The manager app runs a service of its own by default
(`tomSecretsStartInAppService`, protocol.md 6.7): the same executable as
its child process, with a handover naming `inApp`. After its status line
the service's standard output carries its admin frames and its standard
input the app's, the protocol of the admin endpoint unchanged
(`TomSecretsService.attachInApp`, the parent process measured as the
admin). `TomSecretsServiceConfig.inApp` opens no endpoint, no ssh-agent, no
App Group socket and no approval-link listener, holds the runtime
directory's `in-app.lock` instead of `service.lock`, logs to
`service-app.log`, and keeps the approval links only while no standalone
service of the user runs. It stops when its standard input ends.

Both may run at once and are one device: the device settings container
(`device-settings.kdbx`) is written under `device-settings.kdbx.lock`, and
each takes up the other's writes at its next admin request and every
`refreshTick`.

### The pairing mode

`tsm pair` starts the executable with a pairing handover instead
(`TomSecretsPairingHandover`, run by `tomSecretsRunPairingMode`). It receives
a pairing from the giving machine's Pairing screen (storing nothing yet),
reports what it got, takes the master password `tsm` sends (three tries),
sets the machine up from what it received — the keys and tokens in the
keychain, the device settings container with this machine's approval keys
and the giving device recorded as its approver and as a host it approves
for, and `bootstrap.yaml` — and ends. `tsm` then starts it as usual and
unlocks it. A handover with `approvalLink` (`tsm pair --link`) puts it into
the device settings and tells the giving machine this address with the
keys, so the giver's service opens the approval link as soon as this
machine's service listens; a link that is no `host:port` of one address
(never every interface) is a handover that cannot be used.

A handover with `relay` (`tsm pair --relay github:<owner>/<repo>
--token-env <VAR>`, part-relay) receives through that GitHub repository
when the giving machine's pairing waits there too: after the address when
one is given (the LAN and the VPN first), else alone, with `relayToken`,
this machine's own token for the repository, which also opens the primary
when the primary is there and is kept for it like a token the bundle
carries. A relay server (`tsm pair --relay tsm:<url>`) needs no token: the
pairing meets on its WebSocket rendezvous and no token is kept; so does a
magic-wormhole mailbox server (`tsm pair --relay wormhole:ws(s)://…`), whose
mailbox carries the pairing's messages. A relay that fails ends the
pairing with code 6, its message naming the relay.

| Exit code | Meaning |
| --- | --- |
| 0 | set up |
| 2 | the handover cannot be used |
| 6 | the pairing failed |
| 7 | the setup failed |

## Configuration

Every key, setting and environment variable is in the
[configuration reference](../doc/configuration.md), which a check holds to
the code. In short:

- **`bootstrap.yaml`** in the data directory is the only configuration read
  before the unlock: the primary vault's locator (`primary`), or in server
  mode this server's key file (`host_keys`, protocol.md 6.11: no primary,
  no master password), and optionally `cache_dir`, `runtime_dir`,
  `device_key` (`auto`, `keychain`, `vault`, `keyfile`),
  `device_container`, `host`, `log_level` and `admin_executables`
  (`TomSecretsBootstrap`).

  ```yaml
  primary: github:example-org/vaults/primary.kdbx.tsmx
  device_key: auto
  host: workstation1
  ```

- **The device settings** are kept per machine, never synced, in the device
  settings container (`TomSecretsDeviceSettings` of `tom_secrets_core`); the
  manager app reads and writes them with `settings.get` and `settings.set`,
  `tsm settings` with the master password, and a trusted approver over the
  approval link (the app's `link.settings.get` and `link.settings.set`).
  They hold the lock policies, the served stores, the refresh interval, the
  offline cache (`offlineCache`, off by default), the timeouts, the approval
  link's address and the key ages.
- **The environment:** `TSM_RUNTIME_DIR` moves the runtime directory (set it
  for the service and its clients alike); the starters (the app, `tsm`) read
  `TSM_DATA_DIR` and `TSM_SERVICE`.

## What it does

### The runtime directory and the endpoints

The runtime directory (`TomSecretsRuntime`) is made the user's alone (mode
0700; on Windows the inheritance cut and only the user and SYSTEM granted)
and checked for owner and mode at every start: the directory itself, never
what a link there points to, so a directory or link another user left in
`/tmp` is refused and never used. The sockets are made mode 0600 when they
are bound. An admin (the app, `tsm`) checks both, and that the process
answering is this user's service, before it sends its key proof or a
master password (protocol.md 6.0). `service.lock` is the
single-instance lock, released by the OS when the process dies;
`service.json` names the PID, the start, the protocol and the endpoints.

The data directory (the offline cache, the audit log, the device settings,
the log, the identity key's public half) is made the user's alone at every
start too: a missing one is created with mode 0700 (on Windows the same
access list), a looser one is tightened, one another user owns is refused
(exit code 8).

| Endpoint | Linux, macOS | Windows |
| --- | --- | --- |
| client | `client.sock` | a localhost TCP port in `client.port`, the per-start token in `client.token` |
| admin | `admin.sock` | a localhost TCP port in `admin.port` |
| ssh-agent [B] | `agent.sock` | the named pipe `\\.\pipe\tsm-ssh-agent` |

**[C]** On macOS, when the service runs from the manager app's tools folder
(or is installed on its own for an app its `install.json` names) and the
app names its App Group (`TSMAppGroup` in its `Info.plist`, the
team-signed build; `tomSecretsAppGroupClientSocketFor`), the client
endpoint is also offered at
`~/Library/Group Containers/<group>/tsm/client.sock`, for the sandboxed
Safari Web Extension (protocol.md 3.1). It is removed at the stop.

The client endpoint answers `hello` with `welcome`, then `get` and `getMany`
(1 to 256 references), each resolved through `tom_secrets_core`. While the
service is locked, a waiting request tells the subscribed admins
(`unlock_needed`), sends the client `progress`, and is answered once the
service is unlocked, or `locked` when the approval timeout passes.

`welcome.features` offers `binary`, `getFile`, `match`, `propose` and
`passkey` (protocol.md 5.5, 5.8, section 8):

- `getFile` answers an attachment or a field as bytes: `file`, binary chunks
  of 256 KiB, `end` with the SHA-256; only on a connection whose `hello`
  named `binary` and `getFile`, else `unsupported`. It is checked and
  decided as `get` is. **[C]** Asked for a typed key without a field (the
  request's or the reference's `#field`), it answers a certificate's private
  key (`private-key.pem`, or the PKCS#12 bundle) and a PGP key's secret key
  (else its public key): what `tsm run --file` writes to a temporary file.
- `match` answers the login entries of a web page that an `allow` grant of
  the client covers, never a value (URL matching:
  `tom_secrets_core`'s `tomSecretsMatchLogins`), only for the browser host
  (`tsm-browser-host`) and the helpers (`tsm` and its multi-call names),
  known by their real paths beside the service
  (`TomSecretsServiceConfig.browserHostExecutables`, `helperExecutables`,
  `tomSecretsLookupExecutables`); the browser host gets no entry of a
  system vault, and no system vault's value by `get`, `getMany` or
  `getFile` (`denied`, reason `system_vault`); every `match` is audited.
  `userName` keeps one user's logins.
- Development vaults (protocol.md 7.1, 7.3): a `get`, `getMany` or
  `getFile` whose every secret is in a `development` vault is decided with
  the checks those vaults relax (`TomSecretsMetadata.relaxations`, their
  common part, `tomSecretsRequestRelaxations`): injection variables, the
  folder beside a pinned program, the default pin, a `tsm run` grant's
  command, the prompts' limits and wait. A request that also names
  another secret is decided strictly; `approval_needed` names the
  relaxations (`development`). A machine without a desktop session serves
  a development vault only when `servedStores` names it.
- The browser prompt (DP-44): the browser host's `match` that no grant
  covers asks the approvers for the page's logins in the personal and
  shared vaults (`approval_needed` with `browser` and `url`; no prompt
  without an approver). `always` and `never` write grants for the browser
  host as started by its browser for its extension
  (`exe-from-extension <family>:<id> <browser> => <host>`), one per browser
  and extension; `once` lets that browser's host list the logins and read
  each once for 10 minutes, from any connection. On Windows the measured parent
  of a host started through `cmd.exe` is the shell's parent
  (`tomSecretsLauncherOf`).
- The browser extensions admitted (protocol.md 5.5): the extension the
  browser named in the host's measured arguments; a release build admits
  the published extensions only, a development build
  (`TomSecretsServiceConfig.developmentBuild`, `-Dtsm.development=true`)
  the Chromium development build too while the device setting
  `browserDevelopmentExtension` is on. Any other is refused (`denied`,
  reason `extension`). A browser host whose browser runs under remote
  control or with a command prefix (or whose command line was not read) is
  refused too (`browser_automation`, `tomSecretsBrowserAutomationOptions`).
- `match` with `pick` (the helpers, git's credential lookup) answers one
  login of the host (the host rule): the one the client's grants cover; of
  several, the one an allow grant names by its reference; else the user
  picks one of the host's logins at the app's prompt (`approval_needed`
  with `pick` and `url`; `approve` with `pick`): `always` writes a grant for
  it (the helper's subject names the tool that started it,
  `exe-from git => tsm`), `once` lets the connection read it once. With no
  approver connected, refused or unanswered: none.
- `propose` passes a login the browser host or a helper proposes to the
  attached manager app as the event `proposal` and keeps nothing; only for
  a client holding an `allow` grant; with no app attached `unavailable`
  (`no_app`). A helper's credential the vaults hold already (git's `store`
  after a login it answered) is ignored: `accepted` with `known`.
- **[C]** The passkeys (`passkey`, protocol.md 5.8, DP-120), for the
  browser host and the Windows passkey plugin (`tsm-passkey-plugin.exe`
  beside the service, which may send nothing else). The key never leaves
  the service.
  - `passkeys` lists a page's passkeys by name and credential id, from the
    personal and shared vaults only. They are covered as `match` candidates
    are; when no grant covers them, the browser prompt asks with `passkey`.
  - `passkeyGet` answers a signature for the passkey the user picked, which
    must be one `passkeys` answers for the page.
  - `passkeyCreate` asks the app (`approval_needed` with `passkeyCreate`,
    answered once or never), makes the key pair (ES256 or Ed25519, the
    site's order), keeps the passkey in the site's login of a personal or
    shared vault (`TomSecretsService.editStore`, the vault set's `edit`),
    and answers only once the vault is written.
  - Refused: a relying party the page may not use (`rp_id`,
    `tomSecretsRpIdValidFor`), an excluded credential held (`excluded`), no
    algorithm made here (`unsupported`, `algorithm`), no approver or no
    confirmation, no vault written (`unavailable`).
- Any other client asking `match`, `propose` or a passkey message gets
  `denied` (`not_allowed_op`).

### The ssh-agent

The service is an ssh-agent too (part-os-integration, DP-48, protocol.md
7.6): `ssh`, `git`, `scp` and `rsync` reach it through `SSH_AUTH_SOCK`
or `IdentityAgent` (the endpoint in the table above; `service.json` and
`status` name it as `agent`), and it signs with the vaults' `ssh-key`
entries without a private key leaving the service.

- Every connection's peer is measured as a client's is; on Windows the pipe
  (served through FFI, its ACL the user's and SYSTEM's) gives the client's
  process id.
- It lists the keys the vaults serve (KeeAgent's settings allow the agent
  and add the key at open; a key it reads, its passphrase in `Password`),
  less those a `never` grant refuses the client; a forwarded connection
  only the keys a grant lets it use forwarded.
- A signature is decided by the agent grants (`ssh-key …` secrets: one key,
  a vault's keys or all, optionally only for destination hosts by their host
  key, and `forward`), else by the approvers, who see the key, the
  destination (its host key and its `known_hosts` names) and the purpose
  (`userauth`, `sshsig` with its namespace). A forwarded request without a
  forwarding grant is refused without a prompt; with one, and for a key
  KeeAgent or the vault (`tsm.ssh-confirm`) marks, each signature is
  confirmed (`confirmOnly`) (DP-49). RSA signs with SHA-2 only.
- Locked, it lists the public keys kept with the grants that cover them
  (`agent_keys.json` in the data directory) and a signature waits for an
  unlock up to the approval timeout.
- Every decision is in the audit log with the key and the destination.
- `ADD_IDENTITY`, `REMOVE_*`, `LOCK` and `UNLOCK` are refused: keys are
  added in the app, and the agent locks with the service.
- `TomSecretsServiceConfig.sshAgent` switches it off, `agentPipe` names
  another pipe (tests), `knownHostsFile` the `known_hosts` read for names.

### Peer identity

Each accepted connection's process is measured once
(`TomSecretsSystemPeerMeasurer`, protocol.md 7.1). The peer PID comes from
`SO_PEERCRED` (Linux), `LOCAL_PEERPID` and `LOCAL_PEERCRED` (macOS) or, for
Windows' localhost TCP, the owner of the connection in `GetExtendedTcpTable`.
The executable, arguments, working directory, start time and parent are read
through `/proc`, libproc and `sysctl(KERN_PROCARGS2)`, or `kernel32`, `ntdll`
and the process snapshot. The start time is read before and after, so a
reused PID is not identified. A peer of another OS user is refused
(`other_user`), one that cannot be measured too (`unidentifiable`).

Interpreted clients (`python`, `node`, `bun`, `deno`, `dart` and the `dartvm`
it starts, `java`, `ruby`, `perl`, the shells, PowerShell;
`TomSecretsInterpreters`, extendable) are `script` identities carrying the
script's real path and SHA-256, and the package root of `dart run` and
`python -m`. File hashes are cached by path, size and modification time
(`TomSecretsFileHashes`). The identity goes to the access policy
(`TomSecretsAccessRequest.identity`) and into `unlock_needed`.

### Approvals and grants

Every resolved value is checked by a `TomSecretsAccessPolicy`. The service's
own, `TomSecretsApprovals` (protocol.md 7, 9), is the default;
`TomSecretsDenyAllPolicy` refuses every value.

- **Grants.** The allow list of this host is read from the primary vault
  (`tsm.grants/<host>`). A grant counts only when an approver key the device
  recorded at pairing (or its own) signed it with Ed25519 and ML-DSA-65. The
  most specific grant decides: executable, script or `tsm-command`, then
  folder, then interpreter; for one subject a reference beats a store and a
  store beats `all`; `never` beats `allow` at equal rank. A pinned grant
  (`TomSecretsPin`: `hash`, `off`, or relaxed until a date, recording the new
  hash meanwhile) holds only while its file's hash is the one recorded.
- **[D]** **Pods of a Kubernetes node** (K-A, protocol.md 6.29,
  `TomSecretsKubernetesNode`, `TomSecretsPodResolver`): a node service
  (`TSM_KUBERNETES_CLUSTER` set, Linux) binds a second client socket for
  the node's pods and names each caller by its pod (its cgroup, then the
  node's kubelet): `identity.pod`, matched only by
  `k8s <cluster>/<namespace>/<serviceAccount>[ image <digest>][ exe
  <path>]` grants; a pod whose service account no grant names is refused
  (`pod`). With `TSM_CSI_SOCKET` it is also the Secrets Store CSI driver's
  provider `tsm` (K-B, `TomSecretsCsiServer`, `TomSecretsCsiProvider`):
  gRPC on a Unix socket, the pod's token checked, the values read as the
  pod through the same grants and written by the driver as files into the
  pod's mount. With `TSM_KUBERNETES_SIDECAR=1` it is a sidecar beside one
  pod's application instead (K-C, `TomSecretsSidecarPeerMeasurer`): every
  peer of its endpoint is that pod, named from the downward API. A sync
  controller (K-D) asks `sync.plan` for the Kubernetes Secrets the entries
  ask for (`tsm.sync.kubernetes`), a production secret only under the
  approvers' `k8s-sync` exception; a sync into a cloud's secret store
  (L-D) asks it for that store's secrets (`tsm.sync.<store>`, the exception
  `cloud-sync <store>/<name>`). As a network gateway (L-B,
  `TSM_GATEWAY_LISTEN`) a member serves serverless functions over HTTPS,
  each session opened with the function's platform identity and served as
  its `gateway <subject>` grants allow. The secrets manager's
  `doc/kubernetes.md` and `doc/serverless.md`.
- **Prompts.** A request no grant answers goes to the approvers:
  `approval_needed` to the attached app and over the approval link,
  `progress {pending: approval}` to the client. `once`, `always` and `folder`
  allow, `never` refuses; a lasting decision is written as a grant signed with
  this device's approver key.
- **Approval codes.** With no approver attached the request gets an approval
  code. A single-use token from a trusted device (`approval.issue` there,
  `approval.redeem` here) or a signed approval record in the vault answers it;
  the code timeout ends it `no_approver`, the approval timeout `timeout`.
- **Prompt flooding** is held back: one prompt per identity and reference, at
  most three per identity; three refusals in ten minutes hold the identity
  back ten minutes (`rate_limited`).
- **`tsm`** answers no prompt; it pre-approves (`tsm allow`) or issues tokens
  (`tsm approve-code`) only where the app switched command-line approvals on
  (`approvers.cliSwitch`).
- **Client tokens** (protocol.md 7.4). For a request with `wantClientToken`
  the approving device makes the token (the attached app in `approve`, a
  remote approver with its signed grant over the link). The grant's subject is
  `exe-token <path> <tokenId>`; the host keeps only the token's hash and the
  identities it came with; the client gets the token in its `value` and brings
  it in later `hello`s. Revoking the grant invalidates it; an approval code
  issues none.

### The approval link and the approver's links

- **The approval link** (`TomSecretsLinkServer`, protocol.md 9.7): while
  unlocked, on the device setting `approvalLink`, a Noise KK handshake with
  ML-KEM-768 against the recorded approvers' link keys. A connected approver
  gets the prompts and sends answers, signed grants (applied at once as
  pending copies), revocations, key changes and new link keys.
- **The approver's links** (`TomSecretsApproverLinks`, protocol.md 7.2, 9.7):
  while unlocked, a session to every paired host this device approves for
  (its recorded address, this device's link key for that host), opened again
  when it ends. The host's prompts go to the attached app as
  `<host>/<approvalId>`; the app's `approve` goes back over the link — `once`
  as `approve`, a lasting decision as grants this device signs (written to the
  host's group, sent as `grant`), an `always` with a client token as its
  `exe-token` grant with the token. A host that rotated its link key sends the
  new one first; it is recorded.
- **Through a relay server** (`TomSecretsRelayLinkHost`, protocol.md 9.8,
  part-relay): when a pairing agreed on a relay server for the link, the
  host keeps the relay channel of each such approver open while unlocked
  and answers the handshake when the approver comes; the approver tries the
  host's address first and opens the relay channel when it does not answer
  (or the host has none). The relay's instance token is the one the app
  keeps in the keychain (`relay.token.set`); a relay that refuses the link
  is shown like an unreachable link. `status` lists every link with its
  state, its way (`address` or `relay`) and what failed (`links`).

### Pairing records

The apps run the pairing between two machines (`TomSecretsPairingWindow` and
`tomSecretsReceivePairingAt` of `tom_secrets_core`; protocol.md 6.3, 9.8).
The service gives this device's public keys (`pair.identity`) and keeps what
the pairing gave (`pair.record`): the peer as an approver of this host and/or
a host this device approves for, with the approval-token key both derived
and **[C]** the relay link both sides agreed on, and on the giving side the
device record in the primary. A machine set up by `tsm pair --relay
tsm:<url>` offers that relay server for the link, and keeps the relay's
instance token (`--token-env`) in the keychain. `pair.list` lists the
device records. **[C]** A revocation, a slot key set by hand and a revoked
device forgotten are device changes (`device.change`): carried out once
another trusted device approved them over the approval link
(`devicechange.approve` there), or, where there is none, with the master
password; a revocation writes every format-2 vault again without the
device's slot, the vaults of one `github:` repository in one commit
(`TomSecretsVaultSet.rewrite`, merged per file with a branch that moved;
a `file:` vault one write). The service keeps its slot key in its trust
material and the keychain (`tsm.slot-key.<device>`), and writes format-2
files with a slot for every device of the moment. `status` names its slot
public key (`slotKey`, `slotKeyId`), what another device sets for it by
hand (`device.change` `slot`) when its record has none.

### The audit log

`TomSecretsAuditLog` writes one record per resolved item — time, host,
identity, reference, outcome, grant or approver, entry UUID, never a value —
each encrypted with XChaCha20-Poly1305 under the audit-log key, in a file per
day under `<data>/audit/`, flushed in batches and deleted after 90 days.
`audit.query` reads it.

### The admin endpoint

The admin's executable must be `tsm` or the manager app beside the service
(or the app of the distribution around it), or one named in
`admin_executables:`; any other is refused before its key is checked
(`wrong_executable`). Nothing is answered before the mutual challenge
(`challenge`, `auth`, `authed`: HMAC-SHA256 under the admin key, protocol.md
6.1) or a `claim` with the master password, which issues a new admin key and
revokes the old one. Failed authentications delay the next one (1 s, 2 s,
4 s … 60 s).

Before either, the service proves which service it is (`identify`,
answered `identity`): it signs the admin's nonce, its own nonce and start
time, and a one-time key made for the connection, with its **identity
key**. That key (ML-DSA-65 with Ed25519) is made at the first start, its
public half in the data directory (`service-identity.json`); the secret
half is in a login-keychain item that trusts the service's code signature
alone on macOS (`TomSecretsKeychainIdentityStore`), protected with DPAPI on
Windows (`TomSecretsDpapiIdentityStore`), in the file (0600) on Linux, and
with `tsm install --system` in a directory only the set-group-ID service
reaches on Linux (`TomSecretsSystemMode`, which drops the group right
after) and in the data folder of the service's own account on Windows
(`TomSecretsWindowsSystemMode`, below), sealed there to the TPM where a
TPM 2.0 is ready (`TomSecretsTpmIdentityStore`: a non-exportable RSA key
of the account in the Platform Crypto Provider wraps an AES-GCM key;
`kept` `tpm`). The key is the same after every
restart, and `keys.rotate {identity}` replaces it with a statement the old
key signs (not on a Linux system install).

**The Windows system install.** `tsm install --system` registers a user's
service as the Windows service `TomSecrets-<user SID>` under the virtual
account `NT SERVICE\TomSecrets-<user SID>`. The Windows service is the
host `tom-secrets-service-host.exe` (package `tom_secrets_service_host`),
which runs this service as its child. Started under such an account, the
service finds the user it serves in the install's record
(`TomSecretsWindowsSystemMode.detect`), refuses a data folder that grants
anyone but its account and SYSTEM, keeps its keys in a key store file there
(`TomSecretsFileSecretStore`, `keys.json`) in place of the Credential
Manager, measures the user's programs with the debug privilege, lets the
user read its token (so the user's programs check it), names its ssh-agent
pipe after the user, and stops when the host closes its standard input.
Nobody holds the admin key the host hands over: the user's app and `tsm`
claim it with the master password.
`identity_key: file` in the bootstrap keeps it in the file. `status` names
its fingerprint, its words and where it is kept (`kept`). A
`claim` carries the master password sealed to the one-time key (`sealed`);
a claim in the clear is refused (`malformed`, reason `unsealed`).

| Requests | What they do |
| --- | --- |
| `unlock`, `unlockStore`, `lock`, `reload`, `status`, `shutdown` | the service's lifecycle; `unlock` also takes the OS unlock's sealed key bundle (`vault`, `bundle`: the composite key, never the password, protocol.md 6.4); `status` lists the stores with their state and source, the keys due (`expiring`), the lock mode and the hardening |
| `subscribe` | the events `unlocked`, `locked`, `unlock_needed`, `store_changed`, `store_state`, `key_expiry`, `approval_needed`, `approval_closed`, `rate_limited`, `github_sign_in` |
| `approve`, `approvals.list`, `approval.issue`, `approval.redeem`, `approvers.cliSwitch` | answering approvals, and command-line approvals on or off |
| `approvals.watch`, `approvals.watch.answer` | a paired host's requests published beside the primary vault, listed and answered (the approval watch) |
| `grants.list` (with a `filter`), `grants.add`, `grants.revoke`, `grants.revokeMany`, `grants.update` | the allow list and its maintenance: a selection listed, revoked in one write, turned into `confirm`, its expiry renewed or shortened (protocol.md 7.3); `tsm` only where command-line approvals are on |
| `device.label` | a paired device's labels, which the grant filters select by |
| `pair.identity`, `pair.record`, `pair.list` | pairing records; **[C]** `pair.identity` with a relay server names it for the approval link with a fresh link id, `pair.record`'s `link` keeps the relay link agreed, its `record.slotKey` the new device's slot key |
| **[C]** `device.change`, `device.change.cancel`, `device.changes`, `devicechange.approve` | device changes: prepared here and approved by another trusted device, or answered for a paired host |
| `relay.token.set`, `relay.token.list` | **[C]** a relay server's instance token kept in the keychain for the approval link and the mailbox puts through it (manager app only); never answered |
| `relay.put` | **[C]** a share put into members' mailboxes on a relay server with the kept instance token (manager app only; a shared vault whose mailbox relay is a relay server) |
| `audit.query` | the audit log |
| `settings.get`, `settings.set` | the device settings; a write from the manager app, from `tsm` with the master password (sealed under the connection's bundle key), or over the approval link from an approver of this host |
| `link.settings.get`, `link.settings.set` | a paired host's device settings over its approval link (manager app only) |
| `keys` | every key with its due date; **[C]** the typed certificates and PGP keys of the stores served with their own expiry (kinds `certificate`, `pgp_key`, reminded from 30 days before) |
| `vaultKeys`, `vaultFile`, `save`, `history.resolve` | the editing path (below) |
| `compact` | the history of a `github:` vault repository cut now, with the repository's own `.tsm/compaction.yaml` retention or `retentionDays` instead (0 after a key change), pushed over git by this device |
| `token.set` | a vault repository's GitHub token renewed (manager app only): checked first (it sees the repository, a short-lived `tsm-token-check-…` branch is created and deleted to prove it may write, the expiry GitHub reports), then kept where the old one was, and every store fetched again |
| `keys.rotate` | this device's approver and link key pairs rotated (manager app only): what the old approver key signed is signed again, the key-change statement written into the vault for every host it approves for, both sent over the approval link at once; the previous link key is kept for 14 days for the peers not reached |
| `vault.create` | a further vault created (manager app only): the app's new file written where it lives (a `file:` vault at its path, a `github:` vault in one commit), then listed in the primary with its keys, its repository's token when it brings one and its due date, and served |
| `vault.relocate`, `vault.dropCopy` | a further vault moved to another backend, `file:`, `github:` or `tsm:` in either direction (the manager app, or `tsm vaults move` with the master password): the file as held written at the new place, then the primary's entry naming it, the old copy kept until `vault.dropCopy` removes it (only a copy a move left) |
| `serverRealm.list`, `serverRealm.create`, `serverRealm.adopt`, `serverRealm.useServer`, `serverRealm.serverOnly`, `serverRealm.migrate` | realms on a tsm server as this device, a client admin there (the manager app, or `tsm realms` with the master password): listed, created (`local`, or `github` with a token the server checks), a repository the primary knows vaults in adopted without copying (a new realm key in the device lists and the primary's `.tom-secrets/server-realms`), reached through the server on this device (the record in the keychain; `github:` locators served as `tsm:`), made server-only (every device routed, the repository's tokens dropped, the devices to revoke named), moved between `github` and `local` with what is left behind stated first |
| `splitView.resolve` | **[D]** the split view of a `tsm:` vault ended (protocol.md 6.21): the head the user kept, or this device's copy, written over every other as a new version (the manager app, else with the master password) |
| `vault.move` | a store's outer encryption added or removed: the vault moved to its locator with `.kdbx.tsmx` or `.kdbx`, the new file written before the old one is removed, a `github:` vault in one commit |
| `vault.recipients`, `vault.recipients.set` | a shared vault's recipients file `<vault>.keys.age` beside it (manager app only, part-sharing): read by store, or by location with the token the request brings (joining a vault not listed yet); written alone over the revision read (a member added). `vault.create` takes it for a new shared vault opened by a key file alone, and a re-keyed `save` writes it with the vault in one commit (a member removed). The service never opens the file: only a member's app holds the member key. A vault whose current file no longer opens with the keys held (another device re-keyed it) is served read-only from the copy under its old key (`needs_unlock`, `source` `cache`, `keyChanged`), saves refused (`key_changed`), until the primary lists the new keys |
| `inbox.list`, `inbox.read`, `inbox.put`, `inbox.delete` | the inbox folders `inbox/<member>/` beside a shared vault (manager app only, part-sharing): single-entry exports as opaque `age` packages named `<date>-<random>.age`, listed by member id and name, read, put into each recipient's folder under one new name (a `github:` vault one commit per member), and deleted (imported, declined, or past their 30 days; a `github:` vault in one commit). The service never opens a package |
| `relay.revision`, `relay.list`, `relay.read`, `relay.create`, `relay.deleteFolder`, `relay.deleteFile` | the `relay/` folder of a `github:` store's repository (manager app only, part-relay): the files that carry the app's pairing through GitHub — a folder's revision (a conditional request while the branch is unchanged, so a pairing's polls cost no quota), its files, one file, a file created once (one commit; `denied`, `exists` when there), deleted. The service never reads a frame |
| the guided rotation of the own vaults | each device takes the next keys a guided rotation writes into the primary (part-key-rotation): at every unlock, refresh and save of the primary its device record gets the new key ids and it leaves the rotation's pending; the primary's own next keys go into the keychain beside its keys (`<handle>.next`), and once another device switched, the refresh and the unlock open the primary with them and keep them as its keys. A repository key rotated alone: `vaultKeys` names the old key as `previousOuterKey` and every write keeps both slots; a device whose `.tsmx` file is under a newer key than it holds reads it (`keyChanged`) and its saves are refused (`needs_unlock`, `key_changed`) |

### The editing path

The manager app edits vaults through the service (protocol.md 6.4).
`vaultKeys` hands it the keys of the open vaults (`password`, `keyFile`,
`outerKey`) and their locations; `save` takes the edited file, which must
open with the store's keys.

- The answer names the `revision` the file has now, and `merged` when the
  app's copy was merged: an app whose file was written as sent keeps its
  copy and reads nothing back.
- A file still at `baseRevision` is written as it is. A file that moved
  meanwhile is merged three-way when the app edited the service's copy, and
  refused (`stale_base`) otherwise.
- `file:` vaults are written on the local disk; `tsm:` vaults (a tsm
  server's store API, `TomSecretsTsmOpener`, with the realm key the
  primary's entry keeps and the server's identity key pinned there) as a
  signed fast-forward write of the new blob, merged three-way when another
  device wrote meanwhile; `github:` vaults as one
  commit on the branch, merged three-way when another device pushed
  meanwhile, then kept in the offline cache when the device keeps one. A
  branch rewritten without a
  compaction is refused (`history_rewritten`): the store reports `rewritten`,
  keeps the refused edit and is not refreshed until the app answers with
  `history.resolve` (`take: remote` follows the rewritten branch,
  `take: merge` merges the held copy over it). A branch that moved on every
  attempt is refused `branch_moving`.
- A vault this machine does not serve is listed by the primary with its keys
  (`vaultKeySet.unserved`); `vaultFile` reads it for editing and `save` writes
  it. It is never resolved, served to clients, refreshed or listed in
  `status`.
- A re-keyed file (the app writes the new keys into the primary first) is
  written as it is, never merged; the primary's own new keys come in the
  save's `keys` and replace its key file and repository key in the keychain.
- A store on its offline copy, or whose remote fails during the save, refuses
  with `offline` or `token_expired` while the device keeps an offline cache.
  Without one (the default) the save waits in memory: answered `ok` with
  `pending`, counted in the store's `notPushed`, answered by `vaultFile`,
  merged onto the branch and written by the next refresh that reaches
  GitHub; the lock and a stop drop it. `store_changed` names the new
  revision.
  The service's own writes of the primary (grants, their last use, the device
  key) go the same way; one that cannot be delivered stays in the held copy
  and the next refresh writes it first.

**Removing and adding vaults** (protocol.md 6.4): `vault.remove` takes a
further vault off the primary's list, its file deleted first on request
(with `cutHistory` the repository's history is then cut to its current
state, as `compact` with a retention of 0 does), its keys kept in the
primary's `.tom-secrets/removed-vaults` or forgotten. `vault.add` lists an
existing file as a vault, opened with the keys given or kept;
`vault.candidates` lists what could be added: the vaults removed with their
keys and the vault files beside the listed vaults.

### `github:` vaults, the offline cache and the refresh

- **The version** (protocol.md 6.8): every store opened is checked against
  the highest version of its vault this device has seen
  (`TomSecretsVaultSet.knownVersions`, kept in the device container and
  handed to a paired device): an older file is `rolled_back`, served from
  the copy held, saves and the service's own primary writes refused until
  `history.resolve` (`resolveRollback`) writes the copy back or takes the
  older file.

- **`github:` vaults** (`TomSecretsGitHubOpener`) are opened through
  `tom_secrets_core`'s `TomSecretsVaultUnit` over `TomGitHubStorage` (the REST
  API, no clone). Each repository's token is asked for on every request: the
  keychain's (`tsm.github-token.<owner>:<repository>`), else one the primary's
  vault list keeps for a vault in that repository (never for the primary's own
  repository). The expiry GitHub reports for a token is recorded for the
  reminders.
- **The vaults are kept in memory only** by default. While the service
  runs, a vault GitHub cannot serve stays on the copy held (`offline` or
  `token_expired`, `source: cache`); a restarted service fetches every vault
  again, and an unlock while GitHub cannot be reached (or refuses the
  token) and no copy is held is refused (`offline` or `token_expired`,
  reason `no_copy`). A vault never fetched is `unavailable`
  (with the `reason` it waits for).
- **The offline cache** (the device setting `offlineCache`, off by default) also
  keeps every fetched file as stored, so a vault opens from it after a restart.
  Turning it off overwrites and deletes the files; turning it on fills it with
  the copies held. Device settings without the mark `memoryOnlyApplied` take the
  in-memory default once at the next unlock, which deletes the cache
  (`status.offlineCacheRemoved`).
- **The refresh** runs at unlock, on `reload` and every `refreshMinutes`. A
  file that did not move costs one conditional request; a moved file is
  reopened with the keys held (`store_changed`); a file whose key changed goes
  to `needs_unlock`; a further vault the primary lists anew, or with new keys,
  is opened with them, and one it no longer lists is dropped. A failed fetch
  keeps the copy held and never locks the service: network failures back off
  1, 2, 4 … 30 minutes; a refused token is not fetched again until `reload` or
  the next unlock. Every change of a store's state or source is sent as
  `store_state`.

### Sign in with GitHub

Once the user has registered the product's GitHub App (contents read and
write, device flow on, no webhook) and the manager app has named its client
id (`github.app.configure`, kept in the primary's metadata), a device signs
in with the device flow (`github.signIn`, `tsm login`): the user enters the
code on github.com, and the service keeps the App's user tokens in the
device keychain (`tsm.github-app.session`) and uses them for every
`github:` vault. It alone renews them (8 hours, or at the first 401; the
refresh token lasts 6 months unused), since a refresh token renewed twice
fails. A refused refresh leaves `sign_in_again`. `github.signOut` uses the
device's pasted tokens again; a pasted token is the way to cut off one lost
device (revoking the App's authorization signs out every device).

A signed-in device also creates a server's control repository through the
App (protocol.md 6.14, the manager app only): `github.repository.targets`
names the accounts the App is installed on and whether it has
Administration: write there (`canCreate`); `github.repository.create
{owner?, name}` creates it with the user token (private, a first commit,
GitHub Actions off, added to an installation of selected repositories)
and keeps no token for it. Without the permission it is `denied`
`no_permission` with the installation's settings page.

### Key-expiry reminders

`TomSecretsExpiringKey` covers the GitHub tokens (from `keyExpiryWarningDays`
before their expiry), the vaults' key files and repository keys (from
`otherKeyWarningDays` before their due date: a further vault's entry
Expires, the primary's `tsm.keys-due`), and the approver and approval-link key
pairs of this device and of the peers it recorded (from `otherKeyWarningDays`
before `keyPairAgeMonths` is over). Then again 7 days and 1 day before, and
once a day once expired. Each step is sent once as `key_expiry` to the
subscribed admins; an admin that subscribes gets those due at that moment.

### Unlock, lock and the lock modes

Unlocking opens the primary file first, then the device settings container,
then the further vaults the primary names; a vault whose key does not open is
`needs_unlock` and the others are still served. Locking drops the vaults, the
index and the device settings; the admin key and the quick unlock's sealed
keys survive.

The lock modes (`TomSecretsLockPolicy`; `status.lockMode` names them by the
protocol's letter): (a) never relock, (b) relock after the user's input has
been idle for a while, (c) relock when idle or at the screen lock the
attached app senses, unlocked again with the OS unlock through the app
(without an app, and on Linux, as (b)); in every mode an optional hard
maximum unlocked time.
The idle time comes from CoreGraphics on macOS, `GetLastInputInfo` on Windows
and logind's idle hint on Linux; where it cannot be measured (no desktop
session) the service never locks itself, the maximum unlocked time included.

**The quick unlock** (`TomSecretsQuickUnlock`, protocol.md 6.4): after an unlock
with the master password the manager app may have the primary's keys sealed in
the service's memory, under a PIN of at least 6 characters (`quickUnlock.set`,
Argon2id over the PIN) and under a random token the app keeps behind the
biometric (`quickUnlock.token`, HKDF), both salted with a secret that exists
only in memory. A lock keeps them; `unlock {pin}` or `unlock {quick}` (sealed
under the connection's bundle key, from the app only, never `tsm`) opens them.
They end with the process, at `lock {completely}`, after 5 wrong PINs, when the
primary was re-keyed, and 7 days after the last unlock with the master password.
Only the device settings' switch `quickUnlockPin` is written.

### Hardening and memory hygiene

- **Process hardening** (`tomSecretsHardenProcess`, at start, before the
  handover is read; best effort, reported in `status.hardening`): no core
  files (`setrlimit(RLIMIT_CORE, 0)` on Linux and macOS, the error mode on
  Windows), not dumpable on Linux (`prctl(PR_SET_DUMPABLE, 0)`), and on
  Windows a process DACL that refuses `PROCESS_VM_READ` and
  `PROCESS_VM_WRITE` to all but SYSTEM. The macOS hardened runtime is a
  signing flag of the build.
- **Memory hygiene:** the keys held while unlocked are `TomProtectedValue`s of
  `tom_crypto` (masked, zeroed on lock), and a resolved value stays masked in
  the core's field value. An answer carrying a secret (`value`, `values`,
  `vaultKeySet`) is written into the frame straight from bytes that are zeroed
  after use (`tomSecretsSecretFrame`), never through a `String`, and the frame
  is zeroed once the socket has flushed it.
- **The operational log** (`TomSecretsLog`): `service.log` in the data
  directory, rotated at 1 MiB with three older files kept. It never holds a
  value, password, key or token; an exception is logged by its type and code,
  never its message; references and client identities only at `log_level:
  debug`.

## Limits

- One service per OS user and machine; clients reach it only locally (a Unix
  socket, or localhost TCP with a per-start token on Windows). The only
  network listener is the approval link, and only on the configured address.
- Frames: a request's payload at most 64 KiB, an answer's at most 1 MiB; a
  reference at most 1 KiB of UTF-8; `getMany` takes 1 to 256 references.
  On the admin endpoint a larger `save` or `vaultFileData` travels as
  chunked members (protocol.md 2.7), up to 512 MiB, with an admin that
  announced the feature `chunked` and only once it has authenticated.
- Automatic locking needs a desktop session; on a headless machine only an
  explicit `lock` (or `shutdown`) locks the service.
- Values are served only while unlocked; a locked service makes clients wait
  up to the approval timeout.
- **Rate limits** (protocol.md 11), per measured identity, set by
  `TomSecretsServiceConfig.rateLimits` (`TomSecretsRateLimitSettings`, the
  protocol's values by default):
  - `get`, `getMany`, `getFile`, `match`, `propose` and **[C]** `passkeys`,
    `passkeyGet`, `passkeyCreate`: a token bucket of 20 a second, bursts of
    50; over
    it a request is answered `rate_limited` (`reason` `requests`,
    `retryAfterMs` until the next one may go);
  - ten refusals (`denied`, `not_found`, `ambiguous`) within a minute make
    each request of the identity wait 10 s for the next ten minutes;
  - at most 16 open connections per identity and 256 in all; a connection
    over either is answered `rate_limited` (`reason` `connections`) at its
    `hello` and closed;
  - the prompts' own limits (prompt flooding, above) and the admin
    channel's growing delay after failed authentications.

## Key types

| Type | Responsibility |
| --- | --- |
| `TomSecretsService` | the running service: both endpoints, unlock and lock, the vaults, approvals, events |
| `TomSecretsServiceConfig` | what a service is launched with: the runtime directory, the bootstrap, the admin key, the access policy, the keychain, the vault opener |
| `TomSecretsBootstrap` | `bootstrap.yaml` |
| `TomSecretsServerModeException`, `tomSecretsServerRootLocator`, `tomSecretsHostKeysGrantReader` | server mode (protocol.md 6.11): why it cannot unlock, where the files beside the primary go, the key file's grants as the allow list's source |
| `TomSecretsVaultSet` | the open stores, their state and source, the refresh, the editing path's writes |
| `TomSecretsVaultOpener` | opening and committing one vault: `TomSecretsFileOpener`, `TomSecretsLocatorOpener`, `TomSecretsGitHubOpener` |
| `TomSecretsRateLimits`, `TomSecretsRateLimitSettings` | the client endpoint's rate limits per identity (protocol.md 11) |
| `TomSecretsAccessPolicy` | decides each resolved value: `TomSecretsApprovals`, `TomSecretsDenyAllPolicy` |
| `TomSecretsAccessRequest`, `TomSecretsAccessBatch` | what the policy is asked |
| `TomSecretsIdentity`, `TomSecretsPeerMeasurer` | the measured client: `TomSecretsSystemPeerMeasurer`, `TomSecretsInterpreters`, `TomSecretsFileHashes`, `TomSecretsPin` |
| `TomSecretsGrant` | a signed grant of the allow list |
| `TomSecretsLinkServer` | the approval link of this host |
| `TomSecretsApproverLinks` | this device's sessions to the hosts it approves for (by their address, else **[C]** through the relay server) |
| `TomSecretsRelayLinkHost`, `TomSecretsLinkStates` | **[C]** the relay channels this host's approvers come through, and every link's state |
| `TomSecretsAuditLog`, `TomSecretsAuditRecord` | the encrypted audit log |
| `TomSecretsExpiringKey`, `TomSecretsKeyDate` | key-expiry reminders |
| `TomSecretsLockTimer`, `TomSecretsIdleSource` | the lock policy's timer and the input idle time |
| `TomSecretsConnection` | one framed connection; secret answers through `tomSecretsSecretFrame` |
| `TomSecretsLog` | the operational log |
| `tomSecretsHardenProcess` | the process hardening (re-exported from `package:tom_secrets_client/hardening.dart`) |
| `tomSecretsRunPairingMode` | the pairing mode |
| `tomSecretsCheckGitHubToken` | the check of a renewed GitHub token |
| `tomSecretsStartService`, `TomSecretsHandover`, `TomSecretsAdminClient`, `TomSecretsRuntime` | starting and administering the service (re-exported from `tom_secrets_client`) |

## Ecosystem

```text
                  manager app            tsm            client programs
                      |                   |            (Dart, TypeScript, ...)
                      |  admin endpoint   |                    |
                      +---------+---------+                    | client endpoint
                                |                              |
                       +--------v------------------------------v---+
   approval link <---->|            tom_secrets_service            |
   (paired devices)    +---------------------+---------------------+
                                             |
                  +--------------------------+--------------------------+
                  |                          |                          |
         tom_secrets_core           tom_secrets_client          tom_crypto, tom_pqc,
   (vaults, resolution, KDBX     (frames, discovery, the       tom_github_api,
    via tom_kdbx_store, pairing)  reference grammar, admin)    tom_core_storage
```

## Further documentation

| Topic | Document |
| --- | --- |
| The wire format of both endpoints, the approval link and pairing | [protocol document](https://github.com/al-the-bear/tom_secrets_clients/blob/main/protocol/protocol.md) |
| Vaults, stores, resolution, the GitHub cycle, pairing crypto | [`tom_secrets_core`](../tom_secrets_core/README.md) |
| The Dart client and the admin library | [`tom_secrets_client`](https://github.com/al-the-bear/tom_secrets_clients/blob/main/clients/dart/tom_secrets_client/README.md) |
| The command line: reading secrets, starting and administering the service | [`tsm`](https://github.com/al-the-bear/tom_secrets_clients/blob/main/clients/dart/tsm/README.md) |
| Running and operating the service | [operator's guide](doc/user_guide.md) |
| The repository: core and service | [repository README](../README.md) |

## Status

Version 0.31.1. The suite runs with `testkit :test` from the package folder.
It covers the service in-process and as a compiled process (the handover, a
second start, SIGTERM), the editing path and the log, the secret frames, the
hardening seen from outside a hardened process, the peer identity of a real
client process, approvals, grants, client tokens, the approval link and the
approver's links, pairing and the pairing mode, key rotation, and the
`github:` vaults with the offline cache, the refresh and the key-expiry
reminders against `tom_github_api`'s in-memory GitHub, and the ssh-agent
driven by OpenSSH's own tools (`ssh-add`, `ssh-keygen -Y sign`, a
user-level `sshd` for the per-host grants and a forwarded agent; on Windows
Win32-OpenSSH over the pipe). Some suites run only
on their platform: the Unix-socket service tests on macOS and Linux, the
Windows tests on Windows.

## Licence

BSD-3-Clause, see [LICENSE](LICENSE). The service reaches KDBX only through
`tom_secrets_core`; no package in its dependency closure is GPL-licensed.
