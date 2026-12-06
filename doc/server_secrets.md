# Tom Secrets Manager for developers and servers

*API keys, tokens, database passwords, SSH keys and certificates for the
programs on a developer's machine and on production servers: kept in
encrypted vaults instead of environment variables, handed out by a local
service that checks which program asks, and approved from the desktop
even for a server without a screen. This article follows a secret from
the vault to the program, and names the security feature at work in each
step.*

## The problem with environment variables

A developer's machine holds keys for the cloud accounts, the LLM
providers, the package registries, the databases and the servers. Most
of them live in a shell profile, in `.env` files beside the code or in an
editor's settings. Every program the user starts can read them; they are
copied to servers by hand; and after a rotation nobody knows which
machine still holds the old one.

Tom Secrets Manager keeps them in **system vaults**: KDBX files in a
private GitHub repository, the same format and app as the
[password manager](password_manager.md). A **secrets service** on every
machine holds them unlocked in memory and answers programs that ask for
a value by name. Each program must be allowed, once, before it gets
anything.

## The model in one picture

This diagram shows a program's request on one machine, and what the
service checks before it answers.

![A program asks the service](images/diagrams/server_secrets/1-model.svg)

<!-- diagram 1-model
```mermaid
flowchart LR
  subgraph host["A developer machine or a server"]
    prog["Program, script,<br/&gt;tsm, ssh, git"]:::client
    svc("Secrets service"):::program
    os["Operating system"]:::external
  end
  subgraph gh["GitHub"]
    prim[("Primary vault:<br/&gt;grants, devices")]:::vault
    sys[("System vault:<br/&gt;API keys, tokens")]:::vault
  end
  approver("Your desktop app"):::program
  prog -- "get [env:prod]db.main" --&gt; svc
  svc -. who is the peer? .-&gt; os
  svc -- reads --&gt; prim
  svc -- reads --&gt; sys
  svc -. no grant: ask .-&gt; approver
  class host zoneDevice
  class gh zoneRemote
```
-->

A program names the secret by a **reference**: a path or a short key,
optionally a field, and the values of dimensions such as the environment
(`[env:prod]db.main`). The service asks the operating system which
process is on the other end of the socket, resolves the reference to one
entry, and looks for a **grant**: a signed line in the primary vault that
allows this program this secret on this host. Without one, it asks you.

## On a developer machine

### References and environments

This diagram shows how one reference resolves to a different value per
environment and host.

![One reference, a value per environment](images/diagrams/server_secrets/2-overlays.svg)

<!-- diagram 2-overlays
```mermaid
flowchart TB
  ref["db.main asked with<br/&gt;env = prod on build-01"]:::step
  subgraph vault["fleet vault"]
    base["Db/main<br/&gt;development value"]:::file
    prod["@env:prod / Db/main<br/&gt;production value"]:::file
    host["@host:build-01 / Db/main<br/&gt;a value for that host"]:::file
  end
  pick{"Most specific<br/&gt;candidate"}:::decision
  ref --&gt; pick
  base --&gt; pick
  prod --&gt; pick
  host --&gt; pick
  pick -- host before env --&gt; out["build-01's value"]:::step
```
-->

A group named `@env:prod` or `@host:build-01` is an **overlay**: the
entries below it hold only for that value. The same reference so gives
the development database on a laptop and the production one on the
server, and the code never names an environment. The app's overlay editor
shows, for any host, platform and environment, which value a reference
gets and why.

**Security at this step.**

- Two candidates that rank equal make the service **refuse** the request
  as ambiguous rather than guess.
- System vaults never reach a browser or an autofill dialog, and the
  phone shows them read-only.

### `tsm run` and `tsm get`

This diagram shows a command started with secrets in its environment.

![tsm run starts a command with its secrets](images/diagrams/server_secrets/3-tsm-run.svg)

<!-- diagram 3-tsm-run
```mermaid
sequenceDiagram
  participant Y as You
  participant T as tsm
  participant S as Secrets service
  participant C as ./deploy.sh
  Y-&gt;&gt;T: tsm run --env-file deploy.tsm.env -- ./deploy.sh
  T-&gt;&gt;S: getMany (every reference at once,<br/&gt;the command it starts)
  Note over S: measure tsm, its folder and arguments,<br/&gt;check the grants of that command
  S--&gt;&gt;T: the values
  T-&gt;&gt;C: start it with the values<br/&gt;in its environment
  C--&gt;&gt;T: exit code
  T--&gt;&gt;Y: the same exit code
```
-->

`tsm get db.main` prints one value. `tsm run` starts a command with its
secrets in the environment:

```sh
tsm run --env-file deploy.tsm.env -- ./deploy.sh
```

`deploy.tsm.env` holds `VAR=reference` lines and no secret, so it can be
committed beside the project. `--file VAR=ref` hands a key or a
certificate as a temporary file instead, and `--pipe VAR=ref` (Linux,
macOS) as a named pipe the command reads once.

**Security at this step.**

- Every reference is fetched in **one request**, so the approver sees one
  prompt, and the command starts only when all were answered.
- `tsm` finds the command as the OS would, names its real path in the
  request and starts that very file. A grant holds only for that command,
  started in that folder with those arguments, and, pinned, only while its
  file is unchanged. A `tsm get` grant names the program that called it
  and who started that program.
- Nothing is written to disk by `--map`. A `--file` is mode 600 in a 700
  directory (in memory under `/dev/shm` on Linux), overwritten and
  deleted when the command ends, also on Ctrl-C, SIGTERM and SIGHUP.
- A value in a command's environment is readable by every process of
  the same user while the command runs (`/proc/<pid>/environ`, `ps eww`,
  the process's memory on Windows), without asking the service, and every
  program the command starts inherits it. A `--file` keeps it out of the
  environment, but the user's programs can read the file. A `--pipe` is
  removed as soon as the command opens it; the value then lives in the
  command's memory, which on Linux and macOS another program of the user
  cannot read. A program that should hold a secret only while it uses it
  asks the service itself, through a client library.

### A program with a client library

This diagram shows a program asking the service through its client
library.

![A program asks through its client library](images/diagrams/server_secrets/4-client.svg)

<!-- diagram 4-client
```mermaid
sequenceDiagram
  participant P as Your program
  participant L as Client library
  participant S as Secrets service
  P-&gt;&gt;L: get("[env:prod]db.main")
  Note over L: check the socket and the<br/&gt;process answering are yours
  L-&gt;&gt;S: hello, get
  S--&gt;&gt;L: the value
  L--&gt;&gt;P: a masked value
  P-&gt;&gt;L: close: the buffer overwritten
```
-->

Libraries exist for Dart, TypeScript and JavaScript, Python, Go, Rust,
Java, C and C++, all speaking one documented protocol and run against one
conformance suite. A Tom server reads its configuration's
`secret:local:<reference>#<field>` values through the provider
`tom_secrets_provider`, a client like the others.

**Security at this step.**

- Before it sends anything, the library checks **who answers**: the
  runtime directory and the socket are the user's alone, and the process
  at the other end runs as the user. Another user who made the directory
  first gets nothing and cannot hand the program a value of his choosing
  (`service_untrusted`).
- A value prints as masked in logs and error messages, and its buffer is
  overwritten when it is closed.
- A file served by `getFile` is checked against its SHA-256.

### The first request: approval and grants

This diagram shows a program's first request, approved for good.

![A first request approved for good](images/diagrams/server_secrets/5-approval.svg)

<!-- diagram 5-approval
```mermaid
sequenceDiagram
  participant P as Program
  participant S as Secrets service
  participant A as Desktop app
  participant V as Primary vault
  P-&gt;&gt;S: get team/Api/Token
  Note over S: measured: /opt/app/bin/server,<br/&gt;no grant covers it
  S-&gt;&gt;A: approval needed: this program, this secret
  S--&gt;&gt;P: progress: waiting
  A-&gt;&gt;S: Always (signed by this device's approver key)
  S-&gt;&gt;V: the grant, in tsm.grants/<host&gt;
  S--&gt;&gt;P: the value
  Note over P,S: next time the grant answers at once
```
-->

The prompt shows the program as the service measured it, the secret and
the host. You allow it once, always, always with a confirmation at every
use, for a whole folder, or refuse it. A lasting answer becomes a grant in
the primary vault, so it holds after restarts and on every device that
reads the vault.

**Security at this step.**

- **Peer measurement:** the service asks the operating system which
  process is connected and reads its executable, or for an interpreted
  program (Python, Node.js and others) the script and its SHA-256. A
  program's own claim about its name counts for nothing.
- The measurement stays **pinned to the connection**: every process that
  holds the socket must still be the program measured, checked before
  every request. A process that connects and then turns into a granted
  program while a sibling drives the socket is refused.
- A grant counts only when an approver key recorded at pairing signed it
  with **both Ed25519 and ML-DSA-65**. A line written into the vault by
  anyone else is ignored.
- A **pinned** grant holds only while the executable's hash is the one
  recorded, so a replaced binary asks again. Where you can write the
  program's folder, every file there is pinned too: a module planted or
  changed beside a script asks again.
- A program started with an environment that runs other code inside it
  (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `PYTHONPATH`, `NODE_OPTIONS` and
  similar) is **refused**. Start it without the variable (a wrapper that
  unsets it); only a development device lets a named one through, for
  development secrets (`tsm settings set
  allowedInjectionVariables=PYTHONPATH`).
- `never` beats `allow`; grants **expire** after a year unless used;
  prompts are rate-limited, and three refusals hold the program back for
  ten minutes.
- Every value handed out is written to an **encrypted audit log**,
  without the value.

### The developer tools

This diagram shows the developer tools that ask the service for
credentials.

![The developer tools and the service](images/diagrams/server_secrets/6-tools.svg)

<!-- diagram 6-tools
```mermaid
flowchart LR
  ssh["ssh"]:::client -- ssh-agent protocol --&gt; agent
  git["git"]:::client -- credential helper --&gt; tsm
  docker["docker"]:::client -- credential helper --&gt; tsm
  aws["aws CLI"]:::client -- credential_process --&gt; tsm
  kube["kubectl"]:::client -- exec plugin --&gt; tsm
  tsm("tsm"):::program --&gt; svc
  agent("ssh-agent endpoint"):::program --&gt; svc
  svc("Secrets service"):::program --&gt; keys[("SSH keys, logins,<br/&gt;tokens in vaults")]:::vault
```
-->

The service is an **ssh-agent**: ssh signs with the SSH keys kept in the
vaults. `tsm` is **git**'s and **Docker**'s credential helper,
**AWS**'s `credential_process` and **kubectl**'s exec plugin.
`tsm integrations install ssh|git|aws|docker` writes the lines these
tools need into their configuration files, marked so they can be removed
again.

**Security at this step.**

- An SSH key **never leaves** the service: ssh gets signatures only.
  An agent grant names the destination hosts, and a forwarded agent gets
  a key only with a forwarding grant, each signature confirmed.
- A helper's grant names the tool **and who started it**: git run from
  your terminal is covered, git run by a build script is not.
- "Always, confirm each use" makes every use of a sensitive login ask a
  one-click confirmation.

### Short-lived credentials instead of keys

A long-lived AWS key or GitHub App key does not have to reach any program.
Mark its entry as a **source** and the service hands programs only
credentials it derives from it, which expire by themselves:

- **AWS:** an API token entry with the access key id in User name and the
  secret in Password, plus `tsm.derive.aws.roleArn` (the role to assume;
  without it a session token of the same user). `tsm aws-credentials`
  prints the temporary keys STS gives the service, so `credential_process`
  works unchanged. One hour by default (`tsm.derive.aws.durationSeconds`,
  15 minutes to 12 hours).
- **GitHub App:** `tsm.derive.github.appId`,
  `tsm.derive.github.installationId` and the App's private key as the
  attachment `github-app.pem`. A program gets an installation token valid
  for one hour, narrowed with `tsm.derive.github.repositories` and
  `.permissions`. For git, a login for github.com names the source with
  `tsm.derive.source`; `git-credential-tsm` then answers the token.

The service keeps each credential for the program that asked until 5
minutes before it expires. When STS or GitHub cannot be reached, the
program gets an error, never the key. The app's entry editor sets the
fields up ("Derive short-lived credentials") and tests them.

## On a production server

### Installing the service

This diagram shows the ways the service is installed on a server.

![Installing the service on a server](images/diagrams/server_secrets/7-install.svg)

<!-- diagram 7-install
```mermaid
flowchart TB
  q{"Who runs it?"}:::decision
  user["tsm install<br/&gt;for one user"]:::step
  linux["sudo tsm install --system<br/&gt;Linux"]:::step
  win["tsm install --system --user<br/&gt;Windows, elevated"]:::step
  u2["systemd user unit,<br/&gt;LaunchAgent or Run entry"]:::step
  l2["service set-group-ID to<br/&gt;tsm-identity, runs as the user"]:::step
  w2["Windows service under a<br/&gt;virtual account, key in the TPM"]:::step
  q --&gt; user --&gt; u2
  q --&gt; linux --&gt; l2
  q --&gt; win --&gt; w2
```
-->

`tsm install` copies `tsm` and the service into a folder of the user's
and starts the service at login, so it keeps running in the background.
On a shared server, `sudo tsm install --system` installs it once for
every user on Linux; on Windows `tsm install --system --user <name>`
installs one user's service as a Windows service.

**Security at this step.**

- The service's **identity key** (ML-DSA-65 with Ed25519) is made at its
  first start; `tsm` pins it and checks it on every admin command.
- With the **Linux system install** the identity key lies in a directory
  only the group `tsm-identity` reaches. The service drops the group
  before it reads anything the caller controls, and the kernel's secure
  mode keeps the user's other programs out of its memory and ignores
  `LD_PRELOAD`.
- With the **Windows system install** the service runs under a virtual
  account of its own; its data folder is that account's and SYSTEM's
  alone, and its identity key is sealed to the **TPM** where one is
  ready.
- Without a system install, the identity key is a file only the user
  reads (macOS: a keychain item that trusts the service alone; Windows:
  DPAPI).

### Pairing the server with your desktop

This diagram shows a headless server paired through a relay.

![Pairing a server through a relay](images/diagrams/server_secrets/8-pair.svg)

<!-- diagram 8-pair
```mermaid
sequenceDiagram
  participant A as Desktop app
  participant R as Relay
  participant T as tsm pair on the server
  A-&gt;&gt;R: host a pairing: a nameplate<br/&gt;and its join ticket
  Note over A: show the code<br/&gt;42kqfm-guitar-orbit-maple
  T-&gt;&gt;R: join with the code's ticket
  Note over A,T: SPAKE2 on the code, ML-KEM-768 inside,<br/&gt;the relay sees encrypted frames
  A--&gt;&gt;T: the bundle: the chosen vaults and keys
  T--&gt;&gt;A: the server's public keys
  Note over A: the server recorded in the primary,<br/&gt;its approval link agreed
```
-->

On the desktop the Pairing screen opens a window and shows a code. On the
server `tsm pair` takes it: by the desktop's address on the same network
or over a VPN, or through a relay (the product's relay server, a GitHub
repository both reach, or a public magic-wormhole server):

```sh
tsm pair 42kqfm-guitar-orbit-maple --relay tsm:https://relay.example \
  --server
```

`--server` pairs it as a server: the desktop's Pairing screen says "This
is a server" and offers every vault but the primary; tick the ones it
serves. The server is recorded in the primary vault with its platform and
public keys, the two agree on an **approval link**, and your desktop
writes the server's **key file** (below) with the vaults ticked. On Linux
install the service for the system first (`sudo tsm install --system`).

**Security at this step.**

- The short code is enough: **SPAKE2** makes a strong key of it, with an
  **ML-KEM-768** exchange inside against a future quantum computer. One
  wrong guess burns the code; the window closes after five minutes.
- A relay sees only encrypted frames. On a relay server the code carries
  a **join ticket**: without it every nameplate, taken or free, answers
  alike, so nobody else finds or takes the pairing.
- A server's bundle carries no vault and no key: where its key file is,
  the GitHub tokens it needs and public keys, never a private key, the
  master password or the allow list. The new machine's service identity
  is pinned on the desktop from the pairing.

### Unlocking a server

`tsm start --unlock` starts the service and unlocks it, without a
password: a server opens its key file with its device key. A start script
runs the same command and keeps nothing secret for it.
A machine that unlocks the primary vault unattended instead reads the
master password from a systemd credential sealed to the TPM or the host
key; the `tsm` guide (`tsm start`, Unattended start) has the complete
unit.

**Security at this step.**

- A server has no desktop session, so the service does not lock itself
  on idle and stays unlocked for months, as servers must. A longest
  unlocked time can be set for a very sensitive server from your
  desktop (Pairing, the server's **"Settings…"**,
  `serviceLock.maxUnlockedSeconds`); it then locks and its programs wait
  until `tsm unlock` runs again.
- Its device settings open under a key derived from the service's
  identity key, so they are as safe as that key: behind the macOS
  keychain item that trusts the service alone, DPAPI or the TPM on
  Windows, the Linux system install's directory. On Linux without the
  system install the service refuses to unlock as a server.
- On the `production` profile it refuses to unlock, and stops, while core
  dumps are on or another process of the user could attach to it; it
  names the fix (`LimitCORE=0`, `kernel.yama.ptrace_scope=2`). It locks
  its memory where the unit says `LimitMEMLOCK=infinity` and warns
  otherwise, and warns of unencrypted swap; the warnings are in `tsm
  status` and beside the server on your desktop's Pairing screen (the
  service guide, Process hardening a server needs).
- Its system vaults' secrets have a maximum age (365 days unless the vault
  or the entry says otherwise): `tsm status` lists those within 30 days
  of it (`expiring … secret_age`), and your desktop reminds you once a
  week.

### Approving from your desktop

This diagram shows a server's prompt answered on the desktop, and the
fallback by approval code.

![A server's request approved from the desktop](images/diagrams/server_secrets/9-approval-link.svg)

<!-- diagram 9-approval-link
```mermaid
sequenceDiagram
  participant P as Program on the server
  participant H as Server's service
  participant D as Desktop's service
  participant A as Desktop app
  P-&gt;&gt;H: get
  H-&gt;&gt;D: approval needed (over the approval link)
  D-&gt;&gt;A: prompt on top
  A-&gt;&gt;D: Always
  D-&gt;&gt;H: a grant signed by the desktop
  H--&gt;&gt;P: the value
  Note over H,A: no link within reach: the request shows<br/&gt;an approval code, the desktop turns it into<br/&gt;a token, tsm approve takes it on the server
```
-->

While your desktop is unlocked, its service keeps an encrypted **approval
link** to every paired server it approves for, directly or through a
relay server. A server's prompt appears in the desktop app, and the
answer goes back the same way. With no link within reach, the waiting
request prints an **approval code** such as `K7QX2MBR4D`; the app
(Clients › Approval code) turns it into a token, and `tsm approve
<token>` on the server lets the request go on.

**Security at this step.**

- The approval link is a **Noise KK** handshake authenticated by both
  sides' keys from pairing, with an **ML-KEM-768** exchange beside every
  Diffie-Hellman, rekeyed as it runs.
- The grant the desktop sends is signed by the desktop's approver key,
  which the server recorded at pairing; the server accepts no other.
- An approval token is an HMAC under a key only the two paired devices
  derived, compared in constant time, **used once** and expired with
  its code after five minutes; three bad tokens end the request.

### Watching a server's start from your desktop

This diagram shows a server's waiting requests answered on the desktop
through the vault repository, with no connection between the two.

![A server's requests answered through the vault](images/diagrams/server_secrets/10-approval-watch.svg)

<!-- diagram 10-approval-watch
```mermaid
sequenceDiagram
  participant P as Programs on the server
  participant H as Server's service
  participant G as Vault repository
  participant D as Desktop (tsm or app)
  P-&gt;&gt;H: get (no approver within reach)
  H-&gt;&gt;G: the waiting requests, signed and sealed
  D-&gt;&gt;G: every 15 seconds: anything new?
  D-&gt;&gt;G: Always: a grant signed by the desktop
  H-&gt;&gt;G: every 20 seconds while a request waits
  H--&gt;&gt;P: the value
```
-->

When the desktop cannot reach the server at all, say the server starts
behind a firewall at night, the server publishes the requests that wait
on it beside the primary vault. On your desktop, watch them and answer
each as it appears:

```text
server$ tsm settings set codeTimeoutSeconds=900
desktop$ tsm approvals --watch --host server1
```

The first line gives each request 15 minutes. The second lists, every 15
seconds, what is new on `server1`, grouped by program, with its path, who
started it and the secrets it asks for; type `1 always` or `2 once`. The
app shows the same under Clients › Waiting on a server. The server takes
the answer from the vault within 20 seconds and its program goes on;
nothing is typed on the server. A grant answers that program from then
on, so the next start needs no watching.

**Security at this step.**

- The list is a signed object, signed by the **server's approver key**;
  the desktop checks it against the key in the server's device record. A
  writer of the repository who is not the server cannot list a request.
- It is sealed to the **slot keys** of the server's approvers (ML-KEM-768
  with X25519): the repository's other readers see a file, not who asks
  for what.
- It holds no value: the program, its parent and the references.
- The answer is an ordinary signed grant and approval record; the server
  verifies them as it verifies a grant sent over the approval link, and
  decides nothing from the published list.
- A grant is **pinned** to the program's file by default; a folder or a
  whole store is granted only when you type it.
- What the server says waits is the server's word, as its prompts always
  are: you approve for a server you paired with.

### Administering from the app

A standalone service can listen for the manager app on another machine:
`tsm remote enable --listen <address:port>`, then `tsm remote pair`
shows a one-time code that the app's "Pair with a service…" takes. The
app then administers the server over the admin link: its status, its
grants, its settings, its approvals.

**Security at this step.**

- It listens only on the address you name; every interface only when
  you write it so.
- Only a device paired by the one-time code completes the handshake,
  the approval link's hybrid Noise KK under its own name. Each session
  derives a fresh admin key; a master password crosses the network only
  inside the link's encryption, and a claim (taking over a service) is
  refused over it.
- Per address, 10 connections a minute and 60 an hour; five failed
  handshakes block the address for an hour, doubling up to a week.

### Keeping it current

The service refreshes the vaults every five minutes by default. A change
made on the desktop, a new value, a rotated key or a revoked grant,
reaches every server at its next refresh. `tsm status` lists the keys
that are due: GitHub tokens, key files, repository keys and the device's
own key pairs. `tsm audit` shows who read which secret, and `tsm grants`
lists and revokes the grants of a host.

**Security at this step.**

- A **rotation** with a migration period puts the new key beside the old
  one, waits until every device has it, switches, and then cuts the
  repository's history, so the old key opens nothing that is still kept.
- Every vault carries a **version inside the encrypted file**. A server
  that finds an older file than it has seen keeps serving its copy and
  refuses to write; `tsm resolve` settles it with the master password.
- A **revoked device** is written out of vaults with per-device slots,
  and a revocation a device has seen holds whatever the vault says later.

## What a server holds

A server holds only the keys of the vaults it serves. It runs in **server
mode**: `bootstrap.yaml` names `host_keys:
github:<owner>/<repository>/hosts/<server>.tsmx` (next to the primary) in
place of `primary:`. That key file holds only the server's vaults' keys
and tokens, its grants and its approvers' public keys, sealed to the
server's device key and its approvers' keys and signed by the approver
that wrote it. The server:

- unlocks without a master password (`tsm start --unlock`), its device
  settings under a key derived from its identity key (on Linux the system
  install is required);
- never fetches or holds the primary, so taking it over reaches only its
  own vaults;
- refuses what needs the primary: editing, pairing other devices,
  rotation, `tsm settings set` (change its settings from your desktop's
  Pairing screen).

Your desktop writes the key file: the Pairing screen's **"Change…"** on
the server's line chooses its vaults, and every grant you give it (its
prompt, the approval watch, `tsm approve-code`, the Grants screen) goes
into the file; the server's own approvals and the renewal of the grants
it uses come to your desktop over the approval link, which writes them.
A rotated key or a renewed token reaches the file at your desktop's next
sync. The service's guide (Server mode) has the details.

**A server paired before server mode** unlocks the primary vault like
your desktop and holds every listed vault's keys. Move it in two steps.
On your desktop, the Pairing screen's **"Make it a server…"** on its line
(or `tsm server make <server> --vault <name> ...` on the desktop) writes
its key file with the vaults you tick and moves its grants there. On the
server:

```sh
tsm server switch
```

It asks for the master password once more, checks that its key file
opens, puts its device settings under its identity key, forgets the
primary's keys and starts again in server mode, without a password. It
held the primary's keys until then, so rotate them: **"Rotate the
primary's keys…"** on its line in the Pairing screen. Moving a fleet is
the same two commands per server, the rotation once after the last one.

## What it does not protect against

- **Root on the server**, or code running as the service's user without
  the system install, while the service is unlocked: it can read what
  the service holds.
- **What a program does with a value** once it has it: logs it, sends it
  on, or keeps it in an environment other processes of the user can read.
- **A derived credential already handed out** after you revoke a grant
  or a device: it works until it expires (one hour by default); revoke it
  at AWS or GitHub when that is too long.
- **What GitHub and a relay see** around the data: names, sizes, times.

The [security model](security.md) treats the threat model in depth.

## Where to go next

- [The overview](overview.md): every part of the product in one story.
- [The password manager](password_manager.md): the same vaults for
  people.
- [The `tsm` user guide](https://github.com/al-the-bear/tom_secrets_clients/blob/main/clients/dart/tsm/doc/tsm_user_guide.md):
  every command.
- [The service operator's guide](../tom_secrets_service/doc/user_guide.md).
- [The protocol document](https://github.com/al-the-bear/tom_secrets_clients/blob/main/protocol/protocol.md):
  for writing a client in another language.
- [The flows](flows.md): every flow step by step.
