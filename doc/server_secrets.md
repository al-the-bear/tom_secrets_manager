# Tom Secrets Manager for developers and servers

*API keys, tokens, database passwords, SSH keys and certificates for the
programs on a developer's machine, on production servers, in server
groups, Kubernetes pods and serverless functions: kept in encrypted
vaults on GitHub or on a company's own tsm server instead of environment
variables, handed out by a local service that checks which program asks,
and approved from the desktop even for a server without a screen. This
article follows a secret from the vault to the program, describes every
way a request is approved and every way a machine is paired or enrolled,
and names the security feature at work in each step.*

## The problem with environment variables

A developer's machine holds keys for the cloud accounts, the LLM
providers, the package registries, the databases and the servers. Most
of them live in a shell profile, in `.env` files beside the code or in an
editor's settings. Every program the user starts can read them; they are
copied to servers by hand; and after a rotation nobody knows which
machine still holds the old one.

Tom Secrets Manager keeps them in **system vaults**: KDBX files in a
private GitHub repository or on a **tsm server** a company runs for
itself ([below](#a-companys-own-tsm-server)), the same format and app as
the [password manager](password_manager.md). A **secrets service** on every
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
  and who started that program. No grant of `tsm` itself, its folder or
  its parent covers the service's own `tsm`.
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

### Environment profiles

A project with many variables, several environments and a few key files
keeps them in one place: an entry of type **environment profile** in a
vault. It lists the variables (a name, a reference, and whether each goes
into the environment, a file or a pipe), the dimensions with their
allowed values and defaults (`env`, `region`), and the profiles it
includes.

```sh
tsm env fleet/Profiles/Web@env=prod -- ./server --port 8080
tsm env fleet/Profiles/Web@env=prod --check
```

The first line starts the server with every variable of the profile, in
one request and one approval, each delivered as the profile says. The
second lists what each variable resolves to (its delivery, its reference,
the overlay that wins and the include it came from), never a value. The
app edits a profile through its own fields and checks it the same way;
every client library loads one for a program that starts others. The
same profile serves a laptop, an isolated server and a server group.

**Security at this step.**

- The service resolves the profile itself and checks the request against
  that plan: a profile changed since `tsm` read it is refused
  (`profile_changed`).
- A lasting grant names the profile's digest with the command, its folder
  and its arguments, so a changed profile asks again; a `tsm run` grant
  never covers a run with a profile.
- The prompt and the audit name the profile, its dimensions and its
  variables. On `production` a system vault's variable that names no
  delivery goes by pipe (Linux, macOS), never into the environment.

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

### The first request

A program's first request for a secret goes to approval: the prompt
appears in the manager app on this machine, or on your desktop for a
server, and a lasting answer becomes a signed grant in the primary vault.
Every way a request is approved, what each answer writes and what is
refused are in [Approvals, every case](#approvals-every-case) below.

### Development vaults and security profiles

On a developer's own machine the strictest checks get in the way: every
edit in a project folder changes a pinned script, and a test runner
starts programs with `PYTHONPATH` or `NODE_OPTIONS`. Two things relax
them for development secrets only.

A vault of kind **`development`** holds the secrets of a development
setup (a local database, a test account's token). Its metadata names the
checks it relaxes for its own secrets, each switched in the app (the New
vault dialog, the vault menu's "Development checks…"):

- injection variables (on by default);
- the folder beside a pinned program (on by default);
- the default pin: a lasting answer is not pinned unless asked;
- a `tsm run` grant's command pin;
- the prompts' limits and wait: no hold-back, no cap per program, at
  least ten minutes;
- "Always for this folder" preselected in the prompt.

Every device runs a **security profile**, which decides where those
relaxations apply at all:

This diagram shows the vaults each profile serves.

![The security profiles](images/diagrams/server_secrets/11-profiles.svg)

<!-- diagram 11-profiles
```mermaid
flowchart LR
  prod["production<br/&gt;(the default)"]:::step
  ds["dev-server"]:::step
  dw["dev-workstation"]:::step
  all[("Every vault,<br/&gt;every check")]:::vault
  dev[("Development vaults,<br/&gt;their checks relaxed")]:::vault
  ps[("Personal and shared vaults,<br/&gt;every check")]:::vault
  sys[("System vaults")]:::vault
  prod --&gt; all
  ds --&gt; dev
  dw --&gt; dev
  dw --&gt; ps
  dw -. never .-&gt; sys
```
-->

- **`production`**, the default, serves every vault with every check, a
  development vault's included.
- **`dev-server`**, for development and test servers, serves development
  vaults only, with their relaxations.
- **`dev-workstation`**, for a developer's desktop or laptop, serves
  development vaults (relaxed) and personal and shared ones (every
  check), and no system vault.

**Security at this step.**

- A relaxation reaches only the secrets of development vaults, and only
  on a development profile. A request that also names a personal, shared
  or system secret is decided as strictly as that one. The browser, the
  helpers' login lookups, the passkeys and the ssh-agent are never
  relaxed.
- The profile is no local setting: it is a statement signed by the
  approver that set it, kept in the device's record in the primary (a
  server's: in its key file). A device without a statement that verifies
  is `production`. Setting a development profile needs the master
  password typed again on a trusted device (the Pairing screen's
  "Security profile…", `tsm devices profile`); going back to
  `production` needs nothing. Every change is audited and told to the
  other devices.
- A device setting (`security.<feature>`) can turn a relaxation off,
  never on: a looser value is ignored and named in `tsm status`. The one
  local loosening, `allowedInjectionVariables`, lets a named variable
  through only for development secrets on a development profile, and is
  ignored on `production`.
- What a profile may not serve is closed at once: a device made
  `dev-workstation` stops serving its system vaults, and a server's
  vaults of another kind leave its key file in the same write.
- **Never relaxed on any profile:** the peer measurement, grants and
  approvals for every program, the identity-key pinning, the rollback
  check, the data folder's permissions, and the signatures on grants and
  key files.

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
fields up ("Derive short-lived credentials") and tests them. A source is
never served to a program, on any profile, unless it lies in a
development vault on a development profile that allows it and its entry
says so.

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

On the desktop the Pairing screen opens a window and shows a code. On the
server `tsm pair` takes it, with `--server` so that it runs in **server
mode** and holds only the vaults you tick:

```sh
tsm pair 10.0.0.5:47900 7-guitar-orbit --device server1 --server \
  --link 10.0.0.9:47731
```

Every route (the desktop's address, a relay server, a GitHub repository,
a magic-wormhole server), what travels and what can go wrong are in
[Pairing, every case](#pairing-every-case) below.

### Unlocking a server

`tsm start --unlock` starts the service and unlocks it, without a
password: a server opens its key file with its device key. A start script
runs the same command and keeps nothing secret for it.
A machine that unlocks the primary vault unattended instead reads the
master password from a systemd credential sealed to the TPM or the host
key; the `tsm` guide (`tsm start`, Unattended start) has the complete
unit, and says what the TPM seal binds.

**Security at this step.**

- A server has no desktop session, so the service does not lock itself
  on idle and stays unlocked for months, as servers must. A longest
  unlocked time can be set for a very sensitive server from your
  desktop (Pairing, the server's **"Settings…"**,
  `serviceLock.maxUnlockedSeconds`); it then locks and its programs wait
  until `tsm unlock` runs again.
- Its device settings open under a key derived from the service's
  identity key, so they are as safe as that key: behind the macOS
  keychain item that trusts the service alone, the TPM or the service
  account of the Windows system install, the Linux system install's
  directory. On the `production` profile a server whose identity key only
  its user's account protects refuses to unlock (Linux without the system
  install, Windows without `tsm install --system --user <name>`); every
  server setup shows what root or an administrator of the machine reads
  and asks for it to be acknowledged.
- The service is open source, so anyone can build one that ignores the
  grants; that does not open a vault. The grants keep the server's other
  programs out; the keys keep everyone out who lacks them. An ordinary
  user of the server running a rebuilt service gets nothing where the
  identity key is behind the system install or the macOS keychain item.
  Root or an administrator gets every vault the server serves, and only
  those: give each server only its own vaults, prefer short-lived derived
  credentials, and use "This device was compromised" when a server's root
  is in doubt. The security model says what each setup exposes:
  [A rebuilt or modified service](security.md#a-rebuilt-or-modified-service).
- On the `production` profile it refuses to unlock, and stops, while core
  dumps are on or another process of the user could attach to it; it
  names the fix (`LimitCORE=0`, `kernel.yama.ptrace_scope=2`). It locks
  its memory where the unit says `LimitMEMLOCK=infinity` and warns
  otherwise, and warns of unencrypted swap; the warnings are in `tsm
  status` and beside the server on your desktop's Pairing screen (the
  service guide, Process hardening a server needs). On the development
  profiles each of these is a warning only.
- Its system vaults' secrets have a maximum age (365 days unless the vault
  or the entry says otherwise; a device setting can shorten it, never
  lengthen it): `tsm status` lists those within 30 days of it
  (`expiring … secret_age`), and your desktop reminds you once a week.
  A development vault's secrets have none unless the device asks.

### Administering from the app

A standalone service can listen for the manager app on another machine:
`tsm remote enable --listen <address:port>`, then `tsm remote pair`
shows a one-time code that the app's "Pair with a service…" takes. The
app shows the service's identity as words to compare with what `tsm
status` prints there: "The same" keeps it, "Not the same" forgets it at
once and revokes the app's device there. The app then administers the
server over the admin link: its status, its grants, its settings, its
approvals.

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
and secrets that are due: GitHub tokens, key files, repository keys, the
device's own key pairs and the system secrets past their age. `tsm audit`
shows who read which secret.

**Updating the service.** Before an update, `tsm doctor --update --to <the
new service executable>` says what it would stop at. On a macOS server the
service is ad-hoc signed until it is signed with the team's identity: its
keychain item trusts that one build, so the updated service waits for a
keychain prompt, which nobody answers on a headless Mac; update it with
someone at the screen (or over screen sharing). A master password sealed
as a systemd credential must be bound to the TPM alone
(`--tpm2-pcrs=`) or to a signed PCR policy, not to PCR values a firmware or
kernel update changes; `tsm doctor` says what each seal is bound to. The
new service migrates the data directory's state forward and keeps the old
files until its next good start; if it has to go, `tsm state rollback` puts
them back for the version before. A server group is updated one member at
a time: the approvers keep writing the group file in the format every
member reads until all of them run the new version.

**Security at this step.**

- A **rotation** with a migration period puts the new key beside the old
  one, waits until every device has it, switches, and then cuts the
  repository's history, so the old key opens nothing that is still kept.
- Every vault carries a **version inside the encrypted file**. A server
  that finds an older file than it has seen keeps serving its copy and
  refuses to write; `tsm resolve` settles it with the master password.
- A **revoked device** is written out of vaults with per-device slots,
  and a revocation a device has seen holds whatever the vault says later.

## Approvals, every case

A request that no grant answers waits for a person. Who answers depends
on where the approvers are: the app on the same machine, a paired desktop
over the approval link, a trusted device that turns an approval code into
a token, or a trusted device that watches the server through the vault
repository. The first answer wins, from wherever it comes. A request
waits 3 minutes by default (`approvalTimeoutSeconds`); a waiting request
with an approval code waits as long as its code (`codeTimeoutSeconds`,
five minutes by default).

### The prompt on the same machine

This diagram shows a program's first request, approved for good in the
app on the same machine.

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

**Who acts, and where:** you, in the manager app attached to this
machine's service. The prompt comes on top, or as a notification while
the window is closed.

**What you see:** the program as the service measured it (its path and
the first digits of its SHA-256, or the interpreter and the script), who
started it, the systemd unit it runs in, the secret and the host; for
`tsm run` the command it starts and which program that runs; for a
development secret the checks its vault relaxes.

**What is written:** "Once" writes nothing. A lasting answer becomes a
grant in the primary vault's `tsm.grants/<host>`, signed by this device's
approver key, so it holds after restarts and on every device that reads
the vault.

**Security at this step.**

- **Peer measurement:** the service asks the operating system which
  process is connected and reads its executable, or for an interpreted
  program (Python, Node.js and others) the script and its SHA-256. A
  program's own claim about its name counts for nothing.
- The measurement stays **pinned to the connection**: every process that
  holds the socket must still be the program measured, checked before
  every request.
- Prompts are rate-limited: one per program and reference, at most three
  per program, and three refusals in ten minutes hold the program back
  for ten minutes.

### The prompt over the approval link

This diagram shows a server's prompt answered on the desktop.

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
  Note over H,A: no link within reach: the request shows<br/&gt;an approval code instead
```
-->

**Who acts, and where:** you, in the app on a paired desktop, while that
desktop's service is unlocked. It keeps an encrypted **approval link** to
every paired host it approves for: directly to the address the host gave
at pairing (`tsm pair --link`), or, when that does not answer, through
the relay server the two agreed on at pairing.

**What you see:** the same prompt as on the machine itself, with the
host's name, its security profile when it is not `production`, and the
unit the program runs in.

**What is written:** the desktop signs the grant with its approver key
and writes it into the primary (for a server in server mode: into the
server's key file), and sends it over the link, so the server answers at
once. A lasting answer given on the server itself, by an app there, comes
to the desktop over the link and is written there too.

**Security at this step.**

- The approval link is a **Noise KK** handshake authenticated by both
  sides' keys from pairing, with an **ML-KEM-768** exchange beside every
  Diffie-Hellman, rekeyed as it runs. Through a relay server it runs over
  two relay channels named by a random link id; the relay sees encrypted
  frames only.
- The server accepts a grant only under an approver key it recorded at
  pairing, never one a vault or a file names.

### The approval code

This diagram shows a request answered by an approval code when no
approver is within reach.

![An approval code turned into a token](images/diagrams/server_secrets/12-approval-code.svg)

<!-- diagram 12-approval-code
```mermaid
sequenceDiagram
  participant P as Program on the server
  participant H as Server's service
  participant Y as You
  participant D as Trusted device (app or tsm)
  P-&gt;&gt;H: get
  H--&gt;&gt;P: waiting: approve code K7QX2MBR4D
  Y-&gt;&gt;D: the code and the host<br/&gt;(Clients › Approval code)
  D--&gt;&gt;Y: a 26-character token
  Y-&gt;&gt;H: tsm approve <token&gt;
  H--&gt;&gt;P: the value
```
-->

**Who acts, and where:** you, twice. The waiting request prints its code
(`tsm: waiting for approval: approve code K7QX2MBR4D on a trusted device,
then run tsm approve <token> here`); `tsm approvals` on the server lists
what waits. On a trusted device (one that approves for the server), the
app's Clients › Approval code, or `tsm approve-code K7QX2MBR4D --host
server1` where command-line approvals are on, turns the code into a
token. On the server, `tsm approve <token>` lets the request go on.

**What you see:** the code, the reference and the program on the server;
on the trusted device the decision (once, always, never) and what a
lasting one covers.

**What is written:** "once" writes nothing; "always" and "never" write a
grant signed by the trusted device. Instead of a token, the app on the
trusted device can record the approval in the primary vault, and `tsm
approve` without a token on the server takes it.

**Security at this step.**

- The code is derived from the host, the request and its id. The token
  is an HMAC-SHA-256 under a key only the two paired devices derived,
  cut to 128 bits, compared in constant time and **used once**; it
  expires with its code, and three bad tokens end the request.
- Only a device paired with the server can make a token that it takes.

### The approval watch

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

**The use case:** a server starts many processes, say behind a firewall
at night or at its first boot, and no trusted device can connect to it.
Typing a token per request on the server would take as long as the
start. Instead the server publishes the requests that wait on it beside
the primary vault (`waiting/<host>.tsmx`), and withdraws the file once
nothing waits.

**Who acts, and where:** you, on a trusted device only. On the server,
give the requests time before the start:

```text
server$ tsm settings set codeTimeoutSeconds=900
desktop$ tsm approvals --watch --host server1
```

The first line gives each request 15 minutes. The second checks every 15
seconds (`--interval`, 5 seconds to 5 minutes) and lists what is new on
`server1`, grouped by program: its path and the first 12 hex digits of
its SHA-256, the command it starts, who started it and the systemd unit,
then each request with its code and how long it waits. Type `1 always`,
`2 once`, `3 confirm`, `4 never` or `5 folder /opt/app`; a lasting answer
covers the reference unless `store` or `all` follows, is pinned unless
`nopin` follows, and holds only in the program's unit unless `nounit`
follows. `--once` lists once, `--answer ID --decision D` answers one
request from a script. The app shows the same under Clients › Waiting on
a server, with the switch "Watch my servers", a badge on Clients and a
notification while the window is closed.

**What is written:** an ordinary grant and an approval record, both
signed by the trusted device, in the primary (for a server in server
mode: in its key file). The server fetches the primary every 20 seconds
while a request waits, finds the answer and releases the waiting program;
nothing is typed on the server. A grant answers that program from then
on, so the next start needs no watching.

**Security at this step.**

- The list is a signed object, signed by the **server's approver key**;
  the device checks it against the key in the server's device record. A
  writer of the repository who is not the server cannot list a request
  (`denied`, reason `unsigned`).
- It is sealed to the **slot keys** of the server's approvers and its
  own (ML-KEM-768 with X25519), its path bound in: the repository's other
  readers see a file, not who asks for what.
- It holds no value, at most 32 requests and 64 KiB.
- The server verifies the answer as it verifies a grant sent over the
  approval link, and decides nothing from the published list. An
  approval record answers one code once, and records older than two
  hours are removed.
- A grant is **pinned** to the program's file by default; a folder or a
  whole store is granted only when you type it.
- What the server says waits is the server's word, as its prompts always
  are: you approve for a server you paired with.

### A read-only server

**The question:** a server whose token may only read cannot write its
waiting requests anywhere. How does it ask for an approval?

**The answer** (protocol.md 6.14). A server keeps its files in a control
location of its own, never in the primary's repository (below, [Where its
control files go](#where-its-control-files-go)), and a server paired or made
from now on is **read-only**: it writes to no repository, so its token only
needs to read, and a save on it is refused (`read_only`: edit its vaults on
a machine that approves for it). The Pairing screen's **"Read-only…"** on
its line (or `tsm server read-only <server> on|off --relay
tsm:<url>`) switches it and names the relay servers it sends through,
those your desktop keeps an instance token for; a server moved off the
primary's repository is offered the switch. A writable server keeps
writing its waiting requests and audit into its control location, as
above. A read-only server sends a request that waits by the first of these
that works:

1. **The approval link.** When your desktop is connected to it, the prompt
   comes to your desktop at once, as now.
2. **The relay mailbox.** Otherwise it puts the signed list of what waits
   into the mailbox of each of its approvers on the relay servers its key
   file names, sealed to that approver's device key. Your desktop reads its
   mailbox at each sync and while "Watch my servers" is on, and shows the
   request under Clients › Waiting on a server and in `tsm approvals
   --watch`, as from a control location. Once the request is answered or
   expired, the server sends a second package that withdraws it.
3. **Nothing.** With neither, the request waits with its approval code on
   the server (`tsm approvals` there shows it with the route `no_route`,
   and its audit records it): `tsm approve-code` on your desktop computes
   the token, and `tsm approve <token>` on the server answers it.

The mailbox is your device's own on the relay: named by its device key,
proved with it, so only that device reads it; the relay sees sealed
packages, their sizes and times, never their content. The server puts with
the relay's instance token, which your desktop wrote into its key file.
`tsm status` on the server names its routes now (`link`, `relay`, or
`no_route`).

**The answer comes back as today:** your desktop writes the grant or the
approval record into the server's key file, which the server reads (every
20 seconds while a request waits). The server writes nothing.

**Its audit** travels the same way: over the approval link, else into the
relay mailboxes every five minutes; your desktop takes a batch into its
audit intake and writes how far it holds the chain into the server's key
file, which the server counts as acknowledged. With neither it stays on the
server until an approver takes it, and the approvers' lag alert shows how
long.

### Command-line approvals

`tsm` on a trusted device can answer and give grants too, where the
manager app switched **command-line approvals** on (Settings, off by
default; only the app changes it):

- `tsm approve-code <code> --host H` turns a code into a token (above);
- `tsm approvals --watch --host H` answers the watch (above);
- `tsm allow <host> <subject> <reference|'store NAME'|all>` pre-approves:
  it writes a grant before the program asks, `--never` a refusal, `--pin
  hash` pins it to the program file as it is now, `--unit NAME.service`
  holds it only in that systemd unit. The subject is `exe <path>`,
  `script <interpreter> <path>`, `interpreter <path>` or `folder <path>`;
- `tsm grants`, `tsm devices`, `tsm alerts` read and change grants,
  devices and alerts (below).

**Security at this step.** While the switch is off, `tsm` neither
pre-approves nor issues tokens, nor reads or changes grants: a program
running `tsm` as the user could otherwise approve itself, read which
programs to impersonate or revoke what the user relies on. `tsm approve`
on the waiting host itself needs no switch: it only redeems a token or a
recorded approval made on a trusted device.

### The answers

| Answer | What it does | Written |
| --- | --- | --- |
| Once | this request only | nothing |
| Always | this program, from now on | a grant `allow` |
| Always, confirm each use | this program, each use confirmed with one click | a grant `confirm` |
| Always for this folder | every program below the folder | a folder grant |
| Never | refused without asking | a grant `never` |

A lasting answer covers **this reference**, the **store** (every secret
of that vault) or **all**; for a program, store and all are never
preselected. Beside it
stand three choices, each a field of the grant:

- **Pinned** ("Only while the program file is unchanged"), preselected:
  the grant holds while the program's SHA-256 is the one recorded and,
  where you can write the program's folder, while every file there is
  unchanged. A replaced binary or a planted module asks again.
- **Started by** ("Only when started by `<parent>`"): the grant names the
  program's parent too.
- **The systemd unit** ("Only when started by `app.service`"),
  preselected on Linux for a program a systemd system unit runs: the
  grant holds only while the program runs in that unit, read from its
  cgroup. The same program started outside the unit, by hand or by
  another program of the user, is refused (`denied`, reason `unit`).
  Root can move a process into a unit; a process of the user cannot.

A grant ends after 365 days unless it is used, and use renews it. Some
prompts offer less: a browser asks "This time", "Always in this browser"
or "Never", covering these logins, their vaults or all logins (the last
preset); a credential helper asks for a login with "Always this login"
and "Always, confirm each use"; a `tsm run` grant has no folder answer,
and a `tsm` that named no program gets only "Once" and "Never"; a
forwarded SSH signature and a confirmed use ask "Allow" or "Refuse".

**Security at this step.**

- A grant counts only when an approver key recorded at pairing signed it
  with **both Ed25519 and ML-DSA-65**. A line written into the vault by
  anyone else is ignored.
- The most specific grant decides (a program started by a given parent,
  then the program, then a folder, then an interpreter; a reference
  before a store before everything), and `never` beats `allow` at the
  same rank.
- A grant with a unit is signed in a newer format, so an older service
  refuses it rather than ignore the unit.

### Grants seen and changed later

Grants accumulate: every program approved once keeps its grant until it
is revoked or ends unused. The app's Clients › Grants and a device's page
under Pairing select them with one filter model, the same in `tsm
grants`: by device, address range, device label, kind, program, secret or
store, decision, approver, age, use and pin. A selection is revoked,
turned into "confirm each use", or its expiry renewed or shortened, as
one action:

```sh
tsm grants revoke --host laptop --unused-since 180d
tsm grants revoke --host laptop --unused-since 180d --yes
```

The first line shows what would be revoked; `--yes` does it. The app
groups and searches them, asks before it changes a selection naming each
grant, exports one as JSON, and reminds you of grants unused for six
months. `tsm devices label <device> <label>` labels a device, so a
filter (`--label`) can name a group of them.

**Security at this step.** Each action is one change of the primary,
every rewritten grant signed by this device, recorded once in the audit
log and sent over the approval link where it is open. A device's
addresses are written by the device itself into its record, so a range
selects devices by where they are now. A grant can be rewritten only for
this host and the hosts this device approves for.

### Development secrets

A request whose every secret lies in a development vault, on a
`dev-server` or `dev-workstation`, is approved with the checks its
vaults relax: the prompt says which, preselects "Always for this folder"
and no pin where the vault asks, waits at least ten minutes and holds no
program back. A program carrying an injection variable is served such a
secret where the vault relaxes that check. Development vaults raise no
age reminders, and the approvers' alerts treat them more quietly.

What never relaxes: a request that also names another secret is decided
strictly; the measurement, the grants and their signatures, the identity
pinning and the rollback check hold on every profile; and a `production`
device gives a development vault every check.

### What is refused

This diagram shows the checks a request passes, and where it is
refused.

![Where a request is refused](images/diagrams/server_secrets/13-refusals.svg)

<!-- diagram 13-refusals
```mermaid
flowchart TB
  req["A request"]:::client
  m{"Measured,<br/&gt;same user,<br/&gt;same program?"}:::decision
  inj{"Injection<br/&gt;variable set?"}:::decision
  g{"A signed grant?"}:::decision
  u{"Pin and unit<br/&gt;hold?"}:::decision
  ask["Ask the approvers"]:::step
  ok["The value"]:::step
  no["Refused, audited"]:::step
  req --&gt; m
  m -- no --&gt; no
  m -- yes --&gt; inj
  inj -- yes --&gt; no
  inj -- no --&gt; g
  g -- never --&gt; no
  g -- allow --&gt; u
  g -- none --&gt; ask
  u -- yes --&gt; ok
  u -- unit differs --&gt; no
  u -- file changed --&gt; ask
```
-->

Every refusal is `denied` with a reason, and audited:

- **`other_user`:** a process of another OS user.
- **`unidentifiable`:** a process the service cannot measure, or a
  connection now held by another program than the one measured (a process
  that connected and then turned into a granted program while a sibling
  drives the socket).
- **`injected`:** a process started with an injection variable
  (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `PYTHONPATH`, `NODE_OPTIONS` and
  the others protocol.md 7.1 lists), named in the answer. Start it
  without the variable (a wrapper that unsets it).
- **`unit`:** a unit-pinned grant's program started outside its unit.
- **`never`:** a grant that refuses, or a person who did.
- **`no_approver`:** nobody answered before the request's time, or its
  code, expired.
- **`system_vault`:** a system vault's value asked for by the browser.
- **`browser_automation`, `extension`:** a browser under remote control,
  or an extension the service does not admit.

A server refuses more than requests:

- **A key file it cannot take**, without a slot for it, unsigned by an
  approver it recorded, naming another host, older than one it has seen
  or naming a vault its profile may not serve: it serves what it took
  last (in the last case nothing) and says so in `tsm status`.
- **`server_mode`:** an admin request that needs the primary or the
  master password (editing, pairing others, rotation, `tsm settings set`,
  a claim).
- **`unavailable`, reason `hardening`:** an unlock on `production` with
  core dumps on or attaching possible.

## Pairing, every case

Pairing joins a new device to the user's devices with a short code. One
side gives (a desktop with the manager app and the primary vault
unlocked), the other receives (a new desktop, a phone or a server). The
giving side's Pairing screen opens a **window** and shows the code, such
as `7-guitar-orbit`: a number and two words. The window takes the first
connection only and closes after five minutes.

**What travels in every case.**

- The two run **SPAKE2** on the code, with an **ML-KEM-768** exchange
  inside, and derive the session key from both; an eavesdropper learns
  nothing about the code.
- The giver sends the **bundle**, sealed under the session key: the vaults
  you tick with their key files and repository keys, the shared
  configuration, the GitHub tokens, the vault versions it has seen, and
  its public keys (approver key, link key, its service's identity key,
  its slot key). The new device answers with its own public keys.
- Never in it: a private key, the master password, the allow list or the
  audit log.
- Both derive the key that approval tokens are made under.
- The new device is recorded in the primary vault, and every service
  **pins** the other's identity key from the pairing.
- The two agree on the **approval link**: an address the new device gave
  (`--link`), and a relay server with a random link id when the pairing
  went through one.

### A desktop with a desktop

This diagram shows the two routes without a relay.

![Pairing on the LAN or over a VPN](images/diagrams/server_secrets/14-pair-direct.svg)

<!-- diagram 14-pair-direct
```mermaid
flowchart LR
  subgraph lan["One network"]
    give("Desktop app:<br/&gt;pairing window"):::program
    new("New desktop:<br/&gt;First run"):::program
    give -- the code's number<br/&gt;over mDNS --&gt; new
  end
  vpn("New machine<br/&gt;over the VPN"):::program
  vpn -- address and code typed --&gt; give
  class lan zoneDevice
```
-->

- **On the same LAN, by the code alone:** the window announces itself by
  mDNS (`_tsm-pair._tcp`) with the code's number; the new desktop's First
  run wizard ("Pair with another desktop") finds it by the code.
- **Over the VPN:** mDNS does not cross a VPN, so the new desktop types
  the giving side's address (shown beside the code) with the code.

**Security at this step.** The window listens on private addresses only,
and burns the code on the first connection, right or wrong: an attacker
on the network gets one guess at a number and two words.

### Through a relay

This diagram shows the three kinds of relay.

![Pairing through a relay](images/diagrams/server_secrets/15-pair-relays.svg)

<!-- diagram 15-pair-relays
```mermaid
flowchart LR
  give("Giving app"):::program
  new("New device"):::program
  rs["Relay server tsm:<br/&gt;nameplate and join ticket"]:::external
  gh["GitHub repository github:<br/&gt;relay/pair/<n&gt;/ files"]:::external
  wh["magic-wormhole server<br/&gt;wormhole:"]:::external
  give <-- encrypted frames --&gt; rs <-- encrypted frames --&gt; new
  give <-. or .-&gt; gh <-. or .-&gt; new
  give <-. or .-&gt; wh <-. or .-&gt; new
```
-->

When the two reach neither each other's network nor a VPN, the giving
side chooses "Also through a relay" before it opens the window. The code
then has three words, since a relay is on the internet:

- **A relay server** (`tsm:https://…`, the product's own,
  `tom_secrets_relay`): the relay gives a nameplate and a four-letter
  **join ticket**, which the code carries (`7kqfm-guitar-orbit-maple`).
  No token is needed to pair. The same relay later carries the approval
  link when the two do not reach each other; a relay in token mode needs
  its instance token for that (`tsm pair --token-env`).
- **A GitHub repository** (`github:<owner>/<repo>`, one of your vault
  repositories): the frames are files under `relay/pair/<number>/`,
  polled every two seconds and deleted when both sides are done. The new
  machine needs its own fine-grained token for the repository (contents
  read and write), and keeps it.
- **A magic-wormhole server** (`wormhole:wss://…`, the public one or your
  team's): pairing only, no approval link and no mailbox. The public
  server is run by volunteers and is not always up.

**Security at this step.** A relay sees encrypted frames only; the
pairing inside is the same. Three words make a guess 1 in 16.7 million.
On a relay server a connection without the ticket, or to an unknown,
taken or expired nameplate, gets one and the same answer, so a stranger
can neither find nor take nor burn a pairing, and every address gets 20
pairing connections an hour. A magic-wormhole server checks no ticket:
there the three words stand alone.

### A phone

- **The QR code:** the phone scans the Pairing screen's QR code, which
  carries the window's addresses, its port, the code and, when chosen,
  the relay.
- **The code typed, on the same LAN:** the phone finds the window by its
  mDNS announcement.
- **Over the VPN:** the address typed with the code.
- **Through a relay:** read from the QR code or typed; for a GitHub
  relay the phone's own token is pasted and kept for the repository.

A phone runs no service: it receives the vaults you tick and fetches
them from GitHub at every unlock. Its slot key is recorded, so vaults
with a slot per device are written for it too.

### A headless server

This diagram shows a server paired into server mode.

![A server paired into server mode](images/diagrams/server_secrets/8-pair.svg)

<!-- diagram 8-pair
```mermaid
sequenceDiagram
  participant A as Desktop app
  participant R as Relay
  participant T as tsm pair on the server
  A-&gt;&gt;R: host a pairing: a nameplate<br/&gt;and its join ticket
  Note over A: show the code<br/&gt;42kqfm-guitar-orbit-maple
  T-&gt;&gt;R: join with the code's ticket,<br/&gt;the role server
  Note over A,T: SPAKE2 on the code, ML-KEM-768 inside,<br/&gt;the relay sees encrypted frames
  A--&gt;&gt;T: no vault: the key file's location,<br/&gt;tokens, public keys
  T--&gt;&gt;A: the server's public keys
  Note over A: the server recorded in the primary,<br/&gt;its key file written
```
-->

A server has no screen, so `tsm pair` runs the service executable's
pairing mode:

```sh
tsm pair 10.0.0.5:47900 7-guitar-orbit --device server1 --server \
  --link 10.0.0.9:47731
tsm pair 42kqfm-guitar-orbit-maple --relay tsm:https://relay.example \
  --server --token-env TSM_RELAY_TOKEN
```

- The address is always typed: `tsm` does not search the network.
- `--link` names the address and port where this machine's approval link
  listens (a VPN or LAN address, never every interface); without it and
  without a relay server, its prompts wait for approval codes or the
  watch.
- `--relay` names a relay (`tsm:`, `github:`, `wormhole:`), tried after
  the address or alone; `--token-env` names the variable that holds the
  relay's token, never the token itself, which `tsm` hands to the
  service on its standard input.
- `--server` makes it a **server**: its first message names the role,
  bound into the SPAKE2 exchange, so the giving app's Pairing screen
  says "This is a server" and the role cannot be changed on the way. On
  Linux install the service for the system first.

**What a server receives:** no vault and no master password; the
location of its key file `hosts/<name>.tsmx` in the control location you
choose on the Pairing screen ("Choose its control location…", never
beside the primary), the GitHub tokens it needs and the approvers' public
keys. The desktop then
writes the key file with the vaults you tick, and `tsm` starts and
unlocks the service without a password and waits for that file. **What
it never receives:** the primary vault, its keys, or the keys of any
vault you did not tick.

### What can go wrong

- **A wrong code** fails the key confirmation and closes the window, so
  there is one guess per window: open a new window and pair again.
- **A window that expired** (five minutes) answers nothing: open a new
  one.
- **A relay that cannot host** is named in red on the Pairing screen; the
  window stays open on the LAN. `tsm pair` names the relay and what it
  said (`no pairing is open under 42`).
- **The machine is set up already** (`tsm pair` finds a
  `bootstrap.yaml`): pairing does not overwrite it.
- **No answer at the address:** a firewall, the wrong address, or a VPN
  that is down; give a relay as well.

### After pairing

This diagram shows what happens to a device after pairing.

![A device's record, revocation and compromise](images/diagrams/server_secrets/16-after-pairing.svg)

<!-- diagram 16-after-pairing
```mermaid
flowchart LR
  rec["Device record<br/&gt;in the primary"]:::file
  rev["Revoke"]:::step
  comp["This device was<br/&gt;compromised…"]:::step
  appr{"Another trusted<br/&gt;device approves"}:::decision
  out["Slots removed,<br/&gt;links dropped"]:::step
  rot["Grants revoked,<br/&gt;report, rotation"]:::step
  rec --&gt; rev --&gt; appr
  rec --&gt; comp --&gt; appr
  appr --&gt; out
  comp -.-&gt; rot
```
-->

- **The device record** in the primary (`.tom-secrets/devices`) holds the
  device's platform, when and by whom it was paired, its public keys, the
  key ids it holds, how it reaches GitHub, its addresses and labels, its
  security profile and, for a server, the vaults it serves.
- **Revoke** (the Pairing screen) is a device change: it is carried out
  only once another trusted device approved it over the approval link,
  or with the master password where there is no other. Every vault with
  a slot per device is written again without the revoked device's slot.
- **"This device was compromised…"** (the Pairing screen, `tsm devices
  compromised <device>`) revokes it and every grant at once, and starts
  the rotation of what it could reach ([below](#a-compromised-device)).

## What a server holds

A server holds only the keys of the vaults it serves. It runs in **server
mode**: `bootstrap.yaml` names `host_keys:
github:<owner>/<repository>/hosts/<server>.tsmx` (in its control location)
in place of `primary:`. That key file holds only the server's vaults' keys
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

### Where its control files go

A server's key file, its waiting requests and its audit batches are its
**control files**. They go to a **control location** of its own, a
GitHub repository (or a folder in one) that is never the primary vault's,
so the server's token never reaches the primary. Each server's files stay
sealed to its own device key and its approvers' keys, so servers that
share a control location read none of each other's. Four layouts, the
safest first (the trade-offs in detail: the security guide, "A server's
control location and read-only servers"):

| Layout | Vaults | Control files | Choose it when |
| --- | --- | --- | --- |
| L1, one repository per server | in the server's own repository | in that repository | one server of its kind (the recommendation) |
| L2, one repository per server type | every instance of one application in one repository | every instance's files in that repository | several instances of one application serve the same vaults (the recommendation then) |
| L3, a separate control repository | per server or per type | all servers' (or one type's) in one control repository | you keep vaults and control files apart |
| L4, one repository for all servers | every server's | in that repository | few servers you treat as one |

The Pairing screen asks for it when a server pairs ("Choose its control
location…") and when you make a server ("Make it a server…"); you pick
one of the vault repositories, type another, or create one on GitHub
(private, Actions off): through the GitHub App sign-in, where the App is
installed on the account with Administration: Read and write (no token is
kept: every device signed in with the App reaches it; the dialog says how
to give the App that permission where it lacks it), or with a pasted
token. A pasted token for a repository that holds no vault is kept in the
primary vault, so every approver writes there. On the command line:
`tsm server make <server> --vault <name> --control
github:<owner>/<repository> --layout per_server`.

**Its own token.** Every server machine reads its repositories with a
fine-grained GitHub token of its own, `tsm-<server>`, which reaches its
vault repositories and its control location and never the primary vault's.
You make it on GitHub from your desktop, never on the server, and your
desktop keeps it in the server's key file. The Pairing screen asks for it
when a server pairs ("Its own token…", after its control location) and
after "Make it a server…"; **"Renew its token…"** on its line, the Keys
screen's reminder and `tsm server token <server>` renew it. Step by step:

1. **The dialog** names the token (`tsm-<server>`), the repositories it must
   reach and the permissions: Contents Read-only for a read-only server,
   Read and write for a writable one, Metadata Read-only. Choose how long
   it lasts (up to 366 days; the reminder comes before it ends).
2. **"Open GitHub's page"** opens Settings › Developer settings › Personal
   access tokens › Fine-grained tokens › Generate new token, with the
   name, the description, the expiry and the permissions filled in.
3. **On GitHub's page**, check the *Token name* and *Expiration*; under
   *Resource owner* pick the owner of the repositories (your account or the
   organisation; an organisation may have to approve the token); under
   *Repository access* choose **Only select repositories** and pick exactly
   the repositories the dialog names, never the primary vault's; under
   *Permissions › Repository permissions* leave **Contents** as the dialog
   says and **Metadata** Read-only, nothing else. **Generate token** and
   copy it (GitHub shows it once).
4. **Paste it** into the dialog and choose **Check and keep**. Your
   desktop's service checks it: a repository it misses is named; one that
   reaches the primary's repository is refused; for a read-only server a
   token that can write is refused, or taken on **Use it anyway** with a
   warning in the server's status; repositories GitHub lists for it beyond
   these are named as a warning.
5. The server takes it at its next fetch; `tsm status` on it shows what
   the token reaches, whether it writes and until when, never the token.

On the command line: `tsm server token <server>` prints the same steps and
the page's address; `tsm server token <server> --token-env VAR` checks and
keeps the token held in that environment variable.

**A server whose files are beside the primary** (L0, paired before
control locations) keeps working, and `tsm doctor` on your desktop flags
it. Move it without a stop: **"Control location…"** on its line (or `tsm
server move-control <server> --to github:<owner>/<repository>`). Your
desktop writes its key file at the new place, then leaves the old one as
a pointer to it; the server follows at its next fetch, names the new place
in its `bootstrap.yaml` and keeps serving; once it reported the new place
over the approval link, your desktop deletes the old files. The primary's
repository still holds them in its history: the dialog offers to cut it.

## Watching for trouble

### The audit off the server

This diagram shows a server's audit reaching its approvers.

![The audit shipped to the approvers](images/diagrams/server_secrets/17-audit.svg)

<!-- diagram 17-audit
```mermaid
flowchart LR
  subgraph srv["Server"]
    log["Audit log:<br/&gt;chained, head signed"]:::file
  end
  subgraph desk["Your desktop"]
    held["The server's audit,<br/&gt;verified and kept"]:::file
  end
  rep[("Its control location,<br/&gt;or relay mailboxes")]:::vault
  log -- over the approval link,<br/&gt;within seconds --&gt; held
  log -. no approver connected:<br/&gt;every five minutes .-&gt; rep
  rep -.-&gt; held
  class srv zoneDevice
  class desk zoneDevice
```
-->

Every service records each value it hands out (never the value), each
refusal, approval, grant change, unlock, lock and failed unlock, and every
admin request that changes something. The records form a hash chain whose
head the service signs with its approver key every 100 records, every
minute and at least every hour. It ships them to its approvers: over the
approval link within seconds, else every five minutes as a file in its
control location (a read-only server: into its approvers' relay
mailboxes), sealed to the approvers' slot keys. Your desktop verifies them
and keeps them in its own data directory: Clients › Audit log per device,
"Verify the audit of …", Export as JSON.

**Security at this step.** Root on the server can delete its own log,
not what its approvers already hold. A record missing, reordered or
changed breaks the chain, and the desktop shows the server red with a
notification: when the chain broke, when records wait more than ten
minutes without a signature, or when nothing signed came for 24 hours (7
days on a development profile). An attacker in control of the server
can stop the shipping or record lies from then on; the audit shows when
it fell silent.

### Alerts on unusual use

The approvers read the shipped audit for what a person should look at,
computed in the manager app and in `tsm alerts --watch`, never on the
server:

- **First use:** a secret served to a program, under a grant, that never
  had it under that grant, with nobody answering a prompt; a starting
  batch of one host within a minute is one alert.
- **Volume:** more than 20 distinct secrets in 10 minutes, or in an hour
  more than 3 times the program's 7-day hourly median (at least 10).
- **Refusals:** 5 in 10 minutes.

Each alert is a notification and an entry in Clients › Alerts with the
records behind it and three answers: "Revoke this grant", "This device
was compromised…", or "Expected", which raises that program's limits to
the burst's peak for 7 days. On a development profile a development
vault's secrets raise no first-use alert and have 5 times the volume
limits; the approver's settings make each kind only stricter.

### A compromised device

When a server, a desktop or a phone was stolen or broken into, "This
device was compromised…" on another device (the Pairing screen, or `tsm
devices compromised <device>` where command-line approvals are on)
answers it in one step. It needs the master password typed again and,
where another trusted device approves for this one, that device's
approval too.

- **At once:** its approval links and waiting requests end; its record is
  marked compromised and every grant of it revoked in one write of the
  primary (a server's key file is deleted); every vault with a slot per
  device is written without its slot; every other device drops its link
  keys when it reads the revocation.
- **The report:** what its audit, as the approvers hold it, shows it
  served (certain), with the derived credentials still valid; every
  vault it held keys for (the worst case); a warning when the audit is
  behind or broken; its GitHub access to revoke on GitHub. It is saved
  as a Markdown file where you choose.
- **The rotation,** preselected: a guided rotation of every vault it
  could reach, and every served secret tagged `rotate`, expiring today.

## A company's own tsm server

GitHub is the vaults' default home. A company, a family or a team that
wants its vaults off GitHub, or one place that records every fetch, keeps
them on a **tsm server**: the product's relay server with its store
switched on. It keeps ciphertext only, for several **clients** (a
company, a household, a team), each with its own **realms**: a realm is
a primary with its vaults, its devices and its grants. Every device still
encrypts and decrypts for itself; the server never holds a vault key or
a master password. The scenarios are compared in
[the scenario catalogue](scenarios/index.md), and
[the tsm server's scenarios](scenarios/tsm_server.md) walk through each
setup.

### Where it runs and how devices reach it

This diagram shows the five places a tsm server runs, and the usual way
devices reach each.

![The setups and their reach](images/diagrams/server_secrets/18-setups.svg)

<!-- diagram 18-setups
```mermaid
flowchart LR
  dev("The client's devices"):::program
  relay["A relay"]:::external
  tun["Cloudflare Tunnel,<br/&gt;Tailscale Funnel"]:::external
  files["Invitation, request<br/&gt;and answer files"]:::file
  subgraph op["Run by an operator"]
    s1("S1 an internet host"):::program
    s2("S2 a public cloud"):::program
  end
  subgraph cl["At the client"]
    s3("S3 the client's cloud"):::program
    s4("S4 on premises,<br/&gt;not reachable"):::program
    s5("S5 the operator's server<br/&gt;in the client's network"):::program
  end
  dev -- R1 direct HTTPS --&gt; s1
  dev -- R1 --&gt; s2
  dev -- R1 or R2 --&gt; s3
  dev -- R2 VPN or LAN --&gt; s4
  dev -- R3 --&gt; relay
  s5 -- outbound tunnel --&gt; relay
  dev -- R4 --&gt; tun --&gt; s4
  dev -. R5 .-&gt; files -.-&gt; s4
  class op zoneRemote
  class cl zoneDevice
```
-->

A setup is five choices: where the server runs (S1 to S5), how devices
reach it (R1 to R5), where the vaults lie (`local` on its disk, `object`
in an S3-compatible bucket, `github` in a repository per realm, `path` on
a NAS share), how it is backed up (B1 to B5,
[below](#the-github-mirror-and-backups)) and who holds the owner key
(K1 to K4, [below](#the-owner-and-the-clients)).

| Setup | Who runs it | Usual reach | What it exposes, to whom |
| --- | --- | --- | --- |
| S1 an internet-facing host | an operator | R1 | the operator: every client's metadata and ciphertext; the internet: that the server exists |
| S2 the operator's public cloud | an operator | R1 | as S1, and the cloud provider |
| S3 the client's own cloud | the client | R1 or R2 | the client's administrators and its cloud provider; no operator |
| S4 the client's premises | the client | R2, R3 for phones, R5 | the client's administrators only |
| S5 the operator's server at the client | the operator, remotely | R3 | the operator's remote view and the client's administrators |

- **R1, direct HTTPS.** The certificate authority hardly matters: a
  forged certificate fails at the server's identity key, which every
  device pins.
- **R2, a VPN or the LAN only**, for a server kept off the internet.
- **R3, an outbound tunnel** the server keeps to a relay, its own or the
  client's. Each device's connection is a stream through the relay, end
  to end encrypted to the server's link key (Noise NK with ML-KEM-768);
  the relay sees which server, when and how much, never a client, a
  realm or content.
- **R4, a third-party tunnel** in front of the server, end to end to the
  same link key; the provider sees addresses and volumes.
- **R5, offline admission by files** a person carries: the invitation
  file, the device's request sealed to the link key and proven with the
  code, the server's answer signed and sealed to the device. The device
  reaches the server later by R1 to R4.

The server comes as a container image with its software bill of
materials, with kits for Docker Compose, a Helm chart, Amazon EKS and
ECS, Google GKE, Azure AKS and the client's premises, described in the
relay's
[deployment guide](https://github.com/al-the-bear/tom_app_secrets_manager/blob/main/tom_secrets_relay/doc/deployment.md).
The Compose kit and the chart are tested with MinIO and in a local kind
cluster; the cloud examples are rendered and checked, and their first
run in each cloud is the operator's. Several instances share one MariaDB or
PostgreSQL database and one bucket; a vault's index is written with a
conditional write, so of two instances only one wins a write.

**Security at this step.**

- Whatever the setup, a device pins the server's identity key (ML-DSA-65
  with Ed25519) once its user compared its words. A changed key stops
  every request before anything is sent (`service_key_changed`).
- No choice gives anyone a vault's content. What a choice changes is who
  sees metadata (ids, names, sizes, times), who holds ciphertext and who
  can stop the service.
- A request that came through a tunnel's stream is never taken as one
  from the server's own host, so the owner's loopback-only requests
  cannot be sent from outside.

### The owner and the clients

The server's **owner key** admits, changes, suspends and removes
clients, sets their policies (how many realms, which storage kinds, a
quota in bytes) and makes invitations. It sees ids, names, sizes and
times, never a vault, and it signs no device list. Four ways to hold it:

- **K1, the operator,** or **K2, the client:** one key. It can be made
  on the owner's own machine (`tom_secrets_relay owner keygen`), the
  server then holding only its public half.
- **K3, both:** up to eight owner keys with a threshold. A read needs one
  signature; a change waits as a **proposal** that every holder reads
  (what it does, who proposed it, who signed) until the threshold has
  signed it, and is dropped after 7 days. In S5 it is two of {operator,
  client}.
- **K4, wrapped by a cloud KMS:** the identity, owner and link keys lie on
  disk only sealed under data keys that AWS KMS, Google Cloud KMS or
  Azure Key Vault wraps, and are unwrapped into memory with the server's
  cloud identity.

The owner works from the desktop app's **Servers** screen (Settings ›
This app › "Servers I own…"): the owner key made there or imported from
`owner keygen`'s file, kept in the app's keychain item and, if chosen,
in a personal vault; the server pinned by its words; each client's usage
(realms of its limit, devices, bytes), "Policy…", "New client…",
Suspend, Resume and Remove; the proposals to sign or decline, with a
badge when one waits for this key; the last backup. On the server's host
`tom_secrets_relay owner show`, `clients …`, `realms …` and
`invitations …` sign the same requests, and `tom_secrets_relay owner
sign <id> key=<file>` cosigns a proposal from wherever an owner key is.

**Security at this step.**

- Every owner request is signed one by one over the server's identity,
  the request, a nonce and the time: it cannot be replayed or carried to
  another server.
- Under K3 one stolen owner key, or one holder acting alone, reads the
  owner's views and changes nothing. Changing the set of owner keys needs
  the old threshold and drops every waiting proposal.
- Under K4 a copied disk, snapshot or backup holds no usable key: the
  copy cannot start, pose as the server or sign as the owner, and every
  unwrap is in the cloud's audit log. Tested against a fake KMS of each
  provider.

### Invitations

A client's first device comes by an **invitation**. The owner makes one
(`tom_secrets_relay invitations create --client acme`, or "New
invitation…" on the Servers screen) and gets three things: the link,
`tsm-invite:https://<server>/<invitation>?k=<fingerprint>#<secret>`, a
verification code of 8 digits or 4 words shown once, and the server's
words. The link goes by e-mail; the code and the words go by another
channel. The person runs `tsm invite '<link>'`, or the app's Add a realm
› An invitation of a tsm server (on the phone: I have an invitation, the
link pasted or its QR code scanned). The device checks the server's key
against the link, shows the words to compare, and only then asks for the
code. It becomes the client's first admin, creates the first realm within
the policy and writes its empty primary under a master password chosen
there. Further devices join through the client's own devices, without
the owner.

**Security at this step.**

- Link secret and code are proven together by SPAKE2 with ML-KEM-768
  inside; neither crosses the network, and the server keeps neither.
- A link that leaked alone opens nothing. The code is typed, never taken
  from the link or the clipboard.
- An invitation is used once and valid 7 days by default (at most 30);
  five wrong codes burn it. Redemptions are limited per address, and
  every step is in the server's audit trail.

### Per-device access

Inside a realm the client's admins decide which devices read and write
which vault: each vault has a **device list** that the admins sign. A
device opens a session by signing a single-use challenge (60 seconds)
with a key the list names; every write is signed, newer than the head, a
fast-forward and within the client's quota. A device paired into a realm
on a server answers keys of its own for the store, which the giving
device, as the client's admin, writes into the lists; the owner takes no
part.

A server in server mode that serves a server vault is listed by its
**slot key** only, with the role `server` and read access. The tsm server
answers its session token sealed to that slot key, so only the host
holding the key gets a session. The session reads the vaults whose lists
name the host and writes none: a save is refused (`read_only`) before
anything is sent. The server's key file names such a vault with the tsm
server's identity key and no realm key.

**Security at this step.**

- A revoked or compromised device, and a removed group member, is taken
  off the lists: the server refuses it at once (`not_listed`) and closes
  its subscriptions.
- A taken-over server can neither write its vaults nor read the realm's
  others: it holds a read-only slot key, not the realm key.
- A device in realms of two clients has unrelated keys in each; the
  server cannot link them.

### A write and a fetch, with the head log

This diagram shows a write by one device and the fetch by another, both
checked against the realm's head log.

![A write and a fetch with the head log](images/diagrams/server_secrets/19-head-log.svg)

<!-- diagram 19-head-log
```mermaid
sequenceDiagram
  participant A as Your desktop
  participant V as tsm server
  participant B as Your laptop
  A-&gt;&gt;V: write: the new blob, signed, version + 1
  Note over V: write record logged, tree head signed,<br/&gt;the fetch audit appended
  A-&gt;&gt;V: the head, signed by the desktop
  V--&gt;&gt;B: push: a new head
  B-&gt;&gt;V: the head?
  V--&gt;&gt;B: head, write record, signed tree head
  B-&gt;&gt;V: proofs since the tree head I verified
  V--&gt;&gt;B: consistency and audit paths
  Note over B: the log only grew, the head is in it
  B-&gt;&gt;A: tree heads and heads, over the approval link
  Note over A,B: two heads for one version: split_view
```
-->

A server could try to show two devices different versions of one vault:
a **split view**. The devices make that impossible to hide. Every head a
device takes or writes is signed by it and handed to the server, which
keeps, per realm, an append-only Merkle log (RFC 6962) of the write
records and signed heads, and signs its tree head after every append and
at least every minute. At every head the device checks that the tree
head is signed by the pinned key, never smaller than the one it verified,
consistent with it, and that its heads are in the log. Over the approval
link the devices tell each other what they saw; a phone checks through
the log alone.

**Security at this step.**

- A fork, an inconsistent or rewritten log, or a missing one raises
  `split_view`: writes to the vault stop, reads go on from the copy
  verified last, the apps are told and it is audited. The app shows what
  each device was shown and keeps the head the user chooses, written over
  every other as a new version.
- Several instances of the server serving one realm keep one log and
  sign the same tree heads.
- The version inside every vault file still holds: a server that hands an
  older file is refused, as GitHub would be.

### The fetch audit and push

The tsm server records every head read, blob fetch, write, removal,
device-list and admin-list change and refusal of a realm: the device and
its key, the vault, the version, the time and the source address, never
a blob. The records form a hash chain per realm whose head the server's
identity key signs, kept until every client admin has acknowledged them,
then 30 days.

While unlocked, every device subscribes to the realms it serves, over a
WebSocket opened with its session token. The server pushes at once a
new head after a write, a list change, a revocation, and to the
client admins the audit and its alerts. A lost subscription is opened
again after 1 to 60 seconds while the normal refresh goes on.

**Security at this step.**

- A client admin's service checks the chain and the server's signature,
  keeps the records and acknowledges them; a broken chain is
  `audit_broken`.
- The approvers' apps compute the alerts: a revoked device trying again,
  a vault fetched by a device for the first time, the fetch volume and
  refusal bursts (Clients › Alerts, Clients › Audit log, "server vaults").
- A device taken off a list loses its subscriptions and sessions at
  once; its next try is refused and recorded, and the admins are alerted.

### The GitHub mirror and backups

A server vault's entry may name a **mirror** on GitHub (the Keys screen's
"Mirror on GitHub…"). The device that writes a version to the server
pushes the same file there, one commit holding the newest version only;
a push GitHub refuses waits for the next refresh and never fails the
server write. While the server cannot be reached and the mirror is newer
than the head verified last, the vault is served from the mirror,
read-only. "Restore the server from the mirror" writes the mirror's
newest version to a new or emptied server under the same identity key,
or, when the server and its keys are lost for good, onto a realm of
another server whose words the user compared; every other device takes
the new entry at its next sync. A shared vault is not restored this way.

This diagram shows the backup options of the server.

![The backups of a tsm server](images/diagrams/server_secrets/20-backups.svg)

<!-- diagram 20-backups
```mermaid
flowchart LR
  srv("tsm server"):::program
  dev("A device writing<br/&gt;a vault"):::program
  exp["The export: records,<br/&gt;head logs, ciphertext"]:::file
  repo[("A private repository")]:::vault
  copy[("A copy in another<br/&gt;account or region")]:::vault
  any["A sealed file,<br/&gt;kept anywhere"]:::file
  mirror[("The realm's<br/&gt;GitHub mirror")]:::vault
  cs[("The client's storage")]:::vault
  key{{"Backup key on the<br/&gt;emergency sheet"}}:::key
  srv --&gt; exp
  exp -- B1 pulled over the VPN --&gt; repo
  srv -- B2 snapshots,<br/&gt;bucket versioning --&gt; copy
  exp -- B3 sealed --&gt; any
  dev -- B4 the same file --&gt; mirror
  exp -- B5 in S5 --&gt; cs
  key -. opens .-&gt; any
```
-->

`tom_secrets_relay backup` writes the **export**: a tar archive whose
manifest names every file's SHA-256, with the server's public keys and
every client's records, realms, device lists, kept vault versions, head
logs and realm audits; the server holds its writes back for the
snapshot. It goes to a folder, a bucket (`object:`) or a git repository
(`git:`), and `--sealed` seals it to the owner's backup keys.
`tom_secrets_relay restore` puts it back into a stopped server's empty
store that holds the old keys.

- **B1:** a trusted machine pulls the export over the VPN into a private
  repository.
- **B2:** cloud snapshots or bucket versioning, with a copy in another
  account or region.
- **B3:** the export sealed to the owner's backup keys, kept anywhere;
  the backup key goes on the owner's emergency sheet.
- **B4:** each realm mirrored to GitHub, as above.
- **B5:** in S5, backups into the client's storage only, with an optional
  sealed copy for the operator.

**Security at this step.**

- No export holds a vault key, a master password, a GitHub realm's
  token, an invitation or the server's or owner's secret key: a stolen
  backup is ciphertext with its metadata.
- A sealed export (B3) shows nothing but a size and a time, not even the
  clients' names.
- A mirror older than a version a device has seen is refused, like any
  rolled-back file. Every target, plain and sealed, is tested, the
  bucket against MinIO.

### Adopting a GitHub realm

This diagram shows a realm on GitHub served by a tsm server while some
devices still write the repository directly.

![Adopting a GitHub realm](images/diagrams/server_secrets/21-adoption.svg)

<!-- diagram 21-adoption
```mermaid
sequenceDiagram
  participant A as Admin's device
  participant V as tsm server
  participant G as GitHub repository
  participant D as Another device
  A-&gt;&gt;V: adopt the repository (token, device lists)
  V-&gt;&gt;G: heads read, nothing copied
  A-&gt;&gt;V: use the server: github: served as tsm:
  D-&gt;&gt;G: a direct save (parallel access)
  A-&gt;&gt;V: a write on the head it knew
  V--&gt;&gt;A: stale_base
  Note over A: the outside head fetched, merged
  A-&gt;&gt;V: the write again
  V-&gt;&gt;G: the vault file, then its records
  A-&gt;&gt;V: server-only
  Note over A,V: tokens dropped, outside writes alerted
```
-->

A realm whose vaults are in a GitHub repository today moves to a tsm
server without a copy and without a stop. A client admin's device adopts
the repository (`tsm realms adopt`, or the app's realm menu "Serve through
a tsm server…"); the server keeps the vaults where the devices put them.
Each device switches when it is ready (`tsm realms use-server`, "Use the
server on this device"): its `github:` vaults of that repository, the
primary included, are then served through the server. Until then it
writes GitHub directly: **parallel access**. A write through the server
goes only on the blob it replaces, so an outside write in between makes
the device merge and write again, and the server watches the repository
every minute while it has subscribers and pushes the heads it did not
make. **Server-only** (`tsm realms server-only`) routes every device,
the phone too, drops the repository's tokens from the primary and names
the devices whose GitHub access to revoke. `tsm realms migrate` moves a
realm between `github` and `local`: it first states what is left behind
(the repository's history, the older versions kept), then copies each
vault's newest version while writes are refused.

**Security at this step.**

- While parallel access is on, the server does not guard what devices
  write to GitHub directly; the app says so beside each device's route.
- Once the realm is server-only, a later outside write is marked
  `outside_write`, kept and alerted to the client admins.
- The version counter and the fast-forward rule hold on both paths, so
  neither route can roll a vault back.

## Workloads: fleets, pods and functions

A server paired by hand is one case. Machines started from images, pods
and functions cannot each wait for a person with a pairing code. The same
service serves them in server mode, joined into **server groups**,
enrolled by policy and updated without pairing again. The scenarios:
[isolated servers](scenarios/isolated_servers.md),
[server groups](scenarios/server_groups.md),
[Kubernetes](scenarios/kubernetes.md) and
[serverless](scenarios/serverless.md); the guides
[Secrets for Kubernetes pods](kubernetes.md) and
[Secrets for serverless functions](serverless.md).

### An isolated server

An isolated server is the server of [What a server
holds](#what-a-server-holds): server mode, its own key file with its own
vaults, a control location that is never the primary's, read-only where
it can be, and a fine-grained token of its own. It needs no inbound port:
it asks over the approval link, through the relay mailboxes, or by an
approval code. Its vaults may lie on GitHub or on a tsm server, which
lists it by its slot key, read-only. It starts programs with `tsm run`,
`tsm env` or a client library.

### Server groups and enrollment

A **server group** is a set of machines that serve the same vaults to
the same programs: the instances of one application. Its members share
one key file, `hosts/groups/<group>.tsmx` in the group's control location,
sealed to each active member's own slot and to the approvers'. A grant
"for every member" serves the program on every machine, and each member
may read with a token of its own. A machine joins by **enrollment** and
always makes its own keys.

This diagram shows the four ways a machine joins a group.

![Four ways into a server group](images/diagrams/server_secrets/22-enrollment.svg)

<!-- diagram 22-enrollment
```mermaid
flowchart LR
  subgraph m["A new machine"]
    svc("Its service,<br/&gt;server mode"):::program
  end
  appr("An approver:<br/&gt;your desktop or an agent"):::program
  post["The group's tsm server,<br/&gt;a relay mailbox or<br/&gt;the control location"]:::external
  gkf["The group key file"]:::file
  svc -- E1 pairing code,<br/&gt;over SSH --&gt; appr
  svc -- E2 a request file,<br/&gt;carried --&gt; appr
  svc -- E3 single-use token --&gt; post
  svc -- E4 platform proof --&gt; post
  post --&gt; appr
  appr -- a slot for the member --&gt; gkf
  gkf --&gt; svc
  class m zoneDevice
```
-->

- **E1, pairing over SSH:** `tsm pair --server --group <group>`, the group
  chosen on the desktop's Pairing screen ("Joins *group*"). A person is
  there each time; an isolated server pairs the same way without a group.
- **E2, files over SSH:** `tsm enroll --request` writes the machine's
  request, an approver admits it (`tsm groups admit`) comparing the words
  the machine printed, and the group key file is carried back (`tsm enroll
  --import`) when the machine cannot read the control location.
- **E3, a single-use token** in the deployment (`tsm groups token`, at most
  a day): the machine's first `tsm start` sends its request by the first
  way the group's bundle gives, and an approver approves it. Only for
  machines whose state lasts.
- **E4, platform identity:** no secret in the deployment at all. The
  machine starts with `TSM_ENROLL_PROOF` (`aws-sts`, `aws-iid`, `gcp`,
  `azure`, `kubernetes`) and the bundle, and an enrollment policy decides.

This diagram shows an enrollment by platform identity, admitted by the
group's policy.

![Enrollment by platform identity](images/diagrams/server_secrets/23-enroll-policy.svg)

<!-- diagram 23-enroll-policy
```mermaid
sequenceDiagram
  participant M as New machine
  participant P as Request route
  participant A as Enrollment agent
  participant G as Control location
  M-&gt;&gt;P: request and a fresh proof of its<br/&gt;cloud role or service account
  A-&gt;&gt;P: requests waiting?
  Note over A: the proof checked against the group's<br/&gt;signed policy: account, project, cluster,<br/&gt;namespace, maxMembers, expiry
  A-&gt;&gt;G: the group key file with the member's slot
  M-&gt;&gt;G: reads its key file, serves
  Note over A: the member's enrolled:policy record<br/&gt;raises a first-use alert
```
-->

The **enrollment policy** (`tsm groups policy`, the app's "Enrollment
policy…") is signed by an approver into the group key file: rules per
platform that name at least the account, project or tenant, or the
cluster's issuer and namespace, with the most members, an expiry, whether
a person confirms each enrollment, and the approver devices that act as
its **agents**. An agent admits a machine whose proof fits without a
person, unless the policy asks for confirmation; otherwise the request
waits with what the proof showed. Members a policy admitted whose audit
stops for 24 hours (`staleAfter`) are removed and revoked.

**Security at this step.**

- The proofs are checked with tom_core's workload-identity verifiers,
  bound to the request or taken once; a used, expired or unknown token is
  refused, audited and told.
- An E3 token is never in the service's environment: the enrollment mode
  reads it on its standard input. `tsm doctor --image` finds a data
  directory, a key file, a token, a bundle or a secret key baked into an
  image.
- E4 trusts the cloud account: its administrator can start a machine
  with a matching identity and enroll it, so narrow the rules to roles,
  namespaces and clusters. Every member stays visible to the approvers.
- Only an approver that is neither a server nor a group member is
  trusted as a key file's signer.

### Kubernetes

Four ways bring secrets to pods. The **node service** (K-A) runs on
every node as a DaemonSet, a member of a group enrolled by the node pod's
own service-account token (E4). The **CSI provider** (K-B) is the same
node service serving the Secrets Store CSI driver, which mounts the
values as files. The **sidecar** (K-C) runs the service beside the
application in each pod, one member per pod. **Sync into Secrets** (K-D)
writes values into Kubernetes Secrets, for programs that read nothing
else.

This diagram shows a pod's program asking the node service.

![A pod asks the node service](images/diagrams/server_secrets/24-node-service.svg)

<!-- diagram 24-node-service
```mermaid
flowchart TB
  subgraph node["A node"]
    subgraph pod["A pod"]
      app["Program"]:::client
    end
    svc("Node service,<br/&gt;a group member"):::program
    kubelet["The node's kubelet"]:::external
  end
  approver("Your desktop"):::program
  app -- /run/tsm/client.sock --&gt; svc
  grants{{"Grants k8s cluster/<br/&gt;namespace/account"}}:::key
  svc -- "the pod's namespace,<br/&gt;account, image digest" --&gt; kubelet
  grants -. decide .-&gt; svc
  svc -. no grant: ask .-&gt; approver
  class node zoneDevice
```
-->

The service reads the caller's pod from its cgroup and asks the node's
own kubelet for its namespace, service account and image digest. Grants
name pods as `k8s <cluster>/<namespace>/<serviceAccount>`, optionally
with an image digest, a program path or a Sigstore signer, and hold on
every node of the group. The approval prompt shows the pod, its account
and image, with "Only for this image" preselected. Clients reach the node
service with `TSM_NODE_SERVICE=1`, in every client library and `tsm`.

**Security at this step.**

- A pod whose service account no grant names is refused at connect
  (`pod`), a changed image is refused (`image`), and a pod the kubelet
  does not know is `unidentifiable`.
- A CSI mount checks the pod's own service-account token and is all or
  nothing; the files sit in the pod's tmpfs.
- Root on a node can pose as any pod on it, and a cluster admin can
  schedule a pod with an allowed account: pin images by digest or by
  signer. With K-D every reader of the Secrets, and etcd, reads the
  values, and tsm's audit ends at the write; a production secret is
  synced only under an approver's exception with an expiry.
- Each way is checked in a local kind cluster: a granted pod served,
  another account and another image refused.

### Serverless functions

A function has no machine of its own. Four ways serve it: **derived
credentials** only (L-A), a **network gateway** (L-B), a **KMS-sealed
bundle** deployed with it (L-C), or **sync** into AWS Secrets Manager,
Parameter Store, Google Secret Manager or Azure Key Vault (L-D).

This diagram shows a function served by the network gateway.

![A function served by the gateway](images/diagrams/server_secrets/25-gateway.svg)

<!-- diagram 25-gateway
```mermaid
sequenceDiagram
  participant F as Function
  participant G as Gateway (a group member)
  participant A as Approvers
  F-&gt;&gt;G: session: a platform proof, nonce, group
  Note over G: proof checked against its trust rules,<br/&gt;mapped to aws:account:role
  G--&gt;&gt;F: 15-minute token, member statement,<br/&gt;signature over nonce, token, certificate
  Note over F: an approver key it was given signed<br/&gt;the statement, the certificate is the signed one
  F-&gt;&gt;G: get or getMany, with the token
  Note over G: grants "gateway subject", limits, audit
  G-&gt;&gt;A: no grant: approval needed
  G--&gt;&gt;F: the values
```
-->

The gateway is a group member in server mode that also listens on HTTPS
inside the VPC. A function proves its identity (a signed AWS
`GetCallerIdentity`, a Google or Azure identity token, a Kubernetes
service-account token), checks the gateway's signed answer and then asks
as a local client would: grants naming `gateway <subject>`, profiles,
limits and audit are the client endpoint's. A function that does not
wait is refused at once with `approval_needed`. The function's side is a
small library for Dart, Go, Node.js, Python and Java, and an AWS Lambda
extension serves the values to the function over loopback.

`tsm bundle --refs <file> --kms aws:<key>` writes a bundle that only the
function's role opens, with one KMS call and an expiry of at most a year;
`tsm sync --to aws-secrets-manager --name <name>` on a group member keeps
a cloud store level with the vaults.

**Security at this step.**

- The function trusts no certificate authority: it takes the gateway's
  session only when an approver key from its configuration signed the
  member statement and the connection's certificate is the one signed.
- A compromised gateway serves what its grants give any function, from
  then on, and cannot forge another group's statement: revoke the member.
- A bundle's values are fixed until the next deploy; a synced store hands
  the guard to the cloud store's access control, and tsm's audit ends at
  the write. A production secret is synced only under an approver's
  exception.
- Tested against fakes and emulators: a fake gateway and fake KMS
  servers in the conformance suite, LocalStack, the Lambda Runtime
  Interface Emulator.

### Updates without pairing again

No setup pairs or enrolls again for an update, and an unattended machine
never waits on a prompt (the scenarios'
[operations](scenarios/operations.md) give each setup's procedure).

- **The state survives:** on a state volume (`TSM_STATE_DIR`, checked by
  `tsm doctor --state`), or, for VMs replaced as a whole, sealed under a
  cloud KMS key (`tsm state seal`) and restored into the new instance
  (`tsm start --state-from`), which is then the same device. Sealed state
  is allowed only where an approver turned it on with an E4 policy.
  Members a policy admits may be replaced as **cattle**: nobody pins a
  member, and a new instance takes pins and vault versions from the group
  key file.
- **Programs keep their grants:** a **release statement** signed in the
  program's pipeline with a release key an approver registered carries a
  pinned grant to the next build; a **signer grant** holds for any build
  of one signer (a macOS designated requirement, an Authenticode
  publisher, a Sigstore identity for images); `tsm grants prepare`
  approves the next version's hash ahead of the deploy.
- **The service is replaced** one member at a time: every state file
  carries its format version, a newer service migrates it forward and
  keeps the old files until its next good start (`tsm state rollback`),
  and the client libraries retry for ten seconds while the service
  restarts. `/health`, `/ready` and Prometheus metrics tell an
  orchestrator when a member serves.

**Security at this step.**

- A release statement counts only for a grant that exists, pinned to the
  build before, within the key's path patterns and expiry; every one
  taken is audited and the approvers' alerts see the new build.
- On `production` a fresh member never trusts a program at its first
  use: without the group's pin it asks.
- Whoever holds a release key, or signs as the granted signer, gets that
  grant's secrets: scope the keys narrowly and remove one to stop all its
  statements at the next refresh.

### Confidential VMs and Nitro enclaves

Where root on the cloud host, not only on the machine, is a concern, the
server's keys can wait for evidence. On a **confidential VM** (AMD
SEV-SNP or Intel TDX, also under Azure's paravisor) the approvers keep the
expected launch measurement, from a release statement of the image, with
the server's slot secret in escrow. At each start the server sends its
evidence over the approval link, bound to the link's handshake; the
approver checks it against the vendor's chain and revocation lists and
releases the secret, or a tsm server does so when no approver answers.
In a **Nitro enclave** the server is split in two: the enclave holds the
keys, vaults, grants and audit and takes its sealed state through a KMS
key policy that names its image's measurements; the parent instance
measures and forwards the clients.

**Security at this step.** The hypervisor and a copied disk get no key;
root inside the VM, or the enclave's grants, still give what the service
serves. The checks are tested with recorded evidence of real platforms
and with fakes for every refusal; the live checks on the clouds'
hardware are the operator's.

## Servers in several realms

A desktop or a server may hold realms of several owners: the user's own,
a family's, an employer's, or clients of several companies on one
machine. Each realm is a primary (or, for a server, a key file) of its
own, named in `bootstrap.yaml`; `tsm pair --realm acme --server …` pairs
a server into a further realm, and it stays locked until that realm's
key file arrives. A reference names its realm as a prefix
(`acme:db.main`) or `tsm --realm acme`; one without names the default
realm.

**Security at this step.**

- Each realm runs as an engine of its own inside the service: its own
  data directory, keychain names, approver, slot and link keys, grants,
  approvals, audit, security profile and key file. A grant of one realm
  is nobody's in another.
- Every realm-bound object (grants, revocations, key files, policies,
  audit heads) is signed over the realm's uid, and the approval link
  hashes it: an object copied into another realm does not verify, even
  under the same key.
- Each realm unlocks with its own master password; a lock locks every
  realm.
- What is shared is the machine: root on it reads every realm open on
  it. An owner who does not trust the other owners' machines does not
  share one with them.

## What it does not protect against

- **Root on the server**, or code running as the service's user without
  the system install, while the service is unlocked: it can read what
  the service holds.
- **What a program does with a value** once it has it: logs it, sends it
  on, or keeps it in an environment other processes of the user can read.
- **A derived credential already handed out** after you revoke a grant
  or a device: it works until it expires (one hour by default); revoke it
  at AWS or GitHub when that is too long.
- **A program used the way the real one is used:** a stolen program or
  token reading what it always reads, at its usual pace, raises no alert.
- **What GitHub, a relay and a tsm server see** around the data: names,
  sizes, times, which device fetched what.
- **Root on a Kubernetes node**, which can pose as any pod on it, and the
  administrator of a cloud account that an enrollment policy trusts, who
  can start a machine that joins the group.
- **A stolen release key or signing identity:** it carries its grants to
  builds of the thief's choosing until it is removed or expires.
- **What leaves tsm by design:** values synced into Kubernetes Secrets or
  a cloud's secret store, whose readers tsm's audit no longer sees.

The [security model](security.md) treats the threat model in depth and
compares every setup and workload option in
[Deployment setups compared](security.md#deployment-setups-compared) and
[Workload machines compared](security.md#workload-machines-compared).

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
- [The scenarios](scenarios/index.md): every setup compared, with
  [the tsm server](scenarios/tsm_server.md),
  [isolated servers](scenarios/isolated_servers.md),
  [server groups](scenarios/server_groups.md),
  [Kubernetes](scenarios/kubernetes.md) and
  [serverless](scenarios/serverless.md).
- [The scenarios' operations](scenarios/operations.md#updating): how each
  deployment is updated without pairing or enrolling again.
- [Secrets for Kubernetes pods](kubernetes.md) and
  [Secrets for serverless functions](serverless.md): the guides.
- [The relay operator's guide](https://github.com/al-the-bear/tom_app_secrets_manager/blob/main/tom_secrets_relay/doc/user_guide.md):
  running a relay and a tsm server, and choosing a setup.
