# Tom Secrets Manager

*One place for the secrets of people and of programs: a password manager
for desktop, phone and browser, and a local service that hands API keys and
tokens to the programs on a machine, both working on KeePass files kept in
a private GitHub repository, a folder or a tsm server of your own, with
post-quantum protection from the start.*

## The problem

A developer's machine holds more keys every month. There are the cloud
accounts, the LLM providers, the bots, the package registries, the
databases, the SSH keys for the servers. Most of them end up in environment
variables: in a shell profile, in `.env` files beside the code, in the
settings of an editor. From there every program the user starts can read
them, they are copied from machine to machine by hand, and nobody knows
which machine still holds an old one.

The same person also has a password manager for the websites, a commercial
one with its own cloud. So there are two places for secrets, with two sets
of rules: one careful, for people, and one careless, for programs.

Tom Secrets Manager puts both into one place. The same files hold a
person's logins and a machine's API keys, the same app edits both, and the
same rules decide who may read them: a person unlocks them, and a program
must be allowed before it gets a value.

This overview tells the whole story. Two companion articles go deeper,
and name the security feature at work in every step:

- [Tom Secrets Manager as your password manager](password_manager.md):
  the logins, passkeys and one-time codes of a person, on the desktop,
  the phone and in the browser;
- [Tom Secrets Manager for developers and servers](server_secrets.md):
  the API keys and tokens of programs, on a developer's machine and on
  production servers approved from the desktop.

The [scenarios](scenarios/index.md) compare every way to set it up, from
one laptop to a cluster or a fleet of serverless functions, and the app's
setup assistant walks through the one that fits.

## The idea in one picture

This diagram shows the main pieces: people and programs on each machine, one
service per machine, and the vaults in private GitHub repositories.

![Tom Secrets Manager in one picture](images/diagrams/overview/1-big-picture.svg)

<!-- diagram 1-big-picture hand-drawn
```mermaid
flowchart LR
  subgraph desk["Each desktop or server"]
    person(["The user"]):::person
    app("Manager app"):::program
    progs["Programs, scripts,<br/&gt;ssh, git, the browser"]:::client
    svc("Secrets service"):::program
    person --&gt; app
    app -- unlocks, approves --&gt; svc
    progs -- ask by reference --&gt; svc
  end
  subgraph phone["A phone"]
    mob("Mobile app"):::program
  end
  subgraph gh["GitHub"]
    repo[("Vaults:<br/&gt;KDBX files in<br/&gt;private repositories")]:::vault
  end
  svc -- sync --&gt; repo
  mob -- sync --&gt; repo
  class desk zoneDevice
  class phone zoneDevice
  class gh zoneRemote
```
-->

The secrets live in **vaults**: KDBX files, the format of KeePass, so any
KeePass app can still open them. Each vault sits in a private GitHub
repository, in a folder or on a tsm server, encrypted before it leaves the
machine.

On every desktop and server, one **secrets service** runs for the user. It
holds the unlocked vaults in memory and answers the programs on that machine
over a local socket. A program asks by a **reference** such as
`[env:prod]db.main`; the service checks which program is asking, whether it
may have the value, and answers.

The **manager app** is the user's window into all of it: a full password
manager, the place where programs are approved, and the tool that pairs
machines and shares vaults with other people. On a phone the app opens the
vaults itself, since a phone runs no background service.

There is no server of the product's own in this picture. GitHub stores the
encrypted files and keeps their history; the devices merge each other's
changes entry by entry. A family, a team or a company that wants its own
place for the vaults runs a **tsm server** instead.

## Where the vaults live

This diagram shows the three places a vault can be kept, side by side.

![The three places a vault can be kept](images/diagrams/overview/25-backends.svg)

<!-- diagram 25-backends
```mermaid
flowchart LR
  dev("A device:<br/&gt;service or app"):::program
  repo[("GitHub:<br/&gt;a private repository")]:::vault
  dir[("A folder:<br/&gt;local, synced or shared")]:::vault
  srv[("A tsm server:<br/&gt;a client's realm")]:::vault
  dev -- "REST API,<br/&gt;a token per repository" --&gt; repo
  dev -- files --&gt; dir
  dev -- "signed requests,<br/&gt;pushed changes" --&gt; srv
```
-->

The vaults are the same encrypted files wherever they are kept, and one
device may use all three at once. A vault moves from one to another with
"Move to another backend…" in the app or `tsm vaults move`, its content
kept.

- **A GitHub repository** is the default. The devices read and commit
  through GitHub's REST API, without a clone, and GitHub keeps the
  history.
- **A folder** keeps the files on a disk: a local folder, or one that a
  sync tool or a network share keeps in step. Nothing else is needed.
- **A tsm server** is a server of your own, or one somebody runs for you,
  that keeps the vaults in its store. It knows the devices: only the ones
  its clients listed may read and write, a change reaches the other
  devices at once, every fetch is audited, and a vault can be mirrored on
  GitHub. It never holds a key that opens a vault.

## The components

Every component, where it runs, and what it is for:

| Component | Runs on | What it does |
| --- | --- | --- |
| Secrets service | macOS, Linux, Windows | holds the unlocked vaults, answers programs, decides approvals |
| Desktop app | macOS, Linux, Windows | password manager, approvals, pairing, sharing, keys, realms, the setup assistant |
| Mobile app | iOS, iPadOS, Android | password manager on the phone, autofill on Android |
| `tsm` | macOS, Linux, Windows | the command line: read secrets, run commands, set up headless hosts |
| Client libraries | wherever a program runs beside the service | ask the service from Dart, TypeScript, JavaScript, Python, Go, Rust, Java, C and C++ |
| Browser extension and host | Chrome, Edge, Brave, Chromium, Firefox | fills logins and passkeys in web pages |
| Safari extension | macOS | the same in Safari |
| OS integrations | macOS, Android, Windows; the developer tools everywhere | AutoFill, Android Autofill, Windows passkeys, ssh-agent, git, AWS, Docker, kubectl |
| Relay | a server, or GitHub, or a magic-wormhole server | carries pairing, approvals and shares between devices that cannot reach each other |
| tsm server | a host, a cloud account, a cluster | keeps the vaults of its clients' realms, admits devices by invitation, pushes changes, audits every fetch |
| Vault stores | GitHub, a folder, a tsm server | keep the encrypted vaults; a repository's history is compacted |
| Workload parts | Kubernetes, the clouds, serverless platforms | the node service, CSI provider, sidecar and Secrets sync in a cluster; the network gateway, sealed bundles and the Lambda extension for functions |

### The secrets service

This diagram shows the service's three local endpoints and what it reaches.

![The secrets service and its endpoints](images/diagrams/overview/2-service.svg)

<!-- diagram 2-service
```mermaid
flowchart LR
  progs["Programs"]:::client -- client endpoint --&gt; svc
  admin["Manager app, tsm"]:::client -- admin endpoint --&gt; svc
  ssh["ssh"]:::client -- ssh-agent endpoint --&gt; svc
  svc("Secrets service"):::program --&gt; vaults[("Vaults<br/&gt;in memory")]:::vault
  svc -- fetch, save --&gt; gh["GitHub"]:::external
  svc --&gt; audit["Encrypted<br/&gt;audit log"]:::file
```
-->

One service runs per user on a desktop or server. It has no window of its
own. Programs connect to its **client endpoint**, a Unix socket only the
user can open (a localhost port with a per-start token on Windows). The
manager app and `tsm` start, unlock and administer it over a second,
authenticated **admin endpoint**. A third endpoint is an **ssh-agent**: ssh
signs with keys kept in the vaults, without the key ever leaving the
service.

By default the app runs a service of its own: the service it carries, as
its child process, with no endpoint at all; the admin protocol runs over the
child's standard input and output, and the service ends with the app. For
programs, the service is installed on its own for the user (`tsm install`,
or "Run the service on its own" in the app's settings), so it serves them
and keeps running when the app quits: a LaunchAgent on macOS, a systemd
user unit on Linux, a Run entry on Windows. The app asks at its start which
of the two it uses; both may run at once as one device. On a shared
Linux server `sudo tsm install --system` installs it once for every user.
Its data directory is the user's alone (0700; on Windows only the user and
SYSTEM): a looser one is tightened at the start, and another user's refuses
the start.

Before the app or `tsm` sends anything to the admin endpoint, it checks who
answers: the runtime directory and the socket are the user's alone, and the
process at the other end runs as the user and is the expected service
executable. The service then proves itself with its own identity key
(ML-DSA-65 with Ed25519). Its fingerprint is shown as eight words, and each
admin pins it, as SSH pins a host key (`tsm trust <words>`). A service that
fails a check is refused as untrusted, and one with another key than the
one pinned as changed, before any password is typed. The master password
of a first claim is sealed to a one-time key that only that service process
opens.

The service never takes a program's word for who it is: it asks the
operating system which process is on the other end of the socket, and reads
that process's executable (or, for a Python or Node.js program, the script
it runs). The measurement stays with the connection: before every request
the service checks that every process holding it is still the program it
measured, so a process cannot connect and then turn into a granted program
while another drives the socket. A program started with an environment that
runs other code inside it (`LD_PRELOAD`, `PYTHONPATH`, `NODE_OPTIONS` and
the like) is refused; only a development device lets a named variable
through, and only for development secrets. Every value it hands out is
written to an encrypted audit log, without the value itself; the log is a
signed hash chain that the service ships to the devices approving for it,
so the device itself cannot rewrite what it already reported. It
locks itself after 30 minutes without input by default. A lock keeps only
the primary's keys, sealed in the service's memory, for a quick unlock with
a PIN or the fingerprint; "Lock completely", a restart, five wrong PINs or
seven days after the last unlock with the master password forget them too.

A service running on its own can also be administered from the manager app
on another machine. `tsm remote enable` makes it listen on an address the
user names, and `tsm remote pair` shows a one-time code that pairs one app
device with it. The app then administers it over the **admin link**, the
approval link's hybrid handshake under its own name: only a device paired by
the code completes it, and failed handshakes block the address. Programs
still reach the service only on the machine itself.

### The desktop app

This diagram shows the desktop app between the user, the service and the
operating system.

![The desktop app](images/diagrams/overview/3-desktop-app.svg)

<!-- diagram 3-desktop-app
```mermaid
flowchart LR
  person(["The user"]):::person --&gt; app("Desktop app"):::program
  app -- admin endpoint --&gt; svc("Secrets service"):::program
  app --&gt; os["Tray, notifications,<br/&gt;Touch ID, Windows Hello,<br/&gt;AutoFill"]:::external
  svc --&gt; vaults[("Vaults")]:::vault
```
-->

The desktop app is a full password manager: a vault browser, an entry
editor with a password generator and one-time codes, typed entries for SSH
keys, certificates and PGP keys, imports from 1Password, Enpass, Bitwarden
and the browsers, a health report, auto-type and a quick-access popup.
One-time codes are read from a QR code in an image file, a picture on the
clipboard or a capture of the screen, from Google Authenticator's export
and from hex secrets. Attachments are shown in the entry editor from
memory. The vault browser hides the app's own groups, which "Show the app's
own groups" shows read-only. On Windows a copied secret stays out of the
clipboard history and the cloud clipboard.

The app is also where everything else is decided: which program may read
which secret, which machines are paired, who shares a vault, when a key is
rotated. It holds no vault itself; it edits them through the service, so
the service and the app always see the same files. The app is built with
Flutter and carries `tsm` and the service; it ships as an archive per
platform, on Windows also as an MSIX package with its signing certificate
beside it.

### The mobile app

This diagram shows the phone app opening the vaults itself.

![The mobile app](images/diagrams/overview/4-mobile-app.svg)

<!-- diagram 4-mobile-app
```mermaid
flowchart LR
  person(["The user"]):::person --&gt; app
  subgraph phone["The phone"]
    app("Mobile app"):::program --&gt; engine["In-app engine<br/&gt;(vaults in memory)"]:::library
    af["Android Autofill,<br/&gt;passkeys"]:::client --&gt; app
  end
  engine -- fetch, save --&gt; gh["GitHub"]:::external
  class phone zoneDevice
```
-->

A phone runs no background service, so the mobile app carries the service's
engine inside it. At the unlock it fetches the vaults from GitHub and holds
them in memory only; at the lock they are gone. While it is open it
refreshes them, writes an edit at once, and merges what other devices
changed. A phone is set up by pairing with the desktop app, usually by
scanning a QR code, and after the first unlock Face ID, Touch ID or the
fingerprint opens it. On Android it is also the system's Autofill service
and passkey provider. System vaults, the ones meant for programs, are
read-only on the phone.

### `tsm`, the command line

This diagram shows `tsm` between a shell or script and the service.

![The command line tsm](images/diagrams/overview/5-tsm.svg)

<!-- diagram 5-tsm
```mermaid
flowchart LR
  shell["A shell, a script,<br/&gt;a CI job"]:::client --&gt; tsm("tsm"):::program
  tsm -- client endpoint --&gt; svc("Secrets service"):::program
  tsm -- admin endpoint:<br/&gt;start, unlock, pair --&gt; svc
  tsm -- run --&gt; child["A command with<br/&gt;its secrets"]:::client
```
-->

`tsm` is the command line. `tsm get db.main` prints a value;
`tsm run --map DB_PASSWORD=db.main -- ./deploy.sh` starts a command with
secrets in its environment instead of keeping them in a shell profile. Its
grant names the command it starts, the folder and the arguments. A value
in a command's environment is readable by the user's other processes
while the command runs, so `tsm run --pipe` hands one over through a named
pipe the command reads once instead. On a
server without a screen, `tsm` starts and unlocks the service, pairs the
machine with the user's desktop, shows the status and the keys that are due,
and handles approvals by code. `tsm install` sets the service up to run on
its own, `tsm trust` pins a service's identity by its words, and
`tsm settings get` and `set` read and change the device settings. Under
other names it is git's and Docker's credential helper, and it answers
AWS's and kubectl's credential requests.

### The client libraries

This diagram shows a program asking the service through a client library.

![A program and its client library](images/diagrams/overview/6-clients.svg)

<!-- diagram 6-clients
```mermaid
flowchart LR
  subgraph prog["A program"]
    code["The program's code"]:::client --&gt; lib["Client library"]:::library
  end
  lib -- one protocol --&gt; svc("Secrets service"):::program
  class prog zoneDevice
```
-->

A program that wants its secrets directly, instead of in its environment,
uses a client library: for Dart, TypeScript and JavaScript (one npm
package), Python, Go, Rust, Java, C and C++. All of them speak one
documented protocol: length-prefixed JSON frames over the local socket, a
`get` for one value, a `getMany` for several, a `getFile` for a key file or
an attachment. A shared conformance suite runs every library against the
same tables of cases, so they behave alike. The libraries keep a value
masked when it is printed or logged, and overwrite it when it is closed.

### The browser extension and its host

This diagram shows how a web page's login reaches the vaults, and that the
extension never sees anything the user did not choose.

![The browser extension and its host](images/diagrams/overview/7-browser.svg)

<!-- diagram 7-browser
```mermaid
flowchart LR
  subgraph browser["The browser"]
    page["Web page"]:::client
    ext("Extension"):::program
    page -- login fields --&gt; ext
  end
  ext -- native messaging --&gt; host("tsm-browser-host"):::program
  host -- client endpoint --&gt; svc("Secrets service"):::program
  app("Desktop app"):::program -. approves the<br/&gt;first lookup .-&gt; svc
  class browser zoneSandbox
```
-->

The extension, for the Chromium browsers and Firefox, finds the login
fields of a page and puts a small shield in them. A click, a shortcut or
the toolbar button opens the page's logins in the extension's own list,
drawn where the page cannot read it; nothing is filled by itself. The
extension talks to `tsm-browser-host`, a small program the browser starts,
which asks the service like any other client: the service decides which
logins match the page's site and hands over only the one the user picked.
The first time a browser asks, the app asks the user to approve it. When the
user signs in with a login the vaults do not hold, or changes a password,
the extension offers to save it, and the app takes it as a proposal. The
extension also answers a site's passkey requests with passkeys from the
vaults. Logins of system vaults never reach a browser.

The service admits only the published extensions, which it reads from the
browser host's command line; a development build of the extension only a
development build of the service admits. It also reads the browser's own
command line and refuses a browser under remote control (DevTools,
Marionette, automation flags). A browser's approval names the browser and
the extension, so it never covers another extension in the same browser.
A page cannot steer the user's click onto the shield, the list or the save
bar by hiding, fading, covering or moving them: a click counts only when
what was clicked is drawn as it should be and uncovered, and a login goes
only into fields the user can see.

### Safari

This diagram shows the Safari extension's longer way to the service.

![The Safari extension](images/diagrams/overview/8-safari.svg)

<!-- diagram 8-safari
```mermaid
flowchart LR
  subgraph safari["Safari"]
    ext("Safari extension"):::program
  end
  subgraph appbox["The macOS app"]
    handler["Native handler"]:::library
  end
  ext --&gt; handler
  handler --&gt; host("tsm-browser-host"):::program
  host -- shared socket --&gt; svc("Secrets service"):::program
  class safari zoneSandbox
  class appbox zoneSandbox
```
-->

Safari runs extensions only inside a signed app. The same extension code is
built for Safari and shipped inside the macOS app, whose native handler
starts the browser host. Both are sandboxed, so the service also offers its
client socket in the app's shared container, where they may reach it.
Passkeys in Safari go through the macOS AutoFill provider instead.

### The OS integrations

This diagram shows the developer tools that ask the service.

![The developer tools and the service](images/diagrams/overview/9-tools.svg)

<!-- diagram 9-tools
```mermaid
flowchart LR
  ssh["ssh"]:::client -- agent protocol --&gt; svc
  git["git"]:::client --&gt; h1("git-credential-tsm"):::program
  docker["docker"]:::client --&gt; h2("docker-credential-tsm"):::program
  aws["aws, the SDKs"]:::client --&gt; h3("tsm aws-credentials"):::program
  kube["kubectl"]:::client --&gt; h4("tsm kube-credential"):::program
  h1 --&gt; svc("Secrets service"):::program
  h2 --&gt; svc
  h3 --&gt; svc
  h4 --&gt; svc
```
-->

The developer tools already have ways to ask for credentials, and the
product answers each of them. The service is an **ssh-agent**: ssh signs
with the vaults' SSH keys, per destination host, and a forwarded agent gets
a key only when the user allowed forwarding. `tsm` is **git**'s and
**Docker**'s credential helper, **AWS**'s `credential_process` and
**kubectl**'s exec plugin. `tsm integrations` and the app's settings write
the lines these tools need into their configuration files.

A credential helper hands its answer to whatever ran the tool, so a
helper's grant names the tool and who started it: git run from the user's
terminal is covered, git run by a build script asks again. "Always, confirm
each use" makes every use of a sensitive login ask a one-click
confirmation.

This diagram shows the operating systems' own autofill and passkey dialogs.

![The operating systems' autofill](images/diagrams/overview/10-os-autofill.svg)

<!-- diagram 10-os-autofill
```mermaid
flowchart LR
  mac["macOS AutoFill"]:::client --&gt; prov("AutoFill provider"):::program
  prov --&gt; snap["Sealed snapshot<br/&gt;of the logins"]:::file
  andr["Android Autofill,<br/&gt;passkeys"]:::client --&gt; mob("Mobile app"):::program
  win["Windows passkey<br/&gt;dialog"]:::client --&gt; plug("Passkey plugin"):::program
  plug --&gt; svc("Secrets service"):::program
```
-->

On **macOS** an AutoFill provider fills logins, one-time codes and passkeys in
every app. It reads a snapshot the desktop app writes after each unlock, sealed
under a key the keychain releases only to Touch ID (or the login password on a
Mac without it), and never sees a system vault. On **Android** the mobile app is
the Autofill service and the passkey provider. On **Windows 11** a passkey
plugin answers Windows' own passkey dialog, in any browser or app, by asking the
service to sign; the key never leaves the service.

### The relay

This diagram shows a relay between two devices that cannot reach each other.

![A relay between two devices](images/diagrams/overview/11-relay.svg)

<!-- diagram 11-relay
```mermaid
flowchart LR
  a("Device A"):::program -- encrypted frames --&gt; relay["Relay:<br/&gt;relay server, GitHub<br/&gt;or magic-wormhole"]:::external
  relay -- encrypted frames --&gt; b("Device B"):::program
```
-->

Most of the time the user's devices find each other on the same network or
over a VPN. When they cannot, a **relay** carries what they send: a pairing,
the approval link, a share for another person. Everything it carries is
encrypted end to end, so the relay learns only that two devices talked. The
product has its own relay server, which anyone can host; a GitHub
repository the devices can both reach serves as one too, and so does a
public magic-wormhole server, for pairing only. The relay server with its
store switched on is the tsm server, described below.

### The vault repositories

This diagram shows what a vault repository holds and who writes it.

![A vault repository](images/diagrams/overview/12-vault-repository.svg)

<!-- diagram 12-vault-repository
```mermaid
flowchart LR
  d1("Desktop"):::program -- commits --&gt; repo
  d2("Phone"):::program -- commits --&gt; repo
  subgraph gh["A private GitHub repository"]
    repo[("fleet.kdbx.tsmx<br/&gt;and other vaults")]:::vault
    wf("Compaction<br/&gt;workflow"):::program
    wf -- cuts the history --&gt; repo
  end
  class gh zoneRemote
```
-->

A vault repository is an ordinary private GitHub repository. The devices
read and commit through GitHub's REST API, without a clone. Every save is a
commit, so the history is a backup; but the history also keeps old states
of the vaults, encrypted under old keys. A small workflow in each vault
repository therefore cuts the history at the retention the user chose (90
days by default), and the app cuts it at once after every key change, so an
old key cannot open anything that is still kept. The workflow holds no key:
it only rewrites commits.

## How a program gets a secret

This diagram shows a program's first request for a secret no grant covers
yet, approved once and then for good.

![How a program gets a secret](images/diagrams/overview/13-get-secret.svg)

<!-- diagram 13-get-secret
```mermaid
sequenceDiagram
  participant P as Program
  participant S as Secrets service
  participant A as Desktop app
  P-&gt;&gt;S: get [env:prod]db.main
  Note over S: who asks? which entry?<br/&gt;a grant? none
  S-&gt;&gt;A: approval needed: this program, this secret
  S--&gt;&gt;P: progress: waiting for approval
  A-&gt;&gt;S: approve, always: a signed grant
  S-&gt;&gt;P: the value
  Note over P,S: next time the grant answers at once
```
-->

A **reference** names a secret: a path (`fleet/Cloud/AWS/root`), an
entry's flat key (`db.main`) or its id, a field (`#UserName`; the password
by default) and, in brackets, the values of dimensions such as the
environment (`[env:prod]`). The program sends it and waits; it never sees
the vault.

The service first measures who is asking: the executable, or the script
and its interpreter. Then it resolves the reference to one entry and looks
for a **grant**: a signed line in the primary vault that says "this program
may read this secret (or this vault, or everything) on this host". If none
answers, it asks the user's approvers: the desktop app on this machine,
and, for a server without a screen, the desktop app of a paired machine
over the approval link. The user sees the program and the secret, and
allows it once, always, always with a confirmation at each use, or for a
folder, or refuses it. A lasting answer is written as a new grant, signed
by the approving device's key, so it holds on the next request and
survives restarts. A grant is pinned to the program's file by default
and, for a program a systemd unit runs on Linux, to that unit, so the
same program started outside it is refused. It ends after a year unused;
the app's Clients › Grants and `tsm grants` find grants by device,
program, secret and use, and revoke or renew a selection at once.

With no approver within reach, the request shows an **approval code** that
a trusted device turns into a one-time token. A server that starts many
programs with no approver connected publishes its waiting requests,
signed and sealed, in its control location (beside the primary vault for
a machine that opens it), and a trusted device watching them answers
each there; a read-only server posts them to its approvers' mailboxes on
a relay server instead. A request that nobody answers ends
with a refusal, never with a value.

Some keys need not reach a program at all: an AWS key or a GitHub App key
marked as a **source** is never served, and the service hands programs
only short-lived credentials it derives from it (an STS session, an
installation token), which expire by themselves.

The [developer article](server_secrets.md#approvals-every-case) describes
every way of approving and what is refused; the
[flows](flows.md#a-clients-get) show every variant step by step.

## How a person uses it

This diagram shows the ways a person reaches the same vaults.

![The ways a person reaches the vaults](images/diagrams/overview/14-person.svg)

<!-- diagram 14-person
```mermaid
flowchart LR
  person(["The user"]):::person
  person --&gt; desk("Desktop app"):::program
  person --&gt; mob("Mobile app"):::program
  person --&gt; br("Browser extension"):::program
  person --&gt; os("OS autofill,<br/&gt;passkey dialogs"):::program
  desk --&gt; v[("Personal and<br/&gt;shared vaults")]:::vault
  mob --&gt; v
  br --&gt; v
  os --&gt; v
```
-->

For a person, Tom Secrets Manager is a password manager. On the desktop the
app browses and edits the vaults, generates passwords, shows one-time
codes, types a login into any window, and warns about weak, reused, old or
breached passwords; a breach check sends only the first characters of a
password's hash to Have I Been Pwned. On the phone the same screens work in
a phone or tablet layout. In the browser the extension fills logins,
suggests new passwords and offers to save new ones. Where the operating
system has its own autofill or passkey dialog, the product answers it.

Passkeys are kept in the login of their site, in the fields KeePassXC uses,
so they are in the same vaults, synced and backed up like everything else.

## Vaults and environments

A vault has a **kind**. A **personal** vault holds one person's secrets; a
**shared** vault is shared with other people; a **system** vault holds the
secrets of programs, which never reach a browser or an autofill dialog and
which the phone does not edit. A system secret has a maximum age, a year
unless the vault or the entry says otherwise, and the app reminds the user
from 30 days before it. A **development** vault holds the secrets of a
development setup and names the checks it relaxes for them, such as the
pin on a program's folder or the refusal of injection variables.

Each device runs a **security profile**, signed by the device that set it:
`production`, the default, serves every vault with every check;
`dev-server` serves development vaults only; `dev-workstation` serves
development, personal and shared vaults, but no system vault. A
development vault's relaxations apply only on a development profile, and
never to any other secret.

One vault is the **primary**. It lists every other vault with its keys, and
holds the grants, the paired devices and the shared configuration. Unlocking
the primary with the master password opens everything else. A device may
hold several primaries side by side, one per **realm**, described below.

The shared configuration declares the **dimensions** a value may depend on:
the built-in `host`, `platform` and `env`, and any the user adds. A group
named `@env:prod` or `@host:build-01` in a vault is an **overlay**: every
entry below it holds only for that value. One logical path can so hold a
value per environment and per machine.

This diagram shows how the service picks the value for `fleet/Db/main`,
asked with `env` set to `prod` on the host `build-01`.

![Resolving a reference with overlays](images/diagrams/overview/15-resolution.svg)

<!-- diagram 15-resolution
```mermaid
flowchart TB
  req["fleet/Db/main<br/&gt;env = prod, host = build-01"]:::client
  c1["Db/main<br/&gt;no overlay"]:::file
  c2["@env:prod / Db/main"]:::file
  c3["@host:build-01 / @env:prod / Db/main"]:::file
  c4["@env:dev / Db/main"]:::file
  req --&gt; c1
  req --&gt; c2
  req --&gt; c3
  req --&gt; c4
  c1 -- kept, ranks last --&gt; out
  c2 -- kept --&gt; out
  c3 -- kept, ranks first --&gt; out("The value served"):::program
  c4 -. dropped: env differs .-&gt; out
```
-->

Every entry at that logical path is a candidate. A candidate bound to
another value of a dimension is dropped. The others are ranked dimension by
dimension, in the configured order (host before platform before
environment): bound to the asked value beats bound to the default, which
beats unbound. The best one serves the request. When two rank equal, the
service refuses the request as ambiguous rather than guess; the app's
overlay editor shows each step for any host, platform and environment.

## Machines and people

### Pairing a new device

A new machine joins by **pairing** with one the user already has. The giving
side opens a pairing window and shows a short code such as `7-guitar-orbit`
(through a relay three words, and on a relay server a join ticket after the
number: `7kqfm-guitar-orbit-maple`); the user types it on the new machine (or
a phone scans it as a QR code). The two run SPAKE2, a password-authenticated
key exchange, with a post-quantum ML-KEM-768 exchange inside it, so the short
code is enough and an eavesdropper learns nothing. The giving side then sends
a bundle: the vaults, their keys, the tokens and the public keys of the
approvers. The new device is recorded in the primary vault with its platform
and its public keys, so every device can write it a key slot. The window
closes after five minutes.

A server pairs as a server (`tsm pair --server`) and gets no vault and no key in
the pairing: it runs in **server mode** and holds only the keys of the vaults it
serves, in a key file of its own that its approvers write into the server's
control location, a repository or folder of its own. It never opens the primary
and unlocks without a password. A server paired before server mode is moved with
"Make it a server…" on the desktop and `tsm server switch` on the server, after
which the primary's keys it held are rotated. `tsm start --unlock` starts and
unlocks a server after a reboot with nothing secret kept for it, and on
`production` it refuses to unlock while core dumps are on or another process of
the user could attach to it.

A phone usually scans the code as a QR code. A wrong code closes the
window, so there is one guess per window; the user opens a new one. The
[password manager article](password_manager.md#adding-your-other-devices)
describes every route from the person's side, the
[developer article](server_secrets.md#pairing-every-case) from the
server's.

This diagram shows pairing on the same network, where the code finds the
other device by itself.

![Pairing on the LAN](images/diagrams/overview/16-pair-lan.svg)

<!-- diagram 16-pair-lan
```mermaid
flowchart LR
  subgraph lan["One network"]
    give("Desktop app:<br/&gt;pairing window"):::program
    new("New device"):::program
    give -- announces the code's number<br/&gt;over mDNS --&gt; new
    new <-- SPAKE2 with ML-KEM-768,<br/&gt;then the bundle --&gt; give
  end
  class lan zoneDevice
```
-->

This diagram shows pairing over a VPN, where the user types the giving
side's address.

![Pairing over a VPN](images/diagrams/overview/17-pair-vpn.svg)

<!-- diagram 17-pair-vpn
```mermaid
flowchart LR
  give("Desktop app:<br/&gt;pairing window"):::program
  new("New server:<br/&gt;tsm pair"):::program
  new -- address and code typed,<br/&gt;SPAKE2 with ML-KEM-768 --&gt; give
  give -- the bundle --&gt; new
```
-->

This diagram shows pairing through a relay, for devices with no way to each
other.

![Pairing through a relay](images/diagrams/overview/18-pair-relay.svg)

<!-- diagram 18-pair-relay
```mermaid
flowchart LR
  give("Desktop app"):::program <-- encrypted frames --&gt; relay["Relay server,<br/&gt;GitHub repository<br/&gt;or magic-wormhole"]:::external
  relay <-- encrypted frames --&gt; new("New device"):::program
```
-->

The relay carries the same exchange, frame by frame, and sees only
encrypted bytes. The code's number names the slot on the relay; the relay
itself is chosen on both sides, or read from the QR code.

Each route is drawn step by step in the
[flows](flows.md#pairing-a-new-device).

### The approval link

This diagram shows a server's approval prompt reaching the user's desktop.

![The approval link](images/diagrams/overview/19-approval-link.svg)

<!-- diagram 19-approval-link
```mermaid
flowchart LR
  subgraph server["A server without a screen"]
    prog["Program"]:::client --&gt; hs("Secrets service"):::program
  end
  subgraph desk["The user's desktop"]
    ds("Secrets service"):::program --&gt; app("Desktop app"):::program
  end
  hs <-- approval link:<br/&gt;prompts and answers --&gt; ds
  class server zoneDevice
  class desk zoneDevice
```
-->

Paired machines keep an **approval link**: while the user's desktop is
unlocked, its service holds an encrypted connection to every paired host
it approves for, directly or through a relay server. When a program on a
server asks for a secret no grant covers, the prompt appears in the desktop
app, and the answer goes back the same way. The link is a Noise KK
handshake, which both sides authenticate with keys exchanged at pairing,
with an ML-KEM-768 exchange beside every Diffie-Hellman.

The same link carries the device settings of a paired host, which the
desktop reads and changes, and the approvals of device changes: a device is
revoked, its slot key set or its pairing forgotten only once another trusted
device approved it, or with the master password when there is no other. A
device key set by hand is shown by its id in the approving device's prompt,
to compare with what that device's own status shows.

### Sharing with other people

This diagram shows a shared vault and the file that lets each member open
it.

![A shared vault and its members](images/diagrams/overview/20-sharing.svg)

<!-- diagram 20-sharing
```mermaid
flowchart LR
  alice(["Alice"]):::person --&gt; ka{{"Alice's member key"}}:::key
  bob(["Bob"]):::person --&gt; kb{{"Bob's member key"}}:::key
  rf["team.keys.age:<br/&gt;the vault's keys,<br/&gt;encrypted to each member"]:::file
  ka -.-&gt; rf
  kb -.-&gt; rf
  rf -.-&gt; v[("team.kdbx")]:::vault
```
-->

Each person has a **member key**, a hybrid `age` key (X25519 and
ML-KEM-768) kept in their primary vault, and shares its public half as
text, a file or a QR code. A **shared vault** keeps its keys in a
recipients file beside it, encrypted to every member's key; the standard
`age` tool can open it too. Adding a member writes that file again;
removing one re-keys the vault and offers to rotate the secrets they saw.

A single entry can be shared without a shared vault: as an encrypted
**share** for chosen members, or under a passphrase, handed over as text, a
QR code, a file, or dropped into the member's inbox folder of a shared
vault or a relay server's mailbox, where it expires after 30 days. A share
is signed by its sender's member key, and the receiving app says whether
it comes from the member it names; one signed by another key is refused.

## A tsm server of your own

### Owner, clients and realms

This diagram shows a tsm server with its owner and two clients, each
client's realms in storage of their own.

![A tsm server, its owner, clients and realms](images/diagrams/overview/26-tsm-server.svg)

<!-- diagram 26-tsm-server
```mermaid
flowchart LR
  owner(["The owner"]):::person -. owner key .-&gt; srv("tsm server"):::program
  srv --&gt; ca["Client:<br/&gt;the Millers"]:::client
  srv --&gt; cb["Client:<br/&gt;Example Ltd"]:::client
  ca --&gt; r1[("Realm home:<br/&gt;the server's disk")]:::vault
  cb --&gt; r2[("Realm main:<br/&gt;object storage")]:::vault
  cb --&gt; r3[("Realm ops:<br/&gt;a GitHub repository")]:::vault
```
-->

A tsm server keeps vaults for its **clients**: a person, a family, a team
or a company. Its **owner** runs it and administers it with an **owner
key**: creates the clients, gives each a policy (how many realms, which
kinds of storage, how much space), suspends and removes them, and invites
their first devices. Each client's **realms** are kept in storage of their
own: a directory the server makes on its disk, a bucket of S3-compatible
object storage, a GitHub repository the server reaches with a token of its
own, or a directory or NAS share the owner maps to the realm. A realm is
one primary with the vaults it lists, the same set of vaults a person
keeps in a GitHub repository.

The owner's power ends at the clients' contents. Only a client's own admin
devices sign which devices may read and write its realms; every request
is signed by a device such a list names, and every write is a signed
fast-forward on the version the device last read. The server holds the
encrypted files and its own metadata (sizes, times, which device fetched
what), never a key that opens a vault, and one client's requests never
reach another client's realms. The owner key may be one key, a set of
keys of which a chosen number must sign each change (the operator's and
the client's, say), or a key that a cloud KMS unwraps only for the
server's own cloud identity. The desktop app's Servers screen is the
owner's console; the server's command line does the same on its host.

A server also keeps vaults shared within one client, holds a client's own
key-encryption keys for programs that prove a workload identity (the
tenant key service), and releases a confidential server's key when no
approver device is online.

### Joining by invitation

A client's first device joins by an **invitation**. The owner makes it on
the server and hands over two things by two channels: a link, which
carries a secret and the server's key fingerprint, and a verification code
of 8 digits or 4 words. The device checks the server against the link and
shows the server's words to compare, the user types the code, and the two
run the same SPAKE2 exchange with ML-KEM-768 as a pairing. The link alone
or the code alone opens nothing, five wrong codes burn the invitation,
and the server keeps neither. The new device becomes the client's first
admin and creates the first realm under a master password chosen there;
the client's other devices then join by pairing, as always.

In the app this is Add a realm › "An invitation of a tsm server", on the
desktop and the phone; a `tsm-invite:` link opens it with the link filled
in, and `tsm invite <link>` does the same on the command line.

### Where it runs

The server is one program, built as a container image, with kits for
Docker Compose and Helm and examples for Amazon EKS and ECS, Google GKE
and Azure AKS. Its records are kept in SQLite, or in MariaDB or
PostgreSQL when several instances share one database and one bucket.
Five **setups** say where it runs and who runs it:

| Setup | Where the server runs |
| --- | --- |
| S1 | on a host you run that the internet reaches |
| S2 | in your own public cloud account |
| S3 | in the client's cloud account, run by the client |
| S4 | on the client's premises, run by the client, not reachable from outside |
| S5 | inside the client's network, your server managed remotely |

Five **reach modes** say how the devices get to it:

| Reach | How devices reach the server |
| --- | --- |
| R1 | direct HTTPS |
| R2 | a VPN or the LAN only |
| R3 | an outbound tunnel the server keeps to a relay, so it needs no open port |
| R4 | a third-party tunnel such as Cloudflare Tunnel or Tailscale Funnel |
| R5 | admission files a person carries, for a server no device reaches yet |

Through R3 and R4 the traffic is encrypted end to end to the server's own
link key, so the relay or the tunnel provider sees only bytes. **Owner
keys** K1 to K4 say who holds the owner key: the operator, the client,
both together, or a cloud KMS. **Backups** B1 to B5 range from an export
a trusted machine pulls into a private repository, through cloud
snapshots and bucket versioning, an export sealed to backup keys and kept
anywhere, and a GitHub mirror, to backups kept in the client's storage
alone. The [tsm server scenarios](scenarios/tsm_server.md) take each case
through, and the [security model](security.md#deployment-setups-compared)
compares what each exposes and to whom.

### What the devices check

A server could still try to cheat its clients, and the devices check it:

- **Split view.** A server that shows two devices different versions of
  one vault is found out. Every device signs the heads it takes and
  writes, the server keeps an append-only log of them (a Merkle tree whose
  head it signs), and each device checks the log at every fetch and
  compares heads with its linked devices. A fork stops the writes to that
  vault until the user picks a version.
- **Rollback.** A write must be newer than the vault's head, and each
  device keeps the highest version it has seen.
- **Fetch audit and push.** The server records every read, fetch, write
  and refusal of a realm in a signed hash chain, which reaches the
  client's admin devices; they alert on a revoked device trying again, a
  device fetching a vault for the first time, or unusual volumes. Over a
  WebSocket the server pushes new versions to the devices, so another
  device's save arrives within a second.
- **Mirror.** A vault may be mirrored on GitHub: the device that writes a
  version pushes the same file there. While the server is down, the
  mirror serves the vault read-only; it can also restore the server, or
  bring the vault to another server.
- **Adoption.** A realm already in a GitHub repository can be adopted by
  a server without copying it. The devices switch to the server one at a
  time while the others still write GitHub directly (parallel access), and
  once all have switched the realm can be made server-only, the
  repository's tokens dropped.

## Realms: several sets of vaults on one device

This diagram shows one laptop in two realms, as a device of two different
clients of a tsm server.

![A device in two realms of two clients](images/diagrams/overview/27-two-realms.svg)

<!-- diagram 27-two-realms
```mermaid
flowchart LR
  subgraph laptop["One laptop"]
    prog["A program"]:::client
    svc("Secrets service"):::program
    e1["Realm family"]:::library
    e2["Realm acme"]:::library
    prog -- "acme:db.main" --&gt; svc
    svc --&gt; e1
    svc --&gt; e2
  end
  subgraph srv["A tsm server"]
    c1[("Client: the Millers,<br/&gt;realm home")]:::vault
    c2[("Client: Acme,<br/&gt;realm main")]:::vault
  end
  e1 -- its own keys --&gt; c1
  e2 -- its own keys --&gt; c2
  class laptop zoneDevice
  class srv zoneRemote
```
-->

A device can hold several primaries at once, each a **realm** with its own
vaults, master password, keys, grants, approvers, audit and security
profile: a person's own vaults, a family's and an employer's, say. Each
realm unlocks on its own, and a lock locks them all. Inside the service
each further realm runs as an engine of its own, with its own data
directory and keychain names; the realms share only the process and its
endpoints. A realm may live in a GitHub repository, a folder or on a tsm
server.

A program names the realm in front of the reference, as in
`acme:db.main`; a reference without one reads the device's default realm,
so a device with one primary works as it always did. A grant of one realm
counts for nothing in another, and every object a realm signs carries the
realm's id, so it fails when copied into another realm's primary.

A device joins a further realm by pairing with a device of that realm, by
an invitation of a tsm server, or by adding a primary it can open. A
device in realms of two clients of one tsm server has unrelated keys in
each, so the server sees two unrelated devices, and a revocation in one
realm leaves the other untouched. The apps have a realm switcher, an All
realms view that searches every unlocked realm, and the realm on every
prompt; the browser extension and the system autofill offer the logins of
every unlocked realm, each marked with its realm.

## Machines that use secrets

Besides people's devices, the product serves machines that run
unattended. The [scenarios](scenarios/index.md) compare them:

- **An isolated server** runs the service in **server mode**: it holds
  only the keys of the vaults it serves, in a key file its approvers
  write, never opens the primary, and restarts unattended without a
  password. Its key file and waiting requests live in a control location
  of its own; it may be read-only, read with a GitHub token of its own,
  run on a confidential VM (AMD SEV-SNP or Intel TDX) whose key its
  approvers release only to the attested image, or keep its keys in an
  AWS Nitro enclave. See [isolated servers](scenarios/isolated_servers.md).
- **A server group** is many instances of one application server that
  share one group key file. A new instance joins by **enrollment**: E1
  pairing over SSH, E2 a request file out and the sealed answer back over
  SSH, E3 a single-use enrollment token, or E4 its cloud or cluster
  identity, admitted by a policy the approvers signed, with no secret in
  the image. Grants name the group, so a replaced instance needs no
  person. See [server groups](scenarios/server_groups.md).
- **Kubernetes** pods get their secrets in four ways: K-A a node service
  on every node that names each caller by its pod, service account and
  image; K-B files the Secrets Store CSI driver mounts; K-C a sidecar
  beside the application; K-D values synced into Kubernetes Secrets, a
  production secret only under an approved exception. See
  [the Kubernetes scenarios](scenarios/kubernetes.md) and
  [Kubernetes in detail](kubernetes.md).
- **Serverless functions** run no service: L-A uses only short-lived
  credentials derived from a key no function sees; L-B a network gateway
  that checks the function's platform identity; L-C a bundle sealed at
  deploy to a KMS key only the function's role opens; L-D values synced
  into the cloud's own secret store. Packages for Dart, Go, Node.js,
  Python and Java, and a Lambda extension, open the gateway's sessions and
  the bundles. See [the serverless scenarios](scenarios/serverless.md)
  and [serverless in detail](serverless.md).

An **environment profile** is an entry that lists the variables a program
needs, each with its reference and its delivery (an environment variable,
a file or a pipe), and is overlaid per environment like any value.
`tsm env web@env=prod -- ./server` starts the program with all of them in
one request and one approval; a changed profile asks again.

Unattended machines must take updates without a prompt. A **release
statement**, signed by a release key the build pipeline holds, carries a
pinned grant over to a program's new build; a grant can name the
program's signer instead of its hash; the next version can be approved
ahead; and a service updates one instance after the other, migrating its
state with a way back. The [operations scenario](scenarios/operations.md)
gives every setup's update procedure.

## The setup assistant

Which of these fits is the first question, and the app answers it with
the user. Help › "Set up Tom Secrets Manager…" (also the first run's last
page) asks what the secrets are for, then one question at a time, each
with "Why do we ask?", until it can recommend a scenario. It says why,
compares the alternatives by security, effort and what they need, names
the risk and how the setup is updated, and lists the steps with the
device that runs each, the commands to copy and a check for each.

A step the app does itself opens its screen filled in: the device to
pair, the security profile, the new server group and its enrollment
policy, the invitation for a client, the emergency sheet. Configuration
files (Docker Compose, Helm values, systemd units, IAM policies,
enrollment policies, function settings) come filled with the user's
values, never with a secret. The assistant reads the same scenario
catalogue as the [scenario documents](scenarios/index.md), bundled with
the app, so the two never drift apart. On the phone it is in Settings,
for reading and copying.

## Security in brief

This diagram shows the security features a secret passes on its way from
the vault on GitHub to a program.

![The protections along one request](images/diagrams/overview/21-protections.svg)

<!-- diagram 21-protections
```mermaid
flowchart LR
  subgraph gh["GitHub"]
    file[("Vault file")]:::vault
  end
  subgraph dev["The user's machine"]
    svc("Secrets service"):::program
    prog["Program"]:::client
  end
  approver("Approver: the app<br/&gt;here or on a paired desktop"):::program
  file -- "TLS, a token for this repository,<br/&gt;outer encryption, KDBX,<br/&gt;version checked" --&gt; svc
  svc -- "user-only socket,<br/&gt;the client checks who answers" --&gt; prog
  prog -. "measured by the OS,<br/&gt;pinned to the connection" .-&gt; svc
  approver -. "grant signed with<br/&gt;Ed25519 and ML-DSA-65" .-&gt; svc
  class gh zoneRemote
  class dev zoneDevice
```
-->

The vault arrives encrypted twice: the outer encryption and the KDBX file
itself, whose key needs the master password through Argon2id; its version
must not be older than the one the device has seen. The service opens it
in memory only. A program reaches the service only over a socket of the
user's, after its library has checked that the user's own service
answers; the service measures the program through the operating system,
not by its word, and keeps the measurement pinned to the connection. It
answers only under a grant that a recorded approver signed with two
signature schemes, or after the user approved, and writes every answer to
an encrypted audit log.

This diagram shows the layers around a vault as it lies on GitHub.

![The layers of a stored vault](images/diagrams/overview/22-layers.svg)

<!-- diagram 22-layers
```mermaid
flowchart LR
  e["Entries:<br/&gt;logins, keys, tokens"]:::file
  k[("KDBX 4.1 file:<br/&gt;AES-256, key from<br/&gt;Argon2id")]:::vault
  o["Outer file .kdbx.tsmx:<br/&gt;XChaCha20-Poly1305,<br/&gt;a slot per repository key<br/&gt;or per device"]:::file
  g["GitHub sees the name,<br/&gt;the size, the commit times"]:::external
  e -- inside --&gt; k
  k -- inside --&gt; o
  o -- stored on --&gt; g
```
-->

A vault is a KDBX 4.1 file. Its key comes from the master password (and a
key file, if the vault has one) through Argon2id with 64 MiB and 4
iterations, so each guess at the password costs an attacker real work.
Every open checks a vault's key derivation first and refuses one below
Argon2id with 19 MiB and 2 passes, or one so heavy it would exhaust the
device, so whoever can write the repository cannot weaken it. A vault
in a repository can also be wrapped in an **outer** encryption: one random
file key, wrapped in key slots. The slots are either one for the repository
key every device holds, or one per device (each device's own MLKEM768-X25519
key pair) and one for a **recovery key** that only the emergency sheet
holds. With a slot per device, a revoked device opens nothing written after
its revocation. GitHub and anyone with access to the repository see only an
encrypted blob.

This diagram shows who holds which key.

![Who holds which key](images/diagrams/overview/23-keys.svg)

<!-- diagram 23-keys
```mermaid
flowchart LR
  person(["The user"]):::person --&gt; mp{{"Master password"}}:::key
  sheet["Emergency sheet<br/&gt;(printed)"]:::file --&gt; kf{{"Key file,<br/&gt;repository key"}}:::key
  sheet --&gt; rk{{"Recovery key"}}:::key
  kc["Each device's<br/&gt;OS keychain"]:::file --&gt; kf
  kc --&gt; dk{{"Device key"}}:::key
  dk -.-&gt; dev["Device settings:<br/&gt;approver, link and<br/&gt;slot key pairs"]:::file
  mp -.-&gt; prim[("Primary vault")]:::vault
  kf -.-&gt; prim
  rk -.-&gt; prim
  dev -.-&gt; prim
  prim -.-&gt; rest[("Every other vault,<br/&gt;grants, member key")]:::vault
```
-->

The **master password** is only in the user's head. After an unlock with
it, the service keeps the primary's keys sealed in its memory, so a PIN
(six characters or more) or Touch ID, Face ID or Windows Hello undoes an
idle or screen lock; five wrong PINs, "Lock completely", a re-keyed
primary, a restart or seven days end it. This quick unlock is set in the
app, not in `tsm`. The app can also keep the primary's key, never the
password, behind Touch ID or Windows Hello to skip the password after a
restart. The **key files** and **repository keys** are in each device's OS
keychain and on a printed **emergency sheet** as QR codes; a vault with a
slot per device has a recovery key that only the emergency sheet holds.
Each device has its own key pairs for approving, for the approval link and
for its key slot in vault files, kept in its device settings under a key in
the keychain, and never synced. The primary vault holds the keys of every
other vault, so one unlock opens them all.

**Post-quantum from the start.** Everything that travels between devices
and could be recorded today is protected against a future quantum computer:
pairing, the approval link and member keys use ML-KEM-768 beside the
classical exchange, and grants are signed with both Ed25519 and ML-DSA-65.
The reason is "harvest now, decrypt later": a pairing bundle carries vault
keys, and someone who records it now must not be able to read it in ten
years. The vault files themselves use symmetric ciphers with 256-bit keys,
which a quantum computer does not break. What lies outside the product
stays classical: GitHub's TLS, SSH keys and passkeys, whose algorithms the
servers choose.

**Watching for trouble.** Each service's audit log is a hash chain whose
head it signs, shipped to the devices that approve for it within seconds
over the approval link, or every few minutes through a sealed file in its
control location (beside the primary for a machine that opens it). A
record changed, cut or held back shows that device red on
the approvers. The approvers read the shipped audit for unusual use (a
secret served to a program for the first time, many secrets read at once,
repeated refusals) and alert the user. For a stolen or broken-into
device, "This device was compromised…" revokes it and every grant at once,
reports what its audit shows it was served and which vaults it could
reach, and starts their rotation.

**What it does not protect against.** The product protects the vaults at
rest, on GitHub and in transit, and decides which program reads which
secret. It cannot protect against:

- someone with administrator rights on an unlocked machine, or code running
  inside a program the user approved;
- a keylogger that catches the master password;
- a lost master password together with a lost emergency sheet: the vaults
  cannot be opened again;
- what GitHub sees around the files: their names, sizes and commit times.

The [security model](security.md) treats every layer, every key, the trust
between programs and machines, and the threat model in depth.

## How the vaults stay in step

This diagram shows a save that meets another device's change on GitHub.

![A save merged with another device's change](images/diagrams/overview/24-sync.svg)

<!-- diagram 24-sync
```mermaid
sequenceDiagram
  participant C as Offline cache
  participant D as This device
  participant G as GitHub
  D-&gt;&gt;G: commit the vault on its base
  G--&gt;&gt;D: refused: the branch moved
  D-&gt;&gt;G: read the new head
  Note over D: merge entry by entry
  D-&gt;&gt;G: commit the merge
  D-&gt;&gt;C: only with the cache on:<br/&gt;keep the file, still encrypted
```
-->

With the vaults in GitHub, the devices never talk to a server of the product's
own to sync: GitHub is the store. A save is a commit on top of the version the
device last read. When another device saved first, the device reads the new
version, merges the two **entry by entry** and commits again. A field only one
side changed takes that side; a real conflict keeps the newer value, puts the
other into the entry's history and shows it in the app's Conflicts view until
the user settles it.

The vaults are kept **in memory only** by default. A service holds the
last file it fetched of every vault, still encrypted, while it runs, and
serves it through an outage; an edit waits in memory and is written when
GitHub is back, as on the phone. A restarted service waits for GitHub: an
unlock that cannot fetch the primary and has no copy of it says so, and is
tried again once GitHub answers. A desktop may keep an encrypted copy of
each vault in an **offline cache** on its disk, so it starts without a
network. The cache is a device setting, off by default; turning it off
deletes the copies. The service refreshes the vaults every five minutes by
default, at the cost of one small request when nothing moved.

Every vault carries a **version** inside the encrypted file, which only a
key holder can raise, and each device remembers the highest it has seen. A
file older than that, put back on GitHub by someone who can write the
repository, is never taken as current: the device keeps serving its copy,
refuses to write, and asks the user which to keep.

The **history compaction** keeps the repository from holding old keys' files
forever; a history that was rewritten any other way is shown to the user, who
decides which side wins.

A vault on a tsm server stays in step the same way, through the server: a
save is a signed write on the version the device last read, merged entry
by entry when another device wrote first, and the server pushes the new
version to the other devices at once, besides the regular refresh.

The [flows](flows.md#sync) show the refresh, a save, an outage,
a conflict, the compaction and the force-push question step by step.

## Open source and licences

Every package of the product is open source under the BSD 3-Clause licence, in
three public repositories: the core, the `age` format, the attestation checks
and the service; the apps, the browser extension and the tsm server with its
relay; the protocol and the client libraries. No GPL-licensed package is in the
dependency closure of any of them, and the build checks this for every package
and every language. The KDBX layer it builds on and the post-quantum package
`tom_pqc` (ML-KEM-768, ML-DSA-65 and their hybrids, over vendored C code tested
against the official vectors) are BSD-3 as well.

The Dart packages are on pub.dev: `tom_secrets_client`, `tom_secrets_tsm`
(`tsm`), `tom_secrets_provider`, `tom_secrets_core`, `tom_secrets_age`,
`tom_secrets_attestation`, `tom_secrets_service` and `tom_pqc`. The Go
client and its serverless module are Go modules, the C and C++ clients are
fetched as source by CMake, and the npm, Python, Rust and Java clients and
serverless packages are built and checked for their registries.

## What it covers

The product covers five areas:

- **The fleet:** the user's desktops and servers share their secrets
  through GitHub and approve each other's programs.
- **Password-manager comfort:** the mobile app, the browser extension, the
  OS autofill and unlock, SSH keys, auto-type, the health report, imports
  and exports, and clients in nine languages.
- **Sharing between people:** member keys, shared vaults, rotation,
  single-entry shares, certificates and PGP keys, the relays, passkeys and
  Safari.
- **Servers of your own:** the tsm server with its clients, realms,
  invitations, setups and backups, and several realms on one device.
- **Machines that run unattended:** isolated servers, server groups,
  Kubernetes and serverless functions, updates without a prompt, and the
  setup assistant that picks the scenario.

Releases are built for macOS, Windows and Linux.

## Where to go next

- [Tom Secrets Manager as your password manager](password_manager.md):
  the person's side, step by step, with the security of each step.
- [Tom Secrets Manager for developers and servers](server_secrets.md):
  the programs' side, from a laptop to a production server.
- [The scenarios](scenarios/index.md): how to choose a setup, the setups
  compared, each with its steps.
- [The configuration reference](configuration.md): every file, setting,
  field and environment variable.
- [The flows](flows.md): every flow of the product step by step, with
  its failures.
- [The security model](security.md): the encryption layers, every key
  and its lifecycle, trust, and the threat model.
- [The architecture](architecture.md): the repositories, the packages
  and the main types inside each component, for a developer.
- [The documentation index](README.md): every document about the whole
  product, and how they are made.
- [The protocol document](https://github.com/al-the-bear/tom_secrets_clients/blob/main/protocol/protocol.md):
  the wire format, references, approvals and grants.
- [The desktop app's user guide](https://github.com/al-the-bear/tom_app_secrets_manager/blob/main/tom_secrets_app/doc/user_guide.md).
- [The mobile app's user guide](https://github.com/al-the-bear/tom_app_secrets_manager/blob/main/tom_secrets_mobile/doc/user_guide.md).
- [The `tsm` user guide](https://github.com/al-the-bear/tom_secrets_clients/blob/main/clients/dart/tsm/doc/tsm_user_guide.md).
- [The core library](../tom_secrets_core/README.md) and
  [the service](../tom_secrets_service/README.md).

## Glossary

| Term | Meaning |
| --- | --- |
| Approval code | A short code a waiting request shows when no approver is within reach; a trusted device answers it |
| Approval link | The encrypted connection over which a paired desktop approves a server's requests |
| Approval token | What a trusted device turns an approval code into; the waiting machine redeems it once |
| Approval watch | A server's waiting requests published in its control location (or beside the primary vault), answered there by a trusted device |
| Approver | A device whose app may answer approval prompts, recorded at pairing |
| Client | A person, family, team or company a tsm server keeps realms for, with its policy and its own admin devices |
| Derived credential | A short-lived credential (an AWS STS session, a GitHub App installation token) the service makes from a source entry that no program receives |
| Desktop app | The manager app on macOS, Windows and Linux; the guides also call it the manager app |
| Development vault | A vault for a development setup, naming the checks it relaxes for its secrets on a development profile |
| Dimension | Something a value may depend on: `host`, `platform`, `env` or one the user declares |
| Emergency sheet | A printout of a vault's keys (as QR codes) and a blank line for its master password |
| Enrollment | How a machine joins a server group: E1 pairing over SSH, E2 files, E3 a single-use token, E4 its platform identity under a signed policy |
| Environment profile | An entry listing a program's variables with their references and deliveries, started by `tsm env` with one approval |
| Grant | A signed line in the primary vault allowing (or refusing) a program a secret on a host |
| Head log | A tsm server's append-only log of the signed heads of a realm's vaults, which the devices check to find a split view |
| Inbox, mailbox | Where a share waits for its member: an inbox folder beside a shared vault, or a mailbox on a relay server |
| Invitation | A link and a separate verification code with which a tsm server's owner admits a client's first device |
| Key file | A KeePass key file that adds to the master password |
| Member key | A person's hybrid `age` key, to which shared vaults and shares are encrypted |
| Overlay | A group named `@<dimension>:<value>` whose entries hold only for that value |
| Owner | Who runs a tsm server and administers its clients with the owner key |
| Pairing | Joining a new device to the user's devices with a short code |
| Primary | The vault that lists every other vault with its keys, the grants and the devices |
| Realm | One primary with the vaults it lists; a device may hold several, named by the reference prefix `<realm>:` |
| Reference | The name a program asks by: a path, a flat key or an id, a field and dimension values |
| Relay | A server, a GitHub repository or a magic-wormhole server that carries encrypted traffic between devices |
| Release statement | A build's statement, signed by a release key, that carries a pinned grant over to the program's new build |
| Repository key | The key of a vault's outer encryption |
| Secrets service | The background program on each desktop and server that holds the unlocked vaults |
| Security profile | A device's signed profile: `production`, `dev-server` or `dev-workstation`, deciding which vaults it serves and whether development checks are relaxed |
| Server group | Instances of one application server sharing one group key file, joined by enrollment |
| Server mode | A server that holds only its own vaults' keys, in a key file its approvers write into its control location, and unlocks without a password |
| Setup assistant | The app's guide (Help › "Set up Tom Secrets Manager…") from the scenario catalogue to a recommended setup and its steps |
| Share | Chosen entries encrypted for chosen members or a passphrase |
| Store | A vault as the service serves it, by its name (`team` in `team/Api/Token`) |
| tsm server | The relay server with its store on: it keeps the vaults of its clients' realms |
| Vault | A KDBX file of secrets: personal, shared or system |
