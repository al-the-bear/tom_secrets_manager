<!-- Generated from doc/server_secrets.md by tom_secrets_build/tool/export_article.mjs: edit the document and export again. -->

# Tom Secrets Manager for developers and servers

*API keys, tokens, database passwords, SSH keys and certificates for the programs on a developer's machine and on production servers: kept in encrypted vaults instead of environment variables, handed out by a local service that checks which program asks, and approved from the desktop even for a server without a screen. This article follows a secret from the vault to the program, and names the security feature at work in each step.*

## The problem with environment variables

A developer's machine holds keys for the cloud accounts, the LLM providers, the package registries, the databases and the servers. Most of them live in a shell profile, in `.env` files beside the code or in an editor's settings. Every program the user starts can read them; they are copied to servers by hand; and after a rotation nobody knows which machine still holds the old one.

Tom Secrets Manager keeps them in **system vaults**: KDBX files in a private GitHub repository, the same format and app as the [password manager](https://github.com/al-the-bear/tom_secrets_manager/blob/main/doc/password_manager.md). A **secrets service** on every machine holds them unlocked in memory and answers programs that ask for a value by name. Each program must be allowed, once, before it gets anything.

## The model in one picture

This diagram shows a program's request on one machine, and what the service checks before it answers.

![A program asks the service](https://raw.githubusercontent.com/al-the-bear/tom_secrets_manager/main/doc/article/images/server_secrets/1-model.png)

A program names the secret by a **reference**: a path or a short key, optionally a field, and the values of dimensions such as the environment (`[env:prod]db.main`). The service asks the operating system which process is on the other end of the socket, resolves the reference to one entry, and looks for a **grant**: a signed line in the primary vault that allows this program this secret on this host. Without one, it asks you.

## On a developer machine

### References and environments

This diagram shows how one reference resolves to a different value per environment and host.

![One reference, a value per environment](https://raw.githubusercontent.com/al-the-bear/tom_secrets_manager/main/doc/article/images/server_secrets/2-overlays.png)

A group named `@env:prod` or `@host:build-01` is an **overlay**: the entries below it hold only for that value. The same reference so gives the development database on a laptop and the production one on the server, and the code never names an environment. The app's overlay editor shows, for any host, platform and environment, which value a reference gets and why.

**Security at this step.**

- Two candidates that rank equal make the service **refuse** the request as ambiguous rather than guess.
- System vaults never reach a browser or an autofill dialog, and the phone shows them read-only.

### `tsm run` and `tsm get`

This diagram shows a command started with secrets in its environment.

![tsm run starts a command with its secrets](https://raw.githubusercontent.com/al-the-bear/tom_secrets_manager/main/doc/article/images/server_secrets/3-tsm-run.png)

`tsm get db.main` prints one value. `tsm run` starts a command with its secrets in the environment:

```sh
tsm run --env-file deploy.tsm.env -- ./deploy.sh
```

`deploy.tsm.env` holds `VAR=reference` lines and no secret, so it can be committed beside the project. `--file VAR=ref` hands a key or a certificate as a temporary file instead, and `--pipe VAR=ref` (Linux, macOS) as a named pipe the command reads once.

**Security at this step.**

- Every reference is fetched in **one request**, so the approver sees one prompt, and the command starts only when all were answered.
- `tsm` finds the command as the OS would, names its real path in the request and starts that very file. A grant holds only for that command, started in that folder with those arguments, and, pinned, only while its file is unchanged. A `tsm get` grant names the program that called it and who started that program.
- Nothing is written to disk by `--map`. A `--file` is mode 600 in a 700 directory (in memory under `/dev/shm` on Linux), overwritten and deleted when the command ends, also on Ctrl-C, SIGTERM and SIGHUP.
- A value in a command's environment is readable by every process of the same user while the command runs (`/proc/<pid>/environ`, `ps eww`, the process's memory on Windows), without asking the service, and every program the command starts inherits it. A `--file` keeps it out of the environment, but the user's programs can read the file. A `--pipe` is removed as soon as the command opens it; the value then lives in the command's memory, which on Linux and macOS another program of the user cannot read. A program that should hold a secret only while it uses it asks the service itself, through a client library.

### A program with a client library

This diagram shows a program asking the service through its client library.

![A program asks through its client library](https://raw.githubusercontent.com/al-the-bear/tom_secrets_manager/main/doc/article/images/server_secrets/4-client.png)

Libraries exist for Dart, TypeScript and JavaScript, Python, Go, Rust, Java, C and C++, all speaking one documented protocol and run against one conformance suite. A Tom server reads its configuration's `secret:local:<reference>#<field>` values through the provider `tom_secrets_provider`, a client like the others.

**Security at this step.**

- Before it sends anything, the library checks **who answers**: the runtime directory and the socket are the user's alone, and the process at the other end runs as the user. Another user who made the directory first gets nothing and cannot hand the program a value of his choosing (`service_untrusted`).
- A value prints as masked in logs and error messages, and its buffer is overwritten when it is closed.
- A file served by `getFile` is checked against its SHA-256.

### The first request: approval and grants

This diagram shows a program's first request, approved for good.

![A first request approved for good](https://raw.githubusercontent.com/al-the-bear/tom_secrets_manager/main/doc/article/images/server_secrets/5-approval.png)

The prompt shows the program as the service measured it, the secret and the host. You allow it once, always, always with a confirmation at every use, for a whole folder, or refuse it. A lasting answer becomes a grant in the primary vault, so it holds after restarts and on every device that reads the vault.

**Security at this step.**

- **Peer measurement:** the service asks the operating system which process is connected and reads its executable, or for an interpreted program (Python, Node.js and others) the script and its SHA-256. A program's own claim about its name counts for nothing.
- The measurement stays **pinned to the connection**: every process that holds the socket must still be the program measured, checked before every request. A process that connects and then turns into a granted program while a sibling drives the socket is refused.
- A grant counts only when an approver key recorded at pairing signed it with **both Ed25519 and ML-DSA-65**. A line written into the vault by anyone else is ignored.
- A **pinned** grant holds only while the executable's hash is the one recorded, so a replaced binary asks again. Where you can write the program's folder, every file there is pinned too: a module planted or changed beside a script asks again.
- A program started with an environment that runs other code inside it (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `PYTHONPATH`, `NODE_OPTIONS` and similar) is **refused**, unless the device allows that variable (`tsm settings set allowedInjectionVariables=PYTHONPATH`).
- `never` beats `allow`; grants **expire** after a year unless used; prompts are rate-limited, and three refusals hold the program back for ten minutes.
- Every value handed out is written to an **encrypted audit log**, without the value.

### The developer tools

This diagram shows the developer tools that ask the service for credentials.

![The developer tools and the service](https://raw.githubusercontent.com/al-the-bear/tom_secrets_manager/main/doc/article/images/server_secrets/6-tools.png)

The service is an **ssh-agent**: ssh signs with the SSH keys kept in the vaults. `tsm` is **git**'s and **Docker**'s credential helper, **AWS**'s `credential_process` and **kubectl**'s exec plugin. `tsm integrations install ssh|git|aws|docker` writes the lines these tools need into their configuration files, marked so they can be removed again.

**Security at this step.**

- An SSH key **never leaves** the service: ssh gets signatures only. An agent grant names the destination hosts, and a forwarded agent gets a key only with a forwarding grant, each signature confirmed.
- A helper's grant names the tool **and who started it**: git run from your terminal is covered, git run by a build script is not.
- "Always, confirm each use" makes every use of a sensitive login ask a one-click confirmation.

## On a production server

### Installing the service

This diagram shows the ways the service is installed on a server.

![Installing the service on a server](https://raw.githubusercontent.com/al-the-bear/tom_secrets_manager/main/doc/article/images/server_secrets/7-install.png)

`tsm install` copies `tsm` and the service into a folder of the user's and starts the service at login, so it keeps running in the background. On a shared server, `sudo tsm install --system` installs it once for every user on Linux; on Windows `tsm install --system --user <name>` installs one user's service as a Windows service.

**Security at this step.**

- The service's **identity key** (ML-DSA-65 with Ed25519) is made at its first start; `tsm` pins it and checks it on every admin command.
- With the **Linux system install** the identity key lies in a directory only the group `tsm-identity` reaches. The service drops the group before it reads anything the caller controls, and the kernel's secure mode keeps the user's other programs out of its memory and ignores `LD_PRELOAD`.
- With the **Windows system install** the service runs under a virtual account of its own; its data folder is that account's and SYSTEM's alone, and its identity key is sealed to the **TPM** where one is ready.
- Without a system install, the identity key is a file only the user reads (macOS: a keychain item that trusts the service alone; Windows: DPAPI).

### Pairing the server with your desktop

This diagram shows a headless server paired through a relay.

![Pairing a server through a relay](https://raw.githubusercontent.com/al-the-bear/tom_secrets_manager/main/doc/article/images/server_secrets/8-pair.png)

On the desktop the Pairing screen opens a window and shows a code. On the server `tsm pair` takes it: by the desktop's address on the same network or over a VPN, or through a relay (the product's relay server, a GitHub repository both reach, or a public magic-wormhole server):

```sh
tsm pair 42kqfm-guitar-orbit-maple --relay tsm:https://relay.example
```

The server is recorded in the primary vault with its platform and public keys, and the two agree on an **approval link**.

**Security at this step.**

- The short code is enough: **SPAKE2** makes a strong key of it, with an **ML-KEM-768** exchange inside against a future quantum computer. One wrong guess burns the code; the window closes after five minutes.
- A relay sees only encrypted frames. On a relay server the code carries a **join ticket**: without it every nameplate, taken or free, answers alike, so nobody else finds or takes the pairing.
- The bundle carries vaults, keys, tokens and public keys, never a private key, the master password or the allow list. The new machine's service identity is pinned on the desktop from the pairing.

### Unlocking a server

`tsm start --unlock` starts the service and asks for the master password. A start script that cannot type uses `--password-stdin`, reading the password from a file or a pipe, for instance a systemd credential:

```sh
tsm --password-stdin start --unlock < /run/credentials/tsm-master
```

**Security at this step.**

- `tsm` sends the master password only after the service proved the identity key it pinned, sealed to a **one-time key** only that service process opens.
- A server has no desktop session, so the service does not lock itself on idle and stays unlocked for months, as servers must. A longest unlocked time can be set for a very sensitive server (`tsm settings set serviceLock.maxUnlockedSeconds=86400`); it then locks and its programs wait until someone unlocks it.
- An unattended unlock is exactly as safe as the file or pipe the password comes from, and the master password opens every vault from anywhere. On Linux keep it as a systemd credential sealed to the TPM or the host key (`systemd-creds encrypt`, `LoadCredentialEncrypted=`): a copied disk or backup does not open it, and systemd hands it only to the unit, in memory. A server that unlocks with its own device key alone, holding only its own vaults' keys, is planned.

### Approving from your desktop

This diagram shows a server's prompt answered on the desktop, and the fallback by approval code.

![A server's request approved from the desktop](https://raw.githubusercontent.com/al-the-bear/tom_secrets_manager/main/doc/article/images/server_secrets/9-approval-link.png)

While your desktop is unlocked, its service keeps an encrypted **approval link** to every paired server it approves for, directly or through a relay server. A server's prompt appears in the desktop app, and the answer goes back the same way. With no link within reach, the waiting request prints an **approval code** such as `K7QX2MBR4D`; the app (Clients › Approval code) turns it into a token, and `tsm approve
<token>` on the server lets the request go on.

**Security at this step.**

- The approval link is a **Noise KK** handshake authenticated by both sides' keys from pairing, with an **ML-KEM-768** exchange beside every Diffie-Hellman, rekeyed as it runs.
- The grant the desktop sends is signed by the desktop's approver key, which the server recorded at pairing; the server accepts no other.
- An approval token is an HMAC under a key only the two paired devices derived, compared in constant time, **used once** and expired with its code after five minutes; three bad tokens end the request.

### Watching a server's start from your desktop

This diagram shows a server's waiting requests answered on the desktop through the vault repository, with no connection between the two.

![A server's requests answered through the vault](https://raw.githubusercontent.com/al-the-bear/tom_secrets_manager/main/doc/article/images/server_secrets/10-approval-watch.png)

When the desktop cannot reach the server at all, say the server starts behind a firewall at night, the server publishes the requests that wait on it beside the primary vault. On your desktop, watch them and answer each as it appears:

```text
server$ tsm settings set codeTimeoutSeconds=900
desktop$ tsm approvals --watch --host server1
```

The first line gives each request 15 minutes. The second lists, every 15 seconds, what is new on `server1`, grouped by program, with its path, who started it and the secrets it asks for; type `1 always` or `2 once`. The app shows the same under Clients › Waiting on a server. The server takes the answer from the vault within 20 seconds and its program goes on; nothing is typed on the server. A grant answers that program from then on, so the next start needs no watching.

**Security at this step.**

- The list is a signed object, signed by the **server's approver key**; the desktop checks it against the key in the server's device record. A writer of the repository who is not the server cannot list a request.
- It is sealed to the **slot keys** of the server's approvers (ML-KEM-768 with X25519): the repository's other readers see a file, not who asks for what.
- It holds no value: the program, its parent and the references.
- The answer is an ordinary signed grant and approval record; the server verifies them as it verifies a grant sent over the approval link, and decides nothing from the published list.
- A grant is **pinned** to the program's file by default; a folder or a whole store is granted only when you type it.
- What the server says waits is the server's word, as its prompts always are: you approve for a server you paired with.

### Administering from the app

A standalone service can listen for the manager app on another machine: `tsm remote enable --listen <address:port>`, then `tsm remote pair` shows a one-time code that the app's "Pair with a service…" takes. The app then administers the server over the admin link: its status, its grants, its settings, its approvals.

**Security at this step.**

- It listens only on the address you name; every interface only when you write it so.
- Only a device paired by the one-time code completes the handshake, the approval link's hybrid Noise KK under its own name. Each session derives a fresh admin key; a master password crosses the network only inside the link's encryption, and a claim (taking over a service) is refused over it.
- Per address, 10 connections a minute and 60 an hour; five failed handshakes block the address for an hour, doubling up to a week.

### Keeping it current

The service refreshes the vaults every five minutes by default. A change made on the desktop, a new value, a rotated key or a revoked grant, reaches every server at its next refresh. `tsm status` lists the keys that are due: GitHub tokens, key files, repository keys and the device's own key pairs. `tsm audit` shows who read which secret, and `tsm grants` lists and revokes the grants of a host.

**Security at this step.**

- A **rotation** with a migration period puts the new key beside the old one, waits until every device has it, switches, and then cuts the repository's history, so the old key opens nothing that is still kept.
- Every vault carries a **version inside the encrypted file**. A server that finds an older file than it has seen keeps serving its copy and refuses to write; `tsm resolve` settles it with the master password.
- A **revoked device** is written out of vaults with per-device slots, and a revocation a device has seen holds whatever the vault says later.

## What a server should hold

A server serves what its grants allow, and two device settings limit which vaults it serves at all: `servedStores` names the vaults beside the primary, and `servePrimary` says whether the primary's own entries are served (your personal logins may be among them):

```sh
tsm settings set servedStores=fleet servePrimary=false
```

These limit what the server serves, not what it holds. A paired server unlocks the same primary vault as your desktop, and its service then holds in memory the primary's own entries and every listed vault's keys and GitHub token, whatever it serves. Someone who takes the server over while it is unlocked (root, or the service's user without the system install) can read them and open every vault. A server that holds only its own vaults' keys is planned. Until then:

- give each server a fine-grained GitHub token for the vault repositories it needs, so a token it holds reaches no other;
- use the system install, so the server's other programs cannot read the service's memory.

## What it does not protect against

- **Root on the server**, or code running as the service's user without the system install, while the service is unlocked: it can read what the service holds.
- **What a program does with a value** once it has it: logs it, sends it on, or keeps it in an environment other processes of the user can read.
- **What GitHub and a relay see** around the data: names, sizes, times.

The [security model](https://github.com/al-the-bear/tom_secrets_manager/blob/main/doc/security.md) treats the threat model in depth.

## Where to go next

- [The overview](https://github.com/al-the-bear/tom_secrets_manager/blob/main/doc/overview.md): every part of the product in one story.
- [The password manager](https://github.com/al-the-bear/tom_secrets_manager/blob/main/doc/password_manager.md): the same vaults for people.
- [The `tsm` user guide](https://github.com/al-the-bear/tom_secrets_clients/blob/main/clients/dart/tsm/doc/tsm_user_guide.md): every command.
- [The service operator's guide](https://github.com/al-the-bear/tom_secrets_manager/blob/main/tom_secrets_service/doc/user_guide.md).
- [The protocol document](https://github.com/al-the-bear/tom_secrets_clients/blob/main/protocol/protocol.md): for writing a client in another language.
- [The flows](https://github.com/al-the-bear/tom_secrets_manager/blob/main/doc/flows.md): every flow step by step.
