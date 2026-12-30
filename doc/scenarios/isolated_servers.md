# Isolated servers

A server that runs programs and nothing else: reached only by SSH, or
only by deploying an image, often without the manager app. It runs the
secrets service in **server mode**: it never opens your primary vault,
holds only the vaults you give it in a key file sealed to its own device
key, unlocks unattended without a master password, and asks your desktop
over the approval link (or through a relay mailbox) for a program it has
no grant for. [How to choose](index.md) compares this with the other
setups; the [server article](../server_secrets.md) tells the whole story.

## Its key file and control location

An approver (your desktop) writes the server's key file
`hosts/<host>.tsmx`: the vaults it serves with their keys, its grants and
approval records, the approvers' public keys and the shared
configuration, signed by the approver and sealed to the server's and the
approvers' slot keys. The key file lives in a **control location** of its
own (a repository per server, per server type, a separate control
repository, or one for all servers), never beside your primary, so the
server needs no access to your primary's repository. A **read-only**
server writes to no repository at all: its waiting requests and audit go
over the approval link or into the approvers' relay mailboxes. Each server
reads with **its own fine-grained GitHub token** `tsm-<host>`, which the
approver checks reaches its repositories and never your primary's.

## Enrollment

How a machine joins, each way step by step:

<!-- scenario-generated: options enrollment -->

| Id | Name | What it is |
| --- | --- | --- |
| `pairing` | Pairing devices | People's desktops and phones pair with a device that has the vaults. |
| `E1` | Pairing over SSH | tsm pair --server on the machine. |
| `E2` | Files over SSH | An enrollment request file out, the sealed key file back. |
| `E3` | Enrollment token | A single-use token for one hour, for a machine that keeps its state. |
| `E4` | Platform identity | The cloud or cluster identity, matched against a signed policy. |

<!-- /scenario-generated -->

- **E1, pairing over SSH.** On your desktop open the pairing window
  (Pairing, "This is a server"); on the server run `tsm pair --server
  <address:port> <code> --device <name>` (after `sudo tsm install
  --system` on Linux, or `tsm install --system --user <name>` on Windows).
  The server's role is bound into the pairing; your app writes its key
  file, and `tsm start --unlock` serves it.
- **E2, files over SSH.** On the server `tsm enroll --request` writes a
  request file; copy it to your desktop, admit it (`tsm groups admit`, or
  "Admit a request file…" in the app) and copy the sealed answer back;
  `tsm enroll --import` sets the server up. For a server nothing reaches
  but your SSH session.
- **E3, a single-use token.** For a group member that keeps its state:
  `tsm groups token <group>` makes a token living at most a day; the
  machine's first `tsm start` with `TSM_ENROLL_TOKEN` (or `_FILE`) and the
  group's bundle sends its request through the group's tsm server, the
  approvers' relay mailboxes or the control location, and an approver
  answers it.
- **E4, platform identity.** No secret in the deployment: the machine
  starts with `TSM_ENROLL_PROOF` (`aws-sts`, `aws-iid`, `gcp`, `azure`,
  `kubernetes`) and the bundle; the group's enrollment policy, signed by
  an approver, names the account, project, tenant or cluster issuer that
  may join, and an enrollment agent admits it without a person unless the
  policy asks for confirmation. The [server groups](server_groups.md)
  document covers E3 and E4 in groups.

## Where its identity key is kept

The server's identity key unlocks everything it holds, so where it is
kept decides what an attacker on the machine gets: the Linux system
install (a group only the service's set-group-ID binary reaches, or
sealed to the TPM), the Windows system install (a virtual account, sealed
to the TPM where one is ready), a confidential VM whose key an approver
releases only to checked SEV-SNP or TDX evidence, or a Nitro enclave. A
production server whose key only the user's account protects refuses to
unlock, and every server setup shows what root on it would read before it
goes on.

<!-- scenario-generated: scenario isolated-server -->

## An almost isolated server

One server reached only by SSH; it serves its programs from a key file of its
own and holds nothing else.

**Why this setup.** The server holds only the vaults you give it, in a key file
sealed to its own device key, behind the system install; it unlocks unattended
without a master password and asks you at your desktop for programs it does not
know.

**Effort:** low. **What you need:**

- SSH to the server and sudo there
- Your desktop with the manager app, to pair it and choose its vaults

| Choice | Taken | What it means |
| --- | --- | --- |
| Setup | No tsm server (`none`) | Vaults in a GitHub repository or a folder, reached directly by every device; no server of your own. |
| Reach | The vault store directly (`direct`) | Devices read and write the GitHub repository or folder themselves. |
| Storage | A GitHub repository (`github`) | Encrypted vault files in a private repository. |
| Backups | Copies and history (`B0`) | Every device's copy and the repository's history; for vaults without a server. |
| Owner key | No owner (`none`) | Without a server there is no owner key; the vaults' keys are yours. |
| Enrollment | Pairing over SSH (`E1`) | tsm pair --server on the machine. |
| Enrollment | Files over SSH (`E2`) | An enrollment request file out, the sealed key file back. |
| Delivery | The service on the machine (`host`) | Programs ask the local service; tsm run and the client libraries. |
| Delivery | Environment profiles (tsm env) (`env-profile`) | A program started with several secrets by tsm env and a profile entry in a vault: the variables, their references and deliveries in one entry shared by every machine and overlaid per environment, one approval for the whole run, each value delivered as the profile decided (env, a file or a pipe). Against tsm run --map / --env-file, whose list lives on each machine and is approved per command line: a changed profile asks again, so change it while an approver can answer. |

### What a compromise exposes

**The identity keys of its unattended machines** are protected at: system (the
system install); tpm (sealed to the TPM); signature (the macOS keychain item's
code signature).

**A rebuilt binary run by an ordinary user.** Nothing on production: its
identity key is behind the Linux or Windows system install (or the macOS
keychain item), so a rebuilt binary opens neither its device settings nor its
key file.

**Root or an administrator.** Every vault that server serves (its memory, its
identity folder, or a replaced binary), and only those: its key file holds
nothing else. Prefer a read-only server with its own token, which cannot write.

### Recommendations

- Pair it as a read-only server with its own fine-grained token.
- Pin its grants to the systemd unit its program runs in.
- Start each program with tsm env and a profile entry kept in a served vault,
  not a tsm run --map list in the unit: the variables and their deliveries live
  in the vault, overlaid per environment; a changed profile asks again, so
  change it while an approver can answer.

### Your values

The steps and files below write each value as `{{id}}`; the setup assistant
fills them in.

| Value | What it is | Example |
| --- | --- | --- |
| `host` | The server's name | `web1` |
| `profile` | The environment profile the program runs with | `web/app@env=prod` |
| `user` | The user the program runs as | `app` |

### Steps

**1. Install the service** (On the server). sudo tsm install --system on the
server.

```bash
sudo tsm install --system
```

*Check:* tsm status names the system install and the identity key's protection
(system or tpm).

```bash
tsm status
```

*When it fails:* tsm doctor names what is missing (the group, the TPM's access,
core dumps on).

**2. Pair it** (On the server; the app does it: its pairing screen). tsm pair
--server over SSH; choose the vaults it serves on your desktop.

```bash
tsm pair --server <address:port of the pairing window> <code> --device {{host}}
tsm start --unlock
```

*Check:* Pairing › Paired devices names {{host}} as a server with its vaults,
and tsm status shows them served.

```bash
tsm status
```

*When it fails:* The pairing refuses without the system install on Linux; a key
file not yet written waits (tsm status: waiting for the key file) until you
choose its vaults on the desktop.

**3. Choose its security profile** (On your desktop; the app does it: its
pairing screen). Production serves every vault with every check; a development
profile only development vaults, with the checks they relax.

```bash
tsm devices profile {{host}} {{securityProfile}}
```

*Check:* tsm status on {{host}} names the profile {{securityProfile}}.

```bash
tsm status
```

*When it fails:* A development profile asks for the master password again; a
server's vaults of another kind leave its key file.

### Configuration files

Filled with your values by the setup assistant; a `<...>` says where a secret
comes from, never the secret.

`tsm-app.service`:

```ini
[Unit]
Description=The application, its secrets from Tom Secrets Manager
After=network-online.target

[Service]
User={{user}}
ExecStart=/usr/local/bin/tsm env {{profile}} -- /srv/app/run
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

**Specified in** protocol.md sections 5.9, 6.10, 6.11, 6.14; how it is kept
running and updated: [operations](operations.md#an-almost-isolated-server).

<!-- /scenario-generated -->

<!-- scenario-generated: scenario isolated-server-cvm -->

## A server on a confidential VM

One server in server mode on a confidential VM (AMD SEV-SNP, Intel TDX; on Azure
under its paravisor, the image measured in the vTPM's PCRs): its slot key is
nowhere on the VM; an approver releases it at each start only to the attested
launch measurement and service version its approvers expect.

**Why this setup.** The hypervisor and a copied disk get no key: the slot key is
released only to the VM's attested launch measurement, and kept in memory alone.
Root inside the VM still reads what the service holds.

**Effort:** high. **What you need:**

- A confidential VM (SEV-SNP or TDX) on Google Cloud, Azure or AWS
- A signed release statement of the VM's image
- An approver reachable over the approval link (or the tsm server releasing it)

| Choice | Taken | What it means |
| --- | --- | --- |
| Setup | No tsm server (`none`) | Vaults in a GitHub repository or a folder, reached directly by every device; no server of your own. |
| Reach | The vault store directly (`direct`) | Devices read and write the GitHub repository or folder themselves. |
| Storage | A GitHub repository (`github`) | Encrypted vault files in a private repository. |
| Backups | Copies and history (`B0`) | Every device's copy and the repository's history; for vaults without a server. |
| Owner key | No owner (`none`) | Without a server there is no owner key; the vaults' keys are yours. |
| Enrollment | Pairing over SSH (`E1`) | tsm pair --server on the machine. |
| Delivery | The service on the machine (`host`) | Programs ask the local service; tsm run and the client libraries. |
| Delivery | Environment profiles (tsm env) (`env-profile`) | A program started with several secrets by tsm env and a profile entry in a vault: the variables, their references and deliveries in one entry shared by every machine and overlaid per environment, one approval for the whole run, each value delivered as the profile decided (env, a file or a pipe). Against tsm run --map / --env-file, whose list lives on each machine and is approved per command line: a changed profile asks again, so change it while an approver can answer. |

### What a compromise exposes

**The identity keys of its unattended machines** are protected at: confidential
(a confidential VM).

**A rebuilt binary run by an ordinary user.** Nothing on production: its
identity key is behind the system install, and its slot key is nowhere at rest.

**Root or an administrator.** Root inside the VM reads every vault it serves,
from its memory. The cloud's hypervisor and its operators read nothing; a copy
of its disk holds no slot key and gets none from an approver, unless started in
a confidential VM of the same image (set host data to tell them apart).

### Recommendations

- Require the host data your launcher sets (--host-data) where the cloud lets
  you choose it.
- Keep an approver online at the server's starts (a desktop, or one reachable
  through the relay).
- Sign each image's measurement with a release key kept in the pipeline.
- Start each program with tsm env and a profile entry kept in a served vault,
  not a tsm run --map list in the unit: the variables and their deliveries live
  in the vault, overlaid per environment; a changed profile asks again, so
  change it while an approver can answer.

### Your values

The steps and files below write each value as `{{id}}`; the setup assistant
fills them in.

| Value | What it is | Example |
| --- | --- | --- |
| `host` | The VM's name | `cvm1` |
| `link` | The approval link's address and port | `10.0.0.7:47920` |
| `group` | The Azure resource group (Azure only) | `tsm` |

### Steps

**1. Install and pair** (On the server; the app does it: its pairing screen).
sudo tsm install --system on the VM, then tsm pair --server --link ADDRESS:PORT.

```bash
sudo tsm install --system
tsm pair --server <address:port of the pairing window> <code> --device {{host}} --link {{link}}
```

*Check:* Pairing › Paired devices names {{host}} as a server.

*When it fails:* The VM's approval link must be reachable from the approver at
{{link}}.

**2. Expect the image** (On an administrator's machine). tsm release sign
--cvm-measurement STATE (on Azure the vTPM's PCRs, pcr4:HEX pcr7:HEX ..., with
--platform azure-snp or azure-tdx), then tsm server confidential HOST --platform
sev-snp|tdx|azure-snp|azure-tdx --release STATEMENT on an approver.

```bash
tsm release sign --key <release key file> --cvm-measurement <launch measurement> --version <version>
tsm server confidential {{host}} --platform sev-snp --release <statement>
```

*Check:* tsm server confidential {{host}} names the expected measurement and
version.

*When it fails:* The measurement must be the image's launch measurement as the
platform reports it; a release statement of another image is refused.

**3. Escrow the slot key** (On an administrator's machine). tsm server
confidential HOST --escrow; the server keeps its slot key in memory only from
then on.

```bash
tsm server confidential {{host}} --escrow
```

*Check:* tsm server confidential {{host}} names the slot key escrowed.

*When it fails:* Escrow needs the server paired and its expectation written
first.

**4. Start it** (On the server). tsm start --unlock waits for an approver; tsm
status shows identity protection confidential.

```bash
tsm start --unlock
```

*Check:* tsm status shows the identity protection confidential.

```bash
tsm status
```

*When it fails:* release_refused names the reason (measurement, debug, tcb,
revoked, collateral); the approver's audit records it.

**5. Choose its security profile** (On your desktop; the app does it: its
pairing screen). Production serves every vault with every check; a development
profile only development vaults, with the checks they relax.

```bash
tsm devices profile {{host}} {{securityProfile}}
```

*Check:* tsm status on {{host}} names the profile {{securityProfile}}.

```bash
tsm status
```

*When it fails:* A development profile asks for the master password again; a
server's vaults of another kind leave its key file.

### Configuration files

Filled with your values by the setup assistant; a `<...>` says where a secret
comes from, never the secret.

`gcloud-cvm.sh` (Google Cloud):

```bash
gcloud compute instances create {{host}} --machine-type n2d-standard-2 \
  --confidential-compute-type SEV_SNP --min-cpu-platform "AMD Milan" \
  --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud
```

`azure-cvm.sh` (Azure):

```bash
az vm create --name {{host}} --resource-group {{group}} --size Standard_DC2as_v5 \
  --image Canonical:ubuntu-24_04-lts:cvm:latest \
  --security-type ConfidentialVM --os-disk-security-encryption-type VMGuestStateOnly \
  --enable-vtpm true --enable-secure-boot true
```

`aws-cvm.sh` (AWS):

```bash
aws ec2 run-instances --instance-type m6a.large --image-id <an Ubuntu 24.04 AMI id> \
  --cpu-options AmdSevSnp=enabled \
  --tag-specifications 'ResourceType=instance,Tags=[{Key=Name,Value={{host}}}]'
```

**Specified in** protocol.md sections 5.9, 6.10, 6.11, 6.31; how it is kept
running and updated: [operations](operations.md#a-server-on-a-confidential-vm).

<!-- /scenario-generated -->
