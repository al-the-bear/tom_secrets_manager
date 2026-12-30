# Personal and fleet

One person with a few machines: desktops and laptops, a phone, perhaps a
server or two at home. The vaults live in a private GitHub repository (or
a folder), every device fetches and writes them directly, and devices
join by pairing with a device that already has them. There is no server
of your own to run. [How to choose](index.md) compares this with the
other setups.

## How the devices find each other

The first device creates the primary vault in the First run and keeps its
key file and outer key in the system keychain. Every further device is
set up by pairing: the device that has the vaults opens a pairing window,
the new device types its code (or scans its QR code on a phone), and a
SPAKE2 exchange with ML-KEM-768 inside hands over the vaults' keys, the
configuration and each side's public keys. The pairing runs over the LAN,
the VPN, a relay server or magic-wormhole; the [flows](../flows.md)
describe each route.

Once paired, a desktop keeps an approval link to the servers it approves
for: a server that is asked for a secret it has no grant for asks your
desktop, and you answer at its prompt.

## Several realms on one device

A device may hold several primary vaults side by side, each a realm: your
own, a family's on its server, a company's. Each realm has its own vaults,
grants, approvals and audit, and unlocks on its own; a reference names
its realm with a prefix (`work:github/Token`). Pairing into a realm, an
invitation to a server's realm, and leaving a realm are in the app's
[user guide](https://github.com/al-the-bear/tom_app_secrets_manager/blob/main/tom_secrets_app/doc/user_guide.md).

<!-- scenario-generated: scenario personal-fleet -->

## Your own devices on GitHub

Your desktops, phones and servers share one primary vault in a private GitHub
repository; no server of your own.

**Why this setup.** No server to run or keep up: every device reaches the vaults
in your repository itself, unlocks them with the master password and gets
further devices only by pairing, so nothing secret is ever copied.

**Effort:** low. **What you need:**

- A GitHub account with a private repository for the vaults
- The manager app on each desktop and phone

| Choice | Taken | What it means |
| --- | --- | --- |
| Setup | No tsm server (`none`) | Vaults in a GitHub repository or a folder, reached directly by every device; no server of your own. |
| Reach | The vault store directly (`direct`) | Devices read and write the GitHub repository or folder themselves. |
| Storage | A GitHub repository (`github`) | Encrypted vault files in a private repository. |
| Storage | A folder (`file`) | Encrypted vault files in a folder (a synced or network folder). |
| Backups | Copies and history (`B0`) | Every device's copy and the repository's history; for vaults without a server. |
| Owner key | No owner (`none`) | Without a server there is no owner key; the vaults' keys are yours. |
| Enrollment | Pairing devices (`pairing`) | People's desktops and phones pair with a device that has the vaults. |
| Delivery | The apps (`apps`) | The desktop and phone apps, browser extension and autofill. |
| Delivery | The service on the machine (`host`) | Programs ask the local service; tsm run and the client libraries. |
| Delivery | Environment profiles (tsm env) (`env-profile`) | A program started with several secrets by tsm env and a profile entry in a vault: the variables, their references and deliveries in one entry shared by every machine and overlaid per environment, one approval for the whole run, each value delivered as the profile decided (env, a file or a pipe). Against tsm run --map / --env-file, whose list lives on each machine and is approved per command line: a changed profile asks again, so change it while an approver can answer. |

### What a compromise exposes

**The identity keys of its unattended machines** are protected at: system (the
system install); tpm (sealed to the TPM); signature (the macOS keychain item's
code signature).

**A rebuilt binary run by an ordinary user.** Nothing on a production server:
its identity key is behind the system install or the macOS keychain item (a
person who answers the keychain prompt with Allow hands it over). A desktop
opens its primary only with the master password.

**Root or an administrator.** On a server, every vault that server serves (its
memory, its identity folder, or a replaced binary), and only those: its key file
holds nothing else. On a desktop, what the unlocked session holds, the primary
included.

### Recommendations

- Keep the emergency sheet printed; it is the only recovery.
- Make every further device by pairing, never by copying keys.
- Start a program that needs several secrets on your machine with tsm env and a
  profile entry (tsm env dev/app@env=dev -- ./run): every machine of yours runs
  it with the same variables, and its secrets go by file or pipe where they are
  sensitive.

### Your values

The steps and files below write each value as `{{id}}`; the setup assistant
fills them in.

| Value | What it is | Example |
| --- | --- | --- |
| `owner` | GitHub account or organisation | `your-github-user` |
| `repository` | The private repository of the vaults | `tom_vault` |
| `device` | The name of a device to pair | `laptop` |

### Steps

**1. Create the primary** (On your desktop; the app does it: its firstRun
screen). Run the First run on your first desktop and choose GitHub.

*Check:* The Status screen lists the primary as fetched now, and tsm status
shows it unlocked.

```bash
tsm status
```

*When it fails:* GitHub refused the token: make a fine-grained token for
{{owner}}/{{repository}} with Contents read and write (the First run's GitHub
page opens GitHub's page filled in) and try again.

**2. Print the emergency sheet** (On your desktop; the app does it: its keys
screen). The First run offers it; it holds the key file and the repository key
as QR codes, and a line for the master password you write by hand.

*Check:* The sheet lists the primary with its key file's QR code and key id.

*When it fails:* Keys › the primary › Emergency sheet makes it again at any
time.

**3. Pair the other devices** (On your desktop; the app does it: its pairing
screen). Open Pairing on the first desktop and pair each device by its code.

```bash
tsm pair <address:port of the pairing window> <code> --device {{device}}
```

*Check:* Pairing › Paired devices lists {{device}}; on it, tsm status shows the
primary unlocked.

```bash
tsm status
```

*When it fails:* Nothing answers: both devices on the same LAN or VPN, the
window still open (ten minutes); else pair through a relay (Also through a
relay, tsm pair --relay).

### Configuration files

Filled with your values by the setup assistant; a `<...>` says where a secret
comes from, never the secret.

`bootstrap.yaml`:

```yaml
primary: github:{{owner}}/{{repository}}/primary.kdbx
```

**Specified in** protocol.md sections 5.9, 6.4, 9.8; how it is kept running and
updated: [operations](operations.md#your-own-devices-on-github).

<!-- /scenario-generated -->
