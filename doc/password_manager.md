# Tom Secrets Manager as your password manager

*Your logins, passkeys and one-time codes in KeePass files that you own,
kept in a private GitHub repository, in a folder or on a tsm server of
your family or company, filled in the browser, on the phone and in the
operating system's own dialogs, with post-quantum protection between your
devices. This article follows one person from the first start to the
daily use, describes every way to add a device, to keep several accounts
in one app, to join a server by invitation and to answer what asks for a
secret, and names the security feature at work in each step.*

## Why another password manager

A commercial password manager keeps your vault in its own cloud, in its
own format, behind its own account. Tom Secrets Manager keeps it in files
you own: KDBX files, the format of KeePass, in a private GitHub repository
of yours or in a folder on your disk. Any KeePass app can still open
them. GitHub stores the encrypted files and keeps their history; there is
no server of the product's own that holds your data. A family or a
company that wants a server of its own runs a **tsm server**: it keeps
the same encrypted files for its members and never holds a key that
opens them.

The same files can also hold the API keys and tokens of your programs,
which the [article on developer and server secrets](server_secrets.md)
describes. This article is about the person: the logins, passkeys, notes,
one-time codes and keys you use every day.

## The pieces you use

This diagram shows the ways you reach your vaults, the one service on
each computer that holds them, and where the vaults live.

![The ways you reach your vaults](images/diagrams/password_manager/1-pieces.svg)

<!-- diagram 1-pieces
```mermaid
flowchart LR
  you(["You"]):::person
  subgraph desk["Your computer"]
    app("Desktop app"):::program
    ext["Browser extension"]:::client
    os["OS autofill and<br/&gt;passkey dialogs"]:::client
    svc("Secrets service"):::program
  end
  subgraph phone["Your phone"]
    mob("Mobile app<br/&gt;with its own engine"):::program
  end
  subgraph gh["GitHub, a folder or a tsm server"]
    repo[("Your vaults:<br/&gt;encrypted KDBX files")]:::vault
  end
  you --&gt; app
  you --&gt; ext
  you --&gt; os
  you --&gt; mob
  app -- admin endpoint --&gt; svc
  ext -- browser host --&gt; svc
  os -- provider --&gt; svc
  svc -- fetch, save --&gt; repo
  mob -- fetch, save --&gt; repo
  class desk zoneDevice
  class phone zoneDevice
  class gh zoneRemote
```
-->

On a computer, a **secrets service** runs in the background and holds the
unlocked vaults in memory. Everything else asks it: the **desktop app**,
where you browse and edit; the **browser extension**, which fills web
pages; the operating system's own **autofill and passkey dialogs**. On a
phone, which runs no background service, the **mobile app** carries the
same engine inside itself. The vaults live in a GitHub repository, in a
folder on your disk or on a tsm server ([below](#where-your-vaults-live));
the pieces on your devices are the same for each.

**Security at this step.**

- The vaults are encrypted before they leave the device. GitHub sees only
  encrypted files, their names, sizes and times.
- The service's endpoints are the user's alone: another account on the
  computer cannot connect.
- The app checks which process answers before it sends anything. The
  service then proves itself with its own identity key (ML-DSA-65 with
  Ed25519), shown as eight words that you compare once, as SSH compares
  a host key.

## The first start

This diagram shows what the First run wizard sets up.

![What the first start sets up](images/diagrams/password_manager/2-first-run.svg)

<!-- diagram 2-first-run
```mermaid
flowchart LR
  you(["You"]):::person
  wiz("First run wizard"):::program
  subgraph keys["The keys"]
    pw{{"Master password:<br/&gt;in your head only"}}:::key
    kf{{"Key file<br/&gt;optional"}}:::key
    rk{{"Repository key<br/&gt;optional"}}:::key
  end
  subgraph kept["Kept for the unlock and for emergencies"]
    kc["OS keychain"]:::file
    sheet["Emergency sheet"]:::file
  end
  prim[("Primary vault")]:::vault
  repo["Private GitHub<br/&gt;repository"]:::external
  svc("Secrets service"):::program
  you --&gt; wiz
  wiz -- creates --&gt; keys
  keys -. "Argon2id, key file,<br/&gt;outer encryption" .-&gt; prim
  prim -- one commit --&gt; repo
  keys -- "key file,<br/&gt;repository key" --&gt; kept
  kc -- at the unlock --&gt; svc
```
-->

The wizard creates your **primary vault**: the one vault you unlock, which
lists every other vault with its keys. You choose where it lives (a new or
an existing private GitHub repository, or a file) and a **master
password**. It can generate a **key file**, which adds to the master
password, and a **repository key** for the outer encryption around the
file on GitHub; both are recommended. It keeps them in the operating
system's keychain, where the service takes them at each unlock, and offers
the **emergency sheet**:
a printout with every key as a QR code and a blank line for the master
password, which you write by hand.

Not sure which setup fits you? Help › **"Set up Tom Secrets Manager…"**
opens the **setup assistant**, which the wizard's last page offers too.
It asks one question at a time (what you keep secrets for, where the
vaults live), recommends a setup with its alternatives, and lists the
steps with the device that runs each, opening the app's own screen where
the app does the step. It needs no network and keeps nothing secret. The
[scenarios](scenarios/index.md) describe the same setups in full.

## Where your vaults live

Each vault lives on one **backend**, and a vault's place is shown on the
Keys screen. You choose it when you make the vault ("New vault…" beside
the primary), and you can move it later.

| Backend | Who can read what | Without a network |
| --- | --- | --- |
| A GitHub repository | GitHub sees encrypted files, their names, sizes and times; each device reaches the repository with its own token | the copy held in memory is served; a change waits in memory until GitHub answers |
| A file on this computer | nobody but this computer's user; the file stays on its disk | always there; only this computer reaches it |
| A tsm server | the server sees encrypted files and which device fetched or wrote what, never the content | as for GitHub; a mirror on GitHub keeps the vault readable while the server is down |

**A GitHub repository** is the default: private, yours, with the
encrypted files' history, which a workflow cuts at the retention you
chose. Each device has a fine-grained token for that repository alone, or
signs in with the product's GitHub App, so you revoke one device's access
without touching the others.

**A file on this computer** suits a vault that only this computer uses:
nothing travels over the network. Your other devices reach the vaults
that live in GitHub or on a tsm server.

**A tsm server** is run by someone you trust for it: you, your family's
administrator or your company. Its owner admits you by an invitation
(below), and the server then keeps your realm either in its own storage
or in a GitHub repository it reaches with a token of its own. What it
adds:

- **Each device's access.** The server serves a vault only to the
  devices on its device list, which your own devices sign. Take a device
  off and the server refuses it at once.
- **An audit you receive.** Every read, write and refusal is recorded
  with the device, the vault, the time and the address. Your admin
  devices receive the records, signed by the server, and check them;
  Clients › Audit log shows them, and Clients › Alerts what looks
  unusual.
- **Changes pushed at once.** Another device's save reaches yours within
  a second, without waiting for the next refresh.
- **A mirror on GitHub.** The Keys screen's "Mirror on GitHub…" has
  every save pushed to a repository as well, newest version only. While
  the server cannot be reached, the vault is read from the mirror,
  read-only; "Restore the server from the mirror" puts it back on the
  same server or on another one.

**Moving a vault.** A further vault's menu in the tree has **"Move to
another backend…"**: to a GitHub repository, a file on this computer or a
realm on a tsm server, in any direction. The service writes the vault at
the new place first, then the primary names it; your other devices follow
at their next sync. The vault keeps its keys, and the old copy stays
until you choose "Remove the old copy". A shared vault takes its
recipients file and its inbox along. The primary itself is not moved this
way. A realm whose vaults are in GitHub repositories can also be served
by a tsm server without copying anything: "Serve through a tsm server…"
in the realm's menu, described in the
[app's user guide](https://github.com/al-the-bear/tom_app_secrets_manager/blob/main/tom_secrets_app/doc/user_guide.md#realms).

**Security at this step.**

- On every backend the vault is encrypted on your device; no backend
  ever holds its keys or your master password.
- A tsm server's identity key is pinned once you compared its eight
  words; a server whose key changes gets no request at all.
- A tsm server **cannot forge or roll back** a write: every write is
  signed by one of your listed devices and must carry a higher version
  than the last. Showing two devices different versions is **detected**:
  the server logs every version in an append-only log whose heads it
  signs, and your devices check it at every fetch and compare what they
  saw.
- The mirror is served only while the server is down, only when it is
  newer than what your device checked last, and never written back.

**Security at this step.**

- **Argon2id** turns the master password into the vault's key with 64 MiB
  of memory and 4 passes, so every guess costs an attacker real work.
  Every open checks a vault's key derivation first and refuses one below
  19 MiB and 2 passes, so nobody who can write the repository can weaken
  it.
- The **key file** means a guessed password alone opens nothing.
- The **outer encryption** wraps the KDBX file once more: GitHub sees an
  encrypted blob, not even a KDBX header.
- The keychain item trusts the service alone. On macOS another program
  gets the system's prompt before it reads it.
- The data directory is made the user's alone (0700 on macOS and Linux,
  the user-only access list on Windows).
- The **GitHub access** is a fine-grained token for that one repository,
  or a sign-in with the product's GitHub App, whose token lasts eight
  hours and is renewed by the service.

## Unlocking, every day

This diagram shows the first unlock of the day and a quick unlock after an
idle lock.

![Unlocking with the password, then with a PIN](images/diagrams/password_manager/3-unlock.svg)

<!-- diagram 3-unlock
```mermaid
sequenceDiagram
  participant Y as You
  participant A as Desktop app
  participant S as Secrets service
  participant G as GitHub
  Y-&gt;&gt;A: master password
  A-&gt;&gt;S: unlock (sealed for this connection)
  S-&gt;&gt;G: fetch the primary and the vaults
  G--&gt;&gt;S: encrypted files
  Note over S: open them in memory,<br/&gt;seal the primary's keys under your PIN
  S--&gt;&gt;A: unlocked
  Note over S: idle for 30 minutes: locked
  Y-&gt;&gt;A: PIN or Touch ID
  A-&gt;&gt;S: quick unlock
  S-&gt;&gt;G: fetch again
  S--&gt;&gt;A: unlocked
```
-->

You type the master password once. The service fetches the vaults, opens
them in memory and keeps the primary's keys sealed under a **PIN** of your
choice (six characters or more) and a token the app keeps behind **Touch
ID** or **Windows Hello**. After an idle or screen lock, the PIN or the
fingerprint unlocks again; the vaults are fetched anew.

**Security at this step.**

- The master password is never stored anywhere. The app hands it to the
  service sealed under a key of that one connection.
- The vaults are in **memory only** by default: a lock drops them, and a
  stolen laptop holds no copy. The offline cache, which keeps encrypted
  copies on the disk, is a setting and off by default.
- The PIN's sealed keys exist only in the running service's memory, under
  Argon2id with a secret that is never written. Five wrong PINs, "Lock
  completely", a restart or seven days after the last master-password
  unlock end them.
- The **lock modes**: after an idle time (30 minutes by default), at the
  screen lock as well, or by hand only. A hard maximum unlocked time can
  be set on top.
- On macOS and Windows the app's window is excluded from screen capture.

## Moving in

This diagram shows an import from another password manager.

![Importing from another password manager](images/diagrams/password_manager/4-import.svg)

<!-- diagram 4-import
```mermaid
flowchart LR
  old["Export file:<br/&gt;1Password, Enpass,<br/&gt;Bitwarden, a browser"]:::file
  imp("Import screen"):::program
  prev["Preview:<br/&gt;vaults, groups, types"]:::step
  vault[("Your vaults")]:::vault
  del["Delete the export"]:::step
  old --&gt; imp
  imp --&gt; prev
  prev -- you confirm --&gt; vault
  imp -- offered --&gt; del
```
-->

The Import screen reads 1Password's 1PUX and CSV, Enpass's CSV,
Bitwarden's JSON (plain or password-protected), the browsers' CSV
exports and other KDBX files. You map what it found into new or existing
vaults, check the preview, and import. Logins, cards, identities, notes,
SSH keys and one-time-code secrets arrive as typed entries. Export works
the other way: a vault or group as KDBX under a new password, as CSV or as
Bitwarden JSON.

**Security at this step.**

- The export is read in memory. Afterwards the app offers to delete the
  file, which holds every password in the clear.
- A password-protected Bitwarden export is decrypted with its own key
  derivation; an account-restricted one is refused.
- Every export in CSV or JSON warns that it is plain text.

## Signing in on a website

This diagram shows a login filled by the browser extension.

![Filling a login in the browser](images/diagrams/password_manager/5-browser-fill.svg)

<!-- diagram 5-browser-fill
```mermaid
sequenceDiagram
  participant Y as You
  participant P as Web page
  participant E as Extension
  participant H as Browser host
  participant S as Secrets service
  Y-&gt;&gt;E: click the shield or Ctrl+Shift+L
  E-&gt;&gt;H: match (the frame's address<br/&gt;as the browser reports it)
  H-&gt;&gt;S: match
  Note over S: measure the host, the browser<br/&gt;and the extension, check the grant
  S--&gt;&gt;H: names of the matching logins
  H--&gt;&gt;E: names, never a value
  E--&gt;&gt;Y: the list, in the extension's own page
  Y-&gt;&gt;E: pick one
  E-&gt;&gt;H: fill this entry
  H-&gt;&gt;S: get it
  S--&gt;&gt;H: user name, password, code
  H--&gt;&gt;E: the values
  E-&gt;&gt;P: fill that one frame
```
-->

A small shield appears in the login fields. A click on it, the shortcut
Ctrl+Shift+L (Command+Shift+L on a Mac), the context menu or the toolbar
button opens the page's logins. You pick one, and the extension fills the
user name, the password and, when the form asks for one, the one-time
code. Nothing is filled by itself. The first time a browser asks, the app
asks you to approve that browser; "Always in this browser" remembers it.

**Security at this step.**

- The site is the address **the browser reports** for the frame, never
  what the page says about itself. URL matching uses the Public Suffix
  List, so `example.co.uk` never matches another `co.uk` site.
- The list is drawn in the extension's own page inside a **closed shadow
  root**, where the page's scripts cannot read it. The page gets only
  the values of the login you picked, and only into that one frame.
- A page **cannot trick your click** onto the shield, the list or the save
  bar by hiding, fading, covering or moving them: a click counts only when
  what you clicked is shown as it should be, uncovered and not just moved,
  and a login goes only into fields you can see.
- The **browser host** is a separate program that the browser starts. The
  service measures it, the browser above it and the extension that
  started it. A release admits only the published extensions; a browser
  under remote control (DevTools, Marionette, automation flags) is
  refused.
- A **browser grant** names the browser and the extension, so one
  extension's approval never covers another in the same browser. It
  covers all your personal and shared logins by default, the widest
  answer the app offers, since a browser asks for many sites; choose
  "These logins" or "Their vaults" for a browser you trust less.
- **System vaults**, the ones meant for programs, never reach a browser.

## Saving a new login

This diagram shows a new login offered for saving.

![Saving a new login as a proposal](images/diagrams/password_manager/6-proposal.svg)

<!-- diagram 6-proposal
```mermaid
flowchart LR
  form["You sign in<br/&gt;with a new login"]:::step
  ext["Extension:<br/&gt;Save in Tom Secrets Manager?"]:::client
  chk{"Known<br/&gt;already?"}:::decision
  prop["Proposal"]:::file
  app("Desktop app:<br/&gt;Proposals screen"):::program
  vault[("A vault you choose")]:::vault
  form --&gt; ext
  ext -- check, no value back --&gt; chk
  chk -- no --&gt; prop
  prop --&gt; app
  app -- save or update --&gt; vault
```
-->

When you sign in with a login the vaults do not hold, or change a
password, the extension asks whether to save it. Save sends it to the app
as a **proposal**; the Proposals screen lets you save it as a new login,
update the one you had (the old password goes to its history) or drop it.
At a new-password field the shield suggests a generated password.

**Security at this step.**

- The check whether a login is known compares inside the service and
  answers yes or no, never a stored value.
- The extension holds the new password only until you answer, the tab
  closes or two minutes pass.
- Proposals live in the app's memory; a lock forgets them. Nothing is
  written to a vault until you decide.

## Passkeys

This diagram shows a sign-in with a passkey kept in your vault.

![Signing in with a passkey](images/diagrams/password_manager/7-passkey.svg)

<!-- diagram 7-passkey
```mermaid
sequenceDiagram
  participant P as Web page
  participant B as Browser or OS dialog
  participant S as Secrets service
  P-&gt;&gt;B: navigator.credentials.get
  B-&gt;&gt;S: the site's passkeys
  Note over S: the site checked against<br/&gt;the passkey's relying party
  S--&gt;&gt;B: names and credential ids
  B-&gt;&gt;S: sign with this one
  Note over S: the private key stays here
  S--&gt;&gt;B: the signature
  B--&gt;&gt;P: the assertion
```
-->

Passkeys are kept in the login of their site, in the fields KeePassXC
uses, so they are synced and backed up like everything else. The browser
extension answers a site's passkey requests; on macOS the AutoFill
provider does, on Android the mobile app, and on Windows 11 a passkey
plugin answers Windows' own dialog in any browser or app.

**Security at this step.**

- The private key **never leaves** the service (on the Mac, the AutoFill
  snapshot sealed under a key behind Touch ID). The browser, the
  extension and the plugin get signatures only.
- The site is checked against the passkey's relying party before
  anything is listed.
- A new passkey is saved into the site's login only after you confirm
  it in the app.

## One-time codes, auto-type and quick access

The entry editor shows the current one-time code. It takes the secret as
an `otpauth://` link, as base32 or hex, from Google Authenticator's export,
or from a QR code read from an image, the clipboard or a screen capture.

**Auto-type** types a login into any window: the quick-access popup
(Ctrl+Shift+Space, Command+Shift+Space on a Mac) finds an entry, Enter
copies the password, and Alt+Enter types it. A second hotkey types the
entry associated with the active window.

**Security at this step.**

- Auto-type is bound to the **window and process** it matched. Another
  window taking the focus stops it, and so does macOS's secure input.
- A copied password is cleared from the clipboard after 30 seconds. On
  Windows it is kept out of the clipboard history and the cloud
  clipboard.
- The QR code of a screen capture is decoded in memory and never saved.

## Answering what asks for a secret

Whatever reads a secret through the service asks you first, once: a
browser, git or Docker through their credential helpers, ssh through the
agent, Windows' passkey dialog, and the programs and scripts of the
[developer article](server_secrets.md#approvals-every-case). The
prompt comes on top of the desktop app, or as a notification while its
window is closed.

This diagram shows the ways a request reaches you.

![The ways a request reaches you](images/diagrams/password_manager/12-approvals.svg)

<!-- diagram 12-approvals
```mermaid
flowchart LR
  req["A program, a browser,<br/&gt;git, ssh"]:::client
  here("The app on<br/&gt;this computer"):::program
  link("Your desktop's app,<br/&gt;over the approval link"):::program
  code["An approval code,<br/&gt;turned into a token"]:::key
  watch["The watch: requests<br/&gt;published in the vault"]:::file
  req -- on this computer --&gt; here
  req -- on a paired server --&gt; link
  req -. nobody within reach .-&gt; code
  req -. a server's start .-&gt; watch
```
-->

- **On this computer:** the app attached to its service shows the prompt.
- **On a paired server:** while your desktop is unlocked, the prompt
  comes over the encrypted **approval link** and you answer it there.
- **Nobody within reach:** the request shows a ten-character **approval
  code**; on a trusted device the app's Clients › Approval code turns it
  into a token, typed on the waiting machine (`tsm approve`).
- **A server starting many programs:** it publishes its waiting requests
  beside the primary vault, and Clients › Waiting on a server (the switch
  "Watch my servers") lists and answers them.

The prompt shows who asks as the service measured it (the program and its
hash, or the browser and the extension), the secret and the machine. The
answers are "Once" (or "This time"), "Always", "Always, confirm each
use" (a one-click confirmation at every later use), "Always for this
folder" for a program, and "Never". A browser's answer covers these
logins, their vaults or all logins; a program's, this secret, its vault
or all. A lasting answer is a **grant**, kept in the primary vault.

Clients › Grants lists every grant, with filters by device, program,
secret, decision and use, and revokes, confirms or renews a selection at
once; the app reminds you of grants unused for six months. Clients ›
Audit log shows what each device handed out, and Clients › Alerts what
looked unusual (below).

**Security at this step.**

- The service measures who asks through the operating system and keeps
  the measurement pinned to the connection; a program's claim about its
  name counts for nothing. A program started with an environment that
  runs other code inside it (`LD_PRELOAD`, `PYTHONPATH` and the like) is
  refused.
- A grant counts only when one of your devices signed it with **Ed25519
  and ML-DSA-65**. A grant for a program is pinned to its file by
  default, so a replaced program asks again, and ends after a year
  unused.
- Prompts are rate-limited: three refusals in ten minutes hold a program
  back for ten minutes.
- An approval token is made under a key only the two paired devices
  hold, and is used once.
- `tsm` on the command line answers and gives grants only where you
  switched **command-line approvals** on (Settings, off by default), so a
  program running `tsm` cannot approve itself.

## Adding your other devices

Every further device joins by **pairing** with one you have: a desktop
with the manager app and the primary vault unlocked gives, the new device
receives. On the giving desktop, the Pairing screen's "Pair a device"
opens a **window** and shows a code such as `7-guitar-orbit` (a number and
two words), its QR code and the desktop's address. The window takes the
first device that connects and closes after five minutes. A device can
also be paired into a further realm beside the ones it has, as
[Several accounts in one app](#several-accounts-in-one-app) describes.

This diagram shows the routes a pairing can take.

![The routes of a pairing](images/diagrams/password_manager/11-pair-routes.svg)

<!-- diagram 11-pair-routes
```mermaid
flowchart LR
  give("Your desktop:<br/&gt;Pairing window"):::program
  subgraph lan["Your network"]
    nd("New desktop"):::program
    ph("Phone"):::program
  end
  vpn("A device<br/&gt;over the VPN"):::program
  relay["Relay: relay server,<br/&gt;GitHub repository<br/&gt;or magic-wormhole"]:::external
  far("A device<br/&gt;anywhere"):::program
  give -- the code over mDNS --&gt; nd
  give -- QR code --&gt; ph
  vpn -- address and code typed --&gt; give
  give <-- encrypted frames --&gt; relay <-- encrypted frames --&gt; far
  class lan zoneDevice
```
-->

**A new desktop.** Its First run wizard offers "Pair with another
desktop":

- **On the same network**, type the code alone: the window announces its
  number by mDNS, and the wizard finds it.
- **Over the VPN**, which mDNS does not cross, type the desktop's address
  as well.
- **Anywhere else**, through a relay: on the giving desktop choose one
  under "Also through a relay" before you open the window. The code then
  has three words, and on a relay server a join ticket after its number
  (`7kqfm-guitar-orbit-maple`). The relay is a **relay server** (`tsm:`,
  the product's own, no token needed), one of your **GitHub vault
  repositories** (`github:`; the new device needs its own token for it)
  or a **magic-wormhole server** (`wormhole:`; the public one is run by
  volunteers and not always up).

**A phone.** The mobile app scans the QR code, which carries the
window's addresses, its port, the code and the relay when one is chosen.
Without the camera, type the code on the same network, the address and
the code over the VPN, or the code and the relay; a GitHub relay asks for
the phone's own token.

**A server.** A machine without a screen is paired with `tsm pair` and
runs in server mode: it receives no vault in the pairing and holds only
the vaults you tick on the Pairing screen, which says "This is a
server". The [server article](server_secrets.md#pairing-every-case)
describes it from the server's side.

**What travels.** The vaults you tick with their keys, the shared
configuration, the GitHub tokens and the public keys of both devices.
The new device is recorded in the primary vault, and from then on each
side knows the other's service by its identity key.

**What can go wrong, and what to do.**

- **A wrong code** closes the window: there is one guess per window. Open
  a new one and type the new code.
- **The window expired** after five minutes: open a new one.
- **A relay that cannot host** is named in red on the Pairing screen; the
  window still waits on your network. Choose another relay, or pair on
  the same network.
- **The phone does not find the desktop:** the two are on different
  networks, or the network blocks mDNS; scan the QR code or type the
  address.

**Security at this step.**

- **SPAKE2** turns the short code into a strong key, with an
  **ML-KEM-768** exchange inside, so a recording of the pairing stays
  unreadable even to a future quantum computer.
- The window listens on private addresses only, and burns the code on
  the first connection, right or wrong. A relay sees encrypted frames
  only. Three words make a guess 1 in 16.7 million, and a relay server's
  join ticket keeps strangers from even reaching the window.
- The bundle never carries a private key, the master password, the allow
  list or the audit log.

### Your devices after pairing

The Pairing screen lists every device with its platform, when it was
paired, its keys and its security profile.

- **Revoke** a device you no longer use. Another of your trusted devices
  approves it with a prompt on top (or, with no other, your master
  password), and every vault with a slot per device is written again
  without its slot.
- **"Set its device key…"** gives a device that has none its key for the
  per-device slots. The approving device's prompt shows the key's id;
  compare it with the device's own Status › Device key before you
  approve.
- **"This device was compromised…"** is for a stolen or broken-into
  device: below, under When something goes wrong.

The desktop app can also administer a secrets service on another machine
("Pair with a service…" with the code `tsm remote pair` shows there). It
shows that service's identity as eight words: compare them with what
`tsm status` prints there; "Not the same" forgets the service at once.

## On your phone

This diagram shows a phone set up by pairing with your desktop.

![Setting up the phone by pairing](images/diagrams/password_manager/8-phone.svg)

<!-- diagram 8-phone
```mermaid
sequenceDiagram
  participant D as Desktop app
  participant M as Mobile app
  participant G as GitHub
  D-&gt;&gt;D: open a pairing window,<br/&gt;show a code and its QR code
  M-&gt;&gt;D: scan the QR code, connect
  Note over D,M: SPAKE2 on the code,<br/&gt;with ML-KEM-768 inside
  D--&gt;&gt;M: the bundle: chosen vaults,<br/&gt;their keys, the tokens
  Note over M: keys into the keychain or Keystore
  M-&gt;&gt;G: fetch the vaults at each unlock
  Note over M: in memory only,<br/&gt;Face ID or fingerprint after the first unlock
```
-->

A phone joins by **pairing** with the desktop app, as above: it scans
the QR code, or finds the desktop by the code on the same network, or
goes through a relay. After the first unlock with the master
password, Face ID, Touch ID or the fingerprint opens the app. It refreshes
while open, writes an edit at once and merges what other devices changed.
On Android it is the system's Autofill service and passkey provider.

**Security at this step.**

- The pairing is the one above: one guess per window, post-quantum, no
  private key in the bundle.
- The vaults are fetched at each unlock and held **in memory only**; the
  app locks 30 seconds after it goes to the background.
- On Android the app's screens cannot be captured; on iOS a cover hides
  them when the app leaves the foreground. A copied value goes to the
  local clipboard, marked sensitive, never to other devices.
- Android Autofill fills a web form only from browsers on an allow-list
  and only the focused frame; an app is served only when the site's
  Digital Asset Links name it.

## Several accounts in one app

A **realm** is a primary vault with its own vaults, devices, grants and
master password. One device holds several side by side, as several
accounts in one password manager: your personal vaults, the family's, the
ones of your work. The realm of the primary you set the device up with is
its **default realm**.

**Adding a realm.** On the desktop, the person button under the realms in
the rail opens **"Add a realm"**; on the phone, the button left of the
sync button in the top bar. A realm comes from:

- **a new primary**, or **an existing one** in a GitHub repository or a
  file (desktop), with its master password;
- **a pairing** with a device of that realm: there, open Pairing in the
  realm to give, and type the link of its QR code (or its code and
  address) here;
- **an invitation** of a tsm server (next section);
- **a further realm on a tsm server** where this device is one of its
  client's admins: "On *server* (*client*)" shows the client's policy
  first ("1 of 3 realms used") and makes the realm with an empty primary.

**Switching.** Each realm has an avatar in its colour with its first
letter, and a lock while it is locked: in the rail on the desktop and on
a tablet, behind the top bar's realm button on a phone. Clicking one
works in that realm: the vault browser, search, Health, Keys, Clients,
Pairing and Settings are that realm's.

**Unlocking.** Each realm unlocks with its own master password, PIN,
Touch ID, Face ID, Windows Hello or fingerprint. The Unlock screen names
the realm and lists the others to choose instead. "Lock" locks every
realm.

**All realms.** With more than one realm, the avatar with the loop shows
every unlocked realm at once, each row with its realm's chip: the
entries, searched together, and the health findings; on the desktop also
the keys due, the alerts, grants and audit, and the devices of every
realm, each acted on in its own realm.

**Filling across realms.** The browser extension, Password AutoFill on
macOS, Windows' passkey dialog and Android's Autofill and passkey
provider offer the logins and passkeys of every unlocked realm, whichever
realm you work in. Once more than one realm is unlocked, each names its
realm (a chip after the title in the browser, `Mail · work` in Windows'
list). Locking one realm takes its logins out at once.

**Leaving.** A realm's menu (hold or right-click its avatar on the
desktop, the three dots in the phone's list) has **"Remove from this
device…"**, which deletes its keys and data here and leaves its primary
where it is, and **"Leave this realm…"**, which also asks the realm's
approvers to revoke this device: they confirm it with **"It left: revoke
…"** on their Pairing screen. A phone holds no approver key, so after it
leaves, revoke it on a desktop of that realm. On the desktop the menu
also renames a realm and makes it the default.

**Security at this step.**

- **Nothing crosses realms.** Each realm has its own keys on the device,
  its own grants and its own approvers. A reference is resolved only in
  the realm it names, and a grant counts only in the realm that signed
  it: a program granted a secret of `work` gets nothing of `family`.
- Every grant, revocation and device change is signed over its realm's
  own id, so one copied into another realm's primary does not verify,
  even when one device signed both.
- A device joins each realm by its own pairing or invitation, and a
  revocation in one realm takes it out of that realm only.
- **What is shared** is the device itself: whoever controls it while it
  is unlocked controls every realm open on it, as for one primary.
- A system vault of any realm never fills a browser or a form.

## Joining a family's or company's server

The owner of a tsm server keeps it for its **clients**: a person, a
family, a team, a company, each with its own realms. You join as a
client's first device by an **invitation**.

This diagram shows a client's first device joining by invitation.

![Joining a tsm server by invitation](images/diagrams/password_manager/13-invitation.svg)

<!-- diagram 13-invitation
```mermaid
sequenceDiagram
  participant O as Server's owner
  participant Y as You, in the app
  participant T as tsm server
  O-&gt;&gt;Y: the tsm-invite link (mail, chat)
  O-&gt;&gt;Y: the code and the words (a call)
  Y-&gt;&gt;T: Check the server
  T--&gt;&gt;Y: its identity key
  Note over Y: key checked against the link,<br/&gt;words compared, then the code typed
  Y-&gt;&gt;T: SPAKE2 on link secret and code,<br/&gt;ML-KEM-768 inside
  T--&gt;&gt;Y: signed by its identity key
  Y-&gt;&gt;T: this device's new keys
  Note over T: enrolled as the client's admin,<br/&gt;the first realm made
  Y-&gt;&gt;T: the realm's empty primary,<br/&gt;under your master password
```
-->

**The owner invites.** On the Servers screen (Settings › This app ›
"Servers I own…") the owner chooses "New invitation…" for the client,
where its first realm lives and how many days it is valid (seven by
default). The app hands it over in two steps, never on one screen: first
the **link** (`tsm-invite:https://…`), then, after "Next: the code", the
**code** (eight digits or four words) with the server's eight **words**.
The owner sends the code by another channel than the link: a call, another
messenger, in person.

**You join.** Click the link: the app opens "Add a realm" at the
invitation with the link filled in, once it is unlocked. Or choose "An
invitation of a tsm server" (desktop) or "I have an invitation" (phone)
and paste the link, or scan its QR code on the phone. Then:

1. **"Check the server"**: the app reads the server's identity key,
   checks it against the link and shows its words. Compare them with the
   words the owner gave you.
2. Only after **"The words are the same"** does the app ask for the code.
   You type it; it is never taken from the link or the clipboard.
3. Choose where the first realm lives: as the invitation says, on the
   server, or in a GitHub repository with a fine-grained token for that
   repository alone, which the server checks and keeps. "Make a token on
   GitHub…" opens GitHub's page for it.
4. Set the realm's master password. The realm is made, its primary
   written, and the realm unlocked; its emergency sheet is offered at
   once.

A wrong code says how many tries are left. An invitation that expired,
was used, was revoked or was burnt by five wrong codes says so: ask the
owner for a new one. The device that redeemed the invitation is the
client's **admin**: it makes further realms on the server within the
client's policy and adds your other devices.

**Security at this step.**

- **The words come first.** The server's identity key is checked against
  the link before anything is sent, and you compare its words before you
  type the code. A server that is not the one in the link gets nothing,
  and it cannot sign the handshake under the link's key.
- **Link and code together.** SPAKE2 over the link's secret and the code,
  with ML-KEM-768 inside, makes the key: the link alone fails, five wrong
  codes burn the invitation, and the code alone lacks the link's 128-bit
  secret. A recording stays unreadable even to a future quantum computer.
- The server keeps neither the link secret nor the code, serves one
  invitation once, and limits the tries per address. If someone used a
  copied link and code first, the owner sees which device it admitted and
  revokes it.
- **The owner never handles your keys.** Your device makes them; the
  server learns only their public halves, and your realm's keys are kept
  inside the realm's primary, under your master password.

### When the server is only reachable inside the company

The link names how the app reaches the server, and every way keeps the
same checks: the identity key against the link, the words, the code.

- **A VPN or office address.** When the owner names another address, fill
  in "Reach the server at another address": the app connects there and
  still checks the server's key against the link.
- **An outbound tunnel through a relay.** A server behind a firewall
  keeps a connection open to a relay, and the link names the relay
  (`tsm-invite:tunnel+https://…`). The relay carries encrypted bytes
  only, end to end between your device and the server.
- **A third-party tunnel** such as Cloudflare Tunnel or Tailscale Funnel
  in front of the server (`tsm-invite:e2e+https://…`). The tunnel's
  provider terminates its own TLS, so the device runs an end-to-end
  encrypted stream to the server inside it.
- **No connection at all**, on the desktop: admission by files, which a
  person carries.

This diagram shows the admission by files.

![Admission by files carried by a person](images/diagrams/password_manager/14-offline-admission.svg)

<!-- diagram 14-offline-admission
```mermaid
flowchart LR
  inv["Invitation file<br/&gt;and, apart, the code"]:::file
  app("Your desktop app"):::program
  req["Request file:<br/&gt;sealed to the server,<br/&gt;proven by the code"]:::file
  srv("tsm server:<br/&gt;the owner imports it"):::program
  ans["Answer file:<br/&gt;signed by the server,<br/&gt;sealed to your device"]:::file
  realm[("Your first realm")]:::vault
  inv --&gt; app
  app -- Write the request file --&gt; req
  req -- carried --&gt; srv
  srv --&gt; ans
  ans -- carried, the code again --&gt; app
  app -- first connection --&gt; realm
```
-->

The owner writes an **invitation file** and sends the code another way.
In "Add a realm" choose the invitation file and **"Write the request
file"**: the app shows the server's words to compare and writes a request,
which the owner imports on the server. The server answers with an
**answer file**; choose **"Import the answer file…"** and type the code
again. The realm is made at the device's first connection, by the way the
answer names. The request is sealed to the server's key and proven with
the link's secret and the code, so a wrong one counts as a wrong code;
the answer is signed by the server and sealed to your device. The phone
joins online only.

### Your other devices in that realm

Your further devices join the realm by **pairing** with a device that is
already in it, never through the server's owner.

This diagram shows a further device paired into a realm on a tsm server.

![Pairing a further device into a server realm](images/diagrams/password_manager/15-realm-pairing.svg)

<!-- diagram 15-realm-pairing
```mermaid
sequenceDiagram
  participant G as Your desktop, in the realm
  participant N as Your new device
  participant T as tsm server
  G-&gt;&gt;N: pairing window: the code, a QR code<br/&gt;naming the realm, server and client
  Note over G,N: SPAKE2 with ML-KEM-768
  G--&gt;&gt;N: that realm's vaults and keys
  N--&gt;&gt;G: its own keys for the server
  G-&gt;&gt;T: signed write: the new device<br/&gt;on the realm's device lists
  N-&gt;&gt;T: fetch the realm's vaults
```
-->

On a device of the realm, open Pairing while you work in that realm: it
gives that realm only, and its QR code names the realm, the server and the
client. On the new device choose "Add a realm" and pair; it becomes a
further realm there, beside the ones it has. The giving device, as the
client's admin, lists the new device's own keys in the realm's device
lists on the server. **"Also a client admin"** (off by default) lets the
new device make realms on the server too. A device in realms of two
clients is two unrelated keys to the server. The
[scenarios for personal use and a fleet](scenarios/personal_and_fleet.md)
and [for a tsm server](scenarios/tsm_server.md) go through each setup step
by step.

## Every device in sync

This diagram shows two devices saving at the same time.

![Two saves merged entry by entry](images/diagrams/password_manager/9-sync.svg)

<!-- diagram 9-sync
```mermaid
sequenceDiagram
  participant L as Laptop
  participant G as GitHub
  participant P as Phone
  L-&gt;&gt;G: commit version 12
  P-&gt;&gt;G: commit on version 11
  G--&gt;&gt;P: refused: the branch moved
  P-&gt;&gt;G: fetch version 12
  Note over P: merge entry by entry,<br/&gt;check it is not older
  P-&gt;&gt;G: commit version 13
  L-&gt;&gt;G: refresh: version 13
```
-->

Every save is a commit on top of the version the device last read. When
another device saved first, the two are merged **entry by entry**: a field
only one side changed takes that side, and a real conflict keeps the
newer value, puts the other into the entry's history and shows it in the
Conflicts view.

**Security at this step.**

- Every vault carries a **version inside the encrypted file**, and each
  device remembers the highest it has seen. Someone who puts an older
  file back on GitHub, for instance to bring back a password you
  changed, is noticed: the device keeps its copy and asks you.
- A workflow in the vault repository **cuts the history** at the
  retention you chose (90 days by default), and the app cuts it at once
  after a key change, so old keys open nothing that is still kept.
- With **per-device key slots**, each device opens the file with a key
  pair of its own, and a revoked device opens nothing written after its
  revocation.

## Keeping your passwords healthy

The Health report lists weak passwords (by zxcvbn, which knows your
entry's own words), passwords used more than once, passwords older than
a year, entries about to expire, short SSH keys and **breached**
passwords. Each line opens its entry.

**Security at this step.**

- The breach check sends Have I Been Pwned only the **first five
  characters** of the password's SHA-1 hash and asks for a padded answer,
  so neither the request nor the answer's size tells which password was
  checked.
- It runs in the app, never in the service, and can be turned off for
  one entry or for all.

## Sharing with your family

This diagram shows a vault shared with another person.

![A vault shared with another person](images/diagrams/password_manager/10-share.svg)

<!-- diagram 10-share
```mermaid
flowchart LR
  you(["You"]):::person
  her(["Your partner"]):::person
  yk{{"Your member key"}}:::key
  hk{{"Her member key"}}:::key
  sv[("Shared vault")]:::vault
  rf["Recipients file:<br/&gt;the vault's keys"]:::file
  you --- yk
  her --- hk
  rf -. encrypted to .-&gt; yk
  rf -. encrypted to .-&gt; hk
  rf -. opens .-&gt; sv
```
-->

Each person has a **member key**, which the Sharing screen makes the first
time it opens and shows as text, a file or a QR code. A **shared vault**
keeps its keys in a recipients file beside it, encrypted to every
member's key. A single entry can be shared without a shared vault: as an
encrypted **share** for chosen members, or under a passphrase, handed over
as text, a QR code, a file, or put into the member's inbox beside a
shared vault or on a relay server, where it waits 30 days. The Sharing
screen lists what arrived ("1 entry, says it is from Bob") to import or
decline. A shared vault can live on a tsm server too ("On a tsm server" in
"New shared vault…"): it is shared among the devices of one client, under
a key of its own there that its recipients file carries to the members.

**Security at this step.**

- A member key is a hybrid **`age`** key: X25519 and ML-KEM-768. The
  standard `age` tool opens the recipients file with a member's key too.
- You compare the first 20 characters of the other person's
  **fingerprint** before you add them; the date you checked it is kept.
- Removing a member **re-keys** the vault and offers to rotate the
  passwords they saw.
- A share is **signed** by its sender's member key (Ed25519 and
  ML-DSA-65), and the fingerprint you compare covers that signing key.
  The app says whether a share comes from the member it names, was passed
  on by someone else, or is unsigned (a QR code); one signed by another
  key, or whose signature does not verify, is refused.

## When something goes wrong

- **A lost phone or laptop.** Another of your devices revokes it (or the
  master password does, when there is no other). Vaults with per-device
  slots are written again without its slot, and you withdraw its GitHub
  access on GitHub. It held no vault on its disk.
- **A stolen or broken-into device.** "This device was compromised…" on
  the Pairing screen, with the master password and another trusted
  device's approval, ends its links and revokes it with every grant at
  once. Its report lists what its audit shows it was served and every
  vault it held keys for, and a guided rotation of those vaults starts,
  the served secrets tagged for rotation.
- **An alert.** The app watches what your servers' audit shows: a secret
  served to a program for the first time, many secrets read at once, or
  repeated refusals. Clients › Alerts offers "Revoke this grant", "This
  device was compromised…" or "Expected".
- **A device that cannot unlock.** The emergency sheet holds the key files
  and repository keys; with the master password they open the vaults
  anywhere, in any KeePass app once the outer encryption is removed.
- **A forgotten master password.** Nothing recovers it: it exists only in
  your head and on the blank line of your sheet, if you wrote it there.
- **The server cannot be reached.** Your devices serve the copies they
  hold; a vault with a mirror on GitHub is read from the mirror,
  read-only, until the server answers again. A server that lost the vault
  is restored from the mirror, or the vault moves to another server.
- **A server whose words differ** at an invitation, or whose key changed:
  type no code and ask the owner. The app sends nothing to a server whose
  key does not match its pin.
- **A key that is due.** The Keys screen shows every key with its age and
  rotates it: a guided rotation adds the new key beside the old one,
  waits until every device has it, switches and then drops the old one.

## What it does not protect against

- Malware running as you on an unlocked computer: it can read what the
  screen shows and ask the service as a program, which then asks you.
- A keylogger that catches the master password, together with the key
  file from the keychain.
- A master password and an emergency sheet both lost.
- What GitHub sees around the files: names, sizes and commit times.
- What a tsm server sees: its clients and realms, sizes, times, and which
  device fetched or wrote what. A server can also withhold or delay a
  vault; your devices keep serving their copies.

The [security model](security.md) treats every layer and key in depth.

## Where to go next

- [The overview](overview.md): every part of the product in one story.
- [Developer and server secrets](server_secrets.md): the same vaults for
  programs, scripts and servers.
- [The desktop app's user guide](https://github.com/al-the-bear/tom_app_secrets_manager/blob/main/tom_secrets_app/doc/user_guide.md),
  with a screenshot of every screen.
- [The mobile app's user guide](https://github.com/al-the-bear/tom_app_secrets_manager/blob/main/tom_secrets_mobile/doc/user_guide.md).
- [The browser extension's user guide](https://github.com/al-the-bear/tom_app_secrets_manager/blob/main/tom_secrets_browser/doc/user_guide.md).
- [The flows](flows.md): every flow step by step.
- [The scenarios](scenarios/index.md): every setup, as the setup
  assistant shows it, in particular
  [personal use and a fleet](scenarios/personal_and_fleet.md) and
  [a tsm server](scenarios/tsm_server.md).
