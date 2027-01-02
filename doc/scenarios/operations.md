# Operating the scenarios

How each scenario of the [catalogue](catalogue.yaml) is kept running. The
catalogue is the source: the setup assistant shows the same texts as
"Updating this setup", and `tom_secrets_build`'s scenario test checks
that this document carries each of them.

## The ways to update

An update brings one of three things: a new image or release of the machine
that runs the service, a new service version, or a new version of a program
that reads secrets. Each scenario chooses how its state survives, how its
programs keep their grants, how its service is replaced and how its
programs ride out the restart:

### How the state survives

- **State volume** (`state-volume`): The data directory on a volume the new
  image mounts.

- **Sealed state** (`state-sealed`): The state sealed to a KMS key the next
  instance's role opens.

- **Re-enroll by policy** (`state-cattle`): Members keep no state and enroll
  again at every start.

- **The device keeps it** (`state-device`): A desktop or phone keeps its own
  state across app updates.

### How programs keep their grants

- **Release statements** (`programs-release`): A scoped release key carries
  the grant to the new hash.

- **Signer grants** (`programs-signer`): Grants by the program's signature,
  not its hash.

- **Approve by hand** (`programs-manual`): The next version asks at its
  first request, answered by a person at the app (only where a person is there
  to answer).

- **Approve ahead** (`programs-ahead`): The next version's hash approved
  before it is deployed (tsm grants prepare), taken at its first request
  without a prompt.

- **Grants by identity** (`programs-identity`): Grants name a service
  account or a platform identity, not a build; a new version of the program
  needs nothing.

### How the service is replaced

- **Signed service** (`service-signed`): OS trust bound to the team
  signature (an ad-hoc signed service on a macOS server stops an update at a
  keychain prompt, which nobody answers on a headless Mac); a TPM seal to the
  TPM alone or a signed policy, never PCR values; tsm doctor --update says
  what would stop.

- **Rolling update** (`service-rolling`): One instance after the other,
  versions n and n-1 side by side (a group's members, a tsm server's instances
  on one database, a DaemonSet's nodes); state migrated forward with backups,
  tsm state rollback to go back.

- **Enclave image** (`service-enclave`): The keys stay in a Nitro enclave: the
  next image's measurements go into the KMS key policy beside the current ones
  first (tsm server enclave-policy --release), the instances are replaced, then
  the old image is dropped (--finish).

- **Confidential VM image** (`service-confidential`): The slot key released
  only to the attested launch measurement: the next image's measurement and
  service version released beside the current ones first (tsm server
  confidential --release), the server restarted on it, then the old one
  dropped (--finish).

- **Replace the instance** (`service-replace`): A single instance (a tsm
  server, a controller, a pipeline's tool) replaced on its state; it migrates
  its state or database at its start; meanwhile clients retry and devices
  serve their copies.

### The restart

- **Retry, ready, drain** (`restart-retry`): Clients retry for their retry
  window (10 s), readiness (tsm status --ready, or GET /ready) after the
  unlock and the key file's first read, a drain on SIGTERM.

## Updating

Per scenario: what an update takes and what survives it, with the trade-off
of the way chosen. None of them pairs or enrolls a machine again by hand,
and none leaves a prompt that nobody answers.

<!-- scenario-generated: updating personal-fleet -->

### Your own devices on GitHub

Uses: state `state-device`; programs `programs-manual`, `programs-signer`,
`programs-ahead`; service `service-signed`; restart `restart-retry`.

**A new image or release.** A new release of the manager app (and tsm with it):
install it over the old one on each device. Nothing is paired again: the device
keeps its data directory, keys and pins.

**A new service version.** The service comes with the app or tsm: stop it and
start it again (the app does at its next start; tsm stop, tsm start --unlock on
a server). It migrates its state forward with backups; tsm state rollback goes
back. A service installed on its own is updated with "Update from this app" or
tsm install. Run tsm doctor --update first on a headless Mac or a server with a
sealed credential.

**A new program version.** A program pinned by its hash asks once at its first
request, answered at the app or approved ahead (tsm grants prepare); a program
signed by its developer (macOS designated requirement, Windows Authenticode)
keeps its grant by its signer.

**What survives.** The pairing between the devices, the trust material, grants
and pins, and the vaults on GitHub; a running request is tried again for the
client's retry window while the service restarts.

**The trade-off.** Signer grants need no step at an update but trust every build
of that signer; a hash-pinned grant asks at each new build, which suits programs
you approve yourself at the screen. An ad-hoc signed macOS service asks once at
its keychain item after an update; that prompt is answered at the screen, not on
a headless Mac.

<!-- /scenario-generated -->

<!-- scenario-generated: updating family-server -->

### A server for families and small teams

Uses: state `state-volume`, `state-device`; programs `programs-manual`; service
`service-replace`, `service-signed`; restart `restart-retry`.

**A new image or release.** Pull the new tsm server image (pinned by digest),
check its signature, write a backup, and replace the container on its volume
(docker compose up -d, helm upgrade); the store migrates its database at the
start. Devices keep serving their copies of the vaults meanwhile and reconnect
by themselves.

**A new service version.** The people's devices update their app; each desktop's
service comes with it (tsm doctor --update first on an unattended machine) and
migrates its state forward with backups; tsm state rollback goes back.

**A new program version.** A new version of the app or of a program with a grant
asks at its first request, answered by its person in the app; a signed program
keeps its grant by its signer.

**What survives.** Every device's pairing, keys and grants (on the device); the
server's identity, owner keys, clients, realms and head logs (on its volume);
the vaults themselves (in the realm's storage and on the devices).

**The trade-off.** One instance means a short gap while the container is
replaced; the devices bridge it with their copies and their clients' retry, so a
family notices nothing. Several instances (a rolling update) need a shared
database and object storage, more to run than a small server is worth.

<!-- /scenario-generated -->

<!-- scenario-generated: updating company-cloud -->

### A company that wants control

Uses: state `state-volume`, `state-device`; programs `programs-manual`; service
`service-rolling`, `service-signed`; restart `restart-retry`.

**A new image or release.** Pull the new tsm server image (pinned by digest) and
check its signature; with several instances on one database and one bucket,
replace them one after the other (helm upgrade, a rolling Deployment): the first
to start migrates the database, the others take it. Write a backup first.

**A new service version.** The people's devices update their app; each desktop's
service comes with it (tsm doctor --update first on an unattended machine) and
migrates its state forward with backups; tsm state rollback goes back.

**A new program version.** A new version of the app or of a program with a grant
asks at its first request, answered by its person in the app; a signed program
keeps its grant by its signer.

**What survives.** The instances share the database, the bucket and the key set
(in a Secret or wrapped with the KMS); every client, realm and head log survives
an instance, and the devices keep their pairing and copies.

**The trade-off.** A rolling update keeps the server answering throughout but
needs the shared database, object storage and the key set outside the instances;
a single instance is simpler and has a short gap the devices bridge.

<!-- /scenario-generated -->

<!-- scenario-generated: updating closed-network -->

### A closed network

Uses: state `state-volume`, `state-device`; programs `programs-manual`; service
`service-replace`, `service-signed`; restart `restart-retry`.

**A new image or release.** Pull the new tsm server image (pinned by digest),
check its signature, write a backup, and replace the container on its volume
(docker compose up -d, helm upgrade); the store migrates its database at the
start. Devices keep serving their copies of the vaults meanwhile and reconnect
by themselves. The relay the phones use is replaced the same way; pairings in
progress end, approval links reopen by themselves.

**A new service version.** The people's devices update their app; each desktop's
service comes with it (tsm doctor --update first on an unattended machine) and
migrates its state forward with backups; tsm state rollback goes back.

**A new program version.** A new version of the app or of a program with a grant
asks at its first request, answered by its person in the app; a signed program
keeps its grant by its signer.

**What survives.** Every device's pairing, keys and grants (on the device); the
server's identity, owner keys, clients, realms and head logs (on its volume);
the vaults themselves (in the realm's storage and on the devices). The NAS share
and the relay's storage folder keep their content.

**The trade-off.** Everything runs on premises, so the images come in by hand (a
registry inside the network); one instance has a short gap the devices bridge
with their copies.

<!-- /scenario-generated -->

<!-- scenario-generated: updating managed-at-client -->

### A managed service at a client

Uses: state `state-volume`, `state-device`; programs `programs-manual`; service
`service-replace`, `service-rolling`, `service-signed`; restart `restart-retry`.

**A new image or release.** Pull the new tsm server image (pinned by digest),
check its signature, write a backup, and replace the container on its volume
(docker compose up -d, helm upgrade); the store migrates its database at the
start. Devices keep serving their copies of the vaults meanwhile and reconnect
by themselves. The outbound tunnel to your relay reconnects by itself after the
restart; with several instances on one database, replace them one after the
other.

**A new service version.** The people's devices update their app; each desktop's
service comes with it (tsm doctor --update first on an unattended machine) and
migrates its state forward with backups; tsm state rollback goes back.

**A new program version.** A new version of the app or of a program with a grant
asks at its first request, answered by its person in the app; a signed program
keeps its grant by its signer.

**What survives.** Every device's pairing, keys and grants (on the device); the
server's identity, owner keys, clients, realms and head logs (on its volume);
the vaults themselves (in the realm's storage and on the devices). Both owner
keys and their threshold stay as they are: an update needs neither owner's
signature.

**The trade-off.** You update the image; the client's storage and owner key stay
with the client. A rolling update needs the shared database in the client's
network; one instance has a short gap the devices and the tunnel bridge.

<!-- /scenario-generated -->

<!-- scenario-generated: updating isolated-server -->

### An almost isolated server

Uses: state `state-volume`; programs `programs-release`, `programs-ahead`;
service `service-signed`; restart `restart-retry`.

**A new image or release.** A new release of tsm and the service on the server:
sudo tsm install --system from it again (as root): the programs are replaced,
the identity keys and the data directory stay. Nothing is paired again.

**A new service version.** tsm doctor --update --to NEW-SERVICE first, then stop
and start the service (tsm stop, tsm start --unlock, or the systemd unit): its
state is migrated forward with backups, tsm state rollback goes back; a master
password sealed as a systemd credential is bound to the TPM alone or a signed
policy, so the start stays unattended.

**A new program version.** The program's pipeline publishes a release statement
under the server's release key (tsm release sign, tsm release publish --host),
which carries its hash-pinned grant to the new build; or the approver prepares
the next version's hash ahead (tsm grants prepare). No prompt waits on the
server.

**What survives.** The server's identity, its key file, its grants and pins, and
its approvers; its programs' requests are tried again for their retry window
while it restarts.

**The trade-off.** Release statements need a release key in the program's
pipeline and trust every build that key signs within its scope; approving ahead
needs the new hash known before the deploy but no key in the pipeline. A hand
approval would wait for a person and stop an unattended deploy.

<!-- /scenario-generated -->

<!-- scenario-generated: updating isolated-server-cvm -->

### A server on a confidential VM

Uses: state `state-volume`; programs `programs-release`, `programs-ahead`;
service `service-confidential`; restart `restart-retry`.

**A new image or release.** Read the next image's launch measurement, sign its
release statement (tsm release sign --cvm-measurement) and release it beside the
current one (tsm server confidential HOST --release); start the server on the
new image, which an approver releases its slot key to, then tsm server
confidential HOST --finish drops the old one.

**A new service version.** The service version is part of what is released: a
new service version is a new statement with the same measurement or a new image,
with the same steps; tsm doctor --update --to NEW-SERVICE first.

**A new program version.** The program's pipeline publishes a release statement
under the server's release key (tsm release publish --host), which carries its
hash-pinned grant to the new build; or the next version is approved ahead (tsm
grants prepare). No prompt waits on the server.

**What survives.** The server's identity, its key file with the escrowed slot
key and the expectation, its grants and pins; at each start an approver releases
the slot key again, so an approver must be reachable.

**The trade-off.** The cloud's hypervisor and a copy of the disk get no key, but
each start needs an approver online over the approval link, and each new image
or service version needs its statement released before the server starts on it.

<!-- /scenario-generated -->

<!-- scenario-generated: updating docker-host -->

### Containers on a Docker host

Uses: state `state-volume`; programs `programs-identity`; service
`service-replace`; restart `restart-retry`.

**A new image or release.** docker compose pull and up -d for the host's
service: the new container takes the same state volume, so the host is the same
member; the containers' clients retry their requests for their retry window
while it is replaced.

**A new service version.** The service is the node image; its state on the
volume is migrated forward with backups at its start (tsm state rollback goes
back), so the host does not enroll again.

**A new program version.** A grant of the Compose service alone (docker
&lt;host&gt;/&lt;project&gt;/&lt;service&gt;) needs nothing for a new build; a
grant pinned to the image asks for a grant of the new image's id, which an
approver writes before the deployment (tsm allow with the new image).

**What survives.** The host's state volume (identity, key file, pins), the group
key file and every grant; containers keep their ids across restarts, and the
service restarts unattended in server mode, so after a restart of host and
containers a granted container is served again.

**The trade-off.** A grant by Compose service admits any image of that service;
pinning the image is stricter and needs a new grant at each new image, written
before the deployment so nothing waits on a prompt.

<!-- /scenario-generated -->

<!-- scenario-generated: updating server-group -->

### A group of servers from images

Uses: state `state-cattle`, `state-sealed`; programs `programs-release`,
`programs-signer`, `programs-ahead`; service `service-rolling`; restart
`restart-retry`.

**A new image or release.** Bake the new image and roll it out (replace the
instances, an autoscaling group's instance refresh). A new instance enrolls by
the group's policy with its platform identity at its first start (cattle), or
restores its sealed state (tsm start --state-from); an enrollment agent admits
it, so nobody enrolls it by hand.

**A new service version.** The service comes with the image; the group runs
versions n and n-1 side by side while the instances are replaced one after the
other, the group file written in the format every active member reads until all
report the newer one.

**A new program version.** The program's pipeline signs a release statement for
the group (tsm release sign, published by an approver into the group's control
location), which carries the group's pinned grants to the new build; or a signer
grant (macOS, Windows) needs nothing; or the next version is approved ahead (tsm
grants prepare).

**What survives.** The group key file (vaults, grants, pins, the vault versions
seen) in the control location; cattle members keep nothing and are replaced, a
sealed state keeps the instance the same device; the approvers see which member
replaced which.

**The trade-off.** Cattle need an E4 policy and an enrollment agent but keep no
state anywhere; sealed state keeps one device across images but needs a KMS key
and the group's sealed-state permission. Release statements need a release key
in the pipeline; approving ahead needs the new hash before the deploy.

<!-- /scenario-generated -->

<!-- scenario-generated: updating server-group-enclave -->

### A group of servers with keys in a Nitro enclave

Uses: state `state-sealed`; programs `programs-release`, `programs-ahead`;
service `service-enclave`; restart `restart-retry`.

**A new image or release.** Build the next enclave image (buildkit -p
tom_secrets_build :pipeline ci -- :enclave, the same measurements on every
build), sign its release statement (tsm release sign --enclave-pcrs) and put its
measurements into the key policy beside the current ones (tsm server
enclave-policy GROUP --release). Then roll the instances: each parent starts the
new image, which KMS releases the sealed state to; once every instance runs it,
tsm server enclave-policy GROUP --finish drops the old image.

**A new service version.** The service is part of the enclave image: a new
service version is a new image, with the same steps. Its state is migrated
forward inside the enclave and sealed again through the parent.

**A new program version.** The program on the parent instance: its pipeline
publishes a release statement for the group, which carries the group's pinned
grants to the new build; or the next version is approved ahead (tsm grants
prepare). No prompt waits on the instance.

**What survives.** The member's sealed state (its identity, grants, pins and
audit chain), restored into each new enclave; the group key file in the control
location; the key policy's current image until --finish.

**The trade-off.** Root on the parent reads only what the grants hand its
programs, not the vaults or their keys, but every image change needs the key
policy updated before the instances move, and the instances need an
enclave-capable type with memory and vCPUs set aside for the enclave.

<!-- /scenario-generated -->

<!-- scenario-generated: updating kubernetes-node-service -->

### Kubernetes with a node service

Uses: state `state-volume`; programs `programs-identity`, `programs-signer`,
`programs-release`; service `service-rolling`; restart `restart-retry`.

**A new image or release.** helm upgrade with the new node image: the DaemonSet
updates one node at a time; each old pod's preStop removes the pods' socket and
its SIGTERM drains the service, then the new pod starts on the same node.

**A new service version.** The service is the node image; its state on the
node's dataDir (a hostPath volume) is migrated forward with backups, so a node
does not enroll again; the group runs n and n-1 side by side while the nodes
update.

**A new program version.** Grants name the service account (k8s
&lt;cluster&gt;/&lt;namespace&gt;/&lt;serviceAccount&gt;), so a new build needs
nothing; a grant pinned to an image digest follows a Sigstore signer grant (any
image that signer signed) or an image release statement.

**What survives.** The node's dataDir (identity, key file, pins), the group key
file and every grant; the pods' clients retry their requests for their retry
window while the node's service is replaced.

**The trade-off.** State on the node keeps each node one member across updates
but ties it to the node; a grant by service account alone admits any image of
that account, pinning an image digest is stricter and needs a signer grant or a
release statement at each new image.

<!-- /scenario-generated -->

<!-- scenario-generated: updating kubernetes-csi -->

### Kubernetes with mounted files

Uses: state `state-volume`; programs `programs-identity`, `programs-signer`;
service `service-rolling`; restart `restart-retry`.

**A new image or release.** As for the node service: helm upgrade, the DaemonSet
one node at a time; while a node's provider is replaced, a pod's mount is
retried by the CSI driver until the new provider answers.

**A new service version.** The node image; its state stays on the node's dataDir
and is migrated forward with backups.

**A new program version.** Grants by service account need nothing at a new
build; an image-pinned grant follows a Sigstore signer grant.

**What survives.** The node's dataDir, the group key file, the grants and the
files already mounted in the pods (rotated at the driver's next rotation).

**The trade-off.** A pod starting while its node's provider is replaced waits
for its mount; the socket (K-A) lets a running program retry instead.

<!-- /scenario-generated -->

<!-- scenario-generated: updating kubernetes-sidecar -->

### Kubernetes with a sidecar per pod

Uses: state `state-cattle`; programs `programs-identity`, `programs-signer`;
service `service-rolling`; restart `restart-retry`.

**A new image or release.** A new sidecar image comes with the application's
next rollout (the chart's named templates in its pod template): each new pod
enrolls its own member by the group's policy, each old one is removed once its
audit stops for staleAfter.

**A new service version.** The sidecar is the service; pods run versions n and
n-1 side by side during the rollout, the group file in the format every member
reads.

**A new program version.** Grants name the application's service account, so a
new build needs nothing; a Sigstore signer grant covers an image pin.

**What survives.** The group key file and its grants; each pod's member is
cattle and is replaced, with the approvers seeing which replaced which.

**The trade-off.** No state anywhere and no node-wide service, but each pod
enrolls at its start (seconds) and every pod is a member the approvers see.

<!-- /scenario-generated -->

<!-- scenario-generated: updating kubernetes-secrets -->

### Kubernetes Secrets

Uses: state `state-cattle`; programs `programs-identity`; service
`service-replace`; restart `restart-retry`.

**A new image or release.** helm upgrade with the new node image: the sync
controller's one replica is recreated and enrolls again by the group's policy
(cattle). The Secrets it wrote stay as they are meanwhile.

**A new service version.** The controller is replaced as one instance; it
migrates nothing it keeps (it keeps nothing) and syncs again at its start.

**A new program version.** The programs read Kubernetes Secrets, not the
service: a new version of them needs nothing. The controller's grants name its
cluster and namespace (k8s-sync &lt;cluster&gt;/&lt;namespace&gt;).

**What survives.** The Secrets in the cluster, the group key file and the sync
grants; only the sync pauses while the controller is replaced.

**The trade-off.** Nothing waits on the controller, but a value changed while it
is replaced reaches the Secret at its next sync.

<!-- /scenario-generated -->

<!-- scenario-generated: updating serverless-gateway -->

### Serverless through a gateway

Uses: state `state-cattle`, `state-sealed`, `state-volume`; programs
`programs-identity`; service `service-rolling`; restart `restart-retry`.

**A new image or release.** helm upgrade with the new node image: the gateway's
Deployment adds the new member first and removes an old one only when the new
one is ready (maxSurge 1, maxUnavailable 0); each old member's preStop waits
until it left the Service, then its SIGTERM drains it. New members enroll by the
group's policy (cattle); a gateway on VMs restores its sealed state or keeps a
state volume.

**A new service version.** The gateway's members run n and n-1 side by side
while they are replaced, the group file in the format every member reads.

**A new program version.** Grants name the function's platform identity (gateway
aws:&lt;account&gt;:&lt;role&gt;), so a new version of the function needs
nothing; it opens a session with the same role.

**What survives.** The group key file, its grants and the trust rules; a
function's client keeps its values and retries a refused connection for its
retry window, opening a session again if the new member does not know its
session.

**The trade-off.** A gateway answers every cold start, so it must stay up
through updates: more than one member and a shared certificate; cattle need the
E4 policy, sealed state a KMS key.

<!-- /scenario-generated -->

<!-- scenario-generated: updating serverless-bundle -->

### Serverless with a sealed bundle

Uses: state `state-sealed`; programs `programs-identity`; service
`service-replace`; restart `restart-retry`.

**A new image or release.** A new function version is deployed with a bundle
sealed in its pipeline (tsm bundle); nothing runs to be updated between deploys.

**A new service version.** The service and tsm the pipeline uses are replaced as
one tool; bundles already sealed keep opening (their format is fixed) until they
expire.

**A new program version.** The bundle opens with the function's role, so a new
version needs nothing beyond the deploy that seals its bundle; the pipeline's
grant names the pipeline, not the function's build.

**What survives.** Every bundle already deployed until its expiry; the KMS key
and the function's role.

**The trade-off.** No network path at run time and nothing to update between
deploys, but a changed value reaches a function only at its next deploy.

<!-- /scenario-generated -->

<!-- scenario-generated: updating serverless-derived -->

### Serverless with derived credentials only

Uses: state `state-cattle`; programs `programs-identity`; service
`service-rolling`; restart `restart-retry`.

**A new image or release.** Nothing of the product runs in the function: it uses
its role and the derived credentials it is given. The group member that derives
them is replaced as cattle, enrolling again by policy.

**A new service version.** The deriving member runs n and n-1 side by side with
the others while it is replaced.

**A new program version.** The function uses its own role, so a new version
needs nothing.

**What survives.** The derivation sources in the vaults and the group key file;
credentials already issued until they expire.

**The trade-off.** No stored secret reaches the function at all, but only cloud
and GitHub access can be derived.

<!-- /scenario-generated -->

<!-- scenario-generated: updating serverless-cloud-store -->

### Serverless with the cloud's secret store

Uses: state `state-cattle`; programs `programs-identity`; service
`service-replace`; restart `restart-retry`.

**A new image or release.** The group member that runs tsm sync is replaced (a
new node image or VM) and enrolls again by the group's policy; the cloud's
secrets stay as they are meanwhile.

**A new service version.** The sync member is replaced as one instance; it keeps
nothing and syncs again at its start.

**A new program version.** The functions read the cloud's secret store, so a new
version needs nothing; the sync's grants name the store and secret (cloud-sync
&lt;store&gt;/&lt;name&gt;).

**What survives.** The secrets in the cloud's store, the group key file and the
sync grants; only the sync pauses while its member is replaced.

**The trade-off.** Nothing waits on the sync member, but a value changed
meanwhile reaches the store at its next sync.

<!-- /scenario-generated -->

## Monitoring and health

- **The service.** `tsm status` (and `tsm status --ready` for probes)
  names the lock state, the key file's state in server mode, the stores,
  the approval links, the push subscriptions and the warnings. A gateway
  member answers `GET /health`, `/ready` and `/v1/version` on its HTTPS
  listener; with `TSM_METRICS_LISTEN` the service also answers `/metrics`
  in Prometheus text (requests, approvals, enrollments, the key file's age,
  whether it is unlocked), naming no secret, reference or program. `tsm
  doctor` lists what needs attention on a machine (a weak identity key, a
  control location shared with a writable server, a sealed credential bound
  to PCR values).
- **The tsm server.** `/health` and `/ready` (storage, bucket, backup), the
  last backup on the app's Servers screen, `tom_secrets_relay audit list`
  for the owner's changes.
- **The approvers.** Each server's audit chain is shipped to its approvers
  and verified there: a gap, a reordered or changed entry, a head left
  unsigned for ten minutes, or a lag of a day raises an alert on the
  Pairing screen. Alerts on unusual use (a program served a secret the
  first time, a burst of reads, repeated refusals) appear under Clients ›
  Alerts and with `tsm alerts`.

## Rotation

- **Vault keys.** The Keys screen rotates a vault's master password, key
  file, repository key and outer cipher by hand, or in a guided rotation
  with a migration period: the new key is prepared, every device takes it
  at its next sync, the vault is switched, and the old key is dropped after
  14 days (or at once). Every server and group key file that lists the
  vault is written again with the new keys.
- **Tokens and device keys.** A repository's GitHub token, a server's or a
  member's own token, and this device's approver and link key pairs are
  renewed from the Keys screen; the key reminders name each before it
  expires.
- **Secrets.** Every entry of a system vault has a maximum age (365 days
  unless the entry or the vault says otherwise); from 30 days before it
  the entry is in Health, Keys and `tsm keys`.

## A lost or compromised member

A device, server or group member that was lost or taken over is declared
compromised (Pairing › "This device was compromised…", `tsm devices
compromised <device>`), with the master password typed again and another
trusted device's approval where one exists. At once its approval links and
waiting requests end, its record is marked compromised, its grants are
revoked, its slot leaves every per-device vault and its key file is
deleted (a group member leaves the group key file). The report lists what
it was served (from its audit) and what it could reach, and offers a
guided rotation of every reachable vault in one write, with the served
entries marked for rotation. A merely lost machine that nobody else can use
is removed or revoked the same way without the report.

## Disaster recovery

| Scenario family | What is lost | How it comes back |
| --- | --- | --- |
| Personal and fleet | A device | Pair a new one with any other device; the vaults stay on GitHub, the emergency sheet opens them on a new machine with the master password |
| Personal and fleet | Every device | The emergency sheet's key files and repository keys with the master password open the primary from GitHub in the First run |
| Your own tsm server | The server's disk | Restore the latest export into a new server that holds the old `keys/` (`tom_secrets_relay restore`); a sealed export needs its backup identity |
| Your own tsm server | The server and its keys | Restore each mirrored realm from its GitHub mirror onto a new server whose words you compared ("Restore the server from the mirror"); every device takes the new entry at its next sync |
| Isolated servers | The server | Pair or enroll a new one; its key file is written again by your desktop; programs keep their grants by release statements or are approved again |
| Server groups | A member | Nothing: a new instance enrolls by policy or token; a member admitted by policy that went silent is removed |
| Server groups | The control location | Move the key file to a new place (`tsm groups move`) from an approver's copy; the members follow the pointer |
| Kubernetes | A node or pod | The DaemonSet or sidecar enrolls again on the new node or pod; state lives on the node or in memory as chosen |
| Serverless | A function | Nothing: the next cold start opens its bundle or opens a new session at the gateway |

The vaults themselves are never only on one machine: a GitHub repository
keeps them and every device's copy, a tsm server keeps its versions and
exports, and a realm may be mirrored on GitHub.
