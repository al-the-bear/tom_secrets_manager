# Your own tsm server

A tsm server keeps vaults for its clients beside GitHub repositories and
folders: a family's, a team's or a company's. Its **owner** runs it and
holds the owner key; each **client** has a policy (how many realms, which
storage kinds, a quota) and admin devices; each client's **realms** are
primary vaults with their further vaults, kept in the storage the client's
policy allows. Devices reach a realm only when the client's admins listed
them, every write is a signed fast-forward, every fetch lands in the
realm's audit, and devices compare signed heads so a server cannot show
two devices different vaults. [How to choose](index.md) compares this
with the other setups. How to run it is in the tsm server's
[operator's guide](https://github.com/al-the-bear/tom_app_secrets_manager/blob/main/tom_secrets_relay/doc/user_guide.md)
and its
[deployment guide](https://github.com/al-the-bear/tom_app_secrets_manager/blob/main/tom_secrets_relay/doc/deployment.md).

## The setups

Who runs the server, and where:

<!-- scenario-generated: options setups -->

| Id | Name | What it is |
| --- | --- | --- |
| `none` | No tsm server | Vaults in a GitHub repository or a folder, reached directly by every device; no server of your own. |
| `S1` | Operator-run, internet-facing | A host you run that the internet reaches (a VM, a machine of yours). |
| `S2` | Operator-run in a public cloud | Your server in your own cloud account. |
| `S3` | Client-run in the client's cloud | The client runs the server in its own cloud account. |
| `S4` | Client-run on premises | The client's own machine, not reachable from outside. |
| `S5` | The operator's server at the client | Your server in the client's network, managed remotely. |

<!-- /scenario-generated -->

The operator-run setups (S1, S2) suit a family or a small team you look
after; a company that wants control runs it itself (S3 in its cloud, S4
on its premises) or has an operator run it in its network (S5). The image
`ghcr.io/al-the-bear/tom-secrets-server`, the Compose files, the Helm
chart and the cloud examples for EKS, ECS Fargate, GKE and AKS cover all
five.

## How devices reach it

<!-- scenario-generated: options reach -->

| Id | Name | What it is |
| --- | --- | --- |
| `direct` | The vault store directly | Devices read and write the GitHub repository or folder themselves. |
| `R1` | Direct HTTPS | Devices reach the server's address. |
| `R2` | VPN or LAN only | The server answers on a private address; invitations are redeemed there. |
| `R3` | Outbound tunnel through a relay | The server keeps a connection to a relay; devices connect through it, end to end encrypted to the server. |
| `R4` | Third-party tunnel | Cloudflare Tunnel or Tailscale Funnel in front, end to end encrypted. |
| `R5` | Offline admission by files | A person carries the admission files; later requests use another mode. |

<!-- /scenario-generated -->

Through a relay (R3) or a third-party tunnel (R4) the connection is end
to end encrypted to the server's link key: the relay or the tunnel
provider carries bytes it cannot read, and the device checks the server's
identity key before it sends anything. Offline admission (R5) admits a
client's first device by files a person carries, for a server nothing
outside reaches; the device's later requests take another mode.

## Invitations

The owner invites a client's first device: `tom_secrets_relay invitations
create --client <id>` on the server's host, or "New invitation…" on the
app's Servers screen. The person receives a `tsm-invite:` link and,
separately, a verification code. The app (or `tsm invite`) checks the
server's identity key against the link and shows its words before the
code is typed; link secret and code run SPAKE2 with ML-KEM-768 inside,
the device becomes the client's first admin, and its first realm is
created within the client's policy. The server keeps neither the link
secret nor the code, burns an invitation after five wrong codes and
audits every step.

## Where the realms are kept

<!-- scenario-generated: options storage -->

| Id | Name | What it is |
| --- | --- | --- |
| `github` | A GitHub repository | Encrypted vault files in a private repository. |
| `file` | A folder | Encrypted vault files in a folder (a synced or network folder). |
| `local` | The server's disk | A directory the server makes per realm. |
| `object` | S3-compatible object storage | A bucket per server, a prefix per client and realm. |
| `path` | A directory or NAS share | A directory the owner maps to a realm. |

<!-- /scenario-generated -->

Several server instances may share one SQL database (MariaDB or
PostgreSQL) and one bucket: the tenancy, the head logs, the realm audits
and the owner's proposals are kept there, so any instance answers any
request.

## Who holds the owner key

<!-- scenario-generated: options ownerKeys -->

| Id | Name | What it is |
| --- | --- | --- |
| `none` | No owner | Without a server there is no owner key; the vaults' keys are yours. |
| `K1` | The operator | You hold the owner key. |
| `K2` | The client | The client holds the owner key. |
| `K3` | Both, M of N | Every change needs the operator's and the client's signature. |
| `K4` | Wrapped by a cloud KMS | The keys are unwrapped only by the server's cloud identity. |

<!-- /scenario-generated -->

With several owner keys and a threshold (K3) a change waits as a proposal
until enough owners signed it, on the command line or on the app's Servers
screen. With a cloud KMS (K4) the identity, owner and link keys are kept
wrapped and unwrapped into memory with the server's cloud identity.

## Backups

<!-- scenario-generated: options backups -->

| Id | Name | What it is |
| --- | --- | --- |
| `B0` | Copies and history | Every device's copy and the repository's history; for vaults without a server. |
| `B1` | Pull into a private repository | A trusted machine pulls the export over the VPN and commits it. |
| `B2` | Snapshots and versioning | Cloud snapshots or bucket versioning, with a copy in another account. |
| `B3` | Sealed backup | The export sealed to your backup keys, kept anywhere. |
| `B4` | GitHub mirror | Each realm mirrored to a GitHub repository. |
| `B5` | The client's storage only | Backups stay in the client's storage; a sealed copy for you optional. |

<!-- /scenario-generated -->

`tom_secrets_relay backup` writes an export (the public keys, every
client's records, realms, device lists, kept vault versions, head logs and
audits; never a secret key or token) to a folder, a bucket or a git
repository, sealed to backup keys when asked; `tom_secrets_relay restore`
puts it back into a stopped server with its old keys. A realm mirrored on
GitHub (B4) is also read from the mirror while the server is down, and a
new server can be restored from it.

<!-- scenario-generated: scenario family-server -->

## A server for families and small teams

You run one tsm server for several households or a small team, each a client
with its own realms.

**Why this setup.** One small server keeps every household's vaults without
reading them: each household is a client holding its own keys, the server holds
ciphertext, and a sealed backup tells its storage nothing.

**Effort:** medium. **What you need:**

- A host the internet reaches, with Docker and a DNS name
- A TLS proxy in front (Caddy, nginx) or a load balancer
- A second channel to send each household its invitation code

| Choice | Taken | What it means |
| --- | --- | --- |
| Setup | Operator-run, internet-facing (`S1`) | A host you run that the internet reaches (a VM, a machine of yours). |
| Reach | Direct HTTPS (`R1`) | Devices reach the server's address. |
| Storage | The server's disk (`local`) | A directory the server makes per realm. |
| Storage | S3-compatible object storage (`object`) | A bucket per server, a prefix per client and realm. |
| Backups | Sealed backup (`B3`) | The export sealed to your backup keys, kept anywhere. |
| Backups | GitHub mirror (`B4`) | Each realm mirrored to a GitHub repository. |
| Owner key | The operator (`K1`) | You hold the owner key. |
| Enrollment | Pairing devices (`pairing`) | People's desktops and phones pair with a device that has the vaults. |
| Delivery | The apps (`apps`) | The desktop and phone apps, browser extension and autofill. |

### What a compromise exposes

**Unattended machines.** None serves its secrets unattended.

**A rebuilt binary run by an ordinary user.** No machine of this setup serves
secrets unattended: the people's desktops and phones open the vaults only with
the master password.

**Root or an administrator.** On the tsm server: ciphertext, the storage tokens
and the tenant keys it keeps, never a vault's contents; it can hold back a
version, which the head log shows. On a person's unlocked desktop: what that
session holds.

### Recommendations

- Seal the backups to your backup keys so their place learns nothing.
- Mirror each realm to GitHub so a family keeps reading if the server is gone.
- Hold the owner key yourself; you admit clients, never read them.

### Your values

The steps and files below write each value as `{{id}}`; the setup assistant
fills them in.

| Value | What it is | Example |
| --- | --- | --- |
| `host` | The server's DNS name | `tsm.example.org` |
| `client` | A household's client id | `smith-family` |

### Steps

**1. Deploy the server** (On the server). Run the server image with a volume and
a TLS name (S1) or in your cloud (S2).

```bash
docker compose up -d
docker compose exec server /app/bin/tom_secrets_relay owner show config=/config/server.yaml
```

*Check:* https://{{host}}/ready answers 200, and owner show prints the server's
words.

```bash
curl -fsS https://{{host}}/ready
```

*When it fails:* docker compose logs server names the setting it refuses; the
DNS name must point at the host before the TLS proxy gets its certificate.

**2. Admit each household** (On the server; the app does it: its servers
screen). Create a client and an invitation; send the code by another channel.

```bash
docker compose exec server /app/bin/tom_secrets_relay invitations create --client {{client}} --expires 7d config=/config/server.yaml
```

*Check:* The household's app shows the server's words equal to owner show's, and
its realm appears in the realm switcher.

*When it fails:* An expired, used or revoked invitation is refused: create
another. Five wrong codes burn it.

**3. Plan the backups** (On the server). Configure the backup recipients and the
GitHub mirror.

```bash
docker compose exec server /app/bin/tom_secrets_relay backup keygen /backups/identity.txt
docker compose exec server /app/bin/tom_secrets_relay backup --sealed config=/config/server.yaml
```

*Check:* tom_secrets_relay backups lists the new export, and /ready names the
last backup.

```bash
curl -fsS https://{{host}}/ready
```

*When it fails:* A target that fails makes the command fail after the export is
kept; move the backup identity file into your vault and off the server.

### Configuration files

Filled with your values by the setup assistant; a `<...>` says where a secret
comes from, never the secret.

`server.yaml`:

```yaml
port: 47910
relay:
  mode: token
  tokens:
    household: '<an instance token (openssl rand -hex 24), kept out of any repository>'
  trustedProxies: [127.0.0.1, '::1', 172.16.0.0/12]
  storage: /data
  publicUrl: https://{{host}}
store:
  enabled: true
  backupDirectory: /backups
  backupKeep: 7
  backupRecipients:
    - '<the recipient backup keygen printed (age1pq1...)>'
```

`docker-compose.yml`:

```yaml
name: tsm-server
services:
  server:
    image: ghcr.io/al-the-bear/tom-secrets-server:latest
    restart: unless-stopped
    user: "65532:65532"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    command: ["config=/config/server.yaml"]
    volumes:
      - ./server.yaml:/config/server.yaml:ro
      - tsm-data:/data
      - tsm-backups:/backups
    ports:
      - "127.0.0.1:47910:47910"
volumes:
  tsm-data:
  tsm-backups:
```

**Specified in** protocol.md sections 6.16, 6.19, 6.22, 6.25; how it is kept
running and updated:
[operations](operations.md#a-server-for-families-and-small-teams).

<!-- /scenario-generated -->

<!-- scenario-generated: scenario company-cloud -->

## A company that wants control

The company runs the server in its own cloud account; nothing leaves it.

**Why this setup.** The company keeps everything in its own account: the bucket
with versioning, the server's identity from its role (no key kept), and the
server's keys wrapped by its KMS, so a copied disk opens nothing.

**Effort:** high. **What you need:**

- An AWS account with a bucket, a role for the server and a KMS key
- A Kubernetes cluster (EKS) or a container service to run the image
- An administrator's machine for the owner key

| Choice | Taken | What it means |
| --- | --- | --- |
| Setup | Client-run in the client's cloud (`S3`) | The client runs the server in its own cloud account. |
| Reach | Direct HTTPS (`R1`) | Devices reach the server's address. |
| Reach | VPN or LAN only (`R2`) | The server answers on a private address; invitations are redeemed there. |
| Storage | S3-compatible object storage (`object`) | A bucket per server, a prefix per client and realm. |
| Backups | Snapshots and versioning (`B2`) | Cloud snapshots or bucket versioning, with a copy in another account. |
| Backups | Sealed backup (`B3`) | The export sealed to your backup keys, kept anywhere. |
| Owner key | The client (`K2`) | The client holds the owner key. |
| Enrollment | Pairing devices (`pairing`) | People's desktops and phones pair with a device that has the vaults. |
| Delivery | The apps (`apps`) | The desktop and phone apps, browser extension and autofill. |

### What a compromise exposes

**Unattended machines.** None serves its secrets unattended.

**A rebuilt binary run by an ordinary user.** No machine of this setup serves
secrets unattended: the people's devices open the vaults only with the master
password.

**Root or an administrator.** On the tsm server (or with the cloud account's
administrator rights): ciphertext, the storage tokens and the tenant keys it
keeps, never a vault's contents; on a person's unlocked desktop: what that
session holds.

### Recommendations

- Keep the server on the VPN (R2) where every device has it.
- Restrict the bucket policy to the server's cloud identity.
- Keep a sealed backup outside the account.

### Your values

The steps and files below write each value as `{{id}}`; the setup assistant
fills them in.

| Value | What it is | Example |
| --- | --- | --- |
| `region` | The cloud region (AWS region, Google Cloud location, Azure region) | `eu-central-1` |
| `account` | The cloud account (AWS account id, Google Cloud project, Azure subscription id) | `123456789012` |
| `bucket` | The bucket of the realms | `tsm-company` |
| `kmsKey` | The KMS key (AWS key id, Google Cloud key name, Azure Key Vault name) | `1234abcd-12ab-34cd-56ef-1234567890ab` |
| `host` | The server's DNS name | `tsm.company.example` |

### Steps

**1. Create the bucket and the identity** (In the cloud's console or CLI; AWS
only). One bucket with versioning, a role the server runs as, the policy naming
it alone.

```bash
aws s3api create-bucket --bucket {{bucket}} --region {{region}} --create-bucket-configuration LocationConstraint={{region}}
aws s3api put-bucket-versioning --bucket {{bucket}} --versioning-configuration Status=Enabled
aws iam put-role-policy --role-name tsm-server --policy-name tsm-server --policy-document file://iam-policy.json
```

*Check:* The bucket's versioning is Enabled.

```bash
aws s3api get-bucket-versioning --bucket {{bucket}}
```

*When it fails:* AccessDenied: run as an administrator of the account. A bucket
name already taken: choose another and change it in the files.

**2. Create the bucket and the identity** (In the cloud's console or CLI; Google
Cloud only). One bucket with versioning, a service account the server runs as
through Workload Identity, the roles naming it alone.

```bash
gcloud storage buckets create gs://{{bucket}} --project={{account}} --location={{region}} --uniform-bucket-level-access
gcloud storage buckets update gs://{{bucket}} --versioning
bash gcp-identity.sh
```

*Check:* The bucket's versioning is enabled.

```bash
gcloud storage buckets describe gs://{{bucket}} --format="value(versioning_enabled)"
```

*When it fails:* PERMISSION_DENIED: run as an owner of the project. A bucket
name already taken: choose another and change it in the files.

**3. Create the key vault, the storage and the identity** (In the cloud's
console or CLI; Azure only). A Key Vault key the nodes' identity wraps with, and
MinIO in the cluster as the object storage (Azure Blob Storage speaks no S3):
first its root user as the Secret minio-root (rootUser, rootPassword) and the
server's access keys as tsm-object-keys (accessKeyId, secretAccessKey), made
with kubectl, never in a file.

```bash
az account set --subscription {{account}}
bash azure-identity.sh
helm repo add minio https://charts.min.io/
helm install minio minio/minio -n minio --create-namespace -f values-minio.yaml
```

*Check:* The key server-keys is in the vault, and MinIO's bucket {{bucket}} has
versioning on.

```bash
az keyvault key show --vault-name {{kmsKey}} --name server-keys
```

*When it fails:* AuthorizationFailed: run as an owner of the subscription. A
vault name already taken: choose another and change it in the files.

**4. Deploy the server** (With kubectl and helm). Run the image in the account
with the object storage configured.

```bash
helm install tsm deploy/helm/tom-secrets-server -n tsm --create-namespace -f values-company.yaml
```

*Check:* The rollout is complete and /ready answers 200.

```bash
kubectl -n tsm rollout status statefulset/tsm-tom-secrets-server
```

*When it fails:* kubectl -n tsm logs names what stopped the start: a refused
credential, a missing bucket, a KMS key the role may not use.

**5. Hold the owner key** (On an administrator's machine; the app does it: its
servers screen). Make the owner key on an administrator's machine, or wrap it
with the KMS.

```bash
tom_secrets_relay owner keygen owner.json
```

*Check:* The Servers screen lists the server by its words, and its clients and
invitations read.

*When it fails:* The owner key is the file owner keygen wrote; import it on the
Servers screen (Owner key › Import).

### Configuration files

Filled with your values by the setup assistant; a `<...>` says where a secret
comes from, never the secret.

`server.yaml` (AWS):

```yaml
port: 47910
relay:
  publicUrl: https://{{host}}
store:
  enabled: true
storage:
  object:
    endpoint: https://s3.{{region}}.amazonaws.com
    bucket: {{bucket}}
    region: {{region}}
    credentials: role
keys:
  kms: aws:arn:aws:kms:{{region}}:{{account}}:key/{{kmsKey}}
```

`iam-policy.json` (AWS):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow",
     "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket", "s3:GetBucketVersioning"],
     "Resource": ["arn:aws:s3:::{{bucket}}", "arn:aws:s3:::{{bucket}}/*"]},
    {"Effect": "Allow",
     "Action": ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey"],
     "Resource": "arn:aws:kms:{{region}}:{{account}}:key/{{kmsKey}}"}
  ]
}
```

`values-company.yaml` (AWS):

```yaml
server:
  enabled: true
serviceAccount:
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::{{account}}:role/tsm-server
existingConfigSecret: tsm-server-config
```

`server.yaml` (Google Cloud):

```yaml
port: 47910
relay:
  publicUrl: https://{{host}}
store:
  enabled: true
storage:
  object:
    endpoint: https://storage.googleapis.com
    bucket: {{bucket}}
    region: auto
    credentials: gcp
keys:
  kms: gcp:projects/{{account}}/locations/{{region}}/keyRings/tsm/cryptoKeys/{{kmsKey}}
```

`gcp-identity.sh` (Google Cloud):

```bash
set -euo pipefail
gcloud iam service-accounts create tsm-server --project={{account}}
SA=tsm-server@{{account}}.iam.gserviceaccount.com
gcloud storage buckets add-iam-policy-binding gs://{{bucket}} \
  --member="serviceAccount:$SA" --role=roles/storage.objectAdmin
gcloud kms keyrings create tsm --location={{region}} --project={{account}}
gcloud kms keys create {{kmsKey}} --keyring=tsm --location={{region}} \
  --project={{account}} --purpose=encryption
gcloud kms keys add-iam-policy-binding {{kmsKey}} --keyring=tsm \
  --location={{region}} --project={{account}} \
  --member="serviceAccount:$SA" --role=roles/cloudkms.cryptoKeyEncrypterDecrypter
gcloud iam service-accounts add-iam-policy-binding "$SA" \
  --role=roles/iam.workloadIdentityUser \
  --member="serviceAccount:{{account}}.svc.id.goog[tsm/tsm-tom-secrets-server]"
```

`values-company.yaml` (Google Cloud):

```yaml
server:
  enabled: true
serviceAccount:
  annotations:
    iam.gke.io/gcp-service-account: tsm-server@{{account}}.iam.gserviceaccount.com
existingConfigSecret: tsm-server-config
```

`server.yaml` (Azure):

```yaml
port: 47910
relay:
  publicUrl: https://{{host}}
store:
  enabled: true
storage:
  object:
    endpoint: http://minio.minio.svc.cluster.local:9000
    bucket: {{bucket}}
    region: us-east-1
    pathStyle: true
    credentials: keys
keys:
  kms: azure:https://{{kmsKey}}.vault.azure.net/keys/server-keys
```

`azure-identity.sh` (Azure):

```bash
set -euo pipefail
az group create --name tsm --location {{region}}
az keyvault create --name {{kmsKey}} --resource-group tsm --location {{region}} \
  --enable-rbac-authorization true
az keyvault key create --vault-name {{kmsKey}} --name server-keys --kty RSA --size 3072
# The identity the cluster's nodes run as wraps and unwraps with the key.
PRINCIPAL=$(az aks show --resource-group "<resource group of the cluster>" \
  --name "<the cluster>" --query identityProfile.kubeletidentity.objectId -o tsv)
az role assignment create --assignee-object-id "$PRINCIPAL" \
  --assignee-principal-type ServicePrincipal \
  --role "Key Vault Crypto User" \
  --scope "$(az keyvault show --name {{kmsKey}} --query id -o tsv)/keys/server-keys"
```

`values-minio.yaml` (Azure):

```yaml
mode: standalone
existingSecret: minio-root   # rootUser, rootPassword
persistence:
  size: 50Gi
buckets:
  - name: {{bucket}}
    policy: none
    purge: false
    versioning: true
```

`values-company.yaml` (Azure):

```yaml
server:
  enabled: true
objectKeys:
  existingSecret: tsm-object-keys
existingConfigSecret: tsm-server-config
```

**Specified in** protocol.md sections 6.24, 6.25, 6.26; how it is kept running
and updated: [operations](operations.md#a-company-that-wants-control).

<!-- /scenario-generated -->

<!-- scenario-generated: scenario closed-network -->

## A closed network

The server runs on the client's premises and is not reachable from outside;
phones reach it through a relay the client also runs.

**Why this setup.** Nothing of the client's network is opened to the internet:
devices on the LAN reach the server directly, others through an outbound tunnel
end to end encrypted to the server, and a device that reaches neither is
admitted by files.

**Effort:** high. **What you need:**

- A machine on the client's LAN with Docker and a NAS share
- A relay where phones reach it, or a person carrying admission files

| Choice | Taken | What it means |
| --- | --- | --- |
| Setup | Client-run on premises (`S4`) | The client's own machine, not reachable from outside. |
| Reach | VPN or LAN only (`R2`) | The server answers on a private address; invitations are redeemed there. |
| Reach | Outbound tunnel through a relay (`R3`) | The server keeps a connection to a relay; devices connect through it, end to end encrypted to the server. |
| Reach | Offline admission by files (`R5`) | A person carries the admission files; later requests use another mode. |
| Storage | A directory or NAS share (`path`) | A directory the owner maps to a realm. |
| Backups | Pull into a private repository (`B1`) | A trusted machine pulls the export over the VPN and commits it. |
| Backups | Sealed backup (`B3`) | The export sealed to your backup keys, kept anywhere. |
| Owner key | The client (`K2`) | The client holds the owner key. |
| Enrollment | Pairing devices (`pairing`) | People's desktops and phones pair with a device that has the vaults. |
| Delivery | The apps (`apps`) | The desktop and phone apps, browser extension and autofill. |

### What a compromise exposes

**Unattended machines.** None serves its secrets unattended.

**A rebuilt binary run by an ordinary user.** No machine of this setup serves
secrets unattended: the people's devices open the vaults only with the master
password.

**Root or an administrator.** On the tsm server or the relay: ciphertext, the
storage tokens and the tenant keys the server keeps, never a vault's contents
(the relay carries only end-to-end encrypted bytes); on a person's unlocked
desktop: what that session holds.

### Recommendations

- Run the relay yourself so no outside operator sees even metadata.
- Admit devices that cannot reach the server with the admission files.

### Your values

The steps and files below write each value as `{{id}}`; the setup assistant
fills them in.

| Value | What it is | Example |
| --- | --- | --- |
| `nasPath` | The NAS share mounted on the server | `/mnt/nas/tsm` |
| `relayHost` | The relay's DNS name | `relay.client.example` |
| `client` | The client id | `client` |

### Steps

**1. Deploy the server and the relay** (On the server). The server on the LAN
with a NAS share; the relay where phones reach it.

```bash
docker compose up -d
docker compose --profile tunnel up -d
```

*Check:* The server answers /ready on the LAN.

```bash
curl -fsS http://127.0.0.1:47910/ready
```

*When it fails:* docker compose logs server names the refused setting; the NAS
share must be mounted before the start.

**2. Admit the first device** (On your desktop; the app does it: its addRealm
screen). Redeem the invitation on the LAN, or with the admission files.

```bash
tom_secrets_relay invitations create --client {{client}} --file --out /tmp/{{client}}
tsm invite --offline <invitation>.tsm-invite
tom_secrets_relay invitations import <invitation>.tsm-admission
tsm invite --import <invitation>.tsm-admitted
```

*Check:* The device's realm switcher shows the new realm, and tsm realms lists
it.

```bash
tsm realms
```

*When it fails:* An admission file is sealed to its invitation; a wrong code or
an expired invitation needs a new invitation.

### Configuration files

Filled with your values by the setup assistant; a `<...>` says where a secret
comes from, never the secret.

`server.yaml`:

```yaml
port: 47910
relay:
  storage: /data
  publicUrl: https://tsm.lan
store:
  enabled: true
storage:
  path: {{nasPath}}
tunnel:
  relay: tsm:https://{{relayHost}}
  token: '<an instance token of the relay, kept out of any repository>'
```

**Specified in** protocol.md sections 6.22, 6.23; how it is kept running and
updated: [operations](operations.md#a-closed-network).

<!-- /scenario-generated -->

<!-- scenario-generated: scenario managed-at-client -->

## A managed service at a client

Your server runs in the client's network and keeps an outbound tunnel to your
relay; you and the client share the owner key.

**Why this setup.** You run the server, the client keeps a veto: with both owner
keys registered and threshold 2, no change to its clients or realms passes
without the client's signature, and the server needs no inbound port.

**Effort:** high. **What you need:**

- A machine in the client's network with Docker
- A relay of yours the server keeps a tunnel to
- Two owner keys, yours and the client's

| Choice | Taken | What it means |
| --- | --- | --- |
| Setup | The operator's server at the client (`S5`) | Your server in the client's network, managed remotely. |
| Reach | Outbound tunnel through a relay (`R3`) | The server keeps a connection to a relay; devices connect through it, end to end encrypted to the server. |
| Storage | A directory or NAS share (`path`) | A directory the owner maps to a realm. |
| Storage | S3-compatible object storage (`object`) | A bucket per server, a prefix per client and realm. |
| Backups | The client's storage only (`B5`) | Backups stay in the client's storage; a sealed copy for you optional. |
| Backups | Sealed backup (`B3`) | The export sealed to your backup keys, kept anywhere. |
| Owner key | Both, M of N (`K3`) | Every change needs the operator's and the client's signature. |
| Enrollment | Pairing devices (`pairing`) | People's desktops and phones pair with a device that has the vaults. |
| Delivery | The apps (`apps`) | The desktop and phone apps, browser extension and autofill. |

### What a compromise exposes

**Unattended machines.** None serves its secrets unattended.

**A rebuilt binary run by an ordinary user.** No machine of this setup serves
secrets unattended: the people's devices open the vaults only with the master
password.

**Root or an administrator.** On the tsm server (yours or the client's
administrators): ciphertext, the storage tokens and the tenant keys it keeps,
never a vault's contents; a change of the server needs both owner keys. On a
person's unlocked desktop: what that session holds.

### Recommendations

- Two owner keys, threshold two, so neither of you acts alone.
- Keep backups in the client's storage; a sealed copy for you shows you nothing.

### Your values

The steps and files below write each value as `{{id}}`; the setup assistant
fills them in.

| Value | What it is | Example |
| --- | --- | --- |
| `relayHost` | Your relay's DNS name | `relay.operator.example` |
| `clientKey` | The client's owner public key (base64) | `&lt;the client's public key&gt;` |

### Steps

**1. Place the server** (On the server). Deploy it in the client's network with
an outbound tunnel to your relay.

```bash
docker compose up -d
```

*Check:* The server's log names the tunnel registered at the relay, and devices
reach it through tsm:tunnel+https://{{relayHost}}.

```bash
docker compose logs server
```

*When it fails:* The relay must take the tunnel's instance token; the server
reconnects by itself after a lost connection.

**2. Share the owner key** (On an administrator's machine; the app does it: its
servers screen). Register both owner keys with threshold 2.

```bash
tom_secrets_relay owner keygen operator-owner.json
tom_secrets_relay owner keys set threshold=2 operator=operator-owner.json client={{clientKey}} key=operator-owner.json
```

*Check:* owner proposals shows a change waiting for the client's signature until
it signs.

*When it fails:* Changing the owner set needs the old threshold; it drops every
waiting proposal.

### Configuration files

Filled with your values by the setup assistant; a `<...>` says where a secret
comes from, never the secret.

`server.yaml`:

```yaml
port: 47910
relay:
  storage: /data
store:
  enabled: true
tunnel:
  relay: tsm:https://{{relayHost}}
  token: '<an instance token of your relay, kept out of any repository>'
owner:
  threshold: 2
```

**Specified in** protocol.md sections 6.22, 6.26; how it is kept running and
updated: [operations](operations.md#a-managed-service-at-a-client).

<!-- /scenario-generated -->
