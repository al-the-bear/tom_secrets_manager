# Serverless

A function starts cold, lives briefly and runs no service of its own, so it
gets its secrets in one of four ways. Each is a scenario below; the
[serverless guide](../serverless.md) has the libraries and settings in
full. [How to choose](index.md) compares them with the other setups.

## The four ways compared

| Way | What the function holds | At a cold start | A rotation | Audit per read |
| --- | --- | --- | --- | --- |
| L-A, derived credentials | Short-lived credentials only (AWS STS, a GitHub App installation token) | Asks for a fresh credential | Nothing to rotate in the function | Yes, at the service that derives them |
| L-B, network gateway | A 15-minute session with a gateway member | A platform-identity proof, then `get` / `getMany` | Read again at the next request | Yes, as any client request |
| L-C, sealed bundle | A `secrets.tsmb` file sealed to a KMS key | One KMS call | A new deploy | No |
| L-D, cloud secret store | Nothing of ours: it reads the cloud's store | The cloud's own call | The next sync pass | In the cloud's logs |

## Lambda, Cloud Run and Azure Functions

- **The gateway (L-B)** takes AWS STS, Google Cloud and Azure tokens and
  Kubernetes service-account tokens as proofs; grants name the function as
  `gateway aws:<account>:<role>`, `gateway gcp:<project>:<email>` or
  `gateway azure:<tenant>:<objectId>`. The function checks the gateway
  without a certificate authority: the approvers' member statement and the
  member's signature over the session and its TLS certificate.
- **Bundles (L-C)** are sealed under AWS KMS, Google Cloud KMS or Azure
  Key Vault (`--kms aws:|gcp:|azure:`) and opened with the function's own
  identity.
- **The cloud store (L-D)** is AWS Secrets Manager, SSM Parameter Store,
  Google Secret Manager or Azure Key Vault, tagged as written by Tom
  Secrets Manager; what another writer made is never touched.
- **Libraries.** Dart (`tom_secrets_provider`), Go
  (`clients/go/serverless`, with the Lambda extension), Node.js
  (`@al-the-bear/tom-secrets-serverless`), Python (`tom-secrets-serverless`)
  and Java (`net.kyaw.tom:tom-secrets-serverless`); each passes the
  conformance suite's gateway table.

## Cold starts

Measured in the AWS Lambda Runtime Interface Emulator (median of ten cold
starts): the Lambda extension is ready 17.5 ms after its start through the
gateway and 12 ms from a bundle (`:lambda` in `tom_secrets_build` runs
it). A bundle needs no network path at run time; the gateway needs one
but serves rotated values and audits each read.

<!-- scenario-generated: scenario serverless-derived -->

## Serverless with derived credentials only

Functions use their role and short-lived credentials; no stored secret reaches
them.

**Why this setup.** The safest serverless way: a function gets only short-lived
credentials the service derives (an STS session, a GitHub App token); the
long-lived source never leaves the vault.

**Effort:** medium. **What you need:**

- An AWS role the source may assume
- A group member that derives the credentials

| Choice | Taken | What it means |
| --- | --- | --- |
| Setup | No tsm server (`none`) | Vaults in a GitHub repository or a folder, reached directly by every device; no server of your own. |
| Reach | The vault store directly (`direct`) | Devices read and write the GitHub repository or folder themselves. |
| Storage | A GitHub repository (`github`) | Encrypted vault files in a private repository. |
| Backups | Copies and history (`B0`) | Every device's copy and the repository's history; for vaults without a server. |
| Owner key | No owner (`none`) | Without a server there is no owner key; the vaults' keys are yours. |
| Enrollment | Platform identity (`E4`) | The cloud or cluster identity, matched against a signed policy. |
| Delivery | Derived credentials only (`L-A`) | Only short-lived credentials reach the function. |

### What a compromise exposes

**The identity keys of its unattended machines** are protected at: system (the
system install).

**A rebuilt binary run by an ordinary user.** No stored secret reaches the
function; on the group member that derives the credentials, nothing on
production (its identity key is behind the system install).

**Root or an administrator.** Root on the member reads the derivation sources it
holds; a function holds a derived credential only until it expires.

### Recommendations

- The safest choice where the function needs only cloud or GitHub access.

### Your values

The steps and files below write each value as `{{id}}`; the setup assistant
fills them in.

| Value | What it is | Example |
| --- | --- | --- |
| `account` | The AWS account id | `123456789012` |
| `role` | The role the credentials assume | `orders-deploy` |

### Steps

**1. Mark the sources** (On your desktop). Keep the long-lived keys as
derivation sources (tsm.derive).

*Check:* The entry editor's Test (Derive short-lived credentials) answers
credentials with their expiry.

*When it fails:* unavailable reason derive names a source AWS refuses; the
source itself is never served.

### Configuration files

Filled with your values by the setup assistant; a `<...>` says where a secret
comes from, never the secret.

`source.txt`:

```text
tsm.derive: aws
roleArn: arn:aws:iam::{{account}}:role/{{role}}
```

**Specified in** protocol.md sections 5.2, 6.30; how it is kept running and
updated: [operations](operations.md#serverless-with-derived-credentials-only).

<!-- /scenario-generated -->

<!-- scenario-generated: scenario serverless-gateway -->

## Serverless through a gateway

Functions ask a gateway in the VPC that checks their platform identity at each
session.

**Why this setup.** Functions keep nothing at rest: each start opens a session
with the function's own role and reads its values through the gateway, decided
by grants and audited per function.

**Effort:** high. **What you need:**

- Group members in server mode reachable inside the functions' network
- An internal load balancer with TCP passthrough
- The functions' roles, granted per role

| Choice | Taken | What it means |
| --- | --- | --- |
| Setup | No tsm server (`none`) | Vaults in a GitHub repository or a folder, reached directly by every device; no server of your own. |
| Reach | The vault store directly (`direct`) | Devices read and write the GitHub repository or folder themselves. |
| Storage | A GitHub repository (`github`) | Encrypted vault files in a private repository. |
| Backups | Copies and history (`B0`) | Every device's copy and the repository's history; for vaults without a server. |
| Owner key | No owner (`none`) | Without a server there is no owner key; the vaults' keys are yours. |
| Enrollment | Platform identity (`E4`) | The cloud or cluster identity, matched against a signed policy. |
| Delivery | Network gateway (`L-B`) | Functions ask a gateway that checks their platform identity. |

### What a compromise exposes

**The identity keys of its unattended machines** are protected at: system (the
system install).

**A rebuilt binary run by an ordinary user.** Nothing: the gateway runs as root
in its pods; a function receives only the values its platform identity is
granted, at each session.

**Root or an administrator.** Root on a gateway node reads every vault the
gateway serves; a function's role reads what its grants give it.

### Recommendations

- Configure the functions with the group's approver keys, which are public.
- Grant by role, one role per function.
- Pass TLS through the load balancer; share one certificate between members.

### Your values

The steps and files below write each value as `{{id}}`; the setup assistant
fills them in.

| Value | What it is | Example |
| --- | --- | --- |
| `gateway` | The gateway's internal address | `gateway.internal:8443` |
| `group` | The gateway's group | `serverless` |
| `account` | The cloud account (AWS account id, Google Cloud project, Azure tenant id) | `123456789012` |
| `role` | A function's identity (AWS role, Google service account name, Azure managed identity's principal id) | `orders-function` |
| `refs` | The references a function reads | `serverless/Db/Main` |

### Steps

**1. Run the gateway** (With kubectl and helm). Group members in server mode
with TSM_GATEWAY_LISTEN and the trust rules (the chart's gateway.enabled),
behind an internal load balancer with TCP passthrough.

```bash
helm install tsm-gateway deploy/helm/tom-secrets-server -n tsm -f values-gateway.yaml
```

*Check:* The gateway answers /ready.

```bash
curl -fsk https://{{gateway}}/ready
```

*When it fails:* /ready names the reason (locked, key_file, draining).

**2. Grant the functions** (On your desktop; AWS only). A grant per function
role, gateway aws:&lt;account&gt;:&lt;role&gt;.

```bash
tsm allow group:{{group}} "gateway aws:{{account}}:{{role}}" {{refs}}
```

*Check:* A function's first read answers its value.

*When it fails:* A function no grant names is refused at once (approval_needed).

**3. Grant the functions** (On your desktop; Google Cloud only). A grant per
function's service account, gateway gcp:&lt;project&gt;:&lt;email&gt;.

```bash
tsm allow group:{{group}} "gateway gcp:{{account}}:{{role}}@{{account}}.iam.gserviceaccount.com" {{refs}}
```

*Check:* A function's first read answers its value.

*When it fails:* A function no grant names is refused at once (approval_needed).

**4. Grant the functions** (On your desktop; Azure only). A grant per function's
managed identity, gateway azure:&lt;tenant&gt;:&lt;objectId&gt;.

```bash
tsm allow group:{{group}} "gateway azure:{{account}}:{{role}}" {{refs}}
```

*Check:* A function's first read answers its value.

*When it fails:* A function no grant names is refused at once (approval_needed).

**5. Configure the functions** (In the deployment pipeline). TSM_GATEWAY,
TSM_GATEWAY_GROUP and TSM_GROUP_APPROVERS (from tsm groups bundle); the client
opens a session with the function's own identity.

```bash
tsm groups bundle {{group}} --out bundle.json
```

*Check:* The function's client opens a session and reads its values at its first
start (on AWS Lambda the extension, ready at INIT, serves them on
127.0.0.1:2774).

*When it fails:* A session refused names its reason (group, member, signature,
tls, expired).

### Configuration files

Filled with your values by the setup assistant; a `<...>` says where a secret
comes from, never the secret.

`function.env` (AWS):

```sh
TSM_GATEWAY=https://{{gateway}}
TSM_GATEWAY_GROUP={{group}}
TSM_GROUP_APPROVERS=<the approvers of tsm groups bundle {{group}}>
TSM_LAMBDA_REFERENCES={{refs}}
```

`function.env` (Google Cloud):

```sh
TSM_GATEWAY=https://{{gateway}}
TSM_GATEWAY_GROUP={{group}}
TSM_GROUP_APPROVERS=<the approvers of tsm groups bundle {{group}}>
```

`function.env` (Azure):

```sh
TSM_GATEWAY=https://{{gateway}}
TSM_GATEWAY_GROUP={{group}}
TSM_GROUP_APPROVERS=<the approvers of tsm groups bundle {{group}}>
```

`gateway-trust.json` (AWS):

```json
{"rules": [{"platform": "aws", "proofs": ["aws-sts"],
  "match": {"account": "{{account}}",
            "role": "arn:aws:iam::{{account}}:role/{{role}}"}}]}
```

`gateway-trust.json` (Google Cloud):

```json
{"rules": [{"platform": "gcp",
  "match": {"project": "{{account}}",
            "serviceAccount": "{{role}}@{{account}}.iam.gserviceaccount.com"}}]}
```

`gateway-trust.json` (Azure):

```json
{"rules": [{"platform": "azure",
  "match": {"tenant": "{{account}}", "principal": "{{role}}"}}]}
```

`values-gateway.yaml`:

```yaml
server: {enabled: false}
gateway:
  enabled: true
  group: {{group}}
```

**Specified in** protocol.md sections 6.30; how it is kept running and updated:
[operations](operations.md#serverless-through-a-gateway).

<!-- /scenario-generated -->

<!-- scenario-generated: scenario serverless-bundle -->

## Serverless with a sealed bundle

Values sealed at deploy to a KMS key only the function's role may use.

**Why this setup.** The simplest serverless way: the values are sealed under a
KMS key at deploy and opened with one KMS call at a cold start; a rotation needs
a new deploy, and nothing is audited per read.

**Effort:** low. **What you need:**

- A pipeline with tsm and a grant (or command-line approvals)
- A KMS key the function's role may decrypt with

| Choice | Taken | What it means |
| --- | --- | --- |
| Setup | No tsm server (`none`) | Vaults in a GitHub repository or a folder, reached directly by every device; no server of your own. |
| Reach | The vault store directly (`direct`) | Devices read and write the GitHub repository or folder themselves. |
| Storage | A GitHub repository (`github`) | Encrypted vault files in a private repository. |
| Backups | Copies and history (`B0`) | Every device's copy and the repository's history; for vaults without a server. |
| Owner key | No owner (`none`) | Without a server there is no owner key; the vaults' keys are yours. |
| Enrollment | Platform identity (`E4`) | The cloud or cluster identity, matched against a signed policy. |
| Delivery | Sealed bundle (`L-C`) | Values sealed at deploy to a KMS key only the function's role opens. |

### What a compromise exposes

**Unattended machines.** None serves its secrets unattended.

**A rebuilt binary run by an ordinary user.** No service runs in the function:
the bundle opens only with one KMS call under the function's role.

**Root or an administrator.** Whoever controls the function's role (or the KMS
key) opens its bundle; the machine that sealed it read the values once at the
deploy, with its own grant.

### Recommendations

- Give the bundle a short expiry and redeploy at each rotation.
- Let only the function's role decrypt with the KMS key.

### Your values

The steps and files below write each value as `{{id}}`; the setup assistant
fills them in.

| Value | What it is | Example |
| --- | --- | --- |
| `kmsKey` | The KMS key (AWS key ARN, Google Cloud key resource name, Azure Key Vault key URL) | `arn:aws:kms:eu-central-1:123456789012:key/1234abcd` |
| `function` | The function's name | `orders` |

### Steps

**1. Seal at deploy** (In the deployment pipeline; AWS only). tsm bundle in the
pipeline, with a grant for the pipeline or command-line approvals.

```bash
tsm bundle --refs function.refs --kms aws:{{kmsKey}} --subject {{function}} --expires 30d --out secrets.tsmb
```

*Check:* secrets.tsmb is written; its header names the subject and the expiry.

```bash
head -1 secrets.tsmb
```

*When it fails:* approval_needed: grant the pipeline (tsm allow) or answer it in
the app once.

**2. Seal at deploy** (In the deployment pipeline; Google Cloud only). tsm
bundle in the pipeline, with a grant for the pipeline or command-line approvals.

```bash
tsm bundle --refs function.refs --kms gcp:{{kmsKey}} --subject {{function}} --expires 30d --out secrets.tsmb
```

*Check:* secrets.tsmb is written; its header names the subject and the expiry.

```bash
head -1 secrets.tsmb
```

*When it fails:* approval_needed: grant the pipeline (tsm allow) or answer it in
the app once.

**3. Seal at deploy** (In the deployment pipeline; Azure only). tsm bundle in
the pipeline, with a grant for the pipeline or command-line approvals.

```bash
tsm bundle --refs function.refs --kms azure:{{kmsKey}} --subject {{function}} --expires 30d --out secrets.tsmb
```

*Check:* secrets.tsmb is written; its header names the subject and the expiry.

```bash
head -1 secrets.tsmb
```

*When it fails:* approval_needed: grant the pipeline (tsm allow) or answer it in
the app once.

**4. Open at cold start** (In the cloud's console or CLI). TomSecretsBundle.open
(tom_secrets_provider) with the function's own role: one KMS call.

*Check:* The function reads its values at its first start.

*When it fails:* kms names a key the role may not use; expired a bundle past its
date.

### Configuration files

Filled with your values by the setup assistant; a `<...>` says where a secret
comes from, never the secret.

`deploy.sh` (AWS):

```bash
tsm bundle --refs function.refs --kms aws:{{kmsKey}} \
  --subject {{function}} --expires 30d --out secrets.tsmb
```

`deploy.sh` (Google Cloud):

```bash
tsm bundle --refs function.refs --kms gcp:{{kmsKey}} \
  --subject {{function}} --expires 30d --out secrets.tsmb
```

`deploy.sh` (Azure):

```bash
tsm bundle --refs function.refs --kms azure:{{kmsKey}} \
  --subject {{function}} --expires 30d --out secrets.tsmb
```

`function.env`:

```sh
TSM_BUNDLE=/var/task/secrets.tsmb
```

**Specified in** protocol.md sections 6.30; how it is kept running and updated:
[operations](operations.md#serverless-with-a-sealed-bundle).

<!-- /scenario-generated -->

<!-- scenario-generated: scenario serverless-cloud-store -->

## Serverless with the cloud's secret store

A group member syncs values into the cloud's secret store.

**Why this setup.** For functions that already read the cloud's secret store:
the values are synced there, but after the sync the store and its readers hold
them, outside tsm's audit.

**Effort:** low. **What you need:**

- A group member in server mode with a cloud identity that may write the store
- The approvers' cloud-sync exception for each production secret

| Choice | Taken | What it means |
| --- | --- | --- |
| Setup | No tsm server (`none`) | Vaults in a GitHub repository or a folder, reached directly by every device; no server of your own. |
| Reach | The vault store directly (`direct`) | Devices read and write the GitHub repository or folder themselves. |
| Storage | A GitHub repository (`github`) | Encrypted vault files in a private repository. |
| Backups | Copies and history (`B0`) | Every device's copy and the repository's history; for vaults without a server. |
| Owner key | No owner (`none`) | Without a server there is no owner key; the vaults' keys are yours. |
| Enrollment | Platform identity (`E4`) | The cloud or cluster identity, matched against a signed policy. |
| Delivery | Cloud secret store (`L-D`) | Values synced into the cloud's secret store. |

### What a compromise exposes

**The identity keys of its unattended machines** are protected at: system (the
system install).

**A rebuilt binary run by an ordinary user.** Nothing on the syncing member on
production; the synced values are the cloud secret store's, read under its
access policy.

**Root or an administrator.** Root on the member reads every vault it serves;
whoever the cloud store's policy lets read the synced secrets reads them.

### Recommendations

- The cloud account's administrators read the synced values.
- Give the controller's identity write access to its own names only.

### Your values

The steps and files below write each value as `{{id}}`; the setup assistant
fills them in.

| Value | What it is | Example |
| --- | --- | --- |
| `name` | The sync's name | `prod` |
| `location` | Where the store is (AWS region, Google Cloud project, Azure Key Vault name) | `eu-central-1` |
| `secretName` | The secret's name in the store | `prod-web-db-password` |

### Steps

**1. Choose the secrets** (On your desktop; AWS only). The field
tsm.sync.&lt;store&gt; on each entry names its secret there; a production secret
also needs the approvers' cloud-sync exception.

```bash
tsm allow group:<group> "cloud-sync aws-secrets-manager/{{name}}" <reference> --expires 30d
```

*Check:* The entry's field names its secret.

*When it fails:* A production secret without the exception is refused
(production).

**2. Choose the secrets** (On your desktop; Google Cloud only). The field
tsm.sync.&lt;store&gt; on each entry names its secret there; a production secret
also needs the approvers' cloud-sync exception.

```bash
tsm allow group:<group> "cloud-sync gcp-secret-manager/{{name}}" <reference> --expires 30d
```

*Check:* The entry's field names its secret.

*When it fails:* A production secret without the exception is refused
(production).

**3. Choose the secrets** (On your desktop; Azure only). The field
tsm.sync.&lt;store&gt; on each entry names its secret there; a production secret
also needs the approvers' cloud-sync exception.

```bash
tsm allow group:<group> "cloud-sync azure-key-vault/{{name}}" <reference> --expires 30d
```

*Check:* The entry's field names its secret.

*When it fails:* A production secret without the exception is refused
(production).

**4. Run the sync** (On the server; AWS only). tsm sync --to &lt;store&gt;
--name &lt;name&gt; on a group member in server mode, with the cloud identity
that may write the store.

```bash
tsm sync --to aws-secrets-manager --name {{name}} --region {{location}}
```

*Check:* The secret exists, tagged tom-writer tom-secrets-manager.

```bash
aws secretsmanager describe-secret --secret-id {{secretName}} --region {{location}}
```

*When it fails:* A secret another writer made is never touched; the sync names
it.

**5. Run the sync** (On the server; Google Cloud only). tsm sync --to
&lt;store&gt; --name &lt;name&gt; on a group member in server mode, with the
service account that may write the store.

```bash
tsm sync --to gcp-secret-manager --name {{name}} --project {{location}}
```

*Check:* The secret exists, labelled tom-writer tom-secrets-manager.

```bash
gcloud secrets describe {{secretName}} --project {{location}}
```

*When it fails:* A secret another writer made is never touched; the sync names
it.

**6. Run the sync** (On the server; Azure only). tsm sync --to &lt;store&gt;
--name &lt;name&gt; on a group member in server mode, with the managed identity
that may write the vault.

```bash
tsm sync --to azure-key-vault --name {{name}} --vault https://{{location}}.vault.azure.net/
```

*Check:* The secret exists, tagged tom-writer tom-secrets-manager.

```bash
az keyvault secret show --vault-name {{location}} --name {{secretName}}
```

*When it fails:* A secret another writer made is never touched; the sync names
it.

### Configuration files

Filled with your values by the setup assistant; a `<...>` says where a secret
comes from, never the secret.

`entry-fields.txt` (AWS):

```text
tsm.sync.aws-secrets-manager: {{secretName}}
```

`entry-fields.txt` (Google Cloud):

```text
tsm.sync.gcp-secret-manager: {{secretName}}
```

`entry-fields.txt` (Azure):

```text
tsm.sync.azure-key-vault: {{secretName}}
```

`sync.sh` (AWS):

```bash
tsm sync --to aws-secrets-manager --name {{name}} --region {{location}}
```

`sync.sh` (Google Cloud):

```bash
tsm sync --to gcp-secret-manager --name {{name}} --project {{location}}
```

`sync.sh` (Azure):

```bash
tsm sync --to azure-key-vault --name {{name}} --vault https://{{location}}.vault.azure.net/
```

**Specified in** protocol.md sections 6.30; how it is kept running and updated:
[operations](operations.md#serverless-with-the-clouds-secret-store).

<!-- /scenario-generated -->
