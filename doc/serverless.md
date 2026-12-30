# Secrets for serverless functions

How a serverless function (AWS Lambda, Google Cloud Run and Cloud Functions,
Azure Functions) gets its secrets from Tom Secrets Manager. A function runs
no secrets service of its own and lives for seconds or minutes, so it gets
its secrets in one of four ways. The protocol is protocol.md 6.30; what an
attacker gets in each way is the [security model](security.md)
("Serverless functions").

## The four ways

| Way | What runs | The function gets its secrets | Trade-off | Built |
| --- | --- | --- | --- | --- |
| L-A derived credentials | nothing beside the function | none stored: it uses its own role, and short-lived credentials tsm derives (protocol.md 5.2) | only for cloud and GitHub access | yes |
| L-B network gateway | a group member in the VPC with an HTTPS client endpoint | asks the gateway at cold start with its platform identity | a service to run in the VPC; the freshest values, every call audited | yes |
| L-C sealed bundle | `tsm bundle` in the deploy pipeline | from a file deployed with it, opened with one KMS call | the values of the deploy: a rotation needs a redeploy | yes |
| L-D sync to the cloud's store | `tsm sync` on a group member | from AWS Secrets Manager, Parameter Store, Google Secret Manager or Azure Key Vault, with its own role | the cloud store's access control becomes the guard; tsm's audit ends at the write | yes |

Choose L-A where it is enough. The gateway (L-B) is the closest to a local
client: the values never leave tsm's control, rotations reach the function
at its next session, and every call is audited with its identity; it costs a
service in the VPC and a network round trip at cold start. Between L-C and
L-D: a bundle keeps the values out of every cloud store (only the function's
role can open it) but fixes them at deploy; a synced store follows rotations
within a minute but shows the values to everyone the cloud store's access
control lets read them.

## The network gateway (L-B)

The gateway is a member of a server group in server mode with
`TSM_GATEWAY_LISTEN` set: besides its local sockets it listens on an HTTPS
address of its own (HTTP/2 and HTTP/1.1), inside the VPC.

### How a function is served

1. **A session.** The function sends `POST /v1/session` with a platform
   proof of its own identity: an AWS `GetCallerIdentity` request signed with
   its role, a GCP or Azure identity token, or a Kubernetes service-account
   token, bound to a fresh nonce and the group. The gateway checks the proof
   with tom_core's verifiers against its trust rules (`TSM_GATEWAY_TRUST`:
   the accounts, projects, tenants or clusters it takes) and maps the
   identity to a subject: `aws:<account>:<role>`,
   `gcp:<project>:<email>`, `azure:<tenant>:<objectId>`,
   `k8s:<cluster>/<namespace>/<sa>`.
2. **The function checks the gateway.** The answer carries a token (15
   minutes), the approvers' member statement (the group's members, signed
   by an approver) and the member's signature over the nonce, the subject,
   the token and the TLS certificate it serves. The function takes it only
   when an approver key from its configuration signed the statement, the
   statement names the member as active, the signature verifies and the
   connection's certificate is the one signed; afterwards it talks to no
   other certificate. No certificate authority is involved, and a man in
   the middle gets no token.
3. **Calls.** Each `POST /v1/client` with `Authorization: Tsm <token>`
   carries one `get` or `getMany` and is answered as the local client
   endpoint answers it: the grants naming `gateway <subject>` decide, the
   production profile and development vaults apply, rate limits and the
   audit (the subject, the references, the outcome; never a value) are the
   client endpoint's. A call no grant covers waits for an approval on the
   approver devices when the function asks to wait; otherwise it is refused
   at once (`denied`, `approval_needed`).

### Running it

```bash
TSM_GATEWAY_LISTEN=0.0.0.0:8443 TSM_GATEWAY_TRUST=/etc/tsm/gateway-trust.json \
  tsm start --unlock
```

```json
{
  "rules": [
    {"platform": "aws", "proofs": ["aws-sts"], "regions": ["eu-central-1"],
     "match": {"account": "111122223333",
               "role": "arn:aws:iam::111122223333:role/web-api"}},
    {"platform": "kubernetes",
     "match": {"issuer": "https://oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLE",
               "namespace": "functions"}}
  ],
  "clusters": {"https://oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLE": "prod-eu"}
}
```

- **Grants** name each function's subject, e.g. for the role `web-api`:

  ```bash
  tsm allow group:serverless "gateway aws:111122223333:web-api" team/Api/Token
  ```

- **TLS:** without `TSM_GATEWAY_CERT` and `TSM_GATEWAY_KEY` each member makes
  a self-signed certificate at its start; several members behind one load
  balancer serve one certificate from those two variables. A load balancer
  passes TCP through (an AWS internal NLB); it must not end TLS, since the
  function checks the certificate the member signed.
- **Probes and monitoring:** `GET /health`, `/ready` and `/v1/version`
  on the same HTTPS address (protocol.md 6.32), which a load balancer may
  probe: `/ready` is `503` while the member is locked, its key file is not
  current or it drains. `/metrics` (Prometheus text) is served only on the
  operations listener, `TSM_METRICS_LISTEN` (loopback unless the address
  says otherwise); see the operator's guide, [Health, readiness and
  metrics][ops].
- **Limits:** 100 sessions a minute per subject; 10 failed proofs a minute
  from one address block it for an hour; the calls as the client endpoint's
  token bucket. A replayed AWS proof (or GCP token) is refused; an Azure or
  Kubernetes token may open several sessions until it ends, as the platform
  hands it out again.
- **In Kubernetes:** the chart's `gateway.enabled` (a Deployment enrolled by
  E4, a Service, the trust rules as `gateway.trust`, a NetworkPolicy);
  `deploy/cloud/aws/values-gateway-eks.yaml` puts it behind an internal NLB
  for Lambda functions in the VPC. It updates one member at a time
  (`maxSurge: 1`, `maxUnavailable: 0`): the new member is ready before the
  old one stops; the old one's `preStop` waits 5 seconds until it left the
  Service's endpoints, then its SIGTERM drains it (no new connection, open
  requests finish for up to 10 seconds; protocol.md 6.31).

The gateway's values in the tsm server's chart
(`tom_secrets_relay/deploy/helm/tom-secrets-server`):

| Value | Meaning | Default |
| --- | --- | --- |
| `gateway.enabled` | the gateway's Deployment, its service account, Service and NetworkPolicy | `false` |
| `gateway.image.repository`, `.tag`, `.digest`, `.pullPolicy` | the node image, versioned as the secrets service | `ghcr.io/al-the-bear/tom-secrets-node`, `tom_secrets_service`'s version at the chart's release |
| `gateway.replicas` | its members; more than one needs `tls.existingSecret` | `1` |
| `gateway.port` | the HTTPS port it listens on | `8443` |
| `gateway.readiness` | `exec` (`tsm status --ready`, every image) or `https` (`GET /ready`; service images 0.102.0 and later), answering by the same rule | `exec` |
| `gateway.group` | the server group it joins (shown in the notes) | — |
| `gateway.bundle.existingSecret` | the Secret holding the group's `bundle.json` | — |
| `gateway.enrollAudience` | the audience of its pods' enrollment tokens | `tsm` |
| `gateway.trust.rules`, `.clusters` | the platform identities it takes (`TSM_GATEWAY_TRUST`): rules in the enrollment rules' form, and the cluster name of each issuer | — |
| `gateway.tls.existingSecret` | a `kubernetes.io/tls` Secret every member serves; unset: each member makes a self-signed certificate | — |
| `gateway.service.type`, `.port`, `.annotations` | `ClusterIP`, or `LoadBalancer` with TCP passthrough | `ClusterIP`, `8443` |
| `gateway.allowFrom` | the NetworkPolicy peers allowed to its port (any when empty) | — |
| `gateway.serviceAccountName`, `.resources` | its service account, which the group's policy names, and its resources | `tsm-gateway`; 50m CPU and 128 MiB requested, 512 MiB limit |

### The function's side

In Dart, with `tom_secrets_provider`'s `gateway.dart`:

```dart
import 'package:tom_secrets_provider/gateway.dart';

final gateway = TomSecretsGatewayClient.fromEnvironment();
final token = (await gateway.get('team/Api/Token')).text;
```

Its configuration holds no secret: `TSM_GATEWAY` (`https://…`),
`TSM_GATEWAY_GROUP`, `TSM_GROUP_APPROVERS` (the group's approver public keys,
`approvers` of `tsm groups bundle <group>`), and where the platform cannot be
guessed `TSM_GATEWAY_PROOF` (`aws-sts`, `gcp`, `azure`, `kubernetes`). Values
are kept in the process with their versions, so a warm function asks once;
`refresh: true` asks again. A request whose connection the gateway refuses
or drops (a member restarted) is tried again for the retry window (10
seconds by default; protocol.md 6.31); the values held stay through it, and
a session the restarted gateway forgot is opened again. Every function
library does this, as every client library does for the secrets service.

In Go, with the module
`github.com/al-the-bear/tom_secrets_clients/clients/go/serverless` (the same
configuration):

```go
import "github.com/al-the-bear/tom_secrets_clients/clients/go/serverless"

gateway, err := serverless.GatewayClientFromEnvironment(nil)
v, err := gateway.Get(ctx, "team/Api/Token", serverless.GetOptions{})
token := v.Text()
```

The session's check needs ML-DSA-65, which Go's standard library does not
have, so this module takes `github.com/cloudflare/circl` (BSD-3); the base Go
client (`clients/go`, package `tsm`) stays on the standard library alone.

On Node.js (20.19 or later), with `@al-the-bear/tom-secrets-serverless` (the
same configuration; `@noble/post-quantum`, MIT, for ML-DSA-65):

```ts
import { GatewayClient } from '@al-the-bear/tom-secrets-serverless';

const gateway = GatewayClient.fromEnvironment();
const token = (await gateway.get('team/Api/Token')).text();
```

In Python (3.11 or later), with `tom-secrets-serverless` (the same
configuration; pyca `cryptography` for ML-DSA-65, Ed25519 and AES-GCM):

```python
import tsm_serverless

gateway = tsm_serverless.GatewayClient.from_environment()
token = gateway.get("team/Api/Token").text
```

In Java (17 or later), with `net.kyaw.tom:tom-secrets-serverless` (the same
configuration; Bouncy Castle, MIT, for ML-DSA-65, whose JDK version takes no
context):

```java
GatewayClient gateway = GatewayClient.fromEnvironment();
String token = gateway.get("team/Api/Token").text();
```

## A sealed bundle (L-C)

At deploy time, `tsm bundle` reads the values the function needs from the
secrets service in one request (one approval) and seals them into a
bundle: the values encrypted with AES-256-GCM under a fresh data key, the
data key wrapped by a key of the cloud's key management service (AWS KMS,
Google Cloud KMS or Azure Key Vault). The function opens it at cold start
with its own role, one KMS call; nothing else can, as long as only that
role may decrypt with the key.

### Sealing in the pipeline

A references file names what the function gets, one reference a line, a
field after `#`:

```text
# the web API
team/Db/Main
team/Db/Main#UserName
team/Api/Token
```

The pipeline seals it:

```bash
tsm bundle --refs function.refs \
  --kms aws:arn:aws:kms:eu-central-1:111122223333:key/web-api \
  --subject aws:111122223333:web-api --expires 30d --out secrets.tsmb
```

- **Who may read the values:** the pipeline runs `tsm` against a secrets
  service like any program: a grant for it (`tsm allow`), or command-line
  approvals answered by a person.
- **The KMS key** is reached with the pipeline's own cloud identity: AWS
  static keys or its role, the Google metadata server's service account, an
  Azure managed or workload identity. It needs encrypt permission (AWS
  `kms:Encrypt`, Google `cloudkms.cryptoKeyVersions.useToEncrypt`, Azure
  `wrapKey`).
- **`--expires`** (default 30 days, at most a year) is written into the
  bundle; the function refuses it after that.
- **`--subject`** names the function inside the bundle (shown, not checked).

### Opening it in the function

In Dart, with `tom_secrets_provider`:

```dart
import 'package:tom_secrets_provider/bundle.dart';

final bundle = await TomSecretsBundle.openFile('secrets.tsmb');
final password = bundle.value('team/Db/Main').text;
```

A Tom server reads `secret:bundle:team/Db/Main#UserName` from it once
`TomBundleSecretsProvider.file()` is registered (`TSM_BUNDLE` names the
file).

In Go, with the serverless module:

```go
bundle, err := serverless.OpenBundleFile(ctx, "secrets.tsmb", serverless.OpenOptions{})
v, err := bundle.Value("team/Db/Main")
password := v.Text()
```

On Node.js:

```ts
import { TomSecretsBundle } from '@al-the-bear/tom-secrets-serverless';

const bundle = await TomSecretsBundle.openFile('secrets.tsmb');
const password = bundle.value('team/Db/Main').text();
```

In Python:

```python
import tsm_serverless

bundle = tsm_serverless.Bundle.open_file("secrets.tsmb")
password = bundle.value("team/Db/Main").text
```

In Java:

```java
TomSecretsBundle bundle = TomSecretsBundle.openFile("secrets.tsmb");
String password = bundle.value("team/Db/Main").text();
```

Each unwraps the data key with the process's cloud identity: AWS the
function's credentials (Lambda's `AWS_ACCESS_KEY_ID` and so on, else a web
identity, the container's or the instance's role), Google Cloud the metadata
server's token, Azure workload identity or the managed identity. The format
is protocol.md 6.30; `protocol/vectors/serverless.json` holds bundles of each
KMS with the fake KMS's answers, which every library opens in its tests.
The conformance suite's gateway table (`tom_secrets_clients/conformance`)
runs every function library against one fake gateway and fake KMS: the
sessions it must refuse, `getMany` with an error in place, a forgotten
session, and bundles opened, expired, changed and refused.

## The Lambda extension

`tsm-lambda-extension` (in the Go serverless module,
`cmd/tsm-lambda-extension`) is an AWS Lambda external extension for
functions in any language. At INIT it reads the function's secrets once,
from the gateway or a bundle, and serves them on `127.0.0.1` until the
function shuts down. The function asks the extension instead of linking a
client:

```text
GET http://127.0.0.1:2774/v1/value?ref=team/Api/Token
X-Tsm-Token: <AWS_SESSION_TOKEN>
```

The answer is `{ref, value, encoding, version}` (`encoding` `utf8` or
`base64`); `/v1/values` answers all of them, `refresh=1` reads one again
through the gateway (a bundle's values are fixed), `/health` says whether
it is ready. Only the references in `TSM_LAMBDA_REFERENCES` are served, and
only to a request carrying the token: `TSM_LAMBDA_TOKEN`, by default
`AWS_SESSION_TOKEN`, which Lambda gives the function and its extensions
alike.

### Packaging it

Build it static for the function's architecture into a layer's
`extensions/` folder; the file name is the extension's name:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags=-s \
  -o layer/extensions/tsm-lambda-extension ./cmd/tsm-lambda-extension
(cd layer && zip -r ../tsm-lambda-extension.zip extensions)
aws lambda publish-layer-version --layer-name tsm-lambda-extension \
  --zip-file fileb://tsm-lambda-extension.zip \
  --compatible-architectures arm64
```

The function then names the layer and sets:

| Variable | What |
| --- | --- |
| `TSM_LAMBDA_REFERENCES` | the references it reads, `<ref>[#<field>]`, comma-separated or a JSON array |
| `TSM_BUNDLE` | a bundle packaged with the function (relative to its code); unset: the gateway |
| `TSM_GATEWAY`, `TSM_GATEWAY_GROUP`, `TSM_GROUP_APPROVERS` | the gateway, as above; the proof is `aws-sts` |
| `TSM_LAMBDA_PORT` | the port, default `2774` |

A fetch that fails (a refused grant, an unreachable gateway, a key the role
may not use) fails the function's INIT with the error type
`Extension.TsmUnavailable`; Lambda then retries at the next invocation.
The extension's log line names how long it took, never a value. Once
ready, it answers from the values it holds; a `refresh=1` while the
gateway restarts is tried again for the retry window, then answered `502`.

### The cold start

Measured in the AWS Lambda Runtime Interface Emulator
(`public.ecr.aws/lambda/provided:al2023`, arm64, on an M-series Mac), ten
cold starts per source, with a fake gateway and a fake AWS KMS on the same
machine, reached through Docker Desktop's network (`tom_secrets_build`'s
`:lambda`):

| Source | Ready after the extension's start (median, range) | Of which reading the values | The function's first read, round trip |
| --- | --- | --- | --- |
| the gateway | 17.5 ms (15.7–22.5) | 11.4 ms (9.8–16.8) | 27.4 ms (24.5–34.8) |
| a bundle | 12.0 ms (10.3–179.8) | 5.8 ms (4.7–67.7) | 21.4 ms (19.0–193.3) |

The gateway's reading is one TLS handshake, the session (the function's
proof, the member's composite signature and the approvers' statement
checked) and one `getMany` on the same connection; the bundle's one KMS call
and AES-GCM. Both stay under 30 ms; the single slow bundle start was the
emulator's host, not the extension. In a VPC the network adds its round
trips; the extension binary is 6.7 MB, static.

### The KMS key's policy

Only the function's role may decrypt. On AWS:

```json
{
  "Sid": "the web API opens its bundles",
  "Effect": "Allow",
  "Principal": {"AWS": "arn:aws:iam::111122223333:role/web-api"},
  "Action": "kms:Decrypt",
  "Resource": "*",
  "Condition": {
    "StringLike": {"kms:EncryptionContext:tom-data-key": "tsm-bundle:*"}
  }
}
```

The pipeline's role gets `kms:Encrypt` the same way. On Google Cloud grant
the function's service account `roles/cloudkms.cryptoKeyDecrypter` on the
key, on Azure the function's managed identity the key's `unwrapKey`
permission.

### Rotation: redeploy or refresh

A bundle holds the values of its deploy. When a secret is rotated:

- **Redeploy.** Seal a new bundle and deploy the function with it. Rotate
  first, then redeploy every function whose bundle holds the secret, before
  the old value stops working.
- **Expiry as the backstop.** A function not redeployed stops when its
  bundle expires, rather than running on with an old value. Choose the
  expiry shorter than the longest time a rotated value may stay in use.
- **Where a redeploy at each rotation is too slow**, use a synced store
  (L-D), which follows a rotation within a minute.

Each value carries its version (the entry's last modification and the store
revision); a function may log it to tell which values it runs with.

## Sync to the cloud's secret store (L-D)

A group member in server mode keeps chosen secrets in the cloud's own
secret store, and the function reads them there with its role, through the
cloud's SDK or its secrets extension.

> **The cloud store's access control is then the guard.** Everyone its IAM
> lets read a synced secret reads it: the function's role, and the cloud
> account's administrators. tsm's audit records each write (`synced`), not
> the reads that follow.

### Choosing the secrets

Nothing is synced unless an entry asks for it. Its field
`tsm.sync.<store>` names the secret in that store:

| Store | `tsm sync --to` | Field | A name |
| --- | --- | --- | --- |
| AWS Secrets Manager | `aws-secrets-manager` | `tsm.sync.aws-secrets-manager` | `prod/web/db-password` |
| AWS Systems Manager Parameter Store (SecureString) | `aws-ssm` | `tsm.sync.aws-ssm` | `/prod/web/db-password` |
| Google Secret Manager | `gcp-secret-manager` | `tsm.sync.gcp-secret-manager` | `prod-web-db-password` |
| Azure Key Vault | `azure-key-vault` | `tsm.sync.azure-key-vault` | `prod-web-db-password` |

The secret holds the entry's Password. With `tsm.sync.<store>.keys`
(`username=UserName,password=Password`) it holds a JSON object of the named
fields instead. A binary value is not synced.

**Production secrets need the approvers' exception.** An entry outside a
development vault is synced only under a grant `cloud-sync <store>/<name>`
that names that one secret, allowed, with an expiry, `<name>` the store's
name the controller runs with:

```bash
tsm allow group:serverless "cloud-sync aws-secrets-manager/prod" \
  team/Db/Main --expires 90d
```

Without it the entry is refused (`production`), printed at every pass and
audited once.

### Running the sync

```bash
tsm sync --to aws-secrets-manager --name prod --region eu-central-1
```

It runs on a group member in server mode, as a long-running process (a
container with `TSM_SYNC="--to aws-secrets-manager --name prod"` in the node
image runs it beside the service). Every `--interval` seconds (default 60)
it asks the service what to write, writes what changed and deletes what no
entry asks for any more:

- **Labels:** every secret it writes is tagged `tom-writer:
  tom-secrets-manager`, `tsm-version` (the entry's version, in milliseconds)
  and, where the store's tags take it, `tsm-reference` (not on Google Secret
  Manager, whose labels are lower-case words). Rotations are followed by the
  version.
- **Another writer's secret** of the same name is never overwritten nor
  deleted; the pass reports it.
- **Deleting:** a secret no entry asks for is deleted for good (AWS Secrets
  Manager without a recovery window), so a re-enabled entry can create it
  again.

Its identity needs write access to the names it keeps, and no more:

| Store | Identity | Options |
| --- | --- | --- |
| AWS | static keys where set, else the role it runs under | `--region` (default `AWS_REGION`), `--endpoint` |
| Google Cloud | `GOOGLE_APPLICATION_CREDENTIALS` where set, else the metadata server's service account | `--project` (default `GOOGLE_CLOUD_PROJECT`), `--endpoint` |
| Azure | a service principal (`AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`) where set, else workload or managed identity | `--vault` (default `AZURE_KEYVAULT_URL`) |

## Examples

### AWS Lambda

With the gateway: the function runs in the VPC's subnets, its execution role
is the subject (`gateway aws:<account>:<role>`), and it opens one session in
its initialisation; the gateway listens behind an internal NLB. A function
in any language takes the Lambda extension's layer and reads
`http://127.0.0.1:2774/v1/value?ref=…`; a Node.js or Go function can link
the client instead, in its initialisation. On Node.js, outside the handler:

```ts
import { GatewayClient } from '@al-the-bear/tom-secrets-serverless';

const gateway = GatewayClient.fromEnvironment();

export const handler = async () => {
  const token = (await gateway.get('team/Api/Token')).text();
  // a warm container asks no more: the value is kept
};
```

In Go:

```go
var gateway *serverless.GatewayClient

func init() {
	var err error
	gateway, err = serverless.GatewayClientFromEnvironment(nil)
	if err != nil {
		panic(err)
	}
}
```

On Java 21, the client in a static field, so a warm container reuses it:

```java
public final class Handler implements RequestHandler<Object, String> {
    private static final GatewayClient GATEWAY = open();

    private static GatewayClient open() {
        try {
            return GatewayClient.fromEnvironment();
        } catch (ServerlessException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public String handleRequest(Object event, Context context) {
        try {
            String token = GATEWAY.get("team/Api/Token").text(); // kept
            return "ok";
        } catch (ServerlessException e) {
            throw new IllegalStateException(e);
        }
    }
}
```

With a bundle: package `secrets.tsmb` with the function and open it in the
handler's initialisation (outside the handler, so a warm container does not
open it again; on Node.js `const bundle = await
TomSecretsBundle.openFile('secrets.tsmb')` at the top of an ES module).
The function's execution role is the KMS key's decrypter; Lambda hands its
credentials to the function in `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`
and `AWS_SESSION_TOKEN`, which the bundle reads.

With a synced store: the function reads `prod/web/db-password` from Secrets
Manager with its role (`secretsmanager:GetSecretValue` on that name), or
through the AWS Parameters and Secrets Lambda Extension.

### Google Cloud Run and Cloud Functions

With a bundle: the service's service account holds
`roles/cloudkms.cryptoKeyDecrypter` on the key; the bundle takes its token
from the metadata server. With the gateway: the service's service account is
the subject (`gateway gcp:<project>:<email>`), its proof the metadata
server's identity token (`TSM_GATEWAY_PROOF=gcp`), and Cloud Run reaches the
gateway through a Serverless VPC Access connector or Direct VPC egress:

```go
gateway, _ := serverless.GatewayClientFromEnvironment(nil) // in main, once
http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
	v, err := gateway.Get(r.Context(), "team/Api/Token", serverless.GetOptions{})
	// v is kept: the next request does not ask again.
})
```

In Python, opened once at import:

```python
import tsm_serverless
from flask import Flask

gateway = tsm_serverless.GatewayClient.from_environment()
app = Flask(__name__)


@app.get("/")
def index():
    token = gateway.get("team/Api/Token").text  # kept after the first request
    ...
```

With a synced store: mount the secret as a volume
or an environment variable (`--set-secrets
DB_PASSWORD=prod-web-db-password:latest`); the service account needs
`roles/secretmanager.secretAccessor` on it.

### Azure Functions

With a bundle: the function app's managed identity may `unwrapKey` with the
Key Vault key; the bundle takes its token from the App Service identity
endpoint (`IDENTITY_ENDPOINT`). With the gateway: the managed identity is the
subject (`gateway azure:<tenant>:<object id>`), its proof the identity's
token for `api://tsm-enroll` (`TSM_GATEWAY_PROOF=azure`), with VNet
integration to reach the gateway; a Go custom handler opens it as on Cloud
Run, and a bundle with `serverless.OpenBundleFile`. With a synced store: a
Key Vault reference
in the app settings, with the managed identity's `get` permission on
secrets:

```text
@Microsoft.KeyVault(SecretUri=https://<vault>.vault.azure.net/secrets/prod-web-db-password/)
```

## Configuration

The entry fields and variables are in the
[configuration reference](configuration.md): the gateway's
`TSM_GATEWAY_LISTEN`, `TSM_GATEWAY_TRUST`, `TSM_GATEWAY_CERT`,
`TSM_GATEWAY_KEY` and `TSM_METRICS_LISTEN`; the function's `TSM_GATEWAY`,
`TSM_GATEWAY_GROUP`, `TSM_GROUP_APPROVERS`, `TSM_GATEWAY_PROOF` and
`TSM_BUNDLE`; the Lambda extension's `TSM_LAMBDA_REFERENCES`,
`TSM_LAMBDA_TOKEN` and `TSM_LAMBDA_PORT`; `tsm.sync.<store>` and the cloud
identities' variables. `tsm bundle` and `tsm sync` are in the tsm guide:
[tsm_user_guide.md](https://github.com/al-the-bear/tom_secrets_clients/blob/main/clients/dart/tsm/doc/tsm_user_guide.md).

[ops]: ../tom_secrets_service/doc/user_guide.md#health-readiness-and-metrics
