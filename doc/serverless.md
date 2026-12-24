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
| L-B network gateway | a group member in the VPC with an HTTPS client endpoint | asks the gateway at cold start with its platform identity | a service to run in the VPC; the freshest values | no |
| L-C sealed bundle | `tsm bundle` in the deploy pipeline | from a file deployed with it, opened with one KMS call | the values of the deploy: a rotation needs a redeploy | yes |
| L-D sync to the cloud's store | `tsm sync` on a group member | from AWS Secrets Manager, Parameter Store, Google Secret Manager or Azure Key Vault, with its own role | the cloud store's access control becomes the guard; tsm's audit ends at the write | yes |

Choose L-A where it is enough. Between L-C and L-D: a bundle keeps the
values out of every cloud store (only the function's role can open it) but
fixes them at deploy; a synced store follows rotations within a minute but
shows the values to everyone the cloud store's access control lets read
them.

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
file). The other client libraries open bundles too once they carry it; the
format is protocol.md 6.30.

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

With a bundle: package `secrets.tsmb` with the function and open it in the
handler's initialisation (outside the handler, so a warm container does not
open it again). The function's execution role is the KMS key's decrypter;
Lambda hands its credentials to the function in `AWS_ACCESS_KEY_ID`,
`AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN`, which the bundle reads.

With a synced store: the function reads `prod/web/db-password` from Secrets
Manager with its role (`secretsmanager:GetSecretValue` on that name), or
through the AWS Parameters and Secrets Lambda Extension.

### Google Cloud Run and Cloud Functions

With a bundle: the service's service account holds
`roles/cloudkms.cryptoKeyDecrypter` on the key; the bundle takes its token
from the metadata server. With a synced store: mount the secret as a volume
or an environment variable (`--set-secrets
DB_PASSWORD=prod-web-db-password:latest`); the service account needs
`roles/secretmanager.secretAccessor` on it.

### Azure Functions

With a bundle: the function app's managed identity may `unwrapKey` with the
Key Vault key; the bundle takes its token from the App Service identity
endpoint (`IDENTITY_ENDPOINT`). With a synced store: a Key Vault reference
in the app settings, with the managed identity's `get` permission on
secrets:

```text
@Microsoft.KeyVault(SecretUri=https://<vault>.vault.azure.net/secrets/prod-web-db-password/)
```

## Configuration

The entry fields and variables are in the
[configuration reference](configuration.md) (`tsm.sync.<store>`,
`TSM_BUNDLE`, the cloud identities' variables); `tsm bundle` and `tsm sync`
in the tsm guide:
[tsm_user_guide.md](https://github.com/al-the-bear/tom_secrets_clients/blob/main/clients/dart/tsm/doc/tsm_user_guide.md).
