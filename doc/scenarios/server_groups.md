# Server groups

Several servers serving the same vaults: the instances of a web service
behind a load balancer, an autoscaling group, the nodes of a cluster. A
server group's members share one key file, `hosts/groups/<group>.tsmx` in
the group's control location, sealed to each active member's own slot and
to the approvers'; it holds the vaults, the grants, the pins, the vault
versions no member may go below and the approvers' member statement. A
machine built from the same image joins by enrollment and is removed on
its own; nobody pins a member, so a replaced instance is the same as any
other. [How to choose](index.md) compares this with the other setups;
[isolated servers](isolated_servers.md) explains server mode and the
enrollment ways.

## Adding and removing members

- **Creating a group.** `tsm groups create <group> --vault <name>` or "New
  server group…" on the app's Pairing screen: its name, its vaults, the
  relays and its control location; optionally a tsm server machines post
  their requests to.
- **Adding a member.** By E1 (`tsm pair --server --group <group>`), E2 (a
  request file admitted), E3 (a single-use token) or E4 (its platform
  identity under the group's enrollment policy). The approvers write the
  member into the key file; its first fetch serves the group's vaults.
- **Its own token.** Each member may read with a fine-grained token of its
  own, sealed to its slot alone (`tsm groups member-token`); once every
  member has one, the file carries none of the vaults' tokens.
- **Removing a member.** `tsm groups remove <group> <device>` or
  "Remove…": a device change like a revocation, the key file written again
  without its slot; the others go on serving. A member taken over is
  declared compromised, and the report offers to rotate the group's
  vaults.
- **Moving the key file.** `tsm groups move` writes it at the new place
  and leaves a pointer the members follow without enrolling again.

## Autoscaling

An autoscaling group enrolls by platform identity: the enrollment policy
(`tsm groups policy <group> --rule <platform>:<name>=<value>,... --max N
--autoscaling`) names the narrowest account and role (or project and
service account, tenant and principal, cluster issuer and namespace) that
may join and the most members. An enrollment agent admits a covered
machine at once; a member admitted by the policy that sends no audit for
`--stale-after` (24 hours by default) is removed. The approvers see a
replaced instance as such ("Replaced by …") and raise no first-use alerts
for the programs it took over. A policy trusts whoever controls what its
rules name: an account's administrator can start a machine that joins.

**Which identity an Azure member proves.** A VM or scale set proves its
managed identity (a user-assigned one when `AZURE_CLIENT_ID` names it). A
pod on AKS with workload identity set up (the service account annotated
`azure.workload.identity/client-id`, the pod labelled
`azure.workload.identity/use: "true"`) proves the pod's own user-assigned
identity; without it, the node pool's, which every pod on those nodes
shares. Name the identity's object id in the rule
(`azure:tenant=…,principal=…`): a token without `xms_mirid` is admitted
only by a rule naming its principal.

## The members' security profile

`tsm groups profile <group> production|dev-server|dev-workstation` (or the
group's "Security profile…" in the app) sets the profile every member
takes: a statement for the group in its key file, so a machine that joins
later takes it too, unless a member was given one of its own. A
development profile needs the master password typed again; the vaults the
profile may not serve leave the group in the same write.

## Updates

Members keep their state on a volume or as sealed state, or keep none and
enroll again at each start; programs keep their grants through release
statements, signer grants or an approval ahead; the service is replaced one
member after the other. [Operations](operations.md) has each scenario's
procedure.

<!-- scenario-generated: scenario server-group -->

## A group of servers from images

Every instance of one application server joins a group by its cloud identity and
shares the group's key file.

**Why this setup.** Instances join by the identity their platform proves, under
a policy an approver signed; the image holds no key or token, and a member that
falls silent is removed by itself.

**Effort:** medium. **What you need:**

- An approver (your desktop) to create the group and sign its policy
- The cloud identity the instances run as (an AWS role)
- An image pipeline

| Choice | Taken | What it means |
| --- | --- | --- |
| Setup | No tsm server (`none`) | Vaults in a GitHub repository or a folder, reached directly by every device; no server of your own. |
| Reach | The vault store directly (`direct`) | Devices read and write the GitHub repository or folder themselves. |
| Storage | A GitHub repository (`github`) | Encrypted vault files in a private repository. |
| Backups | Copies and history (`B0`) | Every device's copy and the repository's history; for vaults without a server. |
| Owner key | No owner (`none`) | Without a server there is no owner key; the vaults' keys are yours. |
| Enrollment | Platform identity (`E4`) | The cloud or cluster identity, matched against a signed policy. |
| Enrollment | Enrollment token (`E3`) | A single-use token for one hour, for a machine that keeps its state. |
| Delivery | The service on the machine (`host`) | Programs ask the local service; tsm run and the client libraries. |
| Delivery | Environment profiles (tsm env) (`env-profile`) | A program started with several secrets by tsm env and a profile entry in a vault: the variables, their references and deliveries in one entry shared by every machine and overlaid per environment, one approval for the whole run, each value delivered as the profile decided (env, a file or a pipe). Against tsm run --map / --env-file, whose list lives on each machine and is approved per command line: a changed profile asks again, so change it while an approver can answer. |

### What a compromise exposes

**The identity keys of its unattended machines** are protected at: system (the
system install); tpm (sealed to the TPM).

**A rebuilt binary run by an ordinary user.** Nothing on production: each member
keeps its identity key behind the system install or as a root service in its
container.

**Root or an administrator.** Every vault the group serves, from any one member
(they share the group key file); a member found compromised is removed alone and
its slot leaves the file.

### Recommendations

- Use E4 with a policy naming the instance role; E3 only for machines that keep
  state.
- Run an enrollment agent so the group grows while no person is there.
- Bring new program versions with release statements from the pipeline.
- Start the members' programs and deploy scripts with tsm env and one profile
  entry for the group, overlaid per environment: one approval for the group, no
  list baked into the image; a changed profile asks again, so change it while an
  approver can answer.

### Your values

The steps and files below write each value as `{{id}}`; the setup assistant
fills them in.

| Value | What it is | Example |
| --- | --- | --- |
| `group` | The group's name | `web` |
| `vault` | A vault the group serves | `web` |
| `account` | The cloud account (AWS account id, Google Cloud project, Azure tenant id) | `123456789012` |
| `role` | The identity the instances run as (AWS role, Google service account name, Azure managed identity's principal id) | `web-instance` |

### Steps

**1. Create the group** (On your desktop; the app does it: its serverGroups
screen). group.create on an approver with the vaults the group serves.

```bash
tsm groups create {{group}} --vault {{vault}}
```

*Check:* tsm groups list names {{group}} with its vaults.

```bash
tsm groups list
```

*When it fails:* Creating a group asks for the master password; a vault must be
one of the primary's list.

**2. Set the policy** (On your desktop; AWS only; the app does it: its
serverGroups screen). The account and role that may join, and the agent that
adds them.

```bash
tsm groups policy {{group}} --rule aws:account={{account}},role=arn:aws:iam::{{account}}:role/{{role}} --max 32
```

*Check:* tsm groups policy {{group}} names the rule in force.

```bash
tsm groups policy {{group}}
```

*When it fails:* A rule names at least its account; this device must be one of
the policy's agents to admit without a person.

**3. Set the policy** (On your desktop; Google Cloud only; the app does it: its
serverGroups screen). The project and service account that may join, and the
agent that adds them.

```bash
tsm groups policy {{group}} --rule gcp:project={{account}},serviceAccount={{role}}@{{account}}.iam.gserviceaccount.com --max 32
```

*Check:* tsm groups policy {{group}} names the rule in force.

```bash
tsm groups policy {{group}}
```

*When it fails:* A rule names at least its project; this device must be one of
the policy's agents to admit without a person.

**4. Set the policy** (On your desktop; Azure only; the app does it: its
serverGroups screen). The tenant and managed identity that may join, and the
agent that adds them.

```bash
tsm groups policy {{group}} --rule azure:tenant={{account}},principal={{role}} --max 32
```

*Check:* tsm groups policy {{group}} names the rule in force.

```bash
tsm groups policy {{group}}
```

*When it fails:* A rule names at least its tenant; this device must be one of
the policy's agents to admit without a person.

**5. Choose the members' security profile** (On your desktop; the app does it:
its serverGroups screen). The profile every member takes (production unless you
choose a development one); the vaults it may not serve leave the group.

```bash
tsm groups profile {{group}} {{securityProfile}}
```

*Check:* tsm groups list names the group's profile; a member's tsm status shows
it.

```bash
tsm groups list
```

*When it fails:* A development profile asks for the master password and needs
command-line approvals on; a dev-server serves development vaults only.

**6. Bake the image** (In the deployment pipeline). The service and a bootstrap
naming the group, never a key or token.

```bash
tsm groups bundle {{group}} --out bundle.json
tsm doctor --image <image folder or image>
```

*Check:* tsm doctor --image finds no key, token or data directory in the image;
a new instance appears in tsm groups members {{group}}.

```bash
tsm groups members {{group}}
```

*When it fails:* An instance that does not join logs its refusal
(enrollment_refused); its proof must match the rule.

### Configuration files

Filled with your values by the setup assistant; a `<...>` says where a secret
comes from, never the secret.

`enrollment-policy.sh` (AWS):

```bash
tsm groups policy {{group}} \
  --rule aws:account={{account}},role=arn:aws:iam::{{account}}:role/{{role}} \
  --max 32 --stale-after 24h
```

`enrollment-policy.sh` (Google Cloud):

```bash
tsm groups policy {{group}} \
  --rule gcp:project={{account}},serviceAccount={{role}}@{{account}}.iam.gserviceaccount.com \
  --max 32 --stale-after 24h
```

`enrollment-policy.sh` (Azure):

```bash
tsm groups policy {{group}} \
  --rule azure:tenant={{account}},principal={{role}} \
  --max 32 --stale-after 24h
```

`tsm-start.service` (AWS):

```ini
[Unit]
Description=Tom Secrets Manager service of the group {{group}}
After=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
Environment=TSM_ENROLL_PROOF=aws-sts
Environment=TSM_ENROLL_BUNDLE_FILE=/etc/tsm/bundle.json
ExecStart=/usr/local/bin/tsm start --unlock

[Install]
WantedBy=multi-user.target
```

`tsm-start.service` (Google Cloud):

```ini
[Unit]
Description=Tom Secrets Manager service of the group {{group}}
After=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
Environment=TSM_ENROLL_PROOF=gcp
Environment=TSM_ENROLL_BUNDLE_FILE=/etc/tsm/bundle.json
ExecStart=/usr/local/bin/tsm start --unlock

[Install]
WantedBy=multi-user.target
```

`tsm-start.service` (Azure):

```ini
[Unit]
Description=Tom Secrets Manager service of the group {{group}}
After=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
Environment=TSM_ENROLL_PROOF=azure
Environment=TSM_ENROLL_BUNDLE_FILE=/etc/tsm/bundle.json
ExecStart=/usr/local/bin/tsm start --unlock

[Install]
WantedBy=multi-user.target
```

**Specified in** protocol.md sections 5.9, 6.27, 6.28, 6.31; how it is kept
running and updated: [operations](operations.md#a-group-of-servers-from-images).

<!-- /scenario-generated -->

<!-- scenario-generated: scenario server-group-enclave -->

## A group of servers with keys in a Nitro enclave

Every instance of one application server on AWS runs the service in a Nitro
enclave: KMS releases the group's sealed state only to the measured enclave
image, the parent instance forwards its programs.

**Why this setup.** Root on an instance reads only the values the grants give
its programs, never the vaults whole: the keys are in an enclave the KMS
releases them to after checking its measured image.

**Effort:** high. **What you need:**

- AWS instances with Nitro Enclaves enabled
- A KMS key whose policy names the enclave image's PCRs
- The enclave image built reproducibly (buildkit :pipeline ci -- :enclave)

| Choice | Taken | What it means |
| --- | --- | --- |
| Setup | No tsm server (`none`) | Vaults in a GitHub repository or a folder, reached directly by every device; no server of your own. |
| Reach | The vault store directly (`direct`) | Devices read and write the GitHub repository or folder themselves. |
| Storage | A GitHub repository (`github`) | Encrypted vault files in a private repository. |
| Backups | Copies and history (`B0`) | Every device's copy and the repository's history; for vaults without a server. |
| Owner key | No owner (`none`) | Without a server there is no owner key; the vaults' keys are yours. |
| Enrollment | Platform identity (`E4`) | The cloud or cluster identity, matched against a signed policy. |
| Enrollment | Enrollment token (`E3`) | A single-use token for one hour, for a machine that keeps its state. |
| Delivery | The service on the machine (`host`) | Programs ask the local service; tsm run and the client libraries. |
| Delivery | Environment profiles (tsm env) (`env-profile`) | A program started with several secrets by tsm env and a profile entry in a vault: the variables, their references and deliveries in one entry shared by every machine and overlaid per environment, one approval for the whole run, each value delivered as the profile decided (env, a file or a pipe). Against tsm run --map / --env-file, whose list lives on each machine and is approved per command line: a changed profile asks again, so change it while an approver can answer. |

### What a compromise exposes

**The identity keys of its unattended machines** are protected at: measured (a
Nitro enclave).

**A rebuilt binary run by an ordinary user.** Nothing: the vaults and their keys
are inside the enclave, which no process of the parent instance reaches; a
rebuilt service on the parent gets no key from KMS.

**Root or an administrator.** The values its grants give the programs on that
instance, as they receive them (root can impersonate them to the parent); never
the vaults, their other secrets or their keys, which KMS releases only to the
measured image. An enclave image built by someone else is refused by the key
policy.

### Recommendations

- Write the key policy with tsm server enclave-policy only, from the group's
  signed release statements.
- Build the image with buildkit :pipeline ci -- :enclave and keep its signing
  key offline.
- Give the parent role only kms:Decrypt with a recipient; never the key's
  administration.
- Start the members' programs and deploy scripts with tsm env and one profile
  entry for the group, overlaid per environment: one approval for the group, no
  list baked into the image; a changed profile asks again, so change it while an
  approver can answer.

### Your values

The steps and files below write each value as `{{id}}`; the setup assistant
fills them in.

| Value | What it is | Example |
| --- | --- | --- |
| `group` | The group's name | `web-api` |
| `region` | The AWS region | `eu-central-1` |
| `kmsKey` | The KMS key's ARN | `arn:aws:kms:eu-central-1:123456789012:key/1234abcd` |
| `role` | The instances' role ARN | `arn:aws:iam::123456789012:role/web-api` |
| `bucket` | The bucket of the sealed state | `tsm-state` |
| `member` | A member's name | `web-api-1` |

### Steps

**1. Build the enclave image** (On an administrator's machine). buildkit -p
tom_secrets_build :pipeline ci -- :enclave; its enclave.pcrs.json and EIF in the
release folder.

```bash
buildkit :pipeline ci -- :enclave
```

*Check:* release/enclave-&lt;version&gt;/ holds the EIF and enclave.pcrs.json;
two builds have the same PCRs.

*When it fails:* The build runs nitro-cli in a container; Docker must run.

**2. Seal a member's state** (On the server). Set a member up on one instance
(E4), tsm state seal --to aws:KEY --store s3://...

```bash
tsm state seal --to aws:{{kmsKey}} --store s3://{{bucket}}/{{group}}/{{member}}.tsmstate
```

*Check:* tsm status names the state sealed.

```bash
tsm status
```

*When it fails:* The group's policy must allow sealed state (tsm groups policy
--sealed-state).

**3. Write the key policy** (On your desktop). On an approver, tsm server
enclave-policy GROUP --kms-key ARN --region R --principal ROLE --release
STATEMENT.

```bash
tsm server enclave-policy {{group}} --kms-key {{kmsKey}} --region {{region}} --principal {{role}} --release <enclave release statement>
```

*Check:* The KMS key's policy names the expected PCRs.

*When it fails:* The approver needs an AWS identity that may put the key policy.

**4. Start the parent and the enclave** (On the server). tsm enclave parent
/etc/tsm/enclave-parent.json, then nitro-cli run-enclave; tsm status shows
protection measured.

```bash
sudo systemctl enable --now tsm-enclave-parent.service
```

*Check:* tsm status shows the identity protection measured.

```bash
tsm status
```

*When it fails:* tsm doctor names enclave_not_running or enclave_unexpected; a
KMS refusal names its PCRs and those expected.

### Configuration files

Filled with your values by the setup assistant; a `<...>` says where a secret
comes from, never the secret.

`enclave-parent.json`:

```json
{"channel": "vsock:3:5005",
 "dataDirectory": "/var/lib/tsm/data",
 "sealedState": "s3://{{bucket}}/{{group}}/{{member}}.tsmstate",
 "kms": {"region": "{{region}}"},
 "expectedPcrs": "/opt/tsm/enclave.pcrs.json"}
```

`tsm-enclave-parent.service`:

```ini
[Unit]
Description=Tom Secrets Manager enclave parent of the group {{group}}
After=network-online.target nitro-enclaves-allocator.service

[Service]
ExecStart=/usr/local/bin/tsm enclave parent /etc/tsm/enclave-parent.json --foreground
ExecStartPost=/usr/bin/nitro-cli run-enclave --eif-path /opt/tsm/tom-secrets-enclave.eif --cpu-count 2 --memory 2048
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

**Specified in** protocol.md sections 5.9, 6.11, 6.28, 6.31; how it is kept
running and updated:
[operations](operations.md#a-group-of-servers-with-keys-in-a-nitro-enclave).

<!-- /scenario-generated -->
