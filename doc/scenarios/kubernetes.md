# Kubernetes

Pods get their secrets in one of four ways. Each is a scenario below; the
[Kubernetes guide](../kubernetes.md) has the chart values, RBAC and a pod's
spec in full. [How to choose](index.md) compares them with the other
setups.

<!-- scenario-generated: options delivery -->

| Id | Name | What it is |
| --- | --- | --- |
| `apps` | The apps | The desktop and phone apps, browser extension and autofill. |
| `host` | The service on the machine | Programs ask the local service; tsm run and the client libraries. |
| `env-profile` | Environment profiles (tsm env) | A program started with several secrets by tsm env and a profile entry in a vault: the variables, their references and deliveries in one entry shared by every machine and overlaid per environment, one approval for the whole run, each value delivered as the profile decided (env, a file or a pipe). Against tsm run --map / --env-file, whose list lives on each machine and is approved per command line: a changed profile asks again, so change it while an approver can answer. |
| `K-A` | Node service | A DaemonSet identifying pods through the kubelet. |
| `D-A` | Docker host service | The host's service identifying containers through the Docker Engine, by Compose project and service. |
| `K-B` | CSI provider | Values mounted as tmpfs files by the Secrets Store CSI driver. |
| `K-C` | Sidecar per pod | A service beside each pod's application. |
| `K-D` | Kubernetes Secrets | Values synced into Secret objects; their readers read them. |
| `L-A` | Derived credentials only | Only short-lived credentials reach the function. |
| `L-B` | Network gateway | Functions ask a gateway that checks their platform identity. |
| `L-C` | Sealed bundle | Values sealed at deploy to a KMS key only the function's role opens. |
| `L-D` | Cloud secret store | Values synced into the cloud's secret store. |

<!-- /scenario-generated -->

## The four ways compared

| Way | Who asks | What names the pod | Where the value is | Gives up |
| --- | --- | --- | --- | --- |
| K-A, node service | The pod's program, through the node's socket | Its pod UID from the cgroup, its namespace, service account and image digest from the kubelet | In the program's memory | A pod's program is followed by its connector, not pinned to a file |
| K-B, CSI provider | The Secrets Store CSI driver at the mount | The pod's service-account token for `tsm-csi`, checked by TokenReview | A tmpfs file in the pod | Values on a file in the pod, refreshed at the driver's rotation |
| K-C, sidecar | The pod's program, through a socket in an `emptyDir` | The pod itself (each pod enrolls) | In the program's memory | One enrolled member per pod; no image digest |
| K-D, sync into Secrets | Kubernetes' own readers | Nothing: whoever may read the Secret | A Secret object in etcd | Every reader of the Secret has the value; production secrets only by exception |

## The chart and RBAC

The chart `deploy/helm/tom-secrets-server` installs each way:
`nodeService.enabled` (the DaemonSet, its account with `nodes/proxy`
`get` on its own node, hostPID and the hostPath socket, a NetworkPolicy),
`nodeService.csi` (the provider socket, the audience, TokenReview with
`tokenreviews` `create`), the named templates of the sidecar for another
chart's pod template, and `sync.enabled` (a one-replica Deployment with a
Role on Secrets in each namespace it writes). Grants name pods as `k8s
<cluster>/<namespace>/<serviceAccount>`, optionally pinned to an image
digest, a program in the container or an image signer (`signer
<identity>|<issuer>`, verified offline against a Sigstore trust root).

## The limits

- Root on a node can pose as any pod on it: the node service and the CSI
  provider trust the node.
- A pod whose service account no grant names is refused at connect; a
  changed image is refused where the grant pins the digest.
- K-D is the weakest: the value leaves the service, and a production
  secret is synced only under the approvers' exception, a grant naming
  that one reference with an expiry.
- Checked in kind on mbp (`:node-kind` in `tom_secrets_build`): the
  DaemonSet enrolled, granted and refused pods, the CSI driver's mount and
  rotation, a sidecar pod enrolling in about seven seconds.

<!-- scenario-generated: scenario kubernetes-node-service -->

## Kubernetes with a node service

A DaemonSet runs the service on each node; pods ask it through a socket and are
identified by namespace, service account and image.

**Why this setup.** The strongest Kubernetes way: each pod asks the service on
its node and is named by its service account and image, nothing lands in etcd,
and every value is audited.

**Effort:** medium. **What you need:**

- A cluster with an OIDC issuer and a privileged namespace for the DaemonSet
- helm and kubectl with cluster-admin rights
- An approver to create the group and its grants

| Choice | Taken | What it means |
| --- | --- | --- |
| Setup | No tsm server (`none`) | Vaults in a GitHub repository or a folder, reached directly by every device; no server of your own. |
| Reach | The vault store directly (`direct`) | Devices read and write the GitHub repository or folder themselves. |
| Storage | A GitHub repository (`github`) | Encrypted vault files in a private repository. |
| Backups | Copies and history (`B0`) | Every device's copy and the repository's history; for vaults without a server. |
| Owner key | No owner (`none`) | Without a server there is no owner key; the vaults' keys are yours. |
| Enrollment | Platform identity (`E4`) | The cloud or cluster identity, matched against a signed policy. |
| Delivery | Node service (`K-A`) | A DaemonSet identifying pods through the kubelet. |

### What a compromise exposes

**The identity keys of its unattended machines** are protected at: system (the
system install).

**A rebuilt binary run by an ordinary user.** Nothing: the service runs as root
on the node and keeps its identity key in root's file; a pod reaches it only
through the socket and its grants.

**Root or an administrator.** Root on a node reads every vault the node serves
and can pose as any pod on it; cluster administrators who can schedule a
privileged pod are root on the nodes.

### Recommendations

- Pin images by digest or Sigstore signer in the grants.
- Mount the socket only into the namespaces that may use it.

### Your values

The steps and files below write each value as `{{id}}`; the setup assistant
fills them in.

| Value | What it is | Example |
| --- | --- | --- |
| `cluster` | The cluster's name | `prod-eu` |
| `group` | The group of the node services | `k8s-prod-nodes` |
| `issuer` | The cluster's OIDC issuer | `https://oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLE` |
| `namespace` | The workload's namespace | `web` |
| `serviceAccount` | The workload's service account | `web-api` |
| `vault` | A vault the pods read | `web` |

### Steps

**1. Create the group and its policy** (On your desktop; the app does it: its
serverGroups screen). A Kubernetes rule naming the cluster's issuer and the
DaemonSet's service account.

```bash
tsm groups create {{group}} --vault {{vault}}
tsm groups policy {{group}} --rule kubernetes:issuer={{issuer}},namespace=tsm,serviceAccount=tsm-tom-secrets-server-node
tsm groups bundle {{group}} --out bundle.json
```

*Check:* tsm groups policy {{group}} names the Kubernetes rule.

```bash
tsm groups policy {{group}}
```

*When it fails:* An issuer the approver cannot reach needs its key set (--jwks
FILE).

**2. Deploy the DaemonSet** (With kubectl and helm). The chart's node service
(nodeService.enabled) in a privileged namespace, the group's bundle as a Secret.

```bash
kubectl create namespace tsm
kubectl label namespace tsm pod-security.kubernetes.io/enforce=privileged
kubectl -n tsm create secret generic tsm-node-bundle --from-file=bundle.json
helm install tsm deploy/helm/tom-secrets-server -n tsm -f values-node-service.yaml
```

*Check:* Every node's pod is ready (it is ready once enrolled and unlocked).

```bash
kubectl -n tsm rollout status daemonset/tsm-tom-secrets-server-node
```

*When it fails:* kubectl -n tsm logs names the enrollment refusal; the policy's
rule must name the chart's service account.

**3. Pre-approve the workloads** (On your desktop). A grant per service account
for every member (tsm allow group:&lt;group&gt; "k8s
&lt;cluster&gt;/&lt;namespace&gt;/&lt;serviceAccount&gt; image &lt;digest&gt;"
&lt;ref&gt;); a pod no grant names is refused.

```bash
tsm allow group:{{group}} "k8s {{cluster}}/{{namespace}}/{{serviceAccount}} image sha256:<digest>" {{vault}}/<entry>
```

*Check:* The pod reads its value; tsm audit on a member records it.

*When it fails:* A pod no grant names is refused (pod); a changed image is
refused (image) until its digest is granted.

### Configuration files

Filled with your values by the setup assistant; a `<...>` says where a secret
comes from, never the secret.

`values-node-service.yaml`:

```yaml
server: {enabled: false}
nodeService:
  enabled: true
  cluster: {{cluster}}
  group: {{group}}
  bundle: {existingSecret: tsm-node-bundle}
```

**Specified in** protocol.md sections 6.29; how it is kept running and updated:
[operations](operations.md#kubernetes-with-a-node-service).

<!-- /scenario-generated -->

<!-- scenario-generated: scenario kubernetes-csi -->

## Kubernetes with mounted files

The node service also serves the Secrets Store CSI driver; values become files.

**Why this setup.** For programs that read files: the driver mounts each pod's
values from the node service, decided by the same grants, without Kubernetes
Secrets in etcd.

**Effort:** medium. **What you need:**

- The Secrets Store CSI driver in the cluster
- The node service of the chart as its provider
- An approver for the grants

| Choice | Taken | What it means |
| --- | --- | --- |
| Setup | No tsm server (`none`) | Vaults in a GitHub repository or a folder, reached directly by every device; no server of your own. |
| Reach | The vault store directly (`direct`) | Devices read and write the GitHub repository or folder themselves. |
| Storage | A GitHub repository (`github`) | Encrypted vault files in a private repository. |
| Backups | Copies and history (`B0`) | Every device's copy and the repository's history; for vaults without a server. |
| Owner key | No owner (`none`) | Without a server there is no owner key; the vaults' keys are yours. |
| Enrollment | Platform identity (`E4`) | The cloud or cluster identity, matched against a signed policy. |
| Delivery | CSI provider (`K-B`) | Values mounted as tmpfs files by the Secrets Store CSI driver. |

### What a compromise exposes

**The identity keys of its unattended machines** are protected at: system (the
system install).

**A rebuilt binary run by an ordinary user.** Nothing: the node service keeps
its identity key in root's file; the mounted values reach only the pod the
driver mounts them into.

**Root or an administrator.** Root on a node reads every vault the node serves
and every value mounted into its pods' files.

### Recommendations

- Prefer the socket (K-A) where the program can ask; files stay in the pod.

### Your values

The steps and files below write each value as `{{id}}`; the setup assistant
fills them in.

| Value | What it is | Example |
| --- | --- | --- |
| `name` | The SecretProviderClass's name | `web-api` |
| `ref` | A reference the pod mounts | `web/Db/Main` |
| `file` | The file it is mounted as | `db-password` |

### Steps

**1. Install the CSI driver** (With kubectl and helm). The Secrets Store CSI
driver with tokenRequests [{audience tsm-csi}] and enableSecretRotation, then
the node service as its provider (nodeService.csi.enabled).

```bash
helm install csi secrets-store-csi-driver/secrets-store-csi-driver -n kube-system --set tokenRequests[0].audience=tsm-csi --set enableSecretRotation=true
helm upgrade tsm deploy/helm/tom-secrets-server -n tsm --reuse-values --set nodeService.csi.enabled=true
```

*Check:* The driver's pods and the node service are ready.

```bash
kubectl -n kube-system get pods -l app=secrets-store-csi-driver
```

*When it fails:* The driver must request the token audience tsm-csi, else the
provider refuses the mount.

**2. Pre-approve the workloads** (On your desktop). A grant per service account,
as for the node service; a mount no grant covers is refused and retried.

```bash
tsm allow group:<group> "k8s <cluster>/<namespace>/<serviceAccount>" {{ref}}
```

*Check:* The pod starts with its file mounted.

*When it fails:* kubectl describe pod shows the mount's PERMISSION_DENIED until
a grant names the pod.

**3. Name the references** (With kubectl and helm). A SecretProviderClass of
provider tsm per workload, its objects listing ref, field, path and mode.

```bash
kubectl apply -f secretproviderclass.yaml
```

*Check:* The file is in the pod at its path, mode 0400.

```bash
kubectl exec <pod> -- ls -l /mnt/secrets
```

*When it fails:* A ref that does not resolve fails the whole mount; the pod's
events name it.

### Configuration files

Filled with your values by the setup assistant; a `<...>` says where a secret
comes from, never the secret.

`secretproviderclass.yaml`:

```yaml
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata: {name: {{name}}}
spec:
  provider: tsm
  parameters:
    objects: |
      - {ref: {{ref}}, path: {{file}}, mode: "0400"}
```

**Specified in** protocol.md sections 6.29; how it is kept running and updated:
[operations](operations.md#kubernetes-with-mounted-files).

<!-- /scenario-generated -->

<!-- scenario-generated: scenario kubernetes-sidecar -->

## Kubernetes with a sidecar per pod

Each pod runs its own service beside the application.

**Why this setup.** Where a node service is not allowed: each pod brings its own
service as a native sidecar, enrolled by the pod's identity, gone with the pod.

**Effort:** medium. **What you need:**

- A chart you change, to add the sidecar's named templates
- An approver for the group's policy and grants

| Choice | Taken | What it means |
| --- | --- | --- |
| Setup | No tsm server (`none`) | Vaults in a GitHub repository or a folder, reached directly by every device; no server of your own. |
| Reach | The vault store directly (`direct`) | Devices read and write the GitHub repository or folder themselves. |
| Storage | A GitHub repository (`github`) | Encrypted vault files in a private repository. |
| Backups | Copies and history (`B0`) | Every device's copy and the repository's history; for vaults without a server. |
| Owner key | No owner (`none`) | Without a server there is no owner key; the vaults' keys are yours. |
| Enrollment | Platform identity (`E4`) | The cloud or cluster identity, matched against a signed policy. |
| Delivery | Sidecar per pod (`K-C`) | A service beside each pod's application. |

### What a compromise exposes

**The identity keys of its unattended machines** are protected at: system (the
system install).

**A rebuilt binary run by an ordinary user.** Nothing: the sidecar runs as root,
the application as another user, and the sidecar's state is in the pod's memory.

**Root or an administrator.** Root in the pod, or on its node, reads the vaults
that pod's member serves; nothing of the other pods.

### Recommendations

- Use it where pods of different trust share nodes.

### Your values

The steps and files below write each value as `{{id}}`; the setup assistant
fills them in.

| Value | What it is | Example |
| --- | --- | --- |
| `group` | The group of the sidecars | `web-pods` |
| `issuer` | The cluster's OIDC issuer | `https://oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLE` |
| `namespace` | The application's namespace | `web` |
| `serviceAccount` | The application's service account | `web-api` |
| `cluster` | The cluster's name | `prod-eu` |

### Steps

**1. Create the group and its policy** (On your desktop; the app does it: its
serverGroups screen). A Kubernetes rule naming the cluster's issuer, the
application's namespace and service account; each pod joins as a member, one
removed once its audit stops for staleAfter.

```bash
tsm groups policy {{group}} --rule kubernetes:issuer={{issuer}},namespace={{namespace}},serviceAccount={{serviceAccount}} --stale-after 1h
```

*Check:* tsm groups policy {{group}} names the rule.

```bash
tsm groups policy {{group}}
```

*When it fails:* An issuer the approver cannot reach needs its key set (--jwks
FILE).

**2. Add the sidecar** (With kubectl and helm). The chart's named templates in
the pod template (a native sidecar running as root, an emptyDir socket, the
group's bundle as a Secret); the application runs as another user with
TSM_NODE_SERVICE=1.

```bash
helm upgrade --install web ./web-chart -n {{namespace}}
```

*Check:* The pod is ready once its sidecar enrolled (about six seconds).

```bash
kubectl -n {{namespace}} get pods
```

*When it fails:* The sidecar's log names the enrollment refusal; the rule must
name the application's service account.

**3. Pre-approve the workload** (On your desktop). A grant of k8s
&lt;cluster&gt;/&lt;namespace&gt;/&lt;serviceAccount&gt; for the group; a pod no
grant names is refused.

```bash
tsm allow group:{{group}} "k8s {{cluster}}/{{namespace}}/{{serviceAccount}}" <reference>
```

*Check:* The application reads its value.

*When it fails:* A pod no grant names is refused (pod).

### Configuration files

Filled with your values by the setup assistant; a `<...>` says where a secret
comes from, never the secret.

`pod-template.yaml`:

```text
# In a chart depending on tom-secrets-server (values under tsm):
spec:
  initContainers:
    {{- include "tsm.sidecar.initContainer" .Values.tsm.sidecar | nindent 4 }}
  containers:
    - name: app
      env:
        {{- include "tsm.sidecar.clientEnv" .Values.tsm.sidecar | nindent 8 }}
      volumeMounts:
        {{- include "tsm.sidecar.clientMount" .Values.tsm.sidecar | nindent 8 }}
  volumes:
    {{- include "tsm.sidecar.volumes" .Values.tsm.sidecar | nindent 4 }}
```

**Specified in** protocol.md sections 6.29; how it is kept running and updated:
[operations](operations.md#kubernetes-with-a-sidecar-per-pod).

<!-- /scenario-generated -->

<!-- scenario-generated: scenario kubernetes-secrets -->

## Kubernetes Secrets

A controller syncs chosen values into Kubernetes Secrets.

**Why this setup.** Only where a program needs a Kubernetes Secret: the
controller writes the values entries ask for, but after the sync etcd, its
backups and every account that may get secrets hold them, outside tsm's audit.

**Effort:** low. **What you need:**

- helm and kubectl with rights to create a Role per namespace
- Encryption of Secrets at rest in etcd
- The approvers' exception for each production secret

| Choice | Taken | What it means |
| --- | --- | --- |
| Setup | No tsm server (`none`) | Vaults in a GitHub repository or a folder, reached directly by every device; no server of your own. |
| Reach | The vault store directly (`direct`) | Devices read and write the GitHub repository or folder themselves. |
| Storage | A GitHub repository (`github`) | Encrypted vault files in a private repository. |
| Backups | Copies and history (`B0`) | Every device's copy and the repository's history; for vaults without a server. |
| Owner key | No owner (`none`) | Without a server there is no owner key; the vaults' keys are yours. |
| Enrollment | Platform identity (`E4`) | The cloud or cluster identity, matched against a signed policy. |
| Delivery | Kubernetes Secrets (`K-D`) | Values synced into Secret objects; their readers read them. |

### What a compromise exposes

**The identity keys of its unattended machines** are protected at: system (the
system install).

**A rebuilt binary run by an ordinary user.** Nothing in the controller: it
keeps its identity key as root in its pod. The synced Secrets are Kubernetes
Secrets: whoever may read them in their namespace reads the values.

**Root or an administrator.** Root on the controller's node reads every vault
the controller serves; anyone with read access to the namespace's Secrets, or to
etcd, reads the synced values.

### Recommendations

- Only for programs that cannot read anything else; every reader of the Secrets
  reads them.
- Turn on etcd encryption at rest.

### Your values

The steps and files below write each value as `{{id}}`; the setup assistant
fills them in.

| Value | What it is | Example |
| --- | --- | --- |
| `cluster` | The cluster's name | `prod-eu` |
| `group` | The controller's group | `k8s-sync` |
| `namespace` | The namespace it writes Secrets into | `web` |
| `secret` | The Secret's name | `db` |

### Steps

**1. Create the group and its policy** (On your desktop; the app does it: its
serverGroups screen). A Kubernetes rule naming the cluster's issuer and the
controller's service account.

```bash
tsm groups policy {{group}} --rule kubernetes:issuer=<issuer>,namespace=tsm,serviceAccount=tsm-tom-secrets-server-sync
```

*Check:* tsm groups policy {{group}} names the rule.

```bash
tsm groups policy {{group}}
```

*When it fails:* The rule must name the controller's service account.

**2. Deploy the controller** (With kubectl and helm). The chart's sync.enabled
with the namespaces it writes Secrets into, the group's bundle as a Secret.

```bash
kubectl -n tsm create secret generic tsm-sync-bundle --from-file=bundle.json
helm install tsm-sync deploy/helm/tom-secrets-server -n tsm -f values-sync.yaml
```

*Check:* The controller is ready.

```bash
kubectl -n tsm rollout status deployment/tsm-sync-tom-secrets-server-sync
```

*When it fails:* kubectl -n tsm logs names a refused enrollment or a namespace
without its Role.

**3. Mark the entries** (On your desktop). tsm.sync.kubernetes names the Secret
(&lt;namespace&gt;/&lt;name&gt;), tsm.sync.kubernetes.keys its keys; a
production secret also needs the approvers' exception (tsm allow
group:&lt;group&gt; "k8s-sync &lt;cluster&gt;/&lt;namespace&gt;" &lt;ref&gt;
--expires 30d).

```bash
tsm allow group:{{group}} "k8s-sync {{cluster}}/{{namespace}}" <reference> --expires 30d
```

*Check:* The Secret exists, labelled managed-by tom-secrets-manager.

```bash
kubectl -n {{namespace}} get secret {{secret}} --show-labels
```

*When it fails:* A production secret without the exception is refused
(production), audited once.

### Configuration files

Filled with your values by the setup assistant; a `<...>` says where a secret
comes from, never the secret.

`values-sync.yaml`:

```yaml
server: {enabled: false}
sync:
  enabled: true
  cluster: {{cluster}}
  group: {{group}}
  bundle: {existingSecret: tsm-sync-bundle}
  namespaces: [{{namespace}}]
```

`entry-fields.txt`:

```text
tsm.sync.kubernetes: {{namespace}}/{{secret}}
tsm.sync.kubernetes.keys: password=Password,user=UserName
```

**Specified in** protocol.md sections 6.29; how it is kept running and updated:
[operations](operations.md#kubernetes-secrets).

<!-- /scenario-generated -->
