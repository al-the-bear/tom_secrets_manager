# Secrets for Kubernetes pods

How programs in a Kubernetes cluster get their secrets from Tom Secrets
Manager. The protocol is protocol.md 6.29; what an attacker gets in each
way is the [security model](security.md) ("The node service on
Kubernetes", "Workload machines compared").

## The four ways

| Way | What runs | A pod gets its secrets | Trade-off | Built |
| --- | --- | --- | --- | --- |
| K-A node service | the secrets service on every node (a DaemonSet), a member of a server group | through a socket on the node, as its service account's grants allow | one member per node; root on a node can pose as any pod on it | yes |
| K-B CSI provider | the node service serving the Secrets Store CSI driver | as files in a tmpfs mount, refreshed at a rotation | the values are files in the pod | yes |
| K-C sidecar per pod | the secrets service beside the application in each pod | through a socket in an `emptyDir` | one member and one enrollment per pod | yes |
| K-D sync into Secrets | a controller writing Kubernetes `Secret` objects | as ordinary Secrets | every reader of the Secrets and etcd reads them; tsm's audit ends at the write | yes |

The rest of this guide is K-A, K-B, which the same node service serves
("The CSI provider (K-B)"), K-C ("The sidecar per pod (K-C)") and K-D
("Sync into Kubernetes Secrets (K-D)"). The same chart also runs the
network gateway for serverless functions (`gateway.enabled`), described in
[Secrets for serverless functions](serverless.md).

## How the node service works

The service runs in server mode on every node, enrolled into a server
group by the node pod's own service-account token (E4, protocol.md 6.27).
It binds a second client socket for the node's pods,
`/run/tsm/client.sock`, in a folder of root's on the node; a pod mounts
that folder read-only.

When a program in a pod connects, the service:

1. reads the program's cgroup, which names its pod's UID and its
   container;
2. asks the node's own kubelet (`GET /pods` on port 10250, read-only) for
   the pod's namespace, service account, name and the container's image
   digest;
3. refuses the pod at once when no grant names its service account
   (`denied`, reason `pod`), and a pod the kubelet does not know
   (`unidentifiable`);
4. decides each request by the grants that name the pod:
   `k8s <cluster>/<namespace>/<serviceAccount>`, optionally followed by
   `image <digest>` and `exe <path in the container>`, the path optionally
   pinned to its file (`exe <path> sha256:<hex>`: the SHA-256 of the
   program as the node reads it in the container, which "Only for this
   program" in the approval prompt writes). A request no
   grant covers is shown to the approvers with the pod, its service
   account and its image; a request whose only grant pins another image is
   refused (`image`).

A grant a pod gets holds on every node of the group, since it names the
cluster, not the node.

## Installing it

The tsm server's chart (`tom_secrets_relay/deploy/helm/tom-secrets-server`)
carries the node service. Without the tsm server in the same cluster,
`server.enabled=false` installs the node service alone.

1. **The server group** the nodes join, on an approver:

   ```sh
   tsm groups create k8s-prod-nodes --vault <vaults the pods may read>
   tsm groups policy k8s-prod-nodes \
     --rule kubernetes:issuer=<the cluster's OIDC issuer>,namespace=tsm,serviceAccount=tsm-tom-secrets-server-node
   tsm groups bundle k8s-prod-nodes > bundle.json
   ```

   The rule names the namespace the chart is installed in and its
   service account (`<release>-tom-secrets-server-node`).

2. **The bundle as a Secret**, then the chart:

   ```sh
   kubectl create namespace tsm
   kubectl label namespace tsm pod-security.kubernetes.io/enforce=privileged
   kubectl -n tsm create secret generic tsm-node-bundle --from-file=bundle.json
   helm install tsm ./tom-secrets-server -n tsm \
     --set server.enabled=false \
     --set nodeService.enabled=true \
     --set nodeService.cluster=prod-eu \
     --set nodeService.group=k8s-prod-nodes \
     --set nodeService.bundle.existingSecret=tsm-node-bundle
   ```

   The namespace must allow privileged pods: the DaemonSet uses the host's
   PID namespace and hostPath volumes.

3. **Pre-approve each workload's service account** (the node service never
   asks for a pod no grant names):

   ```sh
   tsm allow group:k8s-prod-nodes \
     "k8s prod-eu/web/web-api image sha256:<digest>" team/Api/Token
   ```

   The app's Pairing › Server groups and the approval prompt do the same.

## The image

`ghcr.io/al-the-bear/tom-secrets-node` carries the secrets service and
`tsm`, compiled for linux/amd64 and linux/arm64, on Debian slim, versioned
as the service. All its state lies below `TSM_STATE_DIR`
(`/var/lib/tsm`: the data directory and `tsm`'s pins). Its entrypoint
first runs `tsm doctor --state` and stops when that state would be lost
with the container (a container's own layer or memory), unless
`TSM_STATE_EPHEMERAL=1` says it is meant: the chart sets that for the
sidecar, the gateway and the sync controller, members as cattle that
enroll again by their group's policy. Then it runs `tsm start --unlock`:
on the first start it enrolls the node into its group
(`TSM_ENROLL_PROOF=kubernetes`, the projected token,
`TSM_ENROLL_BUNDLE_FILE`), then starts the service in server mode and
unlocks it without a password, and waits while it runs.
SIGTERM drains the service (protocol.md 6.31: no new connection, open
requests finish for up to 10 seconds) and stops it; the service ending by
itself ends the container. The service's identity key is a file of root's
in the node's `dataDir`: a service running as root keeps it there (root on
the node reads anything the service holds), so server mode needs no system
install in the container. The readiness probe is `tsm status --ready`:
ready once the service is unlocked and its key file current, so a node
still enrolling is not ready. A machine holding no key file yet fetches it
again every 5 seconds, so it serves within seconds of its admission.

The image is built and checked by `tom_secrets_build`'s
`buildkit :pipeline ci -- :node-image`, tried end to end in a kind cluster by
`buildkit :pipeline ci -- :node-kind` (enrolled by the policy, ready, a granted
pod reads a secret, another service account and another image refused; with the
Secrets Store CSI driver, a granted pod mounts its value, another account's
mount is refused, a rotation brings a changed value into the mount), and
published, signed, by the pipeline `publish-images` of tom_secrets_build (a
person's step).

## The chart's values

| Value | Meaning | Default |
| --- | --- | --- |
| `server.enabled` | the tsm server (relay and store) | `true` |
| `nodeService.enabled` | the node service's DaemonSet, its service account, ClusterRole and NetworkPolicy | `false` |
| `nodeService.cluster` | the cluster's name in grants (`k8s <cluster>/…`); required | — |
| `nodeService.group` | the server group the nodes join (shown in the notes) | — |
| `nodeService.bundle.existingSecret` | the Secret holding the group's `bundle.json`; required | — |
| `nodeService.image.repository`, `.tag`, `.digest` | the node service's image; its version is the secrets service's it carries, not the chart's appVersion (the tsm server's) | `ghcr.io/al-the-bear/tom-secrets-node`, `tom_secrets_service`'s version at the chart's release |
| `nodeService.socketDir` | the pods' socket folder on the node | `/run/tsm` |
| `nodeService.dataDir` | the service's state on the node (kept across restarts and updates) | `/var/lib/tsm` |
| `nodeService.enrollAudience` | the enrollment token's audience | `tsm` |
| `nodeService.kubelet.caFile`, `.caVolume` | the CA the kubelet's certificate is checked against, and the volume it is in | — |
| `nodeService.kubelet.insecureTls` | a kubelet with a self-signed certificate, reached on the node's own address | `false` |
| `nodeService.priorityClassName`, `.nodeSelector`, `.tolerations`, `.resources`, `.podLabels`, `.extraEgress` | scheduling and resources | — |
| `nodeService.extraVolumes`, `.extraVolumeMounts` | more volumes for the service container, e.g. a `file:` vault or control location on the node, mounted at the path its locator names | — |
| `nodeService.csi.enabled` | the node service is also the Secrets Store CSI driver's provider `tsm` (K-B) | `false` |
| `nodeService.csi.providersDir` | the driver's provider folder on the node, where the provider socket `tsm.sock` is bound | `/var/run/secrets-store-csi-providers` |
| `nodeService.csi.audience` | the audience of the pods' tokens the driver requests for the provider | `tsm-csi` |
| `nodeService.csi.issuer` | empty: the tokens are checked by the TokenReview API; else the cluster's service-account issuer, whose key set checks them without API access | — |
| `nodeService.csi.apiServerPort` | the API server's port behind the `kubernetes` Service, opened in the NetworkPolicy for TokenReview | `6443` |
| `nodeService.sigstore.trustRoot` | the Sigstore trust root image signatures are verified against (grants by image signature): Sigstore's `trusted_root.json`, or `{"fulcio": [PEM], "rekor": [PEM]}` of a private Sigstore, as text; written into a ConfigMap, mounted and named in `TSM_SIGSTORE_TRUST_ROOT` | — (no `signer` grant holds) |
| `nodeService.sigstore.existingConfigMap` | instead: a ConfigMap of your own holding it under the key `trusted_root.json` | — |
| `nodeService.sigstore.insecureRegistries` | registries (`host:port`) the signatures are fetched from over plain HTTP, `TSM_SIGSTORE_INSECURE_REGISTRIES` | — |
| `nodeService.sigstore.registryPorts` | TCP ports of registries besides 443, opened in the NetworkPolicy | — |
| `metrics.enabled`, `.port`, `.allowFrom` | the operations listener of the node service and the gateway (`TSM_METRICS_LISTEN`, protocol.md 6.32): `/health`, `/ready`, `/v1/version` and `/metrics` (Prometheus text) over plain HTTP on that port, its container port and NetworkPolicy ingress from `allowFrom` (any when empty); service images 0.102.0 and later | `false`, `9464`, — |
| `gateway.readiness` | the gateway's readiness probe: `exec` (`tsm status --ready`, every image) or `https` (`GET /ready` on its HTTPS listener; service images 0.102.0 and later); both answer by the same rule | `exec` |

The DaemonSet updates one node at a time (`maxUnavailable: 1`), is ready
once the service is unlocked and its key file current (`tsm status
--ready`), and removes the pods' socket in its `preStop` before its SIGTERM
drains the service; the pod has 30 seconds to end. Meanwhile the pods'
clients find no service and try each call again for their retry window
(10 seconds by default, `retryWindowMs` in every client library; protocol.md
6.31), so an update of the node service fails no request that the new
service answers within it. A pod that may wait longer (an image pulled at
the update) gives its client a longer window. Its state stays on the node in
`dataDir`, so a node does not enroll again after a restart or an update.

## RBAC and network

- The node service's account has one ClusterRole rule: `nodes/proxy` `get`,
  which the kubelet asks for `/pods`. It also reaches the kubelet's other
  read endpoints on every node; no other account gets it.
- With `nodeService.csi.enabled` and no `issuer` it may also create
  `tokenreviews`, to check the pods' tokens the CSI driver passes.
- It needs no Kubernetes API access otherwise, and the pods' service
  accounts need none for tsm.
- Its NetworkPolicy allows no ingress (it listens on no port; with
  `metrics.enabled` the metrics port from `metrics.allowFrom`) and egress
  to DNS, TCP 443 (GitHub, the group's tsm server, the relays, the
  registries the image signatures are fetched from), the kubelet's 10250,
  for TokenReview the API server's port, and the registries' other ports
  (`nodeService.sigstore.registryPorts`).

## A pod that uses it

```yaml
spec:
  serviceAccountName: web-api
  containers:
    - name: api
      image: registry.example/web-api@sha256:<digest>
      securityContext: {readOnlyRootFilesystem: true}
      env:
        - {name: TSM_RUNTIME_DIR, value: /run/tsm}
        - {name: TSM_NODE_SERVICE, value: "1"}
      volumeMounts:
        - {name: tsm, mountPath: /run/tsm, readOnly: true}
  volumes:
    - name: tsm
      hostPath: {path: /run/tsm, type: Directory}
```

`TSM_NODE_SERVICE=1` makes a client library check that the folder and the
socket are root's and that root answers (protocol.md 3.3), instead of its
own user. Every client library and `tsm` do so.

## Grants by image signature

A grant pinned to an image digest follows a new image only through a
release statement for it (an image release, protocol.md 6.31), an approval
of the next version ahead (`tsm grants prepare`), or a new grant. A grant
naming a Sigstore signer covers every image that signer signs:

```text
tsm allow demo-host "k8s prod/web/web-api signer https://github.com/acme/web-api/.github/workflows/release.yml@refs/heads/main|https://token.actions.githubusercontent.com" team/Api/Token
```

The node service needs a trust root: `TSM_SIGSTORE_TRUST_ROOT` names a
JSON file, the chart's `nodeService.sigstore.trustRoot`. It is either
Sigstore's own `trusted_root.json` (its certificate authorities and
transparency logs, each used within its `validFor` window; log keys of
another kind than ECDSA are left out) or `{"fulcio": [PEM, ...], "rekor":
[PEM, ...]}` with a private Sigstore's Fulcio certificates and Rekor keys.
At each request of a pod it
fetches the image's cosign signature from the registry by the image's
digest (`<repository>:sha256-<hex>.sig`) and verifies it offline: the
certificate chain, the signature over the digest, the Rekor entry and the
certificate's validity at the entry's time. A verified signer is cached
for an hour per digest, a failure for a minute. A pod whose image another
identity signed, or no one, is refused (`image`) without a prompt. A
cluster's own registry over plain HTTP is named in
`TSM_SIGSTORE_INSECURE_REGISTRIES`. The approval prompt of a pod whose
image verifies offers "Any image signed by `<identity>`".

**The public-good instance's root.** Nothing is bundled: the operator
gives the node service the `trusted_root.json` a TUF client verified
against Sigstore's root of trust, and takes it again by hand when Sigstore
rotates a key (it announces rotations ahead; a new Fulcio or Rekor key is
added beside the old one, so a root taken after the announcement verifies
both). With cosign:

```sh
cosign initialize   # verifies the TUF repository against its root of trust
kubectl -n tsm create configmap tsm-sigstore \
  --from-file=trusted_root.json="$(ls ~/.sigstore/root/*/targets/trusted_root.json)" \
  --dry-run=client -o yaml | kubectl apply -f -
helm upgrade tsm ./tom-secrets-server --reuse-values \
  --set nodeService.sigstore.existingConfigMap=tsm-sigstore
```

A node service reads the file at its start: restart the DaemonSet after
replacing it (`kubectl -n tsm rollout restart ds/tsm-tom-secrets-server-node`).
Why it is not read through TUF at the start: the node service would then
reach Sigstore's TUF repository at every start and carry a TUF client in
the process that holds the cluster's secrets, and a node could not start
while the repository is unreachable; a root that changes only by an
operator's step is one less thing to trust at run time.

## The CSI provider (K-B)

For a program without a client library: the node service also serves the
[Secrets Store CSI driver](https://secrets-store-csi-driver.sigs.k8s.io/)'s
provider interface, and the values arrive as files in the pod.

1. **The driver**, from its chart, with a token for the provider and
   rotation:

   ```sh
   helm install csi secrets-store-csi-driver \
     --repo https://kubernetes-sigs.github.io/secrets-store-csi-driver/charts \
     -n kube-system \
     --set "tokenRequests[0].audience=tsm-csi" \
     --set enableSecretRotation=true
   ```

   `tokenRequests` makes the driver pass each pod's service-account token
   for the audience `tsm-csi`; `enableSecretRotation` makes it mount again
   every `rotationPollInterval` (two minutes by default).

2. **The node service as the provider:** `--set nodeService.csi.enabled=true`
   on the chart above. The service binds `tsm.sock` in the driver's provider
   folder (mode 0600: only the driver, which runs as root, dials it).

3. **A `SecretProviderClass` and a pod:**

   ```yaml
   apiVersion: secrets-store.csi.x-k8s.io/v1
   kind: SecretProviderClass
   metadata: {name: web-api-secrets, namespace: web}
   spec:
     provider: tsm
     parameters:
       objects: |
         - {ref: team/Api/Token, path: api-token, mode: "0400"}
         - {ref: team/Db/Main, field: UserName, path: db/user}
   ---
   apiVersion: v1
   kind: Pod
   metadata: {name: web-api, namespace: web}
   spec:
     serviceAccountName: web-api
     containers:
       - name: api
         image: registry.example/web-api@sha256:<digest>
         volumeMounts:
           - {name: secrets, mountPath: /run/secrets/tsm, readOnly: true}
     volumes:
       - name: secrets
         csi:
           driver: secrets-store.csi.k8s.io
           readOnly: true
           volumeAttributes: {secretProviderClass: web-api-secrets}
   ```

   `objects` is a YAML list, each with the tsm reference `ref`, optionally
   its `field`, the file's `path` inside the mount (relative, no `..`) and
   its `mode` (octal; default the driver's, 0644). At most 64 objects, each
   path once.

At each mount the node service:

1. checks the pod's token for its audience, by the TokenReview API (or
   against the issuer's key set with `nodeService.csi.issuer`), and that it
   names the pod and service account the driver names;
2. asks the node's kubelet for the pod, which must match. Its image digest
   is the one every container's image pins (`image@sha256:…` in the pod's
   spec), else the one every container runs (a later mount); a pod whose
   containers run different images has none, so a grant pinned to an image
   does not name it;
3. reads the values as that pod: the same `k8s` grants decide as for K-A,
   a pod whose service account no grant names is refused (`pod`), one whose
   grant pins another image too (`image`), and every value is audited with
   the pod. A grant limited to a program (`exe <path>`) never covers a
   mount: no program reads the values, the driver writes them.

A mount is all or nothing: one value refused refuses the mount, and the pod
waits in `ContainerCreating` with the reason in its events (`kubectl
describe pod`); the driver tries again. A locked node service answers
`UNAVAILABLE`, so the driver tries again too. At a rotation the driver
mounts again and the files change in place; a program that reads them at
start only needs a restart to see a new value.

The values are files in the pod's tmpfs mount: every process in the pod
that can read the mount reads them, and a mode of `0400` with the
container's user limits that only as far as the pod's users differ
([security model](security.md), "The node service on Kubernetes").

## Its limits

- **Root on a node** can pose as any pod on it. Keep secrets of different
  sensitivity on different node pools, so one node never runs pods of
  both.
- **A grant of one program of a pod** (`exe <path>`) is weaker than a
  desktop's: the node service follows the process that connected (its start
  time, program file and pod), not every process that holds the connection,
  so another process of the same pod could keep the connection open after
  it. A grant of the pod (service account and image) covers every process
  of the pod anyway; give a program that needs its own grant a pod of its
  own.
- **The kubelet** is trusted for who a pod is.
- **A program is named by its path in the container**, and the image digest
  pins the image's files. A container whose root file system is writable
  can replace a program in its own layer; a grant naming the program with
  its hash (`exe <path> sha256:<hex>`) is not covered then. Give the pods
  that read secrets `readOnlyRootFilesystem: true` all the same.
- **Whoever may create a pod** with a granted service account and image
  gets its secrets: pin images by digest, and keep the service accounts
  that hold grants to their workloads.
- Hostpath volumes and the host's PID namespace need a privileged
  namespace for the DaemonSet.

## The sidecar per pod (K-C)

Each pod runs its own secrets service beside the application, a member of
a server group of its own. Use it where pods of different trust share
nodes and a node service is not wanted, or where the cluster does not
allow a privileged DaemonSet: the sidecar needs no host access, no
capability and no Kubernetes permission.

How it works:

- the sidecar is a **native sidecar** (an init container with
  `restartPolicy: Always`): it starts first, and the application starts
  only once its startup probe sees the service unlocked;
- on its first start it **enrolls the pod** into the group by the pod's own
  service-account token (E4, the projected token with the audience `tsm`):
  one member per pod, its state in the pod's memory (`emptyDir`), so a pod
  that restarts a container keeps it and a new pod enrolls again;
- it serves the pod through a socket in an `emptyDir` both containers
  mount; every caller is the pod itself (named from the downward API), and
  the same `k8s <cluster>/<namespace>/<serviceAccount>` grants decide;
- it runs as **root with every capability dropped**, the application as
  another user, which checks the socket with `TSM_NODE_SERVICE=1`;
- when the pod is gone its audit stops; an enrollment agent removes and
  revokes the member once that has lasted the policy's `staleAfter` (at
  least an hour, a day by default).

Setting it up:

1. **The group and its policy**, on an approver, naming the application's
   namespace and service account:

   ```sh
   tsm groups create web-api-pods --vault team
   tsm groups policy web-api-pods \
     --rule kubernetes:issuer=<the cluster's OIDC issuer>,namespace=web,serviceAccount=web-api \
     --max 20
   tsm groups bundle web-api-pods > bundle.json
   kubectl -n web create secret generic tsm-sidecar-bundle --from-file=bundle.json
   tsm allow group:web-api-pods "k8s prod-eu/web/web-api" team/Api/Token
   ```

2. **The sidecar in the pod template.** No mutating webhook: the pod
   template names the sidecar itself, through the tsm chart's named
   templates in a chart that depends on it (values under `tsm`, the
   `sidecar` values of the chart):

   ```yaml
   spec:
     serviceAccountName: web-api
     initContainers:
       {{- include "tsm.sidecar.initContainer" .Values.tsm.sidecar | nindent 4 }}
     containers:
       - name: api
         image: registry.example/web-api@sha256:<digest>
         securityContext: {runAsUser: 1000, runAsNonRoot: true}
         env:
           {{- include "tsm.sidecar.clientEnv" .Values.tsm.sidecar | nindent 8 }}
         volumeMounts:
           {{- include "tsm.sidecar.clientMount" .Values.tsm.sidecar | nindent 8 }}
     volumes:
       {{- include "tsm.sidecar.volumes" .Values.tsm.sidecar | nindent 4 }}
   ```

   with `tsm.sidecar.cluster`, `.group`, `.bundle.existingSecret` and
   `.image.tag` set. `helm template` with `sidecar.example.enabled=true`
   renders a complete Deployment built the same way, to copy from.

The values each named template reads:

| Value | Meaning | Default |
| --- | --- | --- |
| `sidecar.cluster` | the cluster's name in grants (`k8s <cluster>/…`); required | — |
| `sidecar.group` | the server group the pods join (shown in the notes) | — |
| `sidecar.bundle.existingSecret` | the Secret in the application's namespace holding the group's `bundle.json`; required | — |
| `sidecar.image.repository`, `.tag`, `.digest`, `.pullPolicy` | the node image, versioned as the secrets service | `ghcr.io/al-the-bear/tom-secrets-node`, `tom_secrets_service`'s version at the chart's release |
| `sidecar.enrollAudience` | the audience of the pod's enrollment token, which the policy's rule expects | `tsm` |
| `sidecar.socketDir` | where the application finds the socket (an `emptyDir` both containers mount) | `/run/tsm` |
| `sidecar.extraVolumeMounts` | more mounts for the sidecar container, e.g. a `file:` vault | — |
| `sidecar.resources` | the sidecar's requests and limits | 20m CPU and 96 MiB requested, 384 MiB limit |
| `sidecar.example.enabled`, `.name`, `.replicas`, `.serviceAccountName`, `.app`, `.extraVolumes` | an example Deployment with the sidecar and an application running as user 1000 | `false` |

The chart does not offer a mutating webhook that injects the sidecar: such
a webhook can change every pod the cluster admits, needs a TLS certificate
the API server trusts and RBAC of its own, and a failure of it blocks or
alters pod creation cluster-wide. A pod template that names its sidecar
keeps what runs in the pod visible in the workload's own manifest.

### Its start time

Measured in kind on mbp (`buildkit :pipeline ci -- :node-kind`, the sidecar
test), from the Deployment applied to the application's first value:

| Step | Time |
| --- | --- |
| Deployment applied → sidecar container started | 0.6 s |
| sidecar started → enrolled, unlocked, its key file current (the startup probe passes, the application starts) | 6.0 s |
| application started → its first value (`tsm get`) | 0.6 s |
| **Deployment applied → first value** | **7.2 s** |

Container start times have a resolution of one second. Most of the six
seconds is the enrollment: the sidecar's request reaches the group's
control location, an approver's enrollment agent admits it (the test's
approver looked every second), and the sidecar fetches its key file again
every 5 seconds until it holds one. In a real deployment the agent reads
the requests at its refresh, so a pod waits up to that refresh longer;
unlocking itself and the first value take well under a second. A container
restarted inside the pod keeps the member and its state.

### Its cost per pod

- one group member per pod (its own slot in the group key file, its own
  audit), each counted against the policy's `maxMembers`, and one
  enrollment at every pod start;
- the sidecar's memory: requests 96 MiB, limit 384 MiB (`sidecar.resources`);
- the start time above, once per pod;
- members of pods that are gone stay in the group key file until
  `staleAfter` has passed.

### Its limits

- **Separation per pod, not per program:** a grant limited to a program
  (`exe <path>`) or pinned to an image never names a sidecar's caller.
- **The policy admits without a person**: a policy whose rules are all
  Kubernetes ones needs no confirmation unless it is set with `--confirm`,
  so whoever can create a pod with the trusted service account in the
  namespace gets a member.
- **An application running as root** reaches everything the sidecar holds.

## Sync into Kubernetes Secrets (K-D)

> **Warning.** Once a value is synced, Kubernetes protects it, not tsm:
> etcd (encrypt Secrets at rest, or the value lies in etcd in the clear),
> every backup of etcd, every account that may `get`, `list` or `watch`
> Secrets in the namespace, and everyone who may create a pod there (a pod
> mounts any Secret of its namespace). tsm's audit ends at the write: it
> records that the value was written, never who read it from the cluster.
> Use K-D only for a program that can read nothing but a Kubernetes
> Secret; every other program should ask a node service (K-A), the CSI
> provider (K-B) or a sidecar (K-C).

A sync controller is the secrets service in server mode, a member of a
server group enrolled by its own token (E4), with `tsm sync --to
kubernetes` beside it in the same pod. Every pass (60 seconds by default):

1. it reads the Secrets of its namespaces that carry the label
   `app.kubernetes.io/managed-by: tom-secrets-manager`, with the version
   each holds;
2. the service plans (`sync.plan`): every served entry whose field
   `tsm.sync.kubernetes` names a Secret in those namespaces;
3. it writes each planned Secret whose version changed, through tom_core's
   Kubernetes secrets provider with the pod's service account; a Secret the
   cluster holds at its version is left as it is and its values never leave
   the service;
4. it removes a labelled Secret no entry asks for any more. A Secret of the
   same name it did not write (no label) is never touched.

**Off unless an entry asks.** An entry asks with two fields:

| Field | Meaning | Default |
| --- | --- | --- |
| `tsm.sync.kubernetes` | the Secret, `<namespace>/<name>` | — (not synced) |
| `tsm.sync.kubernetes.keys` | the Secret's keys and the entry fields they hold, `key=Field,...` | `value=Password` |

Each written Secret is `Opaque`, labelled
`app.kubernetes.io/managed-by: tom-secrets-manager` and
`tom-writer: tom-secrets-manager`, and annotated
`tom-secrets-manager/reference` (the entry, `<vault>/<group>/<title>`) and
`tom-secrets-manager/version` (its last modification).

**Production secrets need the approvers' exception.** An entry outside a
`development` vault is a production secret: it is refused (`production`,
audited `denied:production` once while it stays refused) unless the
approvers signed a sync exception for it and its namespace, a grant of the
subject `k8s-sync <cluster>/<namespace>` naming that one reference,
`allow`, with an expiry (never `all` or a whole vault):

```sh
tsm allow group:k8s-sync "k8s-sync prod-eu/web" team/Api/Token --expires 30d
```

When it expires, or is revoked, the next pass refuses the entry again; the
Secret it wrote stays until the entry stops asking or the Secret is deleted
by hand. A written value is audited `synced`.

**Installing it.** The same chart, `sync.enabled`:

```sh
tsm groups create k8s-sync --vault team
tsm groups policy k8s-sync \
  --rule kubernetes:issuer=<the cluster's OIDC issuer>,namespace=tsm,serviceAccount=tsm-sync \
  --max 4
tsm groups bundle k8s-sync > bundle.json
kubectl -n tsm create secret generic tsm-sync-bundle --from-file=bundle.json
helm install tsm-sync ./tom-secrets-server -n tsm \
  --set server.enabled=false \
  --set sync.enabled=true \
  --set sync.cluster=prod-eu \
  --set sync.group=k8s-sync \
  --set sync.bundle.existingSecret=tsm-sync-bundle \
  --set "sync.namespaces={web}"
```

| Value | Meaning | Default |
| --- | --- | --- |
| `sync.enabled` | the sync controller's Deployment (one replica, recreated on update), its service account, a Role and RoleBinding per namespace, its NetworkPolicy | `false` |
| `sync.cluster` | the cluster's name in the exceptions; required | — |
| `sync.group` | the server group it joins (shown in the notes) | — |
| `sync.bundle.existingSecret` | the Secret holding the group's `bundle.json`; required | — |
| `sync.namespaces` | the namespaces it writes Secrets into; required | — |
| `sync.interval` | seconds between passes | `60` |
| `sync.image.repository`, `.tag`, `.digest` | the node image | `tom_secrets_service`'s version at the chart's release |
| `sync.serviceAccountName` | its service account, which the group's policy names | `tsm-sync` |
| `sync.apiServerPort` | the API server's port, opened in the NetworkPolicy | `6443` |
| `sync.extraVolumes`, `.extraVolumeMounts`, `.resources` | more volumes, resources | — |

Its RBAC is a Role in each of `sync.namespaces` allowing `get`, `list`,
`create`, `update` and `delete` on Secrets, nothing else; its NetworkPolicy
allows no ingress and egress to DNS, TCP 443 and the API server. Like the
sidecar it runs as root with every capability dropped, its state in the
pod's memory: a new pod enrolls again, and the member of a pod that is gone
is removed after the policy's `staleAfter`.

## Configuration

The node service reads these from its environment (the chart sets them;
[configuration reference](configuration.md#environment-variables)):

- the node service: `TSM_KUBERNETES_CLUSTER`, `TSM_NODE_IP` or
  `TSM_KUBELET_URL`, `TSM_KUBELET_TOKEN_PATH`, `TSM_KUBELET_CA`,
  `TSM_KUBELET_INSECURE_TLS`, `TSM_NODE_SOCKET`;
- the sidecar: `TSM_KUBERNETES_SIDECAR`, `TSM_POD_NAME`,
  `TSM_POD_NAMESPACE`, `TSM_POD_UID`, `TSM_POD_SERVICE_ACCOUNT`;
- the CSI provider: `TSM_CSI_SOCKET`, `TSM_CSI_AUDIENCE`, `TSM_CSI_ISSUER`,
  `TSM_CSI_API_URL`, `TSM_CSI_API_TOKEN_PATH`, `TSM_CSI_API_CA`;
- the enrollment at the first start: `TSM_ENROLL_PROOF` (`kubernetes`),
  `TSM_ENROLL_TOKEN_PATH` (the projected token),
  `TSM_ENROLL_BUNDLE_FILE`;
- the state: `TSM_STATE_DIR`, `TSM_STATE_EPHEMERAL`;
- grants by image signature: `TSM_SIGSTORE_TRUST_ROOT`,
  `TSM_SIGSTORE_INSECURE_REGISTRIES`;
- the operations listener: `TSM_METRICS_LISTEN`;
- the sync controller's image: `TSM_SYNC` (the arguments of `tsm sync` it
  runs beside the service).

A pod's client reads `TSM_NODE_SERVICE` and `TSM_RUNTIME_DIR`.
