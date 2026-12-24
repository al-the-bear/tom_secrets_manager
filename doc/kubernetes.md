# Secrets for Kubernetes pods

How programs in a Kubernetes cluster get their secrets from Tom Secrets
Manager. The protocol is protocol.md 6.29; what an attacker gets in each
way is the [security model](security.md) ("The node service on
Kubernetes", "Workload machines compared").

## The four ways

| Way | What runs | A pod gets its secrets | Trade-off | Built |
| --- | --- | --- | --- | --- |
| K-A node service | the secrets service on every node (a DaemonSet), a member of a server group | through a socket on the node, as its service account's grants allow | one member per node; root on a node can pose as any pod on it | yes |
| K-B CSI provider | the node service serving the Secrets Store CSI driver | as files in a tmpfs mount, refreshed at a rotation | the values are files in the pod | no |
| K-C sidecar per pod | the secrets service beside the application in each pod | through a socket in an `emptyDir` | one member and one enrollment per pod | no |
| K-D sync into Secrets | a controller writing Kubernetes `Secret` objects | as ordinary Secrets | every reader of the Secrets and etcd reads them; tsm's audit ends at the write | no |

K-B, K-C and K-D are specified and not built. The rest of this guide is
K-A.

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
as the service. Its entrypoint runs `tsm start --unlock`: on the first
start it enrolls the node into its group (`TSM_ENROLL_PROOF=kubernetes`,
the projected token, `TSM_ENROLL_BUNDLE_FILE`), then starts the service in
server mode and unlocks it without a password, and waits while it runs.
SIGTERM stops the service; the service ending by itself ends the
container. The service's identity key is a file of root's in the node's
`dataDir`: a service running as root keeps it there (root on the node
reads anything the service holds), so server mode needs no system
install in the container. The readiness probe is `tsm status --json`
answering `"locked": false`.

The image is built and checked by `tom_secrets_build`'s `./ci.sh
:node-image`, tried end to end in a kind cluster by `./ci.sh :node-kind`
(enrolled by the policy, ready, a granted pod reads a secret, another
service account and another image refused), and published, signed, by
`tool/publish_node_image.sh` (a person's step).

## The chart's values

| Value | Meaning | Default |
| --- | --- | --- |
| `server.enabled` | the tsm server (relay and store) | `true` |
| `nodeService.enabled` | the node service's DaemonSet, its service account, ClusterRole and NetworkPolicy | `false` |
| `nodeService.cluster` | the cluster's name in grants (`k8s <cluster>/…`); required | — |
| `nodeService.group` | the server group the nodes join (shown in the notes) | — |
| `nodeService.bundle.existingSecret` | the Secret holding the group's `bundle.json`; required | — |
| `nodeService.image.repository`, `.tag`, `.digest` | the node service's image; its version is the secrets service's it carries, not the chart's appVersion (the tsm server's) | `ghcr.io/al-the-bear/tom-secrets-node`, the service version the chart was made with |
| `nodeService.socketDir` | the pods' socket folder on the node | `/run/tsm` |
| `nodeService.dataDir` | the service's state on the node (kept across restarts and updates) | `/var/lib/tsm` |
| `nodeService.enrollAudience` | the enrollment token's audience | `tsm` |
| `nodeService.kubelet.caFile`, `.caVolume` | the CA the kubelet's certificate is checked against, and the volume it is in | — |
| `nodeService.kubelet.insecureTls` | a kubelet with a self-signed certificate, reached on the node's own address | `false` |
| `nodeService.priorityClassName`, `.nodeSelector`, `.tolerations`, `.resources`, `.podLabels`, `.extraEgress` | scheduling and resources | — |
| `nodeService.extraVolumes`, `.extraVolumeMounts` | more volumes for the service container, e.g. a `file:` vault or control location on the node, mounted at the path its locator names | — |

The DaemonSet updates one node at a time (`maxUnavailable: 1`), is ready
once the service is unlocked, and removes the pods' socket before it stops.
Its state stays on the node in `dataDir`, so a node does not enroll again
after a restart or an update.

## RBAC and network

- The node service's account has one ClusterRole rule: `nodes/proxy` `get`,
  which the kubelet asks for `/pods`. It also reaches the kubelet's other
  read endpoints on every node; no other account gets it.
- It needs no Kubernetes API access otherwise, and the pods' service
  accounts need none for tsm.
- Its NetworkPolicy allows no ingress (it listens on no port) and egress
  to DNS, TCP 443 (GitHub, the group's tsm server, the relays) and the
  kubelet's 10250.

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
own user. The Dart client library and `tsm` do so; the other languages'
libraries do not yet.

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

## Configuration

The node service reads these from its environment (the chart sets them;
[configuration reference](configuration.md#environment-variables)):
`TSM_KUBERNETES_CLUSTER`, `TSM_NODE_IP` or `TSM_KUBELET_URL`,
`TSM_KUBELET_TOKEN_PATH`, `TSM_KUBELET_CA`, `TSM_KUBELET_INSECURE_TLS`,
`TSM_NODE_SOCKET`.
