# Secrets for containers on a Docker host

How programs in the containers of a plain Docker or Compose host get their
secrets from Tom Secrets Manager (D-A). The protocol is protocol.md 6.34;
what an attacker gets is the [security model](security.md) ("The service on
a Docker host"); the scenario, with its steps and configuration files, is
[Containers on a Docker host](scenarios/isolated_servers.md#containers-on-a-docker-host).
A Kubernetes cluster's pods are served the same way by the node service
([Secrets for Kubernetes pods](kubernetes.md)).

## How it works

One secrets service runs on the host in server mode: a member of a server
group (or a server of its own) that holds only the vaults its key file
gives it and unlocks unattended. It binds a second client socket for the
host's containers, `/run/tsm/client.sock`, in a folder of root's; the
Compose services that may use it mount that folder read-only.

When a program in a container connects, the service:

1. reads the program's cgroup, which names its container's id;
2. asks the host's Docker Engine (`GET /containers/<id>/json` on
   `/var/run/docker.sock`, read-only) for the container's Compose project and
   service (the labels Compose writes), its name and the id of the image it
   runs;
3. refuses the container at once when no grant names its Compose service
   (`denied`, reason `container`), and a container the Engine does not know
   or one started outside Compose (`unidentifiable`);
4. at every request decides by the grants of
   `docker <host>/<project>/<service>`, optionally pinned to the image
   (`image <id>`) and to the program (`exe <path>[ sha256:<hex>]`); a
   container whose image a grant of its service pins otherwise is refused
   (`image`), without a prompt.

A container is named by its Compose service alone, never by a path on the
host: its paths are its container's. A container keeps its id across a
restart of its own and of the host, and the service starts unattended, so
after a restart of the host a granted container is served again with
nothing typed.

## Running the host's service

The node image (`ghcr.io/al-the-bear/tom-secrets-node`) runs as a Compose
service of the host:

```yaml
services:
  tsm:
    image: ghcr.io/al-the-bear/tom-secrets-node:<version>
    restart: unless-stopped
    pid: host
    cgroup: host
    cap_drop: [ALL]
    cap_add: [SYS_PTRACE, DAC_READ_SEARCH, CHOWN, FOWNER]
    environment:
      TSM_DOCKER_HOST: bigbeast
      TSM_ENROLL_TOKEN_FILE: /run/secrets/enroll-token
      TSM_ENROLL_BUNDLE_FILE: /etc/tsm/bundle.json
    volumes:
      - tsm-state:/var/lib/tsm
      - /run/tsm:/run/tsm
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - ./bundle.json:/etc/tsm/bundle.json:ro
      - ./enroll-token:/run/secrets/enroll-token:ro
volumes:
  tsm-state: {}
```

- `pid: host` and `cgroup: host` let the service see the containers'
  processes and their cgroups; `SYS_PTRACE` and `DAC_READ_SEARCH` let it read
  other users' `/proc` entries and program files.
- `TSM_DOCKER_HOST` is the host's name as grants write it (lower-case
  letters, digits, `-` and `.`); `TSM_DOCKER_SOCKET` names another Engine
  socket; `TSM_NODE_SOCKET` another containers' socket.
- The first start enrolls with the single-use token (`tsm groups token`) and
  the group's bundle (`tsm groups bundle`); the state volume keeps the host
  the same member afterwards, so the token is used once.
- A root systemd unit running `tsm start --unlock` with the same environment
  does the same without the image.

## A container that reads secrets

```yaml
services:
  api:
    image: shop-api:1.4
    restart: unless-stopped
    environment:
      TSM_NODE_SERVICE: "1"
      TSM_RUNTIME_DIR: /run/tsm
    volumes:
      - /run/tsm:/run/tsm:ro
```

`TSM_NODE_SERVICE=1` makes the client libraries (and `tsm`) expect a socket
and folder of root's answered by root (protocol.md 3.3), so a container
cannot put a service of its own in the host service's place. A Tom server
reads `secret:local:` references through it with `tom_secrets_provider`.

An approver pre-approves the service before the deployment:

```sh
tsm allow group:bigbeast-docker "docker bigbeast/shop/api" shop/Db/Main
tsm allow group:bigbeast-docker "docker bigbeast/shop/api image sha256:<id>" shop/Db/Main
```

The second pins the image: `docker image inspect --format '{{.Id}}'
shop-api:1.4` gives its id. A new image then needs a grant of its id,
written before the deployment so nothing waits on a prompt.

## What it does not stop

- **Root on the host, and every member of the `docker` group,** can pose as
  any container: start a container with any labels, or the host's PID
  namespace. The service separates the containers of a host from each
  other, never from the host's administrators.
- **Whoever may deploy a Compose service** of a granted project and service
  name gets its secrets; pin images in production grants.
- **The Docker Engine is trusted** for who a container is.
