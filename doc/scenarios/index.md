# Choosing a setup

Tom Secrets Manager runs in many shapes: one person's own machines sharing
vaults through GitHub, a family's or a company's own tsm server, a server
that only runs programs, a group of servers built from images, a
Kubernetes cluster, serverless functions. This document helps you choose
one; each family of setups has its own document with every step.

The setup assistant in the manager app (Help › "Set up Tom Secrets
Manager…") asks the same questions, shows the same recommendation and
steps, and fills the configuration files with your values. Everything
here and in the assistant comes from one source, the scenario catalogue
[`catalogue.yaml`](catalogue.yaml) ([what it holds](README.md)), so the two
never say different things.

## The questions

The assistant asks one question at a time; the answers lead to one
scenario. Each answer below names the id the catalogue gives it.

<!-- scenario-generated: questions -->

**1. What do you want to keep secrets for?** People's passwords and logins, the
keys and tokens programs use, or both.

- People, as a password manager (`people`)
- Programs and servers (`machines`)

*Why we ask:* People and programs need different setups: people unlock vaults
with a master password, programs get values the grants give them, unattended.

**2. Where should the vaults live?** Without a server every device reaches the
vaults in GitHub or a folder. A tsm server keeps them for you and your clients.

- In GitHub or a folder, no server (`none`)
- On a server I run for others (`operator`)
- On a server in the client's cloud (`client-cloud`)
- On a server at the client, not reachable from outside (`client-premises`)
- On my server placed in the client's network (`operator-at-client`)

*Why we ask:* A server of your own changes who holds the vaults and who must
keep it running; without one there is nothing to run.

**3. Where do the programs run?** How the machines that use secrets are
deployed.

- On a server someone logs into (`server`)
- On a group of servers deployed from images (`group`)
- In containers on a Docker or Compose host (`docker`)
- In Kubernetes (`kubernetes`)
- In serverless functions (`serverless`)

*Why we ask:* How the machines are made decides how they join: a server you log
into is paired, machines from images enroll by the identity their platform
proves.

**4. Does the server run on a confidential VM?** A confidential VM (AMD SEV-SNP
on AWS, Google Cloud or Azure, Intel TDX on Google Cloud or Azure) keeps its
memory from the cloud's hypervisor: its slot key is then released by an approver
only to its attested launch measurement (on Azure, the boot its vTPM measured),
and a copy of its disk gets nothing.

- Yes, a confidential VM with SEV-SNP or TDX (AWS, Google Cloud, Azure)
  (`sev-snp-or-tdx`)
- No, an ordinary VM or machine (`none`)

*Why we ask:* Only on a confidential VM can the server prove its image before it
gets its key; the recommendation then takes the stronger setup.

**5. Can the instances run AWS Nitro Enclaves?** An instance type with Nitro
Enclaves enabled keeps the vaults' keys in an enclave KMS releases them to only:
root on the instance then reads the values the grants give its programs, never
the vaults whole.

- Yes, AWS instances with Nitro Enclaves enabled (`nitro`)
- No, or not on AWS (`none`)

*Why we ask:* Only with Nitro Enclaves can the keys stay out of reach of root on
the instance; the recommendation then takes the stronger setup.

**6. How should pods get their secrets?** The strongest first; the last gives up
tsm's audit after the sync.

- Ask a service on the node (`socket`)
- As files mounted into the pod (`files`)
- From a service beside each pod (`sidecar`)
- As Kubernetes Secrets (`secrets`)

*Why we ask:* Each way trades strength against how little the cluster changes;
the ways are listed strongest first.

**7. How should functions get their secrets?** The strongest first; the last
gives up tsm's audit after the sync.

- Only short-lived credentials (`derived`)
- Ask a gateway in the network at each start (`gateway`)
- Sealed into the deployment (`bundle`)
- From the cloud's secret store (`cloud-store`)

*Why we ask:* Each way trades strength against how little the functions change;
the ways are listed strongest first.

Once the scenario is known, the assistant asks what refines its steps and files:

- **Can the devices reach the server?** How devices and the app get to the
  server decides the reach mode. For: A server for families and small teams; A
  company that wants control; A closed network; A managed service at a client.
  Answers: Yes, at a public HTTPS address; Only over a VPN or the LAN; No, only
  outbound connections are allowed; Through Cloudflare Tunnel or Tailscale
  Funnel; Not at all at first.
- **Which cloud does it run in?** The commands, the identities machines and
  functions prove, the key names and the configuration files differ per cloud.
  For: A server on a confidential VM; A company that wants control; A group of
  servers from images; Serverless through a gateway; Serverless with a sealed
  bundle; Serverless with the cloud's secret store. Answers: Google Cloud;
  Azure; AWS.
- **How strict should the machines be?** The security profile of a machine
  decides which vaults it serves and which checks it relaxes. For: An almost
  isolated server; A server on a confidential VM; A group of servers from
  images. Answers: Production, every check (recommended); A development server;
  A developer's workstation.

<!-- /scenario-generated -->

These two diagrams show how the answers lead to the scenarios: first for
people, then for programs.

![How people's answers lead to a scenario](images/diagrams/index/1-people.svg)
<!-- diagram 1-people
```mermaid
flowchart TD
  purpose{"What for?"} -- people --&gt; server{"A server of your own?"}
  server -- no --&gt; fleet["Your own devices<br/&gt;on GitHub"]
  server -- operator --&gt; family["A server for families<br/&gt;and small teams"]
  server -- client's cloud --&gt; company["A company that<br/&gt;wants control"]
  server -- client's premises --&gt; closed["A closed network"]
  server -- operator at the client --&gt; managed["A managed service<br/&gt;at a client"]
```
-->

![How programs' answers lead to a scenario](images/diagrams/index/2-programs.svg)
<!-- diagram 2-programs
```mermaid
flowchart TD
  purpose{"What for?"} -- programs --&gt; workload{"Where do they run?"}
  workload -- one server --&gt; cvm{"Confidential VM?"}
  cvm -- no --&gt; isolated["An almost<br/&gt;isolated server"]
  cvm -- yes --&gt; isolatedCvm["A server on a<br/&gt;confidential VM"]
  workload -- a group --&gt; enclave{"Nitro enclave?"}
  enclave -- no --&gt; group["A group of servers<br/&gt;from images"]
  enclave -- yes --&gt; groupEnclave["A group with keys<br/&gt;in a Nitro enclave"]
  workload -- Docker host --&gt; docker["Containers on<br/&gt;a Docker host"]
  workload -- Kubernetes --&gt; k8s["Node service, files,<br/&gt;sidecar or Secrets"]
  workload -- serverless --&gt; fn["Gateway, bundle, derived<br/&gt;credentials or cloud store"]
```
-->

The two questions of the people's side decide where the vaults live and
who runs the server; the programs' side decides how a program proves who
it is and how its machine gets its keys. Kubernetes and serverless each
ask one more question, how the values reach the program; the [Kubernetes
setups](kubernetes.md) and [serverless setups](serverless.md) compare the
four answers.

## All scenarios compared

The scenario names link to their sections. *When* names the answers that
lead to it; the other columns name the catalogue's options, explained in
the family documents.

<!-- scenario-generated: comparison -->

| Scenario | When | Setup | Reach | Enrollment | Delivery | Effort |
| --- | --- | --- | --- | --- | --- | --- |
| [Your own devices on GitHub](personal_and_fleet.md#your-own-devices-on-github) | `people`, `none` | none | direct | pairing | apps, host, env-profile | low |
| [A server for families and small teams](tsm_server.md#a-server-for-families-and-small-teams) | `people`, `operator` | S1 | R1 | pairing | apps | medium |
| [A company that wants control](tsm_server.md#a-company-that-wants-control) | `people`, `client-cloud` | S3 | R1, R2 | pairing | apps | high |
| [A closed network](tsm_server.md#a-closed-network) | `people`, `client-premises` | S4 | R2, R3, R5 | pairing | apps | high |
| [A managed service at a client](tsm_server.md#a-managed-service-at-a-client) | `people`, `operator-at-client` | S5 | R3 | pairing | apps | high |
| [An almost isolated server](isolated_servers.md#an-almost-isolated-server) | `machines`, `server`, `none` | none | direct | E1, E2 | host, env-profile | low |
| [Containers on a Docker host](isolated_servers.md#containers-on-a-docker-host) | `machines`, `docker` | none | direct | E3, E2 | D-A | low |
| [A server on a confidential VM](isolated_servers.md#a-server-on-a-confidential-vm) | `machines`, `server`, `sev-snp-or-tdx` | none | direct | E1 | host, env-profile | high |
| [A group of servers from images](server_groups.md#a-group-of-servers-from-images) | `machines`, `group`, `none` | none | direct | E4, E3 | host, env-profile | medium |
| [A group of servers with keys in a Nitro enclave](server_groups.md#a-group-of-servers-with-keys-in-a-nitro-enclave) | `machines`, `group`, `nitro` | none | direct | E4, E3 | host, env-profile | high |
| [Kubernetes with a node service](kubernetes.md#kubernetes-with-a-node-service) | `machines`, `kubernetes`, `socket` | none | direct | E4 | K-A | medium |
| [Kubernetes with mounted files](kubernetes.md#kubernetes-with-mounted-files) | `machines`, `kubernetes`, `files` | none | direct | E4 | K-B | medium |
| [Kubernetes with a sidecar per pod](kubernetes.md#kubernetes-with-a-sidecar-per-pod) | `machines`, `kubernetes`, `sidecar` | none | direct | E4 | K-C | medium |
| [Kubernetes Secrets](kubernetes.md#kubernetes-secrets) | `machines`, `kubernetes`, `secrets` | none | direct | E4 | K-D | low |
| [Serverless through a gateway](serverless.md#serverless-through-a-gateway) | `machines`, `serverless`, `gateway` | none | direct | E4 | L-B | high |
| [Serverless with a sealed bundle](serverless.md#serverless-with-a-sealed-bundle) | `machines`, `serverless`, `bundle` | none | direct | E4 | L-C | low |
| [Serverless with derived credentials only](serverless.md#serverless-with-derived-credentials-only) | `machines`, `serverless`, `derived` | none | direct | E4 | L-A | medium |
| [Serverless with the cloud's secret store](serverless.md#serverless-with-the-clouds-secret-store) | `machines`, `serverless`, `cloud-store` | none | direct | E4 | L-D | low |

<!-- /scenario-generated -->

## The families

| Document | Setups |
| --- | --- |
| [Personal and fleet](personal_and_fleet.md) | One person's own desktops, phones and servers sharing vaults through GitHub, joined by pairing |
| [Your own tsm server](tsm_server.md) | A tsm server for a family, a team or a company: the setups S1 to S5, the reach modes R1 to R5, the owner keys, the storage and the backups |
| [Isolated servers](isolated_servers.md) | A server reached only by SSH or by deploying an image, on a plain host or a confidential VM; enrollment E1 to E4 step by step |
| [Server groups](server_groups.md) | Several servers serving the same vaults: members added and removed, autoscaling, the group's security profile, keys in a Nitro enclave |
| [Kubernetes](kubernetes.md) | The node service, mounted files, a sidecar per pod, Secrets: the chart, RBAC, the limits |
| [Serverless](serverless.md) | Derived credentials, the network gateway, a sealed bundle, the cloud's secret store: Lambda, Cloud Run, Azure Functions, cold starts |
| [Operations](operations.md) | Updating every scenario, monitoring and health, rotation, a lost or compromised member, disaster recovery |

## What every setup has in common

- **One vault format.** Every vault is a KDBX 4 file, optionally inside the
  TSMX outer layer, whichever backend keeps it: a GitHub repository, a
  folder, or a tsm server. A vault moves between backends without changing.
- **Approvals at a person's device.** A program that asks for a secret the
  first time is approved at your desktop or phone (or ahead of time); a
  server never approves for itself.
- **What a compromise exposes is stated.** Each scenario says what its
  unattended machines' identity keys are protected by, what an ordinary
  user running a rebuilt binary gets, and what root or an administrator
  gets ([the security model](../security.md), "A rebuilt or modified
  service").
- **Updates without pairing again.** No scenario pairs or enrolls a machine
  again by hand at an update; [operations](operations.md) says what each
  update takes.
