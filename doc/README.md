# Tom Secrets Manager documentation

The documents that explain the Tom Secrets Manager as a whole: what it is,
how its parts fit together, how it keeps secrets safe, and how its main
flows run. The package READMEs, the protocol document and the user guides
explain each part in detail; these documents tie them together.

## The documents

| Document | What it explains |
| --- | --- |
| [Overview](overview.md) | What Tom Secrets Manager is, its components, and how it works, for a reader who has never seen the code |
| [The password manager](password_manager.md) | The product for a person, from the first start to sharing, with the security feature of each step |
| [Developers and servers](server_secrets.md) | The product for programs, from a developer's machine to a production server approved from the desktop, with the security feature of each step |
| [Configuration reference](configuration.md) | Every file and folder, `bootstrap.yaml`, the device settings, `tsm.config`, the vaults' fields, the environment variables, the integrations' files, `relay.yaml`, the build's settings and the apps' preferences; a check holds it to the code |
| [Flows](flows.md) | Every flow step by step: first run, unlock, a client's request, pairing on every route, the approval link, sync, sharing, rotation, GitHub access, the browser, passkeys, the tools, import and export |
| [Security model](security.md) | The encryption layers, every key with its lifecycle, unlocking, trust between programs, machines and people, post-quantum protection, rotation, memory hygiene, the threat model, and how it is verified |
| [Serverless](serverless.md) | How serverless functions get their secrets: a KMS-sealed bundle opened at cold start, a sync into the cloud's secret store, derived credentials; their trade-offs, the rotation rule, Lambda, Cloud Run and Azure Functions |
| [Kubernetes](kubernetes.md) | How pods get their secrets: the node service on every node, its chart values, RBAC, a pod's spec and its limits; the other three ways and what they give up |
| [A Docker host](docker_host.md) | How the containers of a plain Docker or Compose host get their secrets: the host's service, its Compose service, a container's mount and grants by Compose service, and what it does not stop |
| [Choosing a setup](scenarios/index.md) | How to choose among every way to run it, a decision diagram and all scenarios compared; one document per family (personal and fleet, your own tsm server, isolated servers, server groups, Kubernetes, serverless) with every step, check, configuration file and what a compromise exposes, and operations (updates, monitoring, rotation, a compromised member, disaster recovery) |
| [Scenario catalogue](scenarios/README.md) | Every way to deploy it as data (setups, reach, storage, backups, owner keys, enrollment, delivery, updates), the setup assistant's questions, steps and templates, the source of the scenario documents; a test holds it complete |
| [Architecture](architecture.md) | The repositories, the packages and their dependencies, the layers, the main types inside each component, the runtime views, and where a change plugs in |
| [Diagram style](diagram_style.md) | How the diagrams look, and why |

Each part's own documentation:

| Part | Document |
| --- | --- |
| The core library | [`tom_secrets_core` README](../tom_secrets_core/README.md) |
| The secrets service | [`tom_secrets_service` README](../tom_secrets_service/README.md) |
| Running and operating the service | [operator's guide](../tom_secrets_service/doc/user_guide.md) |
| Running a tsm server or a relay | [tsm server operator's guide](https://github.com/al-the-bear/tom_app_secrets_manager/blob/main/tom_secrets_relay/doc/user_guide.md) and its [deployment guide](https://github.com/al-the-bear/tom_app_secrets_manager/blob/main/tom_secrets_relay/doc/deployment.md) |
| The protocol between the service and its clients | [protocol document](https://github.com/al-the-bear/tom_secrets_clients/blob/main/protocol/protocol.md) |
| The command line `tsm` | [`tsm` user guide](https://github.com/al-the-bear/tom_secrets_clients/blob/main/clients/dart/tsm/doc/tsm_user_guide.md) |
| The desktop app | [app user guide](https://github.com/al-the-bear/tom_app_secrets_manager/blob/main/tom_secrets_app/doc/user_guide.md) |
| The mobile app | [mobile user guide](https://github.com/al-the-bear/tom_app_secrets_manager/blob/main/tom_secrets_mobile/doc/user_guide.md) |
| The browser extension | [browser user guide](https://github.com/al-the-bear/tom_app_secrets_manager/blob/main/tom_secrets_browser/doc/user_guide.md) |
| Windows passkeys | [passkey plugin user guide](https://github.com/al-the-bear/tom_app_secrets_manager/blob/main/tom_secrets_passkey_plugin/doc/user_guide.md) |
| Checking, building and releasing | [build and release guide](https://github.com/al-the-bear/tom_app_secrets_manager/blob/main/tom_secrets_build/doc/user_guide.md) |

## How these documents are written

**Text.**

- Markdown lines are at most 80 characters long. Tables, code blocks,
  HTML comments and lines that hold only an image or a link are the
  exceptions.
- A document describes the product as it is now. It names no work item,
  no history and no internal design id.
- Examples use demo data only: no real secret, no personal path, no real
  host name.
- Facts come from the code, the protocol document and the design, and are
  checked against the code.

**Diagrams.** A diagram explains one aspect. It has as many nodes as that
aspect needs and no more: what the text explains, not every class or call.
A diagram that no longer reads at page width is split in two.

Each diagram appears in four parts, in this order:

1. a sentence that says what the diagram shows;
2. the diagram's SVG, as an image whose alt text is the diagram's title;
3. its Mermaid source, in an HTML comment right after the image;
4. the text that explains it.

The Mermaid source stays in the document, but GitHub does not render it:
the reader sees the SVG, which has the project's diagram style
([diagram_style.md](diagram_style.md)). To change a diagram, edit its
Mermaid source and export it again. Never edit the SVG or PNG by hand.

The comment starts with `<!-- diagram <n>-<slug>`, where `<n>` numbers the
diagrams of the document and `<slug>` names this one. GitHub ends an HTML
comment at the first line that holds `-->`, so the source writes every `>`
as `&gt;`, in an arrow (`a --&gt; b`) and anywhere else (`<br/&gt;`): one
rule, nothing to judge. The tools read it back as `>`, and the check
refuses a source that holds a raw `>`. The export writes
`images/diagrams/<document>/<n>-<slug>.svg` and `.png` beside the document.
The PNG is for places that show no SVG, such as an article on Medium.

This diagram shows how a document's diagrams become images and how the
check keeps them current.

![From Mermaid source to the published diagram](images/diagrams/README/1-docs-tooling.svg)

<!-- diagram 1-docs-tooling
```mermaid
flowchart LR
  subgraph doc["A document"]
    src["Mermaid source<br/&gt;in an HTML comment"]:::file
    img["The image"]:::file
  end
  export("render_diagrams.mjs"):::program
  check("check_docs.mjs<br/&gt;buildkit :pipeline ci -- :docs"):::program
  svg["SVG in the<br/&gt;website style"]:::file
  png["PNG for Medium"]:::file
  src --&gt; export
  export --&gt; svg
  export --&gt; png
  img -- shows --&gt; svg
  src --&gt; check
  svg --&gt; check
  class doc zoneDevice
```
-->

`render_diagrams.mjs` reads each diagram's source, renders it with
Mermaid and writes the SVG and the PNG. Each SVG carries a hash of its
source. `check_docs.mjs` renders every source again and fails when one does
not render. It also fails when an SVG is missing or older than its source,
when a relative link leads nowhere, or when a line is too long.

**One look for the same thing.** Every diagram uses the same classes,
which the export defines for every flowchart. A node names its class with
`:::<class>`, a subgraph with `class <id> <class>`:

| Class | Shape | For |
| --- | --- | --- |
| `program` | rounded box, navy | the product's programs: the service, the apps, `tsm`, the browser host |
| `library` | box, teal | a package or library inside a program |
| `client` | box, light blue | a program that asks for secrets |
| `person` | stadium `([ ])`, light blue | a person: the user, a member |
| `file` | box, amber | a file: a configuration, a share, an export |
| `vault` | cylinder `[( )]`, green | a vault, a store of secrets |
| `key` | hexagon `{{ }}`, magenta | a key, a password, a token |
| `external` | box, white | a service outside the product: GitHub, a relay |
| `step` | box, white with a slate border | a step or stage of a procedure: a rotation step, a CI stage, an outcome |
| `decision` | diamond `{ }`, white with a slate border | a question a flow branches on |
| `zoneDevice` | subgraph, white | a trusted machine |
| `zoneSandbox` | subgraph, amber | a sandbox: a browser, an app extension |
| `zoneRemote` | subgraph, sand | a remote place: GitHub, the internet |

A subgraph that is no machine, sandbox or remote place (a group of steps,
a library's insides) takes no class. A solid arrow carries data. A dashed
arrow (`-.->`) is an authorisation or the way a key is used; the export
draws it in magenta.

## Checking and exporting

The tools are in the `tom_app_secrets_manager` repository, in
`tom_secrets_build` (Node.js 20 or later; `npm ci` there first). From
`tom_secrets_build`, with this repository cloned beside it:

```text
node tool/render_diagrams.mjs ../../tom_secrets_manager/doc
node tool/check_docs.mjs ../../tom_secrets_manager/doc
```

`buildkit :pipeline ci -- :docs` runs the check over this folder and the user
guides. `render_diagrams.mjs --force` exports every diagram again, and `--hash`
prints each source's hash.

A diagram that leads a document can be drawn by hand in the website style
when the export falls short. Its comment then reads
`<!-- diagram <n>-<slug> hand-drawn`, and the export writes only its PNG.
The drawing's `data-tsm-source` attribute holds its source's hash (from
`--hash`), so the check still notices a changed source.

## The articles

Three documents are written to become articles on Medium: each tells one
story, each section reads on its own, and each names no repository
internals outside its closing links.

| Document | Article |
| --- | --- |
| [Overview](overview.md) | [`article/overview.medium.md`](article/overview.medium.md) |
| [The password manager](password_manager.md) | [`article/password_manager.medium.md`](article/password_manager.medium.md) |
| [Developers and servers](server_secrets.md) | [`article/server_secrets.medium.md`](article/server_secrets.medium.md) |

The two companion articles follow one flow each and name the security
feature at work in every step, under a paragraph headed **Security at this
step**. Both describe every way of pairing a device, the password manager
from the person's side and the developer article from the server's; the
developer article also describes every way a request is approved (on the
same machine, over the approval link, by an approval code, through the
approval watch, from the command line), the answers and what is refused.
Each article's diagrams' PNGs are in `article/images/<document>/`.
From `tom_secrets_build`:

```text
node tool/render_diagrams.mjs ../../tom_secrets_manager/doc
node tool/export_article.mjs ../../tom_secrets_manager/doc
```

The export differs from its document in four ways:

- each diagram's SVG image is replaced by its PNG, addressed on
  `raw.githubusercontent.com` (Medium fetches images by URL), and the
  diagram's HTML comment is left out;
- each relative link becomes an absolute GitHub address in the
  `tom_secrets_manager` repository, a link to a heading of the document
  the document on GitHub;
- each paragraph and list item is on one line, as Medium's editor takes
  pasted text;
- a comment on the first line says the file is generated, and from which
  document.

The text in italics under the title is the article's subtitle. Never edit an
article: edit its document and export again. `buildkit :pipeline ci -- :docs`
fails while an article is older than its document, or while `article/` holds
anything that belongs to no article (`export_article.mjs --check`); the
documentation check leaves the `article/` folder out, its lines being Medium's.

## Screenshots

The guides' screenshots and transcripts are made from demo data, never from
real secrets, by one command per kind. Each writes its files where the guide
that shows them lives, as `<screen>-<state>-<theme>.png` (`light`, `dark`).

| Kind | Command, run in | Writes |
| --- | --- | --- |
| desktop app | `flutter test --tags screenshots --update-goldens test/screenshots` in `tom_secrets_ui` | `tom_secrets_app/doc/images/` |
| phone, tablet | the same in `tom_secrets_mobile` | `tom_secrets_mobile/doc/images/` |
| browser extension | `npm run build && npm run screenshots` in `tom_secrets_browser/extension` | `tom_secrets_browser/doc/images/` |
| `tsm` | `TSM_UPDATE_TRANSCRIPTS=1 dart test test/transcripts_test.dart` in `tsm` | the guide's transcript blocks |
| the service | `TSM_UPDATE_TRANSCRIPTS=1 dart test test/guide_transcripts_test.dart` in `tom_secrets_service` | the operator's guide's transcript blocks |
| the relay | the same in `tom_secrets_relay` | the relay guide's transcript blocks |

- **The Flutter screens** are pumped over the tests' fake service and demo
  vaults (the phone's over a fake GitHub), at 1440×900 for the desktop, 390×844
  for a phone and 1024×1366 for a tablet, in both themes, with the real fonts:
  Roboto and the Material icons from the Flutter SDK, and a monospace font of
  the system (`tom_secrets_ui`'s `screenshots.dart`). The tests are tagged
  `screenshots` and run only with `--update-goldens`; `testkit :test`,
  `flutter test` and `buildkit :pipeline ci -- :test` skip them, so no run
  compares them.
- **The extension** is loaded into headless Chromium (Playwright; once
  `npx playwright install chromium`) with the tests' fake host answering
  demo logins, on a demo login page served on 127.0.0.1: the in-page list,
  the save bar and the popup, in the light theme.
- **The `tsm` transcripts** are sessions against a demo installation. In the
  guide, a block marked `<!-- transcript <name> -->` holds a session, and
  `test/transcripts_test.dart` names its commands. The test fails when the
  guide no longer shows what `tsm` prints; the command above writes it
  again.

The operating systems' own dialogs are not made this way: Windows' passkey
dialog, macOS's AutoFill and passkey sheets, Safari's extension settings,
Touch ID and Windows Hello. The user captures them during the live checks,
or the guide describes them without an image.
