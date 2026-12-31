# The scenario catalogue

[`catalogue.yaml`](catalogue.yaml) lists every way to deploy Tom Secrets
Manager as data, and [`catalogue.schema.json`](catalogue.schema.json) is
its JSON Schema. The scenario documents and the app's setup assistant are
written from it, so the two never say different things.

## What it holds

- **`options`**: the vocabulary, each with a name and a one-line summary:
  - the setups (no server, S1 to S5);
  - the reach modes (direct, R1 to R5);
  - the storage kinds;
  - the backups (B0 to B5);
  - who holds the owner key (none, K1 to K4);
  - the enrollment of devices and workload machines (pairing, E1 to E4);
  - the delivery to programs (the apps, the service on the machine,
    environment profiles run by `tsm env`, K-A to K-D, L-A to L-D);
  - the update options, each of one kind: `state`, `programs`, `service`
    or `restart`.
- **`questions`**: what the setup assistant asks, with its answers, the
  short explanation (`help`) and "Why do we ask?" (`why`).
- **`refinements`**: questions asked once the scenario is chosen, for the
  scenarios they apply to (`appliesTo`): whether devices reach the server,
  which cloud the setup runs in (its commands, identities, key names and
  configuration files), how strict the machines are. An answer carries a
  `note` shown with the steps and a `value` that fills the refinement's
  `parameter`; a step's or template's `when` names the answers it is for
  (two templates of one file are for different answers). They never change
  the scenario.
- **`scenarios`**: each with:
  - the answers that lead to it;
  - its choice of every option, and alternatives;
  - its update procedure, one or more options of each kind, and
    `updating`: what a new image or release, a new service version and a
    new program version take, what survives, and the trade-off of the way
    chosen (the assistant's "Updating this setup");
  - `risk`: what a rebuilt or modified service gets in it — the
    identity-key protection levels of the machines that serve its secrets
    unattended (none: no such machine), what an ordinary user of such a
    machine gets running a rebuilt binary, and what root or an
    administrator gets ([the security model](../security.md), "A rebuilt
    or modified service");
  - its `effort` (low, medium, high), what it `needs`, and `why` it is
    recommended for its answers (the assistant's comparison);
  - its `parameters`: the values the user gives (names, addresses,
    regions, groups; never a secret), each with a sample, written
    `{{id}}` in the steps and templates;
  - its recommendations;
  - its steps, each with the `device` that runs it (desktop, phone, server,
    admin, cluster, cloud, pipeline), the `commands` to copy, the `check`
    that shows it worked (text and command), what to do `onFailure`, and
    the app's `screen` that does it (firstRun, pairing, serverGroups,
    servers, keys, addRealm);
  - its configuration templates, each with its `format` (yaml, json,
    compose, helm-values, systemd, shell, env, text); a secret in a
    template is a `<...>` saying where it comes from;
  - the protocol sections that specify it;
  - its `status`: `built`, or `specified` (described in the protocol
    document and not built yet); every scenario is built.

The protocol document (sections 6.15 to 6.32) specifies what the options
name; [the security model](../security.md) compares them, in "Deployment
setups compared" and "Workload machines compared".

## The scenario documents

[Choosing a setup](index.md) is where to start: the questions, a decision
diagram and every scenario compared. One document per family holds each
of its scenarios' sections: [personal and fleet](personal_and_fleet.md),
[your own tsm server](tsm_server.md), [isolated
servers](isolated_servers.md), [server groups](server_groups.md),
[Kubernetes](kubernetes.md), [serverless](serverless.md);
[operations](operations.md) covers updating every scenario, monitoring,
rotation, a compromised member and disaster recovery.

The parts between `<!-- scenario-generated: ... -->` and `<!--
/scenario-generated -->` are written from the catalogue by `dart run
tool/scenarios.dart` in `tom_secrets_build`: a scenario's section (its
summary, why, effort and needs, its choices, what a compromise exposes,
its recommendations, values, steps with checks, configuration files and
protocol sections), its update procedure in `operations.md`, the
questions, the comparison table and the option tables. The prose around
them is written by hand. Edit the catalogue, then run the tool; never edit
a generated part.

## How the assistant reads it

The manager app bundles the catalogue (`tom_secrets_ui`'s
`lib/src/state/scenario_catalogue.g.dart`, written by
`dart run bin/scenario_bundle.dart` in `tom_secrets_build`, which finds
this repository as the CI does), so the assistant needs no network.

The assistant asks the questions in order. It skips a question that no
scenario still possible answers (or that all of them answer alike), and it
stops when one scenario is left; then it asks that scenario's refinements.
The scenarios behind the other answers of the last question asked are the
alternatives of the comparison.
A workload scenario (the programs' side) names the vaults where they live
by default; it combines with any setup for the people's side, whose
scenario says where the realm is kept.

## How it is checked

`tom_secrets_build`'s test `scenario_catalogue_test.dart` (in its
`:test` stage) checks:

- that the catalogue fits the schema;
- that every id a scenario names is an option of its list, every update
  of its kind, and every option used by some scenario;
- that every answer of every question leads to a scenario, and that no
  two scenarios have the same answers;
- that every specification section exists in the protocol document;
- that every scenario has its risk, and that none names a protection level
  only the user's account gives (`user`, `file`), which a production server
  refuses;
- that every scenario has its update procedure, every part filled, and
  that one approving programs by hand delivers through the apps (where a
  person answers the prompt);
- that `operations.md` carries every scenario's update procedure under
  its name in "Updating", as the catalogue words it;
- for the assistant: that every refinement applies to scenarios there are
  and its parameter is used; that every `{{placeholder}}` is a parameter
  of its scenario or of a refinement asked for it, and every parameter is
  used; that a step's or template's `when` names a refinement asked for
  its scenario and one of its answers, and two templates of one file are
  for different answers; that no sample, step or template holds what
  looks like a secret; and that the questions lead to every scenario;
- that every template, rendered with the samples, is a valid file of its
  format: YAML and Helm values parse, JSON decodes, a Compose file passes
  `docker compose config` where Docker runs, a systemd unit has its
  sections and passes `systemd-analyze verify` where it runs, a shell
  script passes `bash -n`, an env file is `NAME=value` lines;
- that the app's bundled copy is the catalogue as it is.

`tool/scenarios.dart --check` (in `buildkit :pipeline ci -- :docs`, and as
`scenario_docs_test.dart` in `:test`) checks that every scenario is
documented once in a family document with its update procedure in
`operations.md`, that every generated part is current, that the index
lists every family document and holds the questions and the comparison,
and that the questions lead to every scenario.
