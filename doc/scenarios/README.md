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
- **`questions`**: what the setup assistant asks, with its answers.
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
  - its recommendations, steps and configuration templates;
  - the protocol sections that specify it;
  - its `status`: `built`, or `specified` (described in the protocol
    document and not built yet).

The protocol document (sections 6.15 to 6.32) specifies what the options
name; [the security model](../security.md) compares them, in "Deployment
setups compared" and "Workload machines compared".

[`operations.md`](operations.md) is the operator's reading of it: the
update options explained, then one section per scenario under
"Updating" with its update procedure as the catalogue words it.

## How the assistant reads it

The assistant asks the questions in order. It skips a question that no
scenario still possible answers, and it stops when one scenario is left.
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
  its name in "Updating", as the catalogue words it.
