# Changelog

## 0.2.0

- A new minor version for 0.x: the names below were exported by
  `tom_secrets_core` 0.2.83 and earlier, so those versions cannot take
  this one (they need `^0.1.0`).
- The signed objects of protocol.md section 9 move here from
  `tom_secrets_core` (which re-exports this package, so its users see the
  same names): the length-prefixed encoding, approver keys and their ids,
  signature lists, grants, revocations and key changes. The relay server
  verifies device signatures with them without linking the vault format.
- The tsm server's store objects (protocol.md 6.17, 9.4):
  `TomSecretsStoreLabels`, `tomSecretsStoreFields`,
  `tomSecretsStoreSignedBytes`, `tomSecretsSignStoreObject`,
  `tomSecretsStoreSignedBy`; documents with object members signed as
  canonical JSON (`tomSecretsCanonicalJson`,
  `tomSecretsDocumentSignedBytes`).

## 0.1.2

- `TomSecretsMemberKey.fromSeed`: the key of a 32-byte X-Wing seed, so a
  device's slot key opens its relay mailbox (tom_secrets_manager
  tsm_next0c: read-only servers send their waiting requests and audit
  there).

## 0.1.1

- The scrypt work factor is capped at 20 (1 GiB of memory) for reading and
  writing, not 22 (4 GiB): a passphrase file from a stranger cannot make
  the reader take 4 GiB (tsm_vuln6). The product writes 18, as `age`.

## 0.1.0

- The `age` v1 format (hybrid `mlkem768x25519`, classical `X25519`,
  passphrase `scrypt`, the armour), the member keys and HKDF-SHA-256, taken
  out of `tom_secrets_core` so a program can use them without the vault
  format (the relay server's recipient proof).
