# Changelog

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
