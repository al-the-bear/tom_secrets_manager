# Tom Secrets Age

The `age` v1 file format and the member keys of the Tom Secrets Manager, in
pure Dart over `tom_pqc`, without any vault format, and the labels and
object types of the protocol the relay server shares with the devices: its
signed objects, invitations, offline admission and tunnels, built on the
framework's `tom_secure_link` (SPAKE2 with ML-KEM-768, the Noise channels,
signed objects) and `tom_crypto` (HKDF, the AEADs). `tom_secrets_core`
re-exports it; the relay server (`tom_secrets_relay`) uses it without
reaching the vault format.

## What it holds

| Part | API |
| --- | --- |
| `age` v1 files to hybrid recipients (`mlkem768x25519`, HPKE with X-Wing), classical ones (`X25519`) or under a passphrase (`scrypt`), never hybrid and classical in one file; the armour | `tomSecretsAgeEncrypt`, `tomSecretsAgeEncryptPassphrase`, `tomSecretsAgeDecrypt`, `tomSecretsAgeArmor`, `tomSecretsAgeDearmor`, `TomSecretsAgeIdentity` |
| Member keys: hybrid `age` v1.3 identities (`AGE-SECRET-KEY-PQ-1…`) and their recipients (`age1pq1…`, X25519 + ML-KEM-768), other people's classical `age1…` recipients, the fingerprint (base32 SHA-256 of the recipient), the published key file | `TomSecretsMemberKey`, `TomSecretsAgeRecipient`, `tomSecretsMemberKeyFile`, `tomSecretsReadMemberKeys` |
| The signed objects of protocol.md section 9 and the tsm server's store objects: their labels and signed members over `tom_secure_link`'s signed objects, an approver key a `TomObjectSigner` | `TomSecretsApproverKey`, `tomSecretsSignStoreObject`, `tomSecretsStoreSignedBy` |
| The head log of a tsm server's realm (protocol.md 6.21): the RFC 6962 Merkle tree over signed heads and write records, its audit and consistency paths, their verification (RFC 9162), the signed tree head | `tomSecretsMerkleRoot`, `tomSecretsHeadLeaf`, `tomSecretsInclusionPath`, `tomSecretsConsistencyProof`, `tomSecretsVerifyInclusion`, `tomSecretsVerifyConsistency`, `tomSecretsTreeHeadSignedBy` |
| Tunnels (protocol.md 6.22): the server link key and its statement, the end-to-end stream (`tom_secure_link`'s Noise NK with ML-KEM-768 under tsm's protocol name) over any byte stream, the tunnel's registration; offline admission's proofs (6.23, `TomAdmission` under `tsm-admission`) | `TomSecretsServerLinkKey`, `TomSecretsTunnelSession`, `tomSecretsTunnelRegistrationValid`, `tomSecretsAdmissionRequest` |
| Invitations (protocol.md 6.19): the `tsm-invite:` link, the code, and the redemption on the device's and the server's side over any transport (`tom_secure_link`'s invitation core under the `tsm-invite` labels), checked with the protocol's vectors | `TomSecretsInvitationLink`, `tomSecretsInvitationCode`, `tomSecretsInvitationRedeem`, `tomSecretsInvitationServe` |

The reader passes the age testkit's hybrid and scrypt vectors
([C2SP/CCTV](https://github.com/C2SP/CCTV), in `test/fixtures/`), and files
go both ways with `filippo.io/age` v1.3.2.

## Installation

```yaml
dependencies:
  tom_secrets_age: ^0.4.0
```

`tom_pqc` compiles vendored C with the platform's C compiler when the
application is built.

## Usage

```dart
import 'package:tom_secrets_age/tom_secrets_age.dart';

final key = await TomSecretsMemberKey.generate();
final file = await tomSecretsAgeEncrypt(bytes, [key.recipient]);
final text = tomSecretsAgeArmor(file); // paste into a message
final back = await tomSecretsAgeDecrypt(file, [
  TomSecretsAgeHybridIdentity(key),
]);
key.dispose();
```

`example/tom_secrets_age_example.dart` runs it with a demo key.

## Limits

- No plugin recipients and no SSH recipients; a classical identity is read,
  never made.
- A passphrase file's work factor is at most 20, 1 GiB of scrypt memory
  (`age` allows 22, 4 GiB); scrypt runs in another isolate.

## More

The API reference is [doc/api/api_summary_age.md](doc/api/api_summary_age.md);
the member keys' role in sharing is in `tom_secrets_core`'s README.

## Licence

BSD 3-Clause ([LICENSE](LICENSE)).
