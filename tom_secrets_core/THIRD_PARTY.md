# Third-party material

`tom_secrets_core` is licensed under the BSD 3-Clause License
([`LICENSE`](LICENSE)). It carries one work of others as data:

| Material | Licence | Where | Used for |
| --- | --- | --- | --- |
| [The Public Suffix List](https://publicsuffix.org/) | Mozilla Public License 2.0 (<https://mozilla.org/MPL/2.0/>) | `lib/src/public_suffix_list.g.dart`: the list's rules as published, unmodified but for non-ASCII labels written as punycode; the file keeps the list's licence notice | the registrable domain in URL matching (`tomSecretsRegistrableDomain`) |

The list is regenerated with `tool/update_public_suffix_list.py`, which
fetches it from publicsuffix.org, the one place its maintainers ask it to be
pulled from. The MPL applies to that file only (it is file-level copyleft):
the rest of the package stays under the BSD 3-Clause License, and a change to
the list's data would have to be published under the MPL.

Of the packages it depends on, two came with the typed certificates and PGP
keys (phase C): `basic_utils` (MIT) generates and reads X.509 certificates,
requests and their keys, and `dart_pg` (BSD 3-Clause) generates and reads
OpenPGP keys; `dart_pg` brings `pinenacl` (MIT), `sign_dart` (BSD 3-Clause)
and `sha3` (MIT). None is copyleft (the repository's licence-boundary check
holds every closure to that).

Its tests carry three AWS Nitro Enclaves attestation documents recorded by
[evervault's attestation-doc-validation](https://github.com/evervault/attestation-doc-validation)
(Apache License 2.0), unchanged, in `test/fixtures/nitro/`; they are test
data, not part of the library.

Its tests also carry a SEV-SNP attestation report with its VCEK and AMD's
Milan chain, recorded by Google's
[go-sev-guest](https://github.com/google/go-sev-guest), and two TDX quotes
with their PCK chains, recorded by Google's
[go-tdx-guest](https://github.com/google/go-tdx-guest) (both Apache License
2.0), unchanged, in `test/fixtures/confidential/`; they are test data, not
part of the library.

Its tests also carry evidence of Azure's confidential VMs recorded by
Microsoft's [azure-cvm-tooling](https://github.com/kinvolk/azure-cvm-tooling)
(MIT License, Copyright 2022 Microsoft Corporation), unchanged in content:
HCL reports of a SEV-SNP and a TDX VM (`azure_hcl_report_snp.bin`,
`azure_hcl_report_tdx.bin`), a vTPM quote (`azure_vtpm_quote.bin`) and its
attestation key (`azure_akpub.jwk.json`, the PEM key as a JWK); with the
VCEK AMD's key distribution service gives for the SEV-SNP VM's chip
(`azure_snp_vcek.der`). They are test data, not part of the library.

Beside them, unchanged, the collateral AMD's and Intel's services publish
for them (fetched on 2026-12-28): AMD's Milan revocation list
(`amd_milan.crl`), Intel's TCB info for the quotes' FMSPCs, the TD Quoting
Enclave's identity, the TCB signing chain, and the PCK platform CA's and
the root CA's revocation lists; they are test data, not part of the
library.
