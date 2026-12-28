# Third-party material

`tom_secrets_attestation` depends on `crypto` (BSD-3), `pointycastle` (MIT)
and `tom_secrets_age` (BSD-3). None is copyleft.

Its tests carry a SEV-SNP attestation report with its VCEK and AMD's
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
