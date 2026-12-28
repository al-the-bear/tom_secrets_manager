# Recorded Nitro attestation documents

Three attestation documents an AWS Nitro Secure Module signed, as raw
COSE_Sign1 bytes, used by `test/nitro_attestation_test.dart`:

- `attestation.cbor` and `attestation_beta.cbor`: enclaves in production
  mode;
- `attestation_debug.cbor`: an enclave in debug mode (its PCRs are zero).

They come from the test data of evervault's `attestation-doc-validation`
(<https://github.com/evervault/attestation-doc-validation>, `test-data/`),
Apache License 2.0; the bytes are unchanged. They chain up to the AWS Nitro
root certificate and are checked at the time they were signed.
