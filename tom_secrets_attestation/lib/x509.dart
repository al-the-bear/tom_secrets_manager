// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A small DER reader, X.509 certificates and revocation lists read
/// as far as a chain check needs them, ECDSA over P-256 and P-384, RSASSA-PSS
/// and RSASSA-PKCS1-v1_5: what the confidential VMs' evidence, AWS Nitro
/// attestation documents and Sigstore signatures are checked with.
library;

export 'src/x509.dart';
