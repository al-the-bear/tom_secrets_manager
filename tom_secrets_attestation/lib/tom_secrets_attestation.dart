// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The evidence of a confidential VM and what is expected of it
/// (security.md, Measured key release, M2; protocol.md 6.11), without any
/// vault format: shared by `tom_secrets_core` (which re-exports it) and the
/// tsm server (`tom_secrets_relay`), which releases a confidential server's
/// slot key too and must not reach KDBX.
///
/// - AMD SEV-SNP reports and Intel TDX quotes checked against their
///   vendors' chains, the launch measurement state, the release's binding
///   (`confidential_attestation.dart`);
/// - the platform's TCB and revocations against AMD's and Intel's
///   collateral (`confidential_collateral.dart`);
/// - a guest under Azure's paravisor: the vTPM's HCL report and quote
///   (`confidential_azure.dart`);
/// - what a server's approvers expect, with the escrowed slot key
///   (`confidential_expectation.dart`).
///
/// The fetchers and the whole release check (`dart:io`) are
/// `package:tom_secrets_attestation/release.dart`; fake platforms for tests
/// `package:tom_secrets_attestation/testing.dart`.
library;

export 'src/confidential_attestation.dart';
export 'src/confidential_azure.dart';
export 'src/confidential_collateral.dart';
export 'src/confidential_expectation.dart';
