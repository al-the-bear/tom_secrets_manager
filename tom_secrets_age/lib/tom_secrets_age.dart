// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The `age` v1 file format and the member keys of Tom Secrets Manager
/// (part-sharing, DP-63, DP-177), without any vault format: hybrid
/// (`mlkem768x25519`, X25519 + ML-KEM-768) and classical (`X25519`)
/// recipients, passphrases (`scrypt`), the armour; member keys
/// (`AGE-SECRET-KEY-PQ-1…`), recipients (`age1pq1…`, `age1…`) and their
/// fingerprints; and the labels and object types of the protocol the relay
/// server shares with the devices (signed objects, invitations, offline
/// admission, tunnels) over `tom_secure_link`. Used by `tom_secrets_core`
/// (which re-exports it) and by the relay server, which must not reach the
/// vault format.
library;

export 'src/admission.dart';
export 'src/age.dart';
export 'src/gateway.dart';
export 'src/workload_documents.dart';
export 'src/head_log.dart';
export 'src/invitation.dart';
export 'src/recipient.dart';
export 'src/signed_objects.dart';
export 'src/store_audit.dart';
export 'src/tunnel.dart';
