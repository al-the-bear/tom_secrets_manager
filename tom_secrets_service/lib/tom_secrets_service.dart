// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The Tom Secrets Manager's secrets service (part-service, part-protocol):
/// the runtime directory, the client and admin endpoints, the admin
/// challenge and claim, the vaults while unlocked, the device settings
/// container with its key modes, the lock policy; and for its starters the
/// handover, the start and the admin client.
library;

export 'package:tom_secrets_client/admin.dart';
export 'src/access.dart';
export 'src/app_group.dart';
export 'src/approvals.dart';
export 'src/approver_links.dart';
export 'src/audit.dart';
export 'src/audit_inbox.dart';
export 'src/bootstrap.dart';
export 'src/browser_automation.dart';
export 'src/code_signing.dart';
export 'src/connection.dart';
export 'src/file_secret_store.dart';
export 'src/github_app.dart';
export 'src/github_opener.dart';
export 'src/hardening.dart';
export 'src/identity.dart';
export 'src/identity_store.dart';
export 'src/image_signatures.dart';
export 'src/state_versions.dart';
export 'src/key_expiry.dart';
export 'src/csi_provider.dart';
export 'src/confidential.dart';
export 'src/enclave.dart';
export 'src/enclave_channel.dart';
export 'src/enclave_modes.dart';
export 'src/gateway.dart';
export 'src/docker.dart';
export 'src/kubernetes.dart';
export 'src/operations.dart';
export 'src/link_client.dart';
export 'src/nitro_kek.dart';
export 'src/nitro_nsm.dart';
export 'src/link_keepalive.dart';
export 'src/link_server.dart';
export 'src/lock_policy.dart';
export 'src/log.dart';
export 'src/quick_unlock.dart';
export 'src/enroll_mode.dart';
export 'src/invitation_mode.dart';
export 'src/invitation_redeem.dart';
export 'src/pairing_mode.dart';
export 'src/peer_identity.dart';
export 'src/rate_limits.dart';
export 'src/realms.dart';
export 'src/relay_links.dart';
export 'src/remote_admin.dart';
export 'src/sealed_state.dart';
export 'src/secret_frame.dart';
export 'src/settings_change.dart';
export 'src/split_views.dart';
export 'src/service.dart';
export 'src/logged_keychain.dart';
export 'src/service_keychain.dart';
export 'src/system_mode.dart';
export 'src/token_check.dart';
export 'src/tsm_opener.dart';
export 'src/tpm_store.dart';
export 'src/vault_set.dart';
export 'src/vsock.dart';

// The device settings and lock types the service's API hands out; they live
// in tom_secrets_core, which alone reaches KDBX (DP-29).
export 'package:tom_secrets_core/tom_secrets_core.dart'
    show
        TomSecretsDeviceContainer,
        TomSecretsDeviceKeyException,
        TomSecretsDeviceKeyMode,
        TomSecretsDeviceKeys,
        TomSecretsDeviceSettings,
        TomSecretsLockMode,
        TomSecretsLockPolicy;
