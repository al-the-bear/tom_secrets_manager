// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The core of the Tom Secrets Manager: stores over KDBX files, the metadata
/// entry and the shared configuration, dimensions, overlays and resolution
/// (part-structure). The reference grammar is `tom_secrets_client`'s.
library;

export 'src/admin_link.dart';
export 'src/approval_code.dart';
export 'src/approval_link.dart';
export 'src/audit_chain.dart';
export 'src/auto_type.dart';
export 'src/bcrypt_pbkdf.dart';
export 'src/compaction.dart';
export 'src/compromise.dart';
export 'src/config.dart';
export 'src/device_change.dart';
export 'src/control_location.dart';
export 'src/server_realms.dart';
export 'src/head_book.dart';
export 'src/device_records.dart';
export 'src/derived_credentials.dart';
export 'src/device_settings.dart';
export 'src/export.dart';
export 'src/export_enpass.dart';
export 'src/first_run.dart';
export 'src/github_primary_location.dart';
export 'src/github_token.dart';
export 'src/health.dart';
export 'src/grants.dart';
export 'src/history.dart';
export 'src/enroll_policy.dart';
export 'src/enrollment.dart';
export 'src/host_keys.dart';
export 'src/import.dart';
export 'src/import_1password.dart';
export 'src/import_bitwarden.dart';
export 'src/import_browser_csv.dart';
export 'src/import_enpass.dart';
export 'src/import_kdbx.dart';
export 'src/key_file.dart';
export 'src/kubernetes_sync.dart';
export 'src/locator.dart';
export 'src/mapping.dart';
export 'src/member_keys.dart';
export 'src/metadata.dart';
export 'src/kdf_policy.dart';
export 'src/new_vault.dart';
export 'src/offline_cache.dart';
export 'src/outer.dart';
export 'src/invitation_admission.dart';
export 'src/offline_admission.dart';
export 'src/pairing.dart';
export 'src/pairing_setup.dart';
export 'src/passkey.dart';
export 'src/webauthn.dart';
export 'src/password_generator.dart';
export 'src/primary.dart';
export 'src/keychain_stores.dart';
export 'src/relay.dart';
export 'src/releases.dart';
// A confidential VM's evidence, its collateral and what its approvers
// expect, shared with the tsm server without the vault format.
export 'package:tom_secrets_attestation/tom_secrets_attestation.dart';
export 'src/enclave_expectation.dart';
export 'src/env_profile.dart';
export 'src/nitro_attestation.dart';
export 'src/sigstore.dart';
export 'src/state_version.dart';

// The age format and the member keys (no vault format), re-exported.
export 'package:tom_secrets_age/tom_secrets_age.dart';
export 'src/github_relay.dart';
export 'src/server_groups.dart';
export 'src/server_mail.dart';
export 'src/server_relay.dart';
export 'src/wormhole_relay.dart';
export 'src/relay_link.dart';
export 'src/resolution.dart';
export 'src/rotation.dart';
export 'src/certificate.dart';
export 'src/config_entry.dart';
export 'src/fingerprint.dart';
export 'src/vault_listing.dart';
export 'src/generate.dart';
export 'src/requested.dart';
export 'src/pgp_key.dart';
export 'src/secret_age.dart';
export 'src/security_profile.dart';
export 'src/share.dart';
export 'src/shared_vault.dart';
export 'src/service_identity.dart';
export 'src/ssh_agent.dart';
export 'src/ssh_key.dart';
export 'src/ssh_private_key.dart';
export 'src/store.dart';
export 'src/store_client.dart';
export 'src/owner_client.dart';
export 'src/tunnel_proxy.dart';
export 'src/stored_vault.dart';
export 'src/totp.dart';
export 'src/trust.dart';
export 'src/url_match.dart';
export 'src/vault_merge.dart';
export 'src/vault_sync.dart';
export 'src/realm_uid.dart';
export 'src/vault_version.dart';
export 'src/waiting_requests.dart';

// The KDBX types the product's other packages handle (credentials, protected
// values, an opened file), re-exported: only this package declares
// tom_kdbx_store (DP-29), so the service and the apps reach KDBX through it.
export 'package:tom_kdbx_store/tom_kdbx_store.dart'
    show
        Credentials,
        KdbxAutoTypeAssociation,
        KdbxAutoTypeSettings,
        KdbxEntry,
        KdbxFile,
        KdbxFormat,
        KdbxFormatException,
        KdbxGroup,
        KdbxInvalidKeyException,
        KdbxKey,
        KdbxKeyCommon,
        KdbxUuid,
        PlainValue,
        ProtectedValue,
        StringValue;
