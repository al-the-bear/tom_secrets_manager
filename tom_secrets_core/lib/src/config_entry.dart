// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Configuration entries (protocol.md 5.13; tom_deploy's `dptsm5`):
/// an entry of type `config` holds configuration that is shared like a
/// secret but is not secret, such as a publisher profile. Its fields are
/// plain text; it holds no protected value (a `Password` with text, a
/// protected custom field) and no attachment, so whatever reads it learns
/// no secret.
library;

import 'package:tom_kdbx_store/tom_kdbx_store.dart';

import 'mapping.dart';

/// Whether [entry] is a configuration entry (`tsm.type` `config`).
bool tomSecretsIsConfigEntry(KdbxEntry entry) =>
    TomSecretsEntryType.of(
      entry.getString(TomSecretsEntryFields.type)?.getText(),
    ) ==
    TomSecretsEntryType.config;

/// The first field of [entry] that would hold a secret: a protected string
/// field with text, else an attachment (`attachment:<name>`); null when it
/// holds none. A configuration entry must answer null.
String? tomSecretsConfigSecretField(KdbxEntry entry) {
  for (final MapEntry(:key, :value) in entry.stringEntries) {
    if (value is ProtectedValue && value.getText().isNotEmpty) {
      return key.key;
    }
  }
  for (final b in entry.binaryEntries) {
    return '${TomSecretsEntryFields.attachmentPrefix}${b.key.key}';
  }
  return null;
}

/// The fields a configuration entry answers: every plain string field with
/// text but its `Title` and the product's own (`tsm.` names, passkey
/// fields), by name.
Map<String, String> tomSecretsConfigFieldsOf(KdbxEntry entry) => {
  for (final MapEntry(:key, :value) in entry.stringEntries)
    if (key != KdbxKeyCommon.TITLE &&
        value is! ProtectedValue &&
        !tomSecretsIsReservedName(key.key) &&
        !tomSecretsIsPasskeyField(key.key) &&
        (value?.getText() ?? '').isNotEmpty)
      key.key: value!.getText()!,
};
