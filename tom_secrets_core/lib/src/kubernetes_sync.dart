// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** K-D, sync into Kubernetes Secrets (protocol.md 6.29): which
/// entries a sync controller writes into which `Secret`, and which it
/// refuses.
///
/// Nothing is synced unless the entry asks for it: its field
/// `tsm.sync.kubernetes` names the Secret (`<namespace>/<name>`), and
/// `tsm.sync.kubernetes.keys` maps the Secret's keys to the entry's fields
/// (`key=Field,...`; default `value=Password`). An entry outside a
/// `development` vault is a production secret: it is synced only under an
/// exception the approvers signed for that secret and namespace, with an
/// expiry (a grant `k8s-sync <cluster>/<namespace>`, checked by the
/// service); without one it is refused (`production`).
library;

import 'package:tom_kdbx_store/tom_kdbx_store.dart';

import 'metadata.dart';
import 'store.dart';

/// The entry field naming the Secret an entry is synced into.
const KdbxKey tomSecretsSyncKubernetesField = KdbxKey('tsm.sync.kubernetes');

/// The entry field mapping the Secret's keys to the entry's fields.
const KdbxKey tomSecretsSyncKubernetesKeysField = KdbxKey(
  'tsm.sync.kubernetes.keys',
);

/// The grant subject kind of a sync exception:
/// `k8s-sync <cluster>/<namespace>`.
const String tomSecretsSyncExceptionKind = 'k8s-sync';

final RegExp _dnsLabel = RegExp(r'^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$');
final RegExp _secretName = RegExp(r'^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$');
final RegExp _dataKey = RegExp(r'^[-._a-zA-Z0-9]{1,253}$');

/// The Secret an entry is synced into: [namespace]/[name], each key of
/// [keys] holding the entry field it names.
final class TomSecretsSyncTarget {
  /// A target.
  const TomSecretsSyncTarget({
    required this.namespace,
    required this.name,
    required this.keys,
  });

  /// The namespace.
  final String namespace;

  /// The Secret's name.
  final String name;

  /// Secret key to entry field, in order.
  final Map<String, String> keys;

  /// `<namespace>/<name>`.
  String get path => '$namespace/$name';

  /// The target of [target] (`<namespace>/<name>`) and [keys]
  /// (`key=Field,...`, default `value=Password`); throws [FormatException]
  /// for a namespace, name or key Kubernetes does not take.
  static TomSecretsSyncTarget parse(String target, {String? keys}) {
    final parts = target.trim().split('/');
    if (parts.length != 2 ||
        !_dnsLabel.hasMatch(parts[0]) ||
        !_secretName.hasMatch(parts[1])) {
      throw FormatException(
        'tsm.sync.kubernetes is <namespace>/<name> (lower-case letters, '
        'digits and -): $target',
      );
    }
    final mapping = <String, String>{};
    final text = keys?.trim() ?? '';
    for (final pair in (text.isEmpty ? 'value=Password' : text).split(',')) {
      final eq = pair.indexOf('=');
      final key = eq < 0 ? '' : pair.substring(0, eq).trim();
      final field = eq < 0 ? '' : pair.substring(eq + 1).trim();
      if (!_dataKey.hasMatch(key) || field.isEmpty) {
        throw FormatException(
          'tsm.sync.kubernetes.keys is key=Field,...: $pair',
        );
      }
      if (mapping.containsKey(key)) {
        throw FormatException('tsm.sync.kubernetes.keys names $key twice');
      }
      mapping[key] = field;
    }
    return TomSecretsSyncTarget(
      namespace: parts[0],
      name: parts[1],
      keys: mapping,
    );
  }
}

/// One Secret of a plan: [entry] of a vault of [development] kind (or not)
/// synced into [target]; [reference] the entry's path reference,
/// [uuidReference] its `<store>/~<uuid>` reference.
final class TomSecretsSyncItem {
  /// An item.
  const TomSecretsSyncItem({
    required this.entry,
    required this.target,
    required this.reference,
    required this.uuidReference,
    required this.development,
  });

  /// The entry.
  final TomSecretsIndexedEntry entry;

  /// Its Secret.
  final TomSecretsSyncTarget target;

  /// Its path reference (`<store>/<group>/.../<title>`).
  final String reference;

  /// Its UUID reference (`<store>/~<uuid>`).
  final String uuidReference;

  /// Whether it is in a `development` vault (no exception needed).
  final bool development;

  /// Its version: the entry's last modification.
  String get version =>
      entry.entry.times.lastModificationTime.get()?.toUtc().toIso8601String() ??
      '';
}

/// An entry asking to be synced that is not: [reason] `production` (no
/// exception), `invalid` (its fields cannot be read), `duplicate` (another
/// entry names the same Secret).
final class TomSecretsSyncRefusal {
  /// A refusal.
  const TomSecretsSyncRefusal({
    required this.reference,
    required this.reason,
    this.target,
    this.message,
  });

  /// The entry's reference.
  final String reference;

  /// Why.
  final String reason;

  /// The Secret it named, when it could be read.
  final String? target;

  /// What was wrong, for `invalid`.
  final String? message;

  /// As JSON.
  Map<String, Object?> toJson() => {
    'reference': reference,
    'reason': reason,
    'target': ?target,
    'message': ?message,
  };
}

/// A sync plan: the Secrets to write ([items]), the entries refused.
final class TomSecretsSyncPlan {
  /// A plan.
  const TomSecretsSyncPlan({required this.items, required this.refused});

  /// The Secrets to write, each named once.
  final List<TomSecretsSyncItem> items;

  /// The entries refused.
  final List<TomSecretsSyncRefusal> refused;
}

/// The plan of a sync into [namespaces] over [stores]: every entry whose
/// `tsm.sync.kubernetes` names a Secret in one of them. An entry outside a
/// `development` vault is planned only when [exception] holds for its
/// reference (path or UUID) and namespace; else refused `production`. Two
/// entries naming the same Secret are both refused (`duplicate`).
TomSecretsSyncPlan tomSecretsKubernetesSyncPlan({
  required List<TomSecretsStore> stores,
  required Set<String> namespaces,
  required bool Function(
    String namespace,
    String reference,
    String uuidReference,
  )
  exception,
}) {
  final candidates = <TomSecretsSyncItem>[];
  final refused = <TomSecretsSyncRefusal>[];
  for (final store in stores) {
    final development = store.metadata.kind == TomSecretsVaultKind.development;
    for (final e in store.entries) {
      final target = e.entry
          .getString(tomSecretsSyncKubernetesField)
          ?.getText();
      if (target == null || target.trim().isEmpty) continue;
      final reference = '${store.name}/${e.pathText}';
      final uuidReference = '${store.name}/~${e.uuid}';
      final TomSecretsSyncTarget parsed;
      try {
        parsed = TomSecretsSyncTarget.parse(
          target,
          keys: e.entry.getString(tomSecretsSyncKubernetesKeysField)?.getText(),
        );
      } on FormatException catch (x) {
        refused.add(
          TomSecretsSyncRefusal(
            reference: reference,
            reason: 'invalid',
            message: x.message,
          ),
        );
        continue;
      }
      if (!namespaces.contains(parsed.namespace)) continue;
      if (!development &&
          !exception(parsed.namespace, reference, uuidReference)) {
        refused.add(
          TomSecretsSyncRefusal(
            reference: reference,
            reason: 'production',
            target: parsed.path,
          ),
        );
        continue;
      }
      candidates.add(
        TomSecretsSyncItem(
          entry: e,
          target: parsed,
          reference: reference,
          uuidReference: uuidReference,
          development: development,
        ),
      );
    }
  }
  final counts = <String, int>{};
  for (final c in candidates) {
    counts[c.target.path] = (counts[c.target.path] ?? 0) + 1;
  }
  return TomSecretsSyncPlan(
    items: [
      for (final c in candidates)
        if (counts[c.target.path] == 1) c,
    ],
    refused: [
      ...refused,
      for (final c in candidates)
        if (counts[c.target.path]! > 1)
          TomSecretsSyncRefusal(
            reference: c.reference,
            reason: 'duplicate',
            target: c.target.path,
          ),
    ],
  );
}

/// Whether a grant (its [subject], [secret], [decision] and [expires])
/// is a sync exception for [reference] / [uuidReference] (canonical) into
/// [namespace] of [cluster] at [now]: subject
/// `k8s-sync <cluster>/<namespace>`, the one secret named exactly (never `all` or a
/// whole store), `allow`, not yet expired.
bool tomSecretsIsSyncException({
  required String subject,
  required String secret,
  required String decision,
  required DateTime? expires,
  required String cluster,
  required String namespace,
  required String reference,
  required String uuidReference,
  required DateTime now,
}) =>
    subject == '$tomSecretsSyncExceptionKind $cluster/$namespace' &&
    decision == 'allow' &&
    expires != null &&
    expires.isAfter(now) &&
    (secret == reference || secret == uuidReference);

/// Whether [subject] is a sync exception's subject:
/// `k8s-sync <cluster>/<namespace>`.
bool tomSecretsIsSyncExceptionSubject(String subject) {
  final prefix = '$tomSecretsSyncExceptionKind ';
  if (!subject.startsWith(prefix)) return false;
  final parts = subject.substring(prefix.length).split('/');
  return parts.length == 2 && parts.every(_dnsLabel.hasMatch);
}
