// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** K-D, sync into Kubernetes Secrets (protocol.md 6.29), and L-D,
/// sync into a cloud's secret store (6.30: AWS Secrets Manager, AWS Systems
/// Manager Parameter Store, Google Secret Manager, Azure Key Vault): which
/// entries a sync controller writes where, and which it refuses.
///
/// A cloud store is synced the same way: the field `tsm.sync.<store>`
/// (`aws-secrets-manager`, `aws-ssm`, `gcp-secret-manager`,
/// `azure-key-vault`) names the secret there; without
/// `tsm.sync.<store>.keys` its value is the entry's Password alone, with it
/// a JSON object of the named fields. The exception is a grant
/// `cloud-sync <store>/<name>`, `<name>` the store's name the controller
/// runs with (`tsm sync --name`).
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

/// The grant subject kind of a cloud sync exception:
/// `cloud-sync <store>/<name>`.
const String tomSecretsCloudSyncExceptionKind = 'cloud-sync';

/// Where a sync writes (`tsm sync --to <id>`).
enum TomSecretsSyncDestination {
  /// Kubernetes Secrets (K-D).
  kubernetes('kubernetes', tomSecretsSyncExceptionKind),

  /// AWS Secrets Manager (L-D).
  awsSecretsManager('aws-secrets-manager', tomSecretsCloudSyncExceptionKind),

  /// AWS Systems Manager Parameter Store (L-D), as SecureString.
  awsSsm('aws-ssm', tomSecretsCloudSyncExceptionKind),

  /// Google Secret Manager (L-D).
  gcpSecretManager('gcp-secret-manager', tomSecretsCloudSyncExceptionKind),

  /// Azure Key Vault secrets (L-D).
  azureKeyVault('azure-key-vault', tomSecretsCloudSyncExceptionKind);

  const TomSecretsSyncDestination(this.id, this.exceptionKind);

  /// Its id: `tsm sync --to`, the field's suffix.
  final String id;

  /// The kind of its exceptions' subject.
  final String exceptionKind;

  /// Whether it is a cloud's secret store (no namespaces).
  bool get isCloud => this != kubernetes;

  /// The entry field naming the target.
  KdbxKey get field => KdbxKey('tsm.sync.$id');

  /// The entry field mapping its keys to the entry's fields.
  KdbxKey get keysField => KdbxKey('tsm.sync.$id.keys');

  /// The destination of [id], or `null`.
  static TomSecretsSyncDestination? byId(String id) =>
      values.where((d) => d.id == id).firstOrNull;

  /// The names the store takes, and how they are told.
  (RegExp, String) get _names => switch (this) {
    kubernetes => (_secretName, 'lower-case letters, digits, - and .'),
    awsSecretsManager => (
      RegExp(r'^[A-Za-z0-9/_+=.@-]{1,512}$'),
      'letters, digits and /_+=.@-, at most 512',
    ),
    awsSsm => (
      RegExp(r'^/?[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+){0,14}$'),
      'a parameter path: letters, digits and _.- between slashes',
    ),
    gcpSecretManager => (
      RegExp(r'^[A-Za-z0-9_-]{1,255}$'),
      'letters, digits, _ and -, at most 255',
    ),
    azureKeyVault => (
      RegExp(r'^[0-9a-zA-Z-]{1,127}$'),
      'letters, digits and -, at most 127',
    ),
  };
}

final RegExp _dnsLabel = RegExp(r'^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$');
final RegExp _secretName = RegExp(r'^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$');
final RegExp _dataKey = RegExp(r'^[-._a-zA-Z0-9]{1,253}$');

/// Where an entry is synced: a Kubernetes Secret [namespace]/[name], or a
/// cloud store's secret [name] ([namespace] empty); each key of [keys]
/// holding the entry field it names. A [single] target (a cloud store's
/// without `.keys`) holds the one value, not an object.
final class TomSecretsSyncTarget {
  /// A target.
  const TomSecretsSyncTarget({
    required this.namespace,
    required this.name,
    required this.keys,
    this.destination = TomSecretsSyncDestination.kubernetes,
    this.single = false,
  });

  /// The namespace (Kubernetes), else empty.
  final String namespace;

  /// The Secret's (or the cloud secret's) name.
  final String name;

  /// Secret key to entry field, in order.
  final Map<String, String> keys;

  /// Where it is.
  final TomSecretsSyncDestination destination;

  /// Whether it holds the one value of [keys], not an object of them.
  final bool single;

  /// `<namespace>/<name>`, or a cloud secret's name.
  String get path => destination.isCloud ? name : '$namespace/$name';

  /// The target of [target] at [destination] and [keys] (`key=Field,...`;
  /// default `value=Password`, which a cloud store holds as the one value);
  /// throws [FormatException] for a name or key the destination does not
  /// take.
  static TomSecretsSyncTarget parseFor(
    TomSecretsSyncDestination destination,
    String target, {
    String? keys,
  }) {
    if (destination == TomSecretsSyncDestination.kubernetes) {
      return parse(target, keys: keys);
    }
    final trimmed = target.trim();
    // Parameter Store names a parameter by its path from the root: one
    // name for `prod/db` and `/prod/db`, as the store lists it.
    final name =
        destination == TomSecretsSyncDestination.awsSsm &&
            !trimmed.startsWith('/')
        ? '/$trimmed'
        : trimmed;
    final (pattern, told) = destination._names;
    if (!pattern.hasMatch(name)) {
      throw FormatException(
        'tsm.sync.${destination.id} is a name of $told: $target',
      );
    }
    final text = keys?.trim() ?? '';
    return TomSecretsSyncTarget(
      namespace: '',
      name: name,
      keys: _keys(text, destination.id),
      destination: destination,
      single: text.isEmpty,
    );
  }

  static Map<String, String> _keys(String text, String id) {
    final mapping = <String, String>{};
    for (final pair in (text.isEmpty ? 'value=Password' : text).split(',')) {
      final eq = pair.indexOf('=');
      final key = eq < 0 ? '' : pair.substring(0, eq).trim();
      final field = eq < 0 ? '' : pair.substring(eq + 1).trim();
      if (!_dataKey.hasMatch(key) || field.isEmpty) {
        throw FormatException('tsm.sync.$id.keys is key=Field,...: $pair');
      }
      if (mapping.containsKey(key)) {
        throw FormatException('tsm.sync.$id.keys names $key twice');
      }
      mapping[key] = field;
    }
    return mapping;
  }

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
    final mapping = _keys(keys?.trim() ?? '', 'kubernetes');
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
}) => tomSecretsSyncPlan(
  stores: stores,
  destination: TomSecretsSyncDestination.kubernetes,
  namespaces: namespaces,
  exception: exception,
);

/// The plan of a sync to [destination] over [stores]: every entry whose
/// `tsm.sync.<destination>` names a target there (for Kubernetes, in one of
/// [namespaces]). An entry outside a `development` vault is planned only
/// when [exception] holds for its reference (path or UUID) and its
/// namespace (empty for a cloud store); else refused `production`. Two
/// entries naming the same target are both refused (`duplicate`).
TomSecretsSyncPlan tomSecretsSyncPlan({
  required List<TomSecretsStore> stores,
  required TomSecretsSyncDestination destination,
  Set<String> namespaces = const {},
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
      final target = e.entry.getString(destination.field)?.getText();
      if (target == null || target.trim().isEmpty) continue;
      final reference = '${store.name}/${e.pathText}';
      final uuidReference = '${store.name}/~${e.uuid}';
      final TomSecretsSyncTarget parsed;
      try {
        parsed = TomSecretsSyncTarget.parseFor(
          destination,
          target,
          keys: e.entry.getString(destination.keysField)?.getText(),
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
      if (!destination.isCloud && !namespaces.contains(parsed.namespace)) {
        continue;
      }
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
}) => tomSecretsIsSyncExceptionFor(
  subject: subject,
  secret: secret,
  decision: decision,
  expires: expires,
  expectedSubject: '$tomSecretsSyncExceptionKind $cluster/$namespace',
  reference: reference,
  uuidReference: uuidReference,
  now: now,
);

/// The subject a sync exception to [destination] names: for Kubernetes
/// `k8s-sync <scope>/<namespace>` ([scope] the cluster), for a cloud store
/// `cloud-sync <store>/<scope>` ([scope] the store's name).
String tomSecretsSyncExceptionSubject(
  TomSecretsSyncDestination destination,
  String scope, {
  String namespace = '',
}) => destination.isCloud
    ? '$tomSecretsCloudSyncExceptionKind ${destination.id}/$scope'
    : '$tomSecretsSyncExceptionKind $scope/$namespace';

/// Whether a grant is a sync exception whose subject is [expectedSubject]
/// (as [tomSecretsSyncExceptionSubject] writes it) for [reference] /
/// [uuidReference] at [now]: the one secret named exactly, `allow`, not
/// yet expired.
bool tomSecretsIsSyncExceptionFor({
  required String subject,
  required String secret,
  required String decision,
  required DateTime? expires,
  required String expectedSubject,
  required String reference,
  required String uuidReference,
  required DateTime now,
}) =>
    subject == expectedSubject &&
    decision == 'allow' &&
    expires != null &&
    expires.isAfter(now) &&
    (secret == reference || secret == uuidReference);

/// Whether [subject] is a sync exception's subject:
/// `k8s-sync <cluster>/<namespace>` or `cloud-sync <store>/<name>`.
bool tomSecretsIsSyncExceptionSubject(String subject) {
  final cloud = '$tomSecretsCloudSyncExceptionKind ';
  if (subject.startsWith(cloud)) {
    final parts = subject.substring(cloud.length).split('/');
    return parts.length == 2 &&
        (TomSecretsSyncDestination.byId(parts[0])?.isCloud ?? false) &&
        _dnsLabel.hasMatch(parts[1]);
  }
  final prefix = '$tomSecretsSyncExceptionKind ';
  if (!subject.startsWith(prefix)) return false;
  final parts = subject.substring(prefix.length).split('/');
  return parts.length == 2 && parts.every(_dnsLabel.hasMatch);
}
