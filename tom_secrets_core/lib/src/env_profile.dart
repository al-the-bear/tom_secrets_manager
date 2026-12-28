// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Environment profiles (protocol.md 5.9): a typed entry
/// `env-profile` naming environment variables and the secret each is
/// filled from, kept in a vault so every machine runs a program with the
/// same set (`tsm env <profile> -- <command>`, the client libraries'
/// `loadProfile`).
///
/// - [TomSecretsEnvProfile]: the definition, the entry's field
///   `tsm.profile` (JSON): its variables (name, reference, delivery), its
///   dimensions (required, allowed values, default), the profiles it
///   includes (by reference) and a description; parsed and checked.
/// - [tomSecretsResolveProfile]: a profile resolved for a request's
///   dimension values into its plan: the profile entry chosen by the
///   overlays as any entry is, its dimension rules applied, its includes
///   followed (a cycle refused), every variable once, every reference
///   resolving; never a value.
library;

import 'dart:convert';

import 'package:crypto/crypto.dart' as crypto;
import 'package:tom_kdbx_store/tom_kdbx_store.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart'
    show TomSecretsErrorKind;

import 'mapping.dart';
import 'resolution.dart';
import 'store.dart';

/// The entry field holding a profile's definition (JSON).
const KdbxKey tomSecretsProfileField = KdbxKey('tsm.profile');

/// The most variables a resolved profile holds (its includes counted).
const int tomSecretsMaxProfileVariables = 256;

/// The deepest chain of includes followed.
const int tomSecretsMaxProfileDepth = 8;

/// How a variable reaches the command.
enum TomSecretsProfileDelivery {
  /// In the command's environment.
  env('env'),

  /// In a file only the user reads, its path in the variable, deleted when
  /// the command ends (`tsm run --file`).
  file('file'),

  /// Through a named pipe read once, its path in the variable (`tsm run
  /// --pipe`; Linux and macOS).
  pipe('pipe');

  const TomSecretsProfileDelivery(this.wireName);

  /// Its name in a profile and on the wire.
  final String wireName;

  /// The delivery named [name], or null.
  static TomSecretsProfileDelivery? of(String? name) =>
      values.where((d) => d.wireName == name).firstOrNull;
}

/// One variable of a profile.
final class TomSecretsProfileVariable {
  /// [name] filled from [reference], delivered as [delivery] (null: the
  /// default, `env`, or `pipe` where the service makes it so).
  const TomSecretsProfileVariable({
    required this.name,
    required this.reference,
    this.delivery,
  });

  /// The environment variable's name.
  final String name;

  /// The secret reference that fills it (protocol.md 4).
  final String reference;

  /// How it reaches the command, or null for the default.
  final TomSecretsProfileDelivery? delivery;

  /// As the definition holds it.
  Map<String, Object?> toJson() => {
    'name': name,
    'reference': reference,
    'delivery': ?delivery?.wireName,
  };
}

/// A dimension a profile constrains.
final class TomSecretsProfileDimension {
  /// The dimension [name] (declared in the shared configuration), [required]
  /// or not, one of [values] (empty: any), [defaultValue] when the request
  /// gives none.
  const TomSecretsProfileDimension({
    required this.name,
    this.required = false,
    this.values = const [],
    this.defaultValue,
  });

  /// The dimension.
  final String name;

  /// Whether a request must give it (or the profile default it).
  final bool required;

  /// The values a request may give; empty: any.
  final List<String> values;

  /// The value taken when the request gives none, or null.
  final String? defaultValue;

  /// As the definition holds it.
  Map<String, Object?> toJson() => {
    'required': required,
    if (values.isNotEmpty) 'values': values,
    'default': ?defaultValue,
  };
}

/// A profile's definition, the entry's `tsm.profile`.
final class TomSecretsEnvProfile {
  /// A profile of [variables] constraining [dimensions], including
  /// [includes] (profile references), described by [description].
  TomSecretsEnvProfile({
    this.description = '',
    this.variables = const [],
    this.dimensions = const [],
    this.includes = const [],
  });

  /// What it is for.
  final String description;

  /// Its own variables.
  final List<TomSecretsProfileVariable> variables;

  /// The dimensions it constrains.
  final List<TomSecretsProfileDimension> dimensions;

  /// The profiles whose variables it takes first, by reference.
  final List<String> includes;

  static final RegExp _name = RegExp(r'^[A-Za-z_][A-Za-z0-9_]{0,127}$');

  /// The definition of [text] (the field's JSON), checked: a variable name
  /// an environment takes, every variable once, a known delivery, a
  /// dimension's default among its values. Throws
  /// [TomSecretsResolveException] (`malformed`, reason `profile`).
  factory TomSecretsEnvProfile.parse(String text) {
    Object? json;
    try {
      json = jsonDecode(text);
    } on FormatException catch (e) {
      throw _bad('the profile is no JSON: ${e.message}');
    }
    if (json is! Map) throw _bad('the profile is no JSON object');
    final description = json['description'] ?? '';
    if (description is! String) throw _bad('description is text');
    final variables = <TomSecretsProfileVariable>[];
    final names = <String>{};
    for (final v in (json['variables'] as List?) ?? const []) {
      if (v is! Map || v['name'] is! String || v['reference'] is! String) {
        throw _bad('a variable is {name, reference, delivery?}');
      }
      final name = v['name']! as String;
      if (!_name.hasMatch(name)) {
        throw _bad('$name is no environment variable name');
      }
      if (!names.add(name)) {
        throw _bad('$name is defined twice', reason: 'duplicate_variable');
      }
      final delivery = v['delivery'];
      final known = delivery == null
          ? null
          : TomSecretsProfileDelivery.of('$delivery');
      if (delivery != null && known == null) {
        throw _bad('$name: delivery $delivery is none of env, file, pipe');
      }
      variables.add(
        TomSecretsProfileVariable(
          name: name,
          reference: (v['reference']! as String).trim(),
          delivery: known,
        ),
      );
    }
    final dimensions = <TomSecretsProfileDimension>[];
    final dims = json['dimensions'] ?? const {};
    if (dims is! Map) throw _bad('dimensions is an object');
    for (final MapEntry(:key, :value) in dims.entries) {
      if (value is! Map) throw _bad('dimension $key is an object');
      final values = [for (final x in (value['values'] as List?) ?? []) '$x'];
      final d = value['default'];
      if (d != null && values.isNotEmpty && !values.contains('$d')) {
        throw _bad('dimension $key: the default $d is not among its values');
      }
      dimensions.add(
        TomSecretsProfileDimension(
          name: '$key',
          required: value['required'] == true,
          values: values,
          defaultValue: d?.toString(),
        ),
      );
    }
    final includes = [
      for (final i in (json['includes'] as List?) ?? const []) '$i'.trim(),
    ];
    return TomSecretsEnvProfile(
      description: description,
      variables: variables,
      dimensions: dimensions,
      includes: includes,
    );
  }

  /// As the entry's field holds it.
  Map<String, Object?> toJson() => {
    'version': 1,
    if (description.isNotEmpty) 'description': description,
    if (dimensions.isNotEmpty)
      'dimensions': {for (final d in dimensions) d.name: d.toJson()},
    if (includes.isNotEmpty) 'includes': includes,
    'variables': [for (final v in variables) v.toJson()],
  };

  /// The field's text.
  String toText() => const JsonEncoder.withIndent('  ').convert(toJson());

  /// The profile of [entry], or null when it is no `env-profile` entry.
  /// Throws [TomSecretsResolveException] for a definition that does not
  /// read.
  static TomSecretsEnvProfile? ofEntry(KdbxEntry entry) {
    final type = entry.getString(TomSecretsEntryFields.type)?.getText();
    if (type != TomSecretsEntryType.envProfile.wireName) return null;
    return TomSecretsEnvProfile.parse(
      entry.getString(tomSecretsProfileField)?.getText() ?? '{}',
    );
  }
}

TomSecretsResolveException _bad(String message, {String reason = 'profile'}) =>
    TomSecretsResolveException(
      TomSecretsErrorKind.malformed,
      message,
      details: {'reason': reason},
    );

/// One variable of a resolved profile.
final class TomSecretsPlannedVariable {
  const TomSecretsPlannedVariable._({
    required this.name,
    required this.reference,
    required this.delivery,
    required this.profile,
    required this.entry,
    required this.bound,
  });

  /// The environment variable.
  final String name;

  /// The reference that fills it.
  final String reference;

  /// How it reaches the command.
  final TomSecretsProfileDelivery delivery;

  /// The profile that defines it (the requested one or an include).
  final String profile;

  /// The entry the reference resolves to under the plan's dimensions:
  /// `store`, `path`, `uuid`.
  final Map<String, Object?> entry;

  /// The overlay bindings of that entry (empty: the plain entry won).
  final Map<String, String> bound;

  /// As `profile.plan` answers it (protocol.md 5.9): never a value.
  Map<String, Object?> toJson() => {
    'name': name,
    'reference': reference,
    'delivery': delivery.wireName,
    'profile': profile,
    'entry': entry,
    if (bound.isNotEmpty) 'bound': bound,
  };
}

/// A profile resolved for a request: what `profile.resolve` answers.
final class TomSecretsProfilePlan {
  const TomSecretsProfilePlan._({
    required this.profile,
    required this.dimensions,
    required this.description,
    required this.variables,
    required this.entry,
  });

  /// The profile reference as requested.
  final String profile;

  /// The dimension values the plan holds for: the request's, completed by
  /// the profiles' defaults.
  final Map<String, String> dimensions;

  /// The requested profile's description.
  final String description;

  /// Every variable, the includes' first, in order.
  final List<TomSecretsPlannedVariable> variables;

  /// The requested profile's entry (`store`, `path`, `uuid`, `bound`).
  final Map<String, Object?> entry;

  /// The plan's digest: SHA-256 (hex) of its canonical JSON (the profile,
  /// the dimensions given to it, each variable's name, reference and
  /// delivery). A grant of a profile run names it, so a changed profile
  /// asks again.
  String get digest => tomSecretsProfileDigest(
    profile: profile,
    dimensions: dimensions,
    variables: [
      for (final v in variables)
        (name: v.name, reference: v.reference, delivery: v.delivery.wireName),
    ],
  );

  /// As `profile.plan` answers it.
  Map<String, Object?> toJson() => {
    'profile': profile,
    'dimensions': dimensions,
    if (description.isNotEmpty) 'description': description,
    'entry': entry,
    'variables': [for (final v in variables) v.toJson()],
    'digest': digest,
  };
}

/// The digest of a profile plan (protocol.md 5.9): SHA-256 (lower-case
/// hex) of the canonical JSON `{"dimensions": {...sorted}, "profile": ...,
/// "variables": [{"delivery", "name", "reference"}...]}` (members sorted,
/// no spaces, the variables in the plan's order).
String tomSecretsProfileDigest({
  required String profile,
  required Map<String, String> dimensions,
  required List<({String name, String reference, String delivery})> variables,
}) {
  final sorted = dimensions.keys.toList()..sort();
  final canonical = jsonEncode({
    'dimensions': {for (final k in sorted) k: dimensions[k]},
    'profile': profile,
    'variables': [
      for (final v in variables)
        {'delivery': v.delivery, 'name': v.name, 'reference': v.reference},
    ],
  });
  return crypto.sha256.convert(utf8.encode(canonical)).toString();
}

/// Resolves the profile [reference] with the request's [dimensions] over
/// [resolver] into its plan:
///
/// 1. the profile entry chosen as any entry is (overlays apply to it), its
///    definition read and checked;
/// 2. its dimension rules applied: a default fills a dimension the request
///    leaves out (and the entry is chosen again with it), a required one
///    missing or a value not allowed refuses;
/// 3. its includes followed with the same values, depth first, the includes'
///    variables first (a cycle, or deeper than [tomSecretsMaxProfileDepth],
///    refuses);
/// 4. every variable once across them all, every reference resolving under
///    the plan's dimensions (the entry it resolves to recorded, never read).
///
/// [deliveryOf] decides the delivery of a variable whose profile names none
/// (default `env`). Throws [TomSecretsResolveException]: `not_found` (no
/// such profile, or a reference that does not resolve, naming the
/// variable), `ambiguous`, `malformed` (reason `profile`,
/// `not_a_profile`, `dimension_required`, `dimension_value`,
/// `duplicate_variable`, `include_cycle`, `too_many`).
TomSecretsProfilePlan tomSecretsResolveProfile(
  TomSecretsResolver resolver,
  String reference, {
  Map<String, String> dimensions = const {},
  TomSecretsProfileDelivery Function(TomSecretsIndexedEntry entry)? deliveryOf,
}) {
  final values = {...dimensions};
  final ordered = <TomSecretsPlannedVariable>[];
  final names = <String, String>{};
  String? description;
  Map<String, Object?>? top;

  ({TomSecretsEnvProfile profile, TomSecretsIndexedEntry entry}) read(
    String ref,
  ) {
    final explained = resolver.explain(ref, dimensions: values);
    if (explained.outcome == TomSecretsExplainOutcome.notFound) {
      throw TomSecretsResolveException(
        TomSecretsErrorKind.notFound,
        'no profile $ref',
        details: {'reason': 'profile', 'profile': ref},
      );
    }
    if (explained.outcome == TomSecretsExplainOutcome.ambiguous) {
      throw TomSecretsResolveException(
        TomSecretsErrorKind.ambiguous,
        'the profile $ref is ambiguous',
        details: {'profile': ref},
      );
    }
    final winner = explained.candidates.first.entry;
    final profile = TomSecretsEnvProfile.ofEntry(winner.entry);
    if (profile == null) {
      throw _bad('$ref is no env-profile entry', reason: 'not_a_profile');
    }
    return (profile: profile, entry: winner);
  }

  /// Applies [profile]'s dimension rules to [values]; whether a default
  /// added a value.
  bool applyRules(String ref, TomSecretsEnvProfile profile) {
    var added = false;
    for (final d in profile.dimensions) {
      var value = values[d.name];
      if (value == null && d.defaultValue != null) {
        value = values[d.name] = d.defaultValue!;
        added = true;
      }
      if (value == null) {
        if (d.required) {
          throw TomSecretsResolveException(
            TomSecretsErrorKind.malformed,
            '$ref needs the dimension ${d.name}'
            '${d.values.isEmpty ? '' : ' (one of ${d.values.join(', ')})'}',
            details: {
              'reason': 'dimension_required',
              'dimension': d.name,
              'values': d.values,
            },
          );
        }
        continue;
      }
      if (d.values.isNotEmpty && !d.values.contains(value)) {
        throw TomSecretsResolveException(
          TomSecretsErrorKind.malformed,
          '$ref: ${d.name}=$value is none of ${d.values.join(', ')}',
          details: {
            'reason': 'dimension_value',
            'dimension': d.name,
            'value': value,
            'values': d.values,
          },
        );
      }
    }
    return added;
  }

  void visit(String ref, List<String> chain) {
    if (chain.length >= tomSecretsMaxProfileDepth) {
      throw _bad(
        'the includes of ${chain.first} go deeper than '
        '$tomSecretsMaxProfileDepth',
        reason: 'include_cycle',
      );
    }
    var read1 = read(ref);
    // A default the profile adds may choose another overlay of it.
    if (applyRules(ref, read1.profile)) {
      read1 = read(ref);
      applyRules(ref, read1.profile);
    }
    final key = '${read1.entry.store}/${read1.entry.uuid}';
    if (chain.contains(key)) {
      throw _bad('$ref includes itself', reason: 'include_cycle');
    }
    if (chain.isEmpty) {
      description = read1.profile.description;
      top = {
        'store': read1.entry.store,
        'path': read1.entry.pathText,
        'uuid': read1.entry.uuid,
        if (read1.entry.bindings.isNotEmpty) 'bound': read1.entry.bindings,
      };
    }
    for (final include in read1.profile.includes) {
      visit(include, [...chain, key]);
    }
    for (final v in read1.profile.variables) {
      final first = names[v.name];
      if (first != null) {
        throw TomSecretsResolveException(
          TomSecretsErrorKind.malformed,
          '${v.name} is defined by $first and by $ref',
          details: {
            'reason': 'duplicate_variable',
            'variable': v.name,
            'profiles': [first, ref],
          },
        );
      }
      names[v.name] = ref;
      final explained = resolver.explain(v.reference, dimensions: values);
      if (explained.outcome != TomSecretsExplainOutcome.resolved) {
        throw TomSecretsResolveException(
          explained.outcome == TomSecretsExplainOutcome.ambiguous
              ? TomSecretsErrorKind.ambiguous
              : TomSecretsErrorKind.notFound,
          '${v.name}: ${v.reference} '
          '${explained.outcome == TomSecretsExplainOutcome.ambiguous ? 'is ambiguous' : 'does not resolve'}',
          details: {
            'reason': 'variable',
            'variable': v.name,
            'reference': v.reference,
            'profile': ref,
          },
        );
      }
      final winner = explained.candidates.first.entry;
      ordered.add(
        TomSecretsPlannedVariable._(
          name: v.name,
          reference: v.reference,
          delivery:
              v.delivery ??
              deliveryOf?.call(winner) ??
              TomSecretsProfileDelivery.env,
          profile: ref,
          entry: {
            'store': winner.store,
            'path': winner.pathText,
            'uuid': winner.uuid,
          },
          bound: winner.overlayBindings,
        ),
      );
      if (ordered.length > tomSecretsMaxProfileVariables) {
        throw _bad(
          'more than $tomSecretsMaxProfileVariables variables',
          reason: 'too_many',
        );
      }
    }
  }

  visit(reference, const []);
  return TomSecretsProfilePlan._(
    profile: reference,
    dimensions: Map.unmodifiable(values),
    description: description ?? '',
    variables: List.unmodifiable(ordered),
    entry: top!,
  );
}

/// Whether [store] is of a kind whose variables default to `pipe` on a
/// production device (a `system` vault).
bool tomSecretsIsSystemStore(TomSecretsStore store) =>
    store.metadata.kind.name == 'system';
