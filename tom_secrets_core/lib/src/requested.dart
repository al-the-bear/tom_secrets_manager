// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Entries a program requests and the user fills (protocol.md 5.11,
/// the client request `entry.request`): the entry is made with the fields
/// named, empty, and marked requested (`tsm.requested`: who asked, why, the
/// fields); the apps list it until every field is set, and `entry.state`
/// answers which fields are set, never a value.
///
/// - **The fields** ([TomSecretsRequestedField]): `text` (a plain field),
///   `secret` (a protected field), `file` (an attachment of that name).
///   The standard fields `UserName`, `Password`, `URL` and `Notes` may be
///   requested; `Title`, the product's reserved names (`tsm.`) and passkey
///   fields may not.
/// - **Set** means a field holds a non-empty value, a file field an
///   attachment of its name that is not empty.
/// - **Requested again**, an entry keeps its values: the fields it lacks are
///   added empty and the marker lists the fields of both requests.
library;

import 'dart:convert';

import 'package:tom_kdbx_store/tom_kdbx_store.dart';

import 'generate.dart';
import 'mapping.dart';
import 'store.dart';

/// The field holding a requested entry's marker: plain JSON
/// `{program, client, purpose, at, fields}`, never a value.
const KdbxKey tomSecretsRequestedMarkerField = KdbxKey('tsm.requested');

/// The most fields one request names.
const int tomSecretsMaxRequestedFields = 32;

/// The standard fields a request may name.
const Set<String> tomSecretsRequestableStandardFields = {
  'UserName',
  'Password',
  'URL',
  'Notes',
};

/// What a requested field holds.
enum TomSecretsRequestedFieldKind {
  /// A plain text field.
  text,

  /// A protected field (a password, a token).
  secret,

  /// A file, kept as the attachment named like the field.
  file;

  /// The kind named [name], or null.
  static TomSecretsRequestedFieldKind? of(String name) =>
      values.where((k) => k.name == name).firstOrNull;
}

/// A field a request names: [name] (the field or attachment name), an
/// optional [label] and [hint] the app shows, and its [kind].
final class TomSecretsRequestedField {
  /// A requested field.
  const TomSecretsRequestedField({
    required this.name,
    required this.kind,
    this.label,
    this.hint,
  });

  /// The field from the wire's `{name, kind, label?, hint?}`. Throws
  /// [TomSecretsGenerationException] (`fields`) for one that does not read.
  factory TomSecretsRequestedField.fromJson(Object? json) {
    if (json is! Map) {
      throw const TomSecretsGenerationException(
        'fields',
        'a field is {name, kind, label?, hint?}',
      );
    }
    final name = json['name'];
    final kind = json['kind'] ?? 'secret';
    final label = json['label'];
    final hint = json['hint'];
    final k = kind is String ? TomSecretsRequestedFieldKind.of(kind) : null;
    if (name is! String || !tomSecretsIsRequestableFieldName(name, k)) {
      throw TomSecretsGenerationException(
        'fields',
        '"$name" is no field a request may name',
      );
    }
    if (k == null) {
      throw const TomSecretsGenerationException(
        'fields',
        'a field\'s kind is text, secret or file',
      );
    }
    bool line(Object? v, int max) =>
        v == null ||
        (v is String && !v.contains('\n') && utf8.encode(v).length <= max);
    if (!line(label, 128) || !line(hint, 512)) {
      throw const TomSecretsGenerationException(
        'fields',
        'a label is a line of at most 128 bytes, a hint of at most 512',
      );
    }
    return TomSecretsRequestedField(
      name: name,
      kind: k,
      label: label as String?,
      hint: hint as String?,
    );
  }

  /// The field or attachment name.
  final String name;

  /// What it holds.
  final TomSecretsRequestedFieldKind kind;

  /// What the app shows as its name, or null (the name).
  final String? label;

  /// A line telling the user where to find it, or null.
  final String? hint;

  /// As the wire and the marker write it.
  Map<String, Object?> toJson() => {
    'name': name,
    'kind': kind.name,
    'label': ?label,
    'hint': ?hint,
  };
}

/// Whether [name] may be requested as a field of [kind] (null: any kind):
/// at most 64 bytes, not empty, no line break; not `Title`, a reserved
/// name (`tsm.`, `@`) or a passkey field; a file field's name has no path
/// separator and is none of the standard fields.
bool tomSecretsIsRequestableFieldName(
  String name, [
  TomSecretsRequestedFieldKind? kind,
]) {
  if (name.trim().isEmpty ||
      name != name.trim() ||
      name.contains('\n') ||
      utf8.encode(name).length > 64 ||
      name == 'Title' ||
      tomSecretsIsReservedName(name) ||
      tomSecretsIsPasskeyField(name)) {
    return false;
  }
  if (kind == TomSecretsRequestedFieldKind.file) {
    return !name.contains('/') &&
        !name.contains(r'\') &&
        !tomSecretsRequestableStandardFields.contains(name);
  }
  return true;
}

/// A requested entry's marker: who asked ([program], the program as the
/// service measured it, and [client], its `hello` name), why ([purpose]),
/// when ([at]) and the [fields].
final class TomSecretsEntryRequest {
  /// A request.
  TomSecretsEntryRequest({
    required this.program,
    required this.purpose,
    required this.at,
    required List<TomSecretsRequestedField> fields,
    this.client,
  }) : fields = List.unmodifiable(fields);

  /// The marker of [entry], or null when it is none (or does not read).
  static TomSecretsEntryRequest? of(KdbxEntry entry) {
    final text = entry.getString(tomSecretsRequestedMarkerField)?.getText();
    if (text == null || text.isEmpty) return null;
    try {
      final json = jsonDecode(text);
      if (json is! Map) return null;
      return TomSecretsEntryRequest(
        program: json['program'] as String? ?? '',
        client: json['client'] as String?,
        purpose: json['purpose'] as String? ?? '',
        at:
            DateTime.tryParse(json['at'] as String? ?? '') ??
            DateTime.fromMillisecondsSinceEpoch(0, isUtc: true),
        fields: [
          for (final f in (json['fields'] as List?) ?? const [])
            TomSecretsRequestedField.fromJson(f),
        ],
      );
    } on Object {
      return null;
    }
  }

  /// The program that asked, as measured (its executable, or its script).
  final String program;

  /// The name the program gave itself, or null.
  final String? client;

  /// Why it asked.
  final String purpose;

  /// When it asked.
  final DateTime at;

  /// The fields it asked for.
  final List<TomSecretsRequestedField> fields;

  /// As the marker and the wire write it.
  Map<String, Object?> toJson() => {
    'program': program,
    'client': ?client,
    'purpose': purpose,
    'at': at.toUtc().toIso8601String(),
    'fields': [for (final f in fields) f.toJson()],
  };
}

/// Whether [field] of [entry] is set: a non-empty value, a file field an
/// attachment of its name that is not empty.
bool tomSecretsRequestedFieldSet(
  KdbxEntry entry,
  TomSecretsRequestedField field,
) => switch (field.kind) {
  TomSecretsRequestedFieldKind.file =>
    (entry.getBinary(KdbxKey(field.name))?.value.isNotEmpty ?? false),
  _ => (entry.getString(KdbxKey(field.name))?.getText() ?? '').isNotEmpty,
};

/// Which of [fields] of [entry] are set, by name.
Map<String, bool> tomSecretsRequestedFieldStates(
  KdbxEntry entry,
  List<TomSecretsRequestedField> fields,
) => {for (final f in fields) f.name: tomSecretsRequestedFieldSet(entry, f)};

/// What [tomSecretsWriteRequest] did.
final class TomSecretsRequestWrite {
  const TomSecretsRequestWrite._(this.uuid, {required this.existed});

  /// The entry's UUID, 32 lower-case hex digits.
  final String uuid;

  /// Whether the entry was there already (its values kept).
  final bool existed;
}

/// Checks [fields] of one request: 1 to [tomSecretsMaxRequestedFields],
/// each name once. Throws [TomSecretsGenerationException] (`fields`).
void tomSecretsCheckRequestedFields(List<TomSecretsRequestedField> fields) {
  if (fields.isEmpty || fields.length > tomSecretsMaxRequestedFields) {
    throw const TomSecretsGenerationException(
      'fields',
      'a request names 1 to $tomSecretsMaxRequestedFields fields',
    );
  }
  final names = <String>{};
  for (final f in fields) {
    if (!names.add(f.name)) {
      throw TomSecretsGenerationException('fields', '${f.name} is named twice');
    }
  }
}

/// Writes [request] at [target] in [file]: a new entry (the root placement,
/// an overlay of [target]'s dimensions) with its text and secret fields
/// empty, or the entry there with the fields it lacks added empty; the
/// marker lists the fields of [request] and of an earlier request of the
/// entry. Values are never changed. Throws [TomSecretsGenerationException]
/// (`path`, `dimensions`, `fields`).
TomSecretsRequestWrite tomSecretsWriteRequest(
  KdbxFile file,
  TomSecretsGenerationTarget target,
  TomSecretsEntryRequest request,
) {
  tomSecretsCheckGenerationPath(target);
  tomSecretsCheckRequestedFields(request.fields);
  final existing = tomSecretsGenerationEntryOf(file, target);
  final entry = existing ?? tomSecretsCreateEntryAt(file, target);
  final earlier = existing == null ? null : TomSecretsEntryRequest.of(entry);
  final fields = <String, TomSecretsRequestedField>{
    for (final f in earlier?.fields ?? const <TomSecretsRequestedField>[])
      f.name: f,
    for (final f in request.fields) f.name: f,
  };
  final marker = TomSecretsEntryRequest(
    program: request.program,
    client: request.client,
    purpose: request.purpose,
    at: request.at,
    fields: fields.values.toList(),
  );
  entry.modify(() {
    for (final f in request.fields) {
      if (f.kind == TomSecretsRequestedFieldKind.file) continue;
      if (entry.getString(KdbxKey(f.name)) != null) continue;
      entry.setString(
        KdbxKey(f.name),
        f.kind == TomSecretsRequestedFieldKind.secret
            ? ProtectedValue.fromString('')
            : PlainValue(''),
      );
    }
    entry.setString(
      tomSecretsRequestedMarkerField,
      PlainValue(jsonEncode(marker.toJson())),
    );
  });
  return TomSecretsRequestWrite._(
    tomSecretsUuidHex(entry.uuid),
    existed: existing != null,
  );
}

/// A requested entry of a store with a field still empty.
final class TomSecretsPendingEntry {
  const TomSecretsPendingEntry._(this.entry, this.request, this.states);

  /// The entry, as resolution sees it.
  final TomSecretsIndexedEntry entry;

  /// Its marker.
  final TomSecretsEntryRequest request;

  /// Which of its fields are set, by name.
  final Map<String, bool> states;
}

/// The requested entries of [store] with a field still empty, in the
/// store's order.
List<TomSecretsPendingEntry> tomSecretsPendingEntries(TomSecretsStore store) {
  final out = <TomSecretsPendingEntry>[];
  for (final e in store.entries) {
    final request = TomSecretsEntryRequest.of(e.entry);
    if (request == null) continue;
    final states = tomSecretsRequestedFieldStates(e.entry, request.fields);
    if (states.values.every((set) => set)) continue;
    out.add(TomSecretsPendingEntry._(e, request, states));
  }
  return out;
}
