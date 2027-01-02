// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

// Requested entries (protocol.md 5.11, `entry.request` / `entry.state`): an
// entry made with its fields empty and the marker `tsm.requested`; which
// fields are set (a value, a file field's attachment), never a value; an
// entry requested again keeps its values and gains the fields it lacked; the
// pending entries of a store are those with a field still empty; the names
// a request may not use. Demo data only.

import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'support/vaults.dart';

TomSecretsEntryRequest _request(List<TomSecretsRequestedField> fields) =>
    TomSecretsEntryRequest(
      program: '/usr/local/bin/deploykit',
      client: 'deploykit',
      purpose: 'demo: the Play upload',
      at: DateTime.utc(2027, 1, 2, 10),
      fields: fields,
    );

const _token = TomSecretsRequestedField(
  name: 'Token',
  kind: TomSecretsRequestedFieldKind.secret,
  label: 'npm token',
  hint: 'npmjs.com › Access Tokens',
);
const _user = TomSecretsRequestedField(
  name: 'UserName',
  kind: TomSecretsRequestedFieldKind.text,
);
const _json = TomSecretsRequestedField(
  name: 'service-account.json',
  kind: TomSecretsRequestedFieldKind.file,
);

void main() {
  test('a new entry: its fields empty, the marker, nothing set', () {
    final vault = DemoVault(store: 'demo');
    final target = TomSecretsGenerationTarget(
      store: 'demo',
      path: ['Publish', 'Play'],
    );
    final w = tomSecretsWriteRequest(
      vault.file,
      target,
      _request([_token, _user, _json]),
    );
    expect(w.existed, isFalse);
    final e = vault.store('demo').entries.single;
    expect(e.pathText, 'Publish/Play');
    expect(e.uuid, w.uuid);
    expect(e.entry.getString(const KdbxKey('Token')), isA<ProtectedValue>());
    expect(e.entry.getString(const KdbxKey('UserName')), isA<PlainValue>());
    final marker = TomSecretsEntryRequest.of(e.entry)!;
    expect(marker.program, '/usr/local/bin/deploykit');
    expect(marker.purpose, 'demo: the Play upload');
    expect(
      [for (final f in marker.fields) f.name],
      ['Token', 'UserName', 'service-account.json'],
    );
    expect(marker.fields.first.hint, 'npmjs.com › Access Tokens');
    expect(tomSecretsRequestedFieldStates(e.entry, marker.fields), {
      'Token': false,
      'UserName': false,
      'service-account.json': false,
    });
    expect(tomSecretsPendingEntries(vault.store('demo')), hasLength(1));
  });

  test('filled: a value and a file set it; no field empty, no longer '
      'pending', () {
    final vault = DemoVault(store: 'demo');
    tomSecretsWriteRequest(
      vault.file,
      TomSecretsGenerationTarget(store: 'demo', path: ['Play']),
      _request([_token, _json]),
    );
    final entry = vault.store('demo').entries.single.entry;
    entry.setString(const KdbxKey('Token'), ProtectedValue.fromString('x'));
    final fields = TomSecretsEntryRequest.of(entry)!.fields;
    expect(tomSecretsRequestedFieldStates(entry, fields), {
      'Token': true,
      'service-account.json': false,
    });
    entry.createBinary(
      isProtected: true,
      name: 'service-account.json',
      bytes: Uint8List.fromList('{}'.codeUnits),
    );
    expect(
      tomSecretsRequestedFieldStates(entry, fields).values,
      everyElement(isTrue),
    );
    expect(tomSecretsPendingEntries(vault.store('demo')), isEmpty);
  });

  test('requested again: values kept, the missing fields added, the marker '
      'lists both requests', () {
    final vault = DemoVault(store: 'demo');
    vault.add('Smtp/Mail', password: 'demo-smtp');
    final target = TomSecretsGenerationTarget(
      store: 'demo',
      path: ['Smtp', 'Mail'],
    );
    const password = TomSecretsRequestedField(
      name: 'Password',
      kind: TomSecretsRequestedFieldKind.secret,
    );
    var w = tomSecretsWriteRequest(vault.file, target, _request([password]));
    expect(w.existed, isTrue);
    w = tomSecretsWriteRequest(vault.file, target, _request([_user]));
    final entry = vault.store('demo').entries.single.entry;
    expect(entry.getString(KdbxKeyCommon.PASSWORD)!.getText(), 'demo-smtp');
    final marker = TomSecretsEntryRequest.of(entry)!;
    expect([for (final f in marker.fields) f.name], ['Password', 'UserName']);
    expect(tomSecretsRequestedFieldStates(entry, marker.fields), {
      'Password': true,
      'UserName': false,
    });
  });

  test('dimensions make the overlay', () {
    final vault = DemoVault(store: 'demo');
    tomSecretsWriteRequest(
      vault.file,
      TomSecretsGenerationTarget(
        store: 'demo',
        path: ['Cloud', 'Aws'],
        dimensions: {'env': 'prod'},
      ),
      _request([_token]),
    );
    expect(vault.store('demo').entries.single.overlayBindings, {'env': 'prod'});
  });

  test('the names and fields a request may not use', () {
    for (final (name, kind) in [
      ('Title', TomSecretsRequestedFieldKind.text),
      ('tsm.requested', TomSecretsRequestedFieldKind.text),
      ('KPEX_PASSKEY_KEY', TomSecretsRequestedFieldKind.secret),
      ('', TomSecretsRequestedFieldKind.secret),
      ('a/b.json', TomSecretsRequestedFieldKind.file),
      ('Password', TomSecretsRequestedFieldKind.file),
    ]) {
      expect(
        tomSecretsIsRequestableFieldName(name, kind),
        isFalse,
        reason: name,
      );
    }
    expect(
      () => TomSecretsRequestedField.fromJson({'name': 'X', 'kind': 'blob'}),
      throwsA(isA<TomSecretsGenerationException>()),
    );
    expect(
      () => tomSecretsCheckRequestedFields(const []),
      throwsA(isA<TomSecretsGenerationException>()),
    );
    expect(
      () => tomSecretsCheckRequestedFields(const [_token, _token]),
      throwsA(isA<TomSecretsGenerationException>()),
    );
    final f = TomSecretsRequestedField.fromJson({'name': 'Token'});
    expect(f.kind, TomSecretsRequestedFieldKind.secret, reason: 'the default');
  });
}
