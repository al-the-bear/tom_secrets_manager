// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Objects signed before their label signed more fields: a host key file
/// signed without `server` and `moved` (before 0.5.1) and a group key file
/// signed without `moved` (before 0.5.2) are taken in that form while they
/// hold none of the added fields; one that holds an added field is taken
/// only in the current form, so nothing unsigned rides along. Demo keys.
library;

import 'package:test/test.dart';
import 'package:tom_secrets_age/tom_secrets_age.dart';
import 'package:tom_secure_link/tom_secure_link.dart'
    show TomAdmission, tomCanonicalJson;

void main() {
  late TomSecretsApproverKey key;

  setUpAll(() async {
    key = await TomSecretsApproverKey.fromSeeds(
      List.filled(32, 21),
      List.filled(32, 22),
    );
  });

  /// [object] signed over [fields] (as a writer of that time did).
  Future<Map<String, Object?>> signedOver(
    String label,
    Map<String, Object?> object,
    List<String> fields,
    String Function(String, Object?) text,
  ) async {
    final bytes = TomAdmission.signedBytes(label, [
      for (final f in fields) text(f, object[f]),
    ]);
    return {...object, 'signatures': await key.sign(label, bytes)};
  }

  String plain(String _, Object? v) => (v as String?) ?? '';

  test('a host key file signed before server and moved were signed is '
      'taken; with a server section or a pointer added it is not', () async {
    const label = TomSecretsSignedLabels.hostKeys;
    final legacy = await signedOver(
      label,
      {
        'host': 'srv1',
        'version': '3',
        'writer': 'mbp',
        'written': '2026-12-01T00:00:00Z',
        'vaults': '[]',
        'grants': '[]',
        'approvers': '[]',
      },
      [
        'host',
        'version',
        'writer',
        'written',
        'vaults',
        'grants',
        'approvers',
        'config',
      ],
      plain,
    );
    expect(
      await tomSecretsAcceptedBy(label, legacy, [key.publicKey]),
      isNotNull,
    );
    expect(
      await tomSecretsAcceptedBy(
        label,
        {...legacy, 'moved': 'file:/x'},
        [key.publicKey],
      ),
      isNull,
    );
    expect(
      await tomSecretsAcceptedBy(
        label,
        {...legacy, 'server': '{"readOnly":false}'},
        [key.publicKey],
      ),
      isNull,
    );
    // The current form, with a server section, is taken.
    final current = {
      'host': 'srv1',
      'version': '4',
      'writer': 'mbp',
      'written': '2026-12-02T00:00:00Z',
      'vaults': '[]',
      'grants': '[]',
      'approvers': '[]',
      'server': '{"readOnly":true}',
    };
    final signed = {
      ...current,
      'signatures': await key.sign(
        label,
        tomSecretsSignedBytes(label, current),
      ),
    };
    expect(
      await tomSecretsAcceptedBy(label, signed, [key.publicKey]),
      isNotNull,
    );
  });

  test('a group key file signed before moved was signed is taken; a pointer '
      'added to it is not', () async {
    const label = TomSecretsWorkloadLabels.groupKeys;
    final object = <String, Object?>{
      'group': 'web-api',
      'version': 2,
      'writer': 'mbp',
      'written': '2026-12-22T00:00:00Z',
      'members': <Object?>[],
    };
    final fields = [
      for (final f in tomSecretsWorkloadFields[label]!)
        if (f != 'moved') f,
    ];
    final bytes = TomAdmission.signedBytes(label, [
      for (final f in fields)
        object[f] == null
            ? ''
            : object[f] is String
            ? object[f]! as String
            : object[f] is num
            ? '${object[f]}'
            : tomCanonicalJson(object[f]),
    ]);
    final legacy = {...object, 'signatures': await key.sign(label, bytes)};
    expect(
      await tomSecretsWorkloadSignedBy(label, legacy, [key.publicKey]),
      isNotNull,
    );
    expect(
      await tomSecretsWorkloadSignedBy(
        label,
        {...legacy, 'moved': 'file:/new/hosts/groups/web-api.tsmx'},
        [key.publicKey],
      ),
      isNull,
    );
    final pointer = await tomSecretsSignWorkload(key, label, {
      ...object,
      'moved': 'file:/new/hosts/groups/web-api.tsmx',
    });
    expect(
      await tomSecretsWorkloadSignedBy(label, pointer, [key.publicKey]),
      isNotNull,
    );
  });
}
