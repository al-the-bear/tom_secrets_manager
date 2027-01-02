// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The environments `vaults.list` names for a vault (protocol.md
/// 5.14): its own binding, its overlay groups' bindings and the values its
/// environment profiles allow, by dimension and sorted. Demo data only.
library;

import 'dart:convert';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'support/vaults.dart';

void main() {
  test('the binding, the overlays and the profiles\' values, sorted', () {
    final vault = DemoVault(binding: {'region': 'eu'});
    vault.add('Db/Main', password: 'demo-db-pw');
    vault.add('Db/@env:prod/Main', password: 'demo-prod-pw');
    vault.add('Db/@env:integration/Main', password: 'demo-int-pw');
    vault.add(
      'Profiles/Web',
      fields: {
        'tsm.type': 'env-profile',
        'tsm.profile': jsonEncode({
          'dimensions': {
            'env': {
              'values': ['dev', 'prod'],
            },
            'tier': {'default': 'web'},
          },
          'variables': [
            {'name': 'DB', 'reference': 'shop/Db/Main'},
          ],
        }),
      },
    );
    expect(tomSecretsVaultDimensions(vault.store('shop')), {
      'env': ['dev', 'integration', 'prod'],
      'region': ['eu'],
      'tier': ['web'],
    });
  });

  test('a vault without environments has none', () {
    final vault = DemoVault()..add('Api/Token', password: 'x');
    expect(tomSecretsVaultDimensions(vault.store('plain')), isEmpty);
  });
}
