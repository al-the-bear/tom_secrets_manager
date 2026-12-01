// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A second service's writes to a device container (the shared-container
/// test's child process): `settings` sets the refresh interval to 1–N in
/// turn, `trust` pins `demo-<i>` for i in 1–N. Demo keys only.
library;

import 'package:tom_secrets_core/tom_secrets_core.dart';

Future<void> main(List<String> args) async {
  final [path, key, what, count] = args;
  final device = await TomSecretsDeviceContainer.open(path, key);
  final trust = await device.trust('demo-host');
  for (var i = 1; i <= int.parse(count); i++) {
    if (what == 'settings') {
      await device.write(
        TomSecretsDeviceSettings.fromJson({
          ...device.settings.toJson(),
          'refreshMinutes': i,
        }),
      );
    } else {
      await device.refresh();
      trust.pins['demo-$i'] = 'pin-$i';
      await device.writeTrust(trust);
    }
  }
}
