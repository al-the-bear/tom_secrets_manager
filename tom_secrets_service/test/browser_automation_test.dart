// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The browser options the browser host is not served under (protocol.md
/// 5.5, decision 64): matched per family, with one or two dashes, with or
/// without a value, in any case; an argument that only mentions one is not
/// one.
library;

import 'package:test/test.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

void main() {
  const chromium = TomSecretsBrowserFamily.chromium;
  const firefox = TomSecretsBrowserFamily.firefox;

  test('the forms of an option', () {
    expect(
      tomSecretsBrowserAutomationOption(chromium, [
        '--renderer-cmd-prefix=gdb --args',
      ]),
      'renderer-cmd-prefix',
    );
    expect(
      tomSecretsBrowserAutomationOption(chromium, ['--Remote-Debugging-Pipe']),
      'remote-debugging-pipe',
    );
    expect(
      tomSecretsBrowserAutomationOption(firefox, ['-marionette']),
      'marionette',
    );
    expect(
      tomSecretsBrowserAutomationOption(firefox, [
        '--remote-debugging-port',
        '9222',
      ]),
      'remote-debugging-port',
    );
  });

  test('per family; a value or a page that mentions one is not one', () {
    // A Firefox option is no Chromium one, and the reverse.
    expect(
      tomSecretsBrowserAutomationOption(chromium, ['-marionette']),
      isNull,
    );
    expect(
      tomSecretsBrowserAutomationOption(firefox, ['--gpu-launcher=x']),
      isNull,
    );
    expect(
      tomSecretsBrowserAutomationOption(chromium, [
        'https://example.com/--remote-debugging-port',
        '--profile-directory=Default',
        '--remote-debugging-portable',
      ]),
      isNull,
    );
    // Safari's host is started by the app's handler: no list.
    expect(
      tomSecretsBrowserAutomationOption(TomSecretsBrowserFamily.safari, [
        '--remote-debugging-port=1',
      ]),
      isNull,
    );
    expect(tomSecretsBrowserAutomationOption(chromium, const []), isNull);
  });
}
