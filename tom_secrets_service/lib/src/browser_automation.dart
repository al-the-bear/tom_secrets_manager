// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The browsers the browser host is not served for (protocol.md 5.5,
/// decision 64): a browser started under remote control, or with an option
/// that runs another program in its place. The service reads the browser's
/// command line from the measured parent of the browser host (on Windows
/// the process above `cmd.exe`).
///
/// - Firefox under remote control (Marionette, the remote protocol, the
///   debugger server) may load a temporary add-on with any id, the
///   product's included;
/// - a Chromium browser driven over the DevTools protocol, or started with
///   a command prefix or launcher, runs a program of the caller's choosing
///   as its child.
library;

import 'package:tom_secrets_client/admin.dart' show TomSecretsBrowserFamily;

/// The options, by family, written without their leading dashes.
const Map<TomSecretsBrowserFamily, Set<String>>
tomSecretsBrowserAutomationOptions = {
  TomSecretsBrowserFamily.chromium: {
    // A program of the caller's choosing in the browser's place.
    'renderer-cmd-prefix',
    'utility-cmd-prefix',
    'gpu-launcher',
    'plugin-launcher',
    'ppapi-plugin-launcher',
    'zygote-cmd-prefix',
    'browser-subprocess-path',
    // Driven by another program.
    'remote-debugging-port',
    'remote-debugging-pipe',
    'enable-automation',
  },
  TomSecretsBrowserFamily.firefox: {
    'marionette',
    'remote-debugging-port',
    'remote-allow-hosts',
    'remote-allow-origins',
    'start-debugger-server',
  },
};

/// The automation or launcher option among the browser's [args] for
/// [family] (`-x`, `--x`, `--x=value`, any case), or null. A family without
/// a list (Safari, whose host the app's own handler starts) has none.
String? tomSecretsBrowserAutomationOption(
  TomSecretsBrowserFamily family,
  List<String> args,
) {
  final options = tomSecretsBrowserAutomationOptions[family];
  if (options == null) return null;
  for (final arg in args) {
    if (!arg.startsWith('-')) continue;
    var name = arg.replaceFirst(RegExp('^--?'), '').toLowerCase();
    final eq = name.indexOf('=');
    if (eq >= 0) name = name.substring(0, eq);
    if (options.contains(name)) return name;
  }
  return null;
}
