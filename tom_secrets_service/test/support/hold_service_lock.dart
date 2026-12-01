// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Holds the service lock of the runtime directory given as the argument,
/// as a standalone service does, until its standard input ends (a child
/// process of the in-app test). Prints `held` once it holds it.
library;

import 'dart:io';

import 'package:tom_secrets_client/admin.dart';

Future<void> main(List<String> args) async {
  final runtime = TomSecretsRuntime(
    args.single,
    transport: Platform.isWindows
        ? TomSecretsTransport.tcp
        : TomSecretsTransport.unix,
  );
  await runtime.acquire();
  stdout.writeln('held');
  await stdout.flush();
  await stdin.drain<void>();
  await runtime.release();
}
