// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Tries to take an exclusive lock on the file given as the argument, as
/// another process of the device does (the audit chain lock of the in-app
/// test), every 50 ms until it has it: prints `busy` once while another
/// process holds it, `held` once it holds it, and holds it until its
/// standard input ends.
library;

import 'dart:async';
import 'dart:io';

Future<void> main(List<String> args) async {
  final lock = await File(args.single).open(mode: FileMode.append);
  var told = false;
  while (true) {
    try {
      await lock.lock(FileLock.exclusive);
      break;
    } on FileSystemException {
      if (!told) {
        stdout.writeln('busy');
        await stdout.flush();
        told = true;
      }
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
  }
  stdout.writeln('held');
  await stdout.flush();
  await stdin.drain<void>();
  await lock.unlock();
  await lock.close();
}
