// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Whether two locators name the same vault: a file's path whichever
/// separators and `.` segments it was written with (on Windows a listed
/// `C:\vaults/team.kdbx` is the `C:\vaults\team.kdbx` found in its folder),
/// and its case on Windows only; a GitHub locator as written.
@TestOn('vm')
library;

import 'package:test/test.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

void main() {
  test('a file\'s path: the separators and . segments do not matter', () {
    String key(String l) => tomSecretsLocatorKey(l, windows: true);
    expect(
      key(r'file:C:\Users\demo\vaults/team.kdbx'),
      key(r'file:C:\Users\demo\vaults\team.kdbx'),
    );
    expect(
      key(r'file:C:\Users\demo\.\vaults\\team.kdbx'),
      key(r'file:C:\Users\demo\vaults\team.kdbx'),
    );
    expect(
      key(r'file:c:\users\DEMO\vaults\Team.kdbx'),
      key(r'file:C:\Users\demo\vaults\team.kdbx'),
      reason: 'Windows paths ignore case',
    );
    expect(
      key(r'file:C:\Users\demo\vaults\ops.kdbx'),
      isNot(key(r'file:C:\Users\demo\vaults\team.kdbx')),
    );
  });

  test('on macOS and Linux the case matters, the separators are /', () {
    String key(String l) => tomSecretsLocatorKey(l, windows: false);
    expect(
      key('file:/home/demo/vaults/./team.kdbx'),
      key('file:/home/demo//vaults/team.kdbx'),
    );
    expect(
      key('file:/home/demo/vaults/Team.kdbx'),
      isNot(key('file:/home/demo/vaults/team.kdbx')),
    );
  });

  test('a GitHub locator as written', () {
    expect(
      tomSecretsLocatorKey('github:demo-owner/demo-vaults/team.kdbx'),
      'github:demo-owner/demo-vaults/team.kdbx',
    );
  });
}
