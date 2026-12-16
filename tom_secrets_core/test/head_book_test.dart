// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A device's head book (protocol.md 6.21): two heads of one vault
/// and version with different blobs are a split view, the same head twice
/// is none, a resolved split view forgets that vault's heads, and the book
/// reads back from its JSON. Demo data only.
library;

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

void main() {
  const realm = 'srv/acme/main';
  Future<Map<String, Object?>> head(
    TomSecretsApproverKey key,
    String device,
    int version,
    String blob,
  ) => tomSecretsSignStoreObject(key, TomSecretsStoreLabels.head, {
    'server': 'srv',
    'client': 'acme',
    'realm': 'main',
    'vault': 'p.kdbx',
    'version': '$version',
    'blob': blob,
    'device': device,
    'time': '2026-12-16T11:00:00Z',
  });

  test('a fork of one version is a split view naming both heads; the same '
      'head twice and a newer version are none', () async {
    final a = await TomSecretsApproverKey.fromSeeds(
      List.filled(32, 1),
      List.filled(32, 2),
    );
    final b = await TomSecretsApproverKey.fromSeeds(
      List.filled(32, 3),
      List.filled(32, 4),
    );
    final book = TomSecretsHeadBook();
    final mine = await head(a, 'mbp', 2, 'a' * 64);
    expect(book.takeHead(realm, 'p.kdbx', mine), isNull);
    expect(book.takeHead(realm, 'p.kdbx', mine), isNull);
    expect(
      book.takeHead(realm, 'p.kdbx', await head(b, 'phone', 3, 'c' * 64)),
      isNull,
    );
    final split = book.takeHead(
      realm,
      'p.kdbx',
      await head(b, 'phone', 2, 'b' * 64),
    );
    expect(split, isNotNull);
    expect(split!.reason, 'fork');
    expect({for (final h in split.heads) h['device']}, {'mbp', 'phone'});
    expect(book.openSplitView(realm, 'p.kdbx'), same(split));
    expect(book.latestHeads(realm).single['version'], '3');

    final read = TomSecretsHeadBook.fromJson(book.toJson());
    expect(read.openSplitView(realm, 'p.kdbx')!.heads, hasLength(2));
    expect(read.resolve(realm, 'p.kdbx'), isTrue);
    expect(read.openSplitView(realm, 'p.kdbx'), isNull);
    expect(
      read.takeHead(realm, 'p.kdbx', await head(b, 'phone', 2, 'b' * 64)),
      isNull,
      reason: 'the heads of the resolved vault are forgotten',
    );
  });

  test('a realm-wide split view blocks every vault until resolved, and the '
      'tree head is taken again after it', () {
    final book = TomSecretsHeadBook()
      ..takeTreeHead({
        'server': 'srv',
        'client': 'acme',
        'realm': 'main',
        'size': 3,
        'root': 'r' * 64,
      });
    final whole = book.raise(realm, '*', 'inconsistent', const []);
    expect(book.openSplitView(realm, 'any.kdbx'), same(whole));
    // A vault's own fork beside it is a split view of its own.
    expect(book.openSplitViewOf(realm, 'any.kdbx'), isNull);
    final vault = book.raise(realm, 'any.kdbx', 'fork', const []);
    expect(vault, isNot(same(whole)));
    expect(book.openSplitViewOf(realm, 'any.kdbx'), same(vault));
    expect(book.resolve(realm, 'any.kdbx'), isTrue);
    expect(book.treeHeadOf(realm), isNull);
  });
}
