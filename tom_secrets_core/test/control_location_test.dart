// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A server's control location (protocol.md 6.14): the locators of its
/// files, the device record naming it, the key file's server section and
/// the `moved` pointer, and the approvers' tokens for a control repository
/// kept in the primary. Demo keys and data only.
library;

import 'dart:math';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'support/vaults.dart';

Future<TomSecretsApproverKey> _approverKey(int seed) {
  final r = Random(seed);
  List<int> bytes() => [for (var i = 0; i < 32; i++) r.nextInt(256)];
  return TomSecretsApproverKey.fromSeeds(bytes(), bytes());
}

void main() {
  group('the locators', () {
    test('a GitHub repository, a folder in one, or a file folder', () {
      expect(
        tomSecretsControlKeyFileLocator('github:demo-owner/demo-ctl', 'srv1'),
        'github:demo-owner/demo-ctl/hosts/srv1.tsmx',
      );
      expect(
        tomSecretsControlKeyFileLocator(
          'github:demo-owner/demo-ctl@main/servers',
          'srv1',
        ),
        'github:demo-owner/demo-ctl@main/servers/hosts/srv1.tsmx',
      );
      expect(
        tomSecretsControlKeyFileLocator('file:/srv/demo-control', 'srv1'),
        'file:/srv/demo-control/hosts/srv1.tsmx',
      );
      expect(
        tomSecretsControlRepository('github:demo-owner/demo-ctl/x'),
        'demo-owner/demo-ctl',
      );
      expect(tomSecretsControlRepository('file:/srv/demo-control'), isNull);
    });

    test('anything else is refused', () {
      for (final bad in [
        'github:demo-owner/demo-ctl/',
        'github:demo-owner',
        'file:relative/folder',
        'https://github.com/demo-owner/demo-ctl',
        ' github:demo-owner/demo-ctl',
        'github:demo-owner/demo-ctl/../x',
      ]) {
        expect(
          () => tomSecretsCheckControlLocation(bad),
          throwsA(isA<TomSecretsLocatorException>()),
          reason: bad,
        );
      }
      expect(
        () => tomSecretsControlKeyFileLocator('github:o/r', '../x'),
        throwsArgumentError,
      );
    });

    test('the control location of a key file, and L0 of a primary', () {
      expect(
        tomSecretsControlOfKeyFile('github:o/r/servers/hosts/srv1.tsmx'),
        'github:o/r/servers',
      );
      expect(
        tomSecretsFolderOf('github:o/vaults/primary.kdbx.tsmx'),
        'github:o/vaults',
      );
      expect(
        () => tomSecretsControlOfKeyFile('github:o/r/srv1.tsmx'),
        throwsArgumentError,
      );
    });

    test('the layouts in the order they are offered, L0 not among them', () {
      expect(TomSecretsServerLayout.offered.map((l) => l.label), [
        'L1',
        'L2',
        'L3',
        'L4',
      ]);
      expect(
        TomSecretsServerLayout.of('per_type'),
        TomSecretsServerLayout.perType,
      );
      expect(TomSecretsServerLayout.of('nonsense'), isNull);
    });
  });

  group('the device record', () {
    test('names a server\'s control location, layout and the old place', () {
      final file = DemoVault().file;
      final records = TomSecretsDeviceRecords(file);
      final paired = DateTime.utc(2026, 12, 1);
      records.put(
        TomSecretsDeviceRecord(
          device: 'srv1',
          paired: paired,
          serverMode: true,
        ),
      );
      expect(
        records.byDevice('srv1')!.effectiveLayout,
        TomSecretsServerLayout.besidePrimary,
      );
      records.put(
        records
            .byDevice('srv1')!
            .copy(
              control: 'github:demo-owner/demo-srv1',
              layout: TomSecretsServerLayout.perServer,
              controlMovedFrom: 'github:demo-owner/vaults/hosts/srv1.tsmx',
            ),
      );
      final r = records.byDevice('srv1')!;
      expect(r.control, 'github:demo-owner/demo-srv1');
      expect(r.effectiveLayout, TomSecretsServerLayout.perServer);
      expect(r.controlMovedFrom, 'github:demo-owner/vaults/hosts/srv1.tsmx');
      final wire = TomSecretsDeviceRecord.fromJson(r.toJson());
      expect(wire.layout, TomSecretsServerLayout.perServer);
      expect(wire.control, r.control);
      expect(wire.controlMovedFrom, r.controlMovedFrom);
      records.put(r.copy(controlMovedFrom: null));
      expect(records.byDevice('srv1')!.controlMovedFrom, isNull);
      expect(records.byDevice('srv1')!.control, r.control);
    });
  });

  group('the key file', () {
    late TomSecretsApproverKey mbpKey;
    late TomSecretsSlotKeyPair server;
    late TomSecretsSlotKeyPair mbp;
    late List<TomSecretsHostApprover> approvers;

    setUpAll(() async {
      mbpKey = await _approverKey(1);
      server = await TomSecretsSlotKeyPair.generate();
      mbp = await TomSecretsSlotKeyPair.generate();
      approvers = [
        TomSecretsHostApprover(
          'mbp',
          approverKey: mbpKey.publicKey,
          slotKey: mbp.publicKey,
        ),
      ];
    });

    Future<TomSecretsHostKeys> roundTrip(TomSecretsHostKeys content) async {
      final sealed = await tomSecretsSealHostKeys(
        content,
        writer: 'mbp',
        signer: mbpKey,
        serverSlot: server.publicKey,
        written: DateTime.utc(2026, 12, 15),
      );
      return tomSecretsOpenHostKeys(
        sealed.file,
        host: 'srv1',
        secret: server,
        trusted: [mbpKey.publicKey],
      );
    }

    test('carries the server section, members it does not know kept', () async {
      final read = await roundTrip(
        TomSecretsHostKeys(host: 'srv1', approvers: approvers).withServer(
          const TomSecretsHostKeysServer(
            layout: TomSecretsServerLayout.perType,
            control: 'github:demo-owner/demo-type',
            other: {'relays': []},
          ),
        ),
      );
      expect(read.server!.layout, TomSecretsServerLayout.perType);
      expect(read.server!.control, 'github:demo-owner/demo-type');
      expect(read.server!.other, {'relays': []});
      expect(read.moved, isNull);
    });

    test('a file without the section reads as before', () async {
      final read = await roundTrip(
        TomSecretsHostKeys(host: 'srv1', approvers: approvers),
      );
      expect(read.server, isNull);
      expect(read.moved, isNull);
    });

    test('the pointer at the old place holds no keys and names the new '
        'file', () async {
      final content =
          TomSecretsHostKeys(
            host: 'srv1',
            approvers: approvers,
            configYaml: 'demo: true',
          ).withVault(
            TomSecretsVaultKeys(
              name: 'demo',
              locator: 'github:demo-owner/demo-srv1/demo.kdbx',
              password: 'demo-pw',
            ),
          );
      final read = await roundTrip(
        content.pointerTo('github:demo-owner/demo-srv1/hosts/srv1.tsmx'),
      );
      expect(read.moved, 'github:demo-owner/demo-srv1/hosts/srv1.tsmx');
      expect(read.vaults, isEmpty);
      expect(read.grants, isEmpty);
      expect(read.configYaml, isNull);
      expect(read.approvers.single.device, 'mbp');
    });

    test('two servers sharing a control location read only their own '
        'files', () async {
      final other = await TomSecretsSlotKeyPair.generate();
      final sealed = await tomSecretsSealHostKeys(
        TomSecretsHostKeys(host: 'srv1', approvers: approvers),
        writer: 'mbp',
        signer: mbpKey,
        serverSlot: server.publicKey,
        written: DateTime.utc(2026, 12, 15),
      );
      // srv2's slot key does not open srv1's file, under either name.
      for (final host in ['srv1', 'srv2']) {
        await expectLater(
          tomSecretsOpenHostKeys(
            sealed.file,
            host: host,
            secret: other,
            trusted: [mbpKey.publicKey],
          ),
          throwsA(
            isA<TomSecretsHostKeysException>().having(
              (e) => e.reason,
              'reason',
              'no_slot',
            ),
          ),
        );
      }
      // Copied to srv2's name, srv1's own key does not open it either:
      // the path is bound in.
      await expectLater(
        tomSecretsOpenHostKeys(
          sealed.file,
          host: 'srv2',
          secret: server,
          trusted: [mbpKey.publicKey],
        ),
        throwsA(isA<TomSecretsHostKeysException>()),
      );
    });

    test('the merge keeps the newer server section and pointer', () {
      final a = TomSecretsHostKeys(host: 'srv1', version: 3).withServer(
        const TomSecretsHostKeysServer(
          layout: TomSecretsServerLayout.besidePrimary,
        ),
      );
      final b = TomSecretsHostKeys(
        host: 'srv1',
        version: 4,
      ).pointerTo('github:o/r/hosts/srv1.tsmx');
      final merged = tomSecretsMergeHostKeys(a, b);
      expect(merged.moved, 'github:o/r/hosts/srv1.tsmx');
      expect(merged.server!.layout, TomSecretsServerLayout.besidePrimary);
    });
  });

  test('the approvers\' tokens for a control repository', () {
    final file = DemoVault().file;
    final tokens = TomSecretsControlRepositories(file);
    expect(tokens.list(), isEmpty);
    expect(
      tokens.put(
        'demo-owner/demo-ctl',
        'demo-token',
        expires: DateTime.utc(2027, 1, 1),
      ),
      isTrue,
    );
    expect(
      tokens.put(
        'demo-owner/demo-ctl',
        'demo-token',
        expires: DateTime.utc(2027, 1, 1),
      ),
      isFalse,
    );
    expect(tokens.of('demo-owner/demo-ctl')!.token, 'demo-token');
    expect(tokens.of('demo-owner/demo-ctl')!.expires, DateTime.utc(2027, 1, 1));
    tokens.put('demo-owner/demo-ctl', 'demo-token-2');
    expect(tokens.list().single.token, 'demo-token-2');
    expect(tokens.list().single.expires, isNull);
    expect(tokens.remove('demo-owner/demo-ctl'), isTrue);
    expect(tokens.of('demo-owner/demo-ctl'), isNull);
  });
}
