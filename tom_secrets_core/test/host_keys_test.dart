// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A server's key file (protocol.md 6.10): sealed to the server's slot key
/// and its approvers', signed by the approver that wrote it, its path bound
/// in; refused without a slot, unsigned by a trusted approver, naming
/// another host, older than the version seen or beyond the limits; two
/// writers' files merged. Demo keys and data only.
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

Future<TomSecretsApproverKey> _approverKey(int seed) {
  final r = Random(seed);
  List<int> bytes() => [for (var i = 0; i < 32; i++) r.nextInt(256)];
  return TomSecretsApproverKey.fromSeeds(bytes(), bytes());
}

TomSecretsVaultKeys _vault(String name, {String password = 'demo-pw'}) =>
    TomSecretsVaultKeys(
      name: name,
      locator: 'github:demo-owner/demo-vaults/$name.kdbx.tsmx',
      password: password,
      keyFile: Uint8List.fromList(utf8.encode('demo key file of $name')),
      outerKey: base64.encode(List.filled(32, 7)),
      githubToken: 'demo-token-$name',
      githubTokenExpires: DateTime.utc(2027, 3, 1),
      nextPassword: 'demo-next-pw',
    );

Map<String, Object?> _grant(String id, {String expires = '2027-06-01'}) => {
  'id': id,
  'host': 'server1',
  'subject': 'exe /opt/demo-app/bin/server',
  'secret': 'team/Api/Token',
  'decision': 'allow',
  'created': '2026-12-01T10:00:00.000Z',
  'expires': '${expires}T00:00:00.000Z',
  'sig': 'demo',
};

Matcher _refused(String reason) => throwsA(
  isA<TomSecretsHostKeysException>().having((e) => e.reason, 'reason', reason),
);

void main() {
  late TomSecretsApproverKey mbpKey;
  late TomSecretsApproverKey legionKey;
  late TomSecretsSlotKeyPair server;
  late TomSecretsSlotKeyPair mbp;
  late TomSecretsSlotKeyPair legion;
  late TomSecretsSlotKeyPair stranger;
  late List<TomSecretsHostApprover> approvers;

  setUpAll(() async {
    mbpKey = await _approverKey(1);
    legionKey = await _approverKey(2);
    server = await TomSecretsSlotKeyPair.generate();
    mbp = await TomSecretsSlotKeyPair.generate();
    legion = await TomSecretsSlotKeyPair.generate();
    stranger = await TomSecretsSlotKeyPair.generate();
    approvers = [
      TomSecretsHostApprover(
        'mbp',
        approverKey: mbpKey.publicKey,
        slotKey: mbp.publicKey,
      ),
      TomSecretsHostApprover(
        'legion',
        approverKey: legionKey.publicKey,
        slotKey: legion.publicKey,
      ),
    ];
  });

  TomSecretsHostKeys content() =>
      TomSecretsHostKeys(host: 'server1', approvers: approvers)
          .withVault(_vault('team'))
          .withGrants([_grant('g1')])
          .withConfig('stores:\n  team:\n    environment: production\n');

  Future<({Uint8List file, TomSecretsHostKeys keys})> seal(
    TomSecretsHostKeys c, {
    TomSecretsApproverKey? signer,
    String writer = 'mbp',
  }) => tomSecretsSealHostKeys(
    c,
    writer: writer,
    signer: signer ?? mbpKey,
    serverSlot: server.publicKey,
    written: DateTime.utc(2026, 12, 5, 10),
  );

  Future<TomSecretsHostKeys> open(
    Uint8List file, {
    String host = 'server1',
    TomSecretsSlotKeyPair? secret,
    int versionSeen = 0,
  }) => tomSecretsOpenHostKeys(
    file,
    host: host,
    secret: secret ?? server,
    trusted: [mbpKey.publicKey, legionKey.publicKey],
    versionSeen: versionSeen,
  );

  test('a single server\'s release keys and its confidential VM\'s '
      'expectation (with the escrowed slot secret) are kept through seal and '
      'open, in its server section; the signed fields stay those older '
      'readers sign', () async {
    final key = {
      'keyId': 'k1',
      'key': mbpKey.publicKey.toJson(),
      'scope': {
        'programs': ['tom-secrets-cvm'],
      },
    };
    final expectation =
        TomSecretsConfidentialExpectation(
              platform: TomSecretsConfidentialPlatform.sevSnp,
            )
            .withNext(
              tomSecretsConfidentialState({'measurement': List.filled(48, 3)}),
              version: '0.128.0',
            )
            .withSlotSecret(Uint8List.fromList(List.filled(32, 9)));
    final sealed = await seal(
      content()
          .withReleaseKey(entry: key)
          .withServer(
            const TomSecretsHostKeysServer().withConfidential(expectation),
          ),
    );
    final opened = await open(sealed.file);
    expect(opened.releaseKeys.single['keyId'], 'k1');
    final e = opened.server!.confidential!;
    expect(e.platform, TomSecretsConfidentialPlatform.sevSnp);
    expect(e.current, expectation.current);
    expect(e.currentVersion, '0.128.0');
    expect(e.slotSecret, List.filled(32, 9));
    expect(e.toPublicJson()['escrowed'], isTrue);
    expect(e.toPublicJson().containsKey('slotSecret'), isFalse);
    expect(opened.server!.other.containsKey('releaseKeys'), isFalse);
    // Removed again.
    final gone = await open(
      (await seal(
        opened.withServer(opened.server!.withConfidential(null)),
      )).file,
    );
    expect(gone.server!.confidential, isNull);
    expect(gone.releaseKeys, hasLength(1));
  });

  test('the path is hosts/<host>.tsmx, with the waiting list\'s rules', () {
    expect(tomSecretsHostKeysPath('server1'), 'hosts/server1.tsmx');
    expect(() => tomSecretsHostKeysPath('../x'), throwsArgumentError);
    expect(() => tomSecretsHostKeysPath(''), throwsArgumentError);
  });

  test(
    'the server and every approver open it; everything comes back',
    () async {
      final sealed = await seal(content());
      expect(sealed.keys.version, 1);
      for (final reader in [server, mbp, legion]) {
        final keys = await open(sealed.file, secret: reader);
        expect(keys.host, 'server1');
        expect(keys.version, 1);
        expect(keys.writer, 'mbp');
        expect(keys.written, DateTime.utc(2026, 12, 5, 10));
        final team = keys.served.single;
        expect(team.name, 'team');
        expect(team.locator, _vault('team').locator);
        expect(team.password, 'demo-pw');
        expect(utf8.decode(team.keyFile!), 'demo key file of team');
        expect(team.outerKey, _vault('team').outerKey);
        expect(team.githubToken, 'demo-token-team');
        expect(team.githubTokenExpires, DateTime.utc(2027, 3, 1));
        expect(team.nextPassword, 'demo-next-pw');
        expect(keys.grants.single['id'], 'g1');
        expect(keys.approvers.map((a) => a.device), ['mbp', 'legion']);
        expect(keys.approvers.first.approverKey.keyId, mbpKey.publicKey.keyId);
        expect(
          keys.approvers.last.slotKey.toBase64(),
          legion.publicKey.toBase64(),
        );
        expect(keys.configYaml, contains('production'));
      }
    },
  );

  test('every write raises the version; the vault keeps the version it was '
      'last written at', () async {
    final first = await seal(content());
    final second = await seal(
      first.keys.withVault(_vault('ops')),
      signer: legionKey,
      writer: 'legion',
    );
    final keys = await open(second.file, versionSeen: 1);
    expect(keys.version, 2);
    expect(keys.writer, 'legion');
    expect(keys.vault('team')!.version, 1);
    expect(keys.vault('ops')!.version, 2);
    final third = await seal(keys.withoutVault('team'));
    final opened = await open(third.file, versionSeen: 2);
    expect(opened.version, 3);
    expect(opened.vault('team')!.removed, isTrue);
    expect(opened.served.map((k) => k.name), ['ops']);
  });

  test('no slot: a device it was not sealed to, or opened as another '
      'host\'s file (the path is bound in)', () async {
    final sealed = await seal(content());
    await expectLater(open(sealed.file, secret: stranger), _refused('no_slot'));
    await expectLater(open(sealed.file, host: 'server2'), _refused('no_slot'));
  });

  test('unsigned: signed by a key the reader does not trust (the file\'s '
      'own approver list does not count)', () async {
    final rogue = await _approverKey(3);
    final c = content().withApprovers([
      ...approvers,
      TomSecretsHostApprover(
        'rogue',
        approverKey: rogue.publicKey,
        slotKey: stranger.publicKey,
      ),
    ]);
    final sealed = await seal(c, signer: rogue, writer: 'rogue');
    await expectLater(open(sealed.file), _refused('unsigned'));
  });

  test('rolled back: older than the version seen', () async {
    final sealed = await seal(content());
    expect((await open(sealed.file, versionSeen: 1)).version, 1);
    await expectLater(
      open(sealed.file, versionSeen: 2),
      _refused('rolled_back'),
    );
  });

  test('a file naming another host, or content that does not read: '
      'refused', () async {
    Future<Uint8List> raw(Map<String, Object?> object) =>
        tomSecretsOuterEncryptDevices(
          Uint8List.fromList(utf8.encode(jsonEncode(object))),
          path: tomSecretsHostKeysPath('server1'),
          recovery: server.publicKey,
          devices: const [],
        );
    final signed = await mbpKey.signObject(TomSecretsSignedLabels.hostKeys, {
      'host': 'server2',
      'version': '1',
      'writer': 'mbp',
      'written': '2026-12-05T10:00:00.000Z',
      'vaults': '[]',
      'grants': '[]',
      'approvers': '[]',
      'config': '',
    });
    await expectLater(open(await raw(signed)), _refused('wrong_host'));

    final noVersion = await mbpKey.signObject(TomSecretsSignedLabels.hostKeys, {
      'host': 'server1',
      'version': 'x',
      'writer': 'mbp',
      'written': '2026-12-05T10:00:00.000Z',
      'vaults': '[]',
      'grants': '[]',
      'approvers': '[]',
      'config': '',
    });
    await expectLater(open(await raw(noVersion)), _refused('malformed'));

    final badVault = await mbpKey.signObject(TomSecretsSignedLabels.hostKeys, {
      'host': 'server1',
      'version': '1',
      'writer': 'mbp',
      'written': '2026-12-05T10:00:00.000Z',
      'vaults': jsonEncode([
        {'name': 'team', 'version': 1},
      ]),
      'grants': '[]',
      'approvers': '[]',
      'config': '',
    });
    await expectLater(open(await raw(badVault)), _refused('malformed'));

    await expectLater(
      open(
        await tomSecretsOuterEncryptDevices(
          Uint8List.fromList(utf8.encode('not json')),
          path: tomSecretsHostKeysPath('server1'),
          recovery: server.publicKey,
          devices: const [],
        ),
      ),
      _refused('malformed'),
    );
  });

  test('the limits: vaults, grants, approvers and the configuration', () async {
    final base = TomSecretsHostKeys(host: 'server1', approvers: approvers);
    final tooMany = [
      TomSecretsHostKeys(
        host: 'server1',
        vaults: [
          for (var i = 0; i <= tomSecretsHostKeysMaxVaults; i++)
            TomSecretsHostVault('v$i', null, version: 1),
        ],
      ),
      base.withGrants([
        for (var i = 0; i <= tomSecretsHostKeysMaxGrants; i++) {'id': 'g$i'},
      ]),
      base.withApprovers([
        for (var i = 0; i <= tomSecretsHostKeysMaxApprovers; i++)
          TomSecretsHostApprover(
            'd$i',
            approverKey: mbpKey.publicKey,
            slotKey: mbp.publicKey,
          ),
      ]),
      base.withConfig('x' * (tomSecretsHostKeysMaxConfigBytes + 1)),
    ];
    for (final c in tooMany) {
      await expectLater(seal(c), _refused('too_large'), reason: '$c');
    }
    // At the limit it is written.
    final atLimit = base.withGrants([
      for (var i = 0; i < 100; i++) _grant('g$i'),
    ]);
    expect((await open((await seal(atLimit)).file)).grants, hasLength(100));
  });

  test('merge: vaults by the higher version, removals kept; grants, '
      'revocations and approvals together, a revoked grant left out; '
      'approvers together; the newer file\'s configuration', () async {
    final start = (await seal(content())).keys;
    // Two approvers write from version 1 without seeing each other.
    final a = (await seal(
      start.withVault(_vault('team', password: 'demo-pw-a')).withGrants([
        ...start.grants,
        _grant('g2'),
        {'grantId': 'g1', 'created': '2026-12-05T11:00:00.000Z'},
      ]),
    )).keys;
    final third = TomSecretsHostApprover(
      'phone',
      approverKey: legionKey.publicKey,
      slotKey: stranger.publicKey,
    );
    final b = (await seal(
      (await seal(
        start
            .withoutVault('ops')
            .withGrants([
              _grant('g1', expires: '2027-12-01'),
              _grant('g3'),
              {'code': 'K7QX2MBR4', 'created': '2026-12-05T11:00:00.000Z'},
            ])
            .withApprovers([...approvers, third])
            .withConfig('stores: {}\n'),
        signer: legionKey,
        writer: 'legion',
      )).keys.withVault(_vault('ops')),
      signer: legionKey,
      writer: 'legion',
    )).keys;
    expect(a.version, 2);
    expect(b.version, 3);

    final merged = tomSecretsMergeHostKeys(a, b);
    expect(merged.version, 3);
    expect(merged.writer, 'legion');
    expect(merged.vault('team')!.keys!.password, 'demo-pw-a');
    expect(merged.vault('ops')!.version, 3);
    expect(merged.vault('ops')!.removed, isFalse);
    expect(
      {for (final g in merged.grants) g['id'] ?? g['grantId'] ?? g['code']},
      {'g2', 'g3', 'g1', 'K7QX2MBR4'},
      reason: 'g1 only as its revocation',
    );
    expect(merged.grants.where((g) => g['id'] == 'g1'), isEmpty);
    expect(merged.approvers.map((x) => x.device), ['mbp', 'legion', 'phone']);
    expect(merged.configYaml, 'stores: {}\n');
    expect(tomSecretsMergeHostKeys(b, a).version, 3);

    // A removal of the higher version stands.
    final removed = (await seal(a.withoutVault('team'))).keys;
    expect(tomSecretsMergeHostKeys(removed, b).vault('team')!.removed, isTrue);
    // A grant written twice keeps the later expiry.
    final twice = tomSecretsMergeHostKeys(
      TomSecretsHostKeys(host: 'server1', version: 1, grants: [_grant('g9')]),
      TomSecretsHostKeys(
        host: 'server1',
        version: 2,
        grants: [_grant('g9', expires: '2026-12-31')],
      ),
    );
    expect(twice.grants.single['expires'], '2027-06-01T00:00:00.000Z');
    expect(
      () => tomSecretsMergeHostKeys(a, TomSecretsHostKeys(host: 'server2')),
      throwsArgumentError,
    );

    // The merge is sealed above both.
    final sealed = await seal(merged);
    expect((await open(sealed.file, versionSeen: 3)).version, 4);
  });

  test('a vault\'s keys never show in toString', () {
    expect(
      '${TomSecretsHostVault('team', _vault('team'), version: 1)}',
      isNot(contains('demo-pw')),
    );
  });

  test('the key file\'s grants as a grant store: written, replaced, read by '
      'kind, removed; only its own host', () {
    final store = TomSecretsHostKeysGrants(
      TomSecretsHostKeys(host: 'server1', grants: [_grant('g1')]),
    );
    expect(store.read('server1', TomSecretsSignedKind.grant), hasLength(1));
    expect(store.read('other', TomSecretsSignedKind.grant), isEmpty);
    store.write(
      'server1',
      TomSecretsSignedKind.grant,
      _grant('g1', expires: '2027-12-01'),
    );
    store.write('server1', TomSecretsSignedKind.revocation, {
      'host': 'server1',
      'grantId': 'g2',
      'revoked': '2026-12-05T10:00:00.000Z',
    });
    store.write('server1', TomSecretsSignedKind.approval, {
      'host': 'server1',
      'code': 'K7QX2MBR4A',
      'decision': 'once',
    });
    expect(store.changed, isTrue);
    expect(
      store.read('server1', TomSecretsSignedKind.grant).single['expires'],
      '2027-12-01T00:00:00.000Z',
    );
    expect(
      store.read('server1', TomSecretsSignedKind.revocation),
      hasLength(1),
    );
    expect(
      store.remove('server1', TomSecretsSignedKind.approval, {
        'code': 'K7QX2MBR4A',
      }),
      isTrue,
    );
    expect(store.keys.grants, hasLength(2));
    expect(
      () => store.write('other', TomSecretsSignedKind.grant, _grant('g3')),
      throwsArgumentError,
    );
    expect(
      tomSecretsSignedKindOf({'oldKeyId': 'x'}),
      TomSecretsSignedKind.keyChange,
    );
  });

  test('a device record says whether its device runs in server mode', () {
    final record = TomSecretsDeviceRecord(
      device: 'server1',
      paired: DateTime.utc(2026, 12),
    ).copy(serverMode: true);
    expect(record.toJson()['serverMode'], isTrue);
    expect(TomSecretsDeviceRecord.fromJson(record.toJson()).serverMode, isTrue);
    final primary = tomSecretsNewVault(
      Credentials(ProtectedValue.fromString('demo-pw')),
      'primary',
    );
    TomSecretsDeviceRecords(primary).put(record);
    expect(
      TomSecretsDeviceRecords(primary).byDevice('server1')!.serverMode,
      isTrue,
    );
    TomSecretsDeviceRecords(primary).put(record.copy(serverMode: false));
    expect(
      TomSecretsDeviceRecords(primary).byDevice('server1')!.serverMode,
      isFalse,
    );
  });

  test('a server moved into server mode is marked as having held the '
      'primary until the primary is re-keyed after the move', () {
    final moved = DateTime.utc(2026, 12, 5);
    final record = TomSecretsDeviceRecord(
      device: 'server1',
      paired: DateTime.utc(2026, 11),
    ).copy(serverMode: true, heldPrimary: moved);
    expect(record.toJson()['heldPrimary'], '2026-12-05T00:00:00.000Z');
    expect(TomSecretsDeviceRecord.fromJson(record.toJson()).heldPrimary, moved);
    final primary = tomSecretsNewVault(
      Credentials(ProtectedValue.fromString('demo-pw')),
      'primary',
    );
    final records = TomSecretsDeviceRecords(primary)..put(record);
    expect(records.byDevice('server1')!.heldPrimary, moved);
    // Re-keyed before the move (a clock behind): the mark stays.
    expect(records.primaryRekeyed(DateTime.utc(2026, 12, 4)), isFalse);
    expect(records.byDevice('server1')!.heldPrimary, moved);
    expect(records.primaryRekeyed(DateTime.utc(2026, 12, 6)), isTrue);
    expect(records.byDevice('server1')!.heldPrimary, isNull);
    expect(records.byDevice('server1')!.serverMode, isTrue);
    expect(records.primaryRekeyed(DateTime.utc(2026, 12, 7)), isFalse);
  });

  test('the key-change statements of a key file are read without its '
      'signature checked, only with a slot for the reader', () async {
    final rogue = await _approverKey(7);
    final statement = {
      'device': 'mbp',
      'oldKeyId': 'a1',
      'newKeyId': 'b2',
      'newEd25519': 'x',
      'newMlDsa65': 'y',
      'time': '2026-12-05T10:00:00.000Z',
      'signatures': const <Object>[],
    };
    final sealed = await tomSecretsSealHostKeys(
      TomSecretsHostKeys(
        host: 'server1',
        approvers: approvers,
      ).withGrants([_grant('g1'), statement]),
      writer: 'rogue',
      signer: rogue,
      serverSlot: server.publicKey,
      written: DateTime.utc(2026, 12, 5),
    );
    final read = await tomSecretsHostKeysKeyChanges(
      sealed.file,
      host: 'server1',
      secret: server,
    );
    expect(read.single['newKeyId'], 'b2');
    expect(
      await tomSecretsHostKeysKeyChanges(
        sealed.file,
        host: 'server1',
        secret: stranger,
      ),
      isEmpty,
    );
    expect(
      await tomSecretsHostKeysKeyChanges(
        sealed.file,
        host: 'server2',
        secret: server,
      ),
      isEmpty,
    );
  });
}
