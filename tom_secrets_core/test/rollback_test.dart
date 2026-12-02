// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A vault's version against a rollback (protocol.md 6.8): every write
/// raises it, a merge stands above both sides, an older file committed on
/// top of the head is refused by the cycle, and a compaction trailer proves
/// nothing on its own: from a head the device did not know, with an older
/// file, it is a rewritten history. Expiring grants, the device's known
/// versions and revocations, the pairing bundle's versions. Demo keys only.
@TestOn('vm')
library;

import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_core_storage/github.dart';
import 'package:tom_core_storage/testing.dart';
import 'package:tom_core_storage/tom_core_storage.dart';
import 'package:tom_github_api/testing.dart';
import 'package:tom_github_api/tom_github_api.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'support/vaults.dart';

const notes = KdbxKey('Notes');
const owner = 'al-the-bear';
const repo = 'demo-vaults';

KdbxEntry byTitle(KdbxFile file, String title) =>
    file.body.rootGroup.getAllEntries().firstWhere((e) => e.label == title);

String? noteOf(KdbxFile file, String title) =>
    byTitle(file, title).getString(notes)?.getText();

KdbxFile demoVault() {
  final v = DemoVault(store: 'fleet');
  v.add('Mail/Box', password: 'pw0', key: 'mail.box', fields: {'Notes': 'n0'});
  v.add('Db/Main', password: 'db0', key: 'db.main');
  return v.file;
}

void edit(TomSecretsVaultUnit unit, String note) {
  byTitle(unit.working, 'Box').setString(notes, PlainValue(note));
  unit.markEdited();
}

void main() {
  group('the version', () {
    test('every write raises it; a merge stands above both sides', () async {
      final remote = TomMemoryRemote();
      const locator = 'mem:vaults/fleet.kdbx';
      final a = await TomSecretsVaultUnit.create(
        locator: locator,
        storage: TomMemoryStorage(remote),
        file: demoVault(),
        device: 'mbp',
      );
      expect(tomSecretsVaultVersionOf(a.working), 1);
      final b = await TomSecretsVaultUnit.open(
        locator: locator,
        storage: TomMemoryStorage(remote),
        credentials: demoCredentials,
        device: 'bigbeast',
      );
      for (final n in ['n1', 'n2', 'n3']) {
        edit(a, n);
        await a.push();
      }
      expect(tomSecretsVaultVersionOf(a.working), 4);
      byTitle(b.working, 'Main').setString(notes, PlainValue('b'));
      b.markEdited();
      await b.push();
      // b's own line was at 1; the merge with a's 4 stands above it.
      expect(tomSecretsVaultVersionOf(b.working), greaterThan(4));
      expect(noteOf(b.working, 'Box'), 'n3');
    });

    test('tomSecretsEncodeStored raises it', () async {
      final file = demoVault();
      final before = tomSecretsVaultVersionOf(file);
      await tomSecretsEncodeStored('file:/demo/fleet.kdbx', file);
      expect(tomSecretsVaultVersionOf(file), before + 1);
    });
  });

  group('a rollback on top of the head', () {
    late TomMemoryRemote remote;
    const locator = 'mem:vaults/fleet.kdbx';

    setUp(() => remote = TomMemoryRemote());

    test('an older file committed again is refused by the pull and by a '
        'save that merges; nothing of it is merged', () async {
      final storage = TomMemoryStorage(remote);
      final a = await TomSecretsVaultUnit.create(
        locator: locator,
        storage: storage,
        file: demoVault(),
        device: 'mbp',
      );
      edit(a, 'old password');
      await a.push();
      final old = a.baseBytes;
      edit(a, 'new password');
      await a.push();
      final b = await TomSecretsVaultUnit.open(
        locator: locator,
        storage: TomMemoryStorage(remote),
        credentials: demoCredentials,
        device: 'bigbeast',
      );
      expect(noteOf(b.working, 'Box'), 'new password');

      // A writer of the repository without the keys commits the old file.
      final attacker = TomMemoryStorage(remote);
      final head = await attacker.headOf(locator);
      final rolled = await attacker.commit(
        locator,
        TomChangeset.singleFile(old),
        expectedHead: head,
        message: 'tsm: fleet.kdbx from mbp',
      );
      await expectLater(
        b.pull(rolled),
        throwsA(
          isA<TomSecretsRolledBackException>()
              .having((e) => e.known, 'known', 3)
              .having((e) => e.found, 'found', 2),
        ),
      );
      expect(noteOf(b.working, 'Box'), 'new password');
      expect(b.merges, isEmpty);

      byTitle(b.working, 'Main').setString(notes, PlainValue('local'));
      b.markEdited();
      await expectLater(
        b.push(),
        throwsA(isA<TomSecretsRolledBackException>()),
      );
      expect(b.merges, isEmpty);
    });
  });

  group('a compaction trailer proves nothing on its own', () {
    late FakeGitHubServer server;
    const locator = 'github:$owner/$repo/vaults/fleet.kdbx';

    setUp(() => server = FakeGitHubServer()..repo('$owner/$repo'));

    GitHubApiClient client() => GitHubApiClient(
      token: 'demo-token',
      httpClient: server.client,
      baseUrl: FakeGitHubServer.baseUrl,
      minMutativeInterval: Duration.zero,
    );

    TomGitHubStorage device(String name) {
      final storage = TomGitHubStorage.withClient(
        client(),
        committer: tomSecretsDeviceCommitter(name),
      );
      addTearDown(storage.close);
      return storage;
    }

    TomSecretsCommitReader reader() =>
        TomSecretsGitHubCommitReader(client(), owner, repo);

    Future<String> branchHead() async => (await client().git.getRef(
      owner: owner,
      repo: repo,
      ref: 'heads/main',
    )).sha;

    Future<String> treeOf(String commit) async => (await client().git.getCommit(
      owner: owner,
      repo: repo,
      sha: commit,
    )).treeSha;

    /// A root commit of [tree] with [message], forced onto the branch.
    Future<String> forceRoot(String message, String tree) async {
      final root = await client().git.createCommit(
        owner: owner,
        repo: repo,
        message: message,
        treeSha: tree,
        parentShas: const [],
      );
      await client().git.updateRef(
        owner: owner,
        repo: repo,
        ref: 'heads/main',
        sha: root.sha,
        force: true,
      );
      return root.sha;
    }

    test('from a head the device did not know with an older file: rewritten; '
        'from the head it knew with an older file: the rollback is refused; '
        'with the current file: a compaction', () async {
      final a = await TomSecretsVaultUnit.create(
        locator: locator,
        storage: device('mbp'),
        file: demoVault(),
        device: 'mbp',
        history: reader(),
      );
      edit(a, 'old password');
      await a.push();
      final oldTree = await treeOf(await branchHead());
      edit(a, 'new password');
      await a.push();
      final currentHead = await branchHead();
      final currentTree = await treeOf(currentHead);
      final b = await TomSecretsVaultUnit.open(
        locator: locator,
        storage: device('bigbeast'),
        credentials: demoCredentials,
        device: 'bigbeast',
        history: reader(),
      );
      expect(b.head, isNotNull);

      // A forged trailer naming some other head, over the old file.
      final forged = await forceRoot(
        tomSecretsCompactionMessage(
          compactedBy: 'the compaction workflow',
          oldHead: 'f' * 40,
          retentionDays: 0,
        ),
        oldTree,
      );
      final found = await b.pull(forged);
      expect(found.single, isA<TomSecretsHistoryRewritten>());
      expect(b.lastMove, isA<TomSecretsBranchRewritten>());
      expect(noteOf(b.working, 'Box'), 'new password');

      // A forged trailer naming the head the device knew, over the old
      // file: taken as a compaction, the file's version refuses it.
      await forceRoot(
        tomSecretsCompactionMessage(
          compactedBy: 'the compaction workflow',
          oldHead: b.head!,
          retentionDays: 0,
        ),
        oldTree,
      );
      final c = await TomSecretsVaultUnit.open(
        locator: locator,
        storage: device('bomber'),
        credentials: demoCredentials,
        device: 'bomber',
        history: reader(),
      );
      expect(
        noteOf(c.working, 'Box'),
        'old password',
        reason:
            'the cycle '
            'alone has no version to compare a first open with: the service '
            'checks it against the versions the device knew',
      );
      await expectLater(
        b.pull(await branchHead()),
        throwsA(isA<TomSecretsRolledBackException>()),
      );

      // A compaction of a newer file from a head the device did not know is
      // followed: its version shows it is not older.
      await forceRoot(
        tomSecretsCompactionMessage(
          compactedBy: 'the compaction workflow',
          oldHead: 'e' * 40,
          retentionDays: 0,
        ),
        currentTree,
      );
      final d = await TomSecretsVaultUnit.open(
        locator: locator,
        storage: device('legion'),
        credentials: demoCredentials,
        device: 'legion',
        history: reader(),
      );
      final known = tomSecretsVaultVersionOf(d.working);
      final e = await TomSecretsVaultUnit.open(
        locator: locator,
        storage: device('mbp2'),
        credentials: demoCredentials,
        device: 'mbp2',
        history: reader(),
      );
      edit(e, 'newer password');
      await e.push();
      await forceRoot(
        tomSecretsCompactionMessage(
          compactedBy: 'the compaction workflow',
          oldHead: 'd' * 40,
          retentionDays: 0,
        ),
        await treeOf(await branchHead()),
      );
      expect(await d.pull(await branchHead()), isEmpty);
      expect(
        d.lastMove,
        isA<TomSecretsBranchCompacted>().having(
          (m) => m.fromKnown,
          'fromKnown',
          isFalse,
        ),
      );
      expect(noteOf(d.working, 'Box'), 'newer password');
      expect(tomSecretsVaultVersionOf(d.working), greaterThan(known));
    });
  });

  group('grants with an expiry', () {
    test('signed under tsm-grant-v2, accepted until they expire; a grant '
        'without one still signs and verifies under v1', () async {
      final key = await TomSecretsTrust.create('mbp').approverKey();
      final recorded = [key.publicKey];
      final grant = await key.signObject(TomSecretsSignedLabels.grant, {
        'id': 'g1',
        'host': 'mbp',
        'subject': 'exe-hash:abc',
        'secret': 'ref:fleet/Db/Main',
        'decision': 'allow',
        'created': '2026-12-02T10:00:00Z',
        'approver': key.keyId,
        'expires': '2027-12-02T10:00:00Z',
      });
      expect(
        tomSecretsSignedLabelOf(TomSecretsSignedLabels.grant, grant),
        TomSecretsSignedLabels.grantExpiring,
      );
      expect(
        await tomSecretsAcceptedBy(
          TomSecretsSignedLabels.grant,
          grant,
          recorded,
        ),
        isNotNull,
      );
      // The expiry is signed: changing it breaks the signature.
      expect(
        await tomSecretsAcceptedBy(TomSecretsSignedLabels.grant, {
          ...grant,
          'expires': '2099-01-01T00:00:00Z',
        }, recorded),
        isNull,
      );
      expect(
        tomSecretsGrantExpired(grant, DateTime.utc(2027, 12, 2, 9)),
        isFalse,
      );
      expect(
        tomSecretsGrantExpired(grant, DateTime.utc(2027, 12, 2, 10)),
        isTrue,
      );

      final legacy = await key.signObject(TomSecretsSignedLabels.grant, {
        'id': 'g0',
        'host': 'mbp',
        'subject': 'exe-hash:abc',
        'secret': 'ref:fleet/Db/Main',
        'decision': 'allow',
        'created': '2026-01-01T00:00:00Z',
        'approver': key.keyId,
      });
      expect(
        await tomSecretsAcceptedBy(
          TomSecretsSignedLabels.grant,
          legacy,
          recorded,
        ),
        isNotNull,
      );
      expect(tomSecretsGrantExpired(legacy, DateTime.utc(2099)), isFalse);
    });
  });

  group('what the device keeps', () {
    late Directory dir;
    setUp(() => dir = Directory.systemTemp.createTempSync('tsm_versions'));
    tearDown(() => dir.deleteSync(recursive: true));

    test('known versions only grow, unless the user takes an older file; '
        'revocations only grow; both survive a reopen', () async {
      final path = '${dir.path}/device.kdbx';
      const key = 'demo-device-key';
      final a = await TomSecretsDeviceContainer.open(path, key);
      expect(await a.seeVersions({'github:o/r/v.kdbx': 5}), isTrue);
      expect(await a.seeVersions({'github:o/r/v.kdbx': 3}), isFalse);
      expect(await a.rememberRevoked(['g1']), isTrue);
      expect(await a.rememberRevoked(['g1']), isFalse);
      var b = await TomSecretsDeviceContainer.open(path, key);
      expect(b.knownVersions.of('github:o/r/v.kdbx'), 5);
      expect(b.revokedGrants, {'g1'});
      await b.acceptVersion('github:o/r/v.kdbx', 2);
      b = await TomSecretsDeviceContainer.open(path, key);
      expect(b.knownVersions.of('github:o/r/v.kdbx'), 2);
    });

    test('the pairing bundle hands the giver\'s versions over', () async {
      final giver = TomSecretsTrust.create('mbp');
      final bundle = TomSecretsPairingBundle(
        vaults: const [],
        giverKeys: TomSecretsPairingPeerKeys(
          linkKey: (await giver.linkKey()).publicKey,
          approverKey: (await giver.approverKey()).publicKey,
        ),
        vaultVersions: {'github:o/r/v.kdbx': 7},
      );
      final back = TomSecretsPairingBundle.fromJson(bundle.toJson());
      expect(back.vaultVersions, {'github:o/r/v.kdbx': 7});
    });
  });
}
