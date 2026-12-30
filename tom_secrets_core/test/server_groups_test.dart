// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Server groups and enrollment (protocol.md 6.27, 6.28): the
/// enrollment token and request against the protocol's vectors; a group
/// key file of three members, sealed to each and to the approvers, signed
/// over every member (also a server key file's `server` and `moved`); a
/// member removed opens it no more; the merge keeps a removal; the grants
/// store takes a member's grant and the group's; the approvers' records in
/// the primary. Demo keys and data only.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'support/vaults.dart';

Future<TomSecretsApproverKey> _approverKey(int seed) {
  final r = Random(seed);
  List<int> bytes() => [for (var i = 0; i < 32; i++) r.nextInt(256)];
  return TomSecretsApproverKey.fromSeeds(bytes(), bytes());
}

Future<TomSecretsSlotKeyPair> _slot(int seed) {
  final r = Random(seed);
  return TomSecretsSlotKeyPair.fromSecret([
    for (var i = 0; i < 32; i++) r.nextInt(256),
  ]);
}

Uint8List _unhex(String h) => Uint8List.fromList([
  for (var i = 0; i < h.length; i += 2)
    int.parse(h.substring(i, i + 2), radix: 16),
]);

String _hex(List<int> b) =>
    [for (final x in b) x.toRadixString(16).padLeft(2, '0')].join();

void main() {
  final vectors =
      jsonDecode(File('test/fixtures/workloads.json').readAsStringSync())
          as Map<String, Object?>;

  test('the fixture is the protocol\'s', () {
    final protocol = File(
      '../../secrets_clients/protocol/vectors/workloads.json',
    );
    if (!protocol.existsSync()) {
      markTestSkipped('the protocol repository is not beside this one');
      return;
    }
    expect(
      File('test/fixtures/workloads.json').readAsStringSync(),
      protocol.readAsStringSync(),
    );
  });

  group('the enrollment token', () {
    final token = (vectors['token']! as Map).cast<String, Object?>();

    test('reads as the vector says, with its proof key', () {
      final t = TomSecretsEnrollToken.parse(token['text']! as String);
      final parsed = (token['parsed']! as Map).cast<String, Object?>();
      expect(t.group, parsed['group']);
      expect(t.id, parsed['id']);
      expect(t.secret, parsed['secret']);
      expect(t.text, token['text']);
      expect(_hex(t.proofKey()), token['proofKey']);
      expect('$t', isNot(contains(t.secret)));
    });

    for (final bad in (token['refused']! as List).cast<String>()) {
      test('refused: $bad', () {
        expect(
          () => TomSecretsEnrollToken.parse(bad),
          throwsA(isA<TomSecretsEnrollmentException>()),
        );
      });
    }

    test('a new one reads back', () {
      final t = TomSecretsEnrollToken.generate('web-api');
      expect(TomSecretsEnrollToken.parse(t.text).id, t.id);
      expect(t.id, hasLength(16));
    });
  });

  group('the enrollment request', () {
    test('the vector\'s signed bytes, token mac and binding', () {
      final r = TomSecretsEnrollRequest.fromJson({
        ...(vectors['request']! as Map).cast<String, Object?>(),
        'proof': {'kind': 'none'},
        'signatures': <Object?>[],
      });
      expect(_hex(r.signedBytes), vectors['requestSignedBytesHex']);
      expect(r.binding, vectors['requestBinding']);
      final token = TomSecretsEnrollToken.parse(
        ((vectors['token']! as Map)['text'])! as String,
      );
      final withMac = TomSecretsEnrollRequest.fromJson({
        ...r.json,
        'proof': {
          'kind': 'token',
          'token': token.id,
          'mac': base64.encode(_unhex(vectors['requestTokenMac']! as String)),
        },
      });
      expect(withMac.tokenMacValid(token.proofKey()), isTrue);
      expect(withMac.tokenMacValid(List.filled(32, 0)), isFalse);
    });

    test('made by a machine: signed by its own key, the token\'s proof '
        'valid, any change breaks both', () async {
      final approver = await _approverKey(1);
      final slot = await _slot(2);
      final token = TomSecretsEnrollToken.generate('web-api');
      final r = await TomSecretsEnrollRequest.make(
        group: 'web-api',
        device: 'web-api-7f3k',
        identity: List.filled(32, 7),
        approver: approver,
        slotKey: slot.publicKey,
        platform: 'linux',
        versions: const {'service': '0.82.0', 'protocol': 1, 'state': 1},
        created: DateTime.utc(2026, 12, 22, 9),
        token: token,
      );
      final back = TomSecretsEnrollRequest.parse(r.toText());
      expect(await back.selfSigned(), isTrue);
      expect(back.tokenId, token.id);
      expect(back.tokenMacValid(token.proofKey()), isTrue);
      expect(back.id, hasLength(32));
      final changed = TomSecretsEnrollRequest.fromJson({
        ...back.json,
        'device': 'web-api-evil',
      });
      expect(await changed.selfSigned(), isFalse);
      expect(changed.tokenMacValid(token.proofKey()), isFalse);
      await expectLater(
        TomSecretsEnrollRequest.make(
          group: 'other-group',
          device: 'x1',
          identity: const [1],
          approver: approver,
          slotKey: slot.publicKey,
          platform: 'linux',
          versions: const {},
          created: DateTime.utc(2026),
          token: token,
        ),
        throwsA(isA<TomSecretsEnrollmentException>()),
      );
      slot.dispose();
    });

    test('a bundle reads back and refuses a key file of another group', () {
      final key = TomSecretsApproverKey.fromSeeds(
        List.filled(32, 1),
        List.filled(32, 2),
      );
      return key.then((k) async {
        final slot = await _slot(3);
        final bundle = TomSecretsEnrollmentBundle(
          group: 'web-api',
          keyFile: 'github:demo/ctl/hosts/groups/web-api.tsmx',
          approvers: [
            (device: 'mbp', approverKey: k.publicKey, slotKey: slot.publicKey),
          ],
          relays: const [(relay: 'tsm:https://relay.example', token: 't')],
          readToken: 'github_pat_demo',
        );
        final back = TomSecretsEnrollmentBundle.parse(
          jsonEncode(bundle.toJson()),
        );
        expect(back.approvers.single.approverKey.keyId, k.keyId);
        expect(back.relays.single.token, 't');
        expect('$back', isNot(contains('github_pat_demo')));
        expect(back.store, isNull);
        expect(back.writable, isFalse);
        // [D] A tsm server to post to, and a writable control location.
        final withStore = TomSecretsEnrollmentBundle.parse(
          jsonEncode(
            TomSecretsEnrollmentBundle(
              group: 'web-api',
              keyFile: bundle.keyFile,
              approvers: bundle.approvers,
              store: (
                server: Uri.parse('https://tsm.example'),
                identity: Uint8List.fromList(List.filled(64, 7)),
                client: 'acme',
                realm: 'main',
              ),
              writable: true,
            ).toJson(),
          ),
        );
        expect(withStore.store?.server, Uri.parse('https://tsm.example'));
        expect(withStore.store?.identity, List.filled(64, 7));
        expect(withStore.store?.client, 'acme');
        expect(withStore.store?.realm, 'main');
        expect(withStore.writable, isTrue);
        expect(
          tomSecretsEnrollFilePath('web-api', 'web-api-1'),
          'enroll/web-api/web-api-1.json',
        );
        expect(
          () => TomSecretsEnrollmentBundle.fromJson({
            ...bundle.toJson(),
            'store': {'server': 'https://tsm.example'},
          }),
          throwsA(isA<TomSecretsEnrollmentException>()),
        );
        expect(
          () => TomSecretsEnrollmentBundle.fromJson({
            ...bundle.toJson(),
            'keyFile': 'github:demo/ctl/hosts/groups/other.tsmx',
          }),
          throwsA(isA<TomSecretsEnrollmentException>()),
        );
        slot.dispose();
      });
    });
  });

  group('the group key file', () {
    late TomSecretsApproverKey approver;
    late TomSecretsApproverKey stranger;
    late TomSecretsSlotKeyPair approverSlot;
    late List<TomSecretsSlotKeyPair> slots;
    late TomSecretsHostKeys three;

    setUpAll(() async {
      approver = await _approverKey(10);
      stranger = await _approverKey(11);
      approverSlot = await _slot(12);
      slots = [for (var i = 0; i < 3; i++) await _slot(20 + i)];
      var content = TomSecretsHostKeys.group('web-api').withApprovers([
        TomSecretsHostApprover(
          'mbp',
          approverKey: approver.publicKey,
          slotKey: approverSlot.publicKey,
        ),
      ]);
      for (var i = 0; i < 3; i++) {
        content = content.withMember(
          TomSecretsGroupMember(
            device: 'web-api-$i',
            identity: 'f' * 64,
            approverKey: (await _approverKey(30 + i)).publicKey,
            slotKey: slots[i].publicKey,
            added: DateTime.utc(2026, 12, 22),
            addedBy: 'mbp',
          ),
        );
      }
      three = content
          .withVault(
            TomSecretsVaultKeys(
              name: 'api',
              locator: 'github:demo/vaults/api.kdbx',
              password: 'demo password',
            ),
          )
          .withVersionsSeen({'github:demo/vaults/api.kdbx': 4})
          .withToken(
            TomSecretsEnrollTokenRecord(
              id: 'y77tjflv753tzhze',
              expires: DateTime.utc(2026, 12, 23),
            ),
          );
    });

    Future<TomSecretsHostKeys> open(
      Uint8List file,
      TomSecretsSlotKeyPair slot, {
      Iterable<TomSecretsApproverPublicKey>? trusted,
    }) => tomSecretsOpenGroupKeys(
      file,
      group: 'web-api',
      secret: slot,
      trusted: trusted ?? [approver.publicKey],
    );

    test('the group\'s security profile: every member takes it, a '
        'member\'s own statement first; both kept by a merge and in the '
        'sealed file', () async {
      TomSecretsApproverPublicKey? keyOf(String d) =>
          d == 'mbp' ? approver.publicKey : null;
      final group = await tomSecretsSignSecurityProfile(
        device: tomSecretsGroupHost('web-api'),
        profile: TomSecretsSecurityProfile.devServer,
        approver: 'mbp',
        key: approver,
        set: DateTime.utc(2026, 12, 30, 9),
      );
      final own = await tomSecretsSignSecurityProfile(
        device: 'web-api-1',
        profile: TomSecretsSecurityProfile.production,
        approver: 'mbp',
        key: approver,
        set: DateTime.utc(2026, 12, 30, 10),
      );
      final keys = three.withSecurityProfile(group).withSecurityProfile(own);
      expect(keys.securityProfiles, [group, own]);
      expect(
        (await keys.hostSecurityProfile())!.profile,
        TomSecretsSecurityProfile.devServer,
      );
      Future<TomSecretsSecurityProfile?> of(
        String member,
        TomSecretsHostKeys k,
      ) async => (await tomSecretsServerSecurityProfile(
        member,
        k.securityProfiles,
        keyOf,
        groupHost: tomSecretsGroupHost('web-api'),
      ))?.profile;
      expect(await of('web-api-0', keys), TomSecretsSecurityProfile.devServer);
      expect(await of('web-api-1', keys), TomSecretsSecurityProfile.production);
      // Without the group's host a member reads only its own statement.
      expect(
        await tomSecretsServerSecurityProfile(
          'web-api-0',
          keys.securityProfiles,
          keyOf,
        ),
        isNull,
      );
      // Signed by no approver it trusts: production.
      expect(
        await tomSecretsServerSecurityProfile(
          'web-api-0',
          keys.securityProfiles,
          (_) => null,
          groupHost: tomSecretsGroupHost('web-api'),
        ),
        isNull,
      );
      // A newer group statement replaces the group's alone.
      final later = await tomSecretsSignSecurityProfile(
        device: tomSecretsGroupHost('web-api'),
        profile: TomSecretsSecurityProfile.production,
        approver: 'mbp',
        key: approver,
        set: DateTime.utc(2026, 12, 30, 11),
      );
      expect(keys.withSecurityProfile(later).securityProfiles, [own, later]);
      // Two approvers' writes merged: both statements kept, the later
      // group statement winning.
      final merged = tomSecretsMergeHostKeys(
        keys,
        three.withSecurityProfile(later),
      );
      expect(merged.securityProfiles, containsAll([own, later]));
      expect(merged.securityProfiles, hasLength(2));
      final sealed = await tomSecretsSealGroupKeys(
        keys,
        writer: 'mbp',
        signer: approver,
        written: DateTime.utc(2026, 12, 30, 12),
      );
      final opened = await open(sealed.file, slots[0]);
      expect(
        await of('web-api-0', opened),
        TomSecretsSecurityProfile.devServer,
      );
    });

    test('every member and the approver open it with the same vaults, '
        'versions seen and tokens', () async {
      final sealed = await tomSecretsSealGroupKeys(
        three,
        writer: 'mbp',
        signer: approver,
        written: DateTime.utc(2026, 12, 22, 10),
      );
      expect(sealed.keys.version, 1);
      for (final slot in [...slots, approverSlot]) {
        final keys = await open(sealed.file, slot);
        expect(keys.group, 'web-api');
        expect(keys.served.single.password, 'demo password');
        expect(keys.activeMembers, hasLength(3));
        expect(keys.versionsSeen, {'github:demo/vaults/api.kdbx': 4});
        expect(keys.tokens.single.openAt(DateTime.utc(2026, 12, 22)), isTrue);
      }
      // Through the host reader too, by the group's grant host.
      final viaHost = await tomSecretsOpenHostKeys(
        sealed.file,
        host: 'group:web-api',
        secret: slots[0],
        trusted: [approver.publicKey],
      );
      expect(viaHost.members, hasLength(3));
      // The member statement (6.28): signed on its own by the approver,
      // the members by device, identity fingerprint and state.
      final statement = viaHost.memberStatement!;
      expect(statement['group'], 'web-api');
      expect(statement['version'], 1);
      expect((statement['members']! as List).map((m) => (m as Map)['device']), [
        'web-api-0',
        'web-api-1',
        'web-api-2',
      ]);
      expect(
        await tomSecretsWorkloadSignedBy(
          TomSecretsWorkloadLabels.groupMembers,
          statement,
          [approver.publicKey],
        ),
        isNotNull,
      );
      expect(sealed.keys.memberStatement, statement);
      await expectLater(
        open(sealed.file, slots[0], trusted: [stranger.publicKey]),
        throwsA(
          isA<TomSecretsHostKeysException>().having(
            (e) => e.reason,
            'reason',
            'unsigned',
          ),
        ),
      );
      await expectLater(
        tomSecretsOpenGroupKeys(
          sealed.file,
          group: 'other-group',
          secret: slots[0],
          trusted: [approver.publicKey],
        ),
        throwsA(isA<TomSecretsHostKeysException>()),
        reason: 'the path of another group is bound in',
      );
    });

    test('a removed member opens it no more; the two others still do; a '
        'removal survives the merge', () async {
      final first = await tomSecretsSealGroupKeys(
        three,
        writer: 'mbp',
        signer: approver,
        written: DateTime.utc(2026, 12, 22, 10),
      );
      final removed = await tomSecretsSealGroupKeys(
        first.keys.withMemberState('web-api-1', 'removed'),
        writer: 'mbp',
        signer: approver,
        written: DateTime.utc(2026, 12, 22, 11),
      );
      await expectLater(
        open(removed.file, slots[1]),
        throwsA(
          isA<TomSecretsHostKeysException>().having(
            (e) => e.reason,
            'reason',
            'no_slot',
          ),
        ),
      );
      for (final i in [0, 2]) {
        final keys = await open(removed.file, slots[i]);
        expect(keys.activeMembers.map((m) => m.device), [
          'web-api-0',
          'web-api-2',
        ]);
      }
      // Another approver wrote from the version before (a grant added):
      // the merge keeps the removal.
      final merged = tomSecretsMergeHostKeys(removed.keys, first.keys);
      expect(merged.member('web-api-1')!.state, 'removed');
      expect(merged.versionsSeen, {'github:demo/vaults/api.kdbx': 4});
      await expectLater(open(removed.file, slots[0]), completes);
      await expectLater(
        tomSecretsOpenGroupKeys(
          first.file,
          group: 'web-api',
          secret: slots[0],
          trusted: [approver.publicKey],
          versionSeen: 2,
        ),
        throwsA(
          isA<TomSecretsHostKeysException>().having(
            (e) => e.reason,
            'reason',
            'rolled_back',
          ),
        ),
      );
    });

    test('a member that changes any member of the file and seals it again '
        'is refused: everything is signed', () async {
      final sealed = await tomSecretsSealGroupKeys(
        three,
        writer: 'mbp',
        signer: approver,
        written: DateTime.utc(2026, 12, 22, 10),
      );
      final plain =
          jsonDecode(
                utf8.decode(
                  await tomSecretsOuterDecrypt(
                    sealed.file,
                    path: tomSecretsGroupKeysPath('web-api'),
                    keys: const [],
                    slotSecrets: [slots[0]],
                  ),
                ),
              )
              as Map<String, Object?>;
      for (final change in <Map<String, Object?>>[
        {
          'server': {'readOnly': false, 'control': 'github:evil/ctl'},
        },
        {'config': 'x: 1'},
        {
          'pins': [
            {'program': 'evil'},
          ],
        },
        {'members': <Object?>[]},
      ]) {
        final forged = await tomSecretsOuterEncryptDevices(
          Uint8List.fromList(utf8.encode(jsonEncode({...plain, ...change}))),
          path: tomSecretsGroupKeysPath('web-api'),
          recovery: slots[0].publicKey,
          devices: [slots[1].publicKey],
        );
        await expectLater(
          open(forged, slots[1]),
          throwsA(
            isA<TomSecretsHostKeysException>().having(
              (e) => e.reason,
              'reason',
              'unsigned',
            ),
          ),
          reason: '$change',
        );
      }
    });

    test(
      'a server key file\'s server section and pointer are signed too',
      () async {
        final serverSlot = await _slot(40);
        final sealed = await tomSecretsSealHostKeys(
          TomSecretsHostKeys(
            host: 'srv1',
            approvers: [
              TomSecretsHostApprover(
                'mbp',
                approverKey: approver.publicKey,
                slotKey: approverSlot.publicKey,
              ),
            ],
          ).withServer(
            const TomSecretsHostKeysServer(
              control: 'github:demo/ctl',
              readOnly: true,
            ),
          ),
          writer: 'mbp',
          signer: approver,
          serverSlot: serverSlot.publicKey,
          written: DateTime.utc(2026, 12, 22),
        );
        final plain =
            jsonDecode(
                  utf8.decode(
                    await tomSecretsOuterDecrypt(
                      sealed.file,
                      path: tomSecretsHostKeysPath('srv1'),
                      keys: const [],
                      slotSecrets: [serverSlot],
                    ),
                  ),
                )
                as Map<String, Object?>;
        for (final change in <Map<String, Object?>>[
          {
            'server': jsonEncode({
              'readOnly': false,
              'control': 'github:evil/x',
            }),
          },
          {'moved': 'github:evil/x/hosts/srv1.tsmx'},
        ]) {
          final forged = await tomSecretsOuterEncryptDevices(
            Uint8List.fromList(utf8.encode(jsonEncode({...plain, ...change}))),
            path: tomSecretsHostKeysPath('srv1'),
            recovery: serverSlot.publicKey,
            devices: const [],
          );
          await expectLater(
            tomSecretsOpenHostKeys(
              forged,
              host: 'srv1',
              secret: serverSlot,
              trusted: [approver.publicKey],
            ),
            throwsA(
              isA<TomSecretsHostKeysException>().having(
                (e) => e.reason,
                'reason',
                'unsigned',
              ),
            ),
            reason: '$change',
          );
        }
        serverSlot.dispose();
      },
    );

    test('a member\'s own token is sealed to its slot alone, its reach in '
        'the clear, signed with the file', () async {
      final token = await TomSecretsGroupMemberToken.seal(
        TomSecretsServerToken(
          token: 'demo-member-token',
          expires: DateTime.utc(2027, 6),
          repositories: const ['demo/vaults'],
        ),
        slotKey: slots[1].publicKey,
        set: DateTime.utc(2026, 12, 22),
      );
      final sealed = await tomSecretsSealGroupKeys(
        three.withMemberToken('web-api-1', token),
        writer: 'mbp',
        signer: approver,
        written: DateTime.utc(2026, 12, 22, 10),
      );
      final own = (await open(sealed.file, slots[1])).member('web-api-1')!;
      expect((await own.token!.open(slots[1])).token, 'demo-member-token');
      expect(own.token!.reach(), {
        'repositories': ['demo/vaults'],
        'readOnly': true,
        'expires': '2027-06-01T00:00:00.000Z',
      });
      // Another member and the approver read its reach, never the token.
      for (final slot in [slots[0], approverSlot]) {
        final seen = (await open(sealed.file, slot)).member('web-api-1')!;
        expect(seen.token!.repositories, ['demo/vaults']);
        await expectLater(
          seen.token!.open(slot),
          throwsA(
            isA<TomSecretsHostKeysException>().having(
              (e) => e.reason,
              'reason',
              'no_slot',
            ),
          ),
        );
      }
      expect(
        utf8.decode(sealed.file, allowMalformed: true),
        isNot(contains('demo-member-token')),
      );
      // Removing it leaves the member as it was.
      expect(
        sealed.keys
            .withMemberToken('web-api-1', null)
            .member('web-api-1')!
            .token,
        isNull,
      );
    });

    test('a pointer to the new place is sealed to the members and the '
        'approvers, holds no vault and no member token, and is signed with '
        'its target', () async {
      final token = await TomSecretsGroupMemberToken.seal(
        const TomSecretsServerToken(token: 'demo-member-token'),
        slotKey: slots[0].publicKey,
        set: DateTime.utc(2026, 12, 22),
      );
      final first = await tomSecretsSealGroupKeys(
        three.withMemberToken('web-api-0', token),
        writer: 'mbp',
        signer: approver,
        written: DateTime.utc(2026, 12, 22, 10),
      );
      const target = 'file:/demo/new/hosts/groups/web-api.tsmx';
      final pointer = await tomSecretsSealGroupKeys(
        first.keys.pointerTo(target),
        writer: 'mbp',
        signer: approver,
        written: DateTime.utc(2026, 12, 22, 11),
      );
      for (final slot in [...slots, approverSlot]) {
        final keys = await open(pointer.file, slot);
        expect(keys.moved, target);
        expect(keys.vaults, isEmpty);
        expect(keys.activeMembers, hasLength(3));
        expect(keys.member('web-api-0')!.token, isNull);
      }
      // The target is signed: changing it breaks the signature.
      final plain =
          jsonDecode(
                utf8.decode(
                  await tomSecretsOuterDecrypt(
                    pointer.file,
                    path: tomSecretsGroupKeysPath('web-api'),
                    keys: const [],
                    slotSecrets: [slots[0]],
                  ),
                ),
              )
              as Map<String, Object?>;
      expect(plain['moved'], target);
      final forged = await tomSecretsOuterEncryptDevices(
        Uint8List.fromList(
          utf8.encode(jsonEncode({...plain, 'moved': 'file:/elsewhere'})),
        ),
        path: tomSecretsGroupKeysPath('web-api'),
        recovery: slots[0].publicKey,
        devices: const [],
      );
      await expectLater(
        open(forged, slots[0]),
        throwsA(
          isA<TomSecretsHostKeysException>().having(
            (e) => e.reason,
            'reason',
            'unsigned',
          ),
        ),
      );
    });

    test('the grants store takes the group\'s grants and a member\'s', () {
      final store = TomSecretsHostKeysGrants(three);
      final grant = {
        'id': 'g1',
        'host': 'group:web-api',
        'subject': 'exe:/srv/api',
        'secret': 'api:/token',
        'decision': 'always',
        'created': '2026-12-22T10:00:00Z',
        'pin': 'hash',
        'approver': 'k',
      };
      store.write('group:web-api', TomSecretsSignedKind.grant, grant);
      store.write('web-api-2', TomSecretsSignedKind.grant, {
        ...grant,
        'id': 'g2',
        'host': 'web-api-2',
      });
      expect(store.keys.grants, hasLength(2));
      expect(
        () => store.write('other-host', TomSecretsSignedKind.grant, grant),
        throwsArgumentError,
      );
    });

    test(
      'the format its writers write is the lowest every active member '
      'reads (members[].versions.state.groupKeys, 1 for none); a file in a '
      'newer format than the reader knows is refused (state_version)',
      () async {
        // Every member reporting nothing: format 1.
        expect(three.writeStateVersion, 1);
        expect(three.writeStateVersionReading(2), 1);
        // A rolling update to a version reading format 2: the writer writes 1
        // until every active member reports 2.
        var content = three;
        for (var i = 0; i < 3; i++) {
          final m = content.member('web-api-$i')!;
          content = content.withMember(
            m.withVersions({
              'service': i < 2 ? '0.100.0' : '0.99.1',
              'protocol': 1,
              'state': {
                'container': 1,
                'hostKeys': 1,
                'groupKeys': i < 2 ? 2 : 1,
              },
            }),
          );
        }
        expect(content.writeStateVersionReading(2), 1);
        // An enrollment from before (`state` one integer for all).
        final old = content.member('web-api-2')!;
        content = content.withMember(
          old.withVersions({'service': '0.99.0', 'protocol': 1, 'state': 1}),
        );
        expect(content.writeStateVersionReading(2), 1);
        content = content.withMember(
          old.withVersions({
            'service': '0.100.0',
            'protocol': 1,
            'state': {'container': 1, 'hostKeys': 1, 'groupKeys': 2},
          }),
        );
        expect(content.writeStateVersionReading(2), 2);
        // A removed member does not hold the format back.
        expect(
          content
              .withMember(old.withVersions(const {'state': 1}))
              .withMemberState('web-api-2', 'removed')
              .writeStateVersionReading(2),
          2,
        );
        // Written in this version's format, every member opens it.
        final now = await tomSecretsSealGroupKeys(
          content,
          writer: 'mbp',
          signer: approver,
          written: DateTime.utc(2026, 12, 25),
        );
        expect((await open(now.file, slots[0])).members, hasLength(3));
        // A newer writer's format: refused, never read as this one.
        final newer = await tomSecretsSealGroupKeys(
          content,
          writer: 'mbp',
          signer: approver,
          written: DateTime.utc(2026, 12, 25),
          stateVersion: tomSecretsGroupKeysStateVersion + 1,
        );
        await expectLater(
          open(newer.file, slots[0]),
          throwsA(
            isA<TomSecretsHostKeysException>().having(
              (e) => e.reason,
              'reason',
              'state_version',
            ),
          ),
        );
      },
    );
  });

  test('the approvers\' records: groups and tokens\' proof keys', () {
    final file = DemoVault().file;
    final groups = TomSecretsServerGroups(file);
    groups.put(
      TomSecretsServerGroup(
        group: 'web-api',
        control: 'github:demo/ctl',
        layout: TomSecretsServerLayout.perType,
        created: DateTime.utc(2026, 12, 22),
        createdBy: 'mbp',
      ),
    );
    expect(groups.of('web-api')!.control, 'github:demo/ctl');
    expect(groups.list(), hasLength(1));
    expect(groups.of('web-api')!.store, isNull);
    // [D] The tsm server whose client admins take its requests.
    groups.put(
      TomSecretsServerGroup(
        group: 'batch',
        readOnly: false,
        store: (
          server: Uri.parse('https://tsm.example'),
          identity: Uint8List.fromList(List.filled(64, 5)),
          client: 'acme',
          realm: 'main',
        ),
        created: DateTime.utc(2026, 12, 22),
        createdBy: 'mbp',
      ),
    );
    final batch = groups.of('batch')!;
    expect(batch.readOnly, isFalse);
    expect(batch.store?.server, Uri.parse('https://tsm.example'));
    expect(batch.store?.identity, List.filled(64, 5));
    expect(batch.store?.realm, 'main');
    expect(groups.remove('batch'), isTrue);
    // [D] A move of its control location in progress.
    groups.put(
      groups
          .of('web-api')!
          .copyWith(
            control: 'github:demo/ctl2',
            movedFrom: 'github:demo/ctl/hosts/groups/web-api.tsmx',
            followed: ['web-api-0'],
          ),
    );
    final moving = groups.of('web-api')!;
    expect(moving.control, 'github:demo/ctl2');
    expect(moving.movedFrom, 'github:demo/ctl/hosts/groups/web-api.tsmx');
    expect(moving.followed, ['web-api-0']);
    expect(moving.layout, TomSecretsServerLayout.perType);
    groups.put(moving.copyWith(movedFrom: null, followed: const []));
    expect(groups.of('web-api')!.movedFrom, isNull);
    expect(groups.of('web-api')!.followed, isEmpty);
    final tokens = TomSecretsEnrollTokenKeys(file);
    tokens.put(
      'y77tjflv753tzhze',
      group: 'web-api',
      proofKey: List.filled(32, 9),
      expires: DateTime.utc(2026, 12, 22, 12),
    );
    expect(tokens.of('y77tjflv753tzhze')!.proofKey, List.filled(32, 9));
    expect(tokens.prune(DateTime.utc(2026, 12, 22, 11)), 0);
    expect(tokens.prune(DateTime.utc(2026, 12, 22, 12)), 1);
    expect(tokens.list(), isEmpty);
    expect(groups.remove('web-api'), isTrue);
    expect(groups.list(), isEmpty);
  });
  test('the pins of the group\'s grants: one per grant, the newer write '
      'winning in a merge, a removal kept; the store writes them only into '
      'a group\'s file', () {
    const a =
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    const b =
        'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
    final t1 = DateTime.utc(2026, 12, 25, 10);
    final t2 = t1.add(const Duration(minutes: 5));
    final group = TomSecretsHostKeys.group('web-api');
    final first = group.withPin('g-1', a, by: 'mbp', at: t1);
    expect(first.pinOf('g-1'), a);
    expect(first.pinOf('g-2'), isNull);
    final second = first.withPin('g-1', '$a folder:$b', by: 'bomber', at: t2);
    expect(second.pins.where((p) => p['grant'] == 'g-1'), hasLength(1));
    // Either order: the newer write wins.
    expect(tomSecretsMergeHostKeys(first, second).pinOf('g-1'), '$a folder:$b');
    expect(tomSecretsMergeHostKeys(second, first).pinOf('g-1'), '$a folder:$b');
    // A removal is a write: a merge with the older pin keeps it removed.
    final removed = second.withPin(
      'g-1',
      null,
      by: 'mbp',
      at: t2.add(const Duration(minutes: 1)),
    );
    expect(removed.pinOf('g-1'), isNull);
    expect(tomSecretsMergeHostKeys(removed, first).pinOf('g-1'), isNull);
    // A signer's entry (no grant) is kept as it is.
    final signer = TomSecretsHostKeys(
      host: tomSecretsGroupHost('web-api'),
      pins: const [
        {'signer': 'macos-dr:anchor apple generic'},
      ],
    );
    expect(
      tomSecretsMergeHostKeys(signer, first).pins,
      containsAll([
        {'signer': 'macos-dr:anchor apple generic'},
      ]),
    );
    // The grant store: a pin into a group's file, never a server's own.
    final store = TomSecretsHostKeysGrants(group)
      ..setPin('g-3', b, by: 'mbp', at: t1);
    expect(store.changed, isTrue);
    expect(store.keys.pinOf('g-3'), b);
    final same = TomSecretsHostKeysGrants(store.keys)
      ..setPin('g-3', b, by: 'bomber', at: t2);
    expect(same.changed, isFalse, reason: 'the same state is no write');
    expect(
      () => TomSecretsHostKeysGrants(
        TomSecretsHostKeys(host: 'srv'),
      ).setPin('g-1', a, by: 'mbp', at: t1),
      throwsStateError,
    );
    expect(tomSecretsGroupPinPattern.hasMatch('$a folder:$b'), isTrue);
    expect(tomSecretsGroupPinPattern.hasMatch('A$a'), isFalse);
  });
}
