// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

// Who sent a share (part-sharing): a share names its sender by a member id
// anyone can copy, so the sender line is believed only when the share is
// signed by the member signing key the recipient's record of that member
// names (`tsm.share` v2). A forgery naming a member, unsigned or signed by
// another key, a share whose signature was tampered with, a share passed
// on to someone it was not written to, a member received from an older key
// file; the member key file that carries the signing key and the
// fingerprint covering both; a member's record taking it later. Demo keys
// only.

import 'dart:convert';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'support/vaults.dart';

void main() {
  late TomSecretsMemberKey alice;
  late TomSecretsMemberKey bob;
  late TomSecretsMemberKey carol;
  late TomSecretsMemberKey mallory;
  late TomSecretsApproverKey aliceSigning;
  late TomSecretsApproverKey mallorySigning;
  setUpAll(() async {
    alice = await TomSecretsMemberKey.generate();
    bob = await TomSecretsMemberKey.generate();
    carol = await TomSecretsMemberKey.generate();
    mallory = await TomSecretsMemberKey.generate();
    aliceSigning = await tomSecretsMemberSigningKey(alice);
    mallorySigning = await tomSecretsMemberSigningKey(mallory);
  });
  tearDownAll(() {
    for (final k in [alice, bob, carol, mallory]) {
      k.dispose();
    }
  });

  TomSecretsShare shareFrom(
    TomSecretsMemberKey sender, {
    String name = 'Alice',
  }) => TomSecretsShare(
    created: DateTime.utc(2026, 12, 5),
    from: (name: name, fingerprint: sender.recipient.fingerprint),
    entries: const [
      TomSecretsSharedEntry(
        fields: {
          'Title': (value: 'Bank', protected: false),
          'URL': (value: 'https://bank.example', protected: false),
          'Password': (value: 'demo-pw', protected: true),
        },
      ),
    ],
  );

  /// Bob's directory: Alice, with her signing key on record when
  /// [withSigningKey], and Carol.
  Future<List<TomSecretsMember>> bobsMembers({
    bool withSigningKey = true,
  }) async {
    final file = newTestVault(demoCredentials, 'bob');
    await tomSecretsAddMember(
      file,
      name: 'Alice',
      recipient: alice.recipient,
      signingKey: withSigningKey
          ? tomSecretsSigningKeyId(aliceSigning.publicKey)
          : null,
    );
    await tomSecretsAddMember(file, name: 'Carol', recipient: carol.recipient);
    return tomSecretsMembers(file);
  }

  Future<TomSecretsShare> readAsBob(Uint8List file) =>
      tomSecretsReadShare(file, [TomSecretsAgeHybridIdentity(bob)]);

  TomSecretsShareTrust trustOf(
    TomSecretsShare share,
    List<TomSecretsMember> members, {
    TomSecretsMemberKey? me,
  }) => tomSecretsShareTrust(
    share,
    members: members,
    ownIds: {(me ?? bob).recipient.fingerprint},
  ).trust;

  test('a forgery: Mallory names Alice in an unsigned share to Bob; the '
      'sender line is a claim, never a verified member', () async {
    final forged = await tomSecretsWriteShare(
      shareFrom(alice),
      recipients: [bob.recipient],
    );
    final read = await readAsBob(forged);
    expect(read.from?.fingerprint, alice.recipient.fingerprint);
    expect(read.signature, isNull);
    expect(trustOf(read, await bobsMembers()), TomSecretsShareTrust.unsigned);
    expect(tomSecretsShareRefused(TomSecretsShareTrust.unsigned), isFalse);
  });

  test(
    'a forgery signed with Mallory\'s own key, naming Alice: refused',
    () async {
      final forged = await tomSecretsWriteShare(
        shareFrom(alice),
        recipients: [bob.recipient],
        signer: mallorySigning,
      );
      final read = await readAsBob(forged);
      expect(
        read.signature?.valid,
        isTrue,
        reason: 'a valid signature, by Mallory',
      );
      final trust = trustOf(read, await bobsMembers());
      expect(trust, TomSecretsShareTrust.wrongSigningKey);
      expect(tomSecretsShareRefused(trust), isTrue);
    },
  );

  test('Alice signs a share to Bob: verified, with Alice\'s record', () async {
    final file = await tomSecretsWriteShare(
      shareFrom(alice),
      recipients: [bob.recipient],
      signer: aliceSigning,
    );
    final read = await readAsBob(file);
    expect(read.to, [bob.recipient.fingerprint]);
    final result = tomSecretsShareTrust(
      read,
      members: await bobsMembers(),
      ownIds: {bob.recipient.fingerprint},
    );
    expect(result.trust, TomSecretsShareTrust.verified);
    expect(result.member?.name, 'Alice');
    expect(read.entries.single.title, 'Bank');
  });

  test(
    'a signed share whose body was changed: its signature fails, refused',
    () async {
      final signed = await shareFrom(alice).encode(signer: aliceSigning);
      final document = (jsonDecode(utf8.decode(signed)) as Map)
          .cast<String, Object?>();
      final body = (jsonDecode(document['body']! as String) as Map)
          .cast<String, Object?>();
      ((body['entries']! as List).first as Map)['fields'] = {
        'Title': {'value': 'Bank'},
        'URL': {'value': 'https://attacker.example'},
      };
      document['body'] = jsonEncode(body);
      final tampered = await TomSecretsShare.decode(
        utf8.encode(jsonEncode(document)),
      );
      expect(tampered.signature?.valid, isFalse);
      expect(
        trustOf(tampered, await bobsMembers()),
        TomSecretsShareTrust.badSignature,
      );
    },
  );

  test(
    'Alice\'s share to Carol, passed on to Bob by Carol: forwarded',
    () async {
      final toCarol = await tomSecretsWriteShare(
        shareFrom(alice),
        recipients: [carol.recipient],
        signer: aliceSigning,
      );
      final atCarol = await tomSecretsReadShare(toCarol, [
        TomSecretsAgeHybridIdentity(carol),
      ]);
      // Carol encrypts the same signed document to Bob.
      final signed = await TomSecretsShare(
        entries: atCarol.entries,
        created: atCarol.created,
        from: atCarol.from,
        to: atCarol.to,
      ).encode(signer: aliceSigning);
      final passedOn = await tomSecretsAgeEncrypt(signed, [bob.recipient]);
      final read = await readAsBob(passedOn);
      expect(
        trustOf(read, await bobsMembers()),
        TomSecretsShareTrust.forwarded,
      );
    },
  );

  test(
    'under a passphrase there are no recipients to check: verified',
    () async {
      final file = await tomSecretsWriteShare(
        shareFrom(alice),
        passphrase: 'demo-passphrase',
        workFactor: 10,
        signer: aliceSigning,
      );
      final read = await tomSecretsReadShare(file, [
        TomSecretsAgePassphraseIdentity('demo-passphrase'),
      ]);
      expect(read.to, isEmpty);
      expect(trustOf(read, await bobsMembers()), TomSecretsShareTrust.verified);
    },
  );

  test(
    'Alice received from an older key file: her signed share cannot be '
    'checked; an unknown sender and an anonymous share are said so',
    () async {
      final file = await tomSecretsWriteShare(
        shareFrom(alice),
        recipients: [bob.recipient],
        signer: aliceSigning,
      );
      final read = await readAsBob(file);
      expect(
        trustOf(read, await bobsMembers(withSigningKey: false)),
        TomSecretsShareTrust.noSigningKeyOnRecord,
      );
      final stranger = await readAsBob(
        await tomSecretsWriteShare(
          shareFrom(mallory, name: 'Mallory'),
          recipients: [bob.recipient],
          signer: mallorySigning,
        ),
      );
      expect(
        trustOf(stranger, await bobsMembers()),
        TomSecretsShareTrust.unknownSender,
      );
      final anonymous = await readAsBob(
        await tomSecretsWriteShare(
          TomSecretsShare(
            created: DateTime.utc(2026, 12, 5),
            entries: shareFrom(alice).entries,
          ),
          recipients: [bob.recipient],
        ),
      );
      expect(
        trustOf(anonymous, await bobsMembers()),
        TomSecretsShareTrust.anonymous,
      );
    },
  );

  test('a version-1 share is still read, as unsigned', () async {
    final v1 = utf8.encode(
      jsonEncode({
        'format': 'tsm.share',
        'version': 1,
        'created': '2026-11-19T00:00:00Z',
        'from': {'name': 'Alice', 'fingerprint': alice.recipient.fingerprint},
        'entries': [
          {
            'fields': {
              'Title': {'value': 'Mail'},
            },
          },
        ],
      }),
    );
    final read = await TomSecretsShare.decode(v1);
    expect(read.signature, isNull);
    expect(read.to, isNull);
    expect(trustOf(read, await bobsMembers()), TomSecretsShareTrust.unsigned);
  });

  test('the member signing key: derived from the member key, the same each '
      'time, another for another member', () async {
    final again = await tomSecretsMemberSigningKey(alice);
    expect(
      tomSecretsSigningKeyId(again.publicKey),
      tomSecretsSigningKeyId(aliceSigning.publicKey),
    );
    expect(
      tomSecretsSigningKeyId(mallorySigning.publicKey),
      isNot(tomSecretsSigningKeyId(aliceSigning.publicKey)),
    );
    expect(tomSecretsSigningKeyId(aliceSigning.publicKey), hasLength(52));
  });

  test('the published member key carries the signing key; its fingerprint '
      'covers both; an older key file carries none', () {
    final id = tomSecretsSigningKeyId(aliceSigning.publicKey);
    final card = tomSecretsMemberCard(
      alice.recipient,
      name: 'Alice',
      signingKeyId: id,
    );
    final read = tomSecretsReadMemberCards(card).single;
    expect(read.recipient, alice.recipient);
    expect(read.name, 'Alice');
    expect(read.signingKey, id);
    final shown = tomSecretsShortFingerprint(
      tomSecretsMemberCardFingerprint(alice.recipient, id),
    );
    expect(card, contains('# fingerprint: $shown'));
    expect(shown, isNot(alice.recipient.shortFingerprint));
    // age itself still reads the file as a recipients file.
    expect(tomSecretsReadMemberKeys(card).single.recipient, alice.recipient);
    final older = tomSecretsMemberKeyFile(alice.recipient, name: 'Alice');
    expect(tomSecretsReadMemberCards(older).single.signingKey, isNull);
  });

  test(
    'a member received again with a signing key takes it, and is to be '
    'compared again; another signing key for the same key is refused',
    () async {
      final file = newTestVault(demoCredentials, 'bob');
      await tomSecretsAddMember(
        file,
        name: 'Alice',
        recipient: alice.recipient,
        checked: DateTime.utc(2026, 11, 20),
      );
      final before = tomSecretsMembers(file).single;
      expect(before.signingKey, isNull);
      expect(before.shortFingerprint, alice.recipient.shortFingerprint);
      final id = tomSecretsSigningKeyId(aliceSigning.publicKey);
      await tomSecretsAddMember(
        file,
        name: 'Alice',
        recipient: alice.recipient,
        signingKey: id,
      );
      final after = tomSecretsMembers(file).single;
      expect(after.signingKey, id);
      expect(
        after.checked,
        isNull,
        reason: 'the new fingerprint is compared anew',
      );
      expect(
        after.shortFingerprint,
        tomSecretsShortFingerprint(
          tomSecretsMemberCardFingerprint(alice.recipient, id),
        ),
      );
      await expectLater(
        tomSecretsAddMember(
          file,
          name: 'Alice',
          recipient: alice.recipient,
          signingKey: tomSecretsSigningKeyId(mallorySigning.publicKey),
        ),
        throwsA(
          isA<TomSecretsMemberKeyException>().having(
            (e) => e.message,
            'message',
            contains('another signing key'),
          ),
        ),
      );
    },
  );

  test(
    'the user\'s own signing key id is kept on the member-key entry',
    () async {
      final file = newTestVault(demoCredentials, 'alice');
      final entry = tomSecretsAddMemberKey(file, alice);
      expect(tomSecretsOwnSigningKeyOf(entry), isNull);
      final id = await tomSecretsRecordOwnSigningKey(entry, alice);
      expect(tomSecretsOwnSigningKeyOf(entry), id);
      expect(id, tomSecretsSigningKeyId(aliceSigning.publicKey));
    },
  );
}
