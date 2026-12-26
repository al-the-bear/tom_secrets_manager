// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A realm's uid (protocol.md 6.15): written into a new primary's meta
/// (`tsm.realm`), never changed or dropped by a merge, recorded once in a
/// device's trust material, handed to a paired device with the giver's
/// keys and to an enrolling machine with its bundle; the realm-bound
/// objects core signs are bound to it.
library;

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'support/vaults.dart';

Future<(KdbxFile, KdbxFile, KdbxFile)> _copies(KdbxFile original) async {
  final bytes = await original.save();
  Future<KdbxFile> open() => KdbxFormat().read(bytes, demoCredentials);
  return (await open(), await open(), await open());
}

void main() {
  test('a new primary gets a uid once; a legacy primary has none', () {
    final primary = DemoVault().file;
    expect(tomSecretsRealmUidOf(primary), isNull);
    final uid = tomSecretsGiveRealmUid(primary);
    expect(uid, matches(tomSecretsRealmUidPattern));
    expect(tomSecretsRealmUidOf(primary), uid);
    expect(() => tomSecretsGiveRealmUid(primary), throwsStateError);
    final odd = DemoVault().file;
    odd.body.meta.customData[tomSecretsRealmUidKey] = 'Not A Uid';
    expect(tomSecretsRealmUidOf(odd), isNull);
  });

  test('a merge never drops or changes the uid', () async {
    final original = DemoVault().file;
    final uid = tomSecretsGiveRealmUid(original);
    // Ours lost it (a copy written without it): theirs restores it.
    var (base, ours, theirs) = await _copies(original);
    ours.body.meta.customData.remove(tomSecretsRealmUidKey);
    tomSecretsMergeVaults(base: base, ours: ours, theirs: theirs);
    expect(tomSecretsRealmUidOf(ours), uid);
    // Theirs dropped it: ours keeps it.
    (base, ours, theirs) = await _copies(original);
    theirs.body.meta.customData.remove(tomSecretsRealmUidKey);
    tomSecretsMergeVaults(base: base, ours: ours, theirs: theirs);
    expect(tomSecretsRealmUidOf(ours), uid);
    // Theirs names another: ours stays.
    (base, ours, theirs) = await _copies(original);
    theirs.body.meta.customData[tomSecretsRealmUidKey] =
        tomSecretsNewRealmUid();
    tomSecretsMergeVaults(base: base, ours: ours, theirs: theirs);
    expect(tomSecretsRealmUidOf(ours), uid);
  });

  test('trust material records the uid once and keeps it', () {
    final trust = TomSecretsTrust.create('mbp');
    expect(trust.realm, isNull);
    expect(trust.recordRealm(null), isFalse);
    final uid = tomSecretsNewRealmUid();
    expect(trust.recordRealm(uid), isTrue);
    expect(trust.recordRealm(uid), isFalse);
    expect(() => trust.recordRealm(tomSecretsNewRealmUid()), throwsStateError);
    expect(TomSecretsTrust.fromJson(trust.toJson()).realm, uid);
    // A legacy realm known to others stays one.
    final legacy = TomSecretsTrust.create('mbp');
    expect(legacy.recordRealm(uid, legacyKnown: true), isFalse);
    expect(legacy.realm, isNull);
  });

  test('the giver\'s realm travels with its pairing keys and with an '
      'enrollment bundle; anything that is no uid is dropped', () async {
    final trust = TomSecretsTrust.create('mbp');
    final uid = tomSecretsNewRealmUid();
    final keys = TomSecretsPairingPeerKeys(
      linkKey: (await trust.linkKey()).publicKey,
      realm: uid,
    );
    expect(TomSecretsPairingPeerKeys.fromJson(keys.toJson()).realm, uid);
    expect(
      TomSecretsPairingPeerKeys.fromJson({
        ...keys.toJson(),
        'realm': 'NOPE',
      }).realm,
      isNull,
    );
    final bundle = TomSecretsEnrollmentBundle(
      group: 'web',
      keyFile: 'github:acme/control/${tomSecretsGroupKeysPath('web')}',
      approvers: [
        (
          device: 'mbp',
          approverKey: (await trust.approverKey()).publicKey,
          slotKey: (await trust.slotKey()).publicKey,
        ),
      ],
      realmUid: uid,
    );
    expect(TomSecretsEnrollmentBundle.fromJson(bundle.toJson()).realmUid, uid);
    expect(
      () => TomSecretsEnrollmentBundle.fromJson({
        ...bundle.toJson(),
        'realmUid': 'bad',
      }),
      throwsA(isA<TomSecretsEnrollmentException>()),
    );
  });

  test('core\'s realm-bound objects verify only in their realm', () async {
    final trust = TomSecretsTrust.create('mbp');
    final key = await trust.approverKey();
    final a = tomSecretsNewRealmUid();
    final b = tomSecretsNewRealmUid();
    final head = await tomSecretsSignAuditHead(
      host: 'mbp',
      seq: 3,
      hash: 'h' * 64,
      time: DateTime.utc(2026, 12, 26),
      key: key,
      realm: a,
    );
    Future<bool> ok(String? realm) async =>
        await tomSecretsVerifyAuditHead(
          head,
          host: 'mbp',
          key: key.publicKey,
          realm: realm,
        ) !=
        null;
    expect(await ok(a), isTrue);
    expect(await ok(b), isFalse);
    expect(await ok(null), isFalse);
    final profile = await tomSecretsSignSecurityProfile(
      device: 'bigbeast',
      profile: TomSecretsSecurityProfile.devServer,
      approver: 'mbp',
      key: key,
      set: DateTime.utc(2026, 12, 26),
      realm: a,
    );
    Future<bool> profileOk(String? realm) async =>
        await tomSecretsVerifySecurityProfile(
          'bigbeast',
          [profile],
          (_) => key.publicKey,
          realm: realm,
        ) !=
        null;
    expect(await profileOk(a), isTrue);
    expect(await profileOk(b), isFalse);
    // A key-change statement made in a realm.
    final old = key.publicKey;
    final statement = await trust.rotateApproverKey(realm: a);
    expect(
      await tomSecretsAcceptKeyChange(statement, old, realm: a),
      isNotNull,
    );
    expect(await tomSecretsAcceptKeyChange(statement, old, realm: b), isNull);
  });
}
