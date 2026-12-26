// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Fills across realms (protocol.md 5.5, 5.8, 6.15): the browser host's
/// `match` and `passkeys` name no realm, so every unlocked realm answers,
/// each candidate naming its realm and a further realm's entry id prefixed
/// `<realm>:`; the fill (`getMany` of that entry id) and `passkeyGet` go to
/// its realm; a locked realm is left out; a system vault of any realm never
/// fills. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 3))
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/raw_client.dart';
import 'support/setup.dart';

const _workPassword = 'work-demo-pw';
const _workTeamPassword = 'work-team-demo-pw';

KdbxEntry _login(
  KdbxFile file,
  String title,
  String url,
  String user,
  String password,
) {
  final root = file.body.rootGroup;
  final entry = KdbxEntry.create(file, root)
    ..setString(KdbxKeyCommon.TITLE, PlainValue(title))
    ..setString(KdbxKeyCommon.URL, PlainValue(url))
    ..setString(KdbxKeyCommon.USER_NAME, PlainValue(user))
    ..setString(KdbxKeyCommon.PASSWORD, ProtectedValue.fromString(password));
  root.addEntry(entry);
  return entry;
}

void main() {
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;
  final self = {tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!).exe};
  late Demo demo;
  late TomSecretsAdminClient admin;
  late TomSecretsService service;

  setUp(() async {
    demo = await Demo.create();
    // The default realm: the team vault's login of mail.example.com.
    final team = await KdbxFormat().read(
      File(demo.teamPath).readAsBytesSync(),
      tomSecretsVaultCredentials(password: teamPassword),
    );
    _login(team, 'Mail', 'https://mail.example.com', 'home-user', 'home-pw');
    File(demo.teamPath).writeAsBytesSync(await team.save());

    // The realm work: a team vault with its own login and passkey of the
    // site, a system primary with a login of it (never offered).
    final dir = Directory('${demo.dir}/work')..createSync();
    final workTeam = tomSecretsNewVault(
      Credentials(ProtectedValue.fromString(_workTeamPassword)),
      'team',
      argon2: testArgon2,
    );
    _login(
      workTeam,
      'Work mail',
      'https://mail.example.com',
      'work-user',
      'work-pw',
    );
    final key = await tomSecretsCreatePasskey(
      rpId: 'mail.example.com',
      userHandle: Uint8List.fromList(utf8.encode('work-user-handle')),
      userName: 'work-user',
      algorithms: const [-8],
    );
    tomSecretsKeepPasskey(workTeam, key.passkey);
    await File('${dir.path}/team.kdbx').writeAsBytes(await workTeam.save());
    final primary = tomSecretsNewVault(
      Credentials(ProtectedValue.fromString(_workPassword)),
      'primary',
      argon2: testArgon2,
    );
    TomSecretsMetadata(kind: TomSecretsVaultKind.system).writeTo(primary);
    _login(primary, 'Fleet mail', 'https://mail.example.com', 'fleet', 'f');
    tomSecretsGiveRealmUid(primary);
    TomSecretsPrimaryVaults(primary).put(
      TomSecretsVaultKeys(
        name: 'team',
        locator: 'file:${dir.path}/team.kdbx',
        password: _workTeamPassword,
      ),
    );
    final path = '${dir.path}/primary.kdbx';
    await File(path).writeAsBytes(await primary.save());
    demo.bootstrap = TomSecretsBootstrap(
      primary: demo.bootstrap.primary,
      dataDirectory: demo.bootstrap.dataDirectory,
      deviceKey: demo.bootstrap.deviceKey,
      realms: [TomSecretsRealmEntry(name: 'work', primary: 'file:$path')],
    );
  });

  Future<void> start() async {
    service = await demo.start(
      transport: transport,
      policy: const AllowAllPolicy(),
      browserHostExecutables: self,
      helperExecutables: const {},
      // The browser host as Firefox starts it for the product's extension.
      peerArgs: firefoxHostArgs,
    );
    admin = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(admin.close);
    await admin.unlock(primaryPassword);
  }

  Future<Map<String, Object?>> answer(
    RawClient raw,
    Map<String, Object?> request,
  ) async {
    raw.send(request);
    while (true) {
      final m = await raw.next();
      if (m['op'] != 'progress') return m;
    }
  }

  Future<RawClient> host() async {
    final raw = await RawClient.open(demo, transport);
    await raw.hello(service, features: const ['passkey', 'realms']);
    return raw;
  }

  test('match: every unlocked realm\'s logins, labelled; a locked realm left '
      'out; no system vault; the fill goes to the entry\'s realm', () async {
    await start();
    final raw = await host();
    // The work realm locked: the default realm's login alone.
    var found = await answer(raw, {
      'op': 'match',
      'id': 1,
      'url': 'https://mail.example.com/login',
    });
    expect(found['op'], 'matches');
    expect((found['candidates']! as List).map((c) => (c as Map)['userName']), [
      'home-user',
    ]);

    await admin.unlock(_workPassword, realm: 'work');
    found = await answer(raw, {
      'op': 'match',
      'id': 2,
      'url': 'https://mail.example.com/login',
    });
    final candidates = (found['candidates']! as List).cast<Map>();
    expect(
      {for (final c in candidates) c['userName']: c['realm']},
      {'home-user': 'default', 'work-user': 'work'},
    );
    expect(jsonEncode(found), isNot(contains('fleet')));
    final work = candidates.singleWhere((c) => c['realm'] == 'work');
    expect(work['entryId'], startsWith('work:team/~'));
    final home = candidates.singleWhere((c) => c['realm'] == 'default');
    expect(home['entryId'], startsWith('team/~'));

    // The fill: each entry's value from its own realm.
    final values = await answer(raw, {
      'op': 'getMany',
      'id': 3,
      'refs': [
        {'ref': work['entryId'], 'field': 'Password'},
        {'ref': home['entryId'], 'field': 'Password'},
      ],
    });
    expect(values['op'], 'values');
    final results = (values['results']! as List).cast<Map>();
    expect(results.map((r) => r['value']), ['work-pw', 'home-pw']);
    expect(results.first['entry'], containsPair('realm', 'work'));
  });

  test('passkeys across realms, labelled; passkeyGet of a further realm\'s '
      'passkey signs there', () async {
    await start();
    await admin.unlock(_workPassword, realm: 'work');
    final raw = await host();
    final listed = await answer(raw, {
      'op': 'passkeys',
      'id': 1,
      'url': 'https://mail.example.com/login',
      'rpId': 'mail.example.com',
    });
    expect(listed['op'], 'passkeyCandidates');
    final candidate = (listed['candidates']! as List).cast<Map>().single;
    expect(candidate['realm'], 'work');
    expect(candidate['entryId'], startsWith('work:team/~'));
    final hash = crypto.sha256.convert(utf8.encode('demo-client-data')).bytes;
    final signed = await answer(raw, {
      'op': 'passkeyGet',
      'id': 2,
      'url': 'https://mail.example.com/login',
      'rpId': 'mail.example.com',
      'entryId': candidate['entryId'],
      'clientDataHash': base64Url.encode(hash).replaceAll('=', ''),
    });
    expect(signed['op'], 'passkeyAssertion', reason: '$signed');
    expect(signed['userHandle'], isNotNull);
  });
}
