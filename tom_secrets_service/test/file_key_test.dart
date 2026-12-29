// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** File keys (protocol.md 5.5, 5.7, the feature `fileKeys`): a
/// helper's `match` and `propose` with `fileKey`, and `rekeyFile`, which
/// moves a file key on the entries the helper's grants cover and writes the
/// vault without a prompt. This test process plays the helper or the
/// browser host by its own executable. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:async';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/raw_client.dart';
import 'support/setup.dart';

final String _report = tomSecretsFileKey('demo report.docx bytes'.codeUnits);
final String _saved = tomSecretsFileKey('demo report.docx saved'.codeUnits);

/// Adds a login [title] naming [url] to [file]; [fields] beside it.
KdbxEntry _login(
  KdbxFile file,
  String title,
  String url, {
  Map<String, String> fields = const {},
  DateTime? used,
}) {
  final root = file.body.rootGroup;
  final entry = KdbxEntry.create(file, root)
    ..setString(KdbxKeyCommon.TITLE, PlainValue(title))
    ..setString(KdbxKeyCommon.URL, PlainValue(url))
    ..setString(
      KdbxKeyCommon.PASSWORD,
      ProtectedValue.fromString('$title-demo-pw'),
    );
  for (final MapEntry(:key, :value) in fields.entries) {
    entry.setString(KdbxKey(key), ProtectedValue.fromString(value));
  }
  if (used != null) entry.times.lastAccessTime.set(used);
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

  setUp(() async {
    demo = await Demo.create();
    final team = await KdbxFormat().read(
      File(demo.teamPath).readAsBytesSync(),
      tomSecretsVaultCredentials(password: teamPassword),
    );
    _login(
      team,
      'report.docx',
      _report,
      fields: {tomSecretsOfficeModifyPasswordField: 'demo-modify-pw'},
      used: DateTime.utc(2026, 6, 1),
    );
    _login(team, 'report copy', _report, used: DateTime.utc(2026, 1, 1));
    _login(team, 'Web', 'https://example.com');
    File(demo.teamPath).writeAsBytesSync(await team.save());
    final primary = await KdbxFormat().read(
      File(demo.primaryPath).readAsBytesSync(),
      tomSecretsVaultCredentials(password: primaryPassword),
    );
    TomSecretsMetadata(kind: TomSecretsVaultKind.system).writeTo(primary);
    _login(primary, 'System copy', _report);
    File(demo.primaryPath).writeAsBytesSync(await primary.save());
  });

  Future<TomSecretsService> start({
    Set<String>? browserHosts,
    Set<String>? helpers,
    TomSecretsAccessPolicy? policy = const AllowAllPolicy(),
  }) async {
    final service = await demo.start(
      transport: transport,
      policy: policy,
      browserHostExecutables: browserHosts ?? const {},
      helperExecutables: helpers ?? const {},
      peerArgs: browserHosts == null || browserHosts.isEmpty
          ? null
          : firefoxHostArgs,
    );
    admin = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(admin.close);
    await admin.unlock(primaryPassword);
    await admin.request('subscribe');
    return service;
  }

  String uuidOf(TomSecretsService service, String store, String title) =>
      service.vaults.resolver!.stores
          .firstWhere((s) => s.name == store)
          .entries
          .firstWhere((e) => e.entry.label == title)
          .uuid;

  /// Grants this process as the helper: [grants] `{secret, decision}`.
  Future<void> grant(List<Map<String, String>> grants) async {
    final me = tomSecretsIdentityOf(tomSecretsProcessInfo(pid)!);
    final subject = me.kind == 'script'
        ? 'script ${me.interpreter} ${me.script}'
        : 'exe ${me.exe}';
    for (final g in grants) {
      await admin.request('grants.add', {
        'grant': {'host': 'demo-host', 'subject': subject, 'pin': 'off', ...g},
      });
    }
  }

  /// The answer of [request], progress frames skipped.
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

  test('welcome offers fileKeys; a helper\'s match with fileKey answers the '
      'logins naming the file, never a web login; audited', () async {
    final service = await start(helpers: self);
    final raw = await RawClient.open(demo, transport);
    final welcome = await raw.hello(service);
    expect(welcome['features'], contains('fileKeys'));
    final matched = await raw.ask({'op': 'match', 'id': 1, 'fileKey': _report});
    expect(matched['op'], 'matches');
    final candidates = (matched['candidates']! as List).cast<Map>();
    expect([
      for (final c in candidates) c['title'],
    ], unorderedEquals(['report.docx', 'report copy', 'System copy']));
    expect(candidates.every((c) => c['matchedUrl'] == _report), isTrue);
    expect(candidates.any((c) => c.containsKey('password')), isFalse);
    // A web page never matches a file key.
    final web = await raw.ask({
      'op': 'match',
      'id': 2,
      'url': 'https://example.com/',
    });
    expect([for (final c in web['candidates']! as List) c['title']], ['Web']);
    final now = DateTime.now().toUtc();
    final audit = await admin.request('audit.query', {
      'from': now.subtract(const Duration(hours: 1)).toIso8601String(),
      'to': now.add(const Duration(hours: 1)).toIso8601String(),
    });
    final records = (audit['records']! as List).cast<Map>();
    expect(
      records.any((r) => (r['refs']! as List).contains('match file')),
      isTrue,
    );
  });

  test('fileKey is for the helpers; url and fileKey together, or a bad key, '
      'are malformed', () async {
    final service = await start(browserHosts: self);
    final raw = await RawClient.open(demo, transport);
    await raw.hello(service);
    for (final (id, op) in [(1, 'match'), (2, 'propose'), (3, 'rekeyFile')]) {
      final denied = await raw.ask({
        'op': op,
        'id': id,
        if (op == 'rekeyFile') ...{
          'fromKey': _report,
          'toKey': _saved,
        } else ...{
          'fileKey': _report,
          'title': 'report.docx',
          'password': 'x',
        },
      });
      expect(denied['kind'], 'denied', reason: op);
      expect((denied['details']! as Map)['reason'], 'not_allowed_op');
    }
    await service.stop();

    final helper = await start(helpers: self);
    final raw2 = await RawClient.open(demo, transport);
    await raw2.hello(helper);
    final both = await raw2.ask({
      'op': 'match',
      'id': 1,
      'url': 'https://example.com',
      'fileKey': _report,
    });
    expect(both['kind'], 'malformed');
    final upper = await raw2.ask({
      'op': 'match',
      'id': 2,
      'fileKey': _report.toUpperCase(),
    });
    expect(upper['kind'], 'malformed');
    final rekeyBad = await raw2.ask({
      'op': 'rekeyFile',
      'id': 3,
      'fromKey': _report,
      'toKey': 'https://example.com',
    });
    expect(rekeyBad['kind'], 'malformed');
  });

  test('pick without a grant asks the approvers with the file key; always '
      'writes a grant, the next pick answers it', () async {
    final service = await start(helpers: self, policy: null);
    final raw = await RawClient.open(demo, transport);
    await raw.hello(service);
    final needed = admin.events.firstWhere((e) => e['op'] == 'approval_needed');
    final matched = answer(raw, {
      'op': 'match',
      'id': 1,
      'fileKey': _report,
      'pick': true,
    });
    final event = await needed;
    expect(event['url'], _report);
    final pick = (event['pick']! as List).cast<Map>();
    final chosen = pick.firstWhere((p) => p['title'] == 'report.docx');
    await admin.request('approve', {
      'approvalId': event['approvalId'],
      'decision': 'always',
      'secret': 'ref',
      'pick': chosen['entryId'],
    });
    final first = await matched;
    expect(
      [for (final c in first['candidates']! as List) c['entryId']],
      [chosen['entryId']],
    );
    final again = await answer(raw, {
      'op': 'match',
      'id': 2,
      'fileKey': _report,
      'pick': true,
    });
    expect(
      [for (final c in again['candidates']! as List) c['title']],
      ['report.docx'],
    );
    final modify = await answer(raw, {
      'op': 'get',
      'id': 3,
      'ref': chosen['entryId'],
      'field': tomSecretsOfficeModifyPasswordField,
    });
    expect(modify['value'], 'demo-modify-pw');
  });

  test(
    'propose with fileKey: a known password (to open, or to modify) is '
    'known; a new one reaches the app with fileKey, title and toModify',
    () async {
      final service = await start(helpers: self);
      final events = <Map<String, Object?>>[];
      final sub = admin.events.listen((e) {
        if (e['op'] == 'proposal') events.add(e);
      });
      final raw = await RawClient.open(demo, transport);
      await raw.hello(service);
      final known = await raw.ask({
        'op': 'propose',
        'id': 1,
        'fileKey': _report,
        'title': 'report.docx',
        'password': 'report.docx-demo-pw',
      });
      expect(known, {'op': 'accepted', 'id': 1, 'known': true});
      final knownModify = await raw.ask({
        'op': 'propose',
        'id': 2,
        'fileKey': _report,
        'title': 'report.docx',
        'password': 'demo-modify-pw',
        'toModify': true,
      });
      expect(knownModify['known'], isTrue);
      final proposal = admin.events.firstWhere((e) => e['op'] == 'proposal');
      final fresh = await raw.ask({
        'op': 'propose',
        'id': 3,
        'fileKey': _saved,
        'title': 'report.docx',
        'password': 'demo-new-pw',
        'toModify': true,
      });
      expect(fresh, {'op': 'accepted', 'id': 3});
      final event = await proposal;
      expect(event['fileKey'], _saved);
      expect(event['title'], 'report.docx');
      expect(event['password'], 'demo-new-pw');
      expect(event['toModify'], isTrue);
      expect(event.containsKey('url'), isFalse);
      final noTitle = await raw.ask({
        'op': 'propose',
        'id': 4,
        'fileKey': _saved,
        'password': 'p',
      });
      expect(noTitle['kind'], 'malformed');
      await Future<void>.delayed(const Duration(milliseconds: 100));
      await sub.cancel();
      expect(events, hasLength(1));
    },
  );

  test('rekeyFile moves the key on the covered entries, writes the vault '
      'without a prompt, leaves an uncovered and a system vault\'s entry '
      'alone; audited', () async {
    final service = await start(helpers: self, policy: null);
    final copy = uuidOf(service, 'team', 'report copy');
    await grant([
      {'secret': 'store team', 'decision': 'allow'},
      {'secret': 'team/~$copy#Password', 'decision': 'never'},
      {'secret': 'store primary', 'decision': 'allow'},
    ]);
    var prompted = false;
    final sub = admin.events.listen((e) {
      if (e['op'] == 'approval_needed') prompted = true;
    });
    final client = await TomSecretsClient.connect(
      clientName: 'office-credential-tsm',
      environment: demo.clientEnvironment(),
    );
    addTearDown(client.close);
    expect(await client.rekeyFile(_report, _saved), 1);
    await sub.cancel();
    expect(prompted, isFalse);

    String? urlOf(String store, String title) => service.vaults.resolver!.stores
        .firstWhere((s) => s.name == store)
        .entries
        .firstWhere((e) => e.entry.label == title)
        .entry
        .getString(KdbxKeyCommon.URL)
        ?.getText();
    expect(urlOf('team', 'report.docx'), _saved);
    expect(urlOf('team', 'report copy'), _report);
    expect(urlOf('primary', 'System copy'), _report);
    // Written: the vault on disk holds the new key.
    final onDisk = await KdbxFormat().read(
      File(demo.teamPath).readAsBytesSync(),
      tomSecretsVaultCredentials(password: teamPassword),
    );
    expect(
      onDisk.body.rootGroup
          .getAllEntries()
          .firstWhere((e) => e.label == 'report.docx')
          .getString(KdbxKeyCommon.URL)
          ?.getText(),
      _saved,
    );
    // Nothing left to move.
    expect(await client.rekeyFile(_report, _saved), 0);
    final now = DateTime.now().toUtc();
    final audit = await admin.request('audit.query', {
      'from': now.subtract(const Duration(hours: 1)).toIso8601String(),
      'to': now.add(const Duration(hours: 1)).toIso8601String(),
    });
    final records = (audit['records']! as List).cast<Map>();
    final rekeyed = records.firstWhere(
      (r) => (r['refs']! as List).contains('rekeyFile 1'),
    );
    expect(rekeyed['outcome'], 'rekeyed');
    expect(rekeyed['entries'], [uuidOf(service, 'team', 'report.docx')]);
  });
}
