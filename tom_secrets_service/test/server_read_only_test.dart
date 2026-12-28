// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A read-only server (protocol.md 6.14): `mbp` approves for `srv`, a
/// service in server mode whose key file says it is read-only and names a
/// relay server (in memory here, with the mailbox; tom_secrets_relay runs
/// the same flow against the real server). srv writes nothing to any
/// repository: a save is refused `read_only`; a request that waits goes
/// over the approval link when mbp is connected, else into mbp's relay
/// mailbox (withdrawn once answered), else nowhere (`no_route`, its code
/// shown); the answer comes back through the key file. Its audit reaches
/// mbp by the link or the mailbox and is acknowledged in the key file;
/// with neither it stays on srv and arrives later. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 3))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/fine_grained_github.dart';
import 'support/setup.dart';

const _relay = 'tsm:https://relay.example';

/// A relay server's mailbox in memory: items by recipient (member id),
/// the instance token checked on a put.
final class MemoryMailbox {
  MemoryMailbox({this.token = 'demo-relay-token'});

  /// The instance token a put needs.
  final String token;

  /// When false, every put is refused (the relay not answering).
  bool up = true;

  /// The items, by recipient, then item id.
  final Map<String, Map<String, Uint8List>> items = {};

  /// How many items were put.
  int puts = 0;

  TomSecretsRelay client(String relay, String? token) =>
      _MailboxClient(this, relay, token);
}

final class _MailboxClient implements TomSecretsRelay {
  _MailboxClient(this.box, String relay, this.token)
    : id = TomSecretsRelayId.parse(relay);

  final MemoryMailbox box;
  final String? token;

  @override
  final TomSecretsRelayId id;

  @override
  Set<TomSecretsRelayService> get services => id.services;

  void _reachable() {
    if (!box.up) throw TomSecretsRelayException(id.text, 'not reachable');
  }

  @override
  Future<void> put(TomSecretsMailboxItem item) async {
    _reachable();
    if (token != box.token) {
      throw TomSecretsRelayException(id.text, 'no instance token');
    }
    box.puts++;
    (box.items[item.recipient] ??= {})[item.itemId] = Uint8List.fromList(
      item.bytes,
    );
  }

  @override
  Future<List<TomSecretsMailboxEntry>> list(TomSecretsMemberKey me) async {
    _reachable();
    return [
      for (final id in (box.items[me.recipient.fingerprint] ?? const {}).keys)
        TomSecretsMailboxEntry(itemId: id),
    ];
  }

  @override
  Future<Uint8List> fetch(TomSecretsMemberKey me, String itemId) async {
    _reachable();
    return box.items[me.recipient.fingerprint]![itemId]!;
  }

  @override
  Future<void> delete(TomSecretsMemberKey me, String itemId) async {
    _reachable();
    box.items[me.recipient.fingerprint]?.remove(itemId);
  }

  @override
  Future<TomSecretsPairingChannel> link(String linkId) =>
      throw UnimplementedError();
  @override
  Future<TomSecretsPairingChannel> host() => throw UnimplementedError();
  @override
  Future<TomSecretsPairingChannel> join(String nameplate) =>
      throw UnimplementedError();
}

void main() {
  late Demo demoA;
  late Demo demoB;
  late TomSecretsService mbp;
  late TomSecretsService srv;
  late TomSecretsAdminClient adminA;
  late TomSecretsAdminClient adminB;
  late MemoryMailbox mailbox;
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  Future<void> until(
    FutureOr<bool> Function() done,
    String what, {
    Duration within = const Duration(seconds: 60),
  }) async {
    final end = DateTime.now().add(within);
    while (DateTime.now().isBefore(end)) {
      if (await done()) return;
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    fail('not within $within: $what');
  }

  String keyFilePath() => '${demoA.dir}/${tomSecretsHostKeysPath('srv')}';

  /// [keyFilePath] with `/`, as [repository] names it.
  String keyFileEntry() => keyFilePath().replaceAll(r'\', '/');

  /// Every file of the repository folder (the primary's, where srv's key
  /// file is too) with its hash: what srv must never change.
  Map<String, String> repository() => {
    for (final f in Directory(demoA.dir).listSync(recursive: true))
      if (f is File &&
          !RegExp(r'[/\\](data|run)[/\\]').hasMatch(f.path) &&
          !f.path.endsWith('.tmp'))
        f.path.replaceAll(r'\', '/'): crypto.sha256
            .convert(f.readAsBytesSync())
            .toString(),
  };

  /// mbp and srv paired (with an approval link when [link]), srv in server
  /// mode; its key file written read-only, serving the team vault, with the
  /// relay when [relay].
  Future<void> pair({
    bool link = false,
    bool relay = true,
    FineGrainedGitHub? github,
  }) async {
    mailbox = MemoryMailbox();
    demoA = await Demo.create();
    demoB = await Demo.create();
    demoB.bootstrap = TomSecretsBootstrap(
      hostKeys: 'file:${keyFilePath()}',
      dataDirectory: '${demoB.dir}/data',
    );
    mbp = await demoA.start(
      transport: transport,
      host: 'mbp',
      keychain: TomInMemorySecretStore(),
      linkRelayFor: mailbox.client,
      waitingRefresh: const Duration(milliseconds: 300),
      githubClient: github?.client,
    );
    srv = await demoB.start(
      transport: transport,
      host: 'srv',
      policy: null,
      linkRelayFor: mailbox.client,
      waitingRefresh: const Duration(milliseconds: 300),
      waitingPublishDelay: const Duration(milliseconds: 100),
      githubClient: github?.client,
    );
    adminA = await TomSecretsAdminClient.connect(
      demoA.runtime(transport),
      demoA.adminKey,
    );
    addTearDown(adminA.close);
    adminB = await TomSecretsAdminClient.connect(
      demoB.runtime(transport),
      demoB.adminKey,
    );
    addTearDown(adminB.close);
    await adminA.unlock(primaryPassword);
    await adminB.request('unlock');
    var linkPort = 0;
    if (link) {
      final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      linkPort = probe.port;
      await probe.close();
      await srv.deviceContainer!.write(
        TomSecretsDeviceSettings(approvalLink: '127.0.0.1:$linkPort'),
      );
      await adminB.request('lock');
      await adminB.request('unlock');
    }
    final tokenKey = Uint8List(32)..[0] = 5;
    srv.trust.approvers.add(
      TomSecretsRecordedApprover(
        device: 'mbp',
        approverKey: (await mbp.trust.approverKey()).publicKey,
        linkKey: (await mbp.trust.linkKey()).publicKey,
        tokenKey: tokenKey,
      ),
    );
    await srv.writeTrust();
    mbp.trust.hosts.add(
      TomSecretsRecordedHost(
        host: 'srv',
        linkKey: (await srv.trust.linkKey()).publicKey,
        tokenKey: tokenKey,
        address: link ? '127.0.0.1:$linkPort' : null,
      ),
    );
    await mbp.writeTrust();
    final mbpApprover = (await mbp.trust.approverKey()).publicKey.toJson();
    final mbpSlot = (await mbp.trust.slotKey()).publicKey.toBase64();
    await adminA.request('lock');
    final primary = await KdbxFormat().read(
      File(demoA.primaryPath).readAsBytesSync(),
      Credentials(ProtectedValue.fromString(primaryPassword)),
    );
    final records = TomSecretsDeviceRecords(primary)
      ..put(
        TomSecretsDeviceRecord(
          device: 'mbp',
          paired: DateTime.utc(2026, 12),
          approverKey: mbpApprover,
          outerKey: mbpSlot,
        ),
      );
    records.put(
      TomSecretsDeviceRecord(
        device: 'srv',
        paired: DateTime.utc(2026, 12),
        approverKey: (await srv.trust.approverKey()).publicKey.toJson(),
        outerKey: (await srv.trust.slotKey()).publicKey.toBase64(),
        serverMode: true,
      ),
    );
    File(demoA.primaryPath).writeAsBytesSync(await primary.save());
    await adminA.unlock(primaryPassword);
    await adminA.request('relay.token.set', {
      'relay': _relay,
      'token': mailbox.token,
    });
    // A key file written from now on: read-only by default.
    await adminA.request('host.keys.set', {
      'host': 'srv',
      'vaults': ['team'],
      'relays': [if (relay) _relay],
    });
    await adminB.request('reload');
    if (link) {
      mbp.approverLinks!.refresh();
      await until(
        () => mbp.approverLinks!.connected.contains('srv'),
        'mbp opened the link to srv',
      );
    }
  }

  Future<TomSecretsClient> clientOnB() async {
    final c = await TomSecretsClient.connect(
      clientName: 'demo-client',
      environment: demoB.clientEnvironment(),
    );
    addTearDown(c.close);
    return c;
  }

  Future<List<Map<String, Object?>>> watched() async => [
    for (final r
        in (await adminA.request('approvals.watch', {
              'host': 'srv',
            }))['requests']!
            as List)
      (r as Map).cast<String, Object?>(),
  ];

  Map<String, Object?> waitingOnSrv() =>
      ((srv.approvals!.waitingEvents.single));

  test(
    'read-only through the relay mailbox: the save refused, the request '
    'put into mbp\'s mailbox and withdrawn, the grant through the key file, '
    'the audit acknowledged there; nothing written to the repository',
    () async {
      await pair();
      final report = await adminA.request('host.keys.get', {'host': 'srv'});
      expect(report['server'], containsPair('readOnly', true));
      expect(report['server'], containsPair('relays', [_relay]));
      expect(srv.readOnlyServer, isTrue);
      var status = await adminB.request('status');
      expect((status['control']! as Map)['readOnly'], isTrue);
      expect((status['control']! as Map)['routes'], ['relay']);
      final before = repository();

      // A save of a served vault: refused, nothing written.
      final team = await srv.vaults.opener.encode(
        srv.vaults.locatorOf('team')!,
        srv.vaults.openFiles['team']!,
      );
      await expectLater(
        srv.vaults.save('team', team),
        throwsA(
          isA<TomSecretsSaveException>()
              .having((e) => e.kind, 'kind', 'denied')
              .having((e) => e.reason, 'reason', 'read_only'),
        ),
      );

      // A request waits: into mbp's mailbox, read by the watch.
      final c = await clientOnB();
      final value = c.get('team/Api/Token');
      await until(() => mailbox.puts > 0, 'srv mailed the request');
      final requests = await watched();
      expect(requests, hasLength(1));
      final request = requests.single;
      expect(request['approvalCode'], isA<String>());
      final listed =
          (await adminB.request('approvals.list'))['approvals']! as List;
      expect((listed.single as Map)['route'], 'relay');
      await adminA.request('approvals.watch.answer', {
        'host': 'srv',
        'approvalId': request['approvalId'],
        'decision': 'always',
        'secret': 'ref',
      });
      expect(
        (await value.timeout(const Duration(seconds: 15))).text,
        'demo-api-token',
      );
      // Answered: withdrawn from the mailbox, and the watch lists nothing.
      await until(() async => (await watched()).isEmpty, 'withdrawn');

      // The audit by the mailbox, acknowledged in the key file.
      final shippedTo = srv.audit!.seq;
      await srv.auditNow();
      await mbp.readMailboxes();
      expect(
        (await mbp.auditHosts()).firstWhere((h) => h['host'] == 'srv')['seq'],
        greaterThanOrEqualTo(shippedTo),
      );
      await adminB.request('reload');
      expect(srv.audit!.acked, greaterThanOrEqualTo(shippedTo));
      expect(
        mailbox.items.values.every((m) => m.isEmpty),
        isTrue,
        reason: 'every item taken and deleted',
      );

      // Nothing srv did changed a file of the repository but the key file,
      // which only mbp writes.
      // mbp writes srv's device record from its audit (how it protects its
      // identity key, protocol.md 6.11) into the primary: an approver's
      // write. srv itself writes nothing.
      final primary = demoA.primaryPath.replaceAll(r'\', '/');
      final after = repository()
        ..remove(keyFileEntry())
        ..remove(primary);
      expect(after, before..remove(keyFileEntry())..remove(primary));
      expect(
        File('${demoA.dir}/${tomSecretsWaitingPath('srv')}').existsSync(),
        isFalse,
      );
      expect(
        Directory('${demoA.dir}/${tomSecretsAuditFolder('srv')}').existsSync(),
        isFalse,
      );
      status = await adminB.request('status');
      expect((status['control']! as Map)['routes'], ['relay']);
    },
  );

  test('no link and no relay: no_route with the code shown, answered with '
      'an approval token through the key file; the audit stays on srv and '
      'arrives once a relay is named', () async {
    await pair(relay: false);
    final status = await adminB.request('status');
    expect((status['control']! as Map)['routes'], ['no_route']);
    final c = await clientOnB();
    final value = c.get('team/Api/Token');
    await until(
      () =>
          srv.approvals!.waitingEvents.isNotEmpty &&
          srv.waitingRoute('${waitingOnSrv()['approvalId']}') == 'no_route',
      'no route',
    );
    final listed =
        (await adminB.request('approvals.list'))['approvals']! as List;
    final waiting = listed.single as Map;
    expect(waiting['route'], 'no_route');
    expect(waiting['approvalCode'], isA<String>());
    expect(mailbox.puts, 0);
    // The code typed on mbp (tsm approve-code): the grant into the key file.
    final issued = await adminA.request('approval.issue', {
      'host': 'srv',
      'code': waiting['approvalCode'],
      'decision': 'always',
      'secret': 'ref',
    });
    await adminB.request('approval.redeem', {'token': issued['token']});
    expect(
      (await value.timeout(const Duration(seconds: 15))).text,
      'demo-api-token',
    );
    // The audit waits on srv.
    await srv.auditNow();
    expect(mailbox.puts, 0);
    expect(srv.audit!.acked, 0);
    // A relay named: it arrives.
    await adminA.request('host.keys.set', {
      'host': 'srv',
      'relays': [_relay],
    });
    await adminB.request('reload');
    await srv.auditNow();
    expect(mailbox.puts, greaterThan(0));
    await mbp.readMailboxes();
    await adminB.request('reload');
    expect(srv.audit!.acked, greaterThan(0));
  });

  test('over the approval link: the prompt reaches mbp, nothing is mailed, '
      'the answer arrives', () async {
    await pair(link: true);
    expect(((await adminB.request('status'))['control']! as Map)['routes'], [
      'link',
      'relay',
    ]);
    await adminA.request('subscribe');
    final needed = adminA.events.firstWhere(
      (e) => e['op'] == 'approval_needed' && e['host'] == 'srv',
    );
    final c = await clientOnB();
    final value = c.get('team/Api/Token');
    final event = await needed.timeout(const Duration(seconds: 15));
    await adminA.request('approve', {
      'approvalId': event['approvalId'],
      'decision': 'always',
      'secret': 'ref',
    });
    expect(
      (await value.timeout(const Duration(seconds: 15))).text,
      'demo-api-token',
    );
    expect(mailbox.puts, 0, reason: 'the link carried it');
    // The audit over the link, acknowledged there.
    await srv.auditNow();
    await until(() => srv.audit!.acked > 0, 'acknowledged over the link');
    expect(mailbox.puts, 0);
  });

  test(
    'a server\'s link switched on after the pairing: told in its audit by '
    'the mailbox, mbp follows and opens it; switched off, it stops',
    () async {
      await pair();
      expect(mbp.trust.host('srv')!.address, isNull);
      final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final port = probe.port;
      await probe.close();
      await srv.deviceContainer!.write(
        TomSecretsDeviceSettings(approvalLink: '127.0.0.1:$port'),
      );
      await adminB.request('lock');
      await adminB.request('unlock');
      expect(srv.linkServer!.address, '127.0.0.1:$port');
      // Nothing written to the repository: the address travels in its audit.
      await srv.auditNow();
      await mbp.readMailboxes();
      await until(
        () => mbp.trust.host('srv')!.address == '127.0.0.1:$port',
        'mbp took the address from srv\'s audit',
      );
      await until(
        () => mbp.approverLinks!.connected.contains('srv'),
        'mbp opened the link to srv',
      );
      // Switched off: told the same way; mbp stops.
      await srv.deviceContainer!.write(const TomSecretsDeviceSettings());
      await adminB.request('lock');
      await adminB.request('unlock');
      await srv.auditNow();
      await mbp.readMailboxes();
      await until(
        () => mbp.trust.host('srv')!.address == null,
        'mbp took the switched-off link from the audit',
      );
      await until(
        () => !mbp.approverLinks!.connected.contains('srv'),
        'mbp closed the link to srv',
      );
    },
  );

  test('a writable server keeps writing its control files; the flag set '
      'by host.keys.set and refused for an unknown relay', () async {
    await pair(relay: false);
    await adminA.request('host.keys.set', {'host': 'srv', 'readOnly': false});
    await adminB.request('reload');
    expect(srv.readOnlyServer, isFalse);
    await expectLater(
      adminA.request('host.keys.set', {
        'host': 'srv',
        'relays': ['tsm:https://unknown.example'],
      }),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.details['reason'],
          'reason',
          'relay_token',
        ),
      ),
    );
    final c = await clientOnB();
    unawaited(c.get('team/Api/Token').then((_) {}, onError: (_) {}));
    await until(
      () => File('${demoA.dir}/${tomSecretsWaitingPath('srv')}').existsSync(),
      'a writable server publishes beside the primary',
    );
  });

  test('its own token (protocol.md 6.14): checked for reach, primary and '
      'write, written into its key file in place of the vault entries\' '
      'tokens; its reach and warning in status; named in the reminders and '
      'the compromise report', () async {
    final github = FineGrainedGitHub({
      'read': (
        repositories: {'demo/srv-vaults'},
        writes: false,
        expires: DateTime.utc(2027, 6, 1),
      ),
      'write': (repositories: {'demo/srv-vaults'}, writes: true, expires: null),
      'elsewhere': (repositories: {'demo/web'}, writes: false, expires: null),
    });
    await pair(relay: false, github: github);
    Future<Map<String, Object?>> setToken(
      String token, {
      bool allowWrite = false,
    }) => adminA.requestSealed(
      'host.token.set',
      fields: {'host': 'srv', if (allowWrite) 'allowWrite': true},
      sealed: {'token': utf8.encode(token)},
    );
    Matcher refused(String problem) => throwsA(
      isA<TomSecretsAdminException>()
          .having((e) => e.kind, 'kind', 'malformed')
          .having((e) => e.details['problem'], 'problem', problem),
    );
    // Beside the primary (L0): a token of its own needs a control location.
    await expectLater(
      setToken('read'),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.details['reason'],
          'reason',
          'control',
        ),
      ),
    );
    final controlDir = Directory('${demoA.dir}/srv-control')..createSync();
    await adminA.request('host.control.move', {
      'host': 'srv',
      'control': 'file:${controlDir.path}',
      'layout': 'per_server',
    });
    await adminB.request('reload');
    // A vault of its own in a GitHub repository, with the primary's token.
    TomSecretsPrimaryVaults(mbp.primary!).put(
      TomSecretsVaultKeys(
        name: 'web',
        locator: 'github:demo/srv-vaults/web.kdbx',
        password: 'demo-web-pw',
        githubToken: 'demo-approver-token',
      ),
    );
    await mbp.savePrimary();
    await adminA.request('host.keys.set', {
      'host': 'srv',
      'vaults': ['team', 'web'],
    });

    // A token that does not reach its repository: named.
    try {
      await setToken('elsewhere');
      fail('taken');
    } on TomSecretsAdminException catch (e) {
      expect(e.details['problem'], 'token_missing_repository');
      expect(e.details['repositories'], ['demo/srv-vaults']);
    }
    // A token that writes, for a read-only server: refused, or taken.
    await expectLater(setToken('write'), refused('token_writes'));
    var answer = await setToken('write', allowWrite: true);
    expect(answer['readOnly'], isFalse);
    await adminB.request('reload');
    var control = (await adminB.request('status'))['control']! as Map;
    expect(control['warnings'], contains('token_writes'));
    // A read-only token: taken.
    answer = await setToken('read');
    expect(answer['repositories'], ['demo/srv-vaults']);
    expect(answer['readOnly'], isTrue);
    expect(answer['expires'], '2027-06-01T00:00:00.000Z');
    await adminB.request('reload');
    control = (await adminB.request('status'))['control']! as Map;
    expect(control['token'], {
      'repositories': ['demo/srv-vaults'],
      'readOnly': true,
      'expires': '2027-06-01T00:00:00.000Z',
    });
    expect(control['warnings'], isNull);
    expect(
      ((await adminA.request('host.keys.get', {'host': 'srv'}))['server']!
          as Map)['token'],
      containsPair('repositories', ['demo/srv-vaults']),
    );
    expect(
      jsonEncode(await adminB.request('status')),
      isNot(contains('"read"')),
    );
    // The key file: the token in its section, none in the vault entries.
    final keys = await tomSecretsOpenHostKeys(
      File(
        '${controlDir.path}/${tomSecretsHostKeysPath('srv')}',
      ).readAsBytesSync(),
      host: 'srv',
      secret: await srv.trust.slotKey(),
      trusted: [(await mbp.trust.approverKey()).publicKey],
    );
    expect(keys.server!.token!.token, 'read');
    expect(keys.vault('web')!.keys!.githubToken, isNull);
    // A later write of its vaults keeps the primary's token out.
    await adminA.request('host.keys.set', {
      'host': 'srv',
      'vaults': ['team', 'web'],
    });
    // The reminder names the server.
    final reminders = (await adminA.request('keys'))['keys']! as List;
    expect(
      reminders.cast<Map>().where((k) => k['kind'] == 'server_token'),
      contains(containsPair('key', 'server-token:srv')),
    );
    // The compromise report names the token to delete.
    final report = await mbp.declareCompromised(
      'srv',
      passwordProven: true,
      rotate: false,
      mark: false,
    );
    expect(report.toMarkdown(), contains('named `tsm-srv` (until 2027-06-01)'));
  });
}
