// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The approver's long-lived links (part-sharing, protocol.md 9.7) with two
/// services on one primary vault: `bigbeast` the host, `mbp` the approver,
/// whose app answers bigbeast's prompts. The prompt reaches mbp's app with
/// its id qualified by the host; once, always (a grant signed by mbp,
/// applied on bigbeast at once) and always with a client token (its
/// `exe-token` grant answers the request); the link opened again after the
/// host relocked, and under the host's rotated link key the new key taken;
/// a browser prompt (protocol.md 5.5) answered always over the link names
/// the browser in its grant. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

/// Measures the next client connection as [next] when it is set (then
/// forgets it), every other peer as the tests always are measured.
final class SwitchMeasurer implements TomSecretsPeerMeasurer {
  SwitchMeasurer(TomSecretsTransport transport)
    : _usual = transport == TomSecretsTransport.tcp && !Platform.isWindows
          ? const SelfPeerMeasurer()
          : TomSecretsSystemPeerMeasurer();

  final TomSecretsPeerMeasurer _usual;

  /// The identity the next connection is measured as.
  TomSecretsIdentity? next;

  @override
  Future<TomSecretsPeerMeasurement> measure(Socket socket) async {
    final identity = next;
    next = null;
    return identity == null
        ? _usual.measure(socket)
        : TomSecretsPeerMeasured(identity);
  }
}

void main() {
  late Demo demoA;
  late Demo demoB;
  late TomSecretsService mbp;
  late TomSecretsService bigbeast;
  late TomSecretsAdminClient adminA;
  late TomSecretsAdminClient adminB;
  late int linkPort;
  late SwitchMeasurer measurerB;
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  Future<TomSecretsAdminClient> admin(Demo demo) async {
    final client = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(client.close);
    await client.unlock(primaryPassword);
    return client;
  }

  // Waited for, up to a minute: what the service does in its own time
  // takes longer on a loaded machine without being wrong.
  Future<void> until(bool Function() done, String what) =>
      waitUntil(done, what);

  setUp(() async {
    demoA = await Demo.create();
    demoB = await Demo.create();
    // One primary vault for both machines, as the fleet shares it.
    demoB.bootstrap = TomSecretsBootstrap(
      primary: 'file:${demoA.primaryPath}',
      dataDirectory: '${demoB.dir}/data',
      deviceKey: TomSecretsDeviceKeyMode.keyfile,
    );
    // A login of a web site in the team vault both machines serve.
    final team = await KdbxFormat().read(
      File(demoA.teamPath).readAsBytesSync(),
      tomSecretsVaultCredentials(password: teamPassword),
    );
    final root = team.body.rootGroup;
    root.addEntry(
      KdbxEntry.create(team, root)
        ..setString(KdbxKeyCommon.TITLE, PlainValue('Mail'))
        ..setString(KdbxKeyCommon.USER_NAME, PlainValue('demo-user'))
        ..setString(KdbxKeyCommon.URL, PlainValue('https://mail.example.com'))
        ..setString(
          KdbxKeyCommon.PASSWORD,
          ProtectedValue.fromString('demo-mail-pw'),
        ),
    );
    File(demoA.teamPath).writeAsBytesSync(await team.save());
    mbp = await demoA.start(transport: transport, host: 'mbp');
    // bigbeast asks its approvers: no grants of the test's own.
    measurerB = SwitchMeasurer(transport);
    bigbeast = await demoB.start(
      transport: transport,
      host: 'bigbeast',
      policy: null,
      peerMeasurer: measurerB,
    );
    adminA = await admin(demoA);
    adminB = await admin(demoB);
    // A fixed port, so the link listens on the same address after a relock.
    final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    linkPort = probe.port;
    await probe.close();
    await bigbeast.deviceContainer!.write(
      TomSecretsDeviceSettings(approvalLink: '127.0.0.1:$linkPort'),
    );
    await adminB.request('lock');
    await adminB.unlock(primaryPassword);

    // Paired as tsm_a27's pairing records it: mbp approves for bigbeast.
    final tokenKey = Uint8List(32)..[0] = 5;
    bigbeast.trust.approvers.add(
      TomSecretsRecordedApprover(
        device: 'mbp',
        approverKey: (await mbp.trust.approverKey()).publicKey,
        linkKey: (await mbp.trust.linkKey()).publicKey,
        tokenKey: tokenKey,
      ),
    );
    await bigbeast.writeTrust();
    await bigbeast.approvals!.reload();
    mbp.trust.hosts.add(
      TomSecretsRecordedHost(
        host: 'bigbeast',
        linkKey: (await bigbeast.trust.linkKey()).publicKey,
        tokenKey: tokenKey,
        address: '127.0.0.1:$linkPort',
      ),
    );
    await mbp.writeTrust();
    mbp.approverLinks!.refresh();
    await until(
      () => mbp.approverLinks!.connected.contains('bigbeast'),
      'mbp opened the link to bigbeast',
    );
    await adminA.request('subscribe');
  });

  Future<TomSecretsClient> clientOnB() async {
    final c = await TomSecretsClient.connect(
      clientName: 'demo-client',
      environment: demoB.clientEnvironment(),
    );
    addTearDown(c.close);
    return c;
  }

  Future<Map<String, Object?>> nextEvent(String op) =>
      adminA.events.firstWhere((e) => e['op'] == op);

  test('a prompt on bigbeast reaches mbp\'s app and is answered once over '
      'the link', () async {
    final needed = nextEvent('approval_needed');
    final closed = nextEvent('approval_closed');
    final c = await clientOnB();
    final answer = c.get('primary/Db/Main');
    final event = await needed;
    expect(event['host'], 'bigbeast');
    expect(event['approvalId'], startsWith('bigbeast/'));
    expect(event['refs'], ['primary/Db/Main']);
    expect(event['approvalCode'], isNull, reason: 'an approver is linked');
    // Not in tsm's list of this host's prompts; in the app's subscription.
    expect((await adminA.request('approvals.list'))['approvals'], isEmpty);
    await adminA.request('approve', {
      'approvalId': event['approvalId'],
      'decision': 'once',
      'secret': 'ref',
    });
    expect((await answer).text, 'demo-db-pw');
    final done = await closed;
    expect(done['approvalId'], event['approvalId']);
    expect(done['host'], 'bigbeast');
    expect(done['outcome'], 'approved');
    // An id that waits nowhere.
    await expectLater(
      adminA.request('approve', {
        'approvalId': 'bigbeast/a-99',
        'decision': 'once',
        'secret': 'ref',
      }),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.kind,
          'kind',
          'not_found',
        ),
      ),
    );
  });

  test('always: mbp signs the grant for bigbeast, which applies it at once '
      'and answers the next request without a prompt', () async {
    final needed = nextEvent('approval_needed');
    final c = await clientOnB();
    final answer = c.get('primary/Db/Main');
    final event = await needed;
    await adminA.request('approve', {
      'approvalId': event['approvalId'],
      'decision': 'always',
      'secret': 'ref',
    });
    expect((await answer).text, 'demo-db-pw');
    // Written by mbp into bigbeast's group of the primary vault.
    final grants = await adminA.request('grants.list', {'host': 'bigbeast'});
    final grant = (grants['grants']! as List).cast<Map>().single;
    expect(grant['approver'], 'mbp');
    expect(grant['secret'], 'primary/Db/Main');
    expect(grant['decision'], 'allow');
    // Granted: no prompt the second time.
    var prompted = false;
    final sub = adminA.events.listen((e) {
      if (e['op'] == 'approval_needed') prompted = true;
    });
    addTearDown(sub.cancel);
    expect((await c.get('primary/Db/Main')).text, 'demo-db-pw');
    expect(prompted, isFalse);
  });

  test('a browser prompt on bigbeast answered always on mbp: the grant names '
      'the browser that started the browser host and its extension', () async {
    const firefox = '/Applications/Firefox.app/Contents/MacOS/firefox';
    const hostExe =
        '/Applications/Tom Secrets Manager.app/tsm/bin/'
        'tsm-browser-host';
    measurerB.next = TomSecretsIdentity.fromJson({
      'kind': 'exe',
      'exe': hostExe,
      'args': firefoxHostArgs,
      'cwd': '/',
      'parent': {
        'exe': firefox,
        'args': ['-profile', '/Users/demo/Firefox/demo'],
      },
    });
    final needed = nextEvent('approval_needed');
    final c = await clientOnB();
    final listed = c.match('https://mail.example.com/login');
    final event = await needed;
    expect(event['host'], 'bigbeast');
    expect(event['browser'], isTrue);
    expect(event['url'], 'https://mail.example.com/login');
    await adminA.request('approve', {
      'approvalId': event['approvalId'],
      'decision': 'always',
      'secret': 'all',
      'pin': 'off',
    });
    expect([for (final l in await listed) l.title], ['Mail']);
    final grants = await adminA.request('grants.list', {'host': 'bigbeast'});
    final grant = (grants['grants']! as List).cast<Map>().single;
    expect(grant['approver'], 'mbp');
    expect(
      grant['subject'],
      'exe-from-extension firefox:$tomSecretsFirefoxExtensionId '
      '$firefox => $hostExe',
    );
    expect(grant['secret'], 'all');
  });

  test('always with a client token: its exe-token grant answers the request '
      'and the client gets the token', () async {
    final needed = nextEvent('approval_needed');
    final c = await clientOnB();
    final answer = c.get('primary/Db/Main', wantClientToken: true);
    final event = await needed;
    expect(event['wantClientToken'], isTrue);
    final r = Random.secure();
    final token = base64.encode(List.generate(32, (_) => r.nextInt(256)));
    await adminA.request('approve', {
      'approvalId': event['approvalId'],
      'decision': 'always',
      'secret': 'ref',
      'clientToken': token,
    });
    final value = await answer;
    expect(value.text, 'demo-db-pw');
    expect(value.clientToken, token);
    final tokenId = tomSecretsClientTokenId(
      tomSecretsClientTokenHash(base64.decode(token)),
    );
    expect(bigbeast.trust.clientTokens.keys, contains(tokenId));
    final grants = await adminA.request('grants.list', {'host': 'bigbeast'});
    expect(
      ((grants['grants']! as List).cast<Map>().single)['subject'],
      endsWith(' $tokenId'),
    );
  });

  test('a connection that drops before or during the handshake leaves the '
      'host serving: its link and its admin endpoint answer', () async {
    for (final send in [false, true]) {
      final socket = await Socket.connect(
        InternetAddress.loopbackIPv4,
        linkPort,
      );
      if (send) socket.add(List.filled(64, 7));
      socket.destroy();
    }
    await Future<void>.delayed(const Duration(milliseconds: 500));
    expect((await adminB.request('status'))['locked'], isFalse);
    // And the approver's link still carries prompts.
    final needed = nextEvent('approval_needed');
    final c = await clientOnB();
    final answer = c.get('primary/Db/Main');
    final event = await needed;
    await adminA.request('approve', {
      'approvalId': event['approvalId'],
      'decision': 'once',
      'secret': 'ref',
    });
    expect((await answer).text, 'demo-db-pw');
  });

  test('the link is opened again after bigbeast relocked; under its rotated '
      'link key mbp takes the new key', () async {
    final before = mbp.trust.host('bigbeast')!.linkKey;
    await adminB.request('keys.rotate', {'approver': false, 'link': true});
    // The relock closes the links; mbp connects again under the old key.
    await adminB.request('lock');
    await until(
      () => !mbp.approverLinks!.connected.contains('bigbeast'),
      'the link closed',
    );
    await adminB.unlock(primaryPassword);
    await until(
      () =>
          base64.encode(mbp.trust.host('bigbeast')!.linkKey.x25519) !=
          base64.encode(before.x25519),
      'mbp took bigbeast\'s new link key',
    );
    expect(
      base64.encode(mbp.trust.host('bigbeast')!.linkKey.x25519),
      base64.encode((await bigbeast.trust.linkKey()).publicKey.x25519),
    );
    await until(
      () => mbp.approverLinks!.connected.contains('bigbeast'),
      'the link open again',
    );
    // And it carries prompts again.
    final needed = nextEvent('approval_needed');
    final c = await clientOnB();
    final answer = c.get('primary/Db/Main');
    final event = await needed;
    await adminA.request('approve', {
      'approvalId': event['approvalId'],
      'decision': 'once',
      'secret': 'ref',
    });
    expect((await answer).text, 'demo-db-pw');
  });

  test('mbp\'s app reads and changes bigbeast\'s device settings over the '
      'link; bigbeast audits the change and refuses one it cannot take, '
      'with the reason', () async {
    final got = await adminA.request('link.settings.get', {'host': 'bigbeast'});
    expect(got['host'], 'bigbeast');
    final device = (got['device']! as Map).cast<String, Object?>();
    expect(device['approvalLink'], '127.0.0.1:$linkPort');
    expect(got['stores'], containsAll(['primary', 'team']));

    final answer = await adminA.request('link.settings.set', {
      'host': 'bigbeast',
      'device': {...device, 'refreshMinutes': 41},
    });
    expect(answer['nextUnlock'], isEmpty);
    expect(bigbeast.settings.refreshMinutes, 41);
    expect(mbp.settings.refreshMinutes, isNot(41));

    await expectLater(
      adminA.request('link.settings.set', {
        'host': 'bigbeast',
        'device': {
          ...device,
          'servedStores': ['primary', 'nowhere'],
        },
      }),
      throwsA(
        isA<TomSecretsAdminException>()
            .having((e) => e.kind, 'kind', 'not_found')
            .having((e) => e.details['reason'], 'reason', 'store')
            .having((e) => e.details['host'], 'host', 'bigbeast')
            .having((e) => e.message, 'message', contains('nowhere')),
      ),
    );
    expect(bigbeast.settings.servedStores, isNull);

    await bigbeast.audit!.flush();
    final records = await adminB.request('audit.query', {
      'from': DateTime.now()
          .subtract(const Duration(hours: 1))
          .toIso8601String(),
      'to': DateTime.now().add(const Duration(hours: 1)).toIso8601String(),
    });
    final settings = [
      for (final r in (records['records']! as List).cast<Map>())
        if (r['outcome'] == 'settings') r,
    ];
    expect(settings.single['approver'], 'mbp');
    expect(settings.single['refs'], ['settings: refreshMinutes']);

    // A host this device does not approve for.
    await expectLater(
      adminA.request('link.settings.get', {'host': 'nowhere'}),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.details['reason'],
          'reason',
          'link',
        ),
      ),
    );
  });

  test('a link stopped while it connects leaves no state behind: its '
      'failed connect writes nothing once it was stopped', () async {
    // A host whose link address answers the connection and then nothing:
    // mbp's link to it hangs in its handshake.
    final silent = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(silent.close);
    final accepted = <Socket>[];
    final clientClosed = Completer<void>();
    silent.listen((socket) {
      accepted.add(socket);
      socket.listen(
        (_) {},
        onDone: () {
          if (!clientClosed.isCompleted) clientClosed.complete();
        },
        onError: (Object _) {
          if (!clientClosed.isCompleted) clientClosed.complete();
        },
      );
    });
    Map<String, Object?>? state() => mbp.linkStates
        .where((l) => l['device'] == 'quiet' && l['role'] == 'host')
        .firstOrNull;
    mbp.trust.hosts.add(
      TomSecretsRecordedHost(
        host: 'quiet',
        linkKey: (await bigbeast.trust.linkKey()).publicKey,
        tokenKey: Uint8List(32)..[0] = 9,
        address: '127.0.0.1:${silent.port}',
      ),
    );
    mbp.approverLinks!.refresh();
    await until(
      () => accepted.isNotEmpty && state()?['state'] == 'connecting',
      'mbp connects to the quiet host',
    );
    // Its link switched off: the record names no address any more.
    mbp.trust.host('quiet')!.address = null;
    mbp.approverLinks!.refresh();
    expect(state(), isNull, reason: 'stopped, its state goes');
    // The handshake under way fails now; the stopped link writes nothing.
    for (final socket in accepted) {
      socket.destroy();
    }
    await clientClosed.future.timeout(const Duration(seconds: 60));
    await Future<void>.delayed(const Duration(milliseconds: 500));
    expect(state(), isNull, reason: 'no unreachable line came back');
  });
}
