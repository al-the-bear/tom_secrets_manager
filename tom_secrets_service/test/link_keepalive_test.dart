// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The approval link's keepalive (protocol.md 9.7): `bigbeast` the host,
/// `mbp` its approver, linked over an address through a proxy that can
/// stop forwarding without closing anything (a laptop that slept, a changed
/// network: no FIN reaches either side). Both sides end the silent session
/// within the keepalive's limit, mbp opens the link again, and bigbeast's
/// next prompt reaches mbp's app over it. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

/// Forwards TCP connections to [target]; [freeze] stops the connections
/// open now from passing anything on, in either direction, without closing
/// them. Connections made later pass as usual.
final class _Proxy {
  _Proxy._(this._server, this.target);

  static Future<_Proxy> start(int target) async {
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final proxy = _Proxy._(server, target);
    server.listen(proxy._accept);
    return proxy;
  }

  final ServerSocket _server;
  final int target;
  final List<_Pipe> _pipes = [];

  int get port => _server.port;

  Future<void> _accept(Socket inbound) async {
    final Socket outbound;
    try {
      outbound = await Socket.connect(InternetAddress.loopbackIPv4, target);
    } on SocketException {
      inbound.destroy();
      return;
    }
    final pipe = _Pipe(inbound, outbound);
    _pipes.add(pipe);
    inbound.listen(
      (data) {
        if (!pipe.frozen) outbound.add(data);
      },
      onDone: () {
        if (!pipe.frozen) outbound.destroy();
      },
      onError: (Object _) {},
    );
    outbound.listen(
      (data) {
        if (!pipe.frozen) inbound.add(data);
      },
      onDone: () {
        if (!pipe.frozen) inbound.destroy();
      },
      onError: (Object _) {},
    );
  }

  /// The connections open now pass nothing on any more, and stay open.
  void freeze() {
    for (final p in _pipes) {
      p.frozen = true;
    }
  }

  Future<void> close() async {
    await _server.close();
    for (final p in _pipes) {
      p.inbound.destroy();
      p.outbound.destroy();
    }
  }
}

final class _Pipe {
  _Pipe(this.inbound, this.outbound);
  final Socket inbound;
  final Socket outbound;
  bool frozen = false;
}

void main() {
  const keepalive = Duration(milliseconds: 200);
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  Future<void> until(bool Function() done, String what) async {
    for (var i = 0; i < 300 && !done(); i++) {
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    expect(done(), isTrue, reason: what);
  }

  test('a peer that stops answering without closing: both sides end the '
      'session within the limit, the link is opened again and the next '
      'prompt reaches the approver', () async {
    final demoA = await Demo.create();
    final demoB = await Demo.create();
    demoB.bootstrap = TomSecretsBootstrap(
      primary: 'file:${demoA.primaryPath}',
      dataDirectory: '${demoB.dir}/data',
      deviceKey: TomSecretsDeviceKeyMode.keyfile,
    );
    final mbp = await demoA.start(
      transport: transport,
      host: 'mbp',
      linkKeepalive: keepalive,
    );
    final bigbeast = await demoB.start(
      transport: transport,
      host: 'bigbeast',
      policy: null,
      linkKeepalive: keepalive,
    );
    Future<TomSecretsAdminClient> admin(Demo demo) async {
      final client = await TomSecretsAdminClient.connect(
        demo.runtime(transport),
        demo.adminKey,
      );
      addTearDown(client.close);
      await client.unlock(primaryPassword);
      return client;
    }

    final adminA = await admin(demoA);
    final adminB = await admin(demoB);
    final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final linkPort = probe.port;
    await probe.close();
    await bigbeast.deviceContainer!.write(
      TomSecretsDeviceSettings(approvalLink: '127.0.0.1:$linkPort'),
    );
    await adminB.request('lock');
    await adminB.unlock(primaryPassword);
    final proxy = await _Proxy.start(linkPort);
    addTearDown(proxy.close);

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
        address: '127.0.0.1:${proxy.port}',
      ),
    );
    await mbp.writeTrust();
    mbp.approverLinks!.refresh();
    await until(
      () => mbp.approverLinks!.connected.contains('bigbeast'),
      'mbp opened the link to bigbeast',
    );
    await adminA.request('subscribe');

    // Pinged and answered, the link stays well past the limit.
    await Future<void>.delayed(keepalive * 4);
    expect(mbp.approverLinks!.connected, contains('bigbeast'));
    expect(bigbeast.approvals!.hasApproverLinks, isTrue);

    final logA = File('${demoA.bootstrap.dataDirectory}/service.log');
    final logB = File('${demoB.bootstrap.dataDirectory}/service.log');
    bool logged(File log, String event) =>
        log.readAsStringSync().contains(event);
    expect(logged(logA, 'approver_link_silent'), isFalse);

    // Nothing passes any more, and nothing is closed.
    final frozenAt = DateTime.now();
    proxy.freeze();
    await until(
      () => logged(logA, 'approver_link_silent'),
      'mbp ended the silent session',
    );
    await until(
      () => logged(logB, 'link_peer_silent'),
      'bigbeast dropped the silent approver',
    );
    expect(
      DateTime.now().difference(frozenAt),
      lessThan(const Duration(seconds: 10)),
    );
    // Opened again through a new connection.
    await until(
      () => mbp.approverLinks!.connected.contains('bigbeast'),
      'mbp opened the link again',
    );
    await until(
      () => bigbeast.approvals!.hasApproverLinks,
      'bigbeast has its approver again',
    );

    final needed = adminA.events.firstWhere(
      (e) => e['op'] == 'approval_needed',
    );
    final c = await TomSecretsClient.connect(
      clientName: 'demo-client',
      environment: demoB.clientEnvironment(),
    );
    addTearDown(c.close);
    final answer = c.get('primary/Db/Main');
    final event = await needed;
    expect(event['host'], 'bigbeast');
    expect(event['approvalCode'], isNull, reason: 'the approver is linked');
    await adminA.request('approve', {
      'approvalId': event['approvalId'],
      'decision': 'once',
      'secret': 'ref',
    });
    expect((await answer).text, 'demo-db-pw');
  });

  group('the rules (a fake clock)', () {
    late DateTime clock;
    late List<Map<String, Object?>> sent;
    late int dead;
    late bool closed;

    TomSecretsLinkKeepalive keepaliveOf({required bool pings}) {
      clock = DateTime.utc(2026, 12, 27, 12);
      sent = [];
      dead = 0;
      closed = false;
      return TomSecretsLinkKeepalive.over(
        send: (m) async => sent.add(m),
        close: () async => closed = true,
        isClosed: () => closed,
        interval: const Duration(seconds: 30),
        pings: pings,
        onDead: () => dead++,
        now: () => clock,
      );
    }

    test('the host pings at every check and answers nothing else; a ping '
        'is answered with pong', () {
      final host = keepaliveOf(pings: true);
      host.check();
      host.check();
      expect(sent, [
        {'op': 'ping'},
        {'op': 'ping'},
      ]);
      final approver = keepaliveOf(pings: false);
      approver.check();
      expect(sent, isEmpty, reason: 'the approver never pings');
      expect(approver.heard({'op': 'ping'}), isTrue);
      expect(sent, [
        {'op': 'pong'},
      ]);
      expect(approver.heard({'op': 'approval_needed'}), isFalse);
    });

    test('a peer that never spoke the keepalive is never cut off, however '
        'long it is silent', () {
      final host = keepaliveOf(pings: true);
      clock = clock.add(const Duration(hours: 5));
      host.check();
      expect(dead, 0);
      expect(closed, isFalse);
    });

    test('one that did is ended after twice the interval and a fifth of '
        'silence, once; a frame in time keeps it', () {
      final approver = keepaliveOf(pings: false);
      approver.heard({'op': 'ping'});
      clock = clock.add(const Duration(seconds: 60));
      approver.check();
      expect(dead, 0, reason: 'within the limit (66 s)');
      approver.heard({'op': 'hostState'});
      clock = clock.add(const Duration(seconds: 60));
      approver.check();
      expect(dead, 0, reason: 'any frame counts');
      clock = clock.add(const Duration(seconds: 7));
      approver.check();
      expect(dead, 1);
      expect(closed, isTrue);
      approver.check();
      expect(dead, 1, reason: 'once');
    });

    test('after a sleep (the wall clock jumped) the first check ends it', () {
      final host = keepaliveOf(pings: true);
      host.heard({'op': 'pong'});
      clock = clock.add(const Duration(hours: 7));
      host.check();
      expect(dead, 1);
    });
  });
}
