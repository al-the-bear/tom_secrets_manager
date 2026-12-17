// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Remote admin (protocol.md 6.9): a standalone service listens on the
/// device setting `remoteAdmin` only; `remote.pair` opens a window whose
/// code pairs one app device, over the network or the loopback; the paired
/// device administers the service over the admin link (Noise KK hybrid),
/// the master password crossing it only encrypted; an unpaired device, a
/// wrong service key and a wrong device key are refused; the listener's
/// limits hold; a revoked device is refused and its session ends; the
/// state survives a restart, so a locked service is unlocked remotely; an
/// in-app service never listens. Demo keys only.
@TestOn('vm')
@Timeout(Duration(minutes: 3))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart'
    show
        TomSecretsAdminLink,
        TomSecretsLinkException,
        TomSecretsPairingCode,
        TomSecretsPairingException,
        TomSecretsPqcIdentityCrypto,
        TomSecretsRemoteAdminServicePaired,
        tomSecretsReceiveRemoteAdminPairingAt;
import 'package:tom_secrets_client/tom_secrets_client.dart'
    show tomSecretsDecodePayload, TomSecretsFrameReader, tomSecretsJsonFrame;
import 'package:tom_secrets_service/tom_secrets_service.dart';
import 'package:tom_secure_link/io.dart' show TomSocketChannel;
import 'package:tom_secure_link/tom_secure_link.dart'
    show TomLinkKey, TomLinkPublicKey;

import 'support/setup.dart';

/// A TCP relay between the app and the service that keeps every byte it
/// carries, both ways: what crossed the network.
final class _Recorder {
  _Recorder._(this._server);

  final ServerSocket _server;
  final BytesBuilder carried = BytesBuilder();

  static Future<_Recorder> to(String address) async {
    final target = tomSecretsSplitAddress(address)!;
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final recorder = _Recorder._(server);
    server.listen((app) async {
      final service = await Socket.connect(target.host, target.port);
      app.listen((b) {
        recorder.carried.add(b);
        service.add(b);
      }, onDone: service.destroy);
      service.listen((b) {
        recorder.carried.add(b);
        app.add(b);
      }, onDone: app.destroy);
    });
    addTearDown(server.close);
    return recorder;
  }

  String get address => '127.0.0.1:${_server.port}';
}

bool _contains(List<int> haystack, List<int> needle) {
  outer:
  for (var i = 0; i + needle.length <= haystack.length; i++) {
    for (var j = 0; j < needle.length; j++) {
      if (haystack[i + j] != needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

/// An app device: its admin link key and, once paired, the service.
final class _App {
  _App(this.device, this.key);

  final String device;
  final TomLinkKey key;
  TomSecretsRemoteAdminServicePaired? paired;

  static Future<_App> make(String device) async => _App(
    device,
    await TomLinkKey.fromSeeds(
      tomSecretsRandomBytes(32),
      tomSecretsRandomBytes(64),
    ),
  );

  Future<void> pair(String address, String code) async {
    final at = tomSecretsSplitAddress(address)!;
    paired = await tomSecretsReceiveRemoteAdminPairingAt(
      at.host,
      at.port,
      code: TomSecretsPairingCode.parse(code),
      device: device,
      linkKey: key.publicKey,
    );
  }

  Future<TomSecretsAdminClient> connect(
    String address, {
    TomLinkPublicKey? serviceKey,
    List<int>? identity,
  }) async {
    final at = tomSecretsSplitAddress(address)!;
    final link = await TomSecretsAdminLink.connectTo(
      at.host,
      at.port,
      me: key,
      serviceKey: serviceKey ?? paired!.linkKey,
      device: device,
    );
    final admin = await TomSecretsAdminClient.overChannel(
      link,
      link.adminKey,
      identity: identity ?? paired!.identityKey,
      crypto: const TomSecretsPqcIdentityCrypto(),
    );
    addTearDown(admin.close);
    return admin;
  }
}

void main() {
  late Demo demo;
  late TomSecretsService service;
  late TomSecretsAdminClient local;
  final transport = Platform.isWindows
      ? TomSecretsTransport.tcp
      : TomSecretsTransport.unix;

  Future<void> start({
    TomSecretsRemoteAdminLimits Function()? limits,
    bool unlock = true,
  }) async {
    service = await demo.start(transport: transport, remoteAdminLimits: limits);
    local = await TomSecretsAdminClient.connect(
      demo.runtime(transport),
      demo.adminKey,
    );
    addTearDown(local.close);
    if (unlock) await local.unlock(primaryPassword);
  }

  Future<void> setRemoteAdmin(String? address) =>
      local.request('settings.set', {
        'device': {...service.settings.toJson(), 'remoteAdmin': address}
          ..removeWhere((_, v) => v == null),
      });

  Future<String> enable([String listen = '127.0.0.1:0']) async {
    await setRemoteAdmin(listen);
    return service.remoteAdminServer!.address;
  }

  Future<Map<String, Object?>> openWindow() => local.request('remote.pair');

  Future<_App> paired(String address, [String device = 'mbp']) async {
    final app = await _App.make(device);
    await app.pair(address, (await openWindow())['code']! as String);
    return app;
  }

  setUp(() async {
    demo = await Demo.create();
  });

  test('remoteAdmin off: nothing listens and remote.pair is refused', () async {
    await start();
    expect(service.remoteAdminServer, isNull);
    expect(service.statusReport()['remoteAdmin'], {'devices': 0});
    await expectLater(
      openWindow(),
      throwsA(
        isA<TomSecretsAdminException>().having(
          (e) => e.details['reason'],
          'reason',
          'remote_admin_off',
        ),
      ),
    );
    // Turned off again: the listener goes. (Asked of the service, not by
    // connecting: another test running beside this one may bind the port
    // that was freed.)
    await enable();
    expect(service.remoteAdminServer, isNotNull);
    await setRemoteAdmin(null);
    expect(service.remoteAdminServer, isNull);
    expect(service.statusReport()['remoteAdmin'], {'devices': 0});
  });

  test('pairs over the loopback: the app learns the service\'s identity and '
      'link keys, the service the device', () async {
    await start();
    final address = await enable();
    final window = await openWindow();
    expect(window['address'], address);
    expect(window['identity'], tomSecretsIdentityWords(service.identityKey));
    final app = await _App.make('mbp');
    await app.pair(address, window['code']! as String);
    expect(app.paired!.service, 'demo-host');
    expect(app.paired!.identityKey, service.identityKey);
    final list = await local.request('remote.list');
    expect(list['devices'], 1);
    expect((list['paired']! as List).single, containsPair('device', 'mbp'));
    expect(service.statusReport()['remoteAdmin'], {
      'listen': '127.0.0.1:0',
      'address': address,
      'devices': 1,
    });
  });

  test('pairs over the network (a LAN address of this machine)', () async {
    final lan = [
      for (final i in await NetworkInterface.list(
        type: InternetAddressType.IPv4,
      ))
        for (final a in i.addresses)
          if (!a.isLoopback && !a.isLinkLocal) a.address,
    ];
    if (lan.isEmpty) {
      markTestSkipped('no LAN address on this machine');
      return;
    }
    await start();
    final address = await enable('${lan.first}:0');
    final app = await paired(address);
    final admin = await app.connect(address);
    expect((await admin.request('status'))['locked'], isFalse);
  });

  test('a window pairs one device: a wrong code burns it, and none is open '
      'after a pairing', () async {
    await start();
    final address = await enable();
    await openWindow();
    final wrong = await _App.make('mbp');
    await expectLater(
      wrong.pair(address, '1-guitar-orbit'),
      throwsA(isA<TomSecretsPairingException>()),
    );
    final late = await _App.make('mbp');
    await expectLater(
      late.pair(address, '1-guitar-orbit'),
      throwsA(isA<TomSecretsPairingException>()),
    );
    expect((await local.request('remote.list'))['devices'], 0);
  });

  test('the paired device administers the service; the master password '
      'crosses the network only encrypted', () async {
    await start();
    final address = await enable();
    final app = await paired(address);
    final recorder = await _Recorder.to(address);
    final admin = await app.connect(recorder.address);

    expect((await admin.request('status'))['locked'], isFalse);
    final settings = await admin.request('settings.get');
    expect(settings['device'], isA<Map>());
    // The app's requests need no password (protocol.md 6.3).
    await admin.request('settings.set', {
      'device': {...service.settings.toJson(), 'refreshMinutes': 7},
    });
    expect(service.settings.refreshMinutes, 7);
    final file = await admin.request('vaultFile', {'store': 'team'});
    expect(file['bytes'], isA<String>());
    final keys = await admin.request('keys');
    expect(keys, isNotEmpty);
    expect((await admin.request('remote.list'))['devices'], 1);
    await admin.request('lock');
    expect(service.isLocked, isTrue);
    await admin.unlock(primaryPassword);
    expect(service.isLocked, isFalse);

    final carried = recorder.carried.toBytes();
    expect(carried, isNotEmpty);
    for (final form in [
      utf8.encode(primaryPassword),
      utf8.encode(base64.encode(utf8.encode(primaryPassword))),
      utf8.encode('"unlock"'),
    ]) {
      expect(_contains(carried, form), isFalse);
    }
  });

  test('a claim over the admin link is refused', () async {
    await start();
    final address = await enable();
    final app = await paired(address);
    final at = tomSecretsSplitAddress(address)!;
    final link = await TomSecretsAdminLink.connect(
      TomSocketChannel(await Socket.connect(at.host, at.port)),
      me: app.key,
      serviceKey: app.paired!.linkKey,
      device: 'mbp',
    );
    final reader = TomSecretsFrameReader(maxPayload: 1 << 20);
    final messages = StreamController<Map<String, Object?>>();
    link.input.listen((bytes) {
      for (final f in reader.add(bytes)) {
        messages.add(tomSecretsDecodePayload(f.payload));
      }
    });
    final iterator = StreamIterator(messages.stream);
    expect(await iterator.moveNext(), isTrue);
    expect(iterator.current['op'], 'challenge');
    link.add(
      tomSecretsJsonFrame({
        'op': 'claim',
        'sealed': {'kem': '', 'box': ''},
      }),
    );
    expect(await iterator.moveNext(), isTrue);
    expect(iterator.current['op'], 'error');
    expect((iterator.current['details']! as Map)['reason'], 'remote');
  });

  test('an unpaired device, a wrong device key and a wrong service key are '
      'refused', () async {
    await start();
    final address = await enable();
    final app = await paired(address);

    final stranger = await _App.make('mbp');
    stranger.paired = app.paired;
    await expectLater(
      stranger.connect(address),
      throwsA(isA<TomSecretsLinkException>()),
    );

    final otherName = _App('phone', app.key)..paired = app.paired;
    await expectLater(
      otherName.connect(address),
      throwsA(isA<TomSecretsLinkException>()),
    );

    final wrongService = (await _App.make('x')).key.publicKey;
    await expectLater(
      app.connect(address, serviceKey: wrongService),
      throwsA(isA<TomSecretsLinkException>()),
    );

    // The link holds, but the identity is not the one pinned.
    await expectLater(
      app.connect(address, identity: Uint8List(1984)),
      throwsA(isA<TomSecretsAdminException>()),
    );
    expect((await app.connect(address)).isClosed, isFalse);
  });

  test('the limits hold: connections per minute, and failed handshakes '
      'block the address', () async {
    var now = DateTime.utc(2026, 12, 2, 12);
    await start(
      limits: () => TomSecretsRemoteAdminLimits(
        perMinute: 3,
        failures: 2,
        clock: () => now,
      ),
    );
    final address = await enable();
    final app = await paired(address);
    // The pairing was the first connection of this minute.
    await app.connect(address);
    await app.connect(address);
    await expectLater(
      app.connect(address),
      throwsA(isA<TomSecretsLinkException>()),
    );
    now = now.add(const Duration(minutes: 2));
    await app.connect(address);

    final stranger = await _App.make('mbp')
      ..paired = app.paired;
    for (var i = 0; i < 2; i++) {
      await expectLater(
        stranger.connect(address),
        throwsA(isA<TomSecretsLinkException>()),
      );
    }
    now = now.add(const Duration(minutes: 2));
    // Blocked for an hour: the paired device too, from that address.
    await expectLater(
      app.connect(address),
      throwsA(isA<TomSecretsLinkException>()),
    );
    now = now.add(const Duration(hours: 1));
    await app.connect(address);
  });

  test('a revoked device is refused and its session ends', () async {
    await start();
    final address = await enable();
    final app = await paired(address);
    final other = await paired(address, 'phone');
    final session = await app.connect(address);
    final ended = Completer<void>();
    unawaited(
      session.events.drain<void>().whenComplete(
        () => ended.isCompleted ? null : ended.complete(),
      ),
    );
    await (await other.connect(
      address,
    )).request('remote.revoke', {'device': 'mbp'});
    await ended.future.timeout(const Duration(seconds: 10));
    await expectLater(
      app.connect(address),
      throwsA(isA<TomSecretsLinkException>()),
    );
    final list = await local.request('remote.list');
    expect(
      [for (final d in list['paired']! as List) (d as Map)['device']],
      ['phone'],
    );
  });

  test('after a restart the service listens before any unlock and is '
      'unlocked remotely', () async {
    await start();
    final port = await () async {
      final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final p = probe.port;
      await probe.close();
      return p;
    }();
    final address = await enable('127.0.0.1:$port');
    final app = await paired(address);
    await local.close();
    await service.stop();

    await start(unlock: false);
    expect(service.isLocked, isTrue);
    expect(service.remoteAdminServer?.address, address);
    final admin = await app.connect(address);
    await admin.unlock(primaryPassword);
    expect(service.isLocked, isFalse);
  });

  test('the state does not open under another identity key', () async {
    final key = tomSecretsRandomBytes();
    final dir = Directory.systemTemp.createTempSync('tsm-remote');
    addTearDown(() => dir.deleteSync(recursive: true));
    final state = await TomSecretsRemoteAdminState.load(dir.path, key);
    state.listen = '127.0.0.1:0';
    await state.save();
    final again = await TomSecretsRemoteAdminState.load(dir.path, key);
    expect(again.listen, '127.0.0.1:0');
    expect(again.linkKey.publicKey.sameAs(state.linkKey.publicKey), isTrue);
    await expectLater(
      TomSecretsRemoteAdminState.load(dir.path, tomSecretsRandomBytes()),
      throwsA(isA<FileSystemException>()),
    );
  });

  test('an in-app service never listens', () async {
    service = await demo.start(transport: transport, inApp: true);
    expect(service.statusReport().containsKey('remoteAdmin'), isFalse);
    expect(service.remoteAdminServer, isNull);
  });
}
