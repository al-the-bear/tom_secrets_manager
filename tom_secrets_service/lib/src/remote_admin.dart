// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Remote admin (protocol.md 6.9): a standalone service listens on the
/// device setting `remoteAdmin` for the manager apps paired with it.
///
/// - [TomSecretsRemoteAdminState] is what the service needs before any
///   unlock: its admin link key, the paired devices and the address. It is
///   kept in `remote-admin.json` in the data directory, encrypted and
///   authenticated under a key derived from the service's identity key, so
///   it has the identity key's protection on every platform and a program
///   that writes the data directory cannot add a device.
/// - [TomSecretsRemoteAdminLimits] are the listener's limits per source
///   address.
/// - [TomSecretsRemoteAdminServer] is the listener: a connection's first
///   frame names the code pairing (only while a window is open) or the
///   admin link.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secure_link/io.dart' show TomSocketChannel;
import 'package:tom_secure_link/tom_secure_link.dart'
    show TomLinkChannel, TomLinkFrameReader, TomLinkKey, TomLinkPublicKey;

import 'log.dart';

/// The file of the remote admin state in the data directory.
const String tomSecretsRemoteAdminFile = 'remote-admin.json';

/// The label of the state file's key ([TomSecretsServiceIdentityKey.deriveKey]).
const String tomSecretsRemoteAdminFileLabel = 'tsm-remote-admin-file-v1';

/// A device paired for remote admin.
final class TomSecretsRemoteAdminDevice {
  /// The device [device] with its admin link key [linkKey].
  const TomSecretsRemoteAdminDevice({
    required this.device,
    required this.linkKey,
    required this.pairedAt,
    this.lastUsed,
  });

  /// From [toJson].
  factory TomSecretsRemoteAdminDevice.fromJson(Map<String, Object?> json) =>
      TomSecretsRemoteAdminDevice(
        device: json['device']! as String,
        linkKey: TomLinkPublicKey.fromJson((json['linkKey']! as Map).cast()),
        pairedAt: DateTime.parse(json['pairedAt']! as String),
        lastUsed: DateTime.tryParse('${json['lastUsed']}'),
      );

  /// The device's name.
  final String device;

  /// Its public admin link key.
  final TomLinkPublicKey linkKey;

  /// When it was paired.
  final DateTime pairedAt;

  /// When it last opened the admin link.
  final DateTime? lastUsed;

  /// This device used at [time].
  TomSecretsRemoteAdminDevice usedAt(DateTime time) =>
      TomSecretsRemoteAdminDevice(
        device: device,
        linkKey: linkKey,
        pairedAt: pairedAt,
        lastUsed: time,
      );

  /// Its JSON (the file's, and `remote.list`'s without the key).
  Map<String, Object?> toJson({bool withKey = true}) => {
    'device': device,
    if (withKey) 'linkKey': linkKey.toJson(),
    'pairedAt': pairedAt.toUtc().toIso8601String(),
    'lastUsed': ?lastUsed?.toUtc().toIso8601String(),
  };
}

/// The remote admin state ([tomSecretsRemoteAdminFile]).
final class TomSecretsRemoteAdminState {
  TomSecretsRemoteAdminState._(
    this._file,
    this._key,
    this._seeds,
    this.linkKey,
    this.listen,
    this.devices,
  );

  final File? _file;
  Uint8List _key;
  final ({Uint8List x25519, Uint8List mlKem}) _seeds;

  /// The service's admin link key.
  final TomLinkKey linkKey;

  /// The address the service listens on (the `remoteAdmin` setting as last
  /// written), or null.
  String? listen;

  /// The paired devices.
  final List<TomSecretsRemoteAdminDevice> devices;

  static final Xchacha20 _cipher = Xchacha20.poly1305Aead();

  /// The state in [directory] (none: kept in memory only), opened under
  /// [key]; a new one (a fresh link key, no device) when there is no file.
  /// Throws [FileSystemException] for a file that does not open under
  /// [key]: it is never replaced silently.
  static Future<TomSecretsRemoteAdminState> load(
    String? directory,
    Uint8List key,
  ) async {
    final file = directory == null
        ? null
        : File('$directory${Platform.pathSeparator}$tomSecretsRemoteAdminFile');
    if (file == null || !file.existsSync()) {
      final seeds = (
        x25519: tomSecretsRandomBytes(32),
        mlKem: tomSecretsRandomBytes(64),
      );
      return TomSecretsRemoteAdminState._(
        file,
        key,
        seeds,
        await TomLinkKey.fromSeeds(seeds.x25519, seeds.mlKem),
        null,
        [],
      );
    }
    final Map<String, Object?> clear;
    try {
      final outer = jsonDecode(file.readAsStringSync()) as Map;
      final bytes = await _cipher.decrypt(
        SecretBox.fromConcatenation(
          base64.decode(outer['sealed'] as String),
          nonceLength: 24,
          macLength: 16,
        ),
        secretKey: SecretKey(key),
        aad: utf8.encode(tomSecretsRemoteAdminFileLabel),
      );
      clear = (jsonDecode(utf8.decode(bytes)) as Map).cast();
    } on Object {
      throw FileSystemException(
        'the remote admin state does not open under this service\'s '
        'identity key',
        file.path,
      );
    }
    final link = (clear['linkKey']! as Map).cast<String, Object?>();
    final seeds = (
      x25519: base64.decode(link['x25519Seed']! as String),
      mlKem: base64.decode(link['mlKemSeed']! as String),
    );
    return TomSecretsRemoteAdminState._(
      file,
      key,
      seeds,
      await TomLinkKey.fromSeeds(seeds.x25519, seeds.mlKem),
      clear['listen'] as String?,
      [
        for (final d in clear['devices'] as List? ?? const [])
          TomSecretsRemoteAdminDevice.fromJson((d as Map).cast()),
      ],
    );
  }

  /// Whether a device is paired.
  bool get hasDevices => devices.isNotEmpty;

  /// The device [name], or null.
  TomSecretsRemoteAdminDevice? device(String name) {
    for (final d in devices) {
      if (d.device == name) return d;
    }
    return null;
  }

  /// Records [device] (a device paired again replaces its entry).
  void put(TomSecretsRemoteAdminDevice device) {
    devices
      ..removeWhere((d) => d.device == device.device)
      ..add(device);
  }

  /// Removes the device [name]; whether it was paired.
  bool remove(String name) {
    final before = devices.length;
    devices.removeWhere((d) => d.device == name);
    return devices.length != before;
  }

  /// Seals the state under [key] from now on (a rotated identity key).
  Future<void> rekey(Uint8List key) async {
    _key = key;
    await save();
  }

  /// Writes the file (the user's alone).
  Future<void> save() async {
    final file = _file;
    if (file == null) return;
    final clear = utf8.encode(
      jsonEncode({
        'version': 1,
        'linkKey': {
          'x25519Seed': base64.encode(_seeds.x25519),
          'mlKemSeed': base64.encode(_seeds.mlKem),
        },
        'listen': ?listen,
        'devices': [for (final d in devices) d.toJson()],
      }),
    );
    final box = await _cipher.encrypt(
      clear,
      secretKey: SecretKey(_key),
      aad: utf8.encode(tomSecretsRemoteAdminFileLabel),
    );
    clear.fillRange(0, clear.length, 0);
    final temporary = File('${file.path}.tmp');
    temporary.writeAsStringSync(
      jsonEncode({'version': 1, 'sealed': base64.encode(box.concatenation())}),
      flush: true,
    );
    if (!Platform.isWindows) {
      await Process.run('chmod', ['600', temporary.path]);
    }
    temporary.renameSync(file.path);
  }
}

/// The listener's limits per source address (protocol.md 6.9).
final class TomSecretsRemoteAdminLimits {
  /// The limits; [clock] for tests.
  TomSecretsRemoteAdminLimits({
    this.perMinute = 10,
    this.perHour = 60,
    this.failures = 5,
    this.failureWindow = const Duration(minutes: 10),
    this.firstBlock = const Duration(hours: 1),
    this.longestBlock = const Duration(days: 7),
    DateTime Function()? clock,
  }) : _clock = clock ?? DateTime.now;

  /// Connections a minute.
  final int perMinute;

  /// Connections an hour.
  final int perHour;

  /// Failed handshakes within [failureWindow] that block the address.
  final int failures;

  /// See [failures].
  final Duration failureWindow;

  /// The first block; each further one doubles, up to [longestBlock].
  final Duration firstBlock;

  /// See [firstBlock].
  final Duration longestBlock;

  final DateTime Function() _clock;
  final Map<String, List<DateTime>> _connections = {};
  final Map<String, List<DateTime>> _failures = {};
  final Map<String, ({DateTime until, int blocks})> _blocks = {};

  /// Why a connection from [address] is refused now (`blocked`,
  /// `rate_limited`), or null; an admitted connection is counted.
  String? admit(String address) {
    final now = _clock();
    final block = _blocks[address];
    if (block != null && now.isBefore(block.until)) return 'blocked';
    final seen = (_connections[address] ??= [])
      ..removeWhere((t) => now.difference(t) >= const Duration(hours: 1));
    final lastMinute = seen
        .where((t) => now.difference(t) < const Duration(minutes: 1))
        .length;
    if (lastMinute >= perMinute || seen.length >= perHour) {
      return 'rate_limited';
    }
    seen.add(now);
    return null;
  }

  /// A failed handshake from [address]; whether it blocks the address now.
  bool failed(String address) {
    final now = _clock();
    final seen = (_failures[address] ??= [])
      ..removeWhere((t) => now.difference(t) >= failureWindow)
      ..add(now);
    if (seen.length < failures) return false;
    seen.clear();
    final blocks = (_blocks[address]?.blocks ?? 0) + 1;
    var length = firstBlock * (1 << (blocks - 1).clamp(0, 20));
    if (length > longestBlock) length = longestBlock;
    _blocks[address] = (until: now.add(length), blocks: blocks);
    return true;
  }

  /// Until when [address] is blocked, or null.
  DateTime? blockedUntil(String address) {
    final block = _blocks[address];
    return block != null && _clock().isBefore(block.until) ? block.until : null;
  }
}

/// An open pairing window (`remote.pair`): one attempt, then closed.
final class TomSecretsRemoteAdminWindow {
  TomSecretsRemoteAdminWindow._(this.code, this.expires);

  /// The code.
  final TomSecretsPairingCode code;

  /// When it closes.
  final DateTime expires;

  bool _used = false;
}

/// What the listener asks of the service.
abstract interface class TomSecretsRemoteAdminHost {
  /// The service's name (its host).
  String get serviceName;

  /// The service's public identity key.
  Uint8List get identityKey;

  /// Serves the paired [device] over [link].
  void attachRemote(TomSecretsAdminLink link);

  /// Tells of a remote admin event (`paired`, `refused:<reason>`, ...).
  void remoteAdminEvent(String outcome, {String? device, String? address});
}

/// The remote admin listener.
final class TomSecretsRemoteAdminServer {
  TomSecretsRemoteAdminServer._(
    this._server,
    this.address,
    this._state,
    this._host,
    this._limits,
    this._log,
    this._clock,
  );

  final ServerSocket _server;
  final TomSecretsRemoteAdminState _state;
  final TomSecretsRemoteAdminHost _host;
  final TomSecretsRemoteAdminLimits _limits;
  final TomSecretsLog _log;
  final DateTime Function() _clock;
  TomSecretsRemoteAdminWindow? _window;

  /// The address it listens on (`host:port`, the port bound).
  final String address;

  /// The port it listens on.
  int get port => _server.port;

  /// Listens on [listen] (`host:port`, port 0 picks one). Throws
  /// [FormatException] for an address that is not one.
  static Future<TomSecretsRemoteAdminServer> start({
    required String listen,
    required TomSecretsRemoteAdminState state,
    required TomSecretsRemoteAdminHost host,
    required TomSecretsLog log,
    TomSecretsRemoteAdminLimits? limits,
    DateTime Function()? clock,
  }) async {
    final problem = tomSecretsRemoteAdminProblem(listen, anyPort: true);
    if (problem != null) throw FormatException(problem);
    final parsed = tomSecretsSplitAddress(listen)!;
    final server = await ServerSocket.bind(parsed.host, parsed.port);
    final name = parsed.host.contains(':') ? '[${parsed.host}]' : parsed.host;
    final it = TomSecretsRemoteAdminServer._(
      server,
      '$name:${server.port}',
      state,
      host,
      limits ?? TomSecretsRemoteAdminLimits(clock: clock),
      log,
      clock ?? DateTime.now,
    );
    server.listen((socket) => unawaited(it._accept(socket)));
    return it;
  }

  /// Opens a pairing window: the code that pairs one device within
  /// [tomSecretsRemoteAdminPairWindow]; a window open before closes.
  TomSecretsRemoteAdminWindow openWindow() =>
      _window = TomSecretsRemoteAdminWindow._(
        TomSecretsPairingCode.generate(),
        _clock().add(tomSecretsRemoteAdminPairWindow),
      );

  /// Closes the pairing window.
  void closeWindow() => _window = null;

  Future<void> _accept(Socket socket) async {
    String peer;
    try {
      peer = socket.remoteAddress.address;
    } on SocketException {
      socket.destroy();
      return;
    }
    unawaited(socket.done.then<void>((_) {}, onError: (Object _) {}));
    final refused = _limits.admit(peer);
    if (refused != null) {
      _host.remoteAdminEvent('refused:$refused', address: peer);
      socket.destroy();
      return;
    }
    final channel = TomSocketChannel(socket);
    final frames = TomLinkFrameReader(channel);
    final first = await frames.next(const Duration(seconds: 10));
    final kind = first == null
        ? null
        : utf8.decode(first, allowMalformed: true);
    if (kind == tomSecretsRemoteAdminFrame) {
      await _admin(channel, frames, peer);
    } else if (kind == tomSecretsRemotePairFrame) {
      await _pair(channel, frames, peer);
    } else {
      _fail(peer, 'frame');
      await frames.cancel();
      await channel.close();
    }
  }

  void _fail(String peer, String reason, {String? device}) {
    final blocked = _limits.failed(peer);
    _host.remoteAdminEvent('refused:$reason', device: device, address: peer);
    if (blocked) {
      _log.info('remote_admin_blocked', {
        'address': peer,
        'until': _limits.blockedUntil(peer)?.toIso8601String(),
      });
    }
  }

  Future<void> _admin(
    TomLinkChannel channel,
    TomLinkFrameReader frames,
    String peer,
  ) async {
    try {
      final link = await TomSecretsAdminLink.accept(
        channel,
        frames,
        me: _state.linkKey,
        devices: [
          for (final d in _state.devices) (device: d.device, key: d.linkKey),
        ],
        service: _host.serviceName,
      );
      final device = _state.device(link.peer);
      if (device != null) {
        _state.put(device.usedAt(_clock()));
        try {
          await _state.save();
        } on Object catch (e) {
          _log.error('remote_admin_state_failed', e);
        }
      }
      _host.remoteAdminEvent('admin', device: link.peer, address: peer);
      _host.attachRemote(link);
    } on Object catch (e) {
      _log.info('remote_admin_refused', {
        'address': peer,
        'detail': e is TomSecretsLinkException ? e.message : '$e',
      });
      _fail(peer, 'handshake');
    }
  }

  Future<void> _pair(
    TomLinkChannel channel,
    TomLinkFrameReader frames,
    String peer,
  ) async {
    final window = _window;
    if (window == null || window._used || _clock().isAfter(window.expires)) {
      _fail(peer, 'no_window');
      await frames.cancel();
      await channel.close();
      return;
    }
    // One attempt: SPAKE2 allows one guess at the code.
    window._used = true;
    _window = null;
    try {
      final paired = await tomSecretsGiveRemoteAdminPairing(
        channel,
        frames,
        code: window.code,
        service: _host.serviceName,
        identityKey: _host.identityKey,
        linkKey: _state.linkKey.publicKey,
      );
      _state.put(
        TomSecretsRemoteAdminDevice(
          device: paired.device,
          linkKey: paired.linkKey,
          pairedAt: _clock().toUtc(),
        ),
      );
      await _state.save();
      _host.remoteAdminEvent('paired', device: paired.device, address: peer);
    } on Object catch (e) {
      _log.info('remote_admin_pair_failed', {
        'address': peer,
        'detail': e is TomSecretsPairingException ? e.message : '$e',
      });
      _fail(peer, 'pairing');
    }
  }

  /// Stops listening.
  Future<void> close() => _server.close();
}
