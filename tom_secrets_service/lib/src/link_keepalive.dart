// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The approval link's keepalive (protocol.md 9.7): a link over an
/// address has no frame of its own while nothing happens, so a peer that
/// vanished without closing (a laptop that slept, a changed network) left
/// a half-open connection that only the next write would notice.
library;

import 'dart:async';

import 'package:tom_secrets_core/tom_secrets_core.dart'
    show TomSecretsLinkSession;

/// The keepalive of one approval link session.
///
/// The host sends `ping` every [interval]; the approver answers each with
/// `pong`. Each side ends the session after [limit] without a frame from the
/// other, but only once the other has shown it speaks the keepalive (sent a
/// `ping` or a `pong`): a peer of a version before it is never cut off. The
/// wall clock is read, not a monotonic one, so a check that runs late after
/// the device slept finds the silence and ends the link at once.
final class TomSecretsLinkKeepalive {
  /// The keepalive of [session]; [pings] on the host's side; [onDead] when
  /// the peer has been silent for [limit].
  TomSecretsLinkKeepalive(
    TomSecretsLinkSession session, {
    required Duration interval,
    required bool pings,
    required void Function() onDead,
  }) : this.over(
         send: session.send,
         close: session.close,
         isClosed: () => session.isClosed,
         interval: interval,
         pings: pings,
         onDead: onDead,
       );

  /// The keepalive of a session reached through [send], [close] and
  /// [isClosed]; [now] the wall clock (tests give their own).
  TomSecretsLinkKeepalive.over({
    required this.send,
    required this.close,
    required this.isClosed,
    required this.interval,
    required this.pings,
    required this.onDead,
    DateTime Function()? now,
  }) : _now = now ?? DateTime.now;

  /// Sends a frame to the peer.
  final Future<void> Function(Map<String, Object?> message) send;

  /// Closes the session.
  final Future<void> Function() close;

  /// Whether the session has ended.
  final bool Function() isClosed;

  /// How often the host pings, and how often each side checks.
  final Duration interval;

  /// Whether this side sends the pings (the host).
  final bool pings;

  /// Called once when the peer has been silent too long; the session is
  /// then closed.
  final void Function() onDead;

  final DateTime Function() _now;
  late DateTime _heard = _now();
  bool _speaks = false;
  bool _dead = false;
  Timer? _timer;

  /// Two missed answers and a little more.
  Duration get limit => interval * 2 + interval ~/ 5;

  /// Whether the peer has shown it speaks the keepalive.
  bool get peerSpeaksKeepalive => _speaks;

  /// Starts the checks (and the pings).
  void start() {
    _heard = _now();
    _timer ??= Timer.periodic(interval, (_) => _tick());
  }

  /// Takes [message], a frame the peer sent: answers a `ping` with `pong`.
  /// Whether it was a keepalive frame (handled here, nothing else to do).
  bool heard(Map<String, Object?> message) {
    _heard = _now();
    switch (message['op']) {
      case 'ping':
        _speaks = true;
        unawaited(send({'op': 'pong'}).catchError((Object _) {}));
        return true;
      case 'pong':
        _speaks = true;
        return true;
    }
    return false;
  }

  /// One check: the silence measured, a ping sent (tests call it, the
  /// timer of [start] every [interval]).
  void check() => _tick();

  void _tick() {
    if (_dead) return;
    if (isClosed()) {
      stop();
      return;
    }
    if (_speaks && _now().difference(_heard) > limit) {
      _dead = true;
      stop();
      onDead();
      unawaited(close().catchError((Object _) {}));
      return;
    }
    if (pings) {
      unawaited(send({'op': 'ping'}).catchError((Object _) {}));
    }
  }

  /// Stops the checks.
  void stop() {
    _timer?.cancel();
    _timer = null;
  }
}
