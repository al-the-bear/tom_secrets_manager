// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The approver's end of the approval link, kept open (protocol.md 9.7,
/// part-sharing): while unlocked, the service holds a session to every
/// paired host it approves for (a recorded host with a link address), as
/// the initiator with this device's link key for that host. The service and
/// not the app holds these sessions: it has the private link and approver
/// keys, the app has neither.
///
/// A host's `approval_needed` and `approval_closed` go to the attached apps
/// beside this host's own prompts (they name their `host`), the prompt's id
/// qualified as `<host>/<approvalId>` (each service counts its own ids, and
/// this host's contain no `/`); the app answers
/// with `approve` as for a local prompt, and the service carries the answer
/// over the link: a lasting decision as grants signed with this device's
/// approver key (written to the host's group in the primary and sent as
/// `grant` to apply at once), an `always` with a client token as its
/// `exe-token` grant with `clientToken` and `approvalId` (protocol.md 7.4),
/// otherwise `approve`. A host that rotated its link key sends the new one
/// first; it is recorded as the one-shot delivery records it. A session
/// that ends is opened again after a pause that grows to five minutes.
///
/// **[C]** A host whose pairing agreed on a relay link is reached through
/// the relay server when its address does not answer, or when it has none
/// (part-relay): the same handshake over the relay's channel.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secure_link/io.dart' show TomSocketChannel;
import 'package:tom_secure_link/tom_secure_link.dart'
    show TomLinkChannel, TomLinkPublicKey;

import 'approvals.dart';
import 'identity.dart';
import 'link_client.dart';
import 'link_keepalive.dart';
import 'relay_links.dart';

/// The longest pause before a session to a host is opened again.
const Duration tomSecretsLinkRetryMax = Duration(minutes: 5);

/// The sessions to the paired hosts this device approves for.
final class TomSecretsApproverLinks {
  /// Links for [service], granting through [approvals]; [retry] is the first
  /// pause before a session is opened again (doubling up to
  /// [tomSecretsLinkRetryMax]).
  TomSecretsApproverLinks(
    this.service,
    this.approvals, {
    this.retry = const Duration(seconds: 5),
    this.timeout = const Duration(seconds: 10),
    this.keepalive = const Duration(seconds: 30),
    this.relayFor,
    TomSecretsLinkStates? states,
  }) : states = states ?? TomSecretsLinkStates();

  /// Builds a relay server with its instance token, for hosts reached
  /// through one; null: no relay links.
  final TomSecretsLinkRelayFor? relayFor;

  /// Where the links' states are kept (`statusReport.links`).
  final TomSecretsLinkStates states;

  /// The service.
  final TomSecretsApprovalHost service;

  /// The approvals, which sign grants.
  final TomSecretsApprovals approvals;

  /// The first pause before a session is opened again.
  final Duration retry;

  /// How long an answer over a link may take.
  final Duration timeout;

  /// **[D]** How often the host's pings are expected (protocol.md 9.7): a
  /// host that pinged once and then is silent for twice that and a fifth is
  /// gone, and the link is opened again.
  final Duration keepalive;

  final Map<String, _HostLink> _links = {};
  bool _stopped = false;

  /// The prompts of the paired hosts that wait, as the apps get them (the
  /// ids qualified).
  List<Map<String, Object?>> get waitingEvents => [
    for (final l in _links.values)
      for (final e in l.waiting.entries) l.forApps(e.key, e.value),
  ];

  /// The key file and store states the hosts last sent over their links
  /// (`hosts.state`, protocol.md 9.7): per host, when it came, whether its
  /// link is open now, its `hostKeys` (server mode) and `stores`.
  List<Map<String, Object?>> get hostStates => [
    for (final l in _links.values)
      if (l.hostState case final state?)
        {
          'host': l.host,
          'received': l.hostStateReceived!.toUtc().toIso8601String(),
          'connected': l.session != null,
          'hostKeys': ?state['hostKeys'],
          'stores': state['stores'] ?? const <Object?>[],
        },
  ]..sort((a, b) => '${a['host']}'.compareTo('${b['host']}'));

  /// The hosts a session is open to.
  List<String> get connected => [
    for (final l in _links.values)
      if (l.session != null) l.host,
  ];

  /// Sends [message] to every host a session is open to.
  void sendAll(Map<String, Object?> message) {
    for (final l in _links.values) {
      final s = l.session;
      if (s != null) unawaited(s.send(message).catchError((Object _) {}));
    }
  }

  /// Opens a session to every recorded host with a link address, and to
  /// those recorded later ([refresh]).
  void start() {
    _stopped = false;
    refresh();
  }

  /// Opens sessions to recorded hosts without one, and closes those of
  /// hosts no longer recorded or whose address or key changed.
  void refresh() {
    if (_stopped) return;
    final trust = service.trust;
    final wanted = {
      for (final h in trust.hosts)
        if (h.address != null ||
            (relayFor != null && h.relay != null && h.linkId != null))
          h.host: h,
    };
    for (final name in [..._links.keys]) {
      final h = wanted[name];
      final link = _links[name]!;
      if (h == null ||
          h.address != link.address ||
          h.relay != link.relay ||
          h.linkId != link.linkId ||
          !_sameKey(h.linkKey, link.hostKey)) {
        unawaited(link.stop());
        _links.remove(name);
        states.remove(name, 'host');
      }
    }
    for (final h in wanted.values) {
      _links.putIfAbsent(h.host, () => _HostLink(this, h)..open());
    }
  }

  /// Closes every session (the service locked).
  Future<void> stop() async {
    _stopped = true;
    for (final l in [..._links.values]) {
      await l.stop();
    }
    _links.clear();
    states.removeRole('host');
  }

  /// The qualified id the apps know a paired [host]'s prompt
  /// [approvalId] by.
  static String qualified(String host, String approvalId) =>
      '$host/$approvalId';

  /// The host of the qualified prompt id [approvalId] while it waits, or
  /// null (this host's own prompt, or none).
  String? hostOf(String approvalId) {
    final (host, id) = _split(approvalId) ?? ('', '');
    final link = _links[host];
    return link != null && link.waiting.containsKey(id) ? host : null;
  }

  /// Sends [message] to [host] over its approval link when it is open;
  /// whether the host took it.
  Future<bool> deliver(String host, Map<String, Object?> message) async {
    final link = _links[host];
    if (link == null || link.session == null) return false;
    try {
      await link.request(message);
      return true;
    } on Object {
      return false;
    }
  }

  static (String, String)? _split(String qualified) {
    final at = qualified.indexOf('/');
    if (at <= 0) return null;
    return (qualified.substring(0, at), qualified.substring(at + 1));
  }

  /// Answers the paired host's prompt [approvalId] with [answer] (an
  /// `approve` from the app). Throws [StateError] for a prompt no host
  /// waits on, [ArgumentError] for a malformed answer and
  /// [TomSecretsLinkDeliveryException] when the host does not take it.
  Future<void> approve(
    String qualified,
    TomSecretsApprovalAnswer answer,
  ) async {
    final (host, approvalId) = _split(qualified) ?? ('', '');
    final link = _links[host];
    final event = link?.waiting[approvalId];
    if (link == null || event == null) {
      throw StateError('no prompt $qualified');
    }
    if (event['op'] == 'devicechange_needed') {
      throw ArgumentError('a device change is answered with devicechange');
    }
    final pick = event['pick'];
    if (pick is List) {
      // A helper's pick prompt (protocol.md 5.5): the login picked goes
      // back; `always` is also this device's signed grant for its
      // reference, which the host applies at once.
      final picked = [
        for (final c in pick.cast<Map>())
          if (c['entryId'] == answer.pick) c,
      ];
      if (answer.decision != 'never' &&
          (!const ['once', 'always', 'confirm'].contains(answer.decision) ||
              picked.isEmpty)) {
        throw ArgumentError(
          'a pick is answered once, always or confirm with a login',
        );
      }
      Map<String, Object?>? grant;
      if (answer.decision == 'always' || answer.decision == 'confirm') {
        final identity = TomSecretsIdentity.fromJson(
          (event['identity']! as Map).cast<String, Object?>(),
        );
        grant = await approvals.signGrant({
          'host': link.host,
          'subject': tomSecretsGrantSubject(identity, answer),
          'secret': answer.pick,
          'decision': answer.decision == 'confirm' ? 'confirm' : 'allow',
          'pin': 'off',
        });
        await link.request({'op': 'grant', 'grant': grant});
      }
      await link.request({
        'op': 'approve',
        'approvalId': approvalId,
        'decision': answer.decision,
        'secret': answer.secret,
        'pick': ?answer.pick,
      });
      // Kept once the host has it: a server's key file takes seconds.
      if (grant != null) await approvals.storeGrants(link.host, [grant]);
      return;
    }
    if (event['confirmOnly'] == true) {
      // An ssh-agent confirmation: this signature only (part-os-integration).
      if (answer.decision != 'once' && answer.decision != 'never') {
        throw ArgumentError('a confirmation is answered once or never');
      }
      await link.request({
        'op': 'approve',
        'approvalId': approvalId,
        'decision': answer.decision,
        'secret': answer.secret,
        // A new passkey's vault, picked at a prompt without a home (5.8).
        'store': ?answer.store,
      });
      return;
    }
    if (!tomSecretsPromptDecisions.contains(answer.decision) ||
        !const ['ref', 'store', 'all'].contains(answer.secret) ||
        (answer.decision == 'folder' && answer.folder == null)) {
      throw ArgumentError('decision, secret and folder');
    }
    final browser = event['browser'] == true;
    if (answer.decision == 'confirm' &&
        (browser || answer.clientToken != null)) {
      throw ArgumentError(
        'confirm answers a client\'s prompt, not a browser\'s or a token\'s',
      );
    }
    if (browser && answer.decision == 'folder') {
      throw ArgumentError('a browser prompt is answered once, always or never');
    }
    final token = answer.clientToken;
    if (token != null &&
        (answer.decision != 'always' || event['wantClientToken'] != true)) {
      throw ArgumentError(
        'a client token answers an always of a request that asked for one',
      );
    }
    if (answer.decision == 'once') {
      await link.request({
        'op': 'approve',
        'approvalId': approvalId,
        'decision': answer.decision,
        'secret': answer.secret,
      });
      return;
    }
    final identity = TomSecretsIdentity.fromJson(
      (event['identity']! as Map).cast<String, Object?>(),
    );
    String? tokenId;
    if (token != null) {
      final bytes = base64.decode(token);
      if (bytes.length != 32) throw ArgumentError('a client token is 32 bytes');
      tokenId = tomSecretsClientTokenId(tomSecretsClientTokenHash(bytes));
    }
    final subject = tokenId == null
        ? tomSecretsGrantSubject(identity, answer, browser: browser)
        : 'exe-token ${identity.exe} $tokenId';
    final secrets = tomSecretsGrantSecrets(
      answer,
      refs: [for (final r in (event['refs'] as List? ?? const [])) '$r'],
      stores: [
        for (final r in (event['resolved'] as List? ?? const []).cast<Map>())
          '${r['store']}',
      ],
      ssh: (event['ssh'] as Map?)?.cast<String, Object?>(),
    );
    final pin = identity.pod != null
        ? 'off'
        : answer.pin ?? (identity.kind == 'script' ? 'hash' : 'off');
    // Signed, sent over the link, then kept: the host has the answer before
    // a server's key file is written (seconds), so its request does not
    // time out while the approver writes.
    final grants = [
      for (final secret in secrets)
        await approvals.signGrant({
          'host': link.host,
          'subject': subject,
          'secret': secret,
          'decision': switch (answer.decision) {
            'never' => 'never',
            'confirm' => 'confirm',
            _ => 'allow',
          },
          'pin': pin,
          // Only when started by the systemd unit it was measured in
          // (protocol.md 7.3).
          if (answer.unit && answer.decision != 'never') 'unit': ?identity.unit,
        }),
    ];
    for (final (i, grant) in grants.indexed) {
      await link.request({
        'op': 'grant',
        'grant': grant,
        // The token comes with its grant, which answers the request.
        if (token != null && i == 0) ...{
          'clientToken': token,
          'approvalId': approvalId,
        },
      });
    }
    if (token == null) {
      await link.request({
        'op': 'approve',
        'approvalId': approvalId,
        'decision': answer.decision,
        'secret': answer.secret,
        'folder': ?answer.folder,
        'pin': ?answer.pin,
      });
    }
    await approvals.storeGrants(link.host, grants);
  }

  /// **[C]** Answers the paired host's device change [qualified]
  /// (`devicechange_needed`): approved, the change is signed with
  /// this device's approver key (`tsm-devicechange-v1`, `by: device`) and
  /// sent over the link (`devicechange.answer`); refused, the host drops it.
  /// Throws [StateError] for a change no host waits on and
  /// [TomSecretsLinkDeliveryException] when the host does not take it.
  Future<void> answerDeviceChange(
    String qualified, {
    required bool approve,
  }) async {
    final (host, approvalId) = _split(qualified) ?? ('', '');
    final link = _links[host];
    final event = link?.waiting[approvalId];
    if (link == null || event == null || event['op'] != 'devicechange_needed') {
      throw StateError('no device change $qualified');
    }
    final change = (event['change']! as Map).cast<String, Object?>();
    final trust = service.trust;
    await link.request({
      'op': 'devicechange.answer',
      'approvalId': approvalId,
      'decision': approve ? 'approve' : 'never',
      if (approve)
        'change': await tomSecretsApproveDeviceChange(
          change,
          approver: trust.device,
          key: await trust.approverKey(),
          by: TomSecretsDeviceChangeBy.device,
          realm: trust.realm,
        ),
    });
  }

  /// **[D]** The confidential server [host]'s slot secret, handed over for
  /// escrow (`confidential.escrow`, security.md, Measured key release, M2)
  /// once it checked it gives [platform] evidence. Throws
  /// [TomSecretsLinkDeliveryException] when it is not connected or refuses.
  Future<Uint8List> confidentialEscrow(String host, String platform) async {
    final got = await _link(
      host,
    ).request({'op': 'confidential.escrow', 'platform': platform});
    return base64.decode('${got['slotSecret']}');
  }

  /// **[D]** Gives the server [host] its escrowed slot secret [secret] back
  /// (`confidential.restore`). Throws [TomSecretsLinkDeliveryException].
  Future<void> confidentialRestore(String host, Uint8List secret) => _link(
    host,
  ).request({'op': 'confidential.restore', 'slotSecret': base64.encode(secret)});

  /// The device settings of the paired [host], read over its approval link
  /// (`settings.get`, protocol.md 9.7): as `settings.get` answers them
  /// there. Throws [TomSecretsLinkDeliveryException] when the host is not
  /// connected or refuses.
  Future<Map<String, Object?>> hostSettings(String host) async {
    final got = await _link(host).request({'op': 'settings.get'});
    return {
      for (final e in got.entries)
        if (e.key != 'op' && e.key != 'id') e.key: e.value,
    };
  }

  /// Writes [device] as the paired [host]'s device settings over its
  /// approval link (`settings.set`, protocol.md 9.7); answers the settings
  /// that apply at the host's next unlock. Throws
  /// [TomSecretsLinkDeliveryException] with the host's reason when it
  /// refuses (for example a store its primary does not list).
  Future<List<String>> setHostSettings(
    String host,
    Map<String, Object?> device,
  ) async {
    final got = await _link(
      host,
    ).request({'op': 'settings.set', 'device': device});
    return [for (final k in (got['nextUnlock'] as List? ?? const [])) '$k'];
  }

  _HostLink _link(String host) =>
      _links[host] ??
      (throw TomSecretsLinkDeliveryException('$host is not a paired host'));

  static bool _sameKey(TomLinkPublicKey a, TomLinkPublicKey b) =>
      base64.encode(a.x25519) == base64.encode(b.x25519) &&
      base64.encode(a.mlKem768) == base64.encode(b.mlKem768);
}

/// The session to one host.
final class _HostLink {
  _HostLink(this.links, TomSecretsRecordedHost recorded)
    : host = recorded.host,
      address = recorded.address,
      relay = links.relayFor == null ? null : recorded.relay,
      linkId = recorded.linkId,
      hostKey = recorded.linkKey;

  final TomSecretsApproverLinks links;
  final String host;
  final String? address;
  final String? relay;
  final String? linkId;
  TomLinkPublicKey hostKey;

  TomSecretsLinkSession? session;
  final Map<String, Map<String, Object?>> waiting = {};

  /// The key file and store states the host last sent (`hostState`), and
  /// when; kept when its session ends, so the app shows them as of then.
  Map<String, Object?>? hostState;
  DateTime? hostStateReceived;
  final Map<int, Completer<Map<String, Object?>>> _answers = {};
  int _nextId = 0;
  bool _stopped = false;
  Timer? _again;
  Duration _pause = Duration.zero;

  TomSecretsApprovalHost get _service => links.service;

  void open() => unawaited(_connect());

  /// [event] of the prompt [id] as the apps get it: the id qualified.
  Map<String, Object?> forApps(String id, Map<String, Object?> event) => {
    ...event,
    'approvalId': TomSecretsApproverLinks.qualified(host, id),
  };

  /// The channel to the host: its address first (the VPN or the LAN), then
  /// the relay server the pairing agreed on (part-relay).
  Future<(TomLinkChannel, String)> _channel() async {
    Object? failure;
    final address = this.address;
    if (address != null) {
      final at = address.lastIndexOf(':');
      final port = at < 0 ? null : int.tryParse(address.substring(at + 1));
      if (at > 0 && port != null) {
        try {
          final socket = await Socket.connect(
            address.substring(0, at),
            port,
            timeout: links.timeout,
          );
          // A write that fails (the host went away) is reported through
          // `done`; the session then ends, and the link is opened again.
          unawaited(socket.done.then<void>((_) {}, onError: (Object _) {}));
          return (TomSocketChannel(socket), 'address');
        } on Object catch (e) {
          failure = e;
        }
      }
    }
    final relay = this.relay;
    final linkId = this.linkId;
    final relayFor = links.relayFor;
    if (relay == null || linkId == null || relayFor == null) {
      throw failure ?? StateError('no way to $host');
    }
    final r = await relayFor(relay);
    return (await r.link(linkId), 'relay');
  }

  Future<void> _connect() async {
    if (_stopped) return;
    String? via;
    TomLinkChannel? channel;
    try {
      links.states.set(host, 'host', state: 'connecting');
      final (c, how) = await _channel();
      channel = c;
      via = how;
      final trust = _service.trust;
      final s = await TomSecretsLinkSession.initiate(
        c,
        me: await trust.linkKeyFor(host, now: _service.now),
        hostKey: hostKey,
        device: trust.device,
        realm: trust.realm,
      ).timeout(links.timeout);
      if (_stopped) {
        await s.close();
        return;
      }
      session = s;
      _pause = Duration.zero;
      links.states.set(host, 'host', state: 'connected', via: via);
      _service.log.info('approver_link_open', {'host': host, 'via': via});
      final alive = TomSecretsLinkKeepalive(
        s,
        interval: links.keepalive,
        pings: false,
        onDead: () {
          _service.log.info('approver_link_silent', {'host': host});
          _ended(s);
        },
      )..start();
      s.messages.listen(
        (m) {
          if (alive.heard(m)) return;
          unawaited(_onMessage(s, m));
        },
        onDone: () {
          alive.stop();
          _ended(s);
        },
      );
      // How far this device holds the host's audit chain (protocol.md
      // 7.7): the host sends what came after.
      unawaited(
        _service
            .auditHeld(host)
            .then((seq) => s.send({'op': 'auditHave', 'seq': seq}))
            .catchError((Object _) {}),
      );
      // The heads of the tsm server realms it reaches (protocol.md 6.21).
      for (final heads in _service.storeHeadsMessages()) {
        unawaited(s.send(heads).catchError((Object _) {}));
      }
    } on Object catch (e) {
      await channel?.close();
      // Stopped meanwhile (its address moved or went, the service locked):
      // the state it had is gone, and a link opened for the host since
      // keeps its own.
      if (_stopped) return;
      links.states.set(
        host,
        'host',
        state: 'unreachable',
        via: via ?? (relay != null && linkId != null ? 'relay' : 'address'),
        reason: tomSecretsRelayLinkReason(e),
      );
      _service.log.info('approver_link_failed', {
        'host': host,
        'error': e.runtimeType.toString(),
      });
      _scheduleAgain();
    }
  }

  Future<void> _onMessage(
    TomSecretsLinkSession s,
    Map<String, Object?> m,
  ) async {
    switch (m['op']) {
      case 'storeHeads':
        await _service.storeHeadsTake(host, m);
      case 'approval_needed':
        final id = m['approvalId'];
        if (id is! String || m['host'] != host) return;
        waiting[id] = m;
        _service.emitToApprovers(forApps(id, m));
      case 'hostState' when m['host'] == host && m['stores'] is List:
        hostState = {
          'hostKeys': ?(m['hostKeys'] is Map ? m['hostKeys'] : null),
          'control': ?(m['control'] is Map ? m['control'] : null),
          'stores': m['stores'],
        };
        hostStateReceived = _service.now;
        _service.emitToApprovers({'op': 'host_state', 'host': host});
        // Where it reads its control files (protocol.md 6.14).
        if (m['control'] case {'location': final String location}) {
          try {
            await _service.serverReportedControl(host, location);
          } on Object catch (e) {
            _service.log.info('control_report_failed', {
              'host': host,
              'error': e.runtimeType.toString(),
            });
          }
        }
      case 'approval_closed':
        final id = m['approvalId'];
        if (id is! String || waiting.remove(id) == null) return;
        _service.emitToApprovers({...forApps(id, m), 'host': host});
      // [C] A device change the host asks this device to approve.
      case 'devicechange_needed':
        final id = m['approvalId'];
        if (id is! String || m['host'] != host || m['change'] is! Map) return;
        waiting[id] = m;
        _service.emitToApprovers(forApps(id, m));
      case 'devicechange_closed':
        final id = m['approvalId'];
        if (id is! String || waiting.remove(id) == null) return;
        _service.emitToApprovers({...forApps(id, m), 'host': host});
      case 'linkKey' when m['id'] is String:
        // The host rotated its link key and was reached under the old one.
        await tomSecretsTakeHostLinkKey(s, m, (key) async {
          final recorded = _service.trust.host(host);
          if (recorded == null) return;
          recorded
            ..linkKey = key
            ..linkKeySince = _service.now;
          hostKey = key;
          await _service.writeTrust();
          _service.log.info('host_link_key_taken', {'host': host});
        });
      // A server in server mode (protocol.md 6.11): a grant it answered
      // itself, and the grants it used that end soon, for its key file.
      case 'held' when m['grant'] is Map:
        try {
          await links.approvals.takeHeldGrant(
            host,
            (m['grant']! as Map).cast<String, Object?>(),
          );
        } on Object catch (e) {
          _service.log.info('held_grant_failed', {
            'host': host,
            'error': e.runtimeType.toString(),
          });
        }
      case 'renew' when m['grantIds'] is List:
        try {
          await links.approvals.renewServerGrants(host, [
            for (final id in m['grantIds']! as List) '$id',
          ]);
        } on Object catch (e) {
          _service.log.info('renew_failed', {
            'host': host,
            'error': e.runtimeType.toString(),
          });
        }
      // The host's audit entries and signed heads (protocol.md 7.7): taken,
      // verified, acknowledged with how far they are held now.
      case 'audit' when m['host'] == host:
        try {
          final seq = await _service.auditTake(host, m);
          await s.send({'op': 'auditHave', 'seq': seq});
        } on Object catch (e) {
          _service.log.info('audit_take_failed', {
            'host': host,
            'error': e.runtimeType.toString(),
          });
        }
      // [D] A confidential server waits for its slot key (security.md,
      // Measured key release, M2).
      case 'release_needed' when m['host'] == host:
        try {
          await _service.answerConfidentialRelease(host, s, m);
        } on Object catch (e) {
          _service.log.info('confidential_answer_failed', {
            'host': host,
            'error': e.runtimeType.toString(),
          });
        }
      case 'ok' || 'error' || 'deviceSettings':
        final id = m['id'];
        if (id is int) _answers.remove(id)?.complete(m);
      default:
        break;
    }
  }

  /// Sends [message] and waits for its answer (`ok`, or what the message
  /// is answered with); an `error` is [TomSecretsLinkDeliveryException].
  Future<Map<String, Object?>> request(Map<String, Object?> message) async {
    final s = session;
    if (s == null) {
      throw TomSecretsLinkDeliveryException('$host is not connected');
    }
    final id = ++_nextId;
    final answer = Completer<Map<String, Object?>>();
    _answers[id] = answer;
    await s.send({...message, 'id': id});
    final Map<String, Object?> got;
    try {
      got = await answer.future.timeout(links.timeout);
    } on TimeoutException {
      _answers.remove(id);
      throw TomSecretsLinkDeliveryException('$host did not answer in time');
    }
    if (got['op'] == 'error') {
      throw TomSecretsLinkDeliveryException(
        '$host refused ${message['op']}: ${got['message']}',
        kind: got['kind'] as String?,
        reason: (got['details'] as Map?)?['reason'] as String?,
        hostMessage: got['message'] as String?,
      );
    }
    return got;
  }

  void _ended(TomSecretsLinkSession s) {
    if (session != s) return;
    session = null;
    for (final a in _answers.values) {
      a.complete({'op': 'error', 'kind': 'unavailable', 'message': 'closed'});
    }
    _answers.clear();
    // The host sends what still waits when the session is open again.
    for (final id in [...waiting.keys]) {
      waiting.remove(id);
      _service.emitToApprovers({
        'op': 'approval_closed',
        'approvalId': TomSecretsApproverLinks.qualified(host, id),
        'host': host,
        'outcome': 'unreachable',
      });
    }
    _service.log.info('approver_link_closed', {'host': host});
    links.states.set(host, 'host', state: 'unreachable', reason: 'closed');
    _scheduleAgain();
  }

  void _scheduleAgain() {
    if (_stopped) return;
    _pause = _pause == Duration.zero
        ? links.retry
        : _pause * 2 > tomSecretsLinkRetryMax
        ? tomSecretsLinkRetryMax
        : _pause * 2;
    _again?.cancel();
    _again = Timer(_pause, open);
  }

  Future<void> stop() async {
    _stopped = true;
    _again?.cancel();
    final s = session;
    session = null;
    for (final id in [...waiting.keys]) {
      waiting.remove(id);
      _service.emitToApprovers({
        'op': 'approval_closed',
        'approvalId': TomSecretsApproverLinks.qualified(host, id),
        'host': host,
        'outcome': 'abandoned',
      });
    }
    await s?.close();
  }
}
