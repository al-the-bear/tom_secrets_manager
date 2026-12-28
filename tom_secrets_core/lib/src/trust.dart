// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// A device's trust material (part-protocol, part-service, DP-160, TD-3),
/// kept in its device settings container, never synced: its own approver
/// and approval-link key pairs, its audit-log key, the approvers it recorded
/// at pairing (their approver and link public keys, the approval-token key
/// shared with each), the hosts it approves for, and whether command-line
/// approvals are switched on.
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:tom_secrets_age/tom_secrets_age.dart';
import 'package:tom_secure_link/tom_secure_link.dart'
    show TomLinkKey, TomLinkPublicKey;

import 'outer.dart';
import 'relay_link.dart';

Uint8List _random(int n) {
  final r = Random.secure();
  return Uint8List.fromList(List.generate(n, (_) => r.nextInt(256)));
}

Uint8List _b64(Object? text) => base64.decode(text! as String);

DateTime? _time(Object? text) =>
    text is String ? DateTime.tryParse(text)?.toUtc() : null;

String? _iso(DateTime? time) => time?.toUtc().toIso8601String();

/// An approver device a host recorded at pairing.
final class TomSecretsRecordedApprover {
  /// The approver [device] with its [approverKey], its [linkKey] (null when
  /// it never connects over the link), the [tokenKey] the two share, a link
  /// key it replaced and is still accepted during the migration period
  /// ([previousLinkKey]), and since when each key is recorded
  /// ([approverKeySince], [linkKeySince]).
  TomSecretsRecordedApprover({
    required this.device,
    required this.approverKey,
    required this.tokenKey,
    this.linkKey,
    this.previousLinkKey,
    this.approverKeySince,
    this.linkKeySince,
    this.relay,
    this.linkId,
  });

  /// The approver's device id.
  final String device;

  /// Its approver public key.
  TomSecretsApproverPublicKey approverKey;

  /// Its approval-link public key.
  TomLinkPublicKey? linkKey;

  /// The link key it replaced, accepted for the migration period.
  TomLinkPublicKey? previousLinkKey;

  /// The approval-token key (32 bytes).
  final Uint8List tokenKey;

  /// When [approverKey] was recorded (at pairing, or its key change): the
  /// start of its rotation age.
  DateTime? approverKeySince;

  /// When [linkKey] was recorded (at pairing, or a new link key).
  DateTime? linkKeySince;

  /// **[C]** The relay server the approver's link may come through
  /// (`tsm:<url>`), or null.
  final String? relay;

  /// **[C]** The channel on [relay] this device's link to the approver
  /// waits on (`tomSecretsLinkChannelId`).
  final String? linkId;

  /// The stored JSON.
  Map<String, Object?> toJson() => {
    'device': device,
    'approverKey': approverKey.toJson(),
    'linkKey': ?linkKey?.toJson(),
    'previousLinkKey': ?previousLinkKey?.toJson(),
    'tokenKey': base64.encode(tokenKey),
    'approverKeySince': ?_iso(approverKeySince),
    'linkKeySince': ?_iso(linkKeySince),
    'relay': ?relay,
    'linkId': ?linkId,
  };

  /// From [toJson].
  factory TomSecretsRecordedApprover.fromJson(Map<String, Object?> json) =>
      TomSecretsRecordedApprover(
        device: json['device']! as String,
        approverKey: TomSecretsApproverPublicKey.fromJson(
          (json['approverKey']! as Map).cast(),
        ),
        linkKey: json['linkKey'] is Map
            ? TomLinkPublicKey.fromJson((json['linkKey']! as Map).cast())
            : null,
        previousLinkKey: json['previousLinkKey'] is Map
            ? TomLinkPublicKey.fromJson(
                (json['previousLinkKey']! as Map).cast(),
              )
            : null,
        tokenKey: _b64(json['tokenKey']),
        approverKeySince: _time(json['approverKeySince']),
        linkKeySince: _time(json['linkKeySince']),
        relay: json['relay'] as String?,
        linkId: json['linkId'] as String?,
      );
}

/// A host this device approves for (recorded at pairing on the approver).
final class TomSecretsRecordedHost {
  /// The [host] with its [linkKey], the [tokenKey] the two share, the
  /// [address] (`host:port`) its link listens on, and since when the link
  /// key is recorded ([linkKeySince]).
  TomSecretsRecordedHost({
    required this.host,
    required this.linkKey,
    required this.tokenKey,
    this.address,
    this.linkKeySince,
    this.linkKeyDelivered = true,
    this.relay,
    this.linkId,
  });

  /// The host's name.
  final String host;

  /// Its approval-link public key.
  TomLinkPublicKey linkKey;

  /// The approval-token key (32 bytes).
  final Uint8List tokenKey;

  /// Where its link listens (`address:port`), when known: given at the
  /// pairing, and **[D]** followed afterwards from what the host itself
  /// reports ([TomSecretsTrust.setHostAddress]).
  String? address;

  /// When [linkKey] was recorded (at pairing, or a new link key).
  DateTime? linkKeySince;

  /// Whether this device's current approval-link key reached the host
  /// (`linkKey` over the link, part-key-rotation): until then this device
  /// connects to it with its previous link key, during the migration period.
  bool linkKeyDelivered;

  /// **[C]** The relay server its link may also be reached through
  /// (`tsm:<url>`), or null.
  final String? relay;

  /// **[C]** The channel on [relay] the host waits on
  /// (`tomSecretsLinkChannelId`).
  final String? linkId;

  /// The stored JSON.
  Map<String, Object?> toJson() => {
    'host': host,
    'linkKey': linkKey.toJson(),
    'tokenKey': base64.encode(tokenKey),
    'address': ?address,
    'linkKeySince': ?_iso(linkKeySince),
    if (!linkKeyDelivered) 'linkKeyDelivered': false,
    'relay': ?relay,
    'linkId': ?linkId,
  };

  /// From [toJson].
  factory TomSecretsRecordedHost.fromJson(Map<String, Object?> json) =>
      TomSecretsRecordedHost(
        host: json['host']! as String,
        linkKey: TomLinkPublicKey.fromJson((json['linkKey']! as Map).cast()),
        tokenKey: _b64(json['tokenKey']),
        address: json['address'] as String?,
        linkKeySince: _time(json['linkKeySince']),
        linkKeyDelivered: json['linkKeyDelivered'] != false,
        relay: json['relay'] as String?,
        linkId: json['linkId'] as String?,
      );
}

/// How long a device's previous approval-link key stays in use for the
/// hosts its new key has not reached yet (part-key-rotation).
const Duration tomSecretsLinkKeyMigration = Duration(days: 14);

/// A device's trust material.
final class TomSecretsTrust {
  TomSecretsTrust._({
    required this.device,
    required Uint8List approverSeeds,
    required Uint8List linkSeeds,
    required this.auditKey,
    required this.approvers,
    required this.hosts,
    required this.cliApprovals,
    this.approverKeySince,
    this.linkKeySince,
    Uint8List? previousLinkSeeds,
    this.previousLinkUntil,
    Map<String, String>? pins,
    Map<String, String>? nextPins,
    Map<String, TomSecretsClientTokenRecord>? clientTokens,
    Uint8List? slotSecret,
    this.slotKeySince,
    this.realm,
  }) : pins = pins ?? {},
       nextPins = nextPins ?? {},
       _slotSecret = slotSecret,
       clientTokens = clientTokens ?? {},
       _approverSeeds = approverSeeds,
       _linkSeeds = linkSeeds,
       _previousLinkSeeds = previousLinkSeeds;

  /// Takes [other]'s state into this object (the same device's material as
  /// another service of the user wrote it, protocol.md 6.7), so whoever
  /// holds this object sees it.
  void takeUp(TomSecretsTrust other) {
    if (other.device != device) {
      throw ArgumentError.value(other.device, 'other', 'another device');
    }
    _approverSeeds = other._approverSeeds;
    _linkSeeds = other._linkSeeds;
    _previousLinkSeeds = other._previousLinkSeeds;
    previousLinkUntil = other.previousLinkUntil;
    approvers
      ..clear()
      ..addAll(other.approvers);
    hosts
      ..clear()
      ..addAll(other.hosts);
    cliApprovals = other.cliApprovals;
    approverKeySince = other.approverKeySince;
    linkKeySince = other.linkKeySince;
    pins
      ..clear()
      ..addAll(other.pins);
    nextPins
      ..clear()
      ..addAll(other.nextPins);
    clientTokens
      ..clear()
      ..addAll(other.clientTokens);
    _slotSecret = other._slotSecret;
    slotKeySince = other.slotKeySince;
    confidential = other.confidential;
    realm = other.realm;
  }

  /// New trust material for [device]: fresh key pairs (created [now],
  /// default the current time) and audit-log key, no approver or host
  /// recorded, command-line approvals off.
  factory TomSecretsTrust.create(String device, {DateTime? now}) {
    final created = (now ?? DateTime.now()).toUtc();
    return TomSecretsTrust._(
      device: device,
      approverSeeds: _random(64),
      linkSeeds: _random(96),
      auditKey: _random(32),
      approvers: [],
      hosts: [],
      cliApprovals: false,
      approverKeySince: created,
      linkKeySince: created,
      slotSecret: _random(32),
      slotKeySince: created,
    );
  }

  /// From the stored JSON.
  factory TomSecretsTrust.fromJson(
    Map<String, Object?> json,
  ) => TomSecretsTrust._(
    device: json['device']! as String,
    approverSeeds: _b64(json['approverSeeds']),
    linkSeeds: _b64(json['linkSeeds']),
    auditKey: _b64(json['auditKey']),
    approvers: [
      for (final a in (json['approvers'] as List?) ?? const [])
        TomSecretsRecordedApprover.fromJson((a as Map).cast()),
    ],
    hosts: [
      for (final h in (json['hosts'] as List?) ?? const [])
        TomSecretsRecordedHost.fromJson((h as Map).cast()),
    ],
    cliApprovals: json['cliApprovals'] == true,
    approverKeySince: _time(json['approverKeySince']),
    linkKeySince: _time(json['linkKeySince']),
    previousLinkSeeds: json['previousLinkSeeds'] == null
        ? null
        : _b64(json['previousLinkSeeds']),
    previousLinkUntil: _time(json['previousLinkUntil']),
    // Kept as maps of their own: an absent member (`nextPins` is left
    // out while empty) must not leave an unmodifiable constant behind.
    pins: Map.of(((json['pins'] as Map?) ?? const {}).cast<String, String>()),
    nextPins: Map.of(
      ((json['nextPins'] as Map?) ?? const {}).cast<String, String>(),
    ),
    clientTokens: {
      for (final MapEntry(:key, :value)
          in ((json['clientTokens'] as Map?) ?? const {}).entries)
        key as String: TomSecretsClientTokenRecord.fromJson(
          (value as Map).cast(),
        ),
    },
    slotSecret: json['slotSecret'] == null ? null : _b64(json['slotSecret']),
    slotKeySince: _time(json['slotKeySince']),
    realm: json['realm'] as String?,
  )..confidential = json['confidential'] as String?;

  /// This device's id (its approver identity at pairing).
  final String device;

  /// The uid of the realm this trust material is of (protocol.md 6.15), or
  /// null for a legacy realm: recorded once, from the primary's `tsm.realm`
  /// at its first unlock or from the pairing that set a server up, and
  /// authoritative from then on (every realm-bound object this device signs
  /// or checks, and its approval links, are bound to it).
  String? realm;

  /// Records [uid] as this realm's uid when none is recorded yet; whether it
  /// changed anything. A legacy realm stays one: a uid is only taken while
  /// [legacyKnown] is false (no object was signed before it). Throws
  /// [StateError] for a uid other than the one recorded.
  bool recordRealm(String? uid, {bool legacyKnown = false}) {
    if (uid == null || uid == realm) return false;
    if (realm != null) {
      throw StateError('the realm uid is $realm, the primary says $uid');
    }
    if (legacyKnown) return false;
    realm = uid;
    return true;
  }

  /// Ed25519 seed (32) || ML-DSA-65 seed (32).
  Uint8List _approverSeeds;

  /// X25519 seed (32) || ML-KEM-768 seed (64).
  Uint8List _linkSeeds;

  /// The previous link key's seeds after a rotation, while a recorded host
  /// has not received the new key and the migration period lasts.
  Uint8List? _previousLinkSeeds;

  /// Until when the previous link key is used ([rotateLinkKey]).
  DateTime? previousLinkUntil;

  /// The audit-log key (32 bytes, XChaCha20-Poly1305).
  final Uint8List auditKey;

  /// The approvers this host recorded at pairing.
  final List<TomSecretsRecordedApprover> approvers;

  /// The hosts this device approves for.
  final List<TomSecretsRecordedHost> hosts;

  /// Records what a pairing with the peer [device] gave (part-sharing): it
  /// approves for this host with [approverKey] (reached over the approval
  /// link with [approverLinkKey]), and this device approves for it as a
  /// host with [hostLinkKey] at [hostAddress]; [tokenKey] is the
  /// approval-token key both sides derived. **[C]** With [link] (the relay
  /// server and link id the pairing agreed on, `tomSecretsPairingLink`) each
  /// record keeps the relay and its channel, [peerIsGiver] telling which
  /// side gave the pairing. Every key is dated [at]; what was recorded of
  /// [device] before is replaced. Throws [ArgumentError] for this device
  /// itself.
  void recordPeer({
    required String device,
    required Uint8List tokenKey,
    required DateTime at,
    TomSecretsApproverPublicKey? approverKey,
    TomLinkPublicKey? approverLinkKey,
    TomLinkPublicKey? hostLinkKey,
    String? hostAddress,
    ({String relay, String linkId})? link,
    bool peerIsGiver = false,
  }) {
    if (device == this.device) {
      throw ArgumentError.value(device, 'device', 'this device itself');
    }
    final when = at.toUtc();
    approvers.removeWhere((a) => a.device == device);
    hosts.removeWhere((h) => h.host == device);
    if (approverKey != null) {
      approvers.add(
        TomSecretsRecordedApprover(
          device: device,
          approverKey: approverKey,
          linkKey: approverLinkKey,
          tokenKey: tokenKey,
          approverKeySince: when,
          linkKeySince: approverLinkKey == null ? null : when,
          relay: approverLinkKey == null ? null : link?.relay,
          linkId: approverLinkKey == null || link == null
              ? null
              : tomSecretsLinkChannelId(link.linkId, hostIsGiver: !peerIsGiver),
        ),
      );
    }
    if (hostLinkKey != null) {
      hosts.add(
        TomSecretsRecordedHost(
          host: device,
          linkKey: hostLinkKey,
          tokenKey: tokenKey,
          address: hostAddress,
          linkKeySince: when,
          relay: link?.relay,
          linkId: link == null
              ? null
              : tomSecretsLinkChannelId(link.linkId, hostIsGiver: peerIsGiver),
        ),
      );
    }
  }

  /// Whether `tsm` on this device may pre-approve and issue tokens (DP-19);
  /// switched only from the manager app.
  bool cliApprovals;

  /// When this device's approver key pair was created: the start of its
  /// rotation age (part-key-rotation); null in trust material written
  /// before the date was kept ([stampKeyDates]).
  DateTime? approverKeySince;

  /// When this device's approval-link key pair was created.
  DateTime? linkKeySince;

  /// Gives every key without a recorded date the date [now]: trust material
  /// written before the dates were kept counts its keys' age from then.
  /// Whether anything changed (the caller writes the trust back).
  bool stampKeyDates(DateTime now) {
    final at = now.toUtc();
    var changed = false;
    DateTime stamp(DateTime? since) {
      if (since != null) return since;
      changed = true;
      return at;
    }

    approverKeySince = stamp(approverKeySince);
    linkKeySince = stamp(linkKeySince);
    for (final a in approvers) {
      a.approverKeySince = stamp(a.approverKeySince);
      if (a.linkKey != null) a.linkKeySince = stamp(a.linkKeySince);
    }
    for (final h in hosts) {
      h.linkKeySince = stamp(h.linkKeySince);
    }
    return changed;
  }

  /// The SHA-256 recorded for each pinned grant of this host (grant id →
  /// hex): a grant's signed members carry no hash, and the host keeps it
  /// here, out of the synced vault, so no one who can write the vault can
  /// move a pin (DP-18).
  final Map<String, String> pins;

  /// **[D]** The next version approved ahead for a pinned grant of this host
  /// (grant id → pinned state, or an image digest for a pod's grant;
  /// protocol.md 7.3, `grants.prepare`): the first request of that version
  /// records it as the grant's pin, and the entry goes.
  final Map<String, String> nextPins;

  /// The client tokens of this host's `exe-token` grants (token id →
  /// record): only the token's hash, never the token (DP-20).
  final Map<String, TomSecretsClientTokenRecord> clientTokens;

  /// The token id whose hash is [hash] (hex), or null.
  String? clientTokenIdOf(String hash) {
    for (final MapEntry(:key, :value) in clientTokens.entries) {
      if (value.hash == hash) return key;
    }
    return null;
  }

  /// **[C]** This device's slot secret: the 32-byte secret of
  /// its MLKEM768-X25519 slot key pair, which opens the format-2 vault files
  /// written with its slot. Null in trust material written before it was
  /// made ([ensureSlotKey]).
  Uint8List? _slotSecret;

  /// **[C]** When this device's slot key pair was made.
  DateTime? slotKeySince;

  /// **[D]** The confidential VM platform (`sev-snp`, `tdx`) whose release
  /// gives this server its slot secret (security.md, Measured key release,
  /// M2), or null. While set the slot secret is held in memory only: never
  /// written with the trust material.
  String? confidential;

  /// **[D]** Enters the confidential mode of [platform]: the slot secret
  /// is dropped from what is written (an approver holds it in escrow), and
  /// from memory too when [forget]. The caller writes the trust back.
  void enterConfidential(String platform, {bool forget = true}) {
    confidential = platform;
    if (forget) {
      _slotSecret?.fillRange(0, _slotSecret!.length, 0);
      _slotSecret = null;
    }
  }

  /// **[D]** Leaves the confidential mode with [secret] (the escrowed slot
  /// secret given back), kept at rest again. The caller writes the trust
  /// back.
  void leaveConfidential(Uint8List secret, DateTime now) {
    confidential = null;
    setSlotSecret(secret, now);
  }

  /// **[C]** Makes this device's slot key pair when it has none (trust
  /// material written before it existed), dated [now]; whether it did (the
  /// caller writes the trust back).
  bool ensureSlotKey(DateTime now) {
    if (_slotSecret != null) return false;
    _slotSecret = _random(32);
    slotKeySince = now.toUtc();
    return true;
  }

  /// **[C]** Takes [secret] (32 bytes, the copy the keychain keeps) as this
  /// device's slot secret, dated [now] when it is new; whether it changed.
  bool setSlotSecret(Uint8List secret, DateTime now) {
    if (secret.length != 32) {
      throw ArgumentError.value(secret.length, 'secret', '32 bytes');
    }
    final current = _slotSecret;
    if (current != null && _same(current, secret)) return false;
    _slotSecret = Uint8List.fromList(secret);
    slotKeySince = now.toUtc();
    return true;
  }

  static bool _same(Uint8List a, Uint8List b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }

  /// **[C]** This device's slot secret as base64 ([ensureSlotKey] first):
  /// what the keychain keeps beside the trust material.
  String get slotSecretBase64 {
    final secret = _slotSecret;
    if (secret == null) throw StateError('no slot key: ensureSlotKey first');
    return base64.encode(secret);
  }

  /// **[C]** This device's slot key pair ([ensureSlotKey] first).
  Future<TomSecretsSlotKeyPair> slotKey() {
    final secret = _slotSecret;
    if (secret == null) throw StateError('no slot key: ensureSlotKey first');
    return TomSecretsSlotKeyPair.fromSecret(secret);
  }

  /// This device's approver key pair.
  Future<TomSecretsApproverKey> approverKey() =>
      TomSecretsApproverKey.fromSeeds(
        _approverSeeds.sublist(0, 32),
        _approverSeeds.sublist(32),
      );

  /// This device's approval-link key pair.
  Future<TomLinkKey> linkKey() =>
      TomLinkKey.fromSeeds(_linkSeeds.sublist(0, 32), _linkSeeds.sublist(32));

  /// Rotates this device's approver key pair (part-key-rotation): a new
  /// hybrid pair (Ed25519 + ML-DSA-65) replaces it from [now] on, and the
  /// key-change statement (9.4, `tsm-keychange-v1`) is answered, signed by
  /// the old and the new pair with both algorithms (four signatures). A host
  /// that recorded the old key accepts the new one from it
  /// (`tomSecretsAcceptKeyChange`). The caller writes the trust back, and
  /// re-signs what the old key signed.
  Future<Map<String, Object?>> rotateApproverKey({
    DateTime? now,
    String? realm,
  }) async {
    final at = (now ?? DateTime.now()).toUtc();
    final old = await approverKey();
    final seeds = _random(64);
    final fresh = await TomSecretsApproverKey.fromSeeds(
      seeds.sublist(0, 32),
      seeds.sublist(32),
    );
    final statement = {
      'device': device,
      'oldKeyId': old.keyId,
      'newKeyId': fresh.keyId,
      'newEd25519': base64.encode(fresh.publicKey.ed25519),
      'newMlDsa65': base64.encode(fresh.publicKey.mlDsa65),
      'time': at.toIso8601String(),
    };
    final bytes = tomSecretsSignedBytes(
      TomSecretsSignedLabels.keyChange,
      statement,
      realm: realm,
    );
    final signatures = [
      ...await old.sign(TomSecretsSignedLabels.keyChange, bytes),
      ...await fresh.sign(TomSecretsSignedLabels.keyChange, bytes),
    ];
    _approverSeeds.fillRange(0, _approverSeeds.length, 0);
    _approverSeeds = seeds;
    approverKeySince = at;
    return {...statement, 'signatures': signatures};
  }

  /// Rotates this device's approval-link key pair (part-key-rotation): a
  /// new pair from [now] on; the previous one stays in use for every
  /// recorded host until the new key reached it ([markLinkKeyDelivered]) or
  /// [migration] is over. A pending earlier rotation's previous key is
  /// dropped (the hosts that did not get that one keep the oldest key and
  /// are paired again). The caller writes the trust back.
  void rotateLinkKey({
    DateTime? now,
    Duration migration = tomSecretsLinkKeyMigration,
  }) {
    final at = (now ?? DateTime.now()).toUtc();
    _previousLinkSeeds?.fillRange(0, _previousLinkSeeds!.length, 0);
    _previousLinkSeeds = _linkSeeds;
    _linkSeeds = _random(96);
    linkKeySince = at;
    previousLinkUntil = at.add(migration);
    for (final h in hosts) {
      h.linkKeyDelivered = false;
    }
  }

  /// The hosts the current link key has not reached yet while the previous
  /// one is in use.
  List<TomSecretsRecordedHost> get linkKeyPending => [
    if (_previousLinkSeeds != null)
      for (final h in hosts)
        if (!h.linkKeyDelivered) h,
  ];

  /// The link key pair this device connects to [host] with at [now]: the
  /// current one, or the previous one while the new one has not reached
  /// that host and the migration period lasts.
  Future<TomLinkKey> linkKeyFor(String host, {DateTime? now}) {
    final recorded = this.host(host);
    final previous = _previousLinkSeeds;
    final until = previousLinkUntil;
    final at = (now ?? DateTime.now()).toUtc();
    if (recorded != null &&
        !recorded.linkKeyDelivered &&
        previous != null &&
        until != null &&
        at.isBefore(until)) {
      return TomLinkKey.fromSeeds(
        previous.sublist(0, 32),
        previous.sublist(32),
      );
    }
    return linkKey();
  }

  /// The previous link key pair while the migration period lasts at [now]
  /// (an approver that still holds it is answered under it), else null.
  Future<TomLinkKey?> previousLinkKey({DateTime? now}) async {
    final previous = _previousLinkSeeds;
    final until = previousLinkUntil;
    if (previous == null ||
        until == null ||
        !(now ?? DateTime.now()).toUtc().isBefore(until)) {
      return null;
    }
    return TomLinkKey.fromSeeds(previous.sublist(0, 32), previous.sublist(32));
  }

  /// Records that the current link key reached [host]; once every host has
  /// it, and no approver connects to this device, the previous key is
  /// dropped.
  void markLinkKeyDelivered(String host) {
    this.host(host)?.linkKeyDelivered = true;
    _dropPreviousWhenDone();
  }

  /// Drops the previous link key when every host has the new one or the
  /// migration period is over at [now]; whether it dropped it.
  bool expirePreviousLinkKey(DateTime now) {
    final until = previousLinkUntil;
    if (_previousLinkSeeds == null) return false;
    if (until != null && !now.toUtc().isBefore(until)) {
      _clearPrevious();
      return true;
    }
    return _dropPreviousWhenDone();
  }

  bool _dropPreviousWhenDone() {
    // The approvers that connect to this device hold its link key too: with
    // any recorded, the previous key stays to the end of the period.
    if (_previousLinkSeeds == null ||
        approvers.isNotEmpty ||
        hosts.any((h) => !h.linkKeyDelivered)) {
      return false;
    }
    _clearPrevious();
    return true;
  }

  void _clearPrevious() {
    _previousLinkSeeds?.fillRange(0, _previousLinkSeeds!.length, 0);
    _previousLinkSeeds = null;
    previousLinkUntil = null;
    for (final h in hosts) {
      h.linkKeyDelivered = true;
    }
  }

  /// The approver keys a grant on this host may be signed by: every
  /// recorded approver's, and this device's own (the attached app approves
  /// through this service, which signs).
  Future<List<TomSecretsApproverPublicKey>> grantKeys() async => [
    (await approverKey()).publicKey,
    for (final a in approvers) a.approverKey,
  ];

  /// The recorded approver of [device], or null.
  TomSecretsRecordedApprover? approver(String device) =>
      approvers.where((a) => a.device == device).firstOrNull;

  /// **[D]** The link address of the recorded host [host] set to [address]
  /// (null: its link is off), as the host reported it after the pairing (its
  /// device record, or a server's audit); its link keys stay those pinned at
  /// the pairing. Whether it changed.
  bool setHostAddress(String host, String? address) {
    final recorded = this.host(host);
    if (recorded == null || recorded.address == address) return false;
    recorded.address = address;
    return true;
  }

  /// The recorded host [host], or null.
  TomSecretsRecordedHost? host(String host) =>
      hosts.where((h) => h.host == host).firstOrNull;

  /// The stored JSON.
  Map<String, Object?> toJson() => {
    'device': device,
    'approverSeeds': base64.encode(_approverSeeds),
    'linkSeeds': base64.encode(_linkSeeds),
    'auditKey': base64.encode(auditKey),
    'approvers': [for (final a in approvers) a.toJson()],
    'hosts': [for (final h in hosts) h.toJson()],
    'cliApprovals': cliApprovals,
    'approverKeySince': ?_iso(approverKeySince),
    'linkKeySince': ?_iso(linkKeySince),
    'previousLinkSeeds': ?(_previousLinkSeeds == null
        ? null
        : base64.encode(_previousLinkSeeds!)),
    'previousLinkUntil': ?_iso(previousLinkUntil),
    'pins': pins,
    if (nextPins.isNotEmpty) 'nextPins': nextPins,
    'clientTokens': {
      for (final e in clientTokens.entries) e.key: e.value.toJson(),
    },
    // [D] A server on a confidential VM keeps its slot secret in memory
    // only: an approver releases it at each start.
    'slotSecret': ?(_slotSecret == null || confidential != null
        ? null
        : base64.encode(_slotSecret!)),
    'slotKeySince': ?_iso(slotKeySince),
    'confidential': ?confidential,
    'realm': ?realm,
  };

  @override
  String toString() => 'TomSecretsTrust($device, ***)';
}

/// A client token's id (protocol.md 7.4): the first 16 bytes, in lower-case
/// hex, of its [hash]; the approving device derives it from the token, and
/// the host checks the grant's `exe-token <path> <tokenId>` against the token
/// it is sent.
String tomSecretsClientTokenId(String hash) => hash.substring(0, 32);

/// A client token's hash: SHA-256(lps("tsm-client-token-v1") || token), hex.
String tomSecretsClientTokenHash(List<int> token) {
  const label = 'tsm-client-token-v1';
  final out = BytesBuilder()
    ..add((ByteData(4)..setUint32(0, label.length)).buffer.asUint8List())
    ..add(utf8.encode(label))
    ..add(token);
  return crypto.sha256.convert(out.toBytes()).toString();
}

/// What a host keeps of a client token: its [hash], when it was [created],
/// and the identity of the client that first and last brought it in
/// `hello.clientToken` (so access can later be narrowed to it).
final class TomSecretsClientTokenRecord {
  /// A record of [hash].
  TomSecretsClientTokenRecord({
    required this.hash,
    required this.created,
    this.firstIdentity,
    this.lastIdentity,
    this.lastSeen,
  });

  /// From the stored JSON.
  factory TomSecretsClientTokenRecord.fromJson(Map<String, Object?> json) =>
      TomSecretsClientTokenRecord(
        hash: json['hash']! as String,
        created: DateTime.parse(json['created']! as String),
        firstIdentity: (json['firstIdentity'] as Map?)?.cast(),
        lastIdentity: (json['lastIdentity'] as Map?)?.cast(),
        lastSeen: json['lastSeen'] == null
            ? null
            : DateTime.parse(json['lastSeen']! as String),
      );

  /// The token's hash (hex).
  final String hash;

  /// When the host received it.
  final DateTime created;

  /// The measured identity of the first client that brought it.
  Map<String, Object?>? firstIdentity;

  /// The measured identity of the last client that brought it.
  Map<String, Object?>? lastIdentity;

  /// When a client last brought it.
  DateTime? lastSeen;

  /// The stored JSON.
  Map<String, Object?> toJson() => {
    'hash': hash,
    'created': created.toUtc().toIso8601String(),
    'firstIdentity': ?firstIdentity,
    'lastIdentity': ?lastIdentity,
    'lastSeen': ?lastSeen?.toUtc().toIso8601String(),
  };
}
