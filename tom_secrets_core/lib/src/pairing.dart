// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Pairing between the user's own machines (part-sharing, DP-60–DP-64,
/// DP-177): a short one-time code turned into a strong key by SPAKE2 (RFC
/// 9382, P256-SHA256-HKDF-HMAC, the RFC's M and N points and key
/// confirmation), an ML-KEM-768 exchange inside the authenticated channel,
/// and the session key mixing both secrets with the whole transcript; then
/// the giving side's bundle in one AEAD message and the receiving side's
/// public keys back. Framed over a channel (DP-64): the approval link's
/// length-prefixed frames, TCP in phase A, a relay in phase C.
///
/// The receiving side connects and is SPAKE2's A (it uses M); the giving
/// side, which shows the code (DP-61), is B (it uses N). Both identities are
/// the device names each side sends first.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:tom_secrets_client/admin.dart' show tomSecretsIdentityKeyLength;
import 'package:tom_secrets_age/tom_secrets_age.dart';
import 'package:tom_secure_link/io.dart' show TomSocketChannel;
import 'package:tom_secure_link/tom_secure_link.dart';

import 'admin_link.dart' show tomSecretsRemotePairFrame, tomSecretsRemoteSocket;
import 'approval_link.dart';
import 'outer.dart' show TomSecretsSlotPublicKey;
import 'relay.dart';
import 'vault_version.dart';

/// The pairing protocol's version (each side's first message carries it).
const int tomSecretsPairingVersion = 1;

/// tsm's pairing protocol: the hybrid labels of `tsm-pair` (SPAKE2's
/// associated data `tsm-pair-v1`, the code salt `tsm-pair-code-v1`, the
/// channel, session and confirmation labels) at version 1.
final TomPairingProtocol tomSecretsPairingProtocol = TomPairingProtocol(
  labels: TomHybridLabels.fromPrefix('tsm-pair'),
);

/// How long the giving side's pairing window stays open (part-sharing).
const Duration tomSecretsPairingWindow = Duration(minutes: 5);

// ── The code ────────────────────────────────────────────────────────────

/// A pairing code: `<number>-<word>-<word>` (e.g. `7-guitar-orbit`), the
/// number 1..999 (it finds the giving side, e.g. in its mDNS record), the
/// words from `tom_secure_link`'s [tomPairingWords].
///
/// A window that also waits on a relay shows three words (24 bits, so a
/// stranger who reaches the relay first has a 1 in 16.7 million guess),
/// and on a relay server the number carries the relay's join ticket, four
/// letters the relay checks before it lets a device onto the nameplate
/// ([TomPairingCode.ticket], e.g. `7kqfm-guitar-orbit-maple`): without the
/// code no one joins, guesses or takes the window
/// ([TomPairingCode.relayed]).
typedef TomSecretsPairingCode = TomPairingCode;

// ── The bundle ──────────────────────────────────────────────────────────

/// One vault the bundle hands over: its locator and the keys a device needs
/// beyond the master password (part-sharing).
final class TomSecretsPairingVault {
  /// The vault [name] at [locator].
  const TomSecretsPairingVault({
    required this.name,
    required this.locator,
    this.primary = false,
    this.keyFile,
    this.repositoryKey,
  });

  /// From [toJson].
  factory TomSecretsPairingVault.fromJson(Map<String, Object?> json) =>
      TomSecretsPairingVault(
        name: json['name']! as String,
        locator: json['locator']! as String,
        primary: json['primary'] == true,
        keyFile: json['keyFile'] == null
            ? null
            : base64.decode(json['keyFile']! as String),
        repositoryKey: json['repositoryKey'] as String?,
      );

  /// Its store name.
  final String name;

  /// Its locator.
  final String locator;

  /// Whether it is the primary.
  final bool primary;

  /// Its key file's bytes, or null.
  final Uint8List? keyFile;

  /// Its repository key (base64), or null.
  final String? repositoryKey;

  /// The JSON the bundle carries.
  Map<String, Object?> toJson() => {
    'name': name,
    'locator': locator,
    if (primary) 'primary': true,
    if (keyFile != null) 'keyFile': base64.encode(keyFile!),
    'repositoryKey': ?repositoryKey,
  };
}

/// A GitHub token the user pasted on the giving side for the receiving
/// device (DP-59, DP-83): never the giving side's own.
final class TomSecretsPairingToken {
  /// The [token] for [repository] (`owner/name`), expiring at [expires].
  const TomSecretsPairingToken({
    required this.repository,
    required this.token,
    this.expires,
  });

  /// From [toJson].
  factory TomSecretsPairingToken.fromJson(Map<String, Object?> json) =>
      TomSecretsPairingToken(
        repository: json['repository']! as String,
        token: json['token']! as String,
        expires: json['expires'] == null
            ? null
            : DateTime.parse(json['expires']! as String).toUtc(),
      );

  /// The repository.
  final String repository;

  /// The token.
  final String token;

  /// Its expiry, or null.
  final DateTime? expires;

  /// The JSON the bundle carries.
  Map<String, Object?> toJson() => {
    'repository': repository,
    'token': token,
    if (expires != null) 'expires': expires!.toUtc().toIso8601String(),
  };
}

/// A device's public keys for the approvals (DP-19): its approver key pair
/// (null when it is no approver) and its approval-link key, with the
/// address its link listens on (null when it does not listen).
final class TomSecretsPairingPeerKeys {
  /// The keys.
  const TomSecretsPairingPeerKeys({
    required this.linkKey,
    this.approverKey,
    this.linkAddress,
    this.linkRelay,
    this.linkId,
    this.serviceKey,
    this.slotKey,
    this.realm,
    this.realmName,
    this.serverRealm,
    this.storeKeys,
  });

  /// From [toJson].
  factory TomSecretsPairingPeerKeys.fromJson(Map<String, Object?> json) =>
      TomSecretsPairingPeerKeys(
        linkKey: TomLinkPublicKey.fromJson((json['linkKey']! as Map).cast()),
        approverKey: json['approverKey'] == null
            ? null
            : TomSecretsApproverPublicKey.fromJson(
                (json['approverKey']! as Map).cast(),
              ),
        linkAddress: json['linkAddress'] as String?,
        linkRelay: _linkRelay(json['linkRelay'], json['linkId']),
        linkId: _linkRelay(json['linkRelay'], json['linkId']) == null
            ? null
            : json['linkId'] as String,
        serviceKey: _serviceKey(json['serviceKey']),
        slotKey: _slotKey(json['slotKey']),
        realm: switch (json['realm']) {
          final String uid when tomSecretsRealmUidPattern.hasMatch(uid) => uid,
          _ => null,
        },
        realmName: switch (json['realmName']) {
          final String name when _realmName.hasMatch(name) => name,
          _ => null,
        },
        serverRealm: TomSecretsPairingServerRealm.tryParse(json['serverRealm']),
        storeKeys: TomSecretsPairingStoreKeys.tryParse(json['storeKeys']),
      );

  static final RegExp _realmName = RegExp(r'^[a-z][a-z0-9_-]{0,63}$');

  /// **[C]** A peer's slot public key when it is one that can be read
  /// (base64 of 1,216 bytes); anything else is none (an older peer).
  static String? _slotKey(Object? key) {
    if (key is! String) return null;
    try {
      TomSecretsSlotPublicKey.fromBase64(key);
      return key;
    } on Object {
      return null;
    }
  }

  /// A peer's service key when it is one that can be read (base64 of the
  /// right length); anything else is none (an older peer, or a phone).
  static String? _serviceKey(Object? key) {
    if (key is! String) return null;
    try {
      return base64.decode(key).length == tomSecretsIdentityKeyLength
          ? key
          : null;
    } on FormatException {
      return null;
    }
  }

  /// The relay of a peer's link when it names a relay server and a link id
  /// that can be used; anything else is no relay link (an older peer).
  static String? _linkRelay(Object? relay, Object? id) {
    if (relay is! String || id is! String) return null;
    if (!RegExp(r'^[A-Za-z0-9_-]{8,128}$').hasMatch(id)) return null;
    try {
      final parsed = TomSecretsRelayId.parse(relay);
      return parsed.services.contains(TomSecretsRelayService.link)
          ? parsed.text
          : null;
    } on FormatException {
      return null;
    }
  }

  /// The approval-link public key.
  final TomLinkPublicKey linkKey;

  /// The approver public key, or null for a device that approves nothing.
  final TomSecretsApproverPublicKey? approverKey;

  /// Where its approval link listens (`address:port`), or null.
  final String? linkAddress;

  /// **[C]** The relay server its approval link may also go through
  /// (`tsm:<url>`), or null (part-relay).
  final String? linkRelay;

  /// **[C]** The random link id (128 bits, base64url) of that relay link,
  /// with [linkRelay].
  final String? linkId;

  /// The public identity key of the device's secrets service (base64,
  /// protocol.md 6.1), or null for a device that runs none (a phone) or
  /// names none: each side records the other's with the device, so every
  /// paired device knows every other service's key.
  final String? serviceKey;

  /// **[C]** The device's slot public key (base64): format-2 vault
  /// files get a slot for it. The giving side records it with the device.
  final String? slotKey;

  /// **[D]** The uid of the realm the giving device pairs into (protocol.md
  /// 6.15, 9.8), or null for a legacy realm: the receiving device records it
  /// in its trust material and binds every realm-bound object and approval
  /// link to it.
  final String? realm;

  /// **[D]** The giving device's local name of the realm it pairs into
  /// (protocol.md 6.15, 9.8): the receiving device proposes it as its own
  /// local name for the realm. Null from an older peer.
  final String? realmName;

  /// **[D]** The tsm server realm the giving device's realm lives in
  /// (protocol.md 6.15, 9.8): the receiving device pins the server's
  /// identity key from it and answers with [storeKeys]. Null for a realm
  /// whose primary is a `github:` or `file:` vault.
  final TomSecretsPairingServerRealm? serverRealm;

  /// **[D]** The receiving device's own keys for a server realm (protocol.md
  /// 9.8): the giving device, a client admin, lists them in the realm's
  /// device lists. Null when the giver's realm is no server realm.
  final TomSecretsPairingStoreKeys? storeKeys;

  /// The JSON.
  Map<String, Object?> toJson() => {
    'linkKey': linkKey.toJson(),
    'realm': ?realm,
    'realmName': ?realmName,
    'serverRealm': ?serverRealm?.toJson(),
    'storeKeys': ?storeKeys?.toJson(),
    'serviceKey': ?serviceKey,
    'slotKey': ?slotKey,
    if (approverKey != null) 'approverKey': approverKey!.toJson(),
    'linkAddress': ?linkAddress,
    'linkRelay': ?linkRelay,
    'linkId': ?linkId,
  };
}

/// **[D]** The tsm server realm a giving device's realm lives in
/// (protocol.md 6.15, 9.8): the server's public [address] (the origin its
/// `tsm:` locators name and it signs challenges for), its identity key
/// [identity] (base64), the [client] and the client's [realm]; [reach] the
/// address the giving device reaches it at when not at its public address
/// (a VPN, protocol.md 6.22 R2), which the receiving device takes too.
final class TomSecretsPairingServerRealm {
  /// The server realm.
  const TomSecretsPairingServerRealm({
    required this.address,
    required this.identity,
    required this.client,
    required this.realm,
    this.reach,
  });

  /// From its JSON, or null when [json] is none or cannot be read (an
  /// older peer).
  static TomSecretsPairingServerRealm? tryParse(Object? json) {
    if (json is! Map) return null;
    final address = json['address'];
    final identity = json['identity'];
    final client = json['client'];
    final realm = json['realm'];
    final reach = json['reach'];
    final id = RegExp(r'^[a-z0-9][a-z0-9-]{2,31}$');
    if (address is! String ||
        identity is! String ||
        client is! String ||
        realm is! String ||
        (reach != null && reach is! String) ||
        !id.hasMatch(client) ||
        !id.hasMatch(realm)) {
      return null;
    }
    try {
      if (base64.decode(identity).length != tomSecretsIdentityKeyLength) {
        return null;
      }
    } on FormatException {
      return null;
    }
    final uri = Uri.tryParse(address);
    if (uri == null || !uri.hasScheme || uri.host.isEmpty) return null;
    return TomSecretsPairingServerRealm(
      address: address.replaceFirst(RegExp(r'/$'), ''),
      identity: identity,
      client: client,
      realm: realm,
      reach: reach as String?,
    );
  }

  /// The server's public address, `https://<host>[:<port>]` (also
  /// `tunnel+https://<relay>/<server>` or `e2e+https://<host>`).
  final String address;

  /// The server's identity key, base64.
  final String identity;

  /// The client on the server.
  final String client;

  /// The client's realm.
  final String realm;

  /// Where the giving device reaches the server when not at [address].
  final String? reach;

  /// `tsm:<address>/<client>/<realm>`: the realm's locator without a path.
  String get realmLocator => 'tsm:$address/$client/$realm';

  /// The JSON.
  Map<String, Object?> toJson() => {
    'address': address,
    'identity': identity,
    'client': client,
    'realm': realm,
    'reach': ?reach,
  };
}

/// **[D]** A receiving device's public keys for a server realm (protocol.md
/// 9.8): its [approverKey], which signs its store requests, and its slot
/// key [slotKey] (base64), listed in the realm's device lists.
final class TomSecretsPairingStoreKeys {
  /// The keys.
  const TomSecretsPairingStoreKeys({
    required this.approverKey,
    required this.slotKey,
  });

  /// From its JSON, or null when [json] is none or cannot be read.
  static TomSecretsPairingStoreKeys? tryParse(Object? json) {
    if (json is! Map || json['approverKey'] is! Map) return null;
    final slot = TomSecretsPairingPeerKeys._slotKey(json['slotKey']);
    if (slot == null) return null;
    try {
      return TomSecretsPairingStoreKeys(
        approverKey: TomSecretsApproverPublicKey.fromJson(
          (json['approverKey']! as Map).cast(),
        ),
        slotKey: slot,
      );
    } on Object {
      return null;
    }
  }

  /// The approver public key.
  final TomSecretsApproverPublicKey approverKey;

  /// The slot public key, base64.
  final String slotKey;

  /// The JSON.
  Map<String, Object?> toJson() => {
    'approverKey': approverKey.toJson(),
    'slotKey': slotKey,
  };
}

/// What the giving side hands over (part-sharing, the pairing bundle): the
/// vaults chosen with their keys, the shared configuration, a token pasted
/// for this device, and the giving device's public keys. Never a private
/// approver or link key, a master password, the allow list or the audit log.
final class TomSecretsPairingBundle {
  /// A bundle.
  const TomSecretsPairingBundle({
    required this.vaults,
    required this.giverKeys,
    this.configYaml,
    this.tokens = const [],
    this.vaultVersions = const {},
    this.hostKeys,
  });

  /// From [toJson].
  factory TomSecretsPairingBundle.fromJson(Map<String, Object?> json) =>
      TomSecretsPairingBundle(
        hostKeys: json['hostKeys'] as String?,
        vaults: [
          for (final v in (json['vaults']! as List).cast<Map>())
            TomSecretsPairingVault.fromJson(v.cast()),
        ],
        giverKeys: TomSecretsPairingPeerKeys.fromJson(
          (json['giverKeys']! as Map).cast(),
        ),
        configYaml: json['configYaml'] as String?,
        tokens: [
          for (final t in (json['tokens'] as List? ?? const []).cast<Map>())
            TomSecretsPairingToken.fromJson(t.cast()),
        ],
        vaultVersions: TomSecretsKnownVersions.fromJson(
          json['vaultVersions'],
        ).all,
      );

  /// The vaults, the primary among them when it was chosen.
  final List<TomSecretsPairingVault> vaults;

  /// The giving device's public keys.
  final TomSecretsPairingPeerKeys giverKeys;

  /// The dimension configuration (`tsm.config`, BP-43), or null.
  final String? configYaml;

  /// Tokens pasted for the receiving device.
  final List<TomSecretsPairingToken> tokens;

  /// The highest version the giving device has seen of each vault, by
  /// locator (protocol.md 6.8): the receiving device takes no older file of
  /// them from its first fetch on.
  final Map<String, int> vaultVersions;

  /// A server's bundle (protocol.md 9.8, 6.11): the locator of the key file
  /// `hosts/<device>.tsmx` the giving device writes for it, in place of any
  /// vault ([vaults] is empty: a server never receives the primary's keys,
  /// nor any vault's); null for a device's bundle.
  final String? hostKeys;

  /// Whether this is a server's bundle ([hostKeys]).
  bool get forServer => hostKeys != null;

  /// The JSON sent.
  Map<String, Object?> toJson() => {
    'hostKeys': ?hostKeys,
    'vaults': [for (final v in vaults) v.toJson()],
    'giverKeys': giverKeys.toJson(),
    'configYaml': ?configYaml,
    if (tokens.isNotEmpty) 'tokens': [for (final t in tokens) t.toJson()],
    if (vaultVersions.isNotEmpty) 'vaultVersions': vaultVersions,
  };
}

// ── The protocol ────────────────────────────────────────────────────────

/// Why a pairing ended without a result.
enum TomSecretsPairingFailure {
  /// The code did not match (the key confirmation failed); the code is
  /// burnt.
  wrongCode,

  /// The giving side's user declined the device.
  declined,

  /// The peer speaks another protocol version.
  version,

  /// The peer sent something the protocol does not expect, or a frame did
  /// not open.
  protocol,

  /// The channel ended or a step timed out.
  closed,

  /// The receiving device refused the bundle (it cannot be set up from it,
  /// [TomSecretsPairingRefusal]); nothing was stored there.
  refused,
}

/// Thrown by a receiving side's `keysFor` that cannot take the bundle (a
/// new machine needs the primary, a `github:` primary its token): the
/// giving side is told [reason] and the pairing ends with
/// [TomSecretsPairingFailure.refused] on both sides.
final class TomSecretsPairingRefusal implements Exception {
  /// A refusal for [reason].
  const TomSecretsPairingRefusal(this.reason);

  /// Why, for the user on both sides.
  final String reason;

  @override
  String toString() => 'TomSecretsPairingRefusal: $reason';
}

/// A pairing that ended without a result.
final class TomSecretsPairingException implements Exception {
  /// A failure of [failure] with [message].
  const TomSecretsPairingException(this.failure, this.message);

  /// Why.
  final TomSecretsPairingFailure failure;

  /// For the user and the log.
  final String message;

  @override
  String toString() => 'TomSecretsPairingException(${failure.name}): $message';
}

/// What a pairing gave the receiving side.
final class TomSecretsPairingReceived {
  TomSecretsPairingReceived._(this.giver, this.bundle, this.tokenKey);

  /// The giving device's name.
  final String giver;

  /// The bundle.
  final TomSecretsPairingBundle bundle;

  /// The approval-token key both sides derived (32 bytes, TD-3).
  final Uint8List tokenKey;
}

/// What a pairing gave the giving side.
final class TomSecretsPairingGiven {
  TomSecretsPairingGiven._(
    this.receiver,
    this.receiverKeys,
    this.tokenKey, {
    this.receiverPlatform,
    this.receiverServer = false,
  });

  /// Whether the receiving device is a server pairing in server mode
  /// (protocol.md 9.8): it got a server's bundle.
  final bool receiverServer;

  /// The receiving device's name.
  final String receiver;

  /// The receiving device's platform (`macos`, `linux`, `windows`, `ios`,
  /// `android`), as its `done` answer names it; null when it named none
  /// (an older device) or none that reads as a platform.
  final String? receiverPlatform;

  /// The receiving device's public keys.
  final TomSecretsPairingPeerKeys receiverKeys;

  /// The approval-token key both sides derived (32 bytes, TD-3).
  final Uint8List tokenKey;
}

/// What a platform name in a pairing's `done` answer may be (Dart's
/// `Platform.operatingSystem`: `macos`, `linux`, `windows`, `ios`,
/// `android`, ...).
final _platformName = RegExp(r'^[a-z][a-z0-9_]{0,31}$');

/// The giving side of a pairing over [channel] (part-sharing): it showed
/// [code]; [device] is its name. After the receiver proved the code and the
/// session key stands, [bundleFor] is asked with the receiver's name (the
/// user confirms the device and chooses what it gets); null declines. A
/// receiver pairing as a server (protocol.md 9.8; its role is bound into
/// the exchange, so it cannot be changed on the way) is asked through
/// [serverBundleFor] instead, which must answer a server's bundle; without
/// it a server is declined. The bundle goes over, the receiver answers with
/// its public keys. Throws [TomSecretsPairingException]; a wrong code fails
/// at the key confirmation.
Future<TomSecretsPairingGiven> tomSecretsGivePairing(
  TomLinkChannel channel, {
  required TomSecretsPairingCode code,
  required String device,
  required Future<TomSecretsPairingBundle?> Function(String receiver) bundleFor,
  Future<TomSecretsPairingBundle?> Function(String receiver)? serverBundleFor,
  Duration timeout = const Duration(seconds: 30),
  BigInt? y,
}) async {
  final frames = _PairingFrames(channel, TomLinkFrameReader(channel));
  try {
    final pairing = await tomPairingGive(
      frames,
      protocol: tomSecretsPairingProtocol,
      code: code,
      device: device,
      roles: const {tomSecretsPairingServerRole},
      timeout: timeout,
      y: y,
    );
    final io = pairing.io;
    final session = pairing.session.key;
    final receiver = pairing.peer;
    final server = pairing.role == tomSecretsPairingServerRole;

    final bundle = server
        ? await serverBundleFor?.call(receiver)
        : await bundleFor(receiver);
    if (bundle != null && bundle.forServer != server) {
      io.seal(session, 'B', {'op': 'declined'});
      throw TomSecretsPairingException(
        TomSecretsPairingFailure.protocol,
        server
            ? 'a server gets a server\'s bundle'
            : 'a server\'s bundle goes to a server only',
      );
    }
    if (bundle == null) {
      io.seal(session, 'B', {'op': 'declined'});
      throw const TomSecretsPairingException(
        TomSecretsPairingFailure.declined,
        'the device was declined',
      );
    }
    io.seal(session, 'B', {'op': 'bundle', 'bundle': bundle.toJson()});
    final done = await io.sealed(session, 'A', null);
    if (done['op'] == 'refused') {
      throw TomSecretsPairingException(
        TomSecretsPairingFailure.refused,
        'the other device refused the bundle: ${done['reason']}',
      );
    }
    if (done['op'] != 'done') {
      throw TomSecretsPairingException(
        TomSecretsPairingFailure.protocol,
        'expected done, got ${done['op']}',
      );
    }
    final receiverKeys = TomSecretsPairingPeerKeys.fromJson(
      (done['keys']! as Map).cast(),
    );
    final platform = done['platform'];
    return TomSecretsPairingGiven._(
      receiver,
      receiverKeys,
      _tokenKey(session),
      receiverPlatform: platform is String && _platformName.hasMatch(platform)
          ? platform
          : null,
      receiverServer: server,
    );
  } on TomSecureLinkException catch (e) {
    throw _pairingError(e);
  } on FormatException catch (e) {
    throw TomSecretsPairingException(
      TomSecretsPairingFailure.protocol,
      e.message,
    );
  } finally {
    await frames.reader.cancel();
    await channel.close();
  }
}

/// The receiving side of a pairing over [channel]: the user typed [code];
/// [device] is its name. After the giving side proved the code and the
/// session key stands, the giving side's bundle arrives; [keysFor] answers
/// with this device's public keys (made by then, e.g. a fresh trust
/// material's). Nothing of the bundle is to be stored before this returns.
/// Its `done` answer names this device's [platform] (default: the one it
/// runs on), which the giving side records in its device record.
/// Throws [TomSecretsPairingException].
Future<TomSecretsPairingReceived> tomSecretsReceivePairing(
  TomLinkChannel channel, {
  required TomSecretsPairingCode code,
  required String device,
  String? platform,
  required Future<TomSecretsPairingPeerKeys> Function(
    String giver,
    TomSecretsPairingBundle bundle,
  )
  keysFor,
  Duration timeout = const Duration(minutes: 5),
  BigInt? x,
  bool server = false,
}) async {
  final frames = _PairingFrames(channel, TomLinkFrameReader(channel));
  try {
    final pairing = await tomPairingReceive(
      frames,
      protocol: tomSecretsPairingProtocol,
      code: code,
      device: device,
      role: server ? tomSecretsPairingServerRole : null,
      timeout: timeout,
      x: x,
    );
    final io = pairing.io;
    final session = pairing.session.key;
    final giver = pairing.peer;

    final m = await io.sealed(session, 'B', null);
    if (m['op'] == 'declined') {
      throw const TomSecretsPairingException(
        TomSecretsPairingFailure.declined,
        'the other device declined the pairing',
      );
    }
    if (m['op'] != 'bundle') {
      throw TomSecretsPairingException(
        TomSecretsPairingFailure.protocol,
        'expected the bundle, got ${m['op']}',
      );
    }
    final bundle = TomSecretsPairingBundle.fromJson(
      (m['bundle']! as Map).cast(),
    );
    if (bundle.forServer != server) {
      final reason = server
          ? 'a server takes a server\'s bundle only'
          : 'a server\'s bundle is for a server';
      io.seal(session, 'A', {'op': 'refused', 'reason': reason});
      throw TomSecretsPairingException(
        TomSecretsPairingFailure.refused,
        reason,
      );
    }
    final TomSecretsPairingPeerKeys mine;
    try {
      mine = await keysFor(giver, bundle);
    } on TomSecretsPairingRefusal catch (e) {
      io.seal(session, 'A', {'op': 'refused', 'reason': e.reason});
      throw TomSecretsPairingException(
        TomSecretsPairingFailure.refused,
        e.reason,
      );
    }
    io.seal(session, 'A', {
      'op': 'done',
      'keys': mine.toJson(),
      'platform': platform ?? Platform.operatingSystem,
    });
    return TomSecretsPairingReceived._(giver, bundle, _tokenKey(session));
  } on TomSecureLinkException catch (e) {
    throw _pairingError(e);
  } on FormatException catch (e) {
    throw TomSecretsPairingException(
      TomSecretsPairingFailure.protocol,
      e.message,
    );
  } finally {
    await frames.reader.cancel();
    await channel.close();
  }
}

/// The receiving side's role in a pairing as a server (protocol.md 9.8),
/// bound into its SPAKE2 identity.
const String tomSecretsPairingServerRole = 'server';

/// The key the bundle's tokens are sealed under: HKDF of the session key
/// under `tsm-pair-token-key-v1`.
Uint8List _tokenKey(Uint8List session) =>
    tomHybridDeriveKey(session, 'tsm-pair-token-key-v1');

/// `tom_secure_link`'s failure [e] in tsm's words.
TomSecretsPairingException _pairingError(TomSecureLinkException e) =>
    TomSecretsPairingException(switch (e.failure) {
      TomSecureLinkFailure.wrongCode => TomSecretsPairingFailure.wrongCode,
      TomSecureLinkFailure.version => TomSecretsPairingFailure.version,
      _ => TomSecretsPairingFailure.protocol,
    }, e.message);

/// The frames of one pairing over a channel: a channel that ends (or a
/// frame that does not come in time) is told as `closed`, a relay that
/// failed as itself, which the app names (part-relay).
final class _PairingFrames implements TomHandshakeFrames {
  _PairingFrames(this.channel, this.reader);

  final TomLinkChannel channel;
  final TomLinkFrameReader reader;

  @override
  void send(Uint8List frame) => channel.send(tomLinkFrame(frame));

  @override
  Future<Uint8List?> next(Duration timeout) async {
    final frame = await reader.next(timeout);
    if (frame != null) return frame;
    final error = reader.error;
    if (error is TomSecretsRelayException) throw error;
    throw const TomSecretsPairingException(
      TomSecretsPairingFailure.closed,
      'the other device closed the pairing or did not answer in time',
    );
  }
}

// ── Pairing with a service for remote admin (protocol.md 6.9) ────────────

/// The purpose a remote-admin pairing names in its `hello`.
const String tomSecretsRemoteAdminPurpose = 'remote-admin';

/// What the service learns from a remote-admin pairing: the app device's
/// name and its admin link key.
final class TomSecretsRemoteAdminDevicePaired {
  const TomSecretsRemoteAdminDevicePaired._(this.device, this.linkKey);

  /// The app device's name.
  final String device;

  /// Its public admin link key.
  final TomLinkPublicKey linkKey;
}

/// What the app learns from a remote-admin pairing: the service's name,
/// identity key (to pin, protocol.md 6.1) and admin link key.
final class TomSecretsRemoteAdminServicePaired {
  const TomSecretsRemoteAdminServicePaired._(
    this.service,
    this.identityKey,
    this.linkKey,
  );

  /// The service's name (its host).
  final String service;

  /// The service's public identity key.
  final Uint8List identityKey;

  /// The service's public admin link key.
  final TomLinkPublicKey linkKey;
}

/// The service's side of a remote-admin pairing over [channel], whose first
/// frame ([tomSecretsRemotePairFrame]) [frames] has read: the user of `tsm
/// remote pair` holds [code]; [service] is the service's name. After the
/// code and the session key stand, the app device sends its admin link key
/// and gets [identityKey] and [linkKey]. Throws [TomSecretsPairingException];
/// a wrong code fails at the key confirmation.
Future<TomSecretsRemoteAdminDevicePaired> tomSecretsGiveRemoteAdminPairing(
  TomLinkChannel channel,
  TomLinkFrameReader frames, {
  required TomSecretsPairingCode code,
  required String service,
  required Uint8List identityKey,
  required TomLinkPublicKey linkKey,
  Duration timeout = const Duration(seconds: 30),
}) async {
  final pairingFrames = _PairingFrames(channel, frames);
  try {
    final pairing = await tomPairingGive(
      pairingFrames,
      protocol: tomSecretsPairingProtocol,
      code: code,
      device: service,
      purpose: tomSecretsRemoteAdminPurpose,
      timeout: timeout,
    );
    final io = pairing.io;
    final session = pairing.session.key;
    final peer = pairing.peer;
    final m = await io.sealed(session, 'A', 'device');
    final deviceKey = TomLinkPublicKey.fromJson((m['linkKey']! as Map).cast());
    io.seal(session, 'B', {
      'op': 'service',
      'identityKey': base64.encode(identityKey),
      'linkKey': linkKey.toJson(),
    });
    return TomSecretsRemoteAdminDevicePaired._(peer, deviceKey);
  } on TomSecretsPairingException {
    rethrow;
  } on TomSecureLinkException catch (e) {
    throw _pairingError(e);
  } on Object catch (e) {
    throw TomSecretsPairingException(
      TomSecretsPairingFailure.protocol,
      e is FormatException ? e.message : 'the device sent no link key',
    );
  } finally {
    await frames.cancel();
    await channel.close();
  }
}

/// The app's side of a remote-admin pairing over [channel] (nothing sent
/// yet): the user typed [code]; [device] is this app device's name and
/// [linkKey] its admin link key. Throws [TomSecretsPairingException].
Future<TomSecretsRemoteAdminServicePaired> tomSecretsReceiveRemoteAdminPairing(
  TomLinkChannel channel, {
  required TomSecretsPairingCode code,
  required String device,
  required TomLinkPublicKey linkKey,
  Duration timeout = const Duration(seconds: 30),
}) async {
  final frames = TomLinkFrameReader(channel);
  try {
    channel.send(tomLinkFrame(utf8.encode(tomSecretsRemotePairFrame)));
    final pairing = await tomPairingReceive(
      _PairingFrames(channel, frames),
      protocol: tomSecretsPairingProtocol,
      code: code,
      device: device,
      purpose: tomSecretsRemoteAdminPurpose,
      timeout: timeout,
    );
    final io = pairing.io;
    final session = pairing.session.key;
    final peer = pairing.peer;
    io.seal(session, 'A', {'op': 'device', 'linkKey': linkKey.toJson()});
    final m = await io.sealed(session, 'B', 'service');
    final identityKey = tomBase64Member(m['identityKey']);
    if (identityKey.length != tomSecretsIdentityKeyLength) {
      throw const FormatException('not an identity key');
    }
    return TomSecretsRemoteAdminServicePaired._(
      peer,
      identityKey,
      TomLinkPublicKey.fromJson((m['linkKey']! as Map).cast()),
    );
  } on TomSecretsPairingException {
    rethrow;
  } on TomSecureLinkException catch (e) {
    throw _pairingError(e);
  } on Object catch (e) {
    throw TomSecretsPairingException(
      TomSecretsPairingFailure.protocol,
      e is FormatException ? e.message : 'the service sent no keys',
    );
  } finally {
    await frames.cancel();
    await channel.close();
  }
}

/// [tomSecretsReceiveRemoteAdminPairing] over a new TCP connection to
/// [host]:[port] (the address `tsm remote pair` printed). A connection that
/// cannot be made throws [TomSecretsPairingException] (`closed`).
Future<TomSecretsRemoteAdminServicePaired>
tomSecretsReceiveRemoteAdminPairingAt(
  String host,
  int port, {
  required TomSecretsPairingCode code,
  required String device,
  required TomLinkPublicKey linkKey,
  Duration timeout = const Duration(seconds: 30),
}) async {
  final Socket socket;
  try {
    socket = await tomSecretsRemoteSocket(host, port, timeout);
  } on TomSecretsLinkException catch (e) {
    throw TomSecretsPairingException(
      TomSecretsPairingFailure.closed,
      e.message,
    );
  }
  return tomSecretsReceiveRemoteAdminPairing(
    TomSocketChannel(socket),
    code: code,
    device: device,
    linkKey: linkKey,
    timeout: timeout,
  );
}

// ── The pairing window ──────────────────────────────────────────────────

/// Whether [address] is a LAN or VPN address a pairing window may listen
/// on: a private IPv4 address (10/8, which the fleet's VPN uses, 172.16/12,
/// 192.168/16) or an IPv6 unique local address (fc00::/7); never a public,
/// loopback or wildcard address (part-sharing).
bool tomSecretsIsPairingAddress(InternetAddress address) {
  final b = address.rawAddress;
  if (address.type == InternetAddressType.IPv4) {
    return b[0] == 10 ||
        (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
        (b[0] == 192 && b[1] == 168);
  }
  if (address.type == InternetAddressType.IPv6) return (b[0] & 0xfe) == 0xfc;
  return false;
}

/// This machine's LAN and VPN addresses ([tomSecretsIsPairingAddress]).
Future<List<InternetAddress>> tomSecretsPairingAddresses() async => [
  for (final i in await NetworkInterface.list(includeLinkLocal: false))
    for (final a in i.addresses)
      if (tomSecretsIsPairingAddress(a)) a,
];

/// The giving side's pairing window (part-sharing, part-relay): it listens
/// on the addresses given (the LAN and VPN ones,
/// [tomSecretsPairingAddresses]) and, when given, waits on a relay channel
/// hosted under the code's number; it takes the first device that comes —
/// a connection, or the relay's other side — and runs
/// [tomSecretsGivePairing] with it. Anything after is refused (the other
/// way is closed), and the window closes after that one attempt (the code
/// is burnt, right or wrong) or when [window] ends.
final class TomSecretsPairingWindow {
  TomSecretsPairingWindow._(
    this._servers,
    this.port,
    this.addresses,
    this.relayChannel,
  );

  final List<ServerSocket> _servers;

  /// The relay channel the window also waits on, or null.
  final TomSecretsPairingChannel? relayChannel;

  /// The error the relay failed with before anyone came (the window stays
  /// open on the LAN), or null.
  Object? relayError;
  final Completer<TomSecretsPairingGiven> _result = Completer();
  Timer? _timer;
  bool _taken = false;

  /// The port it listens on (the same on every address).
  final int port;

  /// The addresses it listens on.
  final List<InternetAddress> addresses;

  /// Opens a window on [addresses] (at [port], 0: one the system picks) for
  /// [code], this machine being [device]; [bundleFor] as for
  /// [tomSecretsGivePairing]. With [relayChannel] (hosted on a relay under
  /// the code's number, `TomSecretsRelay.host`) it also waits there, and
  /// [addresses] may be empty (a relay only); a pairing over the relay gets
  /// [relayStepTimeout] per step. Throws [ArgumentError] for an address that
  /// is no LAN or VPN address, or for no address and no relay,
  /// [SocketException] when none can be bound.
  static Future<TomSecretsPairingWindow> open({
    required List<InternetAddress> addresses,
    required TomSecretsPairingCode code,
    required String device,
    required Future<TomSecretsPairingBundle?> Function(String receiver)
    bundleFor,
    Future<TomSecretsPairingBundle?> Function(String receiver)? serverBundleFor,
    int port = 0,
    Duration window = tomSecretsPairingWindow,
    Duration stepTimeout = const Duration(seconds: 30),
    bool allowLoopback = false,
    TomSecretsPairingChannel? relayChannel,
    Duration relayStepTimeout = const Duration(minutes: 2),
  }) async {
    if (addresses.isEmpty && relayChannel == null) {
      throw ArgumentError.value(addresses, 'addresses', 'none to listen on');
    }
    if (relayChannel != null && relayChannel.nameplate != code.relayNameplate) {
      throw ArgumentError.value(
        relayChannel.nameplate,
        'relayChannel',
        'not hosted under the code\'s nameplate ${code.relayNameplate}',
      );
    }
    for (final a in addresses) {
      if (!tomSecretsIsPairingAddress(a) && !(allowLoopback && a.isLoopback)) {
        throw ArgumentError.value(a, 'addresses', 'no LAN or VPN address');
      }
    }
    final servers = <ServerSocket>[];
    var chosen = port;
    for (final a in addresses) {
      try {
        final server = await ServerSocket.bind(a, chosen);
        chosen = server.port;
        servers.add(server);
      } on SocketException {
        if (servers.isEmpty && a == addresses.last) rethrow;
      }
    }
    final w = TomSecretsPairingWindow._(servers, chosen, [
      for (final s in servers) s.address,
    ], relayChannel);
    void give(TomLinkChannel channel, Duration timeout) {
      unawaited(
        tomSecretsGivePairing(
              channel,
              code: code,
              device: device,
              bundleFor: bundleFor,
              serverBundleFor: serverBundleFor,
              timeout: timeout,
            )
            .then(
              (given) {
                if (!w._result.isCompleted) w._result.complete(given);
              },
              onError: (Object e, StackTrace s) {
                if (!w._result.isCompleted) w._result.completeError(e, s);
              },
            )
            .whenComplete(() => w._timer?.cancel()),
      );
    }

    if (relayChannel != null) {
      unawaited(
        relayChannel.joined.then(
          (_) {
            if (w._taken) {
              unawaited(relayChannel.close());
              return;
            }
            w._taken = true;
            unawaited(w._closeServers());
            give(relayChannel, relayStepTimeout);
          },
          onError: (Object e, StackTrace s) {
            if (w._taken || w._result.isCompleted) return;
            // The relay failed before anyone came: a window on the LAN
            // stays open there (the app shows [relayError]); a window on
            // the relay alone ends with it.
            w.relayError = e;
            if (w._servers.isEmpty) w._result.completeError(e, s);
          },
        ),
      );
    }
    w._timer = Timer(window, () {
      if (!w._result.isCompleted) {
        w._result.completeError(
          const TomSecretsPairingException(
            TomSecretsPairingFailure.closed,
            'the pairing window closed',
          ),
        );
      }
      unawaited(w.close());
    });
    for (final server in servers) {
      server.listen((socket) {
        if (w._taken) {
          // A second connection while one runs, or after: refused.
          socket.destroy();
          return;
        }
        w._taken = true;
        // The code is burnt: nothing else connects, the relay is left.
        unawaited(w._closeServers());
        unawaited(w.relayChannel?.close());
        give(TomSocketChannel(socket), stepTimeout);
      });
    }
    return w;
  }

  /// What the pairing gave, or the [TomSecretsPairingException] it ended
  /// with (`closed` when the window ended without a connection).
  Future<TomSecretsPairingGiven> get result => _result.future;

  Future<void> _closeServers() async {
    for (final s in _servers) {
      await s.close();
    }
  }

  /// Closes the window (a pairing already running goes on).
  Future<void> close() async {
    _timer?.cancel();
    await _closeServers();
    if (!_taken) await relayChannel?.close();
    if (!_result.isCompleted && !_taken) {
      _result.completeError(
        const TomSecretsPairingException(
          TomSecretsPairingFailure.closed,
          'the pairing window closed',
        ),
      );
    }
  }
}

/// The receiving side connecting to a pairing window at [address]:[port]
/// ([tomSecretsReceivePairing] over TCP). Throws
/// [TomSecretsPairingException] (`closed` when nothing answers there).
Future<TomSecretsPairingReceived> tomSecretsReceivePairingAt(
  String address,
  int port, {
  required TomSecretsPairingCode code,
  required String device,
  required Future<TomSecretsPairingPeerKeys> Function(
    String giver,
    TomSecretsPairingBundle bundle,
  )
  keysFor,
  Duration connectTimeout = const Duration(seconds: 10),
  bool server = false,
}) async {
  final Socket socket;
  try {
    socket = await Socket.connect(address, port, timeout: connectTimeout);
  } on SocketException catch (e) {
    throw TomSecretsPairingException(
      TomSecretsPairingFailure.closed,
      'cannot reach $address:$port: ${e.message} (same network or the VPN?)',
    );
  }
  return tomSecretsReceivePairing(
    TomSocketChannel(socket),
    code: code,
    device: device,
    keysFor: keysFor,
    server: server,
  );
}

/// The receiving side through [relay] (part-relay): joins the pairing hosted
/// under [code]'s number and runs [tomSecretsReceivePairing] over the
/// channel. Throws [TomSecretsRelayException] when the relay fails (it names
/// the relay), [TomSecretsPairingException] otherwise.
Future<TomSecretsPairingReceived> tomSecretsReceivePairingVia(
  TomSecretsRelay relay, {
  required TomSecretsPairingCode code,
  required String device,
  required Future<TomSecretsPairingPeerKeys> Function(
    String giver,
    TomSecretsPairingBundle bundle,
  )
  keysFor,
  Duration timeout = const Duration(minutes: 5),
  bool server = false,
}) async {
  final channel = await relay.join(code.relayNameplate);
  return tomSecretsReceivePairing(
    channel,
    code: code,
    device: device,
    keysFor: keysFor,
    timeout: timeout,
    server: server,
  );
}
