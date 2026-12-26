// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A device admitted to a tsm server by an invitation (protocol.md
/// 6.19): the server's identity key fetched and checked against the link,
/// the redemption over the WebSocket `/v1/invite/<invitation>` (SPAKE2
/// over the link secret and the code, ML-KEM-768 inside, the server's
/// proof, the enrolment), then the client's first realm written: an empty
/// primary under the master password chosen here, with a signed write, and
/// its first device list signed by the device's new approver key. The
/// device's realm keys (approver and slot key) are kept inside that primary
/// and nowhere else.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:tom_kdbx_store/tom_kdbx_store.dart';
import 'package:tom_secrets_age/tom_secrets_age.dart';
import 'package:tom_secrets_client/admin.dart' show tomSecretsIdentityWordList;
import 'package:tom_secure_link/tom_secure_link.dart' show tomLinkFrame;

import 'realm_uid.dart';
import 'new_vault.dart';
import 'outer.dart' show TomSecretsSlotKeyPair;
import 'primary.dart' show tomSecretsProductGroup;
import 'store_client.dart';
import 'tunnel_proxy.dart';
import 'vault_version.dart';

/// The title of the entry in the realm's primary (under `.tom-secrets`)
/// that keeps this device's realm keys.
const String tomSecretsRealmDeviceTitle = 'realm-device';

/// The vault path of a realm's primary on the server.
const String tomSecretsRealmPrimaryVault = 'primary.kdbx';

/// The code [typed] in its normal form, or null when it is no code (8
/// digits, or 4 identity words).
String? tomSecretsInvitationNormalCode(String typed) =>
    tomSecretsInvitationCode(typed, tomSecretsIdentityWordList.toSet());

/// Whether [address] may be used without TLS: a loopback address only (a
/// test, or a server on this machine).
bool _loopback(Uri address) {
  final host = address.host;
  if (host == 'localhost') return true;
  final ip = InternetAddress.tryParse(host);
  return ip != null && ip.isLoopback;
}

/// The address a device reaches the server of [link] at: [address] when
/// given (another address of the same server, e.g. on a VPN; `http` only on
/// a loopback address), else the link's. For a link through a tunnel, the
/// relay's address; behind a third-party tunnel (`e2e`), the server's
/// public address there.
Uri tomSecretsInvitationAddress(
  TomSecretsInvitationLink link, [
  String? address,
]) {
  final uri = Uri.parse(address ?? link.address);
  if (uri.scheme != 'https' && !(uri.scheme == 'http' && _loopback(uri))) {
    throw const TomSecretsInvitationException(
      TomSecretsInvitationFailure.protocol,
      'the server is reached over https (http only on a loopback address)',
    );
  }
  return uri.replace(path: '', query: null, fragment: null);
}

/// The server an invitation names, its identity key proven to have the
/// link's fingerprint.
final class TomSecretsInvitationServer {
  TomSecretsInvitationServer._(
    this.address,
    this.publicAddress,
    this.identity, [
    this._proxy,
  ]);

  /// The server of an admission file (protocol.md 6.23): reached at
  /// [address], known by [publicAddress], its [identity] pinned.
  TomSecretsInvitationServer.reached(
    this.address,
    this.publicAddress,
    this.identity, [
    this._proxy,
  ]);

  final TomSecretsTunnelProxy? _proxy;

  /// Ends the way to the server (a tunnel's proxy).
  Future<void> close() async => _proxy?.close();

  /// Where it is reached.
  final Uri address;

  /// The address the link names: the one the server signs its challenges
  /// for and a `tsm:` locator of it names, whichever address reaches it
  /// (through a tunnel `tunnel+https://<relay>/<server>`).
  final Uri publicAddress;

  /// Its public identity key.
  final Uint8List identity;

  /// Its fingerprint (the link's).
  String get fingerprint => tomSecretsInvitationFingerprint(identity);
}

/// Fetches the identity key of [link]'s server (`GET /v1/identity` at
/// [address], default the link's) and checks its fingerprint against the
/// link's before anything else is sent: a server that is not the link's is
/// refused (`service_impostor`).
Future<TomSecretsInvitationServer> tomSecretsInvitationServer(
  TomSecretsInvitationLink link, {
  String? address,
}) async {
  final base = tomSecretsInvitationAddress(link, address);
  if (link.via == TomSecretsInvitationVia.tunnel ||
      link.via == TomSecretsInvitationVia.e2e) {
    // R3 (protocol.md 6.22): the relay names the server and its keys; R4:
    // the server key is read through the third-party tunnel. The proxy
    // checks them against the link's fingerprint before anything is sent,
    // and every request runs end to end to the server link key.
    final TomSecretsTunnelProxy proxy;
    try {
      proxy = link.via == TomSecretsInvitationVia.e2e
          ? await TomSecretsTunnelProxy.openE2e(
              host: base.toString(),
              server: link.fingerprint,
              knownAs: link.address,
            )
          : await TomSecretsTunnelProxy.open(
              relay: base.toString(),
              server: link.fingerprint,
            );
    } on TomSecretsTunnelUnavailable catch (e) {
      throw TomSecretsInvitationException(
        e.impostor
            ? TomSecretsInvitationFailure.impostor
            : TomSecretsInvitationFailure.protocol,
        e.message,
        reason: e.impostor ? 'service_impostor' : 'tunnel',
      );
    }
    return TomSecretsInvitationServer._(
      proxy.address,
      proxy.publicAddress,
      proxy.identity,
      proxy,
    );
  }
  final json = await TomSecretsStoreClient.getJson(
    base.replace(path: '/v1/identity'),
  );
  final Uint8List identity;
  try {
    identity = base64.decode(json['identity']! as String);
  } on Object {
    throw const TomSecretsInvitationException(
      TomSecretsInvitationFailure.protocol,
      'the server answered no identity key',
    );
  }
  if (tomSecretsInvitationFingerprint(identity) != link.fingerprint) {
    throw const TomSecretsInvitationException(
      TomSecretsInvitationFailure.impostor,
      'the server\'s identity key is not the one the link names',
      reason: 'service_impostor',
    );
  }
  return TomSecretsInvitationServer._(base, Uri.parse(link.address), identity);
}

/// The keys a device makes for a realm: its approver key (Ed25519 +
/// ML-DSA-65) and its slot key (X-Wing).
final class TomSecretsRealmDeviceKeys {
  TomSecretsRealmDeviceKeys._(
    this._ed25519Seed,
    this._mlDsaSeed,
    this.approver,
    this.slot,
  );

  /// New keys from the OS's secure generator.
  static Future<TomSecretsRealmDeviceKeys> generate() async {
    final r = Random.secure();
    List<int> seed() => [for (var i = 0; i < 32; i++) r.nextInt(256)];
    final ed = seed();
    final ml = seed();
    return TomSecretsRealmDeviceKeys._(
      ed,
      ml,
      await TomSecretsApproverKey.fromSeeds(ed, ml),
      await TomSecretsSlotKeyPair.generate(),
    );
  }

  /// The keys kept as [json] ([toSecretJson]).
  static Future<TomSecretsRealmDeviceKeys> fromSecretJson(
    Map<String, Object?> json,
  ) async {
    final ed = base64.decode(json['ed25519Seed']! as String);
    final ml = base64.decode(json['mlDsaSeed']! as String);
    return TomSecretsRealmDeviceKeys._(
      ed,
      ml,
      await TomSecretsApproverKey.fromSeeds(ed, ml),
      await TomSecretsSlotKeyPair.fromSecret(
        base64.decode(json['slotSecret']! as String),
      ),
    );
  }

  final List<int> _ed25519Seed;
  final List<int> _mlDsaSeed;

  /// The approver key: it signs the device's store requests and, as a
  /// client admin, the realm's device lists.
  final TomSecretsApproverKey approver;

  /// The slot key: format-2 vaults of the realm get a slot for it.
  final TomSecretsSlotKeyPair slot;

  /// The approver key's seeds (Ed25519, then ML-DSA-65, 32 bytes each): a
  /// server realm's record (`TomSecretsServerRealm.realmKey`) keeps them.
  Uint8List get approverSeeds =>
      Uint8List.fromList([..._ed25519Seed, ..._mlDsaSeed]);

  /// The secret halves as JSON, kept only inside the realm's primary.
  Map<String, Object?> toSecretJson() => {
    'ed25519Seed': base64.encode(_ed25519Seed),
    'mlDsaSeed': base64.encode(_mlDsaSeed),
    'slotSecret': base64.encode(slot.secret),
  };

  /// The public halves an enrolment sends.
  Map<String, Object?> enrolKeys() => {
    'approverKey': approver.publicKey.toJson(),
    'slotKey': base64.encode(slot.publicKey.bytes),
  };
}

/// What the realm's first device creates (`create` of the enrolment): a
/// realm of [storage] (`local` or `github` with [repository] and [token]),
/// named [realm] (default `main` on the server).
final class TomSecretsInvitationCreate {
  /// The first realm to create.
  const TomSecretsInvitationCreate({
    this.realm,
    this.storage = 'local',
    this.repository,
    this.token,
  });

  /// Its id, or null for the server's default.
  final String? realm;

  /// `local` or `github`.
  final String storage;

  /// `github`: `owner/name`.
  final String? repository;

  /// `github`: a fine-grained token for [repository].
  final String? token;

  /// The `create` member.
  Map<String, Object?> toJson() => {
    'realm': ?realm,
    'storage': storage,
    'repository': ?repository,
    'token': ?token,
  };
}

/// A device admitted by an invitation.
final class TomSecretsInvitationAdmission {
  TomSecretsInvitationAdmission._({
    required this.server,
    required this.device,
    required this.keys,
    required this.enrolled,
  });

  /// An admission by files (protocol.md 6.23): the answer's [enrolled]
  /// members, the device's [keys], the [server] reached by the answer's
  /// reach.
  TomSecretsInvitationAdmission.byFile({
    required this.server,
    required this.device,
    required this.keys,
    required this.enrolled,
  });

  /// The server, its identity key proven twice (fetched under the link's
  /// fingerprint, then by its signature in the handshake).
  final TomSecretsInvitationServer server;

  /// This device's name.
  final String device;

  /// The device's realm keys.
  final TomSecretsRealmDeviceKeys keys;

  /// The server's answer: `client`, `clientName`, `realm`, `storage`,
  /// `admins`.
  final Map<String, Object?> enrolled;

  /// The client's id.
  String get client => enrolled['client']! as String;

  /// The realm's id.
  String get realm => enrolled['realm']! as String;
}

/// The WebSocket of a redemption as a frame channel: each binary message
/// one approval-link frame (a 4-byte length, then the frame); text
/// messages (a proxy's or the relay's keepalive) ignored.
final class _SocketChannel implements TomSecretsHandshakeChannel {
  _SocketChannel(this._socket) {
    _subscription = _socket.listen(
      (m) {
        if (m is List<int>) _add(Uint8List.fromList(m));
      },
      onDone: _end,
      onError: (Object _) => _end(),
      cancelOnError: true,
    );
  }

  final WebSocket _socket;
  late final StreamSubscription<Object?> _subscription;
  final List<Uint8List> _frames = [];
  Completer<void>? _waiting;
  bool _ended = false;

  void _add(Uint8List message) {
    if (message.length < 4) return _end();
    final length = ByteData.sublistView(message).getUint32(0);
    if (length != message.length - 4) return _end();
    _frames.add(message.sublist(4));
    _wake();
  }

  void _end() {
    _ended = true;
    _wake();
  }

  void _wake() {
    final w = _waiting;
    _waiting = null;
    if (w != null && !w.isCompleted) w.complete();
  }

  @override
  void send(Uint8List frame) {
    if (!_ended) _socket.add(tomLinkFrame(frame));
  }

  @override
  Future<Uint8List?> next(Duration timeout) async {
    while (_frames.isEmpty) {
      if (_ended) return null;
      final w = _waiting = Completer<void>();
      try {
        await w.future.timeout(timeout);
      } on TimeoutException {
        return null;
      }
    }
    return _frames.removeAt(0);
  }

  Future<void> close() async {
    await _subscription.cancel();
    await _socket.close();
  }
}

/// Redeems [link] with the [code] the user typed (from another channel):
/// checks the server's identity key against the link first, then runs the
/// handshake and enrols this [device] ([platform]) with new realm keys,
/// creating [create] when given (else taking the realm the owner prepared).
/// [address] reaches the same server at another address. Throws
/// [TomSecretsInvitationException] (also for a code that is no code).
Future<TomSecretsInvitationAdmission> tomSecretsAdmitByInvitation({
  required TomSecretsInvitationLink link,
  required String code,
  required String device,
  required String platform,
  TomSecretsInvitationCreate? create,
  String? address,
  TomSecretsInvitationServer? server,
  Duration timeout = const Duration(seconds: 30),
}) async {
  final normal = tomSecretsInvitationNormalCode(code);
  if (normal == null) {
    throw const TomSecretsInvitationException(
      TomSecretsInvitationFailure.protocol,
      'the code is 8 digits or 4 words',
      reason: 'code',
    );
  }
  final checked =
      server ?? await tomSecretsInvitationServer(link, address: address);
  final keys = await TomSecretsRealmDeviceKeys.generate();
  final WebSocket socket;
  try {
    socket = await WebSocket.connect(
      link.socketUri(checked.address.toString()).toString(),
    ).timeout(timeout);
  } on Object catch (e) {
    if (server == null) await checked.close();
    throw TomSecretsInvitationException(
      TomSecretsInvitationFailure.protocol,
      'the server cannot be reached: $e',
    );
  }
  final channel = _SocketChannel(socket);
  try {
    final redeemed = await tomSecretsInvitationRedeem(
      channel,
      link: link,
      normalCode: normal,
      enrol: {
        'device': device,
        'platform': platform,
        ...keys.enrolKeys(),
        if (create != null) 'create': create.toJson(),
      },
      timeout: timeout,
    );
    return TomSecretsInvitationAdmission._(
      server: checked,
      device: device,
      keys: keys,
      enrolled: redeemed.enrolled,
    );
  } on Object {
    // The admission keeps the way to the server open for the realm's first
    // write (the caller closes it); a failure closes it here.
    if (server == null) await checked.close();
    rethrow;
  } finally {
    await channel.close();
  }
}

/// The realm's first primary, written to the server.
final class TomSecretsInvitedRealm {
  TomSecretsInvitedRealm._(this.locator, this.version, this.blob);

  /// `tsm:<address>/<client>/<realm>/primary.kdbx` (protocol.md 6.16).
  final String locator;

  /// The version written.
  final int version;

  /// The blob's SHA-256.
  final String blob;
}

/// Writes the first primary of [admission]'s realm: a new empty vault under
/// [password] that keeps the device's realm keys, written with a signed
/// write, then the realm's first device list for it (this device an
/// approver with write access), signed by the device's approver key as a
/// client admin. Throws [TomSecretsStoreClientException].
Future<TomSecretsInvitedRealm> tomSecretsWriteInvitedPrimary(
  TomSecretsInvitationAdmission admission, {
  required String password,
  KdbxArgon2 argon2 = tomSecretsDefaultArgon2,
}) async {
  final file = tomSecretsNewVault(
    Credentials(ProtectedValue.fromString(password)),
    'primary',
    argon2: argon2,
  );
  // A realm made from now on has a uid (protocol.md 6.15).
  tomSecretsGiveRealmUid(file);
  _keepDeviceKeys(file, admission);
  final bytes = await tomSecretsSaveVersioned(file);
  final version = tomSecretsVaultVersionOf(file);
  final store = TomSecretsStoreClient(
    admission.server.address,
    admission.server.identity,
    origin: admission.server.publicAddress,
  );
  final session = await store.open(
    client: admission.client,
    realm: admission.realm,
    device: admission.device,
    key: admission.keys.approver,
  );
  final written = await store.write(
    session,
    vault: tomSecretsRealmPrimaryVault,
    bytes: bytes,
    version: version,
  );
  await store.setDevices(
    session,
    vault: tomSecretsRealmPrimaryVault,
    devices: [
      {
        'device': admission.device,
        'role': 'approver',
        'access': 'write',
        'approverKey': admission.keys.approver.publicKey.toJson(),
        'approverKeyId': admission.keys.approver.keyId,
        'slotKey': base64.encode(admission.keys.slot.publicKey.bytes),
      },
    ],
  );
  final origin = admission.server.publicAddress.toString().replaceFirst(
    RegExp(r'/$'),
    '',
  );
  return TomSecretsInvitedRealm._(
    'tsm:$origin/${admission.client}/${admission.realm}/'
    '$tomSecretsRealmPrimaryVault',
    version,
    written,
  );
}

/// Keeps [admission]'s device keys in [file], under `.tom-secrets`.
void _keepDeviceKeys(KdbxFile file, TomSecretsInvitationAdmission admission) {
  final root = file.body.rootGroup;
  final group =
      root.groups
          .where((g) => g.name.get() == tomSecretsProductGroup)
          .firstOrNull ??
      file.createGroup(parent: root, name: tomSecretsProductGroup);
  final entry = KdbxEntry.create(file, group)
    ..setString(KdbxKeyCommon.TITLE, PlainValue(tomSecretsRealmDeviceTitle))
    ..setString(
      KdbxKeyCommon.PASSWORD,
      ProtectedValue.fromString(jsonEncode(admission.keys.toSecretJson())),
    )
    ..setString(
      const KdbxKey('tsm.realm.server'),
      PlainValue(admission.server.address.toString()),
    )
    ..setString(
      const KdbxKey('tsm.realm.fingerprint'),
      PlainValue(admission.server.fingerprint),
    )
    ..setString(const KdbxKey('tsm.realm.client'), PlainValue(admission.client))
    ..setString(const KdbxKey('tsm.realm.realm'), PlainValue(admission.realm))
    ..setString(const KdbxKey('tsm.realm.device'), PlainValue(admission.device))
    ..setString(
      const KdbxKey('tsm.realm.keyId'),
      PlainValue(admission.keys.approver.keyId),
    );
  group.addEntry(entry);
}

/// The device keys kept in a realm's primary [file], or null.
Future<TomSecretsRealmDeviceKeys?> tomSecretsRealmDeviceKeysOf(
  KdbxFile file,
) async {
  final group = file.body.rootGroup.groups
      .where((g) => g.name.get() == tomSecretsProductGroup)
      .firstOrNull;
  final entry = group?.entries
      .where((e) => e.label == tomSecretsRealmDeviceTitle)
      .firstOrNull;
  final text = entry?.getString(KdbxKeyCommon.PASSWORD)?.getText();
  if (text == null) return null;
  return TomSecretsRealmDeviceKeys.fromSecretJson(
    (jsonDecode(text) as Map).cast<String, Object?>(),
  );
}
