// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[C]** The own relay server as a relay (part-relay, `tsm:<url>`): the
/// client side of `tom_secrets_relay`'s `/v1` API, offering all three
/// services.
///
/// - **Pairing:** `POST /v1/pair` allocates the nameplate (the pairing
///   code's number) and its join ticket (four letters); both sides open the
///   WebSocket `/v1/pair/<number><ticket>`, whose binary frames the relay
///   forwards. The channel's nameplate is `<number><ticket>`, the start of
///   the pairing code (`TomSecretsPairingCode.relayed`); a connection
///   without the ticket gets nowhere.
/// - **Link:** the WebSocket `/v1/link/<link-id>`, with the instance token
///   when the relay runs in token mode.
/// - **Mailbox:** `PUT /v1/mailbox/<recipient>/<item-id>` with the instance
///   token and `Tsm-Expires`; listing, fetching and deleting each with a
///   fresh recipient's proof: the relay encrypts
///   `tsm-relay-proof-v1 <relay> <recipient> <token>` to the member key with
///   `age`; decrypted here, the token is sent back only when the text names
///   this relay and this mailbox ([tomSecretsRelayProofToken]), and it is
///   good for that one request. A relay that handed on another relay's
///   challenge gets nothing it could use there.
///
/// The requests are `tom_core_relay_client`'s [TomRelayClient]: every
/// request and every WebSocket opened waits for its turn on the relay's
/// [TomRelayPacer] (shared by every client of that relay in the process),
/// so a device stays under the relay's per-address limits; a `429` with
/// `Retry-After` is waited out and asked again once. This class keeps the
/// tsm side: the relay id, the `age` recipient proof of a member key, and
/// the failures in tsm's words.
///
/// Every credential travels as `Authorization: Bearer`. The relay sees
/// ciphertext only: the pairing's and the link's own handshakes run inside
/// the channel, a mailbox item is an `age` package.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:tom_core_relay_client/tom_core_relay_client.dart';
import 'package:tom_secrets_age/tom_secrets_age.dart';

import 'github_relay.dart';
import 'relay.dart';
import 'share.dart';
import 'wormhole_relay.dart';

/// The first word of tsm's recipient proof texts.
const String tomSecretsRelayProofVersion = 'tsm-relay-proof-v1';

/// The token of the proof [text] when it is tsm's proof naming the relay
/// reached at the authority [relay] and the mailbox [recipient], else null
/// (`tsm-relay-proof-v1 <relay> <recipient> <token>`).
String? tomSecretsRelayProofToken(
  String text, {
  required String relay,
  required String recipient,
}) => tomRelayProofToken(
  text,
  version: tomSecretsRelayProofVersion,
  relay: relay,
  recipient: recipient,
);

/// A member key as the recipient of the relay's proof: its mailbox the
/// recipient's fingerprint, its claim the recipient, the proof text
/// encrypted to it with `age`.
final class _MemberRecipient implements TomRelayRecipientKey {
  _MemberRecipient(this.key);

  final TomSecretsMemberKey key;

  @override
  String get recipient => key.recipient.fingerprint;

  @override
  String get claim => key.recipient.encoded;

  @override
  String get proofVersion => tomSecretsRelayProofVersion;

  @override
  Future<String> openProof(Uint8List sealed) async {
    try {
      return utf8.decode(
        await tomSecretsAgeDecrypt(sealed, [TomSecretsAgeHybridIdentity(key)]),
      );
    } on TomSecretsAgeException catch (e) {
      throw FormatException(e.message);
    }
  }
}

/// The relay server [id] names (`tsm:https://relay.example`), reached with
/// the instance token [token] (null: none; pairing needs none, a mailbox
/// put and a link do in token mode).
final class TomSecretsServerRelay implements TomSecretsRelay {
  /// The relay [id] (`tsm:<url>`) with the instance [token]; requests go
  /// through [httpClient] (default a fresh client), WebSockets through
  /// [connect] (default [tomRelayWebSocket]), each in its turn on [pacer]
  /// (default the relay's in this process, [TomRelayPacer.of]).
  TomSecretsServerRelay(
    this.id, {
    this.token,
    http.Client? httpClient,
    Future<WebSocket> Function(Uri url, Map<String, String> headers)? connect,
    TomRelayPacer? pacer,
    this.timeout = const Duration(seconds: 30),
  }) : _client = TomRelayClient(
         Uri.parse(id.address),
         token: token,
         httpClient: httpClient,
         connect: connect,
         pacer: pacer ?? TomRelayPacer.of(id.address),
         timeout: timeout,
       ) {
    if (id.kind != TomSecretsRelayKind.server) {
      throw ArgumentError.value(id, 'id', 'not a relay server');
    }
  }

  final TomRelayClient _client;

  /// Where the requests wait for their turn.
  TomRelayPacer get pacer => _client.pacer;

  @override
  final TomSecretsRelayId id;

  /// The instance token, or null.
  final String? token;

  /// How long a request may take.
  final Duration timeout;

  @override
  Set<TomSecretsRelayService> get services => id.services;

  /// [action] with the client's failures in tsm's words.
  Future<T> _as<T>(Future<T> Function() action) async {
    try {
      return await action();
    } on TomRelayClientException catch (e) {
      throw TomSecretsRelayException(
        id.text,
        e.message
            .replaceFirst('this client has made', 'this device has made')
            .replaceFirst(
              'it did not take the item',
              'it did not take the package',
            ),
        failure: _failureOf(e),
        params: e.params,
      );
    }
  }

  static TomSecretsRelayFailure? _failureOf(TomRelayClientException e) =>
      switch (e.failure) {
        null => null,
        TomRelayFailure.refused
            when e.message.startsWith('it refused the connection:') =>
          TomSecretsRelayFailure.connectionRefused,
        TomRelayFailure.itemRefused => TomSecretsRelayFailure.packageRefused,
        final f => TomSecretsRelayFailure.values.byName(f.name),
      };

  @override
  Future<TomSecretsPairingChannel> host() =>
      _as(() async => _Channel(await _client.host()));

  @override
  Future<TomSecretsPairingChannel> join(String nameplate) =>
      _as(() async => _Channel(await _client.join(nameplate)));

  @override
  Future<TomSecretsPairingChannel> link(String linkId) =>
      _as(() async => _Channel(await _client.link(linkId)));

  @override
  Future<void> put(TomSecretsMailboxItem item) {
    if (!tomSecretsIsInboxMember(item.recipient)) {
      throw ArgumentError.value(item.recipient, 'recipient', 'not a member id');
    }
    return _as(
      () => _client.put(item.recipient, item.itemId, item.bytes, item.expires),
    );
  }

  @override
  Future<List<TomSecretsMailboxEntry>> list(TomSecretsMemberKey me) => _as(
    () async => [
      for (final e in await _client.list(_MemberRecipient(me)))
        TomSecretsMailboxEntry(
          itemId: e.itemId,
          size: e.size,
          received: e.received,
          expires: e.expires,
        ),
    ],
  );

  @override
  Future<Uint8List> fetch(TomSecretsMemberKey me, String itemId) =>
      _as(() => _client.fetch(_MemberRecipient(me), itemId));

  @override
  Future<void> delete(TomSecretsMemberKey me, String itemId) =>
      _as(() => _client.delete(_MemberRecipient(me), itemId));

  /// Closes the HTTP client.
  void close() => _client.close();
}

/// A relay channel as a pairing or link channel.
final class _Channel implements TomSecretsPairingChannel {
  _Channel(this._connection);

  final TomRelayChannelConnection _connection;

  @override
  String get nameplate => _connection.nameplate;

  @override
  Stream<List<int>> get incoming => _connection.incoming;

  @override
  Future<void> get joined => _connection.joined;

  @override
  void send(List<int> bytes) => _connection.send(bytes);

  @override
  Future<void> close() => _connection.close();
}

/// The relay [id] names, built for this device: GitHub reached with the
/// GitHub [token] (required; [githubApi] for GitHub Enterprise), the relay
/// server with its instance [token] (optional), a magic-wormhole mailbox
/// server as it is (pairing only).
TomSecretsRelay tomSecretsRelayFor(
  TomSecretsRelayId id, {
  String? token,
  String device = 'tsm',
  String? githubApi,
}) {
  switch (id.kind) {
    case TomSecretsRelayKind.github:
      if (token == null || token.isEmpty) {
        throw TomSecretsRelayException(
          id.text,
          'a GitHub repository is reached with this machine\'s own token for '
          'it',
          failure: TomSecretsRelayFailure.githubTokenNeeded,
        );
      }
      return TomSecretsGitHubRelay.withToken(
        id,
        token,
        device: device,
        baseUrl: githubApi ?? 'https://api.github.com',
      );
    case TomSecretsRelayKind.server:
      return TomSecretsServerRelay(id, token: token);
    case TomSecretsRelayKind.wormhole:
      return TomSecretsWormholeRelay(id);
  }
}

/// Whether a relay of [id]'s kind is reached with a token of this machine's
/// own that the pairing must know (GitHub: the repository token; a relay
/// server's instance token is not needed to pair).
bool tomSecretsRelayNeedsToken(TomSecretsRelayId id) =>
    id.kind == TomSecretsRelayKind.github;
