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
/// Every request and every WebSocket opened waits for its turn on the
/// relay's [TomSecretsRelayPacer] (shared by every client of that relay in
/// the process), so a device stays under the relay's per-address limits; a
/// `429` with `Retry-After` is waited out and asked again once.
///
/// Every credential travels as `Authorization: Bearer`. The relay sees
/// ciphertext only: the pairing's and the link's own handshakes run inside
/// the channel, a mailbox item is an `age` package.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import 'package:http/http.dart' as http;
import 'package:tom_secrets_age/tom_secrets_age.dart';

import 'github_relay.dart';
import 'package:tom_secure_link/tom_secure_link.dart'
    show tomPairingTicketLetters;
import 'relay.dart';
import 'relay_pacer.dart';
import 'share.dart';
import 'wormhole_relay.dart';

/// The relay server [id] names (`tsm:https://relay.example`), reached with
/// the instance token [token] (null: none; pairing needs none, a mailbox
/// put and a link do in token mode).
final class TomSecretsServerRelay implements TomSecretsRelay {
  /// The relay [id] (`tsm:<url>`) with the instance [token]; requests go
  /// through [httpClient] (default a fresh client), WebSockets through
  /// [connect] (default `WebSocket.connect`), each in its turn on [pacer]
  /// (default the relay's in this process, [TomSecretsRelayPacer.of]).
  TomSecretsServerRelay(
    this.id, {
    this.token,
    http.Client? httpClient,
    Future<WebSocket> Function(Uri url, Map<String, String> headers)? connect,
    TomSecretsRelayPacer? pacer,
    this.timeout = const Duration(seconds: 30),
  }) : _http = httpClient ?? http.Client(),
       _connect = connect ?? tomSecretsRelayWebSocket,
       pacer = pacer ?? TomSecretsRelayPacer.of(id.address) {
    if (id.kind != TomSecretsRelayKind.server) {
      throw ArgumentError.value(id, 'id', 'not a relay server');
    }
  }

  /// Where the requests wait for their turn.
  final TomSecretsRelayPacer pacer;

  @override
  final TomSecretsRelayId id;

  /// The instance token, or null.
  final String? token;

  /// How long a request may take.
  final Duration timeout;

  final http.Client _http;
  final Future<WebSocket> Function(Uri url, Map<String, String> headers)
  _connect;

  @override
  Set<TomSecretsRelayService> get services => id.services;

  Uri get _base {
    final u = Uri.parse(id.address);
    final path = u.path.endsWith('/')
        ? u.path.substring(0, u.path.length - 1)
        : u.path;
    return u.replace(path: path);
  }

  Uri _url(String path) => _base.replace(path: '${_base.path}$path');

  Uri _ws(String path) =>
      _url(path).replace(scheme: _base.scheme == 'https' ? 'wss' : 'ws');

  TomSecretsRelayException _failure(
    String message, [
    TomSecretsRelayFailure? failure,
    Map<String, Object?> params = const {},
  ]) => TomSecretsRelayException(
    id.text,
    message,
    failure: failure,
    params: params,
  );

  Map<String, String> get _tokenHeader => {
    if (token != null && token!.isNotEmpty) 'authorization': 'Bearer $token',
  };

  /// The relay's message in an error answer, or the status.
  static String _reason(http.Response r) {
    try {
      final json = jsonDecode(utf8.decode(r.bodyBytes));
      final error = json is Map ? json['error'] : null;
      if (error is String) return error;
    } on FormatException {
      // Not the relay's JSON (a proxy's page).
    }
    return 'HTTP ${r.statusCode}';
  }

  /// Waits for the next request's turn; a spent budget is said.
  Future<void> _turn() async {
    try {
      await pacer.turn();
    } on TomSecretsRelayBudgetSpent catch (e) {
      throw _failure(
        'this device has made as many requests to it as it may for now; '
        'the next one goes at ${e.until.toLocal()}',
        TomSecretsRelayFailure.rateLimited,
        {'until': e.until},
      );
    }
  }

  Future<http.Response> _send(
    String method,
    String path, {
    Map<String, String> headers = const {},
    List<int>? body,
  }) async {
    var r = await _sendOnce(method, path, headers: headers, body: body);
    if (r.statusCode == 429 &&
        await pacer.waitOut(tomSecretsRetryAfter(r.headers['retry-after']))) {
      r = await _sendOnce(method, path, headers: headers, body: body);
    }
    return r;
  }

  Future<http.Response> _sendOnce(
    String method,
    String path, {
    Map<String, String> headers = const {},
    List<int>? body,
  }) async {
    await _turn();
    final request = http.Request(method, _url(path));
    request.headers.addAll(headers);
    if (body != null) {
      request.headers['content-type'] = 'application/octet-stream';
      request.bodyBytes = body;
    } else if (method != 'GET' && method != 'DELETE') {
      request.headers['content-type'] = 'application/octet-stream';
    }
    try {
      final streamed = await _http.send(request).timeout(timeout);
      return await http.Response.fromStream(streamed).timeout(timeout);
    } on TimeoutException {
      throw _failure(
        'no answer within ${timeout.inSeconds} seconds',
        TomSecretsRelayFailure.timeout,
        {'seconds': timeout.inSeconds},
      );
    } on SocketException catch (e) {
      throw _failure(
        'not reachable: ${e.message}',
        TomSecretsRelayFailure.unreachable,
        {'detail': e.message},
      );
    } on http.ClientException catch (e) {
      throw _failure(
        'not reachable: ${e.message}',
        TomSecretsRelayFailure.unreachable,
        {'detail': e.message},
      );
    }
  }

  Future<TomSecretsPairingChannel> _open(
    String path,
    String nameplate,
    Map<String, String> headers,
  ) async {
    try {
      return await _openOnce(path, nameplate, headers);
    } on TomSecretsRelayUpgradeRefused catch (e) {
      if (e.status != 429 || !await pacer.waitOut(e.retryAfter)) {
        throw _upgradeFailure(e, nameplate);
      }
    }
    try {
      return await _openOnce(path, nameplate, headers);
    } on TomSecretsRelayUpgradeRefused catch (e) {
      throw _upgradeFailure(e, nameplate);
    }
  }

  /// One WebSocket opened in its turn; a refused upgrade is rethrown.
  Future<TomSecretsPairingChannel> _openOnce(
    String path,
    String nameplate,
    Map<String, String> headers,
  ) async {
    await _turn();
    final WebSocket socket;
    try {
      socket = await _connect(_ws(path), headers).timeout(timeout);
    } on TomSecretsRelayUpgradeRefused {
      rethrow;
    } on WebSocketException catch (e) {
      throw _failure(
        'it refused the connection: ${e.message}',
        TomSecretsRelayFailure.connectionRefused,
        {'detail': e.message},
      );
    } on TimeoutException {
      throw _failure(
        'no answer within ${timeout.inSeconds} seconds',
        TomSecretsRelayFailure.timeout,
        {'seconds': timeout.inSeconds},
      );
    } on SocketException catch (e) {
      throw _failure(
        'not reachable: ${e.message}',
        TomSecretsRelayFailure.unreachable,
        {'detail': e.message},
      );
    } on HttpException catch (e) {
      throw _failure(
        'not reachable: ${e.message}',
        TomSecretsRelayFailure.unreachable,
        {'detail': e.message},
      );
    }
    return _ServerChannel(this, socket, nameplate);
  }

  /// What a refused upgrade means: the relay's own message, else the
  /// status said for people.
  TomSecretsRelayException _upgradeFailure(
    TomSecretsRelayUpgradeRefused e,
    String nameplate,
  ) {
    final said = e.message;
    // The relay's own words, where it gave them (data).
    if (said != null && const {403, 409, 429}.contains(e.status)) {
      return _failure(said, TomSecretsRelayFailure.refused, {'detail': said});
    }
    return switch (e.status) {
      401 => _failure(
        'it opens approval links only for holders of an instance token: add '
        'the token to the relay in the relay settings',
        TomSecretsRelayFailure.tokenNeeded,
      ),
      403 => _failure(
        'it does not serve this address',
        TomSecretsRelayFailure.addressNotServed,
      ),
      404 => _failure(
        'no pairing waits under $nameplate: is the code from a pairing '
        'opened on this relay, still open, and no other device came '
        'first?',
        TomSecretsRelayFailure.noPairingWaits,
        {'nameplate': nameplate},
      ),
      409 => _failure(
        'two devices are connected to $nameplate already',
        TomSecretsRelayFailure.pairingFull,
        {'nameplate': nameplate},
      ),
      429 => _failure(
        'its limits are reached; try again later',
        TomSecretsRelayFailure.limitsReached,
      ),
      _ => _failure(
        said ?? 'it refused the connection (HTTP ${e.status})',
        TomSecretsRelayFailure.refused,
        {'detail': said ?? 'HTTP ${e.status}'},
      ),
    };
  }

  @override
  Future<TomSecretsPairingChannel> host() async {
    final r = await _send('POST', '/v1/pair');
    if (r.statusCode != 200) {
      throw _failure(
        'it allocates no nameplate: ${_reason(r)}',
        TomSecretsRelayFailure.noNameplate,
        {'detail': _reason(r)},
      );
    }
    final String nameplate;
    try {
      final json = jsonDecode(r.body) as Map;
      nameplate = '${json['nameplate'] as String}${json['ticket'] as String}';
    } on Object {
      throw _failure(
        'it answered no nameplate and join ticket',
        TomSecretsRelayFailure.noNameplate,
        {'detail': ''},
      );
    }
    if (!_ticketed.hasMatch(nameplate)) {
      throw _failure(
        'it answered no nameplate with a join ticket',
        TomSecretsRelayFailure.noNameplate,
        {'detail': ''},
      );
    }
    return _open('/v1/pair/$nameplate', nameplate, const {});
  }

  /// A relay server's nameplate: the number and the join ticket.
  static final _ticketed = RegExp(
    '^[1-9][0-9]{0,2}[$tomPairingTicketLetters]{4}\$',
  );

  @override
  Future<TomSecretsPairingChannel> join(String nameplate) {
    if (!_ticketed.hasMatch(nameplate)) {
      throw _failure(
        'the code has no join ticket for a relay server (a pairing opened '
        'on a relay server shows a code like 7kqfm-guitar-orbit-maple): '
        'is it from a pairing opened on this relay?',
        TomSecretsRelayFailure.codeWithoutTicket,
      );
    }
    return _open('/v1/pair/$nameplate', nameplate, const {});
  }

  @override
  Future<TomSecretsPairingChannel> link(String linkId) {
    if (!RegExp(r'^[A-Za-z0-9_-]{8,128}$').hasMatch(linkId)) {
      throw _failure(
        'not a link id: $linkId',
        TomSecretsRelayFailure.notALinkId,
        {'link': linkId},
      );
    }
    return _open('/v1/link/$linkId', linkId, _tokenHeader);
  }

  static void _checkRecipient(String recipient) {
    if (!tomSecretsIsInboxMember(recipient)) {
      throw ArgumentError.value(recipient, 'recipient', 'not a member id');
    }
  }

  @override
  Future<void> put(TomSecretsMailboxItem item) async {
    _checkRecipient(item.recipient);
    final r = await _send(
      'PUT',
      '/v1/mailbox/${item.recipient}/${Uri.encodeComponent(item.itemId)}',
      headers: {
        ..._tokenHeader,
        'tsm-expires': item.expires.toUtc().toIso8601String(),
      },
      body: item.bytes,
    );
    if (r.statusCode != 201 && r.statusCode != 200) {
      throw _failure(
        'it did not take the package: ${_reason(r)}',
        TomSecretsRelayFailure.packageRefused,
        {'detail': _reason(r)},
      );
    }
  }

  /// A fresh proof of [me] for one request: the challenge answered, its
  /// text checked to name this relay and [me]'s mailbox.
  Future<String> _proof(TomSecretsMemberKey me) async {
    final recipient = me.recipient.fingerprint;
    final r = await _send(
      'POST',
      '/v1/mailbox/$recipient/challenge',
      body: utf8.encode(me.recipient.encoded),
    );
    if (r.statusCode != 200) {
      throw _failure(
        'it gave no proof challenge: ${_reason(r)}',
        TomSecretsRelayFailure.proofFailed,
        {'detail': _reason(r)},
      );
    }
    final String text;
    try {
      text = utf8.decode(
        await tomSecretsAgeDecrypt(r.bodyBytes, [
          TomSecretsAgeHybridIdentity(me),
        ]),
      );
    } on TomSecretsAgeException catch (e) {
      throw _failure(
        'its proof challenge does not open: ${e.message}',
        TomSecretsRelayFailure.proofFailed,
        {'detail': e.message},
      );
    } on FormatException {
      throw _failure(
        'its proof challenge is no text',
        TomSecretsRelayFailure.proofFailed,
        {'detail': ''},
      );
    }
    final proof = tomSecretsRelayProofToken(
      text,
      relay: _base.authority,
      recipient: recipient,
    );
    if (proof == null) {
      throw _failure(
        'its proof challenge is not this relay\'s for this mailbox: nothing '
        'was sent back (a relay passing on another relay\'s challenge, or a '
        'relay older than this app)',
        TomSecretsRelayFailure.proofForeign,
      );
    }
    return proof;
  }

  /// A mailbox request of [me] with a fresh proof (each is good for one
  /// request), asked again once with another when the relay refuses it.
  Future<http.Response> _proven(
    TomSecretsMemberKey me,
    String method,
    String path,
  ) async {
    for (var attempt = 0; ; attempt++) {
      final proof = await _proof(me);
      final r = await _send(
        method,
        path,
        headers: {'authorization': 'Bearer $proof'},
      );
      if (r.statusCode != 401 || attempt > 0) return r;
    }
  }

  @override
  Future<List<TomSecretsMailboxEntry>> list(TomSecretsMemberKey me) async {
    final recipient = me.recipient.fingerprint;
    final r = await _proven(me, 'GET', '/v1/mailbox/$recipient');
    if (r.statusCode != 200) {
      throw _failure(
        'it lists no mailbox: ${_reason(r)}',
        TomSecretsRelayFailure.mailboxFailed,
        {'detail': _reason(r)},
      );
    }
    final items = (jsonDecode(r.body) as Map)['items'] as List;
    return [
      for (final i in items.cast<Map>())
        TomSecretsMailboxEntry(
          itemId: i['id'] as String,
          size: (i['size'] as num?)?.toInt() ?? 0,
          received: DateTime.tryParse('${i['received']}'),
          expires: DateTime.tryParse('${i['expires']}'),
        ),
    ];
  }

  @override
  Future<Uint8List> fetch(TomSecretsMemberKey me, String itemId) async {
    final recipient = me.recipient.fingerprint;
    final r = await _proven(
      me,
      'GET',
      '/v1/mailbox/$recipient/${Uri.encodeComponent(itemId)}',
    );
    if (r.statusCode != 200) {
      throw _failure(
        'it has no package $itemId: ${_reason(r)}',
        TomSecretsRelayFailure.mailboxFailed,
        {'detail': _reason(r)},
      );
    }
    return r.bodyBytes;
  }

  @override
  Future<void> delete(TomSecretsMemberKey me, String itemId) async {
    final recipient = me.recipient.fingerprint;
    final r = await _proven(
      me,
      'DELETE',
      '/v1/mailbox/$recipient/${Uri.encodeComponent(itemId)}',
    );
    if (r.statusCode != 204 && r.statusCode != 200 && r.statusCode != 404) {
      throw _failure(
        'it did not delete $itemId: ${_reason(r)}',
        TomSecretsRelayFailure.mailboxFailed,
        {'detail': _reason(r)},
      );
    }
  }

  /// Closes the HTTP client.
  void close() => _http.close();
}

/// A WebSocket to the relay as a pairing or link channel.
final class _ServerChannel implements TomSecretsPairingChannel {
  _ServerChannel(this.relay, this.socket, this.nameplate) {
    socket.listen(
      (message) {
        if (message is List<int>) {
          if (!_joined.isCompleted) _joined.complete();
          _in.add(message);
        }
      },
      onDone: () {
        final code = socket.closeCode;
        // 1000 and 4000 (the other side left) end the channel; anything
        // else is the relay's refusal, said as such.
        if (!_closed &&
            code != null &&
            code != 1000 &&
            code != 4000 &&
            code != 1005) {
          _in.addError(
            socket.closeReason?.isNotEmpty == true
                ? TomSecretsRelayException(
                    relay.id.text,
                    socket.closeReason!,
                    failure: TomSecretsRelayFailure.refused,
                    params: {'detail': socket.closeReason!},
                  )
                : TomSecretsRelayException(
                    relay.id.text,
                    'it closed the channel ($code)',
                    failure: TomSecretsRelayFailure.closed,
                    params: {'detail': '$code'},
                  ),
          );
        }
        unawaited(_in.close());
      },
      onError: (Object e) {
        _in.addError(
          TomSecretsRelayException(
            relay.id.text,
            'the channel broke: $e',
            failure: TomSecretsRelayFailure.broke,
            params: {'detail': '$e'},
          ),
        );
      },
      cancelOnError: false,
    );
  }

  final TomSecretsServerRelay relay;
  final WebSocket socket;

  @override
  final String nameplate;

  final StreamController<List<int>> _in = StreamController();
  final Completer<void> _joined = Completer();
  bool _closed = false;

  @override
  Stream<List<int>> get incoming => _in.stream;

  @override
  Future<void> get joined => _joined.future;

  @override
  void send(List<int> bytes) {
    if (_closed) return;
    socket.add(bytes is Uint8List ? bytes : Uint8List.fromList(bytes));
  }

  @override
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    await socket.close(1000);
  }
}

/// A WebSocket upgrade the relay answered with [status] instead of 101,
/// and the relay's [message] (its JSON `error`), if any.
final class TomSecretsRelayUpgradeRefused implements Exception {
  /// A refusal; [retryAfter] from the answer's `Retry-After`.
  const TomSecretsRelayUpgradeRefused(
    this.status,
    this.message, {
    this.retryAfter,
  });

  /// The HTTP status.
  final int status;

  /// How long the relay asks to wait (a `429`), or null.
  final Duration? retryAfter;

  /// What the relay said.
  final String? message;

  @override
  String toString() => 'TomSecretsRelayUpgradeRefused($status): $message';
}

/// The token of a relay proof's [text]
/// (`tsm-relay-proof-v1 <relay> <recipient> <token>`) when it names the
/// relay reached at the authority [relay] and the mailbox [recipient],
/// else null. Authorities compare without case and without the port 80 or
/// 443, as the relay writes them.
String? tomSecretsRelayProofToken(
  String text, {
  required String relay,
  required String recipient,
}) {
  final words = text.split(' ');
  if (words.length != 4 || words[0] != 'tsm-relay-proof-v1') return null;
  if (words[1] != _authority(relay) || words[2] != recipient) return null;
  return words[3].isEmpty ? null : words[3];
}

String _authority(String authority) {
  var a = authority.trim().toLowerCase();
  for (final port in const [':443', ':80']) {
    if (a.endsWith(port)) a = a.substring(0, a.length - port.length);
  }
  return a;
}

/// Opens the WebSocket [url] (`ws:` or `wss:`) with [headers], doing the
/// handshake itself so a refusal keeps its status and the relay's message
/// ([TomSecretsRelayUpgradeRefused]); dart:io's `WebSocket.connect` keeps
/// neither.
Future<WebSocket> tomSecretsRelayWebSocket(
  Uri url,
  Map<String, String> headers,
) async {
  final client = HttpClient();
  try {
    final key = base64.encode(
      List<int>.generate(16, (_) => _keyRandom.nextInt(256)),
    );
    final request = await client.getUrl(
      url.replace(scheme: url.scheme == 'wss' ? 'https' : 'http'),
    );
    request.followRedirects = false;
    request.headers
      ..set(HttpHeaders.connectionHeader, 'Upgrade')
      ..set(HttpHeaders.upgradeHeader, 'websocket')
      ..set('sec-websocket-version', '13')
      ..set('sec-websocket-key', key);
    headers.forEach(request.headers.set);
    final response = await request.close();
    if (response.statusCode != HttpStatus.switchingProtocols) {
      String? message;
      try {
        final json = jsonDecode(await utf8.decodeStream(response));
        final error = json is Map ? json['error'] : null;
        if (error is String) message = error;
      } on FormatException {
        // Not the relay's JSON.
      }
      throw TomSecretsRelayUpgradeRefused(
        response.statusCode,
        message,
        retryAfter: tomSecretsRetryAfter(
          response.headers.value(HttpHeaders.retryAfterHeader),
        ),
      );
    }
    final accept = base64.encode(
      sha1
          .convert(utf8.encode('${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11'))
          .bytes,
    );
    if (response.headers.value('sec-websocket-accept') != accept) {
      throw const WebSocketException('the handshake answer does not match');
    }
    final socket = await response.detachSocket();
    return WebSocket.fromUpgradedSocket(socket, serverSide: false);
  } finally {
    client.close();
  }
}

final _keyRandom = Random.secure();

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
