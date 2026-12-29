// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A device's client of a tsm server's store (protocol.md 6.17):
/// the signed single-use challenge (its signature checked against the
/// server's pinned identity key), the session from a signed `store.auth`,
/// the heads, blob uploads and fetches, signed writes and removals, the
/// history and, as a client admin, realms and device lists. The service's
/// opener of `tsm:` vaults builds on it.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:tom_pqc/tom_pqc.dart';
import 'package:tom_secrets_age/tom_secrets_age.dart';
import 'package:tom_secrets_client/admin.dart' show tomSecretsIdentityWords;
import 'package:tom_secure_link/tom_secure_link.dart' show tomLps;

import 'outer.dart' show TomSecretsSlotKeyPair;

/// A refused store request: the server's `error` (`kind`, `reason`), or a
/// server that did not prove its identity key (`service_impostor`).
final class TomSecretsStoreClientException implements Exception {
  /// [kind] with [reason], told by [message]; [status] the HTTP status.
  const TomSecretsStoreClientException(
    this.kind,
    this.message, {
    this.reason,
    this.status,
  });

  /// The error kind (`denied`, `malformed`, `not_found`, ...).
  final String kind;

  /// For people.
  final String message;

  /// `details.reason`.
  final String? reason;

  /// The HTTP status, when the server answered.
  final int? status;

  @override
  String toString() =>
      'store $kind${reason == null ? '' : ' ($reason)'}: $message';
}

/// A store session: its bearer token, bound to one client and realm. A
/// session opened with an approver key ([key]) reads and writes as the
/// device lists allow; one opened with a slot key ([slotKeyId], protocol.md
/// 6.17 step 2) reads only.
final class TomSecretsStoreClientSession {
  TomSecretsStoreClientSession._(
    this.token,
    this.client,
    this.realm,
    this.device,
    this.key, {
    this.slotKeyId,
  });

  /// The bearer token.
  final String token;

  /// The client and realm it is bound to.
  final String client;

  /// See [client].
  final String realm;

  /// The device and the key it signs with.
  final String device;

  /// See [device]; null for a slot key's session, which signs nothing.
  final TomSecretsApproverKey? key;

  /// **[D]** The id of the slot key a read-only session was opened with
  /// (the first 8 bytes of its public key's SHA-256, hex), or null.
  final String? slotKeyId;

  /// Whether the session reads only (a slot key's).
  bool get readOnly => key == null;

  /// The key that signs the session's writes. Throws
  /// [TomSecretsStoreClientException] (`denied`, `read_only`) for a slot
  /// key's session, before anything is sent.
  TomSecretsApproverKey get signer =>
      key ??
      (throw TomSecretsStoreClientException(
        'denied',
        'a session opened with a slot key reads only ($realm)',
        reason: 'read_only',
      ));
}

String _time(DateTime t) =>
    t.toUtc().toIso8601String().replaceFirst(RegExp(r'\.\d+'), '');

/// A client of the store at [address] whose identity key is [identity].
final class TomSecretsStoreClient {
  /// The store at [address] (`https://host[:port]`), its identity key
  /// [identity] pinned; [origin] the address the server is known by (its
  /// public URL, which it signs challenges for) when [address] is another.
  TomSecretsStoreClient(
    this.address,
    this.identity, {
    Uri? origin,
    HttpClient? http,
  }) : origin = origin ?? address,
       _http = http;

  /// Where the server is reached.
  final Uri address;

  /// The address the server signs its challenges for.
  final Uri origin;

  /// Its pinned identity key.
  final Uint8List identity;

  final HttpClient? _http;

  /// The server's fingerprint, the `server` of every store object.
  String get server => crypto.sha256.convert(identity).toString();

  /// `GET` [url] as JSON. Throws [TomSecretsStoreClientException].
  static Future<Map<String, Object?>> getJson(Uri url, {HttpClient? http}) =>
      _request('GET', url, http: http);

  /// `POST` [body] to [url] as JSON; the answer. Throws
  /// [TomSecretsStoreClientException].
  static Future<Map<String, Object?>> postJson(
    Uri url,
    Object body, {
    HttpClient? http,
  }) => _request('POST', url, body: body, http: http);

  static Future<Map<String, Object?>> _request(
    String method,
    Uri url, {
    Object? body,
    List<int>? bytes,
    String? token,
    HttpClient? http,
  }) async {
    final client = http ?? HttpClient();
    try {
      final request = await client.openUrl(method, url);
      if (token != null) request.headers.set('authorization', 'Tsm $token');
      if (body != null) {
        request.headers.contentType = ContentType.json;
        request.write(jsonEncode(body));
      } else if (bytes != null) {
        request.headers.contentType = ContentType.binary;
        request.add(bytes);
      }
      final response = await request.close();
      final text = await utf8.decodeStream(response);
      final Object? json;
      try {
        json = jsonDecode(text);
      } on FormatException {
        throw TomSecretsStoreClientException(
          'malformed',
          'the server answered no JSON (HTTP ${response.statusCode})',
          status: response.statusCode,
        );
      }
      final map = json is Map ? json.cast<String, Object?>() : null;
      if (map == null) {
        throw TomSecretsStoreClientException(
          'malformed',
          'the server answered no object',
          status: response.statusCode,
        );
      }
      if (map['op'] == 'error' || response.statusCode != 200) {
        final details = map['details'];
        throw TomSecretsStoreClientException(
          '${map['kind'] ?? 'unavailable'}',
          '${map['message'] ?? map['error'] ?? 'HTTP ${response.statusCode}'}',
          reason: details is Map ? details['reason'] as String? : null,
          status: response.statusCode,
        );
      }
      return map;
    } on SocketException catch (e) {
      throw TomSecretsStoreClientException(
        'unavailable',
        'the server cannot be reached: ${e.message}',
      );
    } finally {
      if (http == null) client.close(force: true);
    }
  }

  /// The origin the server signs its challenge for.
  String get _origin {
    final o = origin;
    // Through a tunnel the server is known by its tunnel address
    // (`tunnel+https://<relay>/<server>`, protocol.md 6.22), path included;
    // behind a third-party tunnel by `e2e+https://<host>`.
    if (o.scheme.startsWith('tunnel+')) {
      return o.toString().replaceFirst(RegExp(r'/$'), '');
    }
    if (o.scheme.startsWith('e2e+')) {
      final port = o.hasPort ? ':${o.port}' : '';
      return '${o.scheme}://${o.host.toLowerCase()}$port';
    }
    final port =
        o.hasPort &&
            !(o.scheme == 'https' && o.port == 443) &&
            !(o.scheme == 'http' && o.port == 80)
        ? ':${o.port}'
        : '';
    return '${o.scheme}://${o.host.toLowerCase()}$port';
  }

  /// A session of [device] in [client]/[realm], authenticated with [key]
  /// after the server proved its identity key over a fresh challenge.
  Future<TomSecretsStoreClientSession> open({
    required String client,
    required String realm,
    required String device,
    required TomSecretsApproverKey key,
  }) async {
    final (:nonce, :clientNonce) = await _proveIdentity();
    final auth =
        await tomSecretsSignStoreObject(key, TomSecretsStoreLabels.auth, {
          'server': server,
          'client': client,
          'realm': realm,
          'device': device,
          'keyId': key.keyId,
          'nonce': nonce,
          'clientNonce': base64.encode(clientNonce),
          'time': _time(DateTime.now()),
        });
    final answer = await _request(
      'POST',
      address.replace(path: '/v1/store/session'),
      body: {'op': 'store.auth', ...auth}..remove('server'),
      http: _http,
    );
    return TomSecretsStoreClientSession._(
      answer['token']! as String,
      client,
      realm,
      device,
      key,
    );
  }

  /// **[D]** A read-only session of [device] in [client]/[realm] from its
  /// slot key [slot] (protocol.md 6.17 step 2), for a device listed with a
  /// slot key only (a server-mode host): after the server proved its
  /// identity key over a fresh challenge, `store.auth` names the slot key's
  /// id in place of a key id and signatures, and the server answers the
  /// session token sealed to the slot key (`sealedToken`, an `age` file to
  /// its hybrid recipient), which only this device opens. An answer with a
  /// plain `token` is refused (`malformed`): a server that hands a slot
  /// key's session out in the clear has not checked who asks.
  Future<TomSecretsStoreClientSession> openWithSlotKey({
    required String client,
    required String realm,
    required String device,
    required TomSecretsSlotKeyPair slot,
  }) async {
    final (:nonce, :clientNonce) = await _proveIdentity();
    final answer = await _request(
      'POST',
      address.replace(path: '/v1/store/session'),
      body: {
        'op': 'store.auth',
        'client': client,
        'realm': realm,
        'device': device,
        'slotKeyId': slot.keyIdHex,
        'nonce': nonce,
        'clientNonce': base64.encode(clientNonce),
        'time': _time(DateTime.now()),
      },
      http: _http,
    );
    final sealed = answer['sealedToken'];
    if (answer.containsKey('token') || sealed is! String) {
      throw const TomSecretsStoreClientException(
        'malformed',
        'a slot key\'s session must come sealed to the slot key',
        reason: 'sealed_token',
      );
    }
    final identity = await TomSecretsMemberKey.fromSeed(slot.secret);
    final Uint8List token;
    try {
      token = await tomSecretsAgeDecrypt(base64.decode(sealed), [
        TomSecretsAgeHybridIdentity(identity),
      ]);
    } on FormatException {
      throw const TomSecretsStoreClientException(
        'malformed',
        'the sealed session token is no base64',
        reason: 'sealed_token',
      );
    } on TomSecretsAgeException catch (e) {
      throw TomSecretsStoreClientException(
        'malformed',
        'the sealed session token does not open with this slot key '
            '(${e.message})',
        reason: 'sealed_token',
      );
    } finally {
      identity.dispose();
    }
    return TomSecretsStoreClientSession._(
      utf8.decode(token),
      client,
      realm,
      device,
      null,
      slotKeyId: slot.keyIdHex,
    );
  }

  bool _proven = false;

  /// Has the server prove its pinned identity key over a fresh challenge
  /// (as before a session): throws [TomSecretsStoreClientException]
  /// (`service_key_changed`, `service_impostor`) when it does not. An
  /// owner's client asks this before its first request.
  Future<void> proveIdentity() async {
    await _proveIdentity();
  }

  /// A fresh challenge the server signed with its identity key, checked
  /// against the pinned key (`service_key_changed` before anything is
  /// sent), the address it signed for and the signature. Answers the
  /// server's nonce and this client's.
  Future<({String nonce, Uint8List clientNonce})> _proveIdentity() async {
    final r = Random.secure();
    final clientNonce = Uint8List.fromList([
      for (var i = 0; i < 32; i++) r.nextInt(256),
    ]);
    final challenge = await _request(
      'GET',
      address.replace(
        path: '/v1/store/challenge',
        queryParameters: {
          'clientNonce': base64Url.encode(clientNonce).replaceAll('=', ''),
        },
      ),
      http: _http,
    );
    final nonce = challenge['nonce'];
    final time = challenge['time'];
    final signature = challenge['signature'];
    // The key the server presents is compared with the pinned one first: a
    // server whose key changed is stopped with that name (protocol.md 6.1,
    // 6.17), not taken for an impostor that merely failed to sign.
    final presented = challenge['identity'];
    if (presented is String && presented.isNotEmpty) {
      final Uint8List key;
      try {
        key = base64.decode(presented);
      } on FormatException {
        throw const TomSecretsStoreClientException(
          'malformed',
          'the challenge names no identity key',
        );
      }
      if (!_same(key, identity)) {
        throw TomSecretsStoreClientException(
          'service_key_changed',
          'the server at $_origin presents another identity key than the one '
              'pinned for it (${tomSecretsIdentityWords(key)}); nothing was sent',
          reason: 'service_key_changed',
        );
      }
    }
    if (nonce is! String || time is! String || signature is! String) {
      throw const TomSecretsStoreClientException(
        'malformed',
        'the challenge is incomplete',
      );
    }
    // A server names the address it signed for (tom_secrets_relay 0.7.0);
    // it must be the one this client knows it by.
    final named = challenge['address'];
    if (named != null && named != _origin) {
      throw TomSecretsStoreClientException(
        'denied',
        'the server signed its challenge for $named, not $_origin',
        reason: 'service_impostor',
      );
    }
    final message = BytesBuilder()
      ..add(clientNonce)
      ..add(base64.decode(nonce))
      ..add(tomLps(time))
      ..add(tomLps(_origin));
    if (!await MlDsa65Ed25519.verify(
      message.toBytes(),
      base64.decode(signature),
      identity,
      context: Uint8List.fromList(utf8.encode('tsm-store-challenge-v1')),
    )) {
      throw const TomSecretsStoreClientException(
        'denied',
        'the server did not prove its identity key',
        reason: 'service_impostor',
      );
    }
    _proven = true;
    return (nonce: nonce, clientNonce: clientNonce);
  }

  /// Uploads [bytes] and writes them as [vault] at [version] over
  /// [previousBlob] (empty for a new vault); answers the blob's SHA-256.
  Future<String> write(
    TomSecretsStoreClientSession session, {
    required String vault,
    required List<int> bytes,
    required int version,
    String previousBlob = '',
  }) async {
    // A slot key's session writes nothing: refused before the upload.
    final signer = session.signer;
    final blob = crypto.sha256.convert(bytes).toString();
    await _request(
      'PUT',
      address.replace(
        path: '/v1/store/blobs/${session.client}/${session.realm}/$blob',
      ),
      bytes: bytes,
      token: session.token,
      http: _http,
    );
    final record = await tomSecretsSignStoreObject(
      signer,
      TomSecretsStoreLabels.write,
      {
        'server': server,
        'client': session.client,
        'realm': session.realm,
        'vault': vault,
        'version': '$version',
        'previousBlob': previousBlob,
        'blob': blob,
        'size': bytes.length,
        'writer': session.device,
        'written': _time(DateTime.now()),
      },
    );
    await _request(
      'POST',
      address.replace(path: '/v1/store/ops'),
      body: {'op': 'store.write', ...record}..remove('server'),
      token: session.token,
      http: _http,
    );
    return blob;
  }

  /// The heads of [vaults] (every vault the session reads when null):
  /// vault path to its write record (`version`, `blob`, `size`, `written`,
  /// `writer`, `outside`). A vault that does not exist has no entry.
  Future<Map<String, Map<String, Object?>>> heads(
    TomSecretsStoreClientSession session, {
    List<String>? vaults,
  }) async {
    final answer = await _request(
      'POST',
      address.replace(path: '/v1/store/ops'),
      body: {
        'op': 'store.head',
        'client': session.client,
        'realm': session.realm,
        'vaults': ?vaults,
      },
      token: session.token,
      http: _http,
    );
    lastMode = answer['mode'] as String?;
    lastParallel = answer['parallel'] == true;
    lastTreeHead = (answer['sth'] as Map?)?.cast<String, Object?>();
    return {
      for (final h in (answer['heads'] as List? ?? const []))
        if (h is Map && h['vault'] is String)
          h['vault'] as String: h.cast<String, Object?>(),
    };
  }

  /// **[D]** The realm's audit after the record [from] (a client admin's
  /// session, protocol.md 6.17): `{records[], auditHead}`, at most 500
  /// records.
  Future<Map<String, Object?>> audit(
    TomSecretsStoreClientSession session, {
    int from = 0,
  }) => _request(
    'POST',
    address.replace(path: '/v1/store/ops'),
    body: {
      'op': 'store.audit',
      'client': session.client,
      'realm': session.realm,
      'from': from,
    },
    token: session.token,
    http: _http,
  );

  /// **[D]** Posts the enrollment request [request] (its JSON) for
  /// [client]/[realm] (`POST /v1/enroll`, protocol.md 6.27), after the
  /// server proved its pinned identity key: answers `{id, state}`.
  Future<({String id, String state})> enroll(
    Map<String, Object?> request, {
    required String client,
    required String realm,
  }) async {
    await _proveIdentity();
    final answer = await _request(
      'POST',
      address.replace(path: '/v1/enroll'),
      body: {
        'op': 'enroll.request',
        'request': request,
        'client': client,
        'realm': realm,
      },
      http: _http,
    );
    return (id: '${answer['id']}', state: '${answer['state']}');
  }

  /// **[D]** Where the enrollment request [id] stands (`POST
  /// /v1/enroll/status`): `waiting`, `approved` (with the group key file's
  /// locator), `refused` or `expired`.
  Future<({String state, String? groupKeys})> enrollStatus(String id) async {
    final answer = await _request(
      'POST',
      address.replace(path: '/v1/enroll/status'),
      body: {'op': 'enroll.status', 'id': id},
      http: _http,
    );
    return (
      state: '${answer['state']}',
      groupKeys: answer['groupKeys'] as String?,
    );
  }

  /// **[D]** The enrollment requests waiting for the client of a client
  /// admin's [session] (`store.enrollments`): each `{id, realm, request,
  /// received}`.
  Future<List<Map<String, Object?>>> enrollments(
    TomSecretsStoreClientSession session,
  ) async {
    final answer = await _request(
      'POST',
      address.replace(path: '/v1/store/ops'),
      body: {
        'op': 'store.enrollments',
        'client': session.client,
        'realm': session.realm,
      },
      token: session.token,
      http: _http,
    );
    return [
      for (final r in (answer['requests'] as List? ?? const []))
        if (r is Map) r.cast<String, Object?>(),
    ];
  }

  /// **[D]** Answers the enrollment request [id] as a client admin
  /// (`store.enroll.answer`): approved with the group key file's locator
  /// [groupKeys], or refused.
  Future<void> enrollAnswer(
    TomSecretsStoreClientSession session,
    String id, {
    required bool approve,
    String? groupKeys,
  }) => _request(
    'POST',
    address.replace(path: '/v1/store/ops'),
    body: {
      'op': 'store.enroll.answer',
      'client': session.client,
      'realm': session.realm,
      'id': id,
      'decision': approve ? 'approve' : 'refuse',
      'groupKeys': ?groupKeys,
    },
    token: session.token,
    http: _http,
  );

  /// **[D]** Tells the server this client admin's device holds the
  /// realm's audit up to [upTo].
  Future<void> auditAck(TomSecretsStoreClientSession session, int upTo) =>
      _request(
        'POST',
        address.replace(path: '/v1/store/ops'),
        body: {
          'op': 'store.audit.ack',
          'client': session.client,
          'realm': session.realm,
          'upTo': upTo,
        },
        token: session.token,
        http: _http,
      );

  /// **[D]** Subscribes [session]'s device to its realm
  /// (`GET /v1/store/subscribe`, protocol.md 6.17): a WebSocket on which
  /// the server pushes new heads, device lists, the device's revocation,
  /// alerts and, to a client admin, the realm's audit. Throws
  /// [TomSecretsStoreClientException] when the server refuses or cannot be
  /// reached (the caller keeps its normal refresh).
  Future<TomSecretsStoreSubscription> subscribe(
    TomSecretsStoreClientSession session, {
    Duration timeout = const Duration(seconds: 10),
  }) async {
    final ws = address.replace(
      scheme: address.scheme == 'https' ? 'wss' : 'ws',
      path: '/v1/store/subscribe',
    );
    final WebSocket socket;
    try {
      socket = await WebSocket.connect(
        ws.toString(),
        headers: {'authorization': 'Tsm ${session.token}'},
        customClient: _http,
      ).timeout(timeout);
    } on WebSocketException catch (e) {
      throw TomSecretsStoreClientException(
        'unavailable',
        'the server refused the subscription: ${e.message}',
      );
    } on SocketException catch (e) {
      throw TomSecretsStoreClientException(
        'unavailable',
        'the server cannot be reached: ${e.message}',
      );
    } on TimeoutException {
      throw const TomSecretsStoreClientException(
        'unavailable',
        'the subscription was not answered in time',
      );
    }
    return TomSecretsStoreSubscription._(socket, session);
  }

  /// **[D]** The realm's mode the last [heads] answered (`direct`,
  /// `serverOnly`, `migrating`), or null before any.
  String? lastMode;

  /// **[D]** Whether the last [heads] said devices may still reach the
  /// realm's repository directly (parallel access, protocol.md 6.20).
  bool lastParallel = false;

  /// **[D]** The tree head of the realm's head log the last [heads]
  /// answered, or null when the server keeps no head log (protocol.md
  /// 6.21).
  Map<String, Object?>? lastTreeHead;

  /// **[D]** The head log's proofs (`store.log.proof`, protocol.md 6.21):
  /// the consistency proof from [from] leaves to [to] and the audit path of
  /// each of [leaves] (hex leaf hashes) in the tree of [to] leaves. Answers
  /// `{sth, consistency[], inclusion[{leaf, index, path[]}]}`.
  Future<Map<String, Object?>> logProof(
    TomSecretsStoreClientSession session, {
    required int from,
    required int to,
    List<String> leaves = const [],
  }) => _request(
    'POST',
    address.replace(path: '/v1/store/ops'),
    body: {
      'op': 'store.log.proof',
      'client': session.client,
      'realm': session.realm,
      'from': from,
      'to': to,
      'leaves': leaves,
    },
    token: session.token,
    http: _http,
  );

  /// **[D]** Hands the server signed heads (this device's, or gossiped to
  /// it, protocol.md 6.21) for its head log; answers the log's tree head
  /// and their audit paths.
  Future<Map<String, Object?>> putHeads(
    TomSecretsStoreClientSession session,
    List<Map<String, Object?>> heads,
  ) => _request(
    'POST',
    address.replace(path: '/v1/store/ops'),
    body: {
      'op': 'store.heads.put',
      'client': session.client,
      'realm': session.realm,
      'heads': heads,
    },
    token: session.token,
    http: _http,
  );

  /// **[D]** The session device's signed head of [vault] at [version] with
  /// [blob] (`tsm-store-head-v1`, protocol.md 6.21).
  Future<Map<String, Object?>> signHead(
    TomSecretsStoreClientSession session, {
    required String vault,
    required String version,
    required String blob,
  }) => tomSecretsSignStoreObject(session.signer, TomSecretsStoreLabels.head, {
    'server': server,
    'client': session.client,
    'realm': session.realm,
    'vault': vault,
    'version': version,
    'blob': blob,
    'device': session.device,
    'time': _time(DateTime.now()),
  });

  /// The blob [blob] of the session's realm, checked against its name (a
  /// device never trusts a blob's name, protocol.md 6.17). With [held] (the
  /// blob's bytes this device holds) the fetch asks `If-None-Match` and
  /// answers [held] on 304. Throws [TomSecretsStoreClientException].
  Future<Uint8List> fetch(
    TomSecretsStoreClientSession session,
    String blob, {
    Uint8List? held,
  }) async {
    final client = _http ?? HttpClient();
    try {
      final request = await client.getUrl(
        address.replace(
          path: '/v1/store/blobs/${session.client}/${session.realm}/$blob',
        ),
      );
      request.headers.set('authorization', 'Tsm ${session.token}');
      if (held != null) request.headers.set('if-none-match', '"$blob"');
      final response = await request.close();
      if (response.statusCode == 304 && held != null) {
        await response.drain<void>();
        return held;
      }
      final bytes = BytesBuilder(copy: false);
      await for (final chunk in response) {
        bytes.add(chunk);
      }
      final body = bytes.takeBytes();
      if (response.statusCode != 200) {
        Object? json;
        try {
          json = jsonDecode(utf8.decode(body));
        } on Object {
          json = null;
        }
        final details = json is Map ? json['details'] : null;
        throw TomSecretsStoreClientException(
          json is Map ? '${json['kind'] ?? 'unavailable'}' : 'unavailable',
          json is Map
              ? '${json['message'] ?? 'HTTP ${response.statusCode}'}'
              : 'HTTP ${response.statusCode}',
          reason: details is Map ? details['reason'] as String? : null,
          status: response.statusCode,
        );
      }
      if (crypto.sha256.convert(body).toString() != blob) {
        throw TomSecretsStoreClientException(
          'denied',
          'the server answered other bytes than the blob $blob',
          reason: 'split_view',
        );
      }
      return body;
    } on SocketException catch (e) {
      throw TomSecretsStoreClientException(
        'unavailable',
        'the server cannot be reached: ${e.message}',
      );
    } finally {
      if (_http == null) client.close(force: true);
    }
  }

  /// The kept versions of [vault], newest first.
  Future<List<Map<String, Object?>>> history(
    TomSecretsStoreClientSession session,
    String vault,
  ) async {
    final answer = await _request(
      'POST',
      address.replace(path: '/v1/store/ops'),
      body: {
        'op': 'store.history',
        'client': session.client,
        'realm': session.realm,
        'vault': vault,
      },
      token: session.token,
      http: _http,
    );
    return [
      for (final v in (answer['versions'] as List? ?? const []))
        if (v is Map) v.cast<String, Object?>(),
    ];
  }

  /// Removes [vault] whose head is [previousBlob] at [headVersion], signed
  /// by the session's device (an approver of the vault, or a client admin
  /// for a vault without a device list).
  Future<void> delete(
    TomSecretsStoreClientSession session, {
    required String vault,
    required String previousBlob,
    required int headVersion,
  }) async {
    final record = await tomSecretsSignStoreObject(
      session.signer,
      TomSecretsStoreLabels.delete,
      {
        'server': server,
        'client': session.client,
        'realm': session.realm,
        'vault': vault,
        'version': '${headVersion + 1}',
        'previousBlob': previousBlob,
        'deleter': session.device,
        'deleted': _time(DateTime.now()),
      },
    );
    await _request(
      'POST',
      address.replace(path: '/v1/store/ops'),
      body: {'op': 'store.delete', ...record}..remove('server'),
      token: session.token,
      http: _http,
    );
  }

  /// A client-admin request (`store.signed`, protocol.md 6.18) of [device]
  /// in [client], signed with [key]: `store.realms`, `store.realm.create`,
  /// `store.realm.remove`, `store.realm.adopt`, `store.realm.serverOnly`,
  /// `store.realm.migrate`. The server proves its identity key first (once
  /// per client: a token or the realm's repository is never sent to a
  /// server that is not the pinned one). Answers the server's answer.
  Future<Map<String, Object?>> adminRequest({
    required String client,
    required String device,
    required TomSecretsApproverKey key,
    required Map<String, Object?> body,
  }) async {
    if (!_proven) await _proveIdentity();
    final r = Random.secure();
    final signed = await tomSecretsSignStoreObject(
      key,
      TomSecretsStoreLabels.request,
      {
        'server': server,
        'client': client,
        'device': device,
        'keyId': key.keyId,
        'body': jsonEncode(body),
        'nonce': base64.encode([for (var i = 0; i < 16; i++) r.nextInt(256)]),
        'time': _time(DateTime.now()),
      },
    );
    return _request(
      'POST',
      address.replace(path: '/v1/store/ops'),
      body: {'op': 'store.signed', ...signed}..remove('server'),
      http: _http,
    );
  }

  /// The realms of [client] as its admin [device] sees them.
  Future<List<String>> realms({
    required String client,
    required String device,
    required TomSecretsApproverKey key,
  }) async => [
    for (final r in await realmList(client: client, device: device, key: key))
      if (r['realm'] is String) r['realm']! as String,
  ];

  /// **[D]** The realms of [client] with their storage, mode (`direct`,
  /// `serverOnly`, `migrating`), vault count, bytes, repository, and
  /// `parallel`, `adopted`, `outsideWrites` where they apply (protocol.md
  /// 6.18).
  Future<List<Map<String, Object?>>> realmList({
    required String client,
    required String device,
    required TomSecretsApproverKey key,
  }) async {
    final answer = await adminRequest(
      client: client,
      device: device,
      key: key,
      body: {'op': 'store.realms', 'client': client},
    );
    return _realmsOf(answer);
  }

  static List<Map<String, Object?>> _realmsOf(Map<String, Object?> answer) => [
    for (final r in (answer['realms'] as List? ?? const []))
      if (r is Map) r.cast<String, Object?>(),
  ];

  /// Creates [client]'s realm [realm] in `local` storage (or [storage]; a
  /// `github` realm in [repository] with [token], checked by the server),
  /// as its admin [device]; [devices] the first device list. Answers the
  /// client's realms.
  Future<List<Map<String, Object?>>> createRealm({
    required String client,
    required String realm,
    required String device,
    required TomSecretsApproverKey key,
    String storage = 'local',
    String? repository,
    String? token,
    Map<String, Object?>? devices,
  }) async => _realmsOf(
    await adminRequest(
      client: client,
      device: device,
      key: key,
      body: {
        'op': 'store.realm.create',
        'client': client,
        'realm': realm,
        'storage': storage,
        'repository': ?repository,
        'token': ?token,
        'devices': ?devices,
      },
    ),
  );

  /// **[D]** Adopts the direct-access realm in [repository] as [client]'s
  /// `github` realm [realm] (protocol.md 6.20): the server checks [token],
  /// reads the current heads and takes [devices] (the device lists of its
  /// vaults, each signed by a client admin, [signDeviceList]);
  /// nothing is copied. Answers the realms and the heads found.
  Future<
    ({List<Map<String, Object?>> realms, List<Map<String, Object?>> heads})
  >
  adoptRealm({
    required String client,
    required String realm,
    required String device,
    required TomSecretsApproverKey key,
    required String repository,
    required String token,
    required List<Map<String, Object?>> devices,
  }) async {
    final answer = await adminRequest(
      client: client,
      device: device,
      key: key,
      body: {
        'op': 'store.realm.adopt',
        'client': client,
        'realm': realm,
        'repository': repository,
        'token': token,
        'devices': devices,
      },
    );
    return (
      realms: _realmsOf(answer),
      heads: [
        for (final h in (answer['heads'] as List? ?? const []))
          if (h is Map) h.cast<String, Object?>(),
      ],
    );
  }

  /// **[D]** Ends parallel access to [client]'s `github` realm [realm]
  /// ([on]), or allows it again (protocol.md 6.20). Answers the realms.
  Future<List<Map<String, Object?>>> setServerOnly({
    required String client,
    required String realm,
    required String device,
    required TomSecretsApproverKey key,
    required bool on,
  }) async => _realmsOf(
    await adminRequest(
      client: client,
      device: device,
      key: key,
      body: {
        'op': 'store.realm.serverOnly',
        'client': client,
        'realm': realm,
        'on': on,
      },
    ),
  );

  /// **[D]** Moves [client]'s realm [realm] to [storage] (`local`, or
  /// `github` in [repository] with [token]); with [dryRun] it only answers
  /// what is left behind (protocol.md 6.20). Answers the server's
  /// `store.migration` (`from`, `to`, `vaults`, `loss` and, after a move,
  /// `realms`).
  Future<Map<String, Object?>> migrateRealm({
    required String client,
    required String realm,
    required String device,
    required TomSecretsApproverKey key,
    required String storage,
    String? repository,
    String? token,
    bool dryRun = false,
  }) => adminRequest(
    client: client,
    device: device,
    key: key,
    body: {
      'op': 'store.realm.migrate',
      'client': client,
      'realm': realm,
      'storage': storage,
      'repository': ?repository,
      'token': ?token,
      if (dryRun) 'dryRun': true,
    },
  );

  /// **[D]** [vault]'s device list in [client]/[realm] at [version],
  /// signed by the client admin [device] with [key] (protocol.md 6.17), for
  /// a realm created or adopted with it.
  Future<Map<String, Object?>> signDeviceList({
    required String client,
    required String realm,
    required String vault,
    required String device,
    required TomSecretsApproverKey key,
    required List<Map<String, Object?>> devices,
    int version = 1,
  }) => tomSecretsSignStoreObject(key, TomSecretsStoreLabels.devices, {
    'server': server,
    'client': client,
    'realm': realm,
    'vault': vault,
    'version': '$version',
    'devices': devices,
    'admin': device,
    'issued': _time(DateTime.now()),
  });

  /// **[D]** The client's admin list and the realm's device lists (one
  /// [vault]'s, or every vault's): `{admins, lists[]}`, each list the signed
  /// object `tsm-store-devices-v1` with its `version` and `devices`
  /// (protocol.md 6.17).
  Future<Map<String, Object?>> deviceLists(
    TomSecretsStoreClientSession session, {
    String? vault,
  }) => _request(
    'POST',
    address.replace(path: '/v1/store/ops'),
    body: {
      'op': 'store.devices',
      'client': session.client,
      'realm': session.realm,
      'vault': ?vault,
    },
    token: session.token,
    http: _http,
  );

  /// **[D]** Sets the client's admin list to [admins] (`{device,
  /// approverKey, approverKeyId}` each) at [version], signed by the
  /// session's device as a current client admin (`tsm-store-admins-v1`,
  /// protocol.md 6.17).
  Future<Map<String, Object?>> setAdmins(
    TomSecretsStoreClientSession session, {
    required List<Map<String, Object?>> admins,
    required int version,
  }) async {
    final list = await tomSecretsSignStoreObject(
      session.signer,
      TomSecretsStoreLabels.admins,
      {
        'server': server,
        'client': session.client,
        'version': '$version',
        'admins': admins,
        'writer': session.device,
        'issued': _time(DateTime.now()),
      },
    );
    return _request(
      'POST',
      address.replace(path: '/v1/store/ops'),
      body: {
        'op': 'store.admins.set',
        'client': session.client,
        'realm': session.realm,
        'admins': list,
      },
      token: session.token,
      http: _http,
    );
  }

  /// Sets [vault]'s device list to [devices] at [version], signed by the
  /// session's device as a client admin.
  Future<void> setDevices(
    TomSecretsStoreClientSession session, {
    required String vault,
    required List<Map<String, Object?>> devices,
    int version = 1,
  }) async {
    final list = await signDeviceList(
      client: session.client,
      realm: session.realm,
      vault: vault,
      device: session.device,
      key: session.signer,
      devices: devices,
      version: version,
    );
    await _request(
      'POST',
      address.replace(path: '/v1/store/ops'),
      body: {
        'op': 'store.devices.set',
        'client': session.client,
        'realm': session.realm,
        'list': list,
      },
      token: session.token,
      http: _http,
    );
  }
}

bool _same(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

/// **[D]** A device's subscription to its realm (protocol.md 6.17): the
/// server's messages as [events] (`store.subscribed` first, then
/// `store.push` with `kind` head, deleted, devices, admins, revoked,
/// session_ended, alert or audit); the keepalive `ping` is dropped. Ends
/// when the server closes it ([closeCode] 4401: revoked or the session
/// ended) or the connection is lost.
final class TomSecretsStoreSubscription {
  TomSecretsStoreSubscription._(this._socket, this.session) {
    _subscription = _socket.listen(
      (m) {
        if (m is! String || m == 'ping') return;
        try {
          final json = jsonDecode(m);
          if (json is Map) _events.add(json.cast<String, Object?>());
        } on FormatException {
          // Not a message of the protocol: dropped.
        }
      },
      onDone: () => unawaited(_events.close()),
      onError: (Object _) => unawaited(_events.close()),
      cancelOnError: true,
    );
  }

  final WebSocket _socket;
  late final StreamSubscription<Object?> _subscription;
  final StreamController<Map<String, Object?>> _events = StreamController();

  /// The session it was opened with.
  final TomSecretsStoreClientSession session;

  /// The server's messages, until the subscription ends.
  Stream<Map<String, Object?>> get events => _events.stream;

  /// Why the server closed it (4401: revoked or the session ended), or null.
  int? get closeCode => _socket.closeCode;

  /// Tells the server this client admin's device holds the realm's audit
  /// up to [upTo].
  void ack(int upTo) {
    try {
      _socket.add(jsonEncode({'op': 'store.audit.ack', 'upTo': upTo}));
    } on Object {
      // Closed: the next subscription sends it again.
    }
  }

  /// Ends it.
  Future<void> close() async {
    await _subscription.cancel();
    try {
      await _socket.close(1000, 'done');
    } on Object {
      // Gone already.
    }
    if (!_events.isClosed) await _events.close();
  }
}
