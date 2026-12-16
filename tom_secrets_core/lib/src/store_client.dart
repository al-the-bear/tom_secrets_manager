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

/// A store session: its bearer token, bound to one client and realm.
final class TomSecretsStoreClientSession {
  TomSecretsStoreClientSession._(
    this.token,
    this.client,
    this.realm,
    this.device,
    this.key,
  );

  /// The bearer token.
  final String token;

  /// The client and realm it is bound to.
  final String client;

  /// See [client].
  final String realm;

  /// The device and the key it signs with.
  final String device;

  /// See [device].
  final TomSecretsApproverKey key;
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
    // (`tunnel+https://<relay>/<server>`, protocol.md 6.22), path included.
    if (o.scheme.startsWith('tunnel+')) {
      return o.toString().replaceFirst(RegExp(r'/$'), '');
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
      ..add(tomSecretsLps(time))
      ..add(tomSecretsLps(_origin));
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

  /// Uploads [bytes] and writes them as [vault] at [version] over
  /// [previousBlob] (empty for a new vault); answers the blob's SHA-256.
  Future<String> write(
    TomSecretsStoreClientSession session, {
    required String vault,
    required List<int> bytes,
    required int version,
    String previousBlob = '',
  }) async {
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
      session.key,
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
    return {
      for (final h in (answer['heads'] as List? ?? const []))
        if (h is Map && h['vault'] is String)
          h['vault'] as String: h.cast<String, Object?>(),
    };
  }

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
      session.key,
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
  /// `store.realm.remove`. Answers the server's answer.
  Future<Map<String, Object?>> adminRequest({
    required String client,
    required String device,
    required TomSecretsApproverKey key,
    required Map<String, Object?> body,
  }) async {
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
  }) async {
    final answer = await adminRequest(
      client: client,
      device: device,
      key: key,
      body: {'op': 'store.realms', 'client': client},
    );
    return [
      for (final r in (answer['realms'] as List? ?? const []))
        if (r is Map && r['realm'] is String) r['realm'] as String,
    ];
  }

  /// Creates [client]'s realm [realm] in `local` storage (or [storage]), as
  /// its admin [device].
  Future<void> createRealm({
    required String client,
    required String realm,
    required String device,
    required TomSecretsApproverKey key,
    String storage = 'local',
  }) => adminRequest(
    client: client,
    device: device,
    key: key,
    body: {
      'op': 'store.realm.create',
      'client': client,
      'realm': realm,
      'storage': storage,
    },
  );

  /// Sets [vault]'s device list to [devices] at [version], signed by the
  /// session's device as a client admin.
  Future<void> setDevices(
    TomSecretsStoreClientSession session, {
    required String vault,
    required List<Map<String, Object?>> devices,
    int version = 1,
  }) async {
    final list = await tomSecretsSignStoreObject(
      session.key,
      TomSecretsStoreLabels.devices,
      {
        'server': server,
        'client': session.client,
        'realm': session.realm,
        'vault': vault,
        'version': '$version',
        'devices': devices,
        'admin': session.device,
        'issued': _time(DateTime.now()),
      },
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
