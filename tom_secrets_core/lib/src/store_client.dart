// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A device's client of a tsm server's store (protocol.md 6.17):
/// the signed single-use challenge (its signature checked against the
/// server's pinned identity key), the session from a signed `store.auth`,
/// blob uploads, signed writes and, as a client admin, device lists. The
/// opener of `tsm:` vaults builds on it (tsm_next3).
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:tom_pqc/tom_pqc.dart';
import 'package:tom_secrets_age/tom_secrets_age.dart';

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
