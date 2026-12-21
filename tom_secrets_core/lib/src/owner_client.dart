// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** An owner's client of a tsm server (protocol.md 6.18, 6.26): the
/// owner key (the file `tom_secrets_relay owner keygen` writes), the
/// server looked up by its identity words and pinned, the owner requests
/// signed with the owner key, and the waiting proposals read and cosigned
/// (K3: several owner keys with a threshold).
///
/// Before the first request the server proves the pinned identity key
/// over a fresh challenge (the store's, 6.17), so nothing is sent to a
/// server whose key changed or that is not the one pinned.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:tom_core_kernel/tom_core_kernel.dart'
    show
        TomServerIdentitySigningKey,
        tomServerIdentityFingerprint,
        tomServerIdentityWords;
import 'package:tom_core_pqc/tom_core_pqc.dart' show TomPqcServerIdentity;
import 'package:tom_secure_link/tom_secure_link.dart' show tomLps;

import 'store_client.dart';

/// The signature context of an owner request (protocol.md 6.18).
const String tomSecretsOwnerRequestContext = 'tsm-owner-request-v1';

/// The owner requests that read (one signature is enough, protocol.md
/// 6.26); every other owner request changes something.
const Set<String> tomSecretsOwnerReads = {
  'owner.clients',
  'owner.realms',
  'owner.invites',
  'owner.backups',
  'owner.proposals',
  'owner.audit',
};

/// The bytes an owner signature covers: `lps(server) || lps(body) ||
/// lps(nonce) || lps(time)` (protocol.md 6.18).
Uint8List tomSecretsOwnerRequestBytes(
  String server,
  String body,
  String nonce,
  String time,
) =>
    (BytesBuilder()
          ..add(tomLps(server))
          ..add(tomLps(body))
          ..add(tomLps(nonce))
          ..add(tomLps(time)))
        .toBytes();

/// An owner key: a composite signing key (ML-DSA-65 with Ed25519), as
/// `tom_secrets_relay owner keygen` writes it
/// (`{version: 1, publicKey, secretKey}`, base64).
final class TomSecretsOwnerSigningKey {
  TomSecretsOwnerSigningKey._(this._key);

  /// A new owner key.
  static Future<TomSecretsOwnerSigningKey> generate() async =>
      TomSecretsOwnerSigningKey._(
        await const TomPqcServerIdentity().generate(),
      );

  /// The owner key of the key file [text]. Throws [FormatException] when it
  /// is no owner key file in the clear (a key wrapped by a KMS is read on
  /// the server's host only) or its public key does not match its secret.
  static Future<TomSecretsOwnerSigningKey> fromKeyFile(String text) async {
    final Object? json;
    try {
      json = jsonDecode(text);
    } on FormatException {
      throw const FormatException('the owner key file is no JSON');
    }
    if (json is! Map ||
        json['secretKey'] is! String ||
        json['publicKey'] is! String) {
      throw FormatException(
        json is Map && json['kms'] != null
            ? 'the owner key is wrapped by ${json['kms']}: only the '
                  'server\'s host opens it'
            : 'the file holds no owner key (publicKey and secretKey)',
      );
    }
    final Uint8List secret;
    try {
      secret = base64.decode(json['secretKey'] as String);
    } on FormatException {
      throw const FormatException('the owner key\'s secret is no base64');
    }
    final TomServerIdentitySigningKey key;
    try {
      key = await const TomPqcServerIdentity().fromSecretKey(secret);
    } on Object {
      throw const FormatException('the owner key\'s secret does not read');
    } finally {
      secret.fillRange(0, secret.length, 0);
    }
    if (base64.encode(key.publicKey) != json['publicKey']) {
      key.dispose();
      throw const FormatException(
        'the owner key\'s public key does not match its secret',
      );
    }
    return TomSecretsOwnerSigningKey._(key);
  }

  final TomServerIdentitySigningKey _key;

  /// The public key, given to the server's operator for its owner set.
  Uint8List get publicKey => _key.publicKey;

  /// The fingerprint the server names the key by (SHA-256, hex).
  String get fingerprint => tomServerIdentityFingerprint(publicKey);

  /// The fingerprint as eight words (protocol.md 6.1).
  String get words => tomServerIdentityWords(publicKey);

  /// The key file, secret included, as `owner keygen` writes it.
  String toKeyFile() {
    final secret = _key.extractSecretKey();
    try {
      return jsonEncode({
        'version': 1,
        'publicKey': base64.encode(publicKey),
        'secretKey': base64.encode(secret),
      });
    } finally {
      secret.fillRange(0, secret.length, 0);
    }
  }

  /// The composite signature of [message] under [context].
  Future<Uint8List> sign(Uint8List message, String context) =>
      _key.sign(message, Uint8List.fromList(utf8.encode(context)));

  /// Overwrites the secret.
  void dispose() => _key.dispose();
}

/// One owner key of a server's owner set.
final class TomSecretsServerOwnerKey {
  /// [label] with [fingerprint].
  const TomSecretsServerOwnerKey(this.label, this.fingerprint);

  /// Its label in the set (`operator`, `client`, ...).
  final String label;

  /// Its fingerprint.
  final String fingerprint;
}

/// A server's owner keys and the signatures a change needs.
final class TomSecretsServerOwners {
  /// [keys] with [threshold].
  const TomSecretsServerOwners(this.keys, this.threshold);

  /// From `owners {keys, threshold}`, or an empty set.
  factory TomSecretsServerOwners.fromJson(Object? json) {
    if (json is! Map) return const TomSecretsServerOwners([], 1);
    return TomSecretsServerOwners([
      for (final k in (json['keys'] as List? ?? const []).whereType<Map>())
        TomSecretsServerOwnerKey('${k['label']}', '${k['fingerprint']}'),
    ], (json['threshold'] as num?)?.toInt() ?? 1);
  }

  /// The keys.
  final List<TomSecretsServerOwnerKey> keys;

  /// The signatures of different keys a change needs.
  final int threshold;

  /// The label of [fingerprint], or null when it is no owner key.
  String? labelOf(String fingerprint) =>
      keys.where((k) => k.fingerprint == fingerprint).firstOrNull?.label;
}

/// A server as an owner pins it: its address and identity key.
final class TomSecretsOwnerServerInfo {
  /// The server at [address] with [identity].
  const TomSecretsOwnerServerInfo({
    required this.address,
    required this.identity,
    required this.owners,
  });

  /// Where it is reached.
  final Uri address;

  /// Its public identity key.
  final Uint8List identity;

  /// Its owner set as it last said it.
  final TomSecretsServerOwners owners;

  /// Its fingerprint, the `server` an owner signature names.
  String get fingerprint => tomServerIdentityFingerprint(identity);

  /// Its identity words, compared with the operator's before pinning.
  String get words => tomServerIdentityWords(identity);
}

/// A waiting owner request (protocol.md 6.26).
final class TomSecretsWaitingOwnerRequest {
  TomSecretsWaitingOwnerRequest._(this.wire);

  /// From an `owner.proposal` answer or an item of `owner.proposalList`.
  static TomSecretsWaitingOwnerRequest? fromJson(Object? json) {
    if (json is! Map ||
        json['id'] is! String ||
        json['body'] is! String ||
        json['nonce'] is! String ||
        json['time'] is! String) {
      return null;
    }
    return TomSecretsWaitingOwnerRequest._(json.cast<String, Object?>());
  }

  /// As the server answered it.
  final Map<String, Object?> wire;

  /// Its id.
  String get id => wire['id']! as String;

  /// The request it holds, decoded.
  Map<String, Object?> get request {
    final r = wire['request'];
    if (r is Map) return r.cast<String, Object?>();
    try {
      final decoded = jsonDecode(wire['body']! as String);
      return decoded is Map ? decoded.cast<String, Object?>() : const {};
    } on FormatException {
      return const {};
    }
  }

  /// The request's name (`owner.client.create`, ...).
  String get op => '${request['op'] ?? ''}';

  /// The fingerprints of the keys that signed it.
  List<String> get signers => [
    for (final s in (wire['signers'] as List? ?? const [])) '$s',
  ];

  /// Their labels in the owner set, by position (null: no longer an owner
  /// key).
  List<String?> get signerLabels => [
    for (final s in (wire['signerLabels'] as List? ?? const []))
      s == null ? null : '$s',
  ];

  /// The key that proposed it.
  String? get proposedBy => wire['proposedBy'] as String?;

  /// How many more signatures it needs.
  int get needed => (wire['needed'] as num?)?.toInt() ?? 0;

  /// How many signatures a change needs.
  int? get threshold => (wire['threshold'] as num?)?.toInt();

  /// When it was proposed.
  DateTime? get created => DateTime.tryParse('${wire['created']}');

  /// When it is dropped unsigned.
  DateTime? get expires => DateTime.tryParse('${wire['expires']}');

  /// Whether [fingerprint] signed it.
  bool signedBy(String fingerprint) => signers.contains(fingerprint);
}

/// An owner request's answer: the request applied ([answer]) or kept as a
/// proposal waiting for other owner keys ([proposal]).
final class TomSecretsOwnerResult {
  const TomSecretsOwnerResult._(this.answer, this.proposal);

  /// From the server's answer.
  factory TomSecretsOwnerResult.of(Map<String, Object?> answer) =>
      TomSecretsOwnerResult._(
        answer,
        answer['op'] == 'owner.proposal'
            ? TomSecretsWaitingOwnerRequest.fromJson(answer)
            : null,
      );

  /// The answer as the server gave it.
  final Map<String, Object?> answer;

  /// The proposal, when the request waits for other signatures.
  final TomSecretsWaitingOwnerRequest? proposal;

  /// Whether the request was applied.
  bool get applied => proposal == null;
}

/// The owner's client of the tsm server [server], signing with [key].
final class TomSecretsOwnerClient {
  /// The client of [server] (its identity key pinned) signing with [key].
  TomSecretsOwnerClient(this.server, this.key, {HttpClient? http})
    : _http = http,
      _store = TomSecretsStoreClient(
        server.address,
        server.identity,
        http: http,
      );

  /// The server.
  final TomSecretsOwnerServerInfo server;

  /// The owner key requests are signed with.
  final TomSecretsOwnerSigningKey key;

  final HttpClient? _http;
  final TomSecretsStoreClient _store;
  bool _proven = false;

  /// Reads the server at [address] (`GET /v1/identity`): its identity key,
  /// words and owner set, to compare its words with the operator's before
  /// pinning it. Throws [TomSecretsStoreClientException].
  static Future<TomSecretsOwnerServerInfo> lookUp(
    Uri address, {
    HttpClient? http,
  }) async {
    final json = await TomSecretsStoreClient.getJson(
      address.replace(path: '/v1/identity'),
      http: http,
    );
    final identity = json['identity'];
    if (identity is! String) {
      throw const TomSecretsStoreClientException(
        'malformed',
        'the server names no identity key',
      );
    }
    final Uint8List key;
    try {
      key = base64.decode(identity);
    } on FormatException {
      throw const TomSecretsStoreClientException(
        'malformed',
        'the server\'s identity key is no base64',
      );
    }
    return TomSecretsOwnerServerInfo(
      address: address,
      identity: key,
      owners: TomSecretsServerOwners.fromJson(json['owners']),
    );
  }

  /// The envelope `owner.request` of [request] signed with [signer] for
  /// the server [server] (protocol.md 6.18); [now] the time it names.
  static Future<Map<String, Object?>> signRequest(
    TomSecretsOwnerSigningKey signer,
    String server,
    Map<String, Object?> request, {
    DateTime? now,
  }) async {
    final body = jsonEncode(request);
    final rnd = Random.secure();
    final nonce = base64.encode([
      for (var i = 0; i < 16; i++) rnd.nextInt(256),
    ]);
    final time = (now ?? DateTime.now()).toUtc().toIso8601String().replaceFirst(
      RegExp(r'\.\d+'),
      '',
    );
    return {
      'op': 'owner.request',
      'body': body,
      'nonce': nonce,
      'time': time,
      'signature': base64.encode(
        await signer.sign(
          tomSecretsOwnerRequestBytes(server, body, nonce, time),
          tomSecretsOwnerRequestContext,
        ),
      ),
    };
  }

  /// The `owner.cosign` of [proposal] by [signer] for [server]
  /// (protocol.md 6.26).
  static Future<Map<String, Object?>> cosignRequest(
    TomSecretsOwnerSigningKey signer,
    String server,
    TomSecretsWaitingOwnerRequest proposal,
  ) async => {
    'op': 'owner.cosign',
    'id': proposal.id,
    'signature': {
      'key': signer.fingerprint,
      'signature': base64.encode(
        await signer.sign(
          tomSecretsOwnerRequestBytes(
            server,
            proposal.wire['body']! as String,
            proposal.wire['nonce']! as String,
            proposal.wire['time']! as String,
          ),
          tomSecretsOwnerRequestContext,
        ),
      ),
    },
  };

  /// Sends [request] signed with [key]: the answer, or the proposal it
  /// became. Throws [TomSecretsStoreClientException].
  Future<TomSecretsOwnerResult> send(Map<String, Object?> request) async {
    await _prove();
    return TomSecretsOwnerResult.of(
      await _post(await signRequest(key, server.fingerprint, request)),
    );
  }

  /// The clients with their policies, states and usage.
  Future<List<Map<String, Object?>>> clients() async =>
      _list(await send({'op': 'owner.clients'}), 'clients');

  /// The realms (of [client], else every client's).
  Future<List<Map<String, Object?>>> realms({String? client}) async =>
      _list(await send({'op': 'owner.realms', 'client': ?client}), 'realms');

  /// The invitations (of [client], else every client's).
  Future<List<Map<String, Object?>>> invitations({String? client}) async =>
      _list(
        await send({'op': 'owner.invites', 'client': ?client}),
        'invitations',
      );

  /// **[D]** The backup exports the server keeps, newest first
  /// (`owner.backups`, protocol.md 6.25): each `{file, size, created,
  /// sealed}`.
  Future<List<Map<String, Object?>>> backups() async =>
      _list(await send({'op': 'owner.backups'}), 'backups');

  /// The waiting proposals and the owner set.
  Future<
    ({
      TomSecretsServerOwners owners,
      List<TomSecretsWaitingOwnerRequest> proposals,
    })
  >
  proposals() async {
    final answer = (await send({'op': 'owner.proposals'})).answer;
    return (
      owners: TomSecretsServerOwners.fromJson(answer['owners']),
      proposals: [
        for (final p in (answer['proposals'] as List? ?? const []))
          ?TomSecretsWaitingOwnerRequest.fromJson(p),
      ],
    );
  }

  /// Adds [key]'s signature to [proposal]: the proposal still waiting, or
  /// the answer of the request it applied.
  Future<TomSecretsOwnerResult> cosign(
    TomSecretsWaitingOwnerRequest proposal,
  ) async {
    await _prove();
    return TomSecretsOwnerResult.of(
      await _post(await cosignRequest(key, server.fingerprint, proposal)),
    );
  }

  static List<Map<String, Object?>> _list(
    TomSecretsOwnerResult result,
    String member,
  ) => [
    for (final e in (result.answer[member] as List? ?? const []))
      if (e is Map) e.cast<String, Object?>(),
  ];

  Future<void> _prove() async {
    if (_proven) return;
    await _store.proveIdentity();
    _proven = true;
  }

  Future<Map<String, Object?>> _post(Map<String, Object?> body) =>
      TomSecretsStoreClient.postJson(
        server.address.replace(path: '/v1/owner'),
        body,
        http: _http,
      );
}
