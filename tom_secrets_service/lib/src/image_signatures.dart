// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Pods granted by image signature (protocol.md 6.29, 6.31, 7.3):
/// the node service fetches a pod image's cosign signature from its
/// registry (`<repository>:sha256-<hex>.sig`, the layer annotations
/// `dev.cosignproject.cosign/signature`, `dev.sigstore.cosign/certificate`,
/// `dev.sigstore.cosign/chain`, `dev.sigstore.cosign/bundle`) and verifies
/// it offline against its configured trust root (`tomSecretsVerifyCosign`).
/// Without a trust root nothing verifies, and a `signer` grant never holds.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:tom_secrets_core/tom_secrets_core.dart';

/// **[D]** The repository and registry of the image reference [image]:
/// `(registry host, repository path)`, Docker Hub's names completed.
(String, String) tomSecretsImageRegistry(String image) {
  final repo = tomSecretsImageRepository(image);
  final slash = repo.indexOf('/');
  final first = slash < 0 ? '' : repo.substring(0, slash);
  final isHost =
      first.contains('.') || first.contains(':') || first == 'localhost';
  if (!isHost) {
    final path = slash < 0 ? 'library/$repo' : repo;
    return ('registry-1.docker.io', path);
  }
  final host = first == 'docker.io' ? 'registry-1.docker.io' : first;
  return (host, repo.substring(slash + 1));
}

/// **[D]** Fetches cosign signatures from OCI registries: the manifest of
/// the `sha256-<hex>.sig` tag, an anonymous bearer token where the
/// registry asks for one, each layer's payload blob. Registries named in
/// [insecure] (`host[:port]`, a cluster's own registry) are reached over
/// plain HTTP.
final class TomSecretsCosignFetcher {
  /// A fetcher over [client].
  TomSecretsCosignFetcher(
    this.client, {
    this.insecure = const {},
    this.timeout = const Duration(seconds: 10),
  });

  /// The HTTP client.
  final http.Client client;

  /// Registries reached over plain HTTP.
  final Set<String> insecure;

  /// Each request's limit.
  final Duration timeout;

  /// The signatures of [image] at [digest] (`sha256:<hex>`): every layer of
  /// its `.sig` artifact carrying a signature, a certificate and a bundle;
  /// empty when the image is not signed.
  Future<List<TomSecretsCosignSignature>> fetch(
    String image,
    String digest,
  ) async {
    final (host, path) = tomSecretsImageRegistry(image);
    final scheme = insecure.contains(host) ? 'http' : 'https';
    final base = Uri.parse('$scheme://$host/v2/$path/');
    final tag = digest.replaceFirst(':', '-');
    String? token;
    Future<http.Response> get(Uri uri, {String? accept}) async {
      Map<String, String> headers() => {
        'Accept': ?accept,
        if (token != null) 'Authorization': 'Bearer $token',
      };
      var r = await client.get(uri, headers: headers()).timeout(timeout);
      if (r.statusCode == 401 && token == null) {
        token = await _token(r.headers['www-authenticate'], path);
        if (token != null) {
          r = await client.get(uri, headers: headers()).timeout(timeout);
        }
      }
      return r;
    }

    final manifest = await get(
      base.resolve('manifests/$tag.sig'),
      accept:
          'application/vnd.oci.image.manifest.v1+json, '
          'application/vnd.docker.distribution.manifest.v2+json',
    );
    if (manifest.statusCode == 404) return const [];
    if (manifest.statusCode != 200) {
      throw HttpException(
        'the registry answered ${manifest.statusCode} for $tag.sig',
      );
    }
    final layers = (jsonDecode(manifest.body) as Map)['layers'] as List? ?? [];
    final out = <TomSecretsCosignSignature>[];
    for (final layer in layers.cast<Map>()) {
      final a = (layer['annotations'] as Map? ?? const {})
          .cast<String, Object?>();
      final signature = a['dev.cosignproject.cosign/signature'];
      final certificate = a['dev.sigstore.cosign/certificate'];
      final bundle = a['dev.sigstore.cosign/bundle'];
      final blob = layer['digest'];
      if (signature is! String ||
          certificate is! String ||
          bundle is! String ||
          blob is! String) {
        continue;
      }
      final payload = await get(base.resolve('blobs/$blob'));
      if (payload.statusCode != 200) continue;
      out.add(
        TomSecretsCosignSignature(
          payload: Uint8List.fromList(payload.bodyBytes),
          signature: signature,
          certificate: certificate,
          chain: a['dev.sigstore.cosign/chain'] as String? ?? '',
          bundle: (jsonDecode(bundle) as Map).cast<String, Object?>(),
        ),
      );
    }
    return out;
  }

  /// An anonymous token from the `Bearer realm=...,service=...` challenge
  /// [challenge], for pulling [path].
  Future<String?> _token(String? challenge, String path) async {
    if (challenge == null || !challenge.startsWith('Bearer ')) return null;
    final params = {
      for (final m in RegExp(r'(\w+)="([^"]*)"').allMatches(challenge))
        m.group(1)!: m.group(2)!,
    };
    final realm = params['realm'];
    if (realm == null) return null;
    final uri = Uri.parse(realm).replace(
      queryParameters: {
        'service': ?params['service'],
        'scope': params['scope'] ?? 'repository:$path:pull',
      },
    );
    final r = await client.get(uri).timeout(timeout);
    if (r.statusCode != 200) return null;
    final json = jsonDecode(r.body) as Map;
    return (json['token'] ?? json['access_token']) as String?;
  }
}

/// **[D]** Image signatures as the node service checks them: fetched,
/// verified against [trustRoot], the signers cached per digest (a
/// verified one for an hour, a failure for a minute).
final class TomSecretsImageSignatures {
  /// Signatures from [fetcher], verified against [trustRoot] (null: none
  /// verifies), at [clock]'s time.
  TomSecretsImageSignatures({
    required this.fetcher,
    required this.trustRoot,
    DateTime Function()? clock,
  }) : _clock = clock ?? DateTime.now;

  /// From the environment: `TSM_SIGSTORE_TRUST_ROOT` (a JSON file,
  /// Sigstore's `trusted_root.json` or `{fulcio, rekor}`) and `TSM_SIGSTORE_INSECURE_REGISTRIES`
  /// (comma-separated `host[:port]`). Null without a trust root.
  static TomSecretsImageSignatures? fromEnvironment(
    Map<String, String> env, {
    http.Client? client,
  }) {
    final path = env['TSM_SIGSTORE_TRUST_ROOT'];
    if (path == null || path.isEmpty) return null;
    final root = TomSecretsSigstoreTrustRoot.fromJson(
      (jsonDecode(File(path).readAsStringSync()) as Map)
          .cast<String, Object?>(),
    );
    return TomSecretsImageSignatures(
      fetcher: TomSecretsCosignFetcher(
        client ?? http.Client(),
        insecure: {
          for (final h in (env['TSM_SIGSTORE_INSECURE_REGISTRIES'] ?? '').split(
            ',',
          ))
            if (h.trim().isNotEmpty) h.trim(),
        },
      ),
      trustRoot: root,
    );
  }

  /// The fetcher.
  final TomSecretsCosignFetcher fetcher;

  /// The trust root, or null.
  final TomSecretsSigstoreTrustRoot? trustRoot;

  final DateTime Function() _clock;
  final Map<String, (DateTime, List<TomSecretsSigstoreSigner>)> _cache = {};

  /// The verified signers of [image] at [digest]; empty when unsigned, not
  /// verifiable or without a trust root.
  Future<List<TomSecretsSigstoreSigner>> signers(
    String image,
    String digest,
  ) async {
    final root = trustRoot;
    if (root == null) return const [];
    final key = '$image@$digest';
    final now = _clock();
    if (_cache[key] case (final until, final held) when now.isBefore(until)) {
      return held;
    }
    final verified = <TomSecretsSigstoreSigner>[];
    try {
      for (final s in await fetcher.fetch(image, digest)) {
        try {
          verified.add(tomSecretsVerifyCosign(s, digest: digest, root: root));
        } on TomSecretsSigstoreException {
          continue;
        }
      }
    } on Object {
      // The registry not reached: nothing verified, tried again soon.
    }
    _cache[key] = (
      now.add(
        verified.isEmpty
            ? const Duration(minutes: 1)
            : const Duration(hours: 1),
      ),
      verified,
    );
    return verified;
  }

  /// Whether [image] at [digest] is signed by [signer] (`<identity>|<issuer>`).
  Future<bool> signedBy(String image, String digest, String signer) async {
    for (final s in await signers(image, digest)) {
      if ('${s.identity}|${s.issuer}' == signer) return true;
    }
    return false;
  }
}
