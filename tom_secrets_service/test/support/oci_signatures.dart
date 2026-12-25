// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Cosign signatures pushed into an OCI registry as cosign writes
/// them (for the kind check): the `sha256-<hex>.sig` tag, an OCI manifest
/// whose one layer is the simple-signing payload with the annotations
/// `dev.cosignproject.cosign/signature`, `dev.sigstore.cosign/certificate`,
/// `dev.sigstore.cosign/chain` and `dev.sigstore.cosign/bundle`. A registry
/// without authentication (registry:2), reached over plain HTTP.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:http/http.dart' as http;
import 'package:tom_secrets_core/tom_secrets_core.dart';

/// A registry at [base] (`http://127.0.0.1:<port>`).
final class TomSecretsTestRegistry {
  /// The registry at [base], through [client].
  TomSecretsTestRegistry(this.base, this.client);

  /// Its address.
  final Uri base;

  /// The HTTP client.
  final http.Client client;

  static const _accept =
      'application/vnd.oci.image.index.v1+json, '
      'application/vnd.docker.distribution.manifest.list.v2+json, '
      'application/vnd.oci.image.manifest.v1+json, '
      'application/vnd.docker.distribution.manifest.v2+json';

  /// The digest [tag] of [repository] names, as a puller resolves it.
  Future<String> digest(String repository, String tag) async {
    final r = await client.head(
      base.resolve('/v2/$repository/manifests/$tag'),
      headers: {'Accept': _accept},
    );
    final d = r.headers['docker-content-digest'];
    if (r.statusCode != 200 || d == null) {
      throw StateError('$repository:$tag: ${r.statusCode}');
    }
    return d;
  }

  /// Pushes [signature] of [digest] into [repository].
  Future<void> pushSignature(
    String repository,
    String digest,
    TomSecretsCosignSignature signature,
  ) async {
    final config = Uint8List.fromList(utf8.encode('{}'));
    final configDigest = await _blob(repository, config);
    final layerDigest = await _blob(repository, signature.payload);
    final manifest = utf8.encode(
      jsonEncode({
        'schemaVersion': 2,
        'mediaType': 'application/vnd.oci.image.manifest.v1+json',
        'config': {
          'mediaType': 'application/vnd.oci.image.config.v1+json',
          'digest': configDigest,
          'size': config.length,
        },
        'layers': [
          {
            'mediaType': 'application/vnd.dev.cosign.simplesigning.v1+json',
            'digest': layerDigest,
            'size': signature.payload.length,
            'annotations': {
              'dev.cosignproject.cosign/signature': signature.signature,
              'dev.sigstore.cosign/certificate': signature.certificate,
              'dev.sigstore.cosign/chain': signature.chain,
              'dev.sigstore.cosign/bundle': jsonEncode(signature.bundle),
            },
          },
        ],
      }),
    );
    final tag = '${digest.replaceFirst(':', '-')}.sig';
    final r = await client.put(
      base.resolve('/v2/$repository/manifests/$tag'),
      headers: {'Content-Type': 'application/vnd.oci.image.manifest.v1+json'},
      body: manifest,
    );
    if (r.statusCode != 201) {
      throw StateError('manifest $tag: ${r.statusCode} ${r.body}');
    }
  }

  /// Uploads [bytes] as a blob of [repository]; answers its digest.
  Future<String> _blob(String repository, Uint8List bytes) async {
    final digest = 'sha256:${crypto.sha256.convert(bytes)}';
    final start = await client.post(
      base.resolve('/v2/$repository/blobs/uploads/'),
    );
    final location = start.headers['location'];
    if (start.statusCode != 202 || location == null) {
      throw StateError('upload: ${start.statusCode} ${start.body}');
    }
    final at = base.resolve(location);
    final put = await client.put(
      at.replace(queryParameters: {...at.queryParameters, 'digest': digest}),
      headers: {'Content-Type': 'application/octet-stream'},
      body: bytes,
    );
    if (put.statusCode != 201) {
      throw StateError('blob: ${put.statusCode} ${put.body}');
    }
    return digest;
  }
}
