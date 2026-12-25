// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Image signatures against the public-good Sigstore, live: the
/// node service's fetcher reads a published image's cosign signature
/// (`TSM_LIVE_SIGSTORE_IMAGE`, default cosign's own release image) from its
/// registry, and `tomSecretsVerifyCosign` checks it against Sigstore's
/// `trusted_root.json` (`TSM_LIVE_SIGSTORE_TRUST_ROOT`, a file, default the
/// root-signing repository's copy, fetched here; an operator takes it from
/// a TUF client, doc/security.md) and names its signer
/// (`TSM_LIVE_SIGSTORE_SIGNER`). Skipped unless TSM_LIVE_SIGSTORE=1.
@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:test/test.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

final _env = Platform.environment;

void main() {
  test(
    'a published image signed by Sigstore\'s public-good instance verifies',
    () async {
      final client = http.Client();
      addTearDown(client.close);
      final rootFile = _env['TSM_LIVE_SIGSTORE_TRUST_ROOT'];
      final rootJson = rootFile != null
          ? File(rootFile).readAsStringSync()
          : (await client.get(
              Uri.parse(
                'https://raw.githubusercontent.com/sigstore/root-signing/'
                'main/targets/trusted_root.json',
              ),
            )).body;
      final root = TomSecretsSigstoreTrustRoot.fromJson(
        (jsonDecode(rootJson) as Map).cast<String, Object?>(),
      );
      final image =
          _env['TSM_LIVE_SIGSTORE_IMAGE'] ??
          'ghcr.io/sigstore/cosign/cosign:v2.4.1';
      final digest = await _digest(client, image);
      final signatures = TomSecretsImageSignatures(
        fetcher: TomSecretsCosignFetcher(client),
        trustRoot: root,
      );
      final signers = await signatures.signers(image, digest);
      expect(signers, isNotEmpty, reason: '$image@$digest');
      for (final s in signers) {
        printOnFailure('${s.identity} | ${s.issuer} at ${s.integratedTime}');
      }
      // cosign's release images are signed keyless by its release service
      // account (cosign verify --certificate-identity
      // keyless@projectsigstore.iam.gserviceaccount.com).
      expect(
        signers.map((s) => '${s.identity}|${s.issuer}'),
        contains(
          _env['TSM_LIVE_SIGSTORE_SIGNER'] ??
              'keyless@projectsigstore.iam.gserviceaccount.com|'
                  'https://accounts.google.com',
        ),
      );
      // Another digest's signature does not stand for it.
      expect(await signatures.signers(image, 'sha256:${'0' * 64}'), isEmpty);
    },
    skip: _env['TSM_LIVE_SIGSTORE'] == '1'
        ? false
        : 'live: TSM_LIVE_SIGSTORE=1 (reaches ghcr.io and GitHub)',
  );
}

/// The digest the tag of [image] names, read from its registry.
Future<String> _digest(http.Client client, String image) async {
  final (host, path) = tomSecretsImageRegistry(image);
  final tag = image.substring(image.lastIndexOf(':') + 1);
  final token = jsonDecode(
    (await client.get(
      Uri.parse('https://$host/token?scope=repository:$path:pull'),
    )).body,
  )['token'];
  final r = await client.head(
    Uri.parse('https://$host/v2/$path/manifests/$tag'),
    headers: {
      'Authorization': 'Bearer $token',
      'Accept':
          'application/vnd.oci.image.index.v1+json, '
          'application/vnd.docker.distribution.manifest.list.v2+json, '
          'application/vnd.oci.image.manifest.v1+json, '
          'application/vnd.docker.distribution.manifest.v2+json',
    },
  );
  return r.headers['docker-content-digest']!;
}
