// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Fake identity providers for enrollment by platform identity
/// (protocol.md 6.27): a demo RSA key that signs tokens and publishes its
/// key set, and a mock client serving Google's and Entra ID's key sets, a
/// cluster's OIDC discovery and an STS that answers by the access key id.
/// No cloud account. Demo values only.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:pointycastle/export.dart' as pc;

String _b64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

Uint8List _bytesOf(BigInt value) {
  var hex = value.toRadixString(16);
  if (hex.length.isOdd) hex = '0$hex';
  return Uint8List.fromList([
    for (var i = 0; i < hex.length; i += 2)
      int.parse(hex.substring(i, i + 2), radix: 16),
  ]);
}

/// The demo cluster's issuer.
const String demoClusterIssuer = 'https://oidc.cluster.example/demo';

/// A demo RSA key that signs tokens and publishes itself as a JWK.
final class DemoTokenSigner {
  /// A key named [kid].
  DemoTokenSigner([this.kid = 'demo-1']) {
    final random = pc.FortunaRandom()
      ..seed(pc.KeyParameter(Uint8List.fromList(List.filled(32, 11))));
    final pair =
        (pc.RSAKeyGenerator()..init(
              pc.ParametersWithRandom(
                pc.RSAKeyGeneratorParameters(BigInt.from(65537), 2048, 64),
                random,
              ),
            ))
            .generateKeyPair();
    _public = pair.publicKey;
    _private = pair.privateKey;
  }

  /// Its key id.
  final String kid;
  late final pc.RSAPublicKey _public;
  late final pc.RSAPrivateKey _private;

  /// Its key set.
  Map<String, Object?> get keySet => {
    'keys': [
      {
        'kty': 'RSA',
        'kid': kid,
        'use': 'sig',
        'alg': 'RS256',
        'n': _b64(_bytesOf(_public.modulus!)),
        'e': _b64(_bytesOf(_public.exponent!)),
      },
    ],
  };

  /// [claims] signed as an RS256 token.
  String sign(Map<String, Object?> claims) {
    final input =
        '${_b64(utf8.encode(jsonEncode({'alg': 'RS256', 'typ': 'JWT', 'kid': kid})))}'
        '.${_b64(utf8.encode(jsonEncode(claims)))}';
    final signer = pc.RSASigner(pc.SHA256Digest(), '0609608648016503040201')
      ..init(true, pc.PrivateKeyParameter<pc.RSAPrivateKey>(_private));
    return '$input.${_b64(signer.generateSignature(Uint8List.fromList(utf8.encode(input))).bytes)}';
  }

  /// A projected service-account token of [namespace]/[account] for
  /// [audience], issued at [now], living [life].
  String kubernetesToken({
    required DateTime now,
    String namespace = 'web',
    String account = 'web-api',
    String pod = 'web-api-7f3k',
    String audience = 'tsm',
    Duration life = const Duration(minutes: 10),
  }) => sign({
    'iss': demoClusterIssuer,
    'aud': [audience],
    'sub': 'system:serviceaccount:$namespace:$account',
    'iat': now.millisecondsSinceEpoch ~/ 1000,
    'nbf': now.millisecondsSinceEpoch ~/ 1000,
    'exp': now.add(life).millisecondsSinceEpoch ~/ 1000,
    'jti': '${now.microsecondsSinceEpoch}-$pod',
    'kubernetes.io': {
      'namespace': namespace,
      'serviceaccount': {'name': account, 'uid': 'sa-$account'},
      'pod': {'name': pod, 'uid': 'uid-$pod'},
    },
  });
}

/// The fakes: [signer]'s key set for Google, Entra ID and the demo
/// cluster; STS answering the role of the access key id the request is
/// signed with (`AKIADEMO<ROLE>` → `<role>` lower-case); every STS call
/// recorded in [stsCalls].
final class DemoIdentityProviders {
  /// The fakes for [signer].
  DemoIdentityProviders(this.signer);

  /// The key that signs every token.
  final DemoTokenSigner signer;

  /// The STS requests received.
  final List<http.BaseRequest> stsCalls = [];

  /// The client the approver checks proofs through.
  http.Client get client => MockClient((r) async {
    final url = r.url.toString();
    if (url == 'https://www.googleapis.com/oauth2/v3/certs' ||
        url == 'https://login.microsoftonline.com/common/discovery/v2.0/keys' ||
        url == '$demoClusterIssuer/keys') {
      return http.Response(jsonEncode(signer.keySet), 200);
    }
    if (url == '$demoClusterIssuer/.well-known/openid-configuration') {
      return http.Response(
        jsonEncode({
          'issuer': demoClusterIssuer,
          'jwks_uri': '$demoClusterIssuer/keys',
        }),
        200,
      );
    }
    if (r.url.host == 'sts.amazonaws.com') {
      stsCalls.add(r);
      final key = RegExp(
        r'Credential=AKIADEMO([A-Z]+)/',
      ).firstMatch(r.headers['authorization'] ?? '')?.group(1);
      if (key == null) return http.Response('<Error/>', 403);
      return http.Response(
        '<GetCallerIdentityResponse><GetCallerIdentityResult>'
        '<Arn>arn:aws:sts::123456789012:assumed-role/${key.toLowerCase()}/i-0abc</Arn>'
        '<UserId>AROADEMO:i-0abc</UserId><Account>123456789012</Account>'
        '</GetCallerIdentityResult></GetCallerIdentityResponse>',
        200,
      );
    }
    return http.Response('no such endpoint: $url', 404);
  });
}
