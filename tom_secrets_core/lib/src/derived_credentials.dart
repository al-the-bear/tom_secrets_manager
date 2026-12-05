// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Short-lived credentials derived from a source entry (protocol.md 5.2,
/// decision 78).
///
/// An entry marked as a **source** is never handed to a program: a request
/// for it is answered with a credential derived from it, which expires by
/// itself.
///
/// - **AWS:** an `api-token` entry with the access key id (UserName) and the
///   secret (Password). A request is answered by STS `AssumeRole` (with
///   `tsm.derive.aws.roleArn`) or `GetSessionToken` (without), signed with
///   SigV4 ([tomSecretsSigV4]); the answer is the temporary key id, secret,
///   session token and expiry, as AWS's `credential_process` prints them.
/// - **GitHub App:** an entry with `tsm.derive.github.appId`,
///   `tsm.derive.github.installationId` and the App's private key as the
///   attachment `github-app.pem`. A request is answered with an
///   installation access token (one hour), asked for with a JWT signed with
///   RS256 ([tomSecretsGitHubAppJwt]).
///
/// [TomSecretsDeriver] makes them; [TomSecretsDerivationCache] keeps one per
/// program and secret until 5 minutes before it expires. Anything that goes
/// wrong is a [TomSecretsDeriveException]: the caller fails closed and never
/// falls back to the source.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:http/http.dart' as http;
import 'package:tom_kdbx_store/tom_kdbx_store.dart';

import 'ssh_private_key.dart';

/// The entry fields of a derivation source.
abstract final class TomSecretsDeriveFields {
  /// The mark: `aws` or `github`. An entry with any `tsm.derive.aws.*` or
  /// `tsm.derive.github.*` field is a source too.
  static const kind = KdbxKey('tsm.derive');

  /// The prefix of every derivation field.
  static const prefix = 'tsm.derive.';

  /// AWS: the role to assume; without it, `GetSessionToken`.
  static const awsRoleArn = KdbxKey('tsm.derive.aws.roleArn');

  /// AWS: the external id the role's trust policy asks for.
  static const awsExternalId = KdbxKey('tsm.derive.aws.externalId');

  /// AWS: the credential's lifetime in seconds, 900–43200 (default 3600).
  static const awsDurationSeconds = KdbxKey('tsm.derive.aws.durationSeconds');

  /// AWS: the region whose STS endpoint is asked (default the global
  /// endpoint, `us-east-1`).
  static const awsRegion = KdbxKey('tsm.derive.aws.region');

  /// GitHub: the App's id.
  static const githubAppId = KdbxKey('tsm.derive.github.appId');

  /// GitHub: the installation the token is for.
  static const githubInstallationId = KdbxKey(
    'tsm.derive.github.installationId',
  );

  /// GitHub: the repositories (names, comma-separated) the token is
  /// narrowed to.
  static const githubRepositories = KdbxKey('tsm.derive.github.repositories');

  /// GitHub: the permissions (`name:level`, comma-separated) the token is
  /// narrowed to.
  static const githubPermissions = KdbxKey('tsm.derive.github.permissions');

  /// On a login entry: the reference of the source its password is derived
  /// from (in the same vault).
  static const source = KdbxKey('tsm.derive.source');

  /// `allowed`: on a development profile, a development vault's source may
  /// also be served directly (off by default).
  static const serveSource = KdbxKey('tsm.derive.serveSource');

  /// The attachment holding a GitHub App's private key.
  static const githubPem = 'github-app.pem';
}

/// What a source derives.
enum TomSecretsDerivationKind {
  /// Temporary AWS credentials from STS.
  aws('aws'),

  /// A GitHub App installation access token.
  github('github');

  const TomSecretsDerivationKind(this.wireName);

  /// The name on the wire (`derived` of a value frame).
  final String wireName;
}

/// A derivation refused: the source's configuration is wrong ([config]) or
/// STS or GitHub could not be reached or said no.
final class TomSecretsDeriveException implements Exception {
  /// A refusal told by [message].
  const TomSecretsDeriveException(this.message, {this.config = false});

  /// For people; never a secret.
  final String message;

  /// Whether the source entry's fields are wrong (not the endpoint).
  final bool config;

  @override
  String toString() => 'TomSecretsDeriveException: $message';
}

/// A source entry's configuration: [TomSecretsAwsSource] or
/// [TomSecretsGitHubAppSource].
sealed class TomSecretsDerivationSource {
  const TomSecretsDerivationSource();

  /// What it derives.
  TomSecretsDerivationKind get kind;

  /// Whether [entry] is a derivation source (its mark or a field of one).
  static bool isSource(KdbxEntry entry) =>
      entry.getString(TomSecretsDeriveFields.kind) != null ||
      entry.stringEntries.any(
        (e) =>
            e.key.key.startsWith('${TomSecretsDeriveFields.prefix}aws.') ||
            e.key.key.startsWith('${TomSecretsDeriveFields.prefix}github.'),
      );

  /// Whether [entry] allows being served directly
  /// (`tsm.derive.serveSource: allowed`).
  static bool allowsServingSource(KdbxEntry entry) =>
      _text(entry, TomSecretsDeriveFields.serveSource) == 'allowed';

  /// The configuration of the source [entry], or null when it is no
  /// source. Throws [TomSecretsDeriveException] (`config`) when its fields
  /// do not make a source.
  static TomSecretsDerivationSource? of(KdbxEntry entry) {
    if (!isSource(entry)) return null;
    final mark = _text(entry, TomSecretsDeriveFields.kind);
    final hasAws = entry.stringEntries.any(
      (e) => e.key.key.startsWith('${TomSecretsDeriveFields.prefix}aws.'),
    );
    final hasGitHub = entry.stringEntries.any(
      (e) => e.key.key.startsWith('${TomSecretsDeriveFields.prefix}github.'),
    );
    final kind = switch (mark) {
      'aws' => TomSecretsDerivationKind.aws,
      'github' => TomSecretsDerivationKind.github,
      null || '' when hasAws && !hasGitHub => TomSecretsDerivationKind.aws,
      null || '' when hasGitHub && !hasAws => TomSecretsDerivationKind.github,
      _ => throw TomSecretsDeriveException(
        'tsm.derive names no kind (aws or github)',
        config: true,
      ),
    };
    return switch (kind) {
      TomSecretsDerivationKind.aws => TomSecretsAwsSource._of(entry),
      TomSecretsDerivationKind.github => TomSecretsGitHubAppSource._of(entry),
    };
  }
}

/// An AWS source: long-lived keys, and the role to assume.
final class TomSecretsAwsSource extends TomSecretsDerivationSource {
  /// A source of [accessKeyId] and [secretAccessKey].
  const TomSecretsAwsSource({
    required this.accessKeyId,
    required this.secretAccessKey,
    this.roleArn,
    this.externalId,
    this.durationSeconds = defaultDuration,
    this.region,
  });

  factory TomSecretsAwsSource._of(KdbxEntry entry) {
    final id = _text(entry, KdbxKeyCommon.USER_NAME) ?? '';
    final secret = entry.getString(KdbxKeyCommon.PASSWORD)?.getText() ?? '';
    if (id.isEmpty || secret.isEmpty) {
      throw const TomSecretsDeriveException(
        'an AWS source needs the access key id (UserName) and the secret '
        '(Password)',
        config: true,
      );
    }
    final durationText = _text(
      entry,
      TomSecretsDeriveFields.awsDurationSeconds,
    );
    final duration = durationText == null || durationText.isEmpty
        ? defaultDuration
        : int.tryParse(durationText);
    if (duration == null || duration < minDuration || duration > maxDuration) {
      throw const TomSecretsDeriveException(
        'tsm.derive.aws.durationSeconds is 900 to 43200',
        config: true,
      );
    }
    final role = _text(entry, TomSecretsDeriveFields.awsRoleArn);
    if (role != null && role.isNotEmpty && !role.startsWith('arn:')) {
      throw const TomSecretsDeriveException(
        'tsm.derive.aws.roleArn is an ARN',
        config: true,
      );
    }
    final region = _text(entry, TomSecretsDeriveFields.awsRegion);
    if (region != null &&
        region.isNotEmpty &&
        !RegExp(r'^[a-z0-9-]{1,32}$').hasMatch(region)) {
      throw const TomSecretsDeriveException(
        'tsm.derive.aws.region is a region name',
        config: true,
      );
    }
    return TomSecretsAwsSource(
      accessKeyId: id,
      secretAccessKey: secret,
      roleArn: role == null || role.isEmpty ? null : role,
      externalId: _nonEmpty(_text(entry, TomSecretsDeriveFields.awsExternalId)),
      durationSeconds: duration,
      region: region == null || region.isEmpty ? null : region,
    );
  }

  /// The default lifetime, one hour.
  static const defaultDuration = 3600;

  /// The shortest lifetime STS gives.
  static const minDuration = 900;

  /// The longest lifetime allowed.
  static const maxDuration = 43200;

  /// The long-lived access key id.
  final String accessKeyId;

  /// The long-lived secret.
  final String secretAccessKey;

  /// The role assumed, or null for `GetSessionToken`.
  final String? roleArn;

  /// The external id, or null.
  final String? externalId;

  /// The credential's lifetime.
  final int durationSeconds;

  /// The STS region, or null for the global endpoint.
  final String? region;

  @override
  TomSecretsDerivationKind get kind => TomSecretsDerivationKind.aws;
}

/// A GitHub App source: its id, its private key and the installation.
final class TomSecretsGitHubAppSource extends TomSecretsDerivationSource {
  /// A source of App [appId] for [installationId], signing with [privateKey]
  /// (PEM).
  const TomSecretsGitHubAppSource({
    required this.appId,
    required this.installationId,
    required this.privateKey,
    this.repositories = const [],
    this.permissions = const {},
  });

  factory TomSecretsGitHubAppSource._of(KdbxEntry entry) {
    final appId = _text(entry, TomSecretsDeriveFields.githubAppId) ?? '';
    final installation =
        _text(entry, TomSecretsDeriveFields.githubInstallationId) ?? '';
    if (!RegExp(r'^\d{1,20}$').hasMatch(appId) ||
        !RegExp(r'^\d{1,20}$').hasMatch(installation)) {
      throw const TomSecretsDeriveException(
        'a GitHub App source needs tsm.derive.github.appId and '
        'tsm.derive.github.installationId (numbers)',
        config: true,
      );
    }
    final pem = entry.getBinary(
      const KdbxKey(TomSecretsDeriveFields.githubPem),
    );
    if (pem == null) {
      throw const TomSecretsDeriveException(
        'a GitHub App source needs the attachment github-app.pem',
        config: true,
      );
    }
    final repositories = [
      for (final r
          in (_text(entry, TomSecretsDeriveFields.githubRepositories) ?? '')
              .split(','))
        if (r.trim().isNotEmpty) r.trim(),
    ];
    final permissions = <String, String>{};
    for (final p
        in (_text(entry, TomSecretsDeriveFields.githubPermissions) ?? '').split(
          ',',
        )) {
      if (p.trim().isEmpty) continue;
      final parts = p.split(':');
      if (parts.length != 2 ||
          !RegExp(r'^[a-z_]+$').hasMatch(parts[0].trim()) ||
          !const {'read', 'write', 'admin'}.contains(parts[1].trim())) {
        throw const TomSecretsDeriveException(
          'tsm.derive.github.permissions is name:level, comma-separated',
          config: true,
        );
      }
      permissions[parts[0].trim()] = parts[1].trim();
    }
    return TomSecretsGitHubAppSource(
      appId: appId,
      installationId: installation,
      privateKey: Uint8List.fromList(pem.value),
      repositories: repositories,
      permissions: permissions,
    );
  }

  /// The App's id (the JWT's issuer).
  final String appId;

  /// The installation the token is for.
  final String installationId;

  /// The App's private key, PEM (PKCS#1 as GitHub gives it, or PKCS#8).
  final Uint8List privateKey;

  /// The repositories the token is narrowed to (none: every one of the
  /// installation).
  final List<String> repositories;

  /// The permissions the token is narrowed to (none: the installation's).
  final Map<String, String> permissions;

  @override
  TomSecretsDerivationKind get kind => TomSecretsDerivationKind.github;
}

/// A derived credential: its [value] for the program and when it
/// [expires].
final class TomSecretsDerivedCredential {
  /// A credential of [kind].
  const TomSecretsDerivedCredential({
    required this.kind,
    required this.value,
    required this.expires,
  });

  /// What it is.
  final TomSecretsDerivationKind kind;

  /// What the program gets: for AWS the `credential_process` JSON
  /// (`Version`, `AccessKeyId`, `SecretAccessKey`, `SessionToken`,
  /// `Expiration`), for GitHub the token.
  final String value;

  /// When it stops working.
  final DateTime expires;
}

/// The STS role session name of a derivation for [program] on [host]:
/// `tsm-<host>-<program>`, the characters STS takes (`[\w+=,.@-]`), at most
/// 64.
String tomSecretsDerivationSessionName(String host, String program) {
  final name = 'tsm-$host-$program'.replaceAll(RegExp(r'[^\w+=,.@-]'), '-');
  return name.length > 64 ? name.substring(0, 64) : name;
}

// ── SigV4 ────────────────────────────────────────────────────────────────

/// A request signed with AWS Signature Version 4: the canonical request,
/// the string to sign and the `Authorization` header (also for checking
/// against AWS's test suite).
typedef TomSecretsSigV4 = ({
  String canonicalRequest,
  String stringToSign,
  String authorization,
});

/// Signs a request with SigV4: [method] [path] with [query], [headers]
/// (which must hold `host` and `x-amz-date`, and `x-amz-security-token`
/// when signing with temporary keys) and [body], for [service] in [region]
/// at [time].
TomSecretsSigV4 tomSecretsSigV4({
  required String method,
  required String path,
  Map<String, String> query = const {},
  required Map<String, String> headers,
  List<int> body = const [],
  required String accessKeyId,
  required String secretAccessKey,
  required String region,
  required String service,
  required DateTime time,
}) {
  final amzDate = _amzDate(time);
  final date = amzDate.substring(0, 8);
  final canonicalHeaders = {
    for (final MapEntry(:key, :value) in headers.entries)
      key.toLowerCase(): value.trim().replaceAll(RegExp(r'\s+'), ' '),
  };
  final names = canonicalHeaders.keys.toList()..sort();
  final signedHeaders = names.join(';');
  final queryKeys = query.keys.toList()..sort();
  final canonicalQuery = [
    for (final k in queryKeys) '${_awsEncode(k)}=${_awsEncode(query[k]!)}',
  ].join('&');
  final canonicalPath = path.isEmpty
      ? '/'
      : path.split('/').map(_awsEncode).join('/');
  final canonicalRequest = [
    method.toUpperCase(),
    canonicalPath,
    canonicalQuery,
    for (final n in names) '$n:${canonicalHeaders[n]}',
    '',
    signedHeaders,
    crypto.sha256.convert(body).toString(),
  ].join('\n');
  final scope = '$date/$region/$service/aws4_request';
  final stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    scope,
    crypto.sha256.convert(utf8.encode(canonicalRequest)).toString(),
  ].join('\n');
  List<int> hmac(List<int> key, String data) =>
      crypto.Hmac(crypto.sha256, key).convert(utf8.encode(data)).bytes;
  final kDate = hmac(utf8.encode('AWS4$secretAccessKey'), date);
  final kSigning = hmac(hmac(hmac(kDate, region), service), 'aws4_request');
  final signature = crypto.Hmac(
    crypto.sha256,
    kSigning,
  ).convert(utf8.encode(stringToSign)).toString();
  return (
    canonicalRequest: canonicalRequest,
    stringToSign: stringToSign,
    authorization:
        'AWS4-HMAC-SHA256 Credential=$accessKeyId/$scope, '
        'SignedHeaders=$signedHeaders, Signature=$signature',
  );
}

/// SigV4's `X-Amz-Date` of [time]: `20150830T123600Z`.
String tomSecretsAmzDate(DateTime time) => _amzDate(time);

String _amzDate(DateTime time) {
  final t = time.toUtc();
  String two(int v) => v.toString().padLeft(2, '0');
  return '${t.year.toString().padLeft(4, '0')}${two(t.month)}${two(t.day)}'
      'T${two(t.hour)}${two(t.minute)}${two(t.second)}Z';
}

/// RFC 3986 encoding as SigV4 asks: everything but the unreserved
/// characters, upper-case hex.
String _awsEncode(String text) {
  final out = StringBuffer();
  for (final b in utf8.encode(text)) {
    final c = String.fromCharCode(b);
    if (RegExp(r'[A-Za-z0-9\-_.~]').hasMatch(c)) {
      out.write(c);
    } else {
      out.write('%${b.toRadixString(16).toUpperCase().padLeft(2, '0')}');
    }
  }
  return out.toString();
}

// ── RS256 ────────────────────────────────────────────────────────────────

/// A JWT signed with RS256 (RSASSA-PKCS1-v1_5 with SHA-256) by [key], an
/// RSA key: `base64url(header).base64url(payload).base64url(signature)`.
/// [header] defaults to `{"alg":"RS256","typ":"JWT"}`; given as text, the
/// header and payload are signed as written (for RFC 7515's example).
Future<String> tomSecretsJwtRs256(
  TomSecretsSshPrivateKey key, {
  required String payload,
  String header = '{"alg":"RS256","typ":"JWT"}',
}) async {
  if (key.keyType != 'ssh-rsa') {
    throw const TomSecretsDeriveException(
      'the key is no RSA key',
      config: true,
    );
  }
  final input =
      '${_b64url(utf8.encode(header))}.${_b64url(utf8.encode(payload))}';
  final blob = await key.sign(
    utf8.encode(input),
    flags: TomSecretsSshSignFlags.rsaSha256,
  );
  return '$input.${_b64url(_secondString(blob))}';
}

/// The JWT a GitHub App authenticates with: issued by [appId] a minute
/// before [now] (for clock drift), expiring 9 minutes after it (GitHub
/// takes at most 10), signed with the App's private key [pem].
Future<String> tomSecretsGitHubAppJwt({
  required String appId,
  required List<int> pem,
  required DateTime now,
}) async {
  final TomSecretsSshPrivateKey key;
  try {
    key = await TomSecretsSshPrivateKey.decode(pem);
  } on TomSecretsSshKeyException {
    throw const TomSecretsDeriveException(
      'github-app.pem holds no readable private key',
      config: true,
    );
  }
  try {
    final seconds = now.toUtc().millisecondsSinceEpoch ~/ 1000;
    return await tomSecretsJwtRs256(
      key,
      payload: jsonEncode({
        'iat': seconds - 60,
        'exp': seconds + 540,
        'iss': appId,
      }),
    );
  } finally {
    key.dispose();
  }
}

/// The second `string` of an SSH signature blob: the signature itself.
Uint8List _secondString(Uint8List blob) {
  final d = ByteData.sublistView(blob);
  final first = d.getUint32(0);
  final at = 4 + first;
  final len = d.getUint32(at);
  return Uint8List.sublistView(blob, at + 4, at + 4 + len);
}

String _b64url(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

// ── The deriver ──────────────────────────────────────────────────────────

/// Makes derived credentials over [client]. [stsEndpoint] replaces AWS's
/// STS endpoint and [githubApi] GitHub's API (tests, GitHub Enterprise);
/// [now] is the clock.
final class TomSecretsDeriver {
  /// A deriver over [client].
  TomSecretsDeriver({
    required this.client,
    this.stsEndpoint,
    Uri? githubApi,
    DateTime Function()? now,
    this.timeout = const Duration(seconds: 20),
  }) : githubApi = githubApi ?? Uri.parse('https://api.github.com'),
       now = now ?? DateTime.now;

  /// The HTTP client.
  final http.Client client;

  /// STS's endpoint, or null for AWS's (`https://sts.amazonaws.com/`, or
  /// the source's region's).
  final Uri? stsEndpoint;

  /// GitHub's API.
  final Uri githubApi;

  /// The clock.
  final DateTime Function() now;

  /// How long one call may take.
  final Duration timeout;

  /// A credential from [source]; [sessionName] names an AWS role session
  /// ([tomSecretsDerivationSessionName]). Throws
  /// [TomSecretsDeriveException].
  Future<TomSecretsDerivedCredential> derive(
    TomSecretsDerivationSource source, {
    required String sessionName,
  }) => switch (source) {
    TomSecretsAwsSource() => _aws(source, sessionName),
    TomSecretsGitHubAppSource() => _github(source),
  };

  Future<TomSecretsDerivedCredential> _aws(
    TomSecretsAwsSource source,
    String sessionName,
  ) async {
    final region = source.region ?? 'us-east-1';
    final endpoint =
        stsEndpoint ??
        Uri.parse(
          source.region == null
              ? 'https://sts.amazonaws.com/'
              : 'https://sts.${source.region}.amazonaws.com/',
        );
    final form = <String, String>{
      if (source.roleArn case final role?) ...{
        'Action': 'AssumeRole',
        'RoleArn': role,
        'RoleSessionName': sessionName,
        'ExternalId': ?source.externalId,
      } else
        'Action': 'GetSessionToken',
      'Version': '2011-06-15',
      'DurationSeconds': '${source.durationSeconds}',
    };
    final body = utf8.encode(
      [
        for (final MapEntry(:key, :value) in form.entries)
          '${_awsEncode(key)}=${_awsEncode(value)}',
      ].join('&'),
    );
    final time = now().toUtc();
    final headers = {
      'content-type': 'application/x-www-form-urlencoded; charset=utf-8',
      'host': endpoint.hasPort && !_defaultPort(endpoint)
          ? '${endpoint.host}:${endpoint.port}'
          : endpoint.host,
      'x-amz-date': _amzDate(time),
    };
    final signed = tomSecretsSigV4(
      method: 'POST',
      path: endpoint.path.isEmpty ? '/' : endpoint.path,
      headers: headers,
      body: body,
      accessKeyId: source.accessKeyId,
      secretAccessKey: source.secretAccessKey,
      region: region,
      service: 'sts',
      time: time,
    );
    final http.Response response;
    try {
      response = await client
          .post(
            endpoint,
            headers: {
              'content-type': headers['content-type']!,
              'x-amz-date': headers['x-amz-date']!,
              'authorization': signed.authorization,
            },
            body: body,
          )
          .timeout(timeout);
    } on Object {
      throw const TomSecretsDeriveException('STS could not be reached');
    }
    final text = response.body;
    if (response.statusCode != 200) {
      final code = _xml(text, 'Code') ?? 'HTTP ${response.statusCode}';
      throw TomSecretsDeriveException('STS refused: $code');
    }
    final id = _xml(text, 'AccessKeyId');
    final secret = _xml(text, 'SecretAccessKey');
    final token = _xml(text, 'SessionToken');
    final expires = DateTime.tryParse(_xml(text, 'Expiration') ?? '');
    if (id == null || secret == null || token == null || expires == null) {
      throw const TomSecretsDeriveException('STS answered no credentials');
    }
    return TomSecretsDerivedCredential(
      kind: TomSecretsDerivationKind.aws,
      value: jsonEncode({
        'Version': 1,
        'AccessKeyId': id,
        'SecretAccessKey': secret,
        'SessionToken': token,
        'Expiration': expires.toUtc().toIso8601String(),
      }),
      expires: expires.toUtc(),
    );
  }

  Future<TomSecretsDerivedCredential> _github(
    TomSecretsGitHubAppSource source,
  ) async {
    final jwt = await tomSecretsGitHubAppJwt(
      appId: source.appId,
      pem: source.privateKey,
      now: now(),
    );
    final base = githubApi.toString().replaceAll(RegExp(r'/+$'), '');
    final uri = Uri.parse(
      '$base/app/installations/${source.installationId}/access_tokens',
    );
    final http.Response response;
    try {
      response = await client
          .post(
            uri,
            headers: {
              'authorization': 'Bearer $jwt',
              'accept': 'application/vnd.github+json',
              'x-github-api-version': '2022-11-28',
              'content-type': 'application/json',
            },
            body: jsonEncode({
              if (source.repositories.isNotEmpty)
                'repositories': source.repositories,
              if (source.permissions.isNotEmpty)
                'permissions': source.permissions,
            }),
          )
          .timeout(timeout);
    } on Object {
      throw const TomSecretsDeriveException('GitHub could not be reached');
    }
    if (response.statusCode != 201 && response.statusCode != 200) {
      throw TomSecretsDeriveException(
        'GitHub refused the token: HTTP ${response.statusCode}',
      );
    }
    final Object? json;
    try {
      json = jsonDecode(response.body);
    } on FormatException {
      throw const TomSecretsDeriveException('GitHub answered no token');
    }
    final token = json is Map ? json['token'] : null;
    final expires = json is Map
        ? DateTime.tryParse('${json['expires_at']}')
        : null;
    if (token is! String || token.isEmpty || expires == null) {
      throw const TomSecretsDeriveException('GitHub answered no token');
    }
    return TomSecretsDerivedCredential(
      kind: TomSecretsDerivationKind.github,
      value: token,
      expires: expires.toUtc(),
    );
  }

  static bool _defaultPort(Uri uri) =>
      (uri.scheme == 'https' && uri.port == 443) ||
      (uri.scheme == 'http' && uri.port == 80);

  static String? _xml(String text, String element) {
    final m = RegExp('<$element>([^<]*)</$element>').firstMatch(text);
    return m == null ? null : _unescape(m.group(1)!.trim());
  }

  static String _unescape(String s) => s
      .replaceAll('&lt;', '<')
      .replaceAll('&gt;', '>')
      .replaceAll('&quot;', '"')
      .replaceAll('&apos;', "'")
      .replaceAll('&amp;', '&');
}

// ── The cache ────────────────────────────────────────────────────────────

/// Derived credentials kept per program and secret ([key]) until 5 minutes
/// before they expire ([margin]); in memory only.
final class TomSecretsDerivationCache {
  /// An empty cache on the clock [now].
  TomSecretsDerivationCache({DateTime Function()? now})
    : now = now ?? DateTime.now;

  /// How long before its expiry a credential is made again.
  static const margin = Duration(minutes: 5);

  /// The clock.
  final DateTime Function() now;

  final Map<String, TomSecretsDerivedCredential> _held = {};

  /// The key of [program]'s credential from the entry [entry] of [store].
  static String key(String program, String store, String entry) =>
      '$program\u0000$store\u0000$entry';

  /// The credential kept under [key] that is still good for [margin], or
  /// null.
  TomSecretsDerivedCredential? get(String key) {
    final held = _held[key];
    if (held == null) return null;
    if (!now().toUtc().add(margin).isBefore(held.expires)) {
      _held.remove(key);
      return null;
    }
    return held;
  }

  /// Keeps [credential] under [key].
  void put(String key, TomSecretsDerivedCredential credential) =>
      _held[key] = credential;

  /// Forgets everything (the lock).
  void clear() => _held.clear();

  /// How many it keeps.
  int get length => _held.length;
}

String? _text(KdbxEntry entry, KdbxKey key) =>
    entry.getString(key)?.getText()?.trim();

String? _nonEmpty(String? s) => s == null || s.isEmpty ? null : s;
