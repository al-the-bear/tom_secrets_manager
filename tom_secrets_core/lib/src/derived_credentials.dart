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
///   SigV4 ([TomAwsSts]); the answer is the temporary key id, secret,
///   session token and expiry, as AWS's `credential_process` prints them.
/// - **GitHub App:** an entry with `tsm.derive.github.appId`,
///   `tsm.derive.github.installationId` and the App's private key as the
///   attachment `github-app.pem`. A request is answered with an
///   installation access token (one hour), asked for with a JWT signed with
///   RS256 ([GitHubAppClient]).
///
/// [TomSecretsDeriver] makes them; [TomSecretsDerivationCache] keeps one per
/// program and secret until 5 minutes before it expires. Anything that goes
/// wrong is a [TomSecretsDeriveException]: the caller fails closed and never
/// falls back to the source.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:tom_core_cloud_credentials/tom_core_cloud_credentials.dart';
import 'package:tom_github_api/tom_github_api.dart';
import 'package:tom_kdbx_store/tom_kdbx_store.dart';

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
/// 64 ([tomAwsSessionName]).
String tomSecretsDerivationSessionName(String host, String program) =>
    tomAwsSessionName('tsm-$host-$program');

// ── The deriver ──────────────────────────────────────────────────────────

/// Makes derived credentials over [client]. [stsEndpoint] replaces AWS's
/// STS endpoint and [githubApi] GitHub's API (tests, GitHub Enterprise);
/// [now] is the clock.
///
/// The calls themselves are the framework's ([TomAwsSts],
/// [GitHubAppClient]); this class reads the source, keeps tsm's endpoint
/// choice and timeout, and turns every failure into a
/// [TomSecretsDeriveException] whose message names the endpoint's answer,
/// never the source.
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
    // A region named on the source always takes its regional endpoint (even
    // us-east-1); TomAwsSts would send us-east-1 to the global one.
    final sts = TomAwsSts(
      region: source.region ?? 'us-east-1',
      endpoint:
          stsEndpoint ??
          Uri.parse(
            source.region == null
                ? 'https://sts.amazonaws.com/'
                : 'https://sts.${source.region}.amazonaws.com/',
          ),
      httpClient: client,
      clock: () => now().toUtc(),
      timeout: timeout,
    );
    final credentials = TomAwsCredentials(
      accessKeyId: source.accessKeyId,
      secretAccessKey: source.secretAccessKey,
    );
    final TomAwsTemporaryCredentials temporary;
    try {
      temporary = await switch (source.roleArn) {
        final role? => sts.assumeRole(
          credentials: credentials,
          roleArn: role,
          sessionName: sessionName,
          externalId: source.externalId,
          durationSeconds: source.durationSeconds,
        ),
        null => sts.getSessionToken(
          credentials: credentials,
          durationSeconds: source.durationSeconds,
        ),
      };
    } on TomCloudCredentialException catch (e) {
      throw TomSecretsDeriveException(switch (e.key) {
        'cloud_credentials.aws_sts.refused' => 'STS refused: ${_stsCode(e)}',
        // A session name STS would refuse is checked before sending; STS
        // itself answers such a request with ValidationError.
        'cloud_credentials.aws_sts.invalid' => 'STS refused: ValidationError',
        'cloud_credentials.aws_sts.malformed' => 'STS answered no credentials',
        _ => 'STS could not be reached',
      });
    } on Object {
      throw const TomSecretsDeriveException('STS could not be reached');
    }
    return TomSecretsDerivedCredential(
      kind: TomSecretsDerivationKind.aws,
      value: jsonEncode(temporary.toCredentialProcessJson()),
      expires: temporary.expiration.toUtc(),
    );
  }

  /// STS's error code, or `HTTP <status>` when the answer named none.
  static String _stsCode(TomCloudCredentialException e) {
    final code = '${e.parameters?['code'] ?? ''}';
    return code.isEmpty ? 'HTTP ${e.statusCode}' : code;
  }

  Future<TomSecretsDerivedCredential> _github(
    TomSecretsGitHubAppSource source,
  ) async {
    final GitHubAppClient app;
    try {
      app = GitHubAppClient(
        appId: source.appId,
        privateKeyPem: utf8.decode(source.privateKey),
        httpClient: client,
        baseUrl: githubApi.toString(),
        clock: now,
      );
    } on FormatException {
      throw const TomSecretsDeriveException(
        'github-app.pem holds no readable private key',
        config: true,
      );
    }
    final installation = int.tryParse(source.installationId);
    if (installation == null) {
      throw const TomSecretsDeriveException(
        'a GitHub App source needs tsm.derive.github.appId and '
        'tsm.derive.github.installationId (numbers)',
        config: true,
      );
    }
    final GitHubInstallationToken token;
    try {
      token = await app
          .createInstallationToken(
            installation,
            repositories: source.repositories,
            permissions: source.permissions,
          )
          .timeout(timeout);
    } on GitHubException catch (e) {
      throw TomSecretsDeriveException(
        'GitHub refused the token: HTTP ${e.statusCode}',
      );
    } on FormatException {
      throw const TomSecretsDeriveException('GitHub answered no token');
    } on Object {
      throw const TomSecretsDeriveException('GitHub could not be reached');
    }
    return TomSecretsDerivedCredential(
      kind: TomSecretsDerivationKind.github,
      value: token.token,
      expires: token.expiresAt.toUtc(),
    );
  }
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
