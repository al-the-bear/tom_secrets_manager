// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Enrollment by platform identity (E4, protocol.md 6.27): the
/// enrollment policy `tsm-enroll-policy-v1` an approver signs for a group,
/// its rules, and the verification of a request's platform proof against
/// them. The proofs themselves are checked by tom_core's workload identity
/// verifiers (`tom_core_cloud_credentials`); this file decides which
/// verifier, with which audience, trust material and binding, and whether
/// what the proof shows matches a rule.
///
/// The proofs and what binds them to the request (its binding, the SHA-256
/// of its signed bytes):
///
/// - `aws-sts`: a signed `sts:GetCallerIdentity` request whose signed
///   header `x-tom-server-id` is the binding, sent to STS once;
/// - `aws-iid`: the instance identity document's PKCS#7 signature; each
///   instance enrolls once, within 10 minutes of its launch;
/// - `gcp`: an identity token with the audience `tsm-enroll:<binding>`;
/// - `azure`: an Entra ID token for `api://tsm-enroll`, taken once: the
///   pod's own identity under AKS workload identity, else the managed
///   identity; a token that is no managed identity's (no `xms_mirid`) is
///   admitted only by a rule naming its `principal`;
/// - `kubernetes`: a projected service-account token with the audience
///   `tsm`, living at most 10 minutes, taken once.
library;

import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart' as crypto;
import 'package:http/http.dart' as http;
import 'package:tom_core_cloud_credentials/tom_core_cloud_credentials.dart';
import 'package:tom_secrets_age/tom_secrets_age.dart';

import 'enrollment.dart'
    show TomSecretsEnrollRequest, TomSecretsEnrollmentException;

/// The platform proof kinds (protocol.md 6.27).
abstract final class TomSecretsPlatformProofKind {
  /// A signed `sts:GetCallerIdentity` request.
  static const awsSts = 'aws-sts';

  /// An EC2 instance identity document's PKCS#7 signature.
  static const awsIid = 'aws-iid';

  /// A Google identity token.
  static const gcp = 'gcp';

  /// An Azure Entra ID token: the pod's own identity under AKS workload
  /// identity, else the managed identity.
  static const azure = 'azure';

  /// A Kubernetes projected service-account token.
  static const kubernetes = 'kubernetes';

  /// Every kind.
  static const all = [awsSts, awsIid, gcp, azure, kubernetes];

  /// The platform of [kind] (`aws`, `gcp`, `azure`, `kubernetes`), or null
  /// for a kind that is none.
  static String? platformOf(String kind) => switch (kind) {
    awsSts || awsIid => TomWorkloadPlatform.aws,
    gcp => TomWorkloadPlatform.gcp,
    azure => TomWorkloadPlatform.azure,
    kubernetes => TomWorkloadPlatform.kubernetes,
    _ => null,
  };

  /// The audience a `gcp` token for [binding] carries.
  static String gcpAudience(String binding) => 'tsm-enroll:$binding';

  /// The resource (audience) an `azure` token is requested for.
  static const azureAudience = 'api://tsm-enroll';

  /// The audience of a `kubernetes` token.
  static const kubernetesAudience = 'tsm';
}

/// **[D]** One rule of an enrollment policy: a [platform], the identity
/// values that must all be equal ([match]) and the trust material its proofs
/// need.
final class TomSecretsEnrollRule {
  /// A rule for [platform] accepting the identities [match] names.
  TomSecretsEnrollRule({
    required this.platform,
    required Map<String, String> match,
    List<String> proofs = const [],
    List<String> regions = const [],
    List<String> certificates = const [],
    this.jwks,
  }) : match = Map.unmodifiable(match),
       proofs = List.unmodifiable(proofs),
       regions = List.unmodifiable(regions),
       certificates = List.unmodifiable(certificates) {
    final known = knownValues[platform];
    if (known == null) {
      throw TomSecretsEnrollmentException(
        'enroll_policy',
        'no platform $platform (aws, gcp, azure, kubernetes)',
      );
    }
    for (final name in match.keys) {
      if (!known.contains(name)) {
        throw TomSecretsEnrollmentException(
          'enroll_policy',
          'a $platform rule names no $name (it names ${known.join(', ')})',
        );
      }
    }
    for (final name in requiredValues[platform]!) {
      if ((match[name] ?? '').isEmpty) {
        throw TomSecretsEnrollmentException(
          'enroll_policy',
          'a $platform rule must name its $name',
        );
      }
    }
    for (final p in proofs) {
      if (p != TomSecretsPlatformProofKind.awsSts &&
          p != TomSecretsPlatformProofKind.awsIid) {
        throw TomSecretsEnrollmentException(
          'enroll_policy',
          'an aws rule takes aws-sts or aws-iid proofs, not $p',
        );
      }
    }
  }

  /// The values a rule of each platform may name.
  static const Map<String, Set<String>> knownValues = {
    'aws': {'account', 'role', 'arn', 'region', 'instanceId'},
    'gcp': {'project', 'serviceAccount', 'instance', 'zone'},
    'azure': {
      'tenant',
      'principal',
      'subscription',
      'resourceGroup',
      'resourceId',
    },
    'kubernetes': {'issuer', 'namespace', 'serviceAccount'},
  };

  /// The values a rule of each platform must name, so no rule accepts a
  /// whole cloud.
  static const Map<String, List<String>> requiredValues = {
    'aws': ['account'],
    'gcp': ['project'],
    'azure': ['tenant'],
    'kubernetes': ['issuer', 'namespace'],
  };

  /// `aws`, `gcp`, `azure` or `kubernetes`.
  final String platform;

  /// The identity values that must all be equal.
  final Map<String, String> match;

  /// For `aws`: the proofs taken (empty: both).
  final List<String> proofs;

  /// For `aws-sts`: the STS regions asked (empty: `us-east-1`).
  final List<String> regions;

  /// For `aws-iid`: AWS's PEM certificates for the accepted regions.
  final List<String> certificates;

  /// For `kubernetes`: the cluster's key set, for an issuer that cannot be
  /// reached; null to discover it from the issuer.
  final Map<String, Object?>? jwks;

  /// Whether a proof of [kind] may be matched against this rule.
  bool covers(String kind) {
    if (TomSecretsPlatformProofKind.platformOf(kind) != platform) return false;
    if (platform != TomWorkloadPlatform.aws) return true;
    if (kind == TomSecretsPlatformProofKind.awsIid && certificates.isEmpty) {
      return false;
    }
    return proofs.isEmpty || proofs.contains(kind);
  }

  /// Whether every value of [match] is the one [shows] names.
  bool matches(Map<String, String> shows) =>
      match.entries.every((e) => shows[e.key] == e.value);

  /// The rule as the policy holds it.
  Map<String, Object?> toJson() => {
    'platform': platform,
    'match': match,
    if (proofs.isNotEmpty) 'proofs': proofs,
    if (regions.isNotEmpty) 'regions': regions,
    if (certificates.isNotEmpty) 'certificates': certificates,
    'jwks': ?jwks,
  };

  /// The rule of [json]. Throws [TomSecretsEnrollmentException]
  /// (`enroll_policy`).
  factory TomSecretsEnrollRule.fromJson(Map<String, Object?> json) {
    List<String> strings(String name) => [
      for (final v in json[name] as List? ?? const []) '$v',
    ];
    final match = json['match'];
    if (json['platform'] is! String || match is! Map) {
      throw const TomSecretsEnrollmentException(
        'enroll_policy',
        'a rule names a platform and what it matches',
      );
    }
    return TomSecretsEnrollRule(
      platform: json['platform']! as String,
      match: {for (final e in match.entries) '${e.key}': '${e.value}'},
      proofs: strings('proofs'),
      regions: strings('regions'),
      certificates: strings('certificates'),
      jwks: (json['jwks'] as Map?)?.cast<String, Object?>(),
    );
  }

  /// A rule from its command-line form `<platform>:<name>=<value>,...`
  /// (e.g. `kubernetes:issuer=https://…,namespace=web`). Throws
  /// [TomSecretsEnrollmentException] (`enroll_policy`).
  factory TomSecretsEnrollRule.parse(String text) {
    final colon = text.indexOf(':');
    if (colon < 1) {
      throw TomSecretsEnrollmentException(
        'enroll_policy',
        'a rule is <platform>:<name>=<value>,...: $text',
      );
    }
    final match = <String, String>{};
    final proofs = <String>[];
    final regions = <String>[];
    for (final part in text.substring(colon + 1).split(',')) {
      if (part.trim().isEmpty) continue;
      final eq = part.indexOf('=');
      if (eq < 1) {
        throw TomSecretsEnrollmentException(
          'enroll_policy',
          'a rule\'s value is <name>=<value>: $part',
        );
      }
      final name = part.substring(0, eq).trim();
      final value = part.substring(eq + 1).trim();
      switch (name) {
        case 'proof':
          proofs.add(value);
        case 'stsRegion':
          regions.add(value);
        default:
          match[name] = value;
      }
    }
    return TomSecretsEnrollRule(
      platform: text.substring(0, colon).trim(),
      match: match,
      proofs: proofs,
      regions: regions,
    );
  }
}

/// **[D]** A group's enrollment policy, the signed object
/// `tsm-enroll-policy-v1` (protocol.md 6.27, 9.4).
final class TomSecretsEnrollPolicy {
  TomSecretsEnrollPolicy._(this.json, this.rules);

  /// The policy as signed.
  final Map<String, Object?> json;

  /// Its rules.
  final List<TomSecretsEnrollRule> rules;

  /// How long a member enrolled by a policy may go unseen by default.
  static const Duration defaultStaleAfter = Duration(hours: 24);

  /// The shortest [staleAfter] a policy may name.
  static const Duration minimumStaleAfter = Duration(hours: 1);

  /// Its id.
  String get id => json['id']! as String;

  /// The group it admits into.
  String get group => json['group']! as String;

  /// The approver device that signed it.
  String get issuer => json['issuer']! as String;

  /// When it was made.
  DateTime get created => DateTime.parse(json['created']! as String).toUtc();

  /// When it ends, or null.
  DateTime? get expires => json['expires'] is String
      ? DateTime.parse(json['expires']! as String).toUtc()
      : null;

  /// `approve` (a token's request waits for a person) or `auto`.
  String get tokens => '${json['tokens'] ?? 'approve'}';

  /// The approver key ids that may admit members under it.
  List<String> get agents => [
    for (final a in json['agents'] as List? ?? const []) '$a',
  ];

  /// The most active members the group may have.
  int get maxMembers => json['maxMembers']! as int;

  /// Whether an approver confirms each enrollment it covers.
  bool get confirm => json['confirm'] != false;

  /// How long a member enrolled by it may go unseen before it is removed.
  Duration get staleAfter => switch (json['staleAfter']) {
    final int s => Duration(seconds: s),
    _ => defaultStaleAfter,
  };

  /// Whether it has ended at [now].
  bool expiredAt(DateTime now) {
    final end = expires;
    return end != null && !now.toUtc().isBefore(end);
  }

  /// The default of `confirm`: none for Kubernetes and autoscaling groups
  /// (instances come and go without a person), a person otherwise.
  static bool defaultConfirm(
    List<TomSecretsEnrollRule> rules, {
    bool autoscaling = false,
  }) =>
      !autoscaling &&
      !(rules.isNotEmpty &&
          rules.every((r) => r.platform == TomWorkloadPlatform.kubernetes));

  /// A policy for [group] with [rules], signed by [signer] as the approver
  /// device [issuer] at [created]. [agents] default to [signer]'s key id;
  /// [confirm] to [defaultConfirm].
  static Future<TomSecretsEnrollPolicy> sign({
    required String group,
    required String issuer,
    required TomSecretsApproverKey signer,
    required List<TomSecretsEnrollRule> rules,
    required int maxMembers,
    required DateTime created,
    DateTime? expires,
    String tokens = 'approve',
    List<String>? agents,
    bool? confirm,
    bool autoscaling = false,
    Duration staleAfter = defaultStaleAfter,
    Random? random,
    String? realm,
  }) async {
    if (rules.isEmpty) {
      throw const TomSecretsEnrollmentException(
        'enroll_policy',
        'a policy names at least one rule',
      );
    }
    if (maxMembers < 1) {
      throw const TomSecretsEnrollmentException(
        'enroll_policy',
        'a policy admits at least one member',
      );
    }
    if (staleAfter < minimumStaleAfter) {
      throw const TomSecretsEnrollmentException(
        'enroll_policy',
        'a member may go unseen for an hour at least',
      );
    }
    if (tokens != 'approve' && tokens != 'auto') {
      throw TomSecretsEnrollmentException(
        'enroll_policy',
        'tokens is approve or auto, not $tokens',
      );
    }
    final r = random ?? Random.secure();
    final id =
        'pol-$group-'
        '${[for (var i = 0; i < 4; i++) r.nextInt(256).toRadixString(16).padLeft(2, '0')].join()}';
    final object = <String, Object?>{
      'id': id,
      'group': group,
      'issuer': issuer,
      'created': _time(created),
      'expires': ?(expires == null ? null : _time(expires)),
      'rules': [for (final rule in rules) rule.toJson()],
      'tokens': tokens,
      'agents': agents ?? [signer.publicKey.keyId],
      'maxMembers': maxMembers,
      'confirm': confirm ?? defaultConfirm(rules, autoscaling: autoscaling),
      'staleAfter': staleAfter.inSeconds,
    };
    final signed = await tomSecretsSignWorkload(
      signer,
      TomSecretsWorkloadLabels.enrollPolicy,
      object,
      realm: realm,
    );
    return TomSecretsEnrollPolicy._(signed, rules);
  }

  /// The policy of [json], signed by one of [trusted] (the approver keys
  /// the reader trusts as key file signers). Throws
  /// [TomSecretsEnrollmentException] (`enroll_policy`).
  static Future<TomSecretsEnrollPolicy> verify(
    Map<String, Object?> json, {
    required Iterable<TomSecretsApproverPublicKey> trusted,
    String? realm,
  }) async {
    final policy = fromJson(json);
    if (await tomSecretsWorkloadSignedBy(
          TomSecretsWorkloadLabels.enrollPolicy,
          json,
          trusted,
          realm: realm,
        ) ==
        null) {
      throw const TomSecretsEnrollmentException(
        'enroll_policy',
        'the policy is not signed by an approver of the realm',
      );
    }
    return policy;
  }

  /// The policy of [json], its shape checked, not its signatures. Throws
  /// [TomSecretsEnrollmentException] (`enroll_policy`).
  static TomSecretsEnrollPolicy fromJson(Map<String, Object?> json) {
    for (final name in ['id', 'group', 'issuer', 'created']) {
      if (json[name] is! String) {
        throw TomSecretsEnrollmentException(
          'enroll_policy',
          'the policy has no $name',
        );
      }
    }
    if (json['maxMembers'] is! int || json['rules'] is! List) {
      throw const TomSecretsEnrollmentException(
        'enroll_policy',
        'the policy has no rules or member limit',
      );
    }
    return TomSecretsEnrollPolicy._(Map.unmodifiable(json), [
      for (final r in json['rules']! as List)
        TomSecretsEnrollRule.fromJson((r as Map).cast<String, Object?>()),
    ]);
  }

  static String _time(DateTime t) =>
      '${t.toUtc().toIso8601String().split('.').first}Z';
}

/// **[D]** What a verified platform proof shows, by the names a rule
/// matches (protocol.md 6.27): `aws` `account`, `arn`, `role`, `userId`,
/// `instanceId`, `region`; `gcp` `project`, `serviceAccount`, `instance`,
/// `zone`; `azure` `tenant`, `principal`, `subscription`, `resourceGroup`,
/// `resourceId`; `kubernetes` `issuer`, `namespace`, `serviceAccount`,
/// `pod`, `podUid`.
Map<String, String> tomSecretsEnrollShows(
  String kind,
  TomWorkloadIdentity identity, {
  String? issuer,
}) {
  final a = identity.attributes;
  return switch (TomSecretsPlatformProofKind.platformOf(kind)) {
    'aws' => {
      'account': identity.account,
      'arn': identity.principal,
      'role':
          ?(a['roleArn'] ??
          (kind == TomSecretsPlatformProofKind.awsSts
              ? identity.principal
              : null)),
      'userId': ?a['userId'],
      'instanceId': ?a['instanceId'],
      'region': ?a['region'],
    },
    'gcp' => {
      'project': identity.account,
      'serviceAccount': identity.principal,
      'instance': ?a['instanceId'],
      'zone': ?a['zone'],
    },
    'azure' => {
      'tenant': identity.account,
      'principal': identity.principal,
      'subscription': ?a['subscription'],
      'resourceGroup': ?a['resourceGroup'],
      'resourceId': ?a['resourceId'],
    },
    'kubernetes' => {
      'issuer': ?issuer,
      'namespace': identity.account,
      'serviceAccount': ?a['serviceAccount'],
      'pod': ?a['pod'],
      'podUid': ?a['podUid'],
    },
    _ => const {},
  };
}

/// **[D]** A platform proof verified and matched: the [rule] that admits
/// it, the [identity] it established and what it [shows].
typedef TomSecretsPlatformAdmission = ({
  String kind,
  TomSecretsEnrollRule rule,
  TomWorkloadIdentity identity,
  Map<String, String> shows,
});

/// **[D]** Verifies requests' platform proofs against a group's policy with
/// tom_core's verifiers. One per approver device: its [replayGuard]
/// remembers the proofs taken, so a replayed one is refused.
final class TomSecretsPlatformProofs {
  /// The verifier: [httpClient] reaches STS and the key sets, [clock] reads
  /// the time.
  TomSecretsPlatformProofs({
    http.Client? httpClient,
    DateTime Function()? clock,
    TomWorkloadReplayGuard? replayGuard,
  }) : _http = httpClient ?? http.Client(),
       _clock = clock ?? (() => DateTime.now().toUtc()),
       replayGuard = replayGuard ?? TomMemoryWorkloadReplayGuard(clock: clock);

  final http.Client _http;
  final DateTime Function() _clock;

  /// The proofs taken.
  final TomWorkloadReplayGuard replayGuard;

  /// The longest a `kubernetes` token may live.
  static const Duration kubernetesLifetime = Duration(minutes: 10);

  /// How long after its launch an instance may enroll by `aws-iid`.
  static const Duration instanceWindow = Duration(minutes: 10);

  /// [request]'s platform proof verified and matched against [policy].
  /// Throws [TomSecretsEnrollmentException]: `enroll_policy` (a proof that
  /// does not verify, a replayed one, an identity no rule matches, a policy
  /// of another group or ended), `platform` (the platform cannot be asked).
  Future<TomSecretsPlatformAdmission> verify(
    TomSecretsEnrollRequest request,
    TomSecretsEnrollPolicy policy,
  ) => verifyProof(
    kind: request.proofKind,
    proof: (request.json['proof']! as Map).cast<String, Object?>(),
    binding: request.binding,
    group: request.group,
    policy: policy,
  );

  /// **[D]** A platform [proof] of [kind] whose binding is [binding] (an
  /// enrollment request's, or a gateway session's, protocol.md 6.30)
  /// verified and matched against [policy] for [group]. Throws as [verify].
  Future<TomSecretsPlatformAdmission> verifyProof({
    required String kind,
    required Map<String, Object?> proof,
    required String binding,
    required String group,
    required TomSecretsEnrollPolicy policy,
  }) async {
    if (policy.group != group) {
      throw const TomSecretsEnrollmentException(
        'enroll_policy',
        'the policy is another group\'s',
      );
    }
    if (policy.expiredAt(_clock())) {
      throw const TomSecretsEnrollmentException(
        'enroll_policy',
        'the group\'s enrollment policy has ended',
      );
    }
    final rules = [
      for (final r in policy.rules)
        if (r.covers(kind)) r,
    ];
    if (rules.isEmpty) {
      throw TomSecretsEnrollmentException(
        'enroll_policy',
        'the group\'s policy takes no proof of kind $kind',
      );
    }
    try {
      return switch (kind) {
        TomSecretsPlatformProofKind.awsSts => await _awsSts(
          binding,
          proof,
          rules,
        ),
        TomSecretsPlatformProofKind.awsIid => await _awsIid(proof, rules),
        TomSecretsPlatformProofKind.gcp => await _jwt(
          kind,
          proof,
          rules,
          TomGcpIdentityTokenVerifier(
            audiences: {TomSecretsPlatformProofKind.gcpAudience(binding)},
            projects: {for (final r in rules) r.match['project']!},
            httpClient: _http,
            clock: _clock,
          ),
        ),
        TomSecretsPlatformProofKind.azure => await _jwt(
          kind,
          proof,
          rules,
          TomAzureManagedIdentityVerifier(
            tenants: {for (final r in rules) r.match['tenant']!},
            audiences: {TomSecretsPlatformProofKind.azureAudience},
            // A token without `xms_mirid` (a workload identity's that
            // carries none) is matched only by a rule naming its principal
            // (`_matched`).
            requireManagedIdentity: false,
            httpClient: _http,
            clock: _clock,
          ),
        ),
        TomSecretsPlatformProofKind.kubernetes => await _kubernetes(
          proof,
          rules,
        ),
        _ => throw TomSecretsEnrollmentException(
          'enroll_policy',
          'no platform proof of kind $kind',
        ),
      };
    } on TomWorkloadIdentityException catch (e) {
      if (e.isTransient) {
        throw TomSecretsEnrollmentException(
          'platform',
          'the platform cannot be asked: ${e.defaultUserMessage}',
        );
      }
      throw TomSecretsEnrollmentException(
        'enroll_policy',
        'the $kind proof is refused (${e.reason}): ${e.defaultUserMessage}',
      );
    }
  }

  String _evidence(Map<String, Object?> proof, String name, String kind) {
    final value = proof[name];
    if (value is! String || value.isEmpty) {
      throw TomSecretsEnrollmentException(
        'enroll_policy',
        'the $kind proof carries no $name',
      );
    }
    return value;
  }

  TomSecretsPlatformAdmission _matched(
    String kind,
    List<TomSecretsEnrollRule> rules,
    TomWorkloadIdentity identity, {
    String? issuer,
  }) {
    final shows = tomSecretsEnrollShows(kind, identity, issuer: issuer);
    // An Azure token that is no managed identity's (no `xms_mirid`): only a
    // rule naming its object id takes it, never a rule of the tenant alone.
    final unmanaged =
        TomSecretsPlatformProofKind.platformOf(kind) ==
            TomWorkloadPlatform.azure &&
        shows['resourceId'] == null;
    for (final rule in rules) {
      if (unmanaged && !rule.match.containsKey('principal')) continue;
      if (rule.matches(shows)) {
        return (kind: kind, rule: rule, identity: identity, shows: shows);
      }
    }
    throw TomSecretsEnrollmentException(
      'enroll_policy',
      'no rule of the group\'s policy accepts ${identity.key}',
    );
  }

  Future<TomSecretsPlatformAdmission> _awsSts(
    String binding,
    Map<String, Object?> proof,
    List<TomSecretsEnrollRule> rules,
  ) async {
    final regions = {
      for (final r in rules) ...(r.regions.isEmpty ? ['us-east-1'] : r.regions),
    };
    final identity = await TomAwsCallerIdentityVerifier(
      serverId: binding,
      regions: regions,
      accounts: {for (final r in rules) r.match['account']!},
      replayGuard: replayGuard,
      httpClient: _http,
      clock: _clock,
    ).verify(_evidence(proof, 'request', TomSecretsPlatformProofKind.awsSts));
    return _matched(TomSecretsPlatformProofKind.awsSts, rules, identity);
  }

  Future<TomSecretsPlatformAdmission> _awsIid(
    Map<String, Object?> proof,
    List<TomSecretsEnrollRule> rules,
  ) async {
    final identity = await TomAwsInstanceIdentityVerifier(
      certificates: [for (final r in rules) ...r.certificates],
      accounts: {for (final r in rules) r.match['account']!},
      maxInstanceAge: instanceWindow,
      clock: _clock,
    ).verify(_evidence(proof, 'pkcs7', TomSecretsPlatformProofKind.awsIid));
    // Each instance once, within its window (the members are checked by
    // the admitting service too).
    if (!await replayGuard.claim(
      'aws-iid:${identity.attributes['instanceId']}',
      _clock().add(instanceWindow * 2),
    )) {
      throw TomWorkloadIdentityException.refused(
        TomWorkloadPlatform.aws,
        'replayed',
        'The instance enrolled before.',
      );
    }
    return _matched(TomSecretsPlatformProofKind.awsIid, rules, identity);
  }

  Future<TomSecretsPlatformAdmission> _jwt(
    String kind,
    Map<String, Object?> proof,
    List<TomSecretsEnrollRule> rules,
    TomWorkloadIdentityVerifier verifier, {
    String? issuer,
  }) async {
    final jwt = _evidence(proof, 'jwt', kind);
    final identity = await verifier.verify(jwt);
    await _once(kind, jwt, identity.expiresAt);
    return _matched(kind, rules, identity, issuer: issuer);
  }

  /// A token is taken once, until it ends.
  Future<void> _once(String kind, String jwt, DateTime until) async {
    final id = '$kind:${crypto.sha256.convert(utf8.encode(jwt))}';
    if (!await replayGuard.claim(id, until)) {
      throw TomWorkloadIdentityException.refused(
        TomSecretsPlatformProofKind.platformOf(kind)!,
        'replayed',
        'The token was presented before.',
      );
    }
  }

  Future<TomSecretsPlatformAdmission> _kubernetes(
    Map<String, Object?> proof,
    List<TomSecretsEnrollRule> rules,
  ) async {
    const kind = TomSecretsPlatformProofKind.kubernetes;
    final jwt = _evidence(proof, 'jwt', kind);
    // The issuer the token names picks the rules (and their key set); its
    // signature is checked against that issuer's keys below.
    final issuer = _unverifiedIssuer(jwt);
    final mine = [
      for (final r in rules)
        if (r.match['issuer'] == issuer) r,
    ];
    if (issuer == null || mine.isEmpty) {
      throw TomSecretsEnrollmentException(
        'enroll_policy',
        'no rule of the group\'s policy takes tokens of the cluster $issuer',
      );
    }
    final jwks = mine.map((r) => r.jwks).whereType<Map>().firstOrNull;
    final identity = await TomKubernetesTokenVerifier(
      issuer: issuer,
      audiences: {TomSecretsPlatformProofKind.kubernetesAudience},
      namespaces: {for (final r in mine) r.match['namespace']!},
      keys: jwks == null
          ? null
          : TomJsonWebKeySet.fixed([
              for (final k in jwks['keys'] as List? ?? const [])
                (k as Map).cast<String, Object?>(),
            ]),
      httpClient: _http,
      clock: _clock,
    ).verify(jwt);
    final now = _clock();
    if (identity.expiresAt.difference(now) >
        kubernetesLifetime + const Duration(minutes: 1)) {
      throw TomWorkloadIdentityException.refused(
        TomWorkloadPlatform.kubernetes,
        'lifetime',
        'The token lives longer than $kubernetesLifetime.',
      );
    }
    await _once(kind, jwt, identity.expiresAt);
    return _matched(kind, mine, identity, issuer: issuer);
  }

  static String? _unverifiedIssuer(String jwt) {
    final parts = jwt.split('.');
    if (parts.length != 3) return null;
    try {
      final claims = jsonDecode(
        utf8.decode(base64Url.decode(base64Url.normalize(parts[1]))),
      );
      return claims is Map && claims['iss'] is String
          ? claims['iss'] as String
          : null;
    } on Object {
      return null;
    }
  }
}

/// **[D]** The machine's side of E4: the platform proof of [kind] for the
/// request whose binding is [binding], made from what the machine's
/// platform gives it. [environment] names the platform's endpoints and
/// files (`AWS_*`, `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`,
/// `AZURE_FEDERATED_TOKEN_FILE`, `GCE_METADATA_HOST`,
/// `TSM_ENROLL_AWS_REGION`, `TSM_ENROLL_TOKEN_PATH`); [httpClient] reaches
/// them. Throws [TomSecretsEnrollmentException] (`platform`).
Future<Map<String, Object?>> tomSecretsMakePlatformProof(
  String kind,
  String binding, {
  Map<String, String> environment = const {},
  http.Client? httpClient,
  Future<String> Function(String path)? readFile,
  DateTime Function()? clock,
}) async {
  final client = httpClient ?? http.Client();
  final read = readFile ?? tomReadTextFile;
  try {
    switch (kind) {
      case TomSecretsPlatformProofKind.awsSts:
        final credentials = await _awsCredentials(
          environment,
          client,
          read,
          clock,
        );
        return {
          'kind': kind,
          'request': TomAwsIdentityProof.create(
            credentials: credentials,
            serverId: binding,
            region: environment['TSM_ENROLL_AWS_REGION'] ?? 'us-east-1',
            now: clock?.call(),
          ),
        };
      case TomSecretsPlatformProofKind.awsIid:
        final imds = Uri.parse(
          environment['AWS_EC2_METADATA_SERVICE_ENDPOINT'] ??
              'http://169.254.169.254',
        );
        final token = await client.put(
          imds.resolve('/latest/api/token'),
          headers: {'X-aws-ec2-metadata-token-ttl-seconds': '60'},
        );
        final pkcs7 = await client.get(
          imds.resolve('/latest/dynamic/instance-identity/pkcs7'),
          headers: {
            if (token.statusCode == 200) 'X-aws-ec2-metadata-token': token.body,
          },
        );
        if (pkcs7.statusCode != 200) {
          throw TomSecretsEnrollmentException(
            'platform',
            'the instance metadata service answered ${pkcs7.statusCode}',
          );
        }
        return {'kind': kind, 'pkcs7': pkcs7.body.trim()};
      case TomSecretsPlatformProofKind.gcp:
        final host =
            environment['GCE_METADATA_HOST'] ?? 'metadata.google.internal';
        final answer = await client.get(
          Uri.parse(
            'http://$host/computeMetadata/v1/instance/service-accounts/'
            'default/identity',
          ).replace(
            queryParameters: {
              'audience': TomSecretsPlatformProofKind.gcpAudience(binding),
              'format': 'full',
            },
          ),
          headers: {'Metadata-Flavor': 'Google'},
        );
        if (answer.statusCode != 200) {
          throw TomSecretsEnrollmentException(
            'platform',
            'the metadata server answered ${answer.statusCode}',
          );
        }
        return {'kind': kind, 'jwt': answer.body.trim()};
      case TomSecretsPlatformProofKind.azure:
        // AKS workload identity (the pod's own identity) when its variables
        // are set, else the managed identity (`AZURE_CLIENT_ID`'s first).
        final jwt = await TomAzureCredential.fromEnvironment(
          environment,
          resource: TomSecretsPlatformProofKind.azureAudience,
          readFile: read,
          clock: clock,
        ).token(client);
        return {'kind': kind, 'jwt': jwt};
      case TomSecretsPlatformProofKind.kubernetes:
        final path =
            environment['TSM_ENROLL_TOKEN_PATH'] ??
            '/var/run/secrets/tokens/tsm';
        return {'kind': kind, 'jwt': (await read(path)).trim()};
    }
  } on TomSecretsEnrollmentException {
    rethrow;
  } on Object catch (e) {
    throw TomSecretsEnrollmentException(
      'platform',
      'no $kind proof could be made: $e',
    );
  } finally {
    if (httpClient == null) client.close();
  }
  throw TomSecretsEnrollmentException(
    'platform',
    'no platform proof of kind $kind (${TomSecretsPlatformProofKind.all.join(', ')})',
  );
}

/// The machine's AWS credentials: the environment's keys, else IRSA's web
/// identity, else the container's or instance's role.
Future<TomAwsCredentials> _awsCredentials(
  Map<String, String> environment,
  http.Client client,
  Future<String> Function(String path) read,
  DateTime Function()? clock,
) async {
  final key = environment['AWS_ACCESS_KEY_ID'] ?? '';
  final secret = environment['AWS_SECRET_ACCESS_KEY'] ?? '';
  if (key.isNotEmpty && secret.isNotEmpty) {
    return TomAwsCredentials(
      accessKeyId: key,
      secretAccessKey: secret,
      sessionToken: environment['AWS_SESSION_TOKEN'],
    );
  }
  final web = TomAwsWebIdentityCredentials.fromEnvironment(
    environment,
    readFile: read,
    httpClient: client,
    clock: clock,
  );
  if (web != null) return web.current();
  return TomAwsRoleCredentials(
    environment: environment,
    client: client,
    clock: clock,
    readFile: read,
  ).current();
}
