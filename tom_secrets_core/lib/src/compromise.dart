// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The report of "This device was compromised" (protocol.md 6.13): what a
/// device declared compromised could have read, and what was done about
/// it.
///
/// - **Served** (certain, from its shipped audit, tsm_vuln25): every
///   secret it handed to a program, with the last time and how often, and
///   the derived credentials (tsm_vuln24) still within their lifetime.
///   An audit behind, broken or unsigned, or none held, makes this list
///   possibly incomplete, and the report says so.
/// - **Reachable** (the worst case): every vault it held keys for, so
///   every secret in them, since the audit cannot show what root read
///   from the device directly.
/// - **Done:** the revocation, the grants revoked, the guided rotations
///   started (and those that could not be), the served entries marked for
///   rotation, the derivation sources to rotate at their provider, and the
///   GitHub access to revoke.
library;

import 'package:tom_kdbx_store/tom_kdbx_store.dart';

/// The tags of [entry].
List<String> tomSecretsTagsOf(KdbxEntry entry) => (entry.tags.get() ?? '')
    .split(';')
    .map((t) => t.trim())
    .where((t) => t.isNotEmpty)
    .toList();

/// The tag of an entry whose secret is to be changed: after a member left a
/// shared vault, or a device that could read it was compromised.
const String tomSecretsRotateTag = 'rotate';

/// Marks [entry] for rotation: the tag [tomSecretsRotateTag], and it
/// expires [today], so the health report lists it until its secret is
/// changed. The entry as it was goes to its history.
void tomSecretsMarkForRotation(KdbxEntry entry, DateTime today) {
  entry.modify(() {
    final tags = tomSecretsTagsOf(entry);
    if (!tags.contains(tomSecretsRotateTag)) {
      entry.tags.set([...tags, tomSecretsRotateTag].join(';'));
    }
    entry.times.expires.set(true);
    entry.times.expiryTime.set(today.toUtc());
  });
}

/// One secret a device handed to programs.
final class TomSecretsServedSecret {
  /// [ref] (as the audit names it), its entry's UUID [entry] when known,
  /// served [count] times, last at [last], to [programs].
  const TomSecretsServedSecret({
    required this.ref,
    required this.last,
    required this.count,
    this.entry,
    this.programs = const [],
  });

  /// From [toJson].
  factory TomSecretsServedSecret.fromJson(Map<String, Object?> json) =>
      TomSecretsServedSecret(
        ref: '${json['ref']}',
        entry: json['entry'] as String?,
        last: DateTime.parse('${json['last']}').toUtc(),
        count: (json['count'] as int?) ?? 1,
        programs: [for (final p in (json['programs'] as List?) ?? []) '$p'],
      );

  /// The reference.
  final String ref;

  /// The entry's UUID (hex), when the audit names it.
  final String? entry;

  /// When it was served last.
  final DateTime last;

  /// How often.
  final int count;

  /// The programs it went to (their executable or script).
  final List<String> programs;

  /// As the report keeps it.
  Map<String, Object?> toJson() => {
    'ref': ref,
    'entry': ?entry,
    'last': last.toIso8601String(),
    'count': count,
    if (programs.isNotEmpty) 'programs': programs,
  };
}

/// A derived credential still within its lifetime.
final class TomSecretsLiveDerived {
  /// The credential of [kind] derived from [ref] (the source), expiring
  /// at [expires].
  const TomSecretsLiveDerived({
    required this.ref,
    required this.kind,
    required this.expires,
    this.entry,
  });

  /// From [toJson].
  factory TomSecretsLiveDerived.fromJson(Map<String, Object?> json) =>
      TomSecretsLiveDerived(
        ref: '${json['ref']}',
        kind: '${json['kind']}',
        expires: DateTime.parse('${json['expires']}').toUtc(),
        entry: json['entry'] as String?,
      );

  /// The source's reference.
  final String ref;

  /// `aws` or `github`.
  final String kind;

  /// When it stops working.
  final DateTime expires;

  /// The source entry's UUID, when known.
  final String? entry;

  /// As the report keeps it.
  Map<String, Object?> toJson() => {
    'ref': ref,
    'kind': kind,
    'expires': expires.toIso8601String(),
    'entry': ?entry,
  };
}

/// The served secrets and the derived credentials still live at [now],
/// from a host's audit [records] (`TomSecretsAuditRecord.toJson` maps): a
/// value served is outcome `allowed` (or `allowed:source`, a source served
/// directly on a development device); a derivation is `derived` with its
/// `derived.expires`. Lookups, refusals and ssh-agent signatures (the key
/// never leaves the service) hand out no secret. Served newest first.
({List<TomSecretsServedSecret> served, List<TomSecretsLiveDerived> derived})
tomSecretsServedFromAudit(
  Iterable<Map<String, Object?>> records, {
  required DateTime now,
}) {
  final served = <String, TomSecretsServedSecret>{};
  final derived = <String, TomSecretsLiveDerived>{};
  for (final r in records) {
    final outcome = r['outcome'];
    final time = DateTime.tryParse('${r['time']}')?.toUtc();
    if (time == null) continue;
    final refs = [for (final x in (r['refs'] as List?) ?? const []) '$x'];
    final entries = [for (final x in (r['entries'] as List?) ?? const []) '$x'];
    final identity = (r['identity'] as Map?)?.cast<String, Object?>() ?? {};
    final program = '${identity['script'] ?? identity['exe'] ?? ''}';
    if (r['ssh'] != null) continue;
    if (outcome == 'allowed' || outcome == 'allowed:source') {
      for (var i = 0; i < refs.length; i++) {
        final entry = i < entries.length ? entries[i] : null;
        final key = entry ?? refs[i];
        final held = served[key];
        served[key] = TomSecretsServedSecret(
          ref: held != null && held.last.isAfter(time) ? held.ref : refs[i],
          entry: entry ?? held?.entry,
          last: held == null || time.isAfter(held.last) ? time : held.last,
          count: (held?.count ?? 0) + 1,
          programs: {
            ...?held?.programs,
            if (program.isNotEmpty) program,
          }.toList(),
        );
      }
    } else if (outcome == 'derived') {
      final d = (r['derived'] as Map?)?.cast<String, Object?>();
      final expires = DateTime.tryParse('${d?['expires']}')?.toUtc();
      if (d == null || expires == null || !expires.isAfter(now)) continue;
      final ref = refs.isEmpty ? '' : refs.first;
      final key = '${entries.firstOrNull ?? ref}|${d['kind']}';
      final held = derived[key];
      if (held == null || expires.isAfter(held.expires)) {
        derived[key] = TomSecretsLiveDerived(
          ref: ref,
          kind: '${d['kind']}',
          expires: expires,
          entry: entries.firstOrNull,
        );
      }
    }
  }
  return (
    served: served.values.toList()..sort((a, b) => b.last.compareTo(a.last)),
    derived: derived.values.toList()
      ..sort((a, b) => a.expires.compareTo(b.expires)),
  );
}

/// The report of a device declared compromised.
final class TomSecretsCompromiseReport {
  /// The report about [device], made at [at].
  TomSecretsCompromiseReport({
    required this.device,
    required this.at,
    this.profile = 'production',
    this.served = const [],
    this.derived = const [],
    this.reachable = const [],
    this.auditHeld = false,
    this.incomplete,
    this.state = 'done',
    this.approvers = const [],
    this.grantsRevoked = 0,
    this.rotations = const [],
    this.rotationsSkipped = const {},
    this.marked = const [],
    this.markedSkipped = const {},
    this.sources = const [],
    this.githubAuth,
    this.githubTokenExpires,
    this.githubTokenName,
    this.repositories = const [],
  });

  /// From [toJson].
  factory TomSecretsCompromiseReport.fromJson(Map<String, Object?> json) {
    Map<String, String> map(Object? m) => {
      for (final MapEntry(:key, :value) in ((m as Map?) ?? const {}).entries)
        '$key': '$value',
    };
    List<String> list(Object? l) => [for (final x in (l as List?) ?? []) '$x'];
    return TomSecretsCompromiseReport(
      device: '${json['device']}',
      at: DateTime.parse('${json['at']}').toUtc(),
      profile: (json['profile'] as String?) ?? 'production',
      served: [
        for (final s in (json['served'] as List?) ?? const [])
          TomSecretsServedSecret.fromJson((s as Map).cast()),
      ],
      derived: [
        for (final d in (json['derived'] as List?) ?? const [])
          TomSecretsLiveDerived.fromJson((d as Map).cast()),
      ],
      reachable: list(json['reachable']),
      auditHeld: json['auditHeld'] == true,
      incomplete: json['incomplete'] as String?,
      state: (json['state'] as String?) ?? 'done',
      approvers: list(json['approvers']),
      grantsRevoked: (json['grantsRevoked'] as int?) ?? 0,
      rotations: list(json['rotations']),
      rotationsSkipped: map(json['rotationsSkipped']),
      marked: list(json['marked']),
      markedSkipped: map(json['markedSkipped']),
      sources: list(json['sources']),
      githubAuth: json['githubAuth'] as String?,
      githubTokenName: json['githubTokenName'] as String?,
      githubTokenExpires: DateTime.tryParse(
        '${json['githubTokenExpires']}',
      )?.toUtc(),
      repositories: list(json['repositories']),
    );
  }

  /// This report with what was done since: the [state] and its
  /// [approvers], the grants revoked, the rotations started, the entries
  /// marked and the derivation sources named.
  TomSecretsCompromiseReport copyWith({
    String? state,
    List<String>? approvers,
    int? grantsRevoked,
    List<String>? rotations,
    Map<String, String>? rotationsSkipped,
    List<String>? marked,
    Map<String, String>? markedSkipped,
    List<String>? sources,
  }) => TomSecretsCompromiseReport(
    device: device,
    at: at,
    profile: profile,
    served: served,
    derived: derived,
    reachable: reachable,
    auditHeld: auditHeld,
    incomplete: incomplete,
    state: state ?? this.state,
    approvers: approvers ?? this.approvers,
    grantsRevoked: grantsRevoked ?? this.grantsRevoked,
    rotations: rotations ?? this.rotations,
    rotationsSkipped: rotationsSkipped ?? this.rotationsSkipped,
    marked: marked ?? this.marked,
    markedSkipped: markedSkipped ?? this.markedSkipped,
    sources: sources ?? this.sources,
    githubAuth: githubAuth,
    githubTokenExpires: githubTokenExpires,
    githubTokenName: githubTokenName,
    repositories: repositories,
  );

  /// The device.
  final String device;

  /// When it was declared compromised.
  final DateTime at;

  /// Its security profile then.
  final String profile;

  /// The secrets its audit shows it served.
  final List<TomSecretsServedSecret> served;

  /// The derived credentials it handed out still within their lifetime.
  final List<TomSecretsLiveDerived> derived;

  /// The vaults it held keys for.
  final List<String> reachable;

  /// Whether this device holds its audit at all.
  final bool auditHeld;

  /// Why the served list may be incomplete (the audit's lag, break or
  /// missing signature, or no audit held), or null.
  final String? incomplete;

  /// `done`, or `pending` while another trusted device's approval of the
  /// revocation waits.
  final String state;

  /// The devices that may approve the revocation, when pending.
  final List<String> approvers;

  /// How many of its grants were revoked.
  final int grantsRevoked;

  /// The vaults whose guided rotation was started.
  final List<String> rotations;

  /// The reachable vaults whose rotation was not started, with why.
  final Map<String, String> rotationsSkipped;

  /// The served entries marked for rotation (`<vault>/<title>`).
  final List<String> marked;

  /// The served secrets that could not be marked, with why.
  final Map<String, String> markedSkipped;

  /// The derivation sources among the served secrets, to rotate at their
  /// provider (`<vault>/<title> (aws)`).
  final List<String> sources;

  /// How the device reached GitHub (`app`, `token`), or null.
  final String? githubAuth;

  /// When its pasted token expires, or null.
  final DateTime? githubTokenExpires;

  /// The name of its own token on GitHub (a server's, `tsm-<host>`), the
  /// one to delete there, or null.
  final String? githubTokenName;

  /// The GitHub repositories its access reached (`owner/name`).
  final List<String> repositories;

  /// As the service answers it.
  Map<String, Object?> toJson() => {
    'device': device,
    'at': at.toIso8601String(),
    'profile': profile,
    'served': [for (final s in served) s.toJson()],
    'derived': [for (final d in derived) d.toJson()],
    'reachable': reachable,
    'auditHeld': auditHeld,
    'incomplete': ?incomplete,
    'state': state,
    if (approvers.isNotEmpty) 'approvers': approvers,
    'grantsRevoked': grantsRevoked,
    'rotations': rotations,
    if (rotationsSkipped.isNotEmpty) 'rotationsSkipped': rotationsSkipped,
    'marked': marked,
    if (markedSkipped.isNotEmpty) 'markedSkipped': markedSkipped,
    if (sources.isNotEmpty) 'sources': sources,
    'githubAuth': ?githubAuth,
    'githubTokenExpires': ?githubTokenExpires?.toIso8601String(),
    'githubTokenName': ?githubTokenName,
    if (repositories.isNotEmpty) 'repositories': repositories,
  };

  static String _day(DateTime t) =>
      t.toUtc().toIso8601String().substring(0, 10);

  static String _minute(DateTime t) =>
      '${t.toUtc().toIso8601String().substring(0, 16).replaceFirst('T', ' ')}'
      ' UTC';

  /// The report as Markdown, to save or show.
  String toMarkdown() {
    final out = StringBuffer()
      ..writeln('# $device was declared compromised')
      ..writeln()
      ..writeln(
        '${_minute(at)}, security profile `$profile`. '
        '${state == 'pending' ? 'The revocation waits for the approval of '
                  '${approvers.join(', ')}.' : 'The device is revoked: '
                  'its slots, its key file, its grants ($grantsRevoked) and '
                  'its approval links are gone.'}',
      )
      ..writeln();
    out
      ..writeln('## Served (certain)')
      ..writeln()
      ..writeln(
        'What its audit shows it handed to programs. These secrets are known '
        'to have left it.',
      )
      ..writeln();
    if (incomplete != null) {
      out
        ..writeln('> **The served list may be incomplete:** $incomplete.')
        ..writeln();
    }
    if (served.isEmpty) {
      out.writeln('None.');
    } else {
      for (final s in served) {
        out.writeln(
          '- `${s.ref}`: ${s.count} times, last ${_minute(s.last)}'
          '${s.programs.isEmpty ? '' : ', to ${s.programs.join(', ')}'}',
        );
      }
    }
    out.writeln();
    if (derived.isNotEmpty) {
      out
        ..writeln('### Derived credentials still valid')
        ..writeln()
        ..writeln(
          'Revoking the device does not end these: they expire by themselves, '
          'or revoke them at the provider.',
        )
        ..writeln();
      for (final d in derived) {
        out.writeln('- `${d.ref}` (${d.kind}): until ${_minute(d.expires)}');
      }
      out.writeln();
    }
    out
      ..writeln('## Reachable (worst case)')
      ..writeln()
      ..writeln(
        'Every vault it held keys for, so every secret in them: the audit '
        'cannot show what was read on the device itself.',
      )
      ..writeln();
    if (reachable.isEmpty) {
      out.writeln('None.');
    } else {
      for (final v in reachable) {
        out.writeln('- $v');
      }
    }
    out
      ..writeln()
      ..writeln('## Rotation')
      ..writeln();
    if (rotations.isEmpty && rotationsSkipped.isEmpty) {
      out.writeln('No guided rotation was started.');
    }
    for (final v in rotations) {
      out.writeln(
        '- $v: guided rotation started. Switch it, then use Finish now: '
        'the device is hostile, its migration period is not needed.',
      );
    }
    for (final MapEntry(key: v, value: why) in rotationsSkipped.entries) {
      out.writeln('- $v: not started ($why)');
    }
    out.writeln();
    if (marked.isNotEmpty || markedSkipped.isNotEmpty) {
      out
        ..writeln(
          'Marked for rotation (tag `rotate`, expires ${_day(at)}; the '
          'Health screen lists them until changed):',
        )
        ..writeln();
      for (final m in marked) {
        out.writeln('- $m');
      }
      for (final MapEntry(key: m, value: why) in markedSkipped.entries) {
        out.writeln('- $m: not marked ($why)');
      }
      out.writeln();
    }
    if (sources.isNotEmpty) {
      out
        ..writeln('Rotate these source keys at their provider:')
        ..writeln();
      for (final s in sources) {
        out.writeln('- $s');
      }
      out.writeln();
    }
    out
      ..writeln('## GitHub')
      ..writeln();
    out.writeln(switch (githubAuth) {
      'app' =>
        'It signed in with the GitHub App: revoke its authorisation under '
            'GitHub › Settings › Applications › Authorized GitHub Apps.',
      'token' =>
        'It used a pasted token'
            '${githubTokenName == null ? '' : ' named `$githubTokenName`'}'
            '${githubTokenExpires == null ? '' : ' (until ${_day(githubTokenExpires!)})'}'
            ': delete it under GitHub › Settings › Developer settings › '
            'Personal access tokens'
            '${githubTokenName == null ? '' : ' › Fine-grained tokens'}.',
      _ => 'Its record names no GitHub access.',
    });
    if (repositories.isNotEmpty) {
      out
        ..writeln()
        ..writeln('Repositories it reached: ${repositories.join(', ')}.');
    }
    return out.toString();
  }
}
