// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Environment profiles in the service (protocol.md 5.9, 7.3):
/// `profile.resolve` answers the plan without a value and without a grant;
/// a `getMany` of the service's own `tsm env` names its profile, which the
/// service checks against the plan now (a changed profile, or a reference
/// that is no variable of it, refused); the request is decided for the
/// identity carrying the profile, and its lasting grant (`tsm-env`) names
/// the plan's digest, so a changed profile asks again. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_kdbx_store/tom_kdbx_store.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/raw_client.dart';
import 'support/setup.dart';

const _ownTsm = '/opt/tom-secrets-manager/bin/tsm';

const _always = TomSecretsApprovalAnswer(
  decision: 'always',
  secret: 'ref',
  approver: 'demo',
);

/// This process measured as [exe] with [args] (the peer the test plays).
final class _AsProgram implements TomSecretsPeerMeasurer {
  _AsProgram(this.exe, this.args);

  String exe;
  final List<String> args;
  final TomSecretsPeerMeasurer inner = TomSecretsSystemPeerMeasurer();

  @override
  Future<TomSecretsPeerMeasurement> measure(Socket socket) async {
    final m = await inner.measure(socket);
    if (m is! TomSecretsPeerMeasured) return m;
    final i = m.identity;
    return TomSecretsPeerMeasured(
      TomSecretsIdentity(
        kind: 'exe',
        exe: exe,
        args: args,
        cwd: i.cwd,
        uid: i.uid,
        pid: i.pid,
        parent: i.parent,
      ),
      binding: m.binding,
    );
  }
}

/// Allows every value and keeps the identity each request was decided for.
final class _Recording implements TomSecretsAccessPolicy {
  final List<TomSecretsIdentity> decided = [];

  @override
  Future<List<TomSecretsAccess>> check(TomSecretsAccessBatch batch) async {
    decided.add(batch.identity);
    return [for (final _ in batch.items) const TomSecretsAccessAllowed()];
  }
}

void _profile(KdbxFile team, String title, Map<String, Object?> definition) {
  addDemoEntry(team, ['Profiles'], title, '')
    ..setString(KdbxKey('tsm.type'), PlainValue('env-profile'))
    ..setString(KdbxKey('tsm.profile'), PlainValue(jsonEncode(definition)));
}

void main() {
  late Demo demo;
  late _Recording policy;
  late _AsProgram peer;
  late String command;

  const args = ['env', 'team/Profiles/Web@env=prod', '--', 'x'];

  Future<TomSecretsService> start() async {
    final service = await demo.start(
      policy: policy,
      peerMeasurer: peer,
      adminExecutables: const {_ownTsm},
    );
    final admin = await TomSecretsAdminClient.connect(
      demo.runtime(),
      demo.adminKey,
    );
    addTearDown(admin.close);
    await admin.unlock(primaryPassword);
    return service;
  }

  Future<RawClient> client(TomSecretsService service) async {
    final raw = await RawClient.open(demo, demoTransport);
    final welcome = await raw.hello(service, features: const ['profiles']);
    expect(welcome['features'], contains('profiles'));
    return raw;
  }

  setUp(() async {
    demo = await Demo.create(
      team: (team) {
        addDemoEntry(team, ['Db'], 'Main', 'demo-db-password');
        _profile(team, 'Web', {
          'description': 'the demo web shop',
          'dimensions': {
            'env': {
              'required': true,
              'values': ['dev', 'prod'],
            },
          },
          'variables': [
            {'name': 'API_TOKEN', 'reference': 'team/Api/Token'},
            {
              'name': 'DB_PASSWORD',
              'reference': 'team/Db/Main',
              'delivery': 'file',
            },
          ],
        });
      },
    );
    policy = _Recording();
    peer = _AsProgram(_ownTsm, args);
    final file = File('${demo.dir}/x')..writeAsStringSync('demo');
    command = file.resolveSymbolicLinksSync();
  });

  test(
    'profile.resolve answers the plan, never a value, without asking',
    () async {
      final service = await start();
      final raw = await client(service);
      final plan = await raw.ask({
        'op': 'profile.resolve',
        'id': 1,
        'profile': 'team/Profiles/Web',
        'dims': {'env': 'prod'},
      });
      expect(plan['op'], 'profile.plan', reason: '$plan');
      expect(plan['profile'], 'team/Profiles/Web');
      expect(plan['dimensions'], {'env': 'prod'});
      expect(plan['description'], 'the demo web shop');
      final variables = (plan['variables']! as List).cast<Map>();
      expect(variables.map((v) => v['name']), ['API_TOKEN', 'DB_PASSWORD']);
      expect(variables.last['delivery'], 'file');
      expect(plan['digest'], matches(RegExp(r'^[0-9a-f]{64}$')));
      expect(jsonEncode(plan), isNot(contains('demo-api-token')));
      expect(jsonEncode(plan), isNot(contains('demo-db-password')));
      expect(policy.decided, isEmpty);

      final missing = await raw.ask({
        'op': 'profile.resolve',
        'id': 2,
        'profile': 'team/Profiles/Web',
      });
      expect(missing['kind'], 'malformed');
      expect((missing['details']! as Map)['reason'], 'dimension_required');
      final none = await raw.ask({
        'op': 'profile.resolve',
        'id': 3,
        'profile': 'team/Profiles/Gone',
      });
      expect(none['kind'], 'not_found');
    },
  );

  test(
    'a getMany of the own tsm naming its profile is decided for the '
    'profile; a changed digest or a reference outside it is refused',
    () async {
      final service = await start();
      final raw = await client(service);
      final plan = await raw.ask({
        'op': 'profile.resolve',
        'id': 1,
        'profile': 'team/Profiles/Web',
        'dims': {'env': 'prod'},
      });
      final digest = plan['digest']! as String;
      Map<String, Object?> request(int id, {String? d, List<String>? refs}) => {
        'op': 'getMany',
        'id': id,
        'refs': [
          for (final r in refs ?? ['team/Api/Token', 'team/Db/Main'])
            {
              'ref': r,
              'dimensions': {'env': 'prod'},
            },
        ],
        'command': command,
        'profile': {
          'ref': 'team/Profiles/Web',
          'dims': {'env': 'prod'},
          'digest': d ?? digest,
        },
      };
      final values = await raw.ask(request(2));
      expect(values['op'], 'values', reason: '$values');
      final identity = policy.decided.single;
      expect(identity.profileDigest, digest);
      expect(identity.profile!['ref'], 'team/Profiles/Web');
      final subject = tomSecretsGrantSubject(identity, _always);
      expect(subject, startsWith('tsm-env $digest $_ownTsm => '));
      expect(TomSecretsApprovals.subjectMatches(subject, identity), isTrue);
      // The prompt and the audit read the identity: they name the profile.
      expect(identity.toJson()['profile'], {
        'ref': 'team/Profiles/Web',
        'dims': {'env': 'prod'},
        'digest': digest,
      });

      final changed = await raw.ask(request(3, d: '0' * 64));
      expect(changed['kind'], 'malformed');
      expect((changed['details']! as Map)['reason'], 'profile_changed');
      final outside = await raw.ask(
        request(4, refs: ['team/Api/Token', 'x/Y']),
      );
      expect(outside['kind'], 'malformed');
      expect((outside['details']! as Map)['reason'], 'profile');
      expect(policy.decided, hasLength(1));
    },
  );

  test('another program\'s profile member is not believed', () async {
    final service = await start();
    // The client connection only: the admin unlocked as the real tsm.
    peer.exe = '/home/demo/.cache/x/tsm';
    final raw = await client(service);
    final values = await raw.ask({
      'op': 'getMany',
      'id': 1,
      'refs': [
        {'ref': 'team/Api/Token'},
      ],
      'command': command,
      'profile': {'ref': 'team/Profiles/Web', 'digest': 'x'},
    });
    expect(values['op'], 'values', reason: '$values');
    expect(policy.decided.single.profile, isNull);
  });

  group('the tsm-env grant', () {
    TomSecretsIdentity identity({String digest = 'a', List<String>? a}) =>
        TomSecretsIdentity.fromJson({
          'kind': 'exe',
          'exe': _ownTsm,
          'args': a ?? args,
          'cwd': '/home/demo/app',
          'tsm': true,
          'command': '/home/demo/app/x',
          'profile': {
            'ref': 'team/Profiles/Web',
            'dims': {'env': 'prod'},
            'digest': digest * 64,
          },
        });

    test('covers the same command and profile, not a changed profile, and '
        'a tsm run grant never covers a run with a profile', () {
      final granted = identity();
      final subject = tomSecretsGrantSubject(granted, _always);
      expect(
        subject,
        'tsm-env ${'a' * 64} $_ownTsm => /home/demo/app => '
        '/home/demo/app/x => ${args.join(' ')}',
      );
      bool covers(String s, TomSecretsIdentity i) =>
          TomSecretsApprovals.subjectMatches(s, i);
      expect(covers(subject, granted), isTrue);
      expect(covers(subject, identity(digest: 'b')), isFalse);
      final run = identity(
        a: ['run', '--profile', 'team/Profiles/Web@env=prod', '--', 'x'],
      );
      final runSubject = tomSecretsGrantSubject(run, _always);
      expect(runSubject, startsWith('tsm-env '));
      expect(covers(subject, run), isFalse);
      expect(
        covers(
          'tsm-run $_ownTsm => /home/demo/app => /home/demo/app/x => '
          '${run.args.join(' ')}',
          run,
        ),
        isFalse,
      );
    });
  });
}
