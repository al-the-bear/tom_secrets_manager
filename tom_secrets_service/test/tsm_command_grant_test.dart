// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The grants of `tsm run` and `tsm get` name the program that receives the
/// values, not only `tsm` (protocol.md 7.3): a grant given to one command
/// or caller never covers another program of the same user that calls
/// `tsm` the same way, and no grant of `tsm` itself covers the service's
/// own `tsm`. The identities are what the service measures and sets: `tsm`
/// only for its own `tsm`, `command` only from its own `tsm run`. Demo
/// paths only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/raw_client.dart';
import 'support/setup.dart';

const _tsm = '/home/demo/.local/lib/tom-secrets-manager/bin/tsm';
const _project = '/home/demo/work/demo-app';
const _deploy = '$_project/deploy.sh';
const _terminal = '/usr/bin/gnome-terminal';

const _always = TomSecretsApprovalAnswer(
  decision: 'always',
  secret: 'ref',
  approver: 'demo',
);

TomSecretsIdentity _identity({
  String exe = _tsm,
  bool ownTsm = true,
  required List<String> args,
  String cwd = _project,
  String? command,
  Map<String, Object?>? parent,
}) => TomSecretsIdentity.fromJson({
  'kind': 'exe',
  'exe': exe,
  'args': args,
  'cwd': cwd,
  'parent':
      parent ??
      {
        'exe': '/bin/zsh',
        'parent': {'exe': _terminal},
      },
  if (ownTsm) 'tsm': true,
  'command': ?command,
});

bool _covers(String subject, TomSecretsIdentity identity) =>
    TomSecretsApprovals.subjectMatches(subject, identity);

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

/// Allows every value and keeps the identity each request was decided
/// for.
final class _Recording implements TomSecretsAccessPolicy {
  final List<TomSecretsIdentity> decided = [];

  @override
  Future<List<TomSecretsAccess>> check(TomSecretsAccessBatch batch) async {
    decided.add(batch.identity);
    return [for (final _ in batch.items) const TomSecretsAccessAllowed()];
  }
}

void main() {
  group('tsm run', () {
    const run = [
      'run',
      '--map',
      'API_TOKEN=team/Api/Token',
      '--',
      './deploy.sh',
    ];
    final granted = _identity(args: run, command: _deploy);
    final subject = tomSecretsGrantSubject(granted, _always);

    test('the grant names tsm, the folder, the command and the '
        'arguments', () {
      expect(
        subject,
        'tsm-run $_tsm => $_project => $_deploy => ${run.join(' ')}',
      );
      expect(_covers(subject, granted), isTrue);
    });

    test('(a) another program named tsm with the same arguments is not '
        'covered', () {
      final impostor = _identity(
        exe: '/home/demo/.cache/x/tsm',
        ownTsm: false,
        args: run,
      );
      expect(_covers(subject, impostor), isFalse);
    });

    test('(b) the real tsm with the same arguments in another folder, '
        'starting that folder\'s ./deploy.sh, is not covered', () {
      final elsewhere = _identity(
        args: run,
        cwd: '/home/demo/.cache/x',
        command: '/home/demo/.cache/x/deploy.sh',
      );
      expect(_covers(subject, elsewhere), isFalse);
    });

    test('the same arguments starting another command (a PATH of the '
        'caller\'s choosing) are not covered', () {
      final other = _identity(args: run, command: '/home/demo/.cache/x/sh');
      expect(_covers(subject, other), isFalse);
    });

    test('a tsm run that names no command gets no tsm-run grant', () {
      final unnamed = _identity(args: run);
      expect(tomSecretsTsmSubject(unnamed), isNull);
      // Its lasting grant is one of tsm itself, which never covers it.
      expect(
        _covers(tomSecretsGrantSubject(unnamed, _always), unnamed),
        isFalse,
      );
    });

    test('a grant written before (tsm-command) covers nothing any more', () {
      expect(_covers('tsm-command ${run.join(' ')}', granted), isFalse);
    });
  });

  group('tsm get', () {
    final fromDeploy = _identity(
      args: ['get', 'team/Api/Token'],
      parent: {
        'exe': '/bin/bash',
        'args': ['/bin/bash', _deploy],
        'script': _deploy,
        'parent': {'exe': '/bin/zsh'},
      },
    );
    final subject = tomSecretsGrantSubject(fromDeploy, _always);

    test('the grant names who started the caller, the caller\'s script and '
        'tsm', () {
      expect(subject, 'tsm-get /bin/zsh => $_deploy => $_tsm');
      expect(_covers(subject, fromDeploy), isTrue);
    });

    test('another program calling tsm get is not covered', () {
      final other = _identity(
        args: ['get', 'team/Api/Token'],
        parent: {
          'exe': '/usr/bin/python3',
          'args': ['/usr/bin/python3', '/home/demo/.cache/x/steal.py'],
          'script': '/home/demo/.cache/x/steal.py',
          'parent': {'exe': '/bin/zsh'},
        },
      );
      expect(_covers(subject, other), isFalse);
    });

    test('the same script started by another program is not covered', () {
      final byOther = _identity(
        args: ['get', 'team/Api/Token'],
        parent: {
          'exe': '/bin/bash',
          'args': ['/bin/bash', _deploy],
          'script': _deploy,
          'parent': {'exe': '/home/demo/.cache/x/dropper'},
        },
      );
      expect(_covers(subject, byOther), isFalse);
    });

    test('typed in a terminal: the shell started by the terminal is the '
        'caller', () {
      final typed = _identity(args: ['get', 'team/Api/Token']);
      final grant = tomSecretsGrantSubject(typed, _always);
      expect(grant, 'tsm-get $_terminal => /bin/zsh => $_tsm');
      expect(_covers(grant, typed), isTrue);
      // `zsh -c 'tsm get …'` started by another program asks again.
      final viaShell = _identity(
        args: ['get', 'team/Api/Token'],
        parent: {
          'exe': '/bin/zsh',
          'parent': {'exe': '/home/demo/.cache/x/dropper'},
        },
      );
      expect(_covers(grant, viaShell), isFalse);
    });

    test('a tsm get grant never covers tsm run, which hands the values to '
        'any command', () {
      final run = _identity(
        args: ['run', '--map', 'T=team/Api/Token', '--', '/bin/sh', '-c', 'x'],
        command: '/bin/sh',
        parent: fromDeploy.parent,
      );
      expect(_covers(subject, run), isFalse);
    });

    test('grants of tsm itself, its folder or its parent, written before, '
        'cover nothing', () {
      for (final old in [
        'exe $_tsm',
        'exe-from /bin/bash => $_tsm',
        'folder /home/demo/.local/lib/tom-secrets-manager',
      ]) {
        expect(_covers(old, fromDeploy), isFalse, reason: old);
      }
    });
  });

  test('a helper call of the service\'s own tsm keeps the helper grants, '
      'and a grant of tsm alone does not cover it', () {
    final helper = _identity(
      args: ['get'],
      parent: {
        'exe': '/usr/bin/git',
        'parent': {'exe': '/bin/zsh'},
      },
    );
    final subject = tomSecretsGrantSubject(helper, _always);
    expect(subject, 'exe-from-chain /bin/zsh => /usr/bin/git => $_tsm');
    expect(_covers(subject, helper), isTrue);
    expect(_covers('exe $_tsm', helper), isFalse);
  });

  group('the service', () {
    const ownTsm = '/opt/tom-secrets-manager/bin/tsm';
    late Demo demo;
    late _Recording policy;
    late _AsProgram peer;
    late String command;

    Future<TomSecretsService> start() async {
      final service = await demo.start(
        policy: policy,
        peerMeasurer: peer,
        adminExecutables: const {ownTsm},
      );
      final admin = await TomSecretsAdminClient.connect(
        demo.runtime(),
        demo.adminKey,
      );
      addTearDown(admin.close);
      await admin.unlock(primaryPassword);
      return service;
    }

    Future<void> getMany(TomSecretsService service) async {
      final raw = await RawClient.open(demo, demoTransport);
      await raw.hello(service);
      final answer = await raw.ask({
        'op': 'getMany',
        'id': 1,
        'refs': [
          {'ref': 'team/Api/Token'},
        ],
        'command': command,
      });
      expect(answer['op'], 'values', reason: '$answer');
    }

    setUp(() async {
      demo = await Demo.create();
      policy = _Recording();
      peer = _AsProgram(ownTsm, [
        'run',
        '--map',
        'T=team/Api/Token',
        '--',
        'x',
      ]);
      final file = File('${demo.dir}/deploy.sh')..writeAsStringSync('demo');
      command = file.resolveSymbolicLinksSync();
    });

    test('its own tsm is decided with the command its request names', () async {
      final service = await start();
      await getMany(service);
      final identity = policy.decided.single;
      expect(identity.productTsm, isTrue);
      expect(identity.command, command);
      expect(tomSecretsTsmSubject(identity), startsWith('tsm-run $ownTsm => '));
    });

    test('another program named tsm is not its own tsm, and its command is '
        'not believed', () async {
      final service = await start();
      // The client connection only: the admin unlocked as the real tsm.
      peer.exe = '/home/demo/.cache/x/tsm';
      await getMany(service);
      final identity = policy.decided.single;
      expect(identity.productTsm, isFalse);
      expect(identity.command, isNull);
      expect(tomSecretsTsmSubject(identity), isNull);
    });
  });
}
