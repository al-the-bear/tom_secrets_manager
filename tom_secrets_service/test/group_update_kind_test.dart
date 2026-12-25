// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A rolling update of the node service in a real cluster
/// (protocol.md 6.31, 6.32): kind with three worker nodes, made by
/// tom_secrets_build's tool/node_kind_check.sh, which sets the variables
/// below and deletes the cluster afterwards. This machine approves the
/// server group `kind-update` (its control location in a folder the nodes
/// mount at the same path) with a Kubernetes E4 policy of kind's issuer.
/// The chart's DaemonSet runs the previous node image (version n-1) on the
/// three nodes, each a member enrolled by the policy; a pod on each node
/// reads a secret. The DaemonSet then gets the image being checked
/// (version n): it updates one node at a time (`maxUnavailable: 1`), each
/// updated node service migrates its state on the node forward (`status`
/// names the migration) and reports its versions, which this machine
/// writes into its entry of the group key file; every node's pod reads the
/// secret again afterwards, and the group keeps its three members. Demo
/// data only.
///
/// Skipped unless TSM_NODE_UPDATE_KIND_PREVIOUS is set (with KUBECONFIG,
/// TSM_NODE_UPDATE_KIND_IMAGE, TSM_NODE_KIND_SHARE, TSM_NODE_KIND_CHART and
/// HELM_IMAGE).
@TestOn('vm')
@Timeout(Duration(minutes: 25))
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart'
    show tomSecretsServiceVersion;

import 'support/setup.dart';

const _group = 'kind-update';
const _cluster = 'kind';
const _namespace = 'tsm';
const _apps = 'apps';
const _secret = 'team/Api/Token';
const _node = 'tsm-tom-secrets-server-node';

final _env = Platform.environment;
final _previous = _env['TSM_NODE_UPDATE_KIND_PREVIOUS'];

void main() {
  test(
    'the DaemonSet updates from n-1 to n one node at a time: the state on '
    'each node migrated forward, the members\' versions in the group file, '
    'every node serving before and after',
    () async {
      final previous = _previous!;
      final image = _env['TSM_NODE_UPDATE_KIND_IMAGE']!;
      final share = Directory(_env['TSM_NODE_KIND_SHARE']!);
      final chart = _env['TSM_NODE_KIND_CHART']!;
      final helmImage = _env['HELM_IMAGE'] ?? 'alpine/helm:3.16.4';
      final work = share.createTempSync('update');

      Future<String> run(
        String executable,
        List<String> args, {
        bool check = true,
        String? stdinText,
      }) async {
        final p = await Process.start(executable, args);
        if (stdinText != null) p.stdin.write(stdinText);
        await p.stdin.close();
        final out = p.stdout.transform(utf8.decoder).join();
        final err = p.stderr.transform(utf8.decoder).join();
        final code = await p.exitCode;
        if (check && code != 0) {
          fail('$executable ${args.join(' ')} exited $code:\n${await err}');
        }
        return '${await out}${check ? '' : await err}';
      }

      Future<String> kubectl(
        List<String> args, {
        bool check = true,
        String? stdinText,
      }) => run('kubectl', args, check: check, stdinText: stdinText);

      Future<void> until(
        Future<bool> Function() done,
        String what, {
        Duration within = const Duration(minutes: 6),
      }) async {
        final end = DateTime.now().add(within);
        while (DateTime.now().isBefore(end)) {
          if (await done()) return;
          await Future<void>.delayed(const Duration(seconds: 3));
        }
        fail('not within $within: $what');
      }

      // ── The approver ────────────────────────────────────────────────
      final demo = await Demo.create(teamIn: share);
      await demo.start(
        transport: TomSecretsTransport.unix,
        host: 'mbp',
        policy: null,
        keychain: TomInMemorySecretStore(),
        refreshTick: const Duration(seconds: 10),
        // The members' audit batches (their version reports) collected
        // from the control location every 15 s, not every 5 minutes.
        auditTick: const Duration(seconds: 5),
        auditRepoInterval: const Duration(seconds: 15),
      );
      final admin = await TomSecretsAdminClient.connect(
        demo.runtime(TomSecretsTransport.unix),
        demo.adminKey,
      );
      addTearDown(admin.close);
      await admin.unlock(primaryPassword);
      final discovery =
          jsonDecode(
                await kubectl([
                  'get',
                  '--raw',
                  '/.well-known/openid-configuration',
                ]),
              )
              as Map;
      final jwks = jsonDecode(
        await kubectl(['get', '--raw', '/openid/v1/jwks']),
      );
      final control = Directory('${share.path}/control')..createSync();
      await admin.request('group.create', {
        'group': _group,
        'vaults': ['team'],
        'readOnly': false,
        'control': 'file:${control.path}',
      });
      await admin.request('group.policy.set', {
        'group': _group,
        'policy': {
          'rules': [
            {
              'platform': 'kubernetes',
              'match': {
                'issuer': discovery['issuer'],
                'namespace': _namespace,
                'serviceAccount': _node,
              },
              'jwks': jwks,
            },
          ],
          'maxMembers': 6,
        },
      });
      final bundle = (await admin.request('group.bundle', {
        'group': _group,
      }))['bundle'];
      final bundleFile = File('${work.path}/bundle.json')
        ..writeAsStringSync(jsonEncode(bundle));

      // ── The chart, with the previous image ─────────────────────────
      await kubectl(['create', 'namespace', _namespace]);
      await kubectl(['create', 'namespace', _apps]);
      await kubectl([
        '-n',
        _namespace,
        'create',
        'secret',
        'generic',
        'tsm-node-bundle',
        '--from-file=bundle.json=${bundleFile.path}',
      ]);
      Future<void> install(String withImage) async {
        final repository = withImage.substring(0, withImage.lastIndexOf(':'));
        final tag = withImage.substring(withImage.lastIndexOf(':') + 1);
        File('${work.path}/values.yaml').writeAsStringSync('''
server: {enabled: false}
nodeService:
  enabled: true
  cluster: $_cluster
  group: $_group
  image: {repository: $repository, tag: "$tag", pullPolicy: Never}
  bundle: {existingSecret: tsm-node-bundle}
  kubelet: {insecureTls: true}
  extraVolumes:
    - name: share
      hostPath: {path: "${share.path}", type: Directory}
  extraVolumeMounts:
    - {name: share, mountPath: "${share.path}"}
''');
        final rendered = await run('docker', [
          'run',
          '--rm',
          '-v',
          '$chart:/chart:ro',
          '-v',
          '${work.path}:/work:ro',
          helmImage,
          'template',
          'tsm',
          '/chart',
          '--namespace',
          _namespace,
          '-f',
          '/work/values.yaml',
        ]);
        await kubectl([
          '-n',
          _namespace,
          'apply',
          '-f',
          '-',
        ], stdinText: rendered);
      }

      Future<List<Map>> members() async => [
        for (final m
            in (await admin.request('group.members', {
                  'group': _group,
                }))['members']!
                as List)
          m as Map,
      ];
      Future<List<String>> workers() async => (await kubectl([
        'get',
        'nodes',
        '-l',
        '!node-role.kubernetes.io/control-plane',
        '-o',
        'jsonpath={.items[*].metadata.name}',
      ])).trim().split(' ');
      Future<List<String>> nodePods() async => (await kubectl([
        '-n',
        _namespace,
        'get',
        'pod',
        '-l',
        'app.kubernetes.io/component=node-service',
        '-o',
        'jsonpath={.items[*].metadata.name}',
      ])).trim().split(' ').where((p) => p.isNotEmpty).toList();
      Future<void> reloadAll() async {
        for (final pod in await nodePods()) {
          await kubectl([
            '-n',
            _namespace,
            'exec',
            pod,
            '--',
            'tsm',
            'reload',
          ], check: false);
        }
      }

      Future<void> rolledOut() => kubectl([
        '-n',
        _namespace,
        'rollout',
        'status',
        'daemonset/$_node',
        '--timeout=420s',
      ]);

      final nodes = await workers();
      expect(nodes, hasLength(3));
      await install(previous);
      await until(() async {
        await admin.request('group.enrollments', {'group': _group});
        return (await members()).where((m) => m['state'] == 'active').length ==
            3;
      }, 'three members admitted by the policy');
      await admin.request('grants.add', {
        'grant': {
          'host': 'group:$_group',
          'subject': 'k8s $_cluster/$_apps/reader',
          'secret': _secret,
          'decision': 'allow',
        },
      });
      await reloadAll();
      await rolledOut();

      // A pod on each node asks its node's service.
      await kubectl(['-n', _apps, 'create', 'serviceaccount', 'reader']);
      var asked = 0;
      Future<String> ask(String node) async {
        final name = 'reader-${++asked}';
        await kubectl(
          ['-n', _apps, 'apply', '-f', '-'],
          stdinText:
              '''
apiVersion: v1
kind: Pod
metadata: {name: $name, namespace: $_apps}
spec:
  serviceAccountName: reader
  nodeName: $node
  restartPolicy: Never
  containers:
    - name: ask
      image: $image
      imagePullPolicy: Never
      command: [tsm, get, "$_secret", --no-wait]
      env:
        - {name: TSM_NODE_SERVICE, value: "1"}
        - {name: TSM_RUNTIME_DIR, value: /run/tsm}
        - {name: TSM_CONFIG_DIR, value: /tmp/tsm}
      volumeMounts:
        - {name: tsm, mountPath: /run/tsm, readOnly: true}
        - {name: tmp, mountPath: /tmp}
  volumes:
    - name: tsm
      hostPath: {path: /run/tsm, type: Directory}
    - name: tmp
      emptyDir: {}
''',
        );
        var phase = '';
        await until(
          () async {
            phase = (await kubectl([
              '-n',
              _apps,
              'get',
              'pod',
              name,
              '-o',
              'jsonpath={.status.phase}',
            ])).trim();
            return phase == 'Succeeded' || phase == 'Failed';
          },
          'the pod $name to finish',
          within: const Duration(minutes: 3),
        );
        return (await kubectl([
          '-n',
          _apps,
          'logs',
          name,
        ], check: false)).trim();
      }

      for (final node in nodes) {
        expect(await ask(node), 'demo-api-token', reason: 'n-1 on $node');
      }
      final before = await members();
      for (final m in before) {
        expect(
          (m['versions'] as Map?)?['service'],
          isNot(tomSecretsServiceVersion),
          reason: '${m['device']} runs the previous image',
        );
      }

      // ── The update: one node at a time ────────────────────────────────
      await install(image);
      await rolledOut();
      // Each updated member migrated its state on the node and reports
      // the versions it runs now.
      for (final pod in await nodePods()) {
        final status =
            jsonDecode(
                  await kubectl([
                    '-n',
                    _namespace,
                    'exec',
                    pod,
                    '--',
                    'tsm',
                    'status',
                    '--json',
                  ]),
                )
                as Map;
        expect(
          (status['versions'] as Map)['service'],
          tomSecretsServiceVersion,
          reason: pod,
        );
        expect(
          ((status['state'] as Map)['migratedFrom'] as Map?)?['service'],
          '',
          reason: '$pod migrated the state of the previous version',
        );
      }
      // A member ships its audit on its own minute and every 5 minutes
      // into the control location; this machine collects it.
      Future<bool> reported() async {
        final listed = await members();
        return listed.where((m) => m['state'] == 'active').length == 3 &&
            listed
                .where((m) => m['state'] == 'active')
                .every(
                  (m) =>
                      (m['versions'] as Map?)?['service'] ==
                      tomSecretsServiceVersion,
                );
      }

      final end = DateTime.now().add(const Duration(minutes: 9));
      while (!await reported() && DateTime.now().isBefore(end)) {
        await Future<void>.delayed(const Duration(seconds: 5));
      }
      if (!await reported()) {
        for (final m in await members()) {
          printOnFailure('${m['device']}: ${m['state']} ${m['versions']}');
        }
        for (final pod in await nodePods()) {
          printOnFailure(
            await kubectl([
              '-n',
              _namespace,
              'exec',
              pod,
              '--',
              'sh',
              '-c',
              'grep -E "versions|audit|state_|host_keys" '
                  '/var/lib/tsm/service.log | tail -20',
            ], check: false),
          );
        }
        fail('every member\'s versions in the group file');
      }
      await reloadAll();
      for (final node in nodes) {
        expect(await ask(node), 'demo-api-token', reason: 'n on $node');
      }
      // The group kept its three members: no member enrolled again.
      expect(await members(), hasLength(3));
    },
    skip: _previous == null
        ? 'run by tom_secrets_build/tool/node_kind_check.sh (needs kind and '
              'the previous node image)'
        : false,
  );
}
