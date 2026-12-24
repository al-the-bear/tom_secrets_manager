// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The sidecar per pod (K-C, protocol.md 6.29) in a real Kubernetes
/// cluster: kind, made by tom_secrets_build's tool/node_kind_check.sh after
/// the node service's test (the same variables). This machine is the
/// approver of the server group `kind-sidecars`, whose Kubernetes E4 policy
/// trusts kind's issuer for the example's service account; the chart's
/// sidecar example (its named templates) runs a pod whose native sidecar
/// enrolls by the pod's own token and unlocks, then the application (another
/// user) reads its secret through the sidecar's socket with
/// `TSM_NODE_SERVICE=1`. The times from the pod's start to the enrollment,
/// the unlock and the first value are measured and printed. When the pod is
/// gone and its audit stops for the policy's `staleAfter`, the member is
/// removed. Demo data only.
///
/// Skipped unless TSM_NODE_KIND_IMAGE is set.
@TestOn('vm')
@Timeout(Duration(minutes: 20))
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_client/admin.dart';

import 'support/setup.dart';

const _group = 'kind-sidecars';
const _cluster = 'kind';
const _namespace = 'apps-sc';
const _account = 'tsm-sidecar-example';
const _secret = 'team/Api/Token';

final _env = Platform.environment;
final _image = _env['TSM_NODE_KIND_IMAGE'];

void main() {
  test(
    'a pod with the sidecar enrolls, unlocks and its application reads its '
    'secret (times measured); a member gone stale is removed',
    () async {
      final image = _image!;
      final shared = Directory(_env['TSM_NODE_KIND_SHARE']!);
      final chart = _env['TSM_NODE_KIND_CHART']!;
      final helmImage = _env['HELM_IMAGE'] ?? 'alpine/helm:3.16.4';
      final share = shared.createTempSync('sidecar');
      final work = share.createTempSync('work');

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
        Duration within = const Duration(minutes: 4),
        Duration every = const Duration(seconds: 1),
      }) async {
        final end = DateTime.now().add(within);
        while (DateTime.now().isBefore(end)) {
          if (await done()) return;
          await Future<void>.delayed(every);
        }
        fail('not within $within: $what');
      }

      // ── The approver, its clock movable for the stale check ─────────
      var shift = Duration.zero;
      final demo = await Demo.create(teamIn: share);
      await demo.start(
        transport: TomSecretsTransport.unix,
        host: 'mbp',
        policy: null,
        keychain: TomInMemorySecretStore(),
        clock: () => DateTime.now().add(shift),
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
      final issuer = discovery['issuer']! as String;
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
                'issuer': issuer,
                'namespace': _namespace,
                'serviceAccount': _account,
              },
              'jwks': jwks,
            },
          ],
          'maxMembers': 8,
          'staleAfter': 3600,
        },
      });
      await admin.request('grants.add', {
        'grant': {
          'host': 'group:$_group',
          'subject': 'k8s $_cluster/$_namespace/$_account',
          'secret': _secret,
          'decision': 'allow',
        },
      });
      final bundle = (await admin.request('group.bundle', {
        'group': _group,
      }))['bundle'];
      final bundleFile = File('${work.path}/bundle.json')
        ..writeAsStringSync(jsonEncode(bundle));

      // ── The chart's sidecar example ─────────────────────────────────
      await kubectl(['create', 'namespace', _namespace]);
      await kubectl([
        '-n',
        _namespace,
        'create',
        'secret',
        'generic',
        'tsm-sidecar-bundle',
        '--from-file=bundle.json=${bundleFile.path}',
      ]);
      final repository = image.substring(0, image.lastIndexOf(':'));
      final tag = image.substring(image.lastIndexOf(':') + 1);
      // The application: as another user, reads the value until it is
      // there, prints when (milliseconds), then keeps reading.
      const app =
          r'until tsm get "$SECRET" --no-wait > /tmp/v 2> /tmp/e; '
          r'do sleep 0.1; done; '
          r'echo "first-value $(date +%s%3N)"; cat /tmp/v; echo; '
          r'while true; do sleep 5; tsm get "$SECRET" --no-wait > /dev/null; '
          r'done';
      File('${work.path}/values.yaml').writeAsStringSync('''
server: {enabled: false}
sidecar:
  image: {repository: $repository, tag: "$tag", pullPolicy: Never}
  cluster: $_cluster
  group: $_group
  bundle: {existingSecret: tsm-sidecar-bundle}
  extraVolumeMounts:
    - {name: share, mountPath: "${share.path}"}
  example:
    enabled: true
    serviceAccountName: $_account
    app:
      image: $image
      imagePullPolicy: Never
      command: [/bin/sh, -c, ${jsonEncode(app)}]
      runAsUser: 1000
      env:
        - {name: SECRET, value: "$_secret"}
        - {name: HOME, value: /tmp}
        - {name: TSM_CONFIG_DIR, value: /tmp/tsm}
    extraVolumes:
      - name: share
        hostPath: {path: "${share.path}", type: Directory}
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
        'tss',
        '/chart',
        '--namespace',
        _namespace,
        '-f',
        '/work/values.yaml',
      ]);
      final applied = DateTime.now();
      await kubectl([
        '-n',
        _namespace,
        'apply',
        '-f',
        '-',
      ], stdinText: rendered);

      // ── Enrolled by the policy (this approver's pass, every second) ─
      Future<List<Map>> members() async => [
        for (final m
            in (await admin.request('group.members', {
                  'group': _group,
                }))['members']!
                as List)
          m as Map,
      ];
      await until(() async {
        await admin.request('group.enrollments', {'group': _group});
        return (await members()).any((m) => m['state'] == 'active');
      }, 'the pod admitted by the policy');
      final enrolled = DateTime.now();

      Future<Map> pod() async {
        final list =
            jsonDecode(
                  await kubectl([
                    '-n',
                    _namespace,
                    'get',
                    'pod',
                    '-l',
                    'app.kubernetes.io/component=sidecar-example',
                    '-o',
                    'json',
                  ]),
                )
                as Map;
        final items = list['items']! as List;
        return items.isEmpty ? const {} : items.first as Map;
      }

      var log = '';
      String podName = '';
      await until(() async {
        final p = await pod();
        podName = ((p['metadata'] as Map?)?['name'] ?? '') as String;
        if (podName.isEmpty) return false;
        log = await kubectl([
          '-n',
          _namespace,
          'logs',
          podName,
          '-c',
          'app',
        ], check: false);
        return log.contains('first-value');
      }, 'the application\'s first value');
      final lines = log.split('\n');
      final at = lines.indexWhere((l) => l.startsWith('first-value'));
      expect(lines[at + 1].trim(), 'demo-api-token', reason: log);

      // ── The times ───────────────────────────────────────────────────
      final status = (await pod())['status']! as Map;
      DateTime startedOf(String key, String name) {
        final s = ((status[key] as List?) ?? const []).cast<Map>().firstWhere(
          (c) => c['name'] == name,
        );
        return DateTime.parse(
          ((s['state'] as Map)['running'] as Map)['startedAt']! as String,
        );
      }

      final sidecarStarted = startedOf('initContainerStatuses', 'tsm');
      final appStarted = startedOf('containerStatuses', 'app');
      final firstValue = DateTime.fromMillisecondsSinceEpoch(
        int.parse(lines[at].split(' ')[1]),
      );
      String secs(Duration d) => (d.inMilliseconds / 1000).toStringAsFixed(1);
      // Container start times have a resolution of one second.
      // ignore: avoid_print
      print(
        'K-C start (seconds): applied -> sidecar started '
        '${secs(sidecarStarted.difference(applied))}; sidecar started -> '
        'enrolled (approver saw the member) '
        '${secs(enrolled.difference(sidecarStarted))}; sidecar started -> '
        'unlocked, application started '
        '${secs(appStarted.difference(sidecarStarted))}; application started '
        '-> first value ${secs(firstValue.difference(appStarted))}; applied '
        '-> first value ${secs(firstValue.difference(applied))}',
      );
      expect(
        firstValue.difference(applied),
        lessThan(const Duration(minutes: 3)),
      );

      // ── A pod gone: its member is stale after staleAfter ────────────
      final device = (await members()).singleWhere(
        (m) => m['state'] == 'active',
      )['device'];
      await kubectl([
        '-n',
        _namespace,
        'delete',
        'deployment',
        'tsm-sidecar-example',
        '--wait=true',
        '--timeout=60s',
      ]);
      await until(
        () async => (await pod()).isEmpty,
        'the pod deleted',
        every: const Duration(seconds: 2),
      );
      // Nothing yet: its audit stopped only now.
      await admin.request('reload');
      expect(
        (await members()).singleWhere((m) => m['device'] == device)['state'],
        'active',
      );
      // Past the policy's staleAfter (an hour) on the approver's clock.
      shift = const Duration(hours: 1, minutes: 5);
      await admin.request('reload');
      expect(
        (await members()).singleWhere((m) => m['device'] == device)['state'],
        'removed',
      );
    },
    skip: _image == null
        ? 'run by tom_secrets_build/tool/node_kind_check.sh (needs kind)'
        : false,
  );
}
