// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The node service (K-A, protocol.md 6.29) in a real Kubernetes
/// cluster: kind, made by tom_secrets_build's tool/node_kind_check.sh,
/// which sets the variables below and deletes the cluster afterwards. This
/// machine is the approver (`mbp`, a service of this test) of the server
/// group `kind-nodes`, whose control location and vaults are in a folder
/// the cluster's node mounts at the same path; its Kubernetes E4 policy
/// trusts kind's own service-account issuer (its key set read from the
/// cluster). The chart's DaemonSet, from the image being checked, enrolls
/// by its pod's token and becomes ready; a pod of a granted service account
/// reads a secret through `/run/tsm/client.sock` (`TSM_NODE_SERVICE=1`); a
/// pod of another service account is refused (`pod`); a grant pinned to an
/// image digest refuses the same account in another image (`image`); the
/// node service is the Secrets Store CSI driver's provider (K-B): a pod of a
/// granted service account mounts the value as a file, a pod of another is
/// refused, and the driver's rotation brings a changed value into the
/// mount; **[D]** with a registry beside the cluster
/// (TSM_NODE_KIND_REGISTRY, the node image pushed under four tags), images
/// signed by a test Sigstore (its trust root given to the chart): one
/// grant by signer serves both images its identity signed, and refuses
/// the one another identity signed and the unsigned one (`image`); the
/// DaemonSet's pod stops on SIGTERM. The CSI driver comes from
/// its chart (CSI_DRIVER_CHART_VERSION, default below). Demo data only.
///
/// Skipped unless TSM_NODE_KIND_IMAGE is set (with KUBECONFIG,
/// TSM_NODE_KIND_OTHER_IMAGE, TSM_NODE_KIND_SHARE, TSM_NODE_KIND_CHART and
/// HELM_IMAGE; TSM_NODE_KIND_REGISTRY, the registry as this machine reaches
/// it, and TSM_NODE_KIND_CLUSTER_REGISTRY, as the cluster does).
@TestOn('vm')
@Timeout(Duration(minutes: 20))
library;

import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_kdbx_store/tom_kdbx_store.dart';
import 'package:tom_secrets_client/admin.dart';
import 'package:tom_secrets_core/sigstore_testing.dart';

import 'support/oci_signatures.dart';
import 'support/setup.dart';

const _group = 'kind-nodes';
const _cluster = 'kind';
const _namespace = 'tsm';
const _apps = 'apps';
const _secret = 'team/Api/Token';
const _csiDriverChart = '1.6.2';
const _signer =
    'https://github.com/acme/web-api/.github/workflows/release.yml'
    '@refs/heads/main';
const _otherSigner = 'mailto:mallory@example.com';
const _oidcIssuer = 'https://token.actions.githubusercontent.com';

final _env = Platform.environment;
final _image = _env['TSM_NODE_KIND_IMAGE'];

void main() {
  test(
    'the DaemonSet enrolls and is ready; a granted pod reads a secret, '
    'another account and another image are refused; it stops on SIGTERM',
    () async {
      final image = _image!;
      final otherImage = _env['TSM_NODE_KIND_OTHER_IMAGE']!;
      final share = Directory(_env['TSM_NODE_KIND_SHARE']!);
      final chart = _env['TSM_NODE_KIND_CHART']!;
      final helmImage = _env['HELM_IMAGE'] ?? 'alpine/helm:3.16.4';
      final work = share.createTempSync('work');
      final registry = _env['TSM_NODE_KIND_REGISTRY'];
      final clusterRegistry = _env['TSM_NODE_KIND_CLUSTER_REGISTRY'];
      final sigstore = TomSecretsSigstoreFixture.create('kind');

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

      Future<void> apply(String yaml) =>
          kubectl(['apply', '-f', '-'], stdinText: yaml);

      Future<void> until(
        Future<bool> Function() done,
        String what, {
        Duration within = const Duration(minutes: 4),
      }) async {
        final end = DateTime.now().add(within);
        while (DateTime.now().isBefore(end)) {
          if (await done()) return;
          await Future<void>.delayed(const Duration(seconds: 2));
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
      );
      final admin = await TomSecretsAdminClient.connect(
        demo.runtime(TomSecretsTransport.unix),
        demo.adminKey,
      );
      addTearDown(admin.close);
      await admin.unlock(primaryPassword);

      // kind's service-account issuer and its key set.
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
        // A writable group: an enrolling node writes its request into the
        // control location, which the node mounts (no relay needed here).
        'readOnly': false,
        'control': 'file:${control.path}',
      });
      final node = 'tsm-tom-secrets-server-node';
      await admin.request('group.policy.set', {
        'group': _group,
        'policy': {
          'rules': [
            {
              'platform': 'kubernetes',
              'match': {
                'issuer': issuer,
                'namespace': _namespace,
                'serviceAccount': node,
              },
              'jwks': jwks,
            },
          ],
          'maxMembers': 4,
        },
      });
      final bundle = (await admin.request('group.bundle', {
        'group': _group,
      }))['bundle'];
      final bundleFile = File('${work.path}/bundle.json')
        ..writeAsStringSync(jsonEncode(bundle));

      // ── The Secrets Store CSI driver (K-B) ──────────────────────────
      // Its chart as the user installs it: the pods' tokens for the
      // provider's audience, rotation every few seconds.
      final driver = await run('docker', [
        'run',
        '--rm',
        helmImage,
        'template',
        'csi',
        'secrets-store-csi-driver',
        '--repo',
        'https://kubernetes-sigs.github.io/secrets-store-csi-driver/charts',
        '--version',
        _env['CSI_DRIVER_CHART_VERSION'] ?? _csiDriverChart,
        '--namespace',
        'kube-system',
        '--include-crds',
        '--no-hooks',
        '--set',
        'tokenRequests[0].audience=tsm-csi',
        '--set',
        'enableSecretRotation=true',
        '--set',
        'rotationPollInterval=5s',
      ]);
      await kubectl([
        '-n',
        'kube-system',
        'apply',
        '-f',
        '-',
      ], stdinText: driver);

      // ── The chart ───────────────────────────────────────────────────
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
      final repository = image.substring(0, image.lastIndexOf(':'));
      final tag = image.substring(image.lastIndexOf(':') + 1);
      File('${work.path}/values.yaml').writeAsStringSync('''
server: {enabled: false}
nodeService:
  enabled: true
  cluster: $_cluster
  group: $_group
  image: {repository: $repository, tag: "$tag", pullPolicy: Never}
  bundle: {existingSecret: tsm-node-bundle}
  kubelet: {insecureTls: true}
  csi: {enabled: true}
  extraVolumes:
    - name: share
      hostPath: {path: "${share.path}", type: Directory}
  extraVolumeMounts:
    - {name: share, mountPath: "${share.path}"}
${registry == null ? '' : '''  sigstore:
    trustRoot: ${jsonEncode(jsonEncode(sigstore.trustedRootJson()))}
    insecureRegistries: ["$clusterRegistry"]
    registryPorts: [${clusterRegistry!.split(':').last}]
'''}''');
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

      // ── Enrolled by the policy, then ready ──────────────────────────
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
      }, 'the node admitted by the policy');
      final pod = (await kubectl([
        '-n',
        _namespace,
        'get',
        'pod',
        '-l',
        'app.kubernetes.io/component=node-service',
        '-o',
        'jsonpath={.items[0].metadata.name}',
      ])).trim();

      // Grants for the group: the reader's account, and an account pinned
      // to the image's digest (read from a pod running it).
      Future<void> allow(String subject) => admin.request('grants.add', {
        'grant': {
          'host': 'group:$_group',
          'subject': subject,
          'secret': _secret,
          'decision': 'allow',
        },
      });
      await allow('k8s $_cluster/$_apps/reader');

      // The node takes its key file and the grants at its next fetch.
      Future<void> reload() => kubectl([
        '-n',
        _namespace,
        'exec',
        pod,
        '--',
        'tsm',
        'reload',
      ], check: false);
      await reload();
      await kubectl([
        '-n',
        _namespace,
        'rollout',
        'status',
        'daemonset/$node',
        '--timeout=240s',
      ]);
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
      expect(status['locked'], isFalse, reason: '$status');

      // ── Pods that ask ───────────────────────────────────────────────
      for (final sa in ['reader', 'stranger', 'pinned']) {
        await kubectl(['-n', _apps, 'create', 'serviceaccount', sa]);
      }
      var asked = 0;
      Future<({String phase, String log, String imageId})> ask(
        String sa,
        String withImage, {
        String pull = 'Never',
      }) async {
        final name = '$sa-${++asked}';
        await apply('''
apiVersion: v1
kind: Pod
metadata: {name: $name, namespace: $_apps}
spec:
  serviceAccountName: $sa
  restartPolicy: Never
  containers:
    - name: ask
      image: $withImage
      imagePullPolicy: $pull
      command: [tsm, get, "$_secret", --no-wait]
      env:
        - {name: TSM_NODE_SERVICE, value: "1"}
        - {name: TSM_RUNTIME_DIR, value: /run/tsm}
        - {name: TSM_CONFIG_DIR, value: /tmp/tsm}
      securityContext: {readOnlyRootFilesystem: true}
      volumeMounts:
        - {name: tsm, mountPath: /run/tsm, readOnly: true}
        - {name: tmp, mountPath: /tmp}
  volumes:
    - name: tsm
      hostPath: {path: /run/tsm, type: Directory}
    - name: tmp
      emptyDir: {}
''');
        var phase = '';
        await until(() async {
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
        }, 'the pod $name to finish');
        final log = await kubectl(['-n', _apps, 'logs', name], check: false);
        final imageId = (await kubectl([
          '-n',
          _apps,
          'get',
          'pod',
          name,
          '-o',
          'jsonpath={.status.containerStatuses[0].imageID}',
        ])).trim();
        return (phase: phase, log: log, imageId: imageId);
      }

      final read = await ask('reader', image);
      expect(read.phase, 'Succeeded', reason: read.log);
      expect(read.log.trim(), 'demo-api-token');

      final stranger = await ask('stranger', image);
      expect(stranger.phase, 'Failed', reason: stranger.log);
      expect(stranger.log, contains('pod'), reason: stranger.log);
      expect(stranger.log, isNot(contains('demo-api-token')));

      // The image's digest as the kubelet reports it pins the grant.
      final digest = RegExp(
        r'sha256:[0-9a-f]{64}',
      ).firstMatch(read.imageId)!.group(0)!;
      await allow('k8s $_cluster/$_apps/pinned image $digest');
      await reload();
      final pinned = await ask('pinned', image);
      expect(pinned.phase, 'Succeeded', reason: pinned.log);
      expect(pinned.log.trim(), 'demo-api-token');
      final changed = await ask('pinned', otherImage);
      expect(changed.phase, 'Failed', reason: changed.log);
      expect(changed.log, contains('image'), reason: changed.log);
      expect(changed.log, isNot(contains('demo-api-token')));

      // ── [D] Grants by image signature ───────────────────────────────
      // The node image under four tags of the registry: a and b signed by
      // the granted identity, c by another, d not at all.
      if (registry != null) {
        final client = http.Client();
        addTearDown(client.close);
        final oci = TomSecretsTestRegistry(
          Uri.parse('http://$registry'),
          client,
        );
        final digests = {
          for (final tag in ['a', 'b', 'c', 'd'])
            tag: await oci.digest('tsm-node', tag),
        };
        expect(digests.values.toSet(), hasLength(4));
        for (final (tag, identity) in [
          ('a', _signer),
          ('b', _signer),
          ('c', _otherSigner),
        ]) {
          await oci.pushSignature(
            'tsm-node',
            digests[tag]!,
            sigstore.sign(
              digest: digests[tag]!,
              identity: identity,
              issuer: _oidcIssuer,
              reference: '$clusterRegistry/tsm-node',
            ),
          );
        }
        await kubectl(['-n', _apps, 'create', 'serviceaccount', 'signed']);
        await allow('k8s $_cluster/$_apps/signed signer $_signer|$_oidcIssuer');
        await reload();
        for (final tag in ['a', 'b']) {
          final served = await ask(
            'signed',
            '$clusterRegistry/tsm-node:$tag',
            pull: 'IfNotPresent',
          );
          expect(served.phase, 'Succeeded', reason: '$tag: ${served.log}');
          expect(served.log.trim(), 'demo-api-token');
          expect(served.imageId, contains(digests[tag]!));
        }
        for (final tag in ['c', 'd']) {
          final refused = await ask(
            'signed',
            '$clusterRegistry/tsm-node:$tag',
            pull: 'IfNotPresent',
          );
          expect(refused.phase, 'Failed', reason: '$tag: ${refused.log}');
          expect(refused.log, contains('image'), reason: refused.log);
          expect(refused.log, isNot(contains('demo-api-token')));
        }
      }

      // ── K-B: the CSI provider ───────────────────────────────────────
      await kubectl([
        '-n',
        'kube-system',
        'wait',
        '--for=condition=ready',
        'pod',
        '-l',
        'app=secrets-store-csi-driver',
        '--timeout=300s',
      ]);
      for (final sa in ['mounter', 'outsider']) {
        await kubectl(['-n', _apps, 'create', 'serviceaccount', sa]);
      }
      await allow('k8s $_cluster/$_apps/mounter');
      await reload();
      await apply('''
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata: {name: tsm-demo, namespace: $_apps}
spec:
  provider: tsm
  parameters:
    objects: |
      - {ref: "$_secret", path: api-token, mode: "0400"}
''');
      Future<void> mountPod(String name, String sa) => apply('''
apiVersion: v1
kind: Pod
metadata: {name: $name, namespace: $_apps}
spec:
  serviceAccountName: $sa
  containers:
    - name: app
      image: $image
      imagePullPolicy: Never
      command: [sleep, infinity]
      volumeMounts:
        - {name: secrets, mountPath: /mnt/tsm, readOnly: true}
  volumes:
    - name: secrets
      csi:
        driver: secrets-store.csi.k8s.io
        readOnly: true
        volumeAttributes: {secretProviderClass: tsm-demo}
''');
      Future<String> mounted(String file) async => (await kubectl([
        '-n',
        _apps,
        'exec',
        'mounter',
        '--',
        'cat',
        '/mnt/tsm/$file',
      ], check: false)).trim();

      await mountPod('mounter', 'mounter');
      await until(
        () async => await mounted('api-token') == 'demo-api-token',
        'the granted pod to mount its value',
      );
      final mode = await kubectl([
        '-n',
        _apps,
        'exec',
        'mounter',
        '--',
        'stat',
        '-L',
        '-c',
        '%a',
        '/mnt/tsm/api-token',
      ]);
      expect(mode.trim(), '400');

      await mountPod('outsider', 'outsider');
      var events = '';
      await until(() async {
        events = await kubectl([
          '-n',
          _apps,
          'get',
          'events',
          '--field-selector',
          'involvedObject.name=outsider',
          '-o',
          'jsonpath={.items[*].message}',
        ]);
        return events.contains('PermissionDenied');
      }, 'the other account\'s mount refused');
      expect(events, contains('pod'), reason: events);
      expect(
        (await kubectl([
          '-n',
          _apps,
          'get',
          'pod',
          'outsider',
          '-o',
          'jsonpath={.status.phase}',
        ])).trim(),
        'Pending',
      );

      // Rotation: the value changed in the vault reaches the mount at the
      // driver's next rotation, the pod left running.
      final held = await admin.request('vaultFile', {'store': 'team'});
      final team = await KdbxFormat().read(
        base64.decode(held['bytes']! as String),
        Credentials(ProtectedValue.fromString(teamPassword)),
      );
      final api = team.body.rootGroup.groups.firstWhere(
        (g) => g.name.get() == 'Api',
      );
      api.entries
          .firstWhere(
            (e) => e.getString(KdbxKeyCommon.TITLE)?.getText() == 'Token',
          )
          .setString(
            KdbxKeyCommon.PASSWORD,
            ProtectedValue.fromString('demo-api-token-rotated'),
          );
      await admin.request('save', {
        'store': 'team',
        'bytes': base64.encode(await team.save()),
        'baseRevision': held['revision'],
      });
      await reload();
      await until(
        () async => await mounted('api-token') == 'demo-api-token-rotated',
        'the rotated value in the mount',
        within: const Duration(minutes: 3),
      );

      // ── SIGTERM stops the service ───────────────────────────────────
      // Within the grace period (the entrypoint stops the service and
      // ends); the replacement pod starts from the state on the node,
      // without enrolling again.
      final stopping = DateTime.now();
      await kubectl([
        '-n',
        _namespace,
        'delete',
        'pod',
        pod,
        '--wait=true',
        '--timeout=60s',
      ]);
      expect(
        DateTime.now().difference(stopping),
        lessThan(const Duration(seconds: 25)),
        reason: 'stopped before the kubelet had to kill it',
      );
      await kubectl([
        '-n',
        _namespace,
        'rollout',
        'status',
        'daemonset/$node',
        '--timeout=240s',
      ]);
      expect(
        (await members()).where((m) => m['state'] == 'active'),
        hasLength(1),
      );
      final again = await ask('reader', image);
      expect(again.log.trim(), 'demo-api-token-rotated', reason: again.log);
    },
    skip: _image == null
        ? 'run by tom_secrets_build/tool/node_kind_check.sh (needs kind)'
        : false,
  );
}
