// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Sync into Kubernetes Secrets (K-D, protocol.md 6.29) in a real
/// cluster: kind, made by tom_secrets_build's tool/node_kind_check.sh after
/// the node service's and the sidecar's tests (the same variables). This
/// machine is the approver of the server group `kind-sync`; the chart's
/// sync controller (`sync.enabled`) enrolls by its own token and runs `tsm
/// sync --to kubernetes`. The team vault's token asks to be synced; being a
/// production secret it is refused until the approvers' exception (a grant
/// `k8s-sync kind/apps-sync` with an expiry), then written as a labelled,
/// annotated Secret, updated when the value changes, removed when the entry
/// stops asking. Demo data only.
///
/// Skipped unless TSM_NODE_KIND_IMAGE is set.
@TestOn('vm')
@Timeout(Duration(minutes: 20))
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_kdbx_store/tom_kdbx_store.dart';
import 'package:tom_secrets_client/admin.dart';

import 'support/setup.dart';

const _group = 'kind-sync';
const _cluster = 'kind';
const _namespace = 'tsm-sync';
const _target = 'apps-sync';
const _account = 'tsm-sync';

final _env = Platform.environment;
final _image = _env['TSM_NODE_KIND_IMAGE'];

void main() {
  test(
    'a production secret is refused until the exception, then written as '
    'a labelled Secret, updated and removed',
    () async {
      final image = _image!;
      final shared = Directory(_env['TSM_NODE_KIND_SHARE']!);
      final chart = _env['TSM_NODE_KIND_CHART']!;
      final helmImage = _env['HELM_IMAGE'] ?? 'alpine/helm:3.16.4';
      final share = shared.createTempSync('sync');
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

      // The team vault's token: [fields] set (null: removed).
      Future<void> editToken(Map<String, String?> fields) async {
        final held = await admin.request('vaultFile', {'store': 'team'});
        final team = await KdbxFormat().read(
          base64.decode(held['bytes']! as String),
          Credentials(ProtectedValue.fromString(teamPassword)),
        );
        final entry = team.body.rootGroup.groups
            .firstWhere((g) => g.name.get() == 'Api')
            .entries
            .single;
        for (final MapEntry(key: name, value: value) in fields.entries) {
          final key = name == 'Password'
              ? KdbxKeyCommon.PASSWORD
              : KdbxKey(name);
          if (value == null) {
            entry.removeString(key);
          } else {
            entry.setString(
              key,
              name == 'Password'
                  ? ProtectedValue.fromString(value)
                  : PlainValue(value),
            );
          }
        }
        await admin.request('save', {
          'store': 'team',
          'bytes': base64.encode(await team.save()),
          'baseRevision': held['revision'],
        });
      }

      await editToken({'tsm.sync.kubernetes': '$_target/api-token'});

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
                'serviceAccount': _account,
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

      // ── The chart's sync controller ─────────────────────────────────
      await kubectl(['create', 'namespace', _namespace]);
      await kubectl(['create', 'namespace', _target]);
      await kubectl([
        '-n',
        _namespace,
        'create',
        'secret',
        'generic',
        'tsm-sync-bundle',
        '--from-file=bundle.json=${bundleFile.path}',
      ]);
      final repository = image.substring(0, image.lastIndexOf(':'));
      final tag = image.substring(image.lastIndexOf(':') + 1);
      File('${work.path}/values.yaml').writeAsStringSync('''
server: {enabled: false}
sync:
  enabled: true
  image: {repository: $repository, tag: "$tag", pullPolicy: Never}
  cluster: $_cluster
  group: $_group
  bundle: {existingSecret: tsm-sync-bundle}
  namespaces: [$_target]
  interval: 5
  serviceAccountName: $_account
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
        'tsy',
        '/chart',
        '--namespace',
        _namespace,
        '-f',
        '/work/values.yaml',
      ]);
      // Its objects name their namespaces (the Roles are in the target's).
      await kubectl(['apply', '-f', '-'], stdinText: rendered);
      const deployment = 'deployment/tsy-tom-secrets-server-sync';

      await until(() async {
        await admin.request('group.enrollments', {'group': _group});
        return ((await admin.request('group.members', {
                  'group': _group,
                }))['members']!
                as List)
            .any((m) => (m as Map)['state'] == 'active');
      }, 'the sync controller admitted by the policy');
      await kubectl([
        '-n',
        _namespace,
        'rollout',
        'status',
        deployment,
        '--timeout=240s',
      ]);

      Future<String> logs() =>
          kubectl(['-n', _namespace, 'logs', deployment], check: false);
      Future<Map?> secret() async {
        final out = await kubectl([
          '-n',
          _target,
          'get',
          'secret',
          'api-token',
          '-o',
          'json',
          '--ignore-not-found',
        ]);
        return out.trim().isEmpty ? null : jsonDecode(out) as Map;
      }

      Future<void> reload() => kubectl([
        '-n',
        _namespace,
        'exec',
        deployment,
        '--',
        'tsm',
        'reload',
      ], check: false);

      // ── Refused: a production secret without the exception ──────────
      await until(
        () async =>
            (await logs()).contains('refused team/Api/Token (production)'),
        'the production secret refused',
      );
      expect(await secret(), isNull);

      // ── The approvers' exception: written, labelled, annotated ──────
      await admin.request('grants.add', {
        'grant': {
          'host': 'group:$_group',
          'subject': 'k8s-sync $_cluster/$_target',
          'secret': 'team/Api/Token',
          'decision': 'allow',
          'expires': DateTime.now()
              .toUtc()
              .add(const Duration(days: 7))
              .toIso8601String(),
        },
      });
      await reload();
      Map? written;
      await until(() async {
        written = await secret();
        return written != null;
      }, 'the Secret written under the exception');
      final meta = written!['metadata']! as Map;
      expect(
        (meta['labels']! as Map)['app.kubernetes.io/managed-by'],
        'tom-secrets-manager',
      );
      final annotations = meta['annotations']! as Map;
      expect(annotations['tom-secrets-manager/reference'], 'team/Api/Token');
      final version = annotations['tom-secrets-manager/version'] as String;
      String value(Map s) =>
          utf8.decode(base64.decode((s['data']! as Map)['value']! as String));
      expect(value(written!), 'demo-api-token');

      // ── Updated with the value ──────────────────────────────────────
      await editToken({'Password': 'demo-api-token-new'});
      await reload();
      await until(() async {
        final s = await secret();
        return s != null && value(s) == 'demo-api-token-new';
      }, 'the Secret updated');
      expect(
        (((await secret())!['metadata']! as Map)['annotations']!
            as Map)['tom-secrets-manager/version'],
        isNot(version),
      );

      // ── Removed when the entry stops asking ─────────────────────────
      await editToken({'tsm.sync.kubernetes': null});
      await reload();
      await until(() async => await secret() == null, 'the Secret removed');

      final records =
          (await admin.request('audit.query', {
                'from': DateTime.utc(2000).toIso8601String(),
                'to': DateTime.utc(2100).toIso8601String(),
              }))['records']!
              as List;
      expect(jsonEncode(records), isNot(contains('demo-api-token')));
    },
    skip: _image == null
        ? 'run by tom_secrets_build/tool/node_kind_check.sh (needs kind)'
        : false,
  );
}
