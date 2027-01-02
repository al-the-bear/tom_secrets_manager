// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The Docker host's service (D-A, protocol.md 6.34) on a real
/// Docker host: a Docker-in-Docker container (`docker:<n>-dind`) is the
/// test host, made by tom_secrets_build's stage :docker-host, which sets the
/// variables below and removes it afterwards. This machine is the approver
/// (`mbp`, a service of this test) of the server group `docker-hosts`, whose
/// control location and vaults are in a folder the test host mounts at the
/// same path. The node image being checked runs on the test host as a
/// Compose service (the host's PID namespace and cgroups, the Engine's
/// socket, a state volume) and enrolls with a single-use token (E3), its
/// request answered by the approver once. A Tom
/// server, built here over `tom_secrets_provider` from pub.dev, resolves a
/// `secret:local:` reference through the host's socket
/// (`TSM_NODE_SERVICE=1`) as the Compose service `shop/api`, under a grant
/// pinned to its image; the same server as `shop/worker` is refused
/// (`container`). The test host is restarted as a whole: the host's service
/// starts and unlocks unattended, the server's container is started again
/// by its restart policy and resolves the reference again, nothing typed.
/// The same service with another image is refused (`image`). Demo data
/// only.
///
/// Skipped unless TSM_DOCKER_HOST_IMAGE (the node image) and
/// TSM_DOCKER_HOST_SHARE (a folder the Docker engine can mount) are set;
/// TSM_DOCKER_HOST_DIND names the Docker-in-Docker image.
@TestOn('vm')
@Timeout(Duration(minutes: 20))
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_core_storage/settings.dart' show TomInMemorySecretStore;
import 'package:tom_secrets_client/admin.dart';

import 'support/setup.dart';

const _group = 'docker-hosts';
const _host = 'testhost';
const _secret = 'team/Api/Token';

final _env = Platform.environment;
final _image = _env['TSM_DOCKER_HOST_IMAGE'];

/// The Tom server the Compose project runs: it registers the Tom Secrets
/// Manager as the `local` secrets provider, resolves its configuration's
/// `secret:local:` reference and says what happened, trying again while
/// the host's service is not there yet (a restart of the host); then it
/// runs on, as a server does.
const _serverSource = r'''
import 'dart:async';
import 'dart:io';

import 'package:tom_core_secrets/tom_core_secrets.dart';
import 'package:tom_secrets_provider/tom_secrets_provider.dart';

Future<void> main() async {
  TomSecrets.register(TomLocalSecretsProvider(clientName: 'shop-server'));
  const reference = 'secret:local:team/Api/Token';
  final deadline = DateTime.now().add(const Duration(minutes: 3));
  while (true) {
    try {
      await TomSecrets.load({'apiToken': reference});
      final value = TomSecrets.current(reference);
      stdout.writeln('resolved ${value.length} characters');
      break;
    } on Object catch (e) {
      final text = '$e';
      final refused = RegExp(r'denied \((\w+)\)').firstMatch(text);
      if (refused != null) {
        stdout.writeln('refused ${refused.group(1)}');
        break;
      }
      if (DateTime.now().isAfter(deadline)) {
        stdout.writeln('failed $text');
        exit(1);
      }
      await Future<void>.delayed(const Duration(seconds: 2));
    }
  }
  await ProcessSignal.sigterm.watch().first;
}
''';

const _serverPubspec = '''
name: shop_server
publish_to: none
environment:
  sdk: ^3.10.0
dependencies:
  tom_core_secrets: ^1.0.0
  tom_secrets_provider: ^0.5.2
''';

const _serverDockerfile = '''
FROM dart:3.14 AS build
RUN apt-get update && apt-get install -y --no-install-recommends clang
WORKDIR /app
COPY pubspec.yaml ./
RUN dart pub get
COPY bin/ bin/
RUN dart build cli -t bin/server.dart -o /out
FROM debian:bookworm-slim
ARG VARIANT=a
LABEL net.kyaw.tsm.test-variant=\$VARIANT
COPY --from=build /out/bundle/ /app/
USER 65532
ENTRYPOINT ["/app/bin/server"]
''';

void main() {
  test(
    'a Tom server in a Compose project resolves secret:local: through the '
    'host\'s service after an unattended restart of host and container; '
    'another service and another image are refused',
    () async {
      final image = _image!;
      final share = Directory(_env['TSM_DOCKER_HOST_SHARE']!);
      final dindImage = _env['TSM_DOCKER_HOST_DIND'] ?? 'docker:29-dind';
      final work = share.createTempSync('work');
      final dind = 'tsm-docker-host-$pid';

      Future<String> run(
        String executable,
        List<String> args, {
        bool check = true,
      }) async {
        final p = await Process.run(executable, args);
        if (check && p.exitCode != 0) {
          fail(
            '$executable ${args.join(' ')} exited ${p.exitCode}:\n'
            '${p.stdout}\n${p.stderr}',
          );
        }
        return '${p.stdout}${check ? '' : p.stderr}';
      }

      Future<String> onHost(List<String> args, {bool check = true}) =>
          run('docker', ['exec', dind, ...args], check: check);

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

      Future<void> hostReady() => until(
        () async => (await onHost([
          'docker',
          'info',
        ], check: false)).contains('Server Version'),
        'the test host\'s Docker Engine',
        within: const Duration(minutes: 2),
      );

      // ── The test host ────────────────────────────────────────────────
      await run('docker', ['rm', '-f', dind], check: false);
      await run('docker', [
        'run',
        '-d',
        '--privileged',
        '--name',
        dind,
        '-e',
        'DOCKER_TLS_CERTDIR=',
        '-v',
        '${share.path}:${share.path}',
        dindImage,
      ]);
      addTearDown(() async {
        if (_env['TSM_DOCKER_HOST_KEEP'] == '1') return;
        await run('docker', ['rm', '-f', '-v', dind], check: false);
      });
      await hostReady();

      // The images: the node image being checked, and the Tom server in
      // two variants with different image ids.
      Future<void> load(String tag) async {
        final archive =
            '${work.path}/${tag.replaceAll(RegExp('[/:]'), '_')}.tar';
        await run('docker', ['save', '-o', archive, tag]);
        await onHost(['docker', 'load', '-i', archive]);
        File(archive).deleteSync();
      }

      final app = Directory('${work.path}/app')..createSync();
      Directory('${app.path}/bin').createSync();
      File('${app.path}/bin/server.dart').writeAsStringSync(_serverSource);
      File('${app.path}/pubspec.yaml').writeAsStringSync(_serverPubspec);
      File('${app.path}/Dockerfile').writeAsStringSync(_serverDockerfile);
      final tagA = 'tsm-docker-host-app-$pid:a';
      final tagB = 'tsm-docker-host-app-$pid:b';
      for (final (tag, variant) in [(tagA, 'a'), (tagB, 'b')]) {
        await run('docker', [
          'build',
          '-q',
          '--build-arg',
          'VARIANT=$variant',
          '-t',
          tag,
          app.path,
        ]);
      }
      addTearDown(() => run('docker', ['rmi', tagA, tagB], check: false));
      for (final tag in [image, tagA, tagB]) {
        await load(tag);
      }
      Future<String> imageId(String tag) async => (await onHost([
        'docker',
        'image',
        'inspect',
        '--format',
        '{{.Id}}',
        tag,
      ])).trim();
      final idA = await imageId(tagA);
      final idB = await imageId(tagB);
      expect(idA, isNot(idB));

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

      final control = Directory('${share.path}/control')..createSync();
      await admin.request('group.create', {
        'group': _group,
        'vaults': ['team'],
        // A writable group: the host's enrollment request goes into the
        // control location, which the test host mounts.
        'readOnly': false,
        'control': 'file:${control.path}',
      });
      final bundle = (await admin.request('group.bundle', {
        'group': _group,
      }))['bundle'];
      File('${work.path}/bundle.json').writeAsStringSync(jsonEncode(bundle));
      final token =
          (await admin.request('group.token.create', {
                'group': _group,
              }))['token']!
              as String;
      File('${work.path}/enroll-token').writeAsStringSync(token);

      // ── The host's service ──────────────────────────────────────────
      File('${work.path}/host.yaml').writeAsStringSync('''
services:
  tsm:
    image: $image
    restart: unless-stopped
    pid: host
    cgroup: host
    cap_drop: [ALL]
    cap_add: [SYS_PTRACE, DAC_READ_SEARCH, CHOWN, FOWNER]
    environment:
      TSM_DOCKER_HOST: $_host
      TSM_ENROLL_TOKEN_FILE: ${work.path}/enroll-token
      TSM_ENROLL_BUNDLE_FILE: ${work.path}/bundle.json
    volumes:
      - tsm-state:/var/lib/tsm
      - /run/tsm:/run/tsm
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - ${share.path}:${share.path}
volumes:
  tsm-state: {}
''');
      Future<String> compose(
        String project,
        String file,
        List<String> args, {
        bool check = true,
      }) => onHost([
        'docker',
        'compose',
        '-p',
        project,
        '-f',
        '${work.path}/$file',
        ...args,
      ], check: check);
      await compose('tsmhost', 'host.yaml', ['up', '-d']);

      Future<List<Map>> members() async => [
        for (final m
            in (await admin.request('group.members', {
                  'group': _group,
                }))['members']!
                as List)
          m as Map,
      ];
      // The approver admits the host's request once, as it is set up
      // (`tsm groups answer`); it needs nobody afterwards.
      await until(() async {
        final waiting =
            (await admin.request('group.enrollments', {
                  'group': _group,
                }))['requests']!
                as List;
        for (final r in waiting.cast<Map>()) {
          if (r['proof'] == 'token') {
            await admin.request('group.enroll.answer', {
              'group': _group,
              'request': r['id'],
              'decision': 'approve',
            });
          }
        }
        return (await members()).any((m) => m['state'] == 'active');
      }, 'the host admitted with its token');

      // The grant: the Compose service shop/api, pinned to image A.
      await admin.request('grants.add', {
        'grant': {
          'host': 'group:$_group',
          'subject': 'docker $_host/shop/api image $idA',
          'secret': _secret,
          'decision': 'allow',
        },
      });
      Future<Map> status() async {
        final out = await compose('tsmhost', 'host.yaml', [
          'exec',
          '-T',
          'tsm',
          'tsm',
          'status',
          '--json',
        ], check: false);
        try {
          return jsonDecode(out) as Map;
        } on FormatException {
          return const {};
        }
      }

      await until(() async {
        await compose('tsmhost', 'host.yaml', [
          'exec',
          '-T',
          'tsm',
          'tsm',
          'reload',
        ], check: false);
        return (await status())['locked'] == false;
      }, 'the host\'s service unlocked with its key file');

      // ── The Compose project ─────────────────────────────────────────
      String appCompose(String apiImage) =>
          '''
services:
  api:
    image: $apiImage
    restart: unless-stopped
    environment:
      TSM_NODE_SERVICE: "1"
      TSM_RUNTIME_DIR: /run/tsm
    volumes:
      - /run/tsm:/run/tsm:ro
  worker:
    image: $tagA
    restart: unless-stopped
    environment:
      TSM_NODE_SERVICE: "1"
      TSM_RUNTIME_DIR: /run/tsm
    volumes:
      - /run/tsm:/run/tsm:ro
''';
      File('${work.path}/app.yaml').writeAsStringSync(appCompose(tagA));
      Future<String> logs(String service) =>
          onHost(['docker', 'logs', 'shop-$service-1'], check: false);
      Future<int> count(String service, String line) async =>
          '\n${await logs(service)}'.split('\n$line').length - 1;

      await compose('shop', 'app.yaml', ['up', '-d']);
      await until(
        () async => await count('api', 'resolved 14 characters') == 1,
        'shop/api resolves its secret',
      );
      await until(
        () async => await count('worker', 'refused container') == 1,
        'shop/worker refused',
      );
      expect(await logs('api'), isNot(contains('demo-api-token')));

      // ── The host restarted as a whole ───────────────────────────────
      await run('docker', ['restart', dind]);
      await hostReady();
      await until(
        () async => await count('api', 'resolved 14 characters') == 2,
        'shop/api resolves its secret again after the restart',
      );
      expect(
        (await status())['locked'],
        isFalse,
        reason: 'unlocked unattended',
      );

      // ── Another image of the same service ───────────────────────────
      File('${work.path}/app.yaml').writeAsStringSync(appCompose(tagB));
      await compose('shop', 'app.yaml', ['up', '-d']);
      await until(
        () async => await count('api', 'refused image') == 1,
        'shop/api with another image refused',
      );

      // The host's own audit: served as shop/api before and after the
      // restart, then refused for the other image.
      final audit = jsonDecode(
        await compose('tsmhost', 'host.yaml', [
          'exec',
          '-T',
          'tsm',
          'tsm',
          'audit',
          '--json',
        ]),
      ) as List;
      final decided = [
        for (final r in audit.cast<Map>())
          if ((r['identity'] as Map)['container'] case final Map c)
            '${r['outcome']} ${c['project']}/${c['service']} '
                '${c['imageDigest'] == idA ? 'A' : 'B'}',
      ];
      expect(
        decided.where((d) => d.contains('shop/api')).toList(),
        [
          'allowed shop/api A',
          'allowed shop/api A',
          'denied:image shop/api B',
        ],
        reason: '$decided',
      );
      // The worker is refused when it connects; a request it makes after
      // the restart, before the grants are read, is refused and audited.
      expect(
        decided.where((d) => d.contains('shop/worker')),
        everyElement('denied:container shop/worker A'),
        reason: '$decided',
      );
    },
    skip: _image == null
        ? 'needs TSM_DOCKER_HOST_IMAGE and TSM_DOCKER_HOST_SHARE '
              '(tom_secrets_build :docker-host)'
        : false,
  );
}
