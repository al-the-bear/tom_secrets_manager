// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A service on a Docker host (D-A, protocol.md 6.34, 7.1, 7.3):
/// the Docker container a process runs in from its cgroup, named through a
/// recorded Docker Engine answer; `docker` grant subjects; a container whose
/// Compose service no grant names refused (`container`), a changed image
/// refused (`image`), another service refused, the prompt naming the
/// container; the containers' own endpoint. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:io';

import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

final _id = '4c' * 32;
final _other = '5d' * 32;
final _imageA = 'sha256:${'a1' * 32}';
final _imageB = 'sha256:${'b2' * 32}';
const _hashA =
    'c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3';

/// A recorded Docker Engine: container id → inspection.
final class _RecordedEngine implements TomSecretsDockerEngineSource {
  _RecordedEngine(this.containers);

  final Map<String, Map<String, Object?>> containers;
  int reads = 0;

  @override
  Future<Map<String, Object?>?> inspect(String containerId) async {
    reads++;
    return containers[containerId];
  }
}

Map<String, Object?> _inspection({
  String project = 'shop',
  String? service = 'api',
  String? image,
}) => {
  'Id': _id,
  'Name': '/shop-api-1',
  'Image': image ?? _imageA,
  'Config': {
    'Image': 'shop-api:1.4',
    'Labels': {
      'com.docker.compose.project': project,
      'com.docker.compose.service': ?service,
      'com.docker.compose.container-number': '1',
    },
  },
};

Map<String, Object?> _container({String service = 'api', String? image}) => {
  'host': 'bigbeast',
  'project': 'shop',
  'service': service,
  'containerId': _id,
  'name': 'shop-api-1',
  'image': 'shop-api:1.4',
  'imageDigest': image ?? _imageA,
};

/// This process measured as running in the container [container] (null:
/// in none).
final class _InContainer implements TomSecretsPeerMeasurer {
  _InContainer(this.container);

  Map<String, Object?>? container;
  final TomSecretsPeerMeasurer inner = TomSecretsSystemPeerMeasurer();

  @override
  Future<TomSecretsPeerMeasurement> measure(Socket socket) async {
    final m = await inner.measure(socket);
    if (m is! TomSecretsPeerMeasured) return m;
    return TomSecretsPeerMeasured(
      TomSecretsIdentity.fromJson({
        ...m.identity.toJson(),
        'container': ?container,
      }),
      binding: m.binding,
    );
  }
}

/// What a host's root-owned endpoint looks like to a client.
final class _RootEndpoint implements TomSecretsClientInspector {
  @override
  bool exists(String path) => File(path).parent.existsSync();

  @override
  TomSecretsFileFacts? lstat(String path) => (
    owner: 0,
    mode: path.endsWith('.sock') ? 0x1B6 : 0x1ED,
    type: path.endsWith('.sock') ? 'socket' : 'directory',
  );

  @override
  Object? ownUser() => 1000;

  @override
  Object? peerUser(Socket socket) => 0;
}

void main() {
  group('the container from the cgroup', () {
    test('the systemd driver, cgroupfs, cgroup v1', () {
      expect(
        tomSecretsDockerContainerOfCgroup(
          '0::/system.slice/docker-$_id.scope\n',
        ),
        _id,
      );
      expect(tomSecretsDockerContainerOfCgroup('0::/docker/$_id\n'), _id);
      expect(
        tomSecretsDockerContainerOfCgroup(
          '12:pids:/docker/$_id\n11:memory:/docker/$_id\n0::/\n',
        ),
        _id,
      );
    });

    test('a Docker host in a container: the innermost container', () {
      expect(
        tomSecretsDockerContainerOfCgroup('0::/docker/$_other/docker/$_id\n'),
        _id,
      );
    });

    test('a host process, a pod, a bare id elsewhere: none', () {
      expect(
        tomSecretsDockerContainerOfCgroup('0::/system.slice/sshd.service\n'),
        isNull,
      );
      expect(
        tomSecretsDockerContainerOfCgroup(
          '0::/kubepods.slice/kubepods-pod6f2a1c1e_4b0a_4f3e_9f0e_0e7d1d2b3c4d'
          '.slice/docker-$_id.scope\n',
        ),
        isNull,
      );
      expect(
        tomSecretsDockerContainerOfCgroup('0::/user.slice/$_id\n'),
        isNull,
      );
      expect(tomSecretsDockerContainerOfCgroup(''), isNull);
    });
  });

  group('the container from the Docker Engine', () {
    test('its Compose project and service, name and image id; kept', () async {
      final engine = _RecordedEngine({_id: _inspection()});
      final resolver = TomSecretsContainerResolver(
        host: 'bigbeast',
        engine: engine,
      );
      final c = (await resolver.resolve(_id))!;
      expect(c.toJson(), _container());
      expect(c.serviceSubject, 'docker bigbeast/shop/api');
      await resolver.resolve(_id);
      expect(engine.reads, 1, reason: 'a container never changes');
    });

    test('a container outside Compose, or unknown, is none', () async {
      final resolver = TomSecretsContainerResolver(
        host: 'bigbeast',
        engine: _RecordedEngine({_id: _inspection(service: null)}),
        patience: const Duration(milliseconds: 100),
        minRefresh: const Duration(milliseconds: 20),
      );
      expect(await resolver.resolve(_id), isNull);
      expect(await resolver.resolve(_other), isNull);
    });

    test('the settings from the environment', () {
      expect(TomSecretsDockerHost.fromEnvironment({}), isNull);
      final host = TomSecretsDockerHost.fromEnvironment({
        'TSM_DOCKER_HOST': 'bigbeast',
        'TSM_DOCKER_SOCKET': '/run/docker.sock',
      })!;
      expect(host.host, 'bigbeast');
      expect(host.socket, '/run/tsm/client.sock');
      expect(
        (host.engine as TomSecretsDockerEngine).socket,
        '/run/docker.sock',
      );
      expect(
        () => TomSecretsDockerHost.fromEnvironment({'TSM_DOCKER_HOST': 'Big'}),
        throwsFormatException,
      );
      expect(
        () => TomSecretsDockerHost.fromEnvironment({
          'TSM_DOCKER_HOST': 'bigbeast',
          'TSM_KUBERNETES_CLUSTER': 'demo',
        }),
        throwsFormatException,
      );
    });
  });

  group('docker subjects', () {
    final container = TomSecretsContainerIdentity.fromJson(_container());
    TomSecretsIdentity identity({
      String exe = '/app/server',
      bool inContainer = true,
      String? hash = _hashA,
      TomSecretsContainerIdentity? other,
    }) => TomSecretsIdentity(
      kind: 'exe',
      exe: exe,
      args: const [],
      cwd: '/',
      uid: 1000,
      container: inContainer ? (other ?? container).withExeHash(hash) : null,
    );

    test('parsed and written back', () {
      for (final text in [
        'docker bigbeast/shop/api',
        'docker bigbeast/shop/api image $_imageA',
        'docker bigbeast/shop/api image $_imageA exe /app/server',
        'docker bigbeast/shop_2/api.v2 exe /app/my server sha256:$_hashA',
      ]) {
        expect(TomSecretsDockerSubject.parse(text)?.text, text);
      }
      for (final bad in [
        'docker bigbeast/shop',
        'docker bigbeast/Shop/api',
        'docker bigbeast/shop/api image sha256:12',
        'docker bigbeast/shop/api exe app',
        'k8s demo/web/api',
      ]) {
        expect(TomSecretsDockerSubject.parse(bad), isNull, reason: bad);
      }
    });

    test('only a docker grant names a client in a container, and only one', () {
      bool m(String subject, TomSecretsIdentity i) =>
          TomSecretsApprovals.subjectMatches(subject, i);
      expect(m('docker bigbeast/shop/api', identity()), isTrue);
      expect(m('docker bigbeast/shop/api image $_imageA', identity()), isTrue);
      expect(m('docker bigbeast/shop/api image $_imageB', identity()), isFalse);
      expect(m('docker bigbeast/shop/api exe /app/server', identity()), isTrue);
      expect(m('docker bigbeast/shop/api exe /bin/sh', identity()), isFalse);
      expect(
        m(
          'docker bigbeast/shop/api exe /app/server sha256:$_hashA',
          identity(),
        ),
        isTrue,
      );
      expect(
        m(
          'docker bigbeast/shop/api exe /app/server sha256:$_hashA',
          identity(hash: null),
        ),
        isFalse,
      );
      expect(m('docker bigbeast/shop/worker', identity()), isFalse);
      expect(m('docker other/shop/api', identity()), isFalse);
      // A path is the container's: never a host grant of the same path.
      expect(m('exe /app/server', identity()), isFalse);
      expect(m('k8s bigbeast/shop/api', identity()), isFalse);
      expect(
        m('docker bigbeast/shop/api', identity(inContainer: false)),
        isFalse,
      );
    });

    test('a lasting answer names the service, its image unless untick, and '
        'the program when asked', () {
      TomSecretsApprovalAnswer answer({
        bool image = true,
        bool program = false,
      }) => TomSecretsApprovalAnswer(
        decision: 'always',
        secret: 'ref',
        approver: 'mbp',
        podImage: image,
        podProgram: program,
      );
      expect(
        tomSecretsGrantSubject(identity(), answer()),
        'docker bigbeast/shop/api image $_imageA',
      );
      expect(
        tomSecretsGrantSubject(identity(), answer(image: false)),
        'docker bigbeast/shop/api',
      );
      expect(
        tomSecretsGrantSubject(identity(), answer(program: true)),
        'docker bigbeast/shop/api image $_imageA exe /app/server '
        'sha256:$_hashA',
      );
    });
  });

  group('the service', () {
    late Demo demo;
    late _InContainer peer;
    late TomSecretsAdminClient admin;

    Future<void> start({TomSecretsDockerHost? host}) async {
      demo = await Demo.create();
      peer = _InContainer(_container());
      await demo.start(
        policy: null,
        peerMeasurer: peer,
        docker: host,
        podMeasurer: host == null ? null : peer,
      );
      admin = await TomSecretsAdminClient.connect(
        demo.runtime(),
        demo.adminKey,
      );
      addTearDown(admin.close);
      await admin.unlock(primaryPassword);
      await admin.request('subscribe');
    }

    Future<TomSecretsClient> client() async {
      final c = await TomSecretsClient.connect(
        clientName: 'demo-container',
        environment: demo.clientEnvironment(),
      );
      addTearDown(c.close);
      return c;
    }

    Future<void> allow(String subject, {String secret = 'all'}) =>
        admin.request('grants.add', {
          'grant': {
            'host': 'demo-host',
            'subject': subject,
            'secret': secret,
            'decision': 'allow',
          },
        });

    Matcher deniedFor(String reason) => throwsA(
      isA<TomSecretsClientException>()
          .having((e) => e.kind, 'kind', TomSecretsErrorKind.denied)
          .having((e) => e.reason, 'reason', reason),
    );

    test('a container whose Compose service no grant names is refused '
        'without a prompt; a grant of it serves it; another service is '
        'refused', () async {
      await start();
      var prompted = false;
      admin.events
          .where((e) => e['op'] == 'approval_needed')
          .listen((_) => prompted = true);
      await expectLater(
        () async => (await client()).get('team/Api/Token'),
        deniedFor('container'),
      );
      await allow('docker bigbeast/shop/api image $_imageA');
      expect(
        (await (await client()).get('team/Api/Token')).text,
        'demo-api-token',
      );
      peer.container = _container(service: 'worker');
      await expectLater(
        () async => (await client()).get('team/Api/Token'),
        deniedFor('container'),
      );
      expect(prompted, isFalse);
    });

    test(
      'an image pin refuses a changed image without a prompt; audited',
      () async {
        await start();
        await allow('docker bigbeast/shop/api image $_imageA');
        peer.container = _container(image: _imageB);
        var prompted = false;
        admin.events
            .where((e) => e['op'] == 'approval_needed')
            .listen((_) => prompted = true);
        await expectLater(
          (await client()).get('team/Api/Token'),
          deniedFor('image'),
        );
        expect(prompted, isFalse);
        final records =
            (await admin.request('audit.query', {
                  'from': DateTime.utc(2000).toIso8601String(),
                  'to': DateTime.utc(2100).toIso8601String(),
                }))['records']!
                as List;
        expect(
          records.cast<Map>().where((r) => r['outcome'] == 'denied:image'),
          hasLength(1),
        );
      },
    );

    test('a secret its grant does not cover prompts, naming the container; '
        'the answer pins the image', () async {
      await start();
      await allow('docker bigbeast/shop/api', secret: 'store other');
      final needed = admin.events.firstWhere(
        (e) => e['op'] == 'approval_needed',
      );
      final value = (await client()).get('team/Api/Token');
      final event = await needed;
      final identity = event['identity'] as Map;
      expect(identity['container'], _container());
      await admin.request('approve', {
        'approvalId': event['approvalId'],
        'decision': 'always',
        'secret': 'ref',
      });
      expect((await value).text, 'demo-api-token');
      final grants = (await admin.request('grants.list'))['grants']! as List;
      expect(
        grants.cast<Map>().map((g) => g['subject']),
        contains('docker bigbeast/shop/api image $_imageA'),
      );
    });

    test('a malformed docker subject is refused by grants.add', () async {
      await start();
      await expectLater(
        allow('docker bigbeast/shop'),
        throwsA(isA<TomSecretsAdminException>()),
      );
    });

    test('the containers\' endpoint: root\'s folder, a socket every user may '
        'reach, served to a granted container', () async {
      final dir = await Directory.systemTemp.createTemp('tsmdocker');
      addTearDown(() => dir.delete(recursive: true));
      final socket = '${dir.path}/n/client.sock';
      await start(
        host: TomSecretsDockerHost(
          host: 'bigbeast',
          engine: _RecordedEngine({_id: _inspection()}),
          socket: socket,
        ),
      );
      expect(File(socket).statSync().modeString(), 'rw-rw-rw-');
      expect(Directory('${dir.path}/n').statSync().modeString(), 'rwxr-xr-x');
      await allow('docker bigbeast/shop/api');
      final c = await TomSecretsClient.connect(
        clientName: 'demo-container',
        environment: {
          'TSM_RUNTIME_DIR': '${dir.path}/n',
          'TSM_NODE_SERVICE': '1',
        },
        inspector: _RootEndpoint(),
      );
      addTearDown(c.close);
      expect((await c.get('team/Api/Token')).text, 'demo-api-token');
    }, testOn: '!windows');
  });
}
