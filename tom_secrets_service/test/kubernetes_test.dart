// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The node service (K-A, protocol.md 6.29, 7.1, 7.3): the pod a
/// process runs in from its cgroup, named through a recorded kubelet
/// answer (`test/fixtures/kubelet/pods.json`); `k8s` grant subjects; a pod
/// whose service account no grant names refused (`pod`), a changed image
/// refused (`image`), another service account refused, the prompt naming
/// the pod; the pods' own endpoint. Demo data only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:http/http.dart' as http;
import 'package:test/test.dart';
import 'package:tom_secrets_client/tom_secrets_client.dart';
import 'package:tom_secrets_core/sigstore_testing.dart';
import 'package:tom_secrets_core/tom_secrets_core.dart'
    show TomSecretsApproverKey, TomSecretsCosignSignature, TomSecretsRelease;
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

const _podUid = '6f2a1c1e-4b0a-4f3e-9f0e-0e7d1d2b3c4d';
final _api = '0f' * 32;
final _proxy = '1e' * 32;
final _digestA = 'sha256:${'a1' * 32}';
final _digestB = 'sha256:${'b2' * 32}';
final _digestC = 'sha256:${'c3' * 32}';
const _hashA =
    'c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3';
const _hashB =
    'd4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4';

/// The recorded `/pods` answer, counting its reads.
final class _RecordedKubelet implements TomSecretsKubeletSource {
  int reads = 0;
  bool fail = false;

  /// The reads that still answer before the containers' statuses are
  /// written (a container that has just started).
  int statusesLate = 0;

  @override
  Future<Map<String, Object?>> pods() async {
    reads++;
    if (fail) throw const SocketException('kubelet down');
    final list =
        (jsonDecode(File('test/fixtures/kubelet/pods.json').readAsStringSync())
                as Map)
            .cast<String, Object?>();
    if (statusesLate > 0) {
      statusesLate--;
      for (final item in (list['items']! as List).cast<Map>()) {
        (item['status'] as Map?)?.remove('containerStatuses');
      }
    }
    return list;
  }
}

/// This process measured as running in the pod [pod] (null: in none).
final class _InPod implements TomSecretsPeerMeasurer {
  _InPod(this.pod);

  Map<String, Object?>? pod;
  final TomSecretsPeerMeasurer inner = TomSecretsSystemPeerMeasurer();

  @override
  Future<TomSecretsPeerMeasurement> measure(Socket socket) async {
    final m = await inner.measure(socket);
    if (m is! TomSecretsPeerMeasured) return m;
    return TomSecretsPeerMeasured(
      TomSecretsIdentity.fromJson({...m.identity.toJson(), 'pod': ?pod}),
      binding: m.binding,
    );
  }
}

Map<String, Object?> _pod({
  String namespace = 'web',
  String account = 'web-api',
  String? digest,
  String image = 'registry.example/web-api:1.4',
}) => {
  'cluster': 'demo',
  'namespace': namespace,
  'serviceAccount': account,
  'pod': 'web-api-7f3k',
  'podUid': _podUid,
  'container': 'api',
  'image': image,
  'imageDigest': digest ?? _digestA,
};

/// What a node's root-owned endpoint looks like to a client.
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
  group('the pod from the cgroup', () {
    test('the systemd driver: pod slice and containerd scope', () {
      expect(
        tomSecretsPodOfCgroup(
          '0::/kubepods.slice/kubepods-burstable.slice/'
          'kubepods-burstable-pod${_podUid.replaceAll('-', '_')}.slice/'
          'cri-containerd-$_api.scope\n',
        ),
        (podUid: _podUid, containerId: _api),
      );
      expect(
        tomSecretsPodOfCgroup(
          '0::/kubepods.slice/kubepods-pod${_podUid.replaceAll('-', '_')}'
          '.slice/crio-$_proxy.scope\n',
        ),
        (podUid: _podUid, containerId: _proxy),
      );
    });

    test('cgroupfs, cgroup v1 and a hybrid host', () {
      expect(
        tomSecretsPodOfCgroup('0::/kubepods/besteffort/pod$_podUid/$_api\n'),
        (podUid: _podUid, containerId: _api),
      );
      expect(
        tomSecretsPodOfCgroup(
          '12:pids:/kubepods/burstable/pod$_podUid/docker-$_api.scope\n'
          '1:name=systemd:/kubepods/burstable/pod$_podUid/$_api\n'
          '0::/\n',
        ),
        (podUid: _podUid, containerId: _api),
      );
    });

    test('a kind node: nested under the node\'s own slice', () {
      expect(
        tomSecretsPodOfCgroup(
          '0::/kubelet.slice/kubelet-kubepods.slice/'
          'kubelet-kubepods-besteffort.slice/kubelet-kubepods-besteffort-'
          'pod${_podUid.replaceAll('-', '_')}.slice/cri-containerd-$_api'
          '.scope\n',
        ),
        (podUid: _podUid, containerId: _api),
      );
    });

    test('a pod-level process names no container; a host process no pod', () {
      expect(tomSecretsPodOfCgroup('0::/kubepods/burstable/pod$_podUid\n'), (
        podUid: _podUid,
        containerId: null,
      ));
      expect(tomSecretsPodOfCgroup('0::/system.slice/sshd.service\n'), isNull);
      expect(tomSecretsPodOfCgroup('0::/\n'), isNull);
      expect(tomSecretsPodOfCgroup(''), isNull);
    });
  });

  group('the pod from the kubelet', () {
    late _RecordedKubelet kubelet;
    late DateTime now;
    late TomSecretsPodResolver resolver;

    setUp(() {
      kubelet = _RecordedKubelet();
      now = DateTime.utc(2026, 12, 22, 10);
      resolver = TomSecretsPodResolver(
        cluster: 'demo',
        source: kubelet,
        minRefresh: const Duration(seconds: 2),
        patience: Duration.zero,
        clock: () => now,
      );
    });

    test('a container that has just started: asked again until the kubelet '
        'names it, within the patience', () async {
      kubelet.statusesLate = 2;
      final patient = TomSecretsPodResolver(
        cluster: 'demo',
        source: kubelet,
        minRefresh: const Duration(milliseconds: 20),
        patience: const Duration(seconds: 2),
      );
      final pod = await patient.resolve((podUid: _podUid, containerId: _api));
      expect(pod?.container, 'api');
      expect(kubelet.reads, 3);
      // A container the kubelet never names: none, after the patience.
      final watch = Stopwatch()..start();
      final stranger = TomSecretsPodResolver(
        cluster: 'demo',
        source: kubelet,
        minRefresh: const Duration(milliseconds: 20),
        patience: const Duration(milliseconds: 300),
      );
      expect(
        await stranger.resolve((podUid: _podUid, containerId: '3c' * 32)),
        isNull,
      );
      expect(watch.elapsed, lessThan(const Duration(seconds: 2)));
    });

    test(
      'namespace, service account, pod and the container\'s digest',
      () async {
        final pod = (await resolver.resolve((
          podUid: _podUid,
          containerId: _api,
        )))!;
        expect(pod.toJson(), {
          'cluster': 'demo',
          'namespace': 'web',
          'serviceAccount': 'web-api',
          'pod': 'web-api-7f3k',
          'podUid': _podUid,
          'container': 'api',
          'image': 'registry.example/web-api:1.4',
          'imageDigest': _digestA,
        });
        expect(pod.accountSubject, 'k8s demo/web/web-api');
        final proxy = (await resolver.resolve((
          podUid: _podUid,
          containerId: _proxy,
        )))!;
        expect(proxy.container, 'proxy');
        expect(proxy.imageDigest, _digestB);
        expect(kubelet.reads, 1);
      },
    );

    test('a pod without a service account runs as default; a pod-level '
        'process only in a pod of one container', () async {
      final job = (await resolver.resolve((
        podUid: '0a1b2c3d-0000-4000-8000-000000000001',
        containerId: null,
      )))!;
      expect(job.serviceAccount, 'default');
      expect(
        await resolver.resolve((podUid: _podUid, containerId: null)),
        isNull,
      );
    });

    test('an unknown pod or container is none; the list is read again at '
        'most every minRefresh; a kubelet that fails is none', () async {
      expect(
        await resolver.resolve((
          podUid: '00000000-0000-4000-8000-000000000000',
          containerId: null,
        )),
        isNull,
      );
      expect(
        await resolver.resolve((podUid: _podUid, containerId: '3c' * 32)),
        isNull,
      );
      expect(kubelet.reads, 1);
      now = now.add(const Duration(seconds: 3));
      kubelet.fail = true;
      expect(
        await resolver.resolve((podUid: _podUid, containerId: '3c' * 32)),
        isNull,
      );
      expect(kubelet.reads, 2);
    });

    test('the settings from the environment', () {
      expect(TomSecretsKubernetesNode.fromEnvironment({}), isNull);
      final node = TomSecretsKubernetesNode.fromEnvironment({
        'TSM_KUBERNETES_CLUSTER': 'prod-eu',
        'TSM_NODE_IP': '10.0.3.7',
      })!;
      expect(node.cluster, 'prod-eu');
      expect(node.socket, '/run/tsm/client.sock');
      expect(
        (node.kubelet as TomSecretsKubeletClient).url,
        Uri.parse('https://10.0.3.7:10250'),
      );
      expect(
        () => TomSecretsKubernetesNode.fromEnvironment({
          'TSM_KUBERNETES_CLUSTER': 'prod-eu',
        }),
        throwsFormatException,
      );
      expect(
        () => TomSecretsKubernetesNode.fromEnvironment({
          'TSM_KUBERNETES_CLUSTER': 'Prod EU',
          'TSM_NODE_IP': '10.0.3.7',
        }),
        throwsFormatException,
      );
    });

    test('a sidecar (K-C): its pod from the downward API, no kubelet', () {
      final env = {
        'TSM_KUBERNETES_CLUSTER': 'prod-eu',
        'TSM_KUBERNETES_SIDECAR': '1',
        'TSM_POD_NAME': 'web-api-7f3k',
        'TSM_POD_NAMESPACE': 'web',
        'TSM_POD_UID': _podUid,
        'TSM_POD_SERVICE_ACCOUNT': 'web-api',
      };
      final sidecar = TomSecretsKubernetesNode.fromEnvironment(env)!;
      expect(sidecar.kubelet, isNull);
      expect(sidecar.socket, '/run/tsm/client.sock');
      expect(sidecar.sidecar!.accountSubject, 'k8s prod-eu/web/web-api');
      expect(sidecar.sidecar!.container, '(pod)');
      for (final missing in [
        'TSM_POD_NAME',
        'TSM_POD_NAMESPACE',
        'TSM_POD_UID',
        'TSM_POD_SERVICE_ACCOUNT',
      ]) {
        expect(
          () => TomSecretsKubernetesNode.fromEnvironment(
            {...env}..remove(missing),
          ),
          throwsFormatException,
          reason: missing,
        );
      }
    });
  });

  group('k8s subjects', () {
    final pod = TomSecretsPodIdentity.fromJson(_pod());
    TomSecretsIdentity identity({
      String exe = '/app/api',
      bool inPod = true,
      String? hash = _hashA,
    }) => TomSecretsIdentity(
      kind: 'exe',
      exe: exe,
      args: const [],
      cwd: '/',
      uid: 1000,
      pod: inPod ? pod.withExeHash(hash) : null,
    );

    test('parsed and written back', () {
      for (final text in [
        'k8s demo/web/web-api',
        'k8s demo/web/web-api image $_digestA',
        'k8s demo/web/web-api image $_digestA exe /app/api',
        'k8s demo/web/web-api exe /app/api',
        'k8s demo/web/web-api image $_digestA exe /app/api sha256:$_hashA',
        'k8s demo/web/web-api exe /app/my api sha256:$_hashA',
      ]) {
        expect(TomSecretsPodSubject.parse(text)?.text, text);
      }
      final pinned = TomSecretsPodSubject.parse(
        'k8s demo/web/web-api exe /app/my api sha256:$_hashA',
      )!;
      expect(pinned.exe, '/app/my api');
      expect(pinned.exeHash, _hashA);
      for (final bad in [
        'k8s demo/web',
        'k8s demo/Web/web-api',
        'k8s demo/web/web-api image sha256:12',
        'k8s demo/web/web-api exe app',
        'exe /app/api',
      ]) {
        expect(TomSecretsPodSubject.parse(bad), isNull, reason: bad);
      }
    });

    test('only a k8s grant names a client in a pod, and only one', () {
      bool m(String subject, TomSecretsIdentity i) =>
          TomSecretsApprovals.subjectMatches(subject, i);
      expect(m('k8s demo/web/web-api', identity()), isTrue);
      expect(m('k8s demo/web/web-api image $_digestA', identity()), isTrue);
      expect(m('k8s demo/web/web-api image $_digestB', identity()), isFalse);
      expect(m('k8s demo/web/web-api exe /app/api', identity()), isTrue);
      expect(m('k8s demo/web/web-api exe /bin/sh', identity()), isFalse);
      // The program's file pinned: the same path with another file (a
      // program replaced in a writable layer), or one not read, is not it.
      expect(
        m('k8s demo/web/web-api exe /app/api sha256:$_hashA', identity()),
        isTrue,
      );
      expect(
        m('k8s demo/web/web-api exe /app/api sha256:$_hashB', identity()),
        isFalse,
      );
      expect(
        m(
          'k8s demo/web/web-api exe /app/api sha256:$_hashA',
          identity(hash: null),
        ),
        isFalse,
      );
      expect(m('k8s demo/web/other', identity()), isFalse);
      expect(m('k8s other/web/web-api', identity()), isFalse);
      // A path is the container's: never a host grant of the same path.
      expect(m('exe /app/api', identity()), isFalse);
      expect(m('k8s demo/web/web-api', identity(inPod: false)), isFalse);
    });

    test('a lasting answer names the pod, its image unless untick, and the '
        'program when asked', () {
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
        'k8s demo/web/web-api image $_digestA',
      );
      expect(
        tomSecretsGrantSubject(identity(), answer(image: false)),
        'k8s demo/web/web-api',
      );
      // "Only for this program" pins its file too.
      expect(
        tomSecretsGrantSubject(identity(), answer(program: true)),
        'k8s demo/web/web-api image $_digestA exe /app/api sha256:$_hashA',
      );
      expect(
        tomSecretsGrantSubject(identity(hash: null), answer(program: true)),
        'k8s demo/web/web-api image $_digestA exe /app/api',
      );
      expect(
        TomSecretsPodIdentity.fromJson(
          pod.withExeHash(_hashA).toJson(),
        ).exeHash,
        _hashA,
      );
    });
  });

  group('the service', () {
    late Demo demo;
    late _InPod peer;
    late TomSecretsAdminClient admin;

    Future<void> start({
      TomSecretsKubernetesNode? node,
      TomSecretsImageSignatures? signatures,
      Map<String, Object?>? pod,
    }) async {
      demo = await Demo.create();
      peer = _InPod(pod ?? _pod());
      await demo.start(
        policy: null,
        peerMeasurer: peer,
        kubernetes: node,
        podMeasurer: node == null ? null : peer,
        imageSignatures: signatures,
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
        clientName: 'demo-pod',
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

    test('a pod whose service account no grant names is refused without a '
        'prompt; a grant of it serves it', () async {
      await start();
      var prompted = false;
      admin.events
          .where((e) => e['op'] == 'approval_needed')
          .listen((_) => prompted = true);
      // Refused when it connects: its hello is answered `denied`.
      await expectLater(
        () async => (await client()).get('team/Api/Token'),
        deniedFor('pod'),
      );
      await allow('k8s demo/web/web-api image $_digestA');
      expect(
        (await (await client()).get('team/Api/Token')).text,
        'demo-api-token',
      );
      // Another service account of the same namespace: refused.
      peer.pod = _pod(account: 'batch');
      // Refused when it connects: its hello is answered `denied`.
      await expectLater(
        () async => (await client()).get('team/Api/Token'),
        deniedFor('pod'),
      );
      expect(prompted, isFalse);
    });

    test('an image digest pin refuses a changed image without a prompt; '
        'audited', () async {
      await start();
      await allow('k8s demo/web/web-api image $_digestA');
      peer.pod = _pod(digest: _digestB);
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
    });

    test('[D] an image release statement of the host\'s release key '
        'carries the pinned grant to the new digest; an image approved '
        'ahead (grants.prepare) too; any other still refused (protocol.md '
        '6.31, 7.3)', () async {
      await start();
      await allow('k8s demo/web/web-api image $_digestA');
      final grantId =
          (((await admin.request('grants.list'))['grants']! as List)
                  .cast<Map>()
                  .single)['id']!
              as String;
      peer.pod = _pod(digest: _digestB);
      await expectLater(
        (await client()).get('team/Api/Token'),
        deniedFor('image'),
      );
      // The pipeline's release key, registered for this host (the primary,
      // `.tom-secrets/release-keys`).
      final pipeline = await TomSecretsApproverKey.fromSeeds(
        List.filled(32, 31),
        List.filled(32, 32),
      );
      final set = await admin.request('host.releaseKey.set', {
        'host': 'demo-host',
        'keyId': pipeline.keyId,
        'key': pipeline.publicKey.toJson(),
        'scope': {
          'programs': ['registry.example/**'],
        },
      });
      expect(set['where'], 'primary');
      Future<Map<String, Object?>> image(String previous, String digest) =>
          TomSecretsRelease.sign(
            pipeline,
            id: 'web-api-${digest.substring(7, 11)}',
            program: 'registry.example/web-api',
            platform: 'oci',
            version: '1.5',
            previousHash: previous,
            hash: digest,
            released: DateTime.now().toUtc().subtract(
              const Duration(minutes: 1),
            ),
          );
      // A statement from another digest does not carry it.
      await admin.request('host.release.publish', {
        'host': 'demo-host',
        'release': await image(_digestC, _digestB),
      });
      await expectLater(
        (await client()).get('team/Api/Token'),
        deniedFor('image'),
      );
      await admin.request('host.release.publish', {
        'host': 'demo-host',
        'release': await image(_digestA, _digestB),
      });
      expect(
        (await (await client()).get('team/Api/Token')).text,
        'demo-api-token',
      );
      // Approved ahead: the next image, before the deploy.
      final prepared = await admin.request('grants.prepare', {
        'grantId': grantId,
        'hash': _digestC,
      });
      expect(prepared['grants'], [grantId]);
      peer.pod = _pod(digest: _digestC);
      expect(
        (await (await client()).get('team/Api/Token')).text,
        'demo-api-token',
      );
      // A digest no statement or preparation names: refused.
      peer.pod = _pod(digest: 'sha256:${'d4' * 32}');
      await expectLater(
        (await client()).get('team/Api/Token'),
        deniedFor('image'),
      );
      final records =
          (((await admin.request('audit.query', {
                        'from': DateTime.utc(2000).toIso8601String(),
                        'to': DateTime.utc(2100).toIso8601String(),
                      }))['records']!
                      as List)
                  .cast<Map>())
              .map((r) => r['outcome'])
              .toList();
      expect(records, containsAll(['release', 'next_version']));
    });

    group('[D] image signatures (protocol.md 6.31)', () {
      const identity =
          'https://github.com/acme/web-api/.github/workflows/release.yml'
          '@refs/heads/main';
      const issuer = 'https://token.actions.githubusercontent.com';
      final sigstore = TomSecretsSigstoreFixture.create();
      late HttpServer registry;
      late String image;
      final artifacts = <String, TomSecretsCosignSignature>{};

      /// A registry serving each digest's `.sig` artifact from [artifacts].
      Future<TomSecretsImageSignatures> serve() async {
        registry = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        addTearDown(() => registry.close(force: true));
        final blobs = <String, List<int>>{};
        registry.listen((r) async {
          final path = r.uri.path;
          final tag = RegExp(
            r'/manifests/(sha256-[0-9a-f]{64})\.sig$',
          ).firstMatch(path)?.group(1);
          final blob = RegExp(
            r'/blobs/(sha256:[0-9a-f]{64})$',
          ).firstMatch(path)?.group(1);
          final s = tag == null ? null : artifacts[tag.replaceFirst('-', ':')];
          final bytes = blob == null ? null : blobs[blob];
          if (s != null) {
            final digest = 'sha256:${sha256.convert(s.payload)}';
            blobs[digest] = s.payload;
            r.response.headers.contentType = ContentType(
              'application',
              'vnd.oci.image.manifest.v1+json',
            );
            r.response.write(
              jsonEncode({
                'schemaVersion': 2,
                'layers': [
                  {
                    'digest': digest,
                    'annotations': {
                      'dev.cosignproject.cosign/signature': s.signature,
                      'dev.sigstore.cosign/certificate': s.certificate,
                      'dev.sigstore.cosign/chain': s.chain,
                      'dev.sigstore.cosign/bundle': jsonEncode(s.bundle),
                    },
                  },
                ],
              }),
            );
          } else if (bytes != null) {
            r.response.add(bytes);
          } else {
            r.response.statusCode = 404;
          }
          await r.response.close();
        });
        final host = 'localhost:${registry.port}';
        image = '$host/acme/web-api:1.5';
        return TomSecretsImageSignatures(
          fetcher: TomSecretsCosignFetcher(http.Client(), insecure: {host}),
          trustRoot: sigstore.trustRoot,
        );
      }

      String digest(String byte) => 'sha256:${byte * 32}';
      void signed(String d, String who, {bool tamper = false}) =>
          artifacts[d] = sigstore.sign(
            digest: d,
            identity: who,
            issuer: issuer,
            tamper: tamper,
          );

      test('a grant by signer serves every image that signer signs; another '
          'signer, an unsigned image and a changed signature are refused '
          'without a prompt', () async {
        final signatures = await serve();
        signed(digest('a1'), identity);
        signed(digest('b2'), identity);
        signed(digest('c3'), 'https://github.com/mallory/evil/.github/x.yml');
        signed(digest('e5'), identity, tamper: true);
        await start(
          signatures: signatures,
          pod: _pod(image: image, digest: digest('a1')),
        );
        await allow('k8s demo/web/web-api signer $identity|$issuer');
        var prompted = false;
        admin.events
            .where((e) => e['op'] == 'approval_needed')
            .listen((_) => prompted = true);
        for (final d in ['a1', 'b2']) {
          peer.pod = _pod(image: image, digest: digest(d));
          expect(
            (await (await client()).get('team/Api/Token')).text,
            'demo-api-token',
            reason: d,
          );
        }
        for (final d in ['c3', 'd4', 'e5']) {
          peer.pod = _pod(image: image, digest: digest(d));
          await expectLater(
            (await client()).get('team/Api/Token'),
            deniedFor('image'),
            reason: d,
          );
        }
        expect(prompted, isFalse);
        // The same signer as a grant's pin (`signer:sigstore:...`).
        final listed = (await admin.request('grants.list'))['grants']! as List;
        await admin.request('grants.revoke', {
          'host': 'demo-host',
          'grantId': (listed.cast<Map>().single)['id'],
        });
        await admin.request('grants.add', {
          'grant': {
            'host': 'demo-host',
            'subject': 'k8s demo/web/web-api',
            'secret': 'all',
            'decision': 'allow',
            'pin': 'signer:sigstore:$identity|$issuer',
          },
        });
        peer.pod = _pod(image: image, digest: digest('b2'));
        expect(
          (await (await client()).get('team/Api/Token')).text,
          'demo-api-token',
        );
        peer.pod = _pod(image: image, digest: digest('c3'));
        await expectLater(
          (await client()).get('team/Api/Token'),
          deniedFor('image'),
        );
      });

      test('the prompt names the image\'s signer; "Any image signed by" '
          'writes the signer grant', () async {
        final signatures = await serve();
        signed(digest('a1'), identity);
        await start(
          signatures: signatures,
          pod: _pod(image: image, digest: digest('a1')),
        );
        await allow('k8s demo/web/web-api', secret: 'store other');
        final needed = admin.events.firstWhere(
          (e) => e['op'] == 'approval_needed',
        );
        final value = (await client()).get('team/Api/Token');
        final event = await needed;
        expect(event['podSigner'], '$identity|$issuer');
        await admin.request('approve', {
          'approvalId': event['approvalId'],
          'decision': 'always',
          'secret': 'ref',
          'imageSigner': true,
        });
        expect((await value).text, 'demo-api-token');
        final grants = (await admin.request('grants.list'))['grants']! as List;
        expect(
          grants.cast<Map>().map((g) => g['subject']),
          contains('k8s demo/web/web-api signer $identity|$issuer'),
        );
      });
    });

    test('a secret its grant does not cover prompts, naming the pod; the '
        'answer pins the image', () async {
      await start();
      await allow('k8s demo/web/web-api', secret: 'store other');
      final needed = admin.events.firstWhere(
        (e) => e['op'] == 'approval_needed',
      );
      final value = (await client()).get('team/Api/Token');
      final event = await needed;
      final identity = event['identity'] as Map;
      expect(identity['pod'], _pod());
      await admin.request('approve', {
        'approvalId': event['approvalId'],
        'decision': 'always',
        'secret': 'ref',
      });
      expect((await value).text, 'demo-api-token');
      final grants = (await admin.request('grants.list'))['grants']! as List;
      expect(
        grants.cast<Map>().map((g) => g['subject']),
        contains('k8s demo/web/web-api image $_digestA'),
      );
    });

    test('a malformed k8s subject is refused by grants.add', () async {
      await start();
      await expectLater(
        allow('k8s demo/web'),
        throwsA(isA<TomSecretsAdminException>()),
      );
    });

    test('the pods\' endpoint: root\'s folder, a socket every user may '
        'reach, served to a granted pod', () async {
      final dir = await Directory.systemTemp.createTemp('tsmk8s');
      addTearDown(() => dir.delete(recursive: true));
      final socket = '${dir.path}/n/client.sock';
      await start(
        node: TomSecretsKubernetesNode(
          cluster: 'demo',
          kubelet: _RecordedKubelet(),
          socket: socket,
        ),
      );
      if (!Platform.isWindows) {
        expect(
          File(socket).statSync().modeString(),
          'rw-rw-rw-',
          reason: 'every user may connect',
        );
        expect(Directory('${dir.path}/n').statSync().modeString(), 'rwxr-xr-x');
      }
      await allow('k8s demo/web/web-api');
      final c = await TomSecretsClient.connect(
        clientName: 'demo-pod',
        environment: {
          'TSM_RUNTIME_DIR': '${dir.path}/n',
          'TSM_NODE_SERVICE': '1',
        },
        inspector: _RootEndpoint(),
      );
      addTearDown(c.close);
      expect((await c.get('team/Api/Token')).text, 'demo-api-token');
    }, testOn: '!windows');

    group('a sidecar (K-C)', () {
      late String dir;

      Future<TomSecretsClient> podClient() async {
        final c = await TomSecretsClient.connect(
          clientName: 'demo-app',
          environment: {'TSM_RUNTIME_DIR': '$dir/n', 'TSM_NODE_SERVICE': '1'},
          inspector: _RootEndpoint(),
        );
        addTearDown(c.close);
        return c;
      }

      Future<void> startSidecar() async {
        final tmp = await Directory.systemTemp.createTemp('tsmk8s');
        addTearDown(() => tmp.delete(recursive: true));
        dir = tmp.path;
        demo = await Demo.create();
        await demo.start(
          policy: null,
          kubernetes: TomSecretsKubernetesNode(
            cluster: 'demo',
            kubelet: null,
            socket: '$dir/n/client.sock',
            sidecar: const TomSecretsPodIdentity(
              cluster: 'demo',
              namespace: 'web',
              serviceAccount: 'web-api',
              pod: 'web-api-7f3k',
              podUid: _podUid,
              container: TomSecretsSidecarPeerMeasurer.anyContainer,
            ),
          ),
        );
        admin = await TomSecretsAdminClient.connect(
          demo.runtime(),
          demo.adminKey,
        );
        addTearDown(admin.close);
        await admin.unlock(primaryPassword);
        await admin.request('subscribe');
      }

      test('every peer is the pod, whatever user it runs as: refused (pod) '
          'until a grant names its account, then served; an image pin or a '
          'program never names it', () async {
        await startSidecar();
        await expectLater(
          () async => (await podClient()).get('team/Api/Token'),
          deniedFor('pod'),
        );
        await allow('k8s demo/web/web-api image $_digestA');
        await expectLater(
          (await podClient()).get('team/Api/Token'),
          deniedFor('image'),
        );
        await allow('k8s demo/web/web-api');
        expect(
          (await (await podClient()).get('team/Api/Token')).text,
          'demo-api-token',
        );
        final records =
            (await admin.request('audit.query', {
                  'from': DateTime.utc(2000).toIso8601String(),
                  'to': DateTime.utc(2100).toIso8601String(),
                }))['records']!
                as List;
        final served = records.cast<Map>().lastWhere(
          (r) => r['outcome'] == 'allowed',
        );
        final identity = served['identity'] as Map;
        expect(identity['kind'], 'pod');
        expect((identity['pod'] as Map)['container'], '(pod)');
      }, testOn: '!windows');

      test('a lasting answer names the account, never a program', () async {
        await startSidecar();
        // A grant of the account for another secret admits the pod.
        await allow('k8s demo/web/web-api', secret: 'store other');
        final needed = admin.events.firstWhere(
          (e) => e['op'] == 'approval_needed',
        );
        final value = (await podClient()).get('team/Api/Token');
        final event = await needed;
        await admin.request('approve', {
          'approvalId': event['approvalId'],
          'decision': 'always',
          'secret': 'ref',
          'program': true,
        });
        expect((await value).text, 'demo-api-token');
        final grants = (await admin.request('grants.list'))['grants']! as List;
        expect(
          grants.cast<Map>().map((g) => g['subject']),
          contains('k8s demo/web/web-api'),
        );
      }, testOn: '!windows');
    });
  });
}
