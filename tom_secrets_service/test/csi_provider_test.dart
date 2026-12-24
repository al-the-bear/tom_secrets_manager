// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The Secrets Store CSI provider (K-B, protocol.md 6.29): the
/// protobuf messages of `v1alpha1.CSIDriverProvider`, the objects of a
/// `SecretProviderClass`, the decision (the pod's token, the kubelet's pod,
/// its image), gRPC over HTTP/2 on a Unix socket as the driver dials it,
/// and the real service deciding a mount with its `k8s` grants. Demo data
/// only.
@TestOn('vm')
@Timeout(Duration(minutes: 2))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http2/transport.dart';
import 'package:test/test.dart';
import 'package:tom_core_cloud_credentials/tom_core_cloud_credentials.dart';
import 'package:tom_secrets_service/tom_secrets_service.dart';

import 'support/setup.dart';

const _uid = '6f2a1c1e-4b0a-4f3e-9f0e-0e7d1d2b3c4d';
final _digestA = 'sha256:${'a1' * 32}';
final _digestB = 'sha256:${'b2' * 32}';

/// A kubelet answering one pod.
final class _Kubelet implements TomSecretsKubeletSource {
  List<String> images = const ['registry.example/web-api:1.4'];
  String account = 'web-api';
  bool known = true;
  bool fail = false;

  @override
  Future<Map<String, Object?>> pods() async {
    if (fail) throw const SocketException('kubelet down');
    return {
      'kind': 'PodList',
      'items': [
        if (known)
          {
            'metadata': {
              'name': 'web-api-7f3k',
              'namespace': 'web',
              'uid': _uid,
            },
            'spec': {
              'serviceAccountName': account,
              'containers': [
                for (var i = 0; i < images.length; i++)
                  {'name': 'c$i', 'image': images[i]},
              ],
            },
            'status': {'phase': 'Pending'},
          },
      ],
    };
  }
}

/// A verifier taking tokens `demo-token:<namespace>:<account>:<podUid>`.
final class _Verifier extends TomWorkloadIdentityVerifier {
  int calls = 0;
  bool unreachable = false;

  @override
  String get platform => TomWorkloadPlatform.kubernetes;

  @override
  Future<TomWorkloadIdentity> verify(String proof) async {
    calls++;
    if (unreachable) {
      throw TomWorkloadIdentityException.unavailable(platform, 'API down');
    }
    final parts = proof.split(':');
    if (parts.length != 4 || parts[0] != 'demo-token') {
      throw TomWorkloadIdentityException.refused(
        platform,
        'not_authenticated',
        'not a token',
      );
    }
    return TomWorkloadIdentity(
      platform: platform,
      account: parts[1],
      principal: 'system:serviceaccount:${parts[1]}:${parts[2]}',
      expiresAt: DateTime.now().add(const Duration(minutes: 5)),
      attributes: {
        'serviceAccount': parts[2],
        'podUid': parts[3],
        'pod': 'web-api-7f3k',
      },
    );
  }
}

String _attributes({
  String account = 'web-api',
  String? token,
  String objects = '[{ref: team/Api/Token, path: api-token, mode: "0400"}]',
  String audience = 'tsm-csi',
}) => jsonEncode({
  'objects': objects,
  TomSecretsCsiAttributes.podName: 'web-api-7f3k',
  TomSecretsCsiAttributes.podNamespace: 'web',
  TomSecretsCsiAttributes.podUid: _uid,
  TomSecretsCsiAttributes.serviceAccount: account,
  TomSecretsCsiAttributes.tokens: jsonEncode({
    audience: {
      'token': token ?? 'demo-token:web:$account:$_uid',
      'expirationTimestamp': '2099-01-01T00:00:00Z',
    },
  }),
  'secretProviderClass': 'demo',
});

Matcher _refused(int code, String reason) => throwsA(
  isA<TomSecretsCsiRefusal>()
      .having((e) => e.code, 'code', code)
      .having((e) => e.reason, 'reason', reason),
);

/// A gRPC client over HTTP/2 on the Unix socket [path], as the driver
/// dials it: one unary call, answering the message or the status.
Future<({Uint8List? message, int status, String grpcMessage})> _call(
  String path,
  String method,
  Uint8List request,
) async {
  final socket = await Socket.connect(
    InternetAddress(path, type: InternetAddressType.unix),
    0,
  );
  final connection = ClientTransportConnection.viaSocket(socket);
  try {
    final frame = Uint8List(5 + request.length);
    ByteData.sublistView(frame).setUint32(1, request.length);
    frame.setRange(5, frame.length, request);
    final stream = connection.makeRequest([
      Header.ascii(':method', 'POST'),
      Header.ascii(':scheme', 'http'),
      Header.ascii(':path', '/v1alpha1.CSIDriverProvider/$method'),
      Header.ascii(':authority', 'localhost'),
      Header.ascii('content-type', 'application/grpc'),
      Header.ascii('te', 'trailers'),
      Header.ascii('grpc-timeout', '20S'),
    ]);
    stream.sendData(frame, endStream: true);
    final body = BytesBuilder();
    final headers = <String, String>{};
    await for (final m in stream.incomingMessages) {
      if (m is HeadersStreamMessage) {
        for (final h in m.headers) {
          headers[ascii.decode(h.name)] = utf8.decode(h.value);
        }
      } else if (m is DataStreamMessage) {
        body.add(m.bytes);
      }
    }
    final bytes = body.takeBytes();
    return (
      message: bytes.length >= 5 ? Uint8List.sublistView(bytes, 5) : null,
      status: int.parse(headers['grpc-status'] ?? '-1'),
      grpcMessage: Uri.decodeComponent(headers['grpc-message'] ?? ''),
    );
  } finally {
    await connection.finish();
    socket.destroy();
  }
}

void main() {
  group('the protobuf messages', () {
    test('a MountRequest as the driver writes it is read', () {
      // Written by hand from service.proto: attributes = 1, secrets = 2,
      // target_path = 3, permission = 4, current_object_version = 5.
      List<int> field(int n, List<int> v) => [n << 3 | 2, v.length, ...v];
      final bytes = Uint8List.fromList([
        ...field(1, utf8.encode('{"a":"b"}')),
        ...field(2, utf8.encode('{}')),
        ...field(3, utf8.encode('/var/lib/kubelet/pods/x/volumes/tsm')),
        ...field(4, utf8.encode('420')),
        ...field(5, [
          ...field(1, utf8.encode('api-token')),
          ...field(2, utf8.encode('v1')),
        ]),
      ]);
      final r = TomSecretsCsiMountRequest.decode(bytes);
      expect(r.attributes, '{"a":"b"}');
      expect(r.targetPath, '/var/lib/kubelet/pods/x/volumes/tsm');
      expect(r.permission, '420');
      expect(r.currentObjectVersions, [
        const TomSecretsCsiObjectVersion('api-token', 'v1'),
      ]);
      expect(
        TomSecretsCsiMountRequest.decode(r.encode()).attributes,
        r.attributes,
      );
    });

    test('a MountResponse is written as service.proto says', () {
      final response = TomSecretsCsiMountResponse(
        objectVersions: const [TomSecretsCsiObjectVersion('a', '1')],
        files: [
          TomSecretsCsiFile('a', 0x100, Uint8List.fromList([0x78])),
        ],
      );
      expect(response.encode(), [
        // object_version = 1: {id = "a", version = "1"}
        0x0a, 6, 0x0a, 1, 0x61, 0x12, 1, 0x31,
        // files = 3: {path = "a", mode = 0400, contents = "x"}
        0x1a, 9, 0x0a, 1, 0x61, 0x10, 0x80, 0x02, 0x1a, 1, 0x78,
      ]);
      final back = TomSecretsCsiMountResponse.decode(response.encode());
      expect(back.files.single.mode, 0x100);
      expect(utf8.decode(back.files.single.contents), 'x');
      expect(
        TomSecretsCsiMountResponse.decode(
          const TomSecretsCsiMountResponse(errorCode: 'denied').encode(),
        ).errorCode,
        'denied',
      );
    });

    test('a message that breaks the wire format is refused', () {
      expect(
        () => TomSecretsCsiMountRequest.decode(Uint8List.fromList([0x0a, 9])),
        throwsFormatException,
      );
    });
  });

  group('the objects of a SecretProviderClass', () {
    test('YAML or JSON, with field and mode', () {
      final objects = TomSecretsCsiObject.parseAll('''
- {ref: team/Api/Token, path: api-token, mode: "0400"}
- {ref: team/Db/Main, field: UserName, path: db/user}
''');
      expect(objects.map((o) => o.path), ['api-token', 'db/user']);
      expect(objects.first.mode, 0x100);
      expect(objects.last.field, 'UserName');
      expect(
        TomSecretsCsiObject.parseAll(
          '[{"ref": "a/b", "path": "x"}]',
        ).single.mode,
        isNull,
      );
    });

    test(
      'a path out of the mount, twice, a bad mode or too many are refused',
      () {
        for (final bad in [
          null,
          '',
          '[]',
          'not: a list',
          '[{ref: a/b, path: /etc/x}]',
          '[{ref: a/b, path: ../x}]',
          '[{ref: a/b, path: x/../y}]',
          '[{ref: a/b, path: x}, {ref: a/c, path: x}]',
          '[{ref: a/b, path: x, mode: "0999"}]',
          '[{ref: a/b, path: x, mode: "01000"}]',
          '[{path: x}]',
          jsonEncode([
            for (var i = 0; i <= TomSecretsCsiObject.maxObjects; i++)
              {'ref': 'a/b', 'path': 'f$i'},
          ]),
        ]) {
          expect(
            () => TomSecretsCsiObject.parseAll(bad),
            _refused(TomSecretsCsiRefusal.invalidArgument, 'objects'),
            reason: '$bad',
          );
        }
      },
    );
  });

  group('the decision', () {
    late _Kubelet kubelet;
    late _Verifier verifier;
    late List<TomSecretsIdentity> asked;
    late List<Map<String, Object?>> answer;

    TomSecretsCsiProvider provider() => TomSecretsCsiProvider(
      cluster: 'demo',
      kubelet: kubelet,
      verifier: verifier,
      values: (identity, refs, timeout) async {
        asked.add(identity);
        return answer;
      },
    );

    setUp(() {
      kubelet = _Kubelet();
      verifier = _Verifier();
      asked = [];
      answer = [
        {
          'op': 'value',
          'value': 'demo-api-token',
          'encoding': 'utf8',
          'version': {'modified': '2026-12-24T10:00:00Z', 'revision': 'r1'},
        },
      ];
    });

    test('the pod named by its token and the kubelet is asked for; the '
        'value is a file with its mode and version', () async {
      final r = await provider().mount(
        TomSecretsCsiMountRequest(attributes: _attributes()),
      );
      expect(r.files.single.path, 'api-token');
      expect(r.files.single.mode, 0x100);
      expect(utf8.decode(r.files.single.contents), 'demo-api-token');
      expect(r.objectVersions.single.version, '2026-12-24T10:00:00Z');
      final identity = asked.single;
      expect(identity.kind, 'csi');
      expect(identity.pod!.accountSubject, 'k8s demo/web/web-api');
      expect(identity.pod!.imageDigest, isNull, reason: 'a tag pins nothing');
      // A k8s grant limited to a program never names the mount.
      final pinned = TomSecretsPodSubject.parse(
        'k8s demo/web/web-api exe /app/server',
      )!;
      expect(pinned.matches(identity.pod!, identity.exe), isFalse);
      expect(
        TomSecretsPodSubject.parse(
          'k8s demo/web/web-api',
        )!.matches(identity.pod!, identity.exe),
        isTrue,
      );
    });

    test('the image digest: the one every container pins, else none', () async {
      kubelet.images = ['r/a@$_digestA', 'r/b@$_digestA'];
      await provider().mount(
        TomSecretsCsiMountRequest(attributes: _attributes()),
      );
      expect(asked.last.pod!.imageDigest, _digestA);
      kubelet.images = ['r/a@$_digestA', 'r/b@$_digestB'];
      await provider().mount(
        TomSecretsCsiMountRequest(attributes: _attributes()),
      );
      expect(asked.last.pod!.imageDigest, isNull);
    });

    test('no token, another pod\'s or another account\'s token, a refused or '
        'unreachable review: refused before anything is asked', () async {
      final p = provider();
      Future<void> mount(String attributes) =>
          p.mount(TomSecretsCsiMountRequest(attributes: attributes));
      await expectLater(
        mount(_attributes(audience: 'other')),
        _refused(TomSecretsCsiRefusal.permissionDenied, 'token'),
      );
      await expectLater(
        mount(_attributes(token: 'demo-token:web:web-api:another-pod')),
        _refused(TomSecretsCsiRefusal.permissionDenied, 'token'),
      );
      await expectLater(
        mount(_attributes(token: 'demo-token:web:batch:$_uid')),
        _refused(TomSecretsCsiRefusal.permissionDenied, 'token'),
      );
      await expectLater(
        mount(_attributes(token: 'forged')),
        _refused(TomSecretsCsiRefusal.permissionDenied, 'token'),
      );
      verifier.unreachable = true;
      await expectLater(
        mount(_attributes()),
        _refused(TomSecretsCsiRefusal.unavailable, 'token'),
      );
      expect(asked, isEmpty);
    });

    test(
      'a pod the kubelet does not know, or names otherwise: refused',
      () async {
        final p = provider();
        kubelet.known = false;
        await expectLater(
          p.mount(TomSecretsCsiMountRequest(attributes: _attributes())),
          _refused(TomSecretsCsiRefusal.permissionDenied, 'unidentifiable'),
        );
        kubelet
          ..known = true
          ..account = 'other';
        await expectLater(
          p.mount(TomSecretsCsiMountRequest(attributes: _attributes())),
          _refused(TomSecretsCsiRefusal.permissionDenied, 'unidentifiable'),
        );
        kubelet.fail = true;
        await expectLater(
          p.mount(TomSecretsCsiMountRequest(attributes: _attributes())),
          _refused(TomSecretsCsiRefusal.unavailable, 'unidentifiable'),
        );
        expect(asked, isEmpty);
      },
    );

    test('one value refused refuses the mount; a binary value is written '
        'as its bytes', () async {
      answer = [
        {
          'op': 'error',
          'kind': 'denied',
          'details': {'reason': 'image'},
        },
      ];
      await expectLater(
        provider().mount(TomSecretsCsiMountRequest(attributes: _attributes())),
        _refused(TomSecretsCsiRefusal.permissionDenied, 'image'),
      );
      answer = [
        {
          'op': 'value',
          'value': base64.encode([0, 1, 2]),
          'encoding': 'base64',
        },
      ];
      final r = await provider().mount(
        TomSecretsCsiMountRequest(attributes: _attributes()),
      );
      expect(r.files.single.contents, [0, 1, 2]);
    });
  });

  group('gRPC on the provider socket', () {
    test('Version and Mount answer; a refusal is a gRPC status the driver '
        'shows', () async {
      final dir = await Directory.systemTemp.createTemp('tsmcsi');
      addTearDown(() => dir.delete(recursive: true));
      var refuse = false;
      final server = await TomSecretsCsiServer.bind(
        '${dir.path}/providers/tsm.sock',
        TomSecretsCsiProvider(
          cluster: 'demo',
          kubelet: _Kubelet(),
          verifier: _Verifier(),
          values: (identity, refs, timeout) async {
            expect(timeout, lessThanOrEqualTo(const Duration(seconds: 18)));
            if (refuse) {
              throw const TomSecretsCsiRefusal(
                TomSecretsCsiRefusal.permissionDenied,
                'denied (pod): the client is refused',
                reason: 'pod',
              );
            }
            return [
              {'op': 'value', 'value': 'demo-api-token', 'encoding': 'utf8'},
            ];
          },
        ),
        version: '0.0.0-test',
      );
      addTearDown(server.close);
      expect(
        File(server.path).statSync().modeString(),
        'rw-------',
        reason: 'only the driver (root) dials it',
      );

      final version = await _call(server.path, 'Version', Uint8List(0));
      expect(version.status, 0);
      expect(utf8.decode(version.message!), contains('v1alpha1'));

      final mounted = await _call(
        server.path,
        'Mount',
        TomSecretsCsiMountRequest(attributes: _attributes()).encode(),
      );
      expect(mounted.status, 0, reason: mounted.grpcMessage);
      final response = TomSecretsCsiMountResponse.decode(mounted.message!);
      expect(utf8.decode(response.files.single.contents), 'demo-api-token');

      refuse = true;
      final refused = await _call(
        server.path,
        'Mount',
        TomSecretsCsiMountRequest(attributes: _attributes()).encode(),
      );
      expect(refused.status, TomSecretsCsiRefusal.permissionDenied);
      expect(refused.grpcMessage, contains('pod'));

      final unknown = await _call(server.path, 'Other', Uint8List(0));
      expect(unknown.status, 12);
    }, testOn: '!windows');
  });

  group('the service', () {
    late Demo demo;
    late TomSecretsAdminClient admin;
    late _Kubelet kubelet;
    late String socket;

    Future<void> start() async {
      demo = await Demo.create();
      kubelet = _Kubelet();
      final dir = await Directory.systemTemp.createTemp('tsmcsi');
      addTearDown(() => dir.delete(recursive: true));
      socket = '${dir.path}/providers/tsm.sock';
      await demo.start(
        policy: null,
        kubernetes: TomSecretsKubernetesNode(
          cluster: 'demo',
          kubelet: kubelet,
          socket: '${dir.path}/n/client.sock',
        ),
        csi: TomSecretsCsiConfig(socket: socket, verifier: _Verifier()),
      );
      admin = await TomSecretsAdminClient.connect(
        demo.runtime(),
        demo.adminKey,
      );
      addTearDown(admin.close);
      await admin.unlock(primaryPassword);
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

    Future<({Uint8List? message, int status, String grpcMessage})> mount() =>
        _call(
          socket,
          'Mount',
          TomSecretsCsiMountRequest(attributes: _attributes()).encode(),
        );

    test('a pod of a granted service account mounts its value; another is '
        'refused (pod); a changed image (image); audited as the pod', () async {
      await start();
      var refused = await mount();
      expect(refused.status, TomSecretsCsiRefusal.permissionDenied);
      expect(refused.grpcMessage, contains('pod'));

      await allow('k8s demo/web/web-api');
      final served = await mount();
      expect(served.status, 0, reason: served.grpcMessage);
      final file = TomSecretsCsiMountResponse.decode(
        served.message!,
      ).files.single;
      expect(file.path, 'api-token');
      expect(utf8.decode(file.contents), 'demo-api-token');

      // A grant pinned to an image: the pod's spec pins another digest.
      await admin.request('grants.revoke', {
        'host': 'demo-host',
        'grantId': ((await admin.request('grants.list'))['grants']! as List)
            .cast<Map>()
            .single['id'],
      });
      await allow('k8s demo/web/web-api image $_digestA');
      kubelet.images = ['registry.example/web-api@$_digestB'];
      refused = await mount();
      expect(refused.status, TomSecretsCsiRefusal.permissionDenied);
      expect(refused.grpcMessage, contains('image'));
      kubelet.images = ['registry.example/web-api@$_digestA'];
      expect((await mount()).status, 0);

      final records =
          (await admin.request('audit.query', {
                'from': DateTime.utc(2000).toIso8601String(),
                'to': DateTime.utc(2100).toIso8601String(),
              }))['records']!
              as List;
      final csi = records.cast<Map>().where(
        (r) => (r['identity'] as Map)['kind'] == 'csi',
      );
      expect(
        csi.map((r) => r['outcome']),
        containsAll(['allowed', 'denied:image']),
      );
      expect(
        csi.every(
          (r) =>
              ((r['identity'] as Map)['pod'] as Map)['pod'] == 'web-api-7f3k',
        ),
        isTrue,
      );
      expect(jsonEncode(records), isNot(contains('demo-api-token')));
    }, testOn: 'linux || mac-os');

    test('locked: unavailable, the driver retries', () async {
      await start();
      await allow('k8s demo/web/web-api');
      await admin.request('lock');
      final r = await mount();
      expect(r.status, TomSecretsCsiRefusal.unavailable, reason: r.grpcMessage);
    }, testOn: 'linux || mac-os');
  });
}
