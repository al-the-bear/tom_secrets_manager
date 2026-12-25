// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The node service (K-A, protocol.md 6.29): the pod a calling
/// process runs in. Its cgroup names the pod's UID and the container; the
/// node's own kubelet (`/pods` on its authenticated port, read-only) names
/// the pod's namespace, service account, name and each container's image
/// digest. A grant's subject `k8s <cluster>/<namespace>/<serviceAccount>`
/// names them (protocol.md 7.3).
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'identity.dart';
import 'peer_identity.dart';

/// The pod a process's cgroup names: its UID and, when the path names one,
/// its container's id.
typedef TomSecretsPodRef = ({String podUid, String? containerId});

final RegExp _podSegment = RegExp(
  r'(?:^|[-_])pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}'
  r'[-_][0-9a-f]{12})(?:\.slice)?$',
);

final RegExp _containerSegment = RegExp(
  r'^(?:(?:cri-containerd|containerd|crio|docker|cri-o)-)?([0-9a-f]{64})'
  r'(?:\.scope)?$',
);

/// The pod and container of a process from its `/proc/<pid>/cgroup` [text]:
/// the cgroup v2 path (`0::<path>`), else the first cgroup v1 path that
/// names a pod. The pod is the first path segment naming one
/// (`kubepods-burstable-pod<uid>.slice` with the systemd driver,
/// `pod<uid>` with cgroupfs, nested under a node's own slice in kind), the
/// container the segment after it (`cri-containerd-<id>.scope`,
/// `crio-<id>.scope`, `docker-<id>.scope` or the bare id). Null when the
/// process runs in no pod.
TomSecretsPodRef? tomSecretsPodOfCgroup(String text) {
  final v2 = <String>[];
  final v1 = <String>[];
  for (final line in text.split('\n')) {
    if (line.startsWith('0::')) {
      v2.add(line.substring(3));
      continue;
    }
    final parts = line.split(':');
    if (parts.length >= 3) v1.add(parts.sublist(2).join(':'));
  }
  // A hybrid host's v2 line may be the root while v1 names the pod.
  for (final path in [...v2, ...v1]) {
    final found = _podOfPath(path);
    if (found != null) return found;
  }
  return null;
}

TomSecretsPodRef? _podOfPath(String path) {
  final segments = path.trim().split('/');
  for (var i = 0; i < segments.length; i++) {
    final pod = _podSegment.firstMatch(segments[i]);
    if (pod == null) continue;
    String? container;
    if (i + 1 < segments.length) {
      container = _containerSegment.firstMatch(segments[i + 1])?.group(1);
    }
    return (podUid: pod.group(1)!.replaceAll('_', '-'), containerId: container);
  }
  return null;
}

/// The pod a client runs in (protocol.md 7.1 `pod`), as the kubelet names
/// it.
final class TomSecretsPodIdentity {
  /// The pod [pod] (UID [podUid]) of [namespace] in [cluster], running as
  /// [serviceAccount]; the client's [container] runs [image], whose digest
  /// is [imageDigest] (`sha256:<hex>`, null when the kubelet names none);
  /// the client's program file hashes to [exeHash] (SHA-256 hex, read
  /// through `/proc/<pid>/root`; null when it could not be read).
  const TomSecretsPodIdentity({
    required this.cluster,
    required this.namespace,
    required this.serviceAccount,
    required this.pod,
    required this.podUid,
    required this.container,
    this.image,
    this.imageDigest,
    this.exeHash,
  });

  /// The cluster's name, as the node service is configured
  /// (`TSM_KUBERNETES_CLUSTER`).
  final String cluster;

  /// The pod's namespace.
  final String namespace;

  /// The pod's service account.
  final String serviceAccount;

  /// The pod's name.
  final String pod;

  /// The pod's UID.
  final String podUid;

  /// The container's name.
  final String container;

  /// The container's image, as the pod names it.
  final String? image;

  /// The digest of the image the container runs (`sha256:<hex>`).
  final String? imageDigest;

  /// The SHA-256 (hex) of the client's program file as the node reads it in
  /// the container's file system: a program replaced in a writable layer
  /// has another.
  final String? exeHash;

  /// The same pod with the program's hash [hash].
  TomSecretsPodIdentity withExeHash(String? hash) => TomSecretsPodIdentity(
    cluster: cluster,
    namespace: namespace,
    serviceAccount: serviceAccount,
    pod: pod,
    podUid: podUid,
    container: container,
    image: image,
    imageDigest: imageDigest,
    exeHash: hash,
  );

  /// `k8s <cluster>/<namespace>/<serviceAccount>`: the subject a grant of
  /// the pod's service account starts with.
  String get accountSubject => 'k8s $cluster/$namespace/$serviceAccount';

  /// The protocol's `pod` object (7.1).
  Map<String, Object?> toJson() => {
    'cluster': cluster,
    'namespace': namespace,
    'serviceAccount': serviceAccount,
    'pod': pod,
    'podUid': podUid,
    'container': container,
    'image': ?image,
    'imageDigest': ?imageDigest,
    'exeHash': ?exeHash,
  };

  /// From [toJson]; throws [FormatException] for a record that is no pod.
  factory TomSecretsPodIdentity.fromJson(Map<String, Object?> json) {
    String text(String name) => switch (json[name]) {
      final String v when v.isNotEmpty => v,
      _ => throw FormatException('a pod names $name'),
    };
    return TomSecretsPodIdentity(
      cluster: text('cluster'),
      namespace: text('namespace'),
      serviceAccount: text('serviceAccount'),
      pod: text('pod'),
      podUid: text('podUid'),
      container: text('container'),
      image: json['image'] as String?,
      imageDigest: json['imageDigest'] as String?,
      exeHash: json['exeHash'] as String?,
    );
  }
}

/// A `k8s` grant subject (protocol.md 7.3):
/// `k8s <cluster>/<namespace>/<serviceAccount>`, then optionally
/// ` image <digest>` (only that image) or **[D]** ` signer <identity>|<issuer>`
/// (any image a Sigstore signature of that identity and OIDC issuer signs,
/// protocol.md 6.31), and ` exe <path>` (only that
/// program of the container, its path inside the container), the path
/// optionally followed by ` sha256:<hex>` (only that file: a program
/// replaced in the container's writable layer is refused).
final class TomSecretsPodSubject {
  /// The subject of [serviceAccount] in [namespace] of [cluster].
  const TomSecretsPodSubject({
    required this.cluster,
    required this.namespace,
    required this.serviceAccount,
    this.imageDigest,
    this.signer,
    this.exe,
    this.exeHash,
  });

  /// **[D]** The Sigstore signer (`<identity>|<issuer>`) its images must be
  /// signed by, or null; never with [imageDigest].
  final String? signer;

  /// The cluster.
  final String cluster;

  /// The namespace.
  final String namespace;

  /// The service account.
  final String serviceAccount;

  /// The image digest it is pinned to, or null.
  final String? imageDigest;

  /// The program it is limited to, or null.
  final String? exe;

  /// The SHA-256 (hex) the program file must have, or null.
  final String? exeHash;

  static final RegExp _name = RegExp(r'^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$');
  static final RegExp _digest = RegExp(r'^sha256:[0-9a-f]{64}$');
  static final RegExp _exeHash = RegExp(r' sha256:([0-9a-f]{64})$');

  /// The subject [text] names, or null when it is no `k8s` subject.
  static TomSecretsPodSubject? parse(String text) {
    if (!text.startsWith('k8s ')) return null;
    var rest = text.substring(4);
    String? exe;
    String? exeHash;
    final exeAt = rest.indexOf(' exe ');
    if (exeAt >= 0) {
      exe = rest.substring(exeAt + 5);
      rest = rest.substring(0, exeAt);
      if (_exeHash.firstMatch(exe) case final m?) {
        exeHash = m.group(1);
        exe = exe.substring(0, m.start);
      }
      if (!exe.startsWith('/')) return null;
    }
    String? signer;
    final signerAt = rest.indexOf(' signer ');
    if (signerAt >= 0) {
      signer = rest.substring(signerAt + 8);
      rest = rest.substring(0, signerAt);
      final bar = signer.indexOf('|');
      if (bar <= 0 || bar == signer.length - 1 || signer.contains(' ')) {
        return null;
      }
    }
    String? digest;
    final imageAt = rest.indexOf(' image ');
    if (imageAt >= 0) {
      digest = rest.substring(imageAt + 7);
      rest = rest.substring(0, imageAt);
      if (!_digest.hasMatch(digest) || signer != null) return null;
    }
    final parts = rest.split('/');
    if (parts.length != 3 || parts.any((p) => !_name.hasMatch(p))) {
      return null;
    }
    return TomSecretsPodSubject(
      cluster: parts[0],
      namespace: parts[1],
      serviceAccount: parts[2],
      imageDigest: digest,
      signer: signer,
      exe: exe,
      exeHash: exeHash,
    );
  }

  /// Its text.
  String get text =>
      'k8s $cluster/$namespace/$serviceAccount'
      '${imageDigest == null ? '' : ' image $imageDigest'}'
      '${signer == null ? '' : ' signer $signer'}'
      '${exe == null ? '' : ' exe $exe'}'
      '${exe == null || exeHash == null ? '' : ' sha256:$exeHash'}';

  /// Whether it names [pod] running [programExe] (a path inside the
  /// container), whose file has the hash it pins.
  bool matches(TomSecretsPodIdentity pod, String programExe) =>
      pod.cluster == cluster &&
      pod.namespace == namespace &&
      pod.serviceAccount == serviceAccount &&
      (imageDigest == null || pod.imageDigest == imageDigest) &&
      (exe == null || programExe == exe) &&
      (exeHash == null || pod.exeHash == exeHash);

  /// Whether it names [pod]'s service account, whatever the image and the
  /// program: such a grant admits the pod to the node socket.
  bool namesAccountOf(TomSecretsPodIdentity pod) =>
      pod.cluster == cluster &&
      pod.namespace == namespace &&
      pod.serviceAccount == serviceAccount;
}

/// Where the pod list comes from: the node's kubelet, or a test's recorded
/// answer.
abstract interface class TomSecretsKubeletSource {
  /// The kubelet's `/pods` answer (a `PodList`).
  Future<Map<String, Object?>> pods();
}

/// The node's own kubelet (`GET <url>/pods`), authenticated with the
/// service account's projected token, which the kubelet authorizes as
/// `nodes/proxy` `get` (the chart's ClusterRole). Read-only.
final class TomSecretsKubeletClient implements TomSecretsKubeletSource {
  /// The kubelet at [url] (`https://<node address>:10250`), the token read
  /// from [tokenPath] at each request (it is rotated), its certificate
  /// checked against [caPath] (null: the system's roots) unless
  /// [insecureTls] (a kubelet serving a self-signed certificate, reached
  /// on the node's own address).
  TomSecretsKubeletClient({
    required this.url,
    required this.tokenPath,
    this.caPath,
    this.insecureTls = false,
    this.timeout = const Duration(seconds: 5),
  });

  /// The kubelet's base URL.
  final Uri url;

  /// The service account token's file.
  final String tokenPath;

  /// The CA certificate (PEM) the kubelet's certificate is checked against.
  final String? caPath;

  /// Whether the kubelet's certificate is not checked.
  final bool insecureTls;

  /// How long one request may take.
  final Duration timeout;

  HttpClient? _client;

  HttpClient get _http {
    final existing = _client;
    if (existing != null) return existing;
    final context = SecurityContext(withTrustedRoots: caPath == null);
    if (caPath != null) context.setTrustedCertificates(caPath!);
    final client = HttpClient(context: context)
      ..connectionTimeout = timeout
      ..badCertificateCallback = insecureTls ? (_, _, _) => true : null;
    return _client = client;
  }

  @override
  Future<Map<String, Object?>> pods() async {
    final token = (await File(tokenPath).readAsString()).trim();
    final request = await _http.getUrl(url.resolve('/pods')).timeout(timeout);
    request.headers
      ..set(HttpHeaders.authorizationHeader, 'Bearer $token')
      ..set(HttpHeaders.acceptHeader, 'application/json');
    final response = await request.close().timeout(timeout);
    final body = await response.transform(utf8.decoder).join().timeout(timeout);
    if (response.statusCode != 200) {
      throw HttpException('kubelet /pods: ${response.statusCode}', uri: url);
    }
    return (jsonDecode(body) as Map).cast<String, Object?>();
  }

  /// Closes its connections.
  void close() => _client?.close(force: true);
}

/// The node service's Kubernetes settings, from its environment: a node
/// service (K-A, a [kubelet]) or a sidecar (K-C, its own [sidecar] pod).
final class TomSecretsKubernetesNode {
  /// A node of [cluster] whose kubelet [kubelet] names its pods, or a
  /// sidecar serving the one pod [sidecar] (K-C, no kubelet); the client
  /// endpoint for pods at [socket].
  const TomSecretsKubernetesNode({
    required this.cluster,
    required this.kubelet,
    required this.socket,
    this.sidecar,
  }) : assert((kubelet == null) != (sidecar == null));

  /// The cluster's name (a grant's `k8s <cluster>/...`).
  final String cluster;

  /// The kubelet (a node service); null for a sidecar.
  final TomSecretsKubeletSource? kubelet;

  /// **[D]** The pod a sidecar runs in (K-C, protocol.md 6.29): every peer
  /// of the pods' endpoint is this pod; null for a node service.
  final TomSecretsPodIdentity? sidecar;

  /// The client socket the pods reach (`/run/tsm/client.sock`).
  final String socket;

  /// The default client socket for pods.
  static const String defaultSocket = '/run/tsm/client.sock';

  /// The default token file (the pod's projected service account token).
  static const String defaultTokenPath =
      '/var/run/secrets/kubernetes.io/serviceaccount/token';

  /// The settings of [environment], or null when it names no cluster
  /// (`TSM_KUBERNETES_CLUSTER`): `TSM_KUBELET_URL` (default
  /// `https://$TSM_NODE_IP:10250`), `TSM_KUBELET_TOKEN_PATH`,
  /// `TSM_KUBELET_CA`, `TSM_KUBELET_INSECURE_TLS` (`true`),
  /// `TSM_NODE_SOCKET`. With `TSM_KUBERNETES_SIDECAR=1` a sidecar (K-C)
  /// instead: its pod from `TSM_POD_NAME`, `TSM_POD_NAMESPACE`,
  /// `TSM_POD_UID` and `TSM_POD_SERVICE_ACCOUNT` (the downward API), no
  /// kubelet. Throws [FormatException] when a cluster is named without a
  /// way to the kubelet, or a sidecar without its pod.
  static TomSecretsKubernetesNode? fromEnvironment(
    Map<String, String> environment,
  ) {
    final cluster = environment['TSM_KUBERNETES_CLUSTER'];
    if (cluster == null || cluster.isEmpty) return null;
    if (TomSecretsPodSubject.parse('k8s $cluster/a/b') == null) {
      throw FormatException('TSM_KUBERNETES_CLUSTER is no name: $cluster');
    }
    if (environment['TSM_KUBERNETES_SIDECAR'] == '1') {
      String required(String name) => switch (environment[name]) {
        final String v when v.isNotEmpty => v,
        _ => throw FormatException(
          'a sidecar (TSM_KUBERNETES_SIDECAR) needs $name',
        ),
      };
      final namespace = required('TSM_POD_NAMESPACE');
      final account = required('TSM_POD_SERVICE_ACCOUNT');
      if (TomSecretsPodSubject.parse('k8s $cluster/$namespace/$account') ==
          null) {
        throw FormatException('no pod subject: $namespace/$account');
      }
      return TomSecretsKubernetesNode(
        cluster: cluster,
        kubelet: null,
        socket: environment['TSM_NODE_SOCKET'] ?? defaultSocket,
        sidecar: TomSecretsPodIdentity(
          cluster: cluster,
          namespace: namespace,
          serviceAccount: account,
          pod: required('TSM_POD_NAME'),
          podUid: required('TSM_POD_UID'),
          container: TomSecretsSidecarPeerMeasurer.anyContainer,
        ),
      );
    }
    final nodeIp = environment['TSM_NODE_IP'];
    final url =
        environment['TSM_KUBELET_URL'] ??
        (nodeIp == null || nodeIp.isEmpty
            ? throw const FormatException(
                'TSM_KUBERNETES_CLUSTER needs TSM_KUBELET_URL or TSM_NODE_IP',
              )
            : 'https://${nodeIp.contains(':') ? '[$nodeIp]' : nodeIp}:10250');
    return TomSecretsKubernetesNode(
      cluster: cluster,
      kubelet: TomSecretsKubeletClient(
        url: Uri.parse(url),
        tokenPath: environment['TSM_KUBELET_TOKEN_PATH'] ?? defaultTokenPath,
        caPath: environment['TSM_KUBELET_CA'],
        insecureTls: environment['TSM_KUBELET_INSECURE_TLS'] == 'true',
      ),
      socket: environment['TSM_NODE_SOCKET'] ?? defaultSocket,
    );
  }
}

/// Resolves a [TomSecretsPodRef] to its pod through the kubelet's pod list,
/// fetched again on a miss at most every [minRefresh]. A container that has
/// just started may connect before the kubelet's list names it (its status
/// is written a moment later): a miss is asked again, every [minRefresh],
/// for up to [patience].
final class TomSecretsPodResolver {
  /// A resolver for [cluster] reading [source].
  TomSecretsPodResolver({
    required this.cluster,
    required this.source,
    this.minRefresh = const Duration(milliseconds: 500),
    this.patience = const Duration(seconds: 6),
    DateTime Function()? clock,
  }) : _clock = clock ?? DateTime.now;

  /// The cluster's name.
  final String cluster;

  /// The pod list.
  final TomSecretsKubeletSource source;

  /// How soon a miss may fetch the list again.
  final Duration minRefresh;

  /// How long a miss is asked again before the pod is unknown (real time).
  final Duration patience;

  final DateTime Function() _clock;
  Map<String, Map<String, Object?>> _byUid = const {};
  DateTime? _fetched;
  Future<void>? _fetching;

  /// The pod of [ref], or null when the kubelet does not know it (or its
  /// container) within [patience], or cannot be read.
  Future<TomSecretsPodIdentity?> resolve(TomSecretsPodRef ref) async {
    final waited = Stopwatch()..start();
    while (true) {
      final known = _byUid[ref.podUid];
      if (known != null && _hasContainer(known, ref.containerId)) {
        return _identityOf(known, ref.containerId);
      }
      final last = _fetched;
      if (last == null || _clock().difference(last) >= minRefresh) {
        try {
          await (_fetching ??= _fetch().whenComplete(() => _fetching = null));
        } on Object {
          return null;
        }
        final pod = _byUid[ref.podUid];
        if (pod != null && _hasContainer(pod, ref.containerId)) {
          return _identityOf(pod, ref.containerId);
        }
      }
      if (waited.elapsed + minRefresh > patience) {
        final pod = _byUid[ref.podUid];
        return pod == null ? null : _identityOf(pod, ref.containerId);
      }
      await Future<void>.delayed(minRefresh);
    }
  }

  Future<void> _fetch() async {
    final list = await source.pods();
    final items = (list['items'] as List?) ?? const [];
    _byUid = {
      for (final item in items.whereType<Map>())
        if (((item['metadata'] as Map?)?['uid']) case final String uid)
          uid: item.cast<String, Object?>(),
    };
    _fetched = _clock();
  }

  static Iterable<Map> _statuses(Map<String, Object?> pod) sync* {
    final status = (pod['status'] as Map?) ?? const {};
    for (final key in const [
      'containerStatuses',
      'initContainerStatuses',
      'ephemeralContainerStatuses',
    ]) {
      yield* ((status[key] as List?) ?? const []).whereType<Map>();
    }
  }

  static String? _idOf(Map status) => switch (status['containerID']) {
    final String id when id.contains('://') => id.substring(
      id.indexOf('://') + 3,
    ),
    _ => null,
  };

  static bool _hasContainer(Map<String, Object?> pod, String? containerId) =>
      containerId == null || _statuses(pod).any((s) => _idOf(s) == containerId);

  static final RegExp _digest = RegExp(r'sha256:[0-9a-f]{64}$');

  TomSecretsPodIdentity? _identityOf(
    Map<String, Object?> pod,
    String? containerId,
  ) {
    final meta = (pod['metadata'] as Map?) ?? const {};
    final spec = (pod['spec'] as Map?) ?? const {};
    final namespace = meta['namespace'];
    final name = meta['name'];
    final uid = meta['uid'];
    if (namespace is! String || name is! String || uid is! String) {
      return null;
    }
    // The container: by its id; a cgroup naming none (a pod-level process)
    // only in a pod of one container.
    final statuses = _statuses(pod).toList();
    final Map status;
    if (containerId != null) {
      final found = statuses.where((s) => _idOf(s) == containerId);
      if (found.isEmpty) return null;
      status = found.first;
    } else if (statuses.length == 1) {
      status = statuses.single;
    } else {
      return null;
    }
    final container = status['name'];
    if (container is! String) return null;
    final imageId = status['imageID'];
    return TomSecretsPodIdentity(
      cluster: cluster,
      namespace: namespace,
      serviceAccount: switch (spec['serviceAccountName']) {
        final String sa when sa.isNotEmpty => sa,
        _ => 'default',
      },
      pod: name,
      podUid: uid,
      container: container,
      image: status['image'] as String?,
      imageDigest: imageId is String
          ? _digest.firstMatch(imageId)?.group(0)
          : null,
    );
  }
}

/// **[D]** The peers of a sidecar's endpoint (K-C, protocol.md 6.29): its
/// socket lies in an `emptyDir` only the containers of its own pod mount, so
/// every peer is that pod ([pod]), whatever OS user it runs as. Neither the
/// program nor its container is named (the pod's containers need not share
/// a PID namespace, so the peer's process may not be visible): a `k8s`
/// grant of the pod's service account names it, one limited to a program
/// (`exe`) or pinned to an image never does.
final class TomSecretsSidecarPeerMeasurer implements TomSecretsPeerMeasurer {
  /// The measurer of a sidecar in [pod].
  const TomSecretsSidecarPeerMeasurer(this.pod);

  /// The container a sidecar's peer is named with: any container of the
  /// pod (no container name, which has no parentheses).
  static const String anyContainer = '(pod)';

  /// The sidecar's pod.
  final TomSecretsPodIdentity pod;

  @override
  Future<TomSecretsPeerMeasurement> measure(Socket socket) async {
    int pid;
    Object? uid;
    try {
      if (Platform.isLinux) {
        // SO_PEERCRED: the peer's pid in this PID namespace (0 when the
        // peer's container has its own) and its uid.
        final raw = socket.getRawOption(RawSocketOption(1, 17, Uint8List(12)));
        final data = ByteData.sublistView(raw);
        pid = data.getInt32(0, Endian.host);
        uid = data.getUint32(4, Endian.host);
      } else {
        // Elsewhere (a test's service): the OS's peer credentials.
        final peer = tomSecretsPeerOf(socket);
        if (peer == null) {
          return const TomSecretsPeerRefused('unidentifiable', 'no peer');
        }
        (pid, uid) = (peer.pid, peer.uid);
      }
    } on Object catch (e) {
      return TomSecretsPeerRefused('unidentifiable', 'peer: ${e.runtimeType}');
    }
    return TomSecretsPeerMeasured(
      TomSecretsIdentity(
        kind: 'pod',
        exe: '',
        args: const [],
        cwd: '/',
        uid: uid ?? -1,
        pid: pid > 0 ? pid : null,
        pod: pod,
      ),
    );
  }
}
