// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** A service on a Docker host (D-A, protocol.md 6.34): the
/// container a calling process runs in. Its cgroup names the container's
/// id; the host's Docker Engine (`GET /containers/<id>/json` on its socket,
/// read-only) names its Compose project and service (the labels
/// `com.docker.compose.project` and `com.docker.compose.service`), its name
/// and the id of the image it runs. A grant's subject
/// `docker <host>/<project>/<service>` names them (protocol.md 7.3).
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

/// The label Compose writes with a container's project.
const String tomSecretsComposeProjectLabel = 'com.docker.compose.project';

/// The label Compose writes with a container's service.
const String tomSecretsComposeServiceLabel = 'com.docker.compose.service';

final RegExp _dockerScope = RegExp(r'^docker-([0-9a-f]{64})\.scope$');
final RegExp _bareId = RegExp(r'^[0-9a-f]{64}$');

/// The Docker container a process's `/proc/<pid>/cgroup` [text] names: the
/// last path segment `docker-<id>.scope` (the systemd cgroup driver) or a
/// bare 64-digit id right after a `docker` segment (cgroupfs:
/// `/docker/<id>`, nested under a Docker host that is itself a container).
/// The cgroup v2 path first, then the cgroup v1 paths. Null when the
/// process runs in no Docker container (a host process, a Kubernetes pod:
/// its path names `kubepods`, and the node service names it).
String? tomSecretsDockerContainerOfCgroup(String text) {
  final paths = <String>[];
  final v1 = <String>[];
  for (final line in text.split('\n')) {
    if (line.startsWith('0::')) {
      paths.add(line.substring(3));
      continue;
    }
    final parts = line.split(':');
    if (parts.length >= 3) v1.add(parts.sublist(2).join(':'));
  }
  for (final path in [...paths, ...v1]) {
    final segments = path.trim().split('/');
    if (segments.any((s) => s.startsWith('kubepods'))) continue;
    String? found;
    for (var i = 0; i < segments.length; i++) {
      final scope = _dockerScope.firstMatch(segments[i]);
      if (scope != null) {
        found = scope.group(1);
      } else if (i > 0 &&
          segments[i - 1] == 'docker' &&
          _bareId.hasMatch(segments[i])) {
        found = segments[i];
      }
    }
    if (found != null) return found;
  }
  return null;
}

/// The Docker container a client runs in (protocol.md 7.1 `container`), as
/// the host's Docker Engine names it.
final class TomSecretsContainerIdentity {
  /// The container [containerId] ([name]) of the Compose [service] in
  /// [project] on [host], running the image [image] whose id is
  /// [imageDigest] (`sha256:<hex>`); the client's program file hashes to
  /// [exeHash] (SHA-256 hex, read through `/proc/<pid>/root`; null when it
  /// could not be read).
  const TomSecretsContainerIdentity({
    required this.host,
    required this.project,
    required this.service,
    required this.containerId,
    required this.name,
    this.image,
    this.imageDigest,
    this.exeHash,
  });

  /// The Docker host's name, as its service is configured
  /// (`TSM_DOCKER_HOST`).
  final String host;

  /// The Compose project (`com.docker.compose.project`).
  final String project;

  /// The Compose service (`com.docker.compose.service`).
  final String service;

  /// The container's id (64 hex digits).
  final String containerId;

  /// The container's name.
  final String name;

  /// The image as the container names it (`Config.Image`).
  final String? image;

  /// The id of the image the container runs (`sha256:<hex>`, the image's
  /// content-addressed id, `docker image inspect --format '{{.Id}}'`).
  final String? imageDigest;

  /// The SHA-256 (hex) of the client's program file in the container's file
  /// system: a program replaced in a writable layer has another.
  final String? exeHash;

  /// The same container with the program's hash [hash].
  TomSecretsContainerIdentity withExeHash(String? hash) =>
      TomSecretsContainerIdentity(
        host: host,
        project: project,
        service: service,
        containerId: containerId,
        name: name,
        image: image,
        imageDigest: imageDigest,
        exeHash: hash,
      );

  /// `docker <host>/<project>/<service>`: the subject a grant of the
  /// Compose service starts with.
  String get serviceSubject => 'docker $host/$project/$service';

  /// The protocol's `container` object (7.1).
  Map<String, Object?> toJson() => {
    'host': host,
    'project': project,
    'service': service,
    'containerId': containerId,
    'name': name,
    'image': ?image,
    'imageDigest': ?imageDigest,
    'exeHash': ?exeHash,
  };

  /// From [toJson]; throws [FormatException] for a record that is no
  /// container.
  factory TomSecretsContainerIdentity.fromJson(Map<String, Object?> json) {
    String text(String name) => switch (json[name]) {
      final String v when v.isNotEmpty => v,
      _ => throw FormatException('a container names $name'),
    };
    return TomSecretsContainerIdentity(
      host: text('host'),
      project: text('project'),
      service: text('service'),
      containerId: text('containerId'),
      name: text('name'),
      image: json['image'] as String?,
      imageDigest: json['imageDigest'] as String?,
      exeHash: json['exeHash'] as String?,
    );
  }
}

/// A `docker` grant subject (protocol.md 7.3):
/// `docker <host>/<project>/<service>`, then optionally ` image <digest>`
/// (only that image) and ` exe <path>` (only that program of the container,
/// its path inside the container), the path optionally followed by
/// ` sha256:<hex>` (only that file).
final class TomSecretsDockerSubject {
  /// The subject of [service] in [project] on [host].
  const TomSecretsDockerSubject({
    required this.host,
    required this.project,
    required this.service,
    this.imageDigest,
    this.exe,
    this.exeHash,
  });

  /// The Docker host.
  final String host;

  /// The Compose project.
  final String project;

  /// The Compose service.
  final String service;

  /// The image id it is pinned to, or null.
  final String? imageDigest;

  /// The program it is limited to, or null.
  final String? exe;

  /// The SHA-256 (hex) the program file must have, or null.
  final String? exeHash;

  // Compose's project names: lower-case letters, digits, `-` and `_`,
  // starting with a letter or digit; service names also take `.`.
  static final RegExp _name = RegExp(r'^[a-z0-9][a-z0-9._-]*$');
  static final RegExp _host = RegExp(r'^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$');
  static final RegExp _digest = RegExp(r'^sha256:[0-9a-f]{64}$');
  static final RegExp _exeHash = RegExp(r' sha256:([0-9a-f]{64})$');

  /// Whether [name] is a Docker host's name a subject takes.
  static bool isHostName(String name) => _host.hasMatch(name);

  /// The subject [text] names, or null when it is no `docker` subject.
  static TomSecretsDockerSubject? parse(String text) {
    if (!text.startsWith('docker ')) return null;
    var rest = text.substring(7);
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
    String? digest;
    final imageAt = rest.indexOf(' image ');
    if (imageAt >= 0) {
      digest = rest.substring(imageAt + 7);
      rest = rest.substring(0, imageAt);
      if (!_digest.hasMatch(digest)) return null;
    }
    final parts = rest.split('/');
    if (parts.length != 3 ||
        !_host.hasMatch(parts[0]) ||
        !_name.hasMatch(parts[1]) ||
        !_name.hasMatch(parts[2])) {
      return null;
    }
    return TomSecretsDockerSubject(
      host: parts[0],
      project: parts[1],
      service: parts[2],
      imageDigest: digest,
      exe: exe,
      exeHash: exeHash,
    );
  }

  /// Its text.
  String get text =>
      'docker $host/$project/$service'
      '${imageDigest == null ? '' : ' image $imageDigest'}'
      '${exe == null ? '' : ' exe $exe'}'
      '${exe == null || exeHash == null ? '' : ' sha256:$exeHash'}';

  /// Whether it names [container] running [programExe] (a path inside the
  /// container), whose file has the hash it pins.
  bool matches(TomSecretsContainerIdentity container, String programExe) =>
      namesServiceOf(container) &&
      (imageDigest == null || container.imageDigest == imageDigest) &&
      (exe == null || programExe == exe) &&
      (exeHash == null || container.exeHash == exeHash);

  /// Whether it names [container]'s Compose service, whatever the image and
  /// the program: such a grant admits the container to the host's socket.
  bool namesServiceOf(TomSecretsContainerIdentity container) =>
      container.host == host &&
      container.project == project &&
      container.service == service;
}

/// Where a container's inspection comes from: the host's Docker Engine, or
/// a test's recorded answer.
abstract interface class TomSecretsDockerEngineSource {
  /// The Engine's `GET /containers/<id>/json` answer, or null when it knows
  /// no such container.
  Future<Map<String, Object?>?> inspect(String containerId);
}

/// The host's Docker Engine API on its Unix socket (`/var/run/docker.sock`),
/// read-only: one `GET /containers/<id>/json` per new container.
final class TomSecretsDockerEngine implements TomSecretsDockerEngineSource {
  /// The Engine at [socket].
  TomSecretsDockerEngine({
    this.socket = defaultSocket,
    this.timeout = const Duration(seconds: 5),
  });

  /// The Engine's default socket.
  static const String defaultSocket = '/var/run/docker.sock';

  /// The Engine's socket.
  final String socket;

  /// How long one request may take.
  final Duration timeout;

  static final RegExp _id = RegExp(r'^[0-9a-f]{64}$');

  @override
  Future<Map<String, Object?>?> inspect(String containerId) async {
    if (!_id.hasMatch(containerId)) return null;
    final s = await Socket.connect(
      InternetAddress(socket, type: InternetAddressType.unix),
      0,
      timeout: timeout,
    );
    try {
      s.write(
        'GET /containers/$containerId/json HTTP/1.0\r\n'
        'Host: docker\r\nAccept: application/json\r\n\r\n',
      );
      await s.flush();
      final bytes = <int>[];
      await s.timeout(timeout).forEach(bytes.addAll);
      final text = utf8.decode(bytes, allowMalformed: true);
      final end = text.indexOf('\r\n\r\n');
      if (end < 0) throw const HttpException('docker: no response');
      final status = text.substring(0, text.indexOf('\r\n')).split(' ');
      final code = status.length > 1 ? int.tryParse(status[1]) : null;
      if (code == 404) return null;
      if (code != 200) throw HttpException('docker: $code');
      var body = text.substring(end + 4);
      final head = text.substring(0, end).toLowerCase();
      if (head.contains('transfer-encoding: chunked')) body = _unchunk(body);
      return (jsonDecode(body) as Map).cast<String, Object?>();
    } finally {
      s.destroy();
    }
  }

  static String _unchunk(String body) {
    final out = StringBuffer();
    var at = 0;
    while (at < body.length) {
      final line = body.indexOf('\r\n', at);
      if (line < 0) break;
      final size = int.parse(body.substring(at, line).trim(), radix: 16);
      if (size == 0) break;
      out.write(body.substring(line + 2, line + 2 + size));
      at = line + 2 + size + 2;
    }
    return out.toString();
  }
}

/// A Docker host's settings, from its service's environment.
final class TomSecretsDockerHost {
  /// The Docker host [host] whose Engine [engine] names its containers; the
  /// client endpoint for containers at [socket].
  const TomSecretsDockerHost({
    required this.host,
    required this.engine,
    required this.socket,
  });

  /// The host's name (a grant's `docker <host>/...`).
  final String host;

  /// The host's Docker Engine.
  final TomSecretsDockerEngineSource engine;

  /// The client socket the containers reach (`/run/tsm/client.sock`, bind
  /// mounted read-only into the containers that may use it).
  final String socket;

  /// The default client socket for containers.
  static const String defaultSocket = '/run/tsm/client.sock';

  /// The settings of [environment], or null when it names no Docker host
  /// (`TSM_DOCKER_HOST`): `TSM_DOCKER_SOCKET` (the Engine's socket, default
  /// `/var/run/docker.sock`), `TSM_NODE_SOCKET` (the containers' client
  /// socket). Throws [FormatException] for a host name a subject does not
  /// take, or with `TSM_KUBERNETES_CLUSTER` too (a node serves pods or
  /// containers, not both).
  static TomSecretsDockerHost? fromEnvironment(
    Map<String, String> environment,
  ) {
    final host = environment['TSM_DOCKER_HOST'];
    if (host == null || host.isEmpty) return null;
    if (!TomSecretsDockerSubject.isHostName(host)) {
      throw FormatException('TSM_DOCKER_HOST is no host name: $host');
    }
    if ((environment['TSM_KUBERNETES_CLUSTER'] ?? '').isNotEmpty) {
      throw const FormatException(
        'TSM_DOCKER_HOST and TSM_KUBERNETES_CLUSTER: a service serves a '
        'Docker host or a Kubernetes node, not both',
      );
    }
    return TomSecretsDockerHost(
      host: host,
      engine: TomSecretsDockerEngine(
        socket:
            environment['TSM_DOCKER_SOCKET'] ??
            TomSecretsDockerEngine.defaultSocket,
      ),
      socket: environment['TSM_NODE_SOCKET'] ?? defaultSocket,
    );
  }
}

/// Resolves a container id to its container through the Docker Engine.
/// Inspections are kept per id (a container's labels and image never
/// change); a miss is asked again, every [minRefresh], for up to
/// [patience].
final class TomSecretsContainerResolver {
  /// A resolver for [host] reading [engine].
  TomSecretsContainerResolver({
    required this.host,
    required this.engine,
    this.minRefresh = const Duration(milliseconds: 500),
    this.patience = const Duration(seconds: 3),
  });

  /// The Docker host's name.
  final String host;

  /// The Engine.
  final TomSecretsDockerEngineSource engine;

  /// How soon a miss is asked again.
  final Duration minRefresh;

  /// How long a miss is asked again before the container is unknown.
  final Duration patience;

  final Map<String, TomSecretsContainerIdentity> _known = {};

  static final RegExp _digest = RegExp(r'^sha256:[0-9a-f]{64}$');

  /// The container [containerId], or null when the Engine does not know it
  /// within [patience], cannot be read, or names no Compose project and
  /// service (a container started by hand: no subject names it).
  Future<TomSecretsContainerIdentity?> resolve(String containerId) async {
    if (_known[containerId] case final known?) return known;
    final waited = Stopwatch()..start();
    while (true) {
      Map<String, Object?>? inspected;
      try {
        inspected = await engine.inspect(containerId);
      } on Object {
        inspected = null;
      }
      if (inspected != null) {
        final identity = _identityOf(containerId, inspected);
        if (identity != null) _known[containerId] = identity;
        return identity;
      }
      if (waited.elapsed + minRefresh > patience) return null;
      await Future<void>.delayed(minRefresh);
    }
  }

  TomSecretsContainerIdentity? _identityOf(
    String containerId,
    Map<String, Object?> inspected,
  ) {
    final config = (inspected['Config'] as Map?) ?? const {};
    final labels = (config['Labels'] as Map?) ?? const {};
    final project = labels[tomSecretsComposeProjectLabel];
    final service = labels[tomSecretsComposeServiceLabel];
    if (project is! String || service is! String) return null;
    if (TomSecretsDockerSubject.parse('docker $host/$project/$service') ==
        null) {
      return null;
    }
    final name = switch (inspected['Name']) {
      final String n when n.startsWith('/') => n.substring(1),
      final String n => n,
      _ => containerId.substring(0, 12),
    };
    final imageId = inspected['Image'];
    return TomSecretsContainerIdentity(
      host: host,
      project: project,
      service: service,
      containerId: containerId,
      name: name,
      image: config['Image'] as String?,
      imageDigest: imageId is String && _digest.hasMatch(imageId)
          ? imageId
          : null,
    );
  }
}
