// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** K-B, the Secrets Store CSI provider of the node service
/// (protocol.md 6.29): the provider interface of the Kubernetes Secrets
/// Store CSI driver (`v1alpha1.CSIDriverProvider`, `Version` and `Mount`),
/// served as gRPC over a Unix socket in the driver's provider folder. A
/// `SecretProviderClass` of provider `tsm` names tsm references in its
/// parameter `objects`; the driver passes the pod's details and its
/// service-account token; the provider checks the token (TokenReview or the
/// issuer's keys), names the pod through the node's kubelet, and asks for
/// the values as that pod (the `k8s` grants of K-A decide); the driver
/// writes them into the pod's tmpfs mount, and its rotation calls `Mount`
/// again.
///
/// gRPC is spoken directly over HTTP/2 (`package:http2`): unary calls only,
/// uncompressed messages, the few protobuf messages of the interface
/// encoded by hand.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/io_client.dart' as http_io;
import 'package:http2/transport.dart';
import 'package:tom_core_cloud_credentials/tom_core_cloud_credentials.dart'
    show
        TomKubernetesTokenVerifier,
        TomWorkloadIdentity,
        TomWorkloadIdentityException,
        TomWorkloadIdentityVerifier;
import 'package:tom_secrets_client/hardening.dart' show tomSecretsOwnerOnly;
import 'package:yaml/yaml.dart';

import 'identity.dart';
import 'kubernetes.dart';

// ── Protobuf, the messages of provider/v1alpha1/service.proto ─────────────

/// The protobuf fields of [bytes]: field number to its values (an `int`
/// for a varint, a [Uint8List] for a length-delimited field). Throws
/// [FormatException] for a message it cannot read (another wire type, a
/// length past the end).
Map<int, List<Object>> _protoFields(Uint8List bytes) {
  final fields = <int, List<Object>>{};
  var at = 0;
  int varint() {
    var value = 0;
    var shift = 0;
    while (true) {
      if (at >= bytes.length) throw const FormatException('varint past end');
      final b = bytes[at++];
      value |= (b & 0x7f) << shift;
      if (b & 0x80 == 0) return value;
      shift += 7;
      if (shift > 63) throw const FormatException('varint too long');
    }
  }

  while (at < bytes.length) {
    final key = varint();
    final number = key >> 3;
    final Object value;
    switch (key & 7) {
      case 0:
        value = varint();
      case 2:
        final length = varint();
        if (length < 0 || at + length > bytes.length) {
          throw const FormatException('length past end');
        }
        value = Uint8List.sublistView(bytes, at, at + length);
        at += length;
      case 1:
        if (at + 8 > bytes.length) throw const FormatException('past end');
        at += 8;
        continue;
      case 5:
        if (at + 4 > bytes.length) throw const FormatException('past end');
        at += 4;
        continue;
      default:
        throw FormatException('wire type ${key & 7}');
    }
    (fields[number] ??= []).add(value);
  }
  return fields;
}

String _protoString(Map<int, List<Object>> fields, int number) {
  final values = fields[number];
  if (values == null || values.isEmpty) return '';
  final v = values.last;
  if (v is! Uint8List) throw FormatException('field $number is no string');
  return utf8.decode(v);
}

/// A protobuf message being written.
final class _ProtoWriter {
  final BytesBuilder _out = BytesBuilder(copy: false);

  void _varint(int value) {
    var v = value;
    while (v >= 0x80 || v < 0) {
      _out.addByte((v & 0x7f) | 0x80);
      v = v >>> 7;
    }
    _out.addByte(v);
  }

  void bytes(int number, List<int> value) {
    _varint(number << 3 | 2);
    _varint(value.length);
    _out.add(value);
  }

  void string(int number, String value) {
    if (value.isNotEmpty) bytes(number, utf8.encode(value));
  }

  void message(int number, Uint8List value) => bytes(number, value);

  void int32(int number, int value) {
    if (value == 0) return;
    _varint(number << 3);
    _varint(value);
  }

  Uint8List take() => _out.takeBytes();
}

/// `ObjectVersion {id = 1; version = 2}`: one object of a mount and its
/// version, which the driver keeps in the pod's status and sends back at
/// the next mount.
final class TomSecretsCsiObjectVersion {
  /// The object [id] (the file's path here) at [version].
  const TomSecretsCsiObjectVersion(this.id, this.version);

  /// The object's id.
  final String id;

  /// Its version.
  final String version;

  static TomSecretsCsiObjectVersion _decode(Uint8List bytes) {
    final f = _protoFields(bytes);
    return TomSecretsCsiObjectVersion(_protoString(f, 1), _protoString(f, 2));
  }

  Uint8List _encode() =>
      (_ProtoWriter()
            ..string(1, id)
            ..string(2, version))
          .take();

  @override
  bool operator ==(Object other) =>
      other is TomSecretsCsiObjectVersion &&
      other.id == id &&
      other.version == version;

  @override
  int get hashCode => Object.hash(id, version);

  @override
  String toString() => '$id@$version';
}

/// `MountRequest {attributes = 1; secrets = 2; target_path = 3;
/// permission = 4; current_object_version = 5}`.
final class TomSecretsCsiMountRequest {
  /// A request; [attributes], [secrets] and [permission] are JSON texts as
  /// the driver sends them.
  const TomSecretsCsiMountRequest({
    required this.attributes,
    this.secrets = '{}',
    this.targetPath = '',
    this.permission = '420',
    this.currentObjectVersions = const [],
  });

  /// The `SecretProviderClass`'s parameters and the pod's details, a JSON
  /// object of strings.
  final String attributes;

  /// The `nodePublishSecretRef`'s data, a JSON object (unused here).
  final String secrets;

  /// The pod's mount folder (the driver writes the files into it).
  final String targetPath;

  /// The default file mode, a JSON number (`"420"`, 0644).
  final String permission;

  /// The versions the driver holds from the last mount.
  final List<TomSecretsCsiObjectVersion> currentObjectVersions;

  /// Reads a request; throws [FormatException] for one it cannot read.
  static TomSecretsCsiMountRequest decode(Uint8List bytes) {
    final f = _protoFields(bytes);
    return TomSecretsCsiMountRequest(
      attributes: _protoString(f, 1),
      secrets: _protoString(f, 2),
      targetPath: _protoString(f, 3),
      permission: _protoString(f, 4),
      currentObjectVersions: [
        for (final v in f[5] ?? const <Object>[])
          if (v is Uint8List) TomSecretsCsiObjectVersion._decode(v),
      ],
    );
  }

  /// Its protobuf bytes.
  Uint8List encode() {
    final w = _ProtoWriter()
      ..string(1, attributes)
      ..string(2, secrets)
      ..string(3, targetPath)
      ..string(4, permission);
    for (final v in currentObjectVersions) {
      w.message(5, v._encode());
    }
    return w.take();
  }
}

/// `File {path = 1; mode = 2; contents = 3}`: a file the driver writes
/// into the pod's mount.
final class TomSecretsCsiFile {
  /// [contents] at [path] (relative to the mount) with [mode].
  const TomSecretsCsiFile(this.path, this.mode, this.contents);

  /// The path inside the mount.
  final String path;

  /// The file mode (e.g. 0400).
  final int mode;

  /// What it holds.
  final Uint8List contents;

  static TomSecretsCsiFile _decode(Uint8List bytes) {
    final f = _protoFields(bytes);
    final contents = f[3]?.last;
    final mode = f[2]?.last;
    return TomSecretsCsiFile(
      _protoString(f, 1),
      mode is int ? mode : 0,
      contents is Uint8List ? Uint8List.fromList(contents) : Uint8List(0),
    );
  }

  Uint8List _encode() =>
      (_ProtoWriter()
            ..string(1, path)
            ..int32(2, mode)
            ..bytes(3, contents))
          .take();
}

/// `MountResponse {object_version = 1; error = 2 (Error {code = 1});
/// files = 3}`.
final class TomSecretsCsiMountResponse {
  /// The [files] of a mount and their [objectVersions]; or an [errorCode].
  const TomSecretsCsiMountResponse({
    this.objectVersions = const [],
    this.files = const [],
    this.errorCode,
  });

  /// The objects' versions.
  final List<TomSecretsCsiObjectVersion> objectVersions;

  /// The files.
  final List<TomSecretsCsiFile> files;

  /// The `Error.code`, or null.
  final String? errorCode;

  /// Its protobuf bytes.
  Uint8List encode() {
    final w = _ProtoWriter();
    for (final v in objectVersions) {
      w.message(1, v._encode());
    }
    if (errorCode case final code?) {
      w.message(2, (_ProtoWriter()..string(1, code)).take());
    }
    for (final f in files) {
      w.message(3, f._encode());
    }
    return w.take();
  }

  /// Reads a response (tests, a client).
  static TomSecretsCsiMountResponse decode(Uint8List bytes) {
    final f = _protoFields(bytes);
    final error = f[2]?.last;
    return TomSecretsCsiMountResponse(
      objectVersions: [
        for (final v in f[1] ?? const <Object>[])
          if (v is Uint8List) TomSecretsCsiObjectVersion._decode(v),
      ],
      files: [
        for (final v in f[3] ?? const <Object>[])
          if (v is Uint8List) TomSecretsCsiFile._decode(v),
      ],
      errorCode: error is Uint8List
          ? _protoString(_protoFields(error), 1)
          : null,
    );
  }

  /// Zeroes the files' contents once they are written out.
  void wipe() {
    for (final f in files) {
      f.contents.fillRange(0, f.contents.length, 0);
    }
  }
}

/// `VersionResponse {version = 1; runtime_name = 2; runtime_version = 3}`.
Uint8List tomSecretsCsiVersionResponse({
  required String runtimeName,
  required String runtimeVersion,
}) =>
    (_ProtoWriter()
          ..string(1, 'v1alpha1')
          ..string(2, runtimeName)
          ..string(3, runtimeVersion))
        .take();

// ── The decision ───────────────────────────────────────────────────────────

/// A mount the provider refuses: a gRPC status [code] (7 permission
/// denied, 3 invalid argument, 14 unavailable, 5 not found, 13 internal)
/// and a [message] the driver shows in the pod's events. [reason] is the
/// protocol's refusal reason where one applies (`pod`, `image`, ...).
final class TomSecretsCsiRefusal implements Exception {
  /// A refusal.
  const TomSecretsCsiRefusal(this.code, this.message, {this.reason});

  /// gRPC's `PERMISSION_DENIED`.
  static const int permissionDenied = 7;

  /// gRPC's `INVALID_ARGUMENT`.
  static const int invalidArgument = 3;

  /// gRPC's `UNAVAILABLE`.
  static const int unavailable = 14;

  /// gRPC's `NOT_FOUND`.
  static const int notFound = 5;

  /// gRPC's `INTERNAL`.
  static const int internal = 13;

  /// The gRPC status.
  final int code;

  /// What the driver shows.
  final String message;

  /// The refusal reason, or null.
  final String? reason;

  @override
  String toString() => 'TomSecretsCsiRefusal($code, $message)';
}

/// One file a `SecretProviderClass` asks for: the value of [ref] (its
/// [field], default the reference's own) written to [path] with [mode].
final class TomSecretsCsiObject {
  /// An object.
  const TomSecretsCsiObject({
    required this.ref,
    required this.path,
    this.field,
    this.mode,
  });

  /// The tsm reference.
  final String ref;

  /// The field, or null (the reference's own, else the password).
  final String? field;

  /// The file's path inside the mount (relative, no `..`).
  final String path;

  /// The file mode, or null (the mount's `permission`).
  final int? mode;

  static final RegExp _path = RegExp(r'^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$');

  /// The most objects one class may name.
  static const int maxObjects = 64;

  /// The objects of the parameter `objects` [text]: a YAML (or JSON) list
  /// of `{ref, field?, path, mode?}`, the mode an octal text (`"0400"`) or
  /// a number. Throws [TomSecretsCsiRefusal] (invalid argument) for a list
  /// it refuses: empty, more than [maxObjects], a path absolute, with `..`
  /// or named twice, a mode beyond 0777.
  static List<TomSecretsCsiObject> parseAll(String? text) {
    Never refuse(String why) => throw TomSecretsCsiRefusal(
      TomSecretsCsiRefusal.invalidArgument,
      'the SecretProviderClass parameter objects: $why',
      reason: 'objects',
    );
    if (text == null || text.trim().isEmpty) refuse('missing');
    final Object? doc;
    try {
      doc = loadYaml(text);
    } on Object {
      refuse('not YAML');
    }
    if (doc is! List || doc.isEmpty) refuse('not a list of objects');
    if (doc.length > maxObjects) refuse('more than $maxObjects objects');
    final seen = <String>{};
    return [
      for (final item in doc)
        () {
          if (item is! Map) refuse('an object is no map');
          final ref = item['ref'];
          final path = item['path'];
          final field = item['field'];
          final mode = item['mode'];
          if (ref is! String || ref.isEmpty) refuse('an object has no ref');
          if (path is! String ||
              !_path.hasMatch(path) ||
              path.split('/').any((s) => s == '.' || s == '..')) {
            refuse('the path of $ref is no relative path');
          }
          if (!seen.add(path)) refuse('the path $path is named twice');
          if (field != null && (field is! String || field.isEmpty)) {
            refuse('the field of $ref is no name');
          }
          int? fileMode;
          if (mode is int) {
            fileMode = mode;
          } else if (mode is String) {
            fileMode = int.tryParse(mode, radix: 8);
          } else if (mode != null) {
            refuse('the mode of $path is no octal number');
          }
          if (mode != null &&
              (fileMode == null || fileMode < 0 || fileMode > 0x1ff)) {
            refuse('the mode of $path is no file mode');
          }
          return TomSecretsCsiObject(
            ref: ref,
            path: path,
            field: field as String?,
            mode: fileMode,
          );
        }(),
    ];
  }
}

/// What the provider asks the service for: the results of a `getMany` of
/// [refs] (each `{ref, field?}`) as the client [identity] (a pod's), each
/// `value` or `error` as the client endpoint answers it (5.2). Throws
/// [TomSecretsCsiRefusal] when the request as a whole is refused (the
/// pod's service account named by no grant, the service locked).
typedef TomSecretsCsiValues =
    Future<List<Map<String, Object?>>> Function(
      TomSecretsIdentity identity,
      List<Map<String, Object?>> refs,
      Duration timeout,
    );

/// The driver's pod attributes (`podInfoOnMount: true` in its CSIDriver).
abstract final class TomSecretsCsiAttributes {
  /// The pod's name.
  static const podName = 'csi.storage.k8s.io/pod.name';

  /// Its namespace.
  static const podNamespace = 'csi.storage.k8s.io/pod.namespace';

  /// Its UID.
  static const podUid = 'csi.storage.k8s.io/pod.uid';

  /// Its service account.
  static const serviceAccount = 'csi.storage.k8s.io/serviceAccount.name';

  /// Its service-account tokens (`tokenRequests` in the CSIDriver): a JSON
  /// object, audience to `{token, expirationTimestamp}`.
  static const tokens = 'csi.storage.k8s.io/serviceAccount.tokens';

  /// The `SecretProviderClass` parameter naming the objects.
  static const objects = 'objects';
}

/// The provider's logic (no transport): a `Mount` checked, decided and
/// answered.
final class TomSecretsCsiProvider {
  /// A provider for [cluster], naming pods through [kubelet], verifying
  /// the pods' tokens with [verifier] (tokens for [audience]), reading the
  /// values through [values], logging to [log].
  TomSecretsCsiProvider({
    required this.cluster,
    required this.kubelet,
    required this.verifier,
    required this.values,
    this.audience = defaultAudience,
    this.log,
    this.defaultTimeout = const Duration(seconds: 60),
  });

  /// The token audience the driver is configured to request.
  static const String defaultAudience = 'tsm-csi';

  /// The cluster's name in grants.
  final String cluster;

  /// The node's kubelet.
  final TomSecretsKubeletSource kubelet;

  /// Verifies a pod's token.
  final TomWorkloadIdentityVerifier verifier;

  /// Reads the values as the pod.
  final TomSecretsCsiValues values;

  /// The audience of the tokens it accepts.
  final String audience;

  /// The service log, or null.
  final void Function(String event, Map<String, Object?> fields)? log;

  /// How long a mount may wait for the values when the driver names no
  /// deadline.
  final Duration defaultTimeout;

  /// A mount: the request's objects read as its pod and returned as files.
  /// Throws [TomSecretsCsiRefusal] for a mount it refuses, as a whole.
  Future<TomSecretsCsiMountResponse> mount(
    TomSecretsCsiMountRequest request, {
    Duration? deadline,
  }) async {
    final Map<String, Object?> attributes;
    try {
      attributes = (jsonDecode(request.attributes) as Map)
          .cast<String, Object?>();
    } on Object {
      throw const TomSecretsCsiRefusal(
        TomSecretsCsiRefusal.invalidArgument,
        'the mount attributes are no JSON object',
      );
    }
    String required(String name) => switch (attributes[name]) {
      final String v when v.isNotEmpty => v,
      _ => throw TomSecretsCsiRefusal(
        TomSecretsCsiRefusal.invalidArgument,
        'the driver passes no $name (podInfoOnMount: true in its CSIDriver)',
      ),
    };
    final podName = required(TomSecretsCsiAttributes.podName);
    final namespace = required(TomSecretsCsiAttributes.podNamespace);
    final podUid = required(TomSecretsCsiAttributes.podUid);
    final account = required(TomSecretsCsiAttributes.serviceAccount);
    final objects = TomSecretsCsiObject.parseAll(
      attributes[TomSecretsCsiAttributes.objects] as String?,
    );
    final where = '$namespace/$podName';
    try {
      await _verifyToken(attributes, namespace, account, podUid);
      final pod = await _pod(podUid, namespace, podName, account);
      final identity = TomSecretsIdentity(
        kind: 'csi',
        // No program reads the values: the driver writes them into the
        // pod's mount. A `k8s` grant limited to a program never names it.
        exe: 'csi:$where',
        args: const [],
        cwd: '/',
        uid: 0,
        pod: pod,
      );
      final results = await values(identity, [
        for (final o in objects) {'ref': o.ref, 'field': ?o.field},
      ], deadline ?? defaultTimeout);
      final response = _response(objects, results, _defaultMode(request));
      log?.call('csi_mount', {
        'pod': where,
        'refs': [for (final o in objects) o.ref],
        'outcome': 'served',
      });
      return response;
    } on TomSecretsCsiRefusal catch (e) {
      log?.call('csi_mount', {
        'pod': where,
        'refs': [for (final o in objects) o.ref],
        'outcome': e.reason ?? 'refused',
      });
      rethrow;
    }
  }

  static int _defaultMode(TomSecretsCsiMountRequest request) {
    try {
      final v = jsonDecode(request.permission);
      final mode = v is int ? v : int.tryParse('$v');
      if (mode != null && mode >= 0 && mode <= 0x1ff) return mode;
    } on Object {
      // The driver's default below.
    }
    return 0x1a4; // 0644
  }

  Future<void> _verifyToken(
    Map<String, Object?> attributes,
    String namespace,
    String account,
    String podUid,
  ) async {
    String? token;
    try {
      final tokens = jsonDecode(
        attributes[TomSecretsCsiAttributes.tokens] as String? ?? '{}',
      );
      if (tokens is Map && tokens[audience] is Map) {
        token = (tokens[audience] as Map)['token'] as String?;
      }
    } on Object {
      token = null;
    }
    if (token == null || token.isEmpty) {
      throw TomSecretsCsiRefusal(
        TomSecretsCsiRefusal.permissionDenied,
        'the driver passes no service-account token for the audience '
        '$audience (tokenRequests in its CSIDriver)',
        reason: 'token',
      );
    }
    final TomWorkloadIdentity identity;
    try {
      identity = await verifier.verify(token);
    } on TomWorkloadIdentityException catch (e) {
      throw TomSecretsCsiRefusal(
        e.isTransient
            ? TomSecretsCsiRefusal.unavailable
            : TomSecretsCsiRefusal.permissionDenied,
        'the pod\'s token is refused: ${e.defaultUserMessage}',
        reason: 'token',
      );
    }
    final a = identity.attributes;
    if (identity.account != namespace ||
        a['serviceAccount'] != account ||
        a['podUid'] != podUid) {
      throw const TomSecretsCsiRefusal(
        TomSecretsCsiRefusal.permissionDenied,
        'the pod\'s token names another pod or service account',
        reason: 'token',
      );
    }
  }

  static final RegExp _digest = RegExp(r'sha256:[0-9a-f]{64}$');

  /// The pod as the kubelet names it, checked against the driver's
  /// attributes. Its image digest is the one every container's image
  /// pins (`<image>@sha256:...` in the pod's spec), else the one every
  /// container runs (its status, at a later mount), else none: a grant
  /// pinned to an image names it only when all its containers run that
  /// image.
  Future<TomSecretsPodIdentity> _pod(
    String podUid,
    String namespace,
    String name,
    String account,
  ) async {
    final Map<String, Object?> list;
    try {
      list = await kubelet.pods();
    } on Object {
      throw const TomSecretsCsiRefusal(
        TomSecretsCsiRefusal.unavailable,
        'the node\'s kubelet cannot be read',
        reason: 'unidentifiable',
      );
    }
    final items = (list['items'] as List?) ?? const [];
    final pod = items.whereType<Map>().where(
      (i) => (i['metadata'] as Map?)?['uid'] == podUid,
    );
    if (pod.isEmpty) {
      throw const TomSecretsCsiRefusal(
        TomSecretsCsiRefusal.permissionDenied,
        'the kubelet does not know the pod',
        reason: 'unidentifiable',
      );
    }
    final meta = (pod.first['metadata'] as Map?) ?? const {};
    final spec = (pod.first['spec'] as Map?) ?? const {};
    final status = (pod.first['status'] as Map?) ?? const {};
    final specAccount = switch (spec['serviceAccountName']) {
      final String sa when sa.isNotEmpty => sa,
      _ => 'default',
    };
    if (meta['namespace'] != namespace ||
        meta['name'] != name ||
        specAccount != account) {
      throw const TomSecretsCsiRefusal(
        TomSecretsCsiRefusal.permissionDenied,
        'the kubelet names the pod otherwise than the driver',
        reason: 'unidentifiable',
      );
    }
    final containers = [
      for (final key in const ['initContainers', 'containers'])
        ...((spec[key] as List?) ?? const []).whereType<Map>(),
    ];
    String? one(Iterable<String?> digests) {
      final all = digests.toList();
      if (all.isEmpty || all.any((d) => d == null)) return null;
      return all.toSet().length == 1 ? all.first : null;
    }

    final images = [for (final c in containers) c['image'] as String?];
    final statuses = [
      for (final key in const ['initContainerStatuses', 'containerStatuses'])
        ...((status[key] as List?) ?? const []).whereType<Map>(),
    ];
    final digest =
        one([
          for (final i in images)
            i != null && i.contains('@')
                ? _digest.firstMatch(i)?.group(0)
                : null,
        ]) ??
        (statuses.length == containers.length
            ? one([
                for (final s in statuses)
                  switch (s['imageID']) {
                    final String id => _digest.firstMatch(id)?.group(0),
                    _ => null,
                  },
              ])
            : null);
    return TomSecretsPodIdentity(
      cluster: cluster,
      namespace: namespace,
      serviceAccount: account,
      pod: name,
      podUid: podUid,
      // The volume serves the whole pod, no one container.
      container: '(volume)',
      image: images.toSet().length == 1 ? images.first : null,
      imageDigest: digest,
    );
  }

  static TomSecretsCsiMountResponse _response(
    List<TomSecretsCsiObject> objects,
    List<Map<String, Object?>> results,
    int defaultMode,
  ) {
    if (results.length != objects.length) {
      throw const TomSecretsCsiRefusal(
        TomSecretsCsiRefusal.internal,
        'the service answered another number of values',
      );
    }
    // All or nothing: a mount with one value refused is refused, naming
    // the first refusal (the driver retries the whole mount).
    for (var i = 0; i < results.length; i++) {
      final r = results[i];
      if (r['op'] == 'value') continue;
      throw _refusalOf(r, objects[i].ref);
    }
    final files = <TomSecretsCsiFile>[];
    final versions = <TomSecretsCsiObjectVersion>[];
    for (var i = 0; i < results.length; i++) {
      final r = results[i];
      final o = objects[i];
      final text = r['value'] as String? ?? '';
      final contents = r['encoding'] == 'base64'
          ? base64.decode(text)
          : utf8.encode(text);
      files.add(TomSecretsCsiFile(o.path, o.mode ?? defaultMode, contents));
      final version = (r['version'] as Map?) ?? const {};
      versions.add(
        TomSecretsCsiObjectVersion(o.path, '${version['modified'] ?? ''}'),
      );
    }
    return TomSecretsCsiMountResponse(files: files, objectVersions: versions);
  }

  /// The refusal of an `error` result for [ref].
  static TomSecretsCsiRefusal _refusalOf(Map<String, Object?> r, String ref) {
    final kind = '${r['kind'] ?? 'internal'}';
    final reason =
        ((r['details'] as Map?)?['reason'] ?? r['reason']) as String?;
    final code = switch (kind) {
      'denied' || 'approval_timeout' => TomSecretsCsiRefusal.permissionDenied,
      'not_found' => TomSecretsCsiRefusal.notFound,
      'malformed' || 'bad_reference' => TomSecretsCsiRefusal.invalidArgument,
      'locked' ||
      'unavailable' ||
      'rate_limited' => TomSecretsCsiRefusal.unavailable,
      _ => TomSecretsCsiRefusal.internal,
    };
    return TomSecretsCsiRefusal(
      code,
      '$ref: $kind${reason == null ? '' : ' ($reason)'}',
      reason: reason ?? kind,
    );
  }
}

// ── Configuration ──────────────────────────────────────────────────────────

/// The CSI provider's settings, from the node service's environment.
final class TomSecretsCsiConfig {
  /// The provider at [socket], accepting tokens for [audience] checked by
  /// [verifier].
  const TomSecretsCsiConfig({
    required this.socket,
    required this.verifier,
    this.audience = TomSecretsCsiProvider.defaultAudience,
  });

  /// The provider socket (`<providers folder>/tsm.sock`; the
  /// `SecretProviderClass`'s `provider: tsm` names it).
  final String socket;

  /// The tokens' audience.
  final String audience;

  /// Verifies a pod's token.
  final TomWorkloadIdentityVerifier verifier;

  /// The driver's default provider folder.
  static const String defaultProvidersDir =
      '/var/run/secrets-store-csi-providers';

  /// The settings of [environment], or null without `TSM_CSI_SOCKET`:
  /// `TSM_CSI_AUDIENCE` (default `tsm-csi`); `TSM_CSI_ISSUER` (the
  /// cluster's service-account issuer: tokens checked against its key set,
  /// no API access needed) or else TokenReview at `TSM_CSI_API_URL`
  /// (default `https://$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT`)
  /// with the token at `TSM_CSI_API_TOKEN_PATH` and the CA at
  /// `TSM_CSI_API_CA` (default the pod's service-account folder). Throws
  /// [FormatException] when neither way is configured.
  static TomSecretsCsiConfig? fromEnvironment(Map<String, String> environment) {
    final socket = environment['TSM_CSI_SOCKET'];
    if (socket == null || socket.isEmpty) return null;
    final audience =
        environment['TSM_CSI_AUDIENCE'] ??
        TomSecretsCsiProvider.defaultAudience;
    final issuer = environment['TSM_CSI_ISSUER'];
    if (issuer != null && issuer.isNotEmpty) {
      return TomSecretsCsiConfig(
        socket: socket,
        audience: audience,
        verifier: TomKubernetesTokenVerifier(
          issuer: issuer,
          audiences: {audience},
        ),
      );
    }
    final host = environment['KUBERNETES_SERVICE_HOST'];
    final port = environment['KUBERNETES_SERVICE_PORT'] ?? '443';
    final api =
        environment['TSM_CSI_API_URL'] ??
        (host == null || host.isEmpty
            ? throw const FormatException(
                'TSM_CSI_SOCKET needs TSM_CSI_ISSUER, TSM_CSI_API_URL or '
                'KUBERNETES_SERVICE_HOST',
              )
            : 'https://${host.contains(':') ? '[$host]' : host}:$port');
    const accountDir = '/var/run/secrets/kubernetes.io/serviceaccount';
    final tokenPath =
        environment['TSM_CSI_API_TOKEN_PATH'] ?? '$accountDir/token';
    final caPath = environment['TSM_CSI_API_CA'] ?? '$accountDir/ca.crt';
    return TomSecretsCsiConfig(
      socket: socket,
      audience: audience,
      verifier: TomKubernetesTokenVerifier.tokenReview(
        apiServer: Uri.parse(api),
        bearer: () async => (await File(tokenPath).readAsString()).trim(),
        audiences: {audience},
        httpClient: _clientTrusting(caPath),
      ),
    );
  }

  static http.Client _clientTrusting(String caPath) {
    final context = SecurityContext(withTrustedRoots: false);
    if (File(caPath).existsSync()) context.setTrustedCertificates(caPath);
    return http_io.IOClient(HttpClient(context: context));
  }
}

// ── gRPC over HTTP/2 on a Unix socket ──────────────────────────────────────

/// The provider's endpoint: gRPC (HTTP/2 with prior knowledge, unary
/// calls) on a Unix socket only root reaches (mode 0600), as the driver
/// dials it.
final class TomSecretsCsiServer {
  TomSecretsCsiServer._(this.path, this._server, this.provider, this.version);

  /// The socket's path.
  final String path;

  final ServerSocket _server;

  /// The logic.
  final TomSecretsCsiProvider provider;

  /// The service's version (`VersionResponse.runtime_version`).
  final String version;

  final Set<ServerTransportConnection> _connections = {};

  /// The service path of the interface.
  static const String service = '/v1alpha1.CSIDriverProvider';

  /// Binds [path] (a socket a dead service left is replaced) and serves
  /// [provider].
  static Future<TomSecretsCsiServer> bind(
    String path,
    TomSecretsCsiProvider provider, {
    required String version,
  }) async {
    await Directory(File(path).parent.path).create(recursive: true);
    if (await FileSystemEntity.type(path, followLinks: false) !=
        FileSystemEntityType.notFound) {
      await File(path).delete();
    }
    final server = await ServerSocket.bind(
      InternetAddress(path, type: InternetAddressType.unix),
      0,
    );
    tomSecretsOwnerOnly([path]);
    final csi = TomSecretsCsiServer._(path, server, provider, version);
    server.listen(csi._accept);
    return csi;
  }

  void _accept(Socket socket) {
    final connection = ServerTransportConnection.viaSocket(socket);
    _connections.add(connection);
    connection.incomingStreams.listen(
      (stream) => unawaited(_serve(stream)),
      onError: (Object _) {},
      onDone: () => _connections.remove(connection),
    );
  }

  Future<void> _serve(ServerTransportStream stream) async {
    String? method;
    String? timeout;
    String? encoding;
    final body = BytesBuilder(copy: false);
    try {
      await for (final m in stream.incomingMessages) {
        if (m is HeadersStreamMessage && method == null) {
          for (final h in m.headers) {
            final name = ascii.decode(h.name);
            final value = ascii.decode(h.value, allowInvalid: true);
            switch (name) {
              case ':path':
                method = value;
              case 'grpc-timeout':
                timeout = value;
              case 'grpc-encoding':
                encoding = value;
            }
          }
        } else if (m is DataStreamMessage) {
          body.add(m.bytes);
        }
      }
    } on Object {
      return;
    }
    final bytes = body.takeBytes();
    try {
      if (encoding != null && encoding != 'identity') {
        throw const _GrpcStatus(12, 'compressed messages are not supported');
      }
      final message = _message(bytes);
      final Uint8List answer;
      switch (method) {
        case '$service/Version':
          answer = tomSecretsCsiVersionResponse(
            runtimeName: 'tom-secrets-service',
            runtimeVersion: version,
          );
        case '$service/Mount':
          final request = TomSecretsCsiMountRequest.decode(message);
          final response = await provider.mount(
            request,
            deadline: _deadlineOf(timeout),
          );
          answer = response.encode();
          response.wipe();
        default:
          throw _GrpcStatus(12, 'unknown method $method');
      }
      _send(stream, answer);
      answer.fillRange(0, answer.length, 0);
    } on TomSecretsCsiRefusal catch (e) {
      _status(stream, e.code, e.message);
    } on _GrpcStatus catch (e) {
      _status(stream, e.code, e.message);
    } on FormatException catch (e) {
      _status(stream, TomSecretsCsiRefusal.invalidArgument, e.message);
    } on Object catch (e) {
      _status(stream, TomSecretsCsiRefusal.internal, 'internal error: $e');
    }
  }

  /// The one message of a unary request ([bytes]: the length-prefixed
  /// gRPC message).
  static Uint8List _message(Uint8List bytes) {
    if (bytes.length < 5) {
      throw const _GrpcStatus(3, 'the request carries no message');
    }
    if (bytes[0] != 0) {
      throw const _GrpcStatus(12, 'compressed messages are not supported');
    }
    final length = ByteData.sublistView(bytes).getUint32(1);
    if (5 + length != bytes.length) {
      throw const _GrpcStatus(3, 'the request is not one message');
    }
    return Uint8List.sublistView(bytes, 5);
  }

  /// A `grpc-timeout` header (`<n><unit>`) as a duration less a margin for
  /// the answer, or null.
  static Duration? _deadlineOf(String? value) {
    if (value == null || value.length < 2) return null;
    final n = int.tryParse(value.substring(0, value.length - 1));
    if (n == null) return null;
    final micros = switch (value[value.length - 1]) {
      'H' => n * 3600000000,
      'M' => n * 60000000,
      'S' => n * 1000000,
      'm' => n * 1000,
      'u' => n,
      'n' => n ~/ 1000,
      _ => null,
    };
    if (micros == null) return null;
    final d = Duration(microseconds: micros) - const Duration(seconds: 2);
    return d.isNegative ? Duration.zero : d;
  }

  static void _send(ServerTransportStream stream, Uint8List message) {
    final frame = Uint8List(5 + message.length);
    ByteData.sublistView(frame).setUint32(1, message.length);
    frame.setRange(5, frame.length, message);
    stream.sendHeaders([
      Header.ascii(':status', '200'),
      Header.ascii('content-type', 'application/grpc'),
    ]);
    stream.sendData(frame);
    // Not zeroed: the transport writes it later.
    stream.sendHeaders([Header.ascii('grpc-status', '0')], endStream: true);
  }

  static void _status(ServerTransportStream stream, int code, String message) {
    stream.sendHeaders([
      Header.ascii(':status', '200'),
      Header.ascii('content-type', 'application/grpc'),
      Header.ascii('grpc-status', '$code'),
      Header.ascii('grpc-message', tomSecretsGrpcMessage(message)),
    ], endStream: true);
  }

  /// Stops serving and removes the socket.
  Future<void> close() async {
    await _server.close();
    for (final c in _connections.toList()) {
      await c.terminate();
    }
    _connections.clear();
    try {
      await File(path).delete();
    } on FileSystemException {
      // Gone already.
    }
  }
}

/// A gRPC status the transport answers.
final class _GrpcStatus implements Exception {
  const _GrpcStatus(this.code, this.message);
  final int code;
  final String message;
}

/// [message] as a `grpc-message` header: percent-encoded outside printable
/// ASCII (and `%`).
String tomSecretsGrpcMessage(String message) {
  final out = StringBuffer();
  for (final b in utf8.encode(message)) {
    if (b >= 0x20 && b <= 0x7e && b != 0x25) {
      out.writeCharCode(b);
    } else {
      out.write('%${b.toRadixString(16).toUpperCase().padLeft(2, '0')}');
    }
  }
  return out.toString();
}
