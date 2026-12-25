// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** Sealed state (protocol.md 6.31): a server group member's data
/// directory sealed under a data key a cloud KMS wraps, so an instance
/// replaced as a whole (an autoscaling group without volumes) continues as
/// the same device: the same identity key, device container, pins, vault
/// versions seen and audit chain.
///
/// The file is a header line `{created, format: "tsm-sealed-state", id,
/// kms {provider, key}, member, nonce, stateVersion, version: 1,
/// wrappedKey}` (canonical JSON, then `\n`) and the AES-256-GCM sealed
/// archive (ciphertext, then the 16-byte tag) with the header line as
/// associated data. The data key is wrapped by the KMS key bound to
/// `tsm-sealed-state:<member>` (as a bundle's to `tsm-bundle:<id>`), so the
/// sealed state of one member never opens as another's. The archive is the
/// canonical JSON `{files: [{path, mode, data}]}` of the data directory,
/// `data` in base64, without the offline cache, the service's own logs and
/// the lock files.
///
/// Where it is kept (a store): `file:<path>`, `s3://<bucket>/<key>`,
/// `ssm:<parameter name>` (AWS Systems Manager Parameter Store, at most
/// 8 KB) or `k8s-secret:<namespace>/<name>` (a Kubernetes Secret in the
/// cluster the instance runs in, at most 1 MB).
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:http/http.dart' as http;
import 'package:tom_core_cloud_credentials/tom_core_cloud_credentials.dart';
import 'package:tom_core_secrets/tom_core_secrets.dart'
    show TomKeyEncryptionKey, TomSecretReference, TomWritableSecretsProvider;
import 'package:tom_core_secrets_providers/aws.dart'
    show TomAwsKmsKeyEncryptionKey, TomAwsParameterStoreProvider;
import 'package:tom_core_secrets_providers/azure.dart'
    show TomAzureKeyVaultKeyEncryptionKey, TomAzureKeyVaultSecretsProvider;
import 'package:tom_core_secrets_providers/gcp.dart'
    show TomGcpKmsKeyEncryptionKey;
import 'package:tom_core_secrets_providers/kubernetes.dart'
    show TomKubernetesSecretsProvider;

/// The format name of a sealed state file.
const String tomSecretsSealedStateFormat = 'tsm-sealed-state';

/// The version of the data directory's layout this service writes and
/// reads; a sealed state of a newer one is refused (`state_version`).
const int tomSecretsStateVersion = 1;

/// The data directory's file that keeps where this member's state is
/// sealed (`{to, store, endpoint?, member}`), so the service seals it again
/// after each change, and a restored instance goes on doing so.
const String tomSecretsSealedStateConfigFile = 'sealed-state.json';

/// The KMS key a sealed state's data key is wrapped by, as a bundle names
/// it (protocol.md 6.30): `aws:` with a key id or ARN, `gcp:` with a key
/// name, `azure:` with a key URL.
final class TomSecretsStateKmsKey {
  /// A KMS key.
  const TomSecretsStateKmsKey(this.provider, this.key);

  /// `<provider>:<key>` read. Throws [TomSecretsSealedStateException]
  /// (`format`).
  factory TomSecretsStateKmsKey.parse(String text) {
    final colon = text.indexOf(':');
    final provider = colon < 0 ? '' : text.substring(0, colon);
    final key = colon < 0 ? '' : text.substring(colon + 1);
    final ok = switch (provider) {
      'aws' => key.isNotEmpty && !key.contains(RegExp(r'\s')),
      'gcp' => TomGcpKmsKeyEncryptionKey.keyNamePattern.hasMatch(key),
      'azure' => RegExp(
        r'^https?://[^/]+/keys/[^/]+(/[^/]+)?/?$',
      ).hasMatch(key),
      _ => false,
    };
    if (!ok) {
      throw TomSecretsSealedStateException(
        'format',
        'a KMS key is aws:<key>, gcp:<key name> or azure:<key URL>, not '
            '"$text"',
      );
    }
    return TomSecretsStateKmsKey(provider, key);
  }

  /// `aws`, `gcp` or `azure`.
  final String provider;

  /// The key's id at the provider.
  final String key;

  @override
  String toString() => '$provider:$key';

  /// The key-encryption key at the KMS, reached with the cloud identity
  /// [environment] describes (default the process's): AWS the static
  /// `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` when set, else the role it
  /// runs under; Google Cloud the metadata server's service account; Azure
  /// workload identity or the managed identity. [endpoint] replaces the
  /// public one (a VPC endpoint, an emulator, a test; Azure takes the vault
  /// from the key).
  TomKeyEncryptionKey keyEncryptionKey({
    Map<String, String>? environment,
    Uri? endpoint,
  }) {
    final env = environment ?? Platform.environment;
    switch (provider) {
      case 'aws':
        final arn = RegExp(r'^arn:aws[^:]*:kms:([^:]+):').firstMatch(key);
        final region =
            arn?.group(1) ?? env['AWS_REGION'] ?? env['AWS_DEFAULT_REGION'];
        if (region == null || region.isEmpty) {
          throw const TomSecretsSealedStateException(
            'format',
            'the AWS region is needed: a key ARN names it, else set AWS_REGION',
          );
        }
        return TomAwsKmsKeyEncryptionKey(
          id: 'tsm-sealed-state',
          kmsKeyId: key,
          region: region,
          credentials: _awsCredentials(env),
          endpoint: endpoint,
        );
      case 'gcp':
        return TomGcpKmsKeyEncryptionKey(
          id: 'tsm-sealed-state',
          keyName: key,
          token: TomGoogleMetadataCredential(environment: env).source,
          endpoint: endpoint,
        );
      default:
        final uri = Uri.parse(key);
        final segments = uri.pathSegments.where((s) => s.isNotEmpty).toList();
        return TomAzureKeyVaultKeyEncryptionKey(
          id: 'tsm-sealed-state',
          provider: TomAzureKeyVaultSecretsProvider(
            vaultUri: uri.replace(path: '/'),
            credential: TomAzureCredential.fromEnvironment(env),
          ),
          keyName: segments[1],
          keyVersion: segments.length > 2 ? segments[2] : null,
        );
    }
  }
}

TomAwsCredentialsSource _awsCredentials(Map<String, String> env) {
  final id = env['AWS_ACCESS_KEY_ID'];
  final secret = env['AWS_SECRET_ACCESS_KEY'];
  if (id != null && id.isNotEmpty && secret != null && secret.isNotEmpty) {
    final credentials = TomAwsCredentials(
      accessKeyId: id,
      secretAccessKey: secret,
      sessionToken: env['AWS_SESSION_TOKEN'],
    );
    return () async => credentials;
  }
  return TomAwsRoleCredentials(environment: env).source;
}

/// The data key's binding of [member]'s sealed state.
String tomSecretsSealedStateBinding(String member) =>
    'tsm-sealed-state:$member';

/// Why a sealed state is refused.
final class TomSecretsSealedStateException implements Exception {
  /// A refusal: [reason] is `format`, `kms`, `sealed`, `state_version`,
  /// `store`, `too_large` or `exists`.
  const TomSecretsSealedStateException(this.reason, this.message);

  /// The reason.
  final String reason;

  /// What happened.
  final String message;

  @override
  String toString() => 'sealed state refused ($reason): $message';
}

/// Whether the data directory's entry [relative] (`/` separated) belongs in
/// the sealed state: not the offline cache (fetched again), the service's
/// logs, the lock files, temporary files or a runtime folder.
bool tomSecretsSealedStateIncludes(String relative) {
  final top = relative.split('/').first;
  if (top == 'cache' || top == 'run') return false;
  final name = relative.split('/').last;
  if (name.endsWith('.lock') || name.endsWith('.tmp')) return false;
  if (RegExp(r'^service(-app)?\.log(\.\d+)?$').hasMatch(name)) return false;
  return true;
}

/// The files of [dataDirectory] the sealed state holds, sorted by path:
/// `(relative path, mode, bytes)`.
List<(String, int, Uint8List)> tomSecretsStateFiles(String dataDirectory) {
  final root = Directory(dataDirectory);
  if (!root.existsSync()) return const [];
  final base = root.absolute.path;
  final files = <(String, int, Uint8List)>[];
  for (final e in root.listSync(recursive: true, followLinks: false)) {
    if (e is! File) continue;
    final relative = e.absolute.path
        .substring(base.length + 1)
        .replaceAll(Platform.pathSeparator, '/');
    if (!tomSecretsSealedStateIncludes(relative)) continue;
    files.add((relative, e.statSync().mode & 0x1FF, e.readAsBytesSync()));
  }
  files.sort((a, b) => a.$1.compareTo(b.$1));
  return files;
}

/// A digest of [dataDirectory]'s sealed files (their paths, modes and
/// contents): a change of state changes it.
String tomSecretsStateDigest(String dataDirectory) => crypto.sha256.convert([
  for (final (path, mode, bytes) in tomSecretsStateFiles(dataDirectory)) ...[
    ...utf8.encode('$path\u0000$mode\u0000'),
    ...crypto.sha256.convert(bytes).bytes,
  ],
]).toString();

String _canonical(Object? value) {
  if (value is Map) {
    final keys = value.keys.cast<String>().toList()..sort();
    return '{${keys.map((k) => '${jsonEncode(k)}:${_canonical(value[k])}').join(',')}}';
  }
  if (value is List) return '[${value.map(_canonical).join(',')}]';
  return jsonEncode(value);
}

String _second(DateTime t) =>
    '${t.toUtc().toIso8601String().split('.').first}Z';

/// The header of a sealed state file.
final class TomSecretsSealedStateHeader {
  TomSecretsSealedStateHeader._(this.header, this.aad);

  /// The header's members.
  final Map<String, Object?> header;

  /// The header line, the associated data.
  final Uint8List aad;

  /// The member whose state it is.
  String get member => header['member']! as String;

  /// The data directory's layout version it holds.
  int get stateVersion => header['stateVersion']! as int;

  /// The KMS key that wrapped its data key.
  TomSecretsStateKmsKey get kms {
    final k = header['kms']! as Map;
    return TomSecretsStateKmsKey.parse('${k['provider']}:${k['key']}');
  }

  /// When it was sealed.
  DateTime get created => DateTime.parse(header['created']! as String);

  /// The header line of [data], checked: the format, version 1, the
  /// members it must have, canonical. Throws
  /// [TomSecretsSealedStateException] (`format`).
  static TomSecretsSealedStateHeader read(List<int> data) {
    final end = data.indexOf(0x0A);
    if (end <= 0) {
      throw const TomSecretsSealedStateException('format', 'no header line');
    }
    final line = Uint8List.fromList(data.sublist(0, end + 1));
    Object? json;
    try {
      json = jsonDecode(utf8.decode(line.sublist(0, end)));
    } on FormatException {
      json = null;
    }
    if (json is! Map<String, Object?> ||
        json['format'] != tomSecretsSealedStateFormat ||
        json['version'] != 1 ||
        json['member'] is! String ||
        json['stateVersion'] is! int ||
        json['nonce'] is! String ||
        json['wrappedKey'] is! String ||
        json['kms'] is! Map ||
        json['created'] is! String) {
      throw const TomSecretsSealedStateException(
        'format',
        'not a tsm-sealed-state header',
      );
    }
    if ('${_canonical(json)}\n' != utf8.decode(line)) {
      throw const TomSecretsSealedStateException(
        'format',
        'the header is not canonical JSON',
      );
    }
    return TomSecretsSealedStateHeader._(json, line);
  }
}

/// [member]'s state of [dataDirectory] sealed: its data key wrapped by
/// [kms] through [kek] (default the key [kms] names, reached with
/// [environment] at [endpoint]). Throws [TomSecretsSealedStateException]
/// (`kms`).
Future<Uint8List> tomSecretsSealState({
  required String dataDirectory,
  required String member,
  required TomSecretsStateKmsKey kms,
  TomKeyEncryptionKey? kek,
  Map<String, String>? environment,
  Uri? endpoint,
  DateTime? now,
}) async {
  final random = Random.secure();
  List<int> bytes(int n) => [for (var i = 0; i < n; i++) random.nextInt(256)];
  final dataKey = Uint8List.fromList(bytes(32));
  final nonce = bytes(12);
  final key =
      kek ?? kms.keyEncryptionKey(environment: environment, endpoint: endpoint);
  final plain = utf8.encode(
    _canonical({
      'files': [
        for (final (path, mode, data) in tomSecretsStateFiles(dataDirectory))
          {'path': path, 'mode': mode, 'data': base64.encode(data)},
      ],
    }),
  );
  try {
    final List<int> wrapped;
    try {
      wrapped = await key.wrap(
        dataKey,
        keyId: tomSecretsSealedStateBinding(member),
      );
    } on Object catch (e) {
      throw TomSecretsSealedStateException(
        'kms',
        'the KMS key $kms did not wrap the data key ($e)',
      );
    }
    final header = {
      'created': _second(now ?? DateTime.now()),
      'format': tomSecretsSealedStateFormat,
      'id': base64Url.encode(bytes(16)).replaceAll('=', ''),
      'kms': {'key': kms.key, 'provider': kms.provider},
      'member': member,
      'nonce': base64.encode(nonce),
      'stateVersion': tomSecretsStateVersion,
      'version': 1,
      'wrappedKey': base64.encode(wrapped),
    };
    final line = utf8.encode('${_canonical(header)}\n');
    final box = await AesGcm.with256bits().encrypt(
      plain,
      secretKey: SecretKey(dataKey),
      nonce: nonce,
      aad: line,
    );
    return Uint8List.fromList([...line, ...box.cipherText, ...box.mac.bytes]);
  } finally {
    dataKey.fillRange(0, dataKey.length, 0);
    plain.fillRange(0, plain.length, 0);
  }
}

/// The sealed state [data] opened: its data key unwrapped by the KMS key
/// its header names, bound to its member, through [kek] (default that key,
/// reached with [environment] at [endpoint]); the files it holds. Throws
/// [TomSecretsSealedStateException]: `format`, `state_version` (sealed by
/// a newer service), `kms` (this identity may not unwrap it), `sealed` (a
/// changed file).
Future<
  ({TomSecretsSealedStateHeader header, List<(String, int, Uint8List)> files})
>
tomSecretsOpenSealedState(
  List<int> data, {
  TomKeyEncryptionKey? kek,
  Map<String, String>? environment,
  Uri? endpoint,
}) async {
  final header = TomSecretsSealedStateHeader.read(data);
  if (header.stateVersion > tomSecretsStateVersion) {
    throw TomSecretsSealedStateException(
      'state_version',
      'sealed by a newer service (state version ${header.stateVersion}, '
          'this one reads $tomSecretsStateVersion): install that version',
    );
  }
  final key =
      kek ??
      header.kms.keyEncryptionKey(environment: environment, endpoint: endpoint);
  final List<int> dataKey;
  try {
    dataKey = await key.unwrap(
      base64.decode(header.header['wrappedKey']! as String),
      keyId: tomSecretsSealedStateBinding(header.member),
    );
  } on Object catch (e) {
    throw TomSecretsSealedStateException(
      'kms',
      'the KMS key ${header.kms} did not unwrap the sealed state ($e): this '
          'instance\'s identity may not decrypt with it',
    );
  }
  final List<int> plain;
  try {
    final rest = data.sublist(header.aad.length);
    if (rest.length < 16) throw SecretBoxAuthenticationError();
    plain = await AesGcm.with256bits().decrypt(
      SecretBox(
        rest.sublist(0, rest.length - 16),
        nonce: base64.decode(header.header['nonce']! as String),
        mac: Mac(rest.sublist(rest.length - 16)),
      ),
      secretKey: SecretKey(dataKey),
      aad: header.aad,
    );
  } on SecretBoxAuthenticationError {
    throw const TomSecretsSealedStateException(
      'sealed',
      'the sealed state was changed or is not sealed under this key',
    );
  } finally {
    dataKey.fillRange(0, dataKey.length, 0);
  }
  final json = jsonDecode(utf8.decode(plain)) as Map;
  final files = <(String, int, Uint8List)>[];
  for (final f in (json['files'] as List? ?? const []).cast<Map>()) {
    final path = f['path'];
    if (path is! String ||
        path.isEmpty ||
        path.startsWith('/') ||
        path.split('/').any((s) => s == '..' || s.isEmpty) ||
        !tomSecretsSealedStateIncludes(path)) {
      throw TomSecretsSealedStateException('format', 'a file named $path');
    }
    files.add((
      path,
      (f['mode'] as int? ?? 0x180) & 0x1FF,
      base64.decode(f['data']! as String),
    ));
  }
  return (header: header, files: files);
}

/// Writes [files] into [dataDirectory] (made the user's alone, files
/// 0600 unless they were stricter). Refused (`exists`) when it already
/// holds a `bootstrap.yaml`, unless [replace]: a volume's state is never
/// overwritten by a sealed copy.
Future<void> tomSecretsRestoreState(
  String dataDirectory,
  List<(String, int, Uint8List)> files, {
  bool replace = false,
}) async {
  final root = Directory(dataDirectory);
  if (!replace &&
      File(
        '${root.path}${Platform.pathSeparator}bootstrap.yaml',
      ).existsSync()) {
    throw TomSecretsSealedStateException(
      'exists',
      '$dataDirectory holds a state already',
    );
  }
  await root.create(recursive: true);
  if (!Platform.isWindows) await Process.run('chmod', ['700', root.path]);
  for (final (path, mode, data) in files) {
    final file = File(
      '${root.path}${Platform.pathSeparator}'
      '${path.replaceAll('/', Platform.pathSeparator)}',
    );
    await file.parent.create(recursive: true);
    final temp = File('${file.path}.tmp');
    await temp.writeAsBytes(data, flush: true);
    if (!Platform.isWindows) {
      final keep = mode & 0x1C0; // the owner's bits only
      await Process.run('chmod', [
        (keep == 0 ? 0x180 : keep).toRadixString(8),
        temp.path,
      ]);
    }
    await temp.rename(file.path);
  }
}

/// Where a sealed state is kept.
abstract interface class TomSecretsStateStore {
  /// The store [locator] names (`file:`, `s3://`, `ssm:`, `k8s-secret:`),
  /// reached with [environment] (the instance's cloud identity; in a pod,
  /// its service account; `AWS_ENDPOINT_URL_S3` and `AWS_ENDPOINT_URL_SSM`
  /// name other endpoints). Throws [TomSecretsSealedStateException]
  /// (`store`) for a locator that names none.
  factory TomSecretsStateStore.parse(
    String locator, {
    Map<String, String>? environment,
    http.Client? httpClient,
    String? kubernetesServiceAccountDir,
  }) {
    final env = environment ?? Platform.environment;
    if (locator.startsWith('file:')) {
      return _FileStore(locator.substring(5));
    }
    if (locator.startsWith('s3://')) {
      final rest = locator.substring(5);
      final slash = rest.indexOf('/');
      if (slash <= 0 || slash == rest.length - 1) {
        throw const TomSecretsSealedStateException(
          'store',
          's3://<bucket>/<key>',
        );
      }
      return _S3Store(
        rest.substring(0, slash),
        rest.substring(slash + 1),
        env,
        httpClient ?? http.Client(),
      );
    }
    if (locator.startsWith('ssm:')) {
      final name = locator.substring(4);
      if (name.isEmpty) {
        throw const TomSecretsSealedStateException('store', 'ssm:<name>');
      }
      return _SecretsProviderStore(
        TomAwsParameterStoreProvider.fromConfiguration(environment: env),
        name,
        8 * 1024,
        'Parameter Store (8 KB): use s3:// or a Kubernetes Secret',
      );
    }
    if (locator.startsWith('k8s-secret:')) {
      final rest = locator.substring(11);
      final slash = rest.indexOf('/');
      if (slash <= 0 || slash == rest.length - 1) {
        throw const TomSecretsSealedStateException(
          'store',
          'k8s-secret:<namespace>/<name>',
        );
      }
      return _SecretsProviderStore(
        TomKubernetesSecretsProvider.inCluster(
          environment: env,
          writer: 'tom-secrets-manager',
          httpClient: httpClient,
          serviceAccountDir:
              kubernetesServiceAccountDir ??
              TomKubernetesSecretsProvider.defaultServiceAccountDir,
        ),
        '${rest.substring(0, slash)}/${rest.substring(slash + 1)}',
        900 * 1024,
        'a Kubernetes Secret (1 MB): use s3://',
      );
    }
    throw TomSecretsSealedStateException(
      'store',
      'a store is file:, s3://, ssm: or k8s-secret:, not $locator',
    );
  }

  /// Writes [data], replacing what is there.
  Future<void> write(Uint8List data);

  /// What is there, or null when nothing is.
  Future<Uint8List?> read();
}

final class _FileStore implements TomSecretsStateStore {
  _FileStore(this.path);
  final String path;

  @override
  Future<void> write(Uint8List data) async {
    final file = File(path);
    await file.parent.create(recursive: true);
    final temp = File('$path.tmp');
    await temp.writeAsBytes(data, flush: true);
    if (!Platform.isWindows) await Process.run('chmod', ['600', temp.path]);
    await temp.rename(path);
  }

  @override
  Future<Uint8List?> read() async {
    final file = File(path);
    return file.existsSync() ? file.readAsBytes() : null;
  }
}

/// A store through a tom_core writable secrets provider: the sealed state
/// as base64 text, at most [limit] bytes.
final class _SecretsProviderStore implements TomSecretsStateStore {
  _SecretsProviderStore(this.provider, this.path, this.limit, this.tooLarge);
  final TomWritableSecretsProvider provider;
  final String path;
  final int limit;
  final String tooLarge;

  @override
  Future<void> write(Uint8List data) async {
    final text = base64.encode(data);
    if (text.length > limit) {
      throw TomSecretsSealedStateException(
        'too_large',
        'the sealed state (${text.length} bytes as text) is too large for '
            '$tooLarge',
      );
    }
    try {
      await provider.putSecret(path, {'state': text});
    } on Object catch (e) {
      throw TomSecretsSealedStateException('store', 'not written: $e');
    }
  }

  @override
  Future<Uint8List?> read() async {
    try {
      final payload = await provider.fetch(
        TomSecretReference(provider.name, path, 'state'),
      );
      // A store with fields (a Kubernetes Secret) answers the field or the
      // map; one keeping JSON text (Parameter Store) the text.
      var data = payload.data;
      if (data is String && data.trimLeft().startsWith('{')) {
        data = jsonDecode(data);
      }
      final text = data is Map ? data['state'] : data;
      return Uint8List.fromList(base64.decode('$text'.trim()));
    } on Object catch (e) {
      final text = '$e';
      if (text.contains('not_found') || text.contains('NotFound')) {
        return null;
      }
      throw TomSecretsSealedStateException('store', 'not read: $e');
    }
  }
}

/// An S3 object, signed with SigV4 with the instance's AWS credentials
/// (the role, else the environment's keys).
final class _S3Store implements TomSecretsStateStore {
  _S3Store(this.bucket, this.key, this.env, this.client);
  final String bucket;
  final String key;
  final Map<String, String> env;
  final http.Client client;

  String get _region => env['AWS_REGION'] ?? env['AWS_DEFAULT_REGION'] ?? '';

  Uri get _uri {
    final base = Uri.parse(
      env['AWS_ENDPOINT_URL_S3'] ??
          'https://s3.${_region.isEmpty ? 'us-east-1' : _region}'
              '.amazonaws.com/',
    );
    // Path style: works with every endpoint (MinIO, a VPC endpoint).
    final path = base.path.endsWith('/') ? base.path : '${base.path}/';
    return base.replace(
      path: '$path$bucket/${key.split('/').map(Uri.encodeComponent).join('/')}',
    );
  }

  Future<TomAwsCredentials> _credentials() => _awsCredentials(env)();

  Future<http.Response> _send(String method, [Uint8List? body]) async {
    final uri = _uri;
    final hash = body == null
        ? TomAwsV4Signer.emptyPayloadHash
        : crypto.sha256.convert(body).toString();
    final headers =
        TomAwsV4Signer(
          credentials: await _credentials(),
          region: _region.isEmpty ? 'us-east-1' : _region,
        ).signedHeaders(
          method: method,
          uri: uri,
          headers: {
            if (body != null) 'content-type': 'application/octet-stream',
          },
          payloadHash: hash,
        );
    final request = http.Request(method, uri)..headers.addAll(headers);
    if (body != null) request.bodyBytes = body;
    return http.Response.fromStream(await client.send(request));
  }

  @override
  Future<void> write(Uint8List data) async {
    final r = await _send('PUT', data);
    if (r.statusCode ~/ 100 != 2) {
      throw TomSecretsSealedStateException(
        'store',
        's3://$bucket/$key not written (${r.statusCode})',
      );
    }
  }

  @override
  Future<Uint8List?> read() async {
    final r = await _send('GET');
    if (r.statusCode == 404) return null;
    if (r.statusCode ~/ 100 != 2) {
      throw TomSecretsSealedStateException(
        'store',
        's3://$bucket/$key not read (${r.statusCode})',
      );
    }
    return r.bodyBytes;
  }
}
