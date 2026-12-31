// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// **[D]** The real tsm server for the service's `tsm:` tests: started
/// from the checkout `TSM_RELAY_DIR` names (`buildkit :pipeline ci -- :test` sets it; without
/// it the tests are skipped), owner requests signed with the owner key it
/// made, and the fake GitHub served on a loopback port for its `github`
/// realms. Demo data only.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:sqlite3/sqlite3.dart' as sql;
import 'package:tom_github_api/testing.dart';
import 'package:tom_pqc/tom_pqc.dart';
import 'package:tom_secure_link/tom_secure_link.dart' show tomLps;

/// Runs [body] on the SQLite database of the tsm server whose data folder
/// is [data] (`store/store.sqlite`: the tenancy, the head logs, the realms'
/// audits), as a test reads or changes what the server keeps.
T tsmRelaySql<T>(Directory data, T Function(sql.Database db) body) {
  final db = sql.sqlite3.open('${data.path}/store/store.sqlite');
  try {
    return body(db);
  } finally {
    db.close();
  }
}

/// The relay's checkout, or null: the tests are skipped.
final String? tsmRelayDir = Platform.environment['TSM_RELAY_DIR'];

/// The tsm server (`tom_secrets_relay`) started from its checkout for a
/// test file, on the loopback address.
final class TsmRelay {
  TsmRelay(this.process, this.port, this.storage);
  final Process process;
  final int port;
  final Directory storage;

  /// The server's data folder (`relay.storage`): its store, keys and
  /// database under `store/`.
  Directory get data => Directory('${storage.path}/data');

  String get address => 'http://127.0.0.1:$port';

  /// Starts it; [githubApi] the GitHub API its `github` realms reach;
  /// [port] and [storage] those of a server started again; [publicUrl]
  /// its public URL (invitations need one).
  static Future<TsmRelay> start({
    String? githubApi,
    String? publicUrl,
    int? watchSeconds,
    int? port,
    Directory? storage,
    String storeExtra = '',
  }) async {
    storage ??= await Directory.systemTemp.createTemp('tsm_relay_e2e');
    if (port == null) {
      final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      port = probe.port;
      await probe.close();
    }
    final config = File('${storage.path}/relay.yaml')
      ..writeAsStringSync('''
port: $port
host: 127.0.0.1
logLevel: warn
store:
  enabled: true
${githubApi == null ? '' : '  githubApi: $githubApi\n'}${watchSeconds == null ? '' : '  watchSeconds: $watchSeconds\n'}${storeExtra}relay:
  mode: open
  storage: ${storage.path}/data
${publicUrl == null ? '' : '  publicUrl: $publicUrl\n'}  dos:
    perSecond: 1000
    perMinute: 100000
    perDay: 1000000
''');
    final process = await Process.start(Platform.resolvedExecutable, [
      'run',
      'bin/tom_secrets_relay.dart',
      'config=${config.path}',
    ], workingDirectory: tsmRelayDir);
    unawaited(process.stdout.drain<void>());
    final errors = StringBuffer();
    process.stderr.transform(utf8.decoder).listen(errors.write);
    final client = HttpClient();
    try {
      for (var i = 0; i < 240; i++) {
        try {
          final r = await (await client.getUrl(
            Uri.parse('http://127.0.0.1:$port/health'),
          )).close();
          await r.drain<void>();
          if (r.statusCode == 200) return TsmRelay(process, port, storage);
        } on SocketException {
          // Not listening yet.
        }
        await Future<void>.delayed(const Duration(milliseconds: 500));
      }
    } finally {
      client.close(force: true);
    }
    process.kill();
    throw StateError('the relay did not start: $errors');
  }

  Future<Map<String, Object?>> json(
    String method,
    String path, [
    Object? body,
  ]) async {
    final client = HttpClient();
    try {
      final request = await client.openUrl(method, Uri.parse('$address$path'));
      if (body != null) {
        request.headers.contentType = ContentType.json;
        request.write(jsonEncode(body));
      }
      final response = await request.close();
      return (jsonDecode(await utf8.decodeStream(response)) as Map)
          .cast<String, Object?>();
    } finally {
      client.close(force: true);
    }
  }

  /// The server's identity key.
  Future<Uint8List> identity() async =>
      base64.decode((await json('GET', '/v1/identity'))['identity']! as String);

  /// An owner request signed with the owner key the server made.
  Future<Map<String, Object?>> owner(Map<String, Object?> request) async {
    final keyFile =
        jsonDecode(
              File(
                '${storage.path}/data/store/keys/owner-key.json',
              ).readAsStringSync(),
            )
            as Map;
    final pair = await MlDsa65Ed25519.keyPairFromSecretKey(
      SecretBytes.fromBytes(base64.decode(keyFile['secretKey'] as String)),
    );
    final server =
        (await json('GET', '/v1/identity'))['fingerprint']! as String;
    final body = jsonEncode(request);
    final r = Random.secure();
    final nonce = base64.encode([for (var i = 0; i < 16; i++) r.nextInt(256)]);
    final time = DateTime.now().toUtc().toIso8601String().replaceFirst(
      RegExp(r'\.\d+'),
      '',
    );
    final message = BytesBuilder()
      ..add(tomLps(server))
      ..add(tomLps(body))
      ..add(tomLps(nonce))
      ..add(tomLps(time));
    final signature = await MlDsa65Ed25519.sign(
      message.toBytes(),
      pair.secretKey,
      context: Uint8List.fromList(utf8.encode('tsm-owner-request-v1')),
    );
    pair.dispose();
    return json('POST', '/v1/owner', {
      'op': 'owner.request',
      'body': body,
      'nonce': nonce,
      'time': time,
      'signature': base64.encode(signature),
    });
  }

  Future<void> stop({bool keepStorage = false}) async {
    await _killTree(process);
    if (!keepStorage && storage.existsSync()) {
      await storage.delete(recursive: true);
    }
  }

  /// The server stopped and started again on its port with its storage
  /// (what a test changed in it meanwhile taken).
  Future<TsmRelay> restart({
    FutureOr<void> Function(Directory data)? whileStopped,
  }) async {
    await stop(keepStorage: true);
    await whileStopped?.call(Directory('${storage.path}/data'));
    return start(port: port, storage: storage);
  }

  /// A second server with this one's identity, owner key, clients and
  /// realms as they are now, on a port of its own: a server that forks
  /// what devices see.
  Future<TsmRelay> fork() async {
    final copy = await Directory.systemTemp.createTemp('tsm_relay_fork');
    await _copyTree(Directory('${storage.path}/data'), '${copy.path}/data');
    return start(storage: copy);
  }

  /// [from] copied to [to] file by file (no `cp` on Windows).
  static Future<void> _copyTree(Directory from, String to) async {
    await Directory(to).create(recursive: true);
    await for (final e in from.list(followLinks: false)) {
      final name = e.uri.pathSegments.lastWhere((s) => s.isNotEmpty);
      if (e is Directory) {
        await _copyTree(e, '$to/$name');
      } else if (e is File) {
        await e.copy('$to/$name');
      }
    }
  }
}

/// [github] served over HTTP on a loopback port, for a process of its own
/// (the relay): every request is answered by the fake's client.
final class FakeGitHubBridge {
  FakeGitHubBridge._(this._server);

  final HttpServer _server;

  /// The API address to name (`store.githubApi`).
  String get address => 'http://127.0.0.1:${_server.port}';

  /// Starts it for [github].
  static Future<FakeGitHubBridge> start(FakeGitHubServer github) async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((request) async {
      final forwarded = http.Request(
        request.method,
        Uri.parse('${FakeGitHubServer.baseUrl}${request.uri}'),
      );
      request.headers.forEach((name, values) {
        if (name != 'host') forwarded.headers[name] = values.join(',');
      });
      forwarded.bodyBytes = Uint8List.fromList(
        await request.fold<List<int>>([], (a, b) => a..addAll(b)),
      );
      final answer = await github.client.send(forwarded);
      final bytes = await answer.stream.toBytes();
      request.response.statusCode = answer.statusCode;
      answer.headers.forEach((name, value) {
        if (name != 'content-length' && name != 'transfer-encoding') {
          request.response.headers.set(name, value);
        }
      });
      request.response.add(bytes);
      await request.response.close();
    });
    return FakeGitHubBridge._(server);
  }

  /// Stops it.
  Future<void> stop() => _server.close(force: true);
}

/// Stops [process] and every process it started: on Windows `dart run`
/// runs the program in a child of its own, which a kill of the launcher
/// leaves running (with its port and its files).
Future<void> _killTree(Process process) async {
  if (Platform.isWindows) {
    await Process.run('taskkill', ['/PID', '${process.pid}', '/T', '/F']);
  } else {
    process.kill();
  }
  await process.exitCode;
}
