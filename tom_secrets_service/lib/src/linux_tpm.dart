// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// The identity key of a Linux system install sealed to the machine's TPM
/// 2.0 (security.md, Where the identity key is kept): the same
/// [TomSecretsTpmIdentityStore] as the Windows system install, its AES key
/// sealed to the TPM's storage hierarchy instead of wrapped by an account's
/// RSA key. The service seals and unseals with tpm2-tools
/// (`tpm2_createprimary`, `tpm2_create`, `tpm2_load`, `tpm2_unseal`), from
/// `/usr/bin`, with an empty environment, while it still holds the
/// `tsm-identity` group: the tools run in the kernel's secure mode (a
/// set-group-ID start), and their files live in the identity directory,
/// which only that group reaches. `tsm install --system` gives the group
/// the TPM device (`/dev/tpmrm0`, a udev rule).
///
/// The seal is bound to the TPM alone, no PCR (as the unattended start's
/// systemd credential, protocol.md 6.11): a copy of the identity directory
/// (a backup, a snapshot, a disk) opens nothing on another machine, while
/// root on this machine still unseals it, as it reads the running
/// service's memory (security.md, Measured key release).
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:tom_secrets_core/tom_secrets_core.dart';

import 'tpm_store.dart';

/// Runs one tpm2-tools [executable] with [arguments] in [workingDirectory],
/// with an empty environment; answers its exit code and its standard output
/// as bytes.
typedef TomSecretsTpmToolRunner =
    Future<({int exitCode, Uint8List stdout, String stderr})> Function(
      String executable,
      List<String> arguments,
      String workingDirectory,
    );

/// The OAEP-hash field of a Linux seal: there is no RSA wrap, the AES key
/// is a sealed data object of the storage hierarchy.
const String tomSecretsLinuxTpmSeal = 'tpm2-seal';

/// The file beside the identity directory naming the TPM interface the
/// tools use (a TCTI, `device:/dev/tpmrm0` without it), root's: a software
/// TPM in a test (`swtpm:host=127.0.0.1,port=2321`).
const String tomSecretsLinuxTpmTctiFile = 'tpm-tcti';

/// The Linux TPM through tpm2-tools.
final class TomSecretsLinuxTpmKeys implements TomSecretsTpmKeys {
  /// The keys of the system install whose identity directory is
  /// [identityDirectory]; [tools] the folder of tpm2-tools, [device] the
  /// TPM resource manager, [run] how a tool is started.
  TomSecretsLinuxTpmKeys({
    required this.identityDirectory,
    this.tools = '/usr/bin',
    this.device = '/dev/tpmrm0',
    TomSecretsTpmToolRunner? run,
  }) : _run = run ?? _runTool;

  /// The identity directory: the tools' files are made there.
  final String identityDirectory;

  /// Where tpm2-tools are.
  final String tools;

  /// The TPM resource manager device.
  final String device;

  final TomSecretsTpmToolRunner _run;

  /// The TCTI the tools use: the root-owned [tomSecretsLinuxTpmTctiFile]
  /// beside the identity directory, else the device. A file the service
  /// could have written (not root's, or writable by others) is ignored.
  String get tcti {
    final file = File(
      '${Directory(identityDirectory).parent.path}/$tomSecretsLinuxTpmTctiFile',
    );
    try {
      final stat = file.statSync();
      if (stat.type == FileSystemEntityType.file && stat.mode & 0x12 == 0) {
        final text = file.readAsStringSync().trim();
        if (text.isNotEmpty && !text.contains('\n')) return text;
      }
    } on FileSystemException {
      // None: the device.
    }
    return 'device:$device';
  }

  /// Whether a TPM and the tools are here: the tools exist and the device
  /// is there (or a TCTI file names another interface).
  bool get available =>
      File('$tools/tpm2_unseal').existsSync() &&
      (tcti != 'device:$device' || File(device).existsSync());

  @override
  Future<({Uint8List wrapped, String hash})> wrap(
    String name,
    Uint8List secret,
  ) => _inScratch((dir) async {
    await _primary(dir);
    final input = File('${dir.path}/secret');
    input.writeAsBytesSync(secret, flush: true);
    try {
      await _tool('tpm2_create', [
        '-C',
        'primary.ctx',
        '-i',
        'secret',
        '-u',
        'seal.pub',
        '-r',
        'seal.priv',
      ], dir);
    } finally {
      input.writeAsBytesSync(Uint8List(secret.length), flush: true);
      input.deleteSync();
    }
    final wrapped = utf8.encode(
      jsonEncode({
        'name': name,
        'pub': base64.encode(File('${dir.path}/seal.pub').readAsBytesSync()),
        'priv': base64.encode(File('${dir.path}/seal.priv').readAsBytesSync()),
      }),
    );
    return (wrapped: Uint8List.fromList(wrapped), hash: tomSecretsLinuxTpmSeal);
  });

  @override
  Future<Uint8List> unwrap(String name, Uint8List wrapped, String hash) async {
    if (hash != tomSecretsLinuxTpmSeal) {
      throw const TomSecretsIdentityKeyUnavailable(
        'the identity key was sealed to another kind of TPM key',
      );
    }
    final Map<String, Object?> parts;
    try {
      parts = (jsonDecode(utf8.decode(wrapped)) as Map).cast();
    } on Object {
      throw const TomSecretsIdentityKeyUnavailable(
        'the identity key sealed to the TPM is not readable',
      );
    }
    return _inScratch((dir) async {
      File('${dir.path}/seal.pub')
          .writeAsBytesSync(base64.decode('${parts['pub']}'));
      File('${dir.path}/seal.priv')
          .writeAsBytesSync(base64.decode('${parts['priv']}'));
      await _primary(dir);
      await _tool('tpm2_load', [
        '-C',
        'primary.ctx',
        '-u',
        'seal.pub',
        '-r',
        'seal.priv',
        '-c',
        'seal.ctx',
      ], dir);
      return _tool('tpm2_unseal', ['-c', 'seal.ctx'], dir);
    });
  }

  /// The storage hierarchy's primary key: the same template makes the same
  /// key on this TPM every time, so nothing is kept in the TPM.
  Future<void> _primary(Directory dir) => _tool('tpm2_createprimary', [
    '-C',
    'o',
    '-g',
    'sha256',
    '-G',
    'ecc256:aes128cfb',
    '-c',
    'primary.ctx',
  ], dir);

  /// Flushes the transient objects the tools leave: the kernel's resource
  /// manager (`/dev/tpmrm0`) does at every connection's end, a TPM reached
  /// without one (a software TPM over TCP, `/dev/tpm0`) keeps them until its
  /// few object slots are full. A failure changes nothing.
  Future<void> _flush(Directory dir) async {
    try {
      await _run('$tools/tpm2_flushcontext', ['-T', tcti, '-t'], dir.path);
    } on Object {
      // Nothing to flush, or no tool: the operation says what fails.
    }
  }

  Future<Uint8List> _tool(
    String tool,
    List<String> arguments,
    Directory dir,
  ) async {
    // Without a resource manager each tool loads the saved contexts again:
    // the slots are freed before every step.
    await _flush(dir);
    final ({int exitCode, Uint8List stdout, String stderr}) result;
    try {
      result = await _run('$tools/$tool', ['-T', tcti, ...arguments], dir.path);
    } on ProcessException catch (e) {
      throw TomSecretsIdentityKeyUnavailable('$tool cannot run: ${e.message}');
    }
    if (result.exitCode != 0) {
      throw TomSecretsIdentityKeyUnavailable(
        '$tool failed (${result.exitCode}): ${result.stderr.trim()}',
      );
    }
    return result.stdout;
  }

  /// Runs [body] in a fresh folder of the identity directory (the group's
  /// alone), removed afterwards with what the tools left in it.
  Future<T> _inScratch<T>(Future<T> Function(Directory dir) body) async {
    final Directory dir;
    try {
      dir = Directory(identityDirectory).createTempSync('.tpm-');
    } on FileSystemException catch (e) {
      throw TomSecretsIdentityKeyUnavailable(
        'no scratch folder for the TPM: ${e.message}',
      );
    }
    try {
      return await body(dir);
    } finally {
      await _flush(dir);
      try {
        dir.deleteSync(recursive: true);
      } on FileSystemException {
        // Left: the next start's folder is another one.
      }
    }
  }

  static Future<({int exitCode, Uint8List stdout, String stderr})> _runTool(
    String executable,
    List<String> arguments,
    String workingDirectory,
  ) async {
    final result = await Process.run(
      executable,
      arguments,
      workingDirectory: workingDirectory,
      environment: const {},
      includeParentEnvironment: false,
      stdoutEncoding: null,
      stderrEncoding: utf8,
    );
    return (
      exitCode: result.exitCode,
      stdout: Uint8List.fromList(result.stdout as List<int>),
      stderr: result.stderr as String,
    );
  }
}
