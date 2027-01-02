// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Who is asking (part-protocol, BP-19, BP-21, DP-18; protocol.md 7.1): the
/// identity of a measured process, interpreted clients recognised by their
/// interpreter and script, file hashes cached by path, size and modification
/// time, and pinning by hash with its development relaxation.
library;

import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';

import 'code_signing.dart';
import 'docker.dart';
import 'kubernetes.dart';

/// What a process is, measured by the service (never what it says).
final class TomSecretsProcessInfo {
  /// Process [pid] running [exe] (its real path) with [args] (`argv[1..]`),
  /// in [cwd], started at [startTime] (an OS value, compared only for
  /// equality), child of [parentPid], owned by [uid]; started with the
  /// injection variables [injection], in the systemd system [unit].
  const TomSecretsProcessInfo({
    required this.pid,
    required this.exe,
    required this.args,
    required this.cwd,
    required this.startTime,
    required this.parentPid,
    required this.uid,
    this.injection,
    this.unit,
    this.podRef,
    this.dockerContainer,
  });

  /// **[D]** The Docker container its cgroup names (Linux, D-A): the
  /// container's id, or null when it runs in no Docker container.
  final String? dockerContainer;

  /// **[D]** The pod its cgroup names (Linux, K-A): its UID and container,
  /// or null when it runs in no pod.
  final TomSecretsPodRef? podRef;

  /// The systemd system unit the process runs in (Linux, read from
  /// `/proc/<pid>/cgroup`: the `.service` its cgroup belongs to, outside
  /// any user manager), or null (another OS, no unit, a user unit).
  final String? unit;

  /// The process id.
  final int pid;

  /// The executable's real path.
  final String exe;

  /// The arguments after the program name; null when they could not be read.
  final List<String>? args;

  /// The working directory, or null when it could not be read.
  final String? cwd;

  /// The start time, as the OS gives it.
  final int startTime;

  /// The parent's process id, or null.
  final int? parentPid;

  /// The OS user: a number on Linux and macOS, a SID string on Windows.
  final Object uid;

  /// The names of the injection variables set in the environment the
  /// process was started with (`tomSecretsInjectionVariablesIn`; never
  /// their values), or null when its environment could not be read (macOS
  /// hides the environment of Apple's own programs).
  final List<String>? injection;
}

/// The identity of a client (protocol.md 7.1): shown, matched and audited.
final class TomSecretsIdentity {
  /// An identity of [kind] (`exe`, `script`, `interpreter`).
  const TomSecretsIdentity({
    required this.kind,
    required this.exe,
    required this.args,
    required this.cwd,
    required this.uid,
    this.pid,
    this.exeHash,
    this.interpreter,
    this.script,
    this.scriptHash,
    this.packageRoot,
    this.parent,
    this.complete = true,
    this.browserExtension,
    this.productTsm = false,
    this.command,
    this.profile,
    this.injection,
    this.unit,
    this.pod,
    this.container,
    this.gateway,
  });

  /// **[D]** The Docker container the client runs in, as the host's Docker
  /// Engine names it (D-A, protocol.md 6.34), or null. Only a `docker`
  /// grant names a client in a container (protocol.md 7.3); its [exe] is a
  /// path inside its container.
  final TomSecretsContainerIdentity? container;

  /// The same identity in [container].
  TomSecretsIdentity withContainer(TomSecretsContainerIdentity container) =>
      _copy(container: container);

  /// **[D]** Whether the client runs in a pod or a Docker container: its
  /// path is its container's, so no grant or check by a host path names it.
  bool get contained => pod != null || container != null;

  /// **[D]** A function at the network gateway (L-B, protocol.md 6.30): the
  /// subject its verified platform identity maps to (`aws:<account>:<role>`,
  /// `gcp:<project>:<email>`, `azure:<tenant>:<objectId>`,
  /// `k8s:<cluster>/<namespace>/<sa>`), or null. Only a `gateway <subject>`
  /// grant names it, and such a grant names nothing else.
  final String? gateway;

  /// **[D]** The pod the client runs in, as the node's kubelet names it
  /// (K-A, protocol.md 6.29), or null. Only a `k8s` grant names a client in
  /// a pod (protocol.md 7.3); its [exe] is a path inside its container.
  final TomSecretsPodIdentity? pod;

  /// The same identity in [pod].
  TomSecretsIdentity withPod(TomSecretsPodIdentity pod) => _copy(pod: pod);

  /// The systemd system unit the client runs in (Linux, protocol.md 7.1),
  /// or null. A grant pinned to a unit (`unit`, protocol.md 7.3) serves the
  /// program only inside it.
  final String? unit;

  /// The injection variables the client was started with (protocol.md 7.1),
  /// by name, or null when its environment could not be read. A request
  /// from a client carrying one is refused unless the device allows it.
  final List<String>? injection;

  /// The injection variables that decide whether this client is served:
  /// its own and, for a call of the service's own `tsm` that hands the
  /// values to its caller (`tsm get`), the caller's (`parent.injection`).
  Set<String> get injectionToCheck => {
    ...?injection,
    if (productTsm)
      for (final n in (parent?['injection'] as List?) ?? const []) '$n',
  };

  /// Whether the client is the service's own `tsm` (an executable the
  /// service admits as an admin, protocol.md 6.1), as the service measured
  /// it: only then does a `tsm-run` or `tsm-get` grant name it, and no
  /// other grant does (protocol.md 7.3). Set by the service.
  final bool productTsm;

  /// The real path of the program `tsm run` starts with the values, as the
  /// service's own `tsm` reported it in its request (`command`, protocol.md
  /// 5.2); null for every other client. Set by the service per request.
  final String? command;

  /// **[D]** The environment profile `tsm env` (or `tsm run --profile`)
  /// runs the command with (protocol.md 5.9): `{ref, dims, digest}` as the
  /// service's own `tsm` reported it and the service checked it against the
  /// profile's plan; null for every other request. A `tsm-env` grant names
  /// its digest (protocol.md 7.3), so a changed profile asks again.
  final Map<String, Object?>? profile;

  /// The digest of [profile]'s plan, or null.
  String? get profileDigest => profile?['digest'] as String?;

  /// The same identity with [productTsm], [command] and [profile] as given.
  TomSecretsIdentity withTsm({
    required bool productTsm,
    String? command,
    Map<String, Object?>? profile,
  }) => _copy(productTsm: productTsm, command: command, profile: profile);

  /// The caller of `tsm get`: the parent's script when it is an interpreter
  /// running one (`bash deploy.sh`), else the parent's executable; null
  /// when the parent could not be read.
  String? get caller =>
      (parent?['script'] as String?) ?? (parent?['exe'] as String?);

  /// The browser extension the browser host serves (protocol.md 5.5, 7.1):
  /// `<family>:<id>` as the browser named it in the host's measured
  /// arguments; set by the service on the browser host's connection once
  /// the extension is admitted, null for every other client. A browser grant
  /// names it (`exe-from-extension`, decision 64).
  final String? browserExtension;

  /// The same identity serving [extension] (`<family>:<id>`).
  TomSecretsIdentity withBrowserExtension(String extension) =>
      _copy(browserExtension: extension);

  TomSecretsIdentity _copy({
    String? exeHash,
    String? browserExtension,
    bool? productTsm,
    String? command,
    Map<String, Object?>? profile,
    TomSecretsPodIdentity? pod,
    TomSecretsContainerIdentity? container,
  }) => TomSecretsIdentity(
    kind: kind,
    exe: exe,
    args: args,
    cwd: cwd,
    uid: uid,
    pid: pid,
    exeHash: exeHash ?? this.exeHash,
    interpreter: interpreter,
    script: script,
    scriptHash: scriptHash,
    packageRoot: packageRoot,
    parent: parent,
    complete: complete,
    browserExtension: browserExtension ?? this.browserExtension,
    productTsm: productTsm ?? this.productTsm,
    command: productTsm == null ? this.command : command,
    profile: productTsm == null ? this.profile : profile,
    injection: injection,
    unit: unit,
    pod: pod ?? this.pod,
    container: container ?? this.container,
    gateway: gateway,
  );

  /// Whether the arguments and the working directory could be read (an
  /// elevated Windows process may hide them): a grant that needs them is
  /// not matched on an incomplete identity (`unidentifiable`, never a
  /// guess). Not part of the protocol's identity object.
  final bool complete;

  /// `exe`, `script` or `interpreter`.
  final String kind;

  /// The executable's real path.
  final String exe;

  /// Its SHA-256 in hex, when computed (for a pinned grant).
  final String? exeHash;

  /// The interpreter (the executable) of an interpreted client.
  final String? interpreter;

  /// The script (a real path), module, target or class.
  final String? script;

  /// The script file's SHA-256 in hex, when it is a file.
  final String? scriptHash;

  /// The package root (`dart run`, `python -m`) or class path (`java -cp`).
  final String? packageRoot;

  /// The arguments.
  final List<String> args;

  /// The working directory ('' when it could not be read).
  final String cwd;

  /// The parent process: `{exe, args?, script?, injection?, parent?:
  /// {exe}}`: its script (a real path) when it is an interpreter running
  /// one, the injection variables it was started with when its environment
  /// could be read, its own parent (the launcher) when it could be read.
  final Map<String, Object?>? parent;

  /// The executable that started the parent (the parent's `parent.exe`),
  /// or null.
  String? get launcherExe => switch (parent?['parent']) {
    {'exe': final String exe} => exe,
    _ => null,
  };

  /// The OS user: a number, or a SID string on Windows.
  final Object uid;

  /// The measured process id (not part of the protocol's identity).
  final int? pid;

  /// The same identity with [exeHash].
  TomSecretsIdentity withExeHash(String exeHash) => _copy(exeHash: exeHash);

  /// An identity as [toJson] wrote it (a paired host's prompt, read by the
  /// approving device). Throws [FormatException] for a record that is not
  /// one.
  factory TomSecretsIdentity.fromJson(Map<String, Object?> json) {
    final kind = json['kind'];
    final exe = json['exe'];
    final args = json['args'];
    final cwd = json['cwd'];
    if (kind is! String || exe is! String || args is! List || cwd is! String) {
      throw const FormatException('an identity names kind, exe, args, cwd');
    }
    return TomSecretsIdentity(
      kind: kind,
      exe: exe,
      args: [for (final a in args) '$a'],
      cwd: cwd,
      uid: json['uid'] ?? 0,
      pid: json['pid'] as int?,
      complete: json['complete'] != false,
      exeHash: json['exeHash'] as String?,
      interpreter: json['interpreter'] as String?,
      script: json['script'] as String?,
      scriptHash: json['scriptHash'] as String?,
      packageRoot: json['packageRoot'] as String?,
      parent: (json['parent'] as Map?)?.cast<String, Object?>(),
      browserExtension: json['browserExtension'] as String?,
      productTsm: json['tsm'] == true,
      command: json['command'] as String?,
      profile: (json['profile'] as Map?)?.cast<String, Object?>(),
      injection: (json['injection'] as List?)?.map((n) => '$n').toList(),
      unit: json['unit'] as String?,
      pod: switch (json['pod']) {
        final Map p => TomSecretsPodIdentity.fromJson(p.cast()),
        _ => null,
      },
      container: switch (json['container']) {
        final Map c => TomSecretsContainerIdentity.fromJson(c.cast()),
        _ => null,
      },
      gateway: json['gateway'] as String?,
    );
  }

  /// The protocol's identity object (7.1).
  Map<String, Object?> toJson() => {
    'kind': kind,
    'exe': exe,
    'exeHash': ?exeHash,
    'interpreter': ?interpreter,
    'script': ?script,
    'scriptHash': ?scriptHash,
    'packageRoot': ?packageRoot,
    'args': args,
    'cwd': cwd,
    'parent': ?parent,
    'uid': uid,
    'browserExtension': ?browserExtension,
    if (productTsm) 'tsm': true,
    'command': ?command,
    'profile': ?profile,
    'injection': ?injection,
    'unit': ?unit,
    'pod': ?pod?.toJson(),
    'container': ?container?.toJson(),
    'gateway': ?gateway,
  };

  @override
  String toString() => 'TomSecretsIdentity($kind, $exe, ${script ?? '-'})';
}

// ── Interpreted clients (BP-21) ──────────────────────────────────────────

/// How an interpreter's command line names what it runs.
enum TomSecretsInterpreterRule {
  /// `python [opts] script.py`, `python -m pkg`, `python -c` (no script).
  python,

  /// `node [opts] script.js`; `bun [run] x`, `deno run [opts] x`.
  node,

  /// `dart run [target]` (the package root), `dart [opts] file.dart`; the
  /// VM (`dartvm`) the `dart` command starts reads the same.
  dart,

  /// `java -jar x.jar`, `java -cp path Main`.
  java,

  /// `ruby`, `perl`, the shells: the first argument that is no option, `-c`
  /// / `-e`, also in a cluster of short options (`-lc`, `-ne`), (no
  /// script).
  script,

  /// `pwsh -File x.ps1`, `-Command` (no script).
  powershell,
}

/// The default interpreter table (part-protocol), by the executable's base
/// name (without `.exe`, any case); `python3.*` matches every minor version.
/// The user extends it with [TomSecretsInterpreters].
const Map<String, TomSecretsInterpreterRule> tomSecretsDefaultInterpreters = {
  'python': TomSecretsInterpreterRule.python,
  'python3': TomSecretsInterpreterRule.python,
  'python3.*': TomSecretsInterpreterRule.python,
  'node': TomSecretsInterpreterRule.node,
  'bun': TomSecretsInterpreterRule.node,
  'deno': TomSecretsInterpreterRule.node,
  'dart': TomSecretsInterpreterRule.dart,
  'dartvm': TomSecretsInterpreterRule.dart,
  'ruby': TomSecretsInterpreterRule.script,
  'perl': TomSecretsInterpreterRule.script,
  'java': TomSecretsInterpreterRule.java,
  'bash': TomSecretsInterpreterRule.script,
  'sh': TomSecretsInterpreterRule.script,
  'zsh': TomSecretsInterpreterRule.script,
  'fish': TomSecretsInterpreterRule.script,
  'pwsh': TomSecretsInterpreterRule.powershell,
  'powershell': TomSecretsInterpreterRule.powershell,
};

/// The interpreter table: the default and the user's additions.
final class TomSecretsInterpreters {
  /// The table of [entries] (base name or `prefix.*` → rule).
  const TomSecretsInterpreters([this.entries = tomSecretsDefaultInterpreters]);

  /// Base name (or `prefix.*`) → rule.
  final Map<String, TomSecretsInterpreterRule> entries;

  /// The rule for the executable [exe], or null when it is no interpreter.
  TomSecretsInterpreterRule? ruleFor(String exe) {
    var name = exe.split(RegExp(r'[/\\]')).last.toLowerCase();
    if (name.endsWith('.exe')) name = name.substring(0, name.length - 4);
    final exact = entries[name];
    if (exact != null) return exact;
    for (final e in entries.entries) {
      if (e.key.endsWith('.*') &&
          name.startsWith(e.key.substring(0, e.key.length - 1))) {
        return e.value;
      }
    }
    return null;
  }
}

/// What an interpreter's command line runs.
final class _Target {
  const _Target({this.script, this.isPath = false, this.packageRoot});

  /// The script, module, target or class; null: the interpreter alone.
  final String? script;

  /// Whether [script] is a file path (resolved against the working
  /// directory, its hash taken).
  final bool isPath;

  /// The package root or class path.
  final String? packageRoot;
}

/// The first argument that is no option, after skipping [valueOptions]
/// (options that take the next argument) and [stop] options (which mean no
/// script: `-c`, `-e`, `-Command`).
/// Whether [arg] is a cluster of short options (`-lc`, `-ne`) holding one
/// of the single-letter [options] (`-c`, `-e`): `bash -lc "…"` runs an
/// inline command as `bash -c` does, so its next argument is no script.
bool _clusterHolds(String arg, Set<String> options) {
  if (arg.length < 3 || !arg.startsWith('-') || arg.startsWith('--')) {
    return false;
  }
  final letters = arg.substring(1);
  if (!RegExp(r'^[A-Za-z]+$').hasMatch(letters)) return false;
  return options.any(
    (o) => o.length == 2 && o.startsWith('-') && letters.contains(o[1]),
  );
}

int _firstOperand(
  List<String> args, {
  int from = 0,
  Set<String> valueOptions = const {},
  Set<String> stop = const {},
}) {
  for (var i = from; i < args.length; i++) {
    final a = args[i];
    if (stop.contains(a) || _clusterHolds(a, stop)) return -1;
    if (a == '--') return i + 1 < args.length ? i + 1 : -1;
    if (a.startsWith('-')) {
      if (valueOptions.contains(a)) i++;
      continue;
    }
    return i;
  }
  return -1;
}

String? _nearestWith(String? cwd, List<String> markers) {
  if (cwd == null || cwd.isEmpty) return null;
  var dir = Directory(cwd).absolute;
  while (true) {
    for (final m in markers) {
      if (File('${dir.path}${Platform.pathSeparator}$m').existsSync()) {
        return dir.path;
      }
    }
    final parent = dir.parent;
    if (parent.path == dir.path) return null;
    dir = parent;
  }
}

_Target _target(
  TomSecretsInterpreterRule rule,
  List<String> args,
  String? cwd,
) {
  switch (rule) {
    case TomSecretsInterpreterRule.python:
      for (var i = 0; i < args.length; i++) {
        final a = args[i];
        if (a == '-c' || _clusterHolds(a, const {'-c'})) {
          return const _Target();
        }
        if (a == '-m' && i + 1 < args.length) {
          return _Target(
            script: args[i + 1],
            packageRoot:
                _nearestWith(cwd, [
                  'pyproject.toml',
                  'setup.py',
                  'setup.cfg',
                ]) ??
                cwd,
          );
        }
        if (a == '-W' || a == '-X') {
          i++;
          continue;
        }
        if (a.startsWith('-')) continue;
        return _Target(script: a, isPath: true);
      }
      return const _Target();
    case TomSecretsInterpreterRule.node:
      var i = _firstOperand(args, valueOptions: {'-r', '--require'});
      if (i >= 0 && args[i] == 'run') {
        i = _firstOperand(args, from: i + 1);
      }
      if (i < 0) return const _Target();
      return _Target(script: args[i], isPath: true);
    case TomSecretsInterpreterRule.dart:
      final i = _firstOperand(args, valueOptions: {'--packages'});
      if (i < 0) return const _Target();
      if (args[i] == 'run') {
        final root = _nearestWith(cwd, ['pubspec.yaml']) ?? cwd;
        final t = _firstOperand(args, from: i + 1);
        return _Target(
          script: t < 0 ? '' : args[t],
          isPath: t >= 0 && args[t].endsWith('.dart'),
          packageRoot: root,
        );
      }
      return _Target(script: args[i], isPath: true);
    case TomSecretsInterpreterRule.java:
      for (var i = 0; i < args.length; i++) {
        final a = args[i];
        if (a == '-jar' && i + 1 < args.length) {
          return _Target(script: args[i + 1], isPath: true);
        }
        if ((a == '-cp' || a == '-classpath' || a == '--class-path') &&
            i + 1 < args.length) {
          final main = _firstOperand(args, from: i + 2);
          return _Target(
            script: main < 0 ? null : args[main],
            packageRoot: args[i + 1],
          );
        }
      }
      final main = _firstOperand(args);
      return main < 0 ? const _Target() : _Target(script: args[main]);
    case TomSecretsInterpreterRule.script:
      final i = _firstOperand(args, stop: {'-c', '-e', '-E'});
      return i < 0 ? const _Target() : _Target(script: args[i], isPath: true);
    case TomSecretsInterpreterRule.powershell:
      for (var i = 0; i < args.length; i++) {
        final a = args[i].toLowerCase();
        if (a == '-command' || a == '-c' || a == '-encodedcommand') {
          return const _Target();
        }
        if ((a == '-file' || a == '-f') && i + 1 < args.length) {
          return _Target(script: args[i + 1], isPath: true);
        }
      }
      final i = _firstOperand(args);
      return i < 0 ? const _Target() : _Target(script: args[i], isPath: true);
  }
}

/// [path] resolved against [cwd] to its real path (symbolic links followed);
/// unresolved when it is relative and [cwd] is unknown.
String tomSecretsRealPath(String path, String? cwd) {
  final absolute = File(path).isAbsolute;
  if (!absolute && (cwd == null || cwd.isEmpty)) return path;
  final full = absolute ? path : '$cwd${Platform.pathSeparator}$path';
  try {
    return File(full).resolveSymbolicLinksSync();
  } on FileSystemException {
    return File(full).absolute.path;
  }
}

/// The process whose child [process] counts as, for its grants: its
/// [parent], except for the browser host (an executable named
/// `tsm-browser-host`) started through a shell, `cmd.exe` (Chrome and the
/// other Chromium browsers start a native-messaging host on Windows with
/// `cmd /c`): then the shell's parent, the browser, read with [infoOf]. A
/// grant of the browser host names its browser (`exe-from`, DP-44), which
/// the shell alone would not tell apart.
TomSecretsProcessInfo? tomSecretsLauncherOf(
  TomSecretsProcessInfo process,
  TomSecretsProcessInfo? parent,
  TomSecretsProcessInfo? Function(int pid) infoOf,
) {
  if (parent == null) return null;
  String base(String path) {
    final name = path.split(RegExp(r'[/\\]')).last.toLowerCase();
    return name.endsWith('.exe') ? name.substring(0, name.length - 4) : name;
  }

  if (base(process.exe) != 'tsm-browser-host' || base(parent.exe) != 'cmd') {
    return parent;
  }
  final above = parent.parentPid;
  if (above == null || above == 0) return parent;
  return infoOf(above) ?? parent;
}

/// The identity of [process] (the client) with its [parent] and the
/// parent's own parent [launcher] (who started the tool a helper serves:
/// `parent.parent`, named by a helper's grant, `exe-from-chain`),
/// classified by [interpreters]; a script's hash from [hashes].
TomSecretsIdentity tomSecretsIdentityOf(
  TomSecretsProcessInfo process, {
  TomSecretsProcessInfo? parent,
  TomSecretsProcessInfo? launcher,
  TomSecretsInterpreters interpreters = const TomSecretsInterpreters(),
  TomSecretsFileHashes? hashes,
}) {
  final args = process.args ?? const <String>[];
  final complete = process.args != null && process.cwd != null;
  final parentJson = parent == null
      ? null
      : {
          'exe': parent.exe,
          'args': ?parent.args,
          'script': ?_scriptOf(parent, interpreters),
          'injection': ?parent.injection,
          if (launcher != null) 'parent': {'exe': launcher.exe},
        };
  final rule = interpreters.ruleFor(process.exe);
  if (rule == null) {
    return TomSecretsIdentity(
      kind: 'exe',
      exe: process.exe,
      args: args,
      cwd: process.cwd ?? '',
      uid: process.uid,
      pid: process.pid,
      parent: parentJson,
      complete: complete,
      injection: process.injection,
      unit: process.unit,
    );
  }
  final target = _target(rule, args, process.cwd);
  if (target.script == null) {
    return TomSecretsIdentity(
      kind: 'interpreter',
      exe: process.exe,
      interpreter: process.exe,
      args: args,
      cwd: process.cwd ?? '',
      uid: process.uid,
      pid: process.pid,
      parent: parentJson,
      complete: complete,
      injection: process.injection,
      unit: process.unit,
    );
  }
  final script = target.isPath
      ? tomSecretsRealPath(target.script!, process.cwd)
      : target.script!;
  final scriptHash = target.isPath ? hashes?.hashOf(script) : null;
  return TomSecretsIdentity(
    kind: 'script',
    exe: process.exe,
    interpreter: process.exe,
    script: script,
    scriptHash: scriptHash,
    packageRoot: target.packageRoot,
    args: args,
    cwd: process.cwd ?? '',
    uid: process.uid,
    pid: process.pid,
    parent: parentJson,
    complete: complete,
    injection: process.injection,
    unit: process.unit,
  );
}

final RegExp _userManager = RegExp(r'^user@\d+\.service$');

/// The systemd system unit a process runs in, from its
/// `/proc/<pid>/cgroup` [text] (protocol.md 7.1): the cgroup v2 line
/// (`0::<path>`), else cgroup v1's `name=systemd` line; the first `.service`
/// of its path, so a unit's delegated sub-cgroups cannot name another unit.
/// Null when the path holds no service, or when it is a user manager's
/// (`user@<uid>.service`): a user starts units of any name there itself.
String? tomSecretsSystemdUnitOf(String text) {
  String? path;
  for (final line in text.split('\n')) {
    if (line.startsWith('0::')) {
      path = line.substring(3);
      break;
    }
    final parts = line.split(':');
    if (parts.length >= 3 && parts[1] == 'name=systemd') {
      path = parts.sublist(2).join(':');
    }
  }
  if (path == null) return null;
  for (final part in path.trim().split('/')) {
    if (!part.endsWith('.service')) continue;
    return _userManager.hasMatch(part) ? null : part;
  }
  return null;
}

/// The script [process] runs when it is an interpreter running a file (a
/// real path), else null: the caller a `tsm get` grant names.
String? _scriptOf(
  TomSecretsProcessInfo process,
  TomSecretsInterpreters interpreters,
) {
  final rule = interpreters.ruleFor(process.exe);
  final args = process.args;
  if (rule == null || args == null) return null;
  final target = _target(rule, args, process.cwd);
  if (target.script == null || !target.isPath) return null;
  return tomSecretsRealPath(target.script!, process.cwd);
}

// ── Hashes (DP-18) ───────────────────────────────────────────────────────

/// SHA-256 hashes of files, cached by path, size and modification time:
/// computed on demand, for a pinned grant.
final class TomSecretsFileHashes {
  final Map<String, (int, DateTime, String)> _cache = {};

  /// How many hashes were computed (not taken from the cache).
  int computed = 0;

  /// The SHA-256 (hex) of the file at [path], or null when it cannot be
  /// read.
  String? hashOf(String path) {
    final file = File(path);
    try {
      final stat = file.statSync();
      if (stat.type != FileSystemEntityType.file) return null;
      final cached = _cache[path];
      if (cached != null &&
          cached.$1 == stat.size &&
          cached.$2 == stat.modified) {
        return cached.$3;
      }
      final hash = sha256.convert(file.readAsBytesSync()).toString();
      computed++;
      _cache[path] = (stat.size, stat.modified, hash);
      return hash;
    } on FileSystemException {
      return null;
    }
  }
}

// ── The program's folder (tsm_vuln8) ─────────────────────────────────────

/// At most this many entries of a folder are read by their contents; a
/// larger folder is pinned by its entries' names, types and sizes.
const int tomSecretsFolderPinEntries = 2000;

/// What a pinned grant pins of the program [file] (protocol.md 7.3): its
/// SHA-256, and when the user can write its folder ([canWrite]) the
/// contents of that folder as well (` folder:<sha256>` over every entry's
/// name and type, a file's own SHA-256, a link's target), so a module or
/// library planted or changed beside the program asks again. Null when the
/// file cannot be read.
String? tomSecretsPinnedState(
  String file,
  TomSecretsFileHashes hashes, {
  required bool Function(String folder) canWrite,
}) {
  final own = hashes.hashOf(file);
  if (own == null) return null;
  final folder = File(file).parent.path;
  if (!canWrite(folder)) return own;
  final digest = _folderDigest(folder, hashes);
  return digest == null ? own : '$own folder:$digest';
}

String? _folderDigest(String folder, TomSecretsFileHashes hashes) {
  final List<FileSystemEntity> entries;
  try {
    entries = Directory(folder).listSync(followLinks: false)
      ..sort((a, b) => a.path.compareTo(b.path));
  } on FileSystemException {
    return null;
  }
  final byContent = entries.length <= tomSecretsFolderPinEntries;
  final lines = StringBuffer();
  for (final e in entries) {
    final name = e.path.substring(folder.length);
    switch (e) {
      case Link():
        String target;
        try {
          target = e.targetSync();
        } on FileSystemException {
          target = '?';
        }
        lines.writeln('$name l $target');
      case Directory():
        lines.writeln('$name d');
      case File():
        final content = byContent
            ? hashes.hashOf(e.path)
            : '${e.statSync().size}';
        lines.writeln('$name f ${content ?? '?'}');
      default:
        lines.writeln('$name ?');
    }
  }
  return sha256.convert(utf8.encode(lines.toString())).toString();
}

// ── Pinning (DP-18) ──────────────────────────────────────────────────────

/// A grant's pin (protocol.md 7.2 `pin`): `hash`, `off`, or relaxed until a
/// time.
sealed class TomSecretsPin {
  const TomSecretsPin();

  /// The pin of the protocol's `pin` value: `hash`, `off` or
  /// `{relaxedUntil}`.
  static TomSecretsPin parse(Object? value) => switch (value) {
    'hash' => const TomSecretsPinHash(),
    'off' => const TomSecretsPinOff(),
    {'relaxedUntil': final String until} => TomSecretsPinRelaxed(
      DateTime.parse(until).toUtc(),
    ),
    final String s when tomSecretsParseSignerPin(s) != null =>
      TomSecretsPinSigner(
        tomSecretsParseSignerPin(s)!.$1,
        tomSecretsParseSignerPin(s)!.$2,
      ),
    _ => throw FormatException(
      'a pin is hash, off, signer:<kind>:<value> or {relaxedUntil}: $value',
    ),
  };

  /// The protocol's `pin` value.
  Object toJson();

  /// Checks a file whose hash is [current] (null: it cannot be read) against
  /// the grant's [recorded] hash at [now].
  TomSecretsPinCheck check({
    required String? recorded,
    required String? current,
    DateTime? now,
  });
}

/// On: a changed hash is no grant, and the request goes to approval.
final class TomSecretsPinHash extends TomSecretsPin {
  /// The pin.
  const TomSecretsPinHash();

  @override
  Object toJson() => 'hash';

  @override
  TomSecretsPinCheck check({
    required String? recorded,
    required String? current,
    DateTime? now,
  }) => current != null && current == recorded
      ? const TomSecretsPinCheck.accepted()
      : const TomSecretsPinCheck.changed();
}

/// Off: the path alone, like an executable.
final class TomSecretsPinOff extends TomSecretsPin {
  /// The pin.
  const TomSecretsPinOff();

  @override
  Object toJson() => 'off';

  @override
  TomSecretsPinCheck check({
    required String? recorded,
    required String? current,
    DateTime? now,
  }) => const TomSecretsPinCheck.accepted();
}

/// Relaxed until [until]: before it a changed file is accepted and its new
/// hash recorded; from then on the pin is on with the last recorded hash.
final class TomSecretsPinRelaxed extends TomSecretsPin {
  /// Relaxed until [until].
  const TomSecretsPinRelaxed(this.until);

  /// The end of the relaxation.
  final DateTime until;

  @override
  Object toJson() => {'relaxedUntil': until.toUtc().toIso8601String()};

  @override
  TomSecretsPinCheck check({
    required String? recorded,
    required String? current,
    DateTime? now,
  }) {
    if (current != null && current == recorded) {
      return const TomSecretsPinCheck.accepted();
    }
    if (current != null && (now ?? DateTime.now()).toUtc().isBefore(until)) {
      return TomSecretsPinCheck.accepted(record: current);
    }
    return const TomSecretsPinCheck.changed();
  }
}

/// **[D]** A signer (protocol.md 7.3, 6.31): every build of the program
/// signed by [kind] [value] holds; the service checks the signature itself
/// ([TomSecretsCodeSigning]), never a recorded hash.
final class TomSecretsPinSigner extends TomSecretsPin {
  /// The signer [kind] [value].
  const TomSecretsPinSigner(this.kind, this.value);

  /// `macos-dr`, `authenticode` or `sigstore`.
  final String kind;

  /// The designated requirement, publisher, or identity and issuer.
  final String value;

  @override
  Object toJson() => 'signer:$kind:$value';

  /// Never by hash: the approvals check the signature.
  @override
  TomSecretsPinCheck check({
    required String? recorded,
    required String? current,
    DateTime? now,
  }) => const TomSecretsPinCheck.changed();
}

/// What a pin says about a file.
final class TomSecretsPinCheck {
  /// The grant holds; [record] is a new hash for the grant to keep (a
  /// relaxed pin accepting a change).
  const TomSecretsPinCheck.accepted({this.record}) : accepted = true;

  /// The file changed: no grant, the request goes to approval.
  const TomSecretsPinCheck.changed() : accepted = false, record = null;

  /// Whether the grant holds.
  final bool accepted;

  /// The hash to record, when it changed under a relaxed pin.
  final String? record;
}
