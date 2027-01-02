// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause

/// Measuring the process at the other end of an accepted connection
/// (part-protocol, "Who is asking: the peer identity"), each OS through its
/// own means:
///
/// | | Linux | macOS | Windows |
/// | --- | --- | --- | --- |
/// | peer PID, uid | `SO_PEERCRED` | `LOCAL_PEERPID`, `LOCAL_PEERCRED` | `GetExtendedTcpTable`; the token's SID |
/// | executable | `/proc/<pid>/exe` | `proc_pidpath` | `QueryFullProcessImageNameW` |
/// | arguments | `/proc/<pid>/cmdline` | `sysctl(KERN_PROCARGS2)` | `NtQueryInformationProcess(ProcessCommandLineInformation)` |
/// | working directory | `/proc/<pid>/cwd` | `proc_pidinfo(PROC_PIDVNODEPATHINFO)` | the process parameters block (`ReadProcessMemory`) |
/// | start time, parent | `/proc/<pid>/stat` | `proc_pidinfo(PROC_PIDTBSDINFO)` | `GetProcessTimes`, the process snapshot |
/// | injection variables (names) | `/proc/<pid>/environ` | `sysctl(KERN_PROCARGS2)` after the arguments | the process parameters block's environment (`ReadProcessMemory`) |
///
/// The start time is read before and after the inspection; a process that
/// changed under the measurement (PID reuse) is not identified. A peer of
/// another OS user is refused outright.
///
/// A measurement is pinned to the connection ([TomSecretsPeerBinding]),
/// checked when it is taken and again before every request is served, so a
/// process cannot connect and then become another program (`exec` keeps its
/// PID) while a sibling holding the same socket drives it:
///
/// - **macOS:** the audit token of the connection (`LOCAL_PEERTOKEN`) holds
///   the peer's pid version as of `connect()`; `exec` raises it, so a peer
///   whose pid version moved since is refused (`proc_pidinfo`
///   `PROC_PIDUNIQIDENTIFIERINFO`).
/// - **Linux:** every process holding the client's end of the connection
///   (found by the socket's cookie through `sock_diag`, then in
///   `/proc/<pid>/fd`) must be the program measured, and one must hold it;
///   a connector that exec'd into another program, or a sibling of another
///   program holding the socket, is refused.
/// - **Windows:** a new program is a new process (no `exec`): the
///   connection's owning PID and that process's start time must stay the
///   same, and the process must still run (a socket handed to another
///   process lives on after its owner ended).
library;

import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';
import 'package:tom_secrets_client/admin.dart'
    show tomSecretsInjectionVariablesIn;

import 'docker.dart';
import 'identity.dart';
import 'kubernetes.dart';

/// The outcome of measuring a peer.
sealed class TomSecretsPeerMeasurement {
  const TomSecretsPeerMeasurement();
}

/// The peer was measured.
final class TomSecretsPeerMeasured extends TomSecretsPeerMeasurement {
  /// The peer of [identity], pinned to its connection by [binding] (none:
  /// a measurement nothing re-checks, e.g. a test's).
  const TomSecretsPeerMeasured(this.identity, {this.binding});

  /// Its identity.
  final TomSecretsIdentity identity;

  /// What re-checks that the connection is still this program's.
  final TomSecretsPeerBinding? binding;
}

/// Pins a measured identity to its connection: [check] answers null while
/// the connection is still driven by the program measured, else why not
/// (`exec`, `holder`, `owner`, ...). The service checks it before every
/// request it serves.
abstract interface class TomSecretsPeerBinding {
  /// Null while the connection is still the measured program's.
  Future<String?> check();
}

/// The peer is refused: `other_user` (another OS user) or `unidentifiable`
/// (it could not be measured, or changed under the measurement).
final class TomSecretsPeerRefused extends TomSecretsPeerMeasurement {
  /// Refused for [reason].
  const TomSecretsPeerRefused(this.reason, [this.detail]);

  /// `other_user` or `unidentifiable`.
  final String reason;

  /// What failed (for the log; never a value).
  final String? detail;
}

/// Measures the process at the other end of an accepted [Socket].
abstract interface class TomSecretsPeerMeasurer {
  /// The measurement of [socket]'s peer.
  Future<TomSecretsPeerMeasurement> measure(Socket socket);
}

/// The measurer of this OS.
final class TomSecretsSystemPeerMeasurer implements TomSecretsPeerMeasurer {
  /// A measurer classifying with [interpreters], hashing scripts through
  /// [hashes].
  TomSecretsSystemPeerMeasurer({
    this.interpreters = const TomSecretsInterpreters(),
    TomSecretsFileHashes? hashes,
    this.pods,
    this.containers,
  }) : assert(pods == null || containers == null),
       hashes = hashes ?? TomSecretsFileHashes();

  /// **[D]** A Docker host's container resolver (D-A, Linux): with it, a
  /// peer in a Docker container is measured whatever OS user it runs as and
  /// named by its container ([TomSecretsIdentity.container]); a container
  /// the Engine does not know, or one outside any Compose project, is
  /// `unidentifiable`. Null (every other measurer): a peer of another user
  /// is `other_user`.
  final TomSecretsContainerResolver? containers;

  /// Whether peers of other users are measured: a node service's or a
  /// Docker host's, whose peers run in pods or containers.
  bool get _measuresContained => pods != null || containers != null;

  /// **[D]** The node service's pod resolver (K-A, Linux): with it, a peer
  /// in a pod is measured whatever OS user it runs as and named by its pod
  /// ([TomSecretsIdentity.pod]); a pod the kubelet does not know is
  /// `unidentifiable`. Null (every other measurer): a peer of another user
  /// is `other_user`, in a pod or not.
  final TomSecretsPodResolver? pods;

  /// The interpreter table.
  final TomSecretsInterpreters interpreters;

  /// The hash cache.
  final TomSecretsFileHashes hashes;

  // The pod each measured process runs in, from [measureProcess] to
  // [measure]'s kubelet lookup.
  final Map<int, TomSecretsPodRef> _podRefs = {};

  // The Docker container each measured process runs in (D-A).
  final Map<int, String> _containerRefs = {};

  @override
  Future<TomSecretsPeerMeasurement> measure(Socket socket) async {
    final ({int pid, Object? uid})? peer;
    try {
      peer = tomSecretsPeerOf(socket);
    } on Object catch (e) {
      return TomSecretsPeerRefused('unidentifiable', 'peer: ${e.runtimeType}');
    }
    if (peer == null) {
      return const TomSecretsPeerRefused('unidentifiable', 'no peer pid');
    }
    // macOS: the pid version as of connect(), before anything is read.
    int? pidVersion;
    if (Platform.isMacOS) {
      final token = _macPeerToken(socket);
      if (token == null || token.pid != peer.pid) {
        return const TomSecretsPeerRefused('unidentifiable', 'audit token');
      }
      pidVersion = token.pidVersion;
    }
    var measured = measureProcess(peer.pid, uid: peer.uid);
    if (measured is! TomSecretsPeerMeasured) return measured;
    if (_podRefs.remove(peer.pid) case final ref?) {
      final pod = await pods!.resolve(ref);
      if (pod == null) {
        return const TomSecretsPeerRefused(
          'unidentifiable',
          'pod unknown to the kubelet',
        );
      }
      // The program's file as the node reads it in the container's file
      // system (`/proc/<pid>/root`): a `k8s ... exe <path> sha256:<hex>`
      // grant pins it, so a program replaced in a writable layer is no
      // longer the one granted.
      final exe = measured.identity.exe;
      final exeHash = exe.startsWith('/')
          ? hashes.hashOf('/proc/${peer.pid}/root$exe')
          : null;
      measured = TomSecretsPeerMeasured(
        measured.identity.withPod(pod.withExeHash(exeHash)),
      );
    }
    if (_containerRefs.remove(peer.pid) case final id?) {
      final container = await containers!.resolve(id);
      if (container == null) {
        return const TomSecretsPeerRefused(
          'unidentifiable',
          'container unknown to the Docker Engine or outside Compose',
        );
      }
      // The program's file in the container's file system, as for a pod:
      // a `docker ... exe <path> sha256:<hex>` grant pins it.
      final exe = measured.identity.exe;
      final exeHash = exe.startsWith('/')
          ? hashes.hashOf('/proc/${peer.pid}/root$exe')
          : null;
      measured = TomSecretsPeerMeasured(
        measured.identity.withContainer(container.withExeHash(exeHash)),
      );
    }
    final TomSecretsPeerBinding? binding;
    try {
      binding = _bindingFor(socket, peer.pid, measured.identity, pidVersion);
    } on Object catch (e) {
      return TomSecretsPeerRefused(
        'unidentifiable',
        'binding: ${e.runtimeType}',
      );
    }
    if (binding == null) {
      return const TomSecretsPeerRefused('unidentifiable', 'binding');
    }
    final problem = await binding.check();
    if (problem != null) {
      return TomSecretsPeerRefused('unidentifiable', problem);
    }
    return TomSecretsPeerMeasured(measured.identity, binding: binding);
  }

  TomSecretsPeerBinding? _bindingFor(
    Socket socket,
    int pid,
    TomSecretsIdentity identity,
    int? pidVersion,
  ) {
    if (Platform.isMacOS) {
      return _MacPeerBinding(
        pid,
        pidVersion!,
        _macMark(socket),
        tomSecretsProgramKey(identity),
        interpreters,
        hashes,
      );
    }
    // A program in a pod (K-A): the kernel puts the service's end of the
    // connection into the pod's network namespace, where `sock_diag` from
    // the node service's cannot find it. The pod is the identity a grant
    // names, so the process that connected is followed instead (protocol.md
    // 7.1).
    final pod = identity.pod;
    if (Platform.isLinux && pod != null) {
      return _LinuxPodPeerBinding.of(
        pid,
        (cgroup) => tomSecretsPodOfCgroup(cgroup)?.podUid == pod.podUid,
      );
    }
    // A program in a Docker container (D-A): the same, by its container.
    final container = identity.container;
    if (Platform.isLinux && container != null) {
      return _LinuxPodPeerBinding.of(
        pid,
        (cgroup) =>
            tomSecretsDockerContainerOfCgroup(cgroup) == container.containerId,
      );
    }
    if (Platform.isLinux) {
      final raw = socket.getRawOption(
        RawSocketOption(1, _soCookie, Uint8List(8)),
      );
      final cookie = ByteData.sublistView(raw).getUint64(0, Endian.host);
      final inode = tomSecretsLinuxPeerInode(cookie);
      if (inode == null) return null;
      return _LinuxPeerBinding(
        inode,
        tomSecretsProgramKey(identity),
        interpreters,
        hashes,
      );
    }
    if (Platform.isWindows) {
      final start = tomSecretsStartTimeOf(pid);
      if (start == null) return null;
      return _WindowsPeerBinding(socket.remotePort, socket.port, pid, start);
    }
    return null;
  }

  /// The measurement of process [pid] (a named pipe's client, Windows'
  /// `GetNamedPipeClientProcessId`), whose OS user is [uid] when the
  /// transport told it.
  TomSecretsPeerMeasurement measureProcess(int pid, {Object? uid}) {
    final own = tomSecretsOwnUid();
    // A node service measures pods whatever user they run as (K-A); the
    // user is checked below once the process is known not to run in one.
    if (!_measuresContained && uid != null && own != null && uid != own) {
      return const TomSecretsPeerRefused('other_user');
    }
    final before = tomSecretsStartTimeOf(pid);
    final process = tomSecretsProcessInfo(pid);
    final after = tomSecretsStartTimeOf(pid);
    if (process == null || before == null || before != after) {
      return const TomSecretsPeerRefused('unidentifiable', 'process');
    }
    if (process.startTime != before) {
      return const TomSecretsPeerRefused('unidentifiable', 'pid reused');
    }
    final podRef = pods == null ? null : process.podRef;
    final containerRef = containers == null ? null : process.dockerContainer;
    if (podRef == null &&
        containerRef == null &&
        ((uid != null && own != null && uid != own) ||
            (own != null && process.uid != own))) {
      return const TomSecretsPeerRefused('other_user');
    }
    if (podRef != null) _podRefs[pid] = podRef;
    if (containerRef != null) _containerRefs[pid] = containerRef;
    final parent = tomSecretsLauncherOf(
      process,
      process.parentPid == null || process.parentPid == 0
          ? null
          : tomSecretsProcessInfo(process.parentPid!),
      tomSecretsProcessInfo,
    );
    // Who started the parent: a helper's grant names it too (git run from
    // the terminal, not from any other program; tsm_vuln6).
    final above = parent?.parentPid;
    final launcher = above == null || above == 0
        ? null
        : tomSecretsProcessInfo(above);
    return TomSecretsPeerMeasured(
      tomSecretsIdentityOf(
        process,
        parent: parent,
        launcher: launcher,
        interpreters: interpreters,
        hashes: hashes,
      ),
    );
  }
}

/// The PID (and, on Linux and macOS, the uid) of [socket]'s peer, or null.
({int pid, Object? uid})? tomSecretsPeerOf(Socket socket) {
  if (Platform.isLinux) {
    // SO_PEERCRED (SOL_SOCKET 1, option 17): struct ucred {pid, uid, gid}.
    final raw = socket.getRawOption(RawSocketOption(1, 17, Uint8List(12)));
    final data = ByteData.sublistView(raw);
    final pid = data.getInt32(0, Endian.host);
    return pid <= 0 ? null : (pid: pid, uid: data.getUint32(4, Endian.host));
  }
  if (Platform.isMacOS) {
    // LOCAL_PEERPID (SOL_LOCAL 0, option 2) and LOCAL_PEERCRED (option 1):
    // struct xucred {cr_version, cr_uid, ...}.
    final pidRaw = socket.getRawOption(RawSocketOption(0, 2, Uint8List(4)));
    final pid = ByteData.sublistView(pidRaw).getInt32(0, Endian.host);
    final cred = socket.getRawOption(RawSocketOption(0, 1, Uint8List(76)));
    final uid = ByteData.sublistView(cred).getUint32(4, Endian.host);
    return pid <= 0 ? null : (pid: pid, uid: uid);
  }
  if (Platform.isWindows) {
    final pid = _windowsTcpPeer(socket.remotePort, socket.port);
    return pid == null ? null : (pid: pid, uid: null);
  }
  return null;
}

/// The user a Windows system-installed service serves (its SID), set once
/// at its start: the service runs as an account of its own
/// (`NT SERVICE\TomSecrets-<user SID>`) and serves that user alone, so its
/// peers are measured against the user, not against the account. Null: the
/// service serves the user it runs as.
String? tomSecretsServedUser;

/// The OS user whose programs this service serves: a number on Linux and
/// macOS, a SID string on Windows (a system-installed service's
/// [tomSecretsServedUser]); null when it cannot be read.
Object? tomSecretsOwnUid() {
  if (tomSecretsServedUser case final served?) return served;
  try {
    if (Platform.isWindows) return _windowsSid(pid);
    return DynamicLibrary.process()
        .lookupFunction<Uint32 Function(), int Function()>('getuid')();
  } on Object {
    return null;
  }
}

/// **[D]** Whether an identity key kept in a plain file lies behind a
/// boundary all the same, so server mode may derive its keys from it: a
/// Linux service running as root (a Kubernetes node service's DaemonSet,
/// protocol.md 6.29; a system unit run as root), whose identity file only
/// root reads. Root on the machine reads anything the service holds, so the
/// system install's group boundary would add nothing there.
bool tomSecretsRootKeepsIdentityFile() {
  if (!Platform.isLinux || tomSecretsServedUser != null) return false;
  try {
    return DynamicLibrary.process()
            .lookupFunction<Uint32 Function(), int Function()>('geteuid')() ==
        0;
  } on Object {
    return false;
  }
}

/// Whether this user can write the folder [path] (where a module or a
/// library planted beside a program would be loaded from, tsm_vuln8): on
/// Linux and macOS `access(W_OK)`; on Windows any folder outside the
/// system's and the programs' folders (`%SystemRoot%`, `%ProgramFiles%`,
/// `%ProgramFiles(x86)%`), which only administrators write.
bool tomSecretsUserCanWrite(String path) {
  if (Platform.isWindows) {
    final lower = path.toLowerCase();
    for (final v in const ['SystemRoot', 'ProgramFiles', 'ProgramFiles(x86)']) {
      final root = Platform.environment[v];
      if (root != null &&
          root.isNotEmpty &&
          (lower == root.toLowerCase() ||
              lower.startsWith('${root.toLowerCase()}\\'))) {
        return false;
      }
    }
    return true;
  }
  try {
    final access = DynamicLibrary.process()
        .lookupFunction<
          Int32 Function(Pointer<Utf8>, Int32),
          int Function(Pointer<Utf8>, int)
        >('access');
    final native = path.toNativeUtf8();
    try {
      return access(native, 2) == 0; // W_OK
    } finally {
      calloc.free(native);
    }
  } on Object {
    // Unknown: as writable, so the folder is pinned.
    return true;
  }
}

/// The start time of process [pid] as the OS gives it, or null.
int? tomSecretsStartTimeOf(int pid) {
  try {
    if (Platform.isLinux) return _linuxStat(pid)?.start;
    if (Platform.isMacOS) return _macBsdInfo(pid)?.start;
    if (Platform.isWindows) return _windowsStartTime(pid);
  } on Object {
    return null;
  }
  return null;
}

/// What process [pid] is, or null when it cannot be read.
TomSecretsProcessInfo? tomSecretsProcessInfo(int pid) {
  try {
    if (Platform.isLinux) return _linuxInfo(pid);
    if (Platform.isMacOS) return _macInfo(pid);
    if (Platform.isWindows) return _windowsInfo(pid);
  } on Object {
    return null;
  }
  return null;
}

// ── Linux: /proc ─────────────────────────────────────────────────────────

({int ppid, int start})? _linuxStat(int pid) {
  final stat = File('/proc/$pid/stat').readAsStringSync();
  // The command name in parentheses may hold spaces: fields count from the
  // last ')'. Field 3 is the state, 4 the parent, 22 the start time.
  final rest = stat.substring(stat.lastIndexOf(')') + 2).split(' ');
  return (ppid: int.parse(rest[1]), start: int.parse(rest[19]));
}

TomSecretsProcessInfo? _linuxInfo(int pid) {
  final exe = Link('/proc/$pid/exe').targetSync();
  final stat = _linuxStat(pid);
  if (stat == null) return null;
  List<String>? args;
  try {
    final cmdline = File('/proc/$pid/cmdline').readAsBytesSync();
    final parts = utf8.decode(cmdline, allowMalformed: true).split('\u0000');
    if (parts.isNotEmpty && parts.last.isEmpty) parts.removeLast();
    args = parts.isEmpty ? const [] : parts.sublist(1);
  } on FileSystemException {
    args = null;
  }
  String? cwd;
  try {
    cwd = Link('/proc/$pid/cwd').targetSync();
  } on FileSystemException {
    cwd = null;
  }
  final uidLine = File(
    '/proc/$pid/status',
  ).readAsLinesSync().firstWhere((l) => l.startsWith('Uid:'));
  // The environment the process was started with: its injection variables
  // by name, never a value kept.
  List<String>? injection;
  try {
    final environ = File('/proc/$pid/environ').readAsBytesSync();
    injection = tomSecretsInjectionVariablesIn(
      utf8.decode(environ, allowMalformed: true).split('\u0000'),
    );
  } on FileSystemException {
    injection = null;
  }
  // The systemd system unit it runs in (a grant pinned to a unit,
  // protocol.md 7.3); unreadable reads as none, which no pinned grant takes.
  String? unit;
  TomSecretsPodRef? podRef;
  String? dockerContainer;
  try {
    final cgroup = File('/proc/$pid/cgroup').readAsStringSync();
    unit = tomSecretsSystemdUnitOf(cgroup);
    // The pod it runs in (K-A): only a node service's measurer serves it.
    podRef = tomSecretsPodOfCgroup(cgroup);
    // The Docker container (D-A): only a Docker host's measurer serves it.
    if (podRef == null) {
      dockerContainer = tomSecretsDockerContainerOfCgroup(cgroup);
    }
  } on FileSystemException {
    unit = null;
  }
  return TomSecretsProcessInfo(
    pid: pid,
    exe: tomSecretsRealPath(exe, null),
    args: args,
    cwd: cwd,
    startTime: stat.start,
    parentPid: stat.ppid,
    uid: int.parse(uidLine.split(RegExp(r'\s+'))[1]),
    injection: injection,
    unit: unit,
    podRef: podRef,
    dockerContainer: dockerContainer,
  );
}

// ── macOS: libproc and sysctl ────────────────────────────────────────────

final DynamicLibrary _libc = DynamicLibrary.process();

const int _procPidTbsdInfo = 3;
const int _procPidVnodePathInfo = 9;

final int Function(int, int, int, Pointer<Void>, int) _procPidInfo = _libc
    .lookupFunction<
      Int32 Function(Int32, Int32, Uint64, Pointer<Void>, Int32),
      int Function(int, int, int, Pointer<Void>, int)
    >('proc_pidinfo');

/// `struct proc_bsdinfo`: pbi_ppid at 16, pbi_uid at 20, the start time
/// (seconds, microseconds) at 120 and 128; 136 bytes.
({int ppid, int uid, int start})? _macBsdInfo(int pid) {
  final buf = calloc<Uint8>(136);
  try {
    if (_procPidInfo(pid, _procPidTbsdInfo, 0, buf.cast(), 136) != 136) {
      return null;
    }
    final view = ByteData.sublistView(buf.asTypedList(136));
    return (
      ppid: view.getUint32(16, Endian.host),
      uid: view.getUint32(20, Endian.host),
      start:
          view.getUint64(120, Endian.host) * 1000000 +
          view.getUint64(128, Endian.host),
    );
  } finally {
    calloc.free(buf);
  }
}

String? _macPath(int pid) {
  final procPidPath = _libc
      .lookupFunction<
        Int32 Function(Int32, Pointer<Uint8>, Uint32),
        int Function(int, Pointer<Uint8>, int)
      >('proc_pidpath');
  final buf = calloc<Uint8>(4096);
  try {
    final n = procPidPath(pid, buf, 4096);
    return n <= 0 ? null : utf8.decode(buf.asTypedList(n));
  } finally {
    calloc.free(buf);
  }
}

String? _macCwd(int pid) {
  // struct proc_vnodepathinfo: pvi_cdir (struct vnode_info, 152 bytes, then
  // the 1024-byte path), pvi_rdir the same: 2352 bytes.
  const size = 2352;
  final buf = calloc<Uint8>(size);
  try {
    if (_procPidInfo(pid, _procPidVnodePathInfo, 0, buf.cast(), size) != size) {
      return null;
    }
    final path = buf.asTypedList(size).sublist(152, 152 + 1024);
    final end = path.indexOf(0);
    return utf8.decode(path.sublist(0, end < 0 ? path.length : end));
  } finally {
    calloc.free(buf);
  }
}

/// The arguments and the injection variables of [pid] from
/// `KERN_PROCARGS2`: argc, the exec path, padding, argv, then the
/// environment and the loader's own strings. The injection variables are
/// null when nothing follows the arguments: macOS hides the environment of
/// Apple's own programs.
({List<String> args, List<String>? injection})? _macProcArgs(int pid) {
  final sysctl = _libc
      .lookupFunction<
        Int32 Function(
          Pointer<Int32>,
          Uint32,
          Pointer<Void>,
          Pointer<Size>,
          Pointer<Void>,
          Size,
        ),
        int Function(
          Pointer<Int32>,
          int,
          Pointer<Void>,
          Pointer<Size>,
          Pointer<Void>,
          int,
        )
      >('sysctl');
  final mib = calloc<Int32>(3);
  final size = calloc<Size>();
  final argmax = calloc<Int32>();
  try {
    // KERN_ARGMAX (CTL_KERN 1, 8): the size of the argument area.
    mib[0] = 1;
    mib[1] = 8;
    size.value = 4;
    if (sysctl(mib, 2, argmax.cast(), size, nullptr, 0) != 0) return null;
    final buf = calloc<Uint8>(argmax.value);
    try {
      // KERN_PROCARGS2 (49): argc, the exec path, padding, argv, environ.
      mib[1] = 49;
      mib[2] = pid;
      size.value = argmax.value;
      if (sysctl(mib, 3, buf.cast(), size, nullptr, 0) != 0) return null;
      final bytes = buf.asTypedList(size.value);
      final argc = ByteData.sublistView(bytes).getInt32(0, Endian.host);
      var i = 4;
      while (i < bytes.length && bytes[i] != 0) {
        i++;
      }
      while (i < bytes.length && bytes[i] == 0) {
        i++;
      }
      final argv = <String>[];
      while (argv.length < argc && i < bytes.length) {
        final start = i;
        while (i < bytes.length && bytes[i] != 0) {
          i++;
        }
        argv.add(utf8.decode(bytes.sublist(start, i), allowMalformed: true));
        i++;
      }
      final rest = <String>[];
      while (i < bytes.length) {
        final start = i;
        while (i < bytes.length && bytes[i] != 0) {
          i++;
        }
        if (i > start) {
          rest.add(utf8.decode(bytes.sublist(start, i), allowMalformed: true));
        }
        i++;
      }
      return (
        args: argv.isEmpty ? const <String>[] : argv.sublist(1),
        injection: rest.isEmpty ? null : tomSecretsInjectionVariablesIn(rest),
      );
    } finally {
      calloc.free(buf);
    }
  } finally {
    calloc
      ..free(mib)
      ..free(size)
      ..free(argmax);
  }
}

TomSecretsProcessInfo? _macInfo(int pid) {
  final info = _macBsdInfo(pid);
  final exe = _macPath(pid);
  if (info == null || exe == null) return null;
  final procArgs = _macProcArgs(pid);
  return TomSecretsProcessInfo(
    pid: pid,
    exe: tomSecretsRealPath(exe, null),
    args: procArgs?.args,
    injection: procArgs?.injection,
    cwd: _macCwd(pid),
    startTime: info.start,
    parentPid: info.ppid,
    uid: info.uid,
  );
}

// ── Windows: iphlpapi, kernel32, ntdll ───────────────────────────────────

const int _processQueryLimitedInformation = 0x1000;
const int _processQueryInformation = 0x0400;
const int _processVmRead = 0x0010;

DynamicLibrary get _kernel32 => DynamicLibrary.open('kernel32.dll');
DynamicLibrary get _advapi32 => DynamicLibrary.open('advapi32.dll');
DynamicLibrary get _ntdll => DynamicLibrary.open('ntdll.dll');

int _openProcess(int access, int pid) =>
    _kernel32.lookupFunction<
      IntPtr Function(Uint32, Int32, Uint32),
      int Function(int, int, int)
    >('OpenProcess')(access, 0, pid);

void _closeHandle(int handle) =>
    _kernel32.lookupFunction<Int32 Function(IntPtr), int Function(int)>(
      'CloseHandle',
    )(handle);

/// The PID owning the localhost TCP connection from [clientPort] to
/// [servicePort] (`TCP_TABLE_OWNER_PID_CONNECTIONS`).
int? _windowsTcpPeer(int clientPort, int servicePort) {
  final getTable = DynamicLibrary.open('iphlpapi.dll')
      .lookupFunction<
        Uint32 Function(
          Pointer<Void>,
          Pointer<Uint32>,
          Int32,
          Uint32,
          Uint32,
          Uint32,
        ),
        int Function(Pointer<Void>, Pointer<Uint32>, int, int, int, int)
      >('GetExtendedTcpTable');
  const afInet = 2;
  const ownerPidConnections = 4;
  final size = calloc<Uint32>();
  try {
    getTable(nullptr, size, 0, afInet, ownerPidConnections, 0);
    final buf = calloc<Uint8>(size.value + 1024);
    try {
      size.value += 1024;
      if (getTable(buf.cast(), size, 0, afInet, ownerPidConnections, 0) != 0) {
        return null;
      }
      final data = ByteData.sublistView(buf.asTypedList(size.value));
      final count = data.getUint32(0, Endian.little);
      int port(int dw) => ((dw & 0xff) << 8) | ((dw >> 8) & 0xff);
      for (var r = 0; r < count; r++) {
        // MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr,
        // remotePort, owningPid; 24 bytes.
        final o = 4 + r * 24;
        if (port(data.getUint32(o + 8, Endian.little)) == clientPort &&
            port(data.getUint32(o + 16, Endian.little)) == servicePort) {
          return data.getUint32(o + 20, Endian.little);
        }
      }
      return null;
    } finally {
      calloc.free(buf);
    }
  } finally {
    calloc.free(size);
  }
}

/// The SID of the user process [pid] runs as: its token's user, else (a
/// system install's service account, which may not open another user's
/// token, while its debug privilege opens the process) the process
/// object's owner. A process's owner is its token's owner, which a
/// non-administrator can only set to his own SID.
String? _windowsSid(int pid) =>
    _windowsTokenSid(pid) ??
    (tomSecretsServedUser != null ? _windowsOwnerSid(pid) : null);

String? _windowsOwnerSid(int pid) {
  const readControl = 0x20000;
  final handle = _openProcess(readControl, pid);
  if (handle == 0) return null;
  final getSecurity = _advapi32
      .lookupFunction<
        Uint32 Function(
          IntPtr,
          Int32,
          Uint32,
          Pointer<Pointer<Void>>,
          Pointer<Pointer<Void>>,
          Pointer<Pointer<Void>>,
          Pointer<Pointer<Void>>,
          Pointer<Pointer<Void>>,
        ),
        int Function(
          int,
          int,
          int,
          Pointer<Pointer<Void>>,
          Pointer<Pointer<Void>>,
          Pointer<Pointer<Void>>,
          Pointer<Pointer<Void>>,
          Pointer<Pointer<Void>>,
        )
      >('GetSecurityInfo');
  final toString = _advapi32
      .lookupFunction<
        Int32 Function(Pointer<Void>, Pointer<Pointer<Utf16>>),
        int Function(Pointer<Void>, Pointer<Pointer<Utf16>>)
      >('ConvertSidToStringSidW');
  final localFree = _kernel32
      .lookupFunction<
        Pointer<Void> Function(Pointer<Void>),
        Pointer<Void> Function(Pointer<Void>)
      >('LocalFree');
  final owner = calloc<Pointer<Void>>();
  final descriptor = calloc<Pointer<Void>>();
  final text = calloc<Pointer<Utf16>>();
  try {
    // SE_KERNEL_OBJECT (6), OWNER_SECURITY_INFORMATION (1).
    if (getSecurity(
          handle,
          6,
          1,
          owner,
          nullptr,
          nullptr,
          nullptr,
          descriptor,
        ) !=
        0) {
      return null;
    }
    try {
      if (toString(owner.value, text) == 0) return null;
      final result = text.value.toDartString();
      localFree(text.value.cast());
      return result;
    } finally {
      localFree(descriptor.value);
    }
  } finally {
    _closeHandle(handle);
    calloc
      ..free(owner)
      ..free(descriptor)
      ..free(text);
  }
}

String? _windowsTokenSid(int pid) {
  final handle = _openProcess(_processQueryLimitedInformation, pid);
  if (handle == 0) return null;
  final openToken = _advapi32
      .lookupFunction<
        Int32 Function(IntPtr, Uint32, Pointer<IntPtr>),
        int Function(int, int, Pointer<IntPtr>)
      >('OpenProcessToken');
  final getInfo = _advapi32
      .lookupFunction<
        Int32 Function(IntPtr, Int32, Pointer<Void>, Uint32, Pointer<Uint32>),
        int Function(int, int, Pointer<Void>, int, Pointer<Uint32>)
      >('GetTokenInformation');
  final toString = _advapi32
      .lookupFunction<
        Int32 Function(Pointer<Void>, Pointer<Pointer<Utf16>>),
        int Function(Pointer<Void>, Pointer<Pointer<Utf16>>)
      >('ConvertSidToStringSidW');
  final localFree = _kernel32
      .lookupFunction<
        Pointer<Void> Function(Pointer<Void>),
        Pointer<Void> Function(Pointer<Void>)
      >('LocalFree');
  final token = calloc<IntPtr>();
  final buf = calloc<Uint8>(256);
  final length = calloc<Uint32>();
  final text = calloc<Pointer<Utf16>>();
  try {
    if (openToken(handle, 0x0008, token) == 0) return null; // TOKEN_QUERY
    try {
      // TokenUser (1): TOKEN_USER {SID_AND_ATTRIBUTES {PSID, attributes}}.
      if (getInfo(token.value, 1, buf.cast(), 256, length) == 0) return null;
      final sid = buf.cast<Pointer<Void>>().value;
      if (toString(sid, text) == 0) return null;
      final result = text.value.toDartString();
      localFree(text.value.cast());
      return result;
    } finally {
      _closeHandle(token.value);
    }
  } finally {
    _closeHandle(handle);
    calloc
      ..free(token)
      ..free(buf)
      ..free(length)
      ..free(text);
  }
}

/// Whether process [pid] is still running (`GetExitCodeProcess` answers
/// `STILL_ACTIVE`): a process that ended stays readable while any handle
/// to it is open.
bool _windowsRunning(int pid) {
  final handle = _openProcess(_processQueryLimitedInformation, pid);
  if (handle == 0) return false;
  final code = calloc<Uint32>();
  try {
    final getExitCode = _kernel32
        .lookupFunction<
          Int32 Function(IntPtr, Pointer<Uint32>),
          int Function(int, Pointer<Uint32>)
        >('GetExitCodeProcess');
    const stillActive = 259;
    return getExitCode(handle, code) != 0 && code.value == stillActive;
  } finally {
    calloc.free(code);
    _closeHandle(handle);
  }
}

int? _windowsStartTime(int pid) {
  final handle = _openProcess(_processQueryLimitedInformation, pid);
  if (handle == 0) return null;
  final times = calloc<Uint64>(4);
  try {
    final getTimes = _kernel32
        .lookupFunction<
          Int32 Function(
            IntPtr,
            Pointer<Uint64>,
            Pointer<Uint64>,
            Pointer<Uint64>,
            Pointer<Uint64>,
          ),
          int Function(
            int,
            Pointer<Uint64>,
            Pointer<Uint64>,
            Pointer<Uint64>,
            Pointer<Uint64>,
          )
        >('GetProcessTimes');
    if (getTimes(handle, times, times + 1, times + 2, times + 3) == 0) {
      return null;
    }
    return times[0];
  } finally {
    calloc.free(times);
    _closeHandle(handle);
  }
}

String? _windowsExe(int handle) {
  final query = _kernel32
      .lookupFunction<
        Int32 Function(IntPtr, Uint32, Pointer<Utf16>, Pointer<Uint32>),
        int Function(int, int, Pointer<Utf16>, Pointer<Uint32>)
      >('QueryFullProcessImageNameW');
  final buf = calloc<Uint16>(32768);
  final size = calloc<Uint32>()..value = 32768;
  try {
    if (query(handle, 0, buf.cast(), size) == 0) return null;
    return buf.cast<Utf16>().toDartString(length: size.value);
  } finally {
    calloc
      ..free(buf)
      ..free(size);
  }
}

int Function(int, int, Pointer<Void>, int, Pointer<Uint32>) get _ntQuery =>
    _ntdll.lookupFunction<
      Int32 Function(IntPtr, Int32, Pointer<Void>, Uint32, Pointer<Uint32>),
      int Function(int, int, Pointer<Void>, int, Pointer<Uint32>)
    >('NtQueryInformationProcess');

/// A UNICODE_STRING at [p] (x64: length, maximum length, padding, buffer).
String _unicodeString(Pointer<Uint8> p) {
  final length = p.cast<Uint16>().value;
  final buffer = Pointer<Uint16>.fromAddress((p + 8).cast<IntPtr>().value);
  return buffer.cast<Utf16>().toDartString(length: length ~/ 2);
}

List<String>? _windowsArgs(int handle) {
  // ProcessCommandLineInformation (60): a UNICODE_STRING and its text.
  final length = calloc<Uint32>();
  try {
    _ntQuery(handle, 60, nullptr, 0, length);
    if (length.value == 0) return null;
    final buf = calloc<Uint8>(length.value);
    try {
      if (_ntQuery(handle, 60, buf.cast(), length.value, length) != 0) {
        return null;
      }
      final line = _unicodeString(buf);
      return _splitCommandLine(line);
    } finally {
      calloc.free(buf);
    }
  } finally {
    calloc.free(length);
  }
}

List<String> _splitCommandLine(String line) {
  final toArgv = DynamicLibrary.open('shell32.dll')
      .lookupFunction<
        Pointer<Pointer<Utf16>> Function(Pointer<Utf16>, Pointer<Int32>),
        Pointer<Pointer<Utf16>> Function(Pointer<Utf16>, Pointer<Int32>)
      >('CommandLineToArgvW');
  final localFree = _kernel32
      .lookupFunction<
        Pointer<Void> Function(Pointer<Void>),
        Pointer<Void> Function(Pointer<Void>)
      >('LocalFree');
  final text = line.toNativeUtf16();
  final count = calloc<Int32>();
  try {
    final argv = toArgv(text, count);
    if (argv == nullptr) return const [];
    final args = [for (var i = 1; i < count.value; i++) argv[i].toDartString()];
    localFree(argv.cast());
    return args;
  } finally {
    calloc
      ..free(text)
      ..free(count);
  }
}

/// The working directory from the process parameters block (x64: the PEB's
/// ProcessParameters at 0x20, CurrentDirectory.DosPath at 0x38); null when
/// the process cannot be read.
String? _windowsCwd(int pid) {
  final handle = _openProcess(_processQueryInformation | _processVmRead, pid);
  if (handle == 0) return null;
  final read = _kernel32
      .lookupFunction<
        Int32 Function(IntPtr, IntPtr, Pointer<Void>, IntPtr, Pointer<IntPtr>),
        int Function(int, int, Pointer<Void>, int, Pointer<IntPtr>)
      >('ReadProcessMemory');
  final basic = calloc<Uint8>(48);
  final ptr = calloc<IntPtr>();
  final string = calloc<Uint8>(16);
  try {
    if (_ntQuery(handle, 0, basic.cast(), 48, nullptr) != 0) return null;
    final peb = (basic + 8).cast<IntPtr>().value;
    if (read(handle, peb + 0x20, ptr.cast(), 8, nullptr) == 0) return null;
    if (read(handle, ptr.value + 0x38, string.cast(), 16, nullptr) == 0) {
      return null;
    }
    final length = string.cast<Uint16>().value;
    final address = (string + 8).cast<IntPtr>().value;
    final text = calloc<Uint16>(length ~/ 2 + 1);
    try {
      if (read(handle, address, text.cast(), length, nullptr) == 0) {
        return null;
      }
      var cwd = text.cast<Utf16>().toDartString(length: length ~/ 2);
      if (cwd.length > 3 && cwd.endsWith('\\')) {
        cwd = cwd.substring(0, cwd.length - 1);
      }
      return cwd;
    } finally {
      calloc.free(text);
    }
  } finally {
    calloc
      ..free(basic)
      ..free(ptr)
      ..free(string);
    _closeHandle(handle);
  }
}

/// The injection variables of [pid]'s environment block (x64: the PEB's
/// ProcessParameters at 0x20, its Environment at 0x80 and EnvironmentSize
/// at 0x3F0; UTF-16 `NAME=value` entries, an empty one ends them), by name;
/// null when the process cannot be read.
List<String>? _windowsInjection(int pid) {
  final handle = _openProcess(_processQueryInformation | _processVmRead, pid);
  if (handle == 0) return null;
  final read = _kernel32
      .lookupFunction<
        Int32 Function(IntPtr, IntPtr, Pointer<Void>, IntPtr, Pointer<IntPtr>),
        int Function(int, int, Pointer<Void>, int, Pointer<IntPtr>)
      >('ReadProcessMemory');
  final basic = calloc<Uint8>(48);
  final ptr = calloc<IntPtr>();
  final value = calloc<IntPtr>();
  try {
    if (_ntQuery(handle, 0, basic.cast(), 48, nullptr) != 0) return null;
    final peb = (basic + 8).cast<IntPtr>().value;
    if (read(handle, peb + 0x20, ptr.cast(), 8, nullptr) == 0) return null;
    final params = ptr.value;
    if (read(handle, params + 0x80, value.cast(), 8, nullptr) == 0) {
      return null;
    }
    final address = value.value;
    if (read(handle, params + 0x3F0, value.cast(), 8, nullptr) == 0) {
      return null;
    }
    // At most 1 MiB: a block larger than that is not read.
    final size = min(value.value, 1 << 20);
    if (address == 0 || size <= 0) return null;
    final block = calloc<Uint16>(size ~/ 2 + 1);
    try {
      if (read(handle, address, block.cast(), size, nullptr) == 0) {
        return null;
      }
      final units = block.asTypedList(size ~/ 2);
      final entries = <String>[];
      var start = 0;
      for (var i = 0; i < units.length; i++) {
        if (units[i] != 0) continue;
        if (i == start) break;
        // Windows names ignore case: `node_options` is NODE_OPTIONS.
        final entry = String.fromCharCodes(units, start, i);
        final at = entry.indexOf('=');
        entries.add(
          at <= 0
              ? entry
              : '${entry.substring(0, at).toUpperCase()}${entry.substring(at)}',
        );
        start = i + 1;
      }
      return tomSecretsInjectionVariablesIn(entries);
    } finally {
      calloc.free(block);
    }
  } finally {
    calloc
      ..free(basic)
      ..free(ptr)
      ..free(value);
    _closeHandle(handle);
  }
}

int? _windowsParent(int pid) {
  final snapshot = _kernel32
      .lookupFunction<IntPtr Function(Uint32, Uint32), int Function(int, int)>(
        'CreateToolhelp32Snapshot',
      )(2, 0); // TH32CS_SNAPPROCESS
  if (snapshot == -1) return null;
  final first = _kernel32
      .lookupFunction<
        Int32 Function(IntPtr, Pointer<Uint8>),
        int Function(int, Pointer<Uint8>)
      >('Process32FirstW');
  final next = _kernel32
      .lookupFunction<
        Int32 Function(IntPtr, Pointer<Uint8>),
        int Function(int, Pointer<Uint8>)
      >('Process32NextW');
  // PROCESSENTRY32W (x64): dwSize, cntUsage, th32ProcessID at 8,
  // th32ParentProcessID at 32; 568 bytes.
  const size = 568;
  final entry = calloc<Uint8>(size);
  try {
    entry.cast<Uint32>().value = size;
    for (var ok = first(snapshot, entry); ok != 0; ok = next(snapshot, entry)) {
      final view = ByteData.sublistView(entry.asTypedList(size));
      if (view.getUint32(8, Endian.little) == pid) {
        return view.getUint32(32, Endian.little);
      }
    }
    return null;
  } finally {
    calloc.free(entry);
    _closeHandle(snapshot);
  }
}

TomSecretsProcessInfo? _windowsInfo(int pid) {
  final handle = _openProcess(_processQueryLimitedInformation, pid);
  if (handle == 0) return null;
  try {
    final exe = _windowsExe(handle);
    final start = _windowsStartTime(pid);
    final uid = _windowsSid(pid);
    if (exe == null || start == null || uid == null) return null;
    return TomSecretsProcessInfo(
      pid: pid,
      exe: tomSecretsRealPath(exe, null),
      args: _windowsArgs(handle),
      cwd: _windowsCwd(pid),
      startTime: start,
      parentPid: _windowsParent(pid),
      uid: uid,
      injection: _windowsInjection(pid),
    );
  } finally {
    _closeHandle(handle);
  }
}

// ── Pinning the peer to its connection ───────────────────────────────────

/// [check]'s answer, with a failure to read what the OS shows answered as a
/// refusal (`unreadable`), never thrown: what cannot be checked is not
/// served, and a request's handling (the ssh-agent's queue) never breaks on
/// it.
Future<String?> _failClosed(Future<String?> Function() check) async {
  try {
    return await check();
  } on Object {
    return 'unreadable';
  }
}

/// The program an identity names, as connections are compared by it: the
/// kind, the executable and the script.
String tomSecretsProgramKey(TomSecretsIdentity i) =>
    '${i.kind}|${i.exe}|${i.script}';

/// The pid and pid version of [socket]'s peer (its last user, the
/// connector until another process used the socket): its audit
/// token (`LOCAL_PEERTOKEN`, SOL_LOCAL 0, option 6; `audit_token_t`, eight
/// 32-bit values, the PID at 5, the pid version at 7).
({int pid, int pidVersion})? _macPeerToken(Socket socket) {
  final raw = socket.getRawOption(RawSocketOption(0, 6, Uint8List(32)));
  if (raw.length < 32) return null;
  final data = ByteData.sublistView(raw);
  return (
    pid: data.getUint32(20, Endian.host),
    pidVersion: data.getInt32(28, Endian.host),
  );
}

const int _procPidUniqIdentifierInfo = 17;

/// The pid version of process [pid] now (`proc_pidinfo`
/// `PROC_PIDUNIQIDENTIFIERINFO`: uuid, unique id, parent's unique id, then
/// the pid version at byte 32), or null when it cannot be read. `exec`
/// raises it.
int? tomSecretsMacPidVersion(int pid) {
  const size = 56;
  final buf = calloc<Uint8>(size);
  try {
    if (_procPidInfo(pid, _procPidUniqIdentifierInfo, 0, buf.cast(), size) !=
        size) {
      return null;
    }
    return ByteData.sublistView(
      buf.asTypedList(size),
    ).getInt32(32, Endian.host);
  } finally {
    calloc.free(buf);
  }
}

/// Linux: every process holding the client's end of the connection must be
/// the program measured, and one must hold it.
final class _LinuxPeerBinding implements TomSecretsPeerBinding {
  _LinuxPeerBinding(this.inode, this.program, this.interpreters, this.hashes);

  final int inode;
  final String program;
  final TomSecretsInterpreters interpreters;
  final TomSecretsFileHashes hashes;
  final _HolderCache _cache = _HolderCache();

  @override
  Future<String?> check() => _failClosed(_check);

  Future<String?> _check() => _rememberedHoldersAre(
    _cache,
    () => tomSecretsLinuxSocketHolders(inode),
    (pid) => tomSecretsLinuxHolds(pid, inode),
    tomSecretsLinuxChildren,
    program,
    interpreters,
    hashes,
  );
}

/// **[D]** A pod's or a Docker container's client (K-A, D-A, protocol.md
/// 7.1): before every request the process that connected (its host PID,
/// the service running in the host's PID namespace) still runs, with the
/// start time, program file and pod or container it was measured with. Unlike [_LinuxPeerBinding] it does not see who
/// else holds the connection: another process of the same pod could keep
/// it, which a grant of the pod (its service account and image) allows
/// anyway; a grant of one program of the pod is the weaker for it
/// (security.md).
final class _LinuxPodPeerBinding implements TomSecretsPeerBinding {
  _LinuxPodPeerBinding(this.pid, this.start, this.exe, this.sameContainer);

  /// The binding of [pid], whose cgroup [sameContainer] accepts as the pod
  /// or Docker container it was measured in, or null when it cannot be read
  /// now.
  static _LinuxPodPeerBinding? of(
    int pid,
    bool Function(String cgroup) sameContainer,
  ) {
    final start = tomSecretsStartTimeOf(pid);
    final exe = _exeLink(pid);
    if (start == null || exe == null) return null;
    return _LinuxPodPeerBinding(pid, start, exe, sameContainer);
  }

  final int pid;
  final int start;
  final String exe;
  final bool Function(String cgroup) sameContainer;

  static String? _exeLink(int pid) {
    try {
      return Link('/proc/$pid/exe').targetSync();
    } on FileSystemException {
      return null;
    }
  }

  @override
  Future<String?> check() => _failClosed(_check);

  Future<String?> _check() async {
    if (tomSecretsStartTimeOf(pid) != start) return 'owner';
    if (_exeLink(pid) != exe) return 'program';
    try {
      return sameContainer(File('/proc/$pid/cgroup').readAsStringSync())
          ? null
          : 'pod';
    } on FileSystemException {
      return 'owner';
    }
  }
}

/// The children of process [pid] (`/proc/<pid>/task/<tid>/children`, every
/// thread's), or null when they cannot be read.
Set<int>? tomSecretsLinuxChildren(int pid) {
  try {
    final children = <int>{};
    for (final task in Directory('/proc/$pid/task').listSync()) {
      final text = File('${task.path}/children').readAsStringSync();
      for (final word in text.split(' ')) {
        final child = int.tryParse(word.trim());
        if (child != null) children.add(child);
      }
    }
    return children;
  } on FileSystemException {
    return null;
  }
}

/// Whether process [pid] holds the socket of [inode].
bool tomSecretsLinuxHolds(int pid, int inode) {
  final target = 'socket:[$inode]';
  try {
    for (final fd in Directory('/proc/$pid/fd').listSync(followLinks: false)) {
      try {
        if (Link(fd.path).targetSync() == target) return true;
      } on FileSystemException {
        // Closed meanwhile.
      }
    }
  } on FileSystemException {
    // Gone.
  }
  return false;
}

/// SO_COOKIE (SOL_SOCKET 1, option 57): the socket's 64-bit cookie, the one
/// `sock_diag` reports.
const int _soCookie = 57;

/// The inode of the other end of the Unix socket whose cookie is [cookie]
/// (netlink `sock_diag`, `UDIAG_SHOW_PEER`), or null.
int? tomSecretsLinuxPeerInode(int cookie) {
  final socketFn = _libc
      .lookupFunction<
        Int32 Function(Int32, Int32, Int32),
        int Function(int, int, int)
      >('socket');
  final send = _libc
      .lookupFunction<
        IntPtr Function(Int32, Pointer<Uint8>, IntPtr, Int32),
        int Function(int, Pointer<Uint8>, int, int)
      >('send');
  final recv = _libc
      .lookupFunction<
        IntPtr Function(Int32, Pointer<Uint8>, IntPtr, Int32),
        int Function(int, Pointer<Uint8>, int, int)
      >('recv');
  final close = _libc.lookupFunction<Int32 Function(Int32), int Function(int)>(
    'close',
  );
  const afNetlink = 16, sockRaw = 3, sockCloexec = 0x80000, sockDiag = 4;
  final fd = socketFn(afNetlink, sockRaw | sockCloexec, sockDiag);
  if (fd < 0) return null;
  const bufSize = 1 << 16;
  final req = calloc<Uint8>(40);
  final buf = calloc<Uint8>(bufSize);
  try {
    final r = ByteData.sublistView(req.asTypedList(40));
    // struct nlmsghdr: len, type SOCK_DIAG_BY_FAMILY (20), flags
    // NLM_F_REQUEST | NLM_F_DUMP, seq, pid.
    r.setUint32(0, 40, Endian.host);
    r.setUint16(4, 20, Endian.host);
    r.setUint16(6, 0x301, Endian.host);
    r.setUint32(8, 1, Endian.host);
    // struct unix_diag_req: family AF_UNIX, protocol, pad, every state, no
    // inode, UDIAG_SHOW_PEER, no cookie.
    r.setUint8(16, 1);
    r.setUint32(20, 0xffffffff, Endian.host);
    r.setUint32(28, 4, Endian.host);
    r.setUint32(32, 0xffffffff, Endian.host);
    r.setUint32(36, 0xffffffff, Endian.host);
    if (send(fd, req, 40, 0) != 40) return null;
    final lo = cookie & 0xffffffff;
    final hi = (cookie >> 32) & 0xffffffff;
    int? found;
    while (true) {
      final n = recv(fd, buf, bufSize, 0);
      if (n <= 0) return found;
      final data = ByteData.sublistView(buf.asTypedList(n));
      var off = 0;
      while (off + 16 <= n) {
        final len = data.getUint32(off, Endian.host);
        final type = data.getUint16(off + 4, Endian.host);
        if (len < 16 || off + len > n) return found;
        if (type == 3) return found; // NLMSG_DONE
        if (type == 2) return null; // NLMSG_ERROR
        // struct unix_diag_msg: family, type, state, pad, inode, cookie.
        if (len >= 32 &&
            data.getUint32(off + 24, Endian.host) == lo &&
            data.getUint32(off + 28, Endian.host) == hi) {
          var a = off + 32;
          while (a + 4 <= off + len) {
            final alen = data.getUint16(a, Endian.host);
            final atype = data.getUint16(a + 2, Endian.host);
            if (alen < 4) break;
            if (atype == 2 && alen >= 8) {
              found = data.getUint32(a + 4, Endian.host); // UNIX_DIAG_PEER
            }
            a += (alen + 3) & ~3;
          }
        }
        off += (len + 3) & ~3;
      }
    }
  } finally {
    calloc.free(req);
    calloc.free(buf);
    close(fd);
  }
}

/// The processes there are (`/proc`). Listing `/proc` fails now and then
/// when a process ends while it is read: it is listed again, five times at
/// most (then the failure is thrown, and the check refuses).
List<int> _linuxPids() {
  for (var attempt = 1; ; attempt++) {
    try {
      return [
        for (final entry in Directory('/proc').listSync(followLinks: false))
          ?int.tryParse(entry.path.substring(6)),
      ];
    } on FileSystemException {
      if (attempt == 5) rethrow;
    }
  }
}

/// The processes holding the socket of [inode] (`/proc/<pid>/fd`), of those
/// this user may read.
List<int> tomSecretsLinuxSocketHolders(int inode) {
  final target = 'socket:[$inode]';
  final holders = <int>[];
  for (final pid in _linuxPids()) {
    try {
      for (final fd in Directory(
        '/proc/$pid/fd',
      ).listSync(followLinks: false)) {
        try {
          if (Link(fd.path).targetSync() == target) {
            holders.add(pid);
            break;
          }
        } on FileSystemException {
          // Closed meanwhile.
        }
      }
    } on FileSystemException {
      // Another user's process, or gone.
    }
  }
  return holders;
}

/// Windows: the connection's owning process and its start time stay the
/// same (a new program is a new process).
final class _WindowsPeerBinding implements TomSecretsPeerBinding {
  _WindowsPeerBinding(this.clientPort, this.servicePort, this.pid, this.start);

  final int clientPort;
  final int servicePort;
  final int pid;
  final int start;

  @override
  Future<String?> check() => _failClosed(_check);

  Future<String?> _check() async {
    if (_windowsTcpPeer(clientPort, servicePort) != pid) return 'owner';
    // The owner still runs: a connection whose owner ended lives on in a
    // process it was handed to.
    if (!_windowsRunning(pid)) return 'owner';
    return tomSecretsStartTimeOf(pid) == start ? null : 'owner';
  }
}

/// macOS: where the markers of accepted sockets are drawn from.
final Random _macMarkers = Random.secure();

/// Marks [socket] (its send buffer size, `SO_SNDBUF`, SOL_SOCKET 0xffff,
/// 0x1001, which `proc_pidfdinfo` shows) with a size no other socket of
/// this process has, so the service finds its own end of the connection
/// among its descriptors: Dart does not name a socket's fd. Answers the
/// marker.
int _macMark(Socket socket) {
  final taken = {for (final s in _macUnixSockets(pid)) s.hiwat};
  int marker;
  do {
    marker = 65536 + _macMarkers.nextInt(1 << 20) * 2;
  } while (taken.contains(marker));
  final raw = Uint8List(4);
  ByteData.sublistView(raw).setInt32(0, marker, Endian.host);
  socket.setRawOption(RawSocketOption(0xffff, 0x1001, raw));
  return marker;
}

// struct socket_fdinfo (sys/proc_info.h), 792 bytes: psi.soi_so at 160,
// psi.soi_family at 184, psi.soi_snd.sbi_hiwat at 236, for a Unix socket
// psi.soi_proto.pri_un.unsi_conn_so at 264.
const int _socketFdInfoSize = 792;
const int _soiSo = 160;
const int _soiFamily = 184;
const int _soiSndHiwat = 236;
const int _unsiConnSo = 264;
const int _procPidListFds = 1;
const int _procPidFdSocketInfo = 3;
const int _proxFdTypeSocket = 2;
const int _procUidOnly = 4;

final int Function(int, int, int, Pointer<Void>, int) _procPidFdInfo = _libc
    .lookupFunction<
      Int32 Function(Int32, Int32, Int32, Pointer<Void>, Int32),
      int Function(int, int, int, Pointer<Void>, int)
    >('proc_pidfdinfo');

final int Function(int, int, Pointer<Void>, int) _procListPids = _libc
    .lookupFunction<
      Int32 Function(Uint32, Uint32, Pointer<Void>, Int32),
      int Function(int, int, Pointer<Void>, int)
    >('proc_listpids');

/// The Unix sockets of process [pid]: each socket's kernel id (`soi_so`,
/// the same permuted value for every reader), its peer's (`unsi_conn_so`)
/// and its send buffer size.
List<({int so, int conn, int hiwat})> _macUnixSockets(int pid) {
  const fdsSize = 8 * 8192;
  final fds = calloc<Uint8>(fdsSize);
  final info = calloc<Uint8>(_socketFdInfoSize);
  try {
    final n = _procPidInfo(pid, _procPidListFds, 0, fds.cast(), fdsSize);
    if (n <= 0) return const [];
    final list = ByteData.sublistView(fds.asTypedList(n));
    final out = <({int so, int conn, int hiwat})>[];
    for (var i = 0; i + 8 <= n; i += 8) {
      // struct proc_fdinfo: the fd, its type.
      if (list.getUint32(i + 4, Endian.host) != _proxFdTypeSocket) continue;
      final fd = list.getInt32(i, Endian.host);
      if (_procPidFdInfo(
            pid,
            fd,
            _procPidFdSocketInfo,
            info.cast(),
            _socketFdInfoSize,
          ) !=
          _socketFdInfoSize) {
        continue;
      }
      final s = ByteData.sublistView(info.asTypedList(_socketFdInfoSize));
      if (s.getInt32(_soiFamily, Endian.host) != 1) continue; // AF_UNIX
      out.add((
        so: s.getUint64(_soiSo, Endian.host),
        conn: s.getUint64(_unsiConnSo, Endian.host),
        hiwat: s.getUint32(_soiSndHiwat, Endian.host),
      ));
    }
    return out;
  } finally {
    calloc.free(fds);
    calloc.free(info);
  }
}

/// The client's end of the connection whose service end carries [marker]:
/// its kernel id, or null when the service holds no such socket, or two.
int? _macClientSocket(int marker) {
  final own = [
    for (final s in _macUnixSockets(pid))
      if (s.hiwat == marker) s,
  ];
  if (own.length != 1 || own.single.conn == 0) return null;
  return own.single.conn;
}

/// The processes of this user holding the socket [so].
List<int> _macSocketHolders(int so) {
  final uid = tomSecretsOwnUid();
  if (uid is! int) return const [];
  const size = 4 * 16384;
  final buf = calloc<Uint8>(size);
  try {
    final n = _procListPids(_procUidOnly, uid, buf.cast(), size);
    if (n <= 0) return const [];
    final pids = ByteData.sublistView(buf.asTypedList(n));
    return [
      for (var i = 0; i + 4 <= n; i += 4)
        if (pids.getInt32(i, Endian.host) case final p when p > 0)
          if (_macUnixSockets(p).any((s) => s.so == so)) p,
    ];
  } finally {
    calloc.free(buf);
  }
}

/// macOS: the client's end of the connection (found through the marker of
/// the service's end) is held only by the program measured, and the
/// process that connected has not exec'd since.
final class _MacPeerBinding implements TomSecretsPeerBinding {
  _MacPeerBinding(
    this.pid,
    this.pidVersion,
    this.marker,
    this.program,
    this.interpreters,
    this.hashes,
  );

  final int pid;
  final int pidVersion;
  final int marker;
  final String program;
  final TomSecretsInterpreters interpreters;
  final TomSecretsFileHashes hashes;
  final _HolderCache _cache = _HolderCache();
  int? _so;

  @override
  Future<String?> check() => _failClosed(_check);

  Future<String?> _check() async {
    final now = tomSecretsMacPidVersion(pid);
    if (now != null && now != pidVersion) return 'exec';
    // The client's end does not change; its kernel id is looked up once.
    final so = _so ??= _macClientSocket(marker);
    if (so == null) return 'no socket';
    return _rememberedHoldersAre(
      _cache,
      () => _macSocketHolders(so),
      (p) => _macUnixSockets(p).any((s) => s.so == so),
      _macChildren,
      program,
      interpreters,
      hashes,
    );
  }
}

final int Function(int, Pointer<Void>, int) _procListChildPids = _libc
    .lookupFunction<
      Int32 Function(Int32, Pointer<Void>, Int32),
      int Function(int, Pointer<Void>, int)
    >('proc_listchildpids');

/// The children of process [pid] (`proc_listchildpids`, which answers how
/// many), or null when they cannot be read.
Set<int>? _macChildren(int pid) {
  const most = 4096;
  final buf = calloc<Int32>(most);
  try {
    final n = _procListChildPids(pid, buf.cast(), most * 4);
    if (n < 0 || n >= most) return null;
    return {for (var i = 0; i < n; i++) buf[i]};
  } finally {
    calloc.free(buf);
  }
}

/// Whether process [pid] is [program] (its start time read before and
/// after, so a reused PID is not).
bool _isProgram(
  int pid,
  String program,
  TomSecretsInterpreters interpreters,
  TomSecretsFileHashes hashes,
) {
  final before = tomSecretsStartTimeOf(pid);
  final process = tomSecretsProcessInfo(pid);
  if (process == null || before == null || process.startTime != before) {
    return false;
  }
  final identity = tomSecretsIdentityOf(
    process,
    interpreters: interpreters,
    hashes: hashes,
  );
  return tomSecretsProgramKey(identity) == program;
}

/// The holders of a connection found at the last full look, with the
/// children each had then; null until a full look passed.
final class _HolderCache {
  Map<int, Set<int>>? children;
}

/// [_holdersAre], remembering the holders between checks while none of them
/// started a process: another process can come to hold the client's end of
/// a connection only as a child of a holder (or by a holder handing it on,
/// or by debugging rights, the compromised session), so while every holder
/// still holds it, is still the program and has no child it did not have at
/// the last full look, the next check looks at the holders alone. A new
/// child, a holder that is no longer the program, or no holder left brings
/// the full look of every process back. A full look that finds a child
/// already holding the socket (started between the look and the reading of
/// the children) remembers nothing, so the next check looks again in full.
Future<String?> _rememberedHoldersAre(
  _HolderCache cache,
  List<int> Function() holders,
  bool Function(int pid) holds,
  Set<int>? Function(int pid) childrenOf,
  String program,
  TomSecretsInterpreters interpreters,
  TomSecretsFileHashes hashes,
) async {
  final known = cache.children;
  if (known != null) {
    final still = <int, Set<int>>{};
    var quiet = true;
    for (final MapEntry(key: pid, value: before) in known.entries) {
      if (!holds(pid)) continue;
      final now = childrenOf(pid);
      if (now == null ||
          now.difference(before).isNotEmpty ||
          !_isProgram(pid, program, interpreters, hashes)) {
        quiet = false;
        break;
      }
      still[pid] = now;
    }
    if (quiet && still.isNotEmpty) {
      cache.children = still;
      return null;
    }
  }
  cache.children = null;
  final problem = await _holdersAre(
    holders,
    holds,
    program,
    interpreters,
    hashes,
  );
  if (problem != null) return problem;
  final now = holders();
  final remembered = <int, Set<int>>{};
  for (final pid in now) {
    final children = childrenOf(pid);
    if (children == null ||
        children.any(holds) ||
        !_isProgram(pid, program, interpreters, hashes)) {
      return null;
    }
    remembered[pid] = children;
  }
  if (remembered.isNotEmpty) cache.children = remembered;
  return null;
}

/// Null when the processes holding the client's end of a connection
/// ([holders]) are the program measured, and one holds it; else why not.
///
/// A holder that is another program is a suspect, looked at again (does it
/// still hold the socket, is it still another program?) after 10, 20, ...
/// 640 ms: a process the client is starting holds its descriptors between
/// `fork` and `exec`, and its `/proc/<pid>/exe` names the new program a
/// moment before close-on-exec runs; such a holder lets go within moments,
/// a sibling that really holds the connection stays. Only the suspects of
/// the first look are looked at again, so a client that keeps starting
/// processes is not caught by a new one each time.
Future<String?> _holdersAre(
  List<int> Function() holders,
  bool Function(int pid) holds,
  String program,
  TomSecretsInterpreters interpreters,
  TomSecretsFileHashes hashes,
) async {
  bool isProgram(int pid) => _isProgram(pid, program, interpreters, hashes);

  final first = holders();
  var suspects = [
    for (final pid in first)
      if (!isProgram(pid)) pid,
  ];
  for (var wait = 10; suspects.isNotEmpty && wait <= 640; wait *= 2) {
    await Future<void>.delayed(Duration(milliseconds: wait));
    suspects = [
      for (final pid in suspects)
        if (holds(pid) && !isProgram(pid)) pid,
    ];
  }
  if (suspects.isNotEmpty) return 'holder';
  if (first.any((pid) => holds(pid) && isProgram(pid))) {
    return null;
  }
  // Every holder of the first look let go: look once more.
  final again = holders();
  if (again.isEmpty) return 'no holder';
  return again.every(isProgram) ? null : 'holder';
}
