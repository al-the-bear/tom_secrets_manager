# Copyright (c) 2026 Peter Nicolai Alexis Kyaw
# SPDX-License-Identifier: BSD-3-Clause
"""The connect-then-exec impersonation (tsm_vuln2), as a test fixture.

    exec_attack.py <endpoint> <token> <target> <ref> <mode> [<handle>]

<endpoint> is the client socket's path, or `tcp:<port>` (Windows, with the
client <token>; `-` for none). The process connects, then:

- `exec`: forks a driver child and execs into <target> (a program holding a
  grant), the socket closed on exec; the child asks for <ref>.
- `exec-inherit`: the same, the socket kept open across the exec, so the
  target holds it too.
- `fork`: forks a driver child and waits (no exec): the same program on
  both ends of the fork.
- `self`: asks for <ref> itself (the control: nothing confused).
- `late`: asks for <ref>, then starts a child that execs into <target>
  keeping the socket, and asks again (the holders remembered between
  requests are looked at in full once a holder started a process).
- `handoff` (Windows): starts a copy of itself with the socket handle
  inherited and exits; the copy asks for <ref>.

The driver prints one JSON line: the service's answers (`closed` when it
ended the connection). Demo data only.
"""
import json
import os
import socket
import struct
import subprocess
import sys
import time


def connect(endpoint):
    if endpoint.startswith('tcp:'):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect(('127.0.0.1', int(endpoint[4:])))
    else:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(endpoint)
    return s


def drive(s, token, ref, then=None):
    def send(m):
        b = json.dumps(m).encode()
        s.sendall(struct.pack('>I', len(b)) + b'\x00' + b)

    def read(n):
        out = b''
        while len(out) < n:
            c = s.recv(n - len(out))
            if not c:
                raise EOFError
            out += c
        return out

    def recv():
        head = read(5)
        return json.loads(read(struct.unpack('>I', head[:4])[0]))

    answers = []
    try:
        hello = {'op': 'hello', 'protocol': 1,
                 'client': {'name': 'exec-attack', 'version': '0',
                            'language': 'python'}}
        if token != '-':
            hello['token'] = token
        send(hello)
        answers.append(recv())
        if answers[-1].get('op') == 'welcome':
            send({'op': 'get', 'id': 1, 'ref': ref})
            answers.append(recv())
            if then is not None:
                then()
                send({'op': 'get', 'id': 2, 'ref': ref})
                answers.append(recv())
    except (EOFError, OSError):
        answers.append('closed')
    print(json.dumps(answers), flush=True)


def main():
    endpoint, token, target, ref, mode = sys.argv[1:6]
    if mode == 'child':
        s = socket.socket(fileno=int(sys.argv[6]))
        time.sleep(1.0)
        drive(s, token, ref)
        return
    s = connect(endpoint)
    if mode == 'self':
        drive(s, token, ref)
        return
    if mode == 'late':
        # Served once; then a child of this program becomes <target> and
        # keeps the socket, and this program asks again.
        def start_target():
            s.set_inheritable(True)
            if os.fork() == 0:
                os.execv(target, [target, '3'])
            s.set_inheritable(False)
            time.sleep(0.5)
        drive(s, token, ref, then=start_target)
        return
    if mode == 'handoff':
        s.set_inheritable(True)
        subprocess.Popen(
            [sys.executable, __file__, endpoint, token, target, ref, 'child',
             str(s.fileno())],
            close_fds=False)
        os._exit(0)
    pid = os.fork()
    if pid == 0:
        # The driver: waits until the parent is the target, then speaks.
        time.sleep(0.5)
        drive(s, token, ref)
        os._exit(0)
    if mode in ('exec', 'exec-inherit'):
        s.set_inheritable(mode == 'exec-inherit')
        os.execv(target, [target, '2'])
    os.waitpid(pid, 0)


if __name__ == '__main__':
    main()
