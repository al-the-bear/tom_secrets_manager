# Windows service host (`tom_secrets_service_host`)

> Part of the Tom Secrets Manager by Peter Nicolai Alexis Kyaw.
> BSD-3-Clause, see [LICENSE](LICENSE).

The Windows service that runs the secrets service of the Tom Secrets
Manager for one user: `tom-secrets-service-host.exe`, a small C program.

## Overview

`tsm install --system` installs the secrets service on Windows as one
Windows service per user, under the virtual account
`NT SERVICE\TomSecrets-<user SID>`. The service control manager (SCM)
starts a service through `StartServiceCtrlDispatcherW`, which blocks and
calls the service back on its own threads; the secrets service is a Dart
program (`tom_secrets_service.exe`) that cannot do that. The host is the
Windows service instead: the SCM starts it, it starts the Dart service as
its child under the same account and passes stops on.

```text
tom-secrets-service-host.exe <service name> <bootstrap path> [<log path>]
```

Started by hand (not by the SCM), it prints what it is and its usage and
exits 2; `--version` prints the version.

## At start

1. It reports `SERVICE_START_PENDING`, and again every 5 seconds while
   it waits.
2. It makes a job object that kills its processes when the host ends
   (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), so the child never outlives the
   host.
3. It starts `tom_secrets_service.exe` from its own folder, suspended and
   without a window, with pipes for its standard input and output and the
   log (or `NUL`) as its standard error. The child inherits these three
   handles and no other; it is put in the job before it runs.
4. It writes the handover line to the child's standard input:

   ```json
   {"adminKey":"<base64>","bootstrap":"<bootstrap path>","starterPid":0}
   ```

   The admin key is 32 fresh random bytes (`BCryptGenRandom`) that nobody
   learns: every admin claims the service with the master password. The
   host zeroes the key and the line once written, and never logs them.
5. It keeps the standard input open and reads the child's first output
   line, the status line, for at most 60 seconds:
   - `{"status":"ready",...}`: it reports `SERVICE_RUNNING`, accepting
     stop, shutdown and pre-shutdown;
   - anything else (`error` with its code, `already_running`, no line,
     no answer in time): it logs it, ends the child and reports
     `SERVICE_STOPPED` with `ERROR_SERVICE_SPECIFIC_ERROR` and the child's
     exit code (1 when it had none).

## At stop

On stop, shutdown or pre-shutdown the host reports `SERVICE_STOP_PENDING`
and closes the child's standard input, on which the secrets service ends.
It waits up to 20 seconds, then ends the job, and reports
`SERVICE_STOPPED`. Interrogate answers the current state.

A child that ends by itself while running is reported as
`SERVICE_STOPPED` with `ERROR_SERVICE_SPECIFIC_ERROR` and its exit code,
so the service's recovery settings can start it again.

## Registration

`tsm install --system` registers the host for a user like this (`cmd`):

```bat
set NAME=TomSecrets-<user SID>
set HOST=C:\Program Files\Tom Secrets Manager\tom-secrets-service-host.exe
set BOOT=<bootstrap path>
set LOG=%ProgramData%\Tom Secrets Manager\logs\%NAME%.log
sc create %NAME% obj= "NT SERVICE\%NAME%" ^
  binPath= "\"%HOST%\" %NAME% \"%BOOT%\" \"%LOG%\""
```

`tom_secrets_service.exe` lies in the same folder as the host. The
recovery settings act on a stop with an error only with the failure flag
set (`sc failureflag %NAME% 1`, with actions from `sc failure`).

## The log

With a log path, the host appends to that file, one line per event with a
UTC timestamp: the start, the child's process id, the status line's
status (an error's code and message), stops, the exit codes, and every
further output line of the child. The child's standard error goes to the
same file. Nothing secret is logged; the handover never is. The log
folder is one the user can read, so a failed start can be looked into;
without a log path, nothing is written.

## Building and testing

CMake 3.16 or later and a C11 compiler (MSVC 2022 on Windows):

```sh
cmake -S . -B build -DTSM_WERROR=ON
cmake --build build --config Release
ctest --test-dir build -C Release
```

On Windows this builds `tom-secrets-service-host.exe` (linking `advapi32`
and `bcrypt`); elsewhere a stub of the same name that says it is for
Windows only and exits 2. `TSM_WERROR` turns warnings into errors.

The tests (`tests/host_tests.c`) cover the portable parts in
`src/host_logic.c` on every platform: base64, the JSON escaping of the
bootstrap path, the handover line, reading status lines, the quoted
executable path and the path beside the host. CTest also runs
`--version`, and the stub outside Windows.
