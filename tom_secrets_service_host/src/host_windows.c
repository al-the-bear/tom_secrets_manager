// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause
//
// The Windows service: started by the service control manager, it starts
// tom_secrets_service.exe beside it as its child under the same account,
// hands it a fresh admin key and the bootstrap path, reports the service
// running once the child answers ready, and passes stops on by closing the
// child's standard input.
//
//   tom-secrets-service-host.exe <service name> <bootstrap path> [<log path>]
//
// Threads: the dispatcher's thread runs control_handler, which only reports
// STOP_PENDING and sets the stop event; service_main does the rest; a
// reader thread reads the child's standard output. The service status is
// kept under status_lock, the log under log_lock.
#include <windows.h>
#include <winsvc.h>
#include <bcrypt.h>

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#include "host_logic.h"

#ifndef TSH_VERSION
#define TSH_VERSION "0.0.0"
#endif

// How long the child has to answer its status line.
#define TSH_READY_TIMEOUT_MS 60000u
// How long a stopping child has after its standard input is closed.
#define TSH_STOP_TIMEOUT_MS 20000u
// How often a pending state is reported again while waiting.
#define TSH_PENDING_STEP_MS 5000u
// The longest status or output line the host reads.
#define TSH_LINE_MAX 16384u
// Long paths ("\\?\...") are at most this many characters.
#define TSH_PATH_MAX 32768u

// ---- state ---------------------------------------------------------------

static wchar_t g_service_name[257] = L"TomSecrets";
static const wchar_t *g_bootstrap; // the command line's, lives as long as wmain
static const wchar_t *g_log_path;  // NULL: no log

static CRITICAL_SECTION g_status_lock;
static SERVICE_STATUS_HANDLE g_status_handle;
static SERVICE_STATUS g_status;
static HANDLE g_stop_event;

static CRITICAL_SECTION g_log_lock;
static HANDLE g_log = INVALID_HANDLE_VALUE;

// ---- the log -------------------------------------------------------------

// Appends one line with a UTC timestamp. Never given anything secret.
static void log_line(const char *format, ...) {
    char text[2048];
    char line[2200];
    SYSTEMTIME now;
    va_list args;
    int n;
    DWORD written = 0;
    size_t i;

    if (g_log == INVALID_HANDLE_VALUE) {
        return;
    }
    va_start(args, format);
    n = vsnprintf(text, sizeof text, format, args);
    va_end(args);
    if (n < 0) {
        return;
    }
    // One line: control characters of what the child wrote are replaced.
    for (i = 0; text[i] != '\0'; i++) {
        if ((unsigned char)text[i] < 0x20) {
            text[i] = '?';
        }
    }
    GetSystemTime(&now);
    n = snprintf(line, sizeof line, "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ %s\r\n",
                 (unsigned)now.wYear, (unsigned)now.wMonth, (unsigned)now.wDay,
                 (unsigned)now.wHour, (unsigned)now.wMinute, (unsigned)now.wSecond,
                 (unsigned)now.wMilliseconds, text);
    if (n <= 0) {
        return;
    }
    if ((size_t)n >= sizeof line) {
        n = (int)(sizeof line - 1);
        line[n - 2] = '\r';
        line[n - 1] = '\n';
    }
    EnterCriticalSection(&g_log_lock);
    (void)WriteFile(g_log, line, (DWORD)n, &written, NULL);
    LeaveCriticalSection(&g_log_lock);
}

// A wide string as UTF-8 for the log ("?" when it does not convert).
static void to_utf8(const wchar_t *in, char *out, int cap) {
    int n = WideCharToMultiByte(CP_UTF8, 0, in, -1, out, cap, NULL, NULL);
    if (n <= 0) {
        out[0] = '?';
        out[1] = '\0';
    }
}

static void log_open(void) {
    char path[1024];
    if (g_log_path == NULL || g_log_path[0] == L'\0') {
        return;
    }
    // FILE_APPEND_DATA without FILE_WRITE_DATA: every write appends, the
    // host's and the child's standard error alike.
    g_log = CreateFileW(g_log_path, FILE_APPEND_DATA | SYNCHRONIZE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_ALWAYS,
                        FILE_ATTRIBUTE_NORMAL, NULL);
    if (g_log == INVALID_HANDLE_VALUE) {
        return;
    }
    to_utf8(g_log_path, path, (int)sizeof path);
    log_line("host %s: log %s", TSH_VERSION, path);
}

static void log_error(const char *what, DWORD error) {
    log_line("%s failed: Windows error %lu", what, (unsigned long)error);
}

// ---- the service status --------------------------------------------------

// Reports state; controls are accepted while running only. The checkpoint
// grows with every report of a pending state.
static void report_status(DWORD state, DWORD win32_exit, DWORD specific_exit, DWORD wait_hint) {
    EnterCriticalSection(&g_status_lock);
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = state;
    g_status.dwWin32ExitCode = win32_exit;
    g_status.dwServiceSpecificExitCode = specific_exit;
    g_status.dwWaitHint = wait_hint;
    if (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING) {
        g_status.dwCheckPoint++;
    } else {
        g_status.dwCheckPoint = 0;
    }
    g_status.dwControlsAccepted =
        state == SERVICE_RUNNING
            ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN)
            : 0;
    if (g_status_handle != NULL) {
        (void)SetServiceStatus(g_status_handle, &g_status);
    }
    LeaveCriticalSection(&g_status_lock);
}

// Runs on the dispatcher's thread: it only reports and signals.
static DWORD WINAPI control_handler(DWORD control, DWORD event_type, LPVOID event_data,
                                    LPVOID context) {
    (void)event_type;
    (void)event_data;
    (void)context;
    switch (control) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
    case SERVICE_CONTROL_PRESHUTDOWN:
        EnterCriticalSection(&g_status_lock);
        if (g_status.dwCurrentState == SERVICE_RUNNING) {
            g_status.dwCurrentState = SERVICE_STOP_PENDING;
            g_status.dwControlsAccepted = 0;
            g_status.dwCheckPoint = 1;
            g_status.dwWaitHint = TSH_STOP_TIMEOUT_MS + TSH_PENDING_STEP_MS;
            g_status.dwWin32ExitCode = NO_ERROR;
            g_status.dwServiceSpecificExitCode = 0;
            if (g_status_handle != NULL) {
                (void)SetServiceStatus(g_status_handle, &g_status);
            }
        }
        LeaveCriticalSection(&g_status_lock);
        (void)SetEvent(g_stop_event);
        return NO_ERROR;
    case SERVICE_CONTROL_INTERROGATE:
        EnterCriticalSection(&g_status_lock);
        if (g_status_handle != NULL) {
            (void)SetServiceStatus(g_status_handle, &g_status);
        }
        LeaveCriticalSection(&g_status_lock);
        return NO_ERROR;
    default:
        return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

// ---- the child's standard output -----------------------------------------

typedef struct {
    HANDLE pipe;               // the read end of the child's standard output
    HANDLE first_line_event;   // set at the first line, or at the end
    int have_first_line;       // written before first_line_event is set
    size_t first_line_len;
    char first_line[TSH_LINE_MAX];
    char line[TSH_LINE_MAX];
} reader_context;

static void deliver_line(reader_context *ctx, size_t len, int *first) {
    while (len > 0 && (ctx->line[len - 1] == '\r' || ctx->line[len - 1] == '\n')) {
        len--;
    }
    ctx->line[len] = '\0';
    if (*first) {
        *first = 0;
        memcpy(ctx->first_line, ctx->line, len + 1);
        ctx->first_line_len = len;
        ctx->have_first_line = 1;
        (void)SetEvent(ctx->first_line_event);
    } else {
        log_line("service: %s", ctx->line);
    }
}

static DWORD WINAPI reader_thread(LPVOID parameter) {
    reader_context *ctx = (reader_context *)parameter;
    char buffer[4096];
    size_t len = 0;
    int first = 1;
    for (;;) {
        DWORD got = 0;
        DWORD i;
        if (!ReadFile(ctx->pipe, buffer, (DWORD)sizeof buffer, &got, NULL)) {
            break; // ERROR_BROKEN_PIPE: the child closed its end
        }
        for (i = 0; i < got; i++) {
            if (buffer[i] == '\n') {
                deliver_line(ctx, len, &first);
                len = 0;
            } else if (len < TSH_LINE_MAX - 1) {
                ctx->line[len++] = buffer[i];
            }
        }
    }
    if (len > 0) {
        deliver_line(ctx, len, &first);
    }
    if (first) {
        (void)SetEvent(ctx->first_line_event);
    }
    return 0;
}

// ---- the child -----------------------------------------------------------

typedef struct {
    HANDLE job;
    HANDLE process;
    HANDLE stdin_write;  // the host's end of the child's standard input
    HANDLE stdout_read;  // the host's end of the child's standard output
    HANDLE reader;       // the reader thread
    reader_context *ctx; // the reader's context
} child;

static void close_handle(HANDLE *h) {
    if (*h != NULL && *h != INVALID_HANDLE_VALUE) {
        (void)CloseHandle(*h);
    }
    *h = NULL;
}

// The handles the child inherits: an inheritable stdin read end, stdout
// write end and standard error (the log, else NUL).
typedef struct {
    HANDLE stdin_read;
    HANDLE stdout_write;
    HANDLE stderr_write;
} child_ends;

static void close_ends(child_ends *ends) {
    close_handle(&ends->stdin_read);
    close_handle(&ends->stdout_write);
    close_handle(&ends->stderr_write);
}

static DWORD make_job(child *c) {
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
    c->job = CreateJobObjectW(NULL, NULL);
    if (c->job == NULL) {
        DWORD error = GetLastError();
        log_error("CreateJobObjectW", error);
        return error;
    }
    ZeroMemory(&limits, sizeof limits);
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(c->job, JobObjectExtendedLimitInformation, &limits,
                                 (DWORD)sizeof limits)) {
        DWORD error = GetLastError();
        log_error("SetInformationJobObject", error);
        return error;
    }
    return NO_ERROR;
}

static DWORD make_pipes(child *c, child_ends *ends) {
    SECURITY_ATTRIBUTES inherit;
    ZeroMemory(&inherit, sizeof inherit);
    inherit.nLength = (DWORD)sizeof inherit;
    inherit.bInheritHandle = TRUE;
    inherit.lpSecurityDescriptor = NULL;

    // Only the child's ends are inheritable.
    if (!CreatePipe(&ends->stdin_read, &c->stdin_write, &inherit, 65536u) ||
        !SetHandleInformation(c->stdin_write, HANDLE_FLAG_INHERIT, 0) ||
        !CreatePipe(&c->stdout_read, &ends->stdout_write, &inherit, 65536u) ||
        !SetHandleInformation(c->stdout_read, HANDLE_FLAG_INHERIT, 0)) {
        DWORD error = GetLastError();
        log_error("CreatePipe", error);
        return error;
    }
    if (g_log != INVALID_HANDLE_VALUE) {
        if (!DuplicateHandle(GetCurrentProcess(), g_log, GetCurrentProcess(), &ends->stderr_write,
                             0, TRUE, DUPLICATE_SAME_ACCESS)) {
            DWORD error = GetLastError();
            log_error("DuplicateHandle", error);
            return error;
        }
    } else {
        ends->stderr_write = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                         &inherit, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (ends->stderr_write == INVALID_HANDLE_VALUE) {
            DWORD error = GetLastError();
            ends->stderr_write = NULL;
            return error;
        }
    }
    return NO_ERROR;
}

// Starts the service executable suspended, in the job, inheriting the three
// ends only; then lets it run.
static DWORD start_child(child *c, child_ends *ends) {
    wchar_t *host_path = NULL;
    wchar_t *service_path = NULL;
    wchar_t *command_line = NULL;
    LPPROC_THREAD_ATTRIBUTE_LIST attributes = NULL;
    SIZE_T attributes_size = 0;
    HANDLE inherited[3];
    STARTUPINFOEXW startup;
    PROCESS_INFORMATION info;
    DWORD error = NO_ERROR;
    DWORD length;
    HANDLE heap = GetProcessHeap();
    char path_utf8[1024];

    ZeroMemory(&info, sizeof info);
    host_path = (wchar_t *)HeapAlloc(heap, HEAP_ZERO_MEMORY, TSH_PATH_MAX * sizeof(wchar_t));
    service_path = (wchar_t *)HeapAlloc(heap, HEAP_ZERO_MEMORY, TSH_PATH_MAX * sizeof(wchar_t));
    command_line =
        (wchar_t *)HeapAlloc(heap, HEAP_ZERO_MEMORY, (TSH_PATH_MAX + 3) * sizeof(wchar_t));
    if (host_path == NULL || service_path == NULL || command_line == NULL) {
        error = ERROR_NOT_ENOUGH_MEMORY;
        goto done;
    }
    length = GetModuleFileNameW(NULL, host_path, TSH_PATH_MAX);
    if (length == 0 || length >= TSH_PATH_MAX) {
        error = length == 0 ? GetLastError() : ERROR_INSUFFICIENT_BUFFER;
        log_error("GetModuleFileNameW", error);
        goto done;
    }
    if (tsh_service_executable_path(host_path, service_path, TSH_PATH_MAX) != 0 ||
        tsh_quote_executable(service_path, command_line, TSH_PATH_MAX + 3) != 0) {
        error = ERROR_BAD_PATHNAME;
        log_error("the service path", error);
        goto done;
    }
    to_utf8(service_path, path_utf8, (int)sizeof path_utf8);
    log_line("starting %s", path_utf8);

    if (!InitializeProcThreadAttributeList(NULL, 1, 0, &attributes_size) &&
        GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        error = GetLastError();
        log_error("InitializeProcThreadAttributeList", error);
        goto done;
    }
    attributes = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(heap, 0, attributes_size);
    if (attributes == NULL) {
        error = ERROR_NOT_ENOUGH_MEMORY;
        goto done;
    }
    if (!InitializeProcThreadAttributeList(attributes, 1, 0, &attributes_size)) {
        error = GetLastError();
        log_error("InitializeProcThreadAttributeList", error);
        HeapFree(heap, 0, attributes);
        attributes = NULL;
        goto done;
    }
    inherited[0] = ends->stdin_read;
    inherited[1] = ends->stdout_write;
    inherited[2] = ends->stderr_write;
    if (!UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited,
                                   sizeof inherited, NULL, NULL)) {
        error = GetLastError();
        log_error("UpdateProcThreadAttribute", error);
        goto done;
    }

    ZeroMemory(&startup, sizeof startup);
    startup.StartupInfo.cb = (DWORD)sizeof startup;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = ends->stdin_read;
    startup.StartupInfo.hStdOutput = ends->stdout_write;
    startup.StartupInfo.hStdError = ends->stderr_write;
    startup.lpAttributeList = attributes;

    if (!CreateProcessW(service_path, command_line, NULL, NULL, TRUE,
                        CREATE_NO_WINDOW | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT |
                            CREATE_UNICODE_ENVIRONMENT,
                        NULL, NULL, &startup.StartupInfo, &info)) {
        error = GetLastError();
        log_error("CreateProcessW", error);
        goto done;
    }
    c->process = info.hProcess;
    if (!AssignProcessToJobObject(c->job, info.hProcess)) {
        error = GetLastError();
        log_error("AssignProcessToJobObject", error);
        (void)TerminateProcess(info.hProcess, 1);
        close_handle(&info.hThread);
        goto done;
    }
    if (ResumeThread(info.hThread) == (DWORD)-1) {
        error = GetLastError();
        log_error("ResumeThread", error);
        (void)TerminateJobObject(c->job, 1);
        close_handle(&info.hThread);
        goto done;
    }
    close_handle(&info.hThread);
    log_line("started the service, process %lu", (unsigned long)info.dwProcessId);

done:
    if (attributes != NULL) {
        DeleteProcThreadAttributeList(attributes);
        HeapFree(heap, 0, attributes);
    }
    if (host_path != NULL) {
        HeapFree(heap, 0, host_path);
    }
    if (service_path != NULL) {
        HeapFree(heap, 0, service_path);
    }
    if (command_line != NULL) {
        HeapFree(heap, 0, command_line);
    }
    return error;
}

// Writes the handover line with a fresh admin key nobody learns, then
// zeroes the key and the line.
static DWORD write_handover(child *c) {
    unsigned char key[TSH_ADMIN_KEY_BYTES];
    char *bootstrap = NULL;
    char *line = NULL;
    size_t cap = 0;
    size_t len = 0;
    size_t sent = 0;
    int bootstrap_size;
    NTSTATUS status;
    DWORD error = NO_ERROR;
    HANDLE heap = GetProcessHeap();

    bootstrap_size =
        WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, g_bootstrap, -1, NULL, 0, NULL, NULL);
    if (bootstrap_size <= 0) {
        error = GetLastError();
        log_error("the bootstrap path as UTF-8", error);
        return error;
    }
    bootstrap = (char *)HeapAlloc(heap, 0, (SIZE_T)bootstrap_size);
    if (bootstrap == NULL) {
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, g_bootstrap, -1, bootstrap,
                            bootstrap_size, NULL, NULL) <= 0) {
        error = GetLastError();
        log_error("the bootstrap path as UTF-8", error);
        HeapFree(heap, 0, bootstrap);
        return error;
    }
    cap = tsh_handover_line_capacity((size_t)bootstrap_size);
    line = cap == 0 ? NULL : (char *)HeapAlloc(heap, 0, cap);
    if (line == NULL) {
        HeapFree(heap, 0, bootstrap);
        return ERROR_NOT_ENOUGH_MEMORY;
    }

    status = BCryptGenRandom(NULL, key, (ULONG)sizeof key, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (!BCRYPT_SUCCESS(status)) {
        error = ERROR_INTERNAL_ERROR;
        log_line("BCryptGenRandom failed: NTSTATUS 0x%08lx", (unsigned long)status);
    } else if (tsh_handover_line(key, bootstrap, line, cap, &len) != 0) {
        error = ERROR_INSUFFICIENT_BUFFER;
        log_error("the handover line", error);
    } else {
        while (sent < len) {
            DWORD written = 0;
            DWORD chunk = (DWORD)(len - sent > 65536u ? 65536u : len - sent);
            if (!WriteFile(c->stdin_write, line + sent, chunk, &written, NULL)) {
                error = GetLastError();
                log_error("writing the handover", error);
                break;
            }
            sent += written;
        }
        if (error == NO_ERROR) {
            log_line("handover written");
        }
    }
    SecureZeroMemory(key, sizeof key);
    SecureZeroMemory(line, cap);
    HeapFree(heap, 0, line);
    HeapFree(heap, 0, bootstrap);
    return error;
}

// Waits for the reader to end (the child and its pipe gone), at most
// timeout_ms, then cancels its read.
static void stop_reader(child *c, DWORD timeout_ms) {
    if (c->reader == NULL) {
        return;
    }
    if (WaitForSingleObject(c->reader, timeout_ms) != WAIT_OBJECT_0) {
        (void)CancelSynchronousIo(c->reader);
        (void)WaitForSingleObject(c->reader, 5000u);
    }
    close_handle(&c->reader);
}

// Ends the child: closes its standard input, waits up to timeout_ms
// (reporting stop_pending meanwhile when asked), else ends the job.
// Answers the child's exit code (1 when it was ended).
static DWORD end_child(child *c, DWORD timeout_ms, int report_pending) {
    DWORD waited = 0;
    DWORD code = 1;
    close_handle(&c->stdin_write);
    if (c->process == NULL) {
        return code;
    }
    for (;;) {
        DWORD step = timeout_ms - waited < TSH_PENDING_STEP_MS ? timeout_ms - waited
                                                               : TSH_PENDING_STEP_MS;
        DWORD result = WaitForSingleObject(c->process, step);
        if (result == WAIT_OBJECT_0) {
            break;
        }
        waited += step;
        if (result != WAIT_TIMEOUT || waited >= timeout_ms) {
            log_line("the service did not end within %lu ms; ending it",
                     (unsigned long)timeout_ms);
            (void)TerminateJobObject(c->job, 1);
            (void)WaitForSingleObject(c->process, 5000u);
            break;
        }
        if (report_pending) {
            report_status(SERVICE_STOP_PENDING, NO_ERROR, 0,
                          timeout_ms - waited + TSH_PENDING_STEP_MS);
        }
    }
    if (!GetExitCodeProcess(c->process, &code) || code == STILL_ACTIVE) {
        code = 1;
    }
    return code;
}

static void release_child(child *c) {
    close_handle(&c->stdin_write);
    if (c->job != NULL) {
        // Whatever is left in the job ends with it.
        (void)TerminateJobObject(c->job, 1);
    }
    stop_reader(c, 5000u);
    close_handle(&c->stdout_read);
    close_handle(&c->process);
    close_handle(&c->job);
    if (c->ctx != NULL) {
        close_handle(&c->ctx->first_line_event);
        HeapFree(GetProcessHeap(), 0, c->ctx);
        c->ctx = NULL;
    }
}

// ---- the service ---------------------------------------------------------

// Runs the service until it stops; answers the final status in *win32 and
// *specific.
static void run(DWORD *win32, DWORD *specific) {
    child c;
    child_ends ends;
    DWORD error;
    DWORD waited = 0;
    DWORD wait_result = WAIT_TIMEOUT;
    tsh_status status;

    ZeroMemory(&c, sizeof c);
    ZeroMemory(&ends, sizeof ends);
    *win32 = NO_ERROR;
    *specific = 0;

    error = make_job(&c);
    if (error == NO_ERROR) {
        error = make_pipes(&c, &ends);
    }
    if (error == NO_ERROR) {
        error = start_child(&c, &ends);
    }
    // The child holds its ends now; without ours, the host sees its end.
    close_ends(&ends);
    if (error != NO_ERROR) {
        *win32 = error;
        release_child(&c);
        return;
    }

    c.ctx = (reader_context *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *c.ctx);
    if (c.ctx == NULL) {
        *win32 = ERROR_NOT_ENOUGH_MEMORY;
        release_child(&c);
        return;
    }
    c.ctx->pipe = c.stdout_read;
    c.ctx->first_line_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (c.ctx->first_line_event == NULL) {
        *win32 = GetLastError();
        log_error("CreateEventW", *win32);
        release_child(&c);
        return;
    }
    c.reader = CreateThread(NULL, 0, reader_thread, c.ctx, 0, NULL);
    if (c.reader == NULL) {
        *win32 = GetLastError();
        log_error("CreateThread", *win32);
        release_child(&c);
        return;
    }

    // A failed handover leaves the child to answer (it ends with an error
    // when its standard input does not hold one).
    (void)write_handover(&c);

    // The status line, reporting START_PENDING meanwhile.
    while (waited < TSH_READY_TIMEOUT_MS) {
        wait_result = WaitForSingleObject(c.ctx->first_line_event, TSH_PENDING_STEP_MS);
        if (wait_result != WAIT_TIMEOUT) {
            break;
        }
        waited += TSH_PENDING_STEP_MS;
        report_status(SERVICE_START_PENDING, NO_ERROR, 0, 2 * TSH_PENDING_STEP_MS);
    }
    ZeroMemory(&status, sizeof status);
    status.kind = TSH_STATUS_NOT_READY;
    if (wait_result == WAIT_OBJECT_0 && c.ctx->have_first_line) {
        tsh_parse_status(c.ctx->first_line, c.ctx->first_line_len, &status);
        if (status.kind == TSH_STATUS_ERROR) {
            log_line("status %s, code %s: %s", tsh_status_kind_name(status.kind), status.code,
                     status.message);
        } else {
            log_line("status %s", tsh_status_kind_name(status.kind));
        }
    } else if (wait_result == WAIT_OBJECT_0) {
        log_line("the service ended its output without a status line");
    } else {
        log_line("no status line within %lu ms", (unsigned long)TSH_READY_TIMEOUT_MS);
    }

    if (status.kind != TSH_STATUS_READY) {
        *win32 = ERROR_SERVICE_SPECIFIC_ERROR;
        *specific = end_child(&c, 5000u, 0);
        log_line("the service exited with code %lu", (unsigned long)*specific);
        release_child(&c);
        return;
    }

    report_status(SERVICE_RUNNING, NO_ERROR, 0, 0);
    {
        HANDLE waits[2];
        DWORD which;
        waits[0] = g_stop_event;
        waits[1] = c.process;
        which = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
        if (which == WAIT_OBJECT_0) {
            log_line("stopping");
            *specific = end_child(&c, TSH_STOP_TIMEOUT_MS, 1);
            log_line("the service exited with code %lu", (unsigned long)*specific);
            *specific = 0;
        } else {
            DWORD code = 1;
            if (which != WAIT_OBJECT_0 + 1) {
                log_error("WaitForMultipleObjects", GetLastError());
            } else if (!GetExitCodeProcess(c.process, &code) || code == STILL_ACTIVE) {
                code = 1;
            }
            log_line("the service ended by itself with code %lu", (unsigned long)code);
            *win32 = ERROR_SERVICE_SPECIFIC_ERROR;
            *specific = code;
        }
    }
    release_child(&c);
}

static VOID WINAPI service_main(DWORD argc, LPWSTR *argv) {
    DWORD win32 = NO_ERROR;
    DWORD specific = 0;
    const wchar_t *name = argc >= 1 && argv != NULL && argv[0] != NULL ? argv[0] : g_service_name;
    SERVICE_STATUS_HANDLE handle;

    // Opened here, not in wmain: started by hand, the host writes nothing.
    log_open();
    handle = RegisterServiceCtrlHandlerExW(name, control_handler, NULL);
    if (handle == NULL) {
        log_error("RegisterServiceCtrlHandlerExW", GetLastError());
        return;
    }
    EnterCriticalSection(&g_status_lock);
    g_status_handle = handle;
    LeaveCriticalSection(&g_status_lock);
    report_status(SERVICE_START_PENDING, NO_ERROR, 0, 2 * TSH_PENDING_STEP_MS);

    if (g_bootstrap == NULL || g_bootstrap[0] == L'\0') {
        log_line("no bootstrap path on the command line");
        report_status(SERVICE_STOPPED, ERROR_BAD_ARGUMENTS, 0, 0);
        return;
    }
    {
        char name_utf8[600];
        char bootstrap_utf8[1024];
        to_utf8(name, name_utf8, (int)sizeof name_utf8);
        to_utf8(g_bootstrap, bootstrap_utf8, (int)sizeof bootstrap_utf8);
        log_line("service %s starting, bootstrap %s", name_utf8, bootstrap_utf8);
    }

    run(&win32, &specific);
    if (win32 == ERROR_SERVICE_SPECIFIC_ERROR) {
        log_line("stopped: service-specific error %lu", (unsigned long)specific);
    } else if (win32 != NO_ERROR) {
        log_line("stopped: Windows error %lu", (unsigned long)win32);
    } else {
        log_line("stopped");
    }
    report_status(SERVICE_STOPPED, win32, specific, 0);
}

static void print_usage(void) {
    fputs("tom-secrets-service-host " TSH_VERSION
          ": the Windows service host of the Tom Secrets Manager's\n"
          "secrets service. The service control manager starts it:\n"
          "\n"
          "  tom-secrets-service-host.exe <service name> <bootstrap path> [<log path>]\n"
          "\n"
          "It starts tom_secrets_service.exe beside it, hands it the bootstrap and\n"
          "passes stops on. Started by hand, it only says this; `--version` prints\n"
          "the version.\n",
          stdout);
}

int wmain(int argc, wchar_t **argv) {
    SERVICE_TABLE_ENTRYW table[2];
    int code = 0;

    if (argc == 2 && wcscmp(argv[1], L"--version") == 0) {
        fputs("tom-secrets-service-host " TSH_VERSION "\n", stdout);
        return 0;
    }
    if (argc >= 2 && wcslen(argv[1]) < sizeof g_service_name / sizeof g_service_name[0]) {
        wcscpy(g_service_name, argv[1]);
    }
    g_bootstrap = argc >= 3 ? argv[2] : NULL;
    g_log_path = argc >= 4 ? argv[3] : NULL;

    InitializeCriticalSection(&g_status_lock);
    InitializeCriticalSection(&g_log_lock);
    ZeroMemory(&g_status, sizeof g_status);
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = SERVICE_STOPPED;
    g_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (g_stop_event == NULL) {
        return 1;
    }

    table[0].lpServiceName = g_service_name;
    table[0].lpServiceProc = service_main;
    table[1].lpServiceName = NULL;
    table[1].lpServiceProc = NULL;

    if (StartServiceCtrlDispatcherW(table)) {
        code = 0;
    } else if (GetLastError() == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
        print_usage();
        code = 2;
    } else {
        fprintf(stderr, "tom-secrets-service-host: StartServiceCtrlDispatcherW failed: %lu\n",
                (unsigned long)GetLastError());
        code = 1;
    }
    if (g_log != INVALID_HANDLE_VALUE) {
        (void)CloseHandle(g_log);
    }
    CloseHandle(g_stop_event);
    return code;
}
