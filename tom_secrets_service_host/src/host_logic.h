// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause
//
// The portable parts of the service host, without any Windows API: base64,
// the handover line, the status line, the command line of the service and
// the path of the service beside the host. Tested on every platform.
#ifndef TOM_SECRETS_SERVICE_HOST_LOGIC_H
#define TOM_SECRETS_SERVICE_HOST_LOGIC_H

#include <stddef.h>
#include <wchar.h>

#ifdef __cplusplus
extern "C" {
#endif

// The admin key of the handover, in bytes.
#define TSH_ADMIN_KEY_BYTES 32

// The service executable, beside the host.
#define TSH_SERVICE_EXECUTABLE L"tom_secrets_service.exe"

// Zeroes n bytes at p in a way the compiler does not drop.
void tsh_secure_zero(void *p, size_t n);

// The length of the base64 of n bytes, without the terminating NUL.
size_t tsh_base64_length(size_t n);

// Writes the base64 (RFC 4648, padded) of n bytes at in to out and a NUL.
// Returns 0, or -1 when cap is smaller than tsh_base64_length(n) + 1.
int tsh_base64_encode(const unsigned char *in, size_t n, char *out, size_t cap);

// Writes the JSON string body of the n UTF-8 bytes at in (without the
// surrounding quotes) to out and a NUL: backslashes and quotes escaped,
// control characters as \b \f \n \r \t or \u00XX, everything else as is.
// *out_len (when not NULL) gets the length written. Returns 0, or -1 when
// out is too small.
int tsh_json_escape(const char *in, size_t n, char *out, size_t cap, size_t *out_len);

// The buffer size tsh_handover_line needs for a bootstrap path of
// bootstrap_len UTF-8 bytes, the NUL included; 0 when it overflows.
size_t tsh_handover_line_capacity(size_t bootstrap_len);

// Writes the handover line, newline and NUL included:
// {"adminKey":"<base64 of key>","bootstrap":"<path>","starterPid":0}\n
// key holds TSH_ADMIN_KEY_BYTES bytes, bootstrap is UTF-8 and NUL
// terminated. *out_len (when not NULL) gets the length without the NUL.
// Returns 0, or -1 when out is too small. The line holds the admin key:
// the caller zeroes out once it is written.
int tsh_handover_line(const unsigned char *key, const char *bootstrap, char *out, size_t cap,
                      size_t *out_len);

// What a status line says.
typedef enum {
    TSH_STATUS_NOT_READY = 0,  // anything that is none of the others
    TSH_STATUS_READY,          // {"status":"ready",...}
    TSH_STATUS_ERROR,          // {"status":"error","code":...,"message":...}
    TSH_STATUS_ALREADY_RUNNING // {"status":"already_running"}
} tsh_status_kind;

// A status line, read.
typedef struct {
    tsh_status_kind kind;
    char code[64];     // an error's code (cut to fit), else ""
    char message[256]; // an error's message (cut to fit), else ""
} tsh_status;

// Reads the status line of n bytes at line (no newline; a trailing \r and
// white space are allowed). A line that is no single JSON object, or whose
// "status" is no string the host knows, is TSH_STATUS_NOT_READY.
void tsh_parse_status(const char *line, size_t n, tsh_status *out);

// The name of a status kind: "ready", "error", "already_running" or
// "not_ready".
const char *tsh_status_kind_name(tsh_status_kind kind);

// Writes the executable path in quotes, as the first word of a
// CreateProcessW command line, and a NUL. Returns 0, or -1 when the path is
// empty, holds a quote or does not fit.
int tsh_quote_executable(const wchar_t *path, wchar_t *out, size_t cap);

// Writes the path of name in the folder of path (the part up to its last
// \, / or :; name alone when there is none) and a NUL. Returns 0, or -1
// when it does not fit.
int tsh_sibling_path(const wchar_t *path, const wchar_t *name, wchar_t *out, size_t cap);

// The service executable beside the host's own executable host_path.
int tsh_service_executable_path(const wchar_t *host_path, wchar_t *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif
