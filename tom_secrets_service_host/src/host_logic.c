// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause
//
// The portable parts of the service host (host_logic.h).
#include "host_logic.h"

#include <stdint.h>
#include <string.h>

// ---- zeroing -------------------------------------------------------------

void tsh_secure_zero(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n > 0) {
        *v++ = 0;
        n--;
    }
}

// ---- base64 --------------------------------------------------------------

static const char base64_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

size_t tsh_base64_length(size_t n) {
    return (n + 2) / 3 * 4;
}

int tsh_base64_encode(const unsigned char *in, size_t n, char *out, size_t cap) {
    size_t i = 0;
    size_t o = 0;
    if (n > (SIZE_MAX - 3) / 4 * 3 || cap < tsh_base64_length(n) + 1) {
        return -1;
    }
    while (i + 3 <= n) {
        unsigned long v = ((unsigned long)in[i] << 16) | ((unsigned long)in[i + 1] << 8) |
                          (unsigned long)in[i + 2];
        out[o++] = base64_alphabet[(v >> 18) & 63u];
        out[o++] = base64_alphabet[(v >> 12) & 63u];
        out[o++] = base64_alphabet[(v >> 6) & 63u];
        out[o++] = base64_alphabet[v & 63u];
        i += 3;
    }
    if (n - i == 1) {
        unsigned long v = (unsigned long)in[i] << 16;
        out[o++] = base64_alphabet[(v >> 18) & 63u];
        out[o++] = base64_alphabet[(v >> 12) & 63u];
        out[o++] = '=';
        out[o++] = '=';
    } else if (n - i == 2) {
        unsigned long v = ((unsigned long)in[i] << 16) | ((unsigned long)in[i + 1] << 8);
        out[o++] = base64_alphabet[(v >> 18) & 63u];
        out[o++] = base64_alphabet[(v >> 12) & 63u];
        out[o++] = base64_alphabet[(v >> 6) & 63u];
        out[o++] = '=';
    }
    out[o] = '\0';
    return 0;
}

// ---- JSON escaping -------------------------------------------------------

int tsh_json_escape(const char *in, size_t n, char *out, size_t cap, size_t *out_len) {
    static const char hex[] = "0123456789abcdef";
    size_t o = 0;
    size_t i;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)in[i];
        char esc[7];
        size_t len;
        if (c == '"' || c == '\\') {
            esc[0] = '\\';
            esc[1] = (char)c;
            len = 2;
        } else if (c < 0x20) {
            esc[0] = '\\';
            len = 2;
            switch (c) {
            case '\b':
                esc[1] = 'b';
                break;
            case '\f':
                esc[1] = 'f';
                break;
            case '\n':
                esc[1] = 'n';
                break;
            case '\r':
                esc[1] = 'r';
                break;
            case '\t':
                esc[1] = 't';
                break;
            default:
                esc[1] = 'u';
                esc[2] = '0';
                esc[3] = '0';
                esc[4] = hex[c >> 4];
                esc[5] = hex[c & 15u];
                len = 6;
                break;
            }
        } else {
            esc[0] = (char)c;
            len = 1;
        }
        if (o >= cap || cap - o <= len) {
            return -1;
        }
        memcpy(out + o, esc, len);
        o += len;
    }
    if (o >= cap) {
        return -1;
    }
    out[o] = '\0';
    if (out_len) {
        *out_len = o;
    }
    return 0;
}

// ---- the handover line ---------------------------------------------------

static const char handover_key[] = "{\"adminKey\":\"";
static const char handover_bootstrap[] = "\",\"bootstrap\":\"";
static const char handover_end[] = "\",\"starterPid\":0}\n";

size_t tsh_handover_line_capacity(size_t bootstrap_len) {
    size_t fixed = sizeof handover_key + sizeof handover_bootstrap + sizeof handover_end +
                   tsh_base64_length(TSH_ADMIN_KEY_BYTES) + 1;
    if (bootstrap_len > (SIZE_MAX - fixed) / 6) {
        return 0;
    }
    return fixed + bootstrap_len * 6;
}

static int append(char *out, size_t cap, size_t *o, const char *s, size_t n) {
    if (*o >= cap || cap - *o <= n) {
        return -1;
    }
    memcpy(out + *o, s, n);
    *o += n;
    out[*o] = '\0';
    return 0;
}

int tsh_handover_line(const unsigned char *key, const char *bootstrap, char *out, size_t cap,
                      size_t *out_len) {
    size_t o = 0;
    size_t written = 0;
    size_t key_len = tsh_base64_length(TSH_ADMIN_KEY_BYTES);
    if (cap == 0) {
        return -1;
    }
    out[0] = '\0';
    if (append(out, cap, &o, handover_key, sizeof handover_key - 1) != 0) {
        return -1;
    }
    // The base64 goes straight into out, so no other buffer holds the key.
    if (tsh_base64_encode(key, TSH_ADMIN_KEY_BYTES, out + o, cap - o) != 0) {
        tsh_secure_zero(out, cap);
        return -1;
    }
    o += key_len;
    if (append(out, cap, &o, handover_bootstrap, sizeof handover_bootstrap - 1) != 0 ||
        tsh_json_escape(bootstrap, strlen(bootstrap), out + o, cap - o, &written) != 0) {
        tsh_secure_zero(out, cap);
        return -1;
    }
    o += written;
    if (append(out, cap, &o, handover_end, sizeof handover_end - 1) != 0) {
        tsh_secure_zero(out, cap);
        return -1;
    }
    if (out_len) {
        *out_len = o;
    }
    return 0;
}

// ---- the status line -----------------------------------------------------

typedef struct {
    const char *s;
    size_t n;
    size_t i;
} cursor;

static void skip_space(cursor *c) {
    while (c->i < c->n &&
           (c->s[c->i] == ' ' || c->s[c->i] == '\t' || c->s[c->i] == '\r' || c->s[c->i] == '\n')) {
        c->i++;
    }
}

static int hex_value(char ch) {
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
        return ch - 'a' + 10;
    }
    if (ch >= 'A' && ch <= 'F') {
        return ch - 'A' + 10;
    }
    return -1;
}

static int read_hex4(cursor *c, unsigned long *value) {
    unsigned long v = 0;
    int k;
    if (c->n - c->i < 4) {
        return -1;
    }
    for (k = 0; k < 4; k++) {
        int h = hex_value(c->s[c->i++]);
        if (h < 0) {
            return -1;
        }
        v = (v << 4) | (unsigned long)h;
    }
    *value = v;
    return 0;
}

// Appends a byte to the decoded string; *len counts every byte, also those
// that no longer fit (the string is cut, NUL terminated).
static void put_byte(char *out, size_t cap, size_t *len, unsigned char b) {
    if (out && cap > 0 && *len + 1 < cap) {
        out[*len] = (char)b;
        out[*len + 1] = '\0';
    }
    (*len)++;
}

static void put_code_point(char *out, size_t cap, size_t *len, unsigned long cp) {
    if (cp < 0x80) {
        put_byte(out, cap, len, (unsigned char)cp);
    } else if (cp < 0x800) {
        put_byte(out, cap, len, (unsigned char)(0xC0 | (cp >> 6)));
        put_byte(out, cap, len, (unsigned char)(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        put_byte(out, cap, len, (unsigned char)(0xE0 | (cp >> 12)));
        put_byte(out, cap, len, (unsigned char)(0x80 | ((cp >> 6) & 0x3F)));
        put_byte(out, cap, len, (unsigned char)(0x80 | (cp & 0x3F)));
    } else {
        put_byte(out, cap, len, (unsigned char)(0xF0 | (cp >> 18)));
        put_byte(out, cap, len, (unsigned char)(0x80 | ((cp >> 12) & 0x3F)));
        put_byte(out, cap, len, (unsigned char)(0x80 | ((cp >> 6) & 0x3F)));
        put_byte(out, cap, len, (unsigned char)(0x80 | (cp & 0x3F)));
    }
}

// Reads a JSON string at the cursor (on its opening quote) into out (may be
// NULL), cut to cap; *len gets its full decoded length. Returns 0 or -1.
static int read_string(cursor *c, char *out, size_t cap, size_t *len) {
    *len = 0;
    if (out && cap > 0) {
        out[0] = '\0';
    }
    if (c->i >= c->n || c->s[c->i] != '"') {
        return -1;
    }
    c->i++;
    while (c->i < c->n) {
        unsigned char ch = (unsigned char)c->s[c->i++];
        if (ch == '"') {
            return 0;
        }
        if (ch < 0x20) {
            return -1;
        }
        if (ch != '\\') {
            put_byte(out, cap, len, ch);
            continue;
        }
        if (c->i >= c->n) {
            return -1;
        }
        ch = (unsigned char)c->s[c->i++];
        switch (ch) {
        case '"':
        case '\\':
        case '/':
            put_byte(out, cap, len, ch);
            break;
        case 'b':
            put_byte(out, cap, len, '\b');
            break;
        case 'f':
            put_byte(out, cap, len, '\f');
            break;
        case 'n':
            put_byte(out, cap, len, '\n');
            break;
        case 'r':
            put_byte(out, cap, len, '\r');
            break;
        case 't':
            put_byte(out, cap, len, '\t');
            break;
        case 'u': {
            unsigned long cp;
            if (read_hex4(c, &cp) != 0) {
                return -1;
            }
            if (cp >= 0xD800 && cp <= 0xDBFF && c->n - c->i >= 6 && c->s[c->i] == '\\' &&
                c->s[c->i + 1] == 'u') {
                unsigned long low;
                size_t at = c->i;
                c->i += 2;
                if (read_hex4(c, &low) != 0) {
                    return -1;
                }
                if (low >= 0xDC00 && low <= 0xDFFF) {
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                } else {
                    c->i = at;
                    cp = 0xFFFD;
                }
            } else if (cp >= 0xD800 && cp <= 0xDFFF) {
                cp = 0xFFFD;
            }
            put_code_point(out, cap, len, cp);
            break;
        }
        default:
            return -1;
        }
    }
    return -1;
}

// Skips the literal word at the cursor.
static int skip_word(cursor *c, const char *word) {
    size_t n = strlen(word);
    if (c->n - c->i < n || memcmp(c->s + c->i, word, n) != 0) {
        return -1;
    }
    c->i += n;
    return 0;
}

static int skip_number(cursor *c) {
    size_t start = c->i;
    if (c->i < c->n && c->s[c->i] == '-') {
        c->i++;
    }
    while (c->i < c->n) {
        char ch = c->s[c->i];
        if ((ch >= '0' && ch <= '9') || ch == '.' || ch == 'e' || ch == 'E' || ch == '+' ||
            ch == '-') {
            c->i++;
        } else {
            break;
        }
    }
    return c->i > start && (c->s[c->i - 1] >= '0' && c->s[c->i - 1] <= '9') ? 0 : -1;
}

static int skip_value(cursor *c, int depth);

static int skip_container(cursor *c, int depth, char close) {
    int first = 1;
    c->i++;
    for (;;) {
        skip_space(c);
        if (c->i >= c->n) {
            return -1;
        }
        if (c->s[c->i] == close && first) {
            c->i++;
            return 0;
        }
        if (close == '}') {
            size_t len;
            if (read_string(c, NULL, 0, &len) != 0) {
                return -1;
            }
            skip_space(c);
            if (c->i >= c->n || c->s[c->i] != ':') {
                return -1;
            }
            c->i++;
        }
        if (skip_value(c, depth + 1) != 0) {
            return -1;
        }
        skip_space(c);
        if (c->i >= c->n) {
            return -1;
        }
        if (c->s[c->i] == ',') {
            c->i++;
            first = 0;
            continue;
        }
        if (c->s[c->i] == close) {
            c->i++;
            return 0;
        }
        return -1;
    }
}

static int skip_value(cursor *c, int depth) {
    size_t len;
    if (depth > 32) {
        return -1;
    }
    skip_space(c);
    if (c->i >= c->n) {
        return -1;
    }
    switch (c->s[c->i]) {
    case '"':
        return read_string(c, NULL, 0, &len);
    case '{':
        return skip_container(c, depth, '}');
    case '[':
        return skip_container(c, depth, ']');
    case 't':
        return skip_word(c, "true");
    case 'f':
        return skip_word(c, "false");
    case 'n':
        return skip_word(c, "null");
    default:
        return skip_number(c);
    }
}

static int is_name(const char *s, size_t len, const char *name) {
    return len == strlen(name) && strcmp(s, name) == 0;
}

void tsh_parse_status(const char *line, size_t n, tsh_status *out) {
    cursor c;
    char status[32];
    size_t status_len = 0;
    int have_status = 0;
    int first = 1;

    memset(out, 0, sizeof *out);
    out->kind = TSH_STATUS_NOT_READY;
    status[0] = '\0';
    c.s = line;
    c.n = n;
    c.i = 0;

    skip_space(&c);
    if (c.i >= c.n || c.s[c.i] != '{') {
        return;
    }
    c.i++;
    for (;;) {
        char key[32];
        size_t key_len;
        skip_space(&c);
        if (c.i >= c.n) {
            goto not_ready;
        }
        if (c.s[c.i] == '}' && first) {
            c.i++;
            break;
        }
        if (read_string(&c, key, sizeof key, &key_len) != 0) {
            goto not_ready;
        }
        skip_space(&c);
        if (c.i >= c.n || c.s[c.i] != ':') {
            goto not_ready;
        }
        c.i++;
        skip_space(&c);
        if (is_name(key, key_len, "status") && c.i < c.n && c.s[c.i] == '"') {
            if (read_string(&c, status, sizeof status, &status_len) != 0) {
                goto not_ready;
            }
            have_status = 1;
        } else if (is_name(key, key_len, "code") && c.i < c.n && c.s[c.i] == '"') {
            size_t len;
            if (read_string(&c, out->code, sizeof out->code, &len) != 0) {
                goto not_ready;
            }
        } else if (is_name(key, key_len, "message") && c.i < c.n && c.s[c.i] == '"') {
            size_t len;
            if (read_string(&c, out->message, sizeof out->message, &len) != 0) {
                goto not_ready;
            }
        } else if (skip_value(&c, 1) != 0) {
            goto not_ready;
        }
        skip_space(&c);
        if (c.i >= c.n) {
            goto not_ready;
        }
        if (c.s[c.i] == ',') {
            c.i++;
            first = 0;
            continue;
        }
        if (c.s[c.i] == '}') {
            c.i++;
            break;
        }
        goto not_ready;
    }
    skip_space(&c);
    if (c.i != c.n || !have_status) {
        goto not_ready;
    }
    if (is_name(status, status_len, "ready")) {
        out->kind = TSH_STATUS_READY;
    } else if (is_name(status, status_len, "error")) {
        out->kind = TSH_STATUS_ERROR;
    } else if (is_name(status, status_len, "already_running")) {
        out->kind = TSH_STATUS_ALREADY_RUNNING;
    } else {
        goto not_ready;
    }
    if (out->kind != TSH_STATUS_ERROR) {
        out->code[0] = '\0';
        out->message[0] = '\0';
    }
    return;

not_ready:
    memset(out, 0, sizeof *out);
    out->kind = TSH_STATUS_NOT_READY;
}

const char *tsh_status_kind_name(tsh_status_kind kind) {
    switch (kind) {
    case TSH_STATUS_READY:
        return "ready";
    case TSH_STATUS_ERROR:
        return "error";
    case TSH_STATUS_ALREADY_RUNNING:
        return "already_running";
    case TSH_STATUS_NOT_READY:
    default:
        return "not_ready";
    }
}

// ---- command line and paths ----------------------------------------------

int tsh_quote_executable(const wchar_t *path, wchar_t *out, size_t cap) {
    size_t n = wcslen(path);
    if (n == 0 || wcschr(path, L'"') != NULL || cap < n + 3) {
        return -1;
    }
    // CreateProcessW reads the first word up to the next quote, backslashes
    // as they are; a path holds no quote, so this is all.
    out[0] = L'"';
    memcpy(out + 1, path, n * sizeof(wchar_t));
    out[n + 1] = L'"';
    out[n + 2] = L'\0';
    return 0;
}

int tsh_sibling_path(const wchar_t *path, const wchar_t *name, wchar_t *out, size_t cap) {
    size_t n = wcslen(path);
    size_t folder = 0;
    size_t name_len = wcslen(name);
    size_t i;
    for (i = 0; i < n; i++) {
        if (path[i] == L'\\' || path[i] == L'/' || path[i] == L':') {
            folder = i + 1;
        }
    }
    if (cap < folder + name_len + 1) {
        return -1;
    }
    memcpy(out, path, folder * sizeof(wchar_t));
    memcpy(out + folder, name, name_len * sizeof(wchar_t));
    out[folder + name_len] = L'\0';
    return 0;
}

int tsh_service_executable_path(const wchar_t *host_path, wchar_t *out, size_t cap) {
    return tsh_sibling_path(host_path, TSH_SERVICE_EXECUTABLE, out, cap);
}
