// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause
//
// The tests of the host's portable parts (ctest): base64, JSON escaping, the
// handover line, the status lines, the quoted executable and the paths.
// Exits 1 when a check fails.
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#include "host_logic.h"

static int failures;
static int checks;

static void check(int ok, const char *what, int line) {
    checks++;
    if (!ok) {
        failures++;
        printf("FAIL %s:%d: %s\n", __FILE__, line, what);
    }
}

#define CHECK(cond) check((cond) ? 1 : 0, #cond, __LINE__)

static void test_base64(void) {
    static const struct {
        const char *in;
        const char *out;
    } vectors[] = {{"", ""},         {"f", "Zg=="},         {"fo", "Zm8="},
                   {"foo", "Zm9v"},  {"foob", "Zm9vYg=="},  {"fooba", "Zm9vYmE="},
                   {"foobar", "Zm9vYmFy"}};
    char out[64];
    unsigned char key[TSH_ADMIN_KEY_BYTES];
    size_t i;
    for (i = 0; i < sizeof vectors / sizeof vectors[0]; i++) {
        size_t n = strlen(vectors[i].in);
        CHECK(tsh_base64_length(n) == strlen(vectors[i].out));
        CHECK(tsh_base64_encode((const unsigned char *)vectors[i].in, n, out, sizeof out) == 0);
        CHECK(strcmp(out, vectors[i].out) == 0);
    }
    for (i = 0; i < sizeof key; i++) {
        key[i] = (unsigned char)i;
    }
    CHECK(tsh_base64_encode(key, sizeof key, out, sizeof out) == 0);
    CHECK(strcmp(out, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=") == 0);
    // 44 characters and the NUL: 44 is one short.
    CHECK(tsh_base64_encode(key, sizeof key, out, 44) == -1);
    CHECK(tsh_base64_encode(key, sizeof key, out, 45) == 0);
}

static void test_json_escape(void) {
    char out[128];
    size_t len = 0;
    const char *path = "C:\\Users\\Jo \"x\"\\a b";
    CHECK(tsh_json_escape(path, strlen(path), out, sizeof out, &len) == 0);
    CHECK(strcmp(out, "C:\\\\Users\\\\Jo \\\"x\\\"\\\\a b") == 0);
    CHECK(len == strlen(out));

    {
        const char ctl[] = "a\tb\nc\rd\be\ff\001g\037h\x7f";
        CHECK(tsh_json_escape(ctl, sizeof ctl - 1, out, sizeof out, &len) == 0);
        CHECK(strcmp(out, "a\\tb\\nc\\rd\\be\\ff\\u0001g\\u001fh\x7f") == 0);
    }
    {
        // UTF-8 stays as it is.
        const char *utf8 = "C:\\Users\\J\xc3\xb6rg";
        CHECK(tsh_json_escape(utf8, strlen(utf8), out, sizeof out, &len) == 0);
        CHECK(strcmp(out, "C:\\\\Users\\\\J\xc3\xb6rg") == 0);
    }
    {
        // An embedded NUL.
        const char nul[] = {'a', '\0', 'b'};
        CHECK(tsh_json_escape(nul, sizeof nul, out, sizeof out, &len) == 0);
        CHECK(strcmp(out, "a\\u0000b") == 0);
    }
    // Too small: "ab" needs 3 bytes.
    CHECK(tsh_json_escape("ab", 2, out, 2, &len) == -1);
    CHECK(tsh_json_escape("ab", 2, out, 3, &len) == 0);
    CHECK(tsh_json_escape("\"", 1, out, 2, &len) == -1);
    CHECK(tsh_json_escape("", 0, out, 1, &len) == 0 && out[0] == '\0' && len == 0);
    CHECK(tsh_json_escape("", 0, out, 0, &len) == -1);
}

static void test_handover(void) {
    unsigned char key[TSH_ADMIN_KEY_BYTES];
    char out[512];
    size_t len = 0;
    size_t i;
    const char *bootstrap = "C:\\Users\\Jo \"x\"\\a b\\bootstrap.yaml";
    const char *expected =
        "{\"adminKey\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\","
        "\"bootstrap\":\"C:\\\\Users\\\\Jo \\\"x\\\"\\\\a b\\\\bootstrap.yaml\","
        "\"starterPid\":0}\n";
    size_t cap = tsh_handover_line_capacity(strlen(bootstrap));
    for (i = 0; i < sizeof key; i++) {
        key[i] = (unsigned char)i;
    }
    CHECK(cap > strlen(expected));
    CHECK(cap <= sizeof out);
    CHECK(tsh_handover_line(key, bootstrap, out, cap, &len) == 0);
    CHECK(strcmp(out, expected) == 0);
    CHECK(len == strlen(expected));
    // Exactly the length plus the NUL fits; one less does not, and the
    // buffer is zeroed then.
    CHECK(tsh_handover_line(key, bootstrap, out, strlen(expected) + 1, &len) == 0);
    CHECK(tsh_handover_line(key, bootstrap, out, strlen(expected), &len) == -1);
    CHECK(out[0] == '\0' && out[20] == '\0');
    CHECK(tsh_handover_line(key, bootstrap, out, 30, &len) == -1);
    CHECK(tsh_handover_line(key, bootstrap, out, 0, &len) == -1);
    // The worst case: every byte a control character.
    {
        char ctl[17];
        memset(ctl, 1, 16);
        ctl[16] = '\0';
        cap = tsh_handover_line_capacity(16);
        CHECK(cap <= sizeof out);
        CHECK(tsh_handover_line(key, ctl, out, cap, &len) == 0);
    }
    CHECK(tsh_handover_line_capacity((size_t)-1) == 0);

    tsh_secure_zero(out, sizeof out);
    for (i = 0; i < sizeof out; i++) {
        if (out[i] != 0) {
            break;
        }
    }
    CHECK(i == sizeof out);
}

static tsh_status parse(const char *line) {
    tsh_status s;
    tsh_parse_status(line, strlen(line), &s);
    return s;
}

static void test_status(void) {
    tsh_status s;

    s = parse("{\"status\":\"ready\",\"identity\":\"AAECAw==\"}");
    CHECK(s.kind == TSH_STATUS_READY);
    CHECK(s.code[0] == '\0');
    s = parse("{\"identity\":\"AAECAw==\",\"status\":\"ready\"}\r");
    CHECK(s.kind == TSH_STATUS_READY);
    s = parse("  { \"status\" : \"ready\" , \"identity\" : \"x\" }  ");
    CHECK(s.kind == TSH_STATUS_READY);
    s = parse("{\"status\":\"ready\",\"extra\":{\"a\":[1,2,{\"b\":null}],\"c\":[]},"
              "\"n\":-1.5e3,\"t\":true,\"f\":false,\"e\":{}}");
    CHECK(s.kind == TSH_STATUS_READY);

    s = parse("{\"status\":\"error\",\"code\":\"handover\",\"message\":\"no handover\"}");
    CHECK(s.kind == TSH_STATUS_ERROR);
    CHECK(strcmp(s.code, "handover") == 0);
    CHECK(strcmp(s.message, "no handover") == 0);
    s = parse("{\"status\":\"error\",\"code\":\"data_directory\","
              "\"message\":\"a \\\"q\\\" \\u00e9 \\ud83d\\ude00 \\n\"}");
    CHECK(s.kind == TSH_STATUS_ERROR);
    CHECK(strcmp(s.code, "data_directory") == 0);
    CHECK(strcmp(s.message, "a \"q\" \xc3\xa9 \xf0\x9f\x98\x80 \n") == 0);
    s = parse("{\"status\":\"error\"}");
    CHECK(s.kind == TSH_STATUS_ERROR);
    CHECK(s.code[0] == '\0');
    {
        // A code longer than the buffer is cut, still terminated.
        char line[300];
        char code[201];
        memset(code, 'x', 200);
        code[200] = '\0';
        snprintf(line, sizeof line, "{\"status\":\"error\",\"code\":\"%s\"}", code);
        s = parse(line);
        CHECK(s.kind == TSH_STATUS_ERROR);
        CHECK(strlen(s.code) == sizeof s.code - 1);
    }

    s = parse("{\"status\":\"already_running\"}");
    CHECK(s.kind == TSH_STATUS_ALREADY_RUNNING);

    // Not ready.
    CHECK(parse("").kind == TSH_STATUS_NOT_READY);
    CHECK(parse("not json").kind == TSH_STATUS_NOT_READY);
    CHECK(parse("{}").kind == TSH_STATUS_NOT_READY);
    CHECK(parse("{\"status\":\"starting\"}").kind == TSH_STATUS_NOT_READY);
    CHECK(parse("{\"status\":\"READY\"}").kind == TSH_STATUS_NOT_READY);
    CHECK(parse("{\"status\":\"ready\"").kind == TSH_STATUS_NOT_READY);
    CHECK(parse("{\"status\":\"ready\"} x").kind == TSH_STATUS_NOT_READY);
    CHECK(parse("{\"status\":\"ready\",}").kind == TSH_STATUS_NOT_READY);
    CHECK(parse("{\"status\":ready}").kind == TSH_STATUS_NOT_READY);
    CHECK(parse("{\"status\":1}").kind == TSH_STATUS_NOT_READY);
    CHECK(parse("{\"status\":\"rea\\u0064y\"}").kind == TSH_STATUS_READY);
    CHECK(parse("{\"status\":\"ready\\u0000\"}").kind == TSH_STATUS_NOT_READY);
    CHECK(parse("{\"status\":\"ready\",\"x\":[1,}").kind == TSH_STATUS_NOT_READY);
    CHECK(parse("{\"status\":\"ready\",\"x\":\"a\tb\"}").kind == TSH_STATUS_NOT_READY);
    CHECK(parse("[\"status\",\"ready\"]").kind == TSH_STATUS_NOT_READY);
    CHECK(parse("{\"status\":\"ready\",\"x\":-}").kind == TSH_STATUS_NOT_READY);
    {
        // Nesting deeper than the reader follows.
        char deep[200];
        size_t i;
        size_t o = 0;
        o += (size_t)snprintf(deep, sizeof deep, "{\"status\":\"ready\",\"x\":");
        for (i = 0; i < 40; i++) {
            deep[o++] = '[';
        }
        for (i = 0; i < 40; i++) {
            deep[o++] = ']';
        }
        deep[o++] = '}';
        deep[o] = '\0';
        CHECK(parse(deep).kind == TSH_STATUS_NOT_READY);
    }
    {
        // Only n bytes are read.
        const char *line = "{\"status\":\"ready\"}garbage";
        tsh_parse_status(line, 18, &s);
        CHECK(s.kind == TSH_STATUS_READY);
    }

    CHECK(strcmp(tsh_status_kind_name(TSH_STATUS_READY), "ready") == 0);
    CHECK(strcmp(tsh_status_kind_name(TSH_STATUS_ERROR), "error") == 0);
    CHECK(strcmp(tsh_status_kind_name(TSH_STATUS_ALREADY_RUNNING), "already_running") == 0);
    CHECK(strcmp(tsh_status_kind_name(TSH_STATUS_NOT_READY), "not_ready") == 0);
}

static void test_quote(void) {
    wchar_t out[128];
    CHECK(tsh_quote_executable(L"C:\\Program Files\\Tom\\tom_secrets_service.exe", out, 128) == 0);
    CHECK(wcscmp(out, L"\"C:\\Program Files\\Tom\\tom_secrets_service.exe\"") == 0);
    CHECK(tsh_quote_executable(L"a.exe", out, 8) == 0);
    CHECK(wcscmp(out, L"\"a.exe\"") == 0);
    CHECK(tsh_quote_executable(L"a.exe", out, 7) == -1);
    CHECK(tsh_quote_executable(L"", out, 128) == -1);
    CHECK(tsh_quote_executable(L"C:\\a\"b.exe", out, 128) == -1);
}

static void test_paths(void) {
    wchar_t out[128];
    CHECK(tsh_service_executable_path(L"C:\\Program Files\\Tom\\tom-secrets-service-host.exe",
                                      out, 128) == 0);
    CHECK(wcscmp(out, L"C:\\Program Files\\Tom\\tom_secrets_service.exe") == 0);
    CHECK(tsh_sibling_path(L"C:/data/tsm/bootstrap.yaml", L"host.log", out, 128) == 0);
    CHECK(wcscmp(out, L"C:/data/tsm/host.log") == 0);
    CHECK(tsh_sibling_path(L"\\\\?\\C:\\long\\bootstrap.yaml", L"host.log", out, 128) == 0);
    CHECK(wcscmp(out, L"\\\\?\\C:\\long\\host.log") == 0);
    CHECK(tsh_sibling_path(L"C:bootstrap.yaml", L"host.log", out, 128) == 0);
    CHECK(wcscmp(out, L"C:host.log") == 0);
    CHECK(tsh_sibling_path(L"bootstrap.yaml", L"host.log", out, 128) == 0);
    CHECK(wcscmp(out, L"host.log") == 0);
    CHECK(tsh_sibling_path(L"C:\\a\\", L"x", out, 128) == 0);
    CHECK(wcscmp(out, L"C:\\a\\x") == 0);
    // "C:\a\x" and the NUL: 7.
    CHECK(tsh_sibling_path(L"C:\\a\\b", L"x", out, 7) == 0);
    CHECK(tsh_sibling_path(L"C:\\a\\b", L"x", out, 6) == -1);
}

int main(void) {
    test_base64();
    test_json_escape();
    test_handover();
    test_status();
    test_quote();
    test_paths();
    printf("%d checks, %d failed\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
