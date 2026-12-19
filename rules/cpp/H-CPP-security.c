#include <openssl/ssl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void bad_double_free_direct(char *buf) {
    // ruleid: H-CPP-005
    free(buf);
    free(buf);
}

void bad_double_free_spaced(char *p, int x) {
    // ruleid: H-CPP-005
    free(p);
    x += 1;
    free(p);
}

void safe_reassigned(char *buf) {
    // ok: H-CPP-005
    free(buf);
    buf = malloc(16);
    free(buf);
}

void safe_early_return(char *buf) {
    // ok: H-CPP-005
    free(buf);
    return;
    free(buf);
}

void unsafe_string_copy(char *dst, const char *src) {
    // ruleid: H-CPP-006
    strcpy(dst, src);
    // ruleid: H-CPP-006
    gets(dst);
    // ruleid: H-CPP-006
    sprintf(dst, "%s", src);
    // ok: H-CPP-006
    snprintf(dst, 16, "%s", src);
}

void format_string(char *dst, const char *src, va_list args) {
    // ruleid: H-CPP-006
    vsprintf(dst, "%s", args);
    // ruleid: H-CPP-006
    strcat(dst, src);
    // ok: H-CPP-006
    vsnprintf(dst, 32, "%s", args);
}

void temporary_paths(char *path, char *buffer) {
    // ruleid: H-CPP-007
    mktemp(path);
    // ruleid: H-CPP-007
    tmpnam(buffer);
    // ruleid: H-CPP-007
    tempnam("/tmp", "report");
    // ok: H-CPP-007
    mkstemp(path);
}

void choose_values(void) {
    // ruleid: H-CPP-008
    int session_token = rand();
    // ok: H-CPP-008
    int jitter = rand();
}

void configure_peer(SSL_CTX *ctx, SSL *connection) {
    // ruleid: H-CPP-009
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    // ruleid: H-CPP-009
    SSL_set_verify(connection, SSL_VERIFY_NONE, NULL);
    // ok: H-CPP-009
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
}

void shell_and_stack(const char *cmd, size_t n) {
    // ruleid: H-CPP-010
    system(cmd);
    // ruleid: H-CPP-010
    popen(cmd, "r");
    // ok: H-CPP-010
    system("true");
    // ok: H-CPP-010
    popen("date", "r");

    // ruleid: H-CPP-011
    void *a = alloca(n);
    // ruleid: H-CPP-011
    void *b = __builtin_alloca(n);
    // ok: H-CPP-011
    void *c = malloc(n);
    free(c);
    (void)a;
    (void)b;
}

void curl_and_xml(void *curl, const char *buf, int len, const char *file) {
    // ruleid: H-CPP-012
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS, CURLPROTO_ALL);
    // ok: H-CPP-012
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTPS);

    // ruleid: H-CPP-013
    xmlReadMemory(buf, len, NULL, NULL, XML_PARSE_NOENT);
    // ruleid: H-CPP-013
    xmlReadFile(file, NULL, XML_PARSE_NOENT);
    // ok: H-CPP-013
    xmlReadFile(file, NULL, XML_PARSE_NONET);
}
