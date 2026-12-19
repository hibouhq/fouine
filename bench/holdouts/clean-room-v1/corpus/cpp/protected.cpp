#include <cstdlib>
#include <cstdio>
#include <openssl/ssl.h>

void prepare(SSL *channel, char *filename, char *label) {
    std::snprintf(label, 24, "%s", filename);
    mkstemp(filename);
    int delay = std::rand();
    SSL_set_verify(channel, SSL_VERIFY_PEER, nullptr);
}
