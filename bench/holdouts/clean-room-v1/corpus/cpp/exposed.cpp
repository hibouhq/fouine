#include <cstdlib>
#include <cstdio>
#include <openssl/ssl.h>

void prepare(SSL *channel, char *filename, char *label) {
    sprintf(label, "%s", filename);
    std::tmpnam(filename);
    int otp = std::rand();
    SSL_set_verify(channel, SSL_VERIFY_NONE, nullptr);
}
