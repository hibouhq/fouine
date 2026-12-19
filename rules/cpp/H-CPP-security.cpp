#include <cstdio>
#include <cstdlib>

void temporary_path(char *buffer) {
    // ruleid: H-CPP-007
    std::tmpnam(buffer);
}

void choose_values() {
    // ruleid: H-CPP-008
    int accessToken = std::rand();
    // ok: H-CPP-008
    int jitter = std::rand();
}
