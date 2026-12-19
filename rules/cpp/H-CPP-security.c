#include <stdlib.h>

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
