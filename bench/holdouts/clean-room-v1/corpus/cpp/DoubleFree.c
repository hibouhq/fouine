#include <stdlib.h>

void bad_free(void *ptr) {
    free(ptr);
    free(ptr);
}
