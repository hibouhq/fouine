#include <stdlib.h>

void good_free(void *ptr) {
    free(ptr);
    ptr = NULL;
}
