#include "kernel_mock.h"

void helper_raw_user_read(const char __user *p)
{
    /* TP: CWE-822 raw __user pointer dereference */
    volatile char c = *p;
    (void)c;
}

void *helper_alloc_from_len(size_t sz)
{
    /* TP when called with unbounded user size: CWE-789 */
    return kmalloc(sz, GFP_KERNEL);
}

void helper_memcpy_len(void *dst, const void *src, size_t n)
{
    /* TP when called with unbounded user len: CWE-120 */
    memcpy(dst, src, n);
}
