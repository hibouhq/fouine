#include "kernel_mock.h"

#ifdef CONFIG_ARM64_VENDOR_EXT
long tp_arm64_unbounded_alloc(const void __user *uptr)
{
    size_t sz = 0;
    if (copy_from_user(&sz, uptr, sizeof(sz)))
        return -EFAULT;
    void *p = kmalloc(sz, GFP_KERNEL);
    kfree(p);
    return 0;
}

struct drv_ctx *tp_arm64_sizeof_ptr(void)
{
    struct drv_ctx *cfg;
    cfg = kzalloc(sizeof(cfg), GFP_KERNEL);
    return cfg;
}
#endif

