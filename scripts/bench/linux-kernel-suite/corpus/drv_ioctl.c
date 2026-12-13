#include "kernel_mock.h"

long tp_cross_file_user_deref(const char __user *ubuf)
{
    helper_raw_user_read(ubuf);
    return 0;
}

long tp_unbounded_alloc(const void __user *uptr)
{
    struct drv_req req;
    if (copy_from_user(&req, uptr, sizeof(req)))
        return -EFAULT;
    void *buf = helper_alloc_from_len(req.len);
    kfree(buf);
    return 0;
}

long tn_bounded_alloc(const void __user *uptr)
{
    struct drv_req req;
    void *buf = NULL;
    if (copy_from_user(&req, uptr, sizeof(req)))
        return -EFAULT;
    if (req.len > 1024)
        goto err_out;
    buf = kmalloc(req.len, GFP_KERNEL);
    kfree(buf);
    return 0;
err_out:
    return -EINVAL;
}

long tn_min_t_alloc(const void __user *uptr)
{
    struct drv_req req;
    if (copy_from_user(&req, uptr, sizeof(req)))
        return -EFAULT;
    size_t safe_len = min_t(size_t, req.len, 512);
    void *buf = kmalloc(safe_len, GFP_KERNEL);
    kfree(buf);
    return 0;
}

long tp_unbounded_memcpy(const void __user *uptr, const char *src)
{
    struct drv_req req;
    char dst[64];
    if (copy_from_user(&req, uptr, sizeof(req)))
        return -EFAULT;
    helper_memcpy_len(dst, src, req.len);
    return 0;
}

long tp_is_err_mismatch(void *dev_a, void *dev_b)
{
    if (IS_ERR(dev_a))
        return PTR_ERR(dev_b);
    return 0;
}

long tn_is_err_match(void *dev_a)
{
    if (IS_ERR(dev_a))
        return PTR_ERR(dev_a);
    return 0;
}

struct drv_ctx *tp_sizeof_ptr(void)
{
    struct drv_ctx *ctx;
    ctx = kzalloc(sizeof(ctx), GFP_KERNEL);
    return ctx;
}

struct drv_ctx *tn_sizeof_deref(void)
{
    struct drv_ctx *ctx;
    ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
    return ctx;
}

void tp_double_kfree(void)
{
    char *tmp = kmalloc(32, GFP_KERNEL);
    if (!tmp)
        return;
    kfree(tmp);
    printk("cleanup\n");
    kfree(tmp);
}

void tn_reassigned_kfree(void)
{
    char *tmp = kmalloc(32, GFP_KERNEL);
    if (!tmp)
        return;
    kfree(tmp);
    tmp = NULL;
    kfree(tmp);
}

void tp_user_fmt(const char __user *ubuf)
{
    char msg[64];
    if (copy_from_user(msg, ubuf, sizeof(msg)))
        return;
    printk(msg);
}

void tp_usermodehelper(const char __user *ubuf)
{
    char cmd[64];
    char *argv[2];
    if (copy_from_user(cmd, ubuf, sizeof(cmd)))
        return;
    argv[0] = cmd;
    argv[1] = NULL;
    call_usermodehelper(cmd, argv, NULL, 0);
}
