#ifndef KERNEL_MOCK_H
#define KERNEL_MOCK_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __CHECKER__
# define __user __attribute__((noderef, address_space(__user)))
#else
# define __user
#endif

#define GFP_KERNEL 0
#define EINVAL 22
#define ENOMEM 12
#define EFAULT 14
#define MAX_ERRNO 4095

#define IS_ERR_VALUE(x) ((unsigned long)(void *)(x) >= (unsigned long)-MAX_ERRNO)
static inline long IS_ERR(const void *ptr) { return IS_ERR_VALUE(ptr); }
static inline long PTR_ERR(const void *ptr) { return (long)ptr; }
static inline void *ERR_PTR(long error) { return (void *)error; }

#define min_t(type, x, y) ({ type __x = (x); type __y = (y); __x < __y ? __x : __y; })

struct drv_req {
    size_t len;
    char cmd[64];
};

struct drv_ctx {
    int id;
    char name[32];
};

unsigned long copy_from_user(void *to, const void __user *from, unsigned long n);
void *kmalloc(size_t size, int flags);
void *kzalloc(size_t size, int flags);
void kfree(const void *objp);
int call_usermodehelper(const char *path, char **argv, char **envp, int wait);
int printk(const char *fmt, ...);

void helper_raw_user_read(const char __user *p);
void *helper_alloc_from_len(size_t sz);
void helper_memcpy_len(void *dst, const void *src, size_t n);

#endif

