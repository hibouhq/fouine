CC ?= gcc
CFLAGS ?= -O2 -Wall -Iinclude
SRCS = drv_helper.c drv_ioctl.c arm64_vendor_drv.c
OBJS = $(SRCS:.c=.o)

all: $(OBJS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS)
