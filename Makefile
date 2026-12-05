CLANG ?= clang
CC ?= gcc
CFLAGS = -O2 -Wall
BPF_CFLAGS = -O2 -g -Wall -target bpf -D__TARGET_ARCH_x86

all: p1_kern.o p1_loader p2_kern.o p2_loader

p1_kern.o: p1_kern.c
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

p1_loader: p1_user.c
	$(CC) $(CFLAGS) -o $@ $< -lbpf

p2_kern.o: p2_kern.c
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

p2_loader: p2_user.c
	$(CC) $(CFLAGS) -o $@ $< -lbpf

clean:
	rm -f p1_kern.o p1_loader p2_kern.o p2_loader

.PHONY: all clean
