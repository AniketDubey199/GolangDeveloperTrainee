/* Userspace loader for problem 1.
 * Usage: sudo ./p1_loader <ifname> [port]
 * Example: sudo ./p1_loader lo 4040
 */
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <linux/if_link.h>

static volatile sig_atomic_t exiting;

static void on_sig(int sig)
{
    (void)sig;
    exiting = 1;
}

int main(int argc, char **argv)
{
    const char *ifname;
    __u16 port = 4040;
    __u32 key = 0;
    int ifindex, map_fd, prog_fd, err;
    struct bpf_object *obj = NULL;
    struct bpf_program *prog = NULL;

    if (argc < 2) {
        fprintf(stderr, "Usage: %s <ifname> [port]\n", argv[0]);
        return 1;
    }
    ifname = argv[1];
    if (argc >= 3)
        port = (__u16)atoi(argv[2]);

    ifindex = if_nametoindex(ifname);
    if (!ifindex) {
        fprintf(stderr, "Unknown interface: %s\n", ifname);
        return 1;
    }

    obj = bpf_object__open_file("p1_kern.o", NULL);
    if (libbpf_get_error(obj)) {
        fprintf(stderr, "Failed to open BPF object: %s\n", strerror(errno));
        return 1;
    }

    err = bpf_object__load(obj);
    if (err) {
        fprintf(stderr, "Failed to load BPF object: %s\n", strerror(-err));
        bpf_object__close(obj);
        return 1;
    }

    prog = bpf_object__find_program_by_name(obj, "xdp_drop_tcp_port");
    if (!prog) {
        fprintf(stderr, "Program not found\n");
        bpf_object__close(obj);
        return 1;
    }
    prog_fd = bpf_program__fd(prog);

    /* configure port */
    map_fd = bpf_object__find_map_fd_by_name(obj, "blocked_port");
    if (map_fd < 0) {
        fprintf(stderr, "Map not found\n");
        bpf_object__close(obj);
        return 1;
    }
    err = bpf_map_update_elem(map_fd, &key, &port, BPF_ANY);
    if (err) {
        fprintf(stderr, "Failed to set port: %s\n", strerror(-err));
        bpf_object__close(obj);
        return 1;
    }

    err = bpf_xdp_attach(ifindex, prog_fd, XDP_FLAGS_SKB_MODE, NULL);
    if (err) {
        fprintf(stderr, "Failed to attach XDP: %s\n", strerror(-err));
        bpf_object__close(obj);
        return 1;
    }

    printf("Attached XDP. Dropping TCP packets on port %u on %s (ifindex=%d).\n",
           port, ifname, ifindex);
    printf("Press Ctrl-C to detach and exit.\n");

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    while (!exiting)
        sleep(1);

    bpf_xdp_detach(ifindex, XDP_FLAGS_SKB_MODE, NULL);
    bpf_object__close(obj);
    printf("Detached. Bye.\n");
    return 0;
}
