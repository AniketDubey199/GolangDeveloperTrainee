/* Userspace loader for problem 2.
 * Attaches cgroup sock_addr hooks to track sockets owned by `process_name`
 * and a cgroup_skb/egress filter that only allows TCP traffic on `port`
 * (default 4040) for that process.
 *
 * Usage: sudo ./p2_loader <cgroup_path> <process_name> [port]
 * Example:
 *   sudo ./p2_loader /sys/fs/cgroup myprocess 4040
 */
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_LINKS 16

static volatile sig_atomic_t exiting;
static void on_sig(int sig) { (void)sig; exiting = 1; }

static int update_config_map(struct bpf_object *obj, const char *name, const void *val)
{
    __u32 key = 0;
    int map_fd = bpf_object__find_map_fd_by_name(obj, name);

    if (map_fd < 0) {
        fprintf(stderr, "Map '%s' not found: %s\n", name, strerror(-map_fd));
        return -1;
    }
    if (bpf_map_update_elem(map_fd, &key, val, BPF_ANY) < 0) {
        fprintf(stderr, "Failed to update map '%s': %s\n", name, strerror(errno));
        return -1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *cgroup_path, *comm;
    __u16 port = 4040;
    char comm_buf[16] = {0};
    int cg_fd = -1, err, nlinks = 0, ret = 1;
    struct bpf_object *obj = NULL;
    struct bpf_program *prog = NULL;
    struct bpf_link *links[MAX_LINKS] = {0};

    if (argc < 3) {
        fprintf(stderr, "Usage: %s <cgroup_path> <process_name> [port]\n", argv[0]);
        return 1;
    }
    cgroup_path = argv[1];
    comm = argv[2];
    if (argc >= 4)
        port = (__u16)atoi(argv[3]);

    strncpy(comm_buf, comm, sizeof(comm_buf) - 1);

    cg_fd = open(cgroup_path, O_RDONLY | O_DIRECTORY);
    if (cg_fd < 0) {
        fprintf(stderr, "Failed to open cgroup %s: %s\n", cgroup_path, strerror(errno));
        return 1;
    }

    obj = bpf_object__open_file("p2_kern.o", NULL);
    err = libbpf_get_error(obj);
    if (err) {
        fprintf(stderr, "Failed to open BPF object: %s\n", strerror(-err));
        obj = NULL;
        goto out;
    }

    err = bpf_object__load(obj);
    if (err) {
        fprintf(stderr, "Failed to load BPF object: %s\n", strerror(-err));
        goto out;
    }

    if (update_config_map(obj, "allowed_port", &port) < 0 ||
        update_config_map(obj, "target_comm", comm_buf) < 0)
        goto out;

    bpf_object__for_each_program(prog, obj) {
        struct bpf_link *link;
        long link_err;

        if (nlinks >= MAX_LINKS) {
            fprintf(stderr, "Too many BPF programs\n");
            goto out;
        }
        link = bpf_program__attach_cgroup(prog, cg_fd);
        link_err = libbpf_get_error(link);
        if (link_err) {
            fprintf(stderr, "Failed to attach %s: %s\n",
                    bpf_program__name(prog), strerror(-link_err));
            goto out;
        }
        links[nlinks++] = link;
    }

    printf("Attached. Process '%s' may only use TCP port %u (egress). Others dropped.\n", comm, port);
    printf("Press Ctrl-C to detach.\n");
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    while (!exiting)
        sleep(1);

    ret = 0;
    printf("Detached.\n");
out:
    for (int i = nlinks - 1; i >= 0; i--)
        bpf_link__destroy(links[i]);
    if (obj)
        bpf_object__close(obj);
    if (cg_fd >= 0)
        close(cg_fd);
    return ret;
}
