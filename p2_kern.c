/* Problem 2: Allow traffic only at a specific TCP port (default 4040) for a
 * given process name. All other TCP traffic (and non-TCP egress) for that
 * process is dropped.
 *
 * Process identification (`bpf_get_current_comm()`) runs in cgroup sock_addr
 * hooks (connect/sendmsg/bind), where process context is guaranteed. Matching
 * sockets are tagged by socket cookie in `target_sockets`, and
 * `cgroup_skb/egress` enforces the TCP port filter on packets from those
 * sockets.
 *
 * Map "allowed_port"   : __u16, configurable from userspace (default 4040)
 * Map "target_comm"    : char[TASK_COMM_LEN] process name to match
 * Map "target_sockets" : LRU hash of __u64 socket cookies owned by target_comm
 */
#include <linux/bpf.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define TASK_COMM_LEN 16
#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u16);
} allowed_port SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, char[TASK_COMM_LEN]);
} target_comm SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, __u8);
} target_sockets SEC(".maps");

static __always_inline int comm_eq(const char *a, const char *b)
{
#pragma unroll
    for (int i = 0; i < TASK_COMM_LEN; i++) {
        if (a[i] != b[i])
            return 0;
        if (a[i] == '\0')
            return 1;
    }
    return 1;
}

/* Record socket cookie when the target process connects, sends, or binds. */
static __always_inline int tag_if_target_process(struct bpf_sock_addr *ctx)
{
    char comm[TASK_COMM_LEN];
    char *wanted;
    __u32 key = 0;
    __u64 cookie;
    __u8 val = 1;

    if (bpf_get_current_comm(comm, sizeof(comm)) < 0)
        return 1;

    wanted = bpf_map_lookup_elem(&target_comm, &key);
    if (!wanted || !comm_eq(comm, wanted))
        return 1;

    cookie = bpf_get_socket_cookie(ctx);
    if (cookie)
        bpf_map_update_elem(&target_sockets, &cookie, &val, BPF_ANY);

    return 1;
}

SEC("cgroup/connect4")
int track_connect4(struct bpf_sock_addr *ctx)
{
    return tag_if_target_process(ctx);
}

SEC("cgroup/connect6")
int track_connect6(struct bpf_sock_addr *ctx)
{
    return tag_if_target_process(ctx);
}

SEC("cgroup/sendmsg4")
int track_sendmsg4(struct bpf_sock_addr *ctx)
{
    return tag_if_target_process(ctx);
}

SEC("cgroup/sendmsg6")
int track_sendmsg6(struct bpf_sock_addr *ctx)
{
    return tag_if_target_process(ctx);
}

SEC("cgroup/bind4")
int track_bind4(struct bpf_sock_addr *ctx)
{
    return tag_if_target_process(ctx);
}

SEC("cgroup/bind6")
int track_bind6(struct bpf_sock_addr *ctx)
{
    return tag_if_target_process(ctx);
}

SEC("cgroup_skb/egress")
int filter_egress(struct __sk_buff *skb)
{
    __u64 cookie;
    __u32 key = 0;
    __u16 *port;
    struct tcphdr tcph;
    __u16 dport, sport;

    /* Only act on sockets owned by the target process; let everyone else through. */
    cookie = bpf_get_socket_cookie(skb);
    if (!cookie || !bpf_map_lookup_elem(&target_sockets, &cookie))
        return 1;

    port = bpf_map_lookup_elem(&allowed_port, &key);
    if (!port)
        return 1;

    if (skb->family == AF_INET) {
        struct iphdr iph;
        __u32 l4_off;

        if (bpf_skb_load_bytes(skb, 0, &iph, sizeof(iph)) < 0)
            return 0;
        if (iph.version != 4 || iph.ihl < 5 || iph.protocol != IPPROTO_TCP)
            return 0;

        l4_off = (__u32)iph.ihl * 4;
        if (bpf_skb_load_bytes(skb, l4_off, &tcph, sizeof(tcph)) < 0)
            return 0;
    } else if (skb->family == AF_INET6) {
        struct ipv6hdr ip6h;

        if (bpf_skb_load_bytes(skb, 0, &ip6h, sizeof(ip6h)) < 0)
            return 0;
        if (ip6h.version != 6 || ip6h.nexthdr != IPPROTO_TCP)
            return 0;

        if (bpf_skb_load_bytes(skb, sizeof(ip6h), &tcph, sizeof(tcph)) < 0)
            return 0;
    } else {
        return 0;
    }

    dport = bpf_ntohs(tcph.dest);
    sport = bpf_ntohs(tcph.source);
    if (dport == *port || sport == *port)
        return 1; /* allowed */

    return 0; /* drop */
}

char LICENSE[] SEC("license") = "GPL";
