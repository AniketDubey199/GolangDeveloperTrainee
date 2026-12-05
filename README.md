# Accuknox eBPF Problem Statement – Solution

This folder contains working solutions for the three problems in the assignment.

## Environment / prerequisites (Arch Linux)

- clang/llvm (BPF target)
- libbpf + headers (`/usr/include/bpf/`, `libbpf.so`)
- gcc, make
- root privileges to load/attach eBPF programs
- A kernel with BPF + XDP + cgroup v2 support (tested environment: Arch, kernel 7.3.6-arch1-2)

Build everything:

```sh
make
```

---

## Problem 1: Drop TCP packets on a port (default 4040)

**Files:** `p1_kern.c`, `p1_user.c`

**Approach**
- An XDP program (`xdp_drop_tcp_port`) parses Ethernet → IPv4 → TCP.
- It looks up the target port from a BPF `ARRAY` map (`blocked_port`, 1 x `__u16`).
- If the TCP source or destination port matches the configured port, it returns `XDP_DROP`; otherwise `XDP_PASS`.
- The userspace loader attaches the program to a network interface in SKB/generic mode and writes the port into the map, so the port is **configurable from userspace** (CLI arg; default 4040).

**Build**

```sh
make p1_kern.o p1_loader
```

**Run (demo)**

```sh
# Terminal 1: start a TCP listener on port 4040
python3 -m http.server 4040 --bind 127.0.0.1

# Terminal 2: attach the filter on loopback (drops TCP port 4040)
sudo ./p1_loader lo 4040

# Terminal 3: try to connect (should fail / hang because packets are dropped)
curl -v --max-time 3 http://127.0.0.1:4040/
```

To change the port, restart the loader with a different argument, e.g. `sudo ./p1_loader lo 8080`.
Detach with `Ctrl-C` (the loader detaches the XDP program cleanly).

**Notes**
- Uses `XDP_FLAGS_SKB_MODE` for portability (works on loopback without driver XDP support). For native performance on supported NICs, switch to `XDP_FLAGS_DRV_MODE`.
- Filters both directions (src or dst port == configured port) so it catches traffic on the port regardless of which side is matched.

---

## Problem 2: Allow traffic only at a specific TCP port (default 4040) for a given process

**Files:** `p2_kern.c`, `p2_user.c`

**Approach**
- A `cgroup_skb/egress` BPF program (`filter_egress`) is attached to a cgroup v2.
- It reads the current task name with `bpf_get_current_comm()` and compares it to a configurable process name stored in the `target_comm` ARRAY map.
- For non-matching processes it returns `1` (allow).
- For the matching process it inspects the IPv4/TCP header: it **allows** only TCP packets whose destination port equals the configured `allowed_port` (default 4040) and **drops** all other TCP ports (and non-TCP egress) for that process.
- Both the allowed port and the process name are configurable from userspace via BPF maps.

**Build**

```sh
make p2_kern.o p2_loader
```

**Run (demo)**

```sh
# Find your cgroup v2 mount (commonly /sys/fs/cgroup)
mount | grep cgroup2

# Terminal 1: attach the filter to the cgroup (example: root cgroup)
sudo ./p2_loader /sys/fs/cgroup myprocess 4040

# Terminal 2: run a process named "myprocess" (the comm must match)
# Example: rename the python binary's argv[0]/comm by running via a symlink named myprocess
ln -sf $(which python3) /tmp/myprocess

# Allowed (port 4040):
/tmp/myprocess -c "import socket; s=socket.create_connection(('1.1.1.1',4040),2)"

# Dropped (other port, e.g. 8080) for the same process:
/tmp/myprocess -c "import socket; socket.create_connection(('1.1.1.1',8080),2)"
```

Detach with `Ctrl-C`.

**Important assumptions / notes (stated explicitly)**
- `bpf_get_current_comm()` returns the task `comm` (16 chars, truncated). The loader matches this exact name; use a process whose comm is `myprocess` (or pass the actual comm).
- The program is attached to a **cgroup v2** and filters egress packets for tasks in that cgroup. For a systemd-based distro, attaching to `/sys/fs/cgroup/user.slice/...` or a dedicated cgroup scopes it; attaching to the root cgroup applies broadly.
- The packet parse is for IPv4/TCP as stated. Non-TCP egress from the target process is dropped (per "allow traffic only at a specific TCP port ... for a given process").
- This satisfies the problem as written; a production version would also handle IPv6 and consider connect()/sendmsg hooks for clearer semantics.

---

## Problem 3: Go code explanation

**File:** `p3.go` (the snippet, runnable)

**What the code does (summary)**

It creates a buffered channel of functions (`chan func()`), starts 4 worker goroutines that each receive-and-execute functions from that channel, sends one function that prints `HERE1`, prints `Hello` on the main goroutine, then **exits immediately**. Because `main` returns, the whole process terminates — so the queued `HERE1` function is usually never executed. That is why `Hello` is printed but `HERE1` is not.

**1. How the highlighted constructs work**

- `make(chan func(), 10)`: creates a **channel** whose elements are functions of type `func()`. The second argument `10` makes it a **buffered** channel with capacity 10 (it can hold up to 10 values without a receiver being ready). An unbuffered channel would block the sender until a receiver is ready.
- `go func() { ... }()`: launches a **goroutine** — a lightweight concurrent function managed by the Go runtime. It runs concurrently with the caller.
- `for f := range cnp { f() }`: a `range` over a channel receives values until the channel is **closed and drained**. Each received value `f` is a function; `f()` calls it. This is the classic worker loop.
- `cnp <- func() { fmt.Println("HERE1") }`: sends (enqueues) an anonymous function value into the channel.

**2. Use-cases for these constructs**

- **Worker pool / job queue:** a fixed number of goroutines consume tasks from a channel (limits concurrency, amortizes goroutine cost). Common for handling requests, processing jobs, or throttling parallel work.
- **Buffered channel:** decouples producer and consumer speeds (bursty producers), or acts as a small bounded queue.
- **Channel of functions:** dispatching units of work/callbacks to a pool (e.g., a scheduler, an event loop, or serializing work onto specific workers).
- **`range` over channel:** clean consumer pattern that exits when the sender closes the channel (graceful shutdown).

**3. Significance of the `for` loop with 4 iterations**

It starts **4 worker goroutines** — i.e., a worker pool of size 4. That means up to 4 submitted functions can execute concurrently. It bounds parallelism (instead of spawning one goroutine per task).

**4. Significance of `make(chan func(), 10)`**

The buffer size `10` is the queue capacity: up to 10 function jobs can be enqueued without blocking a sender (as long as no more than 10 are pending). It provides a small amount of backpressure/decoupling. It is independent of the number of workers (4 workers, 10-slot queue).

**5. Why is “HERE1” not getting printed?**

`main` sends the `HERE1` function into the channel and then prints `Hello`, but it **does not wait** for any worker to receive and execute that function. When `main` returns, the Go program exits immediately and all goroutines are killed, regardless of whether they have pending work. The send may succeed (buffered, so it doesn't block), but the worker may not have scheduled/run `f()` before process exit. So `Hello` (printed synchronously in `main`) is observed; `HERE1` is lost.

To make `HERE1` reliably print, the program must synchronize before exit, e.g. with a `sync.WaitGroup`, by closing the channel and waiting, or by another coordination mechanism:

```go
var wg sync.WaitGroup
wg.Add(1)
cnp <- func() { fmt.Println("HERE1"); wg.Done() }
wg.Wait()
```

(Verified locally: running the snippet prints only `Hello`.)
