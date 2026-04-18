#include <linux/bpf.h>

#include <bpf/bpf_helpers.h>

// Required by the verifier: programs must declare a compatible license.
char LICENSE[] SEC("license") = "GPL";

/**
 * @brief Single-entry array map used as a tiny status flag.
 *
 * Key 0 is used as a shared status value:
 * - 0: eBPF program has not run yet
 * - 1: eBPF program executed
 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} hello_status SEC(".maps");

/**
 * @brief eBPF tracepoint handler for syscall entry: getpid.
 *
 * Runs in kernel space whenever any process enters getpid().
 *
 * @param p_ctx Tracepoint context provided by the kernel.
 *
 * @return Always returns 0.
 */
SEC("tracepoint/syscalls/sys_enter_getpid")
int hello_world(void *p_ctx) {
    __u32 key = 0;
    __u32 *p_value;

    // Unused tracepoint context in this minimal example.
    (void)p_ctx;

    // Get a pointer to hello_status[0].
    p_value = bpf_map_lookup_elem(&hello_status, &key);
    if (p_value != 0) {
        // Mark that the eBPF program has executed at least once.
        *p_value = 1;
    }

    return 0;
}
