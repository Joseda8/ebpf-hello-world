#define _GNU_SOURCE

#include "printmsg.h"

#include <errno.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

/**
 * @brief Implements the eBPF hello-world flow from user space.
 *
 * @param p_bpf_object_path Path to the eBPF object file to load.
 *
 * @return Status code of the operation.
 * @retval 0 Success.
 * @retval Negative errno code Failure.
 */
int printmsg_run_ebpf_hello(const char *p_bpf_object_path) {
    // libbpf handles for object, selected program, and active attachment link.
    struct bpf_object *p_obj = NULL;
    struct bpf_program *p_prog = NULL;
    struct bpf_link *p_link = NULL;
    // Key/value used to read the hello_status array map entry at key 0.
    __u32 key = 0;
    __u32 value = 0;
    // File descriptor for map "hello_status".
    int map_fd = -1;
    int err = 0;

    // Validate required input path.
    if (p_bpf_object_path == NULL) {
        return -EINVAL;
    }

    // Open the compiled BPF object from disk.
    p_obj = bpf_object__open_file(p_bpf_object_path, NULL);
    if (p_obj == NULL) {
        return -errno;
    }

    // Load all maps/programs in the object into the kernel.
    err = bpf_object__load(p_obj);
    if (err != 0) {
        bpf_object__close(p_obj);
        return err;
    }

    // Use the first program in the object (this project has one program).
    bpf_object__for_each_program(p_prog, p_obj) {
        break;
    }
    if (p_prog == NULL) {
        bpf_object__close(p_obj);
        return -ENOENT;
    }

    // Find the status map used to confirm execution.
    map_fd = bpf_object__find_map_fd_by_name(p_obj, "hello_status");
    if (map_fd < 0) {
        bpf_object__close(p_obj);
        return -ENOENT;
    }

    // Attach program according to its section (tracepoint/syscalls/sys_enter_getpid).
    p_link = bpf_program__attach(p_prog);
    if (p_link == NULL) {
        err = -errno;
        bpf_object__close(p_obj);
        return err;
    }

    // Trigger sys_enter_getpid to execute the eBPF program.
    (void)syscall(SYS_getpid);

    // Read back hello_status[0] to verify kernel program execution.
    err = bpf_map_lookup_elem(map_fd, &key, &value);
    if (err != 0) {
        err = -errno;
        bpf_link__destroy(p_link);
        bpf_object__close(p_obj);
        return err;
    }

    // Detach and release object resources.
    bpf_link__destroy(p_link);
    bpf_object__close(p_obj);

    // If value is still 0, the expected execution signal was not observed.
    return (value == 0) ? -ENODATA : 0;
}
