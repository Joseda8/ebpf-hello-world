#include "printmsg.h"

#include <stdio.h>
#include <string.h>

/**
 * @brief Example entry point that runs the eBPF hello-world flow.
 *
 * @param argc Number of command-line arguments.
 * @param p_argv Command-line arguments. Optional p_argv[1] is the path to the BPF
 *        object file.
 *
 * @return Process exit status.
 * @retval 0 Success.
 * @retval 1 Failure.
 */
int main(int argc, char **p_argv) {
    // Default object path
    const char *p_obj_path = "hello.bpf.o";
    int rc;

    // Allow explicit BPF object path from command line.
    if (argc > 1) {
        p_obj_path = p_argv[1];
    }

    // Execute the library flow: load, attach, trigger, verify.
    rc = printmsg_run_ebpf_hello(p_obj_path);
    if (rc != 0) {
        fprintf(stderr, "Failed to run eBPF hello-world: %d (%s)\n", rc, strerror(-rc));
        return 1;
    }

    // Success path visible to user-space caller.
    puts("eBPF hello-world program loaded and executed.");
    puts("Execution confirmed via BPF map status.");
    return 0;
}
