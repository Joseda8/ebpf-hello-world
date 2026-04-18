#ifndef PRINTMSG_H
#define PRINTMSG_H

// Preserve C ABI when included by C++ translation units.
#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Loads and runs the eBPF hello-world program from a BPF object file.
 *
 * This function opens the object file, loads the eBPF program, attaches it,
 * triggers execution, and verifies execution through a BPF map value.
 *
 * @param p_bpf_object_path Path to the compiled eBPF object file (for example,
 *        "./build/hello.bpf.o").
 *
 * @return Status code from the operation.
 * @retval 0 Success.
 * @retval Negative errno code Failure while opening/loading/attaching or
 *         validating eBPF execution.
 */
int printmsg_run_ebpf_hello(const char *p_bpf_object_path);

#ifdef __cplusplus
// End C ABI block.
}
#endif

#endif
