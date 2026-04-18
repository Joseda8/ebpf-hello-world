# printmsg

Tiny C library focused on an eBPF hello-world flow.

## Requirements

- `clang`
- `libbpf` development package
- kernel with eBPF support
- privileges to load BPF programs (typically `sudo`)

## Build

```bash
meson setup build
meson compile -C build
```

## Recompile After Changes

For normal source edits:

```bash
meson compile -C build
```

If you changed `meson.build`:

```bash
meson setup build --reconfigure
meson compile -C build
```

## Run

```bash
sudo ./build/ebpf_main ./build/hello.bpf.o
```

If successful, the example prints confirmation from user space.
Internally, the eBPF program updates a BPF map and the loader verifies that value.
