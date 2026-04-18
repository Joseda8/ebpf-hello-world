project('printmsg', 'c',
  version: '0.1.0',
  default_options: ['warning_level=3', 'c_std=c11'])

inc = include_directories('include')

libbpf_dep = dependency('libbpf', required: true)
clang_bin = find_program('clang', required: true)

bpf_c_args = [
  '-O2',
  '-g',
  '-target', 'bpf',
  '-D__TARGET_ARCH_x86',
]

multiarch = run_command('cc', '-print-multiarch', check: false).stdout().strip()
if multiarch != ''
  bpf_c_args += ['-I' + join_paths('/usr/include', multiarch)]
endif

custom_target('hello-bpf-object',
  input: 'src/bpf/hello.bpf.c',
  output: 'hello.bpf.o',
  command: [clang_bin] + bpf_c_args + ['-c', '@INPUT@', '-o', '@OUTPUT@'],
  build_by_default: true,
  install: true,
  install_dir: join_paths(get_option('datadir'), 'printmsg'))

printmsg_lib = library('printmsg',
  ['src/printmsg.c'],
  include_directories: inc,
  dependencies: [libbpf_dep],
  install: true,
  version: meson.project_version())

install_headers('include/printmsg.h')

ebpf_example = executable('ebpf_main',
  'examples/ebpf_main.c',
  include_directories: inc,
  link_with: printmsg_lib)
