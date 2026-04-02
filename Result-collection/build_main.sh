#! /bin/bash

cd ./ebpf-progs

echo "Building ebpf programs in ebpf-progs dir"

clang -O2 -g -target bpf   -I.   $(pkg-config --cflags libbpf) -D__TARGET_ARCH_x86    -c observer_kern_perf_buffer.bpf.c -o observer_kern_perf_buffer.bpf.o
clang -O2 -g -target bpf   -I.   $(pkg-config --cflags libbpf) -D__TARGET_ARCH_x86    -c syscall_netlog.bpf.c -o syscall_netlog.bpf.o
clang -O2 -g -target bpf   -I.   $(pkg-config --cflags libbpf) -D__TARGET_ARCH_x86    -c syscall_diskread.bpf.c -o syscall_diskread.bpf.o
clang -O2 -g -target bpf   -I.   $(pkg-config --cflags libbpf) -D__TARGET_ARCH_x86    -c syscall_diskwrite.bpf.c -o syscall_diskwrite.bpf.o

cd ..

echo "Building executable main from main.cpp"

g++ -std=c++17 main.cpp -lbpf -o main