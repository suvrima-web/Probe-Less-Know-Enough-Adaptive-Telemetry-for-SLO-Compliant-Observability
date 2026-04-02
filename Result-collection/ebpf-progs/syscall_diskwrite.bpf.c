// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

enum event_type
{
    WRITE_ENTER = 1,
    WRITE_EXIT = 2,
    PWRITE64_ENTER = 3,
    PWRITE64_EXIT = 4
};

struct event
{
    __u64 ts_ns;
    __u32 pid;
    __u32 tid;
    int fd;
    __s64 ret;
    __u32 syscall;
};

struct
{
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1024);
} events SEC(".maps");

struct syscall_args
{
    int fd;
};

struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);
    __type(value, struct syscall_args);
} args_map SEC(".maps");

static __always_inline void
emit_event(void *ctx, struct event *ev)
{
    bpf_perf_event_output(ctx, &events,
                          BPF_F_CURRENT_CPU,
                          ev, sizeof(*ev));
}

static __always_inline int
store_fd(struct trace_event_raw_sys_enter *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct syscall_args args = {};
    args.fd = ctx->args[0];
    bpf_map_update_elem(&args_map, &pid_tgid, &args, BPF_ANY);
    return 0;
}

static __always_inline int
handle_exit(void *ctx, __s64 ret, __u32 syscall_id)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct syscall_args *args = bpf_map_lookup_elem(&args_map, &pid_tgid);
    if (!args)
        return 0;

    struct event ev = {};
    ev.ts_ns = bpf_ktime_get_ns();
    ev.pid = pid_tgid >> 32;
    ev.tid = (__u32)pid_tgid;
    ev.syscall = syscall_id;
    ev.fd = args->fd;
    ev.ret = ret;

    emit_event(ctx, &ev);
    bpf_map_delete_elem(&args_map, &pid_tgid);
    return 0;
}
static __always_inline int
handle_enter(void *ctx, int fd, __u32 syscall_id)
{

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct event ev = {};
    ev.ts_ns = bpf_ktime_get_ns();
    ev.pid = pid_tgid >> 32;
    ev.tid = (__u32)pid_tgid;
    ev.syscall = syscall_id;
    ev.fd = fd;
    ev.ret = 0;

    emit_event(ctx, &ev);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_write")
int tp_enter_write(struct trace_event_raw_sys_enter *ctx)
{
    int fd = (int)ctx->args[0];
    store_fd(ctx);
    handle_enter(ctx, fd, WRITE_ENTER);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_write")
int tp_exit_write(struct trace_event_raw_sys_exit *ctx)
{
    handle_exit(ctx, ctx->ret, WRITE_EXIT);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_pwrite64")
int tp_enter_pwrite64(struct trace_event_raw_sys_enter *ctx)
{
    int fd = (int)ctx->args[0];
    store_fd(ctx);
    handle_enter(ctx, fd, PWRITE64_ENTER);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_pwrite64")
int tp_exit_pwrite64(struct trace_event_raw_sys_exit *ctx)
{
    handle_exit(ctx, ctx->ret, PWRITE64_EXIT);
    return 0;
}

