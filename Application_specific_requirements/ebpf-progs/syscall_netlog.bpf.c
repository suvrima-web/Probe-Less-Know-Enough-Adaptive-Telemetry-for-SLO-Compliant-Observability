#include "vmlinux.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define AF_INET  2
#define AF_INET6 10

enum event_type {
    EVT_SEND    = 1,
    EVT_RECV    = 2,
};

struct event {
    __u64 ts_ns;

    __u32 pid;
    __u32 tid;

    __u32 type;
    __u32 syscall_id;

    int   fd;
    __s64 ret;

    // Network address info
    __u16 family;      // AF_INET or AF_INET6
    __u16 port;        // Network byte order
    __u32 saddr[4];    // Source IP (IPv4 uses saddr[0], IPv6 uses all 4)
    __u32 daddr[4];    // Dest IP (IPv4 uses daddr[0], IPv6 uses all 4)
};

struct
{
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1024);
} events SEC(".maps");


struct syscall_args {
    int fd;
};

struct {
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

static __always_inline struct sock*
get_sock_from_fd(int fd)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (!task)
        return NULL;
    
    struct files_struct *files;
    bpf_probe_read_kernel(&files, sizeof(files), &task->files);
    if (!files)
        return NULL;
    
    struct fdtable *fdt;
    bpf_probe_read_kernel(&fdt, sizeof(fdt), &files->fdt);
    if (!fdt)
        return NULL;
    
    unsigned int max_fds;
    bpf_probe_read_kernel(&max_fds, sizeof(max_fds), &fdt->max_fds);
    if (fd >= max_fds)
        return NULL;
    
    struct file **fd_array;
    bpf_probe_read_kernel(&fd_array, sizeof(fd_array), &fdt->fd);
    if (!fd_array)
        return NULL;
    
    struct file *file;
    bpf_probe_read_kernel(&file, sizeof(file), &fd_array[fd]);
    if (!file)
        return NULL;
    
    struct socket *sock_obj;
    bpf_probe_read_kernel(&sock_obj, sizeof(sock_obj), &file->private_data);
    if (!sock_obj)
        return NULL;
    
    struct sock *sk;
    bpf_probe_read_kernel(&sk, sizeof(sk), &sock_obj->sk);
    return sk;
}

static __always_inline void
extract_sock_info(struct sock *sk, struct event *ev)
{
    if (!sk)
        return;
    
    __u16 family;
    bpf_probe_read_kernel(&family, sizeof(family), &sk->__sk_common.skc_family);
    ev->family = family;
    
    if (family == AF_INET) {
        // IPv4
        __be16 dport;
        __be32 daddr;
        __be32 saddr;
        
        bpf_probe_read_kernel(&dport, sizeof(dport), &sk->__sk_common.skc_dport);
        bpf_probe_read_kernel(&daddr, sizeof(daddr), &sk->__sk_common.skc_daddr);
        bpf_probe_read_kernel(&saddr, sizeof(saddr), &sk->__sk_common.skc_rcv_saddr);
        
        ev->port = dport;
        ev->daddr[0] = daddr;
        ev->saddr[0] = saddr;
    } else if (family == AF_INET6) {
        // IPv6
        __be16 dport;
        struct in6_addr daddr;
        struct in6_addr saddr;
        
        bpf_probe_read_kernel(&dport, sizeof(dport), &sk->__sk_common.skc_dport);
        bpf_probe_read_kernel(&daddr, sizeof(daddr), &sk->__sk_common.skc_v6_daddr);
        bpf_probe_read_kernel(&saddr, sizeof(saddr), &sk->__sk_common.skc_v6_rcv_saddr);
        
        ev->port = dport;
        __builtin_memcpy(ev->daddr, &daddr, sizeof(daddr));
        __builtin_memcpy(ev->saddr, &saddr, sizeof(saddr));
    }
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
emit_io(void *ctx, __s64 ret, __u32 syscall_id, __u32 type)
{
    if (ret <= 0)
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct syscall_args *args = bpf_map_lookup_elem(&args_map, &pid_tgid);
    if (!args)
        return 0;

    struct event ev = {};
    ev.ts_ns      = bpf_ktime_get_ns();
    ev.pid        = pid_tgid >> 32;
    ev.tid        = (__u32)pid_tgid;
    ev.type       = type;
    ev.syscall_id = syscall_id;
    ev.fd         = args->fd;
    ev.ret        = ret;

    // Extract socket info
    struct sock *sk = get_sock_from_fd(args->fd);
    if(!sk)return 0;
    extract_sock_info(sk, &ev);

    emit_event(ctx, &ev);
    bpf_map_delete_elem(&args_map, &pid_tgid);
    return 0;
}

/* SEND */
SEC("tracepoint/syscalls/sys_enter_sendto")
int enter_sendto(struct trace_event_raw_sys_enter *ctx) { return store_fd(ctx); }

SEC("tracepoint/syscalls/sys_enter_sendmsg")
int enter_sendmsg(struct trace_event_raw_sys_enter *ctx) { return store_fd(ctx); }

SEC("tracepoint/syscalls/sys_exit_sendto")
int exit_sendto(struct trace_event_raw_sys_exit *ctx)
{
    return emit_io(ctx, ctx->ret, ctx->id, EVT_SEND);
}

SEC("tracepoint/syscalls/sys_exit_sendmsg")
int exit_sendmsg(struct trace_event_raw_sys_exit *ctx)
{
    return emit_io(ctx, ctx->ret, ctx->id, EVT_SEND);
}

/* RECV */
SEC("tracepoint/syscalls/sys_enter_recvfrom")
int enter_recvfrom(struct trace_event_raw_sys_enter *ctx) { return store_fd(ctx); }

SEC("tracepoint/syscalls/sys_enter_recvmsg")
int enter_recvmsg(struct trace_event_raw_sys_enter *ctx) { return store_fd(ctx); }

SEC("tracepoint/syscalls/sys_exit_recvfrom")
int exit_recvfrom(struct trace_event_raw_sys_exit *ctx)
{
    return emit_io(ctx, ctx->ret, ctx->id, EVT_RECV);
}

SEC("tracepoint/syscalls/sys_exit_recvmsg")
int exit_recvmsg(struct trace_event_raw_sys_exit *ctx)
{
    return emit_io(ctx, ctx->ret, ctx->id, EVT_RECV);
}