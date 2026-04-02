#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define COMM_LEN 32

enum HOOK_ID
{
    H_KRETPROBE___X64_SYS_SENDTO = 0,
    H_KRETPROBE___X64_SYS_SENDMSG,
    H_KRETPROBE___X64_SYS_WRITE,
    H_KRETPROBE_KSYS_WRITE,
    H_KRETPROBE_VFS_WRITE,
    H_KPROBE_TCP_RETRANSMIT_SKB,
    H_KPROBE___X64_SYS_RECVFROM,
    H_KRETPROBE___X64_SYS_RECVFROM,
    H_KPROBE___X64_SYS_RECVMSG,
    H_KRETPROBE___X64_SYS_RECVMSG,
    H_KPROBE___X64_SYS_READ,
    H_KPROBE_KSYS_READ,
    H_KPROBE_VFS_READ,
    H_KRETPROBE___X64_SYS_READ,
    H_KRETPROBE_KSYS_READ,
    H_KRETPROBE_VFS_READ,
    H_KPROBE_SOCK_RECVMSG,
    H_KPROBE_TCP_RECVMSG,
    H_KRETPROBE_SOCK_RECVMSG,
    H_KRETPROBE_TCP_RECVMSG,
    H_KPROBE_SK_WAIT_DATA,
    H_KPROBE_SKB_COPY_DATAGRAM_ITER,
    H_KPROBE_WAKE_UP_PROCESS,
    H_KPROBE___X64_SYS_EPOLL_WAIT,
    H_KPROBE_DO_EPOLL_WAIT,
    H_KPROBE_EP_POLL,
    H_KRETPROBE___X64_SYS_EPOLL_WAIT,
    H_KPROBE___X64_SYS_POLL,
    H_KPROBE_DO_SYS_POLL,
    H_KRETPROBE___X64_SYS_POLL,
    H_KPROBE___X64_SYS_PSELECT6,
    H_KPROBE_DO_SELECT,
    H_KRETPROBE___X64_SYS_PSELECT6,
    H_KPROBE___X64_SYS_PREAD64,
    H_KRETPROBE___X64_SYS_PREAD64,
    H_KPROBE_GENERIC_FILE_READ_ITER,
    H_TRACEPOINT_FILEMAP_MM_FILEMAP_GET_PAGES,
    H_TRACEPOINT_FILEMAP_MM_FILEMAP_ADD_TO_PAGE_CACHE,
    H_KPROBE_SUBMIT_BIO,
    H_TRACEPOINT_BLOCK_BLOCK_BIO_QUEUE,
    H_TRACEPOINT_BLOCK_BLOCK_RQ_INSERT,
    H_TRACEPOINT_BLOCK_BLOCK_RQ_ISSUE,
    H_TRACEPOINT_BLOCK_BLOCK_RQ_COMPLETE,
    H_KPROBE___X64_SYS_WRITE,
    H_KPROBE_KSYS_WRITE,
    H_KPROBE_VFS_WRITE,
    H_KPROBE___X64_SYS_PWRITE64,
    H_KRETPROBE___X64_SYS_PWRITE64,
    H_TRACEPOINT_WRITEBACK_WRITEBACK_DIRTY_FOLIO,
    H_KPROBE_GENERIC_FILE_WRITE_ITER,
    H_TRACEPOINT_WRITEBACK_WRITEBACK_WAIT,
    H_TRACEPOINT_WRITEBACK_WRITEBACK_START,
};

struct event_t
{
    __u64 start_time_ns;
    __u64 end_time_ns;
    __u32 hook_id;
    __u32 pid;
    __u32 tgid;
    char comm[COMM_LEN];
};

struct
{
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 128);
} events SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} pid_filters SEC(".maps");

static __always_inline int check_pid_filter(void)
{
    __u64 id = bpf_get_current_pid_tgid();
    __u32 pid = (__u32)(id & 0xffffffff);
    __u32 tgid = (__u32)(id >> 32);
    __u32 key = 0;
    __u32 *target = bpf_map_lookup_elem(&pid_filters, &key);
    if (!target)
        return 1;
    if (*target == 0)
        return 1;
    return (*target == tgid);
}

static __always_inline void fill_common(struct event_t *e, __u32 hook_id)
{
    e->hook_id = hook_id;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    e->pid = (__u32)(pid_tgid & 0xffffffff);
    e->tgid = (__u32)((pid_tgid >> 32) & 0xffffffff);
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    e->end_time_ns = bpf_ktime_get_ns();
}

SEC("kretprobe/__x64_sys_sendto")
int on_kretprobe___x64_sys_sendto(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KRETPROBE___X64_SYS_SENDTO);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kretprobe/__x64_sys_sendmsg")
int on_kretprobe___x64_sys_sendmsg(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KRETPROBE___X64_SYS_SENDMSG);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kretprobe/__x64_sys_write")
int on_kretprobe___x64_sys_write(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KRETPROBE___X64_SYS_WRITE);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kretprobe/ksys_write")
int on_kretprobe_ksys_write(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KRETPROBE_KSYS_WRITE);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kretprobe/vfs_write")
int on_kretprobe_vfs_write(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KRETPROBE_VFS_WRITE);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/tcp_retransmit_skb")
int on_kprobe_tcp_retransmit_skb(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE_TCP_RETRANSMIT_SKB);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/__x64_sys_recvfrom")
int on_kprobe___x64_sys_recvfrom(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE___X64_SYS_RECVFROM);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kretprobe/__x64_sys_recvfrom")
int on_kretprobe___x64_sys_recvfrom(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KRETPROBE___X64_SYS_RECVFROM);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/__x64_sys_recvmsg")
int on_kprobe___x64_sys_recvmsg(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE___X64_SYS_RECVMSG);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kretprobe/__x64_sys_recvmsg")
int on_kretprobe___x64_sys_recvmsg(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KRETPROBE___X64_SYS_RECVMSG);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/__x64_sys_read")
int on_kprobe___x64_sys_read(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE___X64_SYS_READ);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/ksys_read")
int on_kprobe_ksys_read(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE_KSYS_READ);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/vfs_read")
int on_kprobe_vfs_read(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE_VFS_READ);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kretprobe/__x64_sys_read")
int on_kretprobe___x64_sys_read(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KRETPROBE___X64_SYS_READ);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kretprobe/ksys_read")
int on_kretprobe_ksys_read(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KRETPROBE_KSYS_READ);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kretprobe/vfs_read")
int on_kretprobe_vfs_read(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KRETPROBE_VFS_READ);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/sock_recvmsg")
int on_kprobe_sock_recvmsg(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE_SOCK_RECVMSG);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/tcp_recvmsg")
int on_kprobe_tcp_recvmsg(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE_TCP_RECVMSG);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kretprobe/sock_recvmsg")
int on_kretprobe_sock_recvmsg(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KRETPROBE_SOCK_RECVMSG);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kretprobe/tcp_recvmsg")
int on_kretprobe_tcp_recvmsg(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KRETPROBE_TCP_RECVMSG);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/sk_wait_data")
int on_kprobe_sk_data_wait(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE_SK_WAIT_DATA);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/skb_copy_datagram_iter")
int on_kprobe_skb_copy_datagram_iter(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE_SKB_COPY_DATAGRAM_ITER);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/wake_up_process")
int on_kprobe_wake_up_process(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE_WAKE_UP_PROCESS);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/__x64_sys_epoll_wait")
int on_kprobe___x64_sys_epoll_wait(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE___X64_SYS_EPOLL_WAIT);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/do_epoll_wait")
int on_kprobe_do_epoll_wait(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE_DO_EPOLL_WAIT);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/ep_poll")
int on_kprobe_ep_poll(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE_EP_POLL);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kretprobe/__x64_sys_epoll_wait")
int on_kretprobe___x64_sys_epoll_wait(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KRETPROBE___X64_SYS_EPOLL_WAIT);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/__x64_sys_poll")
int on_kprobe___x64_sys_poll(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE___X64_SYS_POLL);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/do_sys_poll")
int on_kprobe_do_sys_poll(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE_DO_SYS_POLL);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kretprobe/__x64_sys_poll")
int on_kretprobe___x64_sys_poll(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KRETPROBE___X64_SYS_POLL);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/__x64_sys_pselect6")
int on_kprobe___x64_sys_pselect6(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE___X64_SYS_PSELECT6);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/do_select")
int on_kprobe_do_select(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE_DO_SELECT);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kretprobe/__x64_sys_pselect6")
int on_kretprobe___x64_sys_pselect6(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KRETPROBE___X64_SYS_PSELECT6);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/__x64_sys_pread64")
int on_kprobe___x64_sys_pread64(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE___X64_SYS_PREAD64);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kretprobe/__x64_sys_pread64")
int on_kretprobe___x64_sys_pread64(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KRETPROBE___X64_SYS_PREAD64);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/generic_file_read_iter")
int on_kprobe_generic_file_read_iter(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE_GENERIC_FILE_READ_ITER);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("tracepoint/filemap/mm_filemap_get_pages")
int on_tracepoint_filemap_mm_filemap_get_pages(void *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_TRACEPOINT_FILEMAP_MM_FILEMAP_GET_PAGES);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("tracepoint/filemap/mm_filemap_add_to_page_cache")
int on_tracepoint_filemap_mm_filemap_add_to_page_cache(void *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_TRACEPOINT_FILEMAP_MM_FILEMAP_ADD_TO_PAGE_CACHE);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/submit_bio")
int on_kprobe_submit_bio(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE_SUBMIT_BIO);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("tracepoint/block/block_bio_queue")
int on_tracepoint_block_block_bio_queue(void *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_TRACEPOINT_BLOCK_BLOCK_BIO_QUEUE);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("tracepoint/block/block_rq_insert")
int on_tracepoint_block_block_rq_insert(void *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_TRACEPOINT_BLOCK_BLOCK_RQ_INSERT);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("tracepoint/block/block_rq_issue")
int on_tracepoint_block_block_rq_issue(void *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_TRACEPOINT_BLOCK_BLOCK_RQ_ISSUE);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("tracepoint/block/block_rq_complete")
int on_tracepoint_block_block_rq_complete(void *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_TRACEPOINT_BLOCK_BLOCK_RQ_COMPLETE);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/__x64_sys_write")
int on_kprobe___x64_sys_write(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE___X64_SYS_WRITE);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/ksys_write")
int on_kprobe_ksys_write(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE_KSYS_WRITE);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/vfs_write")
int on_kprobe_vfs_write(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE_VFS_WRITE);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/__x64_sys_pwrite64")
int on_kprobe___x64_sys_pwrite64(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE___X64_SYS_PWRITE64);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kretprobe/__x64_sys_pwrite64")
int on_kretprobe___x64_sys_pwrite64(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KRETPROBE___X64_SYS_PWRITE64);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("tracepoint/writeback/writeback_dirty_folio")
int on_tracepoint_writeback_writeback_dirty_folio(void *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_TRACEPOINT_WRITEBACK_WRITEBACK_DIRTY_FOLIO);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("kprobe/generic_file_write_iter")
int on_kprobe_generic_file_write_iter(struct pt_regs *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_KPROBE_GENERIC_FILE_WRITE_ITER);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("tracepoint/writeback/writeback_wait")
int on_tracepoint_writeback_writeback_wait(void *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_TRACEPOINT_WRITEBACK_WRITEBACK_WAIT);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

SEC("tracepoint/writeback/writeback_start")
int on_tracepoint_writeback_writeback_start(void *ctx)
{
    if (!check_pid_filter())
        return 0;
    struct event_t ev = {};
    ev.start_time_ns = bpf_ktime_get_ns();
    fill_common(&ev, H_TRACEPOINT_WRITEBACK_WRITEBACK_START);
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
