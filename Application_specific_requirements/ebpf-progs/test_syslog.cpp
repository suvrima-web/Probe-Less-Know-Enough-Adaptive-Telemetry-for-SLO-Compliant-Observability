#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#include <arpa/inet.h>
#include <csignal>
#include <cstring>
#include <iostream>
#include <unordered_map>
#include <unistd.h>

#include <sys/syscall.h> // Gets system definitions

std::string get_syscall_name(int id) {
    static const std::unordered_map<int, std::string> syscall_map = {
        { SYS_read, "read" },
        { SYS_write, "write" },
        { SYS_open, "open" },
        { SYS_close, "close" },
        { SYS_sendto, "sendto" },
        { SYS_recvfrom, "recvfrom" },
        { SYS_sendmsg, "sendmsg" },
        { SYS_recvmsg, "recvmsg" }
        // ... add others as needed
    };

    auto it = syscall_map.find(id);
    if (it != syscall_map.end()) {
        return it->second;
    }
    return "unknown";
}

/* Must match BPF */
enum event_type {
    EVT_CONNECT = 1,
    EVT_SEND    = 2,
    EVT_RECV    = 3,
};

struct event {
    uint64_t ts_ns;
    uint32_t pid;
    uint32_t tid;
    uint32_t type;
    uint32_t syscall_id;
    int      fd;
    int64_t  ret;
    uint32_t addr_len;
    uint8_t  addr[128];
};

static bool running = true;

/* (pid, fd) → ip:port */
struct ConnInfo {
    std::string ip;
    uint16_t port;
};

static std::unordered_map<uint64_t, ConnInfo> conn_map;

static uint64_t key(uint32_t pid, int fd)
{
    return (uint64_t(pid) << 32) | uint32_t(fd);
}

static void handle_event(void *, int, void *data, __u32)
{
    auto *ev = (event *)data;

    if (ev->type == EVT_CONNECT && ev->ret == 0) {
        if (ev->addr_len >= sizeof(sockaddr_in)) {
            auto *sa = (sockaddr_in *)ev->addr;
            if (sa->sin_family == AF_INET) {
                char ip[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &sa->sin_addr, ip, sizeof(ip));
                conn_map[key(ev->pid, ev->fd)] = {
                    ip, ntohs(sa->sin_port)
                };
            }
        }
        return;
    }

    if (ev->type == EVT_SEND || ev->type == EVT_RECV) {
        auto it = conn_map.find(key(ev->pid, ev->fd));
        std::string peer = "unknown";

        if (it != conn_map.end()) {
            peer = it->second.ip + ":" + std::to_string(it->second.port);
        }
        else return;

        std::cout
            << "ts=" << ev->ts_ns
            << " pid=" << ev->pid
            << " fd=" << ev->fd
            << " " << (ev->type == EVT_SEND ? "SEND" : "RECV")
            <<" "<<get_syscall_name(ev->syscall_id)
            << " bytes=" << ev->ret
            << " peer=" << peer
            << "\n";
    }
}

static void handle_lost(void *, int cpu, __u64 lost)
{
    std::cerr << "Lost " << lost << " events on CPU " << cpu << "\n";
}

static void sigint(int) { running = false; }

int main()
{
    signal(SIGINT, sigint);

    struct bpf_object *obj =
        bpf_object__open_file("syscall_netlog.bpf.o", nullptr);
    if (!obj) {
        std::cerr << "open failed\n";
        return 1;
    }

    if (bpf_object__load(obj)) {
        std::cerr << "load failed\n";
        return 1;
    }
    struct bpf_program* prog;
    bpf_object__for_each_program(prog, obj)
        bpf_program__attach(prog);

    int map_fd = bpf_object__find_map_fd_by_name(obj, "events");
    auto *pb = perf_buffer__new(map_fd, 64,
                                handle_event, handle_lost,
                                nullptr, nullptr);

    std::cout << "Tracing syscalls (Ctrl+C to stop)\n";
    while (running)
        perf_buffer__poll(pb, 100);

    perf_buffer__free(pb);
    bpf_object__close(obj);
    return 0;
}
