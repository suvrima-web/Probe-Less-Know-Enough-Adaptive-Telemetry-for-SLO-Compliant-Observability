#pragma once
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#include <arpa/inet.h>
#include <csignal>
#include <cstring>
#include <iostream>
#include <unordered_map>
#include <vector>
#include <unistd.h>
#include <utility>
#include <atomic>
#include <optional>
#include <fstream>
#include "utils.hpp"

class NetReadProfiler
{
    std::ofstream log_file;
    std::ofstream &m_metric_profiler_log;

public:
    NetReadProfiler(std::string log_file_path, std::ofstream &metric_profiler_log) : log_file(log_file_path, std::ios::out | std::ios::app), m_metric_profiler_log{metric_profiler_log}
    {
        if (!log_file.is_open())
        {
            throw std::runtime_error("Failed to open log file: " + log_file_path);
        }
    }

    ~NetReadProfiler()
    {
        if (log_file.is_open())
        {
            log_file.close();
        }
    }

    enum event_type
    {
        EVT_SEND = 1,
        EVT_RECV = 2,
    };

    struct event
    {
        uint64_t ts_ns;
        uint32_t pid;
        uint32_t tid;
        uint32_t type;
        uint32_t syscall_id;
        int fd;
        int64_t ret;

        // Network address info
        uint16_t family;   // AF_INET or AF_INET6
        uint16_t port;     // Network byte order
        uint32_t saddr[4]; // Source IP (IPv4 uses saddr[0], IPv6 uses all 4)
        uint32_t daddr[4]; // Dest IP (IPv4 uses daddr[0], IPv6 uses all 4)
    };

    struct ConnId
    {
        std::string ip;
        uint16_t port;
    };

    struct log
    {
        uint64_t ts_ns;
        uint32_t pid;
        uint32_t tid;
        uint32_t type;
        uint32_t syscall_id;
        int fd;
        int64_t ret;
        std::string ip;
        uint16_t port;
        friend std::ostream &operator<<(std::ostream &os, const log &l)
        {
            os << "ts=" << l.ts_ns
               << ", pid=" << l.pid
               << ", tid=" << l.tid
               << ", type=" << (l.type == EVT_SEND ? "SEND" : "RECV")
               << ", syscall_id=" << l.syscall_id
               << ", fd=" << l.fd
               << ", ret=" << l.ret
               << ", ip=" << l.ip
               << ", port=" << l.port;
            return os;
        }
    };

    struct context
    {
        uint32_t pid;
        uint32_t tid;
        int fd;
        std::string ip;
        uint16_t port;
        bool operator==(const context &b) const
        {
            return pid == b.pid &&
                   tid == b.tid &&
                   fd == b.fd &&
                   ip == b.ip &&
                   port == b.port;
        }
    };

    struct ContextHash
    {
        size_t operator()(const context &c) const noexcept
        {
            size_t seed = 0;

            auto hash_combine = [&](auto const &v)
            {
                seed ^= std::hash<std::decay_t<decltype(v)>>{}(v) + 0x9e3779b97f4a7c15 + (seed << 6) + (seed >> 2);
            };

            hash_combine(c.pid);
            hash_combine(c.tid);
            hash_combine(c.fd);
            hash_combine(c.ip);
            hash_combine(c.port);

            return seed;
        }
    };

    struct reqres
    {
        log snd;
        log rcv;
    };

    struct metric_aggregated
    {
        double avg_latency;
        double p95_latency;
        double freq;
        std::string ip;
        uint16_t port;
    };

    context make_context(const log &l)
    {
        return context{
            .pid = l.pid,
            .tid = l.tid,
            .fd = l.fd,
            .ip = l.ip,
            .port = l.port};
    }

    inline uint64_t key(uint32_t pid, int fd)
    {
        return (uint64_t(pid) << 32) | uint32_t(fd);
    }

    inline void handle_event(std::vector<log> *ctx, void *data)
    {
        auto *ev = (event *)data;

        if (ev->type == EVT_SEND || ev->type == EVT_RECV)
        {
            std::string ip;
            uint16_t port = 0;

            // Try to get from event first
            if (ev->family == AF_INET)
            {
                char ip_str[INET_ADDRSTRLEN];
                struct in_addr addr;
                addr.s_addr = ev->daddr[0];
                inet_ntop(AF_INET, &addr, ip_str, sizeof(ip_str));
                ip = ip_str;
                port = ntohs(ev->port);
            }
            else if (ev->family == AF_INET6)
            {
                char ip_str[INET6_ADDRSTRLEN];
                struct in6_addr addr;
                memcpy(&addr, ev->daddr, sizeof(addr));
                inet_ntop(AF_INET6, &addr, ip_str, sizeof(ip_str));
                ip = ip_str;
                port = ntohs(ev->port);
            }
            else
            {
                return;
            }
            log l;
            l.ts_ns = ev->ts_ns;
            l.pid = ev->pid;
            l.tid = ev->tid;
            l.type = ev->type;
            l.syscall_id = ev->syscall_id;
            l.fd = ev->fd;
            l.ret = ev->ret;
            l.ip = ip;
            l.port = port;
            ctx->push_back(std::move(l));
        }
    }

    static void handle_event_s(void *ctx, int, void *data, __u32)
    {
        auto true_ctx = static_cast<std::pair<NetReadProfiler *, std::vector<log> *> *>(ctx);
        auto self = true_ctx->first;
        self->handle_event(true_ctx->second, data);
    }

    static void handle_lost_s(void *, int cpu, __u64 lost)
    {
        std::cerr << "Lost " << lost << " events on CPU " << cpu << "\n";
    }

    auto generate_syscall_logs(std::string ebpf_obj_file, int timeout_sec, std::atomic<bool> &stop_event)
    {
        std::cout << "Collecting logs for " << timeout_sec << " seconds for profiling..." << std::endl;
        using namespace std::chrono;
        struct bpf_object *obj =
            bpf_object__open_file(ebpf_obj_file.c_str(), nullptr);
        if (!obj)
        {
            std::cerr << "open failed\n";
            throw std::runtime_error("Error in opening obj file: " + ebpf_obj_file);
        }
        if (bpf_object__load(obj))
        {
            std::cerr << "load failed\n";
            throw std::runtime_error("Error in loading obj file: " + ebpf_obj_file);
        }
        struct bpf_program *prog;
        bpf_object__for_each_program(prog, obj)
            bpf_program__attach(prog);

        std::vector<log> logs;
        auto ctx = std::make_pair(this, &logs);
        int map_fd = bpf_object__find_map_fd_by_name(obj, "events");
        auto *pb = perf_buffer__new(map_fd, 64,
                                    handle_event_s, handle_lost_s,
                                    &ctx, nullptr);

        auto start_time = steady_clock::now();
        while (!stop_event.load())
        {
            perf_buffer__poll(pb, 100);
            if (timeout_sec > 0)
            {
                auto curr_time = steady_clock::now();
                if (duration_cast<seconds>(curr_time - start_time).count() > timeout_sec)
                {
                    break;
                }
            }
        }

        perf_buffer__free(pb);
        bpf_object__close(obj);
        return logs;
    }

    auto print_logs(std::ostream &out, const std::vector<log> &logs)
    {
        for (const auto &l : logs)
        {
            out << l << std::endl;
        }
        out << std::endl;
    }

    auto analyse_logs(std::vector<log> &logs, std::string target_dest_ip, uint16_t target_dest_port, int window_sec)
    {
        std::cout << "Analysing logs for profiling..." << std::endl;
        std::unordered_map<context, std::vector<log>, ContextHash> ctx_aware_logs;
        auto filter_start_time = std::chrono::high_resolution_clock::now();
        for (auto &l : logs)
        {
            if (((l.ip == target_dest_ip || target_dest_ip == "0.0.0.0")) && l.port == target_dest_port)
            {
                ctx_aware_logs[make_context(l)].push_back(std::move(l));
            }
        }
        auto filter_end_time = std::chrono::high_resolution_clock::now();
        auto filter_duration_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(filter_end_time - filter_start_time).count();
        m_metric_profiler_log << "net_read_profiler_filtering_latency: " << filter_duration_ns << " ns" << std::endl;

        for (auto &[ctx, vec] : ctx_aware_logs)
        {
            print_logs(log_file, vec);
        }

        auto anomaly_detection_start_time = std::chrono::high_resolution_clock::now();
        std::unordered_map<context, std::vector<reqres>, ContextHash> pairs;
        for (auto &[ctx, vec] : ctx_aware_logs)
        {
            // Sort by timestamp
            std::sort(vec.begin(), vec.end(),
                      [](const log &a, const log &b)
                      {
                          return a.ts_ns < b.ts_ns;
                      });

            std::deque<log> pending_sends;

            for (auto &e : vec)
            {
                if (e.type == EVT_SEND && e.ret > 0)
                {
                    pending_sends.push_back(e);
                    continue;
                }

                if (e.type == EVT_RECV && e.ret > 0)
                {
                    // Try to match with earliest valid send
                    while (!pending_sends.empty())
                    {
                        auto &snd = pending_sends.front();

                        // recv must be after send
                        if (e.ts_ns <= snd.ts_ns)
                        {
                            break;
                        }

                        // Valid pair found
                        pairs[ctx].push_back(reqres{
                            .snd = snd,
                            .rcv = e,
                        });

                        pending_sends.pop_front();
                        break;
                    }
                }
            }
        }

        std::unordered_map<context, std::vector<double>, ContextHash> latencies_micros;
        for (auto &[ctx, vec] : pairs)
        {
            auto &m = latencies_micros[ctx];
            for (auto &w : vec)
            {
                int latency_micros = static_cast<double>(w.rcv.ts_ns - w.snd.ts_ns) / 1000;
                m.push_back(latency_micros);
            }
            std::sort(m.begin(), m.end());
        }

        metric_aggregated combined_metric;

        std::vector<int> all_latencies;

        for (auto &[ctx, latencies] : latencies_micros)
        {
            for (int l : latencies)
                all_latencies.push_back(l);
        }

        if (all_latencies.empty())
            return metric_aggregated{};

        std::sort(all_latencies.begin(), all_latencies.end());

        uint64_t sum = 0;
        for (int l : all_latencies)
            sum += l;

        double avg_latency_us =
            static_cast<double>(sum) / all_latencies.size();

        size_t p95_index =
            static_cast<size_t>(0.95 * (all_latencies.size() - 1));

        int p95_latency_us = all_latencies[p95_index];

        double frequency_rps =
            static_cast<double>(all_latencies.size()) / window_sec;

        combined_metric.avg_latency = avg_latency_us;
        combined_metric.p95_latency = p95_latency_us;
        combined_metric.freq = frequency_rps;
        combined_metric.ip = target_dest_ip;
        combined_metric.port = target_dest_port;

        auto anomaly_detection_end_time = std::chrono::high_resolution_clock::now();
        auto anomaly_detection_duration_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(anomaly_detection_end_time - anomaly_detection_start_time).count();
        m_metric_profiler_log << "net_read_profiler_anomaly_detection_latency: " << anomaly_detection_duration_ns << " ns" << std::endl;

        return combined_metric;
    }

    auto run_avg_latency_profiler(std::string ebpf_obj_file, std::string target_dest_ip, uint16_t target_dest_port, std::atomic<bool> &stop_event, double threshold_micros, int log_timeout_sec)
    {
        std::optional<metric_aggregated> ret{std::nullopt};
        while (!stop_event.load())
        {
            auto logs = generate_syscall_logs(ebpf_obj_file, log_timeout_sec, stop_event);
            std::cout << "Generated " << logs.size() << " logs" << std::endl;
            auto metric = analyse_logs(logs, target_dest_ip, target_dest_port, log_timeout_sec);

            std::cout
                << "{\n\tdst=" << metric.ip << ":" << metric.port
                << "\n\tavg=" << metric.avg_latency << " us"
                << "\n\tp95=" << metric.p95_latency << " us"
                << "\n\tfreq=" << metric.freq
                << "\n}" << std::endl;
            if (metric.avg_latency > threshold_micros)
            {
                std::cout << "QoS deviation detected in average network read latency" << std::endl;
                ret = metric;
                break;
            }
        }
        return ret;
    }

    auto run_p95latency_profiler(std::string ebpf_obj_file, std::string target_dest_ip, uint16_t target_dest_port, std::atomic<bool> &stop_event, double threshold_micros, int log_timeout_sec)
    {
        std::optional<metric_aggregated> ret{std::nullopt};
        while (!stop_event.load())
        {
            auto logs = generate_syscall_logs(ebpf_obj_file, log_timeout_sec, stop_event);
            auto metric = analyse_logs(logs, target_dest_ip, target_dest_port, log_timeout_sec);

            std::cout
                << "{\n\tdst=" << metric.ip << ":" << metric.port
                << "\n\tavg=" << metric.avg_latency << " us"
                << "\n\tp95=" << metric.p95_latency << " us"
                << "\n\tfreq=" << metric.freq
                << "\n}" << std::endl;
            if (metric.p95_latency > threshold_micros)
            {
                std::cout << "QoS deviation detected in network read p95 latency" << std::endl;
                ret = metric;
                break;
            }
        }
        return ret;
    }

    auto run_througput_profiler(std::string ebpf_obj_file, std::string target_dest_ip, uint16_t target_dest_port, std::atomic<bool> &stop_event, double threshold_rps, int log_timeout_sec)
    {
        std::optional<metric_aggregated> ret{std::nullopt};
        while (!stop_event.load())
        {
            auto logs = generate_syscall_logs(ebpf_obj_file, log_timeout_sec, stop_event);
            auto metric = analyse_logs(logs, target_dest_ip, target_dest_port, log_timeout_sec);

            std::cout
                << "{\n\tdst=" << metric.ip << ":" << metric.port
                << "\n\tavg=" << metric.avg_latency << " us"
                << "\n\tp95=" << metric.p95_latency << " us"
                << "\n\tfreq=" << metric.freq
                << "\n}" << std::endl;
            if (metric.freq < threshold_rps)
            {
                std::cout << "QoS deviation detected in network read throughput" << std::endl;
                ret = metric;
                break;
            }

        }
        return ret;
    }
};
