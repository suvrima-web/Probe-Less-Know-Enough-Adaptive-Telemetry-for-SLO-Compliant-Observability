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

class DiskWriteProfiler
{
    std::ofstream log_file;
    std::ofstream &m_metric_profiler_log;

public:
    DiskWriteProfiler(std::string log_file_path, std::ofstream &metric_profiler_log) : log_file(log_file_path, std::ios::out | std::ios::app), m_metric_profiler_log{metric_profiler_log}
    {
        if (!log_file.is_open())
        {
            throw std::runtime_error("Failed to open log file: " + log_file_path);
        }
    }

    ~DiskWriteProfiler()
    {
        if (log_file.is_open())
        {
            log_file.close();
        }
    }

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
        int64_t ret;
        __u32 syscall;
    };

    struct log
    {
        uint64_t ts_ns;
        uint32_t pid;
        uint32_t tid;
        uint32_t syscall_id;
        int fd;
        int64_t ret;
        std::string get_event_name(event_type et) const
        {
            switch (et)
            {
            case WRITE_ENTER:
                return "WRITE_ENTER";
            case WRITE_EXIT:
                return "WRITE_EXIT";
            case PWRITE64_ENTER:
                return "PWRITE64_ENTER";
            case PWRITE64_EXIT:
                return "PWRITE64_EXIT";
            default:
                return "UNKNOWN";
            }
        }

        friend std::ostream &operator<<(std::ostream &os, const log &l)
        {
            os << "ts=" << l.ts_ns
               << ", pid=" << l.pid
               << ", tid=" << l.tid
               << ", syscall=" << l.get_event_name(static_cast<event_type>(l.syscall_id))
               << ", fd=" << l.fd
               << ", ret=" << l.ret;
            return os;
        }
    };

    struct context
    {
        uint32_t pid;
        uint32_t tid;
        int fd;
        bool operator==(const context &b) const
        {
            return pid == b.pid &&
                   tid == b.tid &&
                   fd == b.fd;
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
            return seed;
        }
    };

    struct reqres
    {
        log write_enter;
        log write_exit;
    };

    struct metric_aggregated
    {
        double avg_latency;
        double p95_latency;
        double througput;
        double error_percent;
        std::string target_pids;
    };

    context make_context(const log &l)
    {
        return context{
            .pid = l.pid,
            .tid = l.tid,
            .fd = l.fd};
    }

    inline uint64_t key(uint32_t pid, int fd)
    {
        return (uint64_t(pid) << 32) | uint32_t(fd);
    }

    inline void handle_event(std::vector<log> *ctx, void *data)
    {
        auto *ev = (event *)data;

        log l;
        l.ts_ns = ev->ts_ns;
        l.pid = ev->pid;
        l.tid = ev->tid;
        l.syscall_id = ev->syscall;
        l.fd = ev->fd;
        l.ret = ev->ret;
        ctx->push_back(std::move(l));
    }

    static void handle_event_s(void *ctx, int, void *data, __u32)
    {
        auto true_ctx = static_cast<std::pair<DiskWriteProfiler *, std::vector<log> *> *>(ctx);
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

    auto analyse_logs(std::vector<log> &logs, std::set<int> target_pids, int window_sec)
    {
        std::cout << "Analysing logs for profiling..." << std::endl;
        std::unordered_map<context, std::vector<log>, ContextHash> ctx_aware_logs;
        auto filter_start_time = std::chrono::high_resolution_clock::now();
        for (auto &l : logs)
        {
            if (target_pids.count(l.pid))
            {
                ctx_aware_logs[make_context(l)].push_back(std::move(l));
            }
        }
        auto filter_end_time = std::chrono::high_resolution_clock::now();
        auto filter_duration_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(filter_end_time - filter_start_time).count();
        m_metric_profiler_log << "disk_write_profiler_filtering_latency: " << filter_duration_ns << " ns" << std::endl;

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

            std::deque<log> pending_enters;

            for (auto &e : vec)
            {
                if (e.syscall_id == WRITE_ENTER || e.syscall_id == PWRITE64_ENTER)
                {
                    pending_enters.push_back(e);
                    continue;
                }
                else if (e.syscall_id == WRITE_EXIT || e.syscall_id == PWRITE64_EXIT)
                {
                    // Try to match with earliest valid enter
                    while (!pending_enters.empty())
                    {
                        auto &ent = pending_enters.front();

                        // exit must be after enter
                        if (e.ts_ns <= ent.ts_ns)
                        {
                            break;
                        }

                        // Valid pair found
                        pairs[ctx].push_back(reqres{
                            .write_enter = ent,
                            .write_exit = e,
                        });

                        pending_enters.pop_front();
                        break;
                    }
                }
            }
        }

        std::vector<double> all_latencies;

        int64_t total_bytes_written = 0;
        int64_t total_err_cnt = 0;
        size_t total_requests = 0;

        for (auto &[ctx, vec] : pairs)
        {
            for (auto &w : vec)
            {
                double latency_micros =
                    static_cast<double>(w.write_exit.ts_ns - w.write_enter.ts_ns) / 1000.0;

                all_latencies.push_back(latency_micros);

                auto b = w.write_exit.ret;
                total_bytes_written += (b > 0 ? b : 0);
                total_err_cnt += (b < 0 ? 1 : 0);
            }
        }

        metric_aggregated metric;

        if (!all_latencies.empty())
        {
            std::sort(all_latencies.begin(), all_latencies.end());

            uint64_t sum = 0;
            for (double l : all_latencies)
                sum += l;

            total_requests = all_latencies.size();

            double avg_latency_us =
                static_cast<double>(sum) / total_requests;

            size_t p95_index =
                static_cast<size_t>(0.95 * (total_requests - 1));

            double p95_latency_us =
                all_latencies[p95_index];

            double throughput =
                static_cast<double>(total_bytes_written) / window_sec;

            double error_percent =
                (static_cast<double>(total_err_cnt) / total_requests) * 100.0;

            metric.avg_latency = avg_latency_us;
            metric.p95_latency = p95_latency_us;
            metric.througput = throughput;
            metric.error_percent = error_percent;
        }
        auto anomaly_detection_end_time = std::chrono::high_resolution_clock::now();
        auto anomaly_detection_duration_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(anomaly_detection_end_time - anomaly_detection_start_time).count();

        for (auto p : target_pids)
        {
            metric.target_pids += (std::to_string(p) + ",");
        }
        if (metric.target_pids.length() > 0)
            metric.target_pids.pop_back();
        m_metric_profiler_log << "disk_write_profiler_anomaly_detection_latency: " << anomaly_detection_duration_ns << " ns" << std::endl;
        return metric;
    }

    auto run_avg_latency_profiler(std::string ebpf_obj_file, std::set<int> target_pids, std::atomic<bool> &stop_event, double threshold_micros, int log_timeout_sec)
    {
        std::optional<metric_aggregated> ret{std::nullopt};
        while (!stop_event.load())
        {
            auto logs = generate_syscall_logs(ebpf_obj_file, log_timeout_sec, stop_event);
            auto metric = analyse_logs(logs, target_pids, log_timeout_sec);
            std::cout
                << "{\n\ttarget_pids=" << metric.target_pids
                << "\n\tavg=" << metric.avg_latency << " us"
                << "\n\tp95=" << metric.p95_latency << " us"
                << "\n\tthroughput(in bytes/second)=" << metric.througput
                << "\n\terror rate(in %)=" << metric.error_percent
                << "\n}" << std::endl;
            if (metric.avg_latency > threshold_micros)
            {
                std::cout << "QoS deviation detected in average disk write latency" << std::endl;
                ret = metric;
                break;
            }
        }
        return ret;
    }

    auto run_p95latency_profiler(std::string ebpf_obj_file, std::set<int> target_pids, std::atomic<bool> &stop_event, double threshold_micros, int log_timeout_sec)
    {
        std::optional<metric_aggregated> ret{std::nullopt};
        while (!stop_event.load())
        {
            auto logs = generate_syscall_logs(ebpf_obj_file, log_timeout_sec, stop_event);
            auto metric = analyse_logs(logs, target_pids, log_timeout_sec);

            std::cout
                << "{\n\ttarget_pids=" << metric.target_pids
                << "\n\tavg=" << metric.avg_latency << " us"
                << "\n\tp95=" << metric.p95_latency << " us"
                << "\n\tthroughput(in bytes/second)=" << metric.througput
                << "\n\terror rate(in %)=" << metric.error_percent
                << "\n}" << std::endl;
            if (metric.p95_latency > threshold_micros)
            {
                std::cout << "QoS deviation detected in disk write p95 latency" << std::endl;
                ret = metric;
                break;
            }
        }
        return ret;
    }

    auto run_througput_profiler(std::string ebpf_obj_file, std::set<int> target_pids, std::atomic<bool> &stop_event, double threshold_bps, int log_timeout_sec)
    {
        std::optional<metric_aggregated> ret{std::nullopt};
        while (!stop_event.load())
        {
            auto logs = generate_syscall_logs(ebpf_obj_file, log_timeout_sec, stop_event);
            auto metric = analyse_logs(logs, target_pids, log_timeout_sec);

            std::cout
                << "{\n\ttarget_pids=" << metric.target_pids
                << "\n\tavg=" << metric.avg_latency << " us"
                << "\n\tp95=" << metric.p95_latency << " us"
                << "\n\tthroughput(in bytes/second)=" << metric.througput
                << "\n\terror rate(in %)=" << metric.error_percent
                << "\n}" << std::endl;
            if (metric.througput < threshold_bps)
            {
                std::cout << "QoS deviation detected in disk write througput" << std::endl;
                ret = metric;
                break;
            }
        }
        return ret;
    }

    auto run_error_profiler(std::string ebpf_obj_file, std::set<int> target_pids, std::atomic<bool> &stop_event, double threshold_percent, int log_timeout_sec)
    {
        std::optional<metric_aggregated> ret{std::nullopt};
        while (!stop_event.load())
        {
            auto logs = generate_syscall_logs(ebpf_obj_file, log_timeout_sec, stop_event);
            auto metric = analyse_logs(logs, target_pids, log_timeout_sec);
            std::cout
                << "{\n\ttarget_pids=" << metric.target_pids
                << "\n\tavg=" << metric.avg_latency << " us"
                << "\n\tp95=" << metric.p95_latency << " us"
                << "\n\tthroughput(in bytes/second)=" << metric.througput
                << "\n\terror rate(in %)=" << metric.error_percent
                << "\n}" << std::endl;
            if (metric.error_percent > threshold_percent)
            {
                std::cout << "QoS deviation detected in disk write error rate percent" << std::endl;
                ret = metric;
                break;
            }
        }
        return ret;
    }
};
