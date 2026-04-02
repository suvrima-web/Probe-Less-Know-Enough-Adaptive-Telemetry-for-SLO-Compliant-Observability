#include <iostream>
#include <thread>
#include <atomic>
#include <string>
#include <unordered_map>
#include <mutex>
#include <csignal>
#include <condition_variable>
#include <memory>
#include <unistd.h>
#include "include/utils.hpp"
#include "include/config.hpp"
#include "include/hookpoint_scheduler.hpp"
#include "include/observability_module.hpp"
#include "include/weight_learner.hpp"
#include "include/intent_parser.hpp"
#include "include/net_read.hpp"
#include "include/disk_read.hpp"
#include "include/disk_write.hpp"

using namespace std::chrono;
static std::atomic<bool> stop_event{false};
static std::atomic<bool> first_update_done{false};
static std::ofstream metric_scheduler_log;
static std::ofstream metric_profiler_log;
static std::ofstream log_cnt_out;
static std::map<std::string, std::vector<std::string>> qos_to_hookpoint;

static auto run_all_observer(Observer &ob, std::string anomaly_name)
{
    std::cout << "Starting full log collection for high latency QoS Deviation" << std::endl;
    ob.run(qos_to_hookpoint[anomaly_name], stop_event, OBSERVER_LOGGING_TIMEOUT_SEC, std::nullopt, std::nullopt);
    std::cout << "Stopping full log collection for high latency QoS Deviation" << std::endl;
}

static auto get_pid_set(std::string pids)
{
    std::set<int> ret;
    std::stringstream ss(pids);
    std::string pid_str;

    while (std::getline(ss, pid_str, ','))
    {
        ret.insert(std::stoi(pid_str));
    }
    return ret;
}

static void print_scheduler_metric(std::ostream &out, std::string anomaly_name, double latency, double reduction_ratio, int num_selected_hookpoints, int num_total_hookpoints)
{
    out << "Anomaly: " << anomaly_name << " Latency: " << latency << "ns Reduction_Ratio: " << reduction_ratio << " Num_Selected_Hookpoints: " << num_selected_hookpoints << " Total_Hookpoints_QOS_Aware: " << num_total_hookpoints << std::endl;
}

static auto update_weights(HookpointScheduler &hs, std::optional<std::vector<std::string>> hlist)
{
    std::cout << "Started weight update thread" << std::endl;

    WeightLearner wl{OBSERVER_EBPF_CODE_PATH, OBSERVER_HOOKPOINT_TO_FUNC_PATH, OBSERVER_INT_TO_HOOKPOINT_PATH, SCHEDULER_HOOKPOINTS_TO_EVENTS_PATH, WEIGHT_LEARNER_EVENTS_LOG_PATH, WEIGHT_LEARNER_WEIGHT_LOG_PATH, WEIGHT_LEARNER_OVERHEAD_LOG_PATH};

    while (!stop_event.load())
    {
        if (!hlist.has_value())
        {
            hlist = hs.get_all_hookpoints();
        }
        auto new_weights = wl.get_new_weights(hlist.value(), stop_event, OBSERVER_WEIGHT_UPDATE_TIME_OUT_SEC);
        hs.set_weights(new_weights, std::stod(WEIGHT_LEARNER_LR));

        first_update_done = true;

        int sleep_time_seconds = SCHEDULER_WEIGHT_UPDATE_INTERVAL_SEC;
        while (sleep_time_seconds && !stop_event.load())
        {
            std::this_thread::sleep_for(std::chrono::seconds(1));
            sleep_time_seconds--;
        }
    }

    std::cout << "Stopped weight update thread" << std::endl;
}

static auto sigint_handler2(int)
{
    std::cout << "Ctrl C pressed for second time" << std::endl;
    exit(EXIT_SUCCESS);
}

static auto sigint_handler1(int)
{
    std::cout << "Ctrl C pressed for first time" << std::endl;
    stop_event.store(true);
    signal(SIGINT, sigint_handler2);
    std::cout << "Press Ctrl C again for direct exit" << std::endl;
}

static auto silence_libbpf(enum libbpf_print_level level, const char *format, va_list args)
{
    return 0; // Return 0 to indicate the message was "handled"
}

static auto create_log_dirs()
{
    std::cout << "Making log Directories" << std::endl;

    make_parent_dirs(PROFILER_LOG_PATH);

    make_parent_dirs(SCHEDULER_HOOKPOINT_LOG_PATH);
    make_parent_dirs(SCHEDULER_WEIGHT_LOG_PATH);

    make_parent_dirs(OBSERVER_EVENTS_LOG_PATH);
    make_parent_dirs(OBSERVER_SYSCALL_LOG_PATH);
    make_parent_dirs(OBSERVER_OVERHEAD_LOG_PATH);

    make_parent_dirs(WEIGHT_LEARNER_EVENTS_LOG_PATH);
    make_parent_dirs(WEIGHT_LEARNER_WEIGHT_LOG_PATH);
    make_parent_dirs(WEIGHT_LEARNER_OVERHEAD_LOG_PATH);

    make_parent_dirs(METRICS_SCHEDULER_LOG_PATH);
    make_parent_dirs(METRICS_PROFILER_LOG_PATH);

    std::cout << "Made log Directories" << std::endl;
}

static void handle_net_read_latency(std::unordered_map<std::string, std::string> &metadata, HookpointScheduler &hs, bool p95)
{
    std::cout << "Starting to handle network read latency for  ";
    for (auto &[k, v] : metadata)
    {
        std::cout << k << ":" << v << " ";
    }
    std::cout << std::endl;

    if (metadata.count("ip") == 0)
    {
        throw std::runtime_error("ip not present in metadata");
    }
    if (metadata.count("port") == 0)
    {
        throw std::runtime_error("port not present in metadata");
    }
    if (metadata.count("threshold") == 0)
    {
        throw std::runtime_error("threshold not present in metadata");
    }

    NetReadProfiler p(PROFILER_LOG_PATH, metric_profiler_log);
    auto deviation_ctx = (p95 == false) ? p.run_avg_latency_profiler("./ebpf-progs/syscall_netlog.bpf.o", metadata["ip"], std::stoi(metadata["port"]), stop_event, std::stod(metadata["threshold"]), PROFILER_LOGGING_TIMEOUT_SEC) : p.run_p95latency_profiler("./ebpf-progs/syscall_netlog.bpf.o", metadata["ip"], std::stoi(metadata["port"]), stop_event, std::stod(metadata["threshold"]), PROFILER_LOGGING_TIMEOUT_SEC);

    if (deviation_ctx.has_value())
    {

        auto scheduler_start_time = high_resolution_clock::now();
        auto hlist = hs.get_hookpoint_list("high_net_read_latency");
        auto scheduler_end_time = high_resolution_clock::now();
        auto duration_ns = duration_cast<nanoseconds>(scheduler_end_time - scheduler_start_time).count();
        auto reduction_ratio = static_cast<double>(hlist.size()) / static_cast<double>(std::max(qos_to_hookpoint["high_net_read_latency"].size(), 1UL));

        print_scheduler_metric(metric_scheduler_log, "high_net_read_latency", duration_ns, reduction_ratio, hlist.size(), qos_to_hookpoint["high_net_read_latency"].size());

        Observer ob1{OBSERVER_EBPF_CODE_PATH, OBSERVER_HOOKPOINT_TO_FUNC_PATH, OBSERVER_INT_TO_HOOKPOINT_PATH, OBSERVER_EVENTS_LOG_PATH, OBSERVER_SYSCALL_LOG_PATH, OBSERVER_OVERHEAD_LOG_PATH};
        Observer ob2{OBSERVER_EBPF_CODE_PATH, OBSERVER_HOOKPOINT_TO_FUNC_PATH, OBSERVER_INT_TO_HOOKPOINT_PATH, OBSERVER_EVENTS_LOG_PATH, OBSERVER_SYSCALL_LOG_PATH, OBSERVER_OVERHEAD_LOG_PATH};

        std::thread all_hookpoints([&]
                                   { run_all_observer(ob2, "high_net_read_latency"); });

        std::cout << "Starting minimal log collection for high latency QoS Deviation" << std::endl;
        ob1.run(hlist, stop_event, OBSERVER_LOGGING_TIMEOUT_SEC, std::nullopt, std::nullopt);
        std::cout << "Stopping minimal log collection for high latency QoS Deviation" << std::endl;

        all_hookpoints.join();
        std::cout << "MINIMAL HOOKPOINTS: " << std::endl;
        ob1.print_log_cnt();
        std::cout << "\nALL HOOKPOINTS: " << std::endl;
        ob2.print_log_cnt();
        log_cnt_out << "MINIMAL_HOOKPOINTS: ";
        log_cnt_out << ob1.get_log_cnt().first << std::endl;
        log_cnt_out << "ALL_HOOKPOINTS: ";
        log_cnt_out << ob2.get_log_cnt().first << std::endl;

        ob1.output_logs();
    }
}

static void handle_net_read_througput(std::unordered_map<std::string, std::string> &metadata, HookpointScheduler &hs)
{
    std::cout << "Starting to handle network read througput for  ";
    for (auto &[k, v] : metadata)
    {
        std::cout << k << ":" << v << " ";
    }
    std::cout << std::endl;

    if (metadata.count("ip") == 0)
    {
        throw std::runtime_error("ip not present in metadata");
    }
    if (metadata.count("port") == 0)
    {
        throw std::runtime_error("port not present in metadata");
    }
    if (metadata.count("threshold") == 0)
    {
        throw std::runtime_error("threshold not present in metadata");
    }

    NetReadProfiler p(PROFILER_LOG_PATH, metric_profiler_log);
    auto deviation_ctx = p.run_througput_profiler("./ebpf-progs/syscall_netlog.bpf.o", metadata["ip"], std::stoi(metadata["port"]), stop_event, std::stod(metadata["threshold"]), PROFILER_LOGGING_TIMEOUT_SEC);
    if (deviation_ctx.has_value())
    {

        auto scheduler_start_time = high_resolution_clock::now();
        auto hlist = hs.get_hookpoint_list("low_net_read_throughput");
        auto scheduler_end_time = high_resolution_clock::now();
        auto duration_ns = duration_cast<nanoseconds>(scheduler_end_time - scheduler_start_time).count();
        auto reduction_ratio = static_cast<double>(hlist.size()) / static_cast<double>(std::max(qos_to_hookpoint["low_net_read_throughput"].size(), 1UL));
        print_scheduler_metric(metric_scheduler_log, "low_net_read_throughput", duration_ns, reduction_ratio, hlist.size(), qos_to_hookpoint["low_net_read_throughput"].size());

        Observer ob1{OBSERVER_EBPF_CODE_PATH, OBSERVER_HOOKPOINT_TO_FUNC_PATH, OBSERVER_INT_TO_HOOKPOINT_PATH, OBSERVER_EVENTS_LOG_PATH, OBSERVER_SYSCALL_LOG_PATH, OBSERVER_OVERHEAD_LOG_PATH};
        Observer ob2{OBSERVER_EBPF_CODE_PATH, OBSERVER_HOOKPOINT_TO_FUNC_PATH, OBSERVER_INT_TO_HOOKPOINT_PATH, OBSERVER_EVENTS_LOG_PATH, OBSERVER_SYSCALL_LOG_PATH, OBSERVER_OVERHEAD_LOG_PATH};

        std::thread all_hookpoints([&]
                                   { run_all_observer(ob2, "low_net_read_throughput"); });

        std::cout << "Starting minimal log collection for high latency QoS Deviation" << std::endl;
        ob1.run(hlist, stop_event, OBSERVER_LOGGING_TIMEOUT_SEC, std::nullopt, std::nullopt);
        std::cout << "Stopping minimal log collection for high latency QoS Deviation" << std::endl;

        all_hookpoints.join();
        std::cout << "MINIMAL HOOKPOINTS: " << std::endl;
        ob1.print_log_cnt();
        std::cout << "\nALL HOOKPOINTS: " << std::endl;
        ob2.print_log_cnt();

        log_cnt_out << "MINIMAL_HOOKPOINTS: ";
        log_cnt_out << ob1.get_log_cnt().first << std::endl;
        log_cnt_out << "ALL_HOOKPOINTS: ";
        log_cnt_out << ob2.get_log_cnt().first << std::endl;

        ob1.output_logs();
    }
}

static void handle_disk_read_latency(std::unordered_map<std::string, std::string> &metadata, HookpointScheduler &hs, bool p95)
{
    std::cout << "Starting to handle disk read latency for  ";
    for (auto &[k, v] : metadata)
    {
        std::cout << k << ":" << v << " ";
    }
    std::cout << std::endl;

    if (metadata.count("pids") == 0)
    {
        throw std::runtime_error("pid not present in metadata");
    }
    if (metadata.count("threshold") == 0)
    {
        throw std::runtime_error("threshold not present in metadata");
    }

    DiskReadProfiler p(PROFILER_LOG_PATH, metric_profiler_log);
    auto deviation_ctx = (p95 == false) ? p.run_avg_latency_profiler("./ebpf-progs/syscall_diskread.bpf.o", get_pid_set(metadata["pids"]), stop_event, std::stod(metadata["threshold"]), PROFILER_LOGGING_TIMEOUT_SEC) : p.run_p95latency_profiler("./ebpf-progs/syscall_diskread.bpf.o", get_pid_set(metadata["pids"]), stop_event, std::stod(metadata["threshold"]), PROFILER_LOGGING_TIMEOUT_SEC);

    if (deviation_ctx.has_value())
    {

        auto scheduler_start_time = high_resolution_clock::now();
        auto hlist = hs.get_hookpoint_list("high_disk_read_latency");
        auto scheduler_end_time = high_resolution_clock::now();

        auto duration_ns = duration_cast<nanoseconds>(scheduler_end_time - scheduler_start_time).count();
        auto reduction_ratio = static_cast<double>(hlist.size()) / static_cast<double>(std::max(qos_to_hookpoint["high_disk_read_latency"].size(), 1UL));
        print_scheduler_metric(metric_scheduler_log, "high_disk_read_latency", duration_ns, reduction_ratio, hlist.size(), qos_to_hookpoint["high_disk_read_latency"].size());

        Observer ob1{OBSERVER_EBPF_CODE_PATH, OBSERVER_HOOKPOINT_TO_FUNC_PATH, OBSERVER_INT_TO_HOOKPOINT_PATH, OBSERVER_EVENTS_LOG_PATH, OBSERVER_SYSCALL_LOG_PATH, OBSERVER_OVERHEAD_LOG_PATH};
        Observer ob2{OBSERVER_EBPF_CODE_PATH, OBSERVER_HOOKPOINT_TO_FUNC_PATH, OBSERVER_INT_TO_HOOKPOINT_PATH, OBSERVER_EVENTS_LOG_PATH, OBSERVER_SYSCALL_LOG_PATH, OBSERVER_OVERHEAD_LOG_PATH};

        std::thread all_hookpoints([&]
                                   { run_all_observer(ob2, "high_disk_read_latency"); });

        std::cout << "Starting minimal log collection for high latency QoS Deviation" << std::endl;
        ob1.run(hlist, stop_event, OBSERVER_LOGGING_TIMEOUT_SEC, std::nullopt, std::nullopt);
        std::cout << "Stopping minimal log collection for high latency QoS Deviation" << std::endl;

        all_hookpoints.join();
        std::cout << "MINIMAL HOOKPOINTS: " << std::endl;
        ob1.print_log_cnt();
        std::cout << "\nALL HOOKPOINTS: " << std::endl;
        ob2.print_log_cnt();

        log_cnt_out << "MINIMAL_HOOKPOINTS: ";
        log_cnt_out << ob1.get_log_cnt().first << std::endl;
        log_cnt_out << "ALL_HOOKPOINTS: ";
        log_cnt_out << ob2.get_log_cnt().first << std::endl;

        ob1.output_logs();
    }
}

static void handle_disk_read_throughput(std::unordered_map<std::string, std::string> &metadata, HookpointScheduler &hs)
{
    std::cout << "Starting to handle disk read throughput for  ";
    for (auto &[k, v] : metadata)
    {
        std::cout << k << ":" << v << " ";
    }
    std::cout << std::endl;

    if (metadata.count("pids") == 0)
    {
        throw std::runtime_error("pid not present in metadata");
    }
    if (metadata.count("threshold") == 0)
    {
        throw std::runtime_error("threshold not present in metadata");
    }

    DiskReadProfiler p(PROFILER_LOG_PATH, metric_profiler_log);
    auto deviation_ctx = p.run_througput_profiler("./ebpf-progs/syscall_diskread.bpf.o", get_pid_set(metadata["pids"]), stop_event, std::stod(metadata["threshold"]), PROFILER_LOGGING_TIMEOUT_SEC);

    if (deviation_ctx.has_value())
    {

        auto scheduler_start_time = high_resolution_clock::now();
        auto hlist = hs.get_hookpoint_list("low_disk_read_througput");
        auto scheduler_end_time = high_resolution_clock::now();
        auto duration_ns = duration_cast<nanoseconds>(scheduler_end_time - scheduler_start_time).count();
        auto reduction_ratio = static_cast<double>(hlist.size()) / static_cast<double>(std::max(qos_to_hookpoint["low_disk_read_througput"].size(), 1UL));
        print_scheduler_metric(metric_scheduler_log, "low_disk_read_througput", duration_ns, reduction_ratio, hlist.size(), qos_to_hookpoint["low_disk_read_througput"].size());

        Observer ob1{OBSERVER_EBPF_CODE_PATH, OBSERVER_HOOKPOINT_TO_FUNC_PATH, OBSERVER_INT_TO_HOOKPOINT_PATH, OBSERVER_EVENTS_LOG_PATH, OBSERVER_SYSCALL_LOG_PATH, OBSERVER_OVERHEAD_LOG_PATH};
        Observer ob2{OBSERVER_EBPF_CODE_PATH, OBSERVER_HOOKPOINT_TO_FUNC_PATH, OBSERVER_INT_TO_HOOKPOINT_PATH, OBSERVER_EVENTS_LOG_PATH, OBSERVER_SYSCALL_LOG_PATH, OBSERVER_OVERHEAD_LOG_PATH};

        std::thread all_hookpoints([&]
                                   { run_all_observer(ob2, "low_disk_read_througput"); });

        std::cout << "Starting minimal log collection for high latency QoS Deviation" << std::endl;
        ob1.run(hlist, stop_event, OBSERVER_LOGGING_TIMEOUT_SEC, std::nullopt, std::nullopt);
        std::cout << "Stopping minimal log collection for high latency QoS Deviation" << std::endl;

        all_hookpoints.join();
        std::cout << "MINIMAL HOOKPOINTS: " << std::endl;
        ob1.print_log_cnt();
        std::cout << "\nALL HOOKPOINTS: " << std::endl;
        ob2.print_log_cnt();

        log_cnt_out << "MINIMAL_HOOKPOINTS: ";
        log_cnt_out << ob1.get_log_cnt().first << std::endl;
        log_cnt_out << "ALL_HOOKPOINTS: ";
        log_cnt_out << ob2.get_log_cnt().first << std::endl;

        ob1.output_logs();
    }
}

static void handle_disk_read_error(std::unordered_map<std::string, std::string> &metadata, HookpointScheduler &hs)
{
    std::cout << "Starting to handle disk read error for  ";
    for (auto &[k, v] : metadata)
    {
        std::cout << k << ":" << v << " ";
    }
    std::cout << std::endl;

    if (metadata.count("pids") == 0)
    {
        throw std::runtime_error("pid not present in metadata");
    }
    if (metadata.count("threshold") == 0)
    {
        throw std::runtime_error("threshold not present in metadata");
    }

    DiskReadProfiler p(PROFILER_LOG_PATH, metric_profiler_log);
    auto deviation_ctx = p.run_error_profiler("./ebpf-progs/syscall_diskread.bpf.o", get_pid_set(metadata["pids"]), stop_event, std::stod(metadata["threshold"]), PROFILER_LOGGING_TIMEOUT_SEC);

    if (deviation_ctx.has_value())
    {

        auto scheduler_start_time = high_resolution_clock::now();
        auto hlist = hs.get_hookpoint_list("high_disk_read_error");
        auto scheduler_end_time = high_resolution_clock::now();

        auto duration_ns = duration_cast<nanoseconds>(scheduler_end_time - scheduler_start_time).count();
        auto reduction_ratio = static_cast<double>(hlist.size()) / static_cast<double>(std::max(qos_to_hookpoint["high_disk_read_error"].size(), 1UL));
        print_scheduler_metric(metric_scheduler_log, "high_disk_read_error", duration_ns, reduction_ratio, hlist.size(), qos_to_hookpoint["high_disk_read_error"].size());

        Observer ob1{OBSERVER_EBPF_CODE_PATH, OBSERVER_HOOKPOINT_TO_FUNC_PATH, OBSERVER_INT_TO_HOOKPOINT_PATH, OBSERVER_EVENTS_LOG_PATH, OBSERVER_SYSCALL_LOG_PATH, OBSERVER_OVERHEAD_LOG_PATH};
        Observer ob2{OBSERVER_EBPF_CODE_PATH, OBSERVER_HOOKPOINT_TO_FUNC_PATH, OBSERVER_INT_TO_HOOKPOINT_PATH, OBSERVER_EVENTS_LOG_PATH, OBSERVER_SYSCALL_LOG_PATH, OBSERVER_OVERHEAD_LOG_PATH};

        std::thread all_hookpoints([&]
                                   { run_all_observer(ob2, "high_disk_read_error"); });

        std::cout << "Starting minimal log collection for high latency QoS Deviation" << std::endl;
        ob1.run(hlist, stop_event, OBSERVER_LOGGING_TIMEOUT_SEC, std::nullopt, std::nullopt);
        std::cout << "Stopping minimal log collection for high latency QoS Deviation" << std::endl;

        all_hookpoints.join();
        std::cout << "MINIMAL HOOKPOINTS: " << std::endl;
        ob1.print_log_cnt();
        std::cout << "\nALL HOOKPOINTS: " << std::endl;
        ob2.print_log_cnt();

        log_cnt_out << "MINIMAL_HOOKPOINTS: ";
        log_cnt_out << ob1.get_log_cnt().first << std::endl;
        log_cnt_out << "ALL_HOOKPOINTS: ";
        log_cnt_out << ob2.get_log_cnt().first << std::endl;

        ob1.output_logs();
    }
}

static void handle_disk_write_latency(std::unordered_map<std::string, std::string> &metadata, HookpointScheduler &hs, bool p95)
{
    std::cout << "Starting to handle disk read latency for  ";
    for (auto &[k, v] : metadata)
    {
        std::cout << k << ":" << v << " ";
    }
    std::cout << std::endl;

    if (metadata.count("pids") == 0)
    {
        throw std::runtime_error("pid not present in metadata");
    }
    if (metadata.count("threshold") == 0)
    {
        throw std::runtime_error("threshold not present in metadata");
    }

    DiskWriteProfiler p(PROFILER_LOG_PATH, metric_profiler_log);
    auto deviation_ctx = (p95 == false) ? p.run_avg_latency_profiler("./ebpf-progs/syscall_diskwrite.bpf.o", get_pid_set(metadata["pids"]), stop_event, std::stod(metadata["threshold"]), PROFILER_LOGGING_TIMEOUT_SEC) : p.run_p95latency_profiler("./ebpf-progs/syscall_diskwrite.bpf.o", get_pid_set(metadata["pids"]), stop_event, std::stod(metadata["threshold"]), PROFILER_LOGGING_TIMEOUT_SEC);

    if (deviation_ctx.has_value())
    {

        auto scheduler_start_time = high_resolution_clock::now();
        auto hlist = hs.get_hookpoint_list("high_disk_write_latency");
        auto scheduler_end_time = high_resolution_clock::now();

        auto duration_ns = duration_cast<nanoseconds>(scheduler_end_time - scheduler_start_time).count();
        auto reduction_ratio = static_cast<double>(hlist.size()) / static_cast<double>(std::max(qos_to_hookpoint["high_disk_write_latency"].size(), 1UL));
        print_scheduler_metric(metric_scheduler_log, "high_disk_write_latency", duration_ns, reduction_ratio, hlist.size(), qos_to_hookpoint["high_disk_write_latency"].size());

        Observer ob1{OBSERVER_EBPF_CODE_PATH, OBSERVER_HOOKPOINT_TO_FUNC_PATH, OBSERVER_INT_TO_HOOKPOINT_PATH, OBSERVER_EVENTS_LOG_PATH, OBSERVER_SYSCALL_LOG_PATH, OBSERVER_OVERHEAD_LOG_PATH};
        Observer ob2{OBSERVER_EBPF_CODE_PATH, OBSERVER_HOOKPOINT_TO_FUNC_PATH, OBSERVER_INT_TO_HOOKPOINT_PATH, OBSERVER_EVENTS_LOG_PATH, OBSERVER_SYSCALL_LOG_PATH, OBSERVER_OVERHEAD_LOG_PATH};

        std::thread all_hookpoints([&]
                                   { run_all_observer(ob2, "high_disk_write_latency"); });

        std::cout << "Starting minimal log collection for high latency QoS Deviation" << std::endl;
        ob1.run(hlist, stop_event, OBSERVER_LOGGING_TIMEOUT_SEC, std::nullopt, std::nullopt);
        std::cout << "Stopping minimal log collection for high latency QoS Deviation" << std::endl;

        all_hookpoints.join();
        std::cout << "MINIMAL HOOKPOINTS: " << std::endl;
        ob1.print_log_cnt();
        std::cout << "\nALL HOOKPOINTS: " << std::endl;
        ob2.print_log_cnt();

        log_cnt_out << "MINIMAL_HOOKPOINTS: ";
        log_cnt_out << ob1.get_log_cnt().first << std::endl;
        log_cnt_out << "ALL_HOOKPOINTS: ";
        log_cnt_out << ob2.get_log_cnt().first << std::endl;

        ob1.output_logs();
    }
}

static void handle_disk_write_throughput(std::unordered_map<std::string, std::string> &metadata, HookpointScheduler &hs)
{
    std::cout << "Starting to handle disk read throughput for  ";
    for (auto &[k, v] : metadata)
    {
        std::cout << k << ":" << v << " ";
    }
    std::cout << std::endl;

    if (metadata.count("pids") == 0)
    {
        throw std::runtime_error("pid not present in metadata");
    }
    if (metadata.count("threshold") == 0)
    {
        throw std::runtime_error("threshold not present in metadata");
    }

    DiskWriteProfiler p(PROFILER_LOG_PATH, metric_profiler_log);
    auto deviation_ctx = p.run_througput_profiler("./ebpf-progs/syscall_diskwrite.bpf.o", get_pid_set(metadata["pids"]), stop_event, std::stod(metadata["threshold"]), PROFILER_LOGGING_TIMEOUT_SEC);

    if (deviation_ctx.has_value())
    {

        auto scheduler_start_time = high_resolution_clock::now();
        auto hlist = hs.get_hookpoint_list("low_disk_write_througput");
        auto scheduler_end_time = high_resolution_clock::now();

        auto duration_ns = duration_cast<nanoseconds>(scheduler_end_time - scheduler_start_time).count();
        auto reduction_ratio = static_cast<double>(hlist.size()) / static_cast<double>(std::max(qos_to_hookpoint["low_disk_write_througput"].size(), 1UL));
        print_scheduler_metric(metric_scheduler_log, "low_disk_write_througput", duration_ns, reduction_ratio, hlist.size(), qos_to_hookpoint["low_disk_write_througput"].size());

        Observer ob1{OBSERVER_EBPF_CODE_PATH, OBSERVER_HOOKPOINT_TO_FUNC_PATH, OBSERVER_INT_TO_HOOKPOINT_PATH, OBSERVER_EVENTS_LOG_PATH, OBSERVER_SYSCALL_LOG_PATH, OBSERVER_OVERHEAD_LOG_PATH};
        Observer ob2{OBSERVER_EBPF_CODE_PATH, OBSERVER_HOOKPOINT_TO_FUNC_PATH, OBSERVER_INT_TO_HOOKPOINT_PATH, OBSERVER_EVENTS_LOG_PATH, OBSERVER_SYSCALL_LOG_PATH, OBSERVER_OVERHEAD_LOG_PATH};

        std::thread all_hookpoints([&]
                                   { run_all_observer(ob2, "low_disk_write_througput"); });

        std::cout << "Starting minimal log collection for high latency QoS Deviation" << std::endl;
        ob1.run(hlist, stop_event, OBSERVER_LOGGING_TIMEOUT_SEC, std::nullopt, std::nullopt);
        std::cout << "Stopping minimal log collection for high latency QoS Deviation" << std::endl;

        all_hookpoints.join();
        std::cout << "MINIMAL HOOKPOINTS: " << std::endl;
        ob1.print_log_cnt();
        std::cout << "\nALL HOOKPOINTS: " << std::endl;
        ob2.print_log_cnt();

        log_cnt_out << "MINIMAL_HOOKPOINTS: ";
        log_cnt_out << ob1.get_log_cnt().first << std::endl;
        log_cnt_out << "ALL_HOOKPOINTS: ";
        log_cnt_out << ob2.get_log_cnt().first << std::endl;

        ob1.output_logs();
    }
}

static void handle_disk_write_error(std::unordered_map<std::string, std::string> &metadata, HookpointScheduler &hs)
{
    std::cout << "Starting to handle disk read error for  ";
    for (auto &[k, v] : metadata)
    {
        std::cout << k << ":" << v << " ";
    }
    std::cout << std::endl;

    if (metadata.count("pids") == 0)
    {
        throw std::runtime_error("pid not present in metadata");
    }
    if (metadata.count("threshold") == 0)
    {
        throw std::runtime_error("threshold not present in metadata");
    }

    DiskWriteProfiler p(PROFILER_LOG_PATH, metric_profiler_log);
    auto deviation_ctx = p.run_error_profiler("./ebpf-progs/syscall_diskwrite.bpf.o", get_pid_set(metadata["pids"]), stop_event, std::stod(metadata["threshold"]), PROFILER_LOGGING_TIMEOUT_SEC);

    if (deviation_ctx.has_value())
    {

        auto scheduler_start_time = high_resolution_clock::now();
        auto hlist = hs.get_hookpoint_list("high_disk_write_error");
        auto scheduler_end_time = high_resolution_clock::now();

        auto duration_ns = duration_cast<nanoseconds>(scheduler_end_time - scheduler_start_time).count();
        auto reduction_ratio = static_cast<double>(hlist.size()) / static_cast<double>(std::max(qos_to_hookpoint["high_disk_write_error"].size(), 1UL));
        print_scheduler_metric(metric_scheduler_log, "high_disk_write_error", duration_ns, reduction_ratio, hlist.size(), qos_to_hookpoint["high_disk_write_error"].size());

        Observer ob1{OBSERVER_EBPF_CODE_PATH, OBSERVER_HOOKPOINT_TO_FUNC_PATH, OBSERVER_INT_TO_HOOKPOINT_PATH, OBSERVER_EVENTS_LOG_PATH, OBSERVER_SYSCALL_LOG_PATH, OBSERVER_OVERHEAD_LOG_PATH};
        Observer ob2{OBSERVER_EBPF_CODE_PATH, OBSERVER_HOOKPOINT_TO_FUNC_PATH, OBSERVER_INT_TO_HOOKPOINT_PATH, OBSERVER_EVENTS_LOG_PATH, OBSERVER_SYSCALL_LOG_PATH, OBSERVER_OVERHEAD_LOG_PATH};

        std::thread all_hookpoints([&]
                                   { run_all_observer(ob2, "high_disk_write_error"); });

        std::cout << "Starting minimal log collection for high latency QoS Deviation" << std::endl;
        ob1.run(hlist, stop_event, OBSERVER_LOGGING_TIMEOUT_SEC, std::nullopt, std::nullopt);
        std::cout << "Stopping minimal log collection for high latency QoS Deviation" << std::endl;

        all_hookpoints.join();
        std::cout << "MINIMAL HOOKPOINTS: " << std::endl;
        ob1.print_log_cnt();
        std::cout << "\nALL HOOKPOINTS: " << std::endl;
        ob2.print_log_cnt();

        log_cnt_out << "MINIMAL_HOOKPOINTS: ";
        log_cnt_out << ob1.get_log_cnt().first << std::endl;
        log_cnt_out << "ALL_HOOKPOINTS: ";
        log_cnt_out << ob2.get_log_cnt().first << std::endl;

        ob1.output_logs();
    }
}

static void handle_intent(Intent intent, std::unordered_map<std::string, std::string> &metadata, HookpointScheduler &hs)
{
    if (intent.direction == Direction::READ)
    {
        if (intent.resource == Resource::NET)
        {
            if (intent.qos == QoSDimension::LATENCY || intent.qos == QoSDimension::P95LATENCY)
            {
                handle_net_read_latency(metadata, hs, intent.qos == QoSDimension::P95LATENCY);
            }
            else if (intent.qos == QoSDimension::THROUGHPUT)
            {
                handle_net_read_througput(metadata, hs);
            }
        }
        else if (intent.resource == Resource::DISK)
        {
            if (intent.qos == QoSDimension::LATENCY || intent.qos == QoSDimension::P95LATENCY)
            {
                handle_disk_read_latency(metadata, hs, intent.qos == QoSDimension::P95LATENCY);
            }
            else if (intent.qos == QoSDimension::THROUGHPUT)
            {
                handle_disk_read_throughput(metadata, hs);
            }
            else
            {
                handle_disk_read_error(metadata, hs);
            }
        }
    }
    else
    {
        if (intent.resource == Resource::DISK)
        {
            if (intent.qos == QoSDimension::LATENCY || intent.qos == QoSDimension::P95LATENCY)
            {
                handle_disk_write_latency(metadata, hs, intent.qos == QoSDimension::P95LATENCY);
            }
            else if (intent.qos == QoSDimension::THROUGHPUT)
            {
                handle_disk_write_throughput(metadata, hs);
            }
            else
            {
                handle_disk_write_error(metadata, hs);
            }
        }
    }
}

static std::string get_anomaly_name(Intent intent)
{
    if (intent.direction == Direction::READ)
    {
        if (intent.resource == Resource::NET)
        {
            if (intent.qos == QoSDimension::LATENCY || intent.qos == QoSDimension::P95LATENCY)
            {
                return "high_net_read_latency";
            }
            else if (intent.qos == QoSDimension::THROUGHPUT)
            {
                return "low_net_read_throughput";
            }
        }
        else if (intent.resource == Resource::DISK)
        {
            if (intent.qos == QoSDimension::LATENCY || intent.qos == QoSDimension::P95LATENCY)
            {
                return "high_disk_read_latency";
            }
            else if (intent.qos == QoSDimension::THROUGHPUT)
            {
                return "low_disk_read_througput";
            }
            else
            {
                return "high_disk_read_error";
            }
        }
    }
    else
    {
        if (intent.resource == Resource::DISK)
        {
            if (intent.qos == QoSDimension::LATENCY || intent.qos == QoSDimension::P95LATENCY)
            {
                return "high_disk_write_latency";
            }
            else if (intent.qos == QoSDimension::THROUGHPUT)
            {
                return "low_disk_write_througput";
            }
            else
            {
                return "high_disk_write_error";
            }
        }
    }
    return "";
}

int main(int argc, char *argv[])
{
    std::cout << "PID: " << getpid() << std::endl;
    // int x;
    // std::cin >> x;
    if (argc < 3)
    {
        std::cerr << "Usage: " << argv[0] << " <intent_file_path> <metadata_file_path>" << std::endl;
        return EXIT_FAILURE;
    }

    signal(SIGINT, sigint_handler1);
    libbpf_set_print(silence_libbpf);

    set_config("./config.txt");

    // print_config();
    create_log_dirs();
    metric_scheduler_log.open(METRICS_SCHEDULER_LOG_PATH, std::ios::out | std::ios::app);
    metric_profiler_log.open(METRICS_PROFILER_LOG_PATH, std::ios::out | std::ios::app);
    log_cnt_out.open("./Log_Counts.txt", std::ios::out | std::ios::app);

    std::string intent_file_path = argv[1];
    std::string metadata_file_path = argv[2];

    std::cout << "Parsing intent file: " << intent_file_path << std::endl;
    auto intent_parse_start_time = high_resolution_clock::now();
    auto intent = parse_intent_file(intent_file_path);
    auto intent_parse_end_time = high_resolution_clock::now();
    auto duration_ns = duration_cast<nanoseconds>(intent_parse_end_time - intent_parse_start_time).count();
    metric_profiler_log << "intent: " << intent.line << std::endl;
    metric_profiler_log << "intent_parsing_latency: " << duration_ns << " ns" << std::endl;
    std::cout << "Parsed intent file, line: " << intent.line << std::endl;

    auto temp = load_json_map(SCHEDULER_QOS_TO_HOOKPOINT_PATH);
    if (temp != std::nullopt)
    {
        for (auto &[key, value] : *temp)
        {
            qos_to_hookpoint.emplace(key, parse_str_to_vec_str(value));
        }
    }
    else
    {
        std::string err = "Failed to load json map from path: " + SCHEDULER_QOS_TO_HOOKPOINT_PATH;
        throw std::runtime_error(err);
    }

    std::cout << "Creating Hookpoint scheduler object" << std::endl;
    HookpointScheduler scheduler(SCHEDULER_ANOMALY_TO_EVENTS_PATH, SCHEDULER_HOOKPOINTS_TO_EVENTS_PATH, SCHEDULER_HOOKPOINT_LOG_PATH, SCHEDULER_WEIGHT_LOG_PATH);
    std::cout << "Created Hookpoint scheduler object" << std::endl;

    auto hlist = qos_to_hookpoint[get_anomaly_name(intent)];

    std::cout << "Starting Weight update thread" << std::endl;
    auto update_weights_thread = std::thread([&]()
                                             { update_weights(scheduler, hlist); });

    std::cout << "Waiting for setting hookpoint weights for the first time..." << std::endl;
    while (!first_update_done.load())
        sleep(1);

    std::cout << "Staring Observability system for service: " << intent.target_service << std::endl;

    auto metadata = load_config_file(metadata_file_path);
    metadata["threshold"] = intent.threshold;

    hlist = scheduler.get_hookpoint_list(get_anomaly_name(intent));
    std::cout << "Size of scheduler " << sizeof(scheduler) + scheduler.print_complete_size() << std::endl;
    while (!stop_event.load())
    {
        handle_intent(intent, metadata, scheduler);

        stop_event = true;
        // Observer ob1{OBSERVER_EBPF_CODE_PATH, OBSERVER_HOOKPOINT_TO_FUNC_PATH, OBSERVER_INT_TO_HOOKPOINT_PATH, OBSERVER_EVENTS_LOG_PATH, OBSERVER_SYSCALL_LOG_PATH, OBSERVER_OVERHEAD_LOG_PATH};
        // ob1.run(hlist, stop_event, OBSERVER_LOGGING_TIMEOUT_SEC, std::nullopt, std::nullopt);
        // ob1.print_log_cnt();
    }

    if (update_weights_thread.joinable())
        update_weights_thread.join();
}
