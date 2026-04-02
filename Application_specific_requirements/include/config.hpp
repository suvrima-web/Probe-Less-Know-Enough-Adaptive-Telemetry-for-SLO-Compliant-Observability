#ifndef CONFIG_HPP
#define CONFIG_HPP

#include <iostream>
#include <fstream>
#include <string>
#include <chrono>
#include <unordered_map>

std::string SCHEDULER_ANOMALY_TO_EVENTS_PATH;
std::string SCHEDULER_HOOKPOINTS_TO_EVENTS_PATH;
std::string SCHEDULER_QOS_TO_HOOKPOINT_PATH;
std::string SCHEDULER_HOOKPOINT_LOG_PATH;
std::string SCHEDULER_WEIGHT_LOG_PATH;
int SCHEDULER_WEIGHT_UPDATE_INTERVAL_SEC;
int OBSERVER_WEIGHT_UPDATE_TIME_OUT_SEC;

std::string OBSERVER_EBPF_CODE_PATH;
std::string OBSERVER_HOOKPOINT_TO_FUNC_PATH;
std::string OBSERVER_INT_TO_HOOKPOINT_PATH;
int OBSERVER_LOGGING_TIMEOUT_SEC;
std::chrono::milliseconds OBSERVER_LOCK_TIMEOUT_MILLIS;

std::string OBSERVER_EVENTS_LOG_PATH;
std::string OBSERVER_SYSCALL_LOG_PATH;
std::string OBSERVER_OVERHEAD_LOG_PATH;

std::string WEIGHT_LEARNER_EVENTS_LOG_PATH;
std::string WEIGHT_LEARNER_WEIGHT_LOG_PATH;
std::string WEIGHT_LEARNER_OVERHEAD_LOG_PATH;
std::string WEIGHT_LEARNER_LR;

std::string PROFILER_LOG_PATH;
int PROFILER_LOGGING_TIMEOUT_SEC;

std::string METRICS_SCHEDULER_LOG_PATH;
std::string METRICS_PROFILER_LOG_PATH;

inline auto load_config_file(const std::string &filename)
{
    using umss_t = std::unordered_map<std::string, std::string>;

    std::ifstream file(filename);
    if (!file.is_open())
    {
        throw std::runtime_error("Failed to open config file Path: " + filename);
    }

    umss_t ret;
    std::string line;

    while (getline(file, line))
    {
        if (line.empty() || line[0] == '#')
            continue;

        auto pos = line.find('=');
        if (pos == std::string::npos)
            continue;

        std::string key = line.substr(0, pos);
        std::string value = line.substr(pos + 1);

        ret[key] = value;
    }

    return ret;
}

inline auto set_config(const std::string &path)
{
    auto cfg = load_config_file(path);

    SCHEDULER_ANOMALY_TO_EVENTS_PATH = cfg["SCHEDULER_ANOMALY_TO_EVENTS_PATH"];
    SCHEDULER_HOOKPOINTS_TO_EVENTS_PATH = cfg["SCHEDULER_HOOKPOINTS_TO_EVENTS_PATH"];
    SCHEDULER_QOS_TO_HOOKPOINT_PATH = cfg["SCHEDULER_QOS_TO_HOOKPOINT_PATH"];
    SCHEDULER_HOOKPOINT_LOG_PATH = cfg["SCHEDULER_HOOKPOINT_LOG_PATH"];
    SCHEDULER_WEIGHT_LOG_PATH = cfg["SCHEDULER_WEIGHT_LOG_PATH"];
    SCHEDULER_WEIGHT_UPDATE_INTERVAL_SEC = std::stoi(cfg["SCHEDULER_WEIGHT_UPDATE_INTERVAL_SEC"]);
    OBSERVER_WEIGHT_UPDATE_TIME_OUT_SEC = std::stoi(cfg["OBSERVER_WEIGHT_UPDATE_TIME_OUT_SEC"]);

    OBSERVER_EBPF_CODE_PATH = cfg["OBSERVER_EBPF_CODE_PATH"];
    OBSERVER_HOOKPOINT_TO_FUNC_PATH = cfg["OBSERVER_HOOKPOINT_TO_FUNC_PATH"];
    OBSERVER_INT_TO_HOOKPOINT_PATH = cfg["OBSERVER_INT_TO_HOOKPOINT_PATH"];

    OBSERVER_EVENTS_LOG_PATH = cfg["OBSERVER_EVENTS_LOG_PATH"];
    OBSERVER_SYSCALL_LOG_PATH = cfg["OBSERVER_SYSCALL_LOG_PATH"];
    OBSERVER_OVERHEAD_LOG_PATH = cfg["OBSERVER_OVERHEAD_LOG_PATH"];

    WEIGHT_LEARNER_EVENTS_LOG_PATH = cfg["WEIGHT_LEARNER_EVENTS_LOG_PATH"];
    WEIGHT_LEARNER_WEIGHT_LOG_PATH = cfg["WEIGHT_LEARNER_WEIGHT_LOG_PATH"];
    WEIGHT_LEARNER_OVERHEAD_LOG_PATH = cfg["WEIGHT_LEARNER_OVERHEAD_LOG_PATH"];
    WEIGHT_LEARNER_LR = cfg["WEIGHT_LEARNER_LR"];

    OBSERVER_LOGGING_TIMEOUT_SEC = stoi(cfg["OBSERVER_LOGGING_TIMEOUT_SEC"]);
    OBSERVER_LOCK_TIMEOUT_MILLIS = std::chrono::milliseconds(stoi(cfg["OBSERVER_LOCK_TIMEOUT_MILLIS"]));

    PROFILER_LOG_PATH = cfg["PROFILER_LOG_PATH"];
    PROFILER_LOGGING_TIMEOUT_SEC = stoi(cfg["PROFILER_LOGGING_TIMEOUT_SEC"]);

    METRICS_SCHEDULER_LOG_PATH = cfg["METRICS_SCHEDULER_LOG_PATH"];
    METRICS_PROFILER_LOG_PATH = cfg["METRICS_PROFILER_LOG_PATH"];
}

inline auto print_config()
{
    std::cout << "\n===== PROFILER CONFIG =====\n";
    std::cout << "PROFILER_LOG_PATH = " << PROFILER_LOG_PATH << '\n';
    std::cout << "PROFILER_LOGGING_TIMEOUT_SEC = " << PROFILER_LOGGING_TIMEOUT_SEC << '\n';

    std::cout << "\n===== SCHEDULER CONFIG =====\n";
    std::cout << "SCHEDULER_ANOMALY_TO_EVENTS_PATH = " << SCHEDULER_ANOMALY_TO_EVENTS_PATH << '\n';
    std::cout << "SCHEDULER_HOOKPOINTS_TO_EVENTS_PATH = " << SCHEDULER_HOOKPOINTS_TO_EVENTS_PATH << '\n';
    std::cout << "SCHEDULER_QOS_TO_HOOKPOINT_PATH = " << SCHEDULER_QOS_TO_HOOKPOINT_PATH << '\n';
    std::cout << "SCHEDULER_HOOKPOINT_LOG_PATH = " << SCHEDULER_HOOKPOINT_LOG_PATH << '\n';
    std::cout << "SCHEDULER_WEIGHT_LOG_PATH = " << SCHEDULER_WEIGHT_LOG_PATH << '\n';
    std::cout << "SCHEDULER_WEIGHT_UPDATE_INTERVAL_SEC = " << SCHEDULER_WEIGHT_UPDATE_INTERVAL_SEC << '\n';
    std::cout << "OBSERVER_WEIGHT_UPDATE_TIME_OUT_SEC = " << OBSERVER_WEIGHT_UPDATE_TIME_OUT_SEC << '\n';

    std::cout << "\n===== OBSERVER CONFIG =====\n";
    std::cout << "OBSERVER_EBPF_CODE_PATH = " << OBSERVER_EBPF_CODE_PATH << '\n';
    std::cout << "OBSERVER_HOOKPOINT_TO_FUNC_PATH = " << OBSERVER_HOOKPOINT_TO_FUNC_PATH << '\n';
    std::cout << "OBSERVER_INT_TO_HOOKPOINT_PATH = " << OBSERVER_INT_TO_HOOKPOINT_PATH << '\n';

    std::cout << "OBSERVER_EVENTS_LOG_PATH = " << OBSERVER_EVENTS_LOG_PATH << '\n';
    std::cout << "OBSERVER_SYSCALL_LOG_PATH = " << OBSERVER_SYSCALL_LOG_PATH << '\n';
    std::cout << "OBSERVER_OVERHEAD_LOG_PATH = " << OBSERVER_OVERHEAD_LOG_PATH << '\n';

    std::cout << "OBSERVER_LOGGING_TIMEOUT_SEC = " << OBSERVER_LOGGING_TIMEOUT_SEC << '\n';
    std::cout << "OBSERVER_LOCK_TIMEOUT_MILLIS = " << OBSERVER_LOCK_TIMEOUT_MILLIS.count() << " ms\n";

    std::cout << "\n===== Weight Learner CONFIG =====\n";
    std::cout << "WEIGHT_LEARNER_EVENTS_LOG_PATH = " << WEIGHT_LEARNER_EVENTS_LOG_PATH << '\n';
    std::cout << "WEIGHT_LEARNER_WEIGHT_LOG_PATH = " << WEIGHT_LEARNER_WEIGHT_LOG_PATH << '\n';
    std::cout << "WEIGHT_LEARNER_OVERHEAD_LOG_PATH = " << WEIGHT_LEARNER_OVERHEAD_LOG_PATH << '\n';
    std::cout << "WEIGHT_LEARNER_LR = " << WEIGHT_LEARNER_LR << '\n';

    std::cout << "\n===== Metrics CONFIG =====\n";
    std::cout << "METRICS_SCHEDULER_LOG_PATH = " << METRICS_SCHEDULER_LOG_PATH << '\n';
    std::cout << "METRICS_PROFILER_LOG_PATH = " << METRICS_PROFILER_LOG_PATH << '\n';

    std::cout << "============================" << std::endl;
}

#endif