#ifndef HOOKPOINT_SCHEDULER_HPP
#define HOOKPOINT_SCHEDULER_HPP

#include <iostream>
#include <optional>
#include <fstream>
#include <sstream>
#include <vector>
#include <string>
#include <map>
#include <deque>
#include <chrono>
#include <thread>
#include <atomic>
#include <regex>
#include <mutex>
#include <condition_variable>
#include <fcntl.h>
#include <dirent.h>
#include <unistd.h>
#include <tuple>
#include <sys/stat.h>
#include "utils.hpp"
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
size_t estimate_string(const std::string &s)
{
    return sizeof(std::string) + s.capacity();
}

size_t estimate_vector(const std::vector<std::string> &v)
{
    size_t total = sizeof(std::vector<std::string>);
    for (const auto &s : v)
        total += sizeof(std::string) + s.capacity();
    return total;
}

size_t estimate_map_msvs(const std::map<std::string, std::vector<std::string>> &m)
{
    size_t total = sizeof(m);

    for (const auto &[k, v] : m)
    {
        total += sizeof(std::pair<const std::string, std::vector<std::string>>);

        total += sizeof(std::string) + k.capacity();

        total += estimate_vector(v);

        total += 3 * sizeof(void *); // tree pointers (approx RB-tree node overhead)
    }

    return total;
}

size_t estimate_map_msod(const std::map<std::string, std::optional<double>> &m)
{
    size_t total = sizeof(m);

    for (const auto &[k, v] : m)
    {
        total += sizeof(std::pair<const std::string, std::optional<double>>);
        total += sizeof(std::string) + k.capacity();
        total += 3 * sizeof(void *);
    }

    return total;
}

class HookpointScheduler
{
    using msvs_t = std::map<std::string, std::vector<std::string>>;
    using msod_t = std::map<std::string, std::optional<double>>;
    using msd_t = std::map<std::string, double>;
    using csr_t = const std::string &;
    using ss_t = std::set<std::string>;
    using os_t = std::optional<std::string>;
    using vs_t = std::vector<std::string>;

private:
    std::string m_anomaly_to_events_path;
    msvs_t m_anomaly_to_events;

    std::string m_hookpoint_to_events_path;
    msvs_t m_hookpoint_to_events;

    std::ofstream m_hookpoint_log;
    std::ofstream m_update_weights_log;

    msod_t m_hookpoint_weights;

    const double m_epsilon_weight = 1e-9;
    std::mutex m_mtx;

    // Return type -> void
    // Fills the provided map with events loaded from the JSON file at the given path.
    inline auto fill_events_map(msvs_t &m, csr_t json_path)
    {
        auto temp = load_json_map(json_path);
        if (temp != std::nullopt)
        {
            for (auto &[key, value] : *temp)
            {
                m.emplace(key, parse_str_to_vec_str(value));
            }
        }
        else
        {
            std::string err = "Failed to load json map from path: " + json_path;
            throw std::runtime_error(err);
        }
        return;
    }

    // Return type -> std::optional<double>
    // Retrieves the weight associated with the given hookpoint name.
    inline auto get_weight(csr_t name)
    {
        std::optional<double> ret = std::nullopt;
        if (m_hookpoint_weights.count(name))
        {
            ret = m_hookpoint_weights[name];
        }
        return ret;
    }

    // Return type -> std::vector<std::pair<double, std::string>>
    // Generates a sorted list of hookpoints based on their cost-effectiveness.
    inline auto get_weight_sorted_hookpoints(const ss_t &required_events, const msvs_t &hookpoint_events)
    {
        using vpds_t = std::vector<std::pair<double, std::string>>;
        vpds_t hookpoints_list;

        for (const auto &[k, v] : hookpoint_events)
        {
            auto intersection_vec = get_intersection(required_events, v);
            auto cnt = intersection_vec.size();
            auto wt = get_weight(k);
            if (cnt && wt.has_value())
            {
                auto cost = (wt.value()) / static_cast<double>(cnt);
                hookpoints_list.push_back(make_pair(cost, k));
            }
        }
        std::sort(hookpoints_list.begin(), hookpoints_list.end());
        return hookpoints_list;
    }

    // Return type -> std::optional<std::string>
    // Selects the best hookpoint based on the lowest cost from the sorted list.
    inline auto get_best_hookpoint(const ss_t &required_events, const msvs_t &hookpoint_events)
    {
        os_t ret = std::nullopt;
        auto hookpoints_list = get_weight_sorted_hookpoints(required_events, hookpoint_events);
        if (!hookpoints_list.empty())
        {
            ret = std::move(hookpoints_list.front().second);
        }
        return ret;
    }

public:
    // Constructor
    HookpointScheduler(csr_t path_atoe, csr_t path_htoe, csr_t path_hooklog, csr_t path_weightlog)
    {
        m_anomaly_to_events_path = path_atoe;
        m_hookpoint_to_events_path = path_htoe;

        fill_events_map(m_anomaly_to_events, m_anomaly_to_events_path);
        fill_events_map(m_hookpoint_to_events, m_hookpoint_to_events_path);

        m_hookpoint_log.open(path_hooklog, std::ios::out | std::ios::app);
        m_update_weights_log.open(path_weightlog, std::ios::out | std::ios::app);

        for (const auto &v : m_hookpoint_to_events)
        {
            m_hookpoint_weights[v.first] = std::nullopt;
        }
    }

    // Destructor
    ~HookpointScheduler()
    {
        m_hookpoint_log.close();
        m_update_weights_log.close();
    }

    // Return type -> std::vector<std::string>
    // Retrieves a list of all available hookpoints.
    inline auto get_all_hookpoints()
    {
        vs_t ret;
        for (const auto &[key, value] : m_hookpoint_to_events)
        {
            ret.push_back(key);
        }
        return ret;
    }

    // Return type -> void
    // Updates the weights of hookpoints based on the provided map.
    inline auto set_weights(const msod_t &weights, double lr)
    {
        std::lock_guard<std::mutex> lock{m_mtx};

        for (const auto &[k, v] : weights)
        {
            if (v.has_value() && m_hookpoint_weights[k].has_value())
            {
                m_hookpoint_weights[k] = (lr * v.value()) + ((1 - lr) * m_hookpoint_weights[k].value());
            }
            else
            {
                m_hookpoint_weights[k] = v;
            }
        }

        m_update_weights_log << "Time: " << timestamp() << "\t" << "Weights:" << "\n";
        for (const auto &[k, v] : m_hookpoint_weights)
        {
            m_update_weights_log << "\t\t" << k << " : " << (v.has_value() ? std::to_string(v.value()) : std::string("Unknown")) << "\n";
        }
        m_update_weights_log << std::endl;
    }

    // Return type -> std::vector<std::string>
    // Computes a minimal cost list of hookpoints for the specified anomaly type.
    inline auto get_hookpoint_list(csr_t anomaly_type)
    {
        std::lock_guard<std::mutex> lock{m_mtx};

        const auto &req_events = m_anomaly_to_events[anomaly_type];
        auto required_events_set = ss_t(req_events.begin(), req_events.end());
        auto hookpoint_events = m_hookpoint_to_events;

        std::vector<std::string> ret;
        while (!required_events_set.empty())
        {

            auto opt_hookpoint_name = get_best_hookpoint(required_events_set, hookpoint_events);
            if (!opt_hookpoint_name.has_value())
                break;
            ret.push_back(*opt_hookpoint_name);
            for (const auto &e : hookpoint_events[*opt_hookpoint_name])
            {
                if (required_events_set.count(e))
                {
                    required_events_set.erase(e);
                }
            }
            hookpoint_events.erase(*opt_hookpoint_name);
        }

        m_hookpoint_log << "Time: " << timestamp() << "\n";
        m_hookpoint_log << "\tAnomaly Type: " << anomaly_type << "\n";
        m_hookpoint_log << "\tHookpoint list: \n";
        for (const auto &v : ret)
        {
            m_hookpoint_log << "\t\t" << v << "\n";
        }
        m_hookpoint_log << std::endl;

        return ret;
    }
    auto print_complete_size()
    {
        size_t total = sizeof(*this);

        total += m_anomaly_to_events_path.capacity();
        total += m_hookpoint_to_events_path.capacity();

        total += estimate_map_msvs(m_anomaly_to_events);
        total += estimate_map_msvs(m_hookpoint_to_events);
        total += estimate_map_msod(m_hookpoint_weights);

        return total;
    }
};

#endif