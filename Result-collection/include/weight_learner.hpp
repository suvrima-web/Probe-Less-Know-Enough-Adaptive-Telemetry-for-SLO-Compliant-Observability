#ifndef WEIGHT_LEARNER_HPP
#define WEIGHT_LEARNER_HPP

#include <iostream>
#include <iomanip>
#include <fstream>
#include <sstream>
#include <vector>
#include <string>
#include <unordered_map>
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

#define COMM_LEN 32
const std::string WEIGHT_LEARNER_EBPF_MAP_EVENTS_NAME = "events";
const std::string WEIGHT_LEARNER_EBPF_MAP_PID_FILTER_NAME = "pid_filters";
constexpr size_t WEIGHT_LEARNER_PERF_BUFF_NUM_PAGES_PER_CPU = 64;
constexpr int WEIGHT_LEARNER_PERF_BUFF_POLL_TIMEOUT_MILLIS = 1000;

struct AttachTime
{
    double theta;
    double value;
    double get_weight() const
    {
        return theta * value;
    }

    friend std::ostream &operator<<(std::ostream &out, const AttachTime &arg)
    {
        out << "[ theta = " << arg.theta << " value = " << arg.value << " ]";
        return out;
    }
};
struct DataRate
{
    double theta;
    double value;
    double get_weight() const
    {
        return theta * value;
    }
    friend std::ostream &operator<<(std::ostream &out, const DataRate &arg)
    {
        out << "[ theta = " << arg.theta << " value = " << arg.value << " ]";
        return out;
    }
};
struct ExecutionTime
{
    double theta;
    double value;
    uint64_t cnt;
    double get_weight() const
    {
        return theta * value;
    }
    friend std::ostream &operator<<(std::ostream &out, const ExecutionTime &arg)
    {
        out << "[ theta = " << arg.theta << " value = " << arg.value << " ]";
        return out;
    }
};
struct VerifierComplexity
{
    double theta;
    uint64_t fail_cnt;
    uint64_t total_load_cnt;
    double get_weight() const
    {
        return total_load_cnt ? theta * (static_cast<double>(fail_cnt) / static_cast<double>(total_load_cnt)) : 0.0;
    }
    friend std::ostream &operator<<(std::ostream &out, const VerifierComplexity &arg)
    {
        out << "[ theta = " << arg.theta << " probability = " << arg.fail_cnt << "/" << arg.total_load_cnt << " ]";
        return out;
    }
};
struct InfoGain
{
    double theta;
    double value;
    double get_weight() const
    {
        return theta * value;
    }

    friend std::ostream &operator<<(std::ostream &out, const InfoGain &arg)
    {
        out << "[ theta = " << arg.theta << " value = " << arg.value << " ]";
        return out;
    }
};

class HookpointWeight
{
private:
    AttachTime m_attach_time;
    DataRate m_data_rate;
    ExecutionTime m_execution_time;
    VerifierComplexity m_verifier_complexity;
    InfoGain m_info_gain;
    bool m_attachable;

    static constexpr int num_param_weights = 5;

public:
    HookpointWeight()
    {
        reset();
    }

    inline void reset()
    {
        double theta = 1.0 / (static_cast<double>(num_param_weights));

        m_attach_time.theta = theta;
        m_attach_time.value = -1.0;

        m_data_rate.theta = theta;
        m_data_rate.value = -1.0;

        m_execution_time.theta = theta;
        m_execution_time.value = -1.0;
        m_execution_time.cnt = 0;

        m_verifier_complexity.theta = theta;
        m_verifier_complexity.fail_cnt = 0;
        m_verifier_complexity.total_load_cnt = 0;

        m_info_gain.theta = theta;
        m_info_gain.value = -1.0;

        m_attachable = false;
    }

    inline auto getWeight() const
    {
        double ret = m_attach_time.get_weight();
        ret += m_data_rate.get_weight();
        ret += m_execution_time.get_weight();
        ret += m_verifier_complexity.get_weight();
        ret += m_info_gain.get_weight();
        return ret;
    }

    friend std::ostream &operator<<(std::ostream &out, const HookpointWeight &arg)
    {
        out << "\tAttachTime: " << arg.m_attach_time
            << "\n\tDataProduced(KBPS): " << arg.m_data_rate
            << "\n\tExecutionTime: " << arg.m_execution_time
            << "\n\tFailRate: " << arg.m_verifier_complexity
            << "\n\tInfoGain: " << arg.m_info_gain;
        return out;
    }

    friend class WeightLearner;
};

class WeightLearner
{
    using msvs_t = std::map<std::string, std::vector<std::string>>;
    using mss_t = std::map<std::string, std::string>;
    using mis_t = std::map<int, std::string>;
    using msd_t = std::map<std::string, double>;
    using msod_t = std::map<std::string, std::optional<double>>;
    using msw_t = std::map<std::string, HookpointWeight>;
    using vs_t = std::vector<std::string>;
    using ou32_t = std::optional<uint32_t>;
    using os_t = std::optional<std::string>;
    using csr_t = const std::string &;
    using event_fn_t = void (*)(void *, int, void *, __u32);
    using loss_fn_t = void (*)(void *, int, __u64);

private:
    struct Event_t
    {
        __u64 start_time_ns;
        __u64 end_time_ns;
        __u32 hook_id;
        __u32 pid;
        __u32 tgid;
        char comm[COMM_LEN];
    };
    mss_t m_hookpoint_to_func;
    mis_t m_int_to_hookpoint;

    std::ofstream m_event_log;
    std::ofstream m_weight_log;
    std::ofstream m_app_overhead_log;
    std::string m_ebpf_kern_code_path;

    struct bpf_object *m_bpf_obj;
    struct perf_buffer *m_perf_buf;
    int m_map_events_fd;
    int m_map_targets_fd;

    std::vector<std::pair<struct bpf_link *, std::string>> m_attached_links;

    std::string m_hookpoint_to_events_path;
    msvs_t m_hookpoint_to_events;

    std::mutex m_mtx;

    msw_t m_weights;

    template <event_fn_t event_fn, loss_fn_t loss_fn>
    inline auto load_bpf_object(csr_t bpf_obj_path, void *ctx)
    {
        m_event_log << timestamp() << " [*] Loading BPF object from: " << bpf_obj_path << std::endl;

        m_bpf_obj = bpf_object__open_file(bpf_obj_path.c_str(), nullptr);
        if (!m_bpf_obj)
        {
            throw std::runtime_error("Weight Learner: Failed to open BPF object file: " + bpf_obj_path + "error: " + strerror(errno));
        }
        if (bpf_object__load(m_bpf_obj) != 0)
        {
            bpf_object__close(m_bpf_obj);
            m_bpf_obj = nullptr;
            throw std::runtime_error("Weight Learner: Failed to load BPF object file: " + bpf_obj_path + " error: " + strerror(errno));
        }

        struct bpf_map *map_events = bpf_object__find_map_by_name(m_bpf_obj, WEIGHT_LEARNER_EBPF_MAP_EVENTS_NAME.c_str());
        struct bpf_map *map_targets = bpf_object__find_map_by_name(m_bpf_obj, WEIGHT_LEARNER_EBPF_MAP_PID_FILTER_NAME.c_str());

        if (!map_events || !map_targets)
        {
            bpf_object__close(m_bpf_obj);
            m_bpf_obj = nullptr;
            throw std::runtime_error("Weight Learner: Failed to find BPF map in loaded object file: " + bpf_obj_path + " error: " + strerror(errno));
        }

        m_map_events_fd = bpf_map__fd(map_events);
        m_map_targets_fd = bpf_map__fd(map_targets);

        m_perf_buf = perf_buffer__new(m_map_events_fd, WEIGHT_LEARNER_PERF_BUFF_NUM_PAGES_PER_CPU, event_fn, loss_fn, ctx, nullptr);
        if (!m_perf_buf)
        {
            bpf_object__close(m_bpf_obj);
            m_bpf_obj = nullptr;
            throw std::runtime_error("Weight Learner: Failed to create perf buffer for BPF object file: " + bpf_obj_path + " error: " + strerror(errno));
        }

        m_event_log << timestamp() << " [+] BPF object loaded successfully" << std::endl;
    }

    inline auto attach_hookpoint(csr_t kprobe_name, csr_t func_name, bool kretprobe)
    {
        m_event_log << timestamp() << " [*] Attaching " << (!kretprobe ? "kprobe" : "kretprobe") << " " << func_name << " to hookpoint" << kprobe_name << std::endl;

        struct bpf_program *prog = bpf_object__find_program_by_name(m_bpf_obj, func_name.c_str());
        if (!prog)
        {
            m_event_log << timestamp() << " [-] Could not find " << func_name << " function to attach to " << kprobe_name << std::endl;
            return false;
        }

        auto link = bpf_program__attach_kprobe(prog, kretprobe, kprobe_name.c_str());
        if (!link)
        {
            m_event_log << timestamp() << " [!] Failed to attach " << (kretprobe ? "kprobe" : "kretprobe") << " " << func_name << " to hookpoint" << kprobe_name << " Error: " << strerror(errno) << std::endl;
            return false;
        }
        m_attached_links.push_back(make_pair(link, kprobe_name));

        m_event_log << timestamp() << " [*] Attached " << (kretprobe ? "kprobe" : "kretprobe") << " " << func_name << " to hookpoint" << kprobe_name << std::endl;
        return true;
    }

    inline auto attach_tracepoint(csr_t category, csr_t name, csr_t func_name)
    {
        m_event_log << timestamp() << " [*] Attaching tracepoint " << func_name << " to " << category << ":" << name << std::endl;

        struct bpf_program *prog = bpf_object__find_program_by_name(m_bpf_obj, func_name.c_str());
        if (!prog)
        {
            m_event_log << timestamp() << " [-] Could not find " << func_name << " function to attach to tracepoint " << category << ":" << name << std::endl;
            return false;
        }

        auto link = bpf_program__attach_tracepoint(prog, category.c_str(), name.c_str());
        if (!link)
        {
            m_event_log << timestamp() << " [!] Failed to attach tracepoint " << func_name << " to " << category << ":" << name << " Error: " << strerror(errno) << std::endl;
            return false;
        }

        std::string tracepoint_full_name = "tracepoint:" + category + ":" + name;
        m_attached_links.push_back(make_pair(link, tracepoint_full_name));

        m_event_log << timestamp() << " [+] Attached tracepoint " << func_name << " to " << category << ":" << name << std::endl;
        return true;
    }

    inline auto attach_hookpoint(csr_t &hname)
    {
        bool ret = true;
        if (m_hookpoint_to_func.count(hname) == 0)
        {
            m_event_log << timestamp() << " [!] No entry in hookpoint_to_func.json corresponding to " << hname << std::endl;
            ret = false;
        }
        else
        {
            auto func_name = m_hookpoint_to_func[hname];
            auto tokens = split_string(hname, ':');
            // Check if it's a tracepoint (format: tracepoint:category:name)
            if (tokens[0] == "tracepoint" && tokens.size() >= 3)
            {
                const auto &category = tokens[1];
                const auto &name = tokens[2];
                if (!attach_tracepoint(category, name, func_name))
                    ret = false;
            }
            // Otherwise it's a kprobe/kretprobe
            else if (tokens.size() >= 2)
            {
                bool kretprobe = (tokens[0] == "kretprobe" ? true : false);
                const auto &kprobe_name = tokens[1];
                if (!attach_hookpoint(kprobe_name, func_name, kretprobe))
                    ret = false;
            }
            else
            {
                m_event_log << timestamp() << " [!] Invalid hookpoint format: " << hname << std::endl;
                ret = false;
            }
        }
        return ret;
    }

    inline auto attach_hookpoint_list(vs_t hookpoints)
    {
        bool ret = true;
        for (auto &hookpoint_name : hookpoints)
        {
            if (!attach_hookpoint(hookpoint_name))
                ret = false;
        }
        return ret;
    }

    inline auto detach_all()
    {
        m_event_log << timestamp() << " [*] Detaching all attached hookpoints " << std::endl;

        for (auto &v : m_attached_links)
        {
            if (bpf_link__destroy(v.first) == 0)
            {
                m_event_log << timestamp() << " [+] Detached hookpoint: " << v.second << std::endl;
            }
            else
            {
                m_event_log << timestamp() << " [-] Failed to detach hookpoint: " << v.second << std::endl;
            }
        }
        m_attached_links.clear();

        m_event_log << timestamp() << " [+] Detached all attached hookpoints " << std::endl;
    }

    inline auto unload_bpf_obj()
    {
        m_event_log << timestamp() << " [*] Unloading BPF object" << std::endl;

        detach_all();

        if (m_perf_buf)
        {
            perf_buffer__free(m_perf_buf);
            m_perf_buf = nullptr;
        }

        if (m_bpf_obj)
        {
            bpf_object__close(m_bpf_obj);
            m_bpf_obj = nullptr;
        }

        m_event_log << timestamp() << " [+] BPF object unloaded" << std::endl;
        return true;
    }

    inline auto perf_weight_cb(int cpu, void *data, __u32 size)
    {
        if (!data || size < sizeof(Event_t))
            return;
        Event_t evt;
        memcpy(&evt, data, sizeof(Event_t));

        const std::string &hname = m_int_to_hookpoint[evt.hook_id];
        auto &weight_ref = m_weights[hname];

        weight_ref.m_execution_time.value += static_cast<double>(evt.end_time_ns - evt.start_time_ns) / 1e9;
        ++weight_ref.m_execution_time.cnt;

        weight_ref.m_data_rate.value += static_cast<double>(size) / 1000;
    }

    static auto s_perf_weight_cb(void *ctx, int cpu, void *data, __u32 size)
    {
        auto true_ctx = reinterpret_cast<WeightLearner *>(ctx);
        WeightLearner *self = true_ctx;
        if (!self)
            return;
        self->perf_weight_cb(cpu, data, size);
    }

    static auto s_perf_weight_loss_cb(void *ctx, int cpu, __u64 cnt)
    {
    }

    inline auto verify_program(csr_t target_prog_name)
    {
        const size_t LOG_BUF_SIZE = 16 * 1024;
        char log_buf[LOG_BUF_SIZE];
        struct bpf_object *obj;
        struct bpf_program *prog;
        int err;

        // 1. Open the object file
        obj = bpf_object__open_file(m_ebpf_kern_code_path.c_str(), NULL);
        if (!obj)
        {
            throw std::runtime_error("Failed to open object file: " + m_ebpf_kern_code_path);
        }

        // 2. Iterate over all programs to set autoload
        bpf_object__for_each_program(prog, obj)
        {
            const char *name = bpf_program__name(prog);

            // Only enable autoload for the target program
            if (strcmp(name, target_prog_name.c_str()) == 0)
            {
                bpf_program__set_autoload(prog, true);
                bpf_program__set_log_buf(prog, log_buf, LOG_BUF_SIZE);
                bpf_program__set_log_level(prog, 1 | 2);
            }
            else
            {
                bpf_program__set_autoload(prog, false);
            }
        }

        // 4. Cleanup
        bpf_object__close(obj);
        return (err == 0);
    }

    inline auto update_verifier_complexity(const vs_t &hookpoint_list)
    {
        for (const auto &hname : hookpoint_list)
        {
            if (m_hookpoint_to_func.count(hname) == 0)
            {
                continue;
            }
            auto func_name = m_hookpoint_to_func[hname];
            bool accepted = verify_program(func_name);
            auto &w = m_weights[hname];
            w.m_verifier_complexity.fail_cnt += (!accepted);
            ++w.m_verifier_complexity.total_load_cnt;
        }
    }

    inline auto normalize_weights(msw_t &weights)
    {
        double max_attach_time{-1.0}, max_bytes_kbps{-1.0}, max_execution_time{-1.0}, max_info_gain{-1.0};
        double min_attach_time{1e18}, min_bytes_kbps{1e18}, min_execution_time{1e18}, min_info_gain{1e18};

        double epsilon = 1e-9;

        for (const auto &[k, w] : weights)
        {
            if (w.m_attachable)
            {
                max_attach_time = std::max(max_attach_time, w.m_attach_time.value);
                min_attach_time = std::min(min_attach_time, w.m_attach_time.value);

                max_execution_time = std::max(max_execution_time, w.m_execution_time.value);
                min_execution_time = std::min(min_execution_time, w.m_execution_time.value);

                max_bytes_kbps = std::max(max_bytes_kbps, w.m_data_rate.value);
                min_bytes_kbps = std::min(min_bytes_kbps, w.m_data_rate.value);

                max_bytes_kbps = std::max(max_bytes_kbps, w.m_data_rate.value);
                min_bytes_kbps = std::min(min_bytes_kbps, w.m_data_rate.value);

                max_info_gain = std::max(max_info_gain, w.m_info_gain.value);
                min_info_gain = std::min(min_bytes_kbps, w.m_info_gain.value);
            }
        }

        for (auto &w : weights)
        {
            if (w.second.m_attachable)
            {
                w.second.m_attach_time.value -= min_attach_time;
                w.second.m_attach_time.value /= (max_attach_time - min_attach_time + epsilon);

                w.second.m_execution_time.value -= min_execution_time;
                w.second.m_execution_time.value /= (max_execution_time - min_execution_time + epsilon);

                w.second.m_data_rate.value -= min_bytes_kbps;
                w.second.m_data_rate.value /= (max_bytes_kbps - min_bytes_kbps + epsilon);

                w.second.m_info_gain.value -= min_info_gain;
                w.second.m_info_gain.value /= (max_info_gain - min_info_gain + epsilon);
            }
        }
    }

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

public:
    WeightLearner(csr_t ebpf_kern_code_path,
                  csr_t hookpoint_to_func_path,
                  csr_t int_to_hookpoint_path,
                  csr_t path_htoe,
                  csr_t event_log_path,
                  csr_t weight_log_path,
                  csr_t app_overhead_log_path)
    {
        m_ebpf_kern_code_path = ebpf_kern_code_path;
        m_bpf_obj = nullptr;
        m_perf_buf = nullptr;

        auto temp1 = load_json_map(hookpoint_to_func_path);
        if (temp1.has_value())
        {
            m_hookpoint_to_func = temp1.value();
        }
        auto temp2 = load_json_map(int_to_hookpoint_path);
        if (temp2.has_value())
        {
            for (const auto &[k, v] : temp2.value())
            {
                m_int_to_hookpoint[std::stoi(k)] = v;
            }
        }
        m_hookpoint_to_events_path = path_htoe;
        fill_events_map(m_hookpoint_to_events, m_hookpoint_to_events_path);

        m_event_log.open(event_log_path, std::ios::out | std::ios::app);
        m_weight_log.open(weight_log_path, std::ios::out | std::ios::app);
        m_app_overhead_log.open(app_overhead_log_path, std::ios::out | std::ios::app);
    }

    ~WeightLearner()
    {
        unload_bpf_obj();
        m_event_log.close();
        m_weight_log.close();
    }

    inline auto get_new_weights(const vs_t &hookpoint_list, std::atomic<bool> &stop_event, int64_t timeout_sec)
    {
        using namespace std::chrono;
        std::lock_guard<std::mutex> lock{m_mtx};

        update_verifier_complexity(hookpoint_list);

        load_bpf_object<&s_perf_weight_cb, &s_perf_weight_loss_cb>(m_ebpf_kern_code_path, this);

        for (const auto &v : hookpoint_list)
        {
            auto &w = m_weights[v];

            auto start_time = steady_clock::now();
            auto ret = attach_hookpoint(v);
            auto end_time = steady_clock::now();

            auto diff = duration_cast<nanoseconds>(end_time - start_time).count();
            if (ret)
            {
                w.m_attach_time.value = static_cast<double>(diff) / 1e9;
                w.m_execution_time.value = 0;
                w.m_execution_time.cnt = 0;
                w.m_data_rate.value = 0;
                w.m_info_gain.value = m_hookpoint_to_events[v].size();
                w.m_attachable = true;
            }
            else
            {
                // std::cout<<"Unable to attach: "<<v<<std::endl;
                w.m_attachable = false;
            }
        }

        auto start_time = steady_clock::now();
        while (!stop_event.load())
        {
            int ret = perf_buffer__poll(m_perf_buf, WEIGHT_LEARNER_PERF_BUFF_POLL_TIMEOUT_MILLIS);
            if (timeout_sec > 0)
            {
                auto curr_time = steady_clock::now();
                if (duration_cast<seconds>(curr_time - start_time).count() > timeout_sec)
                {
                    break;
                }
            }
        }

        for (auto &[k, w] : m_weights)
        {
            w.m_data_rate.value /= timeout_sec;
            if (w.m_execution_time.cnt)
                w.m_execution_time.value /= static_cast<double>(w.m_execution_time.cnt);
        }
        normalize_weights(m_weights);

        msod_t ret;
        for (auto &[k, w] : m_weights)
        {
            if (w.m_attachable)
            {
                ret[k] = w.getWeight();
                m_weight_log << timestamp() << " " << k << "\n"
                             << w << std::endl;
            }
            else
                ret[k] = std::nullopt;
        }

        unload_bpf_obj();
        return ret;
    }
};

#endif