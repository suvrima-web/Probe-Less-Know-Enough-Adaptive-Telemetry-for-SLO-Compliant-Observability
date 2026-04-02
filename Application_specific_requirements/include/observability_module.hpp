#ifndef OBSERVABILITY_MODULE_HPP
#define OBSERVABILITY_MODULE_HPP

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
const std::string OBSERVER_EBPF_MAP_EVENTS_NAME = "events";
const std::string OBSERVER_EBPF_MAP_PID_FILTER_NAME = "pid_filters";
constexpr size_t OBSERVER_PERF_BUFF_NUM_PAGES_PER_CPU = 256;
constexpr int OBSERVER_PERF_BUFF_POLL_TIMEOUT_MILLIS = 1000;

class Observer
{
    using mss_t = std::map<std::string, std::string>;
    using mis_t = std::map<int, std::string>;
    using msd_t = std::map<std::string, double>;
    using msod_t = std::map<std::string, std::optional<double>>;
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
    std::ofstream m_syscall_log;
    std::ofstream m_app_overhead_log;
    std::string m_ebpf_kern_code_path;

    struct bpf_object *m_bpf_obj;
    struct perf_buffer *m_perf_buf;
    int m_map_events_fd;
    int m_map_targets_fd;

    std::vector<std::pair<struct bpf_link *, std::string>> m_attached_links;

    std::vector<Event_t> logs;

    ou32_t m_target_pid;
    os_t m_target_cid;
    std::mutex m_mtx;

    int log_cnt;
    int lost_cnt;

    template <event_fn_t event_fn, loss_fn_t loss_fn>
    inline auto load_bpf_object(csr_t bpf_obj_path, void *ctx)
    {
        m_event_log << timestamp() << " [*] Loading BPF object from: " << bpf_obj_path << std::endl;

        m_bpf_obj = bpf_object__open_file(bpf_obj_path.c_str(), nullptr);
        if (!m_bpf_obj)
        {
            throw std::runtime_error("Observer: Failed to open BPF object file: " + bpf_obj_path + "error: " + strerror(errno));
        }
        if (bpf_object__load(m_bpf_obj) != 0)
        {
            bpf_object__close(m_bpf_obj);
            m_bpf_obj = nullptr;
            throw std::runtime_error("Observer: Failed to load BPF object file: " + bpf_obj_path + " error: " + strerror(errno));
        }

        struct bpf_map *map_events = bpf_object__find_map_by_name(m_bpf_obj, OBSERVER_EBPF_MAP_EVENTS_NAME.c_str());
        struct bpf_map *map_targets = bpf_object__find_map_by_name(m_bpf_obj, OBSERVER_EBPF_MAP_PID_FILTER_NAME.c_str());

        if (!map_events || !map_targets)
        {
            bpf_object__close(m_bpf_obj);
            m_bpf_obj = nullptr;
            throw std::runtime_error("Observer: Failed to find BPF map in loaded object file: " + bpf_obj_path + " error: " + strerror(errno));
        }

        m_map_events_fd = bpf_map__fd(map_events);
        m_map_targets_fd = bpf_map__fd(map_targets);

        m_perf_buf = perf_buffer__new(m_map_events_fd, OBSERVER_PERF_BUFF_NUM_PAGES_PER_CPU, event_fn, loss_fn, ctx, nullptr);
        if (!m_perf_buf)
        {
            bpf_object__close(m_bpf_obj);
            m_bpf_obj = nullptr;
            throw std::runtime_error("Observer: Failed to create perf buffer for BPF object file: " + bpf_obj_path + " error: " + strerror(errno));
        }

        m_event_log << timestamp() << " [+] BPF object loaded successfully" << std::endl;
    }

    inline auto set_pid_filter(ou32_t target_pid)
    {
        uint32_t key = 0;
        if (!target_pid.has_value())
        {
            bpf_map_delete_elem(m_map_targets_fd, &key);
            m_event_log << timestamp() << " [+] Cleared pid filters map entry" << std::endl;
        }
        else
        {
            uint32_t val = *target_pid;
            if (bpf_map_update_elem(m_map_targets_fd, &key, &val, BPF_ANY) != 0)
            {
                m_event_log << timestamp() << " [-] Failed to set pid filters map entry: key(" << key << ") val(" << val << ")" << std::endl;
            }
            else
            {
                m_event_log << timestamp() << " [-] Set pid filters map entry: key(" << key << ") val(" << val << ")" << std::endl;
            }
        }
    }

    inline auto clear_pid_filter()
    {
        set_pid_filter(std::nullopt);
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

    inline auto perf_event_cb(int cpu, void *data, __u32 size)
    {
        if (!data || size < sizeof(Event_t))
            return;
        Event_t evt;
        memcpy(&evt, data, sizeof(Event_t));
        const std::string &hname = m_int_to_hookpoint[evt.hook_id];
        bool print_cond = true;
        if (m_target_pid.has_value())
        {
            if (evt.tgid != m_target_pid.value())
                print_cond = false;
        }
        if (m_target_cid.has_value())
        {
            auto cid = get_container_id(evt.tgid);
            if (cid != m_target_cid.value())
                print_cond = false;
        }
        if (print_cond)
        {
            // m_syscall_log << "Time " << timestamp() << " BPF Time(in nano seconds): " << evt.start_time_ns << " ,Hookpoint Name: " << hname << ", Pid=" << evt.pid << ", tgid=" << evt.tgid << ", comm=" << evt.comm << "\n";
            // m_app_overhead_log << evt.end_time_ns - evt.start_time_ns << "\n";
            logs.push_back(evt);
            ++log_cnt;
        }
    }

    static auto s_perf_event_cb(void *ctx, int cpu, void *data, __u32 size)
    {
        Observer *self = static_cast<Observer *>(ctx);
        if (!self)
            return;
        self->perf_event_cb(cpu, data, size);
    }

    static auto s_perf_event_loss_cb(void *ctx, int cpu, __u64 cnt)
    {
        Observer *self = static_cast<Observer *>(ctx);
        if (!self)
            return;
        // self->m_event_log << timestamp() << "[-] Possibly lost " << cnt << " samples" << std::endl;
        self->lost_cnt+=cnt;
    }

public:
    Observer(csr_t ebpf_kern_code_path,
             csr_t hookpoint_to_func_path,
             csr_t int_to_hookpoint_path,
             csr_t event_log_path,
             csr_t syscall_log_path,
             csr_t app_overhead_log_path)
    {
        m_ebpf_kern_code_path = ebpf_kern_code_path;
        m_bpf_obj = nullptr;
        m_perf_buf = nullptr;
        m_target_pid = std::nullopt;
        m_target_cid = std::nullopt;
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

        m_event_log.open(event_log_path, std::ios::out | std::ios::app);
        m_syscall_log.open(syscall_log_path, std::ios::out | std::ios::app);
        m_app_overhead_log.open(app_overhead_log_path, std::ios::out | std::ios::app);
    }

    ~Observer()
    {
        unload_bpf_obj();
        m_event_log.close();
        m_syscall_log.close();
    }

    inline auto run(const vs_t &hookpoint_list, std::atomic<bool> &stop_event, int64_t timeout_sec, ou32_t target_pid, os_t target_cid)
    {
        using namespace std::chrono;
        std::lock_guard<std::mutex> lock{m_mtx};
        std::ios::sync_with_stdio(0);
        m_event_log.tie(0);
        m_syscall_log.tie(0);
        logs.clear();

        m_target_pid = target_pid;
        m_target_cid = target_cid;
        log_cnt = 0;
        lost_cnt = 0;
        m_event_log << timestamp() << " [*] Starting to collect logs" << std::endl;

        load_bpf_object<&s_perf_event_cb, &s_perf_event_loss_cb>(m_ebpf_kern_code_path, this);
        set_pid_filter(target_pid);
        attach_hookpoint_list(hookpoint_list);

        auto ret_time = high_resolution_clock::now();
        m_syscall_log << timestamp() << " [*] Starting to poll perf buffer" << std::endl;

        auto start_time = steady_clock::now();
        while (!stop_event.load())
        {
            int ret = perf_buffer__poll(m_perf_buf, OBSERVER_PERF_BUFF_POLL_TIMEOUT_MILLIS);
            if (timeout_sec > 0)
            {
                auto curr_time = steady_clock::now();
                if (duration_cast<seconds>(curr_time - start_time).count() > timeout_sec)
                {
                    m_event_log << timestamp() << " [+] Timeout reached, stopping to collect logs" << std::endl;
                    break;
                }
            }
        }

        m_syscall_log << timestamp() << " [+] Stopped polling perf buffer " << std::endl;
        unload_bpf_obj();
        m_target_cid = std::nullopt;
        m_target_pid = std::nullopt;
        return ret_time;
    }
    
    void print_log_cnt()
    {
        std::cout << "Logs collected: " << log_cnt << "\n";
        std::cout << "Lost Logs: " << lost_cnt << std::endl;
    }
    auto get_log_cnt()
    {
        return std::make_pair(log_cnt,lost_cnt);
    }
    void output_logs(){
        for(const auto& evt: logs){
            const std::string &hname = m_int_to_hookpoint[evt.hook_id];
            m_syscall_log << "Time " << timestamp() << " BPF Time(in nano seconds): " << evt.start_time_ns << " ,Hookpoint Name: " << hname << ", Pid=" << evt.pid << ", tgid=" << evt.tgid << ", comm=" << evt.comm << "\n";
            m_app_overhead_log << evt.end_time_ns - evt.start_time_ns << "\n";
        }
    }
};

#endif