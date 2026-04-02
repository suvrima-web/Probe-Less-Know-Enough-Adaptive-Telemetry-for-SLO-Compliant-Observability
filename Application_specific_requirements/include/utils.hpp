#ifndef UTILS_H
#define UTILS_H

#include <set>
#include <string>
#include <optional>
#include <fstream>
#include <map>
#include <regex>
#include <fstream>
#include <sstream>
#include <filesystem>
#include <dirent.h>
#include <stdexcept>
#include <iostream>
#include <algorithm>
#include <string>
#include <nlohmann/json.hpp>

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

// Return type -> std::string
// Get the container ID for a given PID
inline auto get_container_id(int pid)
{
    static const std::string fallback_container_id = "host";
    std::string cgroup_path = "/proc/" + std::to_string(pid) + "/cgroup";
    std::ifstream file(cgroup_path);

    if (!file.is_open())
    {
        return fallback_container_id;
    }

    std::stringstream buffer;
    buffer << file.rdbuf();
    std::string txt = buffer.str();
    file.close();

    // docker systemd slice pattern
    std::regex docker_pattern(R"(docker[-/]([0-9a-f]{12,64})\.scope)");
    std::smatch match;
    if (std::regex_search(txt, match, docker_pattern))
    {
        return match[1].str();
    }

    // direct container id
    std::regex direct_pattern(R"(/([0-9a-f]{12,64})(?:\.scope)?)");
    if (std::regex_search(txt, match, direct_pattern))
    {
        return match[1].str();
    }

    // kubepods pattern
    std::regex kube_pattern(R"(kubepods[^/]+/pod[^/]+/([0-9a-f]{12,64})(?:\.scope)?)");
    if (std::regex_search(txt, match, kube_pattern))
    {
        return match[1].str();
    }

    // Fallback to "host" if no container ID is found
    return fallback_container_id;
}

// Return type -> std::optional<std::string>
// Find the libc path for a given PID
inline auto get_libc(int pid)
{
    std::string maps_path = "/proc/" + std::to_string(pid) + "/maps";
    std::ifstream file(maps_path);

    std::optional<std::string> ret = std::nullopt;

    if (!file.is_open())
    {
        return ret;
    }

    std::string line;
    std::string libc_path_in_container;

    while (std::getline(file, line))
    {
        if (line.find("libc.so.6") != std::string::npos)
        {
            std::istringstream iss(line);
            std::string last_token;
            std::string token;
            while (iss >> token)
            {
                last_token = token;
            }
            libc_path_in_container = last_token;
            break;
        }
    }
    file.close();

    if (libc_path_in_container.empty())
    {
        return ret;
    }

    std::string full_libc_path = "/proc/" + std::to_string(pid) + "/root" + libc_path_in_container;

    if (!std::filesystem::exists(full_libc_path))
    {
        return ret;
    }

    ret = std::move(full_libc_path);
    return ret;
}

// Return type -> void
// Create parent directories for a given file path
inline auto make_parent_dirs(const std::string &file)
{
    using namespace std::filesystem;
    path file_path(file);
    path parent = file_path.parent_path();

    if (!parent.empty())
    {
        create_directories(parent);
    }
}

// Return type -> std::optional<std::map<std::string, std::string>>
// Load a JSON file into a map of strings
inline auto load_json_map(const std::string &path)
{
    using o_mss_t = std::optional<std::map<std::string, std::string>>;

    o_mss_t ret = std::nullopt;
    std::ifstream file(path);
    if (!file.is_open())
    {
        return ret;
    }

    try
    {
        nlohmann::json j;
        file >> j;

        if (!j.is_object())
        {
            return ret;
        }

        std::map<std::string, std::string> result;
        for (auto &[key, value] : j.items())
        {
            if (value.is_string())
            {
                result[key] = value.get<std::string>();
            }
            else if (value.is_number())
            {
                result[key] = value.dump();
            }
            else if (value.is_boolean())
            {
                result[key] = value.get<bool>() ? "true" : "false";
            }
            else if (value.is_null())
            {
                result[key] = "null";
            }
            else
            {
                result[key] = value.dump();
            }
        }

        ret = result;
    }
    catch (...)
    {
    }
    return ret;
}

// Return type -> std::string
// Remove ANSI escape codes from a string
inline auto remove_ansi(const std::string &s)
{
    if (s.empty())
    {
        return s;
    }

    std::string result = s;

    if (result.size() >= 3 && result.substr(0, 2) == "b'" && result.back() == '\'')
    {
        result = result.substr(2, result.size() - 3);
    }

    std::regex ansi_pattern(R"(\x1b\[[0-9;]*m)");
    return std::regex_replace(result, ansi_pattern, "");
}

// Return type -> std::string
// Remove ANSI escape codes from a vector of uint8_t(bytes)
inline auto remove_ansi(const std::vector<uint8_t> &data)
{
    std::string s(data.begin(), data.end());
    return remove_ansi(s);
}

// Return type -> std::string
// Normalize a token by removing ANSI codes, trimming whitespace, and checking for numeric formats
inline auto normalize_token_ansi(const std::string &tok)
{
    std::string cleaned = remove_ansi(tok);

    // Trim whitespace
    size_t start = cleaned.find_first_not_of(" \t\n\r");
    size_t end = cleaned.find_last_not_of(" \t\n\r");

    if (start == std::string::npos)
    {
        return std::string();
    }

    cleaned = cleaned.substr(start, end - start + 1);
    if (cleaned.empty())
    {
        return cleaned;
    }

    // Remove commas
    std::string tok_clean;
    for (char c : cleaned)
    {
        if (c != ',')
        {
            tok_clean += c;
        }
    }

    // Check if it's a number
    if (!tok_clean.empty() && std::all_of(tok_clean.begin(), tok_clean.end(), ::isdigit))
    {
        return tok_clean; // Return as string, caller can convert
    }

    // Try to parse as float
    try
    {
        size_t pos;
        std::stod(tok_clean, &pos);
        if (pos == tok_clean.length())
        {
            return tok_clean; // Valid float
        }
    }
    catch (...)
    {
        // Not a float
    }

    return cleaned;
}

// Return type -> std::optional<std::string>
// Read the entire content of a file into a string
inline auto read_file(const std::string &path)
{
    std::optional<std::string> ret = std::nullopt;
    std::ifstream file(path);
    if (file.is_open())
    {
        std::stringstream buffer;
        buffer << file.rdbuf();
        ret = buffer.str();
    }
    return ret;
}

// Return type -> std::optional<int>
// Find the host PID corresponding to a given container PID
inline auto get_hpid_for_cpid(const std::string &cid, int cpid)
{
    std::optional<int> ret = std::nullopt;
    DIR *dir = opendir("/proc");
    if (!dir)
    {
        return ret;
    }

    struct dirent *entry;
    while ((entry = readdir(dir)) != nullptr)
    {
        std::string entry_name = entry->d_name;

        if (!std::all_of(entry_name.begin(), entry_name.end(), ::isdigit))
        {
            continue;
        }

        int host_pid = std::stoi(entry_name);
        std::string status_path = "/proc/" + entry_name + "/status";

        auto status_txt = read_file(status_path);
        if (!status_txt)
        {
            continue;
        }

        std::regex nspid_pattern(R"(^NSpid:\s*(.+)$)", std::regex::multiline);
        std::smatch match;

        if (!std::regex_search(*status_txt, match, nspid_pattern))
        {
            continue;
        }

        std::string nspid_line = match[1].str();
        std::istringstream iss(nspid_line);
        std::vector<int> nspid_vals;
        int val;

        while (iss >> val)
        {
            nspid_vals.push_back(val);
        }

        if (nspid_vals.empty() || nspid_vals.back() != cpid)
        {
            continue;
        }

        std::string cgroup_path = "/proc/" + entry_name + "/cgroup";
        auto cgroup_txt = read_file(cgroup_path);
        std::string cgroup_str = cgroup_txt.value_or("");

        if (!cid.empty())
        {
            if (cgroup_str.find(cid) != std::string::npos)
            {
                closedir(dir);
                ret = host_pid;
                return ret;
            }

            std::string short_id = cid.substr(0, 12);
            if (!short_id.empty() && cgroup_str.find(short_id) != std::string::npos)
            {
                closedir(dir);
                ret = host_pid;
                return ret;
            }
            continue;
        }
        else
        {
            closedir(dir);
            ret = host_pid;
            return ret;
        }
    }

    closedir(dir);
    return ret;
}

// Return type -> std::vector<std::string>
// Parse a JSON-formatted string into a vector of strings
inline auto parse_str_to_vec_str(const std::string &s)
{
    using json = nlohmann::json;
    using namespace std;
    json vval = json::parse(s);

    auto ans = vval.get<vector<string>>();

    return ans;
}

// Return type -> double
// Get current time in seconds with high resolution
inline auto now_seconds()
{
    using namespace std::chrono;
    return duration_cast<duration<double>>(steady_clock::now().time_since_epoch()).count();
}

// Return type -> std::string
// Get current timestamp in "HH:MM:SS" format
inline auto timestamp()
{
    auto t = std::time(nullptr);
    char buf[64];
    std::strftime(buf, sizeof(buf), "%H:%M:%S", std::localtime(&t));
    return std::string(buf);
}

// Return type -> void
// Trim leading and trailing whitespace from a string
inline auto trim(std::string &s)
{
    const char *wh = " \t\n\r";
    size_t b = s.find_first_not_of(wh);
    size_t e = s.find_last_not_of(wh);
    if (b == std::string::npos)
        s.clear();
    else
        s = s.substr(b, e - b + 1);
}

// Return type -> std::vector<T>
// Get the intersection of a set and a vector
template <typename T>
inline auto get_intersection(const std::set<T> &a, const std::vector<T> &b)
{

    std::vector<T> ans;
    for (const auto &v : b)
    {
        if (a.count(v))
        {
            ans.push_back(v);
        }
    }
    return ans;
}

// Return type -> std::vector<std::string>
// Split a string by a given delimiter into a vector of strings
inline auto split_string(const std::string &str, char delimiter)
{
    std::vector<std::string> tokens;
    std::stringstream ss(str);
    std::string item;

    while (std::getline(ss, item, delimiter))
    {
        tokens.push_back(item);
    }

    return tokens;
}

inline auto split_string(const std::string &str) {
    std::istringstream iss(str);
    std::vector<std::string> tokens;
    std::string word;

    while (iss >> word) {
        tokens.push_back(word);
    }
    return tokens;
}

#endif