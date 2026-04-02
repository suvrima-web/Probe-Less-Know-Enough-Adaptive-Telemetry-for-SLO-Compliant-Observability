#ifndef INDEX_PARSER_HPP
#define INDEX_PARSER_HPP
#include <iostream>
#include <thread>
#include <atomic>
#include <string>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <algorithm>

enum class QoSDimension
{
    LATENCY,
    P95LATENCY,
    THROUGHPUT,
    ERROR_RATE
};

enum class Direction
{
    READ,
    WRITE
};

enum class Resource{
    DISK,
    NET
};

struct Intent
{
    std::string target_service; // "memcached"
    Resource resource; // "memcached"
    QoSDimension qos;
    Direction direction;
    std::string threshold;

    std::string line;
};

Direction parse_direction(const std::string &dir)
{
    if (dir == "read")
        return Direction::READ;
    if (dir == "write")
        return Direction::WRITE;
    throw std::runtime_error("Invalid direction: " + dir);
}

Resource parse_resource(const std::string &res)
{
    if (res == "net")
        return Resource::NET;
    if (res == "disk")
        return Resource::DISK;
    throw std::runtime_error("Invalid resource: " + res);
}

QoSDimension parse_metric(const std::string &metric)
{
    if (metric == "latency")
        return QoSDimension::LATENCY;
    if (metric == "p95latency")
        return QoSDimension::P95LATENCY;
    if (metric == "throughput")
        return QoSDimension::THROUGHPUT;
    if (metric == "error")
        return QoSDimension::ERROR_RATE;
    throw std::runtime_error("Invalid QoS metric: " + metric);
}

void to_lowercase(std::string &s)
{
    std::transform(
        s.begin(), s.end(), s.begin(),
        [](unsigned char c)
        { return std::tolower(c); });
}

Intent parse_intent_file(const std::string &path)
{
    std::ifstream file(path);
    if (!file.is_open())
    {
        throw std::runtime_error("Failed to open intent file: " + path);
    }
    Intent intent;

    std::string line;
    std::getline(file, line);
    file.close();

    intent.line = line;

    to_lowercase(line);

    std::istringstream iss(line);
    std::string service, dir,res, metric,threshold;

    if (!(iss >> service >> res>> dir >> metric >> threshold))
    {
        throw std::runtime_error(
            "Invalid intent format. Expected: <service> <res> <dir> <metric> <threshold>");
    }

    intent.target_service = service;
    intent.direction = parse_direction(dir);
    intent.qos = parse_metric(metric);
    intent.resource = parse_resource(res);
    intent.threshold = threshold;
    return intent;
}

#endif