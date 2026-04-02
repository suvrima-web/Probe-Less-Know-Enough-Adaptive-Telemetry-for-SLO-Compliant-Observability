# Probe-Less-Know-Enough-Adaptive-Telemetry-for-SLO-Compliant-Observability
A closed-loop, cost aware observability franmework that dynamically selects minimal kernel hookpoints using extended Berkeley Packet Filter (eBPF) to enable accurate SLO violation detection with reduced telemetry overhead in cloud-native microservices.

## Components
Our solution SCALPEL consist of 3 components
- Profiler
- Scheduler
- Observability module
## System Configuration
- Linux Mint 22.1
- Kernel version: 6.8.0-51-generic
- x86-64
- Number of vCPU cores = 8
- RAM = 8 GB
- HDD Size = 500GB
## Build :Requirements
If you wish to biuld the binaries from scratch, your system must satisfy the following requirement:
- Docker
- libbpf
- clang
- libbelf
- Json 

