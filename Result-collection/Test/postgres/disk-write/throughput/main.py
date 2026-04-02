import argparse
import os
import random
import time
import sys


import statistics

def run_workload(file_path, rate):
    interval = 1.0 / rate
    next_time = time.perf_counter()

    fd = os.open(file_path, os.O_RDWR | os.O_CREAT)

    total_bytes = 0
    latencies = []

    start_time = time.perf_counter()
    duration = 22  # seconds

    while time.perf_counter() - start_time < duration:
        try:
            now = time.perf_counter()

            if now < next_time:
                continue

            next_time += interval

            do_read = False


            if do_read:
                os.lseek(fd, 0, os.SEEK_SET)
                op_start = time.perf_counter()
                data = os.read(fd, 200)
                op_end = time.perf_counter()
                total_bytes += len(data)
                latencies.append((op_end - op_start) * 1e6)  # microseconds
            else:
                data = ("data" * 50).encode()
                op_start = time.perf_counter()
                os.write(fd, data)
                op_end = time.perf_counter()
                total_bytes += len(data)
                latencies.append((op_end - op_start) * 1e6)  # microseconds

        except Exception:
            pass

    elapsed = time.perf_counter() - start_time

    throughput = total_bytes / elapsed

    avg_latency = statistics.mean(latencies)

    latencies.sort()
    p95_latency = latencies[int(0.95 * len(latencies))]

    print(f"Throughput: {throughput:.2f} bytes/sec")
    print(f"Average Latency: {avg_latency:.2f} us")
    print(f"P95 Latency: {p95_latency:.2f} us")

    os.close(fd)
    print("Finished workload")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rate", type=float, required=True)
    parser.add_argument("--error-rate", type=float, default=5.0)
    parser.add_argument("--file", default="testfile.dat")
    parser.add_argument("--metadata", default="metadata.txt")

    args = parser.parse_args()

    pid = os.getpid()
    with open(args.metadata, "w") as f:
        f.write(f"pids={pid}\n")

    print(f"PID: {pid}")
    print(f"RPS: {args.rate}, Error Rate: {args.error_rate}%, File: {args.file}")
    sys.stdout.flush()
    input("Waiting for signal to start... Press Enter to continue.")
    print("Starting workload...")
    run_workload(args.file, args.rate)


if __name__ == "__main__":
    main()