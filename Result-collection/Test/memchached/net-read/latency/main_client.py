import socket
import time
import argparse

HOST = "127.0.0.1"
PORT = 9000
MSG = b"x" * 64


def percentile(data, p):
    data = sorted(data)
    k = int(len(data) * p / 100)
    k = min(k, len(data) - 1)
    return data[k]


def run(rate):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.connect((HOST, PORT))

    interval = 1.0 / rate
    duration = 22

    latencies = []
    total = 0

    start = time.perf_counter()
    next_time = start
    
    while True:
        now = time.perf_counter()

        if now - start >= duration:
            break

        if now >= next_time:


            sock.sendall(MSG)
            t1 = time.perf_counter()
            sock.recv(len(MSG))

            t2 = time.perf_counter()

            latency_us = (t2 - t1) * 1e6
            latencies.append(latency_us)

            total += 1
            next_time += interval

    elapsed = time.perf_counter() - start

    throughput = total / elapsed
    avg = sum(latencies) / len(latencies)
    p95 = percentile(latencies, 95)

    print(f"Total requests: {total}")
    print(f"Throughput: {throughput:.2f} rps")
    print(f"Avg latency: {avg:.2f} us")
    print(f"P95 latency: {p95:.2f} us")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rate", type=float, required=True)
    args = parser.parse_args()

    run(args.rate)
