from pymemcache.client.base import Client
import time
import argparse

def percentile(data, p):
    if not data:
        return 0
    data = sorted(data)
    k = int(len(data) * p / 100)
    k = min(k, len(data) - 1)
    return data[k]

def run(rate):
    client = Client(
        ("127.0.0.1", 11211),
        no_delay=True,
    )

    KEY = b"hotkey"
    VALUE = b"128"

    # Warm-up
    client.set(KEY, VALUE)

    duration = 22
    interval = 1.0 / rate

    latencies = []
    total_requests = 0

    start = time.perf_counter()
    next_time = start

    while True:
        now = time.perf_counter()

        if now - start >= duration:
            break

        if now >= next_time:
            t1 = time.perf_counter()

            client.get(KEY)

            t2 = time.perf_counter()

            latency_ms = (t2 - t1) * 1000
            latencies.append(latency_ms)

            total_requests += 1
            next_time += interval

    elapsed = time.perf_counter() - start
    throughput = total_requests / elapsed
    avg_latency = sum(latencies) / len(latencies) if latencies else 0
    p95_latency = percentile(latencies, 95)

    print(f"Total Requests: {total_requests}")
    print(f"Throughput: {throughput:.2f} rps")
    print(f"Average Latency: {avg_latency:.3f} ms")
    print(f"P95 Latency: {p95_latency:.3f} ms")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rate", type=float, required=True, help="Requests per second")
    args = parser.parse_args()

    run(args.rate)