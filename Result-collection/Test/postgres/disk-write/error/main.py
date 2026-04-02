import argparse
import os
import random
import time
import sys


def run_workload(file_path, rate, error_rate):
    interval = 1.0 / rate
    next_time = time.perf_counter()

    fd = os.open(file_path, os.O_RDWR | os.O_CREAT)

    err_count = 0
    total_count = 0

    start_time = time.perf_counter()
    # duration = 25  # seconds

    while True:
        try:
            now = time.perf_counter()

            # wait until scheduled time
            if now < next_time:
                continue

            next_time += interval

            inject_error = random.random() < error_rate
            do_read = False
            total_count += 1

            if inject_error:
                bad_fd = -1
                err_count += 1
                if do_read:
                    os.read(bad_fd, 64)
                else:
                    os.write(bad_fd, b"data\n")
            else:
                if do_read:
                    os.lseek(fd, 0, os.SEEK_SET)
                    os.read(fd, 200)
                else:
                    data = "data"*50
                    os.write(fd, data.encode())

        except Exception:
            pass
    
    print(f"Total: {total_count}, Errors: {err_count}, Error Rate: {err_count/total_count*100:.2f}%")

    os.close(fd)
    print("Finished 30 second workload")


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
    # input("Waiting for signal to start... Press Enter to continue.")
    print("Starting workload...")
    run_workload(args.file, args.rate, args.error_rate / 100.0)


if __name__ == "__main__":
    main()