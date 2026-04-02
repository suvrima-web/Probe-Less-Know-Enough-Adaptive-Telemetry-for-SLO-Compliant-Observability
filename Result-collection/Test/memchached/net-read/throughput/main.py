from pymemcache.client.base import Client
import time

client = Client(
    ("127.0.0.1", 11211),
    no_delay=True,     # disables Nagle → cleaner latency
)

KEY = b"hotkey"
VALUE = b"128"

# Warm-up: ensure key exists
client.set(KEY, VALUE)

print("Starting continuous reads...")

while True:
    value=client.get(KEY)
    print(value)
    # Optional pacing to avoid CPU saturation
    # time.sleep(0.001)  # 1ms
