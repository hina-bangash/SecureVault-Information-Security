"""Benchmark Argon2id verification time on this machine."""
import secrets
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from auth import hash_password, verify_password  # noqa: E402

_sample = secrets.token_urlsafe(18)
h = hash_password(_sample)
times = []
for _ in range(10):
    start = time.perf_counter()
    verify_password(h, _sample)
    times.append((time.perf_counter() - start) * 1000)
print(f"Argon2id verify on this machine: median {statistics.median(times):.0f} ms "
      f"(min {min(times):.0f}, max {max(times):.0f}, n=10)")
