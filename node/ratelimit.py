"""Sliding-window per-client rate limiter for write endpoints."""
import threading
import time
from collections import deque


class RateLimiter:
    def __init__(self, max_per_minute: int = 120):
        self.max_per_minute = max_per_minute
        self.lock = threading.Lock()
        self.buckets: dict[str, deque[float]] = {}

    def allow(self, key: str) -> bool:
        if self.max_per_minute <= 0:
            return True
        now = time.monotonic()
        cutoff = now - 60.0
        with self.lock:
            q = self.buckets.get(key)
            if q is None:
                if len(self.buckets) >= 4096:
                    self.buckets.clear()
                q = deque()
                self.buckets[key] = q
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.max_per_minute:
                return False
            q.append(now)
            return True
