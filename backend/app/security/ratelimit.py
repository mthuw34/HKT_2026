import threading
import time
from collections import defaultdict, deque
from fastapi import HTTPException

class RateLimiter:
    def __init__(self):
        self.entries = defaultdict(deque)
        self.lock = threading.Lock()

    def check(self, key: str, limit: int, seconds: int = 60):
        now = time.monotonic()
        with self.lock:
            for stale in [k for k, q in self.entries.items() if not q or q[-1] <= now - seconds]:
                del self.entries[stale]
            queue = self.entries[key]
            while queue and queue[0] <= now - seconds:
                queue.popleft()
            if len(queue) >= limit:
                raise HTTPException(429, "Quá nhiều yêu cầu", headers={"Retry-After": str(seconds)})
            queue.append(now)

limiter = RateLimiter()
