"""In-memory limiter for failed login attempts.

How it works
------------
Failures are counted per key in a sliding window. The login route uses two keys
per attempt: "<client address>|<username>" (limit N) and "<client address>|*"
(limit 5N), so one address cannot try thousands of usernames either.

Memory bounds
-------------
- Each key keeps at most `max_failures` timestamps (older ones are not needed).
- At most `max_keys` keys are tracked. Expired keys are swept regularly; if the
  table is still full, the least recently active keys are evicted first.
  Eviction can only make the limiter more lenient for idle keys, never block a
  user wrongly.

Single-process limitation
-------------------------
State lives in this Python process only. It is cleared when the backend
restarts, and it is NOT shared between several backend processes or machines
(for example `uvicorn --workers 4`): each process would count separately, which
multiplies the effective limit. The project runs one backend process; a
deployment with several would need a shared store, which is out of scope.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict, deque

SWEEP_EVERY = 256  # operations between sweeps of expired keys


class FailureLimiter:
    def __init__(self, max_failures: int, window_seconds: float, max_keys: int = 10_000) -> None:
        if max_failures < 1 or window_seconds <= 0 or max_keys < 1:
            raise ValueError("max_failures, window_seconds and max_keys must be positive")
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        # key -> timestamps; insertion order doubles as least-recently-active order.
        self._failures: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()
        self._operations = 0

    def __len__(self) -> int:
        return len(self._failures)

    def _expired(self, attempts: deque[float], now: float) -> bool:
        return not attempts or now - attempts[-1] > self.window_seconds

    def _prune(self, attempts: deque[float], now: float) -> None:
        while attempts and now - attempts[0] > self.window_seconds:
            attempts.popleft()

    def _sweep(self, now: float) -> None:
        for key in [k for k, attempts in self._failures.items() if self._expired(attempts, now)]:
            del self._failures[key]

    def _maybe_sweep(self, now: float) -> None:
        self._operations += 1
        if self._operations % SWEEP_EVERY == 0 or len(self._failures) >= self.max_keys:
            self._sweep(now)

    def count(self, key: str, now: float | None = None) -> int:
        now = time.monotonic() if now is None else now
        with self._lock:
            attempts = self._failures.get(key)
            if attempts is None:
                return 0
            self._prune(attempts, now)
            return len(attempts)

    def is_blocked(self, key: str, now: float | None = None, limit: int | None = None) -> bool:
        return self.count(key, now) >= (limit or self.max_failures)

    def record_failure(self, key: str, now: float | None = None, limit: int | None = None) -> None:
        now = time.monotonic() if now is None else now
        cap = limit or self.max_failures
        with self._lock:
            self._maybe_sweep(now)
            attempts = self._failures.get(key)
            if attempts is None:
                while len(self._failures) >= self.max_keys:
                    self._failures.popitem(last=False)  # evict least recently active
                attempts = self._failures[key] = deque(maxlen=cap)
            else:
                self._failures.move_to_end(key)
            self._prune(attempts, now)
            attempts.append(now)

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)
