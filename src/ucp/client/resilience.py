"""Outbound call resilience: thread-safe Moka-backed circuit breaker for failing dependencies."""

from __future__ import annotations

from threading import Lock

from moka_py import Moka

from ucp.core.clock import Clock, SystemClock
from ucp.core.errors import CircuitOpenError


class CircuitBreaker:
    """Per-host circuit breaker (`closed` -> `open` -> `half_open` with single-probe gating)."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        recovery_timeout_seconds: float = 30.0,
        clock: Clock | None = None,
        max_hosts: int = 1024,
    ) -> None:
        self._threshold = failure_threshold
        self._recovery = recovery_timeout_seconds
        self._clock = clock or SystemClock()
        self._lock = Lock()
        self._failures: Moka[str, int] = Moka(max(1, max_hosts))
        self._opened_at: Moka[str, float] = Moka(max(1, max_hosts))
        self._half_open_in_flight: set[str] = set()

    def check(self, key: str) -> None:
        """Raise `CircuitOpenError` if the breaker for `key` is open or probing."""
        with self._lock:
            opened = self._opened_at.get(key)
            if opened is None:
                return
            if self._clock.now() - opened < self._recovery or key in self._half_open_in_flight:
                raise CircuitOpenError(f"Circuit breaker open for {key!r}")
            self._half_open_in_flight.add(key)

    def cancel_probe(self, key: str) -> None:
        """Release a half-open probe slot without changing circuit state."""
        with self._lock:
            self._half_open_in_flight.discard(key)

    def record_success(self, key: str) -> None:
        """Reset failure counters and close the circuit for `key`."""
        with self._lock:
            self._failures.remove(key)
            self._opened_at.remove(key)
            self._half_open_in_flight.discard(key)

    def record_failure(self, key: str) -> None:
        """Record a failure for `key` and open the circuit once threshold is reached."""
        with self._lock:
            was_probing = key in self._half_open_in_flight
            self._half_open_in_flight.discard(key)
            count = (self._failures.get(key) or 0) + 1
            self._failures.set(key, count)
            if was_probing or count >= self._threshold:
                self._opened_at.set(key, self._clock.now())

    def is_open(self, key: str) -> bool:
        """True if `key` is currently inside its open circuit window."""
        with self._lock:
            opened = self._opened_at.get(key)
            return opened is not None and (self._clock.now() - opened < self._recovery)
