"""Clock abstraction for deterministic testing of TTLs, windows, and expiry."""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Protocol


class Clock(Protocol):
    """Provides monotonic seconds (for TTL/elapsed) and wall-clock UTC time."""

    def now(self) -> float:
        """Return monotonic seconds."""

    def utc_now(self) -> datetime:
        """Return the current UTC datetime."""


class SystemClock:
    """Default production clock backed by `time.monotonic` and `datetime.now(UTC)`."""

    def now(self) -> float:
        """Return monotonic seconds."""
        return time.monotonic()

    def utc_now(self) -> datetime:
        """Return the current UTC datetime."""
        return datetime.now(UTC)


class FakeClock:
    """Controllable clock for deterministic tests."""

    def __init__(self, initial_epoch: float = 1_800_000_000.0) -> None:
        self._epoch = float(initial_epoch)
        self._elapsed = 0.0

    def now(self) -> float:
        """Return simulated monotonic seconds."""
        return self._elapsed

    def utc_now(self) -> datetime:
        """Return simulated UTC datetime."""
        return datetime.fromtimestamp(self._epoch, UTC)

    def advance(self, seconds: float) -> float:
        """Advance the simulated clock by `seconds` and return the new timestamp."""
        if seconds < 0:
            raise ValueError("Monotonic clock cannot go backwards")
        self._elapsed += seconds
        self._epoch += seconds
        return self._epoch
