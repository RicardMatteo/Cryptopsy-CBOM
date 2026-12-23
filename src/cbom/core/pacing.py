"""Scan cadence settings and inter-target pacing."""
import time
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class ScanSettings:
    interval_s: float = 2.0
    network_timeout_s: int = 5
    network_max_retries: int = 1
    allow_private: bool = False  # connect to names that lead to non-public addresses
    target_timeout_s: float = 900  # for all the connections of one TLS target


class Pacer:
    def __init__(self, interval_s: float, *, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        self._interval = interval_s
        self._clock = clock
        self._sleep = sleep
        self._last: float | None = None

    def wait(self) -> None:
        if self._last is not None:
            remaining = self._interval - (self._clock() - self._last)
            if remaining > 0:
                self._sleep(remaining)
        self._last = self._clock()
