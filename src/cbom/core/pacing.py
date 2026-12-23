"""Scan cadence settings, inter-target pacing, one scan at a time per address."""
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from threading import Lock


@dataclass(frozen=True)
class ScanSettings:
    interval_s: float = 2.0
    network_timeout_s: int = 5
    network_max_retries: int = 1
    allow_private: bool = False  # connect to names that lead to non-public addresses
    target_timeout_s: float = 900  # for all the connections of one TLS target


class AddressLocks:
    """`with locks(address):` waits for the end of any other scan of that address. Several approved names often
    lead to one server, which must not get their connections all at once."""

    def __init__(self) -> None:
        self._guard = Lock()
        self._locks: defaultdict[str, Lock] = defaultdict(Lock)

    def __call__(self, address: str) -> Lock:
        with self._guard:
            return self._locks[address]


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
