"""Collector interface: what the core expects from any evidence source."""
from collections.abc import Callable, Iterable, Mapping
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from cbom.core.model import Observation
from cbom.core.pacing import ScanSettings
from cbom.core.scope import ScopeGuard, Target


@dataclass(frozen=True)
class CollectorContext:
    guard: ScopeGuard
    settings: ScanSettings
    now: Callable[[], datetime]
    exclusive: Callable[[str], AbstractContextManager] = nullcontext  # held on an address while it is scanned


class Collector(Protocol):
    name: str
    kinds: Mapping[str, bool]  # target kind -> port required

    def collect(self, target: Target, ctx: CollectorContext) -> Iterable[Observation]:
        """May be called for several targets at once, from different threads."""
        ...


def kinds_of(collectors: Iterable[Collector]) -> dict[str, bool]:
    merged: dict[str, bool] = {}
    for collector in collectors:
        for kind, port_required in collector.kinds.items():
            if merged.setdefault(kind, port_required) != port_required:
                raise ValueError(f"conflicting port requirement for kind '{kind}'")
    return merged
