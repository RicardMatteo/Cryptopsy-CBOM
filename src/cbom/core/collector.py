"""Collector interface: what the core expects from any evidence source."""
from collections.abc import Callable, Iterable, Mapping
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


class Collector(Protocol):
    name: str
    kinds: Mapping[str, bool]  # target kind -> port required

    def collect(self, target: Target, ctx: CollectorContext) -> Iterable[Observation]: ...


def kinds_of(collectors: Iterable[Collector]) -> dict[str, bool]:
    merged: dict[str, bool] = {}
    for collector in collectors:
        for kind, port_required in collector.kinds.items():
            if merged.setdefault(kind, port_required) != port_required:
                raise ValueError(f"conflicting port requirement for kind '{kind}'")
    return merged
