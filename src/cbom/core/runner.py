"""Guarded scan runner: scope check first, then paced collection."""
from collections.abc import Sequence
from dataclasses import dataclass

from cbom.core.collector import Collector, CollectorContext
from cbom.core.model import AssetKind, undetermined
from cbom.core.pacing import Pacer
from cbom.core.scope import OutOfScopeError, Target
from cbom.core.store import ObservationStore


@dataclass(frozen=True)
class ScanSummary:
    observations: int
    undetermined: int


def run_scan(targets: Sequence[Target], collectors: Sequence[Collector], store: ObservationStore,
             run_id: str, ctx: CollectorContext, pacer: Pacer) -> ScanSummary:
    for target in targets:
        ctx.guard.check(target)
    total = failed = 0
    for target in targets:
        pacer.wait()
        for collector in collectors:
            if target.kind not in collector.kinds:
                continue
            try:
                for observation in collector.collect(target, ctx):
                    store.append(run_id, observation)
                    total += 1
                    failed += not observation.determined
            except OutOfScopeError:
                raise
            except Exception as exc:
                store.append(run_id, undetermined(
                    AssetKind.COLLECTOR_ERROR, f"collector-error:{collector.name}:{target.uri}", target.uri, collector.name,
                    f"{collector.name} failed: {type(exc).__name__}: {exc}", ctx.now()))
                total += 1
                failed += 1
    return ScanSummary(observations=total, undetermined=failed)
