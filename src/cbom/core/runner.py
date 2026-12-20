"""Guarded scan runner: scope check first, then paced collection."""
import sqlite3
from collections.abc import Callable, Sequence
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
    partial: int = 0  # determined observations with at least one gap


def run_scan(targets: Sequence[Target], collectors: Sequence[Collector], store: ObservationStore,
             run_id: str, ctx: CollectorContext, pacer: Pacer,
             progress: Callable[[int, int, Target, int, int], None] | None = None) -> ScanSummary:
    for target in targets:
        ctx.guard.check(target)
    if store.run_state(run_id).missing != tuple(target.uri for target in targets):
        raise ValueError(f"run {run_id} was not planned for these targets")
    total = failed = partial = 0
    for index, target in enumerate(targets, 1):
        pacer.wait()
        target_failed = target_partial = 0
        for collector in collectors:
            if target.kind not in collector.kinds:
                continue
            try:
                for observation in collector.collect(target, ctx):
                    store.append(run_id, observation)
                    total += 1
                    target_failed += not observation.determined
                    target_partial += bool(observation.partial_gaps)
            except (OutOfScopeError, sqlite3.Error):  # a database error is not a gap of the collector
                raise
            except Exception as exc:
                store.append(run_id, undetermined(
                    AssetKind.COLLECTOR_ERROR, f"collector-error:{collector.name}:{target.uri}", target.uri, collector.name,
                    f"{collector.name} failed: {type(exc).__name__}: {exc}", ctx.now()))
                total += 1
                target_failed += 1
        failed += target_failed
        partial += target_partial
        # Only reached when every collector is done: an interrupted target stays incomplete.
        store.complete_target(run_id, target.uri, ctx.now())
        if progress is not None:
            progress(index, len(targets), target, target_failed, target_partial)
    if targets:
        store.finish_run(run_id, ctx.now())
    return ScanSummary(observations=total, undetermined=failed, partial=partial)
