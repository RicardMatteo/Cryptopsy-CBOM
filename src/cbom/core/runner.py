"""Guarded scan runner: scope check first, then paced collection."""
from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from contextlib import closing
from dataclasses import dataclass
from queue import SimpleQueue
from threading import Event, Lock, Thread

from cbom.core.collector import Collector, CollectorContext
from cbom.core.model import AssetKind, Observation, undetermined
from cbom.core.pacing import Pacer
from cbom.core.scope import OutOfScopeError, Target
from cbom.core.store import ObservationStore


@dataclass(frozen=True)
class ScanSummary:
    observations: int
    undetermined: int
    partial: int = 0  # determined observations with at least one gap


Collected = tuple[Target, Observation | None]  # None: every collector is done with the target


def _collect(target: Target, collectors: Sequence[Collector], ctx: CollectorContext) -> Iterator[Collected]:
    for collector in collectors:
        if target.kind not in collector.kinds:
            continue
        try:
            for observation in collector.collect(target, ctx):
                yield target, observation
        except OutOfScopeError:
            raise
        except Exception as exc:
            yield target, undetermined(
                AssetKind.COLLECTOR_ERROR, f"collector-error:{collector.name}:{target.uri}", target.uri,
                collector.name, f"{collector.name} failed: {type(exc).__name__}: {exc}", ctx.now())
    yield target, None


def _one_by_one(targets: Sequence[Target], collectors: Sequence[Collector], ctx: CollectorContext,
                pacer: Pacer) -> Iterator[Collected]:
    for target in targets:
        pacer.wait()
        yield from _collect(target, collectors, ctx)


def _in_parallel(targets: Sequence[Target], collectors: Sequence[Collector], ctx: CollectorContext, pacer: Pacer,
                 jobs: int) -> Iterator[Collected]:
    """The threads only collect: the database belongs to the caller. They are daemons, so that a stopped scan does
    not wait for the connections in progress."""
    collected: SimpleQueue[Collected | BaseException] = SimpleQueue()
    waiting, turn, stopped = iter(targets), Lock(), Event()

    def work() -> None:
        try:
            while True:
                with turn:  # the interval separates the starts, whichever thread they happen in
                    target = None if stopped.is_set() else next(waiting, None)
                    if target is None:
                        return
                    pacer.wait()
                    if stopped.is_set():
                        return
                for item in _collect(target, collectors, ctx):
                    collected.put(item)
        except BaseException as exc:  # raised again by the caller's thread
            collected.put(exc)

    for _ in range(min(jobs, len(targets))):
        Thread(target=work, daemon=True).start()
    remaining = len(targets)
    try:
        while remaining:
            item = collected.get()
            if isinstance(item, BaseException):
                raise item
            remaining -= item[1] is None
            yield item
    finally:
        stopped.set()


def run_scan(targets: Sequence[Target], collectors: Sequence[Collector], store: ObservationStore,
             run_id: str, ctx: CollectorContext, pacer: Pacer,
             progress: Callable[[int, int, Target, int, int], None] | None = None, jobs: int = 1) -> ScanSummary:
    for target in targets:
        ctx.guard.check(target)
    if store.run_state(run_id).missing != tuple(target.uri for target in targets):
        raise ValueError(f"run {run_id} was not planned for these targets")
    total = done = 0
    failed: Counter[Target] = Counter()
    partial: Counter[Target] = Counter()
    events = (_one_by_one(targets, collectors, ctx, pacer) if jobs == 1
              else _in_parallel(targets, collectors, ctx, pacer, jobs))
    with closing(events):
        for target, observation in events:
            if observation is not None:
                store.append(run_id, observation)
                total += 1
                failed[target] += not observation.determined
                partial[target] += bool(observation.partial_gaps)
                continue
            # Only reached when every collector is done: an interrupted target stays incomplete.
            store.complete_target(run_id, target.uri, ctx.now())
            done += 1
            if progress is not None:
                progress(done, len(targets), target, failed[target], partial[target])
    if targets:
        store.finish_run(run_id, ctx.now())
    return ScanSummary(observations=total, undetermined=failed.total(), partial=partial.total())
