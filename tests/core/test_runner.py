import pytest
from cbom.core.collector import kinds_of
from cbom.core.model import AssetKind, undetermined
from cbom.core.pacing import Pacer, ScanSettings
from cbom.core.runner import ScanSummary, run_scan
from cbom.core.scope import OutOfScopeError, Target
from cbom.core.store import ObservationStore, RunState, RunStatus
from helpers.factories import T0, make_ctx, make_observation

A, B = Target("tls", "a.example.com", 443), Target("tls", "b.example.com", 443)

class SpyCollector:
    name, kinds = "spy", {"tls": True}
    def __init__(self, fail_on=None):
        self.calls, self.fail_on = [], fail_on
    def collect(self, target, ctx):
        self.calls.append(target)
        if target == self.fail_on:
            raise RuntimeError("boom")
        yield make_observation(target=target.uri, key=f"protocol:{target.host}")

class CountingPacer:
    calls = 0
    def wait(self): self.calls += 1

def planned(store, *targets):
    return store.start_run("t", T0, [t.uri for t in targets])

@pytest.fixture
def store(tmp_path):
    return ObservationStore(tmp_path / "m.sqlite")

def test_target_outside_guard_is_never_contacted(store):
    spy, run = SpyCollector(), planned(store, A, B)
    with pytest.raises(OutOfScopeError):
        run_scan([A, B], [spy], store, run.run_id, make_ctx([A]), CountingPacer())
    assert spy.calls == []
    assert store.observations(run.run_id) == []

def test_collector_failure_becomes_undetermined_and_scan_continues(store):
    spy, run, pacer = SpyCollector(fail_on=A), planned(store, A, B), CountingPacer()
    summary = run_scan([A, B], [spy], store, run.run_id, make_ctx([A, B]), pacer)
    assert summary == ScanSummary(observations=2, undetermined=1)
    failed, ok = store.observations(run.run_id)
    assert failed.kind is AssetKind.COLLECTOR_ERROR and failed.determined is False
    assert failed.key == "collector-error:spy:tls://a.example.com:443"
    assert "spy" in failed.attributes["reason"] and "boom" in failed.attributes["reason"]
    assert ok.key == "protocol:b.example.com"
    assert pacer.calls == 2

def test_only_collectors_handling_the_kind_run(store):
    spy, dns_target = SpyCollector(), Target("dns", "example.com")
    run_scan([dns_target], [spy], store, planned(store, dns_target).run_id, make_ctx([dns_target]), CountingPacer())
    assert spy.calls == []

def test_pacer_enforces_minimum_interval():
    now, slept = [0.0], []
    pacer = Pacer(2.0, clock=lambda: now[0], sleep=slept.append)
    pacer.wait(); now[0] = 0.5; pacer.wait(); now[0] = 10.0; pacer.wait()
    assert slept == [1.5]

def test_default_cadence_is_low():
    assert ScanSettings() == ScanSettings(interval_s=2.0, network_timeout_s=5, network_max_retries=1)

def test_kinds_of_merges_and_detects_conflicts():
    class Dns: name, kinds = "d", {"dns": False}
    class Bad: name, kinds = "b", {"tls": False}
    assert kinds_of([SpyCollector(), Dns()]) == {"tls": True, "dns": False}
    with pytest.raises(ValueError):
        kinds_of([SpyCollector(), Bad()])

def test_undetermined_observations_yielded_by_collectors_are_counted(store):
    class GapCollector:
        name, kinds = "gap", {"tls": True}
        def collect(self, target, ctx):
            yield undetermined(AssetKind.SERVICE, f"service:{target.uri}", target.uri, "gap", "closed", T0)
    run = planned(store, A)
    summary = run_scan([A], [GapCollector()], store, run.run_id, make_ctx([A]), CountingPacer())
    assert summary == ScanSummary(observations=1, undetermined=1)


def test_failing_dns_type_collector_does_not_invent_a_service_gap(store):
    class Crashing:
        name, kinds = "dns.crash", {"tls": False}
        def collect(self, target, ctx):
            raise ValueError("bad rrset")
            yield
    run = planned(store, A)
    summary = run_scan([A], [Crashing(), SpyCollector()], store, run.run_id, make_ctx([A]), CountingPacer())
    assert summary == ScanSummary(observations=2, undetermined=1)
    obs = store.observations(run.run_id)
    assert not any(o.key.startswith("service:") for o in obs)
    err = next(o for o in obs if o.kind is AssetKind.COLLECTOR_ERROR)
    assert err.key == "collector-error:dns.crash:tls://a.example.com:443"
    assert err.attributes["reason"] == "dns.crash failed: ValueError: bad rrset"
    assert any(o.key == "protocol:a.example.com" for o in obs)

def test_progress_callback_gets_index_total_target_and_undetermined_count(store):
    spy, run, seen = SpyCollector(fail_on=A), planned(store, A, B), []
    run_scan([A, B], [spy], store, run.run_id, make_ctx([A, B]), CountingPacer(),
             progress=lambda i, n, target, u, p: seen.append((i, n, target, u, p)))
    assert seen == [(1, 2, A, 1, 0), (2, 2, B, 0, 0)]

def test_partial_gaps_are_counted_apart_from_undetermined_observations(store):
    class Partial:
        name, kinds = "partial", {"tls": True}
        def collect(self, target, ctx):
            yield make_observation(key="a", attributes={"gaps": ["x: failed", "y: failed"]})
            yield make_observation(key="b")
            yield undetermined(AssetKind.SERVICE, "c", target.uri, "partial", "closed", T0)
    run, seen = planned(store, A, B), []
    summary = run_scan([A, B], [Partial()], store, run.run_id, make_ctx([A, B]), CountingPacer(),
                       progress=lambda i, n, target, u, p: seen.append((u, p)))
    assert seen == [(1, 1), (1, 1)]  # observations with a gap, not gaps
    assert summary == ScanSummary(observations=6, undetermined=2, partial=2)


C = Target("tls", "c.example.com", 443)

class InterruptedCollector(SpyCollector):
    """Yields one observation for the target, then the user presses Ctrl-C."""
    def collect(self, target, ctx):
        yield from super().collect(target, ctx)
        if target == B:
            raise KeyboardInterrupt

def test_interrupted_run_keeps_observations_and_lists_unprocessed_targets(store):
    run, seen = planned(store, A, B, C), []
    with pytest.raises(KeyboardInterrupt):
        run_scan([A, B, C], [InterruptedCollector()], store, run.run_id, make_ctx([A, B, C]), CountingPacer(),
                 progress=lambda i, n, target, u, p: seen.append(target))
    # B was interrupted halfway: its observation is kept, but it does not count as completed.
    assert [o.target for o in store.observations(run.run_id)] == [A.uri, B.uri]
    assert store.run_state(run.run_id) == RunState(RunStatus.INCOMPLETE, planned=3, missing=(B.uri, C.uri))
    assert seen == [A]

def test_run_with_every_target_processed_is_complete_even_with_collector_errors(store):
    run = planned(store, A, B)
    run_scan([A, B], [SpyCollector(fail_on=A)], store, run.run_id, make_ctx([A, B]), CountingPacer())
    assert store.run_state(run.run_id) == RunState(RunStatus.COMPLETE, planned=2)

def test_targets_are_planned_before_the_first_collection(store):
    run, states = planned(store, A, B), []
    class Peek:
        name, kinds = "peek", {"tls": True}
        def collect(self, target, ctx):
            states.append(store.run_state(run.run_id))
            return []
    run_scan([A, B], [Peek()], store, run.run_id, make_ctx([A, B]), CountingPacer())
    assert states[0] == RunState(RunStatus.INCOMPLETE, planned=2, missing=(A.uri, B.uri))

def test_run_planned_for_other_targets_is_refused_before_any_collection(store):
    for run in (store.start_run("t", T0), planned(store, A)):
        spy = SpyCollector()
        with pytest.raises(ValueError, match="not planned"):
            run_scan([A, B], [spy], store, run.run_id, make_ctx([A, B]), CountingPacer())
        assert spy.calls == [] and store.observations(run.run_id) == []

def test_jobs_collect_several_targets_at_once_but_never_more(store):
    import threading
    targets = [Target("tls", f"h{i}.example.com", 443) for i in range(6)]
    together, lock, running, peak = threading.Barrier(3, timeout=10), threading.Lock(), [0], [0]
    class Meeting:
        name, kinds = "meeting", {"tls": True}
        def collect(self, target, ctx):
            with lock:
                running[0] += 1
                peak[0] = max(peak[0], running[0])
            together.wait()  # passes only when three targets are being collected
            yield make_observation(target=target.uri, key=target.host)
            with lock:
                running[0] -= 1
    run, pacer, seen = planned(store, *targets), CountingPacer(), []
    summary = run_scan(targets, [Meeting()], store, run.run_id, make_ctx(targets), pacer, jobs=3,
                       progress=lambda i, n, target, u, p: seen.append((i, n)))
    assert peak == [3] and pacer.calls == 6 and summary == ScanSummary(observations=6, undetermined=0)
    assert seen == [(i, 6) for i in range(1, 7)]
    assert store.run_state(run.run_id).status is RunStatus.COMPLETE

def test_parallel_scan_counts_failures_per_target(store):
    run, seen = planned(store, A, B, C), {}
    summary = run_scan([A, B, C], [SpyCollector(fail_on=B)], store, run.run_id, make_ctx([A, B, C]), CountingPacer(),
                       jobs=8, progress=lambda i, n, target, u, p: seen.update({target: (u, p)}))
    assert summary == ScanSummary(observations=3, undetermined=1)
    assert seen == {A: (0, 0), B: (1, 0), C: (0, 0)}

def test_interrupted_parallel_scan_keeps_what_was_done_and_starts_nothing_else(store):
    import threading, time
    gate, finished, calls = threading.Event(), threading.Event(), []
    class Collector:
        name, kinds = "c", {"tls": True}
        def collect(self, target, ctx):
            calls.append(target)
            if target == A:
                gate.wait(10)
                finished.set()
                return
            yield make_observation(target=target.uri, key=target.host)
            raise KeyboardInterrupt
    run = planned(store, A, B, C)
    with pytest.raises(KeyboardInterrupt):
        run_scan([A, B, C], [Collector()], store, run.run_id, make_ctx([A, B, C]), CountingPacer(), jobs=2)
    gate.set()
    assert finished.wait(10)
    time.sleep(0.1)
    assert sorted(calls) == [A, B]
    assert [o.target for o in store.observations(run.run_id)] == [B.uri]
    assert store.run_state(run.run_id).missing == (A.uri, B.uri, C.uri)

def test_database_error_is_not_blamed_on_the_collector(store, monkeypatch):
    import sqlite3
    real, calls = store.append, []
    def locked_once(run_id, observation):
        calls.append(observation.key)
        if len(calls) == 1:
            raise sqlite3.OperationalError("database is locked")
        real(run_id, observation)
    monkeypatch.setattr(store, "append", locked_once)
    run = planned(store, A, B)
    with pytest.raises(sqlite3.OperationalError):
        run_scan([A, B], [SpyCollector()], store, run.run_id, make_ctx([A, B]), CountingPacer())
    assert calls == ["protocol:a.example.com"]
    assert store.run_state(run.run_id).missing == (A.uri, B.uri)
