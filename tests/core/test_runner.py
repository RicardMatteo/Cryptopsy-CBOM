import pytest
from cbom.core.collector import kinds_of
from cbom.core.model import AssetKind, undetermined
from cbom.core.pacing import Pacer, ScanSettings
from cbom.core.runner import ScanSummary, run_scan
from cbom.core.scope import OutOfScopeError, Target
from cbom.core.store import ObservationStore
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

@pytest.fixture
def store(tmp_path):
    return ObservationStore(tmp_path / "m.sqlite")

def test_target_outside_guard_is_never_contacted(store):
    spy, run = SpyCollector(), store.start_run("t", T0)
    with pytest.raises(OutOfScopeError):
        run_scan([A, B], [spy], store, run.run_id, make_ctx([A]), CountingPacer())
    assert spy.calls == []
    assert store.observations(run.run_id) == []

def test_collector_failure_becomes_undetermined_and_scan_continues(store):
    spy, run, pacer = SpyCollector(fail_on=A), store.start_run("t", T0), CountingPacer()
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
    run_scan([dns_target], [spy], store, store.start_run("t", T0).run_id, make_ctx([dns_target]), CountingPacer())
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
    run = store.start_run("t", T0)
    summary = run_scan([A], [GapCollector()], store, run.run_id, make_ctx([A]), CountingPacer())
    assert summary == ScanSummary(observations=1, undetermined=1)


def test_failing_dns_type_collector_does_not_invent_a_service_gap(store):
    class Crashing:
        name, kinds = "dns.crash", {"tls": False}
        def collect(self, target, ctx):
            raise ValueError("bad rrset")
            yield
    run = store.start_run("t", T0)
    summary = run_scan([A], [Crashing(), SpyCollector()], store, run.run_id, make_ctx([A]), CountingPacer())
    assert summary == ScanSummary(observations=2, undetermined=1)
    obs = store.observations(run.run_id)
    assert not any(o.key.startswith("service:") for o in obs)
    err = next(o for o in obs if o.kind is AssetKind.COLLECTOR_ERROR)
    assert err.key == "collector-error:dns.crash:tls://a.example.com:443"
    assert err.attributes["reason"] == "dns.crash failed: ValueError: bad rrset"
    assert any(o.key == "protocol:a.example.com" for o in obs)

def test_progress_callback_gets_index_total_target_and_undetermined_count(store):
    spy, run, seen = SpyCollector(fail_on=A), store.start_run("t", T0), []
    run_scan([A, B], [spy], store, run.run_id, make_ctx([A, B]), CountingPacer(),
             progress=lambda i, n, target, u: seen.append((i, n, target, u)))
    assert seen == [(1, 2, A, 1), (2, 2, B, 0)]
