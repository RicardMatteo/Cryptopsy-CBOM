import os
import sqlite3
from datetime import timedelta

import pytest

from cbom.core.store import ObservationStore, RunState, RunStatus
from helpers.factories import T0, make_observation
from helpers.olddb import make_old_database


def test_round_trip(tmp_path):
    store = ObservationStore(tmp_path / "m.sqlite")
    run = store.start_run("scope example.com\n", started_at=T0)
    obs = make_observation(attributes={"cipher_suites": [{"name": "TLS_AES_128_GCM_SHA256"}]})
    store.append(run.run_id, obs)
    assert store.observations(run.run_id) == [obs]


def test_new_database_is_for_its_owner_only(tmp_path):
    path = tmp_path / "m.sqlite"
    old = os.umask(0o022)
    try:
        ObservationStore(path).close()
        assert path.stat().st_mode & 0o777 == 0o600
        path.chmod(0o640)  # chosen by the user: kept
        ObservationStore(path).close()
    finally:
        os.umask(old)
    assert path.stat().st_mode & 0o777 == 0o640


def test_runs_persist_and_are_isolated(tmp_path):
    path = tmp_path / "m.sqlite"
    store = ObservationStore(path)
    first = store.start_run("a", started_at=T0)
    second = store.start_run("b", started_at=T0 + timedelta(hours=1))
    store.append(first.run_id, make_observation(key="k1"))
    store.close()
    reopened = ObservationStore(path)
    assert [r.run_id for r in reopened.runs()] == [first.run_id, second.run_id]
    assert reopened.latest_run() == second
    assert reopened.latest_run().targets_text == "b"
    assert reopened.observations(second.run_id) == []
    assert [o.key for o in reopened.observations(first.run_id)] == ["k1"]


def test_unknown_run_is_rejected(tmp_path):
    with pytest.raises(KeyError):
        ObservationStore(tmp_path / "m.sqlite").append("nope", make_observation())


@pytest.mark.parametrize("sql", ["UPDATE observations SET source = 'x'", "DELETE FROM observations",
                                 "UPDATE runs SET targets_text = 'x'", "DELETE FROM runs"])
def test_rows_cannot_be_modified(tmp_path, sql):
    path = tmp_path / "m.sqlite"
    store = ObservationStore(path)
    store.append(store.start_run("t", started_at=T0).run_id, make_observation())
    store.close()
    con = sqlite3.connect(path)
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        con.execute(sql)


A, B = "tls://a.example.com:443", "tls://b.example.com:443"


def planned_store(tmp_path, *targets):
    store = ObservationStore(tmp_path / "m.sqlite")
    run = store.start_run("t", T0, targets)
    return store, run.run_id


def test_run_is_complete_only_once_finished(tmp_path):
    store, run_id = planned_store(tmp_path, B, A)
    assert store.run_state(run_id) == RunState(RunStatus.INCOMPLETE, planned=2, missing=(B, A))
    store.complete_target(run_id, B, T0)
    assert store.run_state(run_id) == RunState(RunStatus.INCOMPLETE, planned=2, missing=(A,))
    store.complete_target(run_id, A, T0)
    # Everything was processed but nothing recorded the end: no claim without proof.
    assert store.run_state(run_id) == RunState(RunStatus.INCOMPLETE, planned=2)
    store.finish_run(run_id, T0)
    assert store.run_state(run_id) == RunState(RunStatus.COMPLETE, planned=2)


def test_finish_run_is_refused_without_proof(tmp_path):
    store, run_id = planned_store(tmp_path, A, B)
    store.complete_target(run_id, A, T0)
    with pytest.raises(ValueError, match="not complete"):
        store.finish_run(run_id, T0)
    unplanned = store.start_run("t", started_at=T0).run_id
    with pytest.raises(ValueError, match="not complete"):
        store.finish_run(unplanned, T0)
    assert store.run_state(run_id).status is RunStatus.INCOMPLETE
    assert store.run_state(unplanned) == RunState(RunStatus.UNKNOWN)


def test_unplanned_target_cannot_be_completed(tmp_path):
    store, run_id = planned_store(tmp_path, A)
    with pytest.raises(KeyError):
        store.complete_target(run_id, B, T0)


@pytest.mark.parametrize("table", ["run_targets", "target_completions", "run_completions"])
def test_completion_rows_cannot_be_modified(tmp_path, table):
    store, run_id = planned_store(tmp_path, A)
    store.complete_target(run_id, A, T0)
    store.finish_run(run_id, T0)
    store.close()
    con = sqlite3.connect(tmp_path / "m.sqlite")
    for sql in (f"UPDATE {table} SET run_id = 'x'", f"DELETE FROM {table}"):
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            con.execute(sql)
    con.close()


def test_old_database_opens_read_only_and_is_left_untouched(tmp_path):
    path = tmp_path / "old.sqlite"
    run_id = make_old_database(path)
    before = path.read_bytes()
    path.chmod(0o444)
    store = ObservationStore.open_read_only(path)
    assert [r.run_id for r in store.runs()] == [run_id]
    assert [o.key for o in store.observations(run_id)] == ["k1"]
    assert store.run_state(run_id) == RunState(RunStatus.UNKNOWN)
    with pytest.raises(sqlite3.OperationalError):
        store.start_run("t", T0)
    store.close()
    assert path.read_bytes() == before


def test_old_database_accepts_new_runs(tmp_path):
    path = tmp_path / "old.sqlite"
    old_run = make_old_database(path)
    store = ObservationStore(path)
    run_id = store.start_run("t", T0, [A]).run_id
    store.complete_target(run_id, A, T0)
    store.finish_run(run_id, T0)
    assert store.run_state(run_id).status is RunStatus.COMPLETE
    assert store.run_state(old_run).status is RunStatus.UNKNOWN


def test_read_only_open_recovers_a_database_left_by_a_power_loss(tmp_path):
    """A hot rollback journal must be replayed, not make the evidence unreadable."""
    live = tmp_path / "live.sqlite"
    store = ObservationStore(live)
    run_id = store.start_run("t", T0).run_id
    store.append(run_id, make_observation(key="k1"))
    store.close()
    con = sqlite3.connect(live, isolation_level=None)
    con.execute("PRAGMA cache_size = 1")  # spill uncommitted pages to the file
    con.execute("BEGIN")
    for _ in range(200):
        con.execute("INSERT INTO runs VALUES (hex(randomblob(16)), ?, hex(randomblob(2000)))", (T0.isoformat(),))
    crashed = tmp_path / "crashed.sqlite"
    crashed.write_bytes(live.read_bytes())
    journal = (tmp_path / "live.sqlite-journal").read_bytes()
    (tmp_path / "crashed.sqlite-journal").write_bytes(journal)
    con.execute("ROLLBACK")
    con.close()
    recovered = ObservationStore.open_read_only(crashed)
    assert [r.run_id for r in recovered.runs()] == [run_id]
    assert [o.key for o in recovered.observations(run_id)] == ["k1"]
    recovered.close()


def test_read_only_store_sees_one_state_while_a_scan_goes_on(tmp_path):
    store, run_id = planned_store(tmp_path, A, B)
    store.complete_target(run_id, A, T0)
    store.close()
    reader = ObservationStore.open_read_only(tmp_path / "m.sqlite")
    assert reader.observations(run_id) == []
    # The scan ends now: it must wait for the reader or stay invisible to it, never be half seen.
    scan = sqlite3.connect(tmp_path / "m.sqlite", timeout=0)
    with pytest.raises(sqlite3.OperationalError, match="locked"):
        with scan:
            scan.execute("INSERT INTO target_completions VALUES (?, ?, ?)", (run_id, B, T0.isoformat()))
            scan.execute("INSERT INTO run_completions VALUES (?, ?)", (run_id, T0.isoformat()))
    assert reader.run_state(run_id) == RunState(RunStatus.INCOMPLETE, planned=2, missing=(B,))
    reader.close()
    with scan:
        scan.execute("INSERT INTO target_completions VALUES (?, ?, ?)", (run_id, B, T0.isoformat()))
    scan.close()


def test_a_restarted_target_only_shows_its_last_attempt(tmp_path):
    store, run_id = planned_store(tmp_path, A, B)
    store.append(run_id, make_observation(key="done", target=A))
    store.complete_target(run_id, A, T0)
    for attempt in ("first", "second"):
        store.append(run_id, make_observation(key=attempt, target=B))
        assert [o.key for o in store.observations(run_id)] == ["done", attempt]
        store.restart_missing(run_id, T0)
        store.restart_missing(run_id, T0)  # nothing new to set aside
        assert [o.key for o in store.observations(run_id)] == ["done"]
    store.append(run_id, make_observation(key="last", target=B))
    store.close()
    store = ObservationStore.open_read_only(tmp_path / "m.sqlite")
    assert [o.key for o in store.observations(run_id)] == ["done", "last"]
    store.close()
    con = sqlite3.connect(tmp_path / "m.sqlite")  # the evidence is all there, and stays
    assert con.execute("SELECT count(*) FROM observations").fetchone() == (4,)
    for sql in ("DELETE FROM target_restarts", "UPDATE target_restarts SET after_id = 0"):
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            con.execute(sql)
    con.close()


def test_restart_leaves_the_other_runs_alone(tmp_path):
    store, run_id = planned_store(tmp_path, A)
    other = store.start_run("t", T0, [A]).run_id
    for run in (run_id, other):
        store.append(run, make_observation(key="k", target=A))
    store.restart_missing(run_id, T0)
    assert store.observations(run_id) == [] and len(store.observations(other)) == 1


def test_run_cannot_be_resumed_while_a_scan_goes_on(tmp_path):
    path = tmp_path / "m.sqlite"
    first, second, third = (ObservationStore(path) for _ in range(3))
    first.lock_for_scan(resume=False)
    second.lock_for_scan(resume=False)  # two scans may share a database
    with pytest.raises(sqlite3.OperationalError, match="another scan is using it"):
        third.lock_for_scan(resume=True)
    for store in (third, first, second):
        store.close()
    resumed, scan = ObservationStore(path), ObservationStore(path)
    resumed.lock_for_scan(resume=True)
    with pytest.raises(sqlite3.OperationalError, match="another scan is using it"):
        scan.lock_for_scan(resume=False)
    scan.close()
    resumed.close()


REPLACEMENTS = [
    ("runs", "INSERT OR REPLACE INTO runs SELECT run_id, started_at, 'forged' FROM runs"),
    ("runs", "INSERT OR REPLACE INTO runs (rowid, run_id, started_at, targets_text) VALUES (1, 'new', 'x', 'x')"),
    ("observations", "REPLACE INTO observations SELECT id, run_id, kind, 'forged', target, source, method, confidence,"
                     " observed_at, determined, weak, attributes_json FROM observations"),
    ("run_targets", "REPLACE INTO run_targets (rowid, run_id, target) VALUES (1, 'x', 'forged')"),
    ("run_targets", "REPLACE INTO run_targets SELECT * FROM run_targets"),
    ("target_completions", "REPLACE INTO target_completions SELECT run_id, target, 'forged' FROM target_completions"),
    ("run_completions", "REPLACE INTO run_completions SELECT run_id, 'forged' FROM run_completions")]


@pytest.mark.parametrize("table,sql", REPLACEMENTS)
@pytest.mark.parametrize("upgraded", [False, True])
def test_rows_cannot_be_replaced(tmp_path, table, sql, upgraded):
    if upgraded:
        make_old_database(tmp_path / "m.sqlite")
    store, run_id = planned_store(tmp_path, A)
    for key in ("k1", "k2"):  # appending still works, the id being chosen by SQLite
        store.append(run_id, make_observation(key=key))
    store.complete_target(run_id, A, T0)
    store.finish_run(run_id, T0)
    store.close()
    con = sqlite3.connect(tmp_path / "m.sqlite")
    before = con.execute(f"SELECT rowid, * FROM {table}").fetchall()
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        con.execute(sql)
    assert before and con.execute(f"SELECT rowid, * FROM {table}").fetchall() == before
    con.close()


def test_run_and_its_targets_are_recorded_together_or_not_at_all(tmp_path):
    store = ObservationStore(tmp_path / "m.sqlite")
    with pytest.raises(sqlite3.IntegrityError):
        store.start_run("t", T0, [A, B, A])
    assert store.runs() == []
    store.close()


def test_schema_is_created_whole_or_not_at_all(tmp_path, monkeypatch):
    path = tmp_path / "m.sqlite"
    monkeypatch.setattr("cbom.core.store._TRIGGERS", "CREATE TRIGGER broken;")
    with pytest.raises(sqlite3.Error):
        ObservationStore(path)
    monkeypatch.undo()
    con = sqlite3.connect(path, timeout=0)
    assert con.execute("SELECT name FROM sqlite_master").fetchall() == []
    con.execute("BEGIN IMMEDIATE")  # the failed opening left no lock behind
    con.close()


@pytest.mark.parametrize("dropped", ["run_targets", "target_completions", "run_completions"])
def test_half_upgraded_database_is_unknown(tmp_path, dropped):
    store, run_id = planned_store(tmp_path, A)
    store.append(run_id, make_observation(key="k1"))
    store.close()
    con = sqlite3.connect(tmp_path / "m.sqlite")
    con.execute(f"DROP TABLE {dropped}")
    con.close()
    reader = ObservationStore.open_read_only(tmp_path / "m.sqlite")
    assert reader.run_state(run_id) == RunState(RunStatus.UNKNOWN)
    assert [o.key for o in reader.observations(run_id)] == ["k1"]
    reader.close()
