import sqlite3
from datetime import timedelta

import pytest

from cbom.core.store import ObservationStore
from helpers.factories import T0, make_observation


def test_round_trip(tmp_path):
    store = ObservationStore(tmp_path / "m.sqlite")
    run = store.start_run("scope example.com\n", started_at=T0)
    obs = make_observation(attributes={"cipher_suites": [{"name": "TLS_AES_128_GCM_SHA256"}]})
    store.append(run.run_id, obs)
    assert store.observations(run.run_id) == [obs]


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
