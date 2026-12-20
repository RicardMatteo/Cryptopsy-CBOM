"""A database as written before run completion was recorded: two tables, no planned targets."""
import json
import sqlite3
from pathlib import Path

from helpers.factories import T0

OLD_RUN = "0123456789abcdef0123456789abcdef"

_OLD_SCHEMA = """
CREATE TABLE runs (run_id TEXT PRIMARY KEY, started_at TEXT NOT NULL, targets_text TEXT NOT NULL);
CREATE TABLE observations (
    id INTEGER PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(run_id), kind TEXT NOT NULL,
    key TEXT NOT NULL, target TEXT NOT NULL, source TEXT NOT NULL, method TEXT NOT NULL,
    confidence TEXT NOT NULL, observed_at TEXT NOT NULL, determined INTEGER NOT NULL,
    weak INTEGER NOT NULL, attributes_json TEXT NOT NULL);
CREATE INDEX observations_run ON observations(run_id, id);
"""


def make_old_database(path: Path) -> str:
    con = sqlite3.connect(path)
    con.executescript(_OLD_SCHEMA)
    con.execute("INSERT INTO runs VALUES (?, ?, ?)", (OLD_RUN, T0.isoformat(), "scope example.com\n"))
    con.execute(
        "INSERT INTO observations VALUES (1, ?, 'service', 'k1', 'tls://a.example.com:443', 'tls', 'detected',"
        " 'high', ?, 0, 0, ?)", (OLD_RUN, T0.isoformat(), json.dumps({"reason": "connectivity error: old text"})))
    con.commit()
    con.close()
    return OLD_RUN
