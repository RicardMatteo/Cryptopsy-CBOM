from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from uuid import uuid4

from cbom.core.model import AssetKind, Method, Observation

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    started_at TEXT NOT NULL,
    targets_text TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS observations (
    id INTEGER PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    target TEXT NOT NULL,
    source TEXT NOT NULL,
    method TEXT NOT NULL,
    confidence TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    determined INTEGER NOT NULL,
    weak INTEGER NOT NULL,
    attributes_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS observations_run ON observations(run_id, id);
"""

_TRIGGERS = "".join(
    f"""CREATE TRIGGER IF NOT EXISTS {table}_no_{op.lower()} BEFORE {op} ON {table}
        BEGIN SELECT RAISE(ABORT, 'append-only'); END;
    """
    for table in ("runs", "observations")
    for op in ("UPDATE", "DELETE")
)


@dataclass(frozen=True)
class RunInfo:
    run_id: str
    started_at: datetime
    targets_text: str


class ObservationStore:
    """Append-only SQLite store of raw observations, grouped by run."""

    def __init__(self, path: Path) -> None:
        self._con = sqlite3.connect(path)
        self._con.executescript(_SCHEMA + _TRIGGERS)

    def start_run(self, targets_text: str, started_at: datetime) -> RunInfo:
        run = RunInfo(uuid4().hex, started_at, targets_text)
        with self._con:
            self._con.execute(
                "INSERT INTO runs (run_id, started_at, targets_text) VALUES (?, ?, ?)",
                (run.run_id, started_at.isoformat(), targets_text),
            )
        return run

    def append(self, run_id: str, observation: Observation) -> None:
        if self._con.execute("SELECT 1 FROM runs WHERE run_id = ?", (run_id,)).fetchone() is None:
            raise KeyError(run_id)
        o = observation
        with self._con:
            self._con.execute(
                "INSERT INTO observations (run_id, kind, key, target, source, method, confidence,"
                " observed_at, determined, weak, attributes_json)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (run_id, o.kind.value, o.key, o.target, o.source, o.method.value,
                 o.confidence.value, o.observed_at.isoformat(), int(o.determined), int(o.weak),
                 json.dumps(o.attributes, sort_keys=True)),
            )

    def observations(self, run_id: str) -> list[Observation]:
        rows = self._con.execute(
            "SELECT kind, key, target, source, method, observed_at, determined, weak,"
            " attributes_json FROM observations WHERE run_id = ? ORDER BY id",
            (run_id,),
        ).fetchall()
        return [
            Observation(
                kind=AssetKind(kind), key=key, target=target, source=source,
                method=Method(method), observed_at=datetime.fromisoformat(observed_at),
                attributes=json.loads(attributes_json),
                determined=bool(determined), weak=bool(weak),
            )
            for (kind, key, target, source, method, observed_at, determined, weak,
                 attributes_json) in rows
        ]

    def runs(self) -> list[RunInfo]:
        rows = self._con.execute(
            "SELECT run_id, started_at, targets_text FROM runs ORDER BY started_at, rowid"
        ).fetchall()
        return [RunInfo(r, datetime.fromisoformat(s), t) for r, s, t in rows]

    def latest_run(self) -> RunInfo | None:
        runs = self.runs()
        return runs[-1] if runs else None

    def close(self) -> None:
        self._con.close()
