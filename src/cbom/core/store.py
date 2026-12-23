from __future__ import annotations

import fcntl
import json
import os
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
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
CREATE TABLE IF NOT EXISTS run_targets (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    target TEXT NOT NULL,
    PRIMARY KEY (run_id, target)
);
CREATE TABLE IF NOT EXISTS target_completions (
    run_id TEXT NOT NULL,
    target TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    PRIMARY KEY (run_id, target)
);
CREATE TABLE IF NOT EXISTS run_completions (
    run_id TEXT PRIMARY KEY REFERENCES runs(run_id),
    finished_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS target_restarts (
    run_id TEXT NOT NULL,
    target TEXT NOT NULL,
    after_id INTEGER NOT NULL,
    restarted_at TEXT NOT NULL,
    PRIMARY KEY (run_id, target, after_id)
);
"""

_KEYS = {
    "runs": ("run_id",), "observations": ("id",), "run_targets": ("run_id", "target"),
    "target_completions": ("run_id", "target"), "run_completions": ("run_id",),
    "target_restarts": ("run_id", "target", "after_id"),
}

# Observations of an interrupted target, scanned again since: they stay in the database, out of the results.
_NOT_SUPERSEDED = (" AND NOT EXISTS (SELECT 1 FROM target_restarts r WHERE r.run_id = observations.run_id"
                   " AND r.target = observations.target AND observations.id <= r.after_id)")

_TRIGGERS = "".join(
    f"""CREATE TRIGGER IF NOT EXISTS {table}_no_{op.lower()} BEFORE {op} ON {table}
        BEGIN SELECT RAISE(ABORT, 'append-only'); END;
    """
    for table in _KEYS
    for op in ("UPDATE", "DELETE")
) + "".join(
    # INSERT OR REPLACE deletes the conflicting row without firing the DELETE trigger.
    # A rowid left to SQLite reads as -1 here, which no row has.
    f"""CREATE TRIGGER IF NOT EXISTS {table}_no_replace BEFORE INSERT ON {table}
        WHEN EXISTS (SELECT 1 FROM {table} WHERE rowid = NEW.rowid
                     OR ({" AND ".join(f"{column} = NEW.{column}" for column in columns)}))
        BEGIN SELECT RAISE(ABORT, 'append-only'); END;
    """
    for table, columns in _KEYS.items()
)


@dataclass(frozen=True)
class RunInfo:
    run_id: str
    started_at: datetime
    targets_text: str


class RunStatus(StrEnum):
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"
    UNKNOWN = "unknown"  # no planned targets recorded: completeness cannot be proved either way


@dataclass(frozen=True)
class RunState:
    status: RunStatus
    planned: int = 0
    missing: tuple[str, ...] = ()  # planned targets not fully processed, in scan order


@contextmanager
def _damaged(row: str) -> Iterator[None]:
    """A stored row that cannot be read back is a database error, like a damaged file."""
    try:
        yield
    except (ValueError, TypeError) as err:
        raise sqlite3.DatabaseError(f"damaged {row}: {err}") from err


class ObservationStore:
    """Append-only SQLite store of raw observations, grouped by run."""

    def __init__(self, path: Path) -> None:
        if not path.exists():
            # Raw client data: for its owner only. SQLite gives its journal the permissions of the database.
            with suppress(OSError):  # SQLite reports the same problem, as a database error
                os.close(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600))
        self._path, self._lock = path, None
        self._con = sqlite3.connect(path)
        try:
            # One transaction: an older database is upgraded whole or left as it was.
            self._con.executescript(f"BEGIN IMMEDIATE;{_SCHEMA}{_TRIGGERS}COMMIT;")
        except BaseException:
            self._con.close()
            raise

    @classmethod
    def open_read_only(cls, path: Path) -> ObservationStore:
        """Open an existing database without creating or changing anything, whatever its age.

        mode=rw rather than mode=ro: a scan killed in the middle of a write leaves a journal that
        SQLite must be allowed to roll back before reading. query_only refuses any write of ours.

        Everything is read in one transaction, so a scan going on is seen at a single point in time.
        That scan cannot commit meanwhile: read what is needed, then close.
        """
        store = cls.__new__(cls)
        store._path, store._lock = path, None
        store._con = sqlite3.connect(f"{path.resolve().as_uri()}?mode=rw", uri=True)
        store._con.execute("PRAGMA query_only = ON")
        store._con.execute("BEGIN")
        return store

    def lock_for_scan(self, *, resume: bool) -> None:
        """Until closed: several scans may write to one database, but a resumed run must not still be going on.
        The system releases the lock of a process that dies."""
        self._lock = os.open(self._path, os.O_RDONLY)
        try:
            fcntl.flock(self._lock, (fcntl.LOCK_EX if resume else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        except BlockingIOError as err:
            raise sqlite3.OperationalError("another scan is using it") from err

    def start_run(self, targets_text: str, started_at: datetime, targets: Sequence[str] = ()) -> RunInfo:
        """Record a run with every target it is meant to process: without them its state stays unknown."""
        run = RunInfo(uuid4().hex, started_at, targets_text)
        with self._con:
            self._con.execute(
                "INSERT INTO runs (run_id, started_at, targets_text) VALUES (?, ?, ?)",
                (run.run_id, started_at.isoformat(), targets_text),
            )
            self._con.executemany("INSERT INTO run_targets (run_id, target) VALUES (?, ?)",
                                  [(run.run_id, target) for target in targets])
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

    def restart_missing(self, run_id: str, restarted_at: datetime) -> None:
        """Set aside what was observed on targets that were not completed: they are about to be scanned again, and
        the two attempts must not be mixed."""
        with self._con:
            self._con.execute(
                "INSERT INTO target_restarts (run_id, target, after_id, restarted_at)"
                " SELECT run_id, target, max(id), ? FROM observations WHERE run_id = ?"
                " AND target IN (SELECT target FROM run_targets WHERE run_id = observations.run_id)"
                " AND target NOT IN (SELECT target FROM target_completions WHERE run_id = observations.run_id)"
                f"{_NOT_SUPERSEDED} GROUP BY target", (restarted_at.isoformat(), run_id))

    def complete_target(self, run_id: str, target: str, finished_at: datetime) -> None:
        """Record that every collector is done with the target, gaps included."""
        if self._con.execute("SELECT 1 FROM run_targets WHERE run_id = ? AND target = ?",
                             (run_id, target)).fetchone() is None:
            raise KeyError((run_id, target))
        with self._con:
            self._con.execute("INSERT INTO target_completions (run_id, target, finished_at) VALUES (?, ?, ?)",
                              (run_id, target, finished_at.isoformat()))

    def finish_run(self, run_id: str, finished_at: datetime) -> None:
        state = self.run_state(run_id)
        if not state.planned or state.missing:
            raise ValueError(f"run {run_id} is not complete")
        with self._con:
            self._con.execute("INSERT INTO run_completions (run_id, finished_at) VALUES (?, ?)",
                              (run_id, finished_at.isoformat()))

    def run_state(self, run_id: str) -> RunState:
        if not all(map(self._has_table, ("run_targets", "target_completions", "run_completions"))):
            return RunState(RunStatus.UNKNOWN)
        rows = self._con.execute(
            "SELECT t.target, c.target IS NOT NULL FROM run_targets t LEFT JOIN target_completions c"
            " ON c.run_id = t.run_id AND c.target = t.target WHERE t.run_id = ? ORDER BY t.rowid",
            (run_id,)).fetchall()
        if not rows:
            return RunState(RunStatus.UNKNOWN)
        missing = tuple(target for target, done in rows if not done)
        finished = self._con.execute("SELECT 1 FROM run_completions WHERE run_id = ?", (run_id,)).fetchone()
        status = RunStatus.COMPLETE if finished and not missing else RunStatus.INCOMPLETE
        return RunState(status, planned=len(rows), missing=missing)

    def _has_table(self, name: str) -> bool:
        return self._con.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
                                 (name,)).fetchone() is not None

    def observations(self, run_id: str) -> list[Observation]:
        current = _NOT_SUPERSEDED if self._has_table("target_restarts") else ""  # absent from older databases
        rows = self._con.execute(
            "SELECT id, kind, key, target, source, method, observed_at, determined, weak,"
            f" attributes_json FROM observations WHERE run_id = ?{current} ORDER BY id",
            (run_id,),
        ).fetchall()
        observations = []
        for (row_id, kind, key, target, source, method, observed_at, determined, weak, attributes_json) in rows:
            with _damaged(f"observation {row_id}"):
                attributes = json.loads(attributes_json)
                if not isinstance(attributes, dict):
                    raise ValueError("attributes are not an object")
                observations.append(Observation(
                    kind=AssetKind(kind), key=key, target=target, source=source,
                    method=Method(method), observed_at=datetime.fromisoformat(observed_at),
                    attributes=attributes, determined=bool(determined), weak=bool(weak)))
        return observations

    def runs(self) -> list[RunInfo]:
        if not self._has_table("runs"):  # empty file opened read-only
            return []
        rows = self._con.execute(
            "SELECT run_id, started_at, targets_text FROM runs ORDER BY started_at, rowid"
        ).fetchall()
        runs = []
        for run_id, started_at, targets_text in rows:
            with _damaged(f"run {run_id}"):
                started = datetime.fromisoformat(started_at)
                if started.tzinfo is None:
                    raise ValueError("started_at has no time zone")
                runs.append(RunInfo(run_id, started, targets_text))
        return runs

    def latest_run(self) -> RunInfo | None:
        runs = self.runs()
        return runs[-1] if runs else None

    def close(self) -> None:
        self._con.close()
        if self._lock is not None:
            # After the connection: closing any descriptor of the file drops the locks SQLite holds on it.
            os.close(self._lock)
            self._lock = None
