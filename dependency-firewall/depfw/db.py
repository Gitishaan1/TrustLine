"""SQLite state store: quarantine queue, approvals, runtime blocks, artifact index, events.

SQLite is enough here: one firewall instance, low write volume, and the file can
be copied as evidence. All access goes through one lock so it is safe to share
between the async server and background tasks.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS artifacts (
    ecosystem TEXT, name TEXT, version TEXT, filename TEXT,
    upstream_url TEXT, sha256 TEXT, integrity TEXT,
    PRIMARY KEY (ecosystem, name, filename)
);
CREATE TABLE IF NOT EXISTS quarantine (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ecosystem TEXT, name TEXT, version TEXT,
    status TEXT,                 -- pending | approved | rejected
    reasons TEXT,                -- JSON list of findings
    trust_score INTEGER,
    created_at TEXT, decided_at TEXT, decided_by TEXT, note TEXT,
    UNIQUE (ecosystem, name, version)
);
CREATE TABLE IF NOT EXISTS runtime_deny (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ecosystem TEXT, name TEXT, version TEXT,   -- version '*' = all versions
    reason TEXT, created_by TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS holds (           -- admin quarantine (guide 5.8), e.g. from the kill switch
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ecosystem TEXT, name TEXT, version TEXT,   -- version '*' = all versions
    reason TEXT, created_by TEXT, created_at TEXT,
    released_by TEXT, released_at TEXT          -- NULL while the hold is active
);
CREATE TABLE IF NOT EXISTS capabilities (
    ecosystem TEXT, name TEXT, version TEXT, filename TEXT, report TEXT,
    PRIMARY KEY (ecosystem, name, version, filename)
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, type TEXT, payload TEXT
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: str | Path):
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(SCHEMA)

    def _exec(self, sql: str, args=()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(sql, args)
            self._conn.commit()
            return cur

    def _all(self, sql: str, args=()) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, args).fetchall()]

    def _one(self, sql: str, args=()) -> dict | None:
        rows = self._all(sql, args)
        return rows[0] if rows else None

    # ---- artifact index: maps proxy download URLs back to upstream URLs + hashes ----
    def put_artifact(self, ecosystem, name, version, filename, upstream_url, sha256=None, integrity=None):
        self._exec(
            "INSERT OR REPLACE INTO artifacts VALUES (?,?,?,?,?,?,?)",
            (ecosystem, name, version, filename, upstream_url, sha256, integrity),
        )

    def put_artifacts(self, rows: list[tuple]):
        """Batch insert in one transaction (one fsync instead of one per file)."""
        with self._lock:
            self._conn.executemany("INSERT OR REPLACE INTO artifacts VALUES (?,?,?,?,?,?,?)", rows)
            self._conn.commit()

    def get_artifact(self, ecosystem, name, filename) -> dict | None:
        return self._one(
            "SELECT * FROM artifacts WHERE ecosystem=? AND name=? AND filename=?", (ecosystem, name, filename)
        )

    def get_artifact_by_sha(self, ecosystem, sha256, filename) -> dict | None:
        return self._one(
            "SELECT * FROM artifacts WHERE ecosystem=? AND sha256=? AND filename=?", (ecosystem, sha256, filename)
        )

    def artifacts_for(self, ecosystem, name, version) -> list[dict]:
        return self._all(
            "SELECT * FROM artifacts WHERE ecosystem=? AND name=? AND version=?", (ecosystem, name, version)
        )

    # ---- quarantine / approval ----------------------------------------------------------
    def quarantine(self, ecosystem, name, version, reasons: list[dict], trust_score) -> dict:
        """Add to the queue if new. An existing decision (approved/rejected) is never reset."""
        self._exec(
            "INSERT OR IGNORE INTO quarantine (ecosystem,name,version,status,reasons,trust_score,created_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (ecosystem, name, version, "pending", json.dumps(reasons), trust_score, now_iso()),
        )
        return self.get_quarantine_entry(ecosystem, name, version)

    def get_quarantine_entry(self, ecosystem, name, version) -> dict | None:
        row = self._one(
            "SELECT * FROM quarantine WHERE ecosystem=? AND name=? AND version=?", (ecosystem, name, version)
        )
        return _decode_q(row)

    def get_quarantine(self, qid: int) -> dict | None:
        return _decode_q(self._one("SELECT * FROM quarantine WHERE id=?", (qid,)))

    def list_quarantine(self, status: str | None = None) -> list[dict]:
        if status:
            rows = self._all("SELECT * FROM quarantine WHERE status=? ORDER BY id DESC", (status,))
        else:
            rows = self._all("SELECT * FROM quarantine ORDER BY id DESC")
        return [_decode_q(r) for r in rows]

    def decide(self, qid: int, status: str, by: str, note: str) -> dict | None:
        assert status in ("approved", "rejected")
        self._exec(
            "UPDATE quarantine SET status=?, decided_at=?, decided_by=?, note=? WHERE id=?",
            (status, now_iso(), by, note, qid),
        )
        return self.get_quarantine(qid)

    # ---- runtime deny list (used by incident response / kill switch) --------------------
    def add_runtime_deny(self, ecosystem, name, version, reason, by) -> int:
        cur = self._exec(
            "INSERT INTO runtime_deny (ecosystem,name,version,reason,created_by,created_at) VALUES (?,?,?,?,?,?)",
            (ecosystem, name, version or "*", reason, by, now_iso()),
        )
        return cur.lastrowid

    def remove_runtime_deny(self, rid: int):
        self._exec("DELETE FROM runtime_deny WHERE id=?", (rid,))

    def list_runtime_deny(self) -> list[dict]:
        return self._all("SELECT * FROM runtime_deny ORDER BY id DESC")

    def runtime_denied(self, ecosystem, name, version) -> dict | None:
        return self._one(
            "SELECT * FROM runtime_deny WHERE ecosystem=? AND name=? AND (version='*' OR version=?)",
            (ecosystem, name, version),
        )

    # ---- admin holds: quarantine / release by purl (guide 5.8) ---------------------------
    def add_hold(self, ecosystem, name, version, reason, by) -> dict:
        """Idempotent: quarantining something already held returns the existing hold."""
        version = version or "*"
        existing = self._one(
            "SELECT * FROM holds WHERE ecosystem=? AND name=? AND version=? AND released_at IS NULL",
            (ecosystem, name, version),
        )
        if existing:
            return existing
        cur = self._exec(
            "INSERT INTO holds (ecosystem,name,version,reason,created_by,created_at) VALUES (?,?,?,?,?,?)",
            (ecosystem, name, version, reason, by, now_iso()),
        )
        return self._one("SELECT * FROM holds WHERE id=?", (cur.lastrowid,))

    def active_hold(self, ecosystem, name, version) -> dict | None:
        return self._one(
            "SELECT * FROM holds WHERE ecosystem=? AND name=? AND (version='*' OR version=?) "
            "AND released_at IS NULL ORDER BY id LIMIT 1",
            (ecosystem, name, version),
        )

    def release_holds(self, ecosystem, name, version, by) -> list[dict]:
        """version None releases every hold on the package; otherwise only that version's."""
        sql = "SELECT * FROM holds WHERE ecosystem=? AND name=? AND released_at IS NULL"
        args = [ecosystem, name]
        if version:
            sql += " AND version=?"
            args.append(version)
        rows = self._all(sql, args)
        for r in rows:
            self._exec("UPDATE holds SET released_by=?, released_at=? WHERE id=?", (by, now_iso(), r["id"]))
        return rows

    def list_holds(self, active_only: bool = True) -> list[dict]:
        where = " WHERE released_at IS NULL" if active_only else ""
        return self._all(f"SELECT * FROM holds{where} ORDER BY id DESC")

    # ---- capability reports (R1): one report per artifact file ---------------------------
    def put_capabilities(self, ecosystem, name, version, filename, report: dict):
        self._exec(
            "INSERT OR REPLACE INTO capabilities VALUES (?,?,?,?,?)",
            (ecosystem, name, version, filename, json.dumps(report)),
        )

    def get_capabilities(self, ecosystem, name, version, filename=None) -> list[dict]:
        sql = "SELECT filename, report FROM capabilities WHERE ecosystem=? AND name=? AND version=?"
        args = [ecosystem, name, version]
        if filename:
            sql += " AND filename=?"
            args.append(filename)
        return [{"filename": r["filename"], **json.loads(r["report"])} for r in self._all(sql, args)]

    def scanned_versions(self, ecosystem, name) -> list[str]:
        rows = self._all("SELECT DISTINCT version FROM capabilities WHERE ecosystem=? AND name=?", (ecosystem, name))
        return [r["version"] for r in rows]

    # ---- events -------------------------------------------------------------------------
    def add_event(self, type_: str, payload: dict) -> int:
        return self._exec(
            "INSERT INTO events (ts,type,payload) VALUES (?,?,?)", (now_iso(), type_, json.dumps(payload))
        ).lastrowid

    def events_since(self, since_id: int = 0, limit: int = 500) -> list[dict]:
        rows = self._all("SELECT * FROM events WHERE id>? ORDER BY id LIMIT ?", (since_id, limit))
        for r in rows:
            r["payload"] = json.loads(r["payload"])
        return rows

    def get_event(self, event_id: str) -> dict | None:
        """Look up one event by its envelope event_id (UUID)."""
        row = self._one("SELECT * FROM events WHERE json_extract(payload, '$.event_id') = ?", (event_id,))
        if row:
            row["payload"] = json.loads(row["payload"])
        return row

    # ---- settings (kill switch) ---------------------------------------------------------
    def get_setting(self, key, default=None):
        row = self._one("SELECT value FROM settings WHERE key=?", (key,))
        return json.loads(row["value"]) if row else default

    def set_setting(self, key, value):
        self._exec("INSERT OR REPLACE INTO settings VALUES (?,?)", (key, json.dumps(value)))


def _decode_q(row):
    if row:
        row["reasons"] = json.loads(row["reasons"] or "[]")
    return row
