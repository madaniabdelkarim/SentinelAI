"""
SentinelAI — Database Layer (SQLite, schema v2).

Persistence for events, alerts and incidents, plus incident notes and an
append-only audit history.

Reliability features
--------------------
- WAL journaling, parameterized SQL everywhere, transactional writes with
  rollback on error (context-managed connections).
- Schema versioning with forward migrations (ALTER TABLE ADD COLUMN) so an
  existing v1 database is upgraded in place without data loss.
- Validation of incident status / severity / priority values.
- Stable workspace session id stored in a meta table (survives browser
  refresh; fixes the v1 orphaned-session inconsistency).
- Retention purge and explicit deletion helpers.

See docs/ARCHITECTURE.md for the full schema document.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC
from typing import Any

from src.config import DEFAULT_DB_PATH, INCIDENT_STATUSES, PRIORITIES, SEVERITIES

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 2


def _utcnow() -> str:
    """UTC timestamp in SQLite's native text format (sortable, comparable)."""
    from datetime import datetime
    return datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")


def _validate_choice(value: str, allowed: tuple[str, ...], field: str) -> str:
    if value not in allowed:
        raise ValueError(f"Invalid {field}: {value!r}. Allowed: {', '.join(allowed)}")
    return value


class SentinelDB:
    """SQLite database manager for SentinelAI."""

    def __init__(self, db_path: str | os.PathLike = DEFAULT_DB_PATH):
        self.db_path = os.path.abspath(db_path)
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._init_db()
        self._migrate()

    @contextmanager
    def _get_conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    # ── Schema ──────────────────────────────────────────────
    def _init_db(self) -> None:
        with self._get_conn() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT
                );

                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    source_ip TEXT,
                    destination_ip TEXT,
                    destination_port INTEGER,
                    username TEXT,
                    event_type TEXT NOT NULL,
                    severity TEXT DEFAULT 'low',
                    description TEXT,
                    raw_data TEXT,
                    imported_at TEXT,
                    session_id TEXT
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_id TEXT DEFAULT '',
                    rule_name TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    confidence TEXT DEFAULT 'medium',
                    evidence TEXT,
                    description TEXT,
                    event_ids TEXT,
                    event_db_ids TEXT DEFAULT '[]',
                    investigation_steps TEXT DEFAULT '[]',
                    mitre TEXT DEFAULT '[]',
                    first_seen TEXT DEFAULT '',
                    last_seen TEXT DEFAULT '',
                    source TEXT DEFAULT '',
                    created_at TEXT,
                    session_id TEXT
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT DEFAULT 'open',
                    priority TEXT DEFAULT 'p3',
                    owner TEXT DEFAULT '',
                    description TEXT,
                    ai_analysis TEXT,
                    alert_ids TEXT,
                    investigation_steps TEXT,
                    created_at TEXT,
                    updated_at TEXT,
                    session_id TEXT
                );

                CREATE TABLE IF NOT EXISTS incident_notes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id INTEGER NOT NULL,
                    author TEXT NOT NULL,
                    note TEXT NOT NULL,
                    created_at TEXT
                );

                CREATE TABLE IF NOT EXISTS incident_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    detail TEXT,
                    actor TEXT NOT NULL,
                    created_at TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id);
                CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp);
                CREATE INDEX IF NOT EXISTS idx_alerts_session ON alerts(session_id);
                CREATE INDEX IF NOT EXISTS idx_incidents_session ON incidents(session_id);
                CREATE INDEX IF NOT EXISTS idx_notes_incident ON incident_notes(incident_id);
                CREATE INDEX IF NOT EXISTS idx_audit_incident ON incident_audit(incident_id);
            """)

    def _migrate(self) -> None:
        """Forward-migrate older databases by adding missing columns."""
        additions: dict[str, dict[str, str]] = {
            "events": {"destination_port": "INTEGER"},
            "alerts": {
                "rule_id": "TEXT DEFAULT ''",
                "confidence": "TEXT DEFAULT 'medium'",
                "event_db_ids": "TEXT DEFAULT '[]'",
                "investigation_steps": "TEXT DEFAULT '[]'",
                "mitre": "TEXT DEFAULT '[]'",
                "first_seen": "TEXT DEFAULT ''",
                "last_seen": "TEXT DEFAULT ''",
                "source": "TEXT DEFAULT ''",
            },
            "incidents": {
                "priority": "TEXT DEFAULT 'p3'",
                "owner": "TEXT DEFAULT ''",
            },
        }
        with self._get_conn() as conn:
            for table, columns in additions.items():
                existing = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
                for column, decl in columns.items():
                    if column not in existing:
                        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")
                        logger.info("migrated: added %s.%s", table, column)
            # Backfill NULL timestamps from v1 rows that relied on column defaults.
            now = _utcnow()
            conn.execute("UPDATE events SET imported_at = ? WHERE imported_at IS NULL", (now,))
            conn.execute("UPDATE alerts SET created_at = ? WHERE created_at IS NULL", (now,))
            conn.execute("UPDATE incidents SET created_at = ? WHERE created_at IS NULL", (now,))
            conn.execute("UPDATE incidents SET updated_at = ? WHERE updated_at IS NULL", (now,))
            conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', ?)",
                (str(SCHEMA_VERSION),),
            )

    # ── Workspace / meta ────────────────────────────────────
    def get_workspace_session(self) -> str:
        with self._get_conn() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key = 'active_session'").fetchone()
            if row and row["value"]:
                return str(row["value"])
            conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('active_session', 'default')")
            return "default"

    def set_workspace_session(self, session_id: str) -> None:
        with self._get_conn() as conn:
            conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('active_session', ?)", (session_id,))

    # ── Events ──────────────────────────────────────────────
    def insert_events(self, events: list[dict[str, Any]], session_id: str = "default") -> int:
        """Insert events; annotates each dict with its persistent '_db_id'."""
        now = _utcnow()
        with self._get_conn() as conn:
            for e in events:
                cur = conn.execute(
                    """INSERT INTO events
                       (timestamp, source_ip, destination_ip, destination_port, username,
                        event_type, severity, description, raw_data, imported_at, session_id)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        e.get("timestamp", ""),
                        e.get("source_ip", ""),
                        e.get("destination_ip", ""),
                        e.get("destination_port"),
                        e.get("username", ""),
                        e.get("event_type", ""),
                        e.get("severity", "low"),
                        e.get("description", ""),
                        json.dumps(e.get("raw_data", {}), default=str),
                        now,
                        session_id,
                    ),
                )
                e["_db_id"] = int(cur.lastrowid or 0)
            return len(events)

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> dict[str, Any]:
        event = dict(row)
        try:
            event["raw_data"] = json.loads(event.get("raw_data") or "{}")
        except json.JSONDecodeError:
            event["raw_data"] = {}
        event["_db_id"] = event["id"]
        return event

    def get_events(
        self,
        session_id: str = "default",
        limit: int = 500,
        offset: int = 0,
        event_type: str | None = None,
        severity: str | None = None,
        search: str | None = None,
    ) -> list[dict]:
        query = "SELECT * FROM events WHERE session_id = ?"
        params: list[Any] = [session_id]
        if event_type:
            query += " AND event_type = ?"
            params.append(event_type)
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        if search:
            query += " AND (source_ip LIKE ? OR destination_ip LIKE ? OR username LIKE ? OR description LIKE ?)"
            params.extend([f"%{search}%"] * 4)
        query += " ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        with self._get_conn() as conn:
            return [self._row_to_event(r) for r in conn.execute(query, params).fetchall()]

    def get_events_by_ids(self, event_ids: list[int], session_id: str = "default") -> list[dict]:
        if not event_ids:
            return []
        placeholders = ",".join("?" for _ in event_ids)
        with self._get_conn() as conn:
            rows = conn.execute(
                f"SELECT * FROM events WHERE session_id = ? AND id IN ({placeholders}) ORDER BY timestamp ASC",
                [session_id, *event_ids],
            ).fetchall()
            return [self._row_to_event(r) for r in rows]

    def count_events(self, session_id: str = "default") -> int:
        with self._get_conn() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM events WHERE session_id = ?", (session_id,)).fetchone()
            return int(row["cnt"]) if row else 0

    def event_type_counts(self, session_id: str = "default") -> dict[str, int]:
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT event_type, COUNT(*) AS cnt FROM events WHERE session_id = ? GROUP BY event_type",
                (session_id,),
            ).fetchall()
            return {r["event_type"]: int(r["cnt"]) for r in rows}

    # ── Alerts ──────────────────────────────────────────────
    def insert_alert(self, alert: dict[str, Any], session_id: str = "default") -> int:
        with self._get_conn() as conn:
            cur = conn.execute(
                """INSERT INTO alerts
                   (rule_id, rule_name, severity, risk_score, confidence, evidence,
                    description, event_ids, event_db_ids, investigation_steps, mitre,
                    first_seen, last_seen, source, created_at, session_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    alert.get("rule_id", ""),
                    alert["rule_name"],
                    alert["severity"],
                    alert["risk_score"],
                    alert.get("confidence", "medium"),
                    json.dumps(alert.get("evidence", [])),
                    alert.get("description", ""),
                    json.dumps(alert.get("event_ids", [])),
                    json.dumps(alert.get("event_db_ids", [])),
                    json.dumps(alert.get("investigation_steps", [])),
                    json.dumps(alert.get("mitre", [])),
                    alert.get("first_seen", ""),
                    alert.get("last_seen", ""),
                    alert.get("source", ""),
                    _utcnow(),
                    session_id,
                ),
            )
            return int(cur.lastrowid or 0)

    @staticmethod
    def _row_to_alert(row: sqlite3.Row) -> dict[str, Any]:
        alert = dict(row)
        for key in ("evidence", "event_ids", "event_db_ids", "investigation_steps", "mitre"):
            try:
                alert[key] = json.loads(alert.get(key) or "[]")
            except json.JSONDecodeError:
                alert[key] = []
        return alert

    def get_alerts(self, session_id: str = "default") -> list[dict]:
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM alerts WHERE session_id = ? ORDER BY risk_score DESC, id ASC",
                (session_id,),
            ).fetchall()
            return [self._row_to_alert(r) for r in rows]

    def get_alert(self, alert_id: int, session_id: str = "default") -> dict | None:
        with self._get_conn() as conn:
            row = conn.execute(
                "SELECT * FROM alerts WHERE id = ? AND session_id = ?", (alert_id, session_id)
            ).fetchone()
            return self._row_to_alert(row) if row else None

    def count_alerts(self, session_id: str = "default") -> int:
        with self._get_conn() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM alerts WHERE session_id = ?", (session_id,)).fetchone()
            return int(row["cnt"]) if row else 0

    # ── Incidents ───────────────────────────────────────────
    def create_incident(
        self,
        incident: dict[str, Any],
        session_id: str = "default",
        actor: str = "analyst",
    ) -> int:
        title = str(incident.get("title", "")).strip()
        if not title:
            raise ValueError("Incident title is required")
        severity = _validate_choice(incident.get("severity", "medium"), SEVERITIES, "severity")
        status = _validate_choice(incident.get("status", "open"), INCIDENT_STATUSES, "status")
        priority = _validate_choice(incident.get("priority", "p3"), PRIORITIES, "priority")
        now = _utcnow()
        with self._get_conn() as conn:
            cur = conn.execute(
                """INSERT INTO incidents
                   (title, severity, status, priority, owner, description, ai_analysis,
                    alert_ids, investigation_steps, created_at, updated_at, session_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    title[:300],
                    severity,
                    status,
                    priority,
                    str(incident.get("owner", ""))[:64],
                    incident.get("description", ""),
                    incident.get("ai_analysis", ""),
                    json.dumps(incident.get("alert_ids", [])),
                    json.dumps(incident.get("investigation_steps", [])),
                    now,
                    now,
                    session_id,
                ),
            )
            inc_id = int(cur.lastrowid or 0)
            conn.execute(
                "INSERT INTO incident_audit (incident_id, action, detail, actor, created_at) VALUES (?, ?, ?, ?, ?)",
                (inc_id, "created", f"Incident created (severity={severity}, status={status})", actor, now),
            )
            return inc_id

    @staticmethod
    def _row_to_incident(row: sqlite3.Row) -> dict[str, Any]:
        inc = dict(row)
        for key in ("alert_ids", "investigation_steps"):
            try:
                inc[key] = json.loads(inc.get(key) or "[]")
            except json.JSONDecodeError:
                inc[key] = []
        return inc

    def get_incidents(self, session_id: str = "default") -> list[dict]:
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM incidents WHERE session_id = ? ORDER BY created_at DESC, id DESC",
                (session_id,),
            ).fetchall()
            return [self._row_to_incident(r) for r in rows]

    def get_incident(self, incident_id: int, session_id: str = "default") -> dict | None:
        with self._get_conn() as conn:
            row = conn.execute(
                "SELECT * FROM incidents WHERE id = ? AND session_id = ?", (incident_id, session_id)
            ).fetchone()
            return self._row_to_incident(row) if row else None

    def update_incident(
        self,
        incident_id: int,
        updates: dict[str, Any],
        session_id: str = "default",
        actor: str = "analyst",
    ) -> bool:
        allowed = {"title", "severity", "status", "priority", "owner", "description", "ai_analysis", "investigation_steps"}
        if "status" in updates:
            _validate_choice(updates["status"], INCIDENT_STATUSES, "status")
        if "severity" in updates:
            _validate_choice(updates["severity"], SEVERITIES, "severity")
        if "priority" in updates:
            _validate_choice(updates["priority"], PRIORITIES, "priority")
        fields: list[str] = []
        values: list[Any] = []
        changes: list[str] = []
        for key, value in updates.items():
            if key not in allowed:
                continue
            if key == "investigation_steps" and isinstance(value, list):
                value = json.dumps(value)
            if key == "alert_ids":
                continue
            fields.append(f"{key} = ?")
            values.append(value)
            changes.append(key)
        if not fields:
            return False
        now = _utcnow()
        fields.append("updated_at = ?")
        values.append(now)
        values.extend([incident_id, session_id])
        with self._get_conn() as conn:
            cur = conn.execute(
                f"UPDATE incidents SET {', '.join(fields)} WHERE id = ? AND session_id = ?",
                values,
            )
            if cur.rowcount == 0:
                return False
            conn.execute(
                "INSERT INTO incident_audit (incident_id, action, detail, actor, created_at) VALUES (?, ?, ?, ?, ?)",
                (incident_id, "updated", f"Fields changed: {', '.join(changes)}", actor, now),
            )
            return True

    def link_alerts_to_incident(self, incident_id: int, alert_ids: list[int], session_id: str = "default", actor: str = "analyst") -> bool:
        inc = self.get_incident(incident_id, session_id)
        if inc is None:
            return False
        merged = sorted(set(inc.get("alert_ids", [])) | set(alert_ids))
        now = _utcnow()
        with self._get_conn() as conn:
            conn.execute(
                "UPDATE incidents SET alert_ids = ?, updated_at = ? WHERE id = ? AND session_id = ?",
                (json.dumps(merged), now, incident_id, session_id),
            )
            conn.execute(
                "INSERT INTO incident_audit (incident_id, action, detail, actor, created_at) VALUES (?, ?, ?, ?, ?)",
                (incident_id, "alerts_linked", f"Linked alerts: {alert_ids}", actor, now),
            )
        return True

    # ── Notes & audit ───────────────────────────────────────
    def add_note(self, incident_id: int, note: str, author: str = "analyst", session_id: str = "default") -> int:
        text = note.strip()
        if not text:
            raise ValueError("Note text is required")
        if self.get_incident(incident_id, session_id) is None:
            raise ValueError(f"Incident {incident_id} not found in session {session_id!r}")
        now = _utcnow()
        with self._get_conn() as conn:
            cur = conn.execute(
                "INSERT INTO incident_notes (incident_id, author, note, created_at) VALUES (?, ?, ?, ?)",
                (incident_id, author[:64], text[:5000], now),
            )
            conn.execute(
                "INSERT INTO incident_audit (incident_id, action, detail, actor, created_at) VALUES (?, ?, ?, ?, ?)",
                (incident_id, "note_added", f"Note by {author}", author, now),
            )
            return int(cur.lastrowid or 0)

    def get_notes(self, incident_id: int) -> list[dict]:
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM incident_notes WHERE incident_id = ? ORDER BY created_at ASC, id ASC",
                (incident_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_audit(self, incident_id: int) -> list[dict]:
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM incident_audit WHERE incident_id = ? ORDER BY created_at ASC, id ASC",
                (incident_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    # ── Counts / retention ──────────────────────────────────
    def count_incidents_by_severity(self, session_id: str = "default") -> dict[str, int]:
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM incidents WHERE session_id = ? GROUP BY severity",
                (session_id,),
            ).fetchall()
            return {r["severity"]: int(r["cnt"]) for r in rows}

    def count_critical_incidents(self, session_id: str = "default") -> int:
        with self._get_conn() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM incidents WHERE session_id = ? AND severity IN ('critical', 'high')",
                (session_id,),
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def purge_old_data(self, retention_days: int, session_id: str | None = None) -> dict[str, int]:
        """Delete events/alerts older than the retention window.

        Incidents are only purged when CLOSED and older than the window
        (investigation records deserve longer-lived care). Notes and audit
        rows of purged incidents are removed with them.
        """
        if retention_days < 1:
            raise ValueError("retention_days must be >= 1")
        cutoff_modifier = f"-{int(retention_days)} days"
        session_clause = " AND session_id = ?" if session_id else ""
        params: list[Any] = [session_id] if session_id else []
        deleted = {"events": 0, "alerts": 0, "incidents": 0}
        with self._get_conn() as conn:
            cur = conn.execute(
                f"DELETE FROM events WHERE imported_at < datetime('now', ?){session_clause}",
                [cutoff_modifier, *params],
            )
            deleted["events"] = cur.rowcount
            cur = conn.execute(
                f"DELETE FROM alerts WHERE created_at < datetime('now', ?){session_clause}",
                [cutoff_modifier, *params],
            )
            deleted["alerts"] = cur.rowcount
            rows = conn.execute(
                f"SELECT id FROM incidents WHERE status = 'closed' AND updated_at < datetime('now', ?){session_clause}",
                [cutoff_modifier, *params],
            ).fetchall()
            ids = [r["id"] for r in rows]
            if ids:
                placeholders = ",".join("?" for _ in ids)
                conn.execute(f"DELETE FROM incident_notes WHERE incident_id IN ({placeholders})", ids)
                conn.execute(f"DELETE FROM incident_audit WHERE incident_id IN ({placeholders})", ids)
                cur = conn.execute(f"DELETE FROM incidents WHERE id IN ({placeholders})", ids)
                deleted["incidents"] = cur.rowcount
        logger.info("retention purge (days=%s): %s", retention_days, deleted)
        return deleted

    def clear_session(self, session_id: str = "default") -> None:
        with self._get_conn() as conn:
            rows = conn.execute("SELECT id FROM incidents WHERE session_id = ?", (session_id,)).fetchall()
            ids = [r["id"] for r in rows]
            if ids:
                placeholders = ",".join("?" for _ in ids)
                conn.execute(f"DELETE FROM incident_notes WHERE incident_id IN ({placeholders})", ids)
                conn.execute(f"DELETE FROM incident_audit WHERE incident_id IN ({placeholders})", ids)
            conn.execute("DELETE FROM events WHERE session_id = ?", (session_id,))
            conn.execute("DELETE FROM alerts WHERE session_id = ?", (session_id,))
            conn.execute("DELETE FROM incidents WHERE session_id = ?", (session_id,))
