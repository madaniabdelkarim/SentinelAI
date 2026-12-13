"""
SentinelAI — Database Layer (SQLite)
Manages events, alerts, and incidents persistence.
"""

import sqlite3
import os
import json
from datetime import datetime, timezone
from typing import List, Dict, Optional, Any
from contextlib import contextmanager

DEFAULT_DB_PATH = os.path.join(os.path.dirname(__file__), "..", "..", "data", "sentinelai.db")


class SentinelDB:
    """SQLite database manager for SentinelAI."""

    def __init__(self, db_path: str = DEFAULT_DB_PATH):
        self.db_path = os.path.abspath(db_path)
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._init_db()

    @contextmanager
    def _get_conn(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self):
        with self._get_conn() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    source_ip TEXT,
                    destination_ip TEXT,
                    username TEXT,
                    event_type TEXT NOT NULL,
                    severity TEXT DEFAULT 'low',
                    description TEXT,
                    raw_data TEXT,
                    imported_at TEXT DEFAULT (datetime('now')),
                    session_id TEXT
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_name TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    evidence TEXT,
                    description TEXT,
                    event_ids TEXT,
                    created_at TEXT DEFAULT (datetime('now')),
                    session_id TEXT
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT DEFAULT 'open',
                    description TEXT,
                    ai_analysis TEXT,
                    alert_ids TEXT,
                    investigation_steps TEXT,
                    created_at TEXT DEFAULT (datetime('now')),
                    updated_at TEXT DEFAULT (datetime('now')),
                    session_id TEXT
                );
            """)

    # ── Events ──────────────────────────────────────────────
    def insert_events(self, events: List[Dict[str, Any]], session_id: str = "default") -> int:
        with self._get_conn() as conn:
            rows = [
                (
                    e.get("timestamp", ""),
                    e.get("source_ip", ""),
                    e.get("destination_ip", ""),
                    e.get("username", ""),
                    e.get("event_type", ""),
                    e.get("severity", "low"),
                    e.get("description", ""),
                    json.dumps(e.get("raw_data", {})),
                    session_id,
                )
                for e in events
            ]
            conn.executemany(
                """INSERT INTO events
                   (timestamp, source_ip, destination_ip, username, event_type,
                    severity, description, raw_data, session_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                rows,
            )
            return len(rows)

    def get_events(self, session_id: str = "default", limit: int = 500) -> List[Dict]:
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM events WHERE session_id = ? ORDER BY timestamp DESC LIMIT ?",
                (session_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def count_events(self, session_id: str = "default") -> int:
        with self._get_conn() as conn:
            row = conn.execute(
                "SELECT COUNT(*) as cnt FROM events WHERE session_id = ?", (session_id,)
            ).fetchone()
            return row["cnt"] if row else 0

    # ── Alerts ──────────────────────────────────────────────
    def insert_alert(self, alert: Dict[str, Any], session_id: str = "default") -> int:
        with self._get_conn() as conn:
            cur = conn.execute(
                """INSERT INTO alerts
                   (rule_name, severity, risk_score, evidence, description, event_ids, session_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    alert["rule_name"],
                    alert["severity"],
                    alert["risk_score"],
                    json.dumps(alert.get("evidence", [])),
                    alert.get("description", ""),
                    json.dumps(alert.get("event_ids", [])),
                    session_id,
                ),
            )
            return cur.lastrowid

    def get_alerts(self, session_id: str = "default") -> List[Dict]:
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM alerts WHERE session_id = ? ORDER BY risk_score DESC",
                (session_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def count_alerts(self, session_id: str = "default") -> int:
        with self._get_conn() as conn:
            row = conn.execute(
                "SELECT COUNT(*) as cnt FROM alerts WHERE session_id = ?", (session_id,)
            ).fetchone()
            return row["cnt"] if row else 0

    # ── Incidents ───────────────────────────────────────────
    def create_incident(self, incident: Dict[str, Any], session_id: str = "default") -> int:
        with self._get_conn() as conn:
            cur = conn.execute(
                """INSERT INTO incidents
                   (title, severity, status, description, ai_analysis, alert_ids,
                    investigation_steps, session_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    incident["title"],
                    incident["severity"],
                    incident.get("status", "open"),
                    incident.get("description", ""),
                    incident.get("ai_analysis", ""),
                    json.dumps(incident.get("alert_ids", [])),
                    json.dumps(incident.get("investigation_steps", [])),
                    session_id,
                ),
            )
            return cur.lastrowid

    def get_incidents(self, session_id: str = "default") -> List[Dict]:
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM incidents WHERE session_id = ? ORDER BY created_at DESC",
                (session_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def update_incident(self, incident_id: int, updates: Dict[str, Any], session_id: str = "default"):
        allowed = {"title", "severity", "status", "description", "ai_analysis", "investigation_steps"}
        fields = []
        values = []
        for k, v in updates.items():
            if k in allowed:
                if k in ("investigation_steps",) and isinstance(v, list):
                    v = json.dumps(v)
                fields.append(f"{k} = ?")
                values.append(v)
        if not fields:
            return
        fields.append("updated_at = ?")
        values.append(datetime.now(timezone.utc).isoformat())
        values.extend([incident_id, session_id])
        with self._get_conn() as conn:
            conn.execute(
                f"UPDATE incidents SET {', '.join(fields)} WHERE id = ? AND session_id = ?",
                values,
            )

    def count_incidents_by_severity(self, session_id: str = "default") -> Dict[str, int]:
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT severity, COUNT(*) as cnt FROM incidents WHERE session_id = ? GROUP BY severity",
                (session_id,),
            ).fetchall()
            return {r["severity"]: r["cnt"] for r in rows}

    def count_critical_incidents(self, session_id: str = "default") -> int:
        with self._get_conn() as conn:
            row = conn.execute(
                "SELECT COUNT(*) as cnt FROM incidents WHERE session_id = ? AND severity IN ('critical', 'high')",
                (session_id,),
            ).fetchone()
            return row["cnt"] if row else 0

    def clear_session(self, session_id: str = "default"):
        with self._get_conn() as conn:
            conn.execute("DELETE FROM events WHERE session_id = ?", (session_id,))
            conn.execute("DELETE FROM alerts WHERE session_id = ?", (session_id,))
            conn.execute("DELETE FROM incidents WHERE session_id = ?", (session_id,))
