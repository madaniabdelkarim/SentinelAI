"""Database v2 tests: migration, notes/audit, validation, retention, workspace."""

import sqlite3
from typing import Any

import pytest

from src.database.models import SCHEMA_VERSION, SentinelDB


def _event(ts="2026-12-13T08:00:00", **kw) -> dict[str, Any]:
    base = {"timestamp": ts, "event_type": "login_failed", "source_ip": "1.2.3.4",
            "username": "v", "severity": "medium", "description": "x"}
    base.update(kw)
    return base


def _alert(**kw):
    base = {"rule_id": "SA-0001", "rule_name": "Test", "severity": "high", "risk_score": 80.0,
            "confidence": "high", "evidence": ["e1"], "description": "d",
            "event_ids": [0], "event_db_ids": [1], "investigation_steps": ["s1"],
            "mitre": [{"technique_id": "T1110"}], "first_seen": "t1", "last_seen": "t2", "source": "1.2.3.4"}
    base.update(kw)
    return base


class TestMigration:
    def test_v1_database_upgraded_in_place(self, tmp_path):
        path = tmp_path / "v1.db"
        conn = sqlite3.connect(path)
        conn.executescript("""
            CREATE TABLE events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
                source_ip TEXT, destination_ip TEXT, username TEXT,
                event_type TEXT NOT NULL, severity TEXT DEFAULT 'low',
                description TEXT, raw_data TEXT,
                imported_at TEXT DEFAULT (datetime('now')), session_id TEXT);
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT, rule_name TEXT NOT NULL,
                severity TEXT NOT NULL, risk_score REAL NOT NULL, evidence TEXT,
                description TEXT, event_ids TEXT,
                created_at TEXT DEFAULT (datetime('now')), session_id TEXT);
            CREATE TABLE incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL,
                severity TEXT NOT NULL, status TEXT DEFAULT 'open', description TEXT,
                ai_analysis TEXT, alert_ids TEXT, investigation_steps TEXT,
                created_at TEXT DEFAULT (datetime('now')),
                updated_at TEXT DEFAULT (datetime('now')), session_id TEXT);
            INSERT INTO events (timestamp, event_type, session_id) VALUES ('2026-12-13T08:00:00', 'login_failed', 'default');
            INSERT INTO incidents (title, severity, session_id) VALUES ('Old incident', 'high', 'default');
        """)
        conn.commit()
        conn.close()

        db = SentinelDB(path)  # must migrate without data loss
        assert db.count_events("default") == 1
        incidents = db.get_incidents("default")
        assert len(incidents) == 1
        assert incidents[0]["title"] == "Old incident"
        assert incidents[0]["priority"] == "p3"  # new column default
        with sqlite3.connect(path) as conn:
            version = conn.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()[0]
        assert version == str(SCHEMA_VERSION)

    def test_migration_is_idempotent(self, tmp_path):
        path = tmp_path / "x.db"
        SentinelDB(path)
        SentinelDB(path)  # second open must not fail


class TestEvents:
    def test_insert_annotates_db_ids(self, temp_db):
        events = [_event(), _event(ts="2026-12-13T08:01:00")]
        count = temp_db.insert_events(events, "s")
        assert count == 2
        assert events[0]["_db_id"] > 0
        assert events[1]["_db_id"] == events[0]["_db_id"] + 1

    def test_get_events_by_ids(self, temp_db):
        events = [_event(ts=f"2026-12-13T08:0{i}:00") for i in range(3)]
        temp_db.insert_events(events, "s")
        got = temp_db.get_events_by_ids([events[2]["_db_id"], events[0]["_db_id"]], "s")
        assert [g["id"] for g in got] == [events[0]["_db_id"], events[2]["_db_id"]]  # sorted by ts

    def test_filters_and_search(self, temp_db):
        temp_db.insert_events([
            _event(event_type="login_failed", username="alice"),
            _event(event_type="login_success", username="bob", ts="2026-12-13T09:00:00"),
        ], "s")
        assert len(temp_db.get_events("s", event_type="login_success")) == 1
        assert len(temp_db.get_events("s", search="alice")) == 1
        assert temp_db.event_type_counts("s") == {"login_failed": 1, "login_success": 1}


class TestAlerts:
    def test_metadata_roundtrip(self, temp_db):
        temp_db.insert_alert(_alert(), "s")
        got = temp_db.get_alerts("s")[0]
        assert got["rule_id"] == "SA-0001"
        assert got["confidence"] == "high"
        assert got["evidence"] == ["e1"]
        assert got["investigation_steps"] == ["s1"]
        assert got["mitre"][0]["technique_id"] == "T1110"
        assert got["event_db_ids"] == [1]
        assert got["first_seen"] == "t1"

    def test_get_alert_by_id(self, temp_db):
        aid = temp_db.insert_alert(_alert(), "s")
        assert temp_db.get_alert(aid, "s")["rule_name"] == "Test"
        assert temp_db.get_alert(aid, "other") is None


class TestIncidents:
    def test_create_writes_audit(self, temp_db):
        inc_id = temp_db.create_incident({"title": "T", "severity": "high"}, "s", actor="alice")
        audit = temp_db.get_audit(inc_id)
        assert audit[0]["action"] == "created"
        assert audit[0]["actor"] == "alice"

    def test_invalid_status_rejected(self, temp_db):
        with pytest.raises(ValueError):
            temp_db.create_incident({"title": "T", "severity": "high", "status": "banana"}, "s")

    def test_invalid_severity_rejected(self, temp_db):
        with pytest.raises(ValueError):
            temp_db.create_incident({"title": "T", "severity": "spicy"}, "s")

    def test_empty_title_rejected(self, temp_db):
        with pytest.raises(ValueError):
            temp_db.create_incident({"title": "  ", "severity": "high"}, "s")

    def test_update_validates_and_audits(self, temp_db):
        inc_id = temp_db.create_incident({"title": "T", "severity": "high"}, "s")
        assert temp_db.update_incident(inc_id, {"status": "contained"}, "s", actor="bob")
        with pytest.raises(ValueError):
            temp_db.update_incident(inc_id, {"status": "banana"}, "s")
        audit = temp_db.get_audit(inc_id)
        assert any(a["action"] == "updated" and a["actor"] == "bob" for a in audit)

    def test_update_missing_incident_returns_false(self, temp_db):
        assert not temp_db.update_incident(999, {"status": "closed"}, "s")

    def test_notes(self, temp_db):
        inc_id = temp_db.create_incident({"title": "T", "severity": "low"}, "s")
        temp_db.add_note(inc_id, "Checked with user — benign.", author="alice", session_id="s")
        notes = temp_db.get_notes(inc_id)
        assert len(notes) == 1 and notes[0]["author"] == "alice"
        assert any(a["action"] == "note_added" for a in temp_db.get_audit(inc_id))

    def test_empty_note_rejected(self, temp_db):
        inc_id = temp_db.create_incident({"title": "T", "severity": "low"}, "s")
        with pytest.raises(ValueError):
            temp_db.add_note(inc_id, "   ", session_id="s")

    def test_link_alerts_merges(self, temp_db):
        inc_id = temp_db.create_incident({"title": "T", "severity": "low", "alert_ids": [1]}, "s")
        temp_db.link_alerts_to_incident(inc_id, [2, 1], "s")
        assert temp_db.get_incident(inc_id, "s")["alert_ids"] == [1, 2]


class TestWorkspace:
    def test_session_persists_across_instances(self, tmp_path):
        path = tmp_path / "w.db"
        db1 = SentinelDB(path)
        assert db1.get_workspace_session() == "default"
        db1.set_workspace_session("case-42")
        db2 = SentinelDB(path)
        assert db2.get_workspace_session() == "case-42"


class TestRetention:
    def test_purge_old_events_and_alerts(self, temp_db):
        temp_db.insert_events([_event()], "s")
        temp_db.insert_alert(_alert(), "s")
        with sqlite3.connect(temp_db.db_path) as conn:
            conn.execute("UPDATE events SET imported_at = datetime('now', '-60 days')")
            conn.execute("UPDATE alerts SET created_at = datetime('now', '-60 days')")
        deleted = temp_db.purge_old_data(30, "s")
        assert deleted["events"] == 1 and deleted["alerts"] == 1
        assert temp_db.count_events("s") == 0

    def test_recent_data_kept(self, temp_db):
        temp_db.insert_events([_event()], "s")
        deleted = temp_db.purge_old_data(30, "s")
        assert deleted["events"] == 0
        assert temp_db.count_events("s") == 1

    def test_only_closed_old_incidents_purged(self, temp_db):
        old_closed = temp_db.create_incident({"title": "old closed", "severity": "low", "status": "closed"}, "s")
        old_open = temp_db.create_incident({"title": "old open", "severity": "low", "status": "open"}, "s")
        with sqlite3.connect(temp_db.db_path) as conn:
            conn.execute("UPDATE incidents SET updated_at = datetime('now', '-60 days')")
        deleted = temp_db.purge_old_data(30, "s")
        assert deleted["incidents"] == 1
        remaining = {i["id"] for i in temp_db.get_incidents("s")}
        assert old_open in remaining and old_closed not in remaining

    def test_invalid_retention_rejected(self, temp_db):
        with pytest.raises(ValueError):
            temp_db.purge_old_data(0)
