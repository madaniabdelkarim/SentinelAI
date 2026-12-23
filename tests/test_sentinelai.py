"""
SentinelAI — Test Suite
Tests for log parser, detection rules, database, and report generator.
"""

import json
import os
import sys
import tempfile

import pytest

# Add project root to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.analysis.log_parser import _normalize_event, parse_csv_logs, parse_json_logs, parse_log_file
from src.analysis.report_generator import (
    export_alerts_csv,
    export_events_csv,
    generate_incident_report_md,
)
from src.database.models import SentinelDB
from src.detection.rules import (
    detect_brute_force,
    detect_privilege_escalation,
    detect_suspicious_outbound,
    detect_suspicious_powershell,
    detect_unusual_auth,
    run_all_rules,
)

# ─── Fixtures ────────────────────────────────────────────────────────────────

@pytest.fixture
def sample_events():
    """Standard set of security events for testing."""
    return [
        {"timestamp": "2026-12-13T08:15:23", "source_ip": "192.168.1.105", "destination_ip": "10.0.0.50",
         "username": "jsmith", "event_type": "login_failed", "severity": "medium",
         "description": "Failed login attempt"},
        {"timestamp": "2026-12-13T08:15:45", "source_ip": "192.168.1.105", "destination_ip": "10.0.0.50",
         "username": "jsmith", "event_type": "login_failed", "severity": "medium",
         "description": "Failed login attempt"},
        {"timestamp": "2026-12-13T08:16:02", "source_ip": "192.168.1.105", "destination_ip": "10.0.0.50",
         "username": "jsmith", "event_type": "login_failed", "severity": "medium",
         "description": "Failed login attempt"},
        {"timestamp": "2026-12-13T08:16:18", "source_ip": "192.168.1.105", "destination_ip": "10.0.0.50",
         "username": "jsmith", "event_type": "login_failed", "severity": "medium",
         "description": "Failed login attempt"},
        {"timestamp": "2026-12-13T08:16:35", "source_ip": "192.168.1.105", "destination_ip": "10.0.0.50",
         "username": "jsmith", "event_type": "login_failed", "severity": "medium",
         "description": "Failed login attempt"},
        {"timestamp": "2026-12-13T08:17:00", "source_ip": "192.168.1.105", "destination_ip": "10.0.0.50",
         "username": "jsmith", "event_type": "login_success", "severity": "high",
         "description": "Successful login after failures"},
    ]


@pytest.fixture
def powershell_events():
    """Events containing suspicious PowerShell activity."""
    return [
        {"timestamp": "2026-12-13T09:22:15", "source_ip": "10.0.0.25", "destination_ip": "10.0.0.1",
         "username": "svc_backup", "event_type": "powershell_exec", "severity": "critical",
         "description": "PowerShell -EncodedCommand SQBFAFgA -bypass -hidden"},
    ]


@pytest.fixture
def outbound_events():
    """Events with suspicious outbound connections."""
    events = []
    for i in range(25):
        events.append({
            "timestamp": f"2026-12-13T11:{30+i//60:02d}:{i%60:02d}",
            "source_ip": "10.0.0.42",
            "destination_ip": f"198.51.100.{25+i}",
            "username": "",
            "event_type": "outbound_connection",
            "severity": "medium",
            "description": "Outbound connection",
            "raw_data": {"destination_port": 443},
        })
    # Add one to a known C2 port
    events.append({
        "timestamp": "2026-12-13T12:00:00",
        "source_ip": "10.0.0.25",
        "destination_ip": "203.0.113.50",
        "username": "",
        "event_type": "outbound_connection",
        "severity": "critical",
        "description": "Connection to C2",
        "raw_data": {"destination_port": 4444},
    })
    return events


@pytest.fixture
def temp_db():
    """Temporary database for testing."""
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
        db_path = f.name
    db = SentinelDB(db_path)
    yield db
    os.unlink(db_path)


# ─── Log Parser Tests ────────────────────────────────────────────────────────

class TestLogParser:
    def test_parse_valid_json(self):
        data = json.dumps([
            {"timestamp": "2026-12-13T08:00:00", "event_type": "login_success", "source_ip": "10.0.0.1"},
            {"timestamp": "2026-12-13T08:01:00", "event_type": "login_failed", "source_ip": "10.0.0.2"},
        ])
        events, errors = parse_json_logs(data)
        assert len(events) == 2
        assert len(errors) == 0
        assert events[0]["event_type"] == "login_success"

    def test_parse_invalid_json(self):
        events, errors = parse_json_logs("not valid json{{{")
        assert len(events) == 0
        assert len(errors) > 0

    def test_parse_csv(self):
        csv_data = "timestamp,event_type,source_ip\n2026-12-13T08:00:00,login_success,10.0.0.1\n"
        events, errors = parse_csv_logs(csv_data)
        assert len(events) == 1
        assert events[0]["source_ip"] == "10.0.0.1"

    def test_parse_empty_csv(self):
        events, errors = parse_csv_logs("")
        assert len(events) == 0

    def test_normalize_event_field_mapping(self):
        raw = {"time": "2026-12-13T08:00:00", "event": "login_failed", "src_ip": "1.2.3.4", "user": "admin"}
        event = _normalize_event(raw)
        assert event["timestamp"] == "2026-12-13T08:00:00"
        assert event["event_type"] == "login_failed"
        assert event["source_ip"] == "1.2.3.4"
        assert event["username"] == "admin"

    def test_normalize_severity(self):
        raw = {"timestamp": "2026-12-13T08:00:00", "event_type": "test", "severity": "WARNING"}
        event = _normalize_event(raw)
        assert event["severity"] == "medium"

    def test_parse_log_file_json(self):
        data = json.dumps([{"timestamp": "2026-12-13T08:00:00", "event_type": "login_success"}])
        events, errors = parse_log_file("test.json", data)
        assert len(events) == 1

    def test_parse_log_file_csv(self):
        data = "timestamp,event_type\n2026-12-13T08:00:00,login_success\n"
        events, errors = parse_log_file("test.csv", data)
        assert len(events) == 1

    def test_missing_timestamp_rejected(self):
        data = json.dumps([{"event_type": "login_success"}])
        events, errors = parse_json_logs(data)
        assert len(events) == 0
        assert len(errors) > 0

    def test_missing_event_type_rejected(self):
        data = json.dumps([{"timestamp": "2026-12-13T08:00:00"}])
        events, errors = parse_json_logs(data)
        assert len(events) == 0


# ─── Detection Rules Tests ───────────────────────────────────────────────────

class TestDetectionRules:
    def test_brute_force_detected(self, sample_events):
        alerts = detect_brute_force(sample_events, threshold=5)
        assert len(alerts) >= 1
        assert alerts[0]["rule_name"] == "Brute-Force Login Detection"
        assert alerts[0]["severity"] in ("medium", "high", "critical")
        assert alerts[0]["risk_score"] > 0
        assert len(alerts[0]["evidence"]) > 0
        assert len(alerts[0]["investigation_steps"]) > 0

    def test_brute_force_below_threshold(self):
        events = [
            {"timestamp": "2026-12-13T08:00:00", "source_ip": "1.2.3.4", "event_type": "login_failed", "severity": "low"},
            {"timestamp": "2026-12-13T08:01:00", "source_ip": "1.2.3.4", "event_type": "login_failed", "severity": "low"},
        ]
        alerts = detect_brute_force(events, threshold=5)
        assert len(alerts) == 0

    def test_suspicious_powershell_detected(self, powershell_events):
        alerts = detect_suspicious_powershell(powershell_events)
        assert len(alerts) >= 1
        assert "PowerShell" in alerts[0]["rule_name"]
        # v2 calibrates severity: weak indicators alone are medium confidence/severity;
        # decoded high-risk content escalates (covered in test_detection_v2.py).
        assert alerts[0]["severity"] in ("medium", "high", "critical")

    def test_no_powershell_alerts_for_clean_events(self, sample_events):
        alerts = detect_suspicious_powershell(sample_events)
        assert len(alerts) == 0

    def test_unusual_auth_success_after_failures(self, sample_events):
        alerts = detect_unusual_auth(sample_events)
        # Should detect success after failures
        rule_names = [a["rule_name"] for a in alerts]
        assert any("Success After Failures" in name for name in rule_names)

    def test_suspicious_outbound_nonstandard_port(self, outbound_events):
        # v2: renamed from "Known C2 Port" — a port alone is not proof of C2.
        alerts = detect_suspicious_outbound(outbound_events)
        port_alerts = [a for a in alerts if "Non-Standard Port" in a["rule_name"]]
        assert len(port_alerts) >= 1
        assert port_alerts[0]["severity"] == "high"
        assert port_alerts[0]["confidence"] == "medium"

    def test_suspicious_outbound_high_volume(self, outbound_events):
        alerts = detect_suspicious_outbound(outbound_events)
        volume_alerts = [a for a in alerts if "High Connection Volume" in a["rule_name"]]
        assert len(volume_alerts) >= 1

    def test_privilege_escalation_detected(self):
        events = [
            {"timestamp": "2026-12-13T10:00:00", "source_ip": "10.0.0.88", "username": "temp",
             "event_type": "privilege_escalation", "severity": "critical",
             "description": "Attempted escalation to Domain Admin"},
        ]
        alerts = detect_privilege_escalation(events)
        assert len(alerts) >= 1
        assert alerts[0]["severity"] == "critical"
        assert alerts[0]["risk_score"] >= 90

    def test_run_all_rules(self, sample_events):
        alerts = run_all_rules(sample_events)
        assert isinstance(alerts, list)
        # Should be sorted by risk_score descending
        if len(alerts) > 1:
            for i in range(len(alerts) - 1):
                assert alerts[i]["risk_score"] >= alerts[i + 1]["risk_score"]

    def test_run_all_rules_empty_events(self):
        alerts = run_all_rules([])
        assert isinstance(alerts, list)

    def test_alert_structure(self, sample_events):
        alerts = run_all_rules(sample_events)
        for alert in alerts:
            assert "rule_name" in alert
            assert "severity" in alert
            assert "risk_score" in alert
            assert "evidence" in alert
            assert "description" in alert
            assert "event_ids" in alert
            assert "investigation_steps" in alert
            assert isinstance(alert["evidence"], list)
            assert isinstance(alert["investigation_steps"], list)
            assert 0 <= alert["risk_score"] <= 100


# ─── Database Tests ──────────────────────────────────────────────────────────

class TestDatabase:
    def test_create_db(self, temp_db):
        assert os.path.exists(temp_db.db_path)

    def test_insert_and_get_events(self, temp_db):
        events = [
            {"timestamp": "2026-12-13T08:00:00", "event_type": "login_success", "source_ip": "10.0.0.1"},
        ]
        count = temp_db.insert_events(events, "test_session")
        assert count == 1
        retrieved = temp_db.get_events("test_session")
        assert len(retrieved) == 1
        assert retrieved[0]["event_type"] == "login_success"

    def test_insert_and_get_alerts(self, temp_db):
        alert = {
            "rule_name": "Test Rule",
            "severity": "high",
            "risk_score": 75.0,
            "evidence": ["test evidence"],
            "description": "Test alert",
            "event_ids": [0],
        }
        alert_id = temp_db.insert_alert(alert, "test_session")
        assert alert_id > 0
        alerts = temp_db.get_alerts("test_session")
        assert len(alerts) == 1
        assert alerts[0]["rule_name"] == "Test Rule"

    def test_create_and_get_incidents(self, temp_db):
        incident = {
            "title": "Test Incident",
            "severity": "critical",
            "status": "open",
            "description": "Test description",
        }
        inc_id = temp_db.create_incident(incident, "test_session")
        assert inc_id > 0
        incidents = temp_db.get_incidents("test_session")
        assert len(incidents) == 1
        assert incidents[0]["title"] == "Test Incident"

    def test_update_incident(self, temp_db):
        incident = {"title": "Test", "severity": "high", "status": "open"}
        inc_id = temp_db.create_incident(incident, "test_session")
        temp_db.update_incident(inc_id, {"status": "closed"}, "test_session")
        incidents = temp_db.get_incidents("test_session")
        assert incidents[0]["status"] == "closed"

    def test_count_events(self, temp_db):
        events = [
            {"timestamp": "2026-12-13T08:00:00", "event_type": "login_success"},
            {"timestamp": "2026-12-13T08:01:00", "event_type": "login_failed"},
        ]
        temp_db.insert_events(events, "test_session")
        assert temp_db.count_events("test_session") == 2

    def test_count_alerts(self, temp_db):
        alert = {"rule_name": "Test", "severity": "high", "risk_score": 50.0}
        temp_db.insert_alert(alert, "test_session")
        assert temp_db.count_alerts("test_session") == 1

    def test_clear_session(self, temp_db):
        events = [{"timestamp": "2026-12-13T08:00:00", "event_type": "test"}]
        temp_db.insert_events(events, "test_session")
        temp_db.insert_alert({"rule_name": "Test", "severity": "low", "risk_score": 10}, "test_session")
        temp_db.clear_session("test_session")
        assert temp_db.count_events("test_session") == 0
        assert temp_db.count_alerts("test_session") == 0

    def test_session_isolation(self, temp_db):
        events = [{"timestamp": "2026-12-13T08:00:00", "event_type": "test"}]
        temp_db.insert_events(events, "session_a")
        temp_db.insert_events(events, "session_b")
        assert temp_db.count_events("session_a") == 1
        assert temp_db.count_events("session_b") == 1


# ─── Report Generator Tests ─────────────────────────────────────────────────

class TestReportGenerator:
    def test_generate_incident_report(self):
        incident = {"title": "Test Incident", "severity": "high", "status": "open", "description": "Test"}
        alerts = [{"rule_name": "Test Rule", "severity": "high", "risk_score": 75,
                    "description": "Test alert", "evidence": ["ev1"], "investigation_steps": ["step1"]}]
        events = [{"timestamp": "2026-12-13T08:00:00", "event_type": "login_failed",
                   "source_ip": "10.0.0.1", "username": "test", "severity": "medium"}]
        report = generate_incident_report_md(incident, alerts, events)
        assert "Test Incident" in report
        assert "Test Rule" in report
        assert "login_failed" in report

    def test_export_alerts_csv(self):
        alerts = [{"rule_name": "Test", "severity": "high", "risk_score": 75,
                   "description": "Test", "evidence": ["ev1"], "investigation_steps": ["step1"]}]
        csv_data = export_alerts_csv(alerts)
        assert "Test" in csv_data
        assert "high" in csv_data
        lines = csv_data.strip().split("\n")
        assert len(lines) == 2  # header + 1 data row

    def test_export_events_csv(self):
        events = [{"timestamp": "2026-12-13T08:00:00", "source_ip": "10.0.0.1",
                   "destination_ip": "10.0.0.2", "username": "test",
                   "event_type": "login_success", "severity": "info", "description": "Test"}]
        csv_data = export_events_csv(events)
        assert "10.0.0.1" in csv_data
        assert "login_success" in csv_data

    def test_empty_alerts_csv(self):
        csv_data = export_alerts_csv([])
        lines = csv_data.strip().split("\n")
        assert len(lines) == 1  # header only

    def test_report_with_ai_analysis(self):
        incident = {"title": "AI Test", "severity": "critical", "status": "investigating", "description": "AI test"}
        report = generate_incident_report_md(incident, [], [], ai_analysis="## AI says something")
        assert "AI says something" in report


# ─── Integration Tests ───────────────────────────────────────────────────────

class TestIntegration:
    def test_full_pipeline(self, temp_db):
        """Test the full pipeline: parse -> detect -> store -> report."""
        # Parse
        json_data = json.dumps([
            {"timestamp": "2026-12-13T08:00:00", "source_ip": "1.2.3.4", "event_type": "login_failed", "severity": "medium"},
            {"timestamp": "2026-12-13T08:00:10", "source_ip": "1.2.3.4", "event_type": "login_failed", "severity": "medium"},
            {"timestamp": "2026-12-13T08:00:20", "source_ip": "1.2.3.4", "event_type": "login_failed", "severity": "medium"},
            {"timestamp": "2026-12-13T08:00:30", "source_ip": "1.2.3.4", "event_type": "login_failed", "severity": "medium"},
            {"timestamp": "2026-12-13T08:00:40", "source_ip": "1.2.3.4", "event_type": "login_failed", "severity": "medium"},
        ])
        events, errors = parse_json_logs(json_data)
        assert len(events) == 5

        # Store
        temp_db.insert_events(events, "integration_test")
        assert temp_db.count_events("integration_test") == 5

        # Detect
        alerts = run_all_rules(events)
        # May or may not trigger brute force (threshold=5, we have exactly 5)
        for alert in alerts:
            temp_db.insert_alert(alert, "integration_test")

        # Report
        report = generate_incident_report_md(
            {"title": "Integration Test", "severity": "high", "status": "open", "description": "Test"},
            alerts, events,
        )
        assert "Integration Test" in report

    def test_sample_data_loads(self):
        """Test that the included sample data files parse correctly."""
        sample_dir = os.path.join(os.path.dirname(__file__), "..", "data", "sample_logs")
        if not os.path.exists(sample_dir):
            pytest.skip("Sample data directory not found")

        for fname in os.listdir(sample_dir):
            if fname.endswith((".json", ".csv")):
                fpath = os.path.join(sample_dir, fname)
                with open(fpath, encoding="utf-8") as f:
                    content = f.read()
                events, errors = parse_log_file(fname, content)
                assert len(events) > 0, f"No events parsed from {fname}"
