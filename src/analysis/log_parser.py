"""
SentinelAI — Log Parser & Validator
Parses JSON and CSV security log files, validates and normalizes events.
"""

import csv
import json
import io
from datetime import datetime
from typing import List, Dict, Any, Tuple, Optional

VALID_SEVERITIES = {"low", "medium", "high", "critical", "info"}
VALID_EVENT_TYPES = {
    "login_failed", "login_success", "login_locked",
    "powershell_exec", "process_create", "file_access",
    "network_connection", "dns_query", "firewall_block",
    "privilege_escalation", "registry_mod", "service_install",
    "outbound_connection", "data_exfiltration", "policy_violation",
    "account_created", "account_modified", "config_change",
}

REQUIRED_FIELDS = {"timestamp", "event_type"}


def _normalize_severity(value: str) -> str:
    v = str(value).strip().lower()
    if v in VALID_SEVERITIES:
        return v
    mapping = {"informational": "info", "warning": "medium", "error": "high", "fatal": "critical"}
    return mapping.get(v, "low")


def _normalize_timestamp(value: str) -> str:
    formats = [
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%d/%m/%Y %H:%M:%S",
        "%m/%d/%Y %H:%M:%S",
    ]
    s = str(value).strip()
    for fmt in formats:
        try:
            return datetime.strptime(s, fmt).isoformat()
        except ValueError:
            continue
    return s


def _normalize_event(raw: Dict[str, Any]) -> Dict[str, Any]:
    normalized = {
        "timestamp": _normalize_timestamp(raw.get("timestamp", raw.get("time", raw.get("date", "")))),
        "source_ip": str(raw.get("source_ip", raw.get("src_ip", raw.get("ip", "")))).strip(),
        "destination_ip": str(raw.get("destination_ip", raw.get("dest_ip", raw.get("dst_ip", "")))).strip(),
        "username": str(raw.get("username", raw.get("user", raw.get("account", "")))).strip(),
        "event_type": str(raw.get("event_type", raw.get("event", raw.get("type", "")))).strip().lower(),
        "severity": _normalize_severity(raw.get("severity", raw.get("level", "low"))),
        "description": str(raw.get("description", raw.get("message", raw.get("desc", "")))).strip(),
        "raw_data": {k: v for k, v in raw.items()},
    }
    return normalized


def _validate_event(event: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    if not event.get("timestamp"):
        return False, "Missing timestamp"
    if not event.get("event_type"):
        return False, "Missing event_type"
    return True, None


def parse_json_logs(content: str) -> Tuple[List[Dict], List[str]]:
    """Parse JSON log content. Returns (events, errors)."""
    events = []
    errors = []
    try:
        data = json.loads(content)
    except json.JSONDecodeError as e:
        return [], [f"Invalid JSON: {e}"]

    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return [], ["JSON must be an array of objects or a single object"]

    for i, raw in enumerate(data):
        if not isinstance(raw, dict):
            errors.append(f"Row {i}: not a JSON object")
            continue
        event = _normalize_event(raw)
        valid, err = _validate_event(event)
        if valid:
            events.append(event)
        else:
            errors.append(f"Row {i}: {err}")
    return events, errors


def parse_csv_logs(content: str) -> Tuple[List[Dict], List[str]]:
    """Parse CSV log content. Returns (events, errors)."""
    events = []
    errors = []
    try:
        reader = csv.DictReader(io.StringIO(content))
        if not reader.fieldnames:
            return [], ["CSV file appears to be empty"]
        for i, row in enumerate(reader):
            raw = {k: v for k, v in row.items() if k is not None}
            event = _normalize_event(raw)
            valid, err = _validate_event(event)
            if valid:
                events.append(event)
            else:
                errors.append(f"Row {i + 1}: {err}")
    except Exception as e:
        return [], [f"CSV parse error: {e}"]
    return events, errors


def parse_log_file(filename: str, content: str) -> Tuple[List[Dict], List[str]]:
    """Auto-detect format and parse a log file."""
    lower = filename.lower()
    if lower.endswith(".json"):
        return parse_json_logs(content)
    elif lower.endswith(".csv"):
        return parse_csv_logs(content)
    else:
        # Try JSON first, then CSV
        events, errs = parse_json_logs(content)
        if events or not errs:
            return events, errs
        return parse_csv_logs(content)
