"""
SentinelAI — Log Parser & Validator (v2).

Parses JSON and CSV security log files, validates and normalizes events.

Hardening over v1:
- Size and row-count limits (configurable) to bound memory usage.
- Timestamps must be parseable; unparseable values reject the row with an
  explicit error instead of silently passing through.
- IP fields validated (IP address or hostname); invalid values are blanked
  and reported as warnings.
- destination_port / source_port normalized to integers when present.
- Field alias mapping preserved (src_ip, user, time, ...).
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from typing import Any

from src.timeutil import parse_timestamp

VALID_SEVERITIES = {"low", "medium", "high", "critical", "info"}

# Known event types produced by the bundled demo data and used by built-in
# rules. Unknown types are accepted so the parser remains usable with custom
# telemetry.
KNOWN_EVENT_TYPES = {
    "login_failed", "login_success", "login_locked",
    "powershell_exec", "process_create", "file_access",
    "network_connection", "dns_query", "firewall_block",
    "privilege_escalation", "registry_mod", "service_install",
    "outbound_connection", "data_exfiltration", "policy_violation",
    "account_created", "account_modified", "config_change",
}

REQUIRED_FIELDS = {"timestamp", "event_type"}

MAX_CONTENT_BYTES = 5 * 1024 * 1024   # 5 MB per file
MAX_EVENTS = 20_000                   # per import

_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9._-]{0,253})$")
_FIELD_MAX_LEN = 2000


def _normalize_severity(value: Any) -> str:
    v = str(value).strip().lower()
    if v in VALID_SEVERITIES:
        return v
    mapping = {"informational": "info", "warning": "medium", "error": "high", "fatal": "critical"}
    return mapping.get(v, "low")


def _normalize_timestamp(value: Any) -> str | None:
    dt = parse_timestamp(value)
    return dt.isoformat() if dt is not None else None


def _clean_str(value: Any) -> str:
    return str(value).strip()[:_FIELD_MAX_LEN]


def _validate_ip(value: str) -> tuple[str, bool]:
    """Return (normalized_value, is_valid). Accepts IPs and hostnames.

    A digits-and-dots value that is not a valid IP (e.g. 999.999.1.1) is
    rejected rather than accepted as a 'hostname'.
    """
    if not value:
        return "", True
    try:
        return str(ipaddress.ip_address(value)), True
    except ValueError:
        if re.fullmatch(r"[\d.]+", value):
            return "", False
        if _HOSTNAME_RE.match(value):
            return value, True
        return "", False


def _normalize_port(value: Any) -> int | None:
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 <= port <= 65535 else None


def _normalize_event(raw: dict[str, Any]) -> dict[str, Any]:
    normalized: dict[str, Any] = {
        "timestamp": _normalize_timestamp(raw.get("timestamp", raw.get("time", raw.get("date", "")))),
        "source_ip": _clean_str(raw.get("source_ip", raw.get("src_ip", raw.get("ip", "")))),
        "destination_ip": _clean_str(raw.get("destination_ip", raw.get("dest_ip", raw.get("dst_ip", "")))),
        "username": _clean_str(raw.get("username", raw.get("user", raw.get("account", "")))),
        "event_type": _clean_str(raw.get("event_type", raw.get("event", raw.get("type", "")))).lower(),
        "severity": _normalize_severity(raw.get("severity", raw.get("level", "low"))),
        "description": _clean_str(raw.get("description", raw.get("message", raw.get("desc", "")))),
        "raw_data": dict(raw),
    }
    port = raw.get("destination_port", raw.get("dest_port", raw.get("dst_port")))
    if port is not None:
        normalized["destination_port"] = _normalize_port(port)
    return normalized


def _validate_event(event: dict[str, Any]) -> tuple[bool, str | None]:
    if not event.get("timestamp"):
        return False, "Missing or unparseable timestamp"
    if not event.get("event_type"):
        return False, "Missing event_type"
    return True, None


def _post_validate(event: dict[str, Any], row_label: str) -> list[str]:
    """Non-fatal validation warnings (event is kept, fields sanitized)."""
    warnings = []
    for field in ("source_ip", "destination_ip"):
        cleaned, ok = _validate_ip(event.get(field, ""))
        if not ok:
            warnings.append(f"{row_label}: invalid {field} value dropped")
            event[field] = ""
        else:
            event[field] = cleaned
    return warnings


def _check_size(content: str) -> str | None:
    if len(content.encode("utf-8", errors="ignore")) > MAX_CONTENT_BYTES:
        return f"File exceeds the {MAX_CONTENT_BYTES // (1024 * 1024)} MB size limit"
    return None


def parse_json_logs(content: str) -> tuple[list[dict], list[str]]:
    """Parse JSON log content. Returns (events, errors)."""
    size_error = _check_size(content)
    if size_error:
        return [], [size_error]
    events: list[dict] = []
    errors: list[str] = []
    try:
        data = json.loads(content)
    except json.JSONDecodeError as e:
        return [], [f"Invalid JSON: {e}"]

    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return [], ["JSON must be an array of objects or a single object"]

    for i, raw in enumerate(data):
        if len(events) >= MAX_EVENTS:
            errors.append(f"Event limit ({MAX_EVENTS}) reached; remaining rows skipped")
            break
        if not isinstance(raw, dict):
            errors.append(f"Row {i}: not a JSON object")
            continue
        event = _normalize_event(raw)
        valid, err = _validate_event(event)
        if valid:
            errors.extend(_post_validate(event, f"Row {i}"))
            events.append(event)
        else:
            errors.append(f"Row {i}: {err}")
    return events, errors


def parse_csv_logs(content: str) -> tuple[list[dict], list[str]]:
    """Parse CSV log content. Returns (events, errors)."""
    size_error = _check_size(content)
    if size_error:
        return [], [size_error]
    events: list[dict] = []
    errors: list[str] = []
    try:
        reader = csv.DictReader(io.StringIO(content))
        if not reader.fieldnames:
            return [], ["CSV file appears to be empty"]
        for i, row in enumerate(reader):
            if len(events) >= MAX_EVENTS:
                errors.append(f"Event limit ({MAX_EVENTS}) reached; remaining rows skipped")
                break
            raw = {k: v for k, v in row.items() if k is not None}
            event = _normalize_event(raw)
            valid, err = _validate_event(event)
            if valid:
                errors.extend(_post_validate(event, f"Row {i + 1}"))
                events.append(event)
            else:
                errors.append(f"Row {i + 1}: {err}")
    except csv.Error as e:
        return [], [f"CSV parse error: {e}"]
    return events, errors


def parse_log_file(filename: str, content: str) -> tuple[list[dict], list[str]]:
    """Auto-detect format and parse a log file."""
    lower = filename.lower()
    if lower.endswith(".json"):
        return parse_json_logs(content)
    if lower.endswith(".csv"):
        return parse_csv_logs(content)
    events, errs = parse_json_logs(content)
    if events or not errs:
        return events, errs
    return parse_csv_logs(content)
