"""
SentinelAI — Detection Engine (v2).

Explainable, configurable Python detection rules. Each rule is a pure
function over a list of normalized events and returns alert dicts. Rules
never invent evidence: every alert references the actual supporting events
(with timestamps and source identifiers) and states a confidence level.

Design principles
-----------------
- Configurable thresholds and time windows (see src/config.py).
- Word-boundary matching (no substring false positives like "bypass" in "bypass the cache").
- Base64 -EncodedCommand decoding for PowerShell, treated as untrusted text.
- Honest wording: a pattern is *consistent with* a technique, not proof.
- Rule failures are logged, never emitted as fake alerts.
- Every alert is annotated with MITRE ATT&CK techniques (verified IDs).

Alert schema (keys)
-------------------
rule_id, rule_name, severity, risk_score, confidence, description,
evidence (list[str]), event_ids (list[int] indices into the analyzed list),
event_db_ids (list[int] persistent DB ids when available),
investigation_steps (list[str]), mitre (list[dict]),
first_seen, last_seen, source.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import re
from collections import defaultdict
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from src.config import DetectionConfig
from src.detection.mitre import techniques_for_rule
from src.timeutil import comparable, parse_timestamp

logger = logging.getLogger(__name__)

AUTH_FAILURE_TYPES = ("login_failed", "login_locked")
AUTH_TYPES = ("login_failed", "login_locked", "login_success")
OUTBOUND_TYPES = ("outbound_connection", "network_connection")

# Admin / privilege indicators used to flag account changes.
ADMIN_INDICATORS = (
    "domain admin", "domain admins", "enterprise admin", "schema admin",
    "administrators", "administrator", "admin group", "privileged group",
    "sudo", "root", "local admin", "elevat",
)


# ─── Shared helpers ──────────────────────────────────────────────────────────

def _db_id(event: dict[str, Any]) -> int | None:
    value = event.get("_db_id")
    return int(value) if isinstance(value, int) else None


def _parse_events(events: list[dict]) -> list[tuple[int, dict, datetime | None]]:
    """Return (index, event, parsed_datetime_or_None) for each event."""
    return [(i, e, parse_timestamp(e.get("timestamp"))) for i, e in enumerate(events)]


def _densest_window(
    items: list[tuple[datetime, int, dict]], window_minutes: int
) -> list[tuple[datetime, int, dict]]:
    """items: (comparable_dt, index, event) sorted ascending by dt.

    Returns the sublist forming the densest sliding window of the given
    width. Used for time-window threshold analysis.
    """
    if not items:
        return []
    window = timedelta(minutes=window_minutes)
    best: list[tuple[datetime, int, dict]] = []
    left = 0
    for right in range(len(items)):
        while items[right][0] - items[left][0] > window:
            left += 1
        current = items[left : right + 1]
        if len(current) > len(best):
            best = current
    return best


def _seen(items: list[tuple[datetime, int, dict]]) -> tuple[str, str]:
    if not items:
        return "", ""
    return str(items[0][2].get("timestamp", "")), str(items[-1][2].get("timestamp", ""))


def _make_alert(
    *,
    rule_id: str,
    rule_name: str,
    severity: str,
    risk_score: float,
    confidence: str,
    description: str,
    evidence: list[str],
    event_indices: list[int],
    events: list[dict],
    investigation_steps: list[str],
    source: str = "",
    first_seen: str = "",
    last_seen: str = "",
    extra_techniques: list[str] | None = None,
) -> dict[str, Any]:
    db_ids = [
        _db_id(events[i])
        for i in event_indices
        if 0 <= i < len(events) and _db_id(events[i]) is not None
    ]
    return {
        "rule_id": rule_id,
        "rule_name": rule_name,
        "severity": severity,
        "risk_score": float(risk_score),
        "confidence": confidence,
        "description": description,
        "evidence": evidence,
        "event_ids": list(event_indices),
        "event_db_ids": db_ids,
        "investigation_steps": investigation_steps,
        "mitre": techniques_for_rule(rule_id, extra_techniques),
        "first_seen": first_seen,
        "last_seen": last_seen,
        "source": source,
    }


def _raw_str(raw: Any) -> str:
    try:
        return json.dumps(raw, default=str)
    except (TypeError, ValueError):
        return str(raw)


# ─── SA-0001: Brute-Force / repeated failed authentication ───────────────────

def detect_brute_force(
    events: list[dict],
    threshold: int | None = None,
    cfg: DetectionConfig | None = None,
) -> list[dict]:
    """Repeated failed logins from one source IP within a time window.

    Correlates the targeted accounts and reports first/last seen. Severity
    scales with the number of failures in the densest window.
    """
    cfg = cfg or DetectionConfig()
    threshold = threshold if threshold is not None else cfg.brute_force_threshold

    by_ip: dict[str, list[tuple[datetime, int, dict]]] = defaultdict(list)
    unparseable = 0
    for i, e, dt in _parse_events(events):
        if e.get("event_type") in AUTH_FAILURE_TYPES:
            ip = e.get("source_ip") or "unknown"
            if dt is None:
                unparseable += 1
                continue
            by_ip[ip].append((comparable(dt), i, e))

    alerts = []
    for ip, items in by_ip.items():
        items.sort(key=lambda x: x[0])
        window = _densest_window(items, cfg.brute_force_window_minutes)
        count = len(window)
        if count < threshold:
            continue

        accounts: dict[str, int] = defaultdict(int)
        for _, _, e in window:
            accounts[e.get("username") or "unknown"] += 1
        first, last = _seen(window)
        indices = [i for _, i, _ in window]

        if count >= cfg.brute_force_critical_threshold:
            severity, risk, confidence = "critical", 95.0, "high"
        elif count >= cfg.brute_force_high_threshold:
            severity, risk, confidence = "high", 80.0, "high"
        else:
            severity, risk, confidence = "medium", 60.0, "medium"

        top_accounts = sorted(accounts.items(), key=lambda kv: kv[1], reverse=True)
        account_str = ", ".join(f"{u} ({n})" for u, n in top_accounts[:5])
        evidence = [
            f"{count} failed authentication events from {ip} within a "
            f"{cfg.brute_force_window_minutes}-minute window",
            f"Targeted accounts (failures): {account_str}",
            f"First seen: {first}",
            f"Last seen: {last}",
        ]
        if unparseable:
            evidence.append(
                f"Note: {unparseable} failure event(s) had unparseable timestamps "
                f"and were excluded from window analysis"
            )

        alerts.append(_make_alert(
            rule_id="SA-0001",
            rule_name="Brute-Force Login Detection",
            severity=severity, risk_score=risk, confidence=confidence,
            description=(
                f"{count} failed logins from {ip} targeting {len(accounts)} account(s) "
                f"within {cfg.brute_force_window_minutes} minutes. This pattern is consistent "
                f"with brute-force or credential-stuffing (MITRE T1110); it is not proof of compromise."
            ),
            evidence=evidence, event_indices=indices, events=events,
            source=ip, first_seen=first, last_seen=last,
            investigation_steps=[
                f"Confirm whether {ip} is a known/authorized source (NAT, VPN, scanner)",
                f"Check whether any targeted account ({', '.join(u for u, _ in top_accounts[:3])}) later authenticated successfully",
                "Review MFA enforcement and lockout policy for the targeted accounts",
                "If unauthorized and corroborated, consider rate-limiting or blocking the source",
            ],
        ))
    return alerts


# ─── SA-0002: Password spraying (many accounts, one IP) ──────────────────────

def detect_password_spraying(events: list[dict], cfg: DetectionConfig | None = None) -> list[dict]:
    """One source IP failing against many distinct accounts (low-and-slow)."""
    cfg = cfg or DetectionConfig()
    by_ip: dict[str, dict[str, list[tuple[datetime, int, dict]]]] = defaultdict(lambda: defaultdict(list))
    for i, e, dt in _parse_events(events):
        if e.get("event_type") in AUTH_FAILURE_TYPES and dt is not None:
            ip = e.get("source_ip") or "unknown"
            user = e.get("username") or "unknown"
            by_ip[ip][user].append((comparable(dt), i, e))

    alerts = []
    for ip, accounts in by_ip.items():
        qualifying = {
            u: items for u, items in accounts.items()
            if len(items) >= cfg.spraying_min_failures_per_account
        }
        if len(qualifying) < cfg.spraying_min_accounts:
            continue
        all_items = sorted([it for items in qualifying.values() for it in items], key=lambda x: x[0])
        first, last = _seen(all_items)
        indices = [i for _, i, _ in all_items]
        alerts.append(_make_alert(
            rule_id="SA-0002",
            rule_name="Password Spraying Pattern",
            severity="high", risk_score=78.0, confidence="medium",
            description=(
                f"{ip} failed authentication against {len(qualifying)} distinct accounts "
                f"(≥{cfg.spraying_min_failures_per_account} failures each). This is consistent with "
                f"password spraying (MITRE T1110.003)."
            ),
            evidence=[
                f"{len(qualifying)} distinct accounts targeted from {ip}",
                f"Accounts: {', '.join(sorted(qualifying)[:8])}",
                f"First seen: {first}", f"Last seen: {last}",
            ],
            event_indices=indices, events=events, source=ip, first_seen=first, last_seen=last,
            investigation_steps=[
                f"Verify whether {ip} is an authorized source",
                "Check for a common password pattern across the targeted accounts",
                "Review whether any targeted account subsequently logged in successfully",
                "Enforce MFA and monitor for follow-on access",
            ],
        ))
    return alerts


# ─── SA-0003: Suspicious PowerShell ──────────────────────────────────────────

# Word-boundary patterns. Short tokens use \b to avoid substring false positives.
_PS_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("encodedcommand", re.compile(r"\bencodedcommand\b|\s-enc(?:odedcommand)?\s", re.I)),
    ("executionpolicy-bypass", re.compile(r"\bexecutionpolicy\s+bypass\b|\bep\s+bypass\b|\s-bypass\b", re.I)),
    ("windowstyle-hidden", re.compile(r"\bwindowstyle\s+hidden\b|\s-w\s+hidden\b|\b-hidden\b", re.I)),
    ("downloadstring", re.compile(r"\bdownloadstring\b", re.I)),
    ("downloadfile", re.compile(r"\bdownloadfile\b", re.I)),
    ("invoke-expression", re.compile(r"\binvoke-expression\b", re.I)),
    ("iex", re.compile(r"\biex\b", re.I)),
    ("net.webclient", re.compile(r"\bnet\.webclient\b", re.I)),
    ("invoke-shellcode", re.compile(r"\binvoke-shellcode\b", re.I)),
    ("mimikatz", re.compile(r"\bmimikatz\b|\binvoke-mimikatz\b", re.I)),
    ("powercat", re.compile(r"\bpowercat\b", re.I)),
    ("get-gpppassword", re.compile(r"\bget-gpppassword\b", re.I)),
    ("invoke-wmimethod", re.compile(r"\binvoke-wmimethod\b", re.I)),
    ("frombase64string", re.compile(r"\bfrombase64string\b", re.I)),
]
_HIGH_RISK_TOKENS = {"invoke-expression", "iex", "invoke-shellcode", "mimikatz", "downloadstring", "downloadfile"}
_encoded_re = re.compile(r"-(?:enc|encodedcommand)\s+([A-Za-z0-9+/=]{16,})", re.I)


def _decode_ps_encoded(text: str) -> str | None:
    """Best-effort decode of a PowerShell -EncodedCommand (UTF-16LE base64).

    Returns decoded text or None. Decoded content is UNTRUSTED and is only
    used as evidence, never executed.
    """
    match = _encoded_re.search(text)
    if not match:
        return None
    token = match.group(1)
    try:
        raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=False)
    except (binascii.Error, ValueError):
        return None
    for encoding in ("utf-16-le", "utf-8"):
        try:
            decoded = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        if decoded and sum(c.isprintable() or c.isspace() for c in decoded) / len(decoded) > 0.8:
            return decoded
    return None


def _ps_keywords(text: str) -> list[str]:
    return [name for name, pattern in _PS_PATTERNS if pattern.search(text)]


def detect_suspicious_powershell(events: list[dict], cfg: DetectionConfig | None = None) -> list[dict]:
    """Encoded commands, download cradles and known attack-tool indicators.

    Uses word-boundary / context-aware regex (avoids substring false positives
    such as 'bypass' in 'bypass the cache') and decodes
    -EncodedCommand payloads for evidence. Keyword presence alone is medium
    confidence; decoded high-risk content raises confidence.
    """
    alerts = []
    for i, e in enumerate(events):
        if e.get("event_type") != "powershell_exec":
            continue
        desc = str(e.get("description", ""))
        raw_text = desc + " " + _raw_str(e.get("raw_data", {}))
        matched = _ps_keywords(raw_text)
        decoded = _decode_ps_encoded(raw_text)
        decoded_matched = _ps_keywords(decoded) if decoded else []
        all_matched = sorted(set(matched) | set(decoded_matched))
        if not all_matched:
            continue

        high_risk = bool(set(all_matched) & _HIGH_RISK_TOKENS)
        if high_risk and decoded:
            severity, risk, confidence = "critical", 90.0, "high"
        elif high_risk:
            severity, risk, confidence = "high", 75.0, "medium"
        else:
            severity, risk, confidence = "medium", 55.0, "medium"

        extra = ["T1027"] if ("encodedcommand" in all_matched or decoded) else []
        if {"downloadstring", "downloadfile", "net.webclient"} & set(all_matched):
            extra.append("T1105")

        evidence = [
            f"PowerShell execution on {e.get('source_ip') or 'localhost'} by {e.get('username') or 'unknown'}",
            f"Timestamp: {e.get('timestamp', 'N/A')}",
            f"Indicators matched: {', '.join(all_matched)}",
            f"Command (truncated): {desc[:200]}",
        ]
        if decoded:
            evidence.append(f"Decoded -EncodedCommand (untrusted, truncated): {decoded[:200]}")

        alerts.append(_make_alert(
            rule_id="SA-0003",
            rule_name="Suspicious PowerShell Activity",
            severity=severity, risk_score=risk, confidence=confidence,
            description=(
                f"PowerShell on {e.get('source_ip') or 'localhost'} matched indicators: "
                f"{', '.join(all_matched)}. This may indicate obfuscation, a download cradle, "
                f"or post-exploitation tooling (MITRE T1059.001). Verify the full command and context."
            ),
            evidence=evidence, event_indices=[i], events=events,
            source=e.get("source_ip") or "localhost",
            first_seen=str(e.get("timestamp", "")), last_seen=str(e.get("timestamp", "")),
            extra_techniques=extra,
            investigation_steps=[
                "Retrieve the full command line and parent process",
                "If Base64-encoded, decode and review the payload (do not execute it)",
                "Check network connections initiated around the execution time",
                "Confirm whether the account is authorized for this activity",
                "Scan the endpoint for related indicators of compromise",
            ],
        ))
    return alerts


# ─── SA-0004/0005/0006: Authentication anomalies ─────────────────────────────

def detect_unusual_auth(events: list[dict], cfg: DetectionConfig | None = None) -> list[dict]:
    """Success-after-failures, multiple source IPs per account, off-hours logins."""
    cfg = cfg or DetectionConfig()
    alerts = []

    by_user: dict[str, list[tuple[datetime, int, dict]]] = defaultdict(list)
    for i, e, dt in _parse_events(events):
        if e.get("event_type") in AUTH_TYPES and dt is not None:
            by_user[e.get("username") or "unknown"].append((comparable(dt), i, e))

    for user, items in by_user.items():
        items.sort(key=lambda x: x[0])

        # SA-0004: success after a streak of failures within the auth window.
        streak: list[tuple[datetime, int, dict]] = []
        for dt, idx, e in items:
            etype = e.get("event_type")
            if etype in AUTH_FAILURE_TYPES:
                streak.append((dt, idx, e))
            elif etype == "login_success":
                window = timedelta(minutes=cfg.auth_window_minutes)
                recent = [s for s in streak if dt - s[0] <= window]
                if len(recent) >= cfg.auth_failure_streak_threshold:
                    first, last = _seen(recent + [(dt, idx, e)])
                    indices = [s[1] for s in recent] + [idx]
                    alerts.append(_make_alert(
                        rule_id="SA-0004",
                        rule_name="Unusual Auth — Success After Failures",
                        severity="high", risk_score=75.0, confidence="medium",
                        description=(
                            f"Account '{user}' authenticated successfully after {len(recent)} failed "
                            f"attempts within {cfg.auth_window_minutes} minutes. This may indicate a "
                            f"successful password guess or credential stuffing (MITRE T1078/T1110.001)."
                        ),
                        evidence=[
                            f"{len(recent)} failures precede the successful login",
                            f"Successful login from {e.get('source_ip') or 'unknown'}",
                            f"Failure source(s): {', '.join(sorted({s[2].get('source_ip') or 'unknown' for s in recent}))}",
                            f"First failure: {first}", f"Success at: {e.get('timestamp', 'N/A')}",
                        ],
                        event_indices=indices, events=events, source=e.get("source_ip") or user,
                        first_seen=first, last_seen=str(e.get("timestamp", "")),
                        investigation_steps=[
                            f"Confirm with '{user}' that they initiated this login",
                            "Compare the failure source IPs with the successful-login IP",
                            "Review actions performed after the successful login",
                            "If suspicious, force a password reset and revoke sessions",
                        ],
                    ))
                streak = []
            else:
                streak = []

        # SA-0005: one account from many distinct source IPs within a window.
        success_items = [it for it in items if it[2].get("event_type") == "login_success"]
        if len(success_items) >= cfg.multi_ip_threshold:
            ip_window = _densest_window(success_items, cfg.auth_window_minutes)
            ips = {ip for it in ip_window if (ip := it[2].get("source_ip"))}
            if len(ips) >= cfg.multi_ip_threshold:
                first, last = _seen(ip_window)
                alerts.append(_make_alert(
                    rule_id="SA-0005",
                    rule_name="Unusual Auth — Multiple Source IPs",
                    severity="medium", risk_score=55.0, confidence="low",
                    description=(
                        f"Account '{user}' logged in from {len(ips)} distinct IPs within "
                        f"{cfg.auth_window_minutes} minutes. May indicate credential sharing, "
                        f"compromise, or legitimate mobility — verify before concluding."
                    ),
                    evidence=[
                        f"{len(ips)} distinct source IPs: {', '.join(sorted(ips)[:6])}",
                        f"First seen: {first}", f"Last seen: {last}",
                    ],
                    event_indices=[it[1] for it in ip_window], events=events, source=user,
                    first_seen=first, last_seen=last,
                    investigation_steps=[
                        f"Confirm whether '{user}' travels or uses multiple devices/VPNs",
                        "Check geolocation and overlap of the sessions",
                        "Review for impossible-travel patterns",
                    ],
                ))

        # SA-0006: successful logins during configured off-hours.
        if cfg.off_hours_detection_enabled:
            off = [it for it in success_items if _is_off_hours(it[0], cfg)]
            if off:
                first, last = _seen(off)
                alerts.append(_make_alert(
                    rule_id="SA-0006",
                    rule_name="Off-Hours Successful Login",
                    severity="low", risk_score=35.0, confidence="low",
                    description=(
                        f"{len(off)} successful login(s) for '{user}' during configured off-hours "
                        f"({cfg.off_hours_start}:00–{cfg.off_hours_end}:00). Context-dependent; "
                        f"may be legitimate (batch jobs, shift work, timezones)."
                    ),
                    evidence=[
                        f"{len(off)} off-hours successful login(s)",
                        f"Timestamps: {', '.join(str(it[2].get('timestamp', '')) for it in off[:5])}",
                    ],
                    event_indices=[it[1] for it in off], events=events, source=user,
                    first_seen=first, last_seen=last,
                    investigation_steps=[
                        f"Confirm whether '{user}' is expected to work at these hours",
                        "Check the source IP and device against the account baseline",
                    ],
                ))
    return alerts


def _is_off_hours(dt: datetime, cfg: DetectionConfig) -> bool:
    hour = dt.hour
    start, end = cfg.off_hours_start, cfg.off_hours_end
    if start > end:  # wraps midnight, e.g. 22 -> 6
        return hour >= start or hour < end
    return start <= hour < end


# ─── SA-0007/0008: Suspicious outbound activity ──────────────────────────────

def detect_suspicious_outbound(events: list[dict], cfg: DetectionConfig | None = None) -> list[dict]:
    """Connections to commonly abused ports and high-volume outbound bursts.

    Wording is deliberately cautious: a port number or volume alone does not
    establish that a destination is malicious.
    """
    cfg = cfg or DetectionConfig()
    suspicious_ports = set(cfg.suspicious_ports)
    alerts: list[dict] = []

    outbound = [(i, e, dt) for i, e, dt in _parse_events(events) if e.get("event_type") in OUTBOUND_TYPES]
    if not outbound:
        return alerts

    # SA-0007: destination port in the configurable watch list.
    for i, e, _dt in outbound:
        port = _dest_port(e)
        if port is None or port not in suspicious_ports:
            continue
        alerts.append(_make_alert(
            rule_id="SA-0007",
            rule_name="Suspicious Outbound — Non-Standard Port",
            severity="high", risk_score=72.0, confidence="medium",
            description=(
                f"Outbound connection from {e.get('source_ip') or 'unknown'} to "
                f"{e.get('destination_ip') or 'unknown'} on port {port}. This port is commonly "
                f"abused by C2/malware, but the port alone does not prove malicious activity "
                f"(MITRE T1571). Corroborate with process and threat intelligence."
            ),
            evidence=[
                f"Destination port: {port}",
                f"Source: {e.get('source_ip') or 'unknown'}",
                f"Destination: {e.get('destination_ip') or 'unknown'}",
                f"Timestamp: {e.get('timestamp', 'N/A')}",
            ],
            event_indices=[i], events=events, source=e.get("source_ip") or "unknown",
            first_seen=str(e.get("timestamp", "")), last_seen=str(e.get("timestamp", "")),
            investigation_steps=[
                "Identify the process that initiated the connection",
                "Check the destination against threat intelligence (reputation ≠ confirmation)",
                "Capture traffic for forensic review if warranted",
                "If corroborated by other indicators, consider isolating the host",
            ],
        ))

    # SA-0008: high connection volume from one host within a window.
    by_host: dict[str, list[tuple[datetime, int, dict]]] = defaultdict(list)
    for i, e, dt in outbound:
        if dt is not None:
            by_host[e.get("source_ip") or "unknown"].append((comparable(dt), i, e))

    for host, items in by_host.items():
        items.sort(key=lambda x: x[0])
        window = _densest_window(items, cfg.outbound_window_minutes)
        if len(window) < cfg.outbound_volume_threshold:
            continue
        dests = {it[2].get("destination_ip") for it in window if it[2].get("destination_ip")}
        many_dests = len(dests) >= cfg.outbound_many_destinations_threshold
        first, last = _seen(window)
        alerts.append(_make_alert(
            rule_id="SA-0008",
            rule_name="Suspicious Outbound — High Connection Volume",
            severity="high" if many_dests else "medium",
            risk_score=70.0 if many_dests else 50.0,
            confidence="low",
            description=(
                f"Host {host} made {len(window)} outbound connections to {len(dests)} destination(s) "
                f"within {cfg.outbound_window_minutes} minutes. May indicate scanning, beaconing or "
                f"exfiltration — but also legitimate batch/cloud activity. Verify against a baseline."
            ),
            evidence=[
                f"{len(window)} connections in the window",
                f"Unique destinations: {len(dests)}",
                f"Sample destinations: {', '.join(sorted(d for d in dests if d)[:5])}",
                f"First seen: {first}", f"Last seen: {last}",
            ],
            event_indices=[it[1] for it in window], events=events, source=host,
            first_seen=first, last_seen=last,
            investigation_steps=[
                f"Compare {host}'s behavior with its normal baseline",
                "Review destinations against threat intelligence",
                "Check transfer volumes and the responsible process",
            ],
        ))
    return alerts


def _dest_port(event: dict) -> int | None:
    raw = event.get("raw_data", {}) or {}
    for key in ("destination_port", "dest_port", "dst_port", "port"):
        if key in raw:
            try:
                return int(raw[key])
            except (TypeError, ValueError):
                return None
    if "destination_port" in event:
        try:
            return int(event["destination_port"])
        except (TypeError, ValueError):
            return None
    return None


# ─── SA-0009..0012: Privilege escalation & account changes ───────────────────

def detect_privilege_escalation(events: list[dict], cfg: DetectionConfig | None = None) -> list[dict]:
    """Explicit escalation telemetry, service installs, and admin account changes."""
    alerts = []
    for i, e in enumerate(events):
        etype = e.get("event_type", "")
        ts = str(e.get("timestamp", ""))
        src = e.get("source_ip") or "unknown"
        user = e.get("username") or "unknown"
        desc = str(e.get("description", ""))

        if etype == "privilege_escalation":
            alerts.append(_make_alert(
                rule_id="SA-0009",
                rule_name="Privilege Escalation Detected",
                severity="critical", risk_score=95.0, confidence="high",
                description=(
                    f"An explicit privilege-escalation event was recorded for '{user}' on {src}. "
                    f"This requires prompt investigation (MITRE T1068)."
                ),
                evidence=[
                    f"Privilege escalation event on {src}", f"User: {user}",
                    f"Timestamp: {ts}", f"Details: {desc[:200]}",
                ],
                event_indices=[i], events=events, source=src, first_seen=ts, last_seen=ts,
                investigation_steps=[
                    "Identify the privilege level obtained and the mechanism",
                    "Confirm whether the account is authorized for elevated access",
                    "Review actions taken with elevated privileges",
                    "Check for persistence (services, scheduled tasks)",
                ],
            ))
        elif etype == "service_install":
            alerts.append(_make_alert(
                rule_id="SA-0010",
                rule_name="Suspicious Service Installation",
                severity="high", risk_score=70.0, confidence="medium",
                description=(
                    f"A new service was installed by '{user}' on {src}. Services are a common "
                    f"persistence mechanism (MITRE T1543.003), but installs can be legitimate — "
                    f"verify the binary and account."
                ),
                evidence=[
                    f"Service install on {src}", f"User: {user}",
                    f"Timestamp: {ts}", f"Details: {desc[:200]}",
                ],
                event_indices=[i], events=events, source=src, first_seen=ts, last_seen=ts,
                investigation_steps=[
                    "Identify the service binary path and verify its legitimacy",
                    "Check the service account and its permissions",
                    "Hash the binary and compare against known-good/malware datasets",
                ],
            ))
        elif etype in ("account_modified", "account_created"):
            haystack = (desc + " " + _raw_str(e.get("raw_data", {}))).lower()
            if any(ind in haystack for ind in ADMIN_INDICATORS):
                is_create = etype == "account_created"
                alerts.append(_make_alert(
                    rule_id="SA-0012" if is_create else "SA-0011",
                    rule_name="Privileged Account Created" if is_create else "Admin Group / Privilege Change",
                    severity="high", risk_score=76.0, confidence="medium",
                    description=(
                        f"{'Account creation' if is_create else 'Account modification'} involving "
                        f"administrative privileges by '{user}' on {src}. "
                        + ("May indicate persistence (MITRE T1136.001)." if is_create
                           else "May indicate privilege escalation via account manipulation (MITRE T1098).")
                    ),
                    evidence=[
                        f"Event: {etype}", f"Actor: {user}", f"Source: {src}",
                        f"Timestamp: {ts}", f"Details: {desc[:200]}",
                    ],
                    event_indices=[i], events=events, source=src, first_seen=ts, last_seen=ts,
                    investigation_steps=[
                        "Confirm the change was authorized and ticketed",
                        "Identify who performed the change and against which account/group",
                        "Review subsequent activity by the affected account",
                    ],
                ))
    return alerts


# ─── Engine ──────────────────────────────────────────────────────────────────

ALL_RULES: list[Callable[..., list[dict]]] = [
    detect_brute_force,
    detect_password_spraying,
    detect_suspicious_powershell,
    detect_unusual_auth,
    detect_suspicious_outbound,
    detect_privilege_escalation,
]


def run_all_rules(events: list[dict], cfg: DetectionConfig | None = None) -> list[dict]:
    """Run all built-in rules. Rule exceptions are logged, not emitted as alerts."""
    cfg = cfg or DetectionConfig()
    all_alerts: list[dict] = []
    for rule_fn in ALL_RULES:
        try:
            all_alerts.extend(rule_fn(events, cfg=cfg))
        except Exception:
            logger.exception("Detection rule %s failed", rule_fn.__name__)
    all_alerts.sort(key=lambda a: a["risk_score"], reverse=True)
    return all_alerts


def run_detections(events: list[dict], cfg: DetectionConfig | None = None) -> tuple[list[dict], list[str]]:
    """Run built-in + Sigma-subset rules. Returns (alerts, rule_errors).

    Unlike run_all_rules, this also surfaces rule errors to the caller so the
    UI can report them honestly instead of hiding them.
    """
    cfg = cfg or DetectionConfig()
    alerts = run_all_rules(events, cfg)
    errors: list[str] = []
    if cfg.sigma_enabled:
        try:
            from src.detection.sigma import load_sigma_rules, run_sigma_rules
            rules, load_errors = load_sigma_rules(cfg.sigma_rules_dir)
            errors.extend(load_errors)
            sigma_alerts, run_errors = run_sigma_rules(rules, events)
            alerts.extend(sigma_alerts)
            errors.extend(run_errors)
        except Exception as exc:
            logger.exception("Sigma engine failed")
            errors.append(f"Sigma engine error: {type(exc).__name__}")
    alerts.sort(key=lambda a: a["risk_score"], reverse=True)
    return alerts, errors
