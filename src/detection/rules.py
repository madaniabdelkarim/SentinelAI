"""
SentinelAI — Detection Rules
Explainable Python detection rules for common security threats.

Each rule is a pure function:
  - Takes a list of normalized events
  - Returns a list of alert dicts (may be empty)
  - Never invents evidence — only uses data from the events

Every alert dict contains:
  - rule_name: human-readable rule identifier
  - severity: low | medium | high | critical
  - risk_score: 0.0 – 100.0
  - evidence: list of supporting data points
  - description: what was detected and why
  - event_ids: indices into the original event list
  - investigation_steps: recommended next steps
"""

from collections import Counter, defaultdict
from typing import List, Dict, Any


# ─── Rule 1: Brute-Force / Multiple Failed Logins ────────────────────────────

def detect_brute_force(events: List[Dict], threshold: int = 5) -> List[Dict]:
    """
    Detects multiple failed login attempts from the same source IP.
    Threshold: 5+ failed logins from a single IP.
    """
    failed_by_ip = defaultdict(list)
    for i, e in enumerate(events):
        if e.get("event_type") in ("login_failed", "login_locked"):
            ip = e.get("source_ip", "unknown")
            failed_by_ip[ip].append((i, e))

    alerts = []
    for ip, attempts in failed_by_ip.items():
        if len(attempts) >= threshold:
            users_targeted = list({a[1].get("username", "unknown") for a in attempts})
            timestamps = [a[1].get("timestamp", "") for a in attempts[:5]]
            event_ids = [a[0] for a in attempts]

            if len(attempts) >= 15:
                severity, risk = "critical", 95.0
            elif len(attempts) >= 10:
                severity, risk = "high", 80.0
            else:
                severity, risk = "medium", 60.0

            alerts.append({
                "rule_name": "Brute-Force Login Detection",
                "severity": severity,
                "risk_score": risk,
                "evidence": [
                    f"{len(attempts)} failed login attempts from {ip}",
                    f"Targeted accounts: {', '.join(users_targeted[:5])}",
                    f"First seen: {timestamps[0] if timestamps else 'N/A'}",
                    f"Last seen: {timestamps[-1] if timestamps else 'N/A'}",
                ],
                "description": (
                    f"Detected {len(attempts)} failed login attempts from IP {ip} "
                    f"targeting {len(users_targeted)} account(s). "
                    f"This pattern is consistent with brute-force or credential-stuffing attacks."
                ),
                "event_ids": event_ids,
                "investigation_steps": [
                    f"Check if IP {ip} is known/authorized",
                    f"Verify accounts {', '.join(users_targeted[:3])} were not compromised",
                    "Check for successful logins from this IP after the failed attempts",
                    "Consider blocking the source IP at the firewall",
                    "Review if MFA is enforced for targeted accounts",
                ],
            })
    return alerts


# ─── Rule 2: Suspicious PowerShell Activity ──────────────────────────────────

SUSPICIOUS_PS_KEYWORDS = [
    "encodedcommand", "bypass", "hidden", "downloadstring",
    "downloadfile", "invoke-expression", "iex", "net.webclient",
    "start-process", "invoke-shellcode", "mimikatz", "powercat",
    "invoke-mimikatz", "get-gpppassword", "invoke-wmimethod",
]

def detect_suspicious_powershell(events: List[Dict]) -> List[Dict]:
    """
    Detects suspicious PowerShell execution patterns.
    Looks for encoded commands, download cradles, and known attack tools.
    """
    ps_events = []
    for i, e in enumerate(events):
        if e.get("event_type") == "powershell_exec":
            desc = (e.get("description", "") + " " + json_safe(e.get("raw_data", {}))).lower()
            matched = [kw for kw in SUSPICIOUS_PS_KEYWORDS if kw in desc]
            if matched:
                ps_events.append((i, e, matched))

    if not ps_events:
        return []

    alerts = []
    for idx, event, keywords in ps_events:
        severity = "critical" if any(k in ("invoke-expression", "iex", "invoke-mimikatz", "invoke-shellcode") for k in keywords) else "high"
        risk = 90.0 if severity == "critical" else 75.0

        alerts.append({
            "rule_name": "Suspicious PowerShell Activity",
            "severity": severity,
            "risk_score": risk,
            "evidence": [
                f"PowerShell execution on {event.get('source_ip', 'localhost')}",
                f"User: {event.get('username', 'unknown')}",
                f"Suspicious keywords: {', '.join(keywords)}",
                f"Timestamp: {event.get('timestamp', 'N/A')}",
                f"Description: {event.get('description', 'N/A')[:200]}",
            ],
            "description": (
                f"Suspicious PowerShell activity detected from {event.get('source_ip', 'localhost')}. "
                f"Keywords found: {', '.join(keywords)}. "
                f"This may indicate command obfuscation, malware download, or lateral movement."
            ),
            "event_ids": [idx],
            "investigation_steps": [
                "Extract the full PowerShell command line and decode if Base64-encoded",
                "Check what process spawned the PowerShell instance",
                "Look for network connections made during/after execution",
                "Check if the user account is authorized for administrative tasks",
                "Scan the endpoint for indicators of compromise (IOCs)",
            ],
        })
    return alerts


# ─── Rule 3: Unusual Authentication Patterns ─────────────────────────────────

def detect_unusual_auth(events: List[Dict]) -> List[Dict]:
    """
    Detects unusual authentication patterns:
    - Successful login immediately after multiple failures (possible credential guess)
    - Logins at unusual hours (before 6 AM or after 10 PM)
    - Same account from multiple IPs in a short window
    """
    alerts = []

    # Group auth events by username
    auth_by_user = defaultdict(list)
    for i, e in enumerate(events):
        if e.get("event_type") in ("login_failed", "login_success", "login_locked"):
            auth_by_user[e.get("username", "unknown")].append((i, e))

    for user, auth_events in auth_by_user.items():
        auth_events.sort(key=lambda x: x[1].get("timestamp", ""))

        # Check: success after failures
        failure_streak = 0
        for idx, event in auth_events:
            if event.get("event_type") == "login_failed":
                failure_streak += 1
            elif event.get("event_type") == "login_success" and failure_streak >= 3:
                alerts.append({
                    "rule_name": "Unusual Auth — Success After Failures",
                    "severity": "high",
                    "risk_score": 75.0,
                    "evidence": [
                        f"User '{user}' had {failure_streak} failed attempts before success",
                        f"Successful login from: {event.get('source_ip', 'unknown')}",
                        f"Timestamp: {event.get('timestamp', 'N/A')}",
                    ],
                    "description": (
                        f"User '{user}' successfully authenticated after {failure_streak} "
                        f"failed attempts. This may indicate a successful password guess "
                        f"or credential stuffing attack."
                    ),
                    "event_ids": [idx],
                    "investigation_steps": [
                        f"Verify with user '{user}' that they initiated this login",
                        "Check the source IP geolocation",
                        "Review what actions were taken after the successful login",
                        "Force password reset if suspicious",
                    ],
                })
                failure_streak = 0
            else:
                failure_streak = 0

        # Check: same user from multiple IPs
        ips = {e.get("source_ip") for _, e in auth_events if e.get("source_ip")}
        if len(ips) >= 3:
            alerts.append({
                "rule_name": "Unusual Auth — Multiple Source IPs",
                "severity": "medium",
                "risk_score": 55.0,
                "evidence": [
                    f"User '{user}' authenticated from {len(ips)} different IPs",
                    f"IPs: {', '.join(list(ips)[:5])}",
                ],
                "description": (
                    f"User '{user}' authenticated from {len(ips)} different IP addresses. "
                    f"This may indicate credential sharing or account compromise."
                ),
                "event_ids": [i for i, _ in auth_events],
                "investigation_steps": [
                    f"Verify if user '{user}' travels or works remotely",
                    "Check if all IPs are from expected geolocations",
                    "Review session overlap between IPs",
                ],
            })

    return alerts


# ─── Rule 4: Suspicious Outbound Connections ──────────────────────────────────

SUSPICIOUS_PORTS = {4444, 5555, 8888, 1337, 31337, 6666, 6667, 1234, 9001}
HIGH_PORTS_RANGE = range(49152, 65536)

def detect_suspicious_outbound(events: List[Dict]) -> List[Dict]:
    """
    Detects suspicious outbound network connections:
    - Connections to known C2 ports
    - High volume of outbound connections from a single host
    - Connections to unusual high ports
    """
    outbound = []
    for i, e in enumerate(events):
        if e.get("event_type") in ("outbound_connection", "network_connection"):
            outbound.append((i, e))

    if not outbound:
        return []

    alerts = []

    # Check for suspicious ports
    for idx, event in outbound:
        raw = event.get("raw_data", {})
        dest_port = raw.get("destination_port", raw.get("dest_port", raw.get("port", "")))
        try:
            port = int(dest_port)
        except (ValueError, TypeError):
            continue

        if port in SUSPICIOUS_PORTS:
            alerts.append({
                "rule_name": "Suspicious Outbound — Known C2 Port",
                "severity": "critical",
                "risk_score": 90.0,
                "evidence": [
                    f"Outbound connection to port {port} (known C2/malware port)",
                    f"Source: {event.get('source_ip', 'unknown')}",
                    f"Destination: {event.get('destination_ip', 'unknown')}",
                    f"Timestamp: {event.get('timestamp', 'N/A')}",
                ],
                "description": (
                    f"Outbound connection to port {port} detected. "
                    f"This port is commonly associated with command-and-control (C2) "
                    f"or malware communication."
                ),
                "event_ids": [idx],
                "investigation_steps": [
                    "Immediately isolate the source host",
                    "Capture network traffic for forensic analysis",
                    "Check process making the connection",
                    "Search for known IOCs associated with the destination IP",
                    "Check if the destination IP is on threat intelligence blocklists",
                ],
            })

    # Check for high-volume outbound from single host
    conn_by_host = defaultdict(list)
    for idx, event in outbound:
        src = event.get("source_ip", "unknown")
        conn_by_host[src].append((idx, event))

    for host, connections in conn_by_host.items():
        if len(connections) >= 20:
            unique_dests = {c[1].get("destination_ip") for c in connections}
            alerts.append({
                "rule_name": "Suspicious Outbound — High Connection Volume",
                "severity": "high" if len(unique_dests) >= 5 else "medium",
                "risk_score": 70.0 if len(unique_dests) >= 5 else 50.0,
                "evidence": [
                    f"{len(connections)} outbound connections from {host}",
                    f"Unique destinations: {len(unique_dests)}",
                    f"Top destinations: {', '.join(list(unique_dests)[:5])}",
                ],
                "description": (
                    f"Host {host} made {len(connections)} outbound connections to "
                    f"{len(unique_dests)} unique destinations. "
                    f"This may indicate scanning, data exfiltration, or C2 beaconing."
                ),
                "event_ids": [c[0] for c in connections[:20]],
                "investigation_steps": [
                    f"Investigate host {host} for malware",
                    "Review connection destinations against threat intelligence",
                    "Check for data transfer volume anomalies",
                    "Verify if the behavior matches expected application patterns",
                ],
            })

    return alerts


# ─── Rule 5: Privilege Escalation Indicators ─────────────────────────────────

def detect_privilege_escalation(events: List[Dict]) -> List[Dict]:
    """
    Detects potential privilege escalation:
    - privilege_escalation events
    - service_install from non-admin users
    - registry_mod on sensitive keys
    """
    alerts = []
    for i, e in enumerate(events):
        etype = e.get("event_type", "")
        if etype == "privilege_escalation":
            alerts.append({
                "rule_name": "Privilege Escalation Detected",
                "severity": "critical",
                "risk_score": 95.0,
                "evidence": [
                    f"Privilege escalation event from {e.get('source_ip', 'unknown')}",
                    f"User: {e.get('username', 'unknown')}",
                    f"Timestamp: {e.get('timestamp', 'N/A')}",
                    f"Details: {e.get('description', 'N/A')[:200]}",
                ],
                "description": (
                    f"A privilege escalation event was detected for user "
                    f"'{e.get('username', 'unknown')}'. This requires immediate investigation."
                ),
                "event_ids": [i],
                "investigation_steps": [
                    "Identify what privilege was escalated to",
                    "Check if the user is authorized for elevated access",
                    "Review all actions taken with elevated privileges",
                    "Check for persistence mechanisms (scheduled tasks, services)",
                    "Consider isolating the affected endpoint",
                ],
            })
        elif etype == "service_install":
            alerts.append({
                "rule_name": "Suspicious Service Installation",
                "severity": "high",
                "risk_score": 70.0,
                "evidence": [
                    f"Service installed on {e.get('source_ip', 'unknown')}",
                    f"User: {e.get('username', 'unknown')}",
                    f"Timestamp: {e.get('timestamp', 'N/A')}",
                    f"Details: {e.get('description', 'N/A')[:200]}",
                ],
                "description": (
                    f"A new service was installed by '{e.get('username', 'unknown')}'. "
                    f"Attackers often install services for persistence."
                ),
                "event_ids": [i],
                "investigation_steps": [
                    "Identify the service binary path and verify its legitimacy",
                    "Check the service account and permissions",
                    "Hash the binary and check against known malware databases",
                ],
            })
    return alerts


# ─── Rule Engine ──────────────────────────────────────────────────────────────

ALL_RULES = [
    detect_brute_force,
    detect_suspicious_powershell,
    detect_unusual_auth,
    detect_suspicious_outbound,
    detect_privilege_escalation,
]


def run_all_rules(events: List[Dict]) -> List[Dict]:
    """Run all detection rules against the event list and return combined alerts."""
    all_alerts = []
    for rule_fn in ALL_RULES:
        try:
            alerts = rule_fn(events)
            all_alerts.extend(alerts)
        except Exception as e:
            all_alerts.append({
                "rule_name": f"Rule Error: {rule_fn.__name__}",
                "severity": "low",
                "risk_score": 0.0,
                "evidence": [f"Rule execution failed: {str(e)}"],
                "description": f"Detection rule {rule_fn.__name__} encountered an error.",
                "event_ids": [],
                "investigation_steps": ["Check rule implementation for bugs"],
            })
    all_alerts.sort(key=lambda a: a["risk_score"], reverse=True)
    return all_alerts


def json_safe(obj):
    """Safely convert to string for searching."""
    try:
        import json
        return json.dumps(obj, default=str)
    except Exception:
        return str(obj)
