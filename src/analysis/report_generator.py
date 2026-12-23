"""
SentinelAI — Report Generator (v2).

Generates downloadable Markdown investigation reports and CSV exports.
Reports are deterministic skeletons; any AI contribution is included in a
clearly labeled section and never mixed with verified evidence.
"""

from __future__ import annotations

import csv
import io
from datetime import UTC, datetime
from typing import Any


def _timeline_rows(events: list[dict], audit: list[dict] | None) -> list[tuple[str, str, str]]:
    rows: list[tuple[str, str, str]] = []
    for e in events:
        rows.append((
            str(e.get("timestamp", "")),
            "event",
            f"{e.get('event_type', '')} — {e.get('source_ip', '')} "
            f"user={e.get('username', '')} {str(e.get('description', ''))[:120]}",
        ))
    for a in audit or []:
        rows.append((
            str(a.get("created_at", "")),
            "analyst action",
            f"{a.get('action', '')} by {a.get('actor', '')}: {str(a.get('detail', ''))[:120]}",
        ))
    rows.sort(key=lambda r: r[0])
    return rows


def generate_incident_report_md(
    incident: dict,
    alerts: list[dict],
    events: list[dict],
    ai_analysis: str = "",
    notes: list[dict] | None = None,
    audit: list[dict] | None = None,
    enrichments: list[Any] | None = None,
) -> str:
    """Generate a Markdown investigation report.

    Optional sections: analyst notes, audit history, threat-intel
    enrichments (Enrichment objects or dicts).
    """
    lines = [
        f"# Incident Report: {incident.get('title', 'Unknown')}",
        "",
        f"**Generated:** {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"**Severity:** {str(incident.get('severity', 'Unknown')).upper()}",
        f"**Status:** {incident.get('status', 'Unknown')}",
        f"**Priority:** {incident.get('priority', 'n/a')}",
        f"**Owner:** {incident.get('owner') or 'unassigned'}",
        "",
        "---",
        "",
        "## Executive Summary",
        "",
        incident.get("description") or "No description provided.",
        "",
    ]

    if ai_analysis:
        lines.extend([
            "## AI Analysis (clearly separated from verified evidence)",
            "",
            ai_analysis,
            "",
        ])

    # MITRE ATT&CK mapping across linked alerts
    techniques: dict[str, dict] = {}
    for alert in alerts:
        for tech in alert.get("mitre", []):
            techniques.setdefault(tech.get("technique_id", ""), tech)
    if techniques:
        lines.extend([
            "## MITRE ATT&CK Mapping",
            "",
            "| Technique | Name | Tactic(s) | Reference |",
            "|---|---|---|---|",
        ])
        for tech in techniques.values():
            lines.append(
                f"| {tech.get('technique_id', '')} | {tech.get('technique_name', '')} "
                f"| {', '.join(tech.get('tactics', []))} | {tech.get('reference_url', '')} |"
            )
        lines.extend([
            "",
            "*Mapping source: MITRE ATT&CK Enterprise (attack.mitre.org). A rule match "
            "indicates activity consistent with a technique, not proof it occurred.*",
            "",
        ])

    lines.extend([
        "## Related Alerts",
        "",
        f"**Total Alerts:** {len(alerts)}",
        "",
    ])
    for i, alert in enumerate(alerts, 1):
        lines.extend([
            f"### Alert {i}: {alert.get('rule_name', 'Unknown')} ({alert.get('rule_id', 'n/a')})",
            "",
            f"- **Severity:** {str(alert.get('severity', 'Unknown')).upper()}",
            f"- **Risk Score:** {alert.get('risk_score', 0)}",
            f"- **Confidence:** {alert.get('confidence', 'n/a')}",
            f"- **First seen:** {alert.get('first_seen') or 'n/a'}",
            f"- **Last seen:** {alert.get('last_seen') or 'n/a'}",
            f"- **Description:** {alert.get('description', 'N/A')}",
            "",
            "**Evidence:**",
        ])
        for ev in alert.get("evidence", []):
            lines.append(f"- {ev}")
        lines.append("")
        steps = alert.get("investigation_steps", [])
        if steps:
            lines.append("**Investigation Steps:**")
            for step in steps:
                lines.append(f"- {step}")
            lines.append("")

    # Investigation timeline (events + analyst actions)
    timeline = _timeline_rows(events, audit)
    if timeline:
        lines.extend([
            "## Investigation Timeline",
            "",
            "| Time | Kind | Detail |",
            "|---|---|---|",
        ])
        for ts, kind, detail in timeline[:100]:
            safe_detail = detail.replace("|", "\\|")
            lines.append(f"| {ts[:19]} | {kind} | {safe_detail} |")
        if len(timeline) > 100:
            lines.append(f"\n*... and {len(timeline) - 100} more entries*")
        lines.append("")

    if enrichments:
        lines.extend([
            "## Threat Intelligence Enrichment",
            "",
            "*Reputation information is reported by third parties or synthetic demo "
            "sources; it is not confirmation of malicious activity.*",
            "",
            "| Indicator | Provider | Verdict | Detail |",
            "|---|---|---|---|",
        ])
        for enr in enrichments:
            get = enr.get if isinstance(enr, dict) else lambda k, d="", _e=enr: getattr(_e, k, d)
            detail = str(get("detail", "")).replace("|", "\\|")[:200]
            lines.append(
                f"| {get('indicator', '')} | {get('provider', '')} | {get('verdict', '')} | {detail} |"
            )
        lines.append("")

    if notes:
        lines.extend(["## Analyst Notes", ""])
        for note in notes:
            lines.append(f"- **{note.get('created_at', '')} — {note.get('author', '')}:** {note.get('note', '')}")
        lines.append("")

    if audit:
        lines.extend(["## Audit History", ""])
        for entry in audit:
            lines.append(
                f"- {entry.get('created_at', '')} — **{entry.get('action', '')}** "
                f"by {entry.get('actor', '')}: {entry.get('detail', '')}"
            )
        lines.append("")

    lines.extend([
        "---",
        "",
        "*Report generated by SentinelAI — educational SOC research platform. "
        "Detection results are hypotheses to verify, not certified findings.*",
    ])
    return "\n".join(lines)


def export_alerts_csv(alerts: list[dict]) -> str:
    """Export alerts to CSV format."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "ID", "Rule ID", "Rule Name", "Severity", "Risk Score", "Confidence",
        "Description", "Evidence", "Investigation Steps", "MITRE Techniques",
        "First Seen", "Last Seen", "Created At",
    ])
    for i, alert in enumerate(alerts, 1):
        writer.writerow([
            alert.get("id", i),
            alert.get("rule_id", ""),
            alert.get("rule_name", ""),
            alert.get("severity", ""),
            alert.get("risk_score", 0),
            alert.get("confidence", ""),
            alert.get("description", ""),
            "; ".join(alert.get("evidence", [])),
            "; ".join(alert.get("investigation_steps", [])),
            "; ".join(t.get("technique_id", "") for t in alert.get("mitre", [])),
            alert.get("first_seen", ""),
            alert.get("last_seen", ""),
            alert.get("created_at", ""),
        ])
    return output.getvalue()


def export_events_csv(events: list[dict]) -> str:
    """Export events to CSV format."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Timestamp", "Source IP", "Destination IP", "Destination Port", "Username",
        "Event Type", "Severity", "Description",
    ])
    for e in events:
        raw = e.get("raw_data", {}) or {}
        port = e.get("destination_port") or raw.get("destination_port", "")
        writer.writerow([
            e.get("timestamp", ""),
            e.get("source_ip", ""),
            e.get("destination_ip", ""),
            port if port is not None else "",
            e.get("username", ""),
            e.get("event_type", ""),
            e.get("severity", ""),
            e.get("description", ""),
        ])
    return output.getvalue()
