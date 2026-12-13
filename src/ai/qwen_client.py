"""
SentinelAI — Qwen AI Security Analyst
Integrates with the Qwen API via OpenAI-compatible interface.

Key principles:
  - Never invents evidence — only analyzes what's provided
  - Gracefully degrades when API key is missing
  - Clearly separates AI analysis from detection rules
"""

import os
from typing import List, Dict, Any, Optional

try:
    from openai import OpenAI
except ImportError:
    OpenAI = None


class QwenAnalyst:
    """AI-powered security analysis using the Qwen model."""

    def __init__(self):
        self.api_key = os.getenv("QWEN_API_KEY", "")
        self.model = os.getenv("QWEN_MODEL", "qwen-plus")
        self.base_url = os.getenv("QWEN_BASE_URL", "https://dashscope.aliyuncs.com/compatible-mode/v1")
        self._client = None
        self._available = False

        if self.api_key and self.api_key != "your_qwen_api_key_here":
            if OpenAI is not None:
                try:
                    self._client = OpenAI(
                        api_key=self.api_key,
                        base_url=self.base_url,
                    )
                    self._available = True
                except Exception:
                    self._available = False
            else:
                self._available = False

    @property
    def is_available(self) -> bool:
        return self._available

    @property
    def status_message(self) -> str:
        if self._available:
            return f"Qwen AI connected (model: {self.model})"
        if not self.api_key or self.api_key == "your_qwen_api_key_here":
            return "Qwen AI not configured — set QWEN_API_KEY in .env to enable AI analysis"
        if OpenAI is None:
            return "openai package not installed — run: pip install openai"
        return "Qwen AI connection failed — check API key and base URL"

    def _call_api(self, messages: List[Dict[str, str]], max_tokens: int = 1500) -> Optional[str]:
        if not self._available or not self._client:
            return None
        try:
            response = self._client.chat.completions.create(
                model=self.model,
                messages=messages,
                max_tokens=max_tokens,
                temperature=0.3,
            )
            return response.choices[0].message.content
        except Exception as e:
            return f"[AI Error: {str(e)}]"

    def explain_incident(self, incident: Dict, alerts: List[Dict], events: List[Dict]) -> str:
        """Explain an incident using actual evidence. Never invents data."""
        evidence_text = self._build_evidence_context(incident, alerts, events)

        messages = [
            {
                "role": "system",
                "content": (
                    "You are a senior SOC analyst assistant. Analyze security incidents "
                    "based ONLY on the provided evidence. Never invent or assume facts "
                    "not present in the data. Be precise, technical, and actionable."
                ),
            },
            {
                "role": "user",
                "content": (
                    f"Analyze this security incident:\n\n"
                    f"Title: {incident.get('title', 'Unknown')}\n"
                    f"Severity: {incident.get('severity', 'Unknown')}\n\n"
                    f"Evidence:\n{evidence_text}\n\n"
                    f"Provide:\n"
                    f"1. Executive summary (2-3 sentences)\n"
                    f"2. Technical analysis of the attack pattern\n"
                    f"3. Likely attack vector and threat actor intent\n"
                    f"4. Prioritized investigation steps\n"
                    f"5. Recommended containment actions\n"
                    f"6. Risk assessment if not addressed"
                ),
            },
        ]
        result = self._call_api(messages)
        return result if result else self._fallback_explanation(incident, alerts)

    def summarize_activity(self, events: List[Dict], alerts: List[Dict]) -> str:
        """Summarize suspicious activity across all events and alerts."""
        if not alerts:
            return "No alerts detected in the analyzed events."

        alert_summary = "\n".join(
            f"- [{a['severity'].upper()}] {a['rule_name']}: {a['description'][:150]}"
            for a in alerts[:10]
        )
        event_summary = f"Total events: {len(events)}"
        severity_counts = {}
        for e in events:
            s = e.get("severity", "low")
            severity_counts[s] = severity_counts.get(s, 0) + 1
        event_summary += "\nSeverity breakdown: " + ", ".join(f"{k}={v}" for k, v in severity_counts.items())

        messages = [
            {
                "role": "system",
                "content": (
                    "You are a SOC shift supervisor. Provide a concise security summary "
                    "based ONLY on the provided data. Never invent incidents or evidence."
                ),
            },
            {
                "role": "user",
                "content": (
                    f"Security Activity Summary:\n\n"
                    f"{event_summary}\n\n"
                    f"Alerts ({len(alerts)} total):\n{alert_summary}\n\n"
                    f"Provide a brief shift summary suitable for a SOC handoff report."
                ),
            },
        ]
        result = self._call_api(messages, max_tokens=800)
        return result if result else self._fallback_summary(alerts)

    def suggest_investigation_steps(self, alert: Dict) -> str:
        """Suggest detailed investigation steps for a specific alert."""
        messages = [
            {
                "role": "system",
                "content": (
                    "You are a senior incident responder. Provide detailed, actionable "
                    "investigation steps based ONLY on the provided alert evidence. "
                    "Never suggest steps that require data not mentioned in the evidence."
                ),
            },
            {
                "role": "user",
                "content": (
                    f"Alert: {alert.get('rule_name', 'Unknown')}\n"
                    f"Severity: {alert.get('severity', 'Unknown')}\n"
                    f"Description: {alert.get('description', 'N/A')}\n"
                    f"Evidence:\n" + "\n".join(f"  - {e}" for e in alert.get("evidence", [])) + "\n\n"
                    f"Provide detailed investigation steps with specific commands or queries where applicable."
                ),
            },
        ]
        result = self._call_api(messages, max_tokens=1000)
        return result if result else "\n".join(f"- {s}" for s in alert.get("investigation_steps", ["No steps available"]))

    def generate_report(self, incident: Dict, alerts: List[Dict], events: List[Dict]) -> str:
        """Generate a comprehensive incident report."""
        evidence_text = self._build_evidence_context(incident, alerts, events)

        messages = [
            {
                "role": "system",
                "content": (
                    "You are a SOC report writer. Generate a professional incident report "
                    "based ONLY on the provided evidence. Use clear sections. Never invent data."
                ),
            },
            {
                "role": "user",
                "content": (
                    f"Generate a professional incident report for:\n\n"
                    f"Incident: {incident.get('title', 'Unknown')}\n"
                    f"Severity: {incident.get('severity', 'Unknown')}\n"
                    f"Status: {incident.get('status', 'Unknown')}\n\n"
                    f"Evidence:\n{evidence_text}\n\n"
                    f"Format as:\n"
                    f"# Incident Report\n"
                    f"## Executive Summary\n"
                    f"## Timeline of Events\n"
                    f"## Technical Details\n"
                    f"## Impact Assessment\n"
                    f"## Indicators of Compromise\n"
                    f"## Recommendations\n"
                    f"## Lessons Learned"
                ),
            },
        ]
        result = self._call_api(messages, max_tokens=2000)
        return result if result else self._fallback_report(incident, alerts, events)

    # ── Private Helpers ───────────────────────────────────────────────────────

    def _build_evidence_context(self, incident: Dict, alerts: List[Dict], events: List[Dict]) -> str:
        lines = []
        lines.append(f"Incident: {incident.get('title', 'Unknown')}")
        lines.append(f"Severity: {incident.get('severity', 'Unknown')}")
        lines.append(f"Description: {incident.get('description', 'N/A')}")
        lines.append("")

        if alerts:
            lines.append(f"Related Alerts ({len(alerts)}):")
            for a in alerts[:10]:
                lines.append(f"  - [{a['severity'].upper()}] {a['rule_name']}")
                lines.append(f"    {a['description'][:200]}")
                for ev in a.get("evidence", [])[:3]:
                    lines.append(f"    Evidence: {ev}")
                lines.append("")

        if events:
            lines.append(f"Related Events ({len(events)} total, showing up to 15):")
            for e in events[:15]:
                lines.append(
                    f"  [{e.get('timestamp', '')}] {e.get('event_type', '')} "
                    f"from {e.get('source_ip', '')} user={e.get('username', '')} "
                    f"severity={e.get('severity', '')}"
                )
        return "\n".join(lines)

    def _fallback_explanation(self, incident: Dict, alerts: List[Dict]) -> str:
        lines = [
            "## Incident Analysis (AI not available — rule-based summary)",
            "",
            f"**Incident:** {incident.get('title', 'Unknown')}",
            f"**Severity:** {incident.get('severity', 'Unknown')}",
            "",
            "**Summary:**",
            incident.get("description", "No description available."),
            "",
            "**Related Alerts:**",
        ]
        for a in alerts[:5]:
            lines.append(f"- [{a['severity'].upper()}] {a['rule_name']}: {a['description'][:150]}")
        lines.append("")
        lines.append("**Recommended Investigation Steps:**")
        for a in alerts[:3]:
            for step in a.get("investigation_steps", [])[:2]:
                lines.append(f"- {step}")
        return "\n".join(lines)

    def _fallback_summary(self, alerts: List[Dict]) -> str:
        lines = [
            "## Security Activity Summary (AI not available)",
            "",
            f"**Total Alerts:** {len(alerts)}",
            "",
        ]
        sev_counts = {}
        for a in alerts:
            s = a.get("severity", "low")
            sev_counts[s] = sev_counts.get(s, 0) + 1
        lines.append("**Alerts by Severity:**")
        for s in ("critical", "high", "medium", "low"):
            if s in sev_counts:
                lines.append(f"- {s.upper()}: {sev_counts[s]}")
        lines.append("")
        lines.append("**Top Alerts:**")
        for a in alerts[:5]:
            lines.append(f"- {a['rule_name']} (risk: {a['risk_score']})")
        return "\n".join(lines)

    def _fallback_report(self, incident: Dict, alerts: List[Dict], events: List[Dict]) -> str:
        lines = [
            f"# Incident Report: {incident.get('title', 'Unknown')}",
            "",
            "## Executive Summary",
            incident.get("description", "No description available."),
            "",
            "## Technical Details",
            f"- Severity: {incident.get('severity', 'Unknown')}",
            f"- Status: {incident.get('status', 'Unknown')}",
            f"- Related alerts: {len(alerts)}",
            f"- Related events: {len(events)}",
            "",
            "## Alerts",
        ]
        for a in alerts[:10]:
            lines.append(f"### {a['rule_name']} [{a['severity'].upper()}]")
            lines.append(f"Risk Score: {a['risk_score']}")
            lines.append(f"Description: {a['description']}")
            lines.append("Evidence:")
            for ev in a.get("evidence", []):
                lines.append(f"- {ev}")
            lines.append("")
        lines.append("")
        lines.append("## Recommendations")
        for a in alerts[:3]:
            for step in a.get("investigation_steps", [])[:2]:
                lines.append(f"- {step}")
        lines.append("")
        lines.append("*Note: AI analysis unavailable. Configure QWEN_API_KEY for AI-powered insights.*")
        return "\n".join(lines)
