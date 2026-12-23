"""
SentinelAI — Application context.

Wires configuration, database, AI analyst and threat-intel service together
and provides workspace helpers shared by all pages. Presentation code lives
in src/ui/pages; business logic lives in src/detection, src/analysis, src/ai.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from src.ai.qwen_client import QwenAnalyst
from src.analysis.log_parser import MAX_EVENTS
from src.config import AppConfig, load_config
from src.database.models import SentinelDB
from src.detection.rules import run_detections
from src.intel.providers import ThreatIntelService

logger = logging.getLogger(__name__)


@dataclass
class AppContext:
    cfg: AppConfig
    db: SentinelDB
    analyst: QwenAnalyst
    intel: ThreatIntelService
    session_id: str
    rule_errors: list[str] = field(default_factory=list)


def build_context() -> AppContext:
    cfg = load_config()
    db = SentinelDB(cfg.db_path)
    session_id = db.get_workspace_session()
    return AppContext(
        cfg=cfg,
        db=db,
        analyst=QwenAnalyst(cfg.ai),
        intel=ThreatIntelService(cfg.intel),
        session_id=session_id,
    )


def load_events(ctx: AppContext) -> list[dict]:
    """All workspace events from the database (source of truth)."""
    return ctx.db.get_events(ctx.session_id, limit=MAX_EVENTS)


def load_alerts(ctx: AppContext) -> list[dict]:
    return ctx.db.get_alerts(ctx.session_id)


def import_events(ctx: AppContext, events: list[dict]) -> tuple[int, int, list[str]]:
    """Persist events, run detections, persist alerts.

    Returns (event_count, alert_count, errors). Events are annotated with
    their DB ids before detection so alerts carry stable references.
    """
    if not events:
        return 0, 0, []
    count = ctx.db.insert_events(events, ctx.session_id)
    alerts, errors = run_detections(events, ctx.cfg.detection)
    for alert in alerts:
        ctx.db.insert_alert(alert, ctx.session_id)
    ctx.rule_errors = errors
    logger.info("import: %d events, %d alerts, %d rule errors", count, len(alerts), len(errors))
    return count, len(alerts), errors


def clear_workspace(ctx: AppContext) -> None:
    ctx.db.clear_session(ctx.session_id)


def create_incident_from_alert(ctx: AppContext, alert: dict, actor: str) -> int:
    """Create an incident linked to a persisted alert (by DB id)."""
    incident = {
        "title": f"[{alert['severity'].upper()}] {alert['rule_name']}",
        "severity": alert["severity"],
        "status": "open",
        "priority": {"critical": "p1", "high": "p2", "medium": "p3", "low": "p4"}.get(alert["severity"], "p3"),
        "owner": actor,
        "description": alert.get("description", ""),
        "alert_ids": [alert["id"]] if alert.get("id") else [],
        "investigation_steps": alert.get("investigation_steps", []),
    }
    return ctx.db.create_incident(incident, ctx.session_id, actor=actor)


def incident_related_events(ctx: AppContext, incident: dict) -> list[dict]:
    """Events referenced by the incident's linked alerts (stable DB ids)."""
    event_ids: list[int] = []
    for alert_id in incident.get("alert_ids", []):
        alert = ctx.db.get_alert(int(alert_id), ctx.session_id)
        if alert:
            event_ids.extend(alert.get("event_db_ids", []))
    return ctx.db.get_events_by_ids(sorted(set(event_ids)), ctx.session_id)


def incident_related_alerts(ctx: AppContext, incident: dict) -> list[dict]:
    alerts = []
    for alert_id in incident.get("alert_ids", []):
        alert = ctx.db.get_alert(int(alert_id), ctx.session_id)
        if alert:
            alerts.append(alert)
    return alerts


def ai_disclosure(ctx: AppContext) -> str:
    return (
        f"External transmission notice: analyzing with AI sends truncated event/alert "
        f"excerpts (up to 15 events, 10 alerts, 500 chars per field) to "
        f"{ctx.cfg.ai.provider} ({ctx.cfg.ai.base_url}). No API keys are sent in prompts. "
        f"Use synthetic data unless you are authorized to process the loaded logs externally."
    )


def enrichments_to_dicts(enrichments: list[Any]) -> list[dict]:
    return [
        {
            "indicator": e.indicator, "provider": e.provider, "verdict": e.verdict,
            "detail": e.detail, "confidence": e.confidence, "references": e.references,
            "offline": e.offline, "mock": e.mock, "fetched_at": e.fetched_at,
        }
        for e in enrichments
    ]
