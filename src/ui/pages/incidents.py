"""SentinelAI — Incident Investigation page."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from src.config import INCIDENT_STATUSES, PRIORITIES, SEVERITIES
from src.ui.common import ai_consent, remember_consent
from src.ui.context import (
    AppContext,
    incident_related_alerts,
    incident_related_events,
)
from src.ui.theme import empty_state, page_header, severity_badge

_STATUS_LABELS = {
    "open": "OPEN", "investigating": "INVESTIGATING",
    "contained": "CONTAINED", "closed": "CLOSED",
}


def _create_form(ctx: AppContext) -> None:
    with st.expander("Create new incident"):
        with st.form("new_incident_form"):
            title = st.text_input("Title *", placeholder="e.g., Credential attack against VPN portal")
            c1, c2, c3 = st.columns(3)
            severity = c1.selectbox("Severity", list(SEVERITIES), index=2)
            priority = c2.selectbox("Priority", list(PRIORITIES), index=2)
            owner = c3.text_input("Owner", value=ctx.cfg.analyst_name)
            description = st.text_area("Description")
            if st.form_submit_button("Create incident", type="primary"):
                if not title.strip():
                    st.error("Title is required.")
                else:
                    try:
                        inc_id = ctx.db.create_incident(
                            {"title": title, "severity": severity, "priority": priority,
                             "owner": owner, "description": description},
                            ctx.session_id, actor=ctx.cfg.analyst_name,
                        )
                        st.success(f"Incident #{inc_id} created.")
                        st.rerun()
                    except ValueError as exc:
                        st.error(str(exc))


def _workflow(ctx: AppContext, inc: dict) -> None:
    st.markdown("**Workflow**")
    c1, c2, c3 = st.columns(3)
    new_status = c1.selectbox(
        "Status", list(INCIDENT_STATUSES),
        index=list(INCIDENT_STATUSES).index(inc["status"]),
        format_func=lambda s: _STATUS_LABELS[s],
        key=f"status_{inc['id']}",
    )
    new_priority = c2.selectbox(
        "Priority", list(PRIORITIES),
        index=list(PRIORITIES).index(inc.get("priority", "p3")),
        key=f"prio_{inc['id']}",
    )
    new_owner = c3.text_input("Owner", value=inc.get("owner", ""), key=f"owner_{inc['id']}")
    if st.button("Apply changes", key=f"apply_{inc['id']}"):
        updates = {}
        if new_status != inc["status"]:
            updates["status"] = new_status
        if new_priority != inc.get("priority", "p3"):
            updates["priority"] = new_priority
        if new_owner != inc.get("owner", ""):
            updates["owner"] = new_owner
        if updates:
            ctx.db.update_incident(inc["id"], updates, ctx.session_id, actor=ctx.cfg.analyst_name)
            st.success("Incident updated (audit entry recorded).")
            st.rerun()
        else:
            st.info("No changes to apply.")


def _notes(ctx: AppContext, inc: dict) -> None:
    st.markdown("**Analyst notes**")
    notes = ctx.db.get_notes(inc["id"])
    for note in notes:
        st.markdown(f"- `{note['created_at']}` **{note['author']}**: {note['note']}")
    if not notes:
        st.caption("No notes yet.")
    with st.form(f"note_form_{inc['id']}"):
        text = st.text_area("Add a note", key=f"note_text_{inc['id']}")
        if st.form_submit_button("Add note"):
            try:
                ctx.db.add_note(inc["id"], text, author=ctx.cfg.analyst_name, session_id=ctx.session_id)
                st.rerun()
            except ValueError as exc:
                st.error(str(exc))


def _timeline(ctx: AppContext, inc: dict) -> None:
    st.markdown("**Timeline** (events + analyst actions)")
    rows = []
    for e in incident_related_events(ctx, inc):
        rows.append({
            "time": e.get("timestamp", ""), "kind": "event",
            "detail": f"{e.get('event_type', '')} src={e.get('source_ip', '')} user={e.get('username', '')}",
        })
    for a in ctx.db.get_audit(inc["id"]):
        rows.append({
            "time": a.get("created_at", ""), "kind": f"action: {a.get('action', '')}",
            "detail": f"{a.get('actor', '')}: {a.get('detail', '')}",
        })
    if rows:
        df = pd.DataFrame(sorted(rows, key=lambda r: r["time"]))
        st.dataframe(df, use_container_width=True, hide_index=True, height=min(320, 40 + 35 * len(rows)))
    else:
        st.caption("No linked events or actions yet.")


def render(ctx: AppContext) -> None:
    page_header("Incident Investigation", "Lifecycle management with notes, ownership, audit history and evidence.")

    _create_form(ctx)
    st.markdown("---")

    incidents = ctx.db.get_incidents(ctx.session_id)
    if not incidents:
        empty_state("No incidents yet", "Create one above, or from an alert in the Detection Center.")
        return

    f1, f2 = st.columns(2)
    status_filter = f1.multiselect("Status", list(INCIDENT_STATUSES), default=list(INCIDENT_STATUSES),
                                   format_func=lambda s: _STATUS_LABELS[s])
    sev_filter = f2.multiselect("Severity", list(SEVERITIES), default=list(SEVERITIES))
    filtered = [i for i in incidents if i["status"] in status_filter and i["severity"] in sev_filter]
    st.caption(f"{len(filtered)} of {len(incidents)} incidents shown")

    for inc in filtered:
        header = (
            f"#{inc['id']} · {inc['title']} · {inc['severity'].upper()} · "
            f"{_STATUS_LABELS[inc['status']]} · {inc.get('priority', 'p3').upper()}"
        )
        with st.expander(header, expanded=inc["status"] in ("open", "investigating") and inc["severity"] in ("critical", "high")):
            st.markdown(
                f"{severity_badge(inc['severity'])} "
                f"<span class='sa-chip'>owner: {inc.get('owner') or 'unassigned'}</span> "
                f"<span class='sa-chip'>created: {inc.get('created_at', '')}</span> "
                f"<span class='sa-chip'>updated: {inc.get('updated_at', '')}</span>",
                unsafe_allow_html=True,
            )
            st.markdown(f"**Description:** {inc.get('description') or '—'}")

            linked_alerts = incident_related_alerts(ctx, inc)
            if linked_alerts:
                st.markdown("**Linked alerts (evidence references)**")
                for a in linked_alerts:
                    st.markdown(
                        f"- Alert #{a['id']} — {a['rule_name']} "
                        f"({a['severity'].upper()}, risk {a['risk_score']:.0f}, "
                        f"{len(a.get('event_db_ids', []))} referenced events)"
                    )

            tab_work, tab_notes, tab_time, tab_ai = st.tabs(["Workflow", "Notes", "Timeline", "AI analysis"])
            with tab_work:
                _workflow(ctx, inc)
            with tab_notes:
                _notes(ctx, inc)
            with tab_time:
                _timeline(ctx, inc)
            with tab_ai:
                if inc.get("ai_analysis"):
                    st.markdown(inc["ai_analysis"])
                    st.markdown("---")
                if not ctx.analyst.is_available:
                    st.info("AI not configured. A deterministic rule-based analysis is available.")
                    if st.button("Generate deterministic analysis", key=f"det_{inc['id']}"):
                        analysis = ctx.analyst.explain_incident(inc, linked_alerts, incident_related_events(ctx, inc))
                        ctx.db.update_incident(inc["id"], {"ai_analysis": analysis}, ctx.session_id, actor=ctx.cfg.analyst_name)
                        st.rerun()
                else:
                    consent = ai_consent(ctx, f"consent_inc_{inc['id']}")
                    if st.button("Run AI analysis", key=f"ai_{inc['id']}"):
                        if not consent:
                            st.warning("Confirm the data-transmission notice first.")
                        else:
                            remember_consent(f"consent_inc_{inc['id']}")
                            with st.spinner("Analyzing evidence…"):
                                analysis = ctx.analyst.explain_incident(inc, linked_alerts, incident_related_events(ctx, inc))
                            ctx.db.update_incident(inc["id"], {"ai_analysis": analysis}, ctx.session_id, actor=ctx.cfg.analyst_name)
                            st.rerun()
