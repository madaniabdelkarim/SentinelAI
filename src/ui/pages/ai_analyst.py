"""SentinelAI — AI Analyst page."""

from __future__ import annotations

import streamlit as st

from src.ui.common import ai_consent, remember_consent
from src.ui.context import AppContext, ai_disclosure, load_alerts, load_events
from src.ui.theme import empty_state, page_header, status_bar


def render(ctx: AppContext) -> None:
    page_header("AI Analyst", "Evidence-only analysis with explicit provenance: AI output vs deterministic rules.")

    analyst = ctx.analyst
    if analyst.is_available:
        status_bar(f"● {analyst.status_message} · timeout {ctx.cfg.ai.timeout_seconds:.0f}s")
    else:
        status_bar(f"○ {analyst.status_message}")
        st.info(
            "To enable AI: copy `.env.example` to `.env`, set your API key, restart. "
            "Every feature except AI works without a key (deterministic fallback)."
        )

    with st.expander("What data is sent to the AI provider?", expanded=False):
        st.write(ai_disclosure(ctx))
        st.write(
            "Protections: evidence is delimited and declared untrusted; the model must "
            "return schema-validated JSON separating verified evidence, observations and "
            "hypotheses; invalid output falls back to deterministic analysis; nothing the "
            "model outputs is ever executed; containment advice requires human approval."
        )

    events = load_events(ctx)
    alerts = load_alerts(ctx)
    if not events:
        empty_state("No events loaded", "Import events in the Event Explorer first.")
        return

    st.markdown("---")
    st.markdown("### Activity summary")
    consent_summary = ai_consent(ctx, "consent_summary") if analyst.is_available else True
    if st.button("Generate summary", type="primary"):
        if analyst.is_available and not consent_summary:
            st.warning("Confirm the data-transmission notice first.")
        else:
            remember_consent("consent_summary")
            with st.spinner("Summarizing…"):
                st.markdown(analyst.summarize_activity(events, alerts))

    st.markdown("---")
    st.markdown("### Analyze a specific alert")
    if alerts:
        options = {
            f"#{a.get('id', i)} [{a['severity'].upper()}] {a['rule_name']}": a
            for i, a in enumerate(alerts)
        }
        selected = st.selectbox("Alert", list(options.keys()))
        consent_alert = ai_consent(ctx, "consent_alert") if analyst.is_available else True
        if st.button("Analyze alert"):
            if analyst.is_available and not consent_alert:
                st.warning("Confirm the data-transmission notice first.")
            else:
                remember_consent("consent_alert")
                alert = options[selected]
                related = ctx.db.get_events_by_ids(alert.get("event_db_ids", []), ctx.session_id)
                with st.spinner("Analyzing…"):
                    st.markdown(analyst.suggest_investigation_steps(alert))
                if related:
                    st.caption(f"{len(related)} referenced event(s) were available as evidence.")
    else:
        st.info("No alerts to analyze.")

    st.markdown("---")
    st.markdown("### Custom question")
    query = st.text_area(
        "Ask about the current evidence",
        placeholder="e.g., Which accounts were targeted by failed logins, and from which IPs?",
    )
    consent_query = ai_consent(ctx, "consent_query") if analyst.is_available else True
    if st.button("Submit question") and query.strip():
        if analyst.is_available and not consent_query:
            st.warning("Confirm the data-transmission notice first.")
        else:
            remember_consent("consent_query")
            with st.spinner("Thinking…"):
                st.markdown(analyst.answer_query(query, events, alerts))
