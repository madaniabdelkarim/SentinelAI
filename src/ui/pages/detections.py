"""SentinelAI — Detection Center page."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from src.ui.common import ai_consent, intel_disclosure, remember_consent, render_enrichments
from src.ui.context import AppContext, create_incident_from_alert, load_alerts
from src.ui.theme import (
    confidence_chip,
    empty_state,
    mitre_panel,
    page_header,
    severity_badge,
)


def render(ctx: AppContext) -> None:
    page_header("Detection Center", "Explainable alerts with evidence, MITRE ATT&CK mapping and response actions.")

    alerts = load_alerts(ctx)
    if not alerts:
        empty_state("No alerts in this workspace", "Import events in the Event Explorer to run the detection engine.")
        return

    if ctx.rule_errors:
        with st.expander(f"Rule engine notices ({len(ctx.rule_errors)})"):
            for err in ctx.rule_errors:
                st.text(err)

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Alerts", len(alerts))
    c2.metric("Critical", sum(1 for a in alerts if a["severity"] == "critical"))
    c3.metric("High", sum(1 for a in alerts if a["severity"] == "high"))
    c4.metric("Max risk", f"{max(a['risk_score'] for a in alerts):.0f}")

    st.markdown("---")
    f1, f2, f3 = st.columns(3)
    with f1:
        sev_filter = st.multiselect(
            "Severity", ["critical", "high", "medium", "low"],
            default=["critical", "high", "medium", "low"],
        )
    with f2:
        conf_filter = st.multiselect("Confidence", ["high", "medium", "low"], default=["high", "medium", "low"])
    with f3:
        source_filter = st.selectbox("Rule source", ["all", "builtin", "sigma"])

    filtered = [
        a for a in alerts
        if a["severity"] in sev_filter
        and a.get("confidence", "medium") in conf_filter
        and (source_filter == "all" or a.get("rule_source", "builtin") == source_filter)
    ]
    st.caption(f"{len(filtered)} of {len(alerts)} alerts shown")

    for alert in filtered:
        sev = alert["severity"]
        aid = alert.get("id", alert["rule_name"])
        header = f"{sev.upper()} · {alert['rule_name']} · risk {alert['risk_score']:.0f}"
        with st.expander(header, expanded=sev == "critical"):
            st.markdown(
                f"{severity_badge(sev)} {confidence_chip(alert.get('confidence', 'n/a'))} "
                f"<span class='sa-chip'>{alert.get('rule_id', '')}</span>",
                unsafe_allow_html=True,
            )
            st.markdown(f"**Description:** {alert.get('description', '')}")
            if alert.get("first_seen"):
                st.caption(f"First seen: {alert['first_seen']} · Last seen: {alert.get('last_seen', '')} · Source: {alert.get('source', '')}")

            st.markdown("**Supporting evidence**")
            for ev in alert.get("evidence", []):
                st.markdown(f"- {ev}")

            mitre_panel(alert)

            steps = alert.get("investigation_steps", [])
            if steps:
                st.markdown("**Recommended investigation steps**")
                for step in steps:
                    st.markdown(f"- {step}")

            related = ctx.db.get_events_by_ids(alert.get("event_db_ids", []), ctx.session_id)
            if related:
                st.markdown("**Referenced events**")
                df = pd.DataFrame(related)
                cols = [c for c in ("id", "timestamp", "event_type", "source_ip", "destination_ip", "username", "severity") if c in df.columns]
                st.dataframe(df[cols], use_container_width=True, hide_index=True, height=min(300, 40 + 35 * len(related)))

            st.markdown("---")
            a1, a2, a3 = st.columns(3)

            if a1.button("Create incident", key=f"inc_{aid}"):
                inc_id = create_incident_from_alert(ctx, alert, ctx.cfg.analyst_name)
                st.success(f"Incident #{inc_id} created and linked to this alert.")

            with a2:
                analyze_clicked = st.button("AI analysis", key=f"ai_{aid}")
            if analyze_clicked:
                if not ctx.analyst.is_available:
                    st.info("AI not configured — showing deterministic rule-based analysis.")
                    st.markdown(ctx.analyst.suggest_investigation_steps(alert))
                elif not ai_consent(ctx, f"consent_det_{aid}"):
                    st.warning("Confirm the data-transmission notice above to use AI analysis.")
                else:
                    remember_consent(f"consent_det_{aid}")
                    with st.spinner("Analyzing evidence…"):
                        st.markdown(ctx.analyst.suggest_investigation_steps(alert))

            with a3:
                enrich_clicked = st.button("Enrich source IP", key=f"intel_{aid}")
            if enrich_clicked:
                intel_disclosure(ctx)
                indicator = alert.get("source", "")
                results = ctx.intel.enrich(indicator)
                render_enrichments(results)
