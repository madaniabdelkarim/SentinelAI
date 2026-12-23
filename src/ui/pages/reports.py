"""SentinelAI — Reports page."""

from __future__ import annotations

import io
from datetime import UTC, datetime

import pandas as pd
import streamlit as st

from src.analysis.report_generator import (
    export_alerts_csv,
    export_events_csv,
    generate_incident_report_md,
)
from src.ui.context import (
    AppContext,
    incident_related_alerts,
    incident_related_events,
    load_alerts,
    load_events,
)
from src.ui.theme import empty_state, page_header


def render(ctx: AppContext) -> None:
    page_header("Reports", "Exportable investigation reports and CSV exports.")

    events = load_events(ctx)
    alerts = load_alerts(ctx)
    incidents = ctx.db.get_incidents(ctx.session_id)

    if not events and not alerts and not incidents:
        empty_state("Nothing to export", "Load events and create incidents first.")
        return

    tab_incident, tab_alerts, tab_events = st.tabs(["Investigation report", "Alerts CSV", "Events CSV"])

    with tab_incident:
        if not incidents:
            st.info("No incidents yet. Create one in Incident Investigation or from an alert.")
        else:
            options = {f"#{i['id']} — {i['title']}": i for i in incidents}
            selected_name = st.selectbox("Incident", list(options.keys()))
            inc = options[selected_name]
            if st.button("Generate report", type="primary"):
                related_alerts = incident_related_alerts(ctx, inc)
                related_events = incident_related_events(ctx, inc)
                report = generate_incident_report_md(
                    inc,
                    related_alerts,
                    related_events,
                    ai_analysis=inc.get("ai_analysis", "") or "",
                    notes=ctx.db.get_notes(inc["id"]),
                    audit=ctx.db.get_audit(inc["id"]),
                )
                st.session_state[f"report_{inc['id']}"] = report
            report = st.session_state.get(f"report_{inc['id']}")
            if report:
                st.markdown(report)
                st.download_button(
                    "Download report (Markdown)",
                    report,
                    file_name=f"incident_report_{inc['id']}_{datetime.now(UTC).strftime('%Y%m%d')}.md",
                    mime="text/markdown",
                )

    with tab_alerts:
        if alerts:
            csv_data = export_alerts_csv(alerts)
            st.dataframe(pd.read_csv(io.StringIO(csv_data)), use_container_width=True, hide_index=True, height=320)
            st.download_button(
                "Download alerts CSV",
                csv_data,
                file_name=f"sentinelai_alerts_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv",
            )
        else:
            st.info("No alerts to export.")

    with tab_events:
        if events:
            csv_data = export_events_csv(events)
            st.dataframe(pd.read_csv(io.StringIO(csv_data)).head(200), use_container_width=True, hide_index=True, height=320)
            st.download_button(
                "Download events CSV",
                csv_data,
                file_name=f"sentinelai_events_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv",
            )
        else:
            st.info("No events to export.")
