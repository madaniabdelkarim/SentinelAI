"""SentinelAI — SOC Overview page."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from src.ui.context import AppContext, load_alerts, load_events
from src.ui.theme import SEVERITY_ORDER, SEVERITY_STYLES, empty_state, page_header

_CHART_LAYOUT = dict(
    paper_bgcolor="rgba(0,0,0,0)",
    plot_bgcolor="rgba(0,0,0,0)",
    font_color="#c6c6c6",
    font_family="IBM Plex Sans, Segoe UI, sans-serif",
    height=300,
    margin=dict(l=16, r=16, t=16, b=16),
)


def render(ctx: AppContext) -> None:
    page_header("SOC Overview", "Workspace posture: events, detections and incident workload.")

    events = load_events(ctx)
    alerts = load_alerts(ctx)
    incidents = ctx.db.get_incidents(ctx.session_id)

    if not events and not alerts:
        empty_state(
            "No telemetry loaded",
            "Go to Event Explorer → Import to load the synthetic sample data or upload JSON/CSV logs.",
        )
        return

    open_incidents = [i for i in incidents if i["status"] in ("open", "investigating")]
    critical_high = sum(1 for a in alerts if a["severity"] in ("critical", "high"))

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Events", len(events))
    c2.metric("Alerts", len(alerts))
    c3.metric("Critical + High alerts", critical_high)
    c4.metric("Open / investigating incidents", len(open_incidents))
    c5.metric("Max risk score", f"{max((a['risk_score'] for a in alerts), default=0):.0f}")

    st.markdown("---")
    left, right = st.columns(2)

    with left:
        st.markdown("### Alert severity distribution")
        if alerts:
            counts = {s: sum(1 for a in alerts if a["severity"] == s) for s in SEVERITY_ORDER}
            present = [s for s in SEVERITY_ORDER if counts[s] > 0]
            fig = go.Figure(data=[go.Bar(
                x=[SEVERITY_STYLES[s]["label"] for s in present],
                y=[counts[s] for s in present],
                marker_color=[SEVERITY_STYLES[s]["bg"] for s in present],
                text=[counts[s] for s in present],
                textposition="auto",
            )])
            fig.update_layout(**_CHART_LAYOUT, yaxis_title="Alerts")
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No alerts in this workspace.")

    with right:
        st.markdown("### Event timeline")
        df = pd.DataFrame(events)
        if not df.empty and "timestamp" in df.columns:
            df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)
            df = df.dropna(subset=["timestamp"])
            if not df.empty:
                df["hour"] = df["timestamp"].dt.strftime("%Y-%m-%d %H:00")
                timeline = df.groupby("hour").size().reset_index(name="count")
                fig = px.area(timeline, x="hour", y="count", color_discrete_sequence=["#78a9ff"])
                fig.update_layout(**_CHART_LAYOUT, xaxis_title="Time (UTC)", yaxis_title="Events")
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("No valid timestamps to plot.")
        else:
            st.info("No events to plot.")

    st.markdown("---")
    st.markdown("### Highest-risk alerts")
    if alerts:
        top = alerts[:8]
        df_alerts = pd.DataFrame([
            {
                "Severity": a["severity"].upper(),
                "Rule": a["rule_name"],
                "Risk": a["risk_score"],
                "Confidence": a.get("confidence", "n/a"),
                "Source": a.get("source", ""),
                "Last seen": a.get("last_seen", ""),
            }
            for a in top
        ])
        st.dataframe(df_alerts, use_container_width=True, hide_index=True)
        st.caption("Open the Detection Center for evidence, MITRE mapping and response actions.")
    else:
        st.info("No alerts detected.")

    st.markdown("### Recent events")
    if events:
        df_recent = pd.DataFrame(events[:25])
        cols = [c for c in ("timestamp", "event_type", "source_ip", "destination_ip", "username", "severity") if c in df_recent.columns]
        st.dataframe(df_recent[cols], use_container_width=True, hide_index=True, height=320)
