"""
SentinelAI — AI-Assisted SOC Analysis Platform
Main Streamlit Application

A professional cybersecurity SOC dashboard that analyzes security logs,
detects suspicious activities, calculates risk scores, and uses Qwen AI
to explain incidents.
"""

import os
import sys
import json
import io
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime, timezone

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from dotenv import load_dotenv
load_dotenv()

from src.database.models import SentinelDB
from src.analysis.log_parser import parse_log_file
from src.detection.rules import run_all_rules
from src.ai.qwen_client import QwenAnalyst
from src.analysis.report_generator import (
    generate_incident_report_md,
    export_alerts_csv,
    export_events_csv,
)

# ─── Page Configuration ──────────────────────────────────────────────────────

st.set_page_config(
    page_title="SentinelAI — SOC Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─── Custom Dark Theme ───────────────────────────────────────────────────────

st.markdown("""
<style>
    /* Main theme overrides */
    .stApp {
        background-color: #0e1117;
        color: #c9d1d9;
    }
    
    /* Metric cards */
    div[data-testid="stMetric"] {
        background-color: #161b22;
        border: 1px solid #30363d;
        border-radius: 8px;
        padding: 16px;
    }
    div[data-testid="stMetricLabel"] {
        color: #8b949e !important;
        font-size: 0.85rem !important;
    }
    div[data-testid="stMetricValue"] {
        color: #e6edf3 !important;
        font-size: 1.8rem !important;
        font-weight: 700 !important;
    }
    
    /* Sidebar */
    section[data-testid="stSidebar"] {
        background-color: #0d1117;
        border-right: 1px solid #21262d;
    }
    
    /* Headers */
    h1, h2, h3 {
        color: #e6edf3 !important;
    }
    
    /* Critical severity badge */
    .severity-critical {
        background-color: #da3633;
        color: white;
        padding: 2px 8px;
        border-radius: 4px;
        font-weight: bold;
        font-size: 0.8rem;
    }
    .severity-high {
        background-color: #f85149;
        color: white;
        padding: 2px 8px;
        border-radius: 4px;
        font-size: 0.8rem;
    }
    .severity-medium {
        background-color: #d29922;
        color: white;
        padding: 2px 8px;
        border-radius: 4px;
        font-size: 0.8rem;
    }
    .severity-low {
        background-color: #238636;
        color: white;
        padding: 2px 8px;
        border-radius: 4px;
        font-size: 0.8rem;
    }
    
    /* Alert card */
    .alert-card {
        background-color: #161b22;
        border: 1px solid #30363d;
        border-radius: 8px;
        padding: 16px;
        margin: 8px 0;
    }
    .alert-card-critical {
        border-left: 4px solid #da3633;
    }
    .alert-card-high {
        border-left: 4px solid #f85149;
    }
    .alert-card-medium {
        border-left: 4px solid #d29922;
    }
    .alert-card-low {
        border-left: 4px solid #238636;
    }
    
    /* Status bar */
    .status-bar {
        background-color: #161b22;
        border: 1px solid #30363d;
        border-radius: 6px;
        padding: 8px 16px;
        margin: 8px 0;
        font-size: 0.85rem;
    }
    
    /* Dataframe styling */
    .stDataFrame {
        border: 1px solid #30363d;
        border-radius: 8px;
    }
</style>
""", unsafe_allow_html=True)


# ─── Session State Initialization ────────────────────────────────────────────

def init_session_state():
    defaults = {
        "session_id": "session_" + datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S"),
        "events": [],
        "alerts": [],
        "db_initialized": False,
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


init_session_state()

# Initialize database
db = SentinelDB()
analyst = QwenAnalyst()


# ─── Sidebar ─────────────────────────────────────────────────────────────────

with st.sidebar:
    st.markdown("## 🛡️ SentinelAI")
    st.markdown("*AI-Assisted SOC Analysis Platform*")
    st.markdown("---")

    # AI Status
    ai_status = analyst.status_message
    ai_icon = "🟢" if analyst.is_available else "🟡"
    st.markdown(f"<div class='status-bar'>{ai_icon} {ai_status}</div>", unsafe_allow_html=True)

    st.markdown("---")

    # Navigation
    page = st.radio(
        "Navigation",
        ["📊 Dashboard", "📥 Log Import", "🔍 Threat Detection", "📋 Incidents",
         "🤖 AI Analyst", "📄 Reports"],
        label_visibility="collapsed",
    )

    st.markdown("---")

    # Quick stats
    event_count = len(st.session_state.events)
    alert_count = len(st.session_state.alerts)
    st.markdown(f"**Events loaded:** {event_count}")
    st.markdown(f"**Active alerts:** {alert_count}")

    st.markdown("---")
    st.markdown(
        "<small>SentinelAI v1.0 — MVP<br>"
        "Built for SOC analysts</small>",
        unsafe_allow_html=True,
    )


# ─── Page: Dashboard ─────────────────────────────────────────────────────────

def page_dashboard():
    st.markdown("# 📊 Security Operations Dashboard")
    st.markdown("---")

    events = st.session_state.events
    alerts = st.session_state.alerts

    if not events:
        st.info("👈 No events loaded yet. Go to **Log Import** to load sample data or upload your own logs.")
        return

    # KPI Row
    col1, col2, col3, col4, col5 = st.columns(5)

    total_events = len(events)
    total_alerts = len(alerts)
    critical_alerts = sum(1 for a in alerts if a["severity"] == "critical")
    high_alerts = sum(1 for a in alerts if a["severity"] == "high")
    
    # Count incidents from DB
    incidents = db.get_incidents(st.session_state.session_id)
    critical_incidents = sum(1 for i in incidents if i["severity"] in ("critical", "high"))

    col1.metric("Total Events", total_events)
    col2.metric("Total Alerts", total_alerts, delta=f"-{total_alerts}" if total_alerts else None)
    col3.metric("Critical Alerts", critical_alerts)
    col4.metric("High Alerts", high_alerts)
    col5.metric("Open Incidents", len([i for i in incidents if i["status"] == "open"]))

    st.markdown("---")

    # Charts Row
    col_left, col_right = st.columns(2)

    with col_left:
        st.markdown("### Severity Distribution")
        if alerts:
            sev_counts = {}
            for a in alerts:
                s = a["severity"]
                sev_counts[s] = sev_counts.get(s, 0) + 1
            severity_order = ["critical", "high", "medium", "low"]
            colors = {"critical": "#da3633", "high": "#f85149", "medium": "#d29922", "low": "#238636"}
            
            fig_sev = go.Figure(data=[
                go.Bar(
                    x=[s for s in severity_order if s in sev_counts],
                    y=[sev_counts.get(s, 0) for s in severity_order if s in sev_counts],
                    marker_color=[colors.get(s, "#30363d") for s in severity_order if s in sev_counts],
                )
            ])
            fig_sev.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font_color="#c9d1d9",
                height=300,
                margin=dict(l=20, r=20, t=20, b=20),
            )
            st.plotly_chart(fig_sev, use_container_width=True)
        else:
            st.info("No alerts to display.")

    with col_right:
        st.markdown("### Event Timeline")
        if events:
            df_events = pd.DataFrame(events)
            df_events["timestamp"] = pd.to_datetime(df_events["timestamp"], errors="coerce")
            df_events = df_events.dropna(subset=["timestamp"])
            if not df_events.empty:
                df_events["hour"] = df_events["timestamp"].dt.strftime("%Y-%m-%d %H:00")
                timeline = df_events.groupby("hour").size().reset_index(name="count")
                fig_time = px.area(
                    timeline, x="hour", y="count",
                    color_discrete_sequence=["#58a6ff"],
                )
                fig_time.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    font_color="#c9d1d9",
                    height=300,
                    margin=dict(l=20, r=20, t=20, b=20),
                    xaxis_title="Time",
                    yaxis_title="Events",
                )
                st.plotly_chart(fig_time, use_container_width=True)
            else:
                st.info("No valid timestamps in events.")
        else:
            st.info("No events to display.")

    st.markdown("---")

    # Recent Events Table
    st.markdown("### Recent Security Events")
    if events:
        df_display = pd.DataFrame(events[:50])
        display_cols = ["timestamp", "source_ip", "username", "event_type", "severity"]
        available_cols = [c for c in display_cols if c in df_display.columns]
        st.dataframe(
            df_display[available_cols].style.apply(
                lambda x: ["background-color: #da363333" if v == "critical" else
                           "background-color: #f8514922" if v == "high" else
                           "background-color: #d2992222" if v == "medium" else ""
                           for v in x],
                subset=["severity"] if "severity" in df_display.columns else [],
            ),
            use_container_width=True,
            height=350,
        )

    # Top Alerts
    if alerts:
        st.markdown("---")
        st.markdown("### Top Security Alerts")
        for alert in alerts[:5]:
            sev = alert["severity"]
            border_class = f"alert-card-{sev}"
            st.markdown(
                f"<div class='alert-card {border_class}'>"
                f"<strong>[{sev.upper()}]</strong> {alert['rule_name']} "
                f"(Risk: {alert['risk_score']})<br>"
                f"<small>{alert['description'][:200]}</small>"
                f"</div>",
                unsafe_allow_html=True,
            )


# ─── Page: Log Import ────────────────────────────────────────────────────────

def page_log_import():
    st.markdown("# 📥 Security Log Import")
    st.markdown("---")

    tab_sample, tab_upload = st.tabs(["📦 Load Sample Data", "📤 Upload Logs"])

    with tab_sample:
        st.markdown("### Load Synthetic Security Logs")
        st.info("These are synthetic sample logs for demonstration. No real data is used.")

        sample_dir = os.path.join(os.path.dirname(__file__), "data", "sample_logs")
        sample_files = []
        if os.path.exists(sample_dir):
            sample_files = [f for f in os.listdir(sample_dir) if f.endswith((".json", ".csv"))]

        if sample_files:
            selected = st.multiselect(
                "Select sample files to load:",
                sample_files,
                default=sample_files,
            )
            if st.button("🚀 Load Sample Data", type="primary"):
                all_events = []
                for fname in selected:
                    fpath = os.path.join(sample_dir, fname)
                    with open(fpath, "r", encoding="utf-8") as f:
                        content = f.read()
                    events, errors = parse_log_file(fname, content)
                    all_events.extend(events)
                    if errors:
                        st.warning(f"{fname}: {len(errors)} parsing errors")

                st.session_state.events = all_events
                db.insert_events(all_events, st.session_state.session_id)

                # Run detection
                alerts = run_all_rules(all_events)
                st.session_state.alerts = alerts
                for alert in alerts:
                    db.insert_alert(alert, st.session_state.session_id)

                st.success(f"✅ Loaded {len(all_events)} events, detected {len(alerts)} alerts")
                st.rerun()
        else:
            st.warning("No sample files found in data/sample_logs/")

    with tab_upload:
        st.markdown("### Upload Your Log Files")
        st.info("Supported formats: JSON, CSV. Files are processed locally and never sent to external services.")

        uploaded = st.file_uploader(
            "Choose a log file (JSON or CSV)",
            type=["json", "csv"],
            accept_multiple_files=True,
        )

        if uploaded and st.button("📥 Process Uploaded Files", type="primary"):
            all_events = []
            all_errors = []
            for file in uploaded:
                content = file.read().decode("utf-8", errors="replace")
                events, errors = parse_log_file(file.name, content)
                all_events.extend(events)
                all_errors.extend(errors)

            if all_events:
                st.session_state.events = all_events
                db.insert_events(all_events, st.session_state.session_id)

                alerts = run_all_rules(all_events)
                st.session_state.alerts = alerts
                for alert in alerts:
                    db.insert_alert(alert, st.session_state.session_id)

                st.success(f"✅ Processed {len(all_events)} events, detected {len(alerts)} alerts")
            else:
                st.error("No valid events found in uploaded files.")

            if all_errors:
                with st.expander(f"⚠️ {len(all_errors)} parsing issues"):
                    for err in all_errors[:20]:
                        st.text(err)

            if all_events:
                st.rerun()

    # Show current events
    if st.session_state.events:
        st.markdown("---")
        st.markdown("### Currently Loaded Events")
        df = pd.DataFrame(st.session_state.events)
        st.dataframe(df.head(20), use_container_width=True)
        st.caption(f"Showing 20 of {len(st.session_state.events)} events")


# ─── Page: Threat Detection ──────────────────────────────────────────────────

def page_threat_detection():
    st.markdown("# 🔍 Threat Detection Engine")
    st.markdown("---")

    alerts = st.session_state.alerts
    events = st.session_state.events

    if not alerts:
        st.info("No alerts detected. Load events from the **Log Import** page first.")
        return

    # Summary
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total Alerts", len(alerts))
    col2.metric("Critical", sum(1 for a in alerts if a["severity"] == "critical"))
    col3.metric("High", sum(1 for a in alerts if a["severity"] == "high"))
    col4.metric("Max Risk Score", f"{max(a['risk_score'] for a in alerts):.0f}")

    st.markdown("---")

    # Filter
    severity_filter = st.multiselect(
        "Filter by severity:",
        ["critical", "high", "medium", "low"],
        default=["critical", "high", "medium", "low"],
    )
    filtered = [a for a in alerts if a["severity"] in severity_filter]

    # Alert details
    for i, alert in enumerate(filtered):
        sev = alert["severity"]
        border_class = f"alert-card-{sev}"

        with st.expander(
            f"**[{sev.upper()}]** {alert['rule_name']} — Risk: {alert['risk_score']:.0f}",
            expanded=(sev in ("critical", "high")),
        ):
            st.markdown(
                f"<div class='alert-card {border_class}'>"
                f"<strong>Description:</strong> {alert['description']}"
                f"</div>",
                unsafe_allow_html=True,
            )

            st.markdown("**Evidence:**")
            for ev in alert.get("evidence", []):
                st.markdown(f"- {ev}")

            st.markdown("**Recommended Investigation Steps:**")
            for step in alert.get("investigation_steps", []):
                st.markdown(f"- {step}")

            # AI Analysis button
            if analyst.is_available:
                if st.button(f"🤖 Analyze with AI", key=f"ai_alert_{i}"):
                    with st.spinner("Qwen AI is analyzing..."):
                        analysis = analyst.suggest_investigation_steps(alert)
                        st.markdown("### 🤖 AI Analysis")
                        st.markdown(analysis)
            else:
                st.caption("🟡 Configure QWEN_API_KEY for AI-powered analysis")

            # Create incident from alert
            if st.button(f"📋 Create Incident", key=f"incident_{i}"):
                incident = {
                    "title": f"[{sev.upper()}] {alert['rule_name']}",
                    "severity": sev,
                    "status": "open",
                    "description": alert["description"],
                    "alert_ids": [alert.get("id", i)],
                    "investigation_steps": alert.get("investigation_steps", []),
                }
                db.create_incident(incident, st.session_state.session_id)
                st.success("Incident created!")

    # Show related events
    st.markdown("---")
    st.markdown("### Related Events for Alerts")
    alert_event_ids = set()
    for a in alerts:
        alert_event_ids.update(a.get("event_ids", []))

    if alert_event_ids and events:
        related = [events[i] for i in alert_event_ids if i < len(events)]
        if related:
            df_related = pd.DataFrame(related)
            display_cols = ["timestamp", "source_ip", "username", "event_type", "severity"]
            available = [c for c in display_cols if c in df_related.columns]
            st.dataframe(df_related[available], use_container_width=True)


# ─── Page: Incidents ─────────────────────────────────────────────────────────

def page_incidents():
    st.markdown("# 📋 Incident Management")
    st.markdown("---")

    # Create new incident
    with st.expander("➕ Create New Incident", expanded=False):
        with st.form("new_incident_form"):
            title = st.text_input("Incident Title *", placeholder="e.g., Brute-Force Attack from External IP")
            col1, col2 = st.columns(2)
            with col1:
                severity = st.selectbox("Severity", ["critical", "high", "medium", "low"])
            with col2:
                status = st.selectbox("Status", ["open", "investigating", "contained", "closed"])
            description = st.text_area("Description", placeholder="Describe the incident...")
            submitted = st.form_submit_button("Create Incident", type="primary")

            if submitted and title:
                incident = {
                    "title": title,
                    "severity": severity,
                    "status": status,
                    "description": description,
                }
                inc_id = db.create_incident(incident, st.session_state.session_id)
                st.success(f"Incident #{inc_id} created!")
                st.rerun()

    st.markdown("---")

    # Filter
    col1, col2 = st.columns(2)
    with col1:
        status_filter = st.multiselect("Filter by status:", ["open", "investigating", "contained", "closed"], default=["open", "investigating", "contained", "closed"])
    with col2:
        sev_filter = st.multiselect("Filter by severity:", ["critical", "high", "medium", "low"], default=["critical", "high", "medium", "low"])

    incidents = db.get_incidents(st.session_state.session_id)
    filtered_incidents = [
        i for i in incidents
        if i["status"] in status_filter and i["severity"] in sev_filter
    ]

    if not filtered_incidents:
        st.info("No incidents match the current filters.")
        return

    st.markdown(f"**{len(filtered_incidents)} incident(s) found**")

    for inc in filtered_incidents:
        sev = inc["severity"]
        status_emoji = {"open": "🔴", "investigating": "🟡", "contained": "🟠", "closed": "🟢"}.get(inc["status"], "⚪")

        with st.expander(f"{status_emoji} #{inc['id']} — {inc['title']} [{sev.upper()}]"):
            col_left, col_right = st.columns([2, 1])

            with col_left:
                st.markdown(f"**Description:** {inc.get('description', 'N/A')}")
                st.markdown(f"**Created:** {inc.get('created_at', 'N/A')}")
                st.markdown(f"**Updated:** {inc.get('updated_at', 'N/A')}")

                if inc.get("ai_analysis"):
                    st.markdown("---")
                    st.markdown("**🤖 AI Analysis:**")
                    st.markdown(inc["ai_analysis"])

                steps = inc.get("investigation_steps", "[]")
                if isinstance(steps, str):
                    try:
                        steps = json.loads(steps)
                    except json.JSONDecodeError:
                        steps = []
                if steps:
                    st.markdown("**Investigation Steps:**")
                    for step in steps:
                        st.markdown(f"- {step}")

            with col_right:
                new_status = st.selectbox(
                    "Update Status",
                    ["open", "investigating", "contained", "closed"],
                    index=["open", "investigating", "contained", "closed"].index(inc["status"]),
                    key=f"status_{inc['id']}",
                )
                if new_status != inc["status"]:
                    db.update_incident(inc["id"], {"status": new_status}, st.session_state.session_id)
                    st.success("Status updated!")
                    st.rerun()

                # AI Analysis button
                if analyst.is_available:
                    if st.button("🤖 AI Analyze", key=f"ai_inc_{inc['id']}"):
                        with st.spinner("Qwen AI is analyzing..."):
                            related_alerts = st.session_state.alerts
                            related_events = st.session_state.events
                            analysis = analyst.explain_incident(inc, related_alerts, related_events)
                            db.update_incident(
                                inc["id"],
                                {"ai_analysis": analysis},
                                st.session_state.session_id,
                            )
                            st.rerun()


# ─── Page: AI Analyst ────────────────────────────────────────────────────────

def page_ai_analyst():
    st.markdown("# 🤖 Qwen AI Security Analyst")
    st.markdown("---")

    # Status
    if analyst.is_available:
        st.success(f"✅ {analyst.status_message}")
    else:
        st.warning(f"⚠️ {analyst.status_message}")
        st.markdown(
            "To enable AI analysis:\n"
            "1. Copy `.env.example` to `.env`\n"
            "2. Add your Qwen API key\n"
            "3. Restart the application\n\n"
            "The rest of the application works normally without AI."
        )

    st.markdown("---")

    if not st.session_state.events:
        st.info("Load events first from the **Log Import** page.")
        return

    events = st.session_state.events
    alerts = st.session_state.alerts

    # Activity Summary
    st.markdown("### 📊 Security Activity Summary")
    if st.button("Generate Summary", type="primary"):
        with st.spinner("Analyzing activity..."):
            summary = analyst.summarize_activity(events, alerts)
            st.markdown(summary)

    st.markdown("---")

    # Alert Analysis
    st.markdown("### 🔍 Analyze Specific Alert")
    if alerts:
        alert_options = {f"[{a['severity'].upper()}] {a['rule_name']}": i for i, a in enumerate(alerts)}
        selected_alert_name = st.selectbox("Select alert:", list(alert_options.keys()))
        selected_alert = alerts[alert_options[selected_alert_name]]

        if st.button("🤖 Analyze Alert", type="primary"):
            with st.spinner("Qwen AI is analyzing..."):
                analysis = analyst.suggest_investigation_steps(selected_alert)
                st.markdown("### Analysis Result")
                st.markdown(analysis)
    else:
        st.info("No alerts to analyze.")

    st.markdown("---")

    # Custom Query
    st.markdown("### 💬 Custom Security Query")
    query = st.text_area(
        "Ask a question about the current security events:",
        placeholder="e.g., What are the most concerning patterns in these logs?",
    )
    if st.button("Submit Query") and query:
        if analyst.is_available:
            with st.spinner("Thinking..."):
                context = f"Events ({len(events)} total):\n"
                for e in events[:20]:
                    context += f"- [{e.get('timestamp','')}] {e.get('event_type','')} from {e.get('source_ip','')} user={e.get('username','')}\n"
                if alerts:
                    context += f"\nAlerts ({len(alerts)}):\n"
                    for a in alerts[:10]:
                        context += f"- [{a['severity'].upper()}] {a['rule_name']}: {a['description'][:100]}\n"

                from openai import OpenAI
                client = OpenAI(api_key=analyst.api_key, base_url=analyst.base_url)
                response = client.chat.completions.create(
                    model=analyst.model,
                    messages=[
                        {"role": "system", "content": "You are a senior SOC analyst. Answer based ONLY on the provided evidence. Never invent data."},
                        {"role": "user", "content": f"Context:\n{context}\n\nQuestion: {query}"},
                    ],
                    max_tokens=1000,
                    temperature=0.3,
                )
                st.markdown(response.choices[0].message.content)
        else:
            st.warning("AI not available. Configure QWEN_API_KEY to use this feature.")


# ─── Page: Reports ───────────────────────────────────────────────────────────

def page_reports():
    st.markdown("# 📄 Reports & Exports")
    st.markdown("---")

    events = st.session_state.events
    alerts = st.session_state.alerts
    incidents = db.get_incidents(st.session_state.session_id)

    if not events and not alerts:
        st.info("No data to export. Load events first.")
        return

    tab_incident, tab_alerts, tab_events = st.tabs(["Incident Report", "Export Alerts", "Export Events"])

    with tab_incident:
        st.markdown("### Generate Incident Report")
        if incidents:
            inc_options = {f"#{i['id']} — {i['title']}": i for i in incidents}
            selected_name = st.selectbox("Select incident:", list(inc_options.keys()))
            selected_inc = inc_options[selected_name]

            if st.button("📄 Generate Report", type="primary"):
                with st.spinner("Generating report..."):
                    ai_analysis = selected_inc.get("ai_analysis", "")
                    related_alerts = alerts[:5] if alerts else []
                    related_events = events[:20] if events else []
                    report = generate_incident_report_md(selected_inc, related_alerts, related_events, ai_analysis)
                    st.markdown(report)

                    st.download_button(
                        "📥 Download Report (Markdown)",
                        report,
                        file_name=f"incident_report_{selected_inc['id']}_{datetime.now(timezone.utc).strftime('%Y%m%d')}.md",
                        mime="text/markdown",
                    )
        else:
            st.info("No incidents created yet. Create one from the Incidents page.")

    with tab_alerts:
        st.markdown("### Export Alerts to CSV")
        if alerts:
            csv_data = export_alerts_csv(alerts)
            st.dataframe(pd.read_csv(io.StringIO(csv_data)), use_container_width=True)
            st.download_button(
                "📥 Download Alerts CSV",
                csv_data,
                file_name=f"sentinelai_alerts_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv",
            )
        else:
            st.info("No alerts to export.")

    with tab_events:
        st.markdown("### Export Events to CSV")
        if events:
            csv_data = export_events_csv(events)
            st.dataframe(pd.read_csv(io.StringIO(csv_data)), use_container_width=True)
            st.download_button(
                "📥 Download Events CSV",
                csv_data,
                file_name=f"sentinelai_events_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv",
            )
        else:
            st.info("No events to export.")


# ─── Router ──────────────────────────────────────────────────────────────────

pages = {
    "📊 Dashboard": page_dashboard,
    "📥 Log Import": page_log_import,
    "🔍 Threat Detection": page_threat_detection,
    "📋 Incidents": page_incidents,
    "🤖 AI Analyst": page_ai_analyst,
    "📄 Reports": page_reports,
}

if page in pages:
    pages[page]()
else:
    page_dashboard()
