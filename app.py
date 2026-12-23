"""
SentinelAI — AI-Assisted SOC Investigation Platform.

Entry point. Presentation lives in src/ui/pages; business logic in
src/detection, src/analysis, src/ai, src/intel; persistence in src/database.

Run:  streamlit run app.py
"""

from __future__ import annotations

import logging
import os
import sys

import streamlit as st
from dotenv import load_dotenv

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)

from src.ui.context import build_context, load_alerts, load_events  # noqa: E402
from src.ui.pages import (  # noqa: E402
    ai_analyst,
    detections,
    events,
    incidents,
    overview,
    reports,
    settings,
)
from src.ui.theme import inject_theme, status_bar  # noqa: E402

st.set_page_config(
    page_title="SentinelAI — SOC Investigation Platform",
    page_icon="🛡",
    layout="wide",
    initial_sidebar_state="expanded",
)

inject_theme()
ctx = build_context()

PAGES = {
    "SOC Overview": overview,
    "Event Explorer": events,
    "Detection Center": detections,
    "Incident Investigation": incidents,
    "AI Analyst": ai_analyst,
    "Reports": reports,
    "Settings": settings,
}

with st.sidebar:
    st.markdown("## SentinelAI")
    st.caption("SOC Investigation & Security Analytics")
    st.markdown("---")
    ai_icon = "●" if ctx.analyst.is_available else "○"
    status_bar(f"{ai_icon} {ctx.analyst.status_message}")
    st.markdown("---")
    page = st.radio("Navigation", list(PAGES.keys()), label_visibility="collapsed")
    st.markdown("---")
    st.caption(f"Workspace: {ctx.session_id}")
    st.caption(f"Events: {len(load_events(ctx))} · Alerts: {len(load_alerts(ctx))}")
    st.markdown("---")
    st.caption(
        "SentinelAI v2.0 — educational research project.\n"
        "Not a certified production SIEM."
    )

PAGES[page].render(ctx)
