"""
SentinelAI — SOC theme.

Original dark SOC interface inspired by the IBM Carbon Design System
(https://carbondesignsystem.com/): Gray-100 background, 2x spacing grid,
productive type hierarchy, square-ish controls, restrained accent blue.
No proprietary assets or logos are used.

Accessibility: severity is ALWAYS communicated with a text label and a
distinct symbol, never by color alone. Contrast ratios follow Carbon's
dark-theme token pairings.
"""

from __future__ import annotations

import html

import streamlit as st

# Carbon-inspired dark tokens
TOKENS = {
    "bg": "#161616",          # gray-100
    "layer": "#262626",       # gray-90
    "layer_hover": "#333333",
    "border": "#393939",      # gray-80
    "border_strong": "#525252",
    "text": "#f4f4f4",        # gray-10
    "text_muted": "#c6c6c6",  # gray-30
    "text_subtle": "#8d8d8d", # gray-50
    "accent": "#0f62fe",      # blue-60
    "accent_hover": "#0353e9",
    "link": "#78a9ff",        # blue-40
}

SEVERITY_STYLES = {
    # symbol + label guarantee non-color communication
    "critical": {"symbol": "■", "label": "CRITICAL", "bg": "#da1e28", "fg": "#ffffff"},
    "high": {"symbol": "▲", "label": "HIGH", "bg": "#ff832b", "fg": "#161616"},
    "medium": {"symbol": "◆", "label": "MEDIUM", "bg": "#f1c21b", "fg": "#161616"},
    "low": {"symbol": "●", "label": "LOW", "bg": "#42be65", "fg": "#161616"},
    "info": {"symbol": "○", "label": "INFO", "bg": "#4589ff", "fg": "#161616"},
}

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600&family=IBM+Plex+Mono&display=swap');

:root {
  --sa-bg: #161616; --sa-layer: #262626; --sa-border: #393939;
  --sa-text: #f4f4f4; --sa-muted: #c6c6c6; --sa-accent: #0f62fe;
}

.stApp { background-color: var(--sa-bg); color: var(--sa-text);
  font-family: 'IBM Plex Sans', 'Segoe UI', system-ui, sans-serif; }

section[data-testid="stSidebar"] { background-color: #1c1c1c;
  border-right: 1px solid var(--sa-border); }
section[data-testid="stSidebar"] * { font-family: 'IBM Plex Sans', 'Segoe UI', sans-serif; }

h1 { font-size: 1.75rem; font-weight: 600; letter-spacing: 0; color: var(--sa-text); }
h2 { font-size: 1.25rem; font-weight: 600; color: var(--sa-text); }
h3 { font-size: 1.05rem; font-weight: 600; color: var(--sa-text); }
p, li, span, label { color: var(--sa-text); }
small, .stCaption { color: var(--sa-muted) !important; }
code, pre { font-family: 'IBM Plex Mono', monospace; background: var(--sa-layer); }

div[data-testid="stMetric"] { background-color: var(--sa-layer);
  border: 1px solid var(--sa-border); border-radius: 2px; padding: 16px; }
div[data-testid="stMetricLabel"] { color: var(--sa-muted) !important; font-size: 0.8rem !important; }
div[data-testid="stMetricValue"] { color: var(--sa-text) !important; font-weight: 600 !important; }

.stButton > button, .stDownloadButton > button {
  border-radius: 2px; border: 1px solid var(--sa-border);
  background-color: var(--sa-layer); color: var(--sa-text); font-weight: 500; }
.stButton > button[kind="primary"], .stDownloadButton > button[kind="primary"] {
  background-color: var(--sa-accent); border-color: var(--sa-accent); color: #ffffff; }
.stButton > button:hover { border-color: #78a9ff; color: #ffffff; }

div[data-testid="stExpander"] { background-color: var(--sa-layer);
  border: 1px solid var(--sa-border); border-radius: 2px; }
div[data-testid="stExpander"] summary { font-weight: 500; }

.stDataFrame, div[data-testid="stTable"] { border: 1px solid var(--sa-border); border-radius: 2px; }

div[data-baseweb="select"] > div, div[data-baseweb="input"] > div,
div[data-baseweb="textarea"] > div { background-color: var(--sa-layer);
  border-color: var(--sa-border); border-radius: 2px; }

button[data-baseweb="tab"] { color: var(--sa-muted); font-weight: 500; }
button[data-baseweb="tab"][aria-selected="true"] { color: var(--sa-text); }

hr { border-color: var(--sa-border); }
a { color: #78a9ff; }

.sa-badge { display: inline-block; padding: 2px 8px; border-radius: 2px;
  font-size: 0.72rem; font-weight: 600; letter-spacing: 0.04em;
  font-family: 'IBM Plex Sans', sans-serif; }
.sa-chip { display: inline-block; padding: 2px 8px; border-radius: 2px;
  font-size: 0.72rem; border: 1px solid var(--sa-border); color: var(--sa-muted);
  background: var(--sa-layer); }
.sa-card { background-color: var(--sa-layer); border: 1px solid var(--sa-border);
  border-radius: 2px; padding: 16px; margin: 8px 0; }
.sa-card-critical { border-left: 4px solid #da1e28; }
.sa-card-high { border-left: 4px solid #ff832b; }
.sa-card-medium { border-left: 4px solid #f1c21b; }
.sa-card-low { border-left: 4px solid #42be65; }
.sa-empty { background-color: var(--sa-layer); border: 1px dashed var(--sa-border);
  border-radius: 2px; padding: 32px; text-align: left; color: var(--sa-muted); }
.sa-statusbar { background-color: var(--sa-layer); border: 1px solid var(--sa-border);
  border-radius: 2px; padding: 8px 16px; font-size: 0.82rem; color: var(--sa-muted); }
.sa-page-sub { color: var(--sa-muted); font-size: 0.9rem; margin-top: -8px; }
</style>
"""


def inject_theme() -> None:
    st.markdown(_CSS, unsafe_allow_html=True)


def severity_badge(severity: str) -> str:
    style = SEVERITY_STYLES.get(severity, SEVERITY_STYLES["info"])
    return (
        f"<span class='sa-badge' style='background:{style['bg']};color:{style['fg']}'>"
        f"{style['symbol']} {style['label']}</span>"
    )


def confidence_chip(confidence: str) -> str:
    return f"<span class='sa-chip'>confidence: {html.escape(str(confidence))}</span>"


def page_header(title: str, subtitle: str = "") -> None:
    st.markdown(f"# {title}")
    if subtitle:
        st.markdown(f"<p class='sa-page-sub'>{html.escape(subtitle)}</p>", unsafe_allow_html=True)
    st.markdown("---")


def empty_state(title: str, message: str) -> None:
    st.markdown(
        f"<div class='sa-empty'><strong>{html.escape(title)}</strong><br>"
        f"{html.escape(message)}</div>",
        unsafe_allow_html=True,
    )


def status_bar(text: str) -> None:
    st.markdown(f"<div class='sa-statusbar'>{html.escape(text)}</div>", unsafe_allow_html=True)


def mitre_panel(alert: dict) -> None:
    """Render the MITRE ATT&CK mapping for an alert."""
    techniques = alert.get("mitre", [])
    if not techniques:
        st.caption("No MITRE ATT&CK mapping for this rule.")
        return
    st.markdown("**MITRE ATT&CK mapping**")
    for tech in techniques:
        st.markdown(
            f"- [{tech['technique_id']} — {tech['technique_name']}]({tech['reference_url']}) "
            f"· tactic(s): {', '.join(tech.get('tactics', []))}"
        )
    st.caption("Source: MITRE ATT&CK Enterprise (attack.mitre.org). Match ≠ proof.")
