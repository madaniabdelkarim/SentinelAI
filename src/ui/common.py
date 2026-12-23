"""SentinelAI — shared UI helpers (AI consent, enrichment display)."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from src.ui.context import AppContext, ai_disclosure, enrichments_to_dicts


def ai_consent(ctx: AppContext, key: str) -> bool:
    """Explicit, informed consent before any external AI transmission."""
    with st.expander("AI data-transmission notice", expanded=False):
        st.write(ai_disclosure(ctx))
    return st.checkbox(
        "I understand excerpts will be sent to the configured AI provider",
        key=key,
        value=st.session_state.get("ai_consent_global", False),
    )


def remember_consent(key: str) -> None:
    st.session_state["ai_consent_global"] = bool(st.session_state.get(key, False))


def render_enrichments(enrichments: list) -> None:
    if not enrichments:
        st.info("No enrichment results.")
        return
    df = pd.DataFrame(enrichments_to_dicts(enrichments))
    cols = ["indicator", "provider", "verdict", "confidence", "detail"]
    st.dataframe(df[cols], use_container_width=True, hide_index=True)
    st.caption(
        "Reputation verdicts are third-party reports or synthetic demo data — "
        "not confirmation of malicious activity. Mock/offline sources are labeled."
    )


def intel_disclosure(ctx: AppContext) -> None:
    if ctx.intel.external_active:
        st.warning(
            "External threat-intel providers are ENABLED: the queried IP address "
            "will be sent to VirusTotal/AbuseIPDB. Only query indicators you are "
            "authorized to share."
        )
    else:
        st.caption(
            f"Active providers: {', '.join(ctx.intel.provider_names()) or 'none'} "
            "(offline/mock only — no data leaves this machine)."
        )
