"""SentinelAI — Settings & Configuration page."""

from __future__ import annotations

import streamlit as st

from src.config import save_local_config
from src.ui.context import AppContext, clear_workspace
from src.ui.theme import page_header


def render(ctx: AppContext) -> None:
    page_header("Settings & Configuration", "Detection thresholds, AI provider, threat intel, retention and workspace.")
    cfg = ctx.cfg

    tab_det, tab_ai, tab_intel, tab_data = st.tabs(["Detection", "AI provider", "Threat intel", "Data & workspace"])

    with tab_det:
        st.markdown("Changes are saved to `config.local.json` (gitignored) and apply to future imports.")
        with st.form("detection_settings"):
            c1, c2 = st.columns(2)
            d = cfg.detection
            bf_threshold = c1.number_input("Brute-force threshold (failures)", 2, 100, d.brute_force_threshold)
            bf_window = c2.number_input("Brute-force window (minutes)", 1, 1440, d.brute_force_window_minutes)
            bf_high = c1.number_input("High severity at ≥ failures", 3, 200, d.brute_force_high_threshold)
            bf_crit = c2.number_input("Critical severity at ≥ failures", 5, 500, d.brute_force_critical_threshold)
            spray_accounts = c1.number_input("Spraying: min distinct accounts", 2, 50, d.spraying_min_accounts)
            spray_fails = c2.number_input("Spraying: min failures per account", 1, 20, d.spraying_min_failures_per_account)
            streak = c1.number_input("Success-after-failures: min failures", 2, 50, d.auth_failure_streak_threshold)
            auth_window = c2.number_input("Auth anomaly window (minutes)", 1, 1440, d.auth_window_minutes)
            multi_ip = c1.number_input("Multi-IP threshold (distinct IPs)", 2, 20, d.multi_ip_threshold)
            off_enabled = c2.checkbox("Off-hours login detection", value=d.off_hours_detection_enabled)
            off_start = c1.number_input("Off-hours start (hour)", 0, 23, d.off_hours_start)
            off_end = c2.number_input("Off-hours end (hour)", 0, 23, d.off_hours_end)
            out_volume = c1.number_input("Outbound volume threshold", 5, 1000, d.outbound_volume_threshold)
            out_window = c2.number_input("Outbound window (minutes)", 1, 1440, d.outbound_window_minutes)
            ports_text = st.text_input("Suspicious destination ports (comma-separated)",
                                       value=", ".join(str(p) for p in d.suspicious_ports))
            sigma_enabled = st.checkbox("Enable Sigma-subset rules (rules/sigma/)", value=d.sigma_enabled)
            if st.form_submit_button("Save detection settings", type="primary"):
                d.brute_force_threshold = int(bf_threshold)
                d.brute_force_window_minutes = int(bf_window)
                d.brute_force_high_threshold = int(bf_high)
                d.brute_force_critical_threshold = int(bf_crit)
                d.spraying_min_accounts = int(spray_accounts)
                d.spraying_min_failures_per_account = int(spray_fails)
                d.auth_failure_streak_threshold = int(streak)
                d.auth_window_minutes = int(auth_window)
                d.multi_ip_threshold = int(multi_ip)
                d.off_hours_detection_enabled = bool(off_enabled)
                d.off_hours_start = int(off_start)
                d.off_hours_end = int(off_end)
                d.outbound_volume_threshold = int(out_volume)
                d.outbound_window_minutes = int(out_window)
                try:
                    d.suspicious_ports = [int(p.strip()) for p in ports_text.split(",") if p.strip()]
                except ValueError:
                    st.error("Ports must be integers.")
                    st.stop()
                d.sigma_enabled = bool(sigma_enabled)
                save_local_config(cfg)
                st.success("Saved. New imports will use these settings.")
                st.rerun()

    with tab_ai:
        st.markdown(
            "API keys are read from environment variables only (`.env`) and are never "
            "displayed, stored in config files, or logged."
        )
        key_status = "configured" if cfg.ai.api_key else "NOT configured"
        st.markdown(
            f"- Provider: `{cfg.ai.provider}` · Model: `{cfg.ai.model}`\n"
            f"- Base URL: `{cfg.ai.base_url}`\n"
            f"- API key ({cfg.ai.api_key_env}): **{key_status}**\n"
            f"- Timeout: {cfg.ai.timeout_seconds:.0f}s · max tokens: {cfg.ai.max_tokens}"
        )
        with st.form("ai_settings"):
            model = st.text_input("Model", value=cfg.ai.model)
            base_url = st.text_input("Base URL (OpenAI-compatible)", value=cfg.ai.base_url)
            timeout = st.number_input("Timeout (seconds)", 5, 300, int(cfg.ai.timeout_seconds))
            if st.form_submit_button("Save AI settings"):
                cfg.ai.model = model.strip() or cfg.ai.model
                cfg.ai.base_url = base_url.strip() or cfg.ai.base_url
                cfg.ai.timeout_seconds = float(timeout)
                save_local_config(cfg)
                st.success("Saved. Restart the app to reinitialize the AI client.")
                st.rerun()

    with tab_intel:
        st.markdown(
            "External providers send the queried IP to third-party services. They require "
            "an API key in `.env` **and** the explicit opt-in below. Offline/mock providers "
            "never transmit anything."
        )
        st.markdown(
            f"- VirusTotal key: {'configured' if cfg.intel.virustotal_api_key else 'not configured'}\n"
            f"- AbuseIPDB key: {'configured' if cfg.intel.abuseipdb_api_key else 'not configured'}"
        )
        with st.form("intel_settings"):
            local_enabled = st.checkbox("Local offline indicators", value=cfg.intel.local_enabled)
            mock_enabled = st.checkbox("Mock provider (synthetic demo results)", value=cfg.intel.mock_enabled)
            allow_external = st.checkbox("Allow external providers (explicit opt-in)", value=cfg.intel.allow_external)
            vt_enabled = st.checkbox("VirusTotal (requires key)", value=cfg.intel.virustotal_enabled)
            abuse_enabled = st.checkbox("AbuseIPDB (requires key)", value=cfg.intel.abuseipdb_enabled)
            if st.form_submit_button("Save threat-intel settings"):
                cfg.intel.local_enabled = bool(local_enabled)
                cfg.intel.mock_enabled = bool(mock_enabled)
                cfg.intel.allow_external = bool(allow_external)
                cfg.intel.virustotal_enabled = bool(vt_enabled)
                cfg.intel.abuseipdb_enabled = bool(abuse_enabled)
                save_local_config(cfg)
                st.success("Saved.")
                st.rerun()

    with tab_data:
        st.markdown("### Retention")
        st.caption(
            "Events and alerts older than the retention window are purged on demand. "
            "Incidents are only purged when CLOSED and older than the window."
        )
        with st.form("retention_settings"):
            retention = st.number_input("Retention (days)", 1, 3650, cfg.retention_days)
            analyst_name = st.text_input("Analyst name (used in notes/audit)", value=cfg.analyst_name)
            if st.form_submit_button("Save retention settings"):
                cfg.retention_days = int(retention)
                cfg.analyst_name = analyst_name.strip()[:64] or "analyst"
                save_local_config(cfg)
                st.success("Saved.")
                st.rerun()
        confirm_purge = st.checkbox("I confirm deletion of data older than the retention window")
        if st.button("Purge old data now", disabled=not confirm_purge):
            deleted = ctx.db.purge_old_data(cfg.retention_days, ctx.session_id)
            st.success(f"Purged: {deleted['events']} events, {deleted['alerts']} alerts, {deleted['incidents']} closed incidents.")
            st.rerun()

        st.markdown("### Workspace")
        st.caption("Clears all events, alerts and incidents in the current workspace. Irreversible.")
        confirm_clear = st.checkbox("I confirm clearing the entire workspace")
        if st.button("Clear workspace", disabled=not confirm_clear):
            clear_workspace(ctx)
            st.success("Workspace cleared.")
            st.rerun()
