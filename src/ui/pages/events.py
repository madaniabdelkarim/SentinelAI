"""SentinelAI — Event Explorer page (import + browse + inspect)."""

from __future__ import annotations

import json

import pandas as pd
import streamlit as st

from src.analysis.log_parser import KNOWN_EVENT_TYPES, parse_log_file
from src.analysis.report_generator import export_events_csv
from src.config import PROJECT_ROOT
from src.ui.context import AppContext, import_events, load_events
from src.ui.theme import empty_state, page_header

_PAGE_SIZE = 100


def _import_tab(ctx: AppContext) -> None:
    tab_sample, tab_upload = st.tabs(["Sample data (synthetic)", "Upload logs"])

    with tab_sample:
        st.info("Bundled logs are synthetic demonstration data. No real personal data is included.")
        sample_dir = PROJECT_ROOT / "data" / "sample_logs"
        sample_files = sorted(
            f.name for f in sample_dir.glob("*") if f.suffix in (".json", ".csv")
        ) if sample_dir.exists() else []
        if not sample_files:
            st.warning("No sample files found in data/sample_logs/.")
        else:
            selected = st.multiselect("Sample files", sample_files, default=sample_files)
            if st.button("Load sample data", type="primary", disabled=not selected):
                all_events, all_errors = [], []
                for fname in selected:
                    content = (sample_dir / fname).read_text(encoding="utf-8")
                    events, errors = parse_log_file(fname, content)
                    all_events.extend(events)
                    all_errors.extend(f"{fname}: {e}" for e in errors)
                count, alert_count, rule_errors = import_events(ctx, all_events)
                st.session_state["import_errors"] = all_errors + rule_errors
                st.success(f"Loaded {count} events — {alert_count} alerts detected.")
                st.rerun()

    with tab_upload:
        st.info(
            "Supported: JSON, CSV (max 5 MB / 20,000 events per import). "
            "Files are processed locally. Nothing is sent to external services "
            "unless you explicitly use AI analysis or external threat intel."
        )
        uploaded = st.file_uploader("Log files", type=["json", "csv"], accept_multiple_files=True)
        if uploaded and st.button("Process uploaded files", type="primary"):
            all_events, all_errors = [], []
            for file in uploaded:
                content = file.read().decode("utf-8", errors="replace")
                events, errors = parse_log_file(file.name, content)
                all_events.extend(events)
                all_errors.extend(f"{file.name}: {e}" for e in errors)
            if all_events:
                count, alert_count, rule_errors = import_events(ctx, all_events)
                st.session_state["import_errors"] = all_errors + rule_errors
                st.success(f"Processed {count} events — {alert_count} alerts detected.")
                st.rerun()
            else:
                st.session_state["import_errors"] = all_errors
                st.error("No valid events found in the uploaded files.")

    errors = st.session_state.get("import_errors", [])
    if errors:
        with st.expander(f"Import / rule notices ({len(errors)})"):
            for err in errors[:50]:
                st.text(err)


def render(ctx: AppContext) -> None:
    page_header("Event Explorer", "Import security logs, then browse and inspect normalized events.")

    tab_browse, tab_import = st.tabs(["Browse events", "Import"])
    with tab_import:
        _import_tab(ctx)

    with tab_browse:
        events = load_events(ctx)
        if not events:
            empty_state("No events in this workspace", "Use the Import tab to load sample data or upload logs.")
            return

        type_counts = ctx.db.event_type_counts(ctx.session_id)
        f1, f2, f3 = st.columns(3)
        with f1:
            type_options = ["(all)"] + sorted(set(type_counts) | KNOWN_EVENT_TYPES)
            event_type = st.selectbox("Event type", type_options)
        with f2:
            severity = st.selectbox("Severity", ["(all)", "critical", "high", "medium", "low", "info"])
        with f3:
            search = st.text_input("Search (IP, user, description)", "")

        page_key = "event_page"
        if page_key not in st.session_state:
            st.session_state[page_key] = 0
        nav1, nav2, nav3 = st.columns([1, 1, 4])
        if nav1.button("◀ Previous", disabled=st.session_state[page_key] == 0):
            st.session_state[page_key] -= 1
            st.rerun()
        if nav2.button("Next ▶"):
            st.session_state[page_key] += 1
            st.rerun()

        rows = ctx.db.get_events(
            ctx.session_id,
            limit=_PAGE_SIZE,
            offset=st.session_state[page_key] * _PAGE_SIZE,
            event_type=None if event_type == "(all)" else event_type,
            severity=None if severity == "(all)" else severity,
            search=search or None,
        )
        if not rows and st.session_state[page_key] > 0:
            st.session_state[page_key] = 0
            st.rerun()

        total = ctx.db.count_events(ctx.session_id)
        nav3.caption(
            f"Page {st.session_state[page_key] + 1} · showing {len(rows)} rows · {total} events in workspace"
        )

        if rows:
            df = pd.DataFrame(rows)
            cols = [c for c in ("id", "timestamp", "event_type", "source_ip", "destination_ip", "username", "severity") if c in df.columns]
            st.dataframe(df[cols], use_container_width=True, hide_index=True, height=380)

            st.markdown("#### Inspect event")
            ids = [r["id"] for r in rows]
            selected_id = st.selectbox("Event DB id", ids)
            event = next(r for r in rows if r["id"] == selected_id)
            st.json(event.get("raw_data", {}), expanded=False)
            st.caption(f"Normalized: {json.dumps({k: v for k, v in event.items() if k not in ('raw_data',)}, default=str)[:800]}")

            st.download_button(
                "Export current page (CSV)",
                export_events_csv(rows),
                file_name="sentinelai_events_page.csv",
                mime="text/csv",
            )
        else:
            st.info("No events match the current filters.")
