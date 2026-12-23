"""TraceBack - Digital Forensics & Post-Incident Analysis Platform."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import pandas as pd
import plotly.express as px
import streamlit as st

from core.correlation import CorrelationConfig
from core.detection import DetectionConfig
from core.ingestion import IngestionError, RawUploadedInput
from core.normalizer import sanitize_display_text
from core.pipeline import InvestigationConfig, InvestigationResult, TraceBackPipeline
from core.reporting import export_events_csv, export_findings_csv, export_report_json

SEVERITY_COLORS: dict[str, str] = {
    "critical": "#ef4444",
    "high": "#f97316",
    "medium": "#eab308",
    "low": "#38bdf8",
    "info": "#64748b",
}

SAMPLE_LOG_DIR = Path(__file__).parent / "sample_logs"

st.set_page_config(
    page_title="TraceBack | DFIR Post-Incident Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Static UI styling only; never inject untrusted log content into HTML.
st.markdown(
    """
    <style>
        .block-container {
            padding-top: 1.5rem;
            padding-bottom: 2rem;
        }
        div[data-testid="stMetric"] {
            background-color: #111827;
            border: 1px solid #1f2937;
            border-radius: 10px;
            padding: 0.9rem 1rem;
        }
        div[data-testid="stExpander"] {
            background-color: #0f172a;
            border: 1px solid #1e293b;
            border-radius: 8px;
        }
        .tb-header {
            border-bottom: 1px solid #1f2937;
            padding-bottom: 0.75rem;
            margin-bottom: 1.25rem;
        }
    </style>
    """,
    unsafe_allow_html=True,
)


def _load_sample_inputs() -> list[RawUploadedInput]:
    inputs: list[RawUploadedInput] = []
    if not SAMPLE_LOG_DIR.exists():
        return inputs
    for path in sorted(SAMPLE_LOG_DIR.iterdir()):
        if path.is_file():
            inputs.append(RawUploadedInput(filename=path.name, content_bytes=path.read_bytes()))
    return inputs


def _init_session_state() -> None:
    if "raw_inputs" not in st.session_state:
        st.session_state["raw_inputs"] = []
    if "input_origin" not in st.session_state:
        st.session_state["input_origin"] = "none"


def _render_sidebar() -> tuple[list[RawUploadedInput], InvestigationConfig]:
    st.sidebar.title("🛡️ TraceBack DFIR")
    st.sidebar.caption("Rule-Based Post-Incident Analysis Platform")

    uploaded_files = st.sidebar.file_uploader(
        "Upload Collected Log Evidence",
        accept_multiple_files=True,
        help="Supported: Linux auth.log/secure, syslog, Apache access logs. Uploaded files are treated as untrusted plain text and never executed.",
    )

    col_sample, col_clear = st.sidebar.columns(2)
    with col_sample:
        if st.button("Load Sample Logs", use_container_width=True):
            st.session_state["raw_inputs"] = _load_sample_inputs()
            st.session_state["input_origin"] = "sample"
    with col_clear:
        if st.button("Clear Evidence", use_container_width=True):
            st.session_state["raw_inputs"] = []
            st.session_state["input_origin"] = "none"

    if uploaded_files:
        st.session_state["raw_inputs"] = [
            RawUploadedInput(filename=f.name, content_bytes=f.getvalue())
            for f in uploaded_files
        ]
        st.session_state["input_origin"] = "upload"

    st.sidebar.divider()
    with st.sidebar.expander("Rule & Correlation Settings", expanded=False):
        failure_threshold = st.number_input("Rule 1: Auth failure threshold", min_value=2, max_value=100, value=5)
        failure_window = st.number_input("Rule 1: Auth failure window (min)", min_value=1, max_value=1440, value=10)
        prior_failures = st.number_input("Rule 2: Prior failures before success", min_value=1, max_value=50, value=3)
        brute_window = st.number_input("Rule 2: Success lookback window (min)", min_value=1, max_value=1440, value=30)
        acct_lookback = st.number_input("Rule 4: Account creation lookback (min)", min_value=1, max_value=1440, value=60)
        http_404_threshold = st.number_input("Rule 5: HTTP 404 threshold", min_value=2, max_value=500, value=8)
        http_window = st.number_input("Rule 5: Web activity window (min)", min_value=1, max_value=1440, value=10)
        cross_window = st.number_input("Rule 6: Cross-source window (min)", min_value=1, max_value=1440, value=30)
        corr_window = st.number_input("Correlation group window (min)", min_value=5, max_value=1440, value=45)
        ref_year = st.number_input(
            "Syslog reference year (for logs without year)",
            min_value=2000,
            max_value=2100,
            value=datetime.now(timezone.utc).year,
        )

    config = InvestigationConfig(
        detection=DetectionConfig(
            failure_threshold=int(failure_threshold),
            failure_window_minutes=int(failure_window),
            brute_success_prior_failures=int(prior_failures),
            brute_success_window_minutes=int(brute_window),
            account_creation_lookback_minutes=int(acct_lookback),
            http_404_threshold=int(http_404_threshold),
            http_window_minutes=int(http_window),
            cross_source_window_minutes=int(cross_window),
        ),
        correlation=CorrelationConfig(correlation_window_minutes=int(corr_window)),
        reference_year=int(ref_year),
    )

    return st.session_state["raw_inputs"], config


def _render_overview(result: InvestigationResult) -> None:
    st.subheader("A. Investigation Overview")
    metrics = result.report.summary_metrics

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Total Uploaded Files", metrics["total_uploaded_files"])
    c2.metric("Total Parsed Events", metrics["total_parsed_events"])
    c3.metric("Total Suspicious Findings", metrics["total_suspicious_findings"])
    c4.metric("High-Severity Findings", metrics["high_severity_findings"])
    c5.metric("Unique IP Addresses", metrics["unique_ip_addresses"])

    if metrics["total_parse_errors"] > 0:
        st.warning(
            f"{metrics['total_parse_errors']} unparsed/malformed log line(s) were preserved in Evidence Explorer for manual inspection."
        )

    col_left, col_right = st.columns(2)
    with col_left:
        st.markdown("#### Events by Source & Severity")
        if result.events:
            ev_df = pd.DataFrame(
                [{"source": e.source, "severity": e.severity} for e in result.events]
            )
            counts = ev_df.groupby(["source", "severity"]).size().reset_index(name="count")
            fig = px.bar(
                counts,
                x="source",
                y="count",
                color="severity",
                color_discrete_map=SEVERITY_COLORS,
                template="plotly_dark",
                barmode="stack",
            )
            fig.update_layout(margin=dict(l=10, r=10, t=20, b=10), height=320)
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No normalized events available to plot.")

    with col_right:
        st.markdown("#### Suspicious Findings by Rule & Severity")
        if result.findings:
            f_df = pd.DataFrame(
                [{"rule_id": f.rule_id, "severity": f.severity} for f in result.findings]
            )
            f_counts = f_df.groupby(["rule_id", "severity"]).size().reset_index(name="count")
            fig2 = px.bar(
                f_counts,
                x="rule_id",
                y="count",
                color="severity",
                color_discrete_map=SEVERITY_COLORS,
                template="plotly_dark",
                barmode="stack",
            )
            fig2.update_layout(margin=dict(l=10, r=10, t=20, b=10), height=320)
            st.plotly_chart(fig2, use_container_width=True)
        else:
            st.info("No suspicious findings triggered under current rules.")

    st.markdown("#### Investigation Summary")
    s1, s2 = st.columns(2)
    with s1:
        st.markdown("**Key Observations (Factual Log Evidence)**")
        for obs in result.report.observations[:10]:
            st.write(f"- {sanitize_display_text(obs)}")
    with s2:
        st.markdown("**Correlated Activity Groups (Independent Clusters)**")
        if result.correlated_groups:
            grp_rows = [
                {
                    "Group ID": g.group_id,
                    "Title": g.title,
                    "Primary IP": g.primary_ip or "-",
                    "Usernames": ", ".join(g.primary_usernames) or "-",
                    "Severity": g.highest_severity.upper(),
                    "Events": g.event_count,
                    "Sequence": g.sequence_summary,
                }
                for g in result.correlated_groups
            ]
            st.dataframe(pd.DataFrame(grp_rows), use_container_width=True, hide_index=True)
        else:
            st.info("No correlated suspicious activity groups identified.")


def _render_evidence_explorer(result: InvestigationResult) -> None:
    st.subheader("B. Evidence Explorer")

    st.markdown("#### Uploaded Evidence Files (Chain of Custody)")
    ev_rows = [
        {
            "Evidence ID": ev.evidence_id,
            "Filename": sanitize_display_text(ev.filename),
            "Detected Format": ev.detected_format,
            "Size (bytes)": ev.size_bytes,
            "Lines": ev.line_count,
            "SHA-256": ev.sha256,
        }
        for ev in result.evidence_files
    ]
    st.dataframe(pd.DataFrame(ev_rows), use_container_width=True, hide_index=True)

    st.markdown("#### Search & Filter Parsed Events")
    f1, f2, f3, f4 = st.columns(4)
    with f1:
        search_query = st.text_input("Search raw log / action", value="")
    with f2:
        all_ips = sorted({e.source_ip for e in result.events if e.source_ip})
        selected_ips = st.multiselect("Filter by IP", options=all_ips)
    with f3:
        all_users = sorted({e.username for e in result.events if e.username})
        selected_users = st.multiselect("Filter by username", options=all_users)
    with f4:
        selected_evd = st.multiselect(
            "Filter by Evidence ID",
            options=[ev.evidence_id for ev in result.evidence_files],
        )

    filtered_events = result.events
    if result.events:
        min_ts = result.events[0].timestamp.to_pydatetime() if hasattr(result.events[0].timestamp, "to_pydatetime") else result.events[0].timestamp
        max_ts = result.events[-1].timestamp.to_pydatetime() if hasattr(result.events[-1].timestamp, "to_pydatetime") else result.events[-1].timestamp
        if min_ts < max_ts:
            ts_range = st.slider(
                "Filter by UTC timestamp range",
                min_value=min_ts,
                max_value=max_ts,
                value=(min_ts, max_ts),
                format="YYYY-MM-DD HH:mm:ss",
            )
            filtered_events = [
                e for e in filtered_events if ts_range[0] <= e.timestamp <= ts_range[1]
            ]

    if search_query.strip():
        q = search_query.strip().lower()
        filtered_events = [
            e
            for e in filtered_events
            if q in e.raw_log.lower() or q in e.action.lower() or q in e.event_type.lower()
        ]
    if selected_ips:
        ip_set = set(selected_ips)
        filtered_events = [e for e in filtered_events if e.source_ip in ip_set]
    if selected_users:
        user_set = set(selected_users)
        filtered_events = [e for e in filtered_events if e.username in user_set]
    if selected_evd:
        evd_set = set(selected_evd)
        filtered_events = [e for e in filtered_events if e.evidence_id in evd_set]

    st.caption(f"Showing {len(filtered_events)} of {len(result.events)} normalized event(s).")
    if filtered_events:
        table_df = pd.DataFrame(
            [
                {
                    "Event ID": e.event_id,
                    "Timestamp (UTC)": e.timestamp.isoformat(),
                    "Evidence": f"{e.evidence_id}:L{e.line_number}",
                    "Source": e.source,
                    "Type": e.event_type,
                    "Source IP": e.source_ip or "",
                    "Username": e.username or "",
                    "Severity": e.severity,
                    "Raw Log": e.raw_log,
                }
                for e in filtered_events
            ]
        )
        st.dataframe(table_df, use_container_width=True, hide_index=True)
    else:
        st.info("No normalized events match the selected filters.")

    st.markdown("#### Raw Preserved File Viewer & Unparsed Lines")
    tab_raw, tab_err = st.tabs(["Preserved Raw File Search", f"Parsing Errors ({len(result.parse_errors)})"])

    with tab_raw:
        evd_map = {f"{ev.evidence_id} - {ev.filename}": ev for ev in result.evidence_files}
        chosen_label = st.selectbox("Select evidence file", options=list(evd_map.keys()))
        chosen_evd = evd_map[chosen_label]
        raw_q = st.text_input("Substring search within selected raw file", value="", key="raw_file_search")
        matched_lines = [
            f"{idx:04d}: {line}"
            for idx, line in enumerate(chosen_evd.raw_lines, start=1)
            if not raw_q.strip() or raw_q.strip().lower() in line.lower()
        ]
        st.caption(f"Displaying {min(len(matched_lines), 300)} of {len(matched_lines)} matching lines.")
        st.code("\n".join(matched_lines[:300]), language="text")

    with tab_err:
        if result.parse_errors:
            err_df = pd.DataFrame(
                [
                    {
                        "Evidence ID": pe.evidence_id,
                        "Filename": pe.filename,
                        "Line": pe.line_number,
                        "Format": pe.source_format,
                        "Reason": pe.reason,
                        "Raw Line": pe.raw_line,
                    }
                    for pe in result.parse_errors
                ]
            )
            st.dataframe(err_df, use_container_width=True, hide_index=True)
        else:
            st.success("All non-empty lines across uploaded files parsed cleanly.")


def _render_incident_timeline(result: InvestigationResult) -> None:
    st.subheader("C. Incident Timeline")

    if not result.timeline:
        st.info("No timeline events available.")
        return

    c1, c2, c3 = st.columns(3)
    sources = sorted({t.source for t in result.timeline})
    event_types = sorted({t.event_type for t in result.timeline})
    severities = ["critical", "high", "medium", "low", "info"]

    with c1:
        sel_sources = st.multiselect("Filter by source", options=sources, default=sources)
    with c2:
        sel_types = st.multiselect("Filter by event type", options=event_types, default=event_types)
    with c3:
        sel_sevs = st.multiselect("Filter by severity", options=severities, default=severities)

    filtered = [
        t
        for t in result.timeline
        if t.source in set(sel_sources)
        and t.event_type in set(sel_types)
        and t.severity in set(sel_sevs)
    ]

    if not filtered:
        st.warning("No timeline events match the active filters.")
        return

    plot_df = pd.DataFrame(
        [
            {
                "Timestamp": t.timestamp,
                "Source": t.source,
                "Event Type": t.event_type,
                "Severity": t.severity,
                "Event ID": t.event_id,
                "Source IP": t.source_ip or "-",
                "Username": t.username or "-",
                "Summary": t.summary,
            }
            for t in filtered
        ]
    )

    fig = px.scatter(
        plot_df,
        x="Timestamp",
        y="Source",
        color="Severity",
        color_discrete_map=SEVERITY_COLORS,
        hover_data=["Event ID", "Event Type", "Source IP", "Username", "Summary"],
        template="plotly_dark",
        height=360,
    )
    fig.update_traces(marker=dict(size=10, line=dict(width=1, color="#0f172a")))
    fig.update_layout(margin=dict(l=10, r=10, t=20, b=10))
    st.plotly_chart(fig, use_container_width=True)

    st.markdown("#### Chronological Event Stream")
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "Timestamp (UTC)": t.timestamp.isoformat(),
                    "Event ID": t.event_id,
                    "Source": t.source,
                    "Type": t.event_type,
                    "Severity": t.severity,
                    "IP": t.source_ip or "",
                    "User": t.username or "",
                    "Groups": ", ".join(t.group_ids),
                    "Detections": ", ".join(t.detection_ids),
                    "Summary": t.summary,
                }
                for t in filtered
            ]
        ),
        use_container_width=True,
        hide_index=True,
    )

    st.markdown("#### Inspect Individual Event Evidence")
    event_map = {e.event_id: e for e in result.events}
    timeline_map = {t.event_id: t for t in filtered}
    selected_eid = st.selectbox(
        "Select Event ID to inspect raw evidence",
        options=[t.event_id for t in filtered],
        format_func=lambda eid: f"{eid} | {timeline_map[eid].timestamp.isoformat()} | {timeline_map[eid].summary}",
    )
    ev = event_map[selected_eid]
    tl = timeline_map[selected_eid]

    d1, d2 = st.columns(2)
    with d1:
        st.json(
            {
                "event_id": ev.event_id,
                "timestamp_utc": ev.timestamp.isoformat(),
                "evidence_reference": f"{ev.evidence_id}:L{ev.line_number}",
                "source": ev.source,
                "event_type": ev.event_type,
                "source_ip": ev.source_ip,
                "destination_ip": ev.destination_ip,
                "username": ev.username,
                "action": ev.action,
                "status": ev.status,
                "severity": ev.severity,
                "group_ids": tl.group_ids,
                "detection_ids": tl.detection_ids,
                "details": ev.details,
            }
        )
    with d2:
        st.markdown("**Preserved Raw Log Line**")
        st.code(ev.raw_log, language="text")


def _render_findings_and_detection(result: InvestigationResult) -> None:
    st.subheader("D. Findings & Detection")

    if not result.findings:
        st.info("No suspicious detections were triggered by the rule engine on the current evidence.")
        return

    c1, c2 = st.columns(2)
    avail_sevs = ["critical", "high", "medium", "low"]
    avail_rules = sorted({f.rule_id for f in result.findings})
    with c1:
        sel_sevs = st.multiselect("Filter by severity", options=avail_sevs, default=avail_sevs)
    with c2:
        sel_rules = st.multiselect("Filter by rule", options=avail_rules, default=avail_rules)

    filtered = [
        f for f in result.findings if f.severity in set(sel_sevs) and f.rule_id in set(sel_rules)
    ]

    alert_df = pd.DataFrame(
        [
            {
                "Detection ID": f.detection_id,
                "Rule": f.rule_id,
                "Detection Name": f.detection_name,
                "Severity": f.severity.upper(),
                "Timestamp (UTC)": f.timestamp.isoformat(),
                "Related IP": f.related_ip or "-",
                "Related Username": f.related_username or "-",
                "Correlated Events": f.correlated_event_count,
                "Confidence": f.confidence_level,
                "Evidence IDs": ", ".join(f.supporting_evidence_ids),
            }
            for f in filtered
        ]
    )
    st.dataframe(alert_df, use_container_width=True, hide_index=True)

    if filtered:
        st.markdown("#### Finding Details & Supporting Log Entries")
        event_by_id = {e.event_id: e for e in result.events}
        finding_map = {f.detection_id: f for f in filtered}
        chosen_id = st.selectbox(
            "Select Finding to inspect",
            options=[f.detection_id for f in filtered],
            format_func=lambda did: f"{did} [{finding_map[did].severity.upper()}] {finding_map[did].detection_name}",
        )
        f = finding_map[chosen_id]

        st.markdown(f"**Explanation:** {sanitize_display_text(f.explanation)}")
        col_obs, col_hyp = st.columns(2)
        with col_obs:
            st.markdown("**Observations (Direct Log Evidence)**")
            for obs in f.observations:
                st.write(f"- {sanitize_display_text(obs)}")
        with col_hyp:
            st.markdown("**Hypotheses (Requires Verification)**")
            for hyp in f.hypotheses:
                st.write(f"- {sanitize_display_text(hyp)}")

        supporting_lines = [
            f"[{event_by_id[eid].evidence_id}:L{event_by_id[eid].line_number} | {event_by_id[eid].timestamp.isoformat()}] {event_by_id[eid].raw_log}"
            for eid in f.supporting_event_ids
            if eid in event_by_id
        ]
        st.markdown(f"**Supporting Log Entries ({len(supporting_lines)})**")
        st.code("\n".join(supporting_lines), language="text")

    st.markdown("#### Correlated Suspicious Activity Groups")
    for grp in result.correlated_groups:
        with st.expander(
            f"{grp.group_id} — {grp.title} | Severity: {grp.highest_severity.upper()} | Events: {grp.event_count}"
        ):
            st.write(f"**Time Window:** {grp.start_time.isoformat()} -> {grp.end_time.isoformat()}")
            st.write(f"**Primary IP:** {grp.primary_ip or 'N/A'}")
            st.write(f"**Associated Usernames:** {', '.join(grp.primary_usernames) or 'N/A'}")
            st.write(f"**Log Sources:** {', '.join(grp.sources)}")
            st.write(f"**Detections:** {', '.join(grp.detection_ids)}")
            st.write(f"**Evidence IDs:** {', '.join(grp.evidence_ids)}")
            st.markdown("**Reconstructed Candidate Sequence:**")
            for step in grp.reconstructed_sequence:
                st.write(f"- {sanitize_display_text(step)}")
            st.caption(grp.assessment_note)


def _render_investigation_report(result: InvestigationResult) -> None:
    st.subheader("E. Investigation Report")
    report = result.report

    st.markdown("#### Downloadable Forensic Exports")
    d1, d2, d3 = st.columns(3)
    with d1:
        st.download_button(
            label="Download JSON Investigation Report",
            data=export_report_json(report),
            file_name="traceback_investigation_report.json",
            mime="application/json",
            use_container_width=True,
        )
    with d2:
        st.download_button(
            label="Download CSV Normalized Events",
            data=export_events_csv(result.events),
            file_name="traceback_normalized_events.csv",
            mime="text/csv",
            use_container_width=True,
        )
    with d3:
        st.download_button(
            label="Download CSV Detection Findings",
            data=export_findings_csv(result.findings),
            file_name="traceback_detection_findings.csv",
            mime="text/csv",
            use_container_width=True,
        )

    st.divider()
    col_o, col_h, col_c = st.columns(3)
    with col_o:
        st.markdown("#### Observations")
        for item in report.observations:
            st.write(f"- {sanitize_display_text(item)}")
    with col_h:
        st.markdown("#### Hypotheses")
        for item in report.hypotheses:
            st.write(f"- {sanitize_display_text(item)}")
    with col_c:
        st.markdown("#### Conclusions")
        for item in report.conclusions:
            st.write(f"- {sanitize_display_text(item)}")

    st.markdown("#### Suspected Entry Points")
    if report.suspected_entry_points:
        st.dataframe(pd.DataFrame(report.suspected_entry_points), use_container_width=True, hide_index=True)
    else:
        st.info("No suspected entry point candidates identified.")

    col_ip, col_acct = st.columns(2)
    with col_ip:
        st.markdown("#### Suspicious IP Addresses")
        if report.suspicious_ips:
            st.dataframe(pd.DataFrame(report.suspicious_ips), use_container_width=True, hide_index=True)
        else:
            st.info("No suspicious IP addresses flagged.")
    with col_acct:
        st.markdown("#### Potentially Affected Accounts")
        if report.potentially_affected_accounts:
            st.dataframe(
                pd.DataFrame(report.potentially_affected_accounts),
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No user accounts flagged.")

    st.markdown("#### Detection Results")
    if report.detections:
        det_summary = [
            {
                "Detection ID": d["detection_id"],
                "Rule": d["rule_id"],
                "Name": d["detection_name"],
                "Severity": d["severity"],
                "Confidence": d["confidence_level"],
                "IP": d["related_ip"] or "-",
                "User": d["related_username"] or "-",
                "Evidence IDs": ", ".join(d["supporting_evidence_ids"]),
                "Explanation": d["explanation"],
            }
            for d in report.detections
        ]
        st.dataframe(pd.DataFrame(det_summary), use_container_width=True, hide_index=True)
    else:
        st.info("No detections in report.")

    st.markdown("#### Chronological Timeline (Report Extract)")
    if report.chronological_timeline:
        st.dataframe(
            pd.DataFrame(report.chronological_timeline),
            use_container_width=True,
            hide_index=True,
        )

    st.markdown("#### Supporting Evidence Integrity References")
    st.dataframe(
        pd.DataFrame(report.supporting_evidence_references),
        use_container_width=True,
        hide_index=True,
    )

    col_lim, col_rec = st.columns(2)
    with col_lim:
        st.markdown("#### Investigation Limitations")
        for lim in report.limitations:
            st.write(f"- {sanitize_display_text(lim)}")
    with col_rec:
        st.markdown("#### Recommendations for Further Investigation")
        for rec in report.recommendations:
            st.write(f"- {sanitize_display_text(rec)}")


def main() -> None:
    _init_session_state()
    raw_inputs, config = _render_sidebar()

    st.markdown('<div class="tb-header">', unsafe_allow_html=True)
    st.title("TraceBack — Digital Forensics & Post-Incident Analysis")
    st.caption(
        "Deterministic, rule-based DFIR log correlation, timeline reconstruction, and evidence-backed reporting."
    )
    st.markdown("</div>", unsafe_allow_html=True)

    if not raw_inputs:
        st.info(
            "Upload one or more post-incident log files in the sidebar (`auth.log` / `secure`, `syslog`, `apache access`), "
            "or click **Load Sample Logs** to inspect a synthetic multi-source incident."
        )
        return

    pipeline = TraceBackPipeline(config=config)
    try:
        result = pipeline.analyze_inputs(raw_inputs)
    except IngestionError as exc:
        st.error(f"Evidence ingestion blocked: {exc}")
        return

    for warn in result.ingestion_warnings:
        st.warning(sanitize_display_text(warn))

    if not result.evidence_files:
        st.warning("No non-empty evidence files were ingested.")
        return

    st.sidebar.divider()
    st.sidebar.markdown("**Active Evidence Chain**")
    for ev in result.evidence_files:
        st.sidebar.caption(
            f"{ev.evidence_id}: {sanitize_display_text(ev.filename)} ({ev.detected_format}) | sha256:{ev.sha256[:12]}…"
        )

    page = st.sidebar.radio(
        "Investigation Workspace",
        options=[
            "A. Investigation Overview",
            "B. Evidence Explorer",
            "C. Incident Timeline",
            "D. Findings & Detection",
            "E. Investigation Report",
        ],
    )

    if page == "A. Investigation Overview":
        _render_overview(result)
    elif page == "B. Evidence Explorer":
        _render_evidence_explorer(result)
    elif page == "C. Incident Timeline":
        _render_incident_timeline(result)
    elif page == "D. Findings & Detection":
        _render_findings_and_detection(result)
    elif page == "E. Investigation Report":
        _render_investigation_report(result)


if __name__ == "__main__":
    main()
