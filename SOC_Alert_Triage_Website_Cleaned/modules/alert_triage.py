"""Alert import, filtering, analyst decisions and per-alert audit history."""
from __future__ import annotations

import json
from html import escape as html_escape
from datetime import date
from typing import Any

import pandas as pd
import streamlit as st

from config import CLASSIFICATIONS, SEVERITIES
from modules.database import (
    create_case,
    get_case,
    get_case_alerts,
    get_cases,
    get_alert,
    get_alert_history,
    get_alert_notes,
    get_alerts,
    insert_alerts,
    update_alert,
    set_alert_classification,
    restore_automated_classification,
    update_case,
    get_setting,
)
from modules.event_viewer import (
    WINDOWS_EVENT_LOGS,
    fetch_windows_event_viewer_alerts,
    is_windows_host,
    generate_synthetic_alerts,
)
from modules.ui import page_header, section_heading
from modules.utils import display_timestamp, filter_alert_dataframe, parse_triage_alert_upload


def _safe_text(value: Any) -> str:
    if value is None:
        return "—"
    text = str(value).strip()
    return text if text else "—"


def _recommended_response(alert: dict[str, Any]) -> list[str]:
    """Return transparent, general response suggestions from saved alert fields."""
    classification = str(alert.get("classification") or "Needs Review")
    severity = str(alert.get("severity") or "Medium")
    event_text = " ".join(str(alert.get(key) or "") for key in ("event_type", "title", "description", "category")).lower()

    if classification == "False Positive":
        return [
            "Confirm the benign explanation with supporting evidence before closing the alert.",
            "Record the reason for the false-positive decision and any detection tuning required.",
        ]

    suggestions = [
        "Preserve the original event record and related evidence before making changes.",
        "Validate the source, destination, affected host and user against authoritative logs.",
    ]
    if any(term in event_text for term in ("login", "auth", "password", "brute", "account", "privilege")):
        suggestions.append("Review authentication and identity-provider activity; verify the account owner and recent privilege changes.")
    if any(term in event_text for term in ("malware", "ransom", "endpoint", "file", "process")):
        suggestions.append("Inspect endpoint telemetry and consider isolating the affected host under the organization's response procedure.")
    if any(term in event_text for term in ("network", "connection", "traffic", "dns", "port", "firewall")):
        suggestions.append("Correlate network, DNS and firewall records; block indicators only after validating the scope and business impact.")
    if severity in {"Critical", "High"}:
        suggestions.append("Escalate to the incident lead promptly and assess containment needs for affected systems and users.")
    if classification == "Needs Review":
        suggestions.append("Keep the alert under investigation until the evidence supports a True Positive or False Positive classification.")
    return suggestions


def _render_alert_case_actions(selected: dict[str, Any]) -> None:
    """Let an analyst create an incident from an alert or link it to an existing case."""
    alert_id = str(selected["alert_id"])
    analyst = (st.session_state.get("triage_analyst") or "SOC Analyst").strip() or "SOC Analyst"
    company_id = st.session_state.get("active_company_id")
    case_df = get_cases(company_id=company_id, viewer_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))

    section_heading("Incident Case Actions", "Create a case from this alert or associate it with an existing incident")
    with st.expander("＋ Create a new incident from this alert", expanded=False):
        default_title = str(selected.get("event_type") or selected.get("title") or f"Security incident from {alert_id}").strip()
        if len(default_title) > 120:
            default_title = default_title[:117] + "..."
        default_description = (
            f"Incident created from alert {alert_id}.\n"
            f"Event: {selected.get('event_type') or selected.get('title') or 'Not specified'}\n"
            f"Host: {selected.get('host') or selected.get('hostname') or 'Not specified'}\n"
            f"Source IP: {selected.get('source_ip') or 'Not specified'}\n"
            f"Description: {selected.get('description') or 'Not specified'}"
        )
        priorities = ["Critical", "High", "Medium", "Low", "Normal"]
        initial_priority = selected.get("severity") if selected.get("severity") in priorities else "Medium"
        with st.form(f"create_case_from_alert_{alert_id}"):
            case_title = st.text_input("Incident title", value=default_title)
            case_description = st.text_area("Incident description", value=default_description, height=110)
            case_owner = st.text_input("Incident owner", value=get_setting("default_case_owner", analyst) or analyst)
            case_priority = st.selectbox("Incident priority", priorities, index=priorities.index(initial_priority))
            next_action = st.text_area(
                "Next review action",
                value="Validate the alert evidence, determine scope and record containment requirements.",
                height=70,
            )
            create_submitted = st.form_submit_button("Create incident and link this alert", type="primary", use_container_width=True)
        if create_submitted:
            if not case_title.strip() or not case_owner.strip():
                st.error("Incident title and owner are required.")
            else:
                try:
                    new_case_id = create_case(
                        title=case_title,
                        description=case_description,
                        owner=case_owner,
                        status="Open",
                        alert_ids=[alert_id],
                        priority=case_priority,
                        analyst=analyst,
                        next_review_action=next_action,
                        company_id=company_id, actor_user_id=st.session_state.get("authenticated_user", {}).get("user_id"),
                    )
                    st.session_state["active_case_id"] = new_case_id
                    st.success(f"Created {new_case_id} and linked {alert_id}.")
                    st.session_state["active_page"] = "Incident Management"
                    st.rerun()
                except Exception as exc:
                    st.error(f"Could not create the incident: {exc}")

    with st.expander("＋ Add this alert to an existing incident", expanded=False):
        linkable_cases = case_df[case_df["status"] != "Closed"].copy() if not case_df.empty else case_df
        if linkable_cases.empty:
            st.info("There are no open incident cases available. Create a new incident or reopen a closed case first.")
        else:
            case_ids = linkable_cases["case_id"].astype(str).tolist()
            case_titles = dict(zip(linkable_cases["case_id"].astype(str), linkable_cases["title"].astype(str)))
            target_case_id = st.selectbox(
                "Existing incident",
                case_ids,
                format_func=lambda value: f"{value} · {case_titles.get(value, '')}",
                key=f"link_alert_case_{alert_id}",
            )
            target_case = get_case(target_case_id, company_id=company_id, viewer_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
            linked_df = get_case_alerts(target_case_id, company_id=company_id, viewer_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
            existing_ids = linked_df["alert_id"].astype(str).tolist() if not linked_df.empty else []
            if alert_id in existing_ids:
                st.info(f"{alert_id} is already linked to {target_case_id}.")
            else:
                st.caption(f"Selected incident: {target_case.get('title') if target_case else target_case_id}")
                if st.button("Link alert to selected incident", type="primary", key=f"confirm_link_{alert_id}", use_container_width=True):
                    try:
                        if not target_case:
                            raise ValueError("The selected incident no longer exists.")
                        update_case(
                            case_id=target_case_id,
                            title=target_case["title"],
                            description=target_case.get("description") or "",
                            owner=target_case["owner"],
                            status=target_case["status"],
                            alert_ids=existing_ids + [alert_id],
                            priority=target_case.get("priority") or "Medium",
                            analyst=analyst,
                            company_id=company_id,
                            actor_user_id=st.session_state.get("authenticated_user", {}).get("user_id"),
                        )
                        st.success(f"Linked {alert_id} to {target_case_id}.")
                        st.session_state["active_case_id"] = target_case_id
                        st.session_state["active_page"] = "Incident Management"
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Could not link the alert: {exc}")



def _render_source_ingestion_panel() -> None:
    """Expose exactly three ingestion methods: Event Viewer, generated data and files."""
    company_id = st.session_state.get("active_company_id")
    if not company_id:
        st.warning("Select a target organization in the sidebar before ingesting security telemetry.")
        return
    with st.expander("＋ Add logs", expanded=False):
        event_tab, generated_tab, file_tab = st.tabs(["Event Viewer", "Generated Data", "Imported Files"])

        with event_tab:
            hours_col, max_col = st.columns(2)
            with hours_col:
                hours = int(st.number_input(
                    "Look-back window (hours)", min_value=1, max_value=720, value=24, step=1,
                    key="windows_event_lookback_hours",
                ))
            with max_col:
                max_events = int(st.number_input(
                    "Maximum System events", min_value=1, max_value=1000, value=100, step=25,
                    key="windows_event_max_per_log",
                ))
            if st.button("Load System Events", type="primary", use_container_width=True, key="load_system_event_viewer"):
                try:
                    records, warnings = fetch_windows_event_viewer_alerts(
                        log_names=("System",), hours=hours, max_events_per_log=max_events,
                    )
                    inserted, skipped = insert_alerts(
                        records, analyst=st.session_state.get("triage_analyst", "SOC Analyst"),
                        source_filename="Windows Event Viewer - System", company_id=company_id, actor_user_id=st.session_state.get("authenticated_user", {}).get("user_id"),
                    )
                    from modules.correlation import auto_correlate_alerts
                    correlation = auto_correlate_alerts(window_minutes=30, company_id=company_id, actor_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
                    st.success(f"Loaded {inserted} System event(s). Correlation created {correlation['new_cases']} case(s); {skipped} duplicate record(s) skipped.")
                    for warning in warnings[:5]:
                        st.warning(warning)
                    st.rerun()
                except Exception as exc:
                    st.error(f"Windows Event Viewer import failed: {exc}")

        with generated_tab:
            count = int(st.number_input(
                "Number of synthetic alerts", min_value=1, max_value=500, value=12, step=1,
                key="generated_alert_count",
            ))
            profile_labels = {
                "mixed-shift": "Mixed shift (attack activity + background noise)",
                "normal-operations": "Normal operations (mostly routine telemetry)",
                "brute-force-spike": "Brute-force spike (authentication burst + follow-on activity)",
                "ransomware-intrusion": "Ransomware intrusion (phishing through impact behavior)",
            }
            profile_col, window_col = st.columns(2)
            with profile_col:
                selected_profile = st.selectbox(
                    "Telemetry scenario", options=list(profile_labels),
                    format_func=lambda value: profile_labels[value],
                    key="synthetic_alert_profile",
                )
            with window_col:
                window_options = {
                    "Last 15 minutes": 15,
                    "Last 1 hour": 60,
                    "Last 6 hours": 360,
                    "Last 24 hours": 1440,
                }
                selected_window = st.selectbox(
                    "Event-time look-back", options=list(window_options), index=2,
                    key="synthetic_alert_lookback",
                )
            seed_text = st.text_input(
                "Deterministic seed (optional)", value="", key="synthetic_alert_seed",
            )
            if st.button("Generate Synthetic Data", type="primary", use_container_width=True, key="generate_synthetic_alerts"):
                try:
                    seed_value: int | str | None = seed_text.strip() or None
                    if isinstance(seed_value, str) and seed_value.isdigit():
                        seed_value = int(seed_value)
                    records = generate_synthetic_alerts(
                        count, profile=selected_profile, seed=seed_value,
                        lookback=window_options[selected_window],
                    )
                    inserted, skipped = insert_alerts(
                        records, analyst=st.session_state.get("triage_analyst", "SOC Analyst"),
                        source_filename="Generated synthetic data", company_id=company_id,
                        actor_user_id=st.session_state.get("authenticated_user", {}).get("user_id"),
                        trusted_synthetic=True,
                    )
                    from modules.correlation import auto_correlate_alerts
                    correlation = auto_correlate_alerts(window_minutes=30, company_id=company_id, actor_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
                    st.success(f"Generated {inserted} alert(s) using the {selected_profile} profile. Correlation created {correlation['new_cases']} distinct case(s); {skipped} duplicate or invalid IDs skipped.")
                    st.rerun()
                except Exception as exc:
                    st.error(f"Synthetic data generation failed: {exc}")

        with file_tab:
            uploaded = st.file_uploader(
                "Choose a CSV or JSON alert file",
                type=["csv", "json"],
                key="triage_alert_import_file",
            )
            if uploaded is not None:
                with st.spinner("Validating uploaded alert data…"):
                    valid_records, validation_errors = parse_triage_alert_upload(uploaded)
                if valid_records:
                    st.success(f"{len(valid_records)} valid record(s) found.")
                    preview_columns = [
                        "alert_id", "timestamp", "source", "username", "host",
                        "source_ip", "event_type", "severity_hint",
                    ]
                    st.dataframe(
                        pd.DataFrame(valid_records)[preview_columns].head(10),
                        use_container_width=True,
                        hide_index=True,
                    )
                if validation_errors:
                    st.warning(f"{len(validation_errors)} validation issue(s) found.")
                    with st.expander("Validation details", expanded=True):
                        for issue in validation_errors:
                            st.error(issue)
                if valid_records and st.button(
                    "Import File Records", type="primary", use_container_width=True,
                    key="confirm_triage_import",
                ):
                    try:
                        inserted, skipped = insert_alerts(
                            valid_records,
                            analyst=st.session_state.get("triage_analyst", "SOC Analyst"),
                            source_filename=uploaded.name, company_id=company_id, actor_user_id=st.session_state.get("authenticated_user", {}).get("user_id"),
                        )
                        from modules.correlation import auto_correlate_alerts
                        correlation = auto_correlate_alerts(window_minutes=30, company_id=company_id, actor_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
                        st.success(
                            f"Imported {inserted} alert(s). Skipped {skipped} duplicate or invalid ID(s). "
                            f"Correlation created {correlation['new_cases']} case(s) and grouped {correlation['alerts_grouped']} alert(s)."
                        )
                        st.rerun()
                    except Exception as exc:
                        st.error(f"The import could not be saved: {exc}")



def _filter_alerts(alerts: pd.DataFrame) -> pd.DataFrame:
    """Filter the centralized register without an alert workflow-status control."""
    section_heading("Unified Alert Register", f"{len(alerts):,} total alerts · all severity levels")

    search_col, date_col = st.columns([1.7, 1.15])
    with search_col:
        query = st.text_input(
            "Search alerts",
            placeholder="Search ID, event, description, IP, host or source…",
            key="triage_alert_search",
        )
    timestamps = pd.to_datetime(alerts.get("timestamp", pd.Series(dtype=str)), utc=True, errors="coerce")
    valid_dates = timestamps.dropna().dt.date
    today = date.today()
    min_date = valid_dates.min() if not valid_dates.empty else today
    max_date = valid_dates.max() if not valid_dates.empty else today
    with date_col:
        date_range = st.date_input(
            "Detected date range (UTC)", value=(min_date, max_date),
            min_value=min_date, max_value=max_date, key="triage_date_range",
        )

    filter_cols = st.columns(4)
    with filter_cols[0]:
        severity_values = st.multiselect("Severity", SEVERITIES, key="triage_severity_filter")
    with filter_cols[1]:
        host_options = sorted(value for value in alerts.get("host", pd.Series(dtype=str)).fillna("").astype(str).unique() if value)
        host_values = st.multiselect("Host", host_options, key="triage_host_filter")
    with filter_cols[2]:
        username_options = sorted(value for value in alerts.get("username", pd.Series(dtype=str)).fillna("").astype(str).unique() if value)
        username_values = st.multiselect("Username", username_options, key="triage_username_filter")
    with filter_cols[3]:
        classification_value = st.selectbox("Automated classification", ["All"] + CLASSIFICATIONS, key="triage_classification_filter")

    # Exclude legacy workflow fields from the alert search context as well as the UI.
    searchable_alerts = alerts.drop(columns=["status", "exposure_status", "assigned_to"], errors="ignore")
    return filter_alert_dataframe(
        searchable_alerts, search=query,
        date_range=date_range if isinstance(date_range, (tuple, list)) and len(date_range) == 2 else None,
        severities=severity_values, hosts=host_values, usernames=username_values,
        classification=classification_value,
    )


def _severity_badge(value: Any) -> str:
    severity = str(value or "Unknown").strip().lower()
    css_class = {
        "low": "soc-severity-low", "medium": "soc-severity-medium",
        "high": "soc-severity-high", "critical": "soc-severity-critical",
        "normal": "soc-severity-normal",
    }.get(severity, "soc-severity-normal")
    return f'<span class="soc-severity-badge {css_class}">{html_escape(str(value or "Unknown"))}</span>'


def _classification_badge(value: Any) -> str:
    label = str(value or "Needs Review")
    css_class = {
        "True Positive": "soc-classification-tp",
        "False Positive": "soc-classification-fp",
        "Needs Review": "soc-classification-review",
    }.get(label, "soc-classification-review")
    return f'<span class="soc-classification-badge {css_class}">{html_escape(label)}</span>'


def _render_register_table(alerts: pd.DataFrame) -> None:
    """Display all matching alerts in one scrollable, paginated enterprise table."""
    if alerts.empty:
        st.info("No alerts match the selected search and filters.")
        return

    view = alerts.copy()
    view["_timestamp_sort"] = pd.to_datetime(view["timestamp"], utc=True, errors="coerce")
    severity_order = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Normal": 0}
    view["_severity_sort"] = view["severity"].map(severity_order).fillna(-1)

    sort_labels = {
        "Detected (newest first)": "timestamp_desc",
        "Detected (oldest first)": "timestamp_asc",
        "Severity (highest first)": "severity_desc",
        "Severity (lowest first)": "severity_asc",
        "Alert ID": "alert_id",
        "Event type": "event_type",
        "Classification": "classification",
        "Host": "host",
    }
    controls = st.columns([1.5, 1, 1])
    with controls[0]:
        sort_label = st.selectbox("Sort by", list(sort_labels), key="alert_register_sort")
    with controls[1]:
        sort_direction = sort_labels[sort_label]
        if sort_direction == "timestamp_desc":
            view = view.sort_values("_timestamp_sort", ascending=False, na_position="last")
        elif sort_direction == "timestamp_asc":
            view = view.sort_values("_timestamp_sort", ascending=True, na_position="last")
        elif sort_direction == "severity_desc":
            view = view.sort_values(["_severity_sort", "_timestamp_sort"], ascending=[False, False])
        elif sort_direction == "severity_asc":
            view = view.sort_values(["_severity_sort", "_timestamp_sort"], ascending=[True, False])
        else:
            sort_column = "alert_id" if sort_direction == "alert_id" else sort_direction
            view = view.sort_values(sort_column, key=lambda col: col.fillna("").astype(str).str.casefold(), na_position="last")
        page_size = st.selectbox("Rows per page", [10, 20, 50], index=1, key="alert_register_page_size")
    with controls[2]:
        st.metric("Matching alerts", f"{len(view):,}")

    total_pages = max(1, (len(view) + int(page_size) - 1) // int(page_size))
    page_key = "alert_register_page"
    if st.session_state.get(page_key) not in range(1, total_pages + 1):
        st.session_state[page_key] = 1
    page_num = st.selectbox(
        "Page", list(range(1, total_pages + 1)), key=page_key,
        format_func=lambda page: f"Page {page} of {total_pages}",
    )
    start_at = (int(page_num) - 1) * int(page_size)
    page_rows = view.iloc[start_at:start_at + int(page_size)]

    table_rows: list[str] = []
    for _, item in page_rows.iterrows():
        alert_id = html_escape(str(item.get("alert_id") or "—"))
        event = html_escape(str(item.get("event_type") or item.get("title") or "Unknown event"))
        description = html_escape(str(item.get("description") or "—"))
        host = html_escape(str(item.get("host") or item.get("hostname") or "—"))
        source_ip = html_escape(str(item.get("source_ip") or "—"))
        timestamp = pd.to_datetime(item.get("timestamp"), utc=True, errors="coerce")
        timestamp_text = timestamp.strftime("%Y-%m-%d %H:%M:%S UTC") if not pd.isna(timestamp) else "Unverified"
        playbook = html_escape(str(item.get("automation_playbook") or "Pending playbook run"))
        table_rows.append(
            "<tr>"
            f"<td class='soc-alert-id'>{alert_id}</td>"
            f"<td><div class='soc-event-name'>{event}</div><div class='soc-event-description'>{description}</div></td>"
            f"<td>{_severity_badge(item.get('severity'))}</td>"
            f"<td>{_classification_badge(item.get('classification'))}</td>"
            f"<td class='soc-host-cell'>{host}</td>"
            f"<td class='soc-ip-cell'>{source_ip}</td>"
            f"<td class='soc-time-cell'>{html_escape(timestamp_text)}</td>"
            f"<td class='soc-playbook-cell'>{playbook}</td>"
            "</tr>"
        )
    st.markdown(
        "<div class='soc-alert-table-wrap'><table class='soc-alert-table'>"
        "<thead><tr><th>Alert ID</th><th>Event / Description</th><th>Severity</th>"
        "<th>Automated Classification</th><th>Host</th><th>Source IP</th>"
        "<th>Detected (UTC)</th><th>Assigned Playbook</th></tr></thead>"
        "<tbody>" + "".join(table_rows) + "</tbody></table></div>",
        unsafe_allow_html=True,
    )
    st.caption(f"Showing {start_at + 1:,}–{min(start_at + int(page_size), len(view)):,} of {len(view):,} matching alerts. Historical and current alerts share this register.")

    select_options = view["alert_id"].astype(str).tolist()
    selected_id = st.selectbox(
        "Open alert details", select_options,
        format_func=lambda value: f"{value} · " + str(view.loc[view["alert_id"].astype(str) == value, "event_type"].iloc[0] or "Security event"),
        key="alert_management_selected_id",
    )
    if st.button("Open selected alert", type="primary", use_container_width=True, key="open_register_alert"):
        st.session_state["investigating_alert_id"] = selected_id
        st.session_state["active_page"] = "Alert Investigation"
        st.rerun()


def _render_alert_details(alert_id: str) -> None:
    selected = get_alert(alert_id, company_id=st.session_state.get("active_company_id"), viewer_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
    if not selected:
        st.error("The selected alert could not be found. Refresh the register and try again.")
        return

    st.markdown("---")
    section_heading(f"Alert Details · {selected['alert_id']}", _safe_text(selected.get("event_type") or selected.get("category")))
    viewer = st.session_state.get("authenticated_user", {}) or {}
    analyst = str(viewer.get("username") or "SOC Analyst")

    with st.container(border=True):
        top_left, top_middle, top_right = st.columns([1.2, 1.2, 1])
        with top_left:
            st.markdown("**Event information**")
            st.write(f"**Event:** {_safe_text(selected.get('event_type') or selected.get('title'))}")
            st.write(f"**Description:** {_safe_text(selected.get('description'))}")
            st.write(f"**Source system:** {_safe_text(selected.get('source'))}")
            st.write(f"**Detected:** {display_timestamp(selected.get('timestamp'))}")
        with top_middle:
            st.markdown("**Identity and asset**")
            st.write(f"**Username:** {_safe_text(selected.get('username'))}")
            st.write(f"**Host:** {_safe_text(selected.get('host') or selected.get('hostname'))}")
            st.write(f"**Source IP:** `{_safe_text(selected.get('source_ip'))}`")
            st.write(f"**Destination IP:** `{_safe_text(selected.get('destination_ip'))}`")
            st.write(f"**Source:** {_safe_text(selected.get('source'))}")
        with top_right:
            st.markdown("**Automated outcome**")
            st.write(f"**Severity:** {_safe_text(selected.get('severity'))}")
            st.write(f"**Classification:** {_safe_text(selected.get('classification') or 'Needs Review')}")
            st.write(f"**Classification source:** {_safe_text(selected.get('classification_source') or 'automated').title()}")
            st.write(f"**SOC disposition:** {_safe_text(selected.get('automation_disposition') or 'Undetermined')}")
            st.write(f"**Playbook:** {_safe_text(selected.get('automation_playbook') or 'Pending playbook run')}")
            st.write(f"**Rule support score:** {int(selected.get('automation_confidence') or 0)} / 100")

        st.caption(
            f"Automation executed: {display_timestamp(selected.get('automation_executed_at'))} · "
            f"Engine: {_safe_text(selected.get('automation_version') or 'Not yet processed')} · "
            f"Imported from: {_safe_text(selected.get('original_filename'))}"
        )

    st.markdown("#### Analyst classification")
    classification_now = str(selected.get("classification") or "Needs Review")
    try:
        classification_index = CLASSIFICATIONS.index(classification_now)
    except ValueError:
        classification_index = CLASSIFICATIONS.index("Needs Review")
    with st.form(f"manual_classification_form_{alert_id}"):
        selected_classification = st.selectbox(
            "Classification", CLASSIFICATIONS, index=classification_index,
            key=f"manual_classification_value_{alert_id}",
        )
        justification = st.text_area(
            "Justification (optional)",
            value=str(selected.get("manual_classification_reason") or ""),
            key=f"manual_classification_reason_{alert_id}", height=72,
        )
        classification_submitted = st.form_submit_button("Save classification", type="primary", use_container_width=True)
    if classification_submitted:
        try:
            if set_alert_classification(
                alert_id, selected_classification, analyst,
                company_id=st.session_state.get("active_company_id"),
                actor_user_id=viewer.get("user_id"), justification=justification,
            ):
                st.success("Classification updated and recorded in the audit history.")
                st.rerun()
        except (ValueError, PermissionError, RuntimeError) as exc:
            st.error(f"Could not update the classification: {exc}")
    if selected.get("manual_classification"):
        st.caption(
            f"Analyst override by {selected.get('manual_classified_by') or 'Unknown'} · "
            f"{display_timestamp(selected.get('manual_classified_at'))}"
        )
        if st.button("Restore automated classification", key=f"restore_automated_classification_{alert_id}"):
            try:
                restore_automated_classification(
                    alert_id, analyst, company_id=st.session_state.get("active_company_id"),
                    actor_user_id=viewer.get("user_id"),
                )
                st.success("The latest automated classification has been restored.")
                st.rerun()
            except (ValueError, PermissionError, RuntimeError) as exc:
                st.error(f"Could not restore the automated classification: {exc}")

    st.markdown("#### Automated investigation")
    with st.container(border=True):
        st.markdown("**Classification explanation**")
        st.write(_safe_text(selected.get("automation_explanation") or "The alert is awaiting its initial automated playbook run."))
        st.markdown("**Investigation findings**")
        findings = str(selected.get("automation_findings") or "").strip()
        if findings:
            for finding in findings.splitlines():
                st.markdown(f"- {finding.lstrip('• ').strip()}")
        else:
            st.caption("No findings have been recorded yet.")
        st.markdown("**Supporting evidence**")
        try:
            evidence = json.loads(selected.get("automation_evidence_json") or "[]")
        except (TypeError, json.JSONDecodeError):
            evidence = []
        if evidence:
            for item in evidence:
                st.markdown(f"- {html_escape(str(item))}")
        else:
            st.caption("The playbook has not identified conclusive supporting evidence.")

    st.markdown("#### Analyst investigation note")
    with st.form(f"alert_note_form_{alert_id}"):
        note = st.text_area(
            "Investigation Note",
            placeholder="Record additional observations, evidence reviewed or follow-up comments…",
            height=120,
        )
        submitted = st.form_submit_button("Save Investigation Note", type="primary", use_container_width=True)
    if submitted:
        try:
            saved = update_alert(
                alert_id, {}, analyst=analyst, note=note,
                company_id=st.session_state.get("active_company_id"),
                actor_user_id=viewer.get("user_id"),
            )
            if saved and note.strip():
                st.success("Investigation note saved with analyst attribution and timestamp.")
                st.rerun()
            if saved:
                st.info("Enter a note before saving.")
            else:
                st.error("The alert no longer exists. Refresh and try again.")
        except (ValueError, RuntimeError, PermissionError) as exc:
            st.error(f"Could not save the investigation note: {exc}")

    company_id = st.session_state.get("active_company_id")
    viewer_user_id = viewer.get("user_id")
    notes = get_alert_notes(alert_id, company_id=company_id, viewer_user_id=viewer_user_id)
    history = get_alert_history(alert_id, company_id=company_id, viewer_user_id=viewer_user_id)
    notes_col, history_col = st.columns(2)
    with notes_col:
        with st.expander(f"Investigation notes · {len(notes)}", expanded=bool(notes)):
            if not notes:
                st.caption("No analyst notes have been recorded for this alert.")
            for entry in notes:
                st.markdown(f"**{entry['analyst']}** · {display_timestamp(entry['created_at'])}")
                st.write(entry["note"])
                st.markdown("---")
    with history_col:
        with st.expander(f"Automation and audit history · {len(history)}", expanded=False):
            if not history:
                st.caption("No automation or audit history is available.")
            for entry in history:
                field = entry["field_name"].replace("_", " ").title()
                if field == "Record":
                    detail = entry["new_value"]
                elif field == "Note":
                    detail = "Investigation note added"
                else:
                    detail = f"{entry['old_value'] or '—'} → {entry['new_value'] or '—'}"
                st.markdown(f"**{entry['action']} · {field}**")
                st.caption(f"{entry['analyst']} · {display_timestamp(entry['created_at'])}")
                st.write(detail)
                st.markdown("---")

    section_heading("Recommended Response", "General guidance; analyst validation is required")
    for suggestion in _recommended_response(selected):
        st.markdown(f"- {suggestion}")

    original_data = selected.get("original_data_json")
    if original_data:
        with st.expander("Original imported record", expanded=False):
            try:
                st.json(json.loads(original_data))
            except (TypeError, json.JSONDecodeError):
                st.code(str(original_data), language="json")

    _render_alert_case_actions(selected)


def _render_analyst_identity() -> None:
    """Use the authenticated account as note attribution; do not expose an editable identity field."""
    viewer = st.session_state.get("authenticated_user", {}) or {}
    analyst = str(viewer.get("username") or "SOC Analyst")
    st.session_state["triage_analyst"] = analyst


def _prepare_alert_table(alerts: pd.DataFrame) -> pd.DataFrame:
    alerts = alerts.copy()
    for column in (
        "source", "username", "host", "hostname", "event_type", "title", "description",
        "source_ip", "destination_ip", "severity_hint", "original_data_json", "original_filename",
        "automation_disposition", "automation_playbook", "automation_findings", "automation_explanation",
        "automation_evidence_json", "automation_confidence", "automation_executed_at", "automation_version",
    ):
        if column not in alerts.columns:
            alerts[column] = ""
    alerts["host"] = alerts["host"].fillna("").where(alerts["host"].fillna("") != "", alerts["hostname"].fillna(""))
    alerts["event_type"] = alerts["event_type"].fillna("").where(alerts["event_type"].fillna("") != "", alerts["title"].fillna(""))
    return alerts


def render_alert_management() -> None:
    """Render a single searchable register containing every alert severity and age."""
    page_header("Alert Management", "Unified alert register · automated playbook investigation")
    _render_analyst_identity()
    company_id = st.session_state.get("active_company_id")
    if not company_id:
        st.warning("Select a target organization in the sidebar before opening the alert register or ingesting telemetry.")
        return
    _render_source_ingestion_panel()
    alerts = get_alerts(company_id=company_id, viewer_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
    if alerts.empty:
        st.info("No alerts are stored yet. Import a CSV or JSON file, load Event Viewer events or generate synthetic telemetry.")
        return

    alerts = _prepare_alert_table(alerts)
    section_heading("Alert Overview", f"{len(alerts):,} alerts · historical and current records")
    counts = alerts["severity"].fillna("Unknown").value_counts().to_dict()
    metric_cols = st.columns(4)
    for col, severity, color in zip(metric_cols, ("Critical", "High", "Medium", "Low"), ("#ef4444", "#f97316", "#eab308", "#22c55e")):
        col.metric(f"{severity} alerts", f"{int(counts.get(severity, 0)):,}")
    filtered = _filter_alerts(alerts)
    _render_register_table(filtered)


def render_alert_investigation() -> None:
    """Render a focused investigation within the selected organization."""
    page_header("Alert Investigation", "Inspect evidence, record findings and create or update an incident")
    _render_analyst_identity()
    company_id = st.session_state.get("active_company_id")
    if not company_id:
        st.warning("Select a target organization in the sidebar before investigating alerts.")
        return
    alerts = get_alerts(company_id=company_id, viewer_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
    if alerts.empty:
        st.info("There are no alerts to investigate. Import alerts from Alert Management first.")
        return

    alerts = _prepare_alert_table(alerts)
    alert_ids = alerts["alert_id"].astype(str).tolist()
    stored_selection = st.session_state.get("investigating_alert_id")
    default_index = alert_ids.index(stored_selection) if stored_selection in alert_ids else 0
    selected_id = st.selectbox(
        "Alert under investigation",
        alert_ids,
        index=default_index,
        key="investigation_selected_alert_id",
    )
    st.session_state["investigating_alert_id"] = selected_id
    _render_alert_details(selected_id)


def render_alert_triage(page_title: str = "Alert Management") -> None:
    """Compatibility entry point for the two separate alert workflow pages."""
    if page_title.strip().lower() == "alert investigation":
        render_alert_investigation()
    else:
        render_alert_management()
