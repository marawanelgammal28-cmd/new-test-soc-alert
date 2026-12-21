"""Standalone, tenant-isolated Organization portal and company-owned financial workflow."""
from __future__ import annotations

import json
import streamlit as st
import pandas as pd
import plotly.express as px

from modules.ui import page_header, section_heading
from modules.tenancy import (
    get_company_metadata_for_owner, get_company_profile_for_owner,
    get_finalized_cases_for_company, make_company_template_csv,
    parse_profile_upload, save_company_profile_for_owner,
    validate_company_profile, generate_company_baseline_profile,
    asset_inventory_to_dataframe, parse_asset_inventory_upload,
    org_log_upload_records, upload_company_logs, get_org_log_summary,
)


def _user():
    return st.session_state["authenticated_user"]


def _currency(meta: dict) -> str:
    return str(meta.get("currency") or "USD")


def _money(value, currency: str) -> str:
    try:
        if value is None or pd.isna(value):
            return "Not calculated"
        return f"{currency} {float(value):,.2f}"
    except (TypeError, ValueError):
        return f"{currency} 0.00"


def _tenant_context():
    user = _user()
    company_id = user.get("company_id")
    if not company_id:
        st.error("This account is not linked to an organization. Contact support.")
        st.stop()
    metadata = get_company_metadata_for_owner(company_id, user["user_id"])
    return user, company_id, metadata


def _load_cases(company_id: str, user_id: str) -> list[dict]:
    return get_finalized_cases_for_company(company_id, user_id)


def _case_options(cases: list[dict]) -> dict[str, dict]:
    return {f"{case['case_id']} · {case['title']}": case for case in cases}


def _render_dataset_evaluation_controls(user: dict, company_id: str, metadata: dict, cases: list[dict]) -> None:
    """Optional organization data sources; assessments run without any upload or manual inputs."""
    profile = get_company_profile_for_owner(company_id, user["user_id"])
    st.markdown("### Automated assessment baseline")
    st.info(
        "Risk assessments and all five financial methods are generated automatically from linked incident telemetry. "
        "No spreadsheet, manual rate entry, financial override, or Calculate action is required."
    )
    if profile:
        company_profile = profile.get("company_profile", {}) or {}
        st.caption(
            f"Current optional company data source: {metadata.get('data_source', 'uploaded').title()} · "
            f"Currency: {company_profile.get('currency') or metadata.get('currency') or 'USD'} · "
            f"Asset inventory entries: {len(profile.get('assets') or [])}"
        )
    else:
        st.warning(
            "No company financial dataset is present. The engine has already generated an illustrative "
            "system-managed baseline labelled SYSTEM-GENERATED ESTIMATE — NOT VERIFIED COMPANY FINANCIAL DATA."
        )

    st.markdown("### Optional company financial profile")
    st.caption(
        "You may provide an existing company profile as supporting data. It is never required to run an assessment. "
        "Unverified insurance policy details are not used to calculate recovery."
    )
    st.download_button(
        "Download optional company profile template (CSV)",
        data=make_company_template_csv(), file_name="company_financial_dataset_template.csv",
        mime="text/csv", type="secondary",
    )
    uploaded = st.file_uploader(
        "Optional company financial profile (.csv or Excel)",
        type=["csv", "xlsx", "xls"], key="company_financial_upload_optional",
    )
    if uploaded is not None:
        parsed, error = parse_profile_upload(uploaded)
        if error:
            st.error(error)
        elif parsed:
            errors = validate_company_profile(parsed)
            if errors:
                st.error("The optional profile was not saved because validation failed:")
                for issue in errors:
                    st.write(f"- {issue}")
            else:
                st.dataframe(pd.DataFrame([{"Section": key, "Fields": len(value) if isinstance(value, dict) else "—"} for key, value in parsed.items()]), use_container_width=True, hide_index=True)
                if st.button("Save optional company profile", type="secondary", key="save_optional_company_profile"):
                    try:
                        save_company_profile_for_owner(
                            company_id, user["user_id"], parsed, uploaded.name, data_source="uploaded",
                        )
                        st.success("Optional company profile saved. Related incident assessments were automatically recalculated.")
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Could not save the optional profile: {exc}")

    st.markdown("### Optional asset and BIA inventory")
    st.caption(
        "Import an existing asset inventory to replace estimated host-only asset context with your company's recorded "
        "asset criticality, business process, and recovery information. Missing inventory never blocks assessment."
    )
    asset_upload = st.file_uploader(
        "Optional Asset & BIA inventory (.csv)", type=["csv"], key="organization_asset_inventory_optional",
    )
    if asset_upload is not None:
        imported_assets, import_error = parse_asset_inventory_upload(asset_upload)
        if import_error:
            st.error(import_error)
        elif imported_assets is not None:
            st.dataframe(asset_inventory_to_dataframe(imported_assets), use_container_width=True, hide_index=True)
            if st.button("Save optional asset inventory", type="secondary", key="save_optional_asset_inventory"):
                try:
                    updated_profile = json.loads(json.dumps(profile or generate_company_baseline_profile(company_id, user["user_id"])))
                    existing = {
                        str(item.get("asset_id", "")).strip(): item
                        for item in updated_profile.get("assets", [])
                        if isinstance(item, dict) and str(item.get("asset_id", "")).strip()
                    }
                    for asset in imported_assets:
                        asset_id = str(asset.get("asset_id", "")).strip()
                        if asset_id:
                            existing[asset_id] = asset
                    updated_profile["assets"] = list(existing.values())
                    errors = validate_company_profile(updated_profile)
                    if errors:
                        raise ValueError("Asset inventory validation failed:\n" + "\n".join(errors))
                    save_company_profile_for_owner(
                        company_id, user["user_id"], updated_profile,
                        "Optional Asset & BIA inventory import", data_source="uploaded",
                    )
                    st.success("Optional asset inventory saved. Related incident assessments were automatically recalculated.")
                    st.rerun()
                except Exception as exc:
                    st.error(f"Could not save the asset inventory: {exc}")

    if profile:
        with st.expander("Read-only saved company profile", expanded=False):
            st.json(profile)

def render_organization_dashboard() -> None:
    user, company_id, metadata = _tenant_context()
    cases = _load_cases(company_id, user["user_id"])
    profile = get_company_profile_for_owner(company_id, user["user_id"])
    log_count, uploads = get_org_log_summary(company_id, user["user_id"])
    currency = _currency(metadata)
    calculated = [case for case in cases if case.get("net_company_loss") is not None]
    pending = len(cases) - len(calculated)
    page_header(f"{metadata['company_name']} Dashboard", "Independent company workspace · tenant isolated")
    cols = st.columns(4)
    cols[0].metric("Finalized shared cases", len(cases))
    cols[1].metric("Assessments processing", pending)
    cols[2].metric("Total net company loss", _money(sum(float(x.get("net_company_loss") or 0) for x in calculated), currency))
    cols[3].metric("Total gross incident loss", _money(sum(float(x.get("gross_incident_loss") or 0) for x in calculated), currency))
    st.caption("Only approved finalized cases for your organization are shown. Raw alerts, detailed alert telemetry and internal SOC notes are not available here.")
    section_heading("Recent finalized cases")
    if cases:
        display = [{
            "Case ID": x["case_id"], "Incident": x["title"], "Finalized": x.get("finalized_at"),
            "Financial status": "Calculated automatically" if x.get("net_company_loss") is not None else "Assessment processing",
            "Net company loss": _money(x.get("net_company_loss"), currency),
        } for x in cases[:8]]
        st.dataframe(pd.DataFrame(display), use_container_width=True, hide_index=True)
    else:
        st.info("No finalized cases have been shared with your organization yet.")
    section_heading("Your company dataset")
    if profile:
        company_profile = profile.get("company_profile", {})
        finance = profile.get("corporate_finance", {})
        a, b, c = st.columns(3)
        a.metric("Dataset source", metadata.get("data_source", "—").title())
        b.metric("Annual revenue", _money(finance.get("annual_revenue"), currency))
        c.metric("Contribution margin", f"{float(finance.get('contribution_margin_pct', 0))*100:.1f}%")
        st.caption(f"Industry: {company_profile.get('industry_sector') or metadata.get('industry_sector') or 'Not specified'} · Currency: {currency}")
    else:
        st.info("A system-generated illustrative baseline is used automatically when no company dataset is available. It is not verified company financial data.")
    if uploads:
        st.caption("Private log uploads retained in your organization: " + " · ".join(f"{x['source_file']}: {x['records']} records" for x in uploads[:3]))
    if log_count:
        st.caption(f"Total private log records stored: {log_count:,}. These records are not inserted into the SOC alert queue from this portal.")


def render_organization_datasets() -> None:
    user, company_id, metadata = _tenant_context()
    page_header("My Datasets", "Optional company data sources · assessment and financial calculations run automatically")
    cases = _load_cases(company_id, user["user_id"])
    _render_dataset_evaluation_controls(user, company_id, metadata, cases)

    st.divider()
    st.markdown("### Optional private log dataset storage")
    st.caption("These files are retained only in your organization's private storage. They are not converted into SOC alerts from the company portal; SOC Analysts ingest logs after selecting your organization in their own portal.")
    log_file = st.file_uploader("Operational log dataset (.csv, .json, .xlsx)", type=["csv", "json", "xlsx", "xls"], key="company_private_log_upload")
    if log_file:
        records, error = org_log_upload_records(log_file)
        if error:
            st.error(error)
        elif records:
            st.caption(f"Ready to store {len(records):,} private record(s).")
            st.dataframe(pd.DataFrame(records).head(10), use_container_width=True, hide_index=True)
            if st.button("Save private log dataset", type="secondary", key="save_company_private_logs"):
                try:
                    total = upload_company_logs(company_id, user["user_id"], records, log_file.name)
                    st.success(f"Stored {total:,} record(s) in your organization's private log area. No SOC alert records were created.")
                    st.rerun()
                except Exception as exc:
                    st.error(f"The private log upload failed: {exc}")
    log_count, uploads = get_org_log_summary(company_id, user["user_id"])
    if uploads:
        section_heading("Private log upload history", f"{log_count:,} stored record(s)")
        st.dataframe(pd.DataFrame(uploads), use_container_width=True, hide_index=True)


def render_finalized_cases() -> None:
    user, company_id, metadata = _tenant_context()
    cases = _load_cases(company_id, user["user_id"])
    page_header("Finalized Cases", "Automatically generated incident risk and financial assessments shared by the SOC")
    if not cases:
        st.info("There are no finalized cases approved for your organization yet.")
        return
    options = _case_options(cases)
    labels = list(options)
    selected_label = st.selectbox("Select a finalized case", labels, key="org_finalized_case_selection")
    case = options[selected_label]
    st.session_state["org_selected_case_id"] = case["case_id"]
    st.markdown(f"### {case['case_id']} · {case['title']}")
    risk_data = case.get("automated_risk_assessment") or {}
    score_cols = st.columns(4)
    score_cols[0].metric("Inherent risk", case.get("overall_risk") or "—")
    score_cols[1].metric("Likelihood", f"{risk_data.get('likelihood_score', '—')}/5")
    score_cols[2].metric("Impact", f"{risk_data.get('impact_score', '—')}/5")
    score_cols[3].metric("Evidence confidence", risk_data.get("confidence_level", "Unknown"))
    st.markdown("**Approved incident summary**")
    st.write(case.get("approved_summary") or "No approved summary was provided.")
    with st.expander("Automated NIST SP 800-30 Rev. 1 assessment", expanded=True):
        st.write(f"**Threat source:** {risk_data.get('threat_source') or case.get('threat_source') or 'Unknown'}")
        st.write(f"**Threat event:** {risk_data.get('threat_event') or case.get('threat_event') or 'Unknown'}")
        st.write(f"**Threat actor category:** {risk_data.get('threat_actor_category', 'Unknown')}")
        st.write("**Threat objectives:** " + (", ".join(risk_data.get("threat_objectives", [])) or "Unknown"))
        st.write("**Observed behaviours:** " + (", ".join(risk_data.get("attack_behaviours", [])) or "None classified"))
        st.write("**Affected assets:** " + (", ".join(risk_data.get("affected_assets", [])) or "Not identified"))
        dims = risk_data.get("impact_dimensions", {}) or {}
        st.dataframe(pd.DataFrame([
            {"Impact dimension": label, "Score (1–5)": dims.get(key, 1)}
            for key, label in (("confidentiality", "Confidentiality"), ("integrity", "Integrity"),
                               ("availability", "Availability"), ("business_and_asset", "Business / asset consequence"))
        ]), use_container_width=True, hide_index=True)
        st.write("**Likelihood explanation:** " + str(risk_data.get("likelihood_reason", "Not available")))
        st.write("**Overall risk explanation:** " + str(risk_data.get("risk_explanation", "Not available")))
        st.write("**Residual risk:** " + str(risk_data.get("residual_risk", "Not calculated; control effectiveness unknown")))
        st.write("**Control effectiveness:** Unknown unless separately supported by verified control telemetry")
        with st.expander("Vulnerability indicators and evidence", expanded=False):
            for item in risk_data.get("vulnerability_indicators", []) or []:
                st.write(f"**{item.get('status', 'Unknown')}** — {item.get('indicator', '')}")
            evidence = risk_data.get("evidence_references", []) or []
            if evidence:
                st.dataframe(pd.DataFrame([{
                    "Alert": item.get("alert_id"), "Timestamp": item.get("timestamp"),
                    "Classification": item.get("classification"), "Event": item.get("event"),
                    "Playbook": item.get("playbook"),
                } for item in evidence]), use_container_width=True, hide_index=True)
    currency = case.get("currency") or _currency(metadata)
    st.markdown("### Automatic financial impact")
    if case.get("net_company_loss") is None:
        st.info("The automated assessment is being prepared. No manual dataset upload or calculation action is required.")
    else:
        financial_meta = case.get("financial_metadata") or {}
        financial_cols = st.columns(3)
        financial_cols[0].metric("Estimated gross loss", _money(case.get("gross_incident_loss"), currency))
        financial_cols[1].metric("Insurance recovery", _money(case.get("insurance_recovery"), currency))
        financial_cols[2].metric("Estimated net loss", _money(case.get("net_company_loss"), currency))
        st.caption(
            f"Financial confidence: {financial_meta.get('financial_confidence', 'Unknown')} · "
            f"{financial_meta.get('financial_baseline_label') or 'Organization-supplied financial profile'} · "
            f"Calculated: {financial_meta.get('computed_at', 'not available')}"
        )
        methods = financial_meta.get("assessment_results") or {}
        bia = methods.get("business_impact_analysis", {}) or {}
        fair = methods.get("fair_loss_magnitude", {}) or {}
        mam = methods.get("fair_mam_materiality", {}) or {}
        monte = methods.get("monte_carlo_simulation", {}) or {}
        with st.expander("All five financial methods", expanded=True):
            st.markdown("**1. Cost-Based Accounting**")
            st.write({"Gross loss": _money(case.get("gross_incident_loss"), currency),
                      "Insurance recovery": _money(case.get("insurance_recovery"), currency),
                      "Net loss": _money(case.get("net_company_loss"), currency)})
            st.markdown("**2. Business Impact Analysis (BIA)**")
            st.caption(bia.get("scenario_basis", "Time horizons are hypothetical disruption scenarios; observed disruption is shown separately."))
            st.write({key: _money(value, currency) for key, value in (bia.get("cumulative_loss") or {}).items()})
            st.markdown("**3. FAIR Loss Magnitude**")
            st.write(fair.get("total_loss_magnitude_range", {}))
            st.markdown("**4. FAIR-MAM Materiality**")
            st.write({"Classification": mam.get("materiality_classification"), "Weighted value": _money(mam.get("weighted_materiality_value", 0), currency)})
            st.markdown("**5. Monte Carlo Simulation**")
            st.write({"Mean": _money(monte.get("mean_financial_loss", 0), currency),
                      "P50": _money(monte.get("P50"), currency), "P90": _money(monte.get("P90"), currency),
                      "P95": _money(monte.get("P95"), currency),
                      "Iterations": monte.get("simulation_iteration_count")})
        with st.expander("Financial assumptions and data quality", expanded=False):
            st.write("**Sources**")
            st.json(financial_meta.get("data_sources", {}))
            st.write("**Assumptions**")
            for assumption in financial_meta.get("assumptions", []) or []:
                st.write(f"• {assumption}")
            st.write("**Potential exposure scenario**")
            st.json(financial_meta.get("potential_exposure_scenario") or {"status": "No separate scenario available"})
    try:
        from modules.reports import build_company_case_pdf
        report_bytes = build_company_case_pdf(case["case_id"], company_id, user["user_id"])
        st.download_button(
            "Export finalized incident and financial assessment report (PDF)",
            data=report_bytes, file_name=f"{case['case_id']}_financial_assessment_report.pdf",
            mime="application/pdf", key=f"org_finalized_report_{case['case_id']}",
        )
    except Exception as exc:
        st.warning(f"The incident report could not be generated: {exc}")
    st.caption("Only this organization's approved case data and financial profile are visible in this workspace.")


def render_organization_financial_impact() -> None:
    user, company_id, metadata = _tenant_context()
    cases = _load_cases(company_id, user["user_id"])
    currency = _currency(metadata)
    page_header("Financial Impact", "Automatically generated company loss estimates with traceable assumptions and uncertainty")
    if not cases:
        st.info("No incident assessments have been shared with your organization yet.")
        return
    calculated = [item for item in cases if item.get("net_company_loss") is not None]
    if not calculated:
        st.info("The financial engine runs automatically when an incident is created or its evidence changes. No manual financial dataset upload or Calculate action is needed.")
        return
    summary = pd.DataFrame([{
        "Case ID": item["case_id"], "Incident": item["title"],
        "Gross loss": _money(item.get("gross_incident_loss"), item.get("currency") or currency),
        "Insurance recovery": _money(item.get("insurance_recovery"), item.get("currency") or currency),
        "Net loss": _money(item.get("net_company_loss"), item.get("currency") or currency),
    } for item in calculated])
    st.dataframe(summary, use_container_width=True, hide_index=True)
    labels = [f"{item['case_id']} · {item['title']}" for item in calculated]
    selected_label = st.selectbox("View detailed assessment", labels, key="org_financial_result_detail")
    selected = calculated[labels.index(selected_label)]
    currency = selected.get("currency") or currency
    financial_meta = selected.get("financial_metadata") or {}
    st.markdown(f"### {selected['case_id']} · {selected['title']}")
    cols = st.columns(3)
    cols[0].metric("Estimated gross loss", _money(selected.get("gross_incident_loss"), currency))
    cols[1].metric("Insurance recovery", _money(selected.get("insurance_recovery"), currency))
    cols[2].metric("Estimated net loss", _money(selected.get("net_company_loss"), currency))
    st.caption(
        f"Confidence: {financial_meta.get('financial_confidence', 'Unknown')} · "
        f"{financial_meta.get('financial_baseline_label') or 'Organization-supplied profile'} · "
        f"Calculation timestamp: {financial_meta.get('computed_at') or selected.get('finalized_at') or 'Not available'}"
    )
    breakdown = selected.get("financial_breakdown") or {}
    if breakdown:
        st.dataframe(pd.DataFrame([{"Cost category": key, "Estimated amount": _money(value, currency)} for key, value in breakdown.items()]), use_container_width=True, hide_index=True)
    methods = financial_meta.get("assessment_results") or {}
    bia = methods.get("business_impact_analysis", {}) or {}
    fair = methods.get("fair_loss_magnitude", {}) or {}
    mam = methods.get("fair_mam_materiality", {}) or {}
    monte = methods.get("monte_carlo_simulation", {}) or {}
    with st.expander("1. Cost-Based Accounting", expanded=True):
        st.write("Workforce, downtime, incident response, recovery and confirmed data-exposure costs are calculated without double-counting the five mutually exclusive categories.")
        st.write({"Gross loss": _money(selected.get("gross_incident_loss"), currency),
                  "Insurance recovery": _money(selected.get("insurance_recovery"), currency),
                  "Net company loss": _money(selected.get("net_company_loss"), currency)})
    with st.expander("2. Business Impact Analysis (BIA)", expanded=False):
        st.caption(bia.get("scenario_basis", "Time horizons are hypothetical disruption scenarios; observed disruption is shown separately."))
        st.write({key: _money(value, currency) for key, value in (bia.get("cumulative_loss") or {}).items()})
        st.write("Observed duration: " + str(bia.get("actual_incident_duration_hours", 0)) + " hours")
        st.write("Observed-duration impact: " + _money(bia.get("actual_incident_duration_loss", 0), currency))
        st.caption(bia.get("formula", ""))
    with st.expander("3. FAIR Loss Magnitude", expanded=False):
        st.write(fair.get("total_loss_magnitude_range", {}))
        st.caption(fair.get("scope_note", "Single-incident loss magnitude; not annualized."))
    with st.expander("4. FAIR-MAM Materiality", expanded=False):
        st.write("**Classification:** " + str(mam.get("materiality_classification", "Unknown")))
        st.write("**Weighted materiality value:** " + _money(mam.get("weighted_materiality_value", 0), currency))
        st.write("**Exceeded thresholds:** " + (", ".join(mam.get("exceeded_thresholds", [])) or "None"))
        st.caption(mam.get("formula", "Configured project materiality model; not a universally standardized FAIR-MAM formula."))
    with st.expander("5. Monte Carlo Simulation", expanded=False):
        st.write({"Mean loss": _money(monte.get("mean_financial_loss", 0), currency),
                  "Standard deviation": _money(monte.get("standard_deviation", 0), currency),
                  "P50": _money(monte.get("P50"), currency), "P90": _money(monte.get("P90"), currency),
                  "P95": _money(monte.get("P95"), currency),
                  "Deductible exceedance probability": monte.get("deductible_exceedance_probability"),
                  "Materiality exceedance probability": monte.get("materiality_exceedance_probability"),
                  "Iterations": monte.get("simulation_iteration_count"), "Seed": monte.get("random_seed")})
    with st.expander("Evidence, assumptions, and uncertainty", expanded=False):
        st.write("**Input data sources**")
        st.json(financial_meta.get("data_sources", {}))
        st.write("**Assumptions**")
        for assumption in financial_meta.get("assumptions", []) or []:
            st.write(f"• {assumption}")
        st.write("**Data quality**")
        st.json(financial_meta.get("data_quality", {}))
        st.write("**Potential exposure scenario (excluded from gross loss unless confirmed)**")
        st.json(financial_meta.get("potential_exposure_scenario") or {"status": "No potential exposure scenario available"})
    try:
        from modules.reports import build_company_case_pdf
        report_bytes = build_company_case_pdf(selected["case_id"], company_id, user["user_id"])
        st.download_button(
            "Export financial assessment report (PDF)", data=report_bytes,
            file_name=f"{selected['case_id']}_financial_assessment_report.pdf",
            mime="application/pdf", key=f"org_financial_report_{selected['case_id']}",
        )
    except Exception as exc:
        st.warning(f"The report could not be generated: {exc}")

