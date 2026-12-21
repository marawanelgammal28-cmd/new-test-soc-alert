"""End-to-end checks for the automatic NIST and five-method financial engine."""
from __future__ import annotations

import copy
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from io import BytesIO

import pytest
from pypdf import PdfReader

from modules import database, tenancy
from modules.automated_assessment import (
    BASELINE_LABEL,
    get_automated_assessment_status,
    process_automated_assessments,
)
from modules.correlation import auto_correlate_alerts
from modules.financial_engine import get_saved_financial_result
from modules.reports import build_case_pdf, build_company_case_pdf


@pytest.fixture
def automated_assessment_environment(tmp_path, monkeypatch):
    """Provide a fresh isolated SQLite database with one SOC and one company."""
    db_path = tmp_path / "automated_assessment.db"
    monkeypatch.setattr(database, "DB_PATH", db_path)
    database.init_db()
    tenancy.init_tenant_schema()
    # Remove the bundled sample telemetry so that these tests exercise only their
    # own records. The cleared marker prevents the demo seed from being restored.
    database.clear_all_data()

    now = database.utc_now()
    soc_user_id = "test-automated-soc"
    conn = database.get_connection()
    try:
        conn.execute(
            "INSERT INTO app_users(user_id,username,password_hash,password_salt,role,created_at) "
            "VALUES(?,?,?,?,?,?)",
            (soc_user_id, "automated-soc", "unused-test-hash", "unused-test-salt", "SOC Analyst", now),
        )
        conn.commit()
    finally:
        conn.close()

    company_id = tenancy.create_company(
        "Automated Assessment Test Company", currency="USD", industry_sector="Technology",
        actor_user_id=soc_user_id,
    )
    return db_path, company_id, soc_user_id


def _alert_rows(now: datetime) -> list[dict[str, str]]:
    events = [
        ("Failed login", "Repeated failed authentication attempts from a single source."),
        ("Privilege escalation", "Successful privilege escalation and administrator token activity."),
        ("Database access", "Suspicious database access observed; no evidence of exfiltration."),
    ]
    rows = []
    for index, (event, description) in enumerate(events, start=1):
        timestamp = (now + timedelta(minutes=index * 5)).isoformat()
        rows.append({
            "alert_id": f"AUTO-NIST-{index}",
            "timestamp": timestamp,
            "title": event,
            "description": description,
            "source": "EDR",
            "username": "employee-test",
            "host": "FIN-DB-01",
            "hostname": "FIN-DB-01",
            "source_ip": "203.0.113.44",
            "destination_ip": "10.0.0.8",
            "event_type": event,
            "severity": "High",
            "severity_hint": "High",
            "original_data_json": json.dumps({"host": "FIN-DB-01"}),
        })
    return rows


def test_case_creation_generates_nist_and_all_five_methods_automatically(automated_assessment_environment):
    _db_path, company_id, soc_user_id = automated_assessment_environment
    now = datetime.now(timezone.utc).replace(microsecond=0)
    rows = _alert_rows(now)
    inserted, skipped = database.insert_alerts(
        rows, company_id=company_id, actor_user_id=soc_user_id, analyst="Test SOC",
    )
    assert (inserted, skipped) == (3, 0)

    case_id = database.create_case(
        "Automated NIST test incident", "Created by the automated assessment test.",
        "SOC Analyst", "In Progress", alert_ids=[row["alert_id"] for row in rows],
        priority="High", analyst="Test SOC", company_id=company_id, actor_user_id=soc_user_id,
    )

    status = get_automated_assessment_status(case_id, company_id)
    assert status and status["status"] == "Complete"
    assert status["methodology_version"]
    assert status["assessment"]["exposure_status"] == "No Evidence"

    conn = database.get_connection()
    try:
        risk = conn.execute(
            "SELECT likelihood_score,impact_score,risk_score,confidence_level,residual_risk_score,"
            "control_effectiveness_status,control_effectiveness,confirmed_exposed_records,auto_control_effectiveness "
            "FROM case_risk_assessments WHERE case_id=?", (case_id,),
        ).fetchone()
        financial = conn.execute(
            "SELECT gross_incident_loss,insurance_recovery,net_company_loss,metadata_json "
            "FROM financial_engine_results WHERE case_id=?", (case_id,),
        ).fetchone()
        history = conn.execute(
            "SELECT COUNT(*) FROM automated_recalculation_history WHERE case_id=? AND status='Complete'",
            (case_id,),
        ).fetchone()[0]
    finally:
        conn.close()

    metadata = json.loads(financial["metadata_json"])
    assert risk["likelihood_score"] is not None and risk["impact_score"] is not None
    assert risk["risk_score"] == risk["likelihood_score"] * risk["impact_score"]
    assert risk["control_effectiveness_status"] == "Unknown"
    assert risk["control_effectiveness"] is None
    assert risk["residual_risk_score"] is None
    assert risk["confirmed_exposed_records"] == 0
    assert risk["auto_control_effectiveness"] == 0.0  # Legacy numeric field is not used as a verified score.
    assert financial["gross_incident_loss"] > 0
    assert financial["insurance_recovery"] == 0
    assert financial["net_company_loss"] == financial["gross_incident_loss"]
    assert metadata["financial_baseline_label"] == BASELINE_LABEL
    assert len(metadata["assessment_results"]) == 5
    assert metadata["insurance_status"].startswith("No verified")
    bia = metadata["assessment_results"]["business_impact_analysis"]
    assert bia["actual_incident_duration_hours"] == 0
    assert bia["actual_incident_duration_loss"] == 0
    assert all(value > 0 for value in bia["cumulative_loss"].values())
    assert "hypothetical full-outage" in bia["scenario_basis"].casefold()
    assert history == 1

    # Reprocessing unchanged input is idempotent.
    assert process_automated_assessments(case_id=case_id) == 0

    # A relevant alert classification change invalidates the input fingerprint.
    conn = database.get_connection()
    try:
        current_classification = conn.execute(
            "SELECT classification FROM alerts WHERE alert_id=?", (rows[0]["alert_id"],)
        ).fetchone()[0]
        new_classification = "False Positive" if current_classification != "False Positive" else "True Positive"
        conn.execute("UPDATE alerts SET classification=? WHERE alert_id=?", (new_classification, rows[0]["alert_id"]))
        conn.commit()
    finally:
        conn.close()
    assert process_automated_assessments(case_id=case_id) == 1

    # Suspicious database access is not treated as proof of exfiltration.
    conn = database.get_connection()
    try:
        refreshed = conn.execute(
            "SELECT exposure_status,confirmed_exposed_records FROM case_risk_assessments WHERE case_id=?",
            (case_id,),
        ).fetchone()
    finally:
        conn.close()
    assert refreshed["exposure_status"] == "No Evidence"
    assert refreshed["confirmed_exposed_records"] == 0


def test_unverified_insurance_does_not_generate_recovery_and_handoff_needs_no_note(automated_assessment_environment):
    _db_path, company_id, soc_user_id = automated_assessment_environment
    now = datetime.now(timezone.utc).replace(microsecond=0)
    rows = _alert_rows(now)
    database.insert_alerts(rows, company_id=company_id, actor_user_id=soc_user_id, analyst="Test SOC")
    case_id = database.create_case(
        "No-note handoff case", "Automated assessment with no manual notes.", "SOC Analyst", "In Progress",
        alert_ids=[row["alert_id"] for row in rows], priority="High", analyst="Test SOC",
        company_id=company_id, actor_user_id=soc_user_id,
    )
    org_user_id = tenancy.create_user(
        "test-company-user", "test-password-long-enough", "Organization (Company User)", company_id=company_id,
    )

    # An active-looking policy without explicit verification and a supporting
    # reference must be disabled for calculation.
    profile = copy.deepcopy(tenancy.DEFAULT_COMPANY_PROFILE)
    profile["cyber_insurance"]["policy_active"] = True
    profile["cyber_insurance"]["aggregate_limit"] = 3_000_000
    profile["cyber_insurance"]["retention_deductible"] = 1_000
    tenancy.save_company_profile_for_owner(
        company_id, org_user_id, profile, source_file="optional-profile.json", data_source="uploaded",
    )
    conn = database.get_connection()
    try:
        result = conn.execute(
            "SELECT insurance_recovery,metadata_json FROM financial_engine_results WHERE case_id=?", (case_id,),
        ).fetchone()
        note_count = conn.execute("SELECT COUNT(*) FROM case_notes WHERE case_id=?", (case_id,)).fetchone()[0]
    finally:
        conn.close()
    metadata = json.loads(result["metadata_json"])
    assert result["insurance_recovery"] == 0
    assert "not verified" in metadata["insurance_status"].casefold()
    assert note_count == 0

    # The explicit SOC-to-company authorization remains required, but notes do not.
    tenancy.approve_case_for_company(case_id, "Test SOC", soc_user_id, company_id)
    org_result = get_saved_financial_result(case_id, company_id, org_user_id)
    assert org_result is not None
    assert len(org_result["assessment_results"]) == 5
    finalized = tenancy.get_finalized_cases_for_company(company_id, org_user_id)
    assert len(finalized) == 1
    assert finalized[0]["net_company_loss"] is not None

    company_pdf = build_company_case_pdf(case_id, company_id, org_user_id)
    assert company_pdf.startswith(b"%PDF")
    pdf_text = "\n".join(page.extract_text() or "" for page in PdfReader(BytesIO(company_pdf)).pages)
    for section in (
        "NIST SP 800-30 Scenario Risk Assessment", "Business Impact Analysis (BIA)",
        "FAIR Loss Magnitude", "FAIR-MAM Materiality", "Monte Carlo Simulation", "Insurance status",
    ):
        assert section in pdf_text

    # SOC access is only unlocked by the approved handoff and strips private inputs.
    soc_result = get_saved_financial_result(case_id, company_id, soc_user_id)
    assert soc_result is not None
    assert "data_sources" not in soc_result["metadata"]
    assert "formula_notes" not in soc_result["metadata"]
    assert build_case_pdf(case_id, company_id=company_id, viewer_user_id=soc_user_id).startswith(b"%PDF")

    other_company = tenancy.create_company("Other Tenant", actor_user_id=soc_user_id)
    other_user = tenancy.create_user(
        "other-company-user", "another-password-long-enough", "Organization (Company User)", company_id=other_company,
    )
    with pytest.raises(PermissionError):
        get_saved_financial_result(case_id, other_company, other_user)
    assert tenancy.get_finalized_cases_for_company(other_company, other_user) == []


def test_correlation_triggers_assessment_for_new_incidents(automated_assessment_environment):
    _db_path, company_id, soc_user_id = automated_assessment_environment
    now = datetime.now(timezone.utc).replace(microsecond=0)
    rows = _alert_rows(now)[:2]
    database.insert_alerts(rows, company_id=company_id, actor_user_id=soc_user_id, analyst="Test SOC")

    correlation = auto_correlate_alerts(company_id=company_id, actor_user_id=soc_user_id)
    assert correlation["new_cases"] >= 1

    conn = database.get_connection()
    try:
        case_ids = [row[0] for row in conn.execute("SELECT case_id FROM cases WHERE company_id=?", (company_id,))]
    finally:
        conn.close()
    assert case_ids
    for case_id in case_ids:
        status = get_automated_assessment_status(case_id, company_id)
        assert status and status["status"] == "Complete"
