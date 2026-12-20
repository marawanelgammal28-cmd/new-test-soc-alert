"""Database integration checks for additive automation migration and import workflow."""
from __future__ import annotations

import json
import sqlite3
from io import BytesIO
from datetime import datetime, timezone

import pytest

from modules import database, tenancy, reports


@pytest.fixture()
def isolated_soc_database(tmp_path, monkeypatch):
    db_path = tmp_path / "soc_test.db"
    monkeypatch.setattr(database, "DB_PATH", db_path)
    database.init_db()
    tenancy.init_tenant_schema()

    company_id = "test-company-001"
    user_id = "test-soc-analyst-001"
    conn = database.get_connection()
    try:
        conn.execute(
            "INSERT INTO companies(company_id,company_name,created_at,is_active) VALUES(?,?,?,1)",
            (company_id, "Test Organization", database.utc_now()),
        )
        conn.execute(
            "INSERT INTO app_users(user_id,username,password_hash,password_salt,role,company_id,created_at,is_active) "
            "VALUES(?,?,?,?,?,?,?,1)",
            (user_id, "tester", "unused-test-hash", "unused-test-salt", "SOC Analyst", None, database.utc_now()),
        )
        conn.commit()
    finally:
        conn.close()

    # Startup migration safely adopts the bundled historical records only because
    # the test database has exactly one active organization.
    tenancy.init_tenant_schema()
    yield company_id, user_id, db_path


def test_additive_migration_preserves_historical_alerts_cases_and_links(isolated_soc_database):
    company_id, _, db_path = isolated_soc_database
    conn = sqlite3.connect(db_path)
    try:
        alerts = conn.execute("SELECT COUNT(*) FROM alerts WHERE company_id=?", (company_id,)).fetchone()[0]
        cases = conn.execute("SELECT COUNT(*) FROM cases WHERE company_id=?", (company_id,)).fetchone()[0]
        links = conn.execute(
            "SELECT COUNT(*) FROM case_alerts ca JOIN cases c ON c.case_id=ca.case_id WHERE c.company_id=?",
            (company_id,),
        ).fetchone()[0]
        columns = {row[1] for row in conn.execute("PRAGMA table_info(alerts)").fetchall()}
    finally:
        conn.close()
    assert alerts == 20
    assert cases == 3
    assert links == 6
    assert {
        "is_synthetic", "automation_disposition", "automation_playbook", "automation_findings",
        "automation_explanation", "automation_evidence_json", "automation_confidence",
        "automation_executed_at", "automation_version",
    }.issubset(columns)


def test_startup_backfill_processes_existing_alerts_without_duplicate_records(isolated_soc_database):
    company_id, user_id, _ = isolated_soc_database
    processed = database.process_pending_alerts()
    assert processed == 20
    conn = database.get_connection()
    try:
        total = conn.execute("SELECT COUNT(*) FROM alerts WHERE company_id=?", (company_id,)).fetchone()[0]
        automated = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE company_id=? AND automation_executed_at IS NOT NULL AND automation_playbook<>''",
            (company_id,),
        ).fetchone()[0]
    finally:
        conn.close()
    assert total == 20
    assert automated == 20
    assert database.process_pending_alerts() == 0


def test_import_runs_playbook_and_duplicate_alert_ids_are_skipped(isolated_soc_database):
    company_id, user_id, _ = isolated_soc_database
    record = {
        "alert_id": "AUTO-TEST-001",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "Test NDR",
        "username": "alice",
        "host": "WS-TEST-01",
        "source_ip": "10.10.10.10",
        "destination_ip": "203.0.113.20",
        "event_type": "Outbound network connection",
        "title": "Outbound network connection",
        "description": "This description does not classify the alert.",
        "severity_hint": "Low",
        "status": "Closed",
        "assigned_to": "legacy-owner",
        "exposure_status": "Confirmed",
        "original_data_json": json.dumps({
            "network": {"direction": "outbound"},
            "threat": {"indicator_reputation": "malicious"},
        }),
    }
    inserted, skipped = database.insert_alerts(
        [record], company_id=company_id, actor_user_id=user_id, analyst="tester",
    )
    assert (inserted, skipped) == (1, 0)
    inserted_again, skipped_again = database.insert_alerts(
        [record], company_id=company_id, actor_user_id=user_id, analyst="tester",
    )
    assert (inserted_again, skipped_again) == (0, 1)
    saved = database.get_alert("AUTO-TEST-001", company_id=company_id, viewer_user_id=user_id)
    assert saved is not None
    assert saved["classification"] == "True Positive"
    assert saved["automation_playbook"] == "Outbound Network, DNS & Command-and-Control Playbook"
    assert saved["automation_explanation"]
    assert saved["automation_evidence_json"]
    assert saved["automation_executed_at"]
    assert saved["status"] == "New"
    assert saved["assigned_to"] == ""
    assert saved["exposure_status"] == ""
    assert database.get_alerts(company_id=company_id, viewer_user_id=user_id).shape[0] == 21


def test_alert_workflow_rejects_manual_automation_and_status_edits_but_saves_notes(isolated_soc_database):
    company_id, user_id, _ = isolated_soc_database
    alert = database.get_alerts(company_id=company_id, viewer_user_id=user_id).iloc[0]
    alert_id = str(alert["alert_id"])
    with pytest.raises(ValueError):
        database.update_alert(
            alert_id, {"classification": "True Positive"}, company_id=company_id,
            actor_user_id=user_id, analyst="tester",
        )
    with pytest.raises(ValueError):
        database.update_alert(
            alert_id, {"status": "Closed"}, company_id=company_id,
            actor_user_id=user_id, analyst="tester",
        )
    assert database.update_alert(
        alert_id, {}, note="Observed additional context.", company_id=company_id,
        actor_user_id=user_id, analyst="tester",
    )
    notes = database.get_alert_notes(alert_id, company_id=company_id, viewer_user_id=user_id)
    assert notes[-1]["note"] == "Observed additional context."
    assert notes[-1]["analyst"] == "tester"


def test_only_internal_generator_path_sets_trusted_synthetic_ground_truth(isolated_soc_database):
    from modules.synthetic_alerts import generate_synthetic_alerts

    company_id, user_id, _ = isolated_soc_database
    generated = generate_synthetic_alerts(1, profile="normal-operations", seed="trusted-fixture", lookback=60)
    inserted, skipped = database.insert_alerts(
        generated, company_id=company_id, actor_user_id=user_id, analyst="tester",
        trusted_synthetic=True,
    )
    assert (inserted, skipped) == (1, 0)
    saved = database.get_alert(generated[0]["alert_id"], company_id=company_id, viewer_user_id=user_id)
    assert saved["is_synthetic"] == 1
    assert saved["classification"] == "False Positive"
    assert saved["automation_disposition"] == "Benign Positive - Suspicious But Expected"


def test_internal_case_pdf_includes_automated_playbook_evidence(isolated_soc_database):
    company_id, user_id, _ = isolated_soc_database
    assert database.process_pending_alerts() == 20
    case_df = database.get_cases(company_id=company_id, viewer_user_id=user_id)
    assert not case_df.empty
    pdf_bytes = reports.build_case_pdf(
        str(case_df.iloc[0]["case_id"]), company_id=company_id, viewer_user_id=user_id,
    )
    from pypdf import PdfReader
    text = "\n".join(page.extract_text() or "" for page in PdfReader(BytesIO(pdf_bytes)).pages)
    assert "Automated Alert Investigations" in text
    assert "Supporting evidence" in text
