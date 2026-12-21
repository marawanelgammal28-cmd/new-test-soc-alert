"""Unit tests for explainable, tenant-local playbook classification."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from modules.playbook_engine import PLAYBOOK_CATALOG, evaluate_alert


def _alert(
    event_type: str = "Unspecified security event",
    *,
    raw: dict | None = None,
    severity: str = "Medium",
    alert_id: str = "A-1",
    username: str = "alice",
    source_ip: str = "10.1.2.3",
    host: str = "WS-01",
    destination_ip: str = "203.0.113.8",
) -> dict:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    return {
        "alert_id": alert_id,
        "timestamp": now.isoformat(),
        "event_type": event_type,
        "title": event_type,
        "category": "Security",
        "description": "A suspicious event was detected.",
        "severity": severity,
        "username": username,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "host": host,
        "original_data_json": json.dumps(raw or {}),
    }


def test_severity_never_changes_classification_or_rule_explanation():
    raw = {
        "windows_event_id": 4625,
        "detection_condition_met": True,
        "data_quality_valid": True,
    }
    low = evaluate_alert(_alert("Failed authentication", raw=raw, severity="Low"))
    critical = evaluate_alert(_alert("Failed authentication", raw=raw, severity="Critical"))
    assert low["classification"] == critical["classification"] == "Needs Review"
    assert low["automation_explanation"] == critical["automation_explanation"]
    assert low["automation_evidence"] == critical["automation_evidence"]


def test_insufficient_evidence_is_undetermined_not_a_guess():
    result = evaluate_alert(_alert("Unrecognized event"))
    assert result["classification"] == "Needs Review"
    assert result["automation_disposition"] == "Undetermined"
    assert result["automation_explanation"]
    assert result["automation_playbook"] == "No matching playbook"


def test_description_keywords_alone_do_not_create_true_positive():
    alert = _alert("Unrecognized event", raw={})
    alert["description"] = "ransomware malware powershell attacker exfiltration"
    result = evaluate_alert(alert)
    assert result["classification"] == "Needs Review"
    assert result["automation_playbook"] == "No matching playbook"


def test_unsupported_event_does_not_become_true_positive_from_malicious_verdict():
    alert = _alert("Unrecognized vendor event", raw={"threat_verdict": "malicious"}, severity="Critical")
    result = evaluate_alert(alert)
    assert result["classification"] == "Needs Review"
    assert result["automation_disposition"] == "Undetermined"
    assert result["automation_playbook"] == "No matching playbook"


def test_exact_allowlist_match_is_false_positive_benign_positive():
    alert = _alert("Suspicious network connection")
    result = evaluate_alert(
        alert,
        allowlist_entries=[{
            "entity_type": "source_ip", "entity_value": "10.1.2.3",
            "reason": "Approved vulnerability scanner", "is_active": 1,
        }],
    )
    assert result["classification"] == "False Positive"
    assert result["automation_disposition"] == "Benign Positive - Suspicious But Expected"
    assert "allowlist" in result["automation_explanation"].lower()


def test_explicit_approved_activity_is_benign_positive():
    result = evaluate_alert(_alert("Suspicious login", raw={"approved_activity": True}))
    assert result["classification"] == "False Positive"
    assert result["automation_disposition"] == "Benign Positive - Suspicious But Expected"


def test_explicit_detection_not_met_is_incorrect_logic_false_positive():
    result = evaluate_alert(_alert("Suspicious login", raw={"detection_condition_met": False}))
    assert result["classification"] == "False Positive"
    assert result["automation_disposition"] == "False Positive - Incorrect Analytic Logic"


def test_invalid_detection_data_is_false_positive():
    result = evaluate_alert(_alert("Suspicious login", raw={"data_quality_valid": False}))
    assert result["classification"] == "False Positive"
    assert result["automation_disposition"] == "False Positive - Inaccurate Data"


def test_brute_force_requires_five_same_user_same_source_failures():
    now = datetime.now(timezone.utc)
    current = _alert("Repeated authentication failures", raw={"windows_event_id": 4625}, alert_id="AUTH-0")
    current["timestamp"] = now.isoformat()
    related = []
    for index in range(4):
        row = _alert("Repeated authentication failures", raw={"windows_event_id": 4625}, alert_id=f"AUTH-{index+1}")
        row["timestamp"] = (now - timedelta(minutes=index + 1)).isoformat()
        related.append(row)
    result = evaluate_alert(current, [current, *related])
    assert result["classification"] == "True Positive"
    assert result["automation_playbook"] == PLAYBOOK_CATALOG["authentication"]["name"]
    assert "5 failed authentication" in result["automation_evidence"][0] or any("5 failed authentication" in item for item in result["automation_evidence"])

    only_four = evaluate_alert(current, [current, *related[:3]])
    assert only_four["classification"] == "Needs Review"


def test_successful_signin_correlated_with_two_failures_is_true_positive():
    now = datetime.now(timezone.utc)
    success = _alert("Successful sign-in after repeated failures", raw={"windows_event_id": 4624}, alert_id="AUTH-SUCCESS")
    success["timestamp"] = now.isoformat()
    failures = []
    for index in range(2):
        row = _alert("Failed authentication", raw={"windows_event_id": 4625}, alert_id=f"AUTH-FAIL-{index}")
        row["timestamp"] = (now - timedelta(minutes=index + 1)).isoformat()
        failures.append(row)
    result = evaluate_alert(success, [success, *failures])
    assert result["classification"] == "True Positive"


def test_mfa_fatigue_requires_repeated_prompts_and_denials():
    result = evaluate_alert(_alert(
        "MFA fatigue pattern",
        raw={"mfa_prompt_count": 6, "mfa_denied": True},
    ))
    assert result["classification"] == "True Positive"


def test_suspicious_process_execution_uses_structured_command_line():
    result = evaluate_alert(_alert(
        "Suspicious PowerShell execution",
        raw={"process": {"name": "powershell.exe", "command_line": "powershell.exe -EncodedCommand abc -WindowStyle Hidden"}},
    ))
    assert result["classification"] == "True Positive"
    assert result["automation_playbook"] == PLAYBOOK_CATALOG["malware"]["name"]


def test_phishing_requires_verdict_plus_url_or_interaction():
    uncertain = evaluate_alert(_alert("Phishing URL visited", raw={"domain": "login.example.test", "action": "visited"}))
    assert uncertain["classification"] == "Needs Review"
    verified = evaluate_alert(_alert("Phishing URL visited", raw={
        "domain": "login.example.test", "action": "visited",
        "threat": {"indicator_reputation": "phishing"},
    }))
    assert verified["classification"] == "True Positive"
    assert verified["automation_playbook"] == PLAYBOOK_CATALOG["phishing"]["name"]


def test_reconnaissance_requires_structured_port_or_target_count():
    result = evaluate_alert(_alert("Network port scan", raw={"scan": {"distinct_destination_ports": list(range(1, 11))}}))
    assert result["classification"] == "True Positive"
    assert result["automation_playbook"] == PLAYBOOK_CATALOG["recon"]["name"]


def test_web_attack_requires_signature_or_type_and_http_request():
    uncertain = evaluate_alert(_alert("Web application SQL injection", raw={"attack_type": "SQL injection"}))
    assert uncertain["classification"] == "Needs Review"
    verified = evaluate_alert(_alert("Web application SQL injection", raw={
        "attack_type": "SQL injection", "http": {"request": "GET /search?q=%27%20OR%201%3D1"},
    }))
    assert verified["classification"] == "True Positive"
    assert verified["automation_playbook"] == PLAYBOOK_CATALOG["web"]["name"]


def test_outbound_connection_requires_source_verdict_or_corroboration():
    uncertain = evaluate_alert(_alert("Outbound network connection", raw={"network": {"direction": "outbound"}}))
    assert uncertain["classification"] == "Needs Review"
    verified = evaluate_alert(_alert("Outbound network connection", raw={
        "network": {"direction": "outbound"},
        "threat": {"indicator_reputation": "malicious"},
    }))
    assert verified["classification"] == "True Positive"
    assert verified["automation_playbook"] == PLAYBOOK_CATALOG["network"]["name"]


def test_data_loss_requires_sensitive_match_and_transfer_context():
    uncertain = evaluate_alert(_alert("DLP policy match", raw={"dlp_match_count": 1}))
    assert uncertain["classification"] == "Needs Review"
    verified = evaluate_alert(_alert("DLP policy match", raw={
        "dlp_match_count": 2, "network": {"direction": "outbound", "bytes_out": 50000},
    }))
    assert verified["classification"] == "True Positive"
    assert verified["automation_playbook"] == PLAYBOOK_CATALOG["data"]["name"]


def test_privileged_group_change_without_authorization_context_stays_needs_review():
    result = evaluate_alert(_alert("Privilege escalation", raw={
        "windows_event_id": 4728, "target_group": "Domain Admins",
        "actor": "admin-a", "target_user": "user-b",
    }))
    assert result["classification"] == "Needs Review"
    assert result["automation_playbook"] == PLAYBOOK_CATALOG["privilege"]["name"]
    assert any("approval status" in item.lower() or "whether it was approved" in item.lower() for item in result["automation_findings"].splitlines())


def test_explicitly_unauthorized_privileged_group_change_is_true_positive():
    result = evaluate_alert(_alert("Privilege escalation", raw={
        "windows_event_id": 4728, "target_group": "Domain Admins",
        "actor": "admin-a", "target_user": "user-b", "change_authorized": False,
    }))
    assert result["classification"] == "True Positive"


def test_synthetic_noise_ground_truth_is_fp_but_not_applied_to_imported_data():
    trusted = _alert("Potential suspicious login", raw={
        "metadata": {"synthetic": True, "expected_incident_id": "NOISE"},
    })
    trusted["is_synthetic"] = 1
    synthetic = evaluate_alert(trusted)
    assert synthetic["classification"] == "False Positive"
    assert synthetic["automation_disposition"] == "Benign Positive - Suspicious But Expected"

    # An uploaded row cannot self-assert the simulator's internal ground truth.
    imported = evaluate_alert(_alert("Potential suspicious login", raw={
        "metadata": {"synthetic": True, "expected_incident_id": "NOISE"},
    }))
    assert imported["classification"] == "Needs Review"


def test_explicit_malicious_verdict_does_not_classify_an_unsupported_event():
    result = evaluate_alert(_alert("Unknown event", raw={"threat": {"verdict": "malicious"}}))
    assert result["classification"] == "Needs Review"
    assert result["automation_disposition"] == "Undetermined"
    assert result["automation_playbook"] == "No matching playbook"


def test_all_engine_outputs_have_required_fields_and_explanations():
    result = evaluate_alert(_alert("Unknown event"))
    for key in (
        "classification", "automation_disposition", "automation_playbook",
        "automation_findings", "automation_explanation", "automation_evidence",
        "automation_confidence", "automation_version",
    ):
        assert key in result
    assert result["automation_explanation"].strip()
    assert 0 <= result["automation_confidence"] <= 100


def test_expected_internal_dns_is_false_positive_only_with_protocol_port_and_private_resolver():
    good = evaluate_alert(_alert("Internal DNS lookup", raw={
        "network": {"destination_port": 53, "protocol": "UDP", "direction": "internal"},
    }, destination_ip="192.168.0.53"))
    assert good["classification"] == "False Positive"
    assert good["automation_playbook"] == PLAYBOOK_CATALOG["operations"]["name"]
    weak = evaluate_alert(_alert("Internal DNS lookup", raw={
        "network": {"destination_port": 53, "protocol": "UDP", "direction": "internal"},
    }, destination_ip="203.0.113.53"))
    assert weak["classification"] == "Needs Review"


@pytest.mark.parametrize(("event_type", "playbook_key"), [
    ("Repeated authentication failures", "authentication"),
    ("MFA push burst", "authentication"),
    ("Cloud console login from new region", "authentication"),
    ("Unexpected administrator group change", "privilege"),
    ("New OAuth application permission", "privilege"),
    ("Firewall policy modification", "privilege"),
    ("Suspicious scheduled task creation", "malware"),
    ("Endpoint protection service stopped", "malware"),
    ("Phishing attachment blocked", "phishing"),
    ("User reported suspicious message", "phishing"),
    ("Possible command-and-control beacon", "network"),
    ("Low-prevalence web destination", "network"),
    ("Lateral administrative connection", "network"),
    ("Internal port sweep detected", "recon"),
    ("Network port scan", "recon"),
    ("Web application SQL injection pattern", "web"),
    ("After-hours employee table query", "data"),
    ("Removable storage mounted", "data"),
    ("Unusual finance share access", "data"),
    ("Routine software inventory scan", "operations"),
    ("Operating system update installed", "operations"),
])
def test_supported_event_titles_route_to_specific_playbooks(event_type, playbook_key):
    result = evaluate_alert(_alert(event_type))
    assert result["automation_playbook"] == PLAYBOOK_CATALOG[playbook_key]["name"]


def test_nested_import_payload_is_unwrapped_for_classification():
    nested = {
        "network": {"direction": "outbound"},
        "threat": {"indicator_reputation": "malicious"},
    }
    alert = _alert("Outbound network connection", raw={"original_data_json": json.dumps(nested)})
    result = evaluate_alert(alert)
    assert result["classification"] == "True Positive"
    assert "malicious" in result["automation_explanation"].lower() or result["automation_evidence"]


def test_malicious_source_verdict_overrides_allowlist_conflict():
    alert = _alert("Outbound network connection", raw={
        "network": {"direction": "outbound"},
        "threat": {"indicator_reputation": "malicious"},
    })
    result = evaluate_alert(alert, allowlist_entries=[{
        "entity_type": "source_ip", "entity_value": "10.1.2.3",
        "reason": "Previously approved scanner", "is_active": 1,
    }])
    assert result["classification"] == "True Positive"
    assert any("conflicts" in item.lower() for item in result["automation_evidence"])
