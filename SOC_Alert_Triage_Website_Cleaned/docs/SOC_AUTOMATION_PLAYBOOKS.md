# SOC Automation and Investigation Playbooks

## Scope and architecture

The application uses a local, deterministic rules engine in `modules/playbook_engine.py`. It is not integrated with Splunk Enterprise Security, Splunk SOAR, Microsoft Sentinel, Microsoft Defender, or any remote threat-intelligence provider. It evaluates the alert fields already stored by the application, the structured `original_data_json` payload, same-tenant alerts inside a 30-minute correlation window, and an organization-scoped allowlist.

Every newly imported, Event Viewer, or generated alert is evaluated after the complete batch has been inserted. Existing records are processed on application startup when their `automation_executed_at` field is empty. The engine saves the playbook name, findings, evidence, explanation, rule-support score, version, disposition, classification, and execution timestamp. A rule-support score expresses how strongly a deterministic rule was matched; it is not a calibrated probability or a claim of malicious certainty.

No automatic containment, account disablement, host isolation, blocking, or deletion action is implemented. Analyst notes remain separate from automation outputs and do not get overwritten by reprocessing.

## Playbook catalogue and event mapping

| Playbook | Typical event types / indicators used to select it | Core investigation rules |
|---|---|---|
| Authentication Abuse & Password Attack | Brute force, password spraying, failed VPN login, 4624/4625, MFA fatigue, sign-in/login anomalies | True Positive when at least five failed logons share the same username and source IP in the 30-minute window; a successful sign-in correlated with at least two such failures; or at least five MFA prompts with structured denial evidence. |
| Privilege Escalation & Identity Change | Privilege escalation, new administrator account, privileged-group change, OAuth consent, account/group change, Windows 4728/4732/4756/4720/4672 | True Positive only when a privileged-group/account change is additionally marked malicious or explicitly unauthorized in structured telemetry. A group/account change with actor and target but no approval context remains Needs Review; missing approval evidence is not treated as proof of maliciousness. |
| Malware & Suspicious Process Execution | Malware, PowerShell, LSASS, process execution, mshta, scheduled task, shadow-copy deletion, ransomware, credential access | True Positive when structured process identity and command line contain at least two high-signal execution tokens (or a destructive token), or process/event context is paired with an explicit malicious verdict or a corroborated multi-stage sequence. |
| Phishing, Email & Malicious URL | Phishing, spearphishing, email attachment, malicious URL, URL visited/opened | True Positive when an explicit phishing/malicious verdict is paired with a structured URL/domain, attachment hash, or delivery/user-interaction action; or an attachment hash has an explicit malicious attachment verdict. A URL-like string alone is not enough. |
| Outbound Network, DNS & Command-and-Control | Outbound connections, low-prevalence web destinations, C2/beacon, DNS tunnelling, suspicious network activity, lateral movement, SMB/RDP/remote service | True Positive when outbound direction and destination are paired with an explicit malicious verdict; at least three same-host/same-destination records are correlated; or outbound transfer is at least 1 MB and five times a supplied baseline. Explicit source verdicts can also support the general evidence rule when an entity is present. |
| Network Scanning & Reconnaissance | Port scan, port sweep, scan, reconnaissance | True Positive when structured telemetry records at least ten distinct destination ports for a source (including tenant-local related alerts) or at least ten distinct destination hosts. |
| Web Application Attack Investigation | SQL injection, XSS, cross-site scripting, path traversal, WAF/web attack | True Positive only when a structured attack type or WAF signature is paired with an actual HTTP request/URL field. |
| Sensitive Data Access & Exfiltration | DLP match, data loss, database access, bulk file access, exfiltration, sensitive records | True Positive when a structured DLP/sensitive-data match is paired with outbound direction, transfer bytes, or an explicit malicious verdict; alternatively, a large outbound transfer requires an explicit malicious verdict. |
| Expected Operations & Detection Quality | Internal DNS lookup, expected service authentication, successful inventory, completed backup, antivirus update, software deployment | False Positive / Benign Positive when the actual structured source, result/action, account context, protocol/port, and internal destination prove the routine operation. An explicit approval flag or active allowlist match is also accepted. |
| No matching playbook | Unsupported or unrecognized event families with no specialist workflow | Immediately returns Needs Review / Undetermined. Severity and free-text wording are not used to guess a positive or negative result. The original alert is retained for SOC Analyst investigation. |

Playbook selection uses event type, title, category, rule name, and ATT&CK tactic only to choose which investigation workflow should run. These labels and descriptions do not themselves cause a True Positive or False Positive classification.

## Classification and disposition logic

The visible classification is one of `True Positive`, `False Positive`, or `Needs Review`. The automated result is stored separately from the effective classification. The database retains `automated_classification`, `classification_source`, `manual_classification`, the authenticated analyst identity, optional justification and modification timestamp. Manual decisions are also recorded in alert history.

An authenticated SOC Analyst can set or change the effective classification from Alert Management / Alert Investigation. The analyst can explicitly restore the automated result, which removes the manual override. Playbook reprocessing always refreshes the automated classification but preserves an existing analyst override. Organization accounts do not have access to these controls. Dashboard counts, filters, reports and case evidence use the current effective classification.

The additional saved `automation_disposition` retains a more specific internal outcome:

| Visible classification | Internal disposition | Meaning |
|---|---|---|
| True Positive | True Positive - Suspicious Activity | The rule found structured or corroborating evidence meeting a defined investigation threshold. |
| False Positive | Benign Positive - Suspicious But Expected | The event is security-relevant but source telemetry explicitly marks it approved, a tenant allowlist matched, the bundled simulator labels it as background noise, or an operations-specific check validates expected activity. |
| False Positive | False Positive - Incorrect Analytic Logic | The source explicitly states that the detection condition was not met. |
| False Positive | False Positive - Inaccurate Data | The source explicitly marks the data as invalid. |
| Needs Review | Undetermined | Neither malicious evidence nor a supported benign explanation is sufficient. |

Evaluation precedence is:

1. Validate alert ID, event timestamp and event type. A missing/invalid core field produces Needs Review.
2. If no specialist playbook matches the event family, return Needs Review / Undetermined immediately. Severity, suspicious keywords and unrelated fields cannot substitute for a supported rule.
3. For a supported playbook, check structured approval flags and an exact active tenant allowlist match.
4. Respect the bundled generator's `metadata.synthetic=true` + `expected_incident_id=NOISE` fixture marker only when the database row also carries the internal `is_synthetic=1` provenance flag set by the built-in generator. Imported rows default to `is_synthetic=0` and cannot self-assert simulator ground truth.
5. Check explicit detection-condition and data-quality flags.
6. Run the event-specific investigation logic, including same-tenant 30-minute correlation.
7. Apply a source-supplied malicious verdict only when it is linked to a concrete entity/process or corroborated activity.
8. Leave all remaining alerts Undetermined / Needs Review.

Severity is not read by the evaluator. Description text is not used to adjudicate alerts. No threat intelligence is invented or fetched. Documentation-only TEST-NET addresses are not treated as live threat indicators. The rules favor Needs Review over a guessed binary result when telemetry is incomplete.

## Local allowlist

SOC Analysts can configure exact-value allowlist entries in Settings for `source_ip`, `destination_ip`, `host`, `username`, or `event_type`. Entries are scoped to the currently selected organization, retain a justification and creator, and can be disabled without deleting their audit trail. An exact active match is classified as suspicious-but-expected. Use narrow values and document the authorization/change reference; do not allowlist broad patterns or entire address spaces without an approved operational reason.

## Persistence and migration

The `alerts` table receives these additive fields:

- `is_synthetic` (internal provenance set only by the built-in synthetic generator; imports default to 0)
- `automation_disposition`
- `automation_playbook`
- `automation_findings`
- `automation_explanation`
- `automation_evidence_json`
- `automation_confidence`
- `automation_executed_at`
- `automation_version`
- `automated_classification`
- `classification_source`
- `manual_classification`
- `manual_classification_reason`
- `manual_classified_by`
- `manual_classified_at`

The `alert_history` table stores the actor, timestamp, old and new classifications for manual overrides and restores. The `automation_allowlist` table stores tenant-scoped exceptions. The existing alert `status` and `exposure_status` columns are retained for backward compatibility but are no longer exposed or edited in Alert Management, included as Alert Register columns/filters, or displayed as alert-level report status. Case-level exposure status and financial assessment data are unchanged.

For pre-tenancy starter databases, the migration assigns unowned legacy alerts and cases to the sole active organization only when exactly one active organization exists. It does not guess the owner when multiple organizations exist. Existing primary keys, case-alert links, investigation notes, and financial records remain unchanged.

## References and design basis

- Splunk Security Content project: https://github.com/splunk/security_content — Analytic Stories, detections, ATT&CK mappings, and playbook/response-task organization informed event-specific workflows.
- Splunk Enterprise Security 7.3, Triage Notables: https://help.splunk.com/en/splunk-enterprise-security-7/user-guide/7.3/incident-review/triage-notables-on-incident-review-in-splunk-enterprise-security — informs disposition separation for True Positive, False Positive, Benign Positive and Undetermined.
- Splunk Enterprise Security 7.2, Investigate Notable Events: https://help.splunk.com/en/splunk-enterprise-security-7/user-guide/7.2/incident-review/investigate-a-notable-on-incident-review-in-splunk-enterprise-security — informs review of contributing events, risk/context, related investigations and prior activity.
- Microsoft Sentinel, Automation Rules: https://learn.microsoft.com/azure/sentinel/create-manage-automation-rules — informs condition-triggered automation concepts.
- Microsoft Sentinel, Playbooks: https://learn.microsoft.com/en-us/azure/sentinel/automation/create-playbooks — informs modular, event-triggered investigation procedures.
- NIST SP 800-61 Rev. 3: https://csrc.nist.gov/pubs/sp/800/61/r3/final — provides the broader incident response and cybersecurity risk-management foundation.

These sources are design references only. This project does not reproduce vendor proprietary content, call their APIs, or claim vendor integration.
