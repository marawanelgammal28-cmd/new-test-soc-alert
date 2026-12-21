# Automated NIST and Organization Financial Assessment — Methodology Notes

This document describes the deterministic local assessment service implemented by `modules/automated_assessment.py` and the five existing financial methods in `modules/financial_methods.py`. It distinguishes the evidence-driven NIST assessment from the organization-owned financial dataset workflow. It does not claim that the project's custom numerical scales or financial formulas are prescribed by NIST or FAIR.

## 1. Evidence states and limits

Each material input is treated as one of:

- **Confirmed:** explicitly supported by an incident record or direct telemetry field.
- **Estimated:** derived by a documented deterministic rule or from an Organization-generated illustrative dataset.
- **Unknown:** not sufficiently supported by available evidence.

Alert descriptions, effective classifications, playbook outputs, evidence payloads, event times, hosts and source IPs are used as incident evidence. Threat attribution is deliberately limited: third-party/vendor terms, globally routable source IPs, authentication/privilege indicators, or private source addresses can suggest a source category, but they do not identify a person or establish attribution.

The local behaviour groups include authentication, privilege escalation, malware execution, lateral movement, command and control, data access, data exfiltration, availability disruption, integrity modification, and phishing/social engineering. These are keyword/rule-based indicators from local alert and playbook evidence, not independent threat-intelligence findings. ATT&CK technique IDs are not fabricated; the assessment only reports an ID where source telemetry explicitly provides one.

A database/file access indicator is not sufficient to establish exfiltration. Confirmed exposure requires an explicit exposure status/flag or explicit confirmed exposed-record field. Without that, exposure is `No Evidence`, confirmed exposed records remain zero, and a potential scenario (where available) is separate from confirmed loss.

## 2. NIST SP 800-30 Rev. 1 risk model

The implementation follows the NIST SP 800-30 Rev. 1 risk-assessment concepts—threat source/event, vulnerabilities and predisposing conditions, likelihood, impact and risk determination—using the application's own documented quantitative model. The model is not an official NIST scoring table.

### Likelihood

A 1–5 likelihood score starts at 1 and adds the following evidence-based increments, capped at 5:

1. At least one linked alert is classified True Positive: +1.
2. At least three linked alerts are True Positive: +1.
3. At least two distinct observed behaviour groups are present: +1.
4. At least four alerts span 15 minutes or more, or timestamps are unavailable: +1.
5. At least one True Positive exists, mean playbook confidence is at least 0.85, and at least two behaviour groups are present: +1.

The corresponding labels are Very Low (1), Low (2), Moderate (3), High (4), and Very High (5). Severity is retained as context but does not by itself set likelihood.

### Impact

Confidentiality, integrity and availability are independently scored from 1 to 5 based on observed behaviour indicators. Data access raises confidentiality impact; exfiltration indicators raise it further, while confirmed exposure is separately evidenced. Privilege escalation, malware or integrity modification raise integrity impact. Availability disruption raises availability impact, with ransomware/denial-of-service indicators receiving the highest availability score in this model.

NIST assessment deliberately does **not** read the Organization's private financial profile or asset inventory. Business/asset impact is therefore based on incident telemetry and a conservative host-context estimate, rather than on private company financial assumptions. The overall impact score is the maximum of the CIA and business/asset dimensions.

### Risk rating and confidence

`Inherent risk score = likelihood score × impact score` (range 1–25). The project bands are:

| Score | Project risk classification |
|---:|---|
| 1–4 | Low |
| 5–9 | Moderate |
| 10–16 | High |
| 17–25 | Critical |

Confidence is High only when alert evidence completeness is at least 90%, mean playbook confidence is at least 0.80, and there is a True Positive or recognized behaviour evidence. It is Moderate when completeness is at least 60% and a True Positive or behaviour evidence exists; otherwise it is Low. No linked alerts yields Low confidence.

Control effectiveness is **Unknown** unless verified control-effectiveness evidence is available. The current automated telemetry model does not infer verified control effectiveness, so residual risk and its numeric score remain unavailable rather than being calculated from an invented control score. Vulnerability/control weaknesses inferred from alert behaviour are labelled suspected and unverified.

## 3. Organization financial dataset generation and submission

The application does not automatically calculate financial impact from an unsubmitted or implicit baseline. The incident must first be shared with its owning Organization by an authenticated SOC Analyst. That action creates a `case_financial_workflow` entry in `Awaiting Organization Dataset`; it does not produce a financial result.

The Organization user can then explicitly choose one of two sources:

1. **Generate financial dataset:** the application creates an illustrative dataset using the existing generator. It is labelled exactly:

   > SYSTEM-GENERATED ESTIMATE — NOT VERIFIED COMPANY FINANCIAL DATA

2. **Upload financial dataset:** the Organization uploads the application template in CSV or Excel format. The parser and validator check the dataset structure, required fields, types, numeric values, missing values, non-negative financial figures where required, and currency consistency before the dataset is accepted.

Each accepted dataset is stored as an immutable version with its source type, source reference, hash, currency, submitting user and timestamp. The Organization must then select a shared incident and explicitly submit the current dataset version for that case. Only then can the financial processor run. A generated dataset remains an estimate; an uploaded dataset is identified as Organization-supplied and is not independently verified by this application.

The financial workflow statuses are:

| Status | Meaning |
|---|---|
| `Awaiting Organization Dataset` | The case was shared and no dataset has been submitted for it. |
| `Dataset Submitted` | The Organization submitted a dataset and it is queued for processing. |
| `Validation Failed` | The submitted dataset failed validation. |
| `Calculation In Progress` | The financial engine is processing the submitted dataset. |
| `Financial Impact Ready` | A calculation completed successfully for the associated dataset version. |
| `Recalculation Required` | The Organization changed/replaced the dataset after an earlier calculation. |
| `Calculation Failed` | Processing did not complete successfully. |

A dataset update creates a new version and invalidates the previous result for the affected incidents. Cases that had already been submitted are reassessed using the new version. A result is exposed as current only when its workflow status is `Financial Impact Ready` and it is tied to a dataset version.

## 4. Automated incident facts and cost treatment

Financial facts are calculated only after a dataset version has been associated with the case. The processor uses the exact version submitted for that incident, not whichever profile might later become the Organization's latest dataset.

- Internal labour hours use 0.75 hour per actionable alert, with a 0.5-hour minimum and a 40-hour cap.
- Actionable alerts comprise True Positives plus 0.35 × Needs Review alerts for this estimate.
- DFIR hours are estimated from malware, integrity modification, privilege escalation, command-and-control or lateral-movement indicators; when these are absent, a smaller bounded estimate can be derived from True Positive count.
- Legal effort is estimated only when exposure evidence is explicitly confirmed.
- Confirmed record count comes only from explicit evidence fields. Otherwise it remains zero and the count is described as unknown/not confirmed.
- Asset restoration estimates are applied only to assets associated with compromise indicators such as malware, integrity modification or privilege compromise.
- No regulatory fine, SLA penalty, customer compensation, legal claim, invoice or insurance settlement is invented.
- Case age or open/closed status is not treated as actual business downtime. Without direct operational-state evidence, actual downtime, degraded time and failover time remain zero.

Generated datasets use labelled illustrative company assumptions; they are not real payroll, revenue, invoice or policy records. An uploaded dataset is Organization-supplied, but the application does not independently audit the source values. The automation path does not consume legacy SOC-entered incident cost overrides.

## 5. The five financial methods

All five configured methods run from the same incident facts and the exact submitted dataset version. Their outputs are model estimates, not audited accounting amounts.

1. **Cost-Based Accounting:** mutually distinct workforce, business downtime, incident response, recovery and confirmed data-exposure categories are combined into gross incident loss. Verified insurance recovery is deducted only where the Organization dataset explicitly marks the policy as verified/confirmed and includes a supporting evidence reference. Otherwise recovery is zero. Net loss is gross loss less eligible insurance recovery.
2. **Business Impact Analysis (BIA):** actual-duration impact uses only evidence-supported outage, degraded-operation and failover durations, with configured asset loss curves and applicable RTO/RPO/MTD penalties. The +1h, +4h, +8h and +24h figures are separate hypothetical full-outage scenarios. They are not observed downtime and are not added to Cost-Based Accounting gross loss.
3. **FAIR Loss Magnitude:** estimates minimum, most-likely and maximum primary and secondary single-incident loss. It does not multiply the incident's loss magnitude by annual frequency.
4. **FAIR-MAM Materiality:** uses the existing project-configured primary/secondary and weighted materiality logic, related-incident aggregation and configured company thresholds. This is the application's configured model, not a universally standardized FAIR-MAM formula.
5. **Monte Carlo Simulation:** invokes the existing local distribution/iteration methodology, configured seed and iteration count, and saves mean, standard deviation, P50, P90, P95, loss distribution and threshold-exceedance probabilities. A fixed seed and unchanged inputs/configuration make the run reproducible; a changed input fingerprint requires a new result.

The exact financial ranges and distributions are read from the submitted dataset's `financial_assessment` configuration. The generated dataset uses its configured triangular distribution and 10,000 iterations by default when the Organization has not supplied alternate settings.

## 6. Recalculation, persistence and versioning

The service stores stable NIST and financial input fingerprints, dataset/methodology versions and calculation timestamps. NIST freshness is tracked independently of financial freshness. A case without an Organization-submitted dataset can have a current NIST result but has no financial result to complete. After a valid dataset submission, financial output is tied to that specific dataset version.

Case create/update, alert correlation/import and application startup can refresh NIST assessment. Dataset submission triggers the financial calculation. A newer Organization dataset version marks prior associated results stale and triggers recalculation. Failed processing records a failure state and remains retryable; it does not replace a previous result with a fabricated success state.

Current version identifiers:

- NIST methodology: `nist_sp800_30_rev1_auto_v1`
- Automation service: `incident_assessment_automation_v1`
- Financial methodology: `per_incident_v3_auto`

Database changes are additive. Existing alerts, cases, accounts, companies and historical calculation records are preserved. Legacy financial baselines remain only for migration/audit compatibility; they are not treated as current results under the new Organization-submitted dataset workflow.

## 7. Authorization and information sharing

Automating NIST assessment does not approve Organization access. SOC-to-Organization sharing remains a deliberate, separately permissioned action. Organization users are restricted to their own approved cases and financial datasets. Dataset generation, upload, versioning and case submission require an authenticated user belonging to the owning Organization.

SOC Analyst result views check the selected Organization and return only approved financial summaries/method outputs. They do not return private dataset rows, company rates, invoice inputs or policy terms. Organization-only helpers enforce the authenticated Organization role and tenant ID. Revoking Organization access makes the case and its financial output unavailable to that Organization.

## 8. Known limitations

The model is deterministic and offline. It cannot establish threat-actor identity, verify controls without control telemetry, prove data exfiltration without direct evidence, or reconstruct outage duration from alert timestamps alone. Generated financial data is illustrative and may have wide uncertainty. Uploaded values are Organization-supplied and are not independently audited. The model is intended as a project decision-support estimate, not a substitute for a formal risk owner review, financial audit, legal determination, insurer coverage decision or actuarial report.
