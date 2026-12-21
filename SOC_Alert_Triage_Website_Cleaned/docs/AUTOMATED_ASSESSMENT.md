# Automated NIST and Financial Assessment — Methodology Notes

This document describes the deterministic local model implemented by `modules/automated_assessment.py` and the five financial methods in `modules/financial_methods.py`. It is intended to make the application's calculations reviewable and reproducible. It does not claim that the project's custom numerical scales or financial formulas are prescribed by NIST or FAIR.

## 1. Evidence states and limits

Each material input is treated as one of:

- **Confirmed:** explicitly supported by an incident record, organization-owned profile/inventory, or direct telemetry field.
- **Estimated:** derived by a documented deterministic rule or illustrative baseline assumption.
- **Unknown:** not sufficiently supported by available evidence.

Alert descriptions, classifications, playbook outputs, evidence payloads, event times, hosts and source IPs are used as evidence. Threat attribution is deliberately limited: third-party/vendor terms, globally routable source IPs, authentication/privilege indicators, or private source addresses can suggest a source category, but they do not identify a person or establish attribution.

The local behaviour groups include authentication, privilege escalation, malware execution, lateral movement, command and control, data access, data exfiltration, availability disruption, integrity modification, and phishing/social engineering. These are keyword/rule-based indicators from the local alert and playbook evidence, not an independent threat-intelligence finding. ATT&CK technique IDs are not fabricated; the assessment only reports an ID where source telemetry explicitly provides one.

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

Confidentiality, integrity and availability are independently scored from 1 to 5 based on the observed behaviour indicators. Data access raises confidentiality impact; exfiltration indicators raise it further, while confirmed exposure is separately evidenced. Privilege escalation, malware or integrity modification raise integrity impact. Availability disruption raises availability impact, with ransomware/denial-of-service indicators receiving the highest availability score in this model.

Business/asset impact uses a matched organization inventory's criticality tier when available. If no inventory match exists, the score uses an explicitly estimated host-context default; an inferred host tier is not represented as a verified inventory value. The business score also considers whether actionable alerts exist. The overall impact score is the maximum of the CIA and business/asset dimensions.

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

## 3. System-generated financial baseline

When the company has not supplied a financial profile, the engine builds an illustrative baseline and labels it exactly:

> SYSTEM-GENERATED ESTIMATE — NOT VERIFIED COMPANY FINANCIAL DATA

Known company currency, industry, jurisdiction, employee count and fiscal year are reused as metadata where available. Missing employee count defaults to 100 for modelling only. Illustrative annual revenue is employee count used × 150,000 currency units; blended labour is 35 currency units/hour; external DFIR is 175/hour; external legal is 225/hour; cost per exposed record is 25; contribution margin is 30%; operating days are 250. These are model assumptions, not observed company records or external benchmark claims. The generated baseline contains no fabricated policy, insurance limit, deductible or coverage.

An organization's optional company profile and asset/BIA inventory can replace or supplement the illustrative values. Estimated host assets created from alert hostnames remain labelled as generated/inferred and are not presented as verified inventory entries.

## 4. Automated incident facts and cost treatment

- Internal labour hours use 0.75 hour per actionable alert, with a 0.5-hour minimum and a 40-hour cap.
- Actionable alerts comprise True Positives plus 0.35 × Needs Review alerts for this estimate.
- DFIR hours are estimated from malware, integrity modification, privilege escalation, command-and-control or lateral-movement indicators; when these are absent, a smaller bounded estimate can be derived from True Positive count.
- Legal effort is estimated only when exposure evidence is explicitly confirmed.
- Confirmed record count comes only from explicit evidence fields. Otherwise it remains zero and the count is described as unknown/not confirmed.
- Asset restoration estimates are applied only to assets associated with compromise indicators such as malware, integrity modification or privilege compromise.
- No regulatory fine, SLA penalty, customer compensation, legal claim, invoice or insurance settlement is invented.
- Case age or open/closed status is not treated as actual business downtime. Without direct operational-state evidence, actual downtime, degraded time and failover time remain zero.

The automation path does not consume legacy user-entered incident cost overrides or company expense overrides. Such records may remain in the database for backwards compatibility, but they do not drive these automated assessments.

## 5. The five financial methods

All five configured methods run automatically from the same saved incident facts and company baseline/profile. Their outputs are model estimates, not audited accounting amounts.

1. **Cost-Based Accounting:** mutually distinct workforce, business downtime, incident response, recovery and confirmed data-exposure categories are combined into gross incident loss. Verified insurance recovery is deducted only where the policy is explicitly marked verified/confirmed and has a supporting evidence reference. Otherwise recovery is zero. Net loss is gross loss less eligible insurance recovery.
2. **Business Impact Analysis (BIA):** actual-duration impact uses only evidence-supported outage, degraded-operation and failover durations, with configured asset loss curves and applicable RTO/RPO/MTD penalties. The +1h, +4h, +8h and +24h figures are separate hypothetical full-outage scenarios. They are not observed downtime and are not added to Cost-Based Accounting gross loss.
3. **FAIR Loss Magnitude:** estimates minimum, most-likely and maximum primary and secondary single-incident loss. It does not multiply the incident's loss magnitude by annual frequency.
4. **FAIR-MAM Materiality:** uses the existing project-configured primary/secondary and weighted materiality logic, related-incident aggregation and configured company/insurance thresholds. This is the application's configured model, not a universally standardized FAIR-MAM formula.
5. **Monte Carlo Simulation:** invokes the existing local distribution/iteration methodology, configured seed and iteration count, and saves mean, standard deviation, P50, P90, P95, loss distribution and threshold-exceedance probabilities. A fixed seed and unchanged inputs/configuration make the run reproducible; a changed input fingerprint requires a new result.

The exact financial ranges and distributions are read from the existing `financial_assessment` configuration. The automated baseline uses a triangular distribution and 10,000 iterations if the company has no configuration.

## 6. Recalculation, persistence and versioning

The service stores a stable input fingerprint, dataset/methodology versions and calculation timestamp. It skips an unchanged case whose stored fingerprint and methodology versions match. Case create/update/status changes, alert correlation/import, optional company profile/inventory changes and application startup invoke the processor. Startup processing backfills missing or stale assessments. Failed processing remains retryable and does not replace a previously successful assessment with a fabricated success state.

Current version identifiers:

- NIST methodology: `nist_sp800_30_rev1_auto_v1`
- Automation service: `incident_assessment_automation_v1`
- Financial methodology: `per_incident_v3_auto`

Database changes are additive. Existing alerts, cases, accounts, companies and legacy assessment records are preserved. Audit/recalculation records retain the automated processing history.

## 7. Authorization and information sharing

Automating calculations does not approve company access. SOC-to-company sharing remains a deliberate, separately permissioned action. Organization users are restricted to their own company's approved cases. Detailed company rates, policy data and assumptions are restricted to authorized organization users; SOC result reads use sanitized outputs. Revoking access remains available. Investigation notes are optional and are not required for calculation or handoff.

## 8. Known limitations

The model is deterministic and offline. It cannot establish threat-actor identity, verify controls without control telemetry, prove data exfiltration without direct evidence, or reconstruct outage duration from alert timestamps alone. Generic financial defaults are illustrative and may have wide uncertainty; decision-makers should replace them with verified company-owned inputs when those become available. The model is intended as a project decision-support estimate, not a substitute for a formal risk owner review, financial audit, legal determination, insurer coverage decision or actuarial report.
