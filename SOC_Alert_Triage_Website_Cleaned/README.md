# CYBER IMPACT

**SOC TRIAGE & FINANCIAL INCIDENT CASE MANAGER**

A Streamlit security-operations application with a two-column CYBER IMPACT role-based sign-in experience, tenant-isolated alert triage, deterministic alert-to-incident correlation, NIST SP 800-30 case assessment and company-owned financial evaluation.

**Live application:** https://soc-alert-triage-financial-impact.streamlit.app/


## CYBER IMPACT visual identity

The application uses a centralized black, charcoal and metallic-gold theme. The brand asset path is `assets/cyber_impact_logo.png`; placing the approved transparent CYBER IMPACT logo at that location activates it in the login screen, sidebar and page header. The source upload for this build did not include the standalone official logo artwork or the login reference screenshot, so this package uses the CYBER IMPACT wordmark in the interface and a temporary `CI` typographic browser favicon. The favicon is not a replacement for the official shield artwork.

## Role-based workflow

### Organization (Company User)

Users start from one centered entry card. Select **Organization**, then **Sign In** or **Create Account**. Organization registration collects organization name, industry sector, jurisdiction, company currency, user role, username, password and password confirmation. Registration creates a separate organization and binds the account to its organization ID. Organization users never access the SOC Analyst workspace.

After signing in, the company user can:

1. View only incident cases the SOC Analyst has deliberately finalized and approved for that organization.
2. Read the approved summary and automated NIST SP 800-30 findings. Raw alerts, internal SOC notes and case-editing controls are not available.
3. View the automatically generated gross loss, insurance recovery (only when verified policy evidence exists), net loss and all five financial methods.
4. Optionally supply a company financial profile or asset/BIA inventory as additional evidence. This is not required to generate an assessment.

The engine creates an illustrative, system-managed financial baseline when company financial data is absent. The baseline is labelled **SYSTEM-GENERATED ESTIMATE — NOT VERIFIED COMPANY FINANCIAL DATA**. Optional profile and asset updates trigger recalculation automatically. Company-supplied values and detailed financial assumptions remain tenant-restricted and are not exposed to unauthorized SOC users.

The company portal can also retain optional company log files as private organization records. These files are not converted into SOC alerts from the company portal; the SOC Analyst must ingest telemetry from the SOC portal after selecting the target organization.

### SOC Analyst

SOC Analysts select **SOC Analyst** on the same centered entry card. Sign-in requires only username and password. Create Account requires the private bootstrap key, analyst username, role, password and password confirmation. The key is checked against the value stored in Streamlit Secrets or the `SOC_BOOTSTRAP_KEY` environment variable; it is never hardcoded in the source code.

The Analyst workflow is:

1. Explicitly choose a target organization in the sidebar. The app will not show operational data or allow ingestion until a target has been selected.
2. Ingest security telemetry from supported CSV/JSON files, Windows Event Viewer integration or synthetic test data. Each imported alert is bound to the selected organization ID.
3. Review every alert in one centralized Alert Register. Critical, High, Medium, Low and legacy Normal records appear together, with search, sorting, filtering and pagination. No severity level is moved into a separate historical queue.
4. Every imported, Event Viewer or generated alert is automatically evaluated by an event-specific local SOC playbook. The engine records True Positive, False Positive or Needs Review, a detailed internal disposition, playbook, findings, evidence, explanation, rule-support score and execution time. Severity and description keywords are never used to decide the classification. See `docs/SOC_AUTOMATION_PLAYBOOKS.md` for event mappings, thresholds and source references.
5. Run automatic alert-to-incident correlation. The engine normalizes entity keys and event timestamps, then evaluates configurable correlation rules in ascending numeric priority. It supports same-rule/entity deduplication, host/user multi-rule grouping, MITRE tactic progression, shared IOC infrastructure, network-graph lateral movement, process lineage and fuzzy similarity. Each alert is assigned to at most one active incident. Standalone overrides bypass merging.
6. Follow the workflow: **Create or Correlate Incident → Automatic Assessment → Optional Investigation Notes → Send to Company**. NIST risk and all five financial methods are generated automatically from linked alerts, playbook evidence, case context, available company profile and asset inventory. Notes are optional operational documentation and do not block calculation or handoff.
7. Review the generated risk explanation, evidence status, confidence, financial uncertainty and five methods. Use **Send to Company** only when the case is ready for deliberate organization sharing. This action remains an explicit SOC authorization step.

SOC Analysts can view approved headline financial results and method summaries, but cannot view private company rates, financial profiles, invoices or insurance policy terms. Detailed financial assumptions remain available only to the owning organization. The system does not invent verified company financial data, insurance coverage, exposed record counts or control effectiveness.

## Automated playbook classification

The application includes a deterministic, tenant-local playbook engine. It does not call Splunk, Sentinel, external enrichment APIs or remote threat-intelligence services. Playbooks inspect structured alert payloads, validate core fields, correlate related events in a bounded 30-minute window, and apply event-specific evidence rules. An exact, organization-scoped allowlist can mark approved activity as suspicious-but-expected. Insufficient evidence stays **Needs Review / Undetermined**. Only the Investigation Note is manually editable on the alert detail page; classification and all automation fields are read-only. No disruptive response action is performed.

The dark SOC interface presents all alert severities in one register with color-coded severity badges. The former light-theme toggle and alert-level status/exposure controls have been removed from the user-facing workflow.

See [the playbook catalogue, classification matrix, thresholds, migrations and references](docs/SOC_AUTOMATION_PLAYBOOKS.md).

## Alert-to-incident correlation architecture

The correlation engine follows the four-layer architecture in the Alert-to-Incident Grouping Architecture & Playbook Guide:

1. **Deduplication:** repeated alerts with the same rule and canonical entity are grouped as occurrences instead of creating separate incidents.
2. **Entity correlation:** alerts sharing a normalized host or user can join an active incident.
3. **Attack-chain and campaign correlation:** later MITRE tactics and shared infrastructure indicators connect related activity into an incident story.
4. **Primary/secondary hierarchy:** one highest-severity alert is marked Primary; supporting alerts are recorded as Secondary. If a later alert becomes the highest-severity anchor, the audit roles are updated.

The Settings page exposes seven ordered rules. Lower numeric priority wins. Default windows and allowed configuration ranges are:

| Rule | Default window | Allowed range |
|---|---:|---:|
| Same rule + same entity | 30 minutes | 5–60 minutes |
| Same host / user multi-rule | 120 minutes | 60–240 minutes |
| MITRE tactic / campaign pivot | 720 minutes | 120–1,440 minutes |
| Shared IOC / infrastructure | 360 minutes | 60–720 minutes |
| Network graph / lateral movement | 180 minutes | 60–360 minutes |
| Process tree / lineage | 30 minutes | 10–60 minutes |
| Similarity / fuzzy clustering | 60 minutes | 30–120 minutes |

A standalone override (`rule.disable_correlation=true` or `#DONT_CORR#` in the description) bypasses all merge rules. Correlation is tenant-scoped, based on event time rather than import time, and bounded by a 4-hour inactivity timeout and a 24-hour maximum incident duration. Closed incidents are never silently reopened: a later related alert creates a new case and records the prior case as historical context. A partial unique index and the manual case-link workflow enforce one active parent incident per alert. When an alert is moved from a closed case, its old association is retained as unlinked history.

Each automatic assignment writes an explainability record containing the matched rule ID, canonical matched keys, match timestamp and Primary/Secondary role. Incident state tracks the primary alert, deduplication occurrence count, MITRE tactic sequence, unique entities and a composite risk score. High-confidence multi-stage incidents involving privileged users or critical assets may be escalated. Automatic benign auto-close is deliberately not enabled until an approved benign/maintenance allowlist is configured; False Positive alerts are excluded from automatic correlation.

### Synthetic correlation benchmark

The synthetic generator creates chronological UTC event streams with sub-second precision, irregular background gaps, short burst windows, variable detection/ingestion lag, realistic identity and network context, Windows/EDR/proxy event summaries, detection confidence and MITRE ATT&CK mappings. Generated batches support four profiles: `normal-operations`, `brute-force-spike`, `ransomware-intrusion` and `mixed-shift`. The generator accepts an optional deterministic seed and a sliding event-time window from 15 minutes to 24 hours. A hidden `metadata.expected_incident_id` label is stored in generated alerts for evaluation only; the database separately marks built-in simulator rows with an internal provenance flag so uploaded JSON cannot claim simulator ground truth. The grouping engine does not read that label. After correlation, the benchmark reports:

- **Fragmentation rate:** proportion of labeled attack campaigns split across more than one incident.
- **Collision rate:** proportion of resulting cases that contain more than one attack-campaign label.
- **Noise reduction ratio:** reduction in case count relative to the number of labeled synthetic alerts.

These are synthetic test metrics, not operational SOC performance measurements.

Example generator calls (the original `generate_synthetic_alerts(count)` call remains supported):

```python
from modules.synthetic_alerts import generate_synthetic_alerts, iter_synthetic_alerts

# Reproducible event pattern; pass a fixed `now` for identical absolute timestamps.
alerts = generate_synthetic_alerts(50, profile="ransomware-intrusion", seed=42, lookback=360)

# Tick-based event-time replay (returns immediately). Set pace=True to wait each
# modeled inter-arrival interval and emit timestamps from the current UTC clock.
for alert in iter_synthetic_alerts(20, profile="brute-force-spike", seed=7, pace=False):
    handle_alert(alert)
```

All public-looking external IPs are RFC 5737 TEST-NET documentation addresses and the ASN value is a private-use synthetic label. They are intentionally not real threat-intelligence indicators. Batch alerts retain the triage database fields; richer telemetry is kept in `original_data_json` so existing filters, triage decisions, correlation and financial-risk flows remain compatible.

## Automated NIST risk assessment and company financial engine

The assessment service runs locally and synchronously. It requires no analyst-completed NIST form, no organization-entered financial assumptions, no financial spreadsheet, and no Calculate, Save Assessment or Monte Carlo button. A case is assessed when it is created or updated; new alerts correlated into incidents trigger recalculation; changed company profile/asset data also triggers recalculation. On application startup, missing or stale assessments are processed. Input fingerprints and methodology versions prevent duplicate work when nothing relevant has changed.

### NIST SP 800-30 Rev. 1 assessment

The engine examines the alerts linked to a case, including their timestamps, severity, classification, playbook outputs, event descriptions, hosts, source IPs and available structured payloads. It derives a threat scenario, evidence-supported threat source/category, observed behaviours, potential objectives, affected assets, suspected weaknesses/predisposing conditions, likelihood, potential impact and an overall risk score. Likelihood is not simply copied from the highest alert severity: the model also weighs correlated activity, frequency, observed progression, evidence strength and available context.

The score and rating thresholds are a documented, project-defined quantitative implementation of the NIST SP 800-30 risk assessment concepts; they are not a scoring table prescribed by NIST. The saved assessment includes inherent risk, numerical likelihood and impact, an explanation, evidence references, confidence and recommended actions. Control effectiveness remains **Unknown** unless the case contains evidence that supports a conclusion. Residual risk is not calculated when control effectiveness is unknown. Suspected weaknesses are explicitly labelled as suspected rather than verified vulnerabilities.

### Automated financial baseline and evidence status

The financial engine uses available organization metadata, optional organization-owned profile/asset data, alert telemetry, incident timestamps and case history. If a company dataset is missing, a deterministic illustrative baseline is generated automatically using documented default assumptions and uncertainty ranges. It is labelled:

**SYSTEM-GENERATED ESTIMATE — NOT VERIFIED COMPANY FINANCIAL DATA**

This estimate is not represented as an actual company ledger, payroll, revenue statement, invoice or asset register. Asset names inferred from host telemetry remain estimates. Case lifecycle age is displayed as context but is not treated as business downtime unless service-disruption evidence supports it.

Every assessment distinguishes **Confirmed**, **Estimated** and **Unknown** values and records calculation provenance, assumptions, confidence, input hash, dataset/methodology version and calculation timestamp. Suspicious database or file access alone does not prove exfiltration: without explicit exposure evidence, confirmed exposed records remain zero, the exposure state remains **No Evidence**, and any potential exposure scenario is separately labelled and excluded from gross loss. Insurance recovery is zero unless an organization profile contains an explicitly verified policy status and supporting evidence reference; missing or unverified coverage is never invented.

Optional company profile and Asset/BIA inventory uploads remain supported for organizations that have verified information available. They enhance the estimate but are not prerequisites, and changing them automatically recalculates affected incidents. Manual cost overrides and legacy invoice values are not consumed by the automated assessment path.

### Five automatically executed financial methods

All five existing application methods are preserved and run on the same saved incident calculation:

1. **Cost-Based Accounting:** workforce, evidence-supported downtime, incident response, recovery and confirmed data-exposure categories; gross loss; any eligible, verified insurance recovery; and net company loss. Costs are estimated where source values are absent, and overlapping costs are not deliberately counted as separate categories.
2. **Business Impact Analysis (BIA):** asset/service impact curves, asset criticality and business-process context, RTO/RPO/MTD information when available, hypothetical full-outage scenarios at +1, +4, +8 and +24 hours, and a separate observed-duration result. Scenario losses are not presented as an observed outage or added to gross incident loss. Case age alone is not service downtime.
3. **FAIR Loss Magnitude:** primary and secondary single-incident loss ranges (minimum, most likely and maximum), including the relevant workforce, productivity, investigation, recovery, legal, regulatory, contractual and confirmed exposure components. It is not multiplied by annual event frequency.
4. **FAIR-MAM Materiality:** the application's configured weighted materiality model, related-incident aggregation, absolute/relative company thresholds and Material/Non-Material result. This is the project's configured model, not a universally standardized FAIR-MAM formula.
5. **Monte Carlo Simulation:** automatically runs the existing configured probability distributions and iteration methodology with the configured reproducible random seed. Identical inputs and configuration produce the same result. It stores mean, standard deviation, P50/P90/P95, loss distribution, exceedance probabilities and iteration count.

The outputs are single-incident estimates, not a formal accounting opinion, insurer coverage determination, legal assessment or actuarial certification. All five methods are saved with the risk assessment and are refreshed when relevant input data changes. Reports use the latest successfully saved result.

### Permissions and reports

- **SOC Analyst:** can review the automated NIST assessment, supporting alert evidence, confidence, affected assets and approved financial summaries. Private company financial rates, invoice data and policy details remain hidden.
- **Organization user:** can view only its own explicitly shared incidents, full generated financial outputs, methodology assumptions and optional own-company data. It cannot view another organization's records or internal SOC notes/raw telemetry.
- **Handoff:** organization access is not automatic. A SOC Analyst must deliberately approve sharing; revocation remains available. Investigation notes are optional documentation and are not required to calculate or share an assessment.

PDF reports include the executive incident overview, risk scenario and scores, threat analysis, affected assets, supporting evidence, control/residual-risk status, all five financial methods, gross and net loss, insurance status, uncertainty assumptions, provenance, assessment version and timestamp. Company-facing PDFs contain only approved company-visible content.

## Local setup (Windows PowerShell)

Use Python 3.10 or newer. From the extracted project directory:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Configure the private SOC bootstrap key before creating the first SOC Analyst:

```powershell
$env:SOC_BOOTSTRAP_KEY = "replace-with-a-long-random-private-key"
streamlit run app.py
```

Or place the secret in `.streamlit/secrets.toml` (create it locally; never commit it):

```toml
soc_bootstrap_key = "replace-with-a-long-random-private-key"
```

Generate a strong key with:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

On the centered entry card, select **SOC Analyst → Create Account**. Enter the configured private key, analyst username, role, password (at least 12 characters) and password confirmation. The app displays a safe configuration diagnostic if the key cannot be loaded. Keep the key configured while bootstrap-based SOC account creation is required; removing it disables that sign-up path. An authorized analyst administrator may still provision accounts from Settings. Organization sign-up does not require the SOC bootstrap key.

### Streamlit Community Cloud secrets

1. Open the exact deployed app's **Manage app → Settings → Secrets** (not a local `.streamlit/secrets.toml` file and not another Streamlit app).
2. Add this as a **top-level** TOML entry (case-sensitive):

   ```toml
   soc_bootstrap_key = "YOUR_PRIVATE_RANDOM_KEY"
   ```

3. Save the Secrets editor, then choose **Manage app → Reboot app**.
4. The SOC sign-up screen should show a confirmation that a key was detected. If it does not, the screen displays a safe diagnostic explaining whether Streamlit Secrets were unavailable or the expected key name was not found. It never displays the secret value.
5. Create the SOC Analyst account. Keep the key available for additional bootstrap sign-ups, or remove it to disable self-service SOC sign-up. Existing analysts can still sign in.

The loader also accepts top-level `SOC_BOOTSTRAP_KEY` in Streamlit Secrets and the `SOC_BOOTSTRAP_KEY` process environment variable. The preferred Cloud format remains the lowercase top-level TOML key above. Do not put the key in GitHub, screenshots, or a public project file.

Never put a real key, password or API secret in GitHub, a project ZIP or a screenshot.

## First-use sequence

1. The app owner configures the private SOC bootstrap key. A SOC Analyst account is created through the bootstrap-protected sign-up form.
2. Organization users register from the same entry card by selecting Organization → Create Account.
3. The SOC Analyst selects the target organization before importing or ingesting logs.
4. The Analyst reviews alerts and runs the ordered, configurable correlation rules described above.
5. The Analyst creates or opens a case. The NIST assessment and five financial methods are calculated and saved automatically; investigation notes are optional.
6. The Analyst deliberately selects **Send to Company**. The case status changes to `Sent to Organization`, and the organization receives the sanitized, read-only report.
7. The Organization user immediately sees the generated results. An optional verified company profile or asset/BIA inventory can be supplied to improve the baseline and will trigger automatic recalculation.
8. The Organization views the five-method assessment and exports the latest report. It does not need to configure or manually run financial calculations.

## Project structure

```text
app.py                           Streamlit entry point and role-based routing
config.py                        Application constants and SQLite configuration
requirements.txt                 Runtime Python dependencies
requirements-dev.txt              Runtime dependencies plus pytest for the test suite
pytest.ini                        Test discovery and import-path configuration
assets/                           Theme stylesheet and brand icon
data/soc_triage.db                Starter SQLite database and sample records
data/alerts.csv                  Sample alert dataset
modules/auth_ui.py               Unified centered role selector, sign-in and bootstrap-protected sign-up
modules/tenancy.py                User roles, organization tenancy and company dataset controls
modules/organization_portal.py    Company-only case, dataset and financial pages
modules/alert_triage.py           Unified alert register, SOC ingestion and read-only automated investigation
modules/playbook_engine.py        Tenant-local event-specific automated playbook classification
docs/SOC_AUTOMATION_PLAYBOOKS.md  Playbook mappings, decision rules, migration notes and references
modules/correlation.py            Tenant-scoped ordered alert-to-incident correlation and explainability audit
modules/case_management.py        SOC incident case management
modules/company_case_workspace.py Automated NIST assessment, explicit company handoff and read-only financial results
modules/automated_assessment.py    Automated NIST risk, illustrative baseline, five-method calculation and recalculation engine
modules/financial_engine.py       Per-incident cost accounting, insurance and tenant access controls
modules/financial_methods.py      BIA, FAIR loss magnitude, FAIR-MAM and Monte Carlo calculation methods
modules/financial_impact.py       Read-only SOC view of all five assessment method outputs
modules/database.py               SQLite persistence and organization-scoped dashboard queries
modules/reports.py                Internal SOC and sanitized company PDF reports
```

## Security and deployment notes

- Passwords are stored as salted PBKDF2-HMAC-SHA256 hashes. Passwords must be at least 12 characters.
- Company user registration creates a unique company record and links the new user to that organization ID. Tenant-owned queries validate the authenticated user's role and company ID.
- The unified entry card verifies the selected role on sign-in and routes users to separate role-restricted workspaces. Organization users cannot access raw alert queues, detailed telemetry, SOC notes, case-editing tools or another tenant's information through the application interface and tenant-aware backend helpers.
- The supplied app uses SQLite. SQLite does not provide PostgreSQL-style row-level security. For production multi-tenant use, migrate to PostgreSQL and configure database row-level security, HTTPS, managed secrets, persistent backups, MFA/SSO, rate limiting and access reviews.
- Persist `data/soc_triage.db` when deploying. Ephemeral container storage can lose user accounts, uploaded datasets and audit history during redeployment.
- Optional VirusTotal, AbuseIPDB and AlienVault OTX integrations are not enabled in this build because no API credentials were supplied.
- Keep generated company baselines and all synthetic test records clearly distinguished from verified organization data.


## Run, deploy and test

Install runtime dependencies and start the app locally:

```bash
python -m pip install -r requirements.txt
streamlit run app.py
```

For the test suite, install the development requirements and run:

```bash
python -m pip install -r requirements-dev.txt
pytest -q
```

For Streamlit Community Cloud, use `app.py` as the main file and keep `requirements.txt` at the project root. Continue using the existing top-level Streamlit Secret `soc_bootstrap_key` (or the existing `SOC_BOOTSTRAP_KEY` environment variable) for analyst bootstrap. No new environment variables or external service credentials are required for the playbook engine. Persist `data/soc_triage.db` with a persistent volume or managed database; the included SQLite file is a starter database, not a multi-instance production datastore.

On startup, additive SQLite migrations preserve existing records and add the automated assessment, baseline and recalculation-history structures. Missing or stale incidents are backfilled synchronously. In a legacy database with exactly one active organization, unassigned starter alerts and cases are adopted automatically. With multiple active organizations, unassigned historical records remain unassigned rather than guessing which tenant owns them; an administrator must resolve that ownership before those records can be viewed or processed.
