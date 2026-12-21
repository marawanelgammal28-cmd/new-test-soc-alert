# CYBER IMPACT

**SOC TRIAGE & FINANCIAL INCIDENT CASE MANAGER**

A Streamlit security-operations application with a two-column CYBER IMPACT role-based sign-in experience, tenant-isolated alert triage, deterministic alert-to-incident correlation, NIST SP 800-30 case assessment and company-owned financial evaluation.

**Live application:** https://soc-alert-triage-financial-impact.streamlit.app/


## CYBER IMPACT visual identity

The application uses a centralized black, charcoal and metallic-gold theme and a shared branding component across the login screen, SOC Analyst sidebar, Organization sidebar and major page headers. The supplied archive includes the official 256 × 256 CYBER IMPACT favicon mark, which is reused without distortion alongside the CYBER IMPACT wordmark. It did not include a separate full-size logo/wordmark artwork file; the supplied favicon mark is therefore used as the available official logo asset. Replace it centrally when the approved full-size artwork is available.

## Role-based workflow

### Organization (Company User)

Users start from one centered entry card. Select **Organization**, then **Sign In** or **Create Account**. Organization registration collects organization name, industry sector, jurisdiction, company currency, user role, username, password and password confirmation. Registration creates a separate organization and binds the account to its organization ID. Organization users never access the SOC Analyst workspace.

After signing in, the company user can:

1. View only incident cases the SOC Analyst has deliberately finalized and approved for that organization.
2. Read the approved case summary and automated NIST SP 800-30 findings. Raw alerts and internal SOC notes are not exposed.
3. See which cases are awaiting a financial dataset, have a submitted dataset, or have a completed financial assessment.
4. Generate an estimated financial dataset or upload the organization's own CSV/Excel dataset, review validation, and submit a selected dataset for a specific case.
5. Review the full financial calculation and its assumptions after processing completes.

Financial assessment is not calculated from an automatic baseline. The organization must explicitly generate or upload a dataset and submit it for the relevant incident. A generated dataset is clearly labelled **SYSTEM-GENERATED ESTIMATE — NOT VERIFIED COMPANY FINANCIAL DATA**; uploaded data is identified by its source and version. Organization data and detailed financial assumptions remain tenant-restricted.

The company portal can also retain optional company log files as private organization records. These files are not converted into SOC alerts from the company portal; the SOC Analyst must ingest telemetry from the SOC portal after selecting the target organization.

### SOC Analyst

SOC Analysts select **SOC Analyst** on the same centered entry card. Sign-in requires only username and password. Create Account requires the private bootstrap key, analyst username, role, password and password confirmation. The key is checked against the value stored in Streamlit Secrets or the `SOC_BOOTSTRAP_KEY` environment variable; it is never hardcoded in the source code.

The Analyst workflow is:

1. Explicitly choose a target organization in the sidebar. The app will not show operational data or allow ingestion until a target has been selected.
2. Ingest security telemetry from supported CSV/JSON files, Windows Event Viewer integration or synthetic test data. Each imported alert is bound to the selected organization ID.
3. Review every alert in one centralized Alert Register. Critical, High, Medium, Low and legacy Normal records appear together, with search, sorting, filtering and pagination. No severity level is moved into a separate historical queue.
4. Every imported, Event Viewer or generated alert is evaluated by an event-specific local SOC playbook. A supported playbook records its disposition and evidence. An unsupported event or insufficient evidence is assigned **Needs Review**; severity and suspicious description keywords alone never create a True Positive or False Positive result.
5. A SOC Analyst can manually change an alert classification to True Positive, False Positive or Needs Review. Each override records the previous and new classification, authenticated analyst, timestamp and optional justification. Manual decisions are preserved during automation reprocessing; the analyst can explicitly restore the latest automated classification. Organization users cannot access these controls.
6. Run automatic alert-to-incident correlation. The engine normalizes entity keys and event timestamps, then evaluates configurable correlation rules in ascending numeric priority. It supports same-rule/entity deduplication, host/user multi-rule grouping, MITRE tactic progression, shared IOC infrastructure, network-graph lateral movement, process lineage and fuzzy similarity.
7. Follow the workflow: **Create or Correlate Incident → Automated NIST Assessment → Investigation → Send to Organization**. NIST assessment is generated from incident evidence independently of the organization's financial dataset. The financial workflow remains pending until the organization submits a valid dataset for that case.
8. Review the NIST risk explanation and use **Send to Organization** only when the case is ready for deliberate sharing. This action creates a pending financial assessment request; it does not finalize an illustrative financial calculation.

SOC Analysts can view approved financial summaries after the organization's dataset has been processed, but cannot view private company rates, raw dataset rows, detailed financial profile values, invoices or insurance policy terms. The result is read-only in the SOC workspace.

## Automated and analyst-controlled classification

The application includes a deterministic, tenant-local playbook engine. It does not call Splunk, Sentinel, external enrichment APIs or remote threat-intelligence services. Playbooks inspect structured alert payloads, validate core fields, correlate related events in a bounded 30-minute window, and apply event-specific evidence rules. An exact, organization-scoped allowlist can mark approved activity as suspicious-but-expected.

If no playbook matches an event, the fallback is **Needs Review / Undetermined**. If a playbook matches but the evidence is insufficient, the result is also **Needs Review / Undetermined**. Severity and description keywords do not independently classify an alert. The engine preserves the automated result separately from the effective classification. A SOC Analyst may set a manual classification, with an audit record and optional reason; automation reprocessing cannot silently overwrite that override. The analyst may explicitly restore the latest automated result. Organization accounts do not have access to classification controls. No disruptive response action is performed.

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

## Automated NIST risk assessment and organization-owned financial assessment

The assessment service runs locally and synchronously. NIST risk assessment is performed from incident evidence when a case is created or updated, new alerts are linked, or relevant evidence changes. Financial assessment follows a separate workflow and is not calculated until the owning Organization submits a valid dataset for the relevant incident.

### NIST SP 800-30 Rev. 1 assessment

The engine examines alerts linked to a case, including timestamps, severity, effective classification, playbook outputs, event descriptions, hosts, source IPs and available structured payloads. It derives a threat scenario, evidence-supported threat source/category, observed behaviours, potential objectives, affected assets, suspected weaknesses/predisposing conditions, likelihood, potential impact and an overall risk score. Likelihood is not simply copied from the highest alert severity: the model also weighs correlated activity, frequency, observed progression, evidence strength and incident context. NIST assessment does not depend on private organization financial dataset inputs.

The score and rating thresholds are a documented, project-defined quantitative implementation of NIST SP 800-30 risk assessment concepts; they are not a scoring table prescribed by NIST. The saved assessment includes inherent risk, numerical likelihood and impact, explanation, evidence references, confidence and recommended actions. Control effectiveness remains **Unknown** unless case evidence supports a conclusion. Residual risk is not calculated when control effectiveness is unknown. Suspected weaknesses are labelled as suspected rather than verified vulnerabilities.

### Organization financial dataset workflow

The financial engine has no automatic baseline fallback. The case must be shared by an authenticated SOC Analyst before the organization can submit its dataset. The financial workflow uses these states:

| Status | Meaning |
|---|---|
| `Awaiting Organization Dataset` | The case was shared; the organization has not submitted a dataset for it. |
| `Dataset Submitted` | The organization submitted a dataset and it is queued for processing. |
| `Validation Failed` | The submitted dataset failed validation. |
| `Calculation In Progress` | The financial engine is processing the submitted dataset. |
| `Financial Impact Ready` | A calculation was completed successfully for the associated dataset version. |
| `Recalculation Required` | The organization changed/replaced the dataset after a previous calculation. |
| `Calculation Failed` | Processing did not complete successfully. |

In the Organization workspace, the user can:

1. Generate a financial dataset using the application's existing dataset generator. It is identified as a system-generated estimate, not verified company data.
2. Download the required dataset template.
3. Upload a company dataset in supported CSV or Excel formats. The application validates required fields, data types, numeric values, missing values, non-negative financial inputs where required, currency consistency and dataset structure before accepting it.
4. Select a shared case and explicitly submit the current accepted dataset for that incident.

A successful submission associates a versioned dataset with that organization and case, then triggers the existing automated financial methods. The system records the source type, dataset version, submitter and timestamps. A dataset change creates a new version, marks previous incident results outdated, and initiates recalculation for cases already associated with the earlier version. The prior result is not presented as current while recalculation is pending.

### Five financial methods

After a valid organization dataset has been submitted, the application executes the existing methods against the incident and the associated dataset version:

1. **Cost-Based Accounting:** workforce, evidence-supported downtime, incident response, recovery and confirmed data-exposure categories; gross loss; any eligible, verified insurance recovery; and net company loss.
2. **Business Impact Analysis (BIA):** asset/service impact curves, asset criticality and business-process context, RTO/RPO/MTD information when available, hypothetical full-outage scenarios at +1, +4, +8 and +24 hours, and a separate observed-duration result.
3. **FAIR Loss Magnitude:** primary and secondary single-incident loss ranges (minimum, most likely and maximum), including relevant workforce, productivity, investigation, recovery, legal, regulatory, contractual and confirmed exposure components.
4. **FAIR-MAM Materiality:** the application's configured weighted materiality model, related-incident aggregation, absolute/relative company thresholds and Material/Non-Material result. This is the project's configured model, not a universally standardized FAIR-MAM formula.
5. **Monte Carlo Simulation:** the existing configured probability distributions and iteration methodology with reproducible random seed. It stores mean, standard deviation, P50/P90/P95, loss distribution, exceedance probabilities and iteration count.

The outputs are single-incident estimates, not a formal accounting opinion, insurer coverage determination, legal assessment or actuarial certification. Every completed calculation is tied to the dataset version used and includes provenance, assumptions, confidence, input hash, methodology version and calculation timestamp. Generated datasets remain labelled as estimates. Unverified insurance coverage is not invented. Suspicious database or file access alone does not prove exfiltration; without explicit exposure evidence, confirmed exposed records remain zero and potential exposure scenarios are separately identified.

### Access control, result visibility and reports

- **SOC Analyst:** can see each shared case's financial workflow status and, after completion, read-only financial summary and method outputs. SOC users cannot edit or recalculate an organization result, access private dataset rows, or view restricted company financial inputs.
- **Organization user:** can manage only its own financial datasets and versions, submit data for its own shared cases, and inspect its detailed calculation results and assumptions. It cannot access another organization's data or modify SOC investigation/classification records.
- **Tenant controls:** backend operations enforce authenticated role and organization ownership checks; hiding controls in the interface is not the sole authorization mechanism.
- **Auditability:** dataset submissions, version changes, classification overrides, handoffs and financial workflow transitions are recorded.

PDF reports include the executive incident overview, risk scenario and scores, threat analysis, affected assets, supporting evidence, control/residual-risk status and financial calculation details when a current organization result exists. If the dataset is not yet submitted, the report identifies financial impact as pending rather than presenting a baseline. Company-facing PDFs contain only approved company-visible content.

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
5. The Analyst creates or opens a case. The NIST assessment is generated from incident evidence; the financial assessment remains pending.
6. The Analyst deliberately selects **Send to Organization**. The case is shared with the selected organization and its financial status becomes `Awaiting Organization Dataset`.
7. The Organization generates an estimated dataset or uploads a company dataset, validates it, and explicitly submits it for the incident.
8. The financial engine calculates and saves the five-method result against that dataset version. The Organization can review details; the SOC Analyst can view only the approved read-only result.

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
modules/automated_assessment.py    Evidence-driven NIST risk, organization-dataset financial calculation and recalculation engine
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
- Generated organization datasets are estimates, not verified company information. Keep their source label and version provenance visible.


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

On startup, additive SQLite migrations preserve existing records and add automated assessment, manual-classification history and versioned organization financial dataset/workflow structures. Missing or stale incidents are backfilled synchronously. In a legacy database with exactly one active organization, unassigned starter alerts and cases are adopted automatically. With multiple active organizations, unassigned historical records remain unassigned rather than guessing which tenant owns them; an administrator must resolve that ownership before those records can be viewed or processed.
