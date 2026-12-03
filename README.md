# CaseTrace

CaseTrace is a local cybersecurity assessment and evidence-based incident-investigation prototype. It checks selected website response controls, organizes findings by website, analyzes small structured log uploads, and demonstrates ML and optional LLM-assisted evidence review.

## Module connectivity

```mermaid
flowchart LR
    U[User] --> UI[Landing page and workspace<br/>HTML, CSS, JavaScript]
    UI --> API[FastAPI application]
    API --> WEB[Website response inspector]
    WEB --> RULES[Security header and cookie rules]
    API --> INGEST[JSON and CSV log validator]
    INGEST --> CORR[Timeline and request-ID correlation]
    CORR --> ML[Random Forest, Isolation Forest,<br/>Deep MLP]
    CORR --> LLM[Optional Groq or OpenAI<br/>evidence-linked hypotheses]
    RULES --> STORE[Persistence adapter]
    ML --> STORE
    LLM --> STORE
    STORE --> SQLITE[(Local SQLite)]
    STORE -. DATABASE_URL configured .-> NEON[(Neon PostgreSQL)]
    STORE --> UI
```

## System architecture

```mermaid
flowchart TB
    subgraph Presentation
        LAND[Public landing page]
        APP[Workspace: assessments, websites, investigations, models, history]
    end
    subgraph LocalBackend[Local FastAPI backend]
        ROUTES[HTTP API routes]
        ASSESS[Single-response passive assessment]
        PARSE[Bounded event validation and normalization]
        INVEST[Timeline and simple event correlation]
        MODELS[Supervised and anomaly model inference]
        GUARD[Redaction, structured-output and evidence-ID checks]
        REPORT[Finding counts, remediation suggestions, JSON export]
        DBADAPTER[SQLite / optional PostgreSQL persistence]
    end
    PROVIDER[Optional hosted LLM API]
    SQLITE[(SQLite file in .local)]
    NEON[(Optional Neon database)]
    LAND --> APP --> ROUTES
    ROUTES --> ASSESS --> REPORT
    ROUTES --> PARSE --> INVEST
    INVEST --> MODELS --> REPORT
    INVEST --> GUARD --> PROVIDER --> GUARD
    GUARD --> REPORT
    REPORT --> DBADAPTER
    DBADAPTER --> SQLITE
    DBADAPTER -. DATABASE_URL .-> NEON
    DBADAPTER --> ROUTES
```

The current correlation uses a shared asset and request ID. The diagrams describe implemented modules only. The expanded research architecture, such as attack graphs and coordinated specialist agents, remains future work in [YET_TO_IMPLEMENT.md](YET_TO_IMPLEMENT.md).

## Software requirements

- Python 3.11 or newer.
- pip and venv.
- A modern browser.
- Packages listed in `requirements.txt`.
- Optional internet access and a Groq or OpenAI API key to enable hosted LLM explanations.
- Optional Neon PostgreSQL project and `DATABASE_URL` connection string to store records in Neon. Local SQLite remains the default.
- Git is recommended for obtaining and updating the source.

No Docker, cloud application hosting, or separate frontend build system is required. The app binds to `127.0.0.1` by default.

## Hardware requirements

- A 64-bit computer supported by Python 3.11 or newer. macOS, Windows, or Linux should work with a Python installation and dependencies appropriate for that operating system.
- Recommended for a smooth local demo: 4 CPU cores and 8 GB RAM.
- 2 CPU cores and 4 GB RAM may work for the small demo, though model training and inference can be slower.
- Allow at least 1 GB of free disk space for the environment, dependencies, and local records. Python packages and model libraries can require additional space.
- A GPU is not required. The current scikit-learn models run on CPU.
- Internet is only needed for installing packages, live public website assessment, optional hosted LLM calls, or Neon database access. The built-in demo and SQLite storage can run locally.

These are practical project recommendations, not measured minimum specifications. Performance depends on the computer and installed Python libraries.

## Run
Requires Python 3.11 or newer.
```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python run.py
```
Open http://127.0.0.1:8000 for the landing page or http://127.0.0.1:8000/app for the workspace.

## LLM configuration
Set CASETRACE_LLM=groq with GROQ_API_KEY, or CASETRACE_LLM=openai with OPENAI_API_KEY in .env. CASETRACE_LLM_MODEL optionally overrides the default model. Restart after configuration changes. Click Generate LLM hypotheses on an investigation. Only this optional feature sends normalized event records to the selected provider. Provider failures and rejected output are displayed explicitly. Rules mode works without keys.

## Demo
1. Assess the original demo and review findings.
2. Assess the hardened demo and compare counts.
3. Open Incident investigation, load the sample case, and investigate.
4. Review shared request IDs and model indicators.
5. Generate LLM hypotheses after configuring a provider.
6. Evaluate models, download a JSON report, or print to PDF.

## Website coverage
Live assessment inspects one public HTTP response without redirects or active attacks. Imported snapshots use the same rules. Findings cover HTTPS, HSTS, CSP presence, framing policy, content sniffing, referrer policy, and named session cookie attributes. Controls that cannot be checked are listed. HTTP demo fixtures exclude HTTPS-only checks. Full application vulnerability discovery requires additional authenticated and manual testing.

## Models
Random Forest and a deep multilayer perceptron classify synthetic event features. Isolation Forest detects deviations from synthetic normal traffic. Training uses seed 42 and evaluation uses seed 2026. Metrics demonstrate the pipeline and do not establish real-world accuracy. Features are status, response duration, and bytes sent.

## Logs
JSON arrays or CSV with timestamp, asset, action, actor, request_id, status, duration_ms, bytes_sent. Timestamps require offsets. Inputs are bounded to 1 MB and 2000 records. Unknown fields are omitted. IDs support traceable references. Keep personal and confidential data out of demonstrations.

## Guardrails and tools
Two tools inspect HTTP response metadata and normalize structured logs. Fixed provider endpoints, redaction, output schema checks, evidence allowlists, and hypothesis labels constrain LLM use. These controls cannot prove every model statement true. Review claims against their cited records.

## Development
```sh
python3 -m unittest discover -s tests
node --check casetrace/static/app.js
git diff --check
```
See AGENTS.md and SKILLS.md, adapted from the user's CodeReviewAI templates.
Runtime data lives in .local and is excluded from Git. This is a single-user loopback application.

## Website records and Neon
Each assessment is grouped by normalized website origin and keeps an independent assessment history. The Websites and findings view shows latest severity counts, observed findings, and up to two unique remediation suggestions from the highest-severity findings. SQLite is the default. To use Neon, paste the connection string from Neon Console → Connect into DATABASE_URL in .env. Keep sslmode=require in the URL. Install the updated requirements and restart the app. The app creates its records table on first request. Existing SQLite data is not automatically copied to Neon.

## Not yet implemented

The full CyberSentinel research prompt describes a broader system than the current prototype. Major planned work includes:

- Parsers and adapters for PCAP/network flows, Windows and Linux logs, endpoint telemetry, application logs, and selected public datasets such as ToN-IoT or CSE-CIC-IDS2018.
- Expanded normalized events, original-source references, chunked large-file processing, dataset tracking, and ground-truth preservation.
- XGBoost and TF-IDF with Logistic Regression benchmarks, Drain3 log parsing, and evaluation on suitable real labeled data. Current model metrics use synthetic data only. Graph neural networks and PPO/PPG/DDPG reinforcement learning are possible research extensions, not current functionality.
- Multi-source event correlation, temporal attack graphs, MITRE ATT&CK mapping, probable attack-path reconstruction, and initial-compromise/root-cause analysis.
- Coordinated specialist investigation agents, contradiction and alternative-hypothesis handling, calibrated uncertainty, and explicit insufficient-evidence outcomes.
- A full incident report with evidence-backed risk ranking, attack hypotheses, and reviewed containment/recovery recommendations.
- Controlled attack simulations with ground truth and evaluation of correlation, attack-stage mapping, evidence quality, and root-cause accuracy.

See [YET_TO_IMPLEMENT.md](YET_TO_IMPLEMENT.md) for the detailed roadmap and current limitations. These are future goals, not delivered capabilities.

## Expanded ingestion and research workflow

The investigation importer now supports normalized JSON/CSV, Apache combined access logs, common Linux syslog, and a common CICFlowMeter CSV export. Apache/syslog parsers preserve source line numbers. CIC rows retain their original row reference and labels. Syslog timestamps do not include a year, so the current parser assigns the host's current year; verify this assumption for historical data. All imports remain bounded to 1 MB and are not a large-dataset pipeline.

The normalized event model includes nullable network endpoints/ports, protocol, hostname, process ID, event/source type, severity, label, dataset name, and original-record reference. Correlation uses shared request IDs, IPs, accounts, host/process identifiers, and short same-asset time windows. These are heuristic links, not proof that events belong to one attack.

Investigations produce an event graph, preliminary keyword-based MITRE ATT&CK tactic hints, specialist rule-based review outputs, explicit evidence gaps, alternative benign explanations, and up to five human-reviewed response suggestions where supported. These specialists are deterministic functions, not autonomous agents. Tactic hints are not validated ATT&CK technique detections, and root cause remains undetermined unless evidence supports further review.

The labeled CSV evaluator uses a stratified 75/25 holdout with Random Forest and a deep MLP. It adds TF-IDF + Logistic Regression when text is present and XGBoost only if that optional package is installed. The API accepts files only up to 1 MB. No public dataset is bundled or evaluated in this repository. Use dataset/version metadata and verify provenance, feature leakage, label quality, and class balance before presenting results as research findings.

A built-in controlled synthetic scenario exposes known event relationships and evaluation metrics at `/api/simulations/credential_to_exfiltration` and `/api/simulations/credential_to_exfiltration/evaluate`. It is a pipeline fixture, not real-world validation. Further planned work remains in [YET_TO_IMPLEMENT.md](YET_TO_IMPLEMENT.md).
