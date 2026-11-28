# CaseTrace
Local cybersecurity assessment and evidence-based incident investigation.

## Run
Requires Python 3.11 or newer.
```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python run.py
```
Open http://127.0.0.1:8000.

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
