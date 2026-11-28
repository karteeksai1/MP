# CaseTrace agent guide
Adapted from the CodeReviewAI AGENTS.md structure.

## Application
CaseTrace runs a FastAPI dashboard locally. SQLite stores assessments and investigations. Response rules produce findings. Structured logs feed correlation and synthetic demonstration models. Optional hosted LLMs produce evidence-linked hypotheses.

## Boundaries
- assessment.py owns response rules and fixed demo paths.
- events.py validates uploaded logs.
- models.py owns reproducible synthetic training and evaluation.
- guardrails.py owns redaction and model response validation.
- llm.py owns provider calls. Never log API keys.
- store.py owns parameterized SQLite persistence.
- static/ owns browser presentation. Render user data with textContent.

## Validation
Run python3 -m unittest discover -s tests and node --check casetrace/static/app.js.
Check git diff --check. Keep .env, model weights, databases, and private logs out of Git.
Preserve evidence references and honest synthetic-data labels.
