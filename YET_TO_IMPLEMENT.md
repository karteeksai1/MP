# CaseTrace roadmap — yet to implement

This file tracks requirements from the CyberSentinel master prompt that CaseTrace does not currently implement. It separates the proposed research scope from the features that already exist in the prototype. Items are roadmap goals, not claims about current functionality.

## Data ingestion and datasets

- Add parsers for PCAP/network flow exports, Windows event logs, Linux system logs, endpoint alerts, application logs, and relevant telemetry.
- Add adapters for selected public datasets, beginning with a manageable, documented subset such as ToN-IoT or CSE-CIC-IDS2018.
- Preserve dataset name/version, source file, original record reference, and available ground-truth labels for each normalized event.
- Extend the normalized event schema to represent source/destination IPs and ports, protocol, hostname, process ID, event type, source type, severity, and nullable identities. Never fill missing source data with invented values.
- Add chunked processing, duplicate detection, invalid timestamp handling, dataset version tracking, and memory/performance controls for large inputs.
- Document dataset licensing, citations, download steps, required conversions, and known limitations. Do not combine unrelated datasets as if they were one real incident.

## Detection and model evaluation

- Add XGBoost for supervised attack classification and compare it with the current Random Forest baseline.
- Add TF-IDF with Logistic Regression as an interpretable baseline for text log classification.
- Add Drain3 or another evaluated log-template parser for unstructured system logs.
- Evaluate anomaly detection and classifiers on suitable labeled real datasets, with explicit train/test separation and class-imbalance handling.
- Report precision, recall, F1, per-class performance, confusion matrices, dataset version, feature definitions, and limitations. Keep synthetic demonstration scores clearly separate from real-dataset results.
- Consider Graph Neural Networks only after a graph representation and evaluation dataset provide a defensible experiment.

## Multi-source correlation and attack reconstruction

- Replace the current same-asset/request-ID grouping as the sole correlation mechanism with configurable evidence links using timestamps, IPs, hosts, user identities, process IDs, and request identifiers when available.
- Track the source record for every event, prediction, edge, and conclusion.
- Build temporal attack graphs that represent event nodes, entity nodes, observed links, inferred links, and uncertainty.
- Investigate attack stages such as initial access, execution, persistence, privilege escalation, defense evasion, credential access, lateral movement, collection, exfiltration, and impact.
- Map supported behaviors to MITRE ATT&CK techniques with references and evidence. Leave techniques unassigned when evidence is insufficient.
- Support incomplete and alternative attack sequences. Do not imply that a full attack chain was observed when only some stages have supporting data.

## Agent collaboration and evidence review

- Implement distinct agent components for log analysis, network intelligence, threat intelligence, attack reconstruction, and root-cause analysis, with a coordinator that passes structured evidence and findings between them.
- Preserve disagreements and alternative explanations between agents instead of forcing a single conclusion.
- Distinguish directly observed events, model predictions, inferred relationships, hypotheses, and unverified assumptions.
- Add calibrated confidence and uncertainty handling, including an explicit insufficient-evidence outcome.
- Require every material report claim to cite source evidence IDs and validate references before display.
- Investigate potential initial compromise points and contributing weaknesses while separating root-cause hypotheses from downstream symptoms.

## Risk, reporting, and response

- Add evidence-based risk ranking across correlated findings, with a documented scoring method and clear severity sources.
- Produce unified incident reports with timeline, event relationships, attack-path hypotheses, potential initial access, contributing weaknesses, confidence, evidence, and unresolved questions.
- Add containment and recovery recommendations tied to findings, with evidence and rationale. Keep suggested actions subject to human review.
- Add controlled incident simulations with ground truth for event relationships, attack stages, and initial compromise points.
- Evaluate correlation, attack-stage mapping, evidence citation quality, false positives, and root-cause accuracy against labeled scenarios.

## Current prototype boundaries to retain in documentation

- Website assessment currently checks one response and a limited set of security headers/cookie attributes. It does not crawl websites, authenticate, or actively test application vulnerabilities.
- Current JSON/CSV log ingestion accepts a small event schema and is limited to 2,000 events and 1 MB per request.
- Current ML models use synthetic HTTP-style features and do not establish real-world detection performance.
- Current event correlation links shared asset and request IDs. It does not reconstruct a validated attack path or establish root cause.
- Optional LLM output is a hypothesis requiring human review. Evidence-reference validation does not prove a claim is factually correct.
- Neon persistence is optional configuration. A live Neon connection must be configured and verified separately, and existing SQLite data is not migrated automatically.

## Suggested implementation order

1. Choose and cite one dataset; document its schema, labels, license, size, and limitations.
2. Implement one dataset adapter and expand normalized events while preserving source references.
3. Establish a repeatable labeled evaluation pipeline and compare real-data ML baselines.
4. Improve event linking and evaluate it against controlled scenarios with known ground truth.
5. Add the temporal attack graph and ATT&CK mapping for behaviors supported by the evidence.
6. Add specialized agent components, conflict handling, uncertainty, and root-cause hypotheses.
7. Expand reporting and human-reviewed response recommendations.
8. Add further datasets and graph-learning experiments only when they improve evaluated coverage.

