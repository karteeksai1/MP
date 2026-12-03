"""Deterministic evidence correlation, attack graph, and specialist review modules."""
from collections import defaultdict
from datetime import datetime
from .models import predict

WINDOW_SECONDS = 900
STAGE_RULES = (
    ("initial_access", ("login", "http", "exploit", "injection", "brute", "authentication")),
    ("execution", ("process", "command", "shell", "execute", "script")),
    ("persistence", ("service_created", "scheduled_task", "startup", "persistence")),
    ("privilege_escalation", ("sudo", "privilege", "admin", "escalat")),
    ("credential_access", ("credential", "password", "token", "dump")),
    ("lateral_movement", ("remote", "ssh", "rdp", "lateral", "smb")),
    ("collection", ("archive", "collected", "staging", "database_export")),
    ("exfiltration", ("exfil", "upload", "outbound", "transfer")),
    ("impact", ("ransom", "encrypt", "delete", "shutdown")),
)
ATTACK = {
    "initial_access": ("TA0001", "Initial Access"), "execution": ("TA0002", "Execution"),
    "persistence": ("TA0003", "Persistence"), "privilege_escalation": ("TA0004", "Privilege Escalation"),
    "credential_access": ("TA0006", "Credential Access"), "lateral_movement": ("TA0008", "Lateral Movement"),
    "collection": ("TA0009", "Collection"), "exfiltration": ("TA0010", "Exfiltration"),
    "impact": ("TA0040", "Impact"),
}
ATTACK_SLUG = {"TA0001": "initial-access", "TA0002": "execution", "TA0003": "persistence",
    "TA0004": "privilege-escalation", "TA0006": "credential-access", "TA0008": "lateral-movement",
    "TA0009": "collection", "TA0010": "exfiltration", "TA0040": "impact"}


def _time(event):
    return datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))


def correlate(events):
    """Propose event links using shared identifiers and bounded temporal/entity matches."""
    links, seen = [], set()
    keys = ("request_id", "source_ip", "destination_ip", "actor", "hostname", "process_id")
    for i, left in enumerate(events):
        for right in events[i + 1:]:
            delta = abs((_time(right) - _time(left)).total_seconds())
            if delta > WINDOW_SECONDS:
                if _time(right) > _time(left):
                    break
                continue
            matched = [key for key in keys if left.get(key) and left.get(key) != "unknown"
                      and left.get(key) == right.get(key)]
            same_asset = bool(left.get("asset") and left.get("asset") == right.get("asset"))
            if not matched and not (same_asset and delta <= 120):
                continue
            pair = tuple(sorted((left["id"], right["id"])))
            if pair in seen:
                continue
            seen.add(pair)
            basis = [f"shared {key}" for key in matched]
            if same_asset and delta <= 120:
                basis.append("same asset within two minutes")
            confidence = "high" if "request_id" in matched else ("medium" if len(matched) > 0 else "low")
            links.append({"evidence_ids": list(pair), "basis": basis, "status": "Inferred association",
                          "confidence": confidence, "time_delta_seconds": round(delta, 2)})
    return links


def _stage(event):
    text = f"{event.get('event_type', '')} {event.get('action', '')}".lower()
    matches = [stage for stage, terms in STAGE_RULES if any(term in text for term in terms)]
    return matches[0] if len(matches) == 1 else None


def build_attack_graph(events, links):
    nodes = [{"id": e["id"], "kind": "event", "timestamp": e["timestamp"], "asset": e["asset"],
              "description": e["action"], "stage": _stage(e), "evidence_ids": [e["id"]]} for e in events]
    edges = [{"source": link["evidence_ids"][0], "target": link["evidence_ids"][1],
              "kind": "correlation", "basis": link["basis"], "confidence": link["confidence"],
              "evidence_ids": link["evidence_ids"]} for link in links]
    stages = []
    for node in nodes:
        stage = node["stage"]
        if stage:
            technique, name = ATTACK[stage]
            stages.append({"evidence_id": node["id"], "stage": stage, "attack_id": technique,
                           "attack_name": name, "reference": f"https://attack.mitre.org/tactics/{ATTACK_SLUG[technique]}/"})
    return {"nodes": nodes, "edges": edges, "mapped_stages": stages,
            "note": "Stage labels are keyword-based review hints, not validated technique detections."}


def _agent(name, events, links, predictions):
    if name == "log_analysis":
        findings = [{"text": f"Observed {e['event_type']} event: {e['action']}", "evidence_ids": [e["id"]],
                     "kind": "observation", "confidence": "high"} for e in events]
    elif name == "network_intelligence":
        findings = [{"text": f"Network flow {e['source_ip'] or '?'} to {e['destination_ip'] or '?'}",
                     "evidence_ids": [e["id"]], "kind": "observation", "confidence": "high"}
                    for e in events if e.get("source_ip") or e.get("destination_ip")]
    elif name == "threat_intelligence":
        findings = [{"text": "No threat-intelligence provider is configured; reputation is unknown.",
                     "evidence_ids": [], "kind": "evidence_gap", "confidence": "none"}]
    elif name == "attack_reconstruction":
        findings = [{"text": f"Correlated {', '.join(link['evidence_ids'])} using {', '.join(link['basis'])}.",
                     "evidence_ids": link["evidence_ids"], "kind": "inference", "confidence": link["confidence"]}
                    for link in links]
    else:
        findings = [{"text": "Root cause is undetermined from the available records.", "evidence_ids": [],
                     "kind": "insufficient_evidence", "confidence": "none"}]
    return {"agent": name, "findings": findings}


def investigate(events):
    events = sorted(events, key=lambda e: e["timestamp"])
    links = correlate(events)
    predictions = predict(events)
    graph = build_attack_graph(events, links)
    agents = [_agent(name, events, links, predictions) for name in
              ("log_analysis", "network_intelligence", "threat_intelligence", "attack_reconstruction", "root_cause")]
    cited = sorted({evidence for agent in agents for finding in agent["findings"]
                    for evidence in finding["evidence_ids"]})
    recommendations = []
    for event in events:
        action = event.get("action", "").lower()
        if "failed_login" in action or "brute" in action:
            recommendations.append({"action": "Review authentication records and apply rate limiting or MFA where appropriate.",
                "evidence_ids": [event["id"]], "reason": "Authentication failure pattern in supplied event.", "requires_human_review": True})
        if "exfil" in action or "outbound" in action or event.get("bytes_sent", 0) > 10_000_000:
            recommendations.append({"action": "Review destination and data-transfer authorization before containment.",
                "evidence_ids": [event["id"]], "reason": "Potentially unusual outbound transfer indicator.", "requires_human_review": True})
    unique_recommendations = []
    seen_recommendations = set()
    for recommendation in recommendations:
        key = recommendation["action"]
        if key not in seen_recommendations:
            seen_recommendations.add(key)
            unique_recommendations.append(recommendation)
    return {"events": events, "links": links, "attack_graph": graph, "predictions": predictions,
            "agents": agents, "conclusions": [{"text": "No single initial compromise point can be established from these records.",
                "evidence_ids": cited, "status": "Insufficient evidence", "confidence": "low"}],
            "alternative_hypotheses": [{"text": "Related activity may reflect legitimate administration or scheduled operations.",
                "evidence_ids": [], "status": "Alternative explanation requiring review"}] if links else [],
            "response_recommendations": unique_recommendations[:5],
            "limitation": "Associations and model indicators guide review. They do not establish attacker attribution or root cause."}
