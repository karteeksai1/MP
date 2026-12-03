"""Deterministic isolated incident fixtures with explicit ground truth."""
from datetime import datetime, timedelta, timezone
from .investigation import investigate


def scenario(name="credential_to_exfiltration"):
    if name != "credential_to_exfiltration":
        raise ValueError("Unknown built-in scenario.")
    start = datetime(2026, 1, 10, 10, tzinfo=timezone.utc)
    definitions = [
        ("auth_failure", "failed_login", "192.0.2.41", "", "analyst", "web-01", "T1110"),
        ("auth_success", "successful_login", "192.0.2.41", "", "analyst", "web-01", "T1078"),
        ("exec", "process_execution", "", "", "analyst", "web-01", "T1059"),
        ("remote", "ssh_lateral_movement", "192.0.2.41", "198.51.100.20", "analyst", "db-01", "T1021"),
        ("collection", "database_export", "", "", "analyst", "db-01", "T1005"),
        ("exfil", "outbound_data_transfer", "198.51.100.20", "203.0.113.7", "analyst", "db-01", "T1041"),
    ]
    events, truth = [], []
    for i, (kind, action, source, destination, actor, host, technique) in enumerate(definitions):
        events.append({"id": f"SIM-{i+1}", "timestamp": (start + timedelta(minutes=i*2)).isoformat(),
            "asset": host, "actor": actor, "action": action, "event_type": kind, "source_type": "simulation",
            "source_ip": source or None, "destination_ip": destination or None, "request_id": f"sim-request-{i//2}",
            "status": 401 if i == 0 else 200, "duration_ms": 50 + i*20, "bytes_sent": 1200 + i*1000,
            "dataset": "CaseTrace synthetic controlled scenario", "original_record": f"scenario/{i+1}"})
        truth.append({"event_id": f"SIM-{i+1}", "stage": kind, "mitre_technique": technique})
    return {"scenario_id": name, "events": events, "ground_truth": truth,
            "initial_compromise_event": "SIM-1", "relationships": [[f"SIM-{i+1}", f"SIM-{i+2}"] for i in range(5)],
            "warning": "Synthetic training fixture. It is not an observed incident."}


def evaluate_scenario(name="credential_to_exfiltration"):
    fixture = scenario(name)
    result = investigate(fixture["events"])
    predicted = {tuple(sorted(link["evidence_ids"])) for link in result["links"]}
    expected = {tuple(sorted(pair)) for pair in fixture["relationships"]}
    true_positive = len(predicted & expected)
    precision = true_positive / len(predicted) if predicted else 0.0
    recall = true_positive / len(expected) if expected else 0.0
    mapped = {item["evidence_id"]: item["stage"] for item in result["attack_graph"]["mapped_stages"]}
    return {"scenario_id": name, "events": len(fixture["events"]), "expected_links": len(expected),
            "predicted_links": len(predicted), "link_precision": precision, "link_recall": recall,
            "stage_hints": mapped, "ground_truth": fixture["ground_truth"],
            "limitation": "Synthetic fixture exercises the pipeline; it does not establish real-world performance."}
