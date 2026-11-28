"""Evidence-linked timeline and cross-source correlation."""
from collections import defaultdict
from .models import predict


def investigate(events):
    groups = defaultdict(list)
    for event in events:
        if event["request_id"]:
            groups[(event["asset"], event["request_id"])].append(event["id"])
    links = [{"evidence_ids": ids, "basis": "Same asset and request ID", "status": "Observed association"}
             for ids in groups.values() if len(ids) > 1]
    return {"events": events, "links": links, "predictions": predict(events),
            "conclusions": [{"text": f"Recorded {len(events)} events. Review linked activity and model indicators.",
                             "evidence_ids": [event["id"] for event in events[:5]], "status": "Observed"}],
            "agents": ["Timeline normalization", "Event correlation", "ML analysis", "Evidence review"],
            "limitation": "Model indicators support review. Attribution and root cause require corroborating evidence."}
