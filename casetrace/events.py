"""Tool 2: bounded structured event normalization."""
import csv
import io
import json
from datetime import datetime, timezone
from pydantic import BaseModel, Field, ConfigDict
from .guardrails import redact


class Event(BaseModel):
    model_config = ConfigDict(extra="ignore")
    timestamp: datetime
    asset: str = Field(min_length=1, max_length=100)
    actor: str = Field(default="unknown", max_length=100)
    action: str = Field(min_length=1, max_length=100)
    request_id: str = Field(default="", max_length=100)
    status: int = Field(default=200, ge=100, le=599)
    duration_ms: float = Field(default=0, ge=0, le=3600000)
    bytes_sent: int = Field(default=0, ge=0, le=1000000000)


def parse_events(content, format):
    if len(content.encode()) > 1000000:
        raise ValueError("Log input exceeds 1 MB.")
    rows = json.loads(content) if format == "json" else list(csv.DictReader(io.StringIO(content)))
    if not isinstance(rows, list) or not 1 <= len(rows) <= 2000:
        raise ValueError("Supply 1–2000 event records.")
    events = []
    for index, row in enumerate(rows):
        event = Event.model_validate(row)
        if event.timestamp.tzinfo is None:
            raise ValueError("Timestamps must include a timezone.")
        value = event.model_dump(mode="json")
        value["timestamp"] = event.timestamp.astimezone(timezone.utc).isoformat()
        for key in ("actor", "action", "asset", "request_id"):
            value[key] = redact(value[key])
        value["id"] = f"E{index + 1}"
        events.append(value)
    return sorted(events, key=lambda event: event["timestamp"])
