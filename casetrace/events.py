"""Tool 2: bounded structured event normalization."""
import csv
import io
import json
import re
import hashlib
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
    source_type: str = Field(default="structured", max_length=80)
    event_type: str = Field(default="activity", max_length=100)
    source_ip: str | None = Field(default=None, max_length=64)
    destination_ip: str | None = Field(default=None, max_length=64)
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = Field(default=None, max_length=32)
    hostname: str | None = Field(default=None, max_length=255)
    process_id: str | None = Field(default=None, max_length=80)
    severity: str | None = Field(default=None, max_length=40)
    label: str | None = Field(default=None, max_length=100)
    dataset: str = Field(default="user-upload", max_length=120)
    original_record: str = Field(default="", max_length=300)


def _record_id(record, index, dataset):
    digest = hashlib.sha256(json.dumps(record, sort_keys=True, default=str).encode()).hexdigest()[:12]
    return f"{dataset}:{index + 1}:{digest}"


def _normalize(row, index, dataset="user-upload"):
    aliases = {"time": "timestamp", "datetime": "timestamp", "src_ip": "source_ip",
               "dst_ip": "destination_ip", "src_port": "source_port", "dst_port": "destination_port",
               "bytes": "bytes_sent", "duration": "duration_ms", "user": "actor",
               "host": "hostname", "attack": "label", "class": "label", "label": "label"}
    normalized = {}
    for key, value in row.items():
        name = aliases.get(str(key).strip().lower(), str(key).strip().lower())
        normalized[name] = value
    if "asset" not in normalized:
        normalized["asset"] = normalized.get("hostname") or normalized.get("destination_ip") or "unknown-asset"
    if "action" not in normalized:
        normalized["action"] = normalized.get("event_type") or normalized.get("label") or "network-flow"
    normalized["dataset"] = normalized.get("dataset") or dataset
    normalized["source_type"] = normalized.get("source_type") or "structured"
    normalized["original_record"] = normalized.get("original_record") or str(index + 1)
    event = Event.model_validate(normalized)
    if event.timestamp.tzinfo is None:
        raise ValueError("Timestamps must include a timezone.")
    value = event.model_dump(mode="json")
    value["timestamp"] = event.timestamp.astimezone(timezone.utc).isoformat()
    for key in ("actor", "action", "asset", "request_id", "hostname", "dataset"):
        value[key] = redact(value[key])
    value["id"] = f"E{index + 1}"
    value["evidence_hash"] = _record_id(row, index, value["dataset"])
    return value


def parse_events(content, format, dataset="user-upload"):
    if len(content.encode()) > 1000000:
        raise ValueError("Log input exceeds 1 MB.")
    rows = json.loads(content) if format == "json" else list(csv.DictReader(io.StringIO(content)))
    if not isinstance(rows, list) or not 1 <= len(rows) <= 2000:
        raise ValueError("Supply 1–2000 event records.")
    events, seen = [], set()
    for index, row in enumerate(rows):
        event = _normalize(row, index, dataset)
        signature = (event["timestamp"], event["asset"], event["action"], event["original_record"])
        if signature not in seen:
            seen.add(signature)
            events.append(event)
    return sorted(events, key=lambda event: event["timestamp"])


def parse_raw_log(content, source_type, dataset="user-upload"):
    """Parse bounded Apache combined or common syslog text without inventing fields."""
    if len(content.encode()) > 1_000_000:
        raise ValueError("Log input exceeds 1 MB.")
    events = []
    apache = re.compile(r'^(\S+) \S+ (\S+) \[([^]]+)\] "([A-Z]+) ([^ ]+) [^"]+" (\d{3}) (\S+)')
    syslog = re.compile(r'^(\w{3}\s+\d+\s+\d\d:\d\d:\d\d)\s+(\S+)\s+([^:\[]+)(?:\[(\d+)\])?:\s*(.*)$')
    for index, line in enumerate(content.splitlines()):
        match = apache.match(line) if source_type == "apache" else syslog.match(line)
        if not match:
            continue
        if source_type == "apache":
            ip, actor, stamp, method, path, status, size = match.groups()
            timestamp = datetime.strptime(stamp, "%d/%b/%Y:%H:%M:%S %z").isoformat()
            row = {"timestamp": timestamp, "source_ip": ip, "actor": actor, "action": f"{method} {path}",
                   "status": int(status), "bytes_sent": 0 if size == "-" else int(size), "source_type": "apache",
                   "event_type": "http_request", "original_record": str(index + 1)}
        else:
            stamp, host, process, pid, message = match.groups()
            timestamp = datetime.strptime(stamp, "%b %d %H:%M:%S").replace(year=datetime.now().year, tzinfo=timezone.utc).isoformat()
            row = {"timestamp": timestamp, "hostname": host, "asset": host, "process_id": pid or "",
                   "action": message[:200], "source_type": "syslog", "event_type": process,
                   "original_record": str(index + 1)}
        events.append(_normalize(row, index, dataset))
    if not events:
        raise ValueError("No supported log records were found.")
    return events


def parse_cic_flow_csv(content, dataset="CIC-IDS2017"):
    """Normalize common CICFlowMeter exports and retain labels/source-row IDs."""
    import csv
    reader = csv.DictReader(io.StringIO(content))
    rows = []
    for row in reader:
        clean = {str(k).strip(): v.strip() if isinstance(v, str) else v for k, v in row.items() if k}
        lower = {k.lower(): k for k in clean}
        def pick(*names, default=""):
            return next((clean[lower[n]] for n in names if n in lower), default)
        timestamp = pick("timestamp", "flow start")
        if timestamp and not re.search(r"(?:z|[+-]\d\d:?\d\d)$", timestamp, re.I):
            timestamp = datetime.strptime(timestamp, "%d/%m/%Y %H:%M:%S").replace(tzinfo=timezone.utc).isoformat()
        duration = pick("flow duration", "duration_ms", default=0)
        bytes_sent = pick("total length of fwd packets", "bytes_sent", default=0)
        status = pick("status", default=200)
        rows.append({"timestamp": timestamp, "source_ip": pick("source ip", "src_ip"),
                     "destination_ip": pick("destination ip", "dst_ip"), "source_port": pick("source port", "src_port") or None,
                     "destination_port": pick("destination port", "dst_port") or None,
                     "protocol": pick("protocol"), "duration_ms": float(duration or 0) / 1000,
                     "bytes_sent": min(int(float(bytes_sent or 0)), 1_000_000_000),
                     "label": pick("label", "class", "attack"), "event_type": "network_flow",
                     "source_type": "network_flow", "asset": pick("destination ip", "dst_ip", default="network"),
                     "action": "network-flow", "original_record": str(len(rows) + 2)})
    return parse_events(json.dumps(rows), "json", dataset)
