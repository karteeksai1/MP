"""Transactional local persistence."""
from contextlib import contextmanager
import os
import hashlib
from urllib.parse import urlsplit
import json
import sqlite3
import uuid
from pathlib import Path
from datetime import datetime, timezone

DB = Path(".local/casetrace.sqlite")


class Database:
    def __init__(self, connection, postgres):
        self.connection = connection
        self.postgres = postgres

    def execute(self, query, parameters=()):
        if self.postgres:
            query = query.replace("?", "%s")
        return self.connection.execute(query, parameters)


@contextmanager
def connection():
    url = os.getenv("DATABASE_URL", "").strip()
    if url:
        import psycopg
        db = psycopg.connect(url, connect_timeout=10)
    else:
        DB.parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(DB)
    try:
        with db:
            db.execute("CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, kind TEXT, created TEXT, payload TEXT)")
            yield Database(db, bool(url))
    finally:
        db.close()


def save(kind, payload):
    record = dict(id=uuid.uuid4().hex, kind=kind, created=datetime.now(timezone.utc).isoformat(), payload=payload)
    with connection() as db:
        db.execute("INSERT INTO records VALUES (?, ?, ?, ?)", (record["id"], kind, record["created"], json.dumps(payload)))
    return record


def records():
    with connection() as db:
        return [dict(id=r[0], kind=r[1], created=r[2], payload=json.loads(r[3]))
                for r in db.execute("SELECT * FROM records ORDER BY created DESC LIMIT 100")]


def get(record_id):
    with connection() as db:
        row = db.execute("SELECT * FROM records WHERE id=?", (record_id,)).fetchone()
    return dict(id=row[0], kind=row[1], created=row[2], payload=json.loads(row[3])) if row else None


def website_key(url):
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if ":" in host:
        host = "[" + host + "]"
    port = parts.port
    suffix = f":{port}" if port and port != {"http": 80, "https": 443}.get(parts.scheme) else ""
    return f"{parts.scheme.lower()}://{host}{suffix}"


def website_history():
    """Include legacy assessments and retain independent snapshot history."""
    with connection() as db:
        rows = db.execute("SELECT * FROM records WHERE kind=? ORDER BY created DESC, id DESC",
                          ("assessment",)).fetchall()
    groups = {}
    for row in rows:
        payload = json.loads(row[3])
        origin = website_key(payload["url"])
        key = hashlib.sha256(origin.encode()).hexdigest()[:24]
        record = dict(id=row[0], kind=row[1], created=row[2], payload=payload)
        if key not in groups:
            groups[key] = dict(id=key, origin=origin, latest=record, assessments=[])
        groups[key]["assessments"].append(record)
    return list(groups.values())


def suggestions(payload):
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    fixes = []
    for finding in sorted(payload.get("findings", []), key=lambda f: order.get(f["severity"], 5)):
        fix = finding.get("fix")
        if fix and fix not in fixes:
            fixes.append(fix)
    return fixes[:2]
