"""Transactional local persistence."""
from contextlib import contextmanager
import json
import sqlite3
import uuid
from pathlib import Path
from datetime import datetime, timezone

DB = Path(".local/casetrace.sqlite")


@contextmanager
def connection():
    DB.parent.mkdir(exist_ok=True)
    db = sqlite3.connect(DB)
    db.execute("CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, kind TEXT, created TEXT, payload TEXT)")
    try:
        with db:
            yield db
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
