import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


class Ledger:
    """Append-only audit log with a SHA-256 hash chain."""

    def __init__(self, postgres_url: str = "", sqlite_path: str = "./dpdp_shield.db"):
        self.postgres_url = postgres_url
        self.sqlite_path = sqlite_path
        self._lock = threading.Lock()
        self._pool = None
        self._previous_hash = "0" * 64
        if not postgres_url:
            path = Path(sqlite_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            with sqlite3.connect(path) as conn:
                conn.execute("CREATE TABLE IF NOT EXISTS ledger (id INTEGER PRIMARY KEY AUTOINCREMENT, record TEXT NOT NULL, hash TEXT NOT NULL, previous_hash TEXT NOT NULL, created_at TEXT NOT NULL)")

    def append(self, action: str, subject: str, metadata: Optional[dict] = None) -> str:
        record = {
            "action": action,
            "subject": subject,
            "metadata": metadata or {},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        encoded = json.dumps(record, sort_keys=True, separators=(",", ":"))
        with self._lock:
            digest = hashlib.sha256((self._previous_hash + encoded).encode("utf-8")).hexdigest()
            if not self.postgres_url:
                with sqlite3.connect(self.sqlite_path) as conn:
                    conn.execute("INSERT INTO ledger(record, hash, previous_hash, created_at) VALUES (?, ?, ?, ?)", (encoded, digest, self._previous_hash, record["timestamp"]))
            self._previous_hash = digest
            return digest
