"""Append-only, hash-chained audit log (JSONL).

Every entry carries ``seq``, ``ts``, the event fields, ``prev`` (the
previous entry's hash) and ``hash`` (SHA-256 over the canonical JSON of
the entry without ``hash``). Tampering with any entry breaks the chain
from that sequence onward; :meth:`AuditLog.verify_chain` reports the
first bad sequence. The log never contains tokens or key material — only
a 16-hex-char token fingerprint where a token must be referenced.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time

_GENESIS_PREV = "0" * 64


class AuditLog:
    """A hash-chained JSONL audit log."""

    def __init__(self, path: str) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._prev_hash, self._seq = self._scan()

    def _scan(self) -> tuple[str, int]:
        prev, seq = _GENESIS_PREV, 0
        try:
            with open(self._path, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    entry = json.loads(line)
                    prev = entry["hash"]
                    seq = entry["seq"]
        except FileNotFoundError:
            return _GENESIS_PREV, 0
        return prev, seq

    def append(self, event: dict) -> dict:
        """Append one event; returns the stored entry (with seq/hash)."""
        with self._lock:
            seq = self._seq + 1
            entry = {
                "seq": seq,
                "ts": int(time.time()),
                **event,
                "prev": self._prev_hash,
            }
            payload = json.dumps(entry, sort_keys=True, separators=(",", ":"))
            entry["hash"] = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            with open(self._path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
            self._prev_hash = entry["hash"]
            self._seq = seq
            return entry

    def __len__(self) -> int:
        return self._seq

    def verify_chain(self) -> tuple[bool, int | None]:
        """Recompute the chain. Returns (True, None) or (False, bad_seq)."""
        prev = _GENESIS_PREV
        expected_seq = 1
        try:
            with open(self._path, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    entry = json.loads(line)
                    if entry.get("seq") != expected_seq or entry.get("prev") != prev:
                        return False, entry.get("seq")
                    claimed = entry.pop("hash")
                    payload = json.dumps(entry, sort_keys=True, separators=(",", ":"))
                    actual = hashlib.sha256(payload.encode("utf-8")).hexdigest()
                    if actual != claimed:
                        return False, entry.get("seq")
                    prev = claimed
                    expected_seq += 1
        except FileNotFoundError:
            return True, None
        return True, None
