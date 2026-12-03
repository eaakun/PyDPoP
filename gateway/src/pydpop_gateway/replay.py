"""SQLite-backed DPoP replay store (pydpop ``ReplayStore`` protocol).

CONTRACT (see ``pydpop.verifier.ReplayStore``): ``check_and_record`` is
the verification commit point — the ``jti`` is recorded if and only if
it was not already present, atomically, so two concurrent verifications
of the same proof resolve one-win-one-loss. This implementation gets
atomicity from a single ``INSERT`` under a ``UNIQUE`` constraint inside
an explicit ``BEGIN IMMEDIATE`` transaction, plus a process-wide lock.
A failed proof never reaches this store (the gateway checks everything
else first), so a failed proof never burns a legitimate ``jti``.
"""

from __future__ import annotations

import sqlite3
import threading
import time


class SqliteReplayStore:
    """Persistent ``jti`` replay cache. ``:memory:`` is allowed (tests)."""

    def __init__(self, path: str, *, ttl_seconds: int = 600) -> None:
        self._path = path
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS replay_jti ("
            " jti TEXT PRIMARY KEY,"
            " iat INTEGER NOT NULL,"
            " recorded_at INTEGER NOT NULL)"
        )
        self._conn.commit()

    def check_and_record(self, jti: str, iat: int) -> bool:
        """Atomically record ``jti``; True if new, False if already seen."""
        now = int(time.time())
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                # Hygiene sweep: proofs are only valid for ~60 s anyway
                # (verifier clock_skew), so anything older than ttl is dead.
                self._conn.execute(
                    "DELETE FROM replay_jti WHERE iat + ? < ?", (self._ttl, now)
                )
                self._conn.execute(
                    "INSERT INTO replay_jti (jti, iat, recorded_at)"
                    " VALUES (?, ?, ?)",
                    (jti, iat, now),
                )
                self._conn.execute("COMMIT")
                return True
            except sqlite3.IntegrityError:
                self._conn.execute("ROLLBACK")
                return False

    def close(self) -> None:
        with self._lock:
            self._conn.close()
