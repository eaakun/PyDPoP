"""Milestone M2: OAuth 2.1 authorization-code flow + PKCE-S256, RFC 8707
resource binding, and server-issued ``DPoP-Nonce``.

Endpoints (see ``app.py``):

- ``GET /authorize`` — authorization request. The client must be
  registered in config (``[clients.<id>]`` with exact ``redirect_uris``),
  ``response_type=code``, and PKCE is mandatory (OAuth 2.1: no plain
  challenge, ``code_challenge_method`` must be ``S256``). The request
  carries a DPoP proof for the authorize URL itself, exactly like the
  v0.1 ``/token`` flow — the issued code is bound to that proof key's
  thumbprint (``cnf.jkt``), and the token exchange re-checks the same
  binding. ``resource`` (RFC 8707) is accepted, stored with the code,
  and must be repeated verbatim at the token endpoint.
- ``POST /token`` with ``grant_type=authorization_code`` — code exchange
  (form-encoded). The code is single-use: it is consumed atomically
  before any other check, so a failed exchange (bad verifier, wrong
  redirect URI, wrong resource) burns the code and cannot be retried.
  The issued access token carries ``aud`` = the bound resource.

Identity posture (honest limitation, same as v0.1 ``/token``): there is
no user login here. ``sub`` is supplied by the caller and the gateway
is a dev/local issuer — the code flow implements the protocol
mechanics (code, PKCE, resource binding, DPoP key binding), not user
authentication. Do not expose it as a public authorization server
without adding real user authentication in front of ``/authorize``.

Nonces: the gateway issues nonces (``DPoP-Nonce`` header, stored in
SQLite with a TTL) and enforces them only when a proof carries one —
a proof with an unknown or expired nonce fails with
``nonce_mismatch`` (401 + a fresh stored nonce) and never burns its
``jti``. Proofs without a nonce still verify (v0.1 compatibility).
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass

CODE_TTL_SECONDS = 600
NONCE_TTL_SECONDS = 600


def pkce_challenge_s256(verifier: str) -> str:
    """RFC 7636 §4.2: ``code_challenge = BASE64URL(SHA256(verifier))``."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def verify_pkce(verifier: str, challenge: str, method: str) -> bool:
    """Check a verifier against the stored challenge. Only S256 exists."""
    if method != "S256":
        return False
    if not isinstance(verifier, str) or not verifier:
        return False
    try:
        expected = pkce_challenge_s256(verifier)
    except (UnicodeEncodeError, ValueError):
        return False
    return secrets.compare_digest(expected, challenge)


@dataclass(frozen=True)
class OAuthClient:
    """A registered OAuth client: exact-match redirect URIs only."""

    client_id: str
    redirect_uris: tuple[str, ...] = ()

    def allows_redirect(self, uri: str) -> bool:
        return uri in self.redirect_uris


@dataclass
class AuthCodeRecord:
    """A stored (consumed) authorization code, minus the code itself."""

    client_id: str
    redirect_uri: str
    code_challenge: str
    code_challenge_method: str
    resource: str | None
    sub: str
    cnf_jkt: str


class OAuthStore:
    """SQLite store for authorization codes (hashed) and issued nonces.

    One connection, one lock, explicit ``BEGIN IMMEDIATE`` transactions —
    the same atomicity pattern as :class:`SqliteReplayStore`. Codes are
    stored as SHA-256 hashes, never in the clear; consuming a code
    deletes its row in the same transaction that reads it, so a code
    can be exchanged at most once even under concurrency.
    """

    def __init__(
        self,
        path: str,
        *,
        code_ttl_seconds: int = CODE_TTL_SECONDS,
        nonce_ttl_seconds: int = NONCE_TTL_SECONDS,
    ) -> None:
        self._path = path
        self._code_ttl = code_ttl_seconds
        self._nonce_ttl = nonce_ttl_seconds
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS oauth_codes ("
            " code_hash TEXT PRIMARY KEY,"
            " client_id TEXT NOT NULL,"
            " redirect_uri TEXT NOT NULL,"
            " code_challenge TEXT NOT NULL,"
            " code_challenge_method TEXT NOT NULL,"
            " resource TEXT,"
            " sub TEXT NOT NULL,"
            " cnf_jkt TEXT NOT NULL,"
            " expires_at INTEGER NOT NULL)"
        )
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS oauth_nonces ("
            " nonce TEXT PRIMARY KEY,"
            " expires_at INTEGER NOT NULL)"
        )
        self._conn.commit()

    # -- nonces ---------------------------------------------------------
    def issue_nonce(self) -> str:
        """Mint a fresh nonce, store it, and return it (10-minute TTL)."""
        nonce = secrets.token_urlsafe(24)
        now = int(time.time())
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            self._conn.execute("DELETE FROM oauth_nonces WHERE expires_at <= ?", (now,))
            self._conn.execute(
                "INSERT INTO oauth_nonces (nonce, expires_at) VALUES (?, ?)",
                (nonce, now + self._nonce_ttl),
            )
            self._conn.execute("COMMIT")
        return nonce

    def valid_nonce(self, nonce: str) -> bool:
        """True iff ``nonce`` is one this gateway issued and unexpired."""
        if not isinstance(nonce, str) or not nonce:
            return False
        now = int(time.time())
        with self._lock:
            row = self._conn.execute(
                "SELECT expires_at FROM oauth_nonces WHERE nonce = ?",
                (nonce,),
            ).fetchone()
        return row is not None and row[0] > now

    # -- authorization codes --------------------------------------------
    def store_code(
        self,
        code: str,
        *,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        code_challenge_method: str,
        resource: str | None,
        sub: str,
        cnf_jkt: str,
    ) -> None:
        now = int(time.time())
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            self._conn.execute("DELETE FROM oauth_codes WHERE expires_at <= ?", (now,))
            self._conn.execute(
                "INSERT INTO oauth_codes (code_hash, client_id, redirect_uri,"
                " code_challenge, code_challenge_method, resource, sub,"
                " cnf_jkt, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    hashlib.sha256(code.encode("ascii")).hexdigest(),
                    client_id,
                    redirect_uri,
                    code_challenge,
                    code_challenge_method,
                    resource,
                    sub,
                    cnf_jkt,
                    now + self._code_ttl,
                ),
            )
            self._conn.execute("COMMIT")

    def consume_code(self, code: str) -> AuthCodeRecord | None:
        """Atomically consume a code; None if unknown, expired, or used.

        The row is deleted whether or not the caller then accepts the
        exchange — a failed exchange burns the code (OAuth security
        BCP: no brute-forcing the verifier against a live code).
        """
        if not isinstance(code, str) or not code:
            return None
        now = int(time.time())
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            row = self._conn.execute(
                "SELECT client_id, redirect_uri, code_challenge,"
                " code_challenge_method, resource, sub, cnf_jkt, expires_at"
                " FROM oauth_codes WHERE code_hash = ?",
                (hashlib.sha256(code.encode("ascii")).hexdigest(),),
            ).fetchone()
            if row is not None:
                self._conn.execute(
                    "DELETE FROM oauth_codes WHERE code_hash = ?",
                    (hashlib.sha256(code.encode("ascii")).hexdigest(),),
                )
            self._conn.execute("COMMIT")
        if row is None or row[7] <= now:
            return None
        return AuthCodeRecord(
            client_id=row[0],
            redirect_uri=row[1],
            code_challenge=row[2],
            code_challenge_method=row[3],
            resource=row[4],
            sub=row[5],
            cnf_jkt=row[6],
        )

    def close(self) -> None:
        with self._lock:
            self._conn.close()
