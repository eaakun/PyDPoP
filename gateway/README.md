# pydpop-gateway (v0.1 slice + M2 OAuth 2.1)

Crypto-agile MCP authorization gateway — Phase 0 vertical slice of the
PQC-MCP Gateway (see `../goals/pypop-dpop-library-launch/files/
pqc-gateway-kickoff-plan.md` in the workspace, and the Oct 3 long-term
plan archive). It sits between MCP clients and one upstream MCP server
and verifies every call: DPoP-bound access token, DPoP proof, `cnf`
binding, replay cache — then forwards and audit-logs.

## What v0.1 does

- **Algorithm registry:** ES256 / `ML-DSA-44-ES256` / `ML-DSA-65-ES256`.
  Default is the hybrid `ML-DSA-44-ES256` (proofs fit the 8 KB header
  cap); `require_pqc` fail-closed mode available. Changing
  `default_alg` in the config + restart switches issuance with zero
  code changes — that config-only switch is the gateway's north-star
  metric.
- **`POST /token`:** dev/local issuance of a DPoP-bound access token.
  The caller proves possession with a DPoP proof for the `/token`
  request itself; the token's `cnf.jkt` is that proof key's thumbprint.
  Production issuance (OAuth 2.1 + PKCE code flow) is milestone M2 —
  this endpoint is dev-only.
- **M2 — OAuth 2.1 + PKCE + RFC 8707 + server nonce:** `GET /authorize`
  (registered client, exact redirect-URI match, PKCE-S256 mandatory,
  optional `resource`, DPoP proof binds the code to a key) →
  `POST /token` code exchange (single-use code, consumed before any
  other check; verifier, redirect URI, resource and `cnf.jkt` all
  re-checked; issued token carries `aud` = the resource) →
  `POST /mcp` enforces `aud` against the gateway's resource
  (aud-less v0.1 tokens still verify). Server nonces: a proof carrying
  an unknown/expired nonce fails 401 `nonce_mismatch` + a fresh *stored*
  `DPoP-Nonce`; retrying with it verifies — and a failed proof never
  burns its `jti`. `GET /.well-known/oauth-authorization-server`
  advertises the authorize endpoint and `S256`. Full flow test:
  `gateway/tests/test_oauth_m2.py` (12 tests). Identity is still
  dev-grade: `sub` is caller-supplied, no user login — do not expose
  as a public authorization server without adding real authentication
  in front of `/authorize`.
- **Discovery (experimental MCP DPoP profile):**
  `GET /.well-known/oauth-protected-resource` (RFC 9728) advertises
  the gateway resource (configured `resource`, else its own `/mcp`
  URL — never the internal upstream address), the authorization
  server, `dpop_signing_alg_values_supported` (identical to the AS
  metadata list), and `dpop_bound_access_tokens_required: true`.
  Every `/mcp` authentication failure answers 401 with a
  `WWW-Authenticate: DPoP` challenge carrying the body's `error`,
  the advertised `algs`, and `resource_metadata` pointing at the PRM
  document (RFC 9449 §7.1); Bearer presentation of a bound token is
  rejected as a downgrade. Tests:
  `gateway/tests/test_discovery_challenge.py`.
- **`POST /mcp`:** Streamable HTTP proxy. Requires `Authorization: DPoP
  <token>` + `DPoP: <proof>`; verifies token signature + expiry +
  `cnf.jkt` match, then the proof (htm/htu/jti/iat/ath, fixed order),
  and only then consumes the proof `jti` (the commit point — a failed
  proof never burns a legitimate `jti`).
- **Replay store:** SQLite-backed `ReplayStore`, atomic `check_and_record`.
- **Audit log:** append-only JSONL with a SHA-256 hash chain;
  `pydpop-gateway verify-audit --log audit.jsonl` checks it.
- **Failure mapping:** `NONCE_MISMATCH` → 401 + fresh `DPoP-Nonce`;
  on `/token` and `/authorize` other proof failures → 400
  `invalid_dpop_proof` with the machine-readable reason; on `/mcp`
  every authentication failure (bad/missing token, Bearer downgrade,
  bad/missing proof, replay) → 401 with a `WWW-Authenticate: DPoP`
  challenge. v0.1 issues no server nonce.

## Quickstart

```console
pip install -e .            # pydpop library, repo root
pip install starlette httpx uvicorn
pip install -e ./gateway --no-deps   # --no-deps: a plain install would
                                      # resolve pydpop>=0.2.2 from PyPI and
                                      # silently replace the editable library
pydpop-gateway init --config gateway.toml   # writes example config
pydpop-gateway init --config gateway.toml   # generates issuer keys (0600)
pydpop-gateway serve --config gateway.toml
```

Then, with a client key (see `gateway/tests/` for a full worked flow):

```python
from pydpop import generate_key, generate_proof
key = generate_key(alg="ML-DSA-44-ES256")  # hybrid by default
proof = generate_proof(private_key=key, htm="POST", htu="http://127.0.0.1:8471/token")
# POST /token with header DPoP: <proof>, body {"sub": "alice"} -> access_token
# POST /mcp with Authorization: DPoP <token> + a fresh DPoP proof for /mcp
```

## Security notes

- Issuer keys live in `issuer-keys.json` (0600), never in the repo.
- The audit log never contains tokens (only a 16-hex-char fingerprint).
- `/token` without `grant_type` is dev-only issuance: it mints a token
  for whoever proves possession of a key. M2 adds the OAuth 2.1 + PKCE
  code flow beside it; do not expose either as a public issuer without
  real user authentication in front of `/authorize`.
- ES256 is P-256. The Dec 3 2026 NSA checklist puts non-P-384/P-521
  curves under watch (unconfirmed inference that P-256 may be weaker);
  the gateway never defaults to ES256-only — hybrid default plus
  crypto-agility is the mitigation.
