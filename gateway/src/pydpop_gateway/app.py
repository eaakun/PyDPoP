"""MCP authorization gateway (Phase 0 vertical slice).

Routes:
- ``GET /health`` — liveness.
- ``GET /.well-known/oauth-authorization-server`` — RFC 9449 §8.2 metadata
  (``dpop_signing_alg_values_supported``).
- ``POST /token`` — dev/local issuance of a DPoP-bound access token. The
  caller proves possession with a DPoP proof for this very request; the
  issued token's ``cnf.jkt`` is that proof key's thumbprint. Production
  issuance (OAuth 2.1 + PKCE code flow) is milestone M2 — this endpoint
  is documented dev-only and must not be exposed as a public issuer.
- ``POST /mcp`` — Streamable HTTP proxy. Requires ``Authorization: DPoP
  <token>`` + ``DPoP: <proof>``; verifies token, then proof, then the
  ``cnf`` binding, and only then consumes the proof ``jti`` (the commit
  point — see below). Verified calls are forwarded to the upstream MCP
  server; every call is audit-logged.

Verification order (the auditable contract from
``docs/python-dpop-profile.md`` §3): the proof is verified *without* the
replay store first, the policy checks (allowed alg, ``cnf.jkt`` match)
run next, and ``check_and_record`` is the LAST step. A proof that fails
any earlier check never burns its ``jti`` — so an attacker who replays a
stolen token with a tampered proof cannot deny the real client its ``jti``.

Failure mapping (per ``SECURITY.md``): ``NONCE_MISMATCH`` → 401 + a
fresh ``DPoP-Nonce``; every other proof failure → 400
``invalid_dpop_proof`` with the machine-readable reason; missing or bad
access token → 401 ``invalid_token``; replay → 401 ``invalid_dpop_proof``
(reason ``replay_detected``). v0.1 issues no server nonce, so a proof
carrying a nonce is accepted as-is; nonce issuance arrives in M2.
"""

from __future__ import annotations

import json
import secrets
from contextlib import asynccontextmanager
from dataclasses import dataclass

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from pydpop import __version__ as _pydpop_version
from pydpop import verify_proof_result

from . import __version__
from .audit import AuditLog
from .config import GatewayConfig
from .registry import AlgRegistry
from .replay import SqliteReplayStore
from .tokens import (
    IssuerKeys,
    TokenError,
    constant_time_equal,
    mint_token,
    token_thumbprint,
    verify_access_token,
)


@dataclass
class GatewayState:
    config: GatewayConfig
    registry: AlgRegistry
    issuer_keys: IssuerKeys
    replay: SqliteReplayStore
    audit: AuditLog
    upstream: httpx.AsyncClient


def _proof_failure_response(reason: str) -> JSONResponse:
    """Map a DPoP verification reason to (status, body[, headers])."""
    if reason == "nonce_mismatch":
        # v0.1 issues no nonce; reachable only once M2 adds issuance.
        return JSONResponse(
            {"error": "invalid_dpop_proof", "reason": reason},
            status_code=401,
            headers={"DPoP-Nonce": secrets.token_urlsafe(24)},
        )
    return JSONResponse(
        {"error": "invalid_dpop_proof", "reason": reason}, status_code=400
    )


def _verify_proof(
    state: GatewayState,
    *,
    proof: str,
    htu: str,
    access_token: str | None,
    expected_cnf_jkt: str | None = None,
) -> tuple[object | None, JSONResponse | None, str | None]:
    """Verify a proof; on success return (result, None, None).

    Two phases, in the fixed order: (1) full verification *without* the
    replay store, (2) policy checks — allowed algorithm, and the ``cnf``
    binding when ``expected_cnf_jkt`` is given — (3) the ``jti`` commit
    point. On failure returns (None, error_response, reason) — the
    ``jti`` is never consumed on a failed proof.
    """
    result = verify_proof_result(
        proof=proof, htm="POST", htu=htu, access_token=access_token
    )
    if not result.valid:
        reason = result.reason or "bad_proof"
        return None, _proof_failure_response(reason), reason
    proof_alg = "ES256"
    jwk = result.jwk or {}
    if jwk.get("kty") == "AKP":
        proof_alg = jwk.get("alg", "")
    if not state.registry.allows_proof(proof_alg):
        return (
            None,
            JSONResponse(
                {"error": "invalid_dpop_proof", "reason": "unsupported_alg"},
                status_code=400,
            ),
            "unsupported_alg",
        )
    if expected_cnf_jkt is not None and not constant_time_equal(
        expected_cnf_jkt, result.jwk_thumbprint or ""
    ):
        return (
            None,
            JSONResponse(
                {"error": "invalid_token", "reason": "cnf_mismatch"},
                status_code=401,
            ),
            "cnf_mismatch",
        )
    claims = result.claims or {}
    jti = claims.get("jti")
    iat = claims.get("iat")
    if not isinstance(jti, str) or not isinstance(iat, int):
        return None, _proof_failure_response("missing_jti"), "missing_jti"
    if not state.replay.check_and_record(jti, iat):
        return (
            None,
            JSONResponse(
                {"error": "invalid_dpop_proof", "reason": "replay_detected"},
                status_code=401,
            ),
            "replay_detected",
        )
    return result, None, None


def _audit(state: GatewayState, event: dict) -> None:
    state.audit.append(event)


async def _health(request: Request) -> JSONResponse:
    state: GatewayState = request.app.state.gateway
    return JSONResponse(
        {
            "status": "ok",
            "version": __version__,
            "pydpop": _pydpop_version,
            "default_alg": state.registry.default_alg,
        }
    )


async def _metadata(request: Request) -> JSONResponse:
    state: GatewayState = request.app.state.gateway
    base = str(request.base_url).rstrip("/")
    return JSONResponse(
        {
            "issuer": state.config.issuer,
            "token_endpoint": f"{base}/token",
            "dpop_signing_alg_values_supported": state.registry.advertised(),
            "require_pqc": state.registry.require_pqc,
        }
    )


async def _token(request: Request) -> JSONResponse:
    state: GatewayState = request.app.state.gateway
    proof = request.headers.get("dpop")
    if not proof:
        _audit(state, {"endpoint": "token", "decision": "denied", "reason": "missing_proof"})
        return JSONResponse(
            {"error": "invalid_dpop_proof", "reason": "missing_proof"},
            status_code=401,
        )
    try:
        body = await request.json()
    except ValueError:
        return JSONResponse(
            {"error": "invalid_request", "reason": "malformed_json"},
            status_code=400,
        )
    sub = body.get("sub") if isinstance(body, dict) else None
    if not isinstance(sub, str) or not sub:
        return JSONResponse(
            {"error": "invalid_request", "reason": "missing_sub"},
            status_code=400,
        )
    result, error, reason = _verify_proof(
        state, proof=proof, htu=str(request.url), access_token=None
    )
    if error is not None:
        _audit(
            state,
            {"endpoint": "token", "decision": "denied", "sub": sub, "reason": reason},
        )
        return error
    assert result is not None
    proof_alg = "ES256"
    jwk = result.jwk or {}
    if jwk.get("kty") == "AKP":
        proof_alg = jwk.get("alg", "")
    token = mint_token(
        state.issuer_keys,
        state.registry.negotiate(),
        sub=sub,
        cnf_jkt=result.jwk_thumbprint or "",
        issuer=state.config.issuer,
        ttl_seconds=state.config.token_ttl_seconds,
    )
    _audit(
        state,
        {
            "endpoint": "token",
            "decision": "issued",
            "sub": sub,
            "proof_alg": proof_alg,
            "token_alg": state.registry.negotiate(),
            "token_fp": token_thumbprint(token),
        },
    )
    return JSONResponse(
        {
            "access_token": token,
            "token_type": "DPoP",
            "expires_in": state.config.token_ttl_seconds,
        }
    )


async def _mcp(request: Request) -> Response:
    state: GatewayState = request.app.state.gateway
    auth = request.headers.get("authorization", "")
    scheme, _, token = auth.partition(" ")
    if scheme.lower() != "dpop" or not token:
        _audit(state, {"endpoint": "mcp", "decision": "denied", "reason": "missing_token"})
        return JSONResponse(
            {"error": "invalid_token", "reason": "missing_token"}, status_code=401
        )
    proof = request.headers.get("dpop")
    if not proof:
        _audit(state, {"endpoint": "mcp", "decision": "denied", "reason": "missing_proof"})
        return JSONResponse(
            {"error": "invalid_dpop_proof", "reason": "missing_proof"},
            status_code=401,
        )
    body = await request.body()
    try:
        payload = json.loads(body) if body else {}
    except ValueError:
        return JSONResponse(
            {"error": "invalid_request", "reason": "malformed_json"},
            status_code=400,
        )
    method = payload.get("method") if isinstance(payload, dict) else None
    tool = None
    if isinstance(payload, dict) and method == "tools/call":
        params = payload.get("params") or {}
        tool = params.get("name") if isinstance(params, dict) else None

    def deny(reason: str, status: int = 401) -> JSONResponse:
        _audit(
            state,
            {
                "endpoint": "mcp",
                "decision": "denied",
                "reason": reason,
                "method": method,
                "tool": tool,
                "token_fp": token_thumbprint(token),
            },
        )
        return JSONResponse({"error": "invalid_token", "reason": reason}, status_code=status)

    try:
        claims = verify_access_token(
            token, state.issuer_keys, issuer=state.config.issuer
        )
    except TokenError as exc:
        return deny(exc.reason)

    result, error, reason = _verify_proof(
        state,
        proof=proof,
        htu=str(request.url),
        access_token=token,
        expected_cnf_jkt=(claims.get("cnf") or {}).get("jkt"),
    )
    if error is not None:
        _audit(
            state,
            {
                "endpoint": "mcp",
                "decision": "denied",
                "reason": reason,
                "method": method,
                "tool": tool,
                "token_fp": token_thumbprint(token),
            },
        )
        return error
    assert result is not None

    try:
        upstream = await state.upstream.post(
            state.config.upstream_url,
            content=body,
            headers={
                "content-type": "application/json",
                "accept": "application/json",
            },
        )
    except httpx.HTTPError as exc:
        _audit(
            state,
            {
                "endpoint": "mcp",
                "decision": "denied",
                "reason": "upstream_unavailable",
                "method": method,
                "tool": tool,
                "sub": claims.get("sub"),
            },
        )
        return JSONResponse(
            {"error": "bad_gateway", "reason": str(exc)}, status_code=502
        )
    _audit(
        state,
        {
            "endpoint": "mcp",
            "decision": "allowed",
            "method": method,
            "tool": tool,
            "sub": claims.get("sub"),
            "token_fp": token_thumbprint(token),
        },
    )
    return Response(
        content=upstream.content,
        status_code=upstream.status_code,
        media_type=upstream.headers.get(
            "content-type", "application/json"
        ),
    )


def create_app(
    config: GatewayConfig,
    *,
    upstream_transport: httpx.AsyncBaseTransport | None = None,
) -> Starlette:
    """Build the gateway app. ``upstream_transport`` is for tests (a fake
    upstream MCP server); production passes None and talks real HTTP."""
    registry = config.registry()
    issuer_keys = IssuerKeys.load(config.issuer_keys_file)
    if not issuer_keys.has(registry.default_alg):
        raise ValueError(
            f"issuer keys file has no key for default_alg {registry.default_alg!r}; "
            "run `pydpop-gateway init` first"
        )
    replay = SqliteReplayStore(config.replay_db)
    audit = AuditLog(config.audit_log)
    # No base_url: the gateway always posts to the full configured upstream
    # URL (httpx merges an empty relative path to "<path>/", which would
    # 307-redirect on the upstream). trust_env=False: the gateway must
    # never route its upstream calls through an egress proxy picked up
    # from the environment (on this VM that proxy URL even breaks httpx
    # client construction).
    upstream = httpx.AsyncClient(
        transport=upstream_transport,
        timeout=30.0,
        trust_env=False,
    )
    state = GatewayState(
        config=config,
        registry=registry,
        issuer_keys=issuer_keys,
        replay=replay,
        audit=audit,
        upstream=upstream,
    )

    @asynccontextmanager
    async def lifespan(_app: Starlette):
        yield
        await upstream.aclose()
        replay.close()

    app = Starlette(
        routes=[
            Route("/health", _health, methods=["GET"]),
            Route(
                "/.well-known/oauth-authorization-server",
                _metadata,
                methods=["GET"],
            ),
            Route("/token", _token, methods=["POST"]),
            Route("/mcp", _mcp, methods=["POST"]),
        ],
        lifespan=lifespan,
    )
    app.state.gateway = state
    return app


__all__ = ["GatewayState", "create_app"]
