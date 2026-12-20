"""MCP authorization gateway (Phase 0 vertical slice + M2 OAuth 2.1).

Routes:
- ``GET /health`` — liveness.
- ``GET /.well-known/oauth-authorization-server`` — RFC 9449 §8.2 metadata
  (``dpop_signing_alg_values_supported``) plus the M2 authorization
  endpoint and ``code_challenge_methods_supported: ["S256"]``.
- ``GET /.well-known/oauth-protected-resource`` — RFC 9728 protected
  resource metadata for client discovery, including the experimental
  MCP DPoP profile fields ``dpop_signing_alg_values_supported`` (the
  same list as the AS metadata) and
  ``dpop_bound_access_tokens_required: true``.
- ``GET /authorize`` — M2 OAuth 2.1 authorization endpoint. Registered
  client only, exact redirect-URI match, PKCE-S256 mandatory, optional
  RFC 8707 ``resource``. The request carries a DPoP proof for the
  authorize URL; the issued code is bound to that proof key's
  thumbprint and to the resource, and the exchange re-checks both.
  Dev-only identity: ``sub`` is caller-supplied (see ``oauth.py``).
- ``POST /token`` — two grants: the v0.1 dev issuance (JSON ``{"sub"}``
  + DPoP proof, no ``grant_type``) and the M2 code exchange
  (``grant_type=authorization_code``, form-encoded, PKCE verifier,
  single-use code, DPoP proof bound to the code's ``cnf.jkt``).
- ``POST /mcp`` — Streamable HTTP proxy. Requires ``Authorization: DPoP
  <token>`` + ``DPoP: <proof>``; verifies token, then proof, then the
  ``cnf`` binding, and only then consumes the proof ``jti`` (the commit
  point — see below). A token carrying ``aud`` must name this gateway's
  resource (RFC 8707); v0.1 tokens without ``aud`` still verify.
  Verified calls are forwarded to the upstream MCP server; every call
  is audit-logged.

Verification order (the auditable contract from
``docs/python-dpop-profile.md`` §3): the proof is verified *without* the
replay store first, the policy checks (nonce when present, allowed alg,
``cnf.jkt`` match) run next, and ``check_and_record`` is the LAST step.
A proof that fails any earlier check never burns its ``jti`` — so an
attacker who replays a stolen token with a tampered proof cannot deny
the real client its ``jti``.

Failure mapping (per ``SECURITY.md``): ``NONCE_MISMATCH`` → 401 + a
fresh *stored* ``DPoP-Nonce`` (M2: the nonce is issued from the SQLite
store, so retrying with it verifies). On ``/token`` and ``/authorize``
every other proof failure → 400 ``invalid_dpop_proof`` with the
machine-readable reason. On ``/mcp`` (the resource server) every
authentication failure → 401 with a ``WWW-Authenticate: DPoP``
challenge carrying the same ``error`` as the body, the advertised
``algs``, and ``resource_metadata`` pointing at the PRM document
(RFC 9449 §7.1 / RFC 9728); missing or bad access token → 401
``invalid_token``; replay → 401 ``invalid_dpop_proof`` (reason
``replay_detected``). A proof carrying an unknown/expired nonce
fails the same way; proofs without a nonce still verify (v0.1 compat).
"""

from __future__ import annotations

import json
import secrets
from contextlib import asynccontextmanager
from dataclasses import dataclass
from urllib.parse import parse_qs, urlencode

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from pydpop import __version__ as _pydpop_version
from pydpop import verify_proof_result

from . import __version__
from .audit import AuditLog
from .config import GatewayConfig
from .oauth import OAuthStore, verify_pkce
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
    oauth: OAuthStore
    audit: AuditLog
    upstream: httpx.AsyncClient


def _base_url(request: Request) -> str:
    return str(request.base_url).rstrip("/")


def _resource_metadata_url(request: Request) -> str:
    return f"{_base_url(request)}/.well-known/oauth-protected-resource"


def _dpop_challenge_headers(
    state: GatewayState, request: Request, error: str
) -> dict[str, str]:
    """RFC 9449 §7.1 challenge for resource-server 401s.

    The ``algs`` list is the registry's advertised list — the same
    values the AS metadata and PRM publish, so all three discovery
    surfaces agree. ``resource_metadata`` (RFC 9728) points clients at
    the PRM document for the full discovery flow.
    """
    algs = " ".join(state.registry.advertised())
    metadata_url = _resource_metadata_url(request).replace('"', "%22")
    return {
        "WWW-Authenticate": (
            f'DPoP error="{error}", algs="{algs}", resource_metadata="{metadata_url}"'
        )
    }


def _dpop_proof_header(request: Request) -> tuple[str | None, bool]:
    """Return (proof, duplicated) counting raw ASGI header entries.

    ``request.headers`` is a mapping: with duplicate ``DPoP`` headers
    it silently yields one of them, so a second proof would be
    ignored instead of rejected (RFC 9449 allows exactly one proof).
    Count the raw scope entries, and also treat a comma-joined value
    as duplicates — some proxies fold repeated headers that way, and
    a compact JWS never contains a comma.
    """
    values = [
        value.decode("latin-1")
        for name, value in request.scope.get("headers", [])
        if name.lower() == b"dpop"
    ]
    if not values:
        return None, False
    if len(values) > 1 or "," in values[0]:
        return None, True
    return values[0], False

def _proof_failure_response(
    state: GatewayState,
    reason: str,
    *,
    request: Request | None = None,
    resource_server: bool = False,
) -> JSONResponse:
    """Map a DPoP verification reason to (status, body[, headers]).

    At the authorization server (``/token``, ``/authorize``) proof
    failures are 400, except nonce mismatch (401 + fresh nonce). At
    the resource server (``/mcp``) every proof failure is a 401 with
    a ``WWW-Authenticate: DPoP`` challenge.
    """
    headers: dict[str, str] = {}
    if resource_server and request is not None:
        headers.update(_dpop_challenge_headers(state, request, "invalid_dpop_proof"))
    if reason == "nonce_mismatch":
        # M2: the nonce in the header is a real stored nonce, so a
        # client that retries with it passes the nonce policy check.
        headers["DPoP-Nonce"] = state.oauth.issue_nonce()
        return JSONResponse(
            {"error": "invalid_dpop_proof", "reason": reason},
            status_code=401,
            headers=headers,
        )
    return JSONResponse(
        {"error": "invalid_dpop_proof", "reason": reason},
        status_code=401 if resource_server else 400,
        headers=headers,
    )


def _verify_proof(
    state: GatewayState,
    *,
    proof: str,
    htu: str,
    access_token: str | None,
    expected_cnf_jkt: str | None = None,
    request: Request | None = None,
    resource_server: bool = False,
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
        return (
            None,
            _proof_failure_response(
                state,
                reason,
                request=request,
                resource_server=resource_server,
            ),
            reason,
        )
    claims = result.claims or {}
    # M2 nonce policy: a proof that carries a nonce must carry one this
    # gateway issued and unexpired. Proofs without a nonce still verify
    # (v0.1 compatibility). This runs before the jti commit point.
    nonce = claims.get("nonce")
    if nonce is not None and not state.oauth.valid_nonce(nonce):
        return (
            None,
            _proof_failure_response(
                state,
                "nonce_mismatch",
                request=request,
                resource_server=resource_server,
            ),
            "nonce_mismatch",
        )
    proof_alg = "ES256"
    jwk = result.jwk or {}
    if jwk.get("kty") == "AKP":
        proof_alg = jwk.get("alg", "")
    if not state.registry.allows_proof(proof_alg):
        headers = (
            _dpop_challenge_headers(state, request, "invalid_dpop_proof")
            if resource_server and request is not None
            else {}
        )
        return (
            None,
            JSONResponse(
                {"error": "invalid_dpop_proof", "reason": "unsupported_alg"},
                status_code=401 if resource_server else 400,
                headers=headers,
            ),
            "unsupported_alg",
        )
    if expected_cnf_jkt is not None and not constant_time_equal(
        expected_cnf_jkt, result.jwk_thumbprint or ""
    ):
        headers = (
            _dpop_challenge_headers(state, request, "invalid_token")
            if resource_server and request is not None
            else {}
        )
        return (
            None,
            JSONResponse(
                {"error": "invalid_token", "reason": "cnf_mismatch"},
                status_code=401,
                headers=headers,
            ),
            "cnf_mismatch",
        )
    claims = result.claims or {}
    jti = claims.get("jti")
    iat = claims.get("iat")
    if not isinstance(jti, str) or not isinstance(iat, int):
        return (
            None,
            _proof_failure_response(
                state,
                "missing_jti",
                request=request,
                resource_server=resource_server,
            ),
            "missing_jti",
        )
    if not state.replay.check_and_record(jti, iat):
        headers = (
            _dpop_challenge_headers(state, request, "invalid_dpop_proof")
            if resource_server and request is not None
            else {}
        )
        return (
            None,
            JSONResponse(
                {"error": "invalid_dpop_proof", "reason": "replay_detected"},
                status_code=401,
                headers=headers,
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
    """RFC 8414 AS metadata, canonical form.

    Endpoints are derived from the configured issuer, never from the
    request Host: the same gateway may be reachable under alias
    hostnames, and a Host-derived endpoint set paired with the
    configured issuer would be a hybrid document (issuer and
    endpoints on different origins) that strict clients reject.
    The document is therefore identical on every hostname.
    """
    state: GatewayState = request.app.state.gateway
    base = state.config.issuer.rstrip("/")
    return JSONResponse(
        {
            "issuer": state.config.issuer,
            "authorization_endpoint": f"{base}/authorize",
            "token_endpoint": f"{base}/token",
            "code_challenge_methods_supported": ["S256"],
            "grant_types_supported": ["authorization_code"],
            "response_types_supported": ["code"],
            "dpop_signing_alg_values_supported": state.registry.advertised(),
            "require_pqc": state.registry.require_pqc,
        }
    )


async def _protected_resource_metadata(request: Request) -> JSONResponse:
    """RFC 9728 PRM + experimental MCP DPoP profile advertisement.

    ``resource`` is the identifier clients call: the configured RFC
    8707 resource when set, otherwise this gateway's own ``/mcp`` URL.
    It is deliberately *not* ``config.effective_resource`` — that
    defaults to the upstream URL, and advertising an internal
    127.0.0.1 upstream address would send discovering clients to the
    wrong place.
    """
    state: GatewayState = request.app.state.gateway
    resource = state.config.resource or f"{_base_url(request)}/mcp"
    return JSONResponse(
        {
            "resource": resource,
            "authorization_servers": [state.config.issuer],
            "dpop_signing_alg_values_supported": state.registry.advertised(),
            "dpop_bound_access_tokens_required": True,
        }
    )


def _authz_redirect(redirect_uri: str, params: dict[str, str]) -> RedirectResponse:
    sep = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(f"{redirect_uri}{sep}{urlencode(params)}", status_code=302)


async def _authorize(request: Request) -> Response:
    """M2 OAuth 2.1 authorization endpoint (GET).

    Validates client + redirect URI first (failures here return 400
    JSON and never redirect — a bad redirect URI must not be followed).
    Once the redirect URI is trusted, later failures redirect back
    with ``error=...`` per OAuth 2.1; a nonce challenge returns the
    401 JSON with a fresh stored ``DPoP-Nonce`` instead.
    """
    state: GatewayState = request.app.state.gateway
    q = request.query_params
    client_id = q.get("client_id")
    redirect_uri = q.get("redirect_uri")
    client = state.config.client(client_id) if client_id else None
    if client is None:
        _audit(
            state,
            {"endpoint": "authorize", "decision": "denied", "reason": "invalid_client"},
        )
        return JSONResponse({"error": "invalid_client"}, status_code=400)
    if not redirect_uri or not client.allows_redirect(redirect_uri):
        _audit(
            state,
            {
                "endpoint": "authorize",
                "decision": "denied",
                "reason": "invalid_redirect_uri",
            },
        )
        return JSONResponse(
            {"error": "invalid_request", "reason": "invalid_redirect_uri"},
            status_code=400,
        )
    oauth_state = q.get("state")

    def deny(error: str) -> RedirectResponse:
        params = {"error": error}
        if oauth_state:
            params["state"] = oauth_state
        _audit(
            state,
            {"endpoint": "authorize", "decision": "denied", "reason": error},
        )
        return _authz_redirect(redirect_uri, params)

    if q.get("response_type") != "code":
        return deny("unsupported_response_type")
    challenge = q.get("code_challenge")
    method = q.get("code_challenge_method")
    if not challenge or method != "S256":
        # OAuth 2.1: PKCE is mandatory; plain method does not exist here.
        return deny("invalid_request")
    resource = q.get("resource")
    if resource is not None and "://" not in resource:
        return deny("invalid_request")
    sub = q.get("sub")
    if not sub:
        return deny("invalid_request")
    proof, duplicated = _dpop_proof_header(request)
    if duplicated or not proof:
        return deny("invalid_dpop_proof")
    htu = str(request.url).split("?")[0]
    result, error, reason = _verify_proof(
        state, proof=proof, htu=htu, access_token=None
    )
    if error is not None:
        _audit(
            state,
            {"endpoint": "authorize", "decision": "denied", "reason": reason},
        )
        if reason == "nonce_mismatch":
            return error  # 401 JSON with a fresh stored DPoP-Nonce
        return deny("invalid_dpop_proof")
    assert result is not None
    code = secrets.token_urlsafe(32)
    state.oauth.store_code(
        code,
        client_id=client.client_id,
        redirect_uri=redirect_uri,
        code_challenge=challenge,
        code_challenge_method="S256",
        resource=resource,
        sub=sub,
        cnf_jkt=result.jwk_thumbprint or "",
    )
    _audit(
        state,
        {
            "endpoint": "authorize",
            "decision": "issued",
            "sub": sub,
            "client_id": client.client_id,
            "resource": resource,
        },
    )
    params = {"code": code}
    if oauth_state:
        params["state"] = oauth_state
    return _authz_redirect(redirect_uri, params)


def _parse_token_params(request: Request, body: bytes) -> dict[str, str]:
    """Parse a token request body: form-encoded or JSON, flat strings."""
    ctype = request.headers.get("content-type", "")
    if "application/x-www-form-urlencoded" in ctype:
        return {k: v[0] for k, v in parse_qs(body.decode("utf-8")).items() if v}
    try:
        data = json.loads(body) if body else {}
    except ValueError:
        return {}
    if not isinstance(data, dict):
        return {}
    return {k: v for k, v in data.items() if isinstance(v, str)}


async def _token(request: Request) -> JSONResponse:
    state: GatewayState = request.app.state.gateway
    body = await request.body()
    params = _parse_token_params(request, body)
    if params.get("grant_type") == "authorization_code":
        return await _token_code_exchange(request, state, params)
    if params.get("grant_type"):
        return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)
    return await _token_dev_issuance(request, state, params)


async def _token_code_exchange(
    request: Request, state: GatewayState, params: dict[str, str]
) -> JSONResponse:
    """M2 code exchange: single-use code + PKCE + resource + DPoP binding."""
    proof, duplicated = _dpop_proof_header(request)
    if duplicated:
        _audit(
            state,
            {"endpoint": "token", "decision": "denied", "reason": "duplicate_proof"},
        )
        return JSONResponse(
            {"error": "invalid_dpop_proof", "reason": "duplicate_proof"},
            status_code=401,
        )
    if not proof:
        _audit(
            state,
            {"endpoint": "token", "decision": "denied", "reason": "missing_proof"},
        )
        return JSONResponse(
            {"error": "invalid_dpop_proof", "reason": "missing_proof"},
            status_code=401,
        )
    code = params.get("code", "")
    # Consume first: a failed exchange burns the code (no verifier
    # brute-forcing against a live code). Unknown/expired/used codes
    # all answer the same invalid_grant — no oracle.
    record = state.oauth.consume_code(code)
    if record is None:
        _audit(
            state, {"endpoint": "token", "decision": "denied", "reason": "invalid_code"}
        )
        return JSONResponse(
            {"error": "invalid_grant", "reason": "invalid_code"},
            status_code=400,
        )

    def deny(reason: str) -> JSONResponse:
        _audit(
            state,
            {"endpoint": "token", "decision": "denied", "reason": reason},
        )
        return JSONResponse(
            {"error": "invalid_grant", "reason": reason}, status_code=400
        )

    if params.get("client_id") != record.client_id:
        return deny("invalid_client")
    if params.get("redirect_uri") != record.redirect_uri:
        return deny("invalid_redirect_uri")
    if not verify_pkce(
        params.get("code_verifier", ""),
        record.code_challenge,
        record.code_challenge_method,
    ):
        return deny("invalid_pkce")
    resource = params.get("resource")
    if resource != record.resource:
        return deny("invalid_resource")
    # Proof check last among the cheap checks, but its jti commit is
    # still guarded: _verify_proof compares cnf before committing.
    result, error, reason = _verify_proof(
        state,
        proof=proof,
        htu=str(request.url),
        access_token=None,
        expected_cnf_jkt=record.cnf_jkt,
    )
    if error is not None:
        _audit(
            state,
            {"endpoint": "token", "decision": "denied", "reason": reason},
        )
        return error
    assert result is not None
    token = mint_token(
        state.issuer_keys,
        state.registry.negotiate(),
        sub=record.sub,
        cnf_jkt=record.cnf_jkt,
        issuer=state.config.issuer,
        ttl_seconds=state.config.token_ttl_seconds,
        aud=(record.resource,) if record.resource else None,
    )
    _audit(
        state,
        {
            "endpoint": "token",
            "decision": "issued",
            "grant": "authorization_code",
            "sub": record.sub,
            "resource": record.resource,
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


async def _token_dev_issuance(
    request: Request, state: GatewayState, params: dict[str, str]
) -> JSONResponse:
    """v0.1 dev/local issuance: JSON {"sub"} + DPoP proof, unchanged."""
    proof, duplicated = _dpop_proof_header(request)
    if duplicated:
        _audit(
            state,
            {"endpoint": "token", "decision": "denied", "reason": "duplicate_proof"},
        )
        return JSONResponse(
            {"error": "invalid_dpop_proof", "reason": "duplicate_proof"},
            status_code=401,
        )
    if not proof:
        _audit(
            state,
            {"endpoint": "token", "decision": "denied", "reason": "missing_proof"},
        )
        return JSONResponse(
            {"error": "invalid_dpop_proof", "reason": "missing_proof"},
            status_code=401,
        )
    sub = params.get("sub")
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
        # Bearer presentation of a DPoP-bound token is a downgrade and
        # is rejected like any other non-DPoP scheme.
        reason = (
            "unsupported_scheme"
            if auth and scheme.lower() != "dpop"
            else "missing_token"
        )
        _audit(state, {"endpoint": "mcp", "decision": "denied", "reason": reason})
        return JSONResponse(
            {"error": "invalid_token", "reason": reason},
            status_code=401,
            headers=_dpop_challenge_headers(state, request, "invalid_token"),
        )
    proof, duplicated = _dpop_proof_header(request)
    if duplicated:
        _audit(
            state,
            {"endpoint": "mcp", "decision": "denied", "reason": "duplicate_proof"},
        )
        return JSONResponse(
            {"error": "invalid_dpop_proof", "reason": "duplicate_proof"},
            status_code=401,
            headers=_dpop_challenge_headers(state, request, "invalid_dpop_proof"),
        )
    if not proof:
        _audit(
            state, {"endpoint": "mcp", "decision": "denied", "reason": "missing_proof"}
        )
        return JSONResponse(
            {"error": "invalid_dpop_proof", "reason": "missing_proof"},
            status_code=401,
            headers=_dpop_challenge_headers(state, request, "invalid_dpop_proof"),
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
        return JSONResponse(
            {"error": "invalid_token", "reason": reason},
            status_code=status,
            headers=_dpop_challenge_headers(state, request, "invalid_token"),
        )

    try:
        claims = verify_access_token(
            token,
            state.issuer_keys,
            issuer=state.config.rs_accepted_issuers,
            expected_aud=state.config.effective_resource,
        )
    except TokenError as exc:
        return deny(exc.reason)

    result, error, reason = _verify_proof(
        state,
        proof=proof,
        htu=str(request.url),
        access_token=token,
        expected_cnf_jkt=(claims.get("cnf") or {}).get("jkt"),
        request=request,
        resource_server=True,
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

    # Forward the MCP Streamable HTTP transport headers (allowlist only;
    # Authorization/DPoP/Cookie/Origin never cross to the upstream).
    # A real streamable-HTTP server rejects a JSON-only Accept with 406
    # and carries its session in Mcp-Session-Id, so dropping these makes
    # the gateway unusable with real MCP clients/servers.
    forward_headers = {
        "content-type": "application/json",
        "accept": request.headers.get(
            "accept", "application/json, text/event-stream"
        ),
    }
    for name in ("mcp-session-id", "mcp-protocol-version", "last-event-id"):
        value = request.headers.get(name)
        if value:
            forward_headers[name] = value
    try:
        upstream = await state.upstream.post(
            state.config.upstream_url,
            content=body,
            headers=forward_headers,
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
    response_headers = {}
    for name in ("mcp-session-id", "mcp-protocol-version"):
        value = upstream.headers.get(name)
        if value:
            response_headers[name] = value
    return Response(
        content=upstream.content,
        status_code=upstream.status_code,
        media_type=upstream.headers.get("content-type", "application/json"),
        headers=response_headers,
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
    oauth = OAuthStore(config.replay_db)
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
        oauth=oauth,
        audit=audit,
        upstream=upstream,
    )

    @asynccontextmanager
    async def lifespan(_app: Starlette):
        yield
        await upstream.aclose()
        replay.close()
        oauth.close()

    app = Starlette(
        routes=[
            Route("/health", _health, methods=["GET"]),
            Route(
                "/.well-known/oauth-authorization-server",
                _metadata,
                methods=["GET"],
            ),
            Route(
                "/.well-known/oauth-protected-resource",
                _protected_resource_metadata,
                methods=["GET"],
            ),
            Route("/authorize", _authorize, methods=["GET"]),
            Route("/token", _token, methods=["POST"]),
            Route("/mcp", _mcp, methods=["POST"]),
        ],
        lifespan=lifespan,
    )
    app.state.gateway = state
    return app


__all__ = ["GatewayState", "create_app"]
