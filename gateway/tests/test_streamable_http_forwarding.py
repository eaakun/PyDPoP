"""Regression: real Streamable HTTP upstreams need transport headers.

Found 2026-12-13 against @modelcontextprotocol/server-everything@2.4.1
(AG-007 D-01/D-02): the gateway hardcoded ``accept: application/json``
(upstream answered 406) and dropped ``Mcp-Session-Id`` in both
directions, so no real MCP client could complete initialize ->
tools/list through the gateway.
"""

import httpx
from conftest import BASE, mint_token
from pydpop_gateway import GatewayConfig, IssuerKeys, create_app
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from pydpop import generate_key, generate_proof

SESSION = "test-session-123"


def _strict_upstream(seen_headers: list):
    async def mcp(request):
        seen_headers.append(dict(request.headers))
        accept = request.headers.get("accept", "")
        if "application/json" not in accept or "text/event-stream" not in accept:
            return JSONResponse(
                {"jsonrpc": "2.0", "error": {"code": -32000, "message": "Not Acceptable"}},
                status_code=406,
            )
        payload = await request.json()
        if payload.get("method") == "initialize":
            return JSONResponse(
                {"jsonrpc": "2.0", "id": payload.get("id"),
                 "result": {"protocolVersion": "2025-06-18", "capabilities": {},
                            "serverInfo": {"name": "strict", "version": "1"}}},
                headers={"mcp-session-id": SESSION,
                         "mcp-protocol-version": "2025-06-18"},
            )
        if request.headers.get("mcp-session-id") != SESSION:
            return JSONResponse(
                {"jsonrpc": "2.0", "error": {"code": -32000, "message": "no session"}},
                status_code=400,
            )
        return JSONResponse(
            {"jsonrpc": "2.0", "id": payload.get("id"), "result": {"tools": []}}
        )

    return Starlette(routes=[Route("/mcp", mcp, methods=["POST"])])


def test_accept_and_session_headers_forwarded(tmp_path):
    keys_file = tmp_path / "issuer-keys.json"
    IssuerKeys.generate(("ES256", "ML-DSA-44-ES256", "ML-DSA-65-ES256")).save(
        str(keys_file)
    )
    cfg = GatewayConfig(
        upstream_url="http://127.0.0.1:8473/mcp",
        issuer_keys_file=str(keys_file),
        replay_db=str(tmp_path / "replay.sqlite3"),
        audit_log=str(tmp_path / "audit.jsonl"),
    )
    seen: list = []
    app = create_app(
        cfg, upstream_transport=httpx.ASGITransport(app=_strict_upstream(seen))
    )
    client = TestClient(app)
    key = generate_key(alg="ML-DSA-44-ES256")
    token = mint_token(client, key)

    def call(method, extra=None):
        proof = generate_proof(
            private_key=key, htm="POST", htu=f"{BASE}/mcp", access_token=token
        )
        headers = {
            "Authorization": f"DPoP {token}",
            "DPoP": proof,
            "Accept": "application/json, text/event-stream",
        }
        if extra:
            headers.update(extra)
        return client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": method, "params": {}},
            headers=headers,
        )

    init = call("initialize")
    assert init.status_code == 200, init.text
    assert init.headers.get("mcp-session-id") == SESSION
    assert init.headers.get("mcp-protocol-version") == "2025-06-18"

    listed = call(
        "tools/list",
        {"Mcp-Session-Id": SESSION, "Mcp-Protocol-Version": "2025-06-18"},
    )
    assert listed.status_code == 200, listed.text
    assert seen[-1].get("mcp-session-id") == SESSION
    assert seen[-1].get("mcp-protocol-version") == "2025-06-18"
    # Credentials never cross to the upstream.
    for headers in seen:
        assert "authorization" not in headers
        assert "dpop" not in headers
        assert "cookie" not in headers
