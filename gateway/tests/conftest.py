"""Shared fixtures: a gateway app wired to an in-process fake MCP server."""

from __future__ import annotations

import httpx
import pytest
from pydpop_gateway import GatewayConfig, IssuerKeys, create_app
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from pydpop import generate_proof

BASE = "http://testserver"
ALL_ALGS = ("ES256", "ML-DSA-44-ES256", "ML-DSA-65-ES256")


def fake_upstream_app(seen: list):
    """A minimal MCP server (Streamable HTTP) that records what it receives."""

    async def mcp(request):
        payload = await request.json()
        method = payload.get("method")
        req_id = payload.get("id")
        if method == "initialize":
            result = {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "serverInfo": {"name": "fake-upstream", "version": "0.1.0"},
            }
        elif method == "tools/list":
            result = {
                "tools": [
                    {
                        "name": "echo",
                        "description": "echo tool",
                        "inputSchema": {"type": "object"},
                    }
                ]
            }
        elif method == "tools/call":
            name = (payload.get("params") or {}).get("name")
            result = {"content": [{"type": "text", "text": f"echo:{name}"}]}
        else:
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": "method not found"},
                }
            )
        seen.append(payload)
        return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": result})

    return Starlette(routes=[Route("/mcp", mcp, methods=["POST"])])


@pytest.fixture
def make_gateway(tmp_path):
    """Factory: build a gateway app (+ TestClient) with a fake upstream."""

    def _make(
        *,
        default_alg: str = "ML-DSA-44-ES256",
        require_pqc: bool = False,
        allowed_algs: tuple[str, ...] = ALL_ALGS,
        clients: tuple = (),
        resource: str | None = None,
    ):
        keys_file = tmp_path / "issuer-keys.json"
        IssuerKeys.generate(allowed_algs).save(str(keys_file))
        cfg = GatewayConfig(
            upstream_url="http://127.0.0.1:8472/mcp",
            issuer_keys_file=str(keys_file),
            default_alg=default_alg,
            allowed_algs=allowed_algs,
            require_pqc=require_pqc,
            replay_db=str(tmp_path / "replay.sqlite3"),
            audit_log=str(tmp_path / "audit.jsonl"),
            resource=resource,
            clients=clients,
        )
        seen: list = []
        transport = httpx.ASGITransport(app=fake_upstream_app(seen))
        app = create_app(cfg, upstream_transport=transport)
        return {
            "app": app,
            "client": TestClient(app),
            "config": cfg,
            "seen": seen,
            "tmp": tmp_path,
        }

    return _make


def mint_token(client: TestClient, key, sub: str = "alice") -> str:
    """Run the /token issuance flow for ``key``; return the access token."""
    proof = generate_proof(private_key=key, htm="POST", htu=f"{BASE}/token")
    resp = client.post("/token", json={"sub": sub}, headers={"DPoP": proof})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def mcp_call(
    client: TestClient,
    token: str,
    key,
    method: str = "tools/list",
    params: dict | None = None,
    req_id: int = 1,
):
    """Call POST /mcp with a fresh DPoP proof bound to ``token``."""
    proof = generate_proof(
        private_key=key, htm="POST", htu=f"{BASE}/mcp", access_token=token
    )
    body: dict = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        body["params"] = params
    return client.post(
        "/mcp",
        json=body,
        headers={"Authorization": f"DPoP {token}", "DPoP": proof},
    )
