"""Duplicate ``DPoP`` headers must be rejected, never silently merged.

Live-test defect (2026-12-08, AG-007): two ``DPoP`` headers on
``POST /mcp`` returned 200 — the mapping-style header lookup kept one
proof and ignored the other. RFC 9449 allows exactly one proof per
request; ambiguity about which proof was verified is a fail-open.
"""

from conftest import BASE
from conftest import mint_token as mint_via_api

from pydpop import generate_key, generate_proof


def test_duplicate_dpop_header_rejected_on_mcp(make_gateway):
    gw = make_gateway()
    client = gw["client"]
    key = generate_key(alg="ES256")
    token = mint_via_api(client, key)
    proof1 = generate_proof(
        private_key=key, htm="POST", htu=f"{BASE}/mcp", access_token=token
    )
    proof2 = generate_proof(
        private_key=key, htm="POST", htu=f"{BASE}/mcp", access_token=token
    )
    resp = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        headers=[
            ("Authorization", f"DPoP {token}"),
            ("DPoP", proof1),
            ("DPoP", proof2),
        ],
    )
    assert resp.status_code == 401
    assert resp.json() == {
        "error": "invalid_dpop_proof",
        "reason": "duplicate_proof",
    }
    assert resp.headers["www-authenticate"].startswith(
        'DPoP error="invalid_dpop_proof"'
    )
    assert len(gw["seen"]) == 0


def test_duplicate_dpop_header_rejected_on_token(make_gateway):
    gw = make_gateway()
    client = gw["client"]
    key = generate_key(alg="ES256")
    proof1 = generate_proof(private_key=key, htm="POST", htu=f"{BASE}/token")
    proof2 = generate_proof(private_key=key, htm="POST", htu=f"{BASE}/token")
    resp = client.post(
        "/token",
        json={"sub": "alice"},
        headers=[("DPoP", proof1), ("DPoP", proof2)],
    )
    assert resp.status_code == 401
    assert resp.json() == {
        "error": "invalid_dpop_proof",
        "reason": "duplicate_proof",
    }


def test_comma_folded_dpop_header_rejected(make_gateway):
    """A proxy folding duplicates into one comma-joined value is also
    rejected — a compact JWS never contains a comma."""
    gw = make_gateway()
    client = gw["client"]
    key = generate_key(alg="ES256")
    token = mint_via_api(client, key)
    proof1 = generate_proof(
        private_key=key, htm="POST", htu=f"{BASE}/mcp", access_token=token
    )
    proof2 = generate_proof(
        private_key=key, htm="POST", htu=f"{BASE}/mcp", access_token=token
    )
    resp = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        headers={
            "Authorization": f"DPoP {token}",
            "DPoP": f"{proof1}, {proof2}",
        },
    )
    assert resp.status_code == 401
    assert resp.json()["reason"] == "duplicate_proof"
    assert len(gw["seen"]) == 0
