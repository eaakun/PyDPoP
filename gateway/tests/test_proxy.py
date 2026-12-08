"""End-to-end proxy tests: mint, call, replay, binding, alg switch.

The headline demo from the plan (Phase 0 exit): a token stolen and
replayed from a second "device" is rejected, while the legitimate
holder's hybrid-bound calls go through.
"""

import base64
import json

import pytest
from conftest import BASE, mcp_call
from conftest import mint_token as mint_via_api
from pydpop_gateway.audit import AuditLog
from pydpop_gateway.tokens import mint_token

from pydpop import generate_key, generate_proof


def _token_header_alg(token: str) -> str:
    head = token.split(".")[0]
    head += "=" * (-len(head) % 4)
    return json.loads(base64.urlsafe_b64decode(head))["alg"]


def _proof_jti(proof: str) -> tuple[str, int]:
    payload = proof.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    claims = json.loads(base64.urlsafe_b64decode(payload))
    return claims["jti"], claims["iat"]


@pytest.mark.parametrize("alg", ["ES256", "ML-DSA-44-ES256", "ML-DSA-65-ES256"])
def test_mint_and_call_happy_path(make_gateway, alg):
    gw = make_gateway()
    client = gw["client"]
    key = generate_key(alg=alg)
    token = mint_via_api(client, key)
    assert _token_header_alg(token) == "ML-DSA-44-ES256"  # gateway default
    resp = mcp_call(client, token, key, method="tools/list")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["result"]["tools"][0]["name"] == "echo"
    assert len(gw["seen"]) == 1  # exactly one forwarded call
    assert gw["seen"][0]["method"] == "tools/list"


def test_tools_call_forwards_params(make_gateway):
    gw = make_gateway()
    client = gw["client"]
    key = generate_key(alg="ML-DSA-44-ES256")
    token = mint_via_api(client, key)
    resp = mcp_call(
        client, token, key, method="tools/call", params={"name": "echo", "arguments": {}}
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["result"]["content"][0]["text"] == "echo:echo"


def test_stolen_token_replay_rejected(make_gateway):
    """The Phase 0 exit demo: the same (token, proof) pair, replayed
    from a second 'device', is rejected — the jti is spent."""
    gw = make_gateway()
    client = gw["client"]
    key = generate_key(alg="ML-DSA-44-ES256")
    token = mint_via_api(client, key)
    proof = generate_proof(
        private_key=key, htm="POST", htu=f"{BASE}/mcp", access_token=token
    )
    headers = {"Authorization": f"DPoP {token}", "DPoP": proof}
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    first = client.post("/mcp", json=body, headers=headers)
    assert first.status_code == 200, first.text
    second = client.post("/mcp", json=body, headers=headers)
    assert second.status_code == 401
    assert second.json()["reason"] == "replay_detected"
    assert 'error="invalid_dpop_proof"' in second.headers["www-authenticate"]
    assert len(gw["seen"]) == 1  # the replay never reached the upstream


def test_token_bound_to_other_key_rejected_and_jti_not_burned(make_gateway):
    """A token presented with a proof from a *different* key fails the
    cnf binding — and the failed attempt must not consume the proof jti."""
    gw = make_gateway()
    client = gw["client"]
    key_a = generate_key(alg="ML-DSA-44-ES256")
    key_b = generate_key(alg="ES256")
    token_a = mint_via_api(client, key_a)
    # Proof from B, bound (via ath) to token A: ath passes, cnf fails.
    proof_b = generate_proof(
        private_key=key_b, htm="POST", htu=f"{BASE}/mcp", access_token=token_a
    )
    resp = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        headers={"Authorization": f"DPoP {token_a}", "DPoP": proof_b},
    )
    assert resp.status_code == 401
    assert resp.json()["reason"] == "cnf_mismatch"
    assert 'error="invalid_token"' in resp.headers["www-authenticate"]
    # The failed proof's jti was NOT consumed (commit point is last).
    jti, iat = _proof_jti(proof_b)
    replay = gw["app"].state.gateway.replay
    assert replay.check_and_record(jti, iat) is True


def test_expired_token_rejected(make_gateway):
    gw = make_gateway()
    client = gw["client"]
    state = gw["app"].state.gateway
    key = generate_key(alg="ES256")
    token = mint_via_api(client, key)
    # Forge an already-expired token bound to the same key via the
    # library-level minter (same issuer keys, negative ttl).
    import time

    expired = mint_token(
        state.issuer_keys,
        "ES256",
        sub="alice",
        cnf_jkt="whatever",
        issuer=state.config.issuer,
        ttl_seconds=3600,
        now=int(time.time()) - 7200,
    )
    resp = mcp_call(client, expired, key)
    assert resp.status_code == 401
    assert resp.json()["reason"] == "expired_token"
    # The legitimate token still works (the expired one did not poison it).
    assert mcp_call(client, token, key).status_code == 200


def test_wrong_resource_htu_rejected(make_gateway):
    gw = make_gateway()
    client = gw["client"]
    key = generate_key(alg="ES256")
    token = mint_via_api(client, key)
    proof = generate_proof(
        private_key=key,
        htm="POST",
        htu=f"{BASE}/other",
        access_token=token,
    )
    resp = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        headers={"Authorization": f"DPoP {token}", "DPoP": proof},
    )
    # Resource-server proof failures are 401 + DPoP challenge
    # (RFC 9449 §7.1), not the AS-side 400.
    assert resp.status_code == 401
    assert resp.json()["reason"] == "htu_mismatch"
    assert 'error="invalid_dpop_proof"' in resp.headers["www-authenticate"]


def test_missing_headers(make_gateway):
    gw = make_gateway()
    client = gw["client"]
    key = generate_key(alg="ES256")
    token = mint_via_api(client, key)
    assert client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).status_code == 401
    proof = generate_proof(
        private_key=key, htm="POST", htu=f"{BASE}/mcp", access_token=token
    )
    no_token = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        headers={"DPoP": proof},
    )
    assert no_token.status_code == 401
    no_proof = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        headers={"Authorization": f"DPoP {token}"},
    )
    assert no_proof.status_code == 401


def test_config_only_alg_switch(make_gateway):
    """North-star metric in miniature: two configs, same code, both work;
    issued tokens carry the configured default alg."""
    gw_classic = make_gateway(default_alg="ES256", allowed_algs=("ES256",))
    gw_hybrid = make_gateway()  # default ML-DSA-44-ES256
    for gw, expected in ((gw_classic, "ES256"), (gw_hybrid, "ML-DSA-44-ES256")):
        key = generate_key(alg="ES256")
        token = mint_via_api(gw["client"], key)
        assert _token_header_alg(token) == expected
        assert mcp_call(gw["client"], token, key).status_code == 200


def test_require_pqc_mode(make_gateway):
    gw = make_gateway(require_pqc=True)
    client = gw["client"]
    classic_key = generate_key(alg="ES256")
    proof = generate_proof(
        private_key=classic_key, htm="POST", htu=f"{BASE}/token"
    )
    resp = client.post("/token", json={"sub": "alice"}, headers={"DPoP": proof})
    assert resp.status_code == 400
    assert resp.json()["reason"] == "unsupported_alg"
    hybrid_key = generate_key(alg="ML-DSA-44-ES256")
    token = mint_via_api(client, hybrid_key)
    assert mcp_call(client, token, hybrid_key).status_code == 200


def test_metadata_advertises_algs(make_gateway):
    gw = make_gateway()
    resp = gw["client"].get("/.well-known/oauth-authorization-server")
    assert resp.status_code == 200
    body = resp.json()
    assert body["dpop_signing_alg_values_supported"] == [
        "ES256",
        "ML-DSA-44-ES256",
        "ML-DSA-65-ES256",
    ]
    assert body["token_endpoint"].endswith("/token")


def test_audit_chain_after_calls(make_gateway):
    gw = make_gateway()
    client = gw["client"]
    key = generate_key(alg="ML-DSA-44-ES256")
    token = mint_via_api(client, key)
    assert mcp_call(client, token, key).status_code == 200
    assert mcp_call(client, "bogus.token.here", key).status_code == 401
    log = AuditLog(gw["config"].audit_log)
    ok, bad = log.verify_chain()
    assert ok is True and bad is None
    assert len(log) >= 3  # issued + allowed + denied
