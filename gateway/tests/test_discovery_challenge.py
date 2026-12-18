"""Discovery alignment: RFC 9728 PRM + RFC 9449 §7.1 401 challenge.

The experimental MCP DPoP profile (ext-auth #38) requires resource
servers to advertise DPoP in protected-resource metadata and to
answer authentication failures with a ``WWW-Authenticate: DPoP``
challenge. These tests pin both surfaces, and that the advertised
algorithm list agrees across PRM, AS metadata, and the challenge.
"""

from conftest import BASE
from conftest import mint_token as mint_via_api

from pydpop import generate_key, generate_proof

PRM_URL = f"{BASE}/.well-known/oauth-protected-resource"
ALGS = ["ES256", "ML-DSA-44-ES256", "ML-DSA-65-ES256"]


def _assert_challenge(resp, error: str) -> None:
    challenge = resp.headers.get("www-authenticate", "")
    assert challenge.startswith("DPoP "), challenge
    assert f'error="{error}"' in challenge
    assert f'algs="{" ".join(ALGS)}"' in challenge
    assert f'resource_metadata="{PRM_URL}"' in challenge
    assert resp.json()["error"] == error


def test_prm_advertises_dpop_bound_resource(make_gateway):
    gw = make_gateway()
    resp = gw["client"].get("/.well-known/oauth-protected-resource")
    assert resp.status_code == 200
    prm = resp.json()
    # Default resource is the gateway's own /mcp URL — never the
    # internal upstream address.
    assert prm["resource"] == f"{BASE}/mcp"
    assert prm["authorization_servers"] == ["https://gateway.local"]
    assert prm["dpop_bound_access_tokens_required"] is True
    assert prm["dpop_signing_alg_values_supported"] == ALGS
    # PRM and AS metadata advertise the identical algorithm list.
    as_meta = gw["client"].get("/.well-known/oauth-authorization-server").json()
    assert (
        prm["dpop_signing_alg_values_supported"]
        == as_meta["dpop_signing_alg_values_supported"]
    )


def test_prm_uses_configured_resource(make_gateway):
    gw = make_gateway(resource="https://mcp.example.local")
    prm = gw["client"].get("/.well-known/oauth-protected-resource").json()
    assert prm["resource"] == "https://mcp.example.local"


def test_bearer_downgrade_rejected_with_challenge(make_gateway):
    gw = make_gateway()
    client = gw["client"]
    key = generate_key(alg="ES256")
    token = mint_via_api(client, key)
    proof = generate_proof(
        private_key=key, htm="POST", htu=f"{BASE}/mcp", access_token=token
    )
    resp = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        headers={"Authorization": f"Bearer {token}", "DPoP": proof},
    )
    assert resp.status_code == 401
    assert resp.json()["reason"] == "unsupported_scheme"
    _assert_challenge(resp, "invalid_token")
    assert len(gw["seen"]) == 0


def test_missing_token_and_proof_challenges(make_gateway):
    gw = make_gateway()
    client = gw["client"]
    key = generate_key(alg="ES256")
    token = mint_via_api(client, key)
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}

    no_token = client.post("/mcp", json=body)
    assert no_token.status_code == 401
    assert no_token.json()["reason"] == "missing_token"
    _assert_challenge(no_token, "invalid_token")

    no_proof = client.post(
        "/mcp", json=body, headers={"Authorization": f"DPoP {token}"}
    )
    assert no_proof.status_code == 401
    assert no_proof.json()["reason"] == "missing_proof"
    _assert_challenge(no_proof, "invalid_dpop_proof")


def test_bad_token_and_bad_proof_challenges(make_gateway):
    gw = make_gateway()
    client = gw["client"]
    key = generate_key(alg="ES256")
    token = mint_via_api(client, key)
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}

    bad_token_proof = generate_proof(
        private_key=key,
        htm="POST",
        htu=f"{BASE}/mcp",
        access_token="bogus.token.here",
    )
    bad_token = client.post(
        "/mcp",
        json=body,
        headers={
            "Authorization": "DPoP bogus.token.here",
            "DPoP": bad_token_proof,
        },
    )
    assert bad_token.status_code == 401
    _assert_challenge(bad_token, "invalid_token")

    wrong_htu_proof = generate_proof(
        private_key=key,
        htm="POST",
        htu=f"{BASE}/other",
        access_token=token,
    )
    bad_proof = client.post(
        "/mcp",
        json=body,
        headers={"Authorization": f"DPoP {token}", "DPoP": wrong_htu_proof},
    )
    assert bad_proof.status_code == 401
    assert bad_proof.json()["reason"] == "htu_mismatch"
    _assert_challenge(bad_proof, "invalid_dpop_proof")
    assert len(gw["seen"]) == 0


def test_as_metadata_canonical_regardless_of_host(make_gateway):
    """AS metadata endpoints follow the configured issuer, not Host.

    The gateway may be reachable under alias hostnames; deriving
    endpoints from the request Host while issuer stays configured
    yields a hybrid document strict RFC 8414 clients reject. The
    document must be identical on every hostname.
    """
    gw = make_gateway()
    issuer = gw["config"].issuer
    canonical = gw["client"].get("/.well-known/oauth-authorization-server")
    assert canonical.status_code == 200
    alias = gw["client"].get(
        "/.well-known/oauth-authorization-server",
        headers={"Host": "alias.example.local"},
    )
    assert alias.status_code == 200
    assert alias.json() == canonical.json()
    meta = alias.json()
    assert meta["issuer"] == issuer
    assert meta["authorization_endpoint"] == f"{issuer}/authorize"
    assert meta["token_endpoint"] == f"{issuer}/token"
