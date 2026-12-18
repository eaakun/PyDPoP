"""M2 tests: OAuth 2.1 code flow + PKCE-S256, RFC 8707 resource binding,
and server-issued DPoP-Nonce.

The full M2 exit: a test client runs the code flow against the gateway
(authorize → exchange → /mcp) and the nonce-mismatch path is exercised
end to end.
"""

import base64
import json
from urllib.parse import parse_qs, urlparse

from conftest import BASE, mcp_call
from pydpop_gateway.oauth import OAuthClient, pkce_challenge_s256

from pydpop import generate_key, generate_proof

CLIENT_ID = "dev-client"
REDIRECT_URI = "http://127.0.0.1:8473/callback"
UPSTREAM = "http://127.0.0.1:8472/mcp"  # conftest's upstream_url
VERIFIER = "m2-test-verifier-0123456789abcdef"
CHALLENGE = pkce_challenge_s256(VERIFIER)


def _client_cfg():
    return (OAuthClient(CLIENT_ID, (REDIRECT_URI,)),)


def _token_claims(token: str) -> dict:
    payload = token.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    return json.loads(base64.urlsafe_b64decode(payload))


def _authorize(
    client,
    key,
    *,
    resource=None,
    challenge=CHALLENGE,
    method="S256",
    sub="alice",
    client_id=CLIENT_ID,
    redirect_uri=REDIRECT_URI,
):
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": challenge,
        "code_challenge_method": method,
        "sub": sub,
        "state": "xyz",
    }
    if resource is not None:
        params["resource"] = resource
    if challenge is None:
        params.pop("code_challenge")
    if method is None:
        params.pop("code_challenge_method")
    proof = generate_proof(private_key=key, htm="POST", htu=f"{BASE}/authorize")
    return client.get(
        "/authorize",
        params=params,
        headers={"DPoP": proof},
        follow_redirects=False,
    )


def _code_from(resp) -> str:
    assert resp.status_code == 302, resp.text
    loc = urlparse(resp.headers["location"])
    assert loc.netloc == "127.0.0.1:8473"
    query = parse_qs(loc.query)
    assert query["state"] == ["xyz"]
    return query["code"][0]


def _exchange(
    client,
    key,
    code,
    *,
    verifier=VERIFIER,
    resource=None,
    client_id=CLIENT_ID,
    redirect_uri=REDIRECT_URI,
):
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": verifier,
        "client_id": client_id,
    }
    if resource is not None:
        data["resource"] = resource
    proof = generate_proof(private_key=key, htm="POST", htu=f"{BASE}/token")
    return client.post("/token", data=data, headers={"DPoP": proof})


def _full_code_flow(gw, key, *, resource=UPSTREAM):
    """Authorize + exchange; return the access token."""
    resp = _authorize(gw["client"], key, resource=resource)
    code = _code_from(resp)
    token_resp = _exchange(gw["client"], key, code, resource=resource)
    assert token_resp.status_code == 200, token_resp.text
    return token_resp.json()["access_token"]


def test_metadata_advertises_authorize_and_s256(make_gateway):
    gw = make_gateway()
    resp = gw["client"].get("/.well-known/oauth-authorization-server")
    assert resp.status_code == 200
    meta = resp.json()
    assert meta["authorization_endpoint"] == f"{gw['config'].issuer}/authorize"
    assert meta["code_challenge_methods_supported"] == ["S256"]
    assert meta["grant_types_supported"] == ["authorization_code"]
    assert meta["response_types_supported"] == ["code"]


def test_code_flow_happy_path_with_resource(make_gateway):
    gw = make_gateway(clients=_client_cfg())
    key = generate_key(alg="ES256")
    token = _full_code_flow(gw, key, resource=UPSTREAM)
    claims = _token_claims(token)
    assert claims["aud"] == [UPSTREAM]
    assert claims["sub"] == "alice"
    assert claims["cnf"]["jkt"]
    resp = mcp_call(gw["client"], token, key, method="tools/list")
    assert resp.status_code == 200, resp.text
    assert len(gw["seen"]) == 1


def test_code_flow_without_resource_mints_audless_token(make_gateway):
    gw = make_gateway(clients=_client_cfg())
    key = generate_key(alg="ML-DSA-44-ES256")
    resp = _authorize(gw["client"], key)
    code = _code_from(resp)
    token_resp = _exchange(gw["client"], key, code)
    assert token_resp.status_code == 200, token_resp.text
    assert "aud" not in _token_claims(token_resp.json()["access_token"])
    # v0.1 compatibility: an aud-less token still passes /mcp.
    resp = mcp_call(gw["client"], token_resp.json()["access_token"], key)
    assert resp.status_code == 200, resp.text


def test_pkce_wrong_verifier_burns_code(make_gateway):
    gw = make_gateway(clients=_client_cfg())
    key = generate_key(alg="ES256")
    code = _code_from(_authorize(gw["client"], key, resource=UPSTREAM))
    bad = _exchange(
        gw["client"], key, code, verifier="wrong-verifier", resource=UPSTREAM
    )
    assert bad.status_code == 400
    assert bad.json()["error"] == "invalid_grant"
    assert bad.json()["reason"] == "invalid_pkce"
    # The failed exchange consumed the code: the right verifier no
    # longer works either.
    retry = _exchange(gw["client"], key, code, resource=UPSTREAM)
    assert retry.status_code == 400
    assert retry.json()["reason"] == "invalid_code"


def test_code_reuse_rejected(make_gateway):
    gw = make_gateway(clients=_client_cfg())
    key = generate_key(alg="ES256")
    code = _code_from(_authorize(gw["client"], key, resource=UPSTREAM))
    first = _exchange(gw["client"], key, code, resource=UPSTREAM)
    assert first.status_code == 200, first.text
    second = _exchange(gw["client"], key, code, resource=UPSTREAM)
    assert second.status_code == 400
    assert second.json()["error"] == "invalid_grant"


def test_authorize_requires_pkce_s256(make_gateway):
    gw = make_gateway(clients=_client_cfg())
    key = generate_key(alg="ES256")
    # No challenge at all: redirect back with error, no code issued.
    resp = _authorize(gw["client"], key, resource=UPSTREAM, challenge=None, method=None)
    assert resp.status_code == 302
    assert parse_qs(urlparse(resp.headers["location"]).query)["error"] == [
        "invalid_request"
    ]
    # Plain method: same (OAuth 2.1 has no plain PKCE).
    resp = _authorize(gw["client"], key, resource=UPSTREAM, method="plain")
    assert resp.status_code == 302
    assert parse_qs(urlparse(resp.headers["location"]).query)["error"] == [
        "invalid_request"
    ]


def test_authorize_unknown_client_and_bad_redirect(make_gateway):
    gw = make_gateway(clients=_client_cfg())
    key = generate_key(alg="ES256")
    resp = _authorize(gw["client"], key, resource=UPSTREAM, client_id="no-such-client")
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_client"
    # A bad redirect URI is never followed.
    resp = _authorize(
        gw["client"], key, resource=UPSTREAM, redirect_uri="https://evil.example/cb"
    )
    assert resp.status_code == 400
    assert resp.json()["reason"] == "invalid_redirect_uri"
    assert "location" not in resp.headers


def test_exchange_wrong_resource_rejected(make_gateway):
    gw = make_gateway(clients=_client_cfg())
    key = generate_key(alg="ES256")
    code = _code_from(_authorize(gw["client"], key, resource=UPSTREAM))
    resp = _exchange(gw["client"], key, code, resource="https://other.example/resource")
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_grant"
    assert resp.json()["reason"] == "invalid_resource"


def test_exchange_wrong_key_cnf_rejected_and_code_burned(make_gateway):
    gw = make_gateway(clients=_client_cfg())
    key = generate_key(alg="ES256")
    other_key = generate_key(alg="ES256")
    code = _code_from(_authorize(gw["client"], key, resource=UPSTREAM))
    resp = _exchange(gw["client"], other_key, code, resource=UPSTREAM)
    assert resp.status_code == 401
    assert resp.json()["reason"] == "cnf_mismatch"
    # The code was consumed by the failed exchange.
    retry = _exchange(gw["client"], key, code, resource=UPSTREAM)
    assert retry.status_code == 400
    assert retry.json()["reason"] == "invalid_code"


def test_token_for_other_resource_rejected_at_mcp(make_gateway):
    """RFC 8707: a token bound to another resource is not for this RS."""
    gw = make_gateway(clients=_client_cfg())
    key = generate_key(alg="ES256")
    token = _full_code_flow(gw, key, resource="https://other.example/api")
    assert _token_claims(token)["aud"] == ["https://other.example/api"]
    resp = mcp_call(gw["client"], token, key, method="tools/list")
    assert resp.status_code == 401
    assert resp.json()["reason"] == "audience_mismatch"
    assert len(gw["seen"]) == 0


def test_nonce_mismatch_then_retry_with_issued_nonce(make_gateway):
    """M2 nonce loop: bogus nonce → 401 + stored DPoP-Nonce → retry OK."""
    from conftest import mint_token as mint_via_api

    gw = make_gateway()
    client = gw["client"]
    key = generate_key(alg="ML-DSA-44-ES256")
    token = mint_via_api(client, key)
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    headers = {"Authorization": f"DPoP {token}"}

    def call_with_nonce(nonce):
        proof = generate_proof(
            private_key=key,
            htm="POST",
            htu=f"{BASE}/mcp",
            access_token=token,
            nonce=nonce,
        )
        return client.post("/mcp", json=body, headers={**headers, "DPoP": proof})

    first = call_with_nonce("not-a-nonce-this-gateway-issued")
    assert first.status_code == 401
    assert first.json()["reason"] == "nonce_mismatch"
    issued = first.headers.get("dpop-nonce")
    assert issued, "401 must carry a fresh DPoP-Nonce"
    # The nonce 401 also carries the resource-server DPoP challenge.
    assert 'error="invalid_dpop_proof"' in first.headers["www-authenticate"]
    assert "resource_metadata=" in first.headers["www-authenticate"]
    second = call_with_nonce(issued)
    assert second.status_code == 200, second.text
    assert len(gw["seen"]) == 1


def test_bad_nonce_does_not_burn_jti(make_gateway):
    """The failed (bad-nonce) proof's jti stays usable afterwards."""
    from conftest import mint_token as mint_via_api

    gw = make_gateway()
    client = gw["client"]
    key = generate_key(alg="ES256")
    token = mint_via_api(client, key)
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    proof = generate_proof(
        private_key=key,
        htm="POST",
        htu=f"{BASE}/mcp",
        access_token=token,
        nonce="bogus-nonce",
    )
    headers = {"Authorization": f"DPoP {token}", "DPoP": proof}
    assert client.post("/mcp", json=body, headers=headers).status_code == 401
    # Same proof, minus the bogus nonce, verifies — its jti was never spent.
    proof2 = generate_proof(
        private_key=key,
        htm="POST",
        htu=f"{BASE}/mcp",
        access_token=token,
    )
    # Rebuild with the SAME jti/iat as the failed proof: generate_proof
    # takes explicit jti/iat, so reuse the failed proof's claims.
    payload = proof.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    claims = json.loads(base64.urlsafe_b64decode(payload))
    proof3 = generate_proof(
        private_key=key,
        htm="POST",
        htu=f"{BASE}/mcp",
        access_token=token,
        jti=claims["jti"],
        iat=claims["iat"],
    )
    assert proof2  # the fresh proof is a control; proof3 is the real check
    resp = client.post(
        "/mcp", json=body, headers={"Authorization": f"DPoP {token}", "DPoP": proof3}
    )
    assert resp.status_code == 200, resp.text
