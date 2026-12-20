"""Access tokens: issue / verify round-trips, tamper and expiry cases."""

import base64
import json
import os
import time

import pytest
from pydpop_gateway.tokens import (
    IssuerKeys,
    TokenError,
    mint_token,
    verify_access_token,
)


def _header_alg(token: str) -> str:
    head = token.split(".")[0]
    head += "=" * (-len(head) % 4)
    return json.loads(base64.urlsafe_b64decode(head))["alg"]


@pytest.mark.parametrize("alg", ["ES256", "ML-DSA-44-ES256", "ML-DSA-65-ES256"])
def test_mint_verify_round_trip(alg):
    keys = IssuerKeys.generate((alg,))
    token = mint_token(
        keys, alg, sub="alice", cnf_jkt="abc123", issuer="https://gateway.local"
    )
    assert _header_alg(token) == alg
    claims = verify_access_token(
        token, keys, issuer="https://gateway.local"
    )
    assert claims["sub"] == "alice"
    assert claims["cnf"]["jkt"] == "abc123"
    assert claims["iss"] == "https://gateway.local"


def test_tampered_payload_rejected():
    keys = IssuerKeys.generate(("ES256",))
    token = mint_token(
        keys, "ES256", sub="alice", cnf_jkt="abc", issuer="https://gateway.local"
    )
    head, payload, sig = token.split(".")
    payload += "=" * (-len(payload) % 4)
    claims = json.loads(base64.urlsafe_b64decode(payload))
    claims["sub"] = "mallory"
    raw = json.dumps(claims, separators=(",", ":"), sort_keys=True).encode()
    forged = head + "." + base64.urlsafe_b64encode(raw).rstrip(b"=").decode() + "." + sig
    with pytest.raises(TokenError) as exc:
        verify_access_token(forged, keys, issuer="https://gateway.local")
    assert exc.value.reason == "bad_signature"


def test_expired_token_rejected():
    keys = IssuerKeys.generate(("ES256",))
    token = mint_token(
        keys,
        "ES256",
        sub="alice",
        cnf_jkt="abc",
        issuer="https://gateway.local",
        ttl_seconds=3600,
        now=int(time.time()) - 7200,
    )
    with pytest.raises(TokenError) as exc:
        verify_access_token(token, keys, issuer="https://gateway.local")
    assert exc.value.reason == "expired_token"


def test_wrong_issuer_rejected():
    keys = IssuerKeys.generate(("ES256",))
    token = mint_token(
        keys, "ES256", sub="alice", cnf_jkt="abc", issuer="https://gateway.local"
    )
    with pytest.raises(TokenError) as exc:
        verify_access_token(token, keys, issuer="https://other.example")
    assert exc.value.reason == "wrong_issuer"


def test_dual_issuer_migration_window():
    # RS accepts old + new iss (same keys) during a domain migration;
    # anything outside the accepted set is still wrong_issuer.
    keys = IssuerKeys.generate(("ES256",))
    old = mint_token(
        keys, "ES256", sub="alice", cnf_jkt="abc", issuer="https://old.example"
    )
    new = mint_token(
        keys, "ES256", sub="alice", cnf_jkt="abc", issuer="https://new.example"
    )
    accepted = ("https://new.example", "https://old.example")
    assert verify_access_token(old, keys, issuer=accepted)["iss"] == "https://old.example"
    assert verify_access_token(new, keys, issuer=accepted)["iss"] == "https://new.example"
    # Window closed: old-issuer token rejected again.
    with pytest.raises(TokenError) as exc:
        verify_access_token(old, keys, issuer="https://new.example")
    assert exc.value.reason == "wrong_issuer"
    other = mint_token(
        keys, "ES256", sub="alice", cnf_jkt="abc", issuer="https://other.example"
    )
    with pytest.raises(TokenError) as exc:
        verify_access_token(other, keys, issuer=accepted)
    assert exc.value.reason == "wrong_issuer"


def test_unknown_alg_header_rejected():
    keys = IssuerKeys.generate(("ES256",))
    token = mint_token(
        keys, "ES256", sub="alice", cnf_jkt="abc", issuer="https://gateway.local"
    )
    head, payload, sig = token.split(".")
    head += "=" * (-len(head) % 4)
    header = json.loads(base64.urlsafe_b64decode(head))
    header["alg"] = "RS256"
    raw = json.dumps(header, separators=(",", ":"), sort_keys=True).encode()
    forged = base64.urlsafe_b64encode(raw).rstrip(b"=").decode() + "." + payload + "." + sig
    with pytest.raises(TokenError) as exc:
        verify_access_token(forged, keys, issuer="https://gateway.local")
    assert exc.value.reason == "unknown_alg"


def test_malformed_token_rejected():
    keys = IssuerKeys.generate(("ES256",))
    with pytest.raises(TokenError) as exc:
        verify_access_token("not-a-jwt", keys)
    assert exc.value.reason == "malformed_token"


def test_keys_save_load_round_trip_and_perms(tmp_path):
    keys = IssuerKeys.generate(("ES256", "ML-DSA-44-ES256"))
    path = str(tmp_path / "issuer-keys.json")
    keys.save(path)
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"
    loaded = IssuerKeys.load(path)
    assert loaded.algs() == ["ES256", "ML-DSA-44-ES256"]
    token = mint_token(
        loaded,
        "ML-DSA-44-ES256",
        sub="bob",
        cnf_jkt="xyz",
        issuer="https://gateway.local",
    )
    claims = verify_access_token(token, loaded, issuer="https://gateway.local")
    assert claims["sub"] == "bob"


def test_mint_with_missing_key_raises():
    keys = IssuerKeys.generate(("ES256",))
    with pytest.raises(TokenError) as exc:
        mint_token(
            keys,
            "ML-DSA-44-ES256",
            sub="alice",
            cnf_jkt="abc",
            issuer="https://gateway.local",
        )
    assert exc.value.reason == "wrong_key"
