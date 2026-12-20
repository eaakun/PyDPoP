"""DPoP-bound access tokens: minimal JWS issue / verify in the gateway's algs.

The access token is a plain JWT (``typ: JWT``) signed with the issuer key
in the gateway's configured algorithm — hybrid by default. It carries
``cnf.jkt`` (RFC 8705-style confirmation): the thumbprint of the client's
DPoP proof key. The gateway binds token to proof key by comparing that
thumbprint with the verified proof's ``jwk_thumbprint``.

Wire format: standard JWS compact serialization. ES256 signatures are
raw ``R || S`` (JWS); composite signatures are the draft-ietf-jose-pq-
composite-sigs -05 concatenated component signatures, exactly as pydpop
DPoP proofs use them. No new crypto is invented here — signing goes
through pydpop's composite primitives and ``cryptography``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from pydpop import COMPOSITE_ALGS
from pydpop.composite import composite_sign, composite_verify
from pydpop.jwk import (
    CompositeKey,
    composite_key_from_jwk,
    generate_key,
    private_jwk,
    private_key_from_jwk,
    public_jwk,
    public_key_from_jwk,
)

from .registry import SUPPORTED_ALGS


class TokenError(Exception):
    """Access-token failure, carrying a machine-readable ``reason``."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(detail or reason)
        self.reason = reason


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    if not isinstance(data, str):
        raise TokenError("malformed_token", "base64url part is not a string")
    try:
        return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
    except Exception as exc:
        raise TokenError("malformed_token", f"bad base64url: {exc}") from exc


def _b64u_json(obj: dict) -> str:
    raw = json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return _b64u_encode(raw)


def sign_jwt(key, alg: str, claims: dict) -> str:
    """Sign a JWT with ``key`` (EC key for ES256, CompositeKey for hybrids)."""
    header = {"typ": "JWT", "alg": alg}
    signing_input = f"{_b64u_json(header)}.{_b64u_json(claims)}".encode("ascii")
    if alg in COMPOSITE_ALGS:
        if not isinstance(key, CompositeKey) or key.variant != alg:
            raise TokenError("wrong_key", "composite key does not match alg")
        raw_sig = composite_sign(alg, key.ml_seed, key.ec_key, signing_input)
    elif alg == "ES256":
        der_sig = key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der_sig)
        raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    else:
        raise TokenError("unknown_alg", f"unsupported alg: {alg!r}")
    return f"{signing_input.decode('ascii')}.{_b64u_encode(raw_sig)}"


def verify_jwt_signature(token: str, public_jwk: dict) -> dict:
    """Verify a JWT's signature against one public JWK; return the claims.

    Raises :class:`TokenError`. Expiry / issuer / cnf checks are the
    caller's job (see :func:`verify_access_token`).
    """
    try:
        head_b64, payload_b64, sig_b64 = token.split(".")
        header = json.loads(_b64u_decode(head_b64))
        claims = json.loads(_b64u_decode(payload_b64))
        signature = _b64u_decode(sig_b64)
    except TokenError:
        raise
    except Exception as exc:
        raise TokenError("malformed_token", f"malformed JWT: {exc}") from exc
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise TokenError("malformed_token", "header/claims must be JSON objects")
    alg = header.get("alg")
    if alg not in SUPPORTED_ALGS:
        raise TokenError("unknown_alg", f"unsupported alg: {alg!r}")
    signing_input = f"{head_b64}.{payload_b64}".encode("ascii")
    try:
        if alg in COMPOSITE_ALGS:
            variant, pub_raw = composite_key_from_jwk(public_jwk)
            if variant != alg:
                raise TokenError("wrong_key", "issuer key alg does not match token alg")
            composite_verify(variant, pub_raw, signing_input, signature)
        else:
            pub = public_key_from_jwk(public_jwk)
            if len(signature) != 64:
                raise TokenError("bad_signature", "bad signature length")
            r = int.from_bytes(signature[:32], "big")
            s = int.from_bytes(signature[32:], "big")
            pub.verify(
                encode_dss_signature(r, s), signing_input, ec.ECDSA(hashes.SHA256())
            )
    except TokenError:
        raise
    except (InvalidSignature, ValueError) as exc:
        raise TokenError("bad_signature", f"bad signature: {exc}") from exc
    return claims


class IssuerKeys:
    """One issuer keypair per algorithm, persisted as private JWKs (0600)."""

    def __init__(self, keys: dict[str, object]) -> None:
        self._keys = dict(keys)

    @classmethod
    def generate(cls, algs: tuple[str, ...] = SUPPORTED_ALGS) -> IssuerKeys:
        return cls({alg: generate_key(alg) for alg in algs})

    @classmethod
    def load(cls, path: str) -> IssuerKeys:
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        if not isinstance(raw, dict) or not raw:
            raise TokenError("bad_issuer_keys", f"no keys in {path}")
        keys = {}
        for alg, jwk in raw.items():
            if alg not in SUPPORTED_ALGS:
                raise TokenError(
                    "bad_issuer_keys", f"unknown alg in keys file: {alg!r}"
                )
            keys[alg] = private_key_from_jwk(jwk)
        return cls(keys)

    def save(self, path: str) -> None:
        """Write private JWKs with 0600 permissions (never in repo / logs)."""
        payload = json.dumps(
            {alg: private_jwk(key) for alg, key in self._keys.items()},
            indent=2,
            sort_keys=True,
        )
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, payload.encode("utf-8"))
        finally:
            os.close(fd)
        os.chmod(path, 0o600)

    def public_jwks(self) -> dict[str, dict]:
        return {alg: public_jwk(key) for alg, key in self._keys.items()}

    def algs(self) -> list[str]:
        return sorted(self._keys)

    def has(self, alg: str) -> bool:
        return alg in self._keys

    def key(self, alg: str):
        return self._keys[alg]


def mint_token(
    issuer_keys: IssuerKeys,
    alg: str,
    *,
    sub: str,
    cnf_jkt: str,
    issuer: str,
    ttl_seconds: int = 3600,
    now: int | None = None,
    aud: tuple[str, ...] | None = None,
) -> str:
    """Mint a DPoP-bound access token signed with the issuer key for ``alg``.

    ``aud`` is the RFC 8707 resource the token is bound to (M2 code
    flow); ``None`` mints a v0.1-style token with no audience.
    """
    if not issuer_keys.has(alg):
        raise TokenError("wrong_key", f"no issuer key for alg {alg!r}")
    if not sub or not isinstance(sub, str):
        raise TokenError("bad_sub", "sub must be a non-empty string")
    now = now if now is not None else int(time.time())
    claims = {
        "iss": issuer,
        "sub": sub,
        "jti": secrets.token_urlsafe(32),
        "iat": now,
        "exp": now + ttl_seconds,
        "cnf": {"jkt": cnf_jkt},
    }
    if aud:
        claims["aud"] = list(aud)
    return sign_jwt(issuer_keys.key(alg), alg, claims)


def verify_access_token(
    token: str,
    issuer_keys: IssuerKeys,
    *,
    issuer: str | tuple[str, ...] | None = None,
    now: int | None = None,
    clock_skew: int = 60,
    expected_aud: str | None = None,
) -> dict:
    """Verify an access token; return its claims or raise :class:`TokenError`.

    ``expected_aud`` (M2, RFC 8707): when the token carries an ``aud``
    claim, it must contain this resource; tokens without ``aud`` (the
    v0.1 dev flow) are accepted unchanged for backward compatibility.

    ``issuer`` may be a tuple of accepted ``iss`` values (same signing
    keys) for an issuer-domain migration window: the resource server
    accepts tokens minted under the old and the new issuer until the
    old ones expire, then the old value is dropped from config.
    """
    now = now if now is not None else int(time.time())
    # Dispatch on the header alg before any crypto (no secret involved).
    try:
        head_b64 = token.split(".")[0]
        header = json.loads(_b64u_decode(head_b64))
    except TokenError:
        raise
    except Exception as exc:
        raise TokenError("malformed_token", f"malformed JWT: {exc}") from exc
    alg = header.get("alg") if isinstance(header, dict) else None
    if alg not in SUPPORTED_ALGS or not issuer_keys.has(alg):
        raise TokenError("unknown_alg", f"no issuer key for alg: {alg!r}")
    claims = verify_jwt_signature(token, issuer_keys.public_jwks()[alg])
    if issuer is not None:
        accepted = (issuer,) if isinstance(issuer, str) else tuple(issuer)
        if claims.get("iss") not in accepted:
            raise TokenError("wrong_issuer", "issuer mismatch")
    exp = claims.get("exp")
    if not isinstance(exp, int) or exp + clock_skew < now:
        raise TokenError("expired_token", "token expired")
    iat = claims.get("iat")
    if isinstance(iat, int) and iat > now + clock_skew:
        raise TokenError("expired_token", "token issued in the future")
    cnf = claims.get("cnf")
    if not isinstance(cnf, dict) or not isinstance(cnf.get("jkt"), str):
        raise TokenError("missing_cnf", "token has no cnf.jkt binding")
    if not isinstance(claims.get("sub"), str) or not claims.get("sub"):
        raise TokenError("bad_sub", "token has no sub")
    if expected_aud is not None and "aud" in claims:
        aud = claims["aud"]
        audiences = aud if isinstance(aud, list) else [aud]
        if expected_aud not in audiences:
            raise TokenError("audience_mismatch", "token aud does not match resource")
    return claims


def token_thumbprint(token: str) -> str:
    """SHA-256 of the token string (for audit logs — never log the token)."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]


def constant_time_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("ascii"), b.encode("ascii"))
