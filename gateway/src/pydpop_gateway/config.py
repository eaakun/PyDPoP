"""Gateway configuration (TOML).

Changing ``default_alg`` in this file and restarting switches token
issuance (and, via ``allowed_algs``, proof verification) with zero code
changes — that config-only switch is the gateway's north-star metric.
"""

from __future__ import annotations

from dataclasses import dataclass

import tomllib

from .oauth import OAuthClient
from .registry import DEFAULT_ALG, SUPPORTED_ALGS, AlgRegistry

DEFAULT_PORT = 8471


@dataclass(frozen=True)
class GatewayConfig:
    host: str = "127.0.0.1"
    port: int = DEFAULT_PORT
    upstream_url: str = "http://127.0.0.1:8472/mcp"
    issuer: str = "https://gateway.local"
    # Extra ``iss`` values the resource server also accepts (same keys),
    # for an issuer-domain migration window. Empty = single issuer.
    accepted_issuers: tuple[str, ...] = ()
    issuer_keys_file: str = "issuer-keys.json"
    default_alg: str = DEFAULT_ALG
    allowed_algs: tuple[str, ...] = SUPPORTED_ALGS
    require_pqc: bool = False
    token_ttl_seconds: int = 3600
    replay_db: str = "replay.sqlite3"
    audit_log: str = "audit.jsonl"
    # RFC 8707 resource this gateway issues tokens for (M2). None means
    # the upstream URL — the gateway is its own resource server.
    resource: str | None = None
    # Registered OAuth clients for the M2 code flow (empty = no code flow).
    clients: tuple[OAuthClient, ...] = ()

    @property
    def rs_accepted_issuers(self) -> tuple[str, ...]:
        """Issuers the RS accepts: the configured one plus migration extras."""
        extras = tuple(i for i in self.accepted_issuers if i != self.issuer)
        return (self.issuer, *extras)

    @property
    def effective_resource(self) -> str:
        return self.resource or self.upstream_url

    def client(self, client_id: str) -> OAuthClient | None:
        for candidate in self.clients:
            if candidate.client_id == client_id:
                return candidate
        return None

    def registry(self) -> AlgRegistry:
        return AlgRegistry(
            default_alg=self.default_alg,
            allowed_algs=self.allowed_algs,
            require_pqc=self.require_pqc,
        )


def load_config(path: str) -> GatewayConfig:
    """Load and validate a TOML config file."""
    with open(path, "rb") as fh:
        raw = tomllib.load(fh)
    server = raw.get("server", {})
    upstream = raw.get("upstream", {})
    issuer = raw.get("issuer", {})
    storage = raw.get("storage", {})
    clients = tuple(
        OAuthClient(
            client_id=cid,
            redirect_uris=tuple(spec.get("redirect_uris", [])),
        )
        for cid, spec in raw.get("clients", {}).items()
        if isinstance(spec, dict)
    )

    allowed = tuple(issuer.get("allowed_algs", list(SUPPORTED_ALGS)))
    cfg = GatewayConfig(
        host=server.get("host", "127.0.0.1"),
        port=server.get("port", DEFAULT_PORT),
        upstream_url=upstream.get("url", "http://127.0.0.1:8472/mcp"),
        issuer=issuer.get("issuer", "https://gateway.local"),
        accepted_issuers=tuple(issuer.get("accepted_issuers", [])),
        issuer_keys_file=issuer.get("keys_file", "issuer-keys.json"),
        default_alg=issuer.get("default_alg", DEFAULT_ALG),
        allowed_algs=allowed,
        require_pqc=issuer.get("require_pqc", False),
        token_ttl_seconds=issuer.get("token_ttl_seconds", 3600),
        replay_db=storage.get("replay_db", "replay.sqlite3"),
        audit_log=storage.get("audit_log", "audit.jsonl"),
        resource=issuer.get("resource"),
        clients=clients,
    )
    _validate(cfg)
    return cfg


def _validate(cfg: GatewayConfig) -> None:
    if not 1 <= cfg.port <= 65535:
        raise ValueError(f"port out of range: {cfg.port}")
    if cfg.token_ttl_seconds <= 0:
        raise ValueError("token_ttl_seconds must be positive")
    if not cfg.upstream_url.startswith(("http://", "https://")):
        raise ValueError(f"upstream url must be http(s): {cfg.upstream_url!r}")
    for extra in cfg.accepted_issuers:
        if not isinstance(extra, str) or "://" not in extra:
            raise ValueError(f"accepted_issuers entries must be absolute URIs: {extra!r}")
    if cfg.resource is not None and "://" not in cfg.resource:
        raise ValueError(f"resource must be an absolute URI: {cfg.resource!r}")
    for client in cfg.clients:
        if not client.client_id or not client.redirect_uris:
            raise ValueError("OAuth client needs an id and redirect_uris")
    # AlgRegistry.__init__ validates the algorithm policy itself.
    cfg.registry()


EXAMPLE_CONFIG = """\
# pydpop-gateway example config. Copy to gateway.toml and edit.
# Switching default_alg + restarting switches issuance with zero code changes.
[server]
host = "127.0.0.1"
port = 8471

[upstream]
# The MCP server the gateway forwards verified calls to (Streamable HTTP).
url = "http://127.0.0.1:8472/mcp"

[issuer]
issuer = "https://gateway.local"
# Issuer-domain migration window only: extra iss values (same keys) the
# resource server also accepts until old-issuer tokens expire, then remove.
# accepted_issuers = ["https://old-gateway.example"]
keys_file = "issuer-keys.json"
# Hybrid by default: ML-DSA-44-ES256 proofs fit the 8 KB header cap.
# ES256 is P-256; the Dec 3 2026 NSA checklist puts non-P-384/P-521
# curves under watch, so the gateway never defaults to ES256-only.
default_alg = "ML-DSA-44-ES256"
allowed_algs = ["ES256", "ML-DSA-44-ES256", "ML-DSA-65-ES256"]
require_pqc = false
token_ttl_seconds = 3600
# RFC 8707 resource identifier tokens are bound to. Unset = upstream URL.
# resource = "https://mcp.example.local"

# M2 OAuth clients for the authorization-code flow (exact redirect match).
# [clients.dev-client]
# redirect_uris = ["http://127.0.0.1:8473/callback"]

[storage]
replay_db = "replay.sqlite3"
audit_log = "audit.jsonl"
"""
