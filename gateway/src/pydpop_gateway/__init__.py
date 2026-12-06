"""pydpop-gateway — crypto-agile MCP authorization gateway (v0.1 slice).

Phase 0 vertical slice of the PQC-MCP Gateway (see the kickoff plan):
DPoP-bound access tokens, hybrid ML-DSA proofs by default, a Streamable
HTTP proxy to one upstream MCP server, a SQLite replay store, and a
hash-chained audit log. Algorithm choice is configuration, never hardcoded.
"""

__version__ = "0.2.0"

from .app import create_app
from .audit import AuditLog
from .config import GatewayConfig, load_config
from .oauth import OAuthClient, OAuthStore
from .registry import AlgRegistry
from .replay import SqliteReplayStore
from .tokens import IssuerKeys

__all__ = [
    "AlgRegistry",
    "AuditLog",
    "GatewayConfig",
    "IssuerKeys",
    "OAuthClient",
    "OAuthStore",
    "SqliteReplayStore",
    "create_app",
    "load_config",
]
