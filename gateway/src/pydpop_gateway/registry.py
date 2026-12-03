"""Algorithm registry — the single place that knows concrete algorithms.

Crypto-agility is an interface constraint, not a slogan: every issue /
verify call in the gateway goes through this registry, and business code
never references a concrete algorithm. The default is a hybrid
(``ML-DSA-44-ES256``: proofs fit the common 8 KB HTTP header cap);
``ML-DSA-65-ES256`` is opt-in, ``ES256`` is the classic fallback.

Design note (Dec 3, 2026): the NSA advisory checklist names non-P-384 /
P-521 curves and EdDSA, and an *unconfirmed* inference claims P-256 may
be weaker than thought (possibly via a classical attack). ES256 *is*
P-256. The registry therefore never treats ES256-only as the long-term
default: the default is hybrid, and flipping ``default_alg`` is a config
change, not a code change — so if P-256 is ever confirmed weakened, the
gateway's answer is already built.
"""

from __future__ import annotations

from pydpop import COMPOSITE_ALGS, mldsa_available

#: Every algorithm the gateway knows how to issue and verify.
SUPPORTED_ALGS: tuple[str, ...] = ("ES256",) + tuple(COMPOSITE_ALGS)

#: Default issuance algorithm: hybrid, fits the 8 KB header cap.
DEFAULT_ALG = "ML-DSA-44-ES256"


def is_pqc(alg: str) -> bool:
    """True for the ML-DSA hybrid composite algorithms."""
    return alg in COMPOSITE_ALGS


def is_supported(alg: str) -> bool:
    return alg in SUPPORTED_ALGS


class AlgRegistry:
    """Configured algorithm policy for one gateway instance.

    - ``default_alg``: the algorithm access tokens are signed with.
    - ``allowed_algs``: the algorithms the gateway accepts in DPoP proofs
      (and advertises in ``dpop_signing_alg_values_supported``).
    - ``require_pqc``: fail closed — ES256 proofs are rejected outright.
    """

    def __init__(
        self,
        *,
        default_alg: str = DEFAULT_ALG,
        allowed_algs: tuple[str, ...] = SUPPORTED_ALGS,
        require_pqc: bool = False,
    ) -> None:
        unknown = [a for a in allowed_algs if a not in SUPPORTED_ALGS]
        if unknown:
            raise ValueError(f"unknown algorithm(s) in allowed_algs: {unknown}")
        if not allowed_algs:
            raise ValueError("allowed_algs must not be empty")
        if require_pqc and not any(is_pqc(a) for a in allowed_algs):
            raise ValueError(
                "require_pqc=True needs at least one PQC alg in allowed_algs"
            )
        if default_alg not in SUPPORTED_ALGS:
            raise ValueError(f"unknown default_alg: {default_alg!r}")
        if default_alg not in allowed_algs:
            raise ValueError(
                f"default_alg {default_alg!r} is not in allowed_algs"
            )
        if is_pqc(default_alg) and not mldsa_available():
            raise ValueError(
                f"default_alg {default_alg!r} needs ML-DSA support "
                "(cryptography >= 48 with a working backend)"
            )
        self.default_alg = default_alg
        self.allowed_algs = tuple(allowed_algs)
        self.require_pqc = require_pqc

    def advertised(self) -> list[str]:
        """``dpop_signing_alg_values_supported`` (RFC 9449 §8.2)."""
        return list(self.allowed_algs)

    def negotiate(self) -> str:
        """The algorithm this gateway issues tokens with (the configured default)."""
        return self.default_alg

    def allows_proof(self, alg: str) -> bool:
        """Whether a DPoP proof in ``alg`` is acceptable at all."""
        return alg in self.allowed_algs and (
            not self.require_pqc or is_pqc(alg)
        )
