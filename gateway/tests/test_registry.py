"""Algorithm registry: defaults, policy, and fail-closed negotiation."""

import pytest
from pydpop_gateway.registry import (
    DEFAULT_ALG,
    SUPPORTED_ALGS,
    AlgRegistry,
    is_pqc,
    is_supported,
)


def test_defaults_are_hybrid_first():
    reg = AlgRegistry()
    assert reg.default_alg == "ML-DSA-44-ES256" == DEFAULT_ALG
    assert reg.allowed_algs == SUPPORTED_ALGS
    assert reg.require_pqc is False
    assert reg.negotiate() == "ML-DSA-44-ES256"
    assert reg.advertised() == list(SUPPORTED_ALGS)


def test_is_pqc_classification():
    assert is_pqc("ML-DSA-44-ES256")
    assert is_pqc("ML-DSA-65-ES256")
    assert not is_pqc("ES256")
    assert is_supported("ES256")
    assert not is_supported("RS256")


def test_require_pqc_rejects_classic_proofs():
    reg = AlgRegistry(require_pqc=True)
    assert reg.allows_proof("ML-DSA-44-ES256")
    assert reg.allows_proof("ML-DSA-65-ES256")
    assert not reg.allows_proof("ES256")


def test_classic_default_is_allowed_but_not_preferred():
    reg = AlgRegistry(default_alg="ES256")
    assert reg.negotiate() == "ES256"
    assert reg.allows_proof("ES256")
    assert reg.allows_proof("ML-DSA-44-ES256")


def test_unknown_alg_rejected():
    with pytest.raises(ValueError, match="unknown"):
        AlgRegistry(default_alg="RS256")
    with pytest.raises(ValueError, match="unknown"):
        AlgRegistry(allowed_algs=("ES256", "RS256"))


def test_default_must_be_allowed():
    with pytest.raises(ValueError, match="not in allowed_algs"):
        AlgRegistry(default_alg="ML-DSA-65-ES256", allowed_algs=("ES256",))


def test_require_pqc_needs_a_pqc_alg():
    with pytest.raises(ValueError, match="require_pqc"):
        AlgRegistry(allowed_algs=("ES256",), require_pqc=True)


def test_empty_allowed_algs_rejected():
    with pytest.raises(ValueError, match="must not be empty"):
        AlgRegistry(allowed_algs=())
