"""Tests for algorithm extensibility and dependency analysis."""

import pytest

from core.algorithm_registry import (
    get_algorithm,
    get_affected_algorithms,
    get_affected_family_algorithms,
    list_key_establishment_algorithms,
)

from core.policy_engine import (
    make_policy,
    validate_policy,
    PolicyError,
)


def test_expanded_algorithm_catalogue():

    algorithms = list_key_establishment_algorithms(
        implemented_only=False
    )

    assert len(algorithms) == 13


def test_existing_implemented_algorithms():

    algorithms = list_key_establishment_algorithms()

    assert {
        "X25519",
        "ML-KEM-768",
        "HYBRID-X25519-MLKEM768",
    }.issubset(algorithms)


def test_classical_algorithm_dependencies():

    affected = get_affected_algorithms("X25519")

    assert set(affected) == {
        "X25519",
        "HYBRID-X25519-MLKEM512",
        "HYBRID-X25519-MLKEM768",
        "HYBRID-X25519-MLKEM1024",
    }


def test_pqc_algorithm_dependencies():

    affected = get_affected_algorithms("ML-KEM-768")

    assert set(affected) == {
        "ML-KEM-768",
        "HYBRID-X25519-MLKEM768",
        "HYBRID-P256-MLKEM768",
    }


def test_entire_pqc_family_dependencies():

    affected = get_affected_family_algorithms("ML-KEM")

    assert len(affected) == 8

    assert "ML-KEM-512" in affected
    assert "ML-KEM-768" in affected
    assert "ML-KEM-1024" in affected

    assert "FrodoKEM-976-AES" not in affected


def test_unknown_algorithm_rejected():

    with pytest.raises(ValueError):
        get_affected_algorithms("UNKNOWN-ALGORITHM")


def test_registry_metadata_is_independent():

    metadata = get_algorithm("HYBRID-X25519-MLKEM768")

    metadata["components"].clear()

    original = get_algorithm("HYBRID-X25519-MLKEM768")

    assert len(original["components"]) == 2


def test_pqc_only_policy():

    policy = make_policy("PQC_ONLY")

    assert validate_policy(policy)

    assert all(
        get_algorithm(name)["family"] == "pqc"
        for name in policy["allowed"]
    )


def test_pqc_only_rejects_classical():

    policy = {
        "mode": "PQC_ONLY",
        "allowed": ["X25519"],
        "preference": ["X25519"],
    }

    with pytest.raises(PolicyError):
        validate_policy(policy)


def test_unimplemented_algorithm_rejected():

    policy = {
        "mode": "CLASSICAL_ONLY",
        "allowed": ["X448"],
        "preference": ["X448"],
    }

    with pytest.raises(PolicyError):
        validate_policy(policy)


def test_signature_not_used_for_key_establishment():

    policy = {
        "mode": "PQC_PREFERRED",
        "allowed": ["ML-DSA-65"],
        "preference": ["ML-DSA-65"],
    }

    with pytest.raises(PolicyError):
        validate_policy(policy)
