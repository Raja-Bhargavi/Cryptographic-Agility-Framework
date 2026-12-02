"""Tests for independent client and server security policies."""

from core.negotiation import negotiate
from core.policy_engine import make_policy


CAPABILITIES = [
    "X25519",
    "ML-KEM-768",
    "HYBRID-X25519-MLKEM768",
]


def test_both_policies_permit_pqc():

    result = negotiate(
        CAPABILITIES,
        CAPABILITIES,
        make_policy("PQC_ONLY"),
        make_policy("PQC_PREFERRED"),
    )

    assert result["status"] == "SUCCESS"
    assert result["selected_algorithm"] == "ML-KEM-768"


def test_conflicting_policies_rejected():

    result = negotiate(
        CAPABILITIES,
        CAPABILITIES,
        make_policy("CLASSICAL_ONLY"),
        make_policy("PQC_ONLY"),
    )

    assert result["status"] == "REJECTED"
    assert result["selected_algorithm"] is None


def test_server_requires_hybrid():

    result = negotiate(
        CAPABILITIES,
        CAPABILITIES,
        make_policy("PQC_PREFERRED"),
        make_policy("HYBRID_REQUIRED"),
    )

    assert result["status"] == "SUCCESS"

    assert (
        result["selected_algorithm"]
        == "HYBRID-X25519-MLKEM768"
    )


def test_legacy_server_rejected():

    result = negotiate(
        CAPABILITIES,
        ["X25519"],
        make_policy("PQC_ONLY"),
        make_policy("CLASSICAL_ONLY"),
    )

    assert result["status"] == "REJECTED"


def test_combined_preference_ranking():

    client_policy = {
        "mode": "PQC_PREFERRED",
        "allowed": CAPABILITIES.copy(),
        "preference": [
            "X25519",
            "ML-KEM-768",
            "HYBRID-X25519-MLKEM768",
        ],
    }

    server_policy = {
        "mode": "PQC_PREFERRED",
        "allowed": CAPABILITIES.copy(),
        "preference": [
            "HYBRID-X25519-MLKEM768",
            "ML-KEM-768",
            "X25519",
        ],
    }

    result = negotiate(
        CAPABILITIES,
        CAPABILITIES,
        client_policy,
        server_policy,
    )

    assert result["status"] == "SUCCESS"

    assert (
        result["selected_algorithm"]
        == "HYBRID-X25519-MLKEM768"
    )


def test_server_policy_restriction_audited():

    result = negotiate(
        CAPABILITIES,
        CAPABILITIES,
        make_policy("PQC_PREFERRED"),
        make_policy("PQC_ONLY"),
    )

    entry = next(
        item for item in result["audit"]
        if item["algorithm"] == "X25519"
    )

    assert entry["decision"] == "REJECTED"
    assert "server" in entry["reason"].lower()
