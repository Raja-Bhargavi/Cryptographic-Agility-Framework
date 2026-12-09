"""Tests for runtime cryptographic provider availability."""

import subprocess
import sys

from unittest.mock import patch

from core.crypto_api import CryptoAPI

from core.provider_errors import ProviderUnavailableError

from core.provider_health import (
    inspect_algorithm,
    provider_health_report,
    filter_runtime_capabilities,
)


CLASSICAL = {
    "X25519",
    "X448",
    "ECDH-P256",
    "ECDH-P384",
}

CAPABILITIES = [
    "ML-KEM-768",
    "HYBRID-X25519-MLKEM768",
    "X25519",
]


def simulate_failure():

    return patch(
        "providers.pqc.load_oqs",
        side_effect=ProviderUnavailableError(
            "liboqs",
            "Simulated dependency failure",
        ),
    )


def make_policy(
    mode="PQC_PREFERRED",
    algorithms=None,
):

    if algorithms is None:
        algorithms = CAPABILITIES

    return {
        "mode": mode,
        "allowed": list(algorithms),
        "preference": list(algorithms),
    }


def test_all_providers_healthy():

    report = provider_health_report()

    assert len(report) == 13

    assert all(
        item["available"]
        for item in report.values()
    )


def test_all_provider_self_tests():

    report = provider_health_report(
        self_test=True
    )

    assert len(report) == 13

    assert all(
        item["self_test"] == "PASSED"
        for item in report.values()
    )


def test_unknown_algorithm_unavailable():

    result = inspect_algorithm(
        "UNKNOWN-ALGORITHM"
    )

    assert result["available"] is False


def test_liboqs_failure_isolation():

    with simulate_failure():

        report = provider_health_report()

        available = {
            algorithm
            for algorithm, health in report.items()
            if health["available"]
        }

        assert available == CLASSICAL


def test_hybrid_dependency_failure():

    with simulate_failure():

        health = inspect_algorithm(
            "HYBRID-X25519-MLKEM768"
        )

        assert health["available"] is False


def test_provider_recovery():

    with simulate_failure():

        assert not inspect_algorithm(
            "ML-KEM-768"
        )["available"]

    assert inspect_algorithm(
        "ML-KEM-768"
    )["available"]


def test_runtime_capability_filter():

    with simulate_failure():

        available = filter_runtime_capabilities(
            CAPABILITIES
        )

        assert available == ["X25519"]


def test_crypto_api_initialization_without_pqc():

    with simulate_failure():

        api = CryptoAPI()

        assert api.is_hybrid_supported() is False

        assert "X25519" in (
            api.get_available_algorithms()
        )


def test_classical_fallback_when_permitted():

    with simulate_failure():

        api = CryptoAPI()

        result = api.establish_session(
            CAPABILITIES,
            CAPABILITIES,
            make_policy(),
        )

        assert result["status"] == "SUCCESS"

        assert (
            result["selected_algorithm"]
            == "X25519"
        )

        assert result["keys_match"] is True


def test_pqc_required_rejects_fallback():

    policy = make_policy(
        "PQC_ONLY",
        ["ML-KEM-768"],
    )

    with simulate_failure():

        api = CryptoAPI()

        result = api.establish_session(
            CAPABILITIES,
            CAPABILITIES,
            policy,
        )

        assert result["status"] == "REJECTED"


def test_hybrid_required_rejects_fallback():

    policy = make_policy(
        "HYBRID_REQUIRED",
        ["HYBRID-X25519-MLKEM768"],
    )

    with simulate_failure():

        api = CryptoAPI()

        result = api.establish_session(
            CAPABILITIES,
            CAPABILITIES,
            policy,
        )

        assert result["status"] == "REJECTED"


def test_crypto_api_lazy_loading():

    result = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; "
                "from core.crypto_api import CryptoAPI; "
                "api = CryptoAPI(); "
                "assert 'oqs' not in sys.modules"
            ),
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )

    assert result.returncode == 0, result.stderr