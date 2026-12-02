"""Tests for centralized provider discovery and execution."""

import pytest

from core.algorithm_registry import (
    list_key_establishment_algorithms,
)

from core.provider_manager import (
    get_provider,
    available_algorithms,
    execute_key_establishment,
)

from providers.base_provider import BaseProvider


ALGORITHMS = list_key_establishment_algorithms(
    implemented_only=False
)


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_provider_interface(algorithm):

    provider = get_provider(algorithm)

    assert isinstance(provider, BaseProvider)


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_dynamic_provider_execution(algorithm):

    result = execute_key_establishment(algorithm)

    assert result["status"] == "SUCCESS"
    assert result["keys_match"] is True
    assert result["key_length"] == 32


def test_all_planned_providers_available():

    assert set(ALGORITHMS).issubset(
        available_algorithms()
    )


def test_unknown_provider_rejected():

    with pytest.raises(ValueError):
        get_provider("UNKNOWN")


def test_signature_provider_rejected():

    with pytest.raises(ValueError):
        get_provider("ML-DSA-65")


def test_symmetric_provider_rejected():

    with pytest.raises(ValueError):
        get_provider("AES-256-GCM")
