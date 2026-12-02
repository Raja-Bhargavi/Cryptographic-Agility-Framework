"""Centralized provider selection and execution."""

from core.algorithm_registry import (
    get_algorithm,
    list_key_establishment_algorithms,
)

from providers.classical_provider import ClassicalProvider
from providers.pqc_adapter import PQCAdapter
from providers.hybrid_provider import ConfigurableHybridProvider


PROVIDER_FACTORIES = {
    "classical": ClassicalProvider,
    "pqc": PQCAdapter,
    "hybrid": ConfigurableHybridProvider,
}


def get_provider(algorithm):
    """Construct the appropriate key-establishment provider."""

    metadata = get_algorithm(algorithm)

    if metadata is None:
        raise ValueError(
            f"Unknown algorithm: {algorithm}"
        )

    if metadata["purpose"] not in {
        "key_establishment",
        "key_encapsulation",
        "hybrid_key_establishment",
    }:
        raise ValueError(
            f"Not a key-establishment algorithm: {algorithm}"
        )

    factory = PROVIDER_FACTORIES.get(
        metadata["family"]
    )

    if factory is None:
        raise ValueError(
            f"No provider available for {algorithm}"
        )

    return factory(algorithm)


def available_algorithms():
    """Discover mechanisms with constructible providers."""

    available = []

    for algorithm in list_key_establishment_algorithms(
        implemented_only=False
    ):

        try:
            get_provider(algorithm)

        except (ValueError, RuntimeError):
            continue

        available.append(algorithm)

    return sorted(available)


def execute_key_establishment(algorithm):
    """Execute a local two-peer key-establishment self-test."""

    client = get_provider(algorithm)
    server = get_provider(algorithm)

    client_share, client_state = client.client_start()

    try:

        server_response, server_key = server.server_respond(
            client_share
        )

        client_key = client.client_finish(
            server_response,
            client_state,
        )

        if client_key != server_key:
            raise RuntimeError(
                "Client and server keys do not match"
            )

        return {
            "status": "SUCCESS",
            "algorithm": algorithm,
            "keys_match": True,
            "key_length": len(client_key),
        }

    finally:
        client.cleanup(client_state)
