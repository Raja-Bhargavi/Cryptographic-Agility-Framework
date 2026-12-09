"""Centralized provider selection and execution."""

import importlib

from core.provider_errors import ProviderUnavailableError


from core.algorithm_registry import (
    get_algorithm,
    list_key_establishment_algorithms,
)



PROVIDER_FACTORIES = {

    "classical": (
        "providers.classical_provider",
        "ClassicalProvider",
    ),

    "pqc": (
        "providers.pqc_adapter",
        "PQCAdapter",
    ),

    "hybrid": (
        "providers.hybrid_provider",
        "ConfigurableHybridProvider",
    ),
}

def initialize_provider(specification, algorithm):
    """Load and initialize a provider on demand."""

    module_name, class_name = specification

    try:

        module = importlib.import_module(module_name)

        factory = getattr(module, class_name)

        return factory(algorithm)

    except ProviderUnavailableError as exc:

        raise ProviderUnavailableError(
            algorithm,
            exc.reason,
        ) from exc

    except (ImportError, OSError, SystemExit) as exc:

        raise ProviderUnavailableError(
            algorithm,
            f"Provider initialization failed: "
            f"{type(exc).__name__}",
        ) from exc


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

    return initialize_provider(factory, algorithm)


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
