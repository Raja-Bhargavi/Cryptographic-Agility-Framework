"""Tests for configurable hybrid key establishment."""

import pytest

from providers.hybrid_provider import (
    ConfigurableHybridProvider,
)


ALGORITHMS = [
    "HYBRID-X25519-MLKEM768",
    "HYBRID-X25519-MLKEM512",
    "HYBRID-X25519-MLKEM1024",
    "HYBRID-P256-MLKEM768",
    "HYBRID-P384-MLKEM1024",
]


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_hybrid_key_establishment(algorithm):

    client = ConfigurableHybridProvider(algorithm)
    server = ConfigurableHybridProvider(algorithm)

    client_share, client_state = client.client_start()

    try:

        server_response, server_key = server.server_respond(
            client_share
        )

        client_key = client.client_finish(
            server_response,
            client_state,
        )

        assert client_key == server_key
        assert len(client_key) == 32

    finally:
        client.cleanup(client_state)


def test_non_hybrid_algorithm_rejected():

    with pytest.raises(ValueError):
        ConfigurableHybridProvider("X25519")


def test_unknown_hybrid_algorithm_rejected():

    with pytest.raises(ValueError):
        ConfigurableHybridProvider("UNKNOWN-HYBRID")
