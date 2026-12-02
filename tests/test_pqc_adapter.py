"""Tests for generalized PQC key establishment."""

import pytest

from providers.pqc_adapter import PQCAdapter


ALGORITHMS = [
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024",
    "FrodoKEM-976-AES",
]


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_pqc_key_establishment(algorithm):

    client = PQCAdapter(algorithm)
    server = PQCAdapter(algorithm)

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


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_pqc_private_state_cleanup(algorithm):

    provider = PQCAdapter(algorithm)

    _, client_state = provider.client_start()

    provider.cleanup(client_state)

    assert (
        client_state
        not in provider.provider._key_contexts
    )

    # Repeated cleanup must be safe.
    provider.cleanup(client_state)


def test_unknown_pqc_algorithm():

    with pytest.raises(ValueError):
        PQCAdapter("UNKNOWN-PQC")
