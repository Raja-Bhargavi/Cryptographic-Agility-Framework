"""Tests for generalized classical key establishment."""

import pytest

from providers.classical_provider import ClassicalProvider


ALGORITHMS = [
    "X25519",
    "X448",
    "ECDH-P256",
    "ECDH-P384",
]


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_classical_key_establishment(algorithm):

    client = ClassicalProvider(algorithm)
    server = ClassicalProvider(algorithm)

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


@pytest.mark.parametrize(
    "algorithm, expected_length",
    [
        ("X25519", 32),
        ("X448", 56),
        ("ECDH-P256", 65),
        ("ECDH-P384", 97),
    ],
)
def test_public_key_length(algorithm, expected_length):

    provider = ClassicalProvider(algorithm)

    public_key, state = provider.client_start()

    try:
        assert len(public_key) == expected_length

    finally:
        provider.cleanup(state)


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_invalid_public_key_rejected(algorithm):

    provider = ClassicalProvider(algorithm)

    with pytest.raises(ValueError):
        provider.server_respond(b"invalid-public-key")


def test_unknown_classical_algorithm():

    with pytest.raises(ValueError):
        ClassicalProvider("UNKNOWN")
