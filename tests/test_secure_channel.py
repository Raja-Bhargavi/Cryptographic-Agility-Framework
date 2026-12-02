"""Tests for authenticated application communication."""

import base64
import secrets

import pytest

from core.secure_channel import (
    SecureChannel,
    SecureChannelError,
)

from core.key_derivation import (
    derive_traffic_keys,
)


ALGORITHMS = [
    "AES-256-GCM",
    "CHACHA20-POLY1305",
]


@pytest.fixture(params=ALGORITHMS)
def channels(request):

    session_key = secrets.token_bytes(32)

    transcript_hash = secrets.token_bytes(32)

    client = SecureChannel(
        session_key,
        transcript_hash,
        role="client",
        algorithm=request.param,
    )

    server = SecureChannel(
        session_key,
        transcript_hash,
        role="server",
        algorithm=request.param,
    )

    return client, server


def test_client_to_server_encryption(channels):

    client, server = channels

    message = b"Customer order 101"

    encrypted = client.encrypt(message)

    assert server.decrypt(encrypted) == message


def test_server_to_client_encryption(channels):

    client, server = channels

    message = b"Order confirmed"

    encrypted = server.encrypt(message)

    assert client.decrypt(encrypted) == message


def test_multiple_messages(channels):

    client, server = channels

    for index in range(10):

        message = f"Message {index}".encode()

        record = client.encrypt(message)

        assert record["sequence"] == index

        assert server.decrypt(record) == message


def test_same_plaintext_different_ciphertext(channels):

    client, server = channels

    first = client.encrypt(b"Same message")

    second = client.encrypt(b"Same message")

    assert first["ciphertext"] != second["ciphertext"]

    assert server.decrypt(first) == b"Same message"

    assert server.decrypt(second) == b"Same message"


def test_modified_ciphertext_rejected(channels):

    client, server = channels

    record = client.encrypt(b"Original message")

    ciphertext = bytearray(
        base64.b64decode(record["ciphertext"])
    )

    ciphertext[0] ^= 1

    record["ciphertext"] = base64.b64encode(
        ciphertext
    ).decode("ascii")

    with pytest.raises(SecureChannelError):

        server.decrypt(record)


def test_replayed_record_rejected(channels):

    client, server = channels

    record = client.encrypt(b"Payment request")

    assert server.decrypt(record) == (
        b"Payment request"
    )

    with pytest.raises(SecureChannelError):

        server.decrypt(record)


def test_out_of_order_record_rejected(channels):

    client, server = channels

    client.encrypt(b"First message")

    second = client.encrypt(b"Second message")

    with pytest.raises(SecureChannelError):

        server.decrypt(second)


def test_closed_channel_rejected(channels):

    client, server = channels

    client.close()

    with pytest.raises(SecureChannelError):

        client.encrypt(b"Message")


def test_oversized_message_rejected(channels):

    client, server = channels

    with pytest.raises(ValueError):

        client.encrypt(
            b"A" * (
                client.MAX_PLAINTEXT_SIZE + 1
            )
        )


def test_invalid_record_closes_channel(channels):

    client, server = channels

    with pytest.raises(SecureChannelError):

        server.decrypt({
            "sequence": 0,
            "ciphertext": "invalid!",
        })

    record = client.encrypt(b"Valid message")

    with pytest.raises(SecureChannelError):

        server.decrypt(record)


def test_directional_keys_are_different():

    keys = derive_traffic_keys(
        secrets.token_bytes(32),
        secrets.token_bytes(32),
        "AES-256-GCM",
    )

    assert (
        keys.client_to_server_key
        != keys.server_to_client_key
    )


def test_different_transcripts_change_traffic_keys():

    session_key = secrets.token_bytes(32)

    first = derive_traffic_keys(
        session_key,
        b"A" * 32,
        "AES-256-GCM",
    )

    second = derive_traffic_keys(
        session_key,
        b"B" * 32,
        "AES-256-GCM",
    )

    assert first != second


def test_algorithm_specific_key_derivation():

    session_key = secrets.token_bytes(32)

    transcript_hash = secrets.token_bytes(32)

    first = derive_traffic_keys(
        session_key,
        transcript_hash,
        "AES-256-GCM",
    )

    second = derive_traffic_keys(
        session_key,
        transcript_hash,
        "CHACHA20-POLY1305",
    )

    assert first != second


def test_wrong_session_key_rejected():

    transcript_hash = secrets.token_bytes(32)

    client = SecureChannel(
        b"A" * 32,
        transcript_hash,
        "client",
    )

    server = SecureChannel(
        b"B" * 32,
        transcript_hash,
        "server",
    )

    record = client.encrypt(b"Confidential data")

    with pytest.raises(SecureChannelError):

        server.decrypt(record)


def test_record_limit_enforced(channels):

    client, server = channels

    client.MAX_RECORDS = 1

    client.encrypt(b"First record")

    with pytest.raises(SecureChannelError):

        client.encrypt(b"Second record")
