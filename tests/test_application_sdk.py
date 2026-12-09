"""Application-independent cryptographic agility tests."""

import pytest

from applications.business import (
    HANDLERS,
    sample_payload,
)

from applications.harness import (
    endpoints,
    exchange,
)

from core.advisory_loader import get_advisory

from core.provider_errors import (
    ProviderUnavailableError,
)

from unittest.mock import patch

from crypto_agility import (
    SecureClient,
    SecureServer,
)


@pytest.mark.parametrize(
    "application",
    list(HANDLERS),
)
def test_application_migration(
    application,
    tmp_path,
):

    client, server = endpoints(
        log_path=tmp_path / "application.jsonl"
    )

    payload = sample_payload(application)

    expected = HANDLERS[application](
        payload
    )

    before = exchange(
        client,
        server,
        application,
        payload,
    )

    assert before["status"] == "SUCCESS"

    assert before["algorithm"] == "X25519"

    assert before["response"] == expected

    client.process_threat(
        get_advisory("SIM-001"),
        authorized=True,
    )

    after = exchange(
        client,
        server,
        application,
        payload,
    )

    assert after["status"] == "SUCCESS"

    assert after["algorithm"] == "ML-KEM-768"

    assert after["response"] == expected

    assert (
        before["response"]
        == after["response"]
    )


@pytest.mark.parametrize(
    "application",
    list(HANDLERS),
)
def test_application_hybrid(
    application,
    tmp_path,
):

    algorithm = "HYBRID-X25519-MLKEM768"

    policy = {
        "mode": "HYBRID_REQUIRED",
        "allowed": [algorithm],
        "preference": [algorithm],
    }

    log_path = tmp_path / "hybrid.jsonl"

    client = SecureClient(
        [algorithm],
        policy,
        log_path,
    )

    server = SecureServer(
        [algorithm],
        policy,
        log_path,
    )

    payload = sample_payload(application)

    result = exchange(
        client,
        server,
        application,
        payload,
    )

    assert result["status"] == "SUCCESS"

    assert result["algorithm"] == algorithm

    assert (
        result["response"]
        == HANDLERS[application](payload)
    )


def test_legacy_application_rejected(
    tmp_path,
):

    client, server = endpoints(
        legacy=True,
        log_path=tmp_path / "legacy.jsonl",
    )

    client.process_threat(
        get_advisory("SIM-001"),
        authorized=True,
    )

    result = exchange(
        client,
        server,
        "E-commerce",
        sample_payload("E-commerce"),
    )

    assert result["status"] == "REJECTED"


def test_no_common_aead(
    tmp_path,
):

    client, server = endpoints(
        log_path=tmp_path / "aead.jsonl"
    )

    result = exchange(
        client,
        server,
        "Messaging",
        sample_payload("Messaging"),
        client_aeads=("AES-256-GCM",),
        server_aeads=("CHACHA20-POLY1305",),
    )

    assert result["status"] == "REJECTED"


def test_application_provider_failure(
    tmp_path,
):

    client, server = endpoints(
        log_path=tmp_path / "failure.jsonl"
    )

    with patch(
        "providers.pqc.load_oqs",
        side_effect=ProviderUnavailableError(
            "liboqs",
            "Simulated dependency failure",
        ),
    ):

        result = exchange(
            client,
            server,
            "E-commerce",
            sample_payload("E-commerce"),
        )

        assert result["status"] == "SUCCESS"

        assert result["algorithm"] == "X25519"

        client.process_threat(
            get_advisory("SIM-001"),
            authorized=True,
        )

        blocked = exchange(
            client,
            server,
            "E-commerce",
            sample_payload("E-commerce"),
        )

        assert blocked["status"] == "REJECTED"

    recovered = exchange(
        client,
        server,
        "E-commerce",
        sample_payload("E-commerce"),
    )

    assert recovered["status"] == "SUCCESS"

    assert recovered["algorithm"] == "ML-KEM-768"


def test_file_integrity(tmp_path):

    client, server = endpoints(
        log_path=tmp_path / "file.jsonl"
    )

    payload = sample_payload(
        "File transfer"
    )

    result = exchange(
        client,
        server,
        "File transfer",
        payload,
    )

    expected = HANDLERS["File transfer"](
        payload
    )

    assert result["status"] == "SUCCESS"

    assert (
        result["response"]["sha256"]
        == expected["sha256"]
    )

    assert (
        result["response"]["size"]
        == expected["size"]
    )