"""Validate application independence and migration benchmarks."""

import pytest

from applications.business import (
    HANDLERS,
    sample_payload,
)

from benchmarks.benchmark_applications import (
    ALGORITHMS,
    AEADS,
    application_once,
)

from benchmarks.benchmark_migration import (
    SCENARIOS,
    migration_once,
)


@pytest.mark.parametrize(
    "application",
    list(HANDLERS),
)
@pytest.mark.parametrize(
    "algorithm",
    ALGORITHMS,
)
@pytest.mark.parametrize(
    "aead",
    AEADS,
)
def test_application_benchmark(
    application,
    algorithm,
    aead,
):

    result = application_once(
        application,
        algorithm,
        aead,
    )

    assert result["elapsed_ms"] > 0

    assert result["response_correct"] is True

    assert result["payload_bytes"] > 0

    assert result["response_bytes"] > 0

    assert result["response"] == (
        HANDLERS[application](
            sample_payload(application)
        )
    )


@pytest.mark.parametrize(
    "scenario",
    SCENARIOS,
)
def test_migration_benchmark(scenario):

    result = migration_once(
        scenario
    )

    assert result[
        "correct_outcome"
    ] is True

    assert result[
        "initial_connection_ms"
    ] > 0

    assert result[
        "reconnect_ms"
    ] > 0

    assert result[
        "combined_ms"
    ] >= result["reconnect_ms"]


@pytest.mark.parametrize(
    "application",
    list(HANDLERS),
)
def test_application_independence(
    application,
):

    responses = []

    for algorithm in ALGORITHMS:

        for aead in AEADS:

            result = application_once(
                application,
                algorithm,
                aead,
            )

            responses.append(
                result["response"]
            )

    expected = HANDLERS[application](
        sample_payload(application)
    )

    assert all(
        response == expected
        for response in responses
    )


def test_threat_migration_changes_algorithm():

    result = migration_once(
        "threat_migration"
    )

    assert result[
        "initial_algorithm"
    ] == "X25519"

    assert result[
        "final_algorithm"
    ] == "ML-KEM-768"

    assert result[
        "final_status"
    ] == "SUCCESS"


def test_provider_failure_preserves_strict_policy():

    result = migration_once(
        "strict_pqc_rejection"
    )

    assert result[
        "final_status"
    ] == "REJECTED"

    assert result[
        "final_algorithm"
    ] == "NONE"


def test_unauthorized_advisory_preserves_algorithm():

    result = migration_once(
        "unauthorized_advisory"
    )

    assert result[
        "initial_algorithm"
    ] == result["final_algorithm"]