"""Regression tests for network benchmark infrastructure."""

import pytest

from benchmarks.network_harness import (
    handshake_once,
    single_algorithm_policy,
)

from benchmarks.benchmark_network_overhead import (
    measure_once,
)


ALGORITHMS = [
    "X25519",
    "ML-KEM-768",
    "HYBRID-X25519-MLKEM768",
]


def test_single_algorithm_policy():

    policy = single_algorithm_policy(
        "X25519"
    )

    assert policy["allowed"] == [
        "X25519"
    ]

    assert policy["preference"] == [
        "X25519"
    ]


@pytest.mark.parametrize(
    "algorithm",
    ALGORITHMS,
)
def test_handshake_measurement(algorithm):

    result = handshake_once(
        algorithm
    )

    assert result["elapsed_ms"] > 0

    assert result[
        "client_result"
    ]["status"] == "SUCCESS"

    assert result[
        "server_result"
    ]["status"] == "SUCCESS"

    assert result[
        "client_result"
    ]["selected_algorithm"] == algorithm


@pytest.mark.parametrize(
    "algorithm",
    ALGORITHMS,
)
def test_network_byte_measurement(algorithm):

    result = measure_once(
        algorithm
    )

    assert result[
        "client_to_server_bytes"
    ] > 0

    assert result[
        "server_to_client_bytes"
    ] > 0

    assert result[
        "total_protocol_bytes"
    ] == (
        result["client_to_server_bytes"]
        + result["server_to_client_bytes"]
    )


def test_mlkem_serialization_overhead():

    result = measure_once(
        "ML-KEM-768"
    )

    raw_material_bytes = (
        1184 + 1088
    )

    assert result[
        "total_protocol_bytes"
    ] > raw_material_bytes