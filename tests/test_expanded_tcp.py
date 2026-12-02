"""End-to-end TCP tests for all key-establishment mechanisms."""

import socket
import time

from concurrent.futures import ThreadPoolExecutor

import pytest

from core.algorithm_registry import (
    list_key_establishment_algorithms,
)

from client.client import request_negotiation
from server.server import run_server_once


ALGORITHMS = list_key_establishment_algorithms(
    implemented_only=False
)


def get_free_port():

    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM,
    ) as sock:

        sock.bind(("127.0.0.1", 0))

        return sock.getsockname()[1]


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_expanded_tcp_key_establishment(algorithm):

    host = "127.0.0.1"
    port = get_free_port()

    policy = {
        "mode": "PQC_PREFERRED",
        "allowed": [algorithm],
        "preference": [algorithm],
    }

    with ThreadPoolExecutor(max_workers=1) as executor:

        server_future = executor.submit(
            run_server_once,
            host,
            port,
            [algorithm],
            policy,
        )

        # Retry only connection refusal while the server starts.
        for attempt in range(20):

            try:

                client_result = request_negotiation(
                    host,
                    port,
                    [algorithm],
                    policy,
                )

                break

            except ConnectionRefusedError:

                if attempt == 19:
                    raise

                time.sleep(0.05)

        server_result = server_future.result(timeout=15)

    assert client_result["status"] == "SUCCESS"
    assert server_result["status"] == "SUCCESS"

    assert (
        client_result["selected_algorithm"]
        == algorithm
    )

    assert (
        server_result["selected_algorithm"]
        == algorithm
    )

    assert client_result["key_confirmation"] == "SUCCESS"
    assert server_result["key_confirmation"] == "SUCCESS"

    assert client_result["key_length"] == 32

