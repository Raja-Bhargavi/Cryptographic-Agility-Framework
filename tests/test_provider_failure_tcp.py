"""TCP integration tests for provider failure and recovery."""

import socket
import time

from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from client.threat_aware_client import ThreatAwareClient
from server.threat_aware_server import ThreatAwareServer

from core.provider_errors import ProviderUnavailableError
from core.advisory_loader import get_advisory


CAPABILITIES = [
    "ML-KEM-768",
    "HYBRID-X25519-MLKEM768",
    "X25519",
]


def make_policy(
    mode="PQC_PREFERRED",
    algorithms=None,
):

    if algorithms is None:
        algorithms = CAPABILITIES

    return {
        "mode": mode,
        "allowed": list(algorithms),
        "preference": list(algorithms),
    }


def make_endpoints(
    tmp_path,
    client_policy=None,
    server_policy=None,
):

    log_path = tmp_path / "provider_failure.jsonl"

    client = ThreatAwareClient(
        CAPABILITIES,
        client_policy or make_policy(),
        log_path,
    )

    server = ThreatAwareServer(
        CAPABILITIES,
        server_policy or make_policy(),
        log_path,
    )

    return client, server


def simulate_failure():

    return patch(
        "providers.pqc.load_oqs",
        side_effect=ProviderUnavailableError(
            "liboqs",
            "Simulated dependency failure",
        ),
    )


def get_free_port():

    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM,
    ) as sock:

        sock.bind(("127.0.0.1", 0))

        return sock.getsockname()[1]


def run_connection(client, server):

    host = "127.0.0.1"

    port = get_free_port()

    with ThreadPoolExecutor(
        max_workers=1
    ) as executor:

        future = executor.submit(
            server.serve_once,
            host,
            port,
        )

        for attempt in range(100):

            try:

                client_result = client.connect(
                    host,
                    port,
                )

                break

            except ConnectionRefusedError:

                if future.done():

                    raise RuntimeError(
                        f"Server stopped: {future.result()}"
                    )

                if attempt == 99:
                    raise

                time.sleep(0.05)

        server_result = future.result(
            timeout=20
        )

    return client_result, server_result


def assert_success(results, algorithm):

    for result in results:

        assert result["status"] == "SUCCESS"

        assert (
            result["selected_algorithm"]
            == algorithm
        )


def assert_rejected(results):

    for result in results:

        assert result["status"] == "REJECTED"


def test_tcp_normal_pqc_connection(tmp_path):

    client, server = make_endpoints(
        tmp_path
    )

    assert_success(
        run_connection(client, server),
        "ML-KEM-768",
    )


def test_tcp_fallback_after_provider_failure(
    tmp_path,
):

    client, server = make_endpoints(
        tmp_path
    )

    with simulate_failure():

        assert_success(
            run_connection(client, server),
            "X25519",
        )


def test_tcp_pqc_only_rejects_provider_failure(
    tmp_path,
):

    policy = make_policy(
        "PQC_ONLY",
        ["ML-KEM-768"],
    )

    client, server = make_endpoints(
        tmp_path,
        client_policy=policy,
        server_policy=policy,
    )

    with simulate_failure():

        assert_rejected(
            run_connection(client, server)
        )


def test_tcp_hybrid_only_rejects_provider_failure(
    tmp_path,
):

    policy = make_policy(
        "HYBRID_REQUIRED",
        ["HYBRID-X25519-MLKEM768"],
    )

    client, server = make_endpoints(
        tmp_path,
        client_policy=policy,
        server_policy=policy,
    )

    with simulate_failure():

        assert_rejected(
            run_connection(client, server)
        )


def test_tcp_provider_recovery(tmp_path):

    client, server = make_endpoints(
        tmp_path
    )

    assert_success(
        run_connection(client, server),
        "ML-KEM-768",
    )

    with simulate_failure():

        assert_success(
            run_connection(client, server),
            "X25519",
        )

    assert_success(
        run_connection(client, server),
        "ML-KEM-768",
    )


def test_threat_restrictions_prevent_fallback(
    tmp_path,
):

    client, server = make_endpoints(
        tmp_path
    )

    client.process_threat(
        get_advisory("SIM-001"),
        authorized=True,
    )

    with simulate_failure():

        assert_rejected(
            run_connection(client, server)
        )


def test_recovery_preserves_threat_restrictions(
    tmp_path,
):

    client, server = make_endpoints(
        tmp_path
    )

    client.process_threat(
        get_advisory("SIM-001"),
        authorized=True,
    )

    with simulate_failure():

        assert_rejected(
            run_connection(client, server)
        )

    assert_success(
        run_connection(client, server),
        "ML-KEM-768",
    )

    assert "X25519" in (
        client.get_blocked_algorithms()
    )


def test_server_only_provider_unavailability(
    tmp_path,
):

    client, server = make_endpoints(
        tmp_path
    )

    with patch(
        "server.server.filter_runtime_capabilities",
        side_effect=lambda algorithms: [
            algorithm
            for algorithm in algorithms
            if algorithm == "X25519"
        ],
    ):

        assert_success(
            run_connection(client, server),
            "X25519",
        )


def test_client_only_provider_unavailability(
    tmp_path,
):

    client, server = make_endpoints(
        tmp_path
    )

    with patch(
        "client.client.filter_runtime_capabilities",
        side_effect=lambda algorithms: [
            algorithm
            for algorithm in algorithms
            if algorithm == "X25519"
        ],
    ):

        assert_success(
            run_connection(client, server),
            "X25519",
        )