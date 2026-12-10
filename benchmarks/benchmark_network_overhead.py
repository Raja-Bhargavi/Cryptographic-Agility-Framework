"""Measure serialized TCP protocol bytes using a local relay."""

import argparse
import socket
import time

from concurrent.futures import ThreadPoolExecutor

from client.client import request_negotiation
from server.server import run_server_once

from core.provider_manager import available_algorithms
from core.algorithm_registry import get_algorithm

from benchmarks.network_harness import (
    HOST,
    free_port,
    single_algorithm_policy,
)

from benchmarks.common import (
    RAW_DIR,
    SUMMARY_DIR,
    write_csv,
)


def connect_backend(port):

    for _ in range(100):

        try:

            return socket.create_connection(
                (HOST, port),
                timeout=10,
            )

        except ConnectionRefusedError:

            time.sleep(0.005)

    raise RuntimeError(
        "Backend server startup timed out"
    )


def forward_bytes(source, destination):

    total = 0

    try:

        while True:

            data = source.recv(65536)

            if not data:

                break

            destination.sendall(data)

            total += len(data)

    finally:

        try:

            destination.shutdown(
                socket.SHUT_WR
            )

        except OSError:

            pass

    return total


def relay_once(listener, backend_port):

    listener.settimeout(15)

    client_socket, _ = listener.accept()

    with client_socket:

        client_socket.settimeout(15)

        with connect_backend(
            backend_port
        ) as server_socket:

            server_socket.settimeout(15)

            with ThreadPoolExecutor(
                max_workers=2
            ) as executor:

                outgoing = executor.submit(
                    forward_bytes,
                    client_socket,
                    server_socket,
                )

                incoming = executor.submit(
                    forward_bytes,
                    server_socket,
                    client_socket,
                )

                client_bytes = outgoing.result(
                    timeout=20
                )

                server_bytes = incoming.result(
                    timeout=20
                )

    return {
        "client_to_server_bytes": client_bytes,
        "server_to_client_bytes": server_bytes,
        "total_protocol_bytes": (
            client_bytes + server_bytes
        ),
    }


def measure_once(algorithm):

    policy = single_algorithm_policy(
        algorithm
    )

    backend_port = free_port()

    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM,
    ) as listener:

        listener.bind((HOST, 0))

        listener.listen(1)

        relay_port = listener.getsockname()[1]

        with ThreadPoolExecutor(
            max_workers=2
        ) as executor:

            server_future = executor.submit(
                run_server_once,
                HOST,
                backend_port,
                [algorithm],
                policy,
            )

            relay_future = executor.submit(
                relay_once,
                listener,
                backend_port,
            )

            client_result = request_negotiation(
                HOST,
                relay_port,
                [algorithm],
                policy,
            )

            server_result = server_future.result(
                timeout=20
            )

            sizes = relay_future.result(
                timeout=20
            )

    for result in (
        client_result,
        server_result,
    ):

        if result.get("status") != "SUCCESS":

            raise RuntimeError(
                f"Handshake failed: {result}"
            )

        if result.get(
            "selected_algorithm"
        ) != algorithm:

            raise RuntimeError(
                "Unexpected algorithm selection"
            )

    return sizes


def main(iterations=10):

    if iterations <= 0:

        raise ValueError(
            "Iterations must be positive"
        )

    raw_rows = []

    summary_rows = []

    algorithms = available_algorithms()

    for algorithm in algorithms:

        family = get_algorithm(
            algorithm
        )["family"]

        observations = []

        for index in range(iterations):

            result = measure_once(
                algorithm
            )

            observations.append(result)

            raw_rows.append(
                {
                    "algorithm": algorithm,
                    "family": family,
                    "iteration": index + 1,
                    **result,
                }
            )

        summary = {
            "algorithm": algorithm,
            "family": family,
            "iterations": iterations,
        }

        for field in (
            "client_to_server_bytes",
            "server_to_client_bytes",
            "total_protocol_bytes",
        ):

            values = [
                row[field]
                for row in observations
            ]

            summary[f"mean_{field}"] = (
                sum(values) / len(values)
            )

            summary[f"min_{field}"] = min(values)

            summary[f"max_{field}"] = max(values)

        summary_rows.append(summary)

        print(
            f"{algorithm:30} "
            f"Total: "
            f"{summary['mean_total_protocol_bytes']:.1f} bytes"
        )

    write_csv(
        RAW_DIR / "network_overhead.csv",
        raw_rows,
    )

    write_csv(
        SUMMARY_DIR / "network_overhead_summary.csv",
        summary_rows,
    )

    print("\nNetwork overhead benchmark completed")

    print("Observations:", len(raw_rows))

    print("Summary records:", len(summary_rows))


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--iterations",
        type=int,
        default=10,
    )

    args = parser.parse_args()

    main(
        iterations=args.iterations
    )