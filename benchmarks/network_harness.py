"""Reusable localhost TCP benchmarking infrastructure."""

import socket
import time

from concurrent.futures import ThreadPoolExecutor
from time import perf_counter_ns

from client.client import request_negotiation
from server.server import run_server_once


HOST = "127.0.0.1"


def free_port():

    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM,
    ) as sock:

        sock.bind((HOST, 0))

        return sock.getsockname()[1]


def single_algorithm_policy(algorithm):

    return {
        "mode": "PQC_PREFERRED",
        "allowed": [algorithm],
        "preference": [algorithm],
    }


def run_exchange(
    client_operation,
    server_operation,
):

    port = free_port()

    with ThreadPoolExecutor(
        max_workers=1
    ) as executor:

        future = executor.submit(
            server_operation,
            HOST,
            port,
        )

        for attempt in range(100):

            if future.done():

                raise RuntimeError(
                    f"Server terminated before connection: "
                    f"{future.result()}"
                )

            start = perf_counter_ns()

            try:

                client_result = client_operation(
                    HOST,
                    port,
                )

            except ConnectionRefusedError:

                time.sleep(0.005)

                continue

            end = perf_counter_ns()

            server_result = future.result(
                timeout=15
            )

            return {
                "elapsed_ms": (
                    end - start
                ) / 1_000_000,

                "client_result": client_result,

                "server_result": server_result,

                "startup_retries": attempt,
            }

        raise RuntimeError(
            "Server startup timed out"
        )


def handshake_once(algorithm):

    policy = single_algorithm_policy(
        algorithm
    )

    def client_operation(host, port):

        return request_negotiation(
            host,
            port,
            [algorithm],
            policy,
        )

    def server_operation(host, port):

        return run_server_once(
            host,
            port,
            [algorithm],
            policy,
        )

    observation = run_exchange(
        client_operation,
        server_operation,
    )

    for endpoint in (
        "client_result",
        "server_result",
    ):

        result = observation[endpoint]

        if result.get("status") != "SUCCESS":

            raise RuntimeError(
                f"{endpoint} failed: {result}"
            )

        if result.get(
            "selected_algorithm"
        ) != algorithm:

            raise RuntimeError(
                f"{endpoint} selected unexpected algorithm"
            )

    return observation