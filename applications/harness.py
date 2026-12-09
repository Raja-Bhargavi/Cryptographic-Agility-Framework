"""Shared encrypted communication harness for applications."""

import socket
import time

from concurrent.futures import ThreadPoolExecutor

from crypto_agility import SecureClient, SecureServer

from applications.business import HANDLERS


CAPABILITIES = [
    "X25519",
    "ML-KEM-768",
    "HYBRID-X25519-MLKEM768",
]

AEADS = (
    "AES-256-GCM",
    "CHACHA20-POLY1305",
)


def make_policy(
    capabilities,
    mode="PQC_PREFERRED",
):

    return {
        "mode": mode,
        "allowed": list(capabilities),
        "preference": list(capabilities),
    }


def endpoints(
    *,
    legacy=False,
    log_path="logs/application_demo.jsonl",
):

    client_capabilities = list(CAPABILITIES)

    if legacy:

        server_capabilities = ["X25519"]

    else:

        server_capabilities = list(CAPABILITIES)

    client = SecureClient(
        client_capabilities,
        make_policy(client_capabilities),
        log_path,
    )

    server = SecureServer(
        server_capabilities,
        make_policy(server_capabilities),
        log_path,
    )

    return client, server


def get_free_port():

    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM,
    ) as sock:

        sock.bind(("127.0.0.1", 0))

        return sock.getsockname()[1]


def exchange(
    client,
    server,
    application,
    payload,
    *,
    client_aeads=AEADS,
    server_aeads=AEADS,
):

    if application not in HANDLERS:

        raise ValueError(
            f"Unknown application: {application}"
        )

    handler = HANDLERS[application]

    if client.get_effective_policy() is None:

        return {
            "status": "REJECTED",
            "reason": "Client security policy blocks communication",
        }

    if server.get_effective_policy() is None:

        return {
            "status": "REJECTED",
            "reason": "Server security policy blocks communication",
        }

    client_blocked = set(
        client.get_blocked_algorithms()
    )

    server_blocked = set(
        server.get_blocked_algorithms()
    )

    client_aeads = tuple(
        algorithm
        for algorithm in client_aeads
        if algorithm not in client_blocked
    )

    server_aeads = tuple(
        algorithm
        for algorithm in server_aeads
        if algorithm not in server_blocked
    )

    if not client_aeads or not server_aeads:

        return {
            "status": "REJECTED",
            "reason": "No permitted authenticated encryption algorithm",
        }

    host = "127.0.0.1"

    port = get_free_port()

    with ThreadPoolExecutor(
        max_workers=1
    ) as executor:

        future = executor.submit(
            server.serve_request,
            host,
            port,
            handler,
            aeads=server_aeads,
        )

        for attempt in range(100):

            try:

                response = client.request(
                    host,
                    port,
                    payload,
                    aeads=client_aeads,
                )

                break

            except ConnectionRefusedError:

                if future.done():

                    result = future.result()

                    return {
                        "status": result.get(
                            "status",
                            "FAILED",
                        ),
                        "reason": result.get(
                            "reason",
                            "Server stopped",
                        ),
                    }

                if attempt == 99:

                    return {
                        "status": "FAILED",
                        "reason": "Server startup timeout",
                    }

                time.sleep(0.05)

            except RuntimeError as exc:

                result = future.result(
                    timeout=20
                )

                status = result.get(
                    "status",
                    "FAILED",
                )

                return {
                    "status": (
                        "REJECTED"
                        if status == "REJECTED"
                        else "FAILED"
                    ),
                    "reason": str(exc),
                }

        result = future.result(
            timeout=20
        )

    return {
        "status": result["status"],
        "algorithm": result.get(
            "selected_algorithm"
        ),
        "aead": result.get(
            "selected_aead"
        ),
        "key_confirmation": result.get(
            "key_confirmation"
        ),
        "response": response,
    }