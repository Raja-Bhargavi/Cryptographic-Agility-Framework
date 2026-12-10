"""End-to-end encrypted application performance evaluation."""

import argparse
import json
import random

from applications.business import (
    HANDLERS,
    sample_payload,
)

from client.client import request_negotiation
from server.server import run_server_once

from benchmarks.network_harness import (
    run_exchange,
    single_algorithm_policy,
)

from benchmarks.common import (
    RAW_DIR,
    SUMMARY_DIR,
    record_measurements,
    write_csv,
    print_summary,
)


ALGORITHMS = [
    "X25519",
    "ML-KEM-768",
    "HYBRID-X25519-MLKEM768",
]

AEADS = [
    "AES-256-GCM",
    "CHACHA20-POLY1305",
]


def application_once(
    application,
    algorithm,
    aead,
):

    handler = HANDLERS[application]

    payload = sample_payload(application)

    expected_response = handler(payload)

    encoded_payload = json.dumps(
        payload
    ).encode("utf-8")

    policy = single_algorithm_policy(
        algorithm
    )

    def application_handler(data):

        decoded = json.loads(data)

        response = handler(decoded)

        return json.dumps(
            response
        ).encode("utf-8")

    def client_operation(host, port):

        return request_negotiation(
            host,
            port,
            [algorithm],
            policy,
            application_data=encoded_payload,
            aeads=[aead],
        )

    def server_operation(host, port):

        return run_server_once(
            host,
            port,
            [algorithm],
            policy,
            application_handler=application_handler,
            aeads=[aead],
        )

    observation = run_exchange(
        client_operation,
        server_operation,
    )

    client = observation["client_result"]

    server = observation["server_result"]

    for result in (client, server):

        if result.get("status") != "SUCCESS":

            raise RuntimeError(
                "Application connection failed"
            )

        if result.get(
            "selected_algorithm"
        ) != algorithm:

            raise RuntimeError(
                "Unexpected key-establishment algorithm"
            )

        if result.get(
            "selected_aead"
        ) != aead:

            raise RuntimeError(
                "Unexpected symmetric algorithm"
            )

        if result.get(
            "application_status"
        ) != "SUCCESS":

            raise RuntimeError(
                "Application exchange failed"
            )

    response = json.loads(
        client["application_response"]
    )

    if response != expected_response:

        raise RuntimeError(
            "Application response mismatch"
        )

    return {
        "elapsed_ms": observation["elapsed_ms"],
        "payload_bytes": len(encoded_payload),
        "response_bytes": len(
            client["application_response"]
        ),
        "response_correct": True,
        "response": response,
    }


def main(
    iterations=100,
    warmup=10,
    seed=42,
):

    if iterations <= 0 or warmup < 0:

        raise ValueError(
            "Invalid iteration configuration"
        )

    configurations = [
        (application, algorithm, aead)
        for application in HANDLERS
        for algorithm in ALGORITHMS
        for aead in AEADS
    ]

    observations = {
        config: []
        for config in configurations
    }

    rng = random.Random(seed)

    print("=" * 70)
    print("APPLICATION PERFORMANCE BENCHMARK")
    print("Configurations:", len(configurations))
    print("Iterations:", iterations)
    print("Warmup:", warmup)

    for index in range(
        warmup + iterations
    ):

        order = list(configurations)

        rng.shuffle(order)

        for config in order:

            result = application_once(
                *config
            )

            if index >= warmup:

                observations[config].append(
                    result
                )

        if index + 1 == warmup:

            print("Warmup completed")

        if index >= warmup:

            completed = index - warmup + 1

            if (
                completed % 10 == 0
                or completed == iterations
            ):

                print(
                    f"Completed {completed}/{iterations} rounds"
                )

    raw_rows = []
    summary_rows = []
    correctness_rows = []

    for config, results in observations.items():

        application, algorithm, aead = config

        metadata = {
            "application": application,
            "algorithm": algorithm,
            "aead": aead,
            "payload_bytes": results[0]["payload_bytes"],
            "response_bytes": results[0]["response_bytes"],
        }

        values = [
            result["elapsed_ms"]
            for result in results
        ]

        record_measurements(
            raw_rows,
            summary_rows,
            metadata,
            values,
        )

        correctness_rows.append(
            {
                **metadata,
                "iterations": len(results),
                "correct_responses": sum(
                    result["response_correct"]
                    for result in results
                ),
            }
        )

        print_summary(
            f"{application} | {algorithm} | {aead}",
            values,
        )

    write_csv(
        RAW_DIR / "application_timings.csv",
        raw_rows,
    )

    write_csv(
        SUMMARY_DIR / "application_summary.csv",
        summary_rows,
    )

    write_csv(
        SUMMARY_DIR / "application_correctness.csv",
        correctness_rows,
    )

    print("\nApplication benchmark completed")
    print("Observations:", len(raw_rows))
    print("Configurations:", len(summary_rows))


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--iterations",
        type=int,
        default=100,
    )

    parser.add_argument(
        "--warmup",
        type=int,
        default=10,
    )

    parser.add_argument(
        "--seed",
        type=int,
        default=42,
    )

    args = parser.parse_args()

    main(
        iterations=args.iterations,
        warmup=args.warmup,
        seed=args.seed,
    )