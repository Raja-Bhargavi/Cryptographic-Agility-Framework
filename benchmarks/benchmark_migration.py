"""Evaluate threat-driven migration and provider resilience."""

import argparse
import random

from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns
from unittest.mock import patch

from client.threat_aware_client import ThreatAwareClient
from server.threat_aware_server import ThreatAwareServer

from core.advisory_loader import get_advisory
from core.provider_errors import ProviderUnavailableError

from benchmarks.network_harness import run_exchange

from benchmarks.common import (
    RAW_DIR,
    SUMMARY_DIR,
    record_measurements,
    write_csv,
    print_summary,
)


CLASSICAL = "X25519"
PQC = "ML-KEM-768"
HYBRID = "HYBRID-X25519-MLKEM768"

CAPABILITIES = [
    CLASSICAL,
    PQC,
    HYBRID,
]

SCENARIOS = [
    "threat_migration",
    "legacy_rejection",
    "unauthorized_advisory",
    "provider_fallback",
    "strict_pqc_rejection",
    "provider_recovery",
]


def make_policy(
    algorithms,
    mode="PQC_PREFERRED",
):

    return {
        "mode": mode,
        "allowed": list(algorithms),
        "preference": list(algorithms),
    }


def simulated_provider_failure():

    return patch(
        "providers.pqc.load_oqs",
        side_effect=ProviderUnavailableError(
            "liboqs",
            "Controlled benchmark dependency failure",
        ),
    )


def make_endpoints(
    scenario,
    log_path,
):

    if scenario == "strict_pqc_rejection":

        client_capabilities = [PQC]
        server_capabilities = [PQC]

        client_policy = make_policy(
            [PQC],
            "PQC_ONLY",
        )

        server_policy = make_policy(
            [PQC],
            "PQC_ONLY",
        )

    elif scenario == "legacy_rejection":

        client_capabilities = CAPABILITIES

        server_capabilities = [CLASSICAL]

        client_policy = make_policy(
            CAPABILITIES
        )

        server_policy = make_policy(
            [CLASSICAL]
        )

    else:

        if scenario in (
            "provider_fallback",
            "provider_recovery",
        ):

            order = [
                PQC,
                HYBRID,
                CLASSICAL,
            ]

        else:

            order = list(CAPABILITIES)

        client_capabilities = list(order)

        server_capabilities = list(order)

        client_policy = make_policy(order)

        server_policy = make_policy(order)

    client = ThreatAwareClient(
        client_capabilities,
        client_policy,
        log_path=log_path,
    )

    server = ThreatAwareServer(
        server_capabilities,
        server_policy,
        log_path=log_path,
    )

    return client, server


def connect_once(client, server):

    return run_exchange(
        client.connect,
        server.serve_once,
    )


def validate_connection(
    observation,
    expected_status,
    expected_algorithm=None,
):

    for endpoint in (
        "client_result",
        "server_result",
    ):

        result = observation[endpoint]

        if result.get(
            "status"
        ) != expected_status:

            raise RuntimeError(
                f"{endpoint}: unexpected status "
                f"{result.get('status')}"
            )

        if expected_status == "SUCCESS":

            if result.get(
                "selected_algorithm"
            ) != expected_algorithm:

                raise RuntimeError(
                    f"{endpoint}: unexpected algorithm"
                )


def migration_once(scenario):

    if scenario not in SCENARIOS:

        raise ValueError(
            "Unknown migration scenario"
        )

    with TemporaryDirectory() as directory:

        log_path = (
            Path(directory)
            / "migration.jsonl"
        )

        client, server = make_endpoints(
            scenario,
            log_path,
        )

        response_ms = None

        if scenario == "provider_recovery":

            with simulated_provider_failure():

                initial = connect_once(
                    client,
                    server,
                )

            initial_algorithm = CLASSICAL

            validate_connection(
                initial,
                "SUCCESS",
                CLASSICAL,
            )

            final = connect_once(
                client,
                server,
            )

            expected_status = "SUCCESS"

            expected_algorithm = PQC

        else:

            initial = connect_once(
                client,
                server,
            )

            if scenario in (
                "provider_fallback",
                "strict_pqc_rejection",
            ):

                initial_algorithm = PQC

            else:

                initial_algorithm = CLASSICAL

            validate_connection(
                initial,
                "SUCCESS",
                initial_algorithm,
            )

            if scenario in (
                "threat_migration",
                "legacy_rejection",
                "unauthorized_advisory",
            ):

                event = get_advisory(
                    "SIM-001"
                )

                authorized = (
                    scenario
                    != "unauthorized_advisory"
                )

                start = perf_counter_ns()

                client.process_threat(
                    event,
                    authorized=authorized,
                )

                response_ms = (
                    perf_counter_ns() - start
                ) / 1_000_000

                final = connect_once(
                    client,
                    server,
                )

                if scenario == "threat_migration":

                    expected_status = "SUCCESS"

                    expected_algorithm = PQC

                elif scenario == "legacy_rejection":

                    expected_status = "REJECTED"

                    expected_algorithm = None

                else:

                    expected_status = "SUCCESS"

                    expected_algorithm = CLASSICAL

            else:

                with simulated_provider_failure():

                    final = connect_once(
                        client,
                        server,
                    )

                if scenario == "provider_fallback":

                    expected_status = "SUCCESS"

                    expected_algorithm = CLASSICAL

                else:

                    expected_status = "REJECTED"

                    expected_algorithm = None

        validate_connection(
            final,
            expected_status,
            expected_algorithm,
        )

        reconnect_ms = final["elapsed_ms"]

        return {
            "scenario": scenario,
            "initial_algorithm": initial_algorithm,
            "final_algorithm": (
                expected_algorithm or "NONE"
            ),
            "final_status": expected_status,
            "initial_connection_ms": initial["elapsed_ms"],
            "threat_response_ms": response_ms,
            "reconnect_ms": reconnect_ms,
            "combined_ms": (
                (response_ms or 0)
                + reconnect_ms
            ),
            "correct_outcome": True,
        }


def main(
    iterations=100,
    warmup=5,
    seed=42,
):

    if iterations <= 0 or warmup < 0:

        raise ValueError(
            "Invalid iteration configuration"
        )

    rng = random.Random(seed)

    observations = {
        scenario: []
        for scenario in SCENARIOS
    }

    print("=" * 70)
    print("THREAT RESPONSE AND MIGRATION BENCHMARK")

    for index in range(
        iterations + warmup
    ):

        order = list(SCENARIOS)

        rng.shuffle(order)

        for scenario in order:

            result = migration_once(
                scenario
            )

            if index >= warmup:

                observations[scenario].append(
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
    outcome_rows = []
    detailed_rows = []

    for scenario, results in observations.items():

        metadata = {
            "scenario": scenario,
            "initial_algorithm": results[0][
                "initial_algorithm"
            ],
            "final_algorithm": results[0][
                "final_algorithm"
            ],
            "final_status": results[0][
                "final_status"
            ],
        }

        for operation in (
            "initial_connection_ms",
            "threat_response_ms",
            "reconnect_ms",
            "combined_ms",
        ):

            values = [
                result[operation]
                for result in results
                if result[operation] is not None
            ]

            if not values:

                continue

            record_measurements(
                raw_rows,
                summary_rows,
                {
                    **metadata,
                    "operation": operation,
                },
                values,
            )

            print_summary(
                f"{scenario} | {operation}",
                values,
            )

        outcome_rows.append(
            {
                **metadata,
                "iterations": len(results),
                "correct_outcomes": sum(
                    result["correct_outcome"]
                    for result in results
                ),
            }
        )

        for index, result in enumerate(
            results,
            start=1,
        ):

            detailed_rows.append(
                {
                    "iteration": index,
                    **result,
                }
            )

    write_csv(
        RAW_DIR / "migration_timings.csv",
        raw_rows,
    )

    write_csv(
        RAW_DIR / "migration_details.csv",
        detailed_rows,
    )

    write_csv(
        SUMMARY_DIR / "migration_summary.csv",
        summary_rows,
    )

    write_csv(
        SUMMARY_DIR / "migration_outcomes.csv",
        outcome_rows,
    )

    print("\nMigration benchmark completed")
    print("Scenario executions:", len(detailed_rows))
    print("Timing observations:", len(raw_rows))
    print("Summary records:", len(summary_rows))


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
        default=5,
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