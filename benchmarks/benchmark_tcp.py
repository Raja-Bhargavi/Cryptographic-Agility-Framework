"""Benchmark authenticated TCP handshake performance."""

import argparse
import random

from core.provider_manager import available_algorithms
from core.algorithm_registry import get_algorithm

from benchmarks.network_harness import handshake_once

from benchmarks.common import (
    RAW_DIR,
    SUMMARY_DIR,
    record_measurements,
    write_csv,
    print_summary,
)


def main(
    iterations=100,
    warmup=10,
    algorithms=None,
    seed=42,
):

    if iterations <= 0 or warmup < 0:

        raise ValueError(
            "Invalid benchmark configuration"
        )

    available = available_algorithms()

    if algorithms is None:

        algorithms = available

    if not algorithms:

        raise ValueError(
            "No algorithms selected"
        )

    unavailable = set(
        algorithms
    ) - set(available)

    if unavailable:

        raise RuntimeError(
            f"Unavailable algorithms: {unavailable}"
        )

    rng = random.Random(seed)

    observations = {
        algorithm: []
        for algorithm in algorithms
    }

    print("=" * 70)

    print("AUTHENTICATED TCP HANDSHAKE BENCHMARK")

    print("Algorithms:", len(algorithms))

    print("Iterations:", iterations)

    print("Warmup:", warmup)

    print("Randomization seed:", seed)

    print("\nRunning warmup...")

    for _ in range(warmup):

        order = list(algorithms)

        rng.shuffle(order)

        for algorithm in order:

            handshake_once(algorithm)

    print("Warmup completed")

    for index in range(iterations):

        order = list(algorithms)

        rng.shuffle(order)

        for algorithm in order:

            result = handshake_once(
                algorithm
            )

            observations[algorithm].append(
                {
                    "round": index + 1,
                    "elapsed_ms": result["elapsed_ms"],
                    "startup_retries": result[
                        "startup_retries"
                    ],
                }
            )

        if (
            (index + 1) % 10 == 0
            or index + 1 == iterations
        ):

            print(
                f"Completed {index + 1}/{iterations} rounds"
            )

    raw_rows = []

    summary_rows = []

    startup_rows = []

    for algorithm in algorithms:

        family = get_algorithm(
            algorithm
        )["family"]

        values = [
            item["elapsed_ms"]
            for item in observations[algorithm]
        ]

        record_measurements(
            raw_rows,
            summary_rows,
            {
                "algorithm": algorithm,
                "family": family,
                "operation": "tcp_handshake",
            },
            values,
        )

        for item in observations[algorithm]:

            startup_rows.append(
                {
                    "algorithm": algorithm,
                    "round": item["round"],
                    "startup_retries": item[
                        "startup_retries"
                    ],
                }
            )

        print_summary(
            algorithm,
            values,
        )

    write_csv(
        RAW_DIR / "tcp_timings.csv",
        raw_rows,
    )

    write_csv(
        SUMMARY_DIR / "tcp_summary.csv",
        summary_rows,
    )

    write_csv(
        RAW_DIR / "tcp_startup_retries.csv",
        startup_rows,
    )

    print("\nTCP benchmark completed")

    print(
        "Timing observations:",
        len(raw_rows),
    )

    print(
        "Summary records:",
        len(summary_rows),
    )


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
        "--algorithms",
        nargs="+",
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
        algorithms=args.algorithms,
        seed=args.seed,
    )