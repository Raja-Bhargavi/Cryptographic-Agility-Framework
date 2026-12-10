"""Randomized interleaved key-establishment benchmark."""

import argparse
import math
import random

from core.provider_manager import available_algorithms
from core.algorithm_registry import get_algorithm

from benchmarks.benchmark_providers import benchmark_exchange

from benchmarks.common import (
    RAW_DIR,
    SUMMARY_DIR,
    record_measurements,
    write_csv,
    print_summary,
)


def measure_once(algorithm):

    observation = benchmark_exchange(algorithm)

    elapsed = float(
        observation["key_establishment_ms"]
    )

    if not math.isfinite(elapsed) or elapsed <= 0:

        raise RuntimeError(
            f"Invalid measurement for {algorithm}"
        )

    return elapsed


def main(
    iterations=300,
    warmup=20,
    seed=42,
):

    if iterations <= 0 or warmup < 0:

        raise ValueError(
            "Invalid benchmark configuration"
        )

    algorithms = sorted(
        available_algorithms()
    )

    if len(algorithms) != 13:

        raise RuntimeError(
            f"Expected 13 available algorithms, "
            f"found {len(algorithms)}"
        )

    rng = random.Random(seed)

    observations = {
        algorithm: []
        for algorithm in algorithms
    }

    order_rows = []

    print("=" * 70)
    print("INTERLEAVED PROVIDER BENCHMARK")
    print("Algorithms:", len(algorithms))
    print("Iterations:", iterations)
    print("Warmup:", warmup)
    print("Seed:", seed)

    for index in range(
        warmup + iterations
    ):

        order = list(algorithms)

        rng.shuffle(order)

        for position, algorithm in enumerate(
            order,
            start=1,
        ):

            elapsed = measure_once(
                algorithm
            )

            if index >= warmup:

                observations[algorithm].append(
                    elapsed
                )

                order_rows.append(
                    {
                        "round": index - warmup + 1,
                        "position": position,
                        "algorithm": algorithm,
                        "elapsed_ms": elapsed,
                    }
                )

        if index + 1 == warmup:

            print("Warmup completed")

        if index >= warmup:

            completed = index - warmup + 1

            if (
                completed % 50 == 0
                or completed == iterations
            ):

                print(
                    f"Completed {completed}/{iterations} rounds"
                )

    raw_rows = []
    summary_rows = []

    for algorithm in algorithms:

        metadata = {
            "algorithm": algorithm,
            "family": get_algorithm(
                algorithm
            )["family"],
            "operation": "key_establishment",
            "method": "randomized_interleaved",
            "seed": seed,
        }

        values = observations[algorithm]

        record_measurements(
            raw_rows,
            summary_rows,
            metadata,
            values,
        )

        print_summary(
            algorithm,
            values,
        )

    write_csv(
        RAW_DIR / "interleaved_provider_timings.csv",
        raw_rows,
    )

    write_csv(
        RAW_DIR / "interleaved_execution_order.csv",
        order_rows,
    )

    write_csv(
        SUMMARY_DIR / "interleaved_provider_summary.csv",
        summary_rows,
    )

    print("\nInterleaved benchmark completed")
    print("Observations:", len(raw_rows))
    print("Algorithms:", len(summary_rows))


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--iterations",
        type=int,
        default=300,
    )

    parser.add_argument(
        "--warmup",
        type=int,
        default=20,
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