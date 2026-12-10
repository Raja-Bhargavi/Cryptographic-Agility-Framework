"""Benchmark classical, PQC and hybrid providers."""

import argparse

from time import perf_counter_ns

from core.provider_manager import (
    get_provider,
    available_algorithms,
)

from core.algorithm_registry import (
    get_algorithm,
)

from benchmarks.common import (
    RAW_DIR,
    SUMMARY_DIR,
    DEFAULT_ITERATIONS,
    DEFAULT_WARMUP,
    measure,
    write_csv,
    record_measurements,
    print_summary,
)


def elapsed_ms(start, end):

    return (
        end - start
    ) / 1_000_000


def material_size(value):

    if isinstance(
        value,
        (bytes, bytearray),
    ):

        return len(value)

    if isinstance(value, dict):

        return sum(
            material_size(item)
            for item in value.values()
        )

    if isinstance(
        value,
        (list, tuple),
    ):

        return sum(
            material_size(item)
            for item in value
        )

    raise TypeError(
        f"Unsupported material type: {type(value)}"
    )


def benchmark_exchange(algorithm):

    client = get_provider(algorithm)

    server = get_provider(algorithm)

    state = None

    try:

        start = perf_counter_ns()

        share, state = client.client_start()

        after_start = perf_counter_ns()

        response, server_key = (
            server.server_respond(share)
        )

        after_response = perf_counter_ns()

        client_key = client.client_finish(
            response,
            state,
        )

        after_finish = perf_counter_ns()

        if client_key != server_key:

            raise RuntimeError(
                f"Key mismatch: {algorithm}"
            )

        return {
            "client_start_ms": elapsed_ms(
                start,
                after_start,
            ),

            "server_respond_ms": elapsed_ms(
                after_start,
                after_response,
            ),

            "client_finish_ms": elapsed_ms(
                after_response,
                after_finish,
            ),

            "key_establishment_ms": elapsed_ms(
                start,
                after_finish,
            ),

            "client_share_bytes": material_size(
                share
            ),

            "server_response_bytes": material_size(
                response
            ),

            "derived_key_bytes": len(
                client_key
            ),
        }

    finally:

        if state is not None:

            client.cleanup(state)


def benchmark_algorithm(
    algorithm,
    iterations,
    warmup,
):

    metadata = get_algorithm(algorithm)

    family = metadata["family"]

    print("\n" + "=" * 70)

    print(
        f"Algorithm: {algorithm}"
    )

    print(
        f"Family: {family}"
    )

    initialization = measure(
        lambda: get_provider(algorithm),
        iterations=iterations,
        warmup=warmup,
    )

    for _ in range(warmup):

        benchmark_exchange(algorithm)

    observations = []

    for _ in range(iterations):

        observations.append(
            benchmark_exchange(algorithm)
        )

    measurements = {
        "provider_initialization": initialization,
    }

    stages = (
        "client_start_ms",
        "server_respond_ms",
        "client_finish_ms",
        "key_establishment_ms",
    )

    for stage in stages:

        measurements[
            stage.removesuffix("_ms")
        ] = [
            item[stage]
            for item in observations
        ]

    for operation, values in measurements.items():

        print_summary(
            operation,
            values,
        )

    size_rows = []

    for index, item in enumerate(
        observations,
        start=1,
    ):

        size_rows.append(
            {
                "algorithm": algorithm,
                "family": family,
                "iteration": index,

                "client_share_bytes": (
                    item["client_share_bytes"]
                ),

                "server_response_bytes": (
                    item["server_response_bytes"]
                ),

                "total_material_bytes": (
                    item["client_share_bytes"]
                    + item["server_response_bytes"]
                ),

                "derived_key_bytes": (
                    item["derived_key_bytes"]
                ),
            }
        )

    print(
        "Client share:",
        size_rows[0]["client_share_bytes"],
        "bytes",
    )

    print(
        "Server response:",
        size_rows[0]["server_response_bytes"],
        "bytes",
    )

    return family, measurements, size_rows


def main(
    iterations=DEFAULT_ITERATIONS,
    warmup=DEFAULT_WARMUP,
    algorithms=None,
):

    if iterations <= 0 or warmup < 0:

        raise ValueError(
            "Invalid benchmark configuration"
        )

    available = available_algorithms()

    if algorithms is None:

        algorithms = available

    unavailable = set(
        algorithms
    ) - set(available)

    if unavailable:

        raise RuntimeError(
            f"Unavailable algorithms: {unavailable}"
        )

    raw_rows = []

    summary_rows = []

    material_rows = []

    print("=" * 70)

    print(
        "CRYPTOGRAPHIC PROVIDER BENCHMARK"
    )

    print(
        f"Measured iterations: {iterations}"
    )

    print(
        f"Warmup iterations: {warmup}"
    )

    print(
        f"Algorithms: {len(algorithms)}"
    )

    for algorithm in algorithms:

        family, measurements, sizes = (
            benchmark_algorithm(
                algorithm,
                iterations,
                warmup,
            )
        )

        material_rows.extend(sizes)

        for operation, values in measurements.items():

            record_measurements(
                raw_rows,
                summary_rows,
                {
                    "algorithm": algorithm,
                    "family": family,
                    "operation": operation,
                },
                values,
            )

    write_csv(
        RAW_DIR / "provider_timings.csv",
        raw_rows,
    )

    write_csv(
        SUMMARY_DIR / "provider_summary.csv",
        summary_rows,
    )

    write_csv(
        RAW_DIR / "key_material_sizes.csv",
        material_rows,
    )

    print("\n" + "=" * 70)

    print("Provider benchmark completed")

    print(
        "Timing observations:",
        len(raw_rows),
    )

    print(
        "Summary records:",
        len(summary_rows),
    )

    print(
        "Material observations:",
        len(material_rows),
    )


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--iterations",
        type=int,
        default=DEFAULT_ITERATIONS,
    )

    parser.add_argument(
        "--warmup",
        type=int,
        default=DEFAULT_WARMUP,
    )

    parser.add_argument(
        "--algorithms",
        nargs="+",
    )

    args = parser.parse_args()

    main(
        iterations=args.iterations,
        warmup=args.warmup,
        algorithms=args.algorithms,
    )