"""Common utilities for reproducible benchmarking."""

import csv
import json
import math
import statistics

from pathlib import Path
from time import perf_counter_ns


PROJECT_ROOT = Path(__file__).resolve().parents[1]

RESULTS_DIR = PROJECT_ROOT / "results"

RAW_DIR = RESULTS_DIR / "raw"

SUMMARY_DIR = RESULTS_DIR / "summary"

FIGURES_DIR = RESULTS_DIR / "figures"


DEFAULT_ITERATIONS = 100

DEFAULT_WARMUP = 10


def prepare_directories():

    for directory in (
        RAW_DIR,
        SUMMARY_DIR,
        FIGURES_DIR,
    ):

        directory.mkdir(
            parents=True,
            exist_ok=True,
        )


def measure(
    operation,
    iterations=DEFAULT_ITERATIONS,
    warmup=DEFAULT_WARMUP,
):

    if iterations <= 0:

        raise ValueError(
            "Iterations must be positive"
        )

    if warmup < 0:

        raise ValueError(
            "Warmup cannot be negative"
        )

    for _ in range(warmup):

        operation()

    measurements = []

    for _ in range(iterations):

        start = perf_counter_ns()

        operation()

        end = perf_counter_ns()

        elapsed_ms = (
            end - start
        ) / 1_000_000

        measurements.append(
            elapsed_ms
        )

    return measurements


def percentile(values, percent):

    if not values:

        raise ValueError(
            "No measurements available"
        )

    if not 0 <= percent <= 100:

        raise ValueError(
            "Percentile must be between 0 and 100"
        )

    ordered = sorted(values)

    position = (
        len(ordered) - 1
    ) * percent / 100

    lower = math.floor(position)

    upper = math.ceil(position)

    if lower == upper:

        return ordered[lower]

    fraction = position - lower

    return (
        ordered[lower]
        + fraction
        * (
            ordered[upper]
            - ordered[lower]
        )
    )


def summarize(values):

    if not values:

        raise ValueError(
            "Cannot summarize empty measurements"
        )

    return {
        "iterations": len(values),
        "min_ms": min(values),
        "max_ms": max(values),
        "mean_ms": statistics.mean(values),
        "median_ms": statistics.median(values),
        "stddev_ms": (
            statistics.stdev(values)
            if len(values) > 1
            else 0.0
        ),
        "p95_ms": percentile(values, 95),
    }


def write_csv(path, rows):

    rows = list(rows)

    if not rows:

        raise ValueError(
            "Cannot export empty results"
        )

    path = Path(path)

    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with path.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=list(rows[0]),
        )

        writer.writeheader()

        writer.writerows(rows)


def write_json(path, data):

    path = Path(path)

    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with path.open(
        "w",
        encoding="utf-8",
    ) as file:

        json.dump(
            data,
            file,
            indent=4,
        )


def record_measurements(
    raw_rows,
    summary_rows,
    metadata,
    values,
):

    for index, value in enumerate(
        values,
        start=1,
    ):

        raw_rows.append(
            {
                **metadata,
                "iteration": index,
                "elapsed_ms": value,
            }
        )

    summary_rows.append(
        {
            **metadata,
            **summarize(values),
        }
    )


def print_summary(label, values):

    result = summarize(values)

    print(
        f"{label:40} "
        f"Mean: {result['mean_ms']:10.4f} ms | "
        f"Median: {result['median_ms']:10.4f} ms | "
        f"P95: {result['p95_ms']:10.4f} ms"
    )