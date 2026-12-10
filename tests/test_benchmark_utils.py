"""Tests for benchmark measurement utilities."""

import csv
import json

import pytest

from benchmarks.common import (
    measure,
    percentile,
    summarize,
    write_csv,
    write_json,
)

from benchmarks.benchmark_providers import (
    material_size,
)


def test_measurement_count():

    calls = []

    def operation():

        calls.append(True)

    values = measure(
        operation,
        iterations=5,
        warmup=2,
    )

    assert len(values) == 5

    assert len(calls) == 7

    assert all(
        value >= 0
        for value in values
    )


def test_invalid_iterations():

    with pytest.raises(ValueError):

        measure(
            lambda: None,
            iterations=0,
        )


def test_invalid_warmup():

    with pytest.raises(ValueError):

        measure(
            lambda: None,
            warmup=-1,
        )


def test_summary_statistics():

    result = summarize(
        [1, 2, 3, 4, 5]
    )

    assert result["iterations"] == 5

    assert result["min_ms"] == 1

    assert result["max_ms"] == 5

    assert result["mean_ms"] == 3

    assert result["median_ms"] == 3

    assert result["p95_ms"] == pytest.approx(
        4.8
    )


def test_percentile_boundaries():

    values = [1, 2, 3, 4, 5]

    assert percentile(values, 0) == 1

    assert percentile(values, 100) == 5


def test_empty_summary():

    with pytest.raises(ValueError):

        summarize([])


def test_single_observation():

    result = summarize([10])

    assert result["stddev_ms"] == 0

    assert result["p95_ms"] == 10


def test_csv_export(tmp_path):

    path = tmp_path / "results.csv"

    rows = [
        {
            "algorithm": "X25519",
            "latency": 1.25,
        }
    ]

    write_csv(
        path,
        rows,
    )

    with path.open(
        encoding="utf-8"
    ) as file:

        result = list(
            csv.DictReader(file)
        )

    assert result[0]["algorithm"] == "X25519"

    assert float(
        result[0]["latency"]
    ) == 1.25


def test_json_export(tmp_path):

    path = tmp_path / "metadata.json"

    data = {
        "iterations": 100,
        "warmup": 10,
    }

    write_json(
        path,
        data,
    )

    with path.open(
        encoding="utf-8"
    ) as file:

        result = json.load(file)

    assert result == data


def test_nested_material_size():

    material = {
        "classical": b"abc",
        "pqc": {
            "public_key": b"12345",
        },
    }

    assert material_size(material) == 8