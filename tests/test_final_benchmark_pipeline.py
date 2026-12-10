"""Regression tests for final experimental infrastructure."""

import pytest

from benchmarks.benchmark_interleaved import measure_once

from benchmarks.run_all import (
    build_commands,
    write_checksums,
)

from benchmarks.validate_results import (
    validate_count,
    validate_iterations,
    validate_timing_rows,
    validate_algorithm_coverage,
    validate_migration_outcomes,
    EXPECTED_ALGORITHMS,
    EXPECTED_MIGRATIONS,
)


def valid_timing():

    return {
        "min_ms": "1.0",
        "max_ms": "5.0",
        "mean_ms": "2.5",
        "median_ms": "2.0",
        "stddev_ms": "0.5",
        "p95_ms": "4.5",
    }


@pytest.mark.parametrize(
    "algorithm",
    [
        "X25519",
        "ML-KEM-768",
        "HYBRID-X25519-MLKEM768",
    ],
)
def test_interleaved_measurement(algorithm):

    assert measure_once(algorithm) > 0


def test_valid_timing_statistics():

    validate_timing_rows(
        [valid_timing()]
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("mean_ms", "9.0"),
        ("median_ms", "-1.0"),
        ("p95_ms", "nan"),
        ("stddev_ms", "-0.5"),
        ("p95_ms", "1.5"),
    ],
)
def test_invalid_timing_statistics(
    field,
    value,
):

    row = valid_timing()

    row[field] = value

    with pytest.raises(ValueError):

        validate_timing_rows([row])


def test_incorrect_dataset_count():

    with pytest.raises(ValueError):

        validate_count(
            [{}],
            100,
            "test_dataset",
        )


def test_incorrect_iteration_count():

    with pytest.raises(ValueError):

        validate_iterations(
            [{"iterations": "5"}],
            100,
        )


def test_complete_algorithm_coverage():

    validate_algorithm_coverage(
        [
            {"algorithm": algorithm}
            for algorithm in EXPECTED_ALGORITHMS
        ]
    )


def test_incomplete_algorithm_coverage():

    with pytest.raises(ValueError):

        validate_algorithm_coverage(
            [{"algorithm": "X25519"}]
        )


def migration_rows():

    return [
        {
            "scenario": scenario,
            "initial_algorithm": values[0],
            "final_algorithm": values[1],
            "final_status": values[2],
            "iterations": "100",
            "correct_outcomes": "100",
        }
        for scenario, values
        in EXPECTED_MIGRATIONS.items()
    ]


def test_valid_migration_outcomes():

    validate_migration_outcomes(
        migration_rows()
    )


def test_incorrect_migration_outcome():

    rows = migration_rows()

    rows[0]["correct_outcomes"] = "99"

    with pytest.raises(ValueError):

        validate_migration_outcomes(rows)


def test_runner_execution_order():

    modules = [
        module
        for module, arguments
        in build_commands()
    ]

    assert modules[0] == "environment"

    assert modules[-2] == "validate_results"

    assert modules[-1] == "generate_graphs"

    assert len(modules) == len(set(modules))


def test_archive_checksums(tmp_path):

    import hashlib

    file = tmp_path / "sample.csv"

    file.write_bytes(
        b"algorithm,latency\nX25519,1.5\n"
    )

    write_checksums(tmp_path)

    digest = hashlib.sha256(
        file.read_bytes()
    ).hexdigest()

    manifest = (
        tmp_path / "SHA256SUMS.txt"
    ).read_text()

    assert (
        f"{digest}  sample.csv"
        in manifest
    )