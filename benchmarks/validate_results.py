"""Validate experimental dataset coverage and consistency."""

import csv
import json
import math

from benchmarks.common import (
    RAW_DIR,
    SUMMARY_DIR,
)


EXPECTED_ALGORITHMS = {
    "X25519",
    "X448",
    "ECDH-P256",
    "ECDH-P384",
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024",
    "FrodoKEM-976-AES",
    "HYBRID-X25519-MLKEM512",
    "HYBRID-X25519-MLKEM768",
    "HYBRID-X25519-MLKEM1024",
    "HYBRID-P256-MLKEM768",
    "HYBRID-P384-MLKEM1024",
}


APPLICATIONS = {
    "E-commerce",
    "Messaging",
    "File transfer",
}


APPLICATION_ALGORITHMS = {
    "X25519",
    "ML-KEM-768",
    "HYBRID-X25519-MLKEM768",
}


AEADS = {
    "AES-256-GCM",
    "CHACHA20-POLY1305",
}


EXPECTED_MIGRATIONS = {
    "threat_migration": (
        "X25519",
        "ML-KEM-768",
        "SUCCESS",
    ),
    "legacy_rejection": (
        "X25519",
        "NONE",
        "REJECTED",
    ),
    "unauthorized_advisory": (
        "X25519",
        "X25519",
        "SUCCESS",
    ),
    "provider_fallback": (
        "ML-KEM-768",
        "X25519",
        "SUCCESS",
    ),
    "strict_pqc_rejection": (
        "ML-KEM-768",
        "NONE",
        "REJECTED",
    ),
    "provider_recovery": (
        "X25519",
        "ML-KEM-768",
        "SUCCESS",
    ),
}


def require(condition, message):

    if not condition:

        raise ValueError(message)


def read_rows(path):

    require(
        path.is_file(),
        f"Missing dataset: {path}",
    )

    with path.open(
        encoding="utf-8",
        newline="",
    ) as file:

        rows = list(
            csv.DictReader(file)
        )

    require(
        bool(rows),
        f"Empty dataset: {path}",
    )

    return rows


def validate_count(
    rows,
    expected,
    name,
):

    require(
        len(rows) == expected,
        f"{name}: expected {expected} rows, "
        f"found {len(rows)}",
    )


def validate_iterations(
    rows,
    expected,
):

    for row in rows:

        require(
            int(row["iterations"]) == expected,
            f"Incorrect iteration count: {row}",
        )


def validate_timing_rows(rows):

    for row in rows:

        fields = [
            "min_ms",
            "max_ms",
            "mean_ms",
            "median_ms",
            "stddev_ms",
            "p95_ms",
        ]

        values = {
            field: float(row[field])
            for field in fields
        }

        require(
            all(
                math.isfinite(value)
                and value >= 0
                for value in values.values()
            ),
            "Invalid timing statistic",
        )

        minimum = values["min_ms"]

        maximum = values["max_ms"]

        for field in (
            "mean_ms",
            "median_ms",
            "p95_ms",
        ):

            require(
                minimum - 1e-9
                <= values[field]
                <= maximum + 1e-9,
                f"Invalid statistical bounds: {field}",
            )

        require(
            values["p95_ms"] + 1e-9
            >= values["median_ms"],
            "P95 is smaller than median",
        )


def validate_algorithm_coverage(rows):

    actual = {
        row["algorithm"]
        for row in rows
    }

    require(
        actual == EXPECTED_ALGORITHMS,
        f"Algorithm coverage mismatch: {actual}",
    )


def validate_application_coverage(rows):

    expected = {
        (application, algorithm, aead)
        for application in APPLICATIONS
        for algorithm in APPLICATION_ALGORITHMS
        for aead in AEADS
    }

    actual = {
        (
            row["application"],
            row["algorithm"],
            row["aead"],
        )
        for row in rows
    }

    require(
        actual == expected,
        "Application configuration coverage mismatch",
    )

    require(
        len(actual) == len(rows),
        "Duplicate application configuration",
    )


def validate_migration_outcomes(rows):

    require(
        len(rows) == len(EXPECTED_MIGRATIONS),
        "Incorrect migration scenario count",
    )

    require(
        {row["scenario"] for row in rows}
        == set(EXPECTED_MIGRATIONS),
        "Migration scenario coverage mismatch",
    )

    for row in rows:

        actual = (
            row["initial_algorithm"],
            row["final_algorithm"],
            row["final_status"],
        )

        require(
            actual
            == EXPECTED_MIGRATIONS[row["scenario"]],
            f"Unexpected migration outcome: {row}",
        )

        require(
            int(row["correct_outcomes"])
            == int(row["iterations"]),
            "Migration correctness failure",
        )


def main():

    timing_datasets = {
        "provider_summary.csv": (65, 100),
        "negotiation_summary.csv": (6, 1000),
        "symmetric_summary.csv": (20, 100),
        "tcp_summary.csv": (13, 100),
        "application_summary.csv": (18, 100),
        "migration_summary.csv": (21, 100),
        "interleaved_provider_summary.csv": (13, 300),
    }

    validated = {}

    for filename, configuration in timing_datasets.items():

        expected_rows, iterations = configuration

        rows = read_rows(
            SUMMARY_DIR / filename
        )

        validate_count(
            rows,
            expected_rows,
            filename,
        )

        validate_iterations(
            rows,
            iterations,
        )

        validate_timing_rows(rows)

        validated[filename] = len(rows)

        print(
            f"PASS: {filename}"
        )

    for filename in (
        "provider_summary.csv",
        "tcp_summary.csv",
        "interleaved_provider_summary.csv",
    ):

        validate_algorithm_coverage(
            read_rows(
                SUMMARY_DIR / filename
            )
        )

    application_summary = read_rows(
        SUMMARY_DIR / "application_summary.csv"
    )

    validate_application_coverage(
        application_summary
    )

    correctness = read_rows(
        SUMMARY_DIR / "application_correctness.csv"
    )

    validate_count(
        correctness,
        18,
        "application_correctness",
    )

    validate_application_coverage(
        correctness
    )

    validate_iterations(
        correctness,
        100,
    )

    for row in correctness:

        require(
            int(row["correct_responses"])
            == int(row["iterations"]),
            "Incorrect application response",
        )

    outcomes = read_rows(
        SUMMARY_DIR / "migration_outcomes.csv"
    )

    validate_iterations(
        outcomes,
        100,
    )

    validate_migration_outcomes(
        outcomes
    )

    network = read_rows(
        SUMMARY_DIR / "network_overhead_summary.csv"
    )

    validate_count(
        network,
        13,
        "network_overhead",
    )

    validate_iterations(
        network,
        10,
    )

    validate_algorithm_coverage(network)

    for row in network:

        outgoing = float(
            row["mean_client_to_server_bytes"]
        )

        incoming = float(
            row["mean_server_to_client_bytes"]
        )

        total = float(
            row["mean_total_protocol_bytes"]
        )

        require(
            outgoing > 0 and incoming > 0,
            "Invalid protocol byte count",
        )

        require(
            math.isclose(
                outgoing + incoming,
                total,
            ),
            "Network byte count mismatch",
        )

    raw_datasets = {
        "tcp_timings.csv": 1300,
        "tcp_startup_retries.csv": 1300,
        "network_overhead.csv": 130,
        "application_timings.csv": 1800,
        "migration_timings.csv": 2100,
        "migration_details.csv": 600,
        "interleaved_provider_timings.csv": 3900,
        "interleaved_execution_order.csv": 3900,
    }

    for filename, expected in raw_datasets.items():

        rows = read_rows(
            RAW_DIR / filename
        )

        validate_count(
            rows,
            expected,
            filename,
        )

        validated[filename] = len(rows)

        print(
            f"PASS: {filename}"
        )

    report = {
        "status": "PASS",
        "algorithms": len(EXPECTED_ALGORITHMS),
        "application_configurations": len(correctness),
        "application_attempts": sum(
            int(row["iterations"])
            for row in correctness
        ),
        "correct_application_responses": sum(
            int(row["correct_responses"])
            for row in correctness
        ),
        "migration_scenarios": len(outcomes),
        "migration_attempts": sum(
            int(row["iterations"])
            for row in outcomes
        ),
        "correct_migration_outcomes": sum(
            int(row["correct_outcomes"])
            for row in outcomes
        ),
        "validated_datasets": validated,
    }

    destination = (
        SUMMARY_DIR
        / "validation_report.json"
    )

    destination.write_text(
        json.dumps(
            report,
            indent=2,
        ),
        encoding="utf-8",
    )

    print("\nDATASET VALIDATION PASSED")

    print(
        json.dumps(
            report,
            indent=2,
        )
    )


if __name__ == "__main__":

    main()