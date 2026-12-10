"""Benchmark cryptographic negotiation decisions."""

from core.negotiation import negotiate

from core.provider_manager import (
    available_algorithms,
)

from benchmarks.common import (
    RAW_DIR,
    SUMMARY_DIR,
    measure,
    record_measurements,
    write_csv,
    print_summary,
)


CLASSICAL = "X25519"

PQC = "ML-KEM-768"

HYBRID = "HYBRID-X25519-MLKEM768"


def policy(
    algorithms,
    mode="PQC_PREFERRED",
):

    return {
        "mode": mode,
        "allowed": list(algorithms),
        "preference": list(algorithms),
    }


def scenarios():

    modern = [
        HYBRID,
        PQC,
        CLASSICAL,
    ]

    all_algorithms = available_algorithms()

    return [
        {
            "name": "classical_only",
            "client": [CLASSICAL],
            "server": [CLASSICAL],
            "client_policy": policy(
                [CLASSICAL],
                "CLASSICAL_ONLY",
            ),
            "server_policy": policy(
                [CLASSICAL],
                "CLASSICAL_ONLY",
            ),
            "expected": CLASSICAL,
        },
        {
            "name": "pqc_preferred",
            "client": modern,
            "server": modern,
            "client_policy": policy(
                [PQC, HYBRID, CLASSICAL]
            ),
            "server_policy": policy(
                [PQC, HYBRID, CLASSICAL]
            ),
            "expected": PQC,
        },
        {
            "name": "hybrid_required",
            "client": modern,
            "server": modern,
            "client_policy": policy(
                [HYBRID],
                "HYBRID_REQUIRED",
            ),
            "server_policy": policy(
                [HYBRID],
                "HYBRID_REQUIRED",
            ),
            "expected": HYBRID,
        },
        {
            "name": "legacy_fallback",
            "client": modern,
            "server": [CLASSICAL],
            "client_policy": policy(modern),
            "server_policy": policy(
                [CLASSICAL]
            ),
            "expected": CLASSICAL,
        },
        {
            "name": "legacy_rejection",
            "client": modern,
            "server": [CLASSICAL],
            "client_policy": policy(
                [PQC],
                "PQC_ONLY",
            ),
            "server_policy": policy(
                [CLASSICAL]
            ),
            "expected": None,
        },
        {
            "name": "full_registry",
            "client": all_algorithms,
            "server": all_algorithms,
            "client_policy": policy(
                all_algorithms
            ),
            "server_policy": policy(
                all_algorithms
            ),
            "expected": all_algorithms[0],
        },
    ]


def execute_scenario(scenario):

    result = negotiate(
        scenario["client"],
        scenario["server"],
        scenario["client_policy"],
        scenario["server_policy"],
    )

    selected = result.get(
        "selected_algorithm"
    )

    if selected != scenario["expected"]:

        raise RuntimeError(
            f"Unexpected negotiation result: {result}"
        )

    if scenario["expected"] is None:

        if result.get("status") != "REJECTED":

            raise RuntimeError(
                f"Expected rejection: {result}"
            )

    return result


def main(
    iterations=1000,
    warmup=100,
):

    raw_rows = []

    summary_rows = []

    for scenario in scenarios():

        result = execute_scenario(
            scenario
        )

        values = measure(
            lambda: execute_scenario(scenario),
            iterations=iterations,
            warmup=warmup,
        )

        record_measurements(
            raw_rows,
            summary_rows,
            {
                "scenario": scenario["name"],
                "client_capabilities": len(
                    scenario["client"]
                ),
                "server_capabilities": len(
                    scenario["server"]
                ),
                "selected_algorithm": (
                    result.get("selected_algorithm")
                    or "NONE"
                ),
                "status": result["status"],
            },
            values,
        )

        print_summary(
            scenario["name"],
            values,
        )

    write_csv(
        RAW_DIR / "negotiation_timings.csv",
        raw_rows,
    )

    write_csv(
        SUMMARY_DIR / "negotiation_summary.csv",
        summary_rows,
    )

    print(
        "\nNegotiation benchmark completed"
    )


if __name__ == "__main__":

    main()