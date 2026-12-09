"""Demonstrate provider-aware cryptographic agility."""

from unittest.mock import patch

from core.crypto_api import CryptoAPI

from core.provider_errors import ProviderUnavailableError


CAPABILITIES = [
    "ML-KEM-768",
    "HYBRID-X25519-MLKEM768",
    "X25519",
]


def make_policy(
    mode="PQC_PREFERRED",
    algorithms=None,
):

    if algorithms is None:
        algorithms = CAPABILITIES

    return {
        "mode": mode,
        "allowed": list(algorithms),
        "preference": list(algorithms),
    }


def display_health(api):

    report = api.get_provider_health()

    for algorithm, health in report.items():

        print(
            f"{algorithm:30} "
            f"{health['status']}"
        )

    available = sum(
        item["available"]
        for item in report.values()
    )

    print(
        f"\nAvailable providers: "
        f"{available}/{len(report)}"
    )


def execute_scenario(
    api,
    title,
    policy,
):

    print("\n" + "=" * 65)
    print(title)
    print("=" * 65)

    display_health(api)

    result = api.establish_session(
        CAPABILITIES,
        CAPABILITIES,
        policy,
    )

    print("\nPolicy:", policy["mode"])

    print(
        "Connection status:",
        result["status"],
    )

    print(
        "Selected algorithm:",
        result.get("selected_algorithm"),
    )

    print(
        "Keys match:",
        result.get("keys_match", "NOT EXECUTED"),
    )

    if result["status"] != "SUCCESS":

        print(
            "Reason:",
            result.get("negotiation", {}).get(
                "reason",
                result.get("reason"),
            ),
        )


def main():

    api = CryptoAPI()

    print("=" * 65)
    print("CRYPTOGRAPHIC AGILITY FRAMEWORK")
    print("Runtime Provider Failure and Recovery")
    print("Controlled dependency failure simulation")
    print("=" * 65)

    execute_scenario(
        api,
        "SCENARIO 1: NORMAL OPERATION",
        make_policy(),
    )

    with patch(
        "providers.pqc.load_oqs",
        side_effect=ProviderUnavailableError(
            "liboqs",
            "Simulated dependency failure",
        ),
    ):

        execute_scenario(
            api,
            "SCENARIO 2: PROVIDER FAILURE",
            make_policy(),
        )

        execute_scenario(
            api,
            "SCENARIO 3: PQC REQUIRED DURING FAILURE",
            make_policy(
                "PQC_ONLY",
                ["ML-KEM-768"],
            ),
        )

        execute_scenario(
            api,
            "SCENARIO 4: HYBRID REQUIRED DURING FAILURE",
            make_policy(
                "HYBRID_REQUIRED",
                ["HYBRID-X25519-MLKEM768"],
            ),
        )

    execute_scenario(
        api,
        "SCENARIO 5: PROVIDER RECOVERY",
        make_policy(),
    )

    print("\n" + "=" * 65)
    print("Demonstration completed.")
    print("=" * 65)


if __name__ == "__main__":

    main()