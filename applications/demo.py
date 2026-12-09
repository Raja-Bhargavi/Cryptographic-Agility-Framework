"""Demonstrate application-independent cryptographic migration."""

import json

from applications.business import (
    HANDLERS,
    sample_payload,
)

from applications.harness import (
    endpoints,
    exchange,
)

from core.advisory_loader import get_advisory


def run_applications(
    client,
    server,
    title,
):

    print("\n" + "=" * 70)
    print(title)
    print("=" * 70)

    for application in HANDLERS:

        result = exchange(
            client,
            server,
            application,
            sample_payload(application),
        )

        print("\nApplication:", application)

        print(
            json.dumps(
                result,
                indent=4,
            )
        )


def main():

    print("=" * 70)
    print("CRYPTOGRAPHIC AGILITY FRAMEWORK")
    print("Application-independent migration demonstration")
    print("All security advisories are simulated")
    print("=" * 70)

    client, server = endpoints()

    run_applications(
        client,
        server,
        "SCENARIO 1: CLASSICAL COMMUNICATION",
    )

    print("\nApplying simulated X25519 prohibition")

    assessment = client.process_threat(
        get_advisory("SIM-001"),
        authorized=True,
    )

    print("Threat response:")

    print(
        json.dumps(
            assessment,
            indent=4,
        )
    )

    run_applications(
        client,
        server,
        "SCENARIO 2: POST-QUANTUM MIGRATION",
    )

    print("\nCreating hybrid-only endpoints")

    hybrid = "HYBRID-X25519-MLKEM768"

    hybrid_policy = {
        "mode": "HYBRID_REQUIRED",
        "allowed": [hybrid],
        "preference": [hybrid],
    }

    from crypto_agility import SecureClient, SecureServer

    hybrid_client = SecureClient(
        [hybrid],
        hybrid_policy,
        "logs/application_demo.jsonl",
    )

    hybrid_server = SecureServer(
        [hybrid],
        hybrid_policy,
        "logs/application_demo.jsonl",
    )

    run_applications(
        hybrid_client,
        hybrid_server,
        "SCENARIO 3: HYBRID COMMUNICATION",
    )

    legacy_client, legacy_server = endpoints(
        legacy=True
    )

    legacy_client.process_threat(
        get_advisory("SIM-001"),
        authorized=True,
    )

    run_applications(
        legacy_client,
        legacy_server,
        "SCENARIO 4: INCOMPATIBLE LEGACY SERVER",
    )

    print("\nDemonstration completed.")


if __name__ == "__main__":

    main()