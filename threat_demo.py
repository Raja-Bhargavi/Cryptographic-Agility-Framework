"""Interactive demonstration of threat-driven migration."""

import json
import socket
import time

from concurrent.futures import ThreadPoolExecutor

from client.threat_aware_client import ThreatAwareClient

from server.threat_aware_server import ThreatAwareServer

from core.advisory_loader import load_advisories


CAPABILITIES = [
    "X25519",
    "ML-KEM-768",
    "HYBRID-X25519-MLKEM768",
]


def make_policy():

    return {
        "mode": "PQC_PREFERRED",
        "allowed": list(CAPABILITIES),
        "preference": list(CAPABILITIES),
    }


def get_free_port():

    with socket.socket() as sock:

        sock.bind(("127.0.0.1", 0))

        return sock.getsockname()[1]


def execute_connection(client, server):

    if client.get_effective_policy() is None:

        return {
            "status": "REJECTED",
            "reason": "Client policy blocks all algorithms",
        }

    if server.get_effective_policy() is None:

        return {
            "status": "REJECTED",
            "reason": "Server policy blocks all algorithms",
        }

    host = "127.0.0.1"

    port = get_free_port()

    with ThreadPoolExecutor(
        max_workers=1
    ) as executor:

        future = executor.submit(
            server.serve_once,
            host,
            port,
        )

        for attempt in range(40):

            try:

                result = client.connect(
                    host,
                    port,
                )

                break

            except ConnectionRefusedError:

                if attempt == 39:
                    raise

                time.sleep(0.05)

        server_result = future.result(
            timeout=15
        )

    return {
        "client": result,
        "server": server_result,
    }


def display_result(result):

    if "client" not in result:

        print(json.dumps(result, indent=2))

        return

    client_result = result["client"]

    server_result = result["server"]

    print("\n--- CONNECTION RESULT ---")

    print(
        "Client status:",
        client_result.get("status"),
    )

    print(
        "Server status:",
        server_result.get("status"),
    )

    print(
        "Previous algorithm:",
        client_result.get("previous_algorithm"),
    )

    print(
        "Selected algorithm:",
        client_result.get("selected_algorithm"),
    )

    print(
        "Migration status:",
        client_result.get("migration_status"),
    )

    print(
        "Key confirmation:",
        client_result.get("key_confirmation"),
    )

    print(
        "Reason:",
        client_result.get("reason"),
    )


def main():

    print("=" * 65)

    print("CRYPTOGRAPHIC AGILITY - THREAT RESPONSE DEMO")

    print("=" * 65)

    print("1. Modern server")

    print("2. Legacy X25519-only server")

    scenario = input(
        "Select server scenario: "
    ).strip()

    if scenario == "2":

        server_capabilities = ["X25519"]

    elif scenario == "1":

        server_capabilities = CAPABILITIES

    else:

        print("Invalid scenario")

        return

    client = ThreatAwareClient(
        CAPABILITIES,
        make_policy(),
    )

    server = ThreatAwareServer(
        server_capabilities,
        make_policy(),
    )

    advisories = load_advisories()

    print("\nInitial cryptographic connection")

    display_result(
        execute_connection(client, server)
    )

    while True:

        print("\n" + "=" * 65)

        print("SIMULATED EXTERNAL THREATS")

        for index, event in enumerate(
            advisories,
            start=1,
        ):

            print(
                f"{index}. "
                f"{event.event_type}: "
                f"{event.target}"
            )

        print("P. Display current policies")

        print("C. Connect again")

        print("Q. Quit")

        choice = input(
            "Enter choice: "
        ).strip().upper()

        if choice == "Q":

            break

        if choice == "P":

            print(
                "Client policy:",
                client.get_effective_policy(),
            )

            print(
                "Server policy:",
                server.get_effective_policy(),
            )

            print(
                "Client blocked algorithms:",
                client.get_blocked_algorithms(),
            )

            print(
                "Server blocked algorithms:",
                server.get_blocked_algorithms(),
            )

            continue

        if choice == "C":

            display_result(
                execute_connection(client, server)
            )

            continue

        if not choice.isdigit():

            print("Invalid choice")

            continue

        index = int(choice) - 1

        if not 0 <= index < len(advisories):

            print("Invalid advisory")

            continue

        event = advisories[index]

        print("\nApply advisory to:")

        print("1. Client")

        print("2. Server")

        print("3. Both")

        target = input(
            "Select endpoint: "
        ).strip()

        if target not in ("1", "2", "3"):

            print("Invalid endpoint")

            continue

        print(
            "\nSIMULATED ADVISORY:",
            event.description,
        )

        approval = input(
            "Authorize this simulated event? [y/N]: "
        ).strip().lower()

        authorized = approval == "y"

        if target in ("1", "3"):

            result = client.process_threat(
                event,
                authorized=authorized,
            )

            print(
                "\nClient response:",
                result["action"],
            )

            print(
                "Affected algorithms:",
                result["affected_algorithms"],
            )

        if target in ("2", "3"):

            result = server.process_threat(
                event,
                authorized=authorized,
            )

            print(
                "\nServer response:",
                result["action"],
            )

        print("\nAttempting new connection...")

        display_result(
            execute_connection(client, server)
        )


if __name__ == "__main__":

    main()
