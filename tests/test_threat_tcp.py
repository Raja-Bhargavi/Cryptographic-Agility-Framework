"""End-to-end tests for threat-aware TCP communication."""

import socket
import time

from concurrent.futures import ThreadPoolExecutor

import pytest

from client.threat_aware_client import ThreatAwareClient

from server.threat_aware_server import ThreatAwareServer

from core.security_events import SecurityEvent

from core.advisory_loader import get_advisory

from core.security_audit import read_security_audit

from core.internal_detector import detect_internal_event


X25519 = "X25519"

MLKEM = "ML-KEM-768"

HYBRID = "HYBRID-X25519-MLKEM768"

CAPABILITIES = [
    X25519,
    MLKEM,
    HYBRID,
]


def make_policy():

    return {
        "mode": "PQC_PREFERRED",
        "allowed": list(CAPABILITIES),
        "preference": list(CAPABILITIES),
    }


def make_prohibition():

    return get_advisory("SIM-001")


def get_free_port():

    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM,
    ) as sock:

        sock.bind(("127.0.0.1", 0))

        return sock.getsockname()[1]


def run_connection(client, server):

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

                client_result = client.connect(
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

    return client_result, server_result


@pytest.fixture
def endpoints(tmp_path):

    log_path = (
        tmp_path / "security_audit.jsonl"
    )

    client = ThreatAwareClient(
        CAPABILITIES,
        make_policy(),
        log_path,
    )

    server = ThreatAwareServer(
        CAPABILITIES,
        make_policy(),
        log_path,
    )

    return client, server, log_path


def test_initial_classical_connection(endpoints):

    client, server, _ = endpoints

    c, s = run_connection(
        client,
        server,
    )

    assert c["status"] == "SUCCESS"

    assert s["status"] == "SUCCESS"

    assert c["selected_algorithm"] == X25519

    assert c["key_confirmation"] == "SUCCESS"

    assert (
        c["migration_status"]
        == "INITIAL_SELECTION"
    )


def test_actual_tcp_migration_to_pqc(endpoints):

    client, server, _ = endpoints

    before, _ = run_connection(
        client,
        server,
    )

    assert before["selected_algorithm"] == X25519

    client.process_threat(
        make_prohibition(),
        authorized=True,
    )

    after, server_result = run_connection(
        client,
        server,
    )

    assert after["status"] == "SUCCESS"

    assert after["selected_algorithm"] == MLKEM

    assert after["previous_algorithm"] == X25519

    assert after["migration_status"] == "MIGRATED"

    assert after["key_confirmation"] == "SUCCESS"

    assert (
        server_result["selected_algorithm"]
        == MLKEM
    )


def test_server_initiated_migration(endpoints):

    client, server, _ = endpoints

    before, _ = run_connection(
        client,
        server,
    )

    assert before["selected_algorithm"] == X25519

    server.process_threat(
        make_prohibition(),
        authorized=True,
    )

    after, _ = run_connection(
        client,
        server,
    )

    assert after["status"] == "SUCCESS"

    assert after["selected_algorithm"] == MLKEM

    assert after["migration_status"] == "MIGRATED"


def test_both_endpoints_receive_threat(endpoints):

    client, server, _ = endpoints

    run_connection(client, server)

    event = make_prohibition()

    client.process_threat(
        event,
        authorized=True,
    )

    server.process_threat(
        event,
        authorized=True,
    )

    c, s = run_connection(
        client,
        server,
    )

    assert c["status"] == "SUCCESS"

    assert s["status"] == "SUCCESS"

    assert c["selected_algorithm"] == MLKEM

    assert s["selected_algorithm"] == MLKEM


def test_legacy_server_rejected(endpoints):

    client, _, log_path = endpoints

    server = ThreatAwareServer(
        [X25519],
        make_policy(),
        log_path,
    )

    before, _ = run_connection(
        client,
        server,
    )

    assert before["selected_algorithm"] == X25519

    client.process_threat(
        make_prohibition(),
        authorized=True,
    )

    c, s = run_connection(
        client,
        server,
    )

    assert c["status"] == "REJECTED"

    assert s["status"] == "REJECTED"

    assert c["migration_status"] == "BLOCKED"


def test_unauthorized_advisory_no_migration(endpoints):

    client, server, _ = endpoints

    run_connection(client, server)

    result = client.process_threat(
        make_prohibition(),
        authorized=False,
    )

    assert (
        result["action"]
        == "REJECT_UNTRUSTED_EVENT"
    )

    c, _ = run_connection(
        client,
        server,
    )

    assert c["selected_algorithm"] == X25519

    assert c["migration_status"] == "NO_CHANGE"


def test_all_algorithms_blocked_locally(endpoints):

    client, _, _ = endpoints

    client.process_threat(
        make_prohibition(),
        authorized=True,
    )

    client.process_threat(
        get_advisory("SIM-002"),
        authorized=True,
    )

    # No server is required because the local
    # policy must reject before opening a socket.
    result = client.connect(
        "127.0.0.1",
        1,
    )

    assert result["status"] == "REJECTED"

    assert result["migration_status"] == "BLOCKED"


def test_security_audit_records_migration(endpoints):

    client, server, log_path = endpoints

    run_connection(client, server)

    client.process_threat(
        make_prohibition(),
        authorized=True,
    )

    run_connection(client, server)

    records = read_security_audit(log_path)

    assert any(
        record["record_type"] == "SECURITY_EVENT"
        for record in records
    )

    assert any(
        record["record_type"] == "MIGRATION"
        and record["result"]["migration_status"]
        == "MIGRATED"
        for record in records
    )


def test_actual_authentication_failure_detected(
    endpoints,
    monkeypatch,
):

    import client.client as client_module

    client, server, log_path = endpoints

    original_send = client_module.send_message

    def modified_send(file, message):

        if "client_capabilities" in message:

            message = {
                **message,
                "client_capabilities": [X25519],
            }

        return original_send(file, message)

    monkeypatch.setattr(
        client_module,
        "send_message",
        modified_send,
    )

    original_policy = client.get_effective_policy()

    c, s = run_connection(
        client,
        server,
    )

    assert c["status"] == "FAILED"

    assert s["status"] == "FAILED"

    assert (
        client.get_effective_policy()
        == original_policy
    )

    assert client.get_blocked_algorithms() == []

    records = read_security_audit(log_path)

    assert any(
        record["record_type"] == "SECURITY_EVENT"
        and record["event"]["event_type"]
        == "AUTHENTICATION_FAILURE"
        for record in records
    )


def test_internal_event_preserves_policy(endpoints):

    client, _, _ = endpoints

    original = client.get_effective_policy()

    event = SecurityEvent(
        event_type="KEY_CONFIRMATION_FAILURE",
        severity="HIGH",
        source="TEST",
        description="Simulated confirmation failure",
    )

    result = client.process_threat(event)

    assert result["action"] == "REJECT_CONNECTION"

    assert client.get_effective_policy() == original


def test_policy_rejection_not_classified_as_attack():

    result = detect_internal_event({
        "status": "REJECTED",
        "reason": "No common permitted algorithm",
    })

    assert result is None


def test_advisory_reload_is_stable():

    first = get_advisory("SIM-001")

    second = get_advisory("SIM-001")

    assert first == second
