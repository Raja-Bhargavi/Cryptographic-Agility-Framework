"""Tests for persistent threat restrictions."""

import pytest

from core.advisory_loader import get_advisory
from core.threat_store import ThreatStore

from core.persistent_response_engine import (
    PersistentResponseEngine,
)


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


def test_store_creation(tmp_path):

    store = ThreatStore(
        tmp_path / "threats.sqlite3"
    )

    assert store.count() == 0


def test_authorized_event_persisted(tmp_path):

    store = ThreatStore(
        tmp_path / "threats.sqlite3"
    )

    event = get_advisory("SIM-001")

    assert store.save_event(
        event,
        authorized=True,
    )

    assert store.count() == 1

    assert store.load_events() == [event]


def test_unauthorized_event_not_persisted(tmp_path):

    store = ThreatStore(
        tmp_path / "threats.sqlite3"
    )

    with pytest.raises(ValueError):

        store.save_event(
            get_advisory("SIM-001"),
            authorized=False,
        )

    assert store.count() == 0


def test_duplicate_event_not_stored_twice(tmp_path):

    store = ThreatStore(
        tmp_path / "threats.sqlite3"
    )

    event = get_advisory("SIM-001")

    assert store.save_event(
        event,
        authorized=True,
    )

    assert not store.save_event(
        event,
        authorized=True,
    )

    assert store.count() == 1


def test_restrictions_survive_restart(tmp_path):

    path = tmp_path / "threats.sqlite3"

    first = PersistentResponseEngine(
        make_policy(),
        path,
    )

    first.process_event(
        get_advisory("SIM-001"),
        authorized=True,
    )

    restarted = PersistentResponseEngine(
        make_policy(),
        path,
    )

    assert restarted.get_effective_policy()[
        "allowed"
    ] == ["ML-KEM-768"]

    assert "X25519" in (
        restarted.get_blocked_algorithms()
    )


def test_cumulative_restrictions_survive_restart(
    tmp_path,
):

    path = tmp_path / "threats.sqlite3"

    first = PersistentResponseEngine(
        make_policy(),
        path,
    )

    first.process_event(
        get_advisory("SIM-001"),
        authorized=True,
    )

    first.process_event(
        get_advisory("SIM-002"),
        authorized=True,
    )

    restarted = PersistentResponseEngine(
        make_policy(),
        path,
    )

    assert restarted.get_effective_policy() is None

    assert restarted.store.count() == 2


def test_unauthorized_event_does_not_survive_restart(
    tmp_path,
):

    path = tmp_path / "threats.sqlite3"

    engine = PersistentResponseEngine(
        make_policy(),
        path,
    )

    engine.process_event(
        get_advisory("SIM-001"),
        authorized=False,
    )

    restarted = PersistentResponseEngine(
        make_policy(),
        path,
    )

    assert restarted.get_effective_policy() == (
        make_policy()
    )

    assert restarted.store.count() == 0


def test_independent_endpoint_storage(tmp_path):

    client = PersistentResponseEngine(
        make_policy(),
        tmp_path / "client.sqlite3",
    )

    server = PersistentResponseEngine(
        make_policy(),
        tmp_path / "server.sqlite3",
    )

    client.process_event(
        get_advisory("SIM-001"),
        authorized=True,
    )

    assert "X25519" in (
        client.get_blocked_algorithms()
    )

    assert server.get_blocked_algorithms() == []
