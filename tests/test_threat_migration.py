"""Tests for threat-driven policy adaptation and migration."""

from copy import deepcopy

import pytest

from core.security_events import SecurityEvent
from core.response_engine import ResponseEngine
from core.threat_policy import adapt_policy


X25519 = "X25519"
MLKEM = "ML-KEM-768"
HYBRID = "HYBRID-X25519-MLKEM768"

CAPABILITIES = [X25519, MLKEM, HYBRID]


def make_test_policy():

    return {
        "mode": "PQC_PREFERRED",
        "allowed": list(CAPABILITIES),
        "preference": list(CAPABILITIES),
    }


def prohibit(algorithm, event_id="TEST-001"):

    return SecurityEvent(
        event_id=event_id,
        event_type="ADMIN_PROHIBITION",
        severity="CRITICAL",
        source="TEST_ADMIN",
        description="Simulated prohibition",
        target_type="ALGORITHM",
        target=algorithm,
    )


def test_policy_adaptation():

    policy = make_test_policy()

    result = adapt_policy(
        policy,
        [X25519, HYBRID],
    )

    assert result["status"] == "UPDATED"

    assert result["updated_policy"]["allowed"] == [
        MLKEM
    ]


def test_original_policy_not_modified():

    policy = make_test_policy()

    original = deepcopy(policy)

    adapt_policy(policy, [X25519])

    assert policy == original


def test_threat_driven_migration_to_pqc():

    engine = ResponseEngine(make_test_policy())

    engine.process_event(
        prohibit(X25519),
        authorized=True,
    )

    result = engine.plan_migration(
        CAPABILITIES,
        CAPABILITIES,
        make_test_policy(),
        current_algorithm=X25519,
    )

    assert result["status"] == "SUCCESS"

    assert result["selected_algorithm"] == MLKEM

    assert result["migration_status"] == (
        "MIGRATION_REQUIRED"
    )


def test_legacy_server_rejected_after_threat():

    engine = ResponseEngine(make_test_policy())

    engine.process_event(
        prohibit(X25519),
        authorized=True,
    )

    result = engine.plan_migration(
        CAPABILITIES,
        [X25519],
        make_test_policy(),
        current_algorithm=X25519,
    )

    assert result["status"] == "REJECTED"

    assert result["migration_status"] == "BLOCKED"


def test_cumulative_algorithm_blocking():

    engine = ResponseEngine(make_test_policy())

    engine.process_event(
        prohibit(X25519, "TEST-001"),
        authorized=True,
    )

    engine.process_event(
        prohibit(MLKEM, "TEST-002"),
        authorized=True,
    )

    assert engine.get_effective_policy() is None

    assert X25519 in engine.get_blocked_algorithms()

    assert MLKEM in engine.get_blocked_algorithms()


def test_all_algorithms_blocked():

    engine = ResponseEngine(make_test_policy())

    engine.process_event(
        prohibit(X25519, "TEST-001"),
        authorized=True,
    )

    result = engine.process_event(
        prohibit(MLKEM, "TEST-002"),
        authorized=True,
    )

    assert result["action"] == "BLOCK_NEW_CONNECTIONS"

    migration = engine.plan_migration(
        CAPABILITIES,
        CAPABILITIES,
        make_test_policy(),
    )

    assert migration["status"] == "REJECTED"


def test_hybrid_required_does_not_downgrade():

    policy = {
        "mode": "HYBRID_REQUIRED",
        "allowed": [HYBRID],
        "preference": [HYBRID],
    }

    engine = ResponseEngine(policy)

    engine.process_event(
        prohibit(X25519),
        authorized=True,
    )

    assert engine.get_effective_policy() is None


def test_unauthorized_event_does_not_change_policy():

    policy = make_test_policy()

    engine = ResponseEngine(policy)

    engine.process_event(
        prohibit(X25519),
        authorized=False,
    )

    assert engine.get_effective_policy() == policy

    assert engine.get_blocked_algorithms() == []


def test_duplicate_event_ignored():

    engine = ResponseEngine(make_test_policy())

    event = prohibit(X25519)

    engine.process_event(
        event,
        authorized=True,
    )

    result = engine.process_event(
        event,
        authorized=True,
    )

    assert result["action"] == "DUPLICATE_EVENT_IGNORED"


def test_conflicting_event_id_rejected():

    engine = ResponseEngine(make_test_policy())

    engine.process_event(
        prohibit(X25519, "SAME-ID"),
        authorized=True,
    )

    with pytest.raises(ValueError):

        engine.process_event(
            prohibit(MLKEM, "SAME-ID"),
            authorized=True,
        )


def test_internal_failure_does_not_block_algorithm():

    policy = make_test_policy()

    engine = ResponseEngine(policy)

    event = SecurityEvent(
        event_type="TRANSCRIPT_TAMPERING",
        severity="CRITICAL",
        source="TCP_CLIENT",
        description="Modified handshake transcript",
    )

    result = engine.process_event(event)

    assert result["action"] == "REJECT_CONNECTION"

    assert engine.get_effective_policy() == policy


def test_no_new_algorithms_introduced():

    policy = {
        "mode": "CLASSICAL_ONLY",
        "allowed": [X25519],
        "preference": [X25519],
    }

    engine = ResponseEngine(policy)

    engine.process_event(
        prohibit(X25519),
        authorized=True,
    )

    assert engine.get_effective_policy() is None


def test_effective_policy_returns_independent_copy():

    engine = ResponseEngine(make_test_policy())

    policy = engine.get_effective_policy()

    policy["allowed"].clear()

    assert len(
        engine.get_effective_policy()["allowed"]
    ) == 3


def test_unaffected_algorithm_requires_no_migration():

    engine = ResponseEngine(make_test_policy())

    engine.process_event(
        prohibit("X448"),
        authorized=True,
    )

    result = engine.plan_migration(
        CAPABILITIES,
        CAPABILITIES,
        make_test_policy(),
        current_algorithm=X25519,
    )

    assert result["migration_status"] == "NO_CHANGE"
