"""Tests for security events and threat classification."""

import pytest

from core.security_events import SecurityEvent
from core.threat_manager import ThreatManager


def make_event(
    event_type="ADMIN_PROHIBITION",
    target_type="ALGORITHM",
    target="X25519",
    severity="CRITICAL",
):

    return SecurityEvent(
        event_type=event_type,
        severity=severity,
        source="TEST",
        description="Simulated test event",
        target_type=target_type,
        target=target,
    )


def test_external_event_classification():

    assert make_event().origin == "EXTERNAL"


def test_internal_event_classification():

    event = make_event(
        event_type="AUTHENTICATION_FAILURE",
        target_type="NONE",
        target="",
    )

    assert event.origin == "INTERNAL"


def test_invalid_event_type_rejected():

    with pytest.raises(ValueError):
        make_event(event_type="UNKNOWN")


def test_invalid_severity_rejected():

    with pytest.raises(ValueError):
        make_event(severity="UNKNOWN")


def test_missing_target_rejected():

    with pytest.raises(ValueError):
        make_event(target="")


def test_event_serialization():

    event = make_event()

    restored = SecurityEvent.from_dict(
        event.to_dict()
    )

    assert restored == event


def test_unauthorized_external_event():

    result = ThreatManager().assess(
        make_event()
    )

    assert result["action"] == "REJECT_UNTRUSTED_EVENT"

    assert result["policy_change_required"] is False


def test_x25519_dependency_analysis():

    result = ThreatManager().assess(
        make_event(),
        authorized=True,
    )

    assert set(result["affected_algorithms"]) == {
        "X25519",
        "HYBRID-X25519-MLKEM512",
        "HYBRID-X25519-MLKEM768",
        "HYBRID-X25519-MLKEM1024",
    }


def test_mlkem768_dependency_analysis():

    event = make_event(target="ML-KEM-768")

    result = ThreatManager().assess(
        event,
        authorized=True,
    )

    assert set(result["affected_algorithms"]) == {
        "ML-KEM-768",
        "HYBRID-X25519-MLKEM768",
        "HYBRID-P256-MLKEM768",
    }


def test_mlkem_family_dependency_analysis():

    event = make_event(
        target_type="ALGORITHM_FAMILY",
        target="ML-KEM",
    )

    result = ThreatManager().assess(
        event,
        authorized=True,
    )

    assert len(result["affected_algorithms"]) == 8

    assert (
        "FrodoKEM-976-AES"
        not in result["affected_algorithms"]
    )


def test_liboqs_provider_dependency_analysis():

    event = make_event(
        event_type="LIBRARY_VULNERABILITY",
        target_type="PROVIDER",
        target="liboqs",
    )

    result = ThreatManager().assess(
        event,
        authorized=True,
    )

    assert len(result["affected_algorithms"]) == 9

    assert "X25519" not in result["affected_algorithms"]


@pytest.mark.parametrize(
    "event_type",
    [
        "AUTHENTICATION_FAILURE",
        "INVALID_KEY_EXCHANGE",
        "TRANSCRIPT_TAMPERING",
        "KEY_CONFIRMATION_FAILURE",
        "REPLAY_DETECTED",
        "INVALID_NETWORK_MESSAGE",
    ],
)
def test_internal_events_do_not_change_policy(event_type):

    event = make_event(
        event_type=event_type,
        target_type="NONE",
        target="",
    )

    result = ThreatManager().assess(event)

    assert result["action"] == "REJECT_CONNECTION"

    assert result["policy_change_required"] is False


def test_provider_failure_requires_alert():

    event = make_event(
        event_type="PROVIDER_FAILURE",
        target_type="NONE",
        target="",
    )

    result = ThreatManager().assess(event)

    assert result["action"] == "REJECT_AND_ALERT"


def test_quantum_risk_does_not_disable_automatically():

    event = make_event(
        event_type="QUANTUM_RISK",
        target_type="ALGORITHM_FAMILY",
        target="ECDH",
    )

    result = ThreatManager().assess(
        event,
        authorized=True,
    )

    assert result["action"] == "ALERT_AND_REVIEW_POLICY"

    assert result["policy_change_required"] is False


def test_low_severity_advisory():

    result = ThreatManager().assess(
        make_event(severity="LOW"),
        authorized=True,
    )

    assert result["action"] == "ALERT_ADMINISTRATOR"

    assert result["policy_change_required"] is False


def test_unknown_algorithm_rejected():

    with pytest.raises(ValueError):

        ThreatManager().assess(
            make_event(target="UNKNOWN"),
            authorized=True,
        )
