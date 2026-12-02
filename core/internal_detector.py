"""Convert protocol failures into internal security events."""

from core.security_events import (
    SecurityEvent,
    INTERNAL_EVENT_TYPES,
)


def detect_internal_event(
    result,
    source="TCP_CLIENT",
):

    if not isinstance(result, dict):

        raise ValueError(
            "Protocol result must be a dictionary"
        )

    status = result.get("status")

    if status == "REJECTED":

        # Policy incompatibility is not necessarily
        # a security attack.
        return None

    failed = (
        status == "FAILED"
        or result.get("key_confirmation") == "FAILED"
        or result.get("authentication") == "FAILED"
        or result.get("execution") == "FAILED"
    )

    if not failed:
        return None

    reason = str(
        result.get("reason", "Protocol failure")
    ).lower()

    explicit_event = result.get(
        "security_event"
    )

    if explicit_event in INTERNAL_EVENT_TYPES:

        event_type = explicit_event

    elif (
        result.get("key_confirmation") == "FAILED"
        or "confirmation" in reason
        or "acknowledgement" in reason
    ):

        event_type = "KEY_CONFIRMATION_FAILURE"

    elif (
        result.get("authentication") == "FAILED"
        or "authentication" in reason
        or "nonce" in reason
    ):

        event_type = "AUTHENTICATION_FAILURE"

    elif (
        "key exchange" in reason
        or "algorithm mismatch" in reason
        or "cryptographic operation" in reason
    ):

        event_type = "INVALID_KEY_EXCHANGE"

    elif (
        "provider" in reason
        or result.get("execution") == "FAILED"
    ):

        event_type = "PROVIDER_FAILURE"

    else:

        event_type = "INVALID_NETWORK_MESSAGE"

    return SecurityEvent(

        event_type=event_type,

        severity="HIGH",

        source=source,

        description=(
            f"Protocol failure classified as "
            f"{event_type}"
        ),
    )
